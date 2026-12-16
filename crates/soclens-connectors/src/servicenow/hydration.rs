//! Live ServiceNow reference hydration:
//! Accounts (`customer_account` -> `core_company`), Contacts (`customer_contact` + `sys_user`),
//! Products (`cmdb_model`), Groups (`sys_user_group`), Assignees (`sys_user`), CIs (`cmdb_ci`),
//! and orchestrated `hydrate_options_with`.

use super::auth::ServiceNowConnector;
use super::choices::ootb_fallback_choices;
use super::client::{CI_FIELDS, GROUP_FIELDS, USER_FIELDS};
use super::models::{ServiceNowGroup, ServiceNowUser};
use super::models_extended::{
    ServiceNowAccount, ServiceNowContact, ServiceNowHydrationBundle, ServiceNowProduct,
};
use super::parsers::{parse_ci, parse_group, parse_user};
use super::payloads::resolve_opt_table;
use super::query::{
    extract_dv_pair, is_optional_table_error, result_array, sanitize_snow_exact_identity,
    sanitize_snow_query_term, snow_disp, snow_val, validate_snow_hex_sys_id,
};
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::collections::HashSet;

const ACCOUNT_FIELDS: &str = "sys_id,name,number,customer,city,state,country";
const COMPANY_FIELDS: &str = "sys_id,name,customer,vendor,city,state,country";
const CONTACT_FIELDS: &str = "sys_id,name,email,user_name,title,phone,mobile_phone,account,active";
const PRODUCT_FIELDS: &str =
    "sys_id,name,display_name,model_number,manufacturer,short_description,sys_class_name";

fn parse_account(r: &Value, source_table: &str) -> ServiceNowAccount {
    ServiceNowAccount {
        sys_id: snow_val(r, "sys_id"),
        name: redact_secrets(&snow_disp(r, "name")),
        number: snow_val(r, "number"),
        source_table: source_table.into(),
        city: snow_disp(r, "city"),
        state: snow_disp(r, "state"),
        country: snow_disp(r, "country"),
    }
}

fn parse_contact(r: &Value, source_table: &str) -> ServiceNowContact {
    let acct_key = if source_table == "customer_contact" {
        "account"
    } else {
        "company"
    };
    let (account_sys_id, account_name) = extract_dv_pair(r, acct_key);
    let phone = {
        let p = snow_val(r, "phone");
        if !p.is_empty() {
            p
        } else {
            snow_val(r, "mobile_phone")
        }
    };
    ServiceNowContact {
        sys_id: snow_val(r, "sys_id"),
        name: redact_secrets(&snow_disp(r, "name")),
        email: snow_val(r, "email"),
        user_name: snow_val(r, "user_name"),
        title: snow_val(r, "title"),
        phone,
        account_sys_id,
        account_name: redact_secrets(&account_name),
        source_table: source_table.into(),
        active: !snow_val(r, "active").eq_ignore_ascii_case("false"),
    }
}

fn parse_product(r: &Value) -> ServiceNowProduct {
    let display_name = redact_secrets(&snow_disp(r, "display_name"));
    let raw_name = redact_secrets(&snow_disp(r, "name"));
    let name = if !display_name.is_empty() {
        display_name.clone()
    } else {
        raw_name
    };
    ServiceNowProduct {
        sys_id: snow_val(r, "sys_id"),
        name,
        display_name,
        model_number: snow_val(r, "model_number"),
        manufacturer: snow_disp(r, "manufacturer"),
        short_description: redact_secrets(&snow_disp(r, "short_description")),
        class_name: snow_disp(r, "sys_class_name"),
    }
}

impl ServiceNowConnector {
    pub(crate) async fn search_accounts_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowAccount>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let lim = limit.clamp(1, 50).to_string();
        // NEVER include `active=true` on customer_account or core_company (column does not exist).
        let ca_q = if term.is_empty() {
            "customer=true^ORDERBYname".into()
        } else {
            format!("customer=true^nameLIKE{term}^ORnumberLIKE{term}^ORDERBYname")
        };
        match self
            .table_list(
                tx,
                base,
                "customer_account",
                auth,
                (&ca_q, ACCOUNT_FIELDS, &lim),
            )
            .await
        {
            Ok(body) => Ok(result_array(&body)
                .iter()
                .map(|r| parse_account(r, "customer_account"))
                .collect()),
            Err(err) if is_optional_table_error(&err) => {
                let cc_q = if term.is_empty() {
                    "ORDERBYname".into()
                } else {
                    format!("nameLIKE{term}^ORDERBYname")
                };
                let body = self
                    .table_list(
                        tx,
                        base,
                        "core_company",
                        auth,
                        (&cc_q, COMPANY_FIELDS, &lim),
                    )
                    .await?;
                Ok(result_array(&body)
                    .iter()
                    .map(|r| parse_account(r, "core_company"))
                    .collect())
            }
            Err(err) => Err(err),
        }
    }

    pub async fn search_accounts_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowAccount>, ConnectorError> {
        let _ = sanitize_snow_query_term(query)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.search_accounts_with_auth(tx, &base, &auth, query, limit)
            .await
    }

    pub(crate) async fn search_contacts_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        query: &str,
        account_sys_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ServiceNowContact>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let acct_hex = match account_sys_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => Some(validate_snow_hex_sys_id(id)?),
            None => None,
        };
        let lim_n = limit.clamp(1, 50);
        let lim = lim_n.to_string();
        let build_q = |scope_col: &str| {
            let mut prefix = String::new();
            if let Some(ref hex) = acct_hex {
                prefix.push_str(&format!("{scope_col}={hex}^"));
            }
            prefix.push_str("active=true");
            if term.is_empty() {
                format!("{prefix}^ORDERBYname")
            } else {
                format!(
                    "{prefix}^nameLIKE{term}^ORemailLIKE{term}^ORuser_nameLIKE{term}^ORDERBYname"
                )
            }
        };

        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut csm_err: Option<ConnectorError> = None;

        let cc_q = build_q("account");
        match self
            .table_list(
                tx,
                base,
                "customer_contact",
                auth,
                (&cc_q, CONTACT_FIELDS, &lim),
            )
            .await
        {
            Ok(body) => {
                for r in result_array(&body) {
                    let c = parse_contact(r, "customer_contact");
                    if !c.sys_id.is_empty() && seen.insert(c.sys_id.clone()) {
                        out.push(c);
                    }
                }
            }
            Err(err) if is_optional_table_error(&err) => csm_err = Some(err),
            Err(err) => return Err(err),
        }

        let u_q = build_q("company");
        match self
            .table_list(tx, base, "sys_user", auth, (&u_q, USER_FIELDS, &lim))
            .await
        {
            Ok(body) => {
                for r in result_array(&body) {
                    let c = parse_contact(r, "sys_user");
                    if !c.sys_id.is_empty() && seen.insert(c.sys_id.clone()) {
                        out.push(c);
                    }
                }
            }
            Err(err) if is_optional_table_error(&err) && csm_err.is_none() => {}
            Err(err) => return Err(err),
        }

        out.truncate(lim_n);
        Ok(out)
    }

    pub async fn search_contacts_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        account_sys_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ServiceNowContact>, ConnectorError> {
        let _ = sanitize_snow_query_term(query)?;
        if let Some(id) = account_sys_id.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = validate_snow_hex_sys_id(id)?;
        }
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.search_contacts_with_auth(tx, &base, &auth, query, account_sys_id, limit)
            .await
    }

    pub(crate) async fn search_products_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowProduct>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let lim = limit.clamp(1, 50).to_string();
        let fq = if term.is_empty() {
            "ORDERBYdisplay_name".into()
        } else {
            format!(
                "display_nameLIKE{term}^ORnameLIKE{term}^ORmodel_numberLIKE{term}^ORDERBYdisplay_name"
            )
        };
        let body = self
            .table_list(tx, base, "cmdb_model", auth, (&fq, PRODUCT_FIELDS, &lim))
            .await?;
        Ok(result_array(&body).iter().map(parse_product).collect())
    }

    pub async fn search_products_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowProduct>, ConnectorError> {
        let _ = sanitize_snow_query_term(query)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.search_products_with_auth(tx, &base, &auth, query, limit)
            .await
    }

    pub(crate) async fn search_groups_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowGroup>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let lim = limit.clamp(1, 50).to_string();
        let fq = if term.is_empty() {
            "active=true^ORDERBYname".into()
        } else {
            format!("active=true^nameLIKE{term}^ORemailLIKE{term}^ORDERBYname")
        };
        let body = self
            .table_list(tx, base, "sys_user_group", auth, (&fq, GROUP_FIELDS, &lim))
            .await?;
        Ok(result_array(&body).iter().map(parse_group).collect())
    }

    pub async fn search_groups_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowGroup>, ConnectorError> {
        let _ = sanitize_snow_query_term(query)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.search_groups_with_auth(tx, &base, &auth, query, limit)
            .await
    }

    pub(crate) async fn search_assignees_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowUser>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let lim = limit.clamp(1, 50).to_string();
        let fq = if term.is_empty() {
            "active=true^ORDERBYname".into()
        } else {
            format!(
                "active=true^user_nameLIKE{term}^ORnameLIKE{term}^ORemailLIKE{term}^ORDERBYname"
            )
        };
        let body = self
            .table_list(tx, base, "sys_user", auth, (&fq, USER_FIELDS, &lim))
            .await?;
        Ok(result_array(&body).iter().map(parse_user).collect())
    }

    pub async fn search_assignees_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowUser>, ConnectorError> {
        let _ = sanitize_snow_query_term(query)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.search_assignees_with_auth(tx, &base, &auth, query, limit)
            .await
    }

    pub async fn find_active_assignees_exact_with(
        &self,
        tx: &dyn HttpJsonTransport,
        identity: &str,
    ) -> Result<Vec<ServiceNowUser>, ConnectorError> {
        let ident = sanitize_snow_exact_identity(identity)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let fq = format!("active=true^user_name={ident}^ORemail={ident}");
        let body = self
            .table_list(tx, &base, "sys_user", &auth, (&fq, USER_FIELDS, "2"))
            .await?;
        Ok(result_array(&body).iter().map(parse_user).collect())
    }

    pub async fn hydrate_options_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table: Option<&str>,
        query: Option<&str>,
        account_sys_id: Option<&str>,
        limit: usize,
    ) -> Result<ServiceNowHydrationBundle, ConnectorError> {
        let valid_table = resolve_opt_table(&self.config, table)?;
        let term = sanitize_snow_query_term(query.unwrap_or(""))?;
        let acct_hex = match account_sys_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => Some(validate_snow_hex_sys_id(id)?),
            None => None,
        };
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let lim = limit.clamp(1, 50);
        let lim_s = lim.to_string();

        let mut bundle = ServiceNowHydrationBundle {
            table: valid_table.into(),
            ..ServiceNowHydrationBundle::default()
        };
        let mut warn = |label: &str, err: ConnectorError| -> Result<(), ConnectorError> {
            if is_optional_table_error(&err) {
                bundle
                    .warnings
                    .push(redact_secrets(&format!("{label} unavailable: {err}")));
                Ok(())
            } else {
                Err(err)
            }
        };

        match self
            .search_accounts_with_auth(tx, &base, &auth, &term, lim)
            .await
        {
            Ok(v) => bundle.accounts = v,
            Err(e) => warn("accounts", e)?,
        }
        match self
            .search_contacts_with_auth(tx, &base, &auth, &term, acct_hex.as_deref(), lim)
            .await
        {
            Ok(v) => bundle.contacts = v,
            Err(e) => warn("contacts", e)?,
        }
        match self
            .search_products_with_auth(tx, &base, &auth, &term, lim)
            .await
        {
            Ok(v) => bundle.products = v,
            Err(e) => warn("products", e)?,
        }
        match self
            .search_groups_with_auth(tx, &base, &auth, &term, lim)
            .await
        {
            Ok(v) => bundle.groups = v,
            Err(e) => warn("groups", e)?,
        }
        match self
            .search_assignees_with_auth(tx, &base, &auth, &term, lim)
            .await
        {
            Ok(v) => bundle.assignees = v,
            Err(e) => warn("assignees", e)?,
        }
        let ci_q = if term.is_empty() {
            "ORDERBYname".into()
        } else {
            format!(
                "nameLIKE{term}^ORip_addressLIKE{term}^ORfqdnLIKE{term}^ORhost_nameLIKE{term}^ORDERBYname"
            )
        };
        match self
            .table_list(tx, &base, "cmdb_ci", &auth, (&ci_q, CI_FIELDS, &lim_s))
            .await
        {
            Ok(body) => bundle.cis = result_array(&body).iter().map(parse_ci).collect(),
            Err(e) => warn("cmdb_ci", e)?,
        }
        if valid_table == "sc_req_item" {
            match self
                .list_catalog_items_with_auth(tx, &base, &auth, &term, lim)
                .await
            {
                Ok(v) => bundle.catalog_items = v,
                Err(e) => warn("catalog_items", e)?,
            }
        }
        match self
            .fetch_table_choices_strict_with_auth(tx, &base, &auth, valid_table)
            .await
        {
            Ok(v) => bundle.choices = v,
            Err(e) => {
                warn("sys_choice", e)?;
                bundle.choices = ootb_fallback_choices(valid_table);
            }
        }
        Ok(bundle)
    }
}

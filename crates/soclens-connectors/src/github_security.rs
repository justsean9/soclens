//! GitHub Security REST API connector (Dependabot, Code Scanning, Secret Scanning).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{
    HttpJsonTransport, HttpMethod as M, ReqwestTransport, TransportBody, TransportRequest,
    TransportResponse,
};
use crate::ConnectorError::{self, GuardBlocked as Guard, NotConfigured};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence};
use std::fmt;
use zeroize::Zeroize;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;
type Cwr = CloseoutWritebackResult;
type Aqi = AlertQueueItem;
type Kind = GitHubAlertKind;

const DEFAULT_GH_BASE: &str = "https://api.github.com";
const GH_API_VER: &str = "2022-11-28";
const GH_ACCEPT: &str = "application/vnd.github+json";
const DEP_R: &str = "tolerable_risk,no_bandwidth,fix_started,inaccurate,not_used";
const CS_R: &str = "false positive,won't fix,used in tests";
const SS_R: &str = "false_positive,wont_fix,revoked,used_in_tests";
const ALL_KINDS: [Kind; 3] = [Kind::Dependabot, Kind::CodeScanning, Kind::SecretScanning];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHubAlertKind {
    Dependabot,
    CodeScanning,
    SecretScanning,
}

impl GitHubAlertKind {
    pub fn parse(raw: &str) -> Res<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dependabot" => Ok(Self::Dependabot),
            "code_scanning" | "code-scanning" => Ok(Self::CodeScanning),
            "secret_scanning" | "secret-scanning" => Ok(Self::SecretScanning),
            other => Err(Guard(format!("Bad GitHub kind '{other}'."))),
        }
    }
    pub fn slug(self) -> &'static str {
        match self {
            Self::Dependabot => "dependabot",
            Self::CodeScanning => "code_scanning",
            Self::SecretScanning => "secret_scanning",
        }
    }
    pub fn url_segment(self) -> &'static str {
        match self {
            Self::Dependabot => "dependabot",
            Self::CodeScanning => "code-scanning",
            Self::SecretScanning => "secret-scanning",
        }
    }
}

fn d_true() -> bool {
    true
}
fn d_base() -> String {
    DEFAULT_GH_BASE.into()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GitHubSecurityConfig {
    #[serde(default = "d_base")]
    pub api_base_url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default = "d_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for GitHubSecurityConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_GH_BASE.into(),
            token: String::new(),
            owner: String::new(),
            repo: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for GitHubSecurityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tok = ["", "[REDACTED]"][usize::from(!self.token.is_empty())];
        f.debug_struct("GitHubSecurityConfig")
            .field("api_base_url", &self.api_base_url)
            .field("token", &tok)
            .field("owner", &self.owner)
            .field("repo", &self.repo)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl Drop for GitHubSecurityConfig {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl GitHubSecurityConfig {
    pub fn has_credentials(&self) -> bool {
        !self.token.trim().is_empty()
            && !self.owner.trim().is_empty()
            && !self.repo.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> Res<String> {
        let raw = self.api_base_url.trim();
        let trimmed = if raw.is_empty() { DEFAULT_GH_BASE } else { raw }.trim_end_matches('/');
        let u = validate_outbound_url(trimmed)?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(Guard("GitHub URL embeds creds.".into()));
        }
        Ok(trimmed.into())
    }
    fn encoded_repo(&self) -> Res<(String, String)> {
        if !self.has_credentials() {
            return Err(NotConfigured("GitHub creds missing.".into()));
        }
        let o = validate_and_encode_path_segment(&self.owner)?;
        let r = validate_and_encode_path_segment(&self.repo)?;
        Ok((o, r))
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitHubSecurityConnector {
    pub config: GitHubSecurityConfig,
}

impl GitHubSecurityConnector {
    pub fn new(config: GitHubSecurityConfig) -> Self {
        Self { config }
    }
    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }
    fn scrub(&self, err: ConnectorError) -> ConnectorError {
        let t = self.config.token.trim();
        let c = |mut s: String| {
            if t.len() >= 4 {
                s = s.replace(t, "[REDACTED]");
            }
            redact_secrets(&s)
        };
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(c(m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: c(detail),
            },
            e => e,
        }
    }
    async fn exec(
        &self,
        m: M,
        p: &str,
        q: Vec<(String, String)>,
        b: Option<Value>,
        tx: Tx<'_>,
    ) -> Res<TransportResponse> {
        let base = self.config.resolved_base_url()?;
        let auth = format!("Bearer {}", self.config.token.trim());
        let mut r = TransportRequest::new(m, format!("{base}{p}"))
            .header("Authorization", auth)
            .header("Accept", GH_ACCEPT)
            .header("X-GitHub-Api-Version", GH_API_VER);
        r.query = q;
        if let Some(val) = b {
            r = r.header("Content-Type", "application/json");
            r.body = Some(TransportBody::Json(val));
        }
        tx.execute(r)
            .await
            .and_then(TransportResponse::ensure_success)
            .map_err(|e| self.scrub(e))
    }
    async fn fetch_kinds(
        &self,
        kinds: &[Kind],
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<(Kind, Value)>> {
        let (owner, repo) = self.config.encoded_repo()?;
        let single = kinds.len() == 1;
        let q = vec![
            ("state".into(), "open".into()),
            ("per_page".into(), limit.clamp(1, 100).to_string()),
        ];
        let mut out = Vec::new();
        for &kind in kinds {
            let p = format!("/repos/{owner}/{repo}/{}/alerts", kind.url_segment());
            match self.exec(M::Get, &p, q.clone(), None, tx).await {
                Ok(resp) => {
                    let val = resp.json().map_err(|e| self.scrub(e))?;
                    for v in val.as_array().into_iter().flatten() {
                        out.push((kind, scrub_github_secret_fields(&redact_json_value(v))));
                    }
                }
                Err(ConnectorError::Upstream { status: 404, .. }) if !single => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let (owner, repo) = self.config.encoded_repo()?;
        let p = format!("/repos/{owner}/{repo}");
        let resp = self.exec(M::Get, &p, vec![], None, tx).await?;
        let body = resp.json().map_err(|e| self.scrub(e))?;
        let full = redact_secrets(&json_str_at(&body, &["/full_name"]));
        let fb = format!("{}/{}", self.config.owner.trim(), self.config.repo.trim());
        let lbl = if full.is_empty() { fb.as_str() } else { &full };
        Ok(format!("GitHub Security connected ({lbl})"))
    }
    pub async fn list_security_alerts(&self, kind: Option<&str>, limit: usize) -> Res<Value> {
        self.list_security_alerts_with_transport(kind, limit, &self.transport())
            .await
    }
    pub async fn list_security_alerts_with_transport(
        &self,
        kind: Option<&str>,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Value> {
        let kinds = match kind.map(str::trim).filter(|s| !s.is_empty()) {
            Some(k) => vec![GitHubAlertKind::parse(k)?],
            None => ALL_KINDS.to_vec(),
        };
        let alerts: Vec<Value> = self
            .fetch_kinds(&kinds, limit, tx)
            .await?
            .into_iter()
            .map(|(k, mut row)| {
                if let Some(o) = row.as_object_mut() {
                    o.insert("alert_kind".into(), Value::String(k.slug().into()));
                }
                row
            })
            .collect();
        let repo = format!("{}/{}", self.config.owner.trim(), self.config.repo.trim());
        Ok(json!({ "repository": repo, "alerts": alerts, "count": alerts.len() }))
    }
    pub async fn fetch_all_security_alerts(&self, ws: &str, lim: usize) -> Res<Vec<Aqi>> {
        self.fetch_all_security_alerts_with_transport(ws, lim, &self.transport())
            .await
    }
    pub async fn fetch_all_security_alerts_with_transport(
        &self,
        ws: &str,
        lim: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<Aqi>> {
        let rows = self.fetch_kinds(&ALL_KINDS, lim, tx).await?;
        let (o, r) = (&self.config.owner, &self.config.repo);
        Ok(rows
            .iter()
            .map(|(k, row)| parse_github_alert_to_queue_item(*k, row, ws, o, r))
            .collect())
    }
    pub async fn dismiss_alert(&self, kind: &str, num: u64, rsn: &str, note: &str) -> Res<Cwr> {
        self.dismiss_alert_with_transport(kind, num, rsn, note, &self.transport())
            .await
    }
    pub async fn dismiss_alert_with_transport(
        &self,
        kind_s: &str,
        num: u64,
        rsn: &str,
        note: &str,
        tx: Tx<'_>,
    ) -> Res<Cwr> {
        if num == 0 {
            return Err(Guard("GitHub alert_number must be > 0.".into()));
        }
        let kind = GitHubAlertKind::parse(kind_s)?;
        let (owner, repo) = self.config.encoded_repo()?;
        let (st, body) = build_dismiss_patch_payload(kind, rsn, note)?;
        let path = format!("/repos/{owner}/{repo}/{}/alerts/{num}", kind.url_segment());
        self.exec(M::Patch, &path, vec![], Some(body), tx).await?;
        let (slug, rsn) = (kind.slug(), rsn.trim());
        Ok(Cwr {
            synced: true,
            message: format!("GitHub {slug} alert #{num} set to '{st}' ({rsn})."),
            upstream_action: format!("{slug}:{st}:{rsn}"),
        })
    }
}

/// Build the verified kind-specific PATCH body, failing closed on invalid GitHub enums.
pub fn build_dismiss_patch_payload(k: Kind, rsn: &str, note: &str) -> Res<(&'static str, Value)> {
    use GitHubAlertKind::*;
    let (r, clean) = (rsn.trim(), redact_secrets(note.trim()));
    let (ok, st, rk, ck) = match k {
        Dependabot => (DEP_R, "dismissed", "dismissed_reason", "dismissed_comment"),
        CodeScanning => (CS_R, "dismissed", "dismissed_reason", "dismissed_comment"),
        SecretScanning => (SS_R, "resolved", "resolution", "resolution_comment"),
    };
    if !ok.split(',').any(|x| x == r) {
        return Err(Guard(format!(
            "Invalid {} {rk} '{r}'; allowed: {ok}.",
            k.slug()
        )));
    }
    let mut body = json!({ "state": st, rk: r });
    if !clean.is_empty() {
        let cap = if k == SecretScanning {
            clean.len()
        } else {
            280
        };
        body[ck] = Value::String(clean.chars().take(cap).collect());
    }
    Ok((st, body))
}
/// Scrub raw leaked credential fields (`secret`) returned by GitHub Secret Scanning payloads.
pub fn scrub_github_secret_fields(val: &Value) -> Value {
    match val {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let nv = match (k.as_str(), v.as_str()) {
                        ("secret", Some(s)) if !s.trim().is_empty() => json!("[REDACTED_SECRET]"),
                        _ => scrub_github_secret_fields(v),
                    };
                    (k.clone(), nv)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(scrub_github_secret_fields).collect()),
        other => other.clone(),
    }
}
pub fn parse_github_alert_to_queue_item(
    kind: GitHubAlertKind,
    row: &Value,
    ws: &str,
    owner: &str,
    repo: &str,
) -> AlertQueueItem {
    use GitHubAlertKind::*;
    let scrubbed = scrub_github_secret_fields(&redact_json_value(row));
    let num = scrubbed["number"].as_u64().unwrap_or(0);
    let (slug, ks) = (format!("{}/{}", owner.trim(), repo.trim()), kind.slug());
    let ext_id = format!("{ks}:{num}");
    let s = |p: &str| json_str_at(&scrubbed, &[p]);
    let (title, raw_sev, summary, raw_ents) = match kind {
        Dependabot => {
            let (pkg, cve, ghsa) = (
                s("/dependency/package/name"),
                s("/security_advisory/cve_id"),
                s("/security_advisory/ghsa_id"),
            );
            let id_ref = if cve.is_empty() { &ghsa } else { &cve };
            (
                format!("Dependabot #{num}: {pkg} ({id_ref})"),
                s("/security_advisory/severity"),
                s("/security_advisory/summary"),
                vec![cve, ghsa, pkg],
            )
        }
        CodeScanning => {
            let (rid, desc, path) = (
                s("/rule/id"),
                s("/rule/description"),
                s("/most_recent_instance/location/path"),
            );
            let rs = json_str_at(
                &scrubbed,
                &["/rule/security_severity_level", "/rule/severity"],
            );
            (
                format!("Code Scanning #{num}: {rid}"),
                rs,
                format!("{desc} ({path})"),
                vec![rid, path],
            )
        }
        SecretScanning => {
            let st = json_str_at(&scrubbed, &["/secret_type_display_name", "/secret_type"]);
            let val = s("/validity");
            let rs = if val.eq_ignore_ascii_case("active") {
                "critical"
            } else {
                "high"
            };
            let sum = format!("Detected {st} in {slug} (validity={val}; value redacted)");
            (
                format!("Secret Scanning #{num}: {st}"),
                rs.into(),
                sum,
                vec![st],
            )
        }
    };
    let sev = match raw_sev.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" | "error" => "high",
        "low" | "note" => "low",
        _ => "medium",
    };
    let mut entities: Vec<String> = raw_ents.into_iter().filter(|x| !x.is_empty()).collect();
    if !slug.is_empty() && !entities.contains(&slug) {
        entities.push(slug.clone());
    }
    let fact = |l: &str, v: &str, g: &str| EvidenceFact {
        label: l.into(),
        value: v.into(),
        group: g.into(),
    };
    let facts = vec![
        fact("Repository", &slug, "overview"),
        fact("Alert Kind", ks, "appsec"),
        fact("Alert Number", &num.to_string(), "appsec"),
    ];
    let fp = compute_alert_fingerprint(&AlertSource::GitHubSecurity, "global", &[&slug, &ext_id]);
    let ev = NormalizedAlertEvidence {
        ui_card_type: "generic_kv".into(),
        facts,
        ..Default::default()
    };
    let state = {
        let s = json_str_at(&scrubbed, &["/state"]).to_ascii_lowercase();
        if s.is_empty() {
            "open".into()
        } else {
            s
        }
    };
    let mut item = AlertQueueItem {
        id: format!("ghsec_{ks}_{num}"),
        workspace_id: ws.into(),
        source: AlertSource::GitHubSecurity,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity: sev.into(),
        status: state,
        entities,
        summary: redact_secrets(&summary),
        occurred_at: json_rfc3339_at(&scrubbed, &["/created_at", "/updated_at"]),
        raw_json: scrubbed,
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    };
    item.ensure_defaults();
    item
}

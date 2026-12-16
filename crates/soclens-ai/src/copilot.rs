use crate::AiError;
use serde::{Deserialize, Serialize};
use soclens_connectors::http_client::{
    build_http_client_with_options, read_bounded_json, read_bounded_text,
    validate_and_encode_path_segment, HttpClientOptions, MAX_ERROR_BODY_BYTES,
};
use soclens_core::redaction::redact_secrets;

const MAX_DEVICE_CODE_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCodePrompt {
    pub user_code: String,
    pub verification_uri: String,
    pub device_code: String,
    pub message: String,
}

pub fn build_device_code_url(tenant_id: &str) -> Result<String, AiError> {
    let encoded_tenant = validate_and_encode_path_segment(tenant_id)
        .map_err(|e| AiError::Provider(format!("Invalid Microsoft Tenant ID: {e}")))?;
    Ok(format!(
        "https://login.microsoftonline.com/{encoded_tenant}/oauth2/v2.0/devicecode"
    ))
}

/// Start Microsoft Entra ID OAuth2 Device-Code authentication for
/// M365 Graph Copilot, DirectLine, Copilot Studio D2E, or Security Copilot.
pub async fn start_device_code_flow(
    tenant_id: &str,
    client_id: &str,
    scope: &str,
) -> Result<DeviceCodePrompt, AiError> {
    start_device_code_flow_with_http_options(tenant_id, client_id, scope, None, None).await
}

pub async fn start_device_code_flow_with_http_options(
    tenant_id: &str,
    client_id: &str,
    scope: &str,
    ca_bundle: Option<&str>,
    https_proxy: Option<&str>,
) -> Result<DeviceCodePrompt, AiError> {
    start_device_code_flow_with_tls_options(
        tenant_id,
        client_id,
        scope,
        true,
        ca_bundle,
        https_proxy,
    )
    .await
}

pub async fn start_device_code_flow_with_tls_options(
    tenant_id: &str,
    client_id: &str,
    scope: &str,
    verify_ssl: bool,
    ca_bundle: Option<&str>,
    https_proxy: Option<&str>,
) -> Result<DeviceCodePrompt, AiError> {
    if tenant_id.trim().is_empty() || client_id.trim().is_empty() {
        return Err(AiError::Provider(
            "Microsoft Tenant ID and Client ID are required for Copilot OAuth.".into(),
        ));
    }
    let url = build_device_code_url(tenant_id)?;
    let client = build_http_client_with_options(&HttpClientOptions {
        verify_ssl,
        ca_bundle_path: ca_bundle,
        https_proxy,
        timeout_secs: 15,
        connect_timeout_secs: 10,
    })
    .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let res = client
        .post(url)
        .form(&[("client_id", client_id.trim()), ("scope", scope.trim())])
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let status = res.status();
    if !status.is_success() {
        let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
            .await
            .unwrap_or_default();
        return Err(AiError::Provider(redact_secrets(&format!(
            "HTTP {status}: {detail}"
        ))));
    }
    let json = read_bounded_json(res, MAX_DEVICE_CODE_RESPONSE_BYTES)
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    Ok(DeviceCodePrompt {
        user_code: json["user_code"].as_str().unwrap_or("").to_string(),
        verification_uri: json["verification_uri"].as_str().unwrap_or("").to_string(),
        device_code: json["device_code"].as_str().unwrap_or("").to_string(),
        message: redact_secrets(json["message"].as_str().unwrap_or("")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_encodes_entra_tenant_id() {
        assert_eq!(
            build_device_code_url("common").unwrap(),
            "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode"
        );
        assert!(build_device_code_url("../admin").is_err());
        assert!(build_device_code_url("tenant/../../evil").is_err());
        assert!(build_device_code_url("tenant?x=1").is_err());
        assert!(build_device_code_url("tenant#frag").is_err());
    }
}

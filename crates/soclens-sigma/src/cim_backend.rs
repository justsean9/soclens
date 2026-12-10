use crate::ast::SigmaRule;
use crate::pipelines::SigmaConversionProfile;
use crate::splunk_backend::render_condition_expr;
use crate::{validate_field_identifier, SigmaError};

pub fn render_cim_tstats(
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let mut cim_profile = profile.clone();
    cim_profile.pipeline = "splunk_cim".into();

    let (datamodel, by_fields) = match rule
        .logsource
        .category
        .as_deref()
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "network_connection" | "firewall" => (
            "Network_Traffic.All_Traffic",
            vec![
                "All_Traffic.src_ip",
                "All_Traffic.dest_ip",
                "All_Traffic.dest_port",
            ],
        ),
        "dns_query" | "dns" => (
            "Network_Resolution.DNS",
            vec!["DNS.src", "DNS.query", "DNS.answer"],
        ),
        "file_event" | "file_change" | "file_delete" => (
            "Endpoint.Filesystem",
            vec!["Filesystem.dest", "Filesystem.user", "Filesystem.file_path"],
        ),
        "registry_event" | "registry_add" | "registry_delete" | "registry_set"
        | "registry_rename" => (
            "Endpoint.Registry",
            vec![
                "Registry.dest",
                "Registry.user",
                "Registry.registry_path",
                "Registry.registry_value_data",
            ],
        ),
        _ => (
            "Endpoint.Processes",
            vec![
                "Processes.dest",
                "Processes.user",
                "Processes.parent_process",
                "Processes.process",
            ],
        ),
    };

    validate_field_identifier(datamodel)?;
    let where_clause = render_condition_expr(&rule.condition, rule, &cim_profile, warnings)?;
    let mut by_vec: Vec<String> = Vec::with_capacity(by_fields.len() + 1);
    for f in by_fields {
        by_vec.push(validate_field_identifier(f)?.to_string());
    }
    if let Some(tf) = profile
        .tenant_field
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        by_vec.push(validate_field_identifier(tf)?.to_string());
    }

    Ok(format!(
        "| tstats `summariesonly` count min(_time) as firstTime max(_time) as lastTime from datamodel={datamodel} where {where_clause} by {}",
        by_vec.join(", ")
    ))
}

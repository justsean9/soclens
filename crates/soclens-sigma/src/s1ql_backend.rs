use crate::ast::SigmaRule;
use crate::pipelines::SigmaConversionProfile;
use crate::SigmaError;
use sigma_studio::Dialect;

pub use sigma_studio::backends::s1ql::escape_s1ql_str;

pub fn render_s1ql(
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let options = profile.to_transpile_options(Dialect::S1ql, Some("sentinelone_dv"));
    let mut studio_warnings = Vec::new();
    let query = sigma_studio::backends::s1ql::render_s1ql(rule, &options, &mut studio_warnings)?;
    for w in studio_warnings {
        warnings.push(w.message);
    }
    Ok(query)
}

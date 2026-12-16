use crate::ast::{FieldMatch, SelectionDef, SigmaLogsource, SigmaRule, SigmaScalar};
pub use crate::condition::{parse_condition, MAX_CONDITION_DEPTH};
use crate::error::SigmaError;
use crate::modifiers::{parse_field_and_modifiers, validate_field_identifier};
use std::collections::BTreeMap;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

/// Maximum permitted raw Sigma YAML input size (512 KiB).
pub const MAX_SIGMA_YAML_BYTES: usize = 512 * 1024;
/// Maximum permitted YAML container nesting depth.
pub const MAX_YAML_NESTING_DEPTH: usize = 64;
/// Maximum permitted total YAML nodes parsed per input.
pub const MAX_YAML_NODES: usize = 10_000;

#[derive(Debug, Clone)]
enum SpannedNode {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<SpannedYaml>),
    Map(Vec<(SpannedYaml, SpannedYaml)>),
}

#[derive(Debug, Clone)]
struct SpannedYaml {
    node: SpannedNode,
    line: usize,
}

impl SpannedYaml {
    fn as_str(&self) -> Option<&str> {
        match &self.node {
            SpannedNode::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&[(SpannedYaml, SpannedYaml)]> {
        match &self.node {
            SpannedNode::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    fn to_lossy_string(&self) -> Option<String> {
        match &self.node {
            SpannedNode::Str(s) => Some(s.clone()),
            SpannedNode::Int(i) => Some(i.to_string()),
            SpannedNode::Float(f) => Some(f.to_string()),
            SpannedNode::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }
}

fn insert_spanned_node(
    doc_stack: &mut Vec<SpannedYaml>,
    key_stack: &mut [Option<SpannedYaml>],
    item: SpannedYaml,
) -> Result<(), SigmaError> {
    if doc_stack.is_empty() {
        doc_stack.push(item);
        return Ok(());
    }
    let line = item.line;
    let parent = doc_stack
        .last_mut()
        .ok_or_else(|| SigmaError::InvalidRule {
            field: None,
            message: "Malformed YAML container stack".into(),
            line: Some(line),
        })?;
    match &mut parent.node {
        SpannedNode::Seq(arr) => arr.push(item),
        SpannedNode::Map(entries) => {
            let cur_key = key_stack
                .last_mut()
                .ok_or_else(|| SigmaError::InvalidRule {
                    field: None,
                    message: "Malformed YAML mapping key stack".into(),
                    line: Some(line),
                })?;
            if cur_key.is_none() {
                *cur_key = Some(item);
            } else if let Some(key) = cur_key.take() {
                entries.push((key, item));
            }
        }
        _ => {
            return Err(SigmaError::InvalidRule {
                field: None,
                message: "Unexpected YAML node outside container".into(),
                line: Some(line),
            });
        }
    }
    Ok(())
}

fn parse_plain_scalar(v: &str) -> SpannedNode {
    match v {
        "" | "~" | "null" | "Null" | "NULL" => SpannedNode::Null,
        "true" | "True" | "TRUE" => SpannedNode::Bool(true),
        "false" | "False" | "FALSE" => SpannedNode::Bool(false),
        _ => {
            if let Ok(i) = v.parse::<i64>() {
                SpannedNode::Int(i)
            } else if let Ok(f) = v.parse::<f64>() {
                if f.is_finite() {
                    SpannedNode::Float(f)
                } else {
                    SpannedNode::Str(v.to_string())
                }
            } else {
                SpannedNode::Str(v.to_string())
            }
        }
    }
}

/// Stream-parse YAML documents with strict guards against YAML bombs:
/// rejects aliases/anchors, caps nesting depth, and caps total node count.
fn load_bounded_yaml_docs(yaml_text: &str) -> Result<Vec<SpannedYaml>, SigmaError> {
    let mut parser = Parser::new_from_str(yaml_text);
    let mut docs: Vec<SpannedYaml> = Vec::new();
    let mut doc_stack: Vec<SpannedYaml> = Vec::new();
    let mut key_stack: Vec<Option<SpannedYaml>> = Vec::new();
    let mut node_count: usize = 0;

    loop {
        let (ev, mark) = parser.next_token().map_err(|err| SigmaError::YamlParse {
            message: err.info().to_string(),
            line: Some(err.marker().line()),
            column: Some(err.marker().col() + 1),
        })?;
        let line = mark.line();
        match ev {
            Event::StreamStart | Event::DocumentStart | Event::Nothing => {}
            Event::StreamEnd => break,
            Event::DocumentEnd => {
                if doc_stack.len() == 1 {
                    if let Some(root) = doc_stack.pop() {
                        docs.push(root);
                    }
                } else if doc_stack.is_empty() {
                    docs.push(SpannedYaml {
                        node: SpannedNode::Null,
                        line,
                    });
                } else {
                    return Err(SigmaError::InvalidRule {
                        field: None,
                        message: "Unbalanced YAML document structure".into(),
                        line: Some(line),
                    });
                }
            }
            Event::Alias(_) => {
                return Err(SigmaError::LimitExceeded {
                    limit: "yaml_aliases".into(),
                    detail: format!(
                        "YAML aliases/anchors are forbidden in Sigma rules (line {line})"
                    ),
                });
            }
            Event::SequenceStart(_, _) => {
                node_count += 1;
                if node_count > MAX_YAML_NODES {
                    return Err(SigmaError::LimitExceeded {
                        limit: "max_yaml_nodes".into(),
                        detail: format!("YAML exceeds maximum node limit ({MAX_YAML_NODES})"),
                    });
                }
                if doc_stack.len() >= MAX_YAML_NESTING_DEPTH {
                    return Err(SigmaError::LimitExceeded {
                        limit: "max_yaml_depth".into(),
                        detail: format!(
                            "YAML nesting depth exceeds limit ({MAX_YAML_NESTING_DEPTH}) at line {line}"
                        ),
                    });
                }
                doc_stack.push(SpannedYaml {
                    node: SpannedNode::Seq(Vec::new()),
                    line,
                });
            }
            Event::SequenceEnd => {
                let node = doc_stack.pop().ok_or_else(|| SigmaError::InvalidRule {
                    field: None,
                    message: "Unexpected YAML sequence end".into(),
                    line: Some(line),
                })?;
                insert_spanned_node(&mut doc_stack, &mut key_stack, node)?;
            }
            Event::MappingStart(_, _) => {
                node_count += 1;
                if node_count > MAX_YAML_NODES {
                    return Err(SigmaError::LimitExceeded {
                        limit: "max_yaml_nodes".into(),
                        detail: format!("YAML exceeds maximum node limit ({MAX_YAML_NODES})"),
                    });
                }
                if doc_stack.len() >= MAX_YAML_NESTING_DEPTH {
                    return Err(SigmaError::LimitExceeded {
                        limit: "max_yaml_depth".into(),
                        detail: format!(
                            "YAML nesting depth exceeds limit ({MAX_YAML_NESTING_DEPTH}) at line {line}"
                        ),
                    });
                }
                doc_stack.push(SpannedYaml {
                    node: SpannedNode::Map(Vec::new()),
                    line,
                });
                key_stack.push(None);
            }
            Event::MappingEnd => {
                key_stack.pop();
                let node = doc_stack.pop().ok_or_else(|| SigmaError::InvalidRule {
                    field: None,
                    message: "Unexpected YAML mapping end".into(),
                    line: Some(line),
                })?;
                insert_spanned_node(&mut doc_stack, &mut key_stack, node)?;
            }
            Event::Scalar(v, style, _, tag) => {
                node_count += 1;
                if node_count > MAX_YAML_NODES {
                    return Err(SigmaError::LimitExceeded {
                        limit: "max_yaml_nodes".into(),
                        detail: format!("YAML exceeds maximum node limit ({MAX_YAML_NODES})"),
                    });
                }
                let node = if style != TScalarStyle::Plain {
                    SpannedNode::Str(v)
                } else if let Some(t) = tag {
                    if t.handle == "tag:yaml.org,2002:" {
                        match t.suffix.as_str() {
                            "bool" => match v.as_str() {
                                "true" | "True" | "TRUE" => SpannedNode::Bool(true),
                                "false" | "False" | "FALSE" => SpannedNode::Bool(false),
                                _ => SpannedNode::Str(v),
                            },
                            "int" => v
                                .parse::<i64>()
                                .map(SpannedNode::Int)
                                .unwrap_or(SpannedNode::Str(v)),
                            "float" => v
                                .parse::<f64>()
                                .ok()
                                .filter(|f| f.is_finite())
                                .map(SpannedNode::Float)
                                .unwrap_or(SpannedNode::Str(v)),
                            "null" => SpannedNode::Null,
                            _ => SpannedNode::Str(v),
                        }
                    } else {
                        SpannedNode::Str(v)
                    }
                } else {
                    parse_plain_scalar(&v)
                };
                insert_spanned_node(&mut doc_stack, &mut key_stack, SpannedYaml { node, line })?;
            }
        }
    }
    Ok(docs)
}

/// Parse one or more Sigma rules from a YAML string (supports multi-document `---`).
pub fn parse_sigma_collection(yaml_text: &str) -> Result<Vec<SigmaRule>, SigmaError> {
    if yaml_text.len() > MAX_SIGMA_YAML_BYTES {
        return Err(SigmaError::LimitExceeded {
            limit: "max_yaml_bytes".into(),
            detail: format!(
                "Sigma YAML size {} exceeds limit ({MAX_SIGMA_YAML_BYTES} bytes)",
                yaml_text.len()
            ),
        });
    }
    let docs = load_bounded_yaml_docs(yaml_text)?;
    let mut rules = Vec::new();
    for doc in &docs {
        if matches!(doc.node, SpannedNode::Null) {
            continue;
        }
        rules.push(parse_rule_doc(doc)?);
    }
    if rules.is_empty() {
        return Err(SigmaError::InvalidRule {
            field: None,
            message: "No Sigma YAML documents found".into(),
            line: Some(1),
        });
    }
    Ok(rules)
}

/// Parse a single Sigma rule from a YAML string.
pub fn parse_sigma_rule(yaml_text: &str) -> Result<SigmaRule, SigmaError> {
    let mut rules = parse_sigma_collection(yaml_text)?;
    Ok(rules.remove(0))
}

fn map_get<'a>(entries: &'a [(SpannedYaml, SpannedYaml)], key: &str) -> Option<&'a SpannedYaml> {
    entries
        .iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

fn get_opt_str(entries: &[(SpannedYaml, SpannedYaml)], key: &str) -> Option<String> {
    map_get(entries, key)
        .and_then(SpannedYaml::to_lossy_string)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn get_str_list(entries: &[(SpannedYaml, SpannedYaml)], key: &str) -> Vec<String> {
    let Some(val) = map_get(entries, key) else {
        return Vec::new();
    };
    match &val.node {
        SpannedNode::Seq(items) => items
            .iter()
            .filter_map(SpannedYaml::to_lossy_string)
            .collect(),
        _ => val.to_lossy_string().into_iter().collect(),
    }
}

fn parse_rule_doc(doc: &SpannedYaml) -> Result<SigmaRule, SigmaError> {
    let entries = doc.as_map().ok_or_else(|| SigmaError::InvalidRule {
        field: None,
        message: "Top-level Sigma document must be a YAML mapping".into(),
        line: Some(doc.line),
    })?;

    let title = get_opt_str(entries, "title").ok_or_else(|| SigmaError::InvalidRule {
        field: Some("title".into()),
        message: "Missing required 'title' field".into(),
        line: Some(doc.line),
    })?;
    let id = get_opt_str(entries, "id");
    let status = get_opt_str(entries, "status");
    let description = get_opt_str(entries, "description");
    let author = get_opt_str(entries, "author");
    let date = get_opt_str(entries, "date");
    let modified = get_opt_str(entries, "modified");
    let references = get_str_list(entries, "references");
    let level = get_opt_str(entries, "level");
    let tags = get_str_list(entries, "tags");
    let fields = get_str_list(entries, "fields");
    let falsepositives = get_str_list(entries, "falsepositives");

    let logsource = parse_logsource(map_get(entries, "logsource"));

    let det_node = map_get(entries, "detection").ok_or_else(|| SigmaError::InvalidRule {
        field: Some("detection".into()),
        message: "Missing required 'detection' mapping".into(),
        line: Some(doc.line),
    })?;
    let det_entries = det_node.as_map().ok_or_else(|| SigmaError::InvalidRule {
        field: Some("detection".into()),
        message: "'detection' must be a YAML mapping".into(),
        line: Some(det_node.line),
    })?;

    let cond_node = map_get(det_entries, "condition").ok_or_else(|| SigmaError::InvalidRule {
        field: Some("detection.condition".into()),
        message: "Missing required 'detection.condition' string".into(),
        line: Some(det_node.line),
    })?;
    let condition_raw = cond_node
        .as_str()
        .ok_or_else(|| SigmaError::InvalidRule {
            field: Some("detection.condition".into()),
            message: "'detection.condition' must be a string".into(),
            line: Some(cond_node.line),
        })?
        .to_string();
    let timeframe = get_opt_str(det_entries, "timeframe");

    let mut selections = BTreeMap::new();
    for (k, v) in det_entries {
        let Some(key) = k.as_str() else {
            return Err(SigmaError::InvalidRule {
                field: Some("detection".into()),
                message: "Detection selection keys must be strings".into(),
                line: Some(k.line),
            });
        };
        if key == "condition" || key == "timeframe" {
            continue;
        }
        selections.insert(key.to_string(), parse_selection(key, v)?);
    }

    if selections.is_empty() {
        return Err(SigmaError::InvalidRule {
            field: Some("detection".into()),
            message: "'detection' must define at least one selection or filter".into(),
            line: Some(det_node.line),
        });
    }

    let condition = parse_condition(&condition_raw)?;
    Ok(SigmaRule {
        title,
        id,
        status,
        description,
        author,
        date,
        modified,
        references,
        logsource,
        selections,
        condition,
        condition_raw,
        timeframe,
        fields,
        falsepositives,
        level,
        tags,
    })
}

fn parse_logsource(val: Option<&SpannedYaml>) -> SigmaLogsource {
    let Some(entries) = val.and_then(SpannedYaml::as_map) else {
        return SigmaLogsource::default();
    };
    SigmaLogsource {
        category: get_opt_str(entries, "category"),
        product: get_opt_str(entries, "product"),
        service: get_opt_str(entries, "service"),
        definition: get_opt_str(entries, "definition"),
    }
}

fn parse_selection(sel_name: &str, val: &SpannedYaml) -> Result<SelectionDef, SigmaError> {
    match &val.node {
        SpannedNode::Map(entries) => Ok(SelectionDef::Map(parse_field_map(entries)?)),
        SpannedNode::Seq(items) => {
            if !items.is_empty()
                && items
                    .iter()
                    .all(|item| matches!(item.node, SpannedNode::Map(_)))
            {
                let mut maps = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(entries) = item.as_map() {
                        maps.push(parse_field_map(entries)?);
                    }
                }
                Ok(SelectionDef::MapList(maps))
            } else {
                let mut kws = Vec::with_capacity(items.len());
                for item in items {
                    kws.push(parse_scalar(sel_name, item)?);
                }
                Ok(SelectionDef::Keywords(kws))
            }
        }
        _ => Ok(SelectionDef::Keywords(vec![parse_scalar(sel_name, val)?])),
    }
}

fn parse_field_map(entries: &[(SpannedYaml, SpannedYaml)]) -> Result<Vec<FieldMatch>, SigmaError> {
    let mut matches = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let Some(raw_key) = k.as_str() else {
            return Err(SigmaError::InvalidRule {
                field: Some("detection".into()),
                message: "Selection field key must be a string".into(),
                line: Some(k.line),
            });
        };
        let (field, modifiers) = parse_field_and_modifiers(raw_key);
        if let Some(ref f) = field {
            validate_field_identifier(f)?;
        }
        let values = match &v.node {
            SpannedNode::Seq(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(parse_scalar(raw_key, item)?);
                }
                out
            }
            _ => vec![parse_scalar(raw_key, v)?],
        };
        matches.push(FieldMatch {
            field,
            modifiers,
            values,
            line: Some(k.line),
        });
    }
    Ok(matches)
}

fn parse_scalar(field: &str, val: &SpannedYaml) -> Result<SigmaScalar, SigmaError> {
    match &val.node {
        SpannedNode::Str(s) => Ok(SigmaScalar::Str(s.clone())),
        SpannedNode::Int(i) => Ok(SigmaScalar::Int(*i)),
        SpannedNode::Float(f) => Ok(SigmaScalar::Float(*f)),
        SpannedNode::Bool(b) => Ok(SigmaScalar::Bool(*b)),
        SpannedNode::Null => Ok(SigmaScalar::Null),
        SpannedNode::Seq(_) | SpannedNode::Map(_) => Err(SigmaError::InvalidRule {
            field: Some(field.to_string()),
            message: "Expected scalar value in selection, found nested container".into(),
            line: Some(val.line),
        }),
    }
}

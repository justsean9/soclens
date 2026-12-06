use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaLogsource, SigmaRule, SigmaScalar};
use crate::modifiers::parse_field_and_modifiers;
use crate::{validate_field_identifier, SigmaError};
use std::collections::BTreeMap;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;
use yaml_rust2::yaml::Hash;
use yaml_rust2::Yaml;

/// Maximum permitted raw Sigma YAML input size (512 KiB).
pub const MAX_SIGMA_YAML_BYTES: usize = 512 * 1024;
/// Maximum permitted nesting depth for Sigma condition expressions and YAML trees.
pub const MAX_CONDITION_DEPTH: usize = 64;
/// Maximum permitted total YAML nodes parsed per document collection.
pub const MAX_YAML_NODES: usize = 10_000;
const MAX_CONDITION_TOKENS: usize = 2048;
const MAX_YAML_NESTING_DEPTH: usize = 64;

fn insert_yaml_node(
    doc_stack: &mut Vec<Yaml>,
    key_stack: &mut [Yaml],
    node: Yaml,
) -> Result<(), SigmaError> {
    if doc_stack.is_empty() {
        doc_stack.push(node);
        return Ok(());
    }
    let parent = doc_stack
        .last_mut()
        .ok_or_else(|| SigmaError::InvalidRule("Malformed YAML container stack.".into()))?;
    match parent {
        Yaml::Array(arr) => arr.push(node),
        Yaml::Hash(map) => {
            let cur_key = key_stack.last_mut().ok_or_else(|| {
                SigmaError::InvalidRule("Malformed YAML mapping key stack.".into())
            })?;
            if matches!(cur_key, Yaml::BadValue) {
                *cur_key = node;
            } else {
                let k = std::mem::replace(cur_key, Yaml::BadValue);
                map.insert(k, node);
            }
        }
        _ => {
            return Err(SigmaError::InvalidRule(
                "Unexpected YAML node outside container.".into(),
            ));
        }
    }
    Ok(())
}

/// Stream-parse YAML documents while rejecting all YAML aliases (preventing billion-laughs OOM),
/// capping nesting depth (`<= 64`), and capping total node count (`<= 10_000`) *during* parsing.
fn load_bounded_yaml_docs(yaml_text: &str) -> Result<Vec<Yaml>, SigmaError> {
    let mut parser = Parser::new_from_str(yaml_text);
    let mut docs: Vec<Yaml> = Vec::new();
    let mut doc_stack: Vec<Yaml> = Vec::new();
    let mut key_stack: Vec<Yaml> = Vec::new();
    let mut node_count: usize = 0;

    loop {
        let (ev, _mark) = parser.next_token()?;
        match ev {
            Event::StreamStart | Event::DocumentStart | Event::Nothing => {}
            Event::StreamEnd => break,
            Event::DocumentEnd => {
                if doc_stack.len() == 1 {
                    if let Some(root) = doc_stack.pop() {
                        docs.push(root);
                    }
                } else if doc_stack.is_empty() {
                    docs.push(Yaml::Null);
                } else {
                    return Err(SigmaError::InvalidRule(
                        "Unbalanced YAML document structure.".into(),
                    ));
                }
            }
            Event::Alias(_) => {
                return Err(SigmaError::InvalidRule(
                    "YAML aliases/anchors are forbidden in Sigma rules.".into(),
                ));
            }
            Event::SequenceStart(_, _) => {
                node_count += 1;
                if node_count > MAX_YAML_NODES {
                    return Err(SigmaError::InvalidRule(format!(
                        "Sigma YAML exceeds maximum node limit ({MAX_YAML_NODES})."
                    )));
                }
                if doc_stack.len() >= MAX_YAML_NESTING_DEPTH {
                    return Err(SigmaError::InvalidRule(format!(
                        "Sigma YAML nesting depth exceeds maximum limit ({MAX_YAML_NESTING_DEPTH})."
                    )));
                }
                doc_stack.push(Yaml::Array(Vec::new()));
            }
            Event::SequenceEnd => {
                let node = doc_stack.pop().ok_or_else(|| {
                    SigmaError::InvalidRule("Unexpected YAML sequence end.".into())
                })?;
                insert_yaml_node(&mut doc_stack, &mut key_stack, node)?;
            }
            Event::MappingStart(_, _) => {
                node_count += 1;
                if node_count > MAX_YAML_NODES {
                    return Err(SigmaError::InvalidRule(format!(
                        "Sigma YAML exceeds maximum node limit ({MAX_YAML_NODES})."
                    )));
                }
                if doc_stack.len() >= MAX_YAML_NESTING_DEPTH {
                    return Err(SigmaError::InvalidRule(format!(
                        "Sigma YAML nesting depth exceeds maximum limit ({MAX_YAML_NESTING_DEPTH})."
                    )));
                }
                doc_stack.push(Yaml::Hash(Hash::new()));
                key_stack.push(Yaml::BadValue);
            }
            Event::MappingEnd => {
                key_stack.pop();
                let node = doc_stack.pop().ok_or_else(|| {
                    SigmaError::InvalidRule("Unexpected YAML mapping end.".into())
                })?;
                insert_yaml_node(&mut doc_stack, &mut key_stack, node)?;
            }
            Event::Scalar(v, style, _, tag) => {
                node_count += 1;
                if node_count > MAX_YAML_NODES {
                    return Err(SigmaError::InvalidRule(format!(
                        "Sigma YAML exceeds maximum node limit ({MAX_YAML_NODES})."
                    )));
                }
                let node = if style != TScalarStyle::Plain {
                    Yaml::String(v)
                } else if let Some(t) = tag {
                    if t.handle == "tag:yaml.org,2002:" {
                        match t.suffix.as_str() {
                            "bool" => match v.as_str() {
                                "true" | "True" | "TRUE" => Yaml::Boolean(true),
                                "false" | "False" | "FALSE" => Yaml::Boolean(false),
                                _ => Yaml::BadValue,
                            },
                            "int" => v
                                .parse::<i64>()
                                .map(Yaml::Integer)
                                .unwrap_or(Yaml::BadValue),
                            "float" => v
                                .parse::<f64>()
                                .map(|_| Yaml::Real(v))
                                .unwrap_or(Yaml::BadValue),
                            "null" => match v.as_str() {
                                "~" | "null" | "" => Yaml::Null,
                                _ => Yaml::BadValue,
                            },
                            _ => Yaml::String(v),
                        }
                    } else {
                        Yaml::String(v)
                    }
                } else {
                    Yaml::from_str(&v)
                };
                insert_yaml_node(&mut doc_stack, &mut key_stack, node)?;
            }
        }
    }
    Ok(docs)
}

pub fn parse_sigma_collection(yaml_text: &str) -> Result<Vec<SigmaRule>, SigmaError> {
    if yaml_text.len() > MAX_SIGMA_YAML_BYTES {
        return Err(SigmaError::InvalidRule(format!(
            "Sigma YAML exceeds maximum permitted size ({MAX_SIGMA_YAML_BYTES} bytes)."
        )));
    }
    let docs = load_bounded_yaml_docs(yaml_text)?;
    let mut rules = Vec::new();
    for doc in &docs {
        if matches!(doc, Yaml::Null | Yaml::BadValue) {
            continue;
        }
        rules.push(parse_rule_value(doc)?);
    }
    if rules.is_empty() {
        return Err(SigmaError::InvalidRule(
            "No Sigma YAML documents found.".into(),
        ));
    }
    Ok(rules)
}

pub fn parse_sigma_rule(yaml_text: &str) -> Result<SigmaRule, SigmaError> {
    let mut list = parse_sigma_collection(yaml_text)?;
    Ok(list.remove(0))
}

fn hash_get<'a>(map: &'a Hash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_string()))
}

fn parse_rule_value(val: &Yaml) -> Result<SigmaRule, SigmaError> {
    let map = val.as_hash().ok_or_else(|| {
        SigmaError::InvalidRule("Top-level Sigma document must be a mapping.".into())
    })?;

    let title = get_opt_str(map, "title").unwrap_or_else(|| "Untitled Sigma Rule".into());
    let id = get_opt_str(map, "id");
    let status = get_opt_str(map, "status");
    let description = get_opt_str(map, "description");
    let author = get_opt_str(map, "author");
    let level = get_opt_str(map, "level");
    let tags = get_str_list(map, "tags");
    let fields = get_str_list(map, "fields");
    let falsepositives = get_str_list(map, "falsepositives");

    let logsource = parse_logsource(hash_get(map, "logsource"));
    let detection = hash_get(map, "detection")
        .and_then(Yaml::as_hash)
        .ok_or_else(|| SigmaError::InvalidRule("Missing 'detection' mapping.".into()))?;

    let cond_raw = hash_get(detection, "condition")
        .and_then(Yaml::as_str)
        .ok_or_else(|| SigmaError::InvalidRule("Missing 'detection.condition' string.".into()))?;

    let mut selections = BTreeMap::new();
    for (k, v) in detection {
        let Some(key) = k.as_str() else {
            continue;
        };
        if key == "condition" || key == "timeframe" {
            continue;
        }
        selections.insert(key.to_string(), parse_selection(v)?);
    }

    let condition = parse_condition(cond_raw)?;
    Ok(SigmaRule {
        id,
        title,
        status,
        description,
        author,
        level,
        logsource,
        tags,
        fields,
        falsepositives,
        selections,
        condition,
    })
}

fn parse_logsource(val: Option<&Yaml>) -> SigmaLogsource {
    let Some(m) = val.and_then(Yaml::as_hash) else {
        return SigmaLogsource::default();
    };
    SigmaLogsource {
        category: get_opt_str(m, "category"),
        product: get_opt_str(m, "product"),
        service: get_opt_str(m, "service"),
    }
}

fn parse_selection(val: &Yaml) -> Result<SelectionDef, SigmaError> {
    match val {
        Yaml::Hash(m) => Ok(SelectionDef::Map(parse_field_map(m)?)),
        Yaml::Array(seq) => {
            if !seq.is_empty() && seq.iter().all(|item| matches!(item, Yaml::Hash(_))) {
                let mut maps = Vec::with_capacity(seq.len());
                for item in seq {
                    if let Some(m) = item.as_hash() {
                        maps.push(parse_field_map(m)?);
                    }
                }
                Ok(SelectionDef::MapList(maps))
            } else {
                let mut kws = Vec::with_capacity(seq.len());
                for item in seq {
                    kws.push(parse_scalar(item));
                }
                Ok(SelectionDef::Keywords(kws))
            }
        }
        other => Ok(SelectionDef::Keywords(vec![parse_scalar(other)])),
    }
}

fn parse_field_map(m: &Hash) -> Result<Vec<FieldMatch>, SigmaError> {
    let mut out = Vec::new();
    for (k, v) in m {
        let key_str = k.as_str().ok_or_else(|| {
            SigmaError::InvalidRule("Sigma detection field key must be a string.".into())
        })?;
        let (field, modifiers) = parse_field_and_modifiers(key_str);
        if let Some(ref f) = field {
            validate_field_identifier(f)?;
        }
        let values = match v {
            Yaml::Array(seq) => seq.iter().map(parse_scalar).collect(),
            other => vec![parse_scalar(other)],
        };
        out.push(FieldMatch {
            field,
            modifiers,
            values,
        });
    }
    Ok(out)
}

fn parse_scalar(val: &Yaml) -> SigmaScalar {
    match val {
        Yaml::Null | Yaml::BadValue => SigmaScalar::Null,
        Yaml::Boolean(b) => SigmaScalar::Bool(*b),
        Yaml::Integer(i) => SigmaScalar::Int(*i),
        Yaml::Real(raw) => match raw.parse::<f64>() {
            Ok(f) => SigmaScalar::Float(f),
            Err(_) => SigmaScalar::Str(raw.clone()),
        },
        Yaml::String(s) => SigmaScalar::Str(s.clone()),
        other => SigmaScalar::Str(format!("{other:?}")),
    }
}

fn get_opt_str(m: &Hash, key: &str) -> Option<String> {
    hash_get(m, key)
        .and_then(Yaml::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn get_str_list(m: &Hash, key: &str) -> Vec<String> {
    let Some(seq) = hash_get(m, key).and_then(Yaml::as_vec) else {
        return Vec::new();
    };
    seq.iter()
        .filter_map(Yaml::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    One,
    All,
    Of,
    Them,
    Ident(String),
}

fn tokenize_condition(raw: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut buf = String::new();
    let flush = |buf: &mut String, tokens: &mut Vec<Token>| {
        if buf.is_empty() {
            return;
        }
        let word = std::mem::take(buf);
        match word.to_lowercase().as_str() {
            "and" => tokens.push(Token::And),
            "or" => tokens.push(Token::Or),
            "not" => tokens.push(Token::Not),
            "1" => tokens.push(Token::One),
            "all" => tokens.push(Token::All),
            "of" => tokens.push(Token::Of),
            "them" => tokens.push(Token::Them),
            _ => tokens.push(Token::Ident(word)),
        }
    };

    for ch in raw.chars() {
        match ch {
            '(' => {
                flush(&mut buf, &mut tokens);
                tokens.push(Token::LParen);
            }
            ')' => {
                flush(&mut buf, &mut tokens);
                tokens.push(Token::RParen);
            }
            c if c.is_whitespace() => flush(&mut buf, &mut tokens),
            c => buf.push(c),
        }
    }
    flush(&mut buf, &mut tokens);
    tokens
}

pub fn parse_condition(raw: &str) -> Result<ConditionExpr, SigmaError> {
    let tokens = tokenize_condition(raw);
    if tokens.is_empty() {
        return Err(SigmaError::InvalidCondition("Empty condition".into()));
    }
    if tokens.len() > MAX_CONDITION_TOKENS {
        return Err(SigmaError::InvalidCondition(format!(
            "Condition exceeds maximum token limit ({MAX_CONDITION_TOKENS})."
        )));
    }
    let mut pos = 0;
    let expr = parse_or(&tokens, &mut pos, 0)?;
    if pos != tokens.len() {
        return Err(SigmaError::InvalidCondition(format!(
            "Unexpected token in condition: {:?}",
            tokens[pos]
        )));
    }
    Ok(expr)
}

fn check_depth(depth: usize) -> Result<(), SigmaError> {
    if depth >= MAX_CONDITION_DEPTH {
        return Err(SigmaError::InvalidCondition(format!(
            "Condition nesting depth exceeds maximum limit ({MAX_CONDITION_DEPTH})."
        )));
    }
    Ok(())
}

fn parse_or(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<ConditionExpr, SigmaError> {
    let mut left = parse_and(tokens, pos, depth)?;
    while matches!(tokens.get(*pos), Some(Token::Or)) {
        *pos += 1;
        let right = parse_and(tokens, pos, depth)?;
        left = ConditionExpr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<ConditionExpr, SigmaError> {
    let mut left = parse_unary(tokens, pos, depth)?;
    while matches!(tokens.get(*pos), Some(Token::And)) {
        *pos += 1;
        let right = parse_unary(tokens, pos, depth)?;
        left = ConditionExpr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_unary(
    tokens: &[Token],
    pos: &mut usize,
    depth: usize,
) -> Result<ConditionExpr, SigmaError> {
    if matches!(tokens.get(*pos), Some(Token::Not)) {
        check_depth(depth)?;
        *pos += 1;
        let inner = parse_unary(tokens, pos, depth + 1)?;
        return Ok(ConditionExpr::Not(Box::new(inner)));
    }
    parse_primary(tokens, pos, depth)
}

fn parse_primary(
    tokens: &[Token],
    pos: &mut usize,
    depth: usize,
) -> Result<ConditionExpr, SigmaError> {
    match tokens.get(*pos) {
        Some(Token::LParen) => {
            check_depth(depth)?;
            *pos += 1;
            let inner = parse_or(tokens, pos, depth + 1)?;
            if !matches!(tokens.get(*pos), Some(Token::RParen)) {
                return Err(SigmaError::InvalidCondition("Unclosed '('".into()));
            }
            *pos += 1;
            Ok(inner)
        }
        Some(Token::One) if matches!(tokens.get(*pos + 1), Some(Token::Of)) => {
            *pos += 2;
            match tokens.get(*pos) {
                Some(Token::Them) => {
                    *pos += 1;
                    Ok(ConditionExpr::OneOfThem)
                }
                Some(Token::Ident(pat)) => {
                    *pos += 1;
                    Ok(ConditionExpr::OneOf(pat.clone()))
                }
                _ => Err(SigmaError::InvalidCondition(
                    "Expected target after '1 of'".into(),
                )),
            }
        }
        Some(Token::All) if matches!(tokens.get(*pos + 1), Some(Token::Of)) => {
            *pos += 2;
            match tokens.get(*pos) {
                Some(Token::Them) => {
                    *pos += 1;
                    Ok(ConditionExpr::AllOfThem)
                }
                Some(Token::Ident(pat)) => {
                    *pos += 1;
                    Ok(ConditionExpr::AllOf(pat.clone()))
                }
                _ => Err(SigmaError::InvalidCondition(
                    "Expected target after 'all of'".into(),
                )),
            }
        }
        Some(Token::Ident(name)) => {
            *pos += 1;
            Ok(ConditionExpr::Identifier(name.clone()))
        }
        other => Err(SigmaError::InvalidCondition(format!(
            "Unexpected condition token: {other:?}"
        ))),
    }
}

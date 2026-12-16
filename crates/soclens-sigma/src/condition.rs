use crate::ast::ConditionExpr;
use crate::error::SigmaError;

/// Maximum permitted nesting depth for Sigma condition expressions.
pub const MAX_CONDITION_DEPTH: usize = 64;
/// Maximum permitted tokens in a Sigma condition expression.
pub const MAX_CONDITION_TOKENS: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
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

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    pos: usize,
}

/// Parse a Sigma `detection.condition` boolean expression into a `ConditionExpr` AST.
pub fn parse_condition(raw: &str) -> Result<ConditionExpr, SigmaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SigmaError::InvalidCondition {
            message: "Condition expression must not be empty".into(),
            position: Some(0),
        });
    }
    let tokens = tokenize(trimmed)?;
    let mut pos = 0usize;
    let expr = parse_or(&tokens, &mut pos, 0)?;
    if let Some(extra) = tokens.get(pos) {
        return Err(SigmaError::InvalidCondition {
            message: format!("Unexpected trailing token {:?}", extra.kind),
            position: Some(extra.pos),
        });
    }
    Ok(expr)
}

fn tokenize(input: &str) -> Result<Vec<Token>, SigmaError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_CONDITION_TOKENS {
            return Err(SigmaError::LimitExceeded {
                limit: "max_condition_tokens".into(),
                detail: format!("Condition exceeds {MAX_CONDITION_TOKENS} tokens"),
            });
        }
        match b {
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    pos: i,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    pos: i,
                });
                i += 1;
            }
            b'|' => {
                return Err(SigmaError::InvalidCondition {
                    message: "Aggregation pipe operators ('|') in condition are not supported"
                        .into(),
                    position: Some(i),
                });
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'(' | b')' | b'|')
                {
                    i += 1;
                }
                let word = &input[start..i];
                let kind = match word.to_ascii_lowercase().as_str() {
                    "and" => TokenKind::And,
                    "or" => TokenKind::Or,
                    "not" => TokenKind::Not,
                    "1" => TokenKind::One,
                    "all" => TokenKind::All,
                    "of" => TokenKind::Of,
                    "them" => TokenKind::Them,
                    _ => {
                        if !word.bytes().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'*' | b'?')
                        }) {
                            return Err(SigmaError::InvalidCondition {
                                message: format!("Invalid identifier '{word}' in condition"),
                                position: Some(start),
                            });
                        }
                        TokenKind::Ident(word.to_string())
                    }
                };
                tokens.push(Token { kind, pos: start });
            }
        }
    }
    Ok(tokens)
}

fn check_depth(depth: usize, pos: Option<usize>) -> Result<(), SigmaError> {
    if depth >= MAX_CONDITION_DEPTH {
        return Err(SigmaError::LimitExceeded {
            limit: "max_condition_depth".into(),
            detail: format!(
                "Condition nesting exceeds {MAX_CONDITION_DEPTH} levels (offset {pos:?})"
            ),
        });
    }
    Ok(())
}

fn parse_or(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<ConditionExpr, SigmaError> {
    let mut left = parse_and(tokens, pos, depth)?;
    while matches!(tokens.get(*pos).map(|t| &t.kind), Some(TokenKind::Or)) {
        *pos += 1;
        let right = parse_and(tokens, pos, depth)?;
        left = ConditionExpr::Or {
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_and(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<ConditionExpr, SigmaError> {
    let mut left = parse_unary(tokens, pos, depth)?;
    while matches!(tokens.get(*pos).map(|t| &t.kind), Some(TokenKind::And)) {
        *pos += 1;
        let right = parse_unary(tokens, pos, depth)?;
        left = ConditionExpr::And {
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_unary(
    tokens: &[Token],
    pos: &mut usize,
    depth: usize,
) -> Result<ConditionExpr, SigmaError> {
    if let Some(tok) = tokens.get(*pos) {
        if tok.kind == TokenKind::Not {
            check_depth(depth, Some(tok.pos))?;
            *pos += 1;
            let inner = parse_unary(tokens, pos, depth + 1)?;
            return Ok(ConditionExpr::Not {
                expr: Box::new(inner),
            });
        }
    }
    parse_primary(tokens, pos, depth)
}

fn parse_primary(
    tokens: &[Token],
    pos: &mut usize,
    depth: usize,
) -> Result<ConditionExpr, SigmaError> {
    match tokens.get(*pos) {
        Some(tok) if tok.kind == TokenKind::LParen => {
            check_depth(depth, Some(tok.pos))?;
            let open_pos = tok.pos;
            *pos += 1;
            let inner = parse_or(tokens, pos, depth + 1)?;
            if !matches!(tokens.get(*pos).map(|t| &t.kind), Some(TokenKind::RParen)) {
                return Err(SigmaError::InvalidCondition {
                    message: "Unclosed '(' in condition expression".into(),
                    position: Some(open_pos),
                });
            }
            *pos += 1;
            Ok(inner)
        }
        Some(tok)
            if tok.kind == TokenKind::One
                && matches!(tokens.get(*pos + 1).map(|t| &t.kind), Some(TokenKind::Of)) =>
        {
            let qpos = tok.pos;
            *pos += 2;
            parse_quantifier_target(tokens, pos, false, qpos)
        }
        Some(tok)
            if tok.kind == TokenKind::All
                && matches!(tokens.get(*pos + 1).map(|t| &t.kind), Some(TokenKind::Of)) =>
        {
            let qpos = tok.pos;
            *pos += 2;
            parse_quantifier_target(tokens, pos, true, qpos)
        }
        Some(tok) => match &tok.kind {
            TokenKind::Ident(name) => {
                let name = name.clone();
                *pos += 1;
                Ok(ConditionExpr::Identifier { name })
            }
            other => Err(SigmaError::InvalidCondition {
                message: format!("Unexpected token {other:?} in condition expression"),
                position: Some(tok.pos),
            }),
        },
        None => Err(SigmaError::InvalidCondition {
            message: "Unexpected end of condition expression".into(),
            position: None,
        }),
    }
}

fn parse_quantifier_target(
    tokens: &[Token],
    pos: &mut usize,
    is_all: bool,
    qpos: usize,
) -> Result<ConditionExpr, SigmaError> {
    match tokens.get(*pos) {
        Some(tok) if tok.kind == TokenKind::Them => {
            *pos += 1;
            Ok(if is_all {
                ConditionExpr::AllOfThem
            } else {
                ConditionExpr::OneOfThem
            })
        }
        Some(tok) => match &tok.kind {
            TokenKind::Ident(pat) => {
                let pattern = pat.clone();
                *pos += 1;
                Ok(if is_all {
                    ConditionExpr::AllOf { pattern }
                } else {
                    ConditionExpr::OneOf { pattern }
                })
            }
            _ => Err(SigmaError::InvalidCondition {
                message: "Expected 'them' or selection pattern after quantifier".into(),
                position: Some(tok.pos),
            }),
        },
        None => Err(SigmaError::InvalidCondition {
            message: "Expected 'them' or selection pattern after quantifier".into(),
            position: Some(qpos),
        }),
    }
}

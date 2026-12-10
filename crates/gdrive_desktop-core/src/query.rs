use crate::db::DbItemRecord;
use crate::error::GDriveError;
use crate::model::DriveFile;
use serde::{Deserialize, Serialize};

/// Maximum allowed length (in bytes) of a Drive v3 `q=` query string.
pub const MAX_QUERY_LEN: usize = 32 * 1024;
/// Maximum allowed lexical tokens in a Drive v3 `q=` query string.
pub const MAX_QUERY_TOKENS: usize = 2048;
/// Maximum allowed recursion/nesting depth for boolean expressions and parentheses.
pub const MAX_QUERY_DEPTH: usize = 64;

/// Supported Google Drive API v3 `q=` scalar fields.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum ScalarField {
    Name,
    FullText,
    MimeType,
    ModifiedTime,
    Trashed,
    Starred,
    SharedWithMe,
}

/// Supported Google Drive API v3 `q=` collection fields for `'value' in <field>`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum CollectionField {
    Parents,
    Owners,
}

/// Supported Google Drive API v3 `q=` map fields for `<field> has { key='...' and value='...' }`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum MapField {
    AppProperties,
    Properties,
}

/// Supported Google Drive API v3 comparison operators.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
}

/// Typed literal value in a Drive v3 `q=` comparison predicate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum QueryValue {
    Str(String),
    Bool(bool),
}

/// Typed AST for a parsed Google Drive API v3 `q=` search expression.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QueryExpr {
    And(Box<QueryExpr>, Box<QueryExpr>),
    Or(Box<QueryExpr>, Box<QueryExpr>),
    Not(Box<QueryExpr>),
    Compare {
        field: ScalarField,
        op: CompareOp,
        value: QueryValue,
    },
    In {
        needle: String,
        field: CollectionField,
    },
    Has {
        field: MapField,
        key: String,
        value: Option<String>,
    },
}

/// Strongly-typed SQLite parameter value bound exclusively via positional `?N` placeholders.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SqlParam {
    Text(String),
    Int(i64),
}

/// Parameterized SQLite `WHERE` clause compiled from a [`QueryExpr`].
///
/// Guarantees zero SQL injection: column names and SQL fragments are emitted exclusively from
/// closed Rust enums while every user-supplied value is bound through positional `?N` parameters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledSqlQuery {
    pub where_clause: String,
    pub params: Vec<SqlParam>,
}

/// Parses a Google Drive API v3 `q=` query string into a validated [`QueryExpr`] AST.
pub fn parse_drive_query(input: &str) -> Result<QueryExpr, GDriveError> {
    if input.len() > MAX_QUERY_LEN {
        return Err(GDriveError::InvalidQuery(format!(
            "query exceeds maximum length of {MAX_QUERY_LEN} bytes"
        )));
    }
    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Err(GDriveError::InvalidQuery(
            "query expression cannot be empty".to_string(),
        ));
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
    };
    let expr = parser.parse_or(0)?;
    if parser.pos < parser.tokens.len() {
        return Err(GDriveError::InvalidQuery(format!(
            "unexpected trailing token at position {}",
            parser.pos
        )));
    }
    Ok(expr)
}

/// Compiles a validated [`QueryExpr`] AST into a strictly parameterized SQLite `WHERE` clause.
pub fn compile_query_to_sql(expr: &QueryExpr) -> CompiledSqlQuery {
    let mut compiler = SqlCompiler { params: Vec::new() };
    let where_clause = compiler.emit(expr);
    CompiledSqlQuery {
        where_clause,
        params: compiler.params,
    }
}

/// Convenience helper: parses `q` and compiles directly to a parameterized SQLite `WHERE` clause.
pub fn parse_and_compile_query(q: &str) -> Result<(QueryExpr, CompiledSqlQuery), GDriveError> {
    let ast = parse_drive_query(q)?;
    let sql = compile_query_to_sql(&ast);
    Ok((ast, sql))
}

/// Evaluates a parsed [`QueryExpr`] in memory against a [`DriveFile`].
///
/// Used both for differential cross-checking against SQLite WAL evaluation and for mock-server
/// `GET /drive/v3/files?q=...` filtering.
pub fn eval_query_on_file(expr: &QueryExpr, file: &DriveFile) -> bool {
    match expr {
        QueryExpr::And(a, b) => eval_query_on_file(a, file) && eval_query_on_file(b, file),
        QueryExpr::Or(a, b) => eval_query_on_file(a, file) || eval_query_on_file(b, file),
        QueryExpr::Not(inner) => !eval_query_on_file(inner, file),
        QueryExpr::Compare { field, op, value } => eval_compare_fields(
            *field,
            *op,
            value,
            &file.name,
            file.full_text.as_deref(),
            &file.mime_type,
            &file.modified_time,
            file.trashed,
            file.starred,
            file.shared_with_me,
        ),
        QueryExpr::In { needle, field } => match field {
            CollectionField::Parents => file.parents.iter().any(|p| p == needle),
            CollectionField::Owners => {
                let needle_lower = needle.to_ascii_lowercase();
                file.owners
                    .iter()
                    .any(|o| o.to_ascii_lowercase() == needle_lower)
            }
        },
        QueryExpr::Has { field, key, value } => {
            let map = match field {
                MapField::AppProperties => &file.app_properties,
                MapField::Properties => &file.properties,
            };
            match value {
                Some(expected) => map.get(key).is_some_and(|actual| actual == expected),
                None => map.contains_key(key),
            }
        }
    }
}

/// Evaluates a parsed [`QueryExpr`] in memory against a [`DbItemRecord`].
pub fn eval_query_on_record(expr: &QueryExpr, rec: &DbItemRecord) -> bool {
    match expr {
        QueryExpr::And(a, b) => eval_query_on_record(a, rec) && eval_query_on_record(b, rec),
        QueryExpr::Or(a, b) => eval_query_on_record(a, rec) || eval_query_on_record(b, rec),
        QueryExpr::Not(inner) => !eval_query_on_record(inner, rec),
        QueryExpr::Compare { field, op, value } => eval_compare_fields(
            *field,
            *op,
            value,
            &rec.remote_name,
            rec.full_text.as_deref(),
            &rec.mime_type,
            &rec.modified_time,
            rec.trashed,
            rec.starred,
            rec.shared_with_me,
        ),
        QueryExpr::In { needle, field } => match field {
            CollectionField::Parents => {
                rec.parent_id.as_deref() == Some(needle.as_str())
                    || rec.extra_parents.iter().any(|p| p == needle)
            }
            CollectionField::Owners => {
                let needle_lower = needle.to_ascii_lowercase();
                rec.owners
                    .iter()
                    .any(|o| o.to_ascii_lowercase() == needle_lower)
            }
        },
        QueryExpr::Has { field, key, value } => {
            let map = match field {
                MapField::AppProperties => &rec.app_properties,
                MapField::Properties => &rec.properties,
            };
            match value {
                Some(expected) => map.get(key).is_some_and(|actual| actual == expected),
                None => map.contains_key(key),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_compare_fields(
    field: ScalarField,
    op: CompareOp,
    value: &QueryValue,
    name: &str,
    full_text: Option<&str>,
    mime_type: &str,
    modified_time: &str,
    trashed: bool,
    starred: bool,
    shared_with_me: bool,
) -> bool {
    match (field, value) {
        (ScalarField::Name, QueryValue::Str(rhs)) => eval_str_compare(name, op, rhs),
        (ScalarField::MimeType, QueryValue::Str(rhs)) => eval_str_compare(mime_type, op, rhs),
        (ScalarField::FullText, QueryValue::Str(rhs)) => {
            let body = full_text.unwrap_or("");
            match op {
                CompareOp::Contains => {
                    let needle = rhs.to_ascii_lowercase();
                    body.to_ascii_lowercase().contains(&needle)
                        || name.to_ascii_lowercase().contains(&needle)
                }
                CompareOp::Eq => body == rhs || name == rhs,
                CompareOp::Ne => body != rhs && name != rhs,
                _ => false,
            }
        }
        (ScalarField::ModifiedTime, QueryValue::Str(rhs)) => match op {
            CompareOp::Eq => modified_time == rhs,
            CompareOp::Ne => modified_time != rhs,
            CompareOp::Lt => !modified_time.is_empty() && modified_time < rhs.as_str(),
            CompareOp::Le => !modified_time.is_empty() && modified_time <= rhs.as_str(),
            CompareOp::Gt => !modified_time.is_empty() && modified_time > rhs.as_str(),
            CompareOp::Ge => !modified_time.is_empty() && modified_time >= rhs.as_str(),
            CompareOp::Contains => false,
        },
        (ScalarField::Trashed, QueryValue::Bool(rhs)) => eval_bool_compare(trashed, op, *rhs),
        (ScalarField::Starred, QueryValue::Bool(rhs)) => eval_bool_compare(starred, op, *rhs),
        (ScalarField::SharedWithMe, QueryValue::Bool(rhs)) => {
            eval_bool_compare(shared_with_me, op, *rhs)
        }
        _ => false,
    }
}

fn eval_str_compare(lhs: &str, op: CompareOp, rhs: &str) -> bool {
    match op {
        CompareOp::Eq => lhs == rhs,
        CompareOp::Ne => lhs != rhs,
        CompareOp::Lt => lhs < rhs,
        CompareOp::Le => lhs <= rhs,
        CompareOp::Gt => lhs > rhs,
        CompareOp::Ge => lhs >= rhs,
        CompareOp::Contains => lhs.to_ascii_lowercase().contains(&rhs.to_ascii_lowercase()),
    }
}

fn eval_bool_compare(lhs: bool, op: CompareOp, rhs: bool) -> bool {
    match op {
        CompareOp::Eq => lhs == rhs,
        CompareOp::Ne => lhs != rhs,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    LBrace,
    RBrace,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    StringLit(String),
    Ident(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>, GDriveError> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if tokens.len() >= MAX_QUERY_TOKENS {
            return Err(GDriveError::InvalidQuery(format!(
                "query exceeds maximum token count of {MAX_QUERY_TOKENS}"
            )));
        }

        match ch {
            '(' => {
                chars.next();
                tokens.push(Token::LParen);
            }
            ')' => {
                chars.next();
                tokens.push(Token::RParen);
            }
            '{' => {
                chars.next();
                tokens.push(Token::LBrace);
            }
            '}' => {
                chars.next();
                tokens.push(Token::RBrace);
            }
            '=' => {
                chars.next();
                tokens.push(Token::Eq);
            }
            '!' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Ne);
                } else {
                    return Err(GDriveError::InvalidQuery(
                        "expected '=' after '!'".to_string(),
                    ));
                }
            }
            '<' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Le);
                } else {
                    tokens.push(Token::Lt);
                }
            }
            '>' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Ge);
                } else {
                    tokens.push(Token::Gt);
                }
            }
            '\'' | '"' => {
                let quote = ch;
                chars.next();
                let mut lit = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some('\\') => lit.push('\\'),
                            Some('\'') => lit.push('\''),
                            Some('"') => lit.push('"'),
                            Some('n') => lit.push('\n'),
                            Some('t') => lit.push('\t'),
                            Some(other) => {
                                lit.push('\\');
                                lit.push(other);
                            }
                            None => {
                                return Err(GDriveError::InvalidQuery(
                                    "unterminated escape sequence in string literal".to_string(),
                                ));
                            }
                        }
                    } else if c == quote {
                        closed = true;
                        break;
                    } else {
                        lit.push(c);
                    }
                }
                if !closed {
                    return Err(GDriveError::InvalidQuery(
                        "unterminated string literal".to_string(),
                    ));
                }
                tokens.push(Token::StringLit(lit));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut ident = String::new();
                while let Some(&ic) = chars.peek() {
                    if ic.is_ascii_alphanumeric() || ic == '_' {
                        ident.push(ic);
                        chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push(Token::Ident(ident));
            }
            other => {
                return Err(GDriveError::InvalidQuery(format!(
                    "unexpected character {other:?} in query"
                )));
            }
        }
    }

    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token::Ident(s)) if s.eq_ignore_ascii_case(kw))
    }

    fn parse_or(&mut self, depth: usize) -> Result<QueryExpr, GDriveError> {
        if depth > MAX_QUERY_DEPTH {
            return Err(GDriveError::InvalidQuery(format!(
                "query nesting exceeds maximum depth of {MAX_QUERY_DEPTH}"
            )));
        }
        let mut lhs = self.parse_and(depth + 1)?;
        while self.is_keyword("or") {
            self.bump();
            let rhs = self.parse_and(depth + 1)?;
            lhs = QueryExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<QueryExpr, GDriveError> {
        if depth > MAX_QUERY_DEPTH {
            return Err(GDriveError::InvalidQuery(format!(
                "query nesting exceeds maximum depth of {MAX_QUERY_DEPTH}"
            )));
        }
        let mut lhs = self.parse_not(depth + 1)?;
        while self.is_keyword("and") {
            self.bump();
            let rhs = self.parse_not(depth + 1)?;
            lhs = QueryExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self, depth: usize) -> Result<QueryExpr, GDriveError> {
        if depth > MAX_QUERY_DEPTH {
            return Err(GDriveError::InvalidQuery(format!(
                "query nesting exceeds maximum depth of {MAX_QUERY_DEPTH}"
            )));
        }
        if self.is_keyword("not") {
            self.bump();
            let inner = self.parse_not(depth + 1)?;
            return Ok(QueryExpr::Not(Box::new(inner)));
        }
        self.parse_primary(depth + 1)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<QueryExpr, GDriveError> {
        if depth > MAX_QUERY_DEPTH {
            return Err(GDriveError::InvalidQuery(format!(
                "query nesting exceeds maximum depth of {MAX_QUERY_DEPTH}"
            )));
        }
        match self.peek() {
            Some(Token::LParen) => {
                self.bump();
                let inner = self.parse_or(depth + 1)?;
                match self.bump() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(GDriveError::InvalidQuery(
                        "missing closing ')' in query expression".to_string(),
                    )),
                }
            }
            Some(Token::StringLit(_)) => self.parse_in_predicate(),
            Some(Token::Ident(_)) => self.parse_field_predicate(),
            Some(other) => Err(GDriveError::InvalidQuery(format!(
                "unexpected token {other:?} where predicate was expected"
            ))),
            None => Err(GDriveError::InvalidQuery(
                "unexpected end of query expression".to_string(),
            )),
        }
    }

    fn parse_in_predicate(&mut self) -> Result<QueryExpr, GDriveError> {
        let needle = match self.bump() {
            Some(Token::StringLit(s)) => s.clone(),
            _ => {
                return Err(GDriveError::InvalidQuery(
                    "expected string literal before 'in'".to_string(),
                ));
            }
        };
        if !self.is_keyword("in") {
            return Err(GDriveError::InvalidQuery(
                "expected 'in' keyword after string literal".to_string(),
            ));
        }
        self.bump();
        let field_name = match self.bump() {
            Some(Token::Ident(name)) => name.as_str(),
            _ => {
                return Err(GDriveError::InvalidQuery(
                    "expected collection field name ('parents' or 'owners') after 'in'".to_string(),
                ));
            }
        };
        let field = match field_name {
            "parents" => CollectionField::Parents,
            "owners" => CollectionField::Owners,
            other => {
                return Err(GDriveError::InvalidQuery(format!(
                    "field {other:?} does not support the 'in' operator (supported: parents, owners)"
                )));
            }
        };
        Ok(QueryExpr::In { needle, field })
    }

    fn parse_field_predicate(&mut self) -> Result<QueryExpr, GDriveError> {
        let field_name = match self.bump() {
            Some(Token::Ident(s)) => s.clone(),
            _ => {
                return Err(GDriveError::InvalidQuery(
                    "expected field identifier".to_string(),
                ));
            }
        };

        // Map fields (`appProperties` / `properties`) use the `has { key='...' and value='...' }` syntax.
        if field_name == "appProperties" || field_name == "properties" {
            let map_field = if field_name == "appProperties" {
                MapField::AppProperties
            } else {
                MapField::Properties
            };
            return self.parse_has_predicate(map_field);
        }

        if field_name == "parents" || field_name == "owners" {
            return Err(GDriveError::InvalidQuery(format!(
                "field {field_name:?} must be queried with `'value' in {field_name}` syntax"
            )));
        }

        let scalar = match field_name.as_str() {
            "name" => ScalarField::Name,
            "fullText" => ScalarField::FullText,
            "mimeType" => ScalarField::MimeType,
            "modifiedTime" => ScalarField::ModifiedTime,
            "trashed" => ScalarField::Trashed,
            "starred" => ScalarField::Starred,
            "sharedWithMe" => ScalarField::SharedWithMe,
            other => {
                return Err(GDriveError::InvalidQuery(format!(
                    "unsupported Drive v3 query field {other:?}"
                )));
            }
        };

        // Allow Drive v3 shorthand boolean predicates such as `sharedWithMe` or `not trashed`
        // when not followed by a comparison operator.
        let is_bool_field = matches!(
            scalar,
            ScalarField::Trashed | ScalarField::Starred | ScalarField::SharedWithMe
        );
        if is_bool_field && !self.next_is_compare_op() {
            return Ok(QueryExpr::Compare {
                field: scalar,
                op: CompareOp::Eq,
                value: QueryValue::Bool(true),
            });
        }

        let op = self.parse_compare_op()?;
        let value = self.parse_value()?;
        validate_field_op_value(scalar, op, &value)?;

        Ok(QueryExpr::Compare {
            field: scalar,
            op,
            value,
        })
    }

    fn next_is_compare_op(&self) -> bool {
        match self.peek() {
            Some(Token::Eq | Token::Ne | Token::Lt | Token::Le | Token::Gt | Token::Ge) => true,
            Some(Token::Ident(s)) => s.eq_ignore_ascii_case("contains"),
            _ => false,
        }
    }

    fn parse_compare_op(&mut self) -> Result<CompareOp, GDriveError> {
        match self.bump() {
            Some(Token::Eq) => Ok(CompareOp::Eq),
            Some(Token::Ne) => Ok(CompareOp::Ne),
            Some(Token::Lt) => Ok(CompareOp::Lt),
            Some(Token::Le) => Ok(CompareOp::Le),
            Some(Token::Gt) => Ok(CompareOp::Gt),
            Some(Token::Ge) => Ok(CompareOp::Ge),
            Some(Token::Ident(s)) if s.eq_ignore_ascii_case("contains") => Ok(CompareOp::Contains),
            other => Err(GDriveError::InvalidQuery(format!(
                "expected comparison operator (=, !=, <, <=, >, >=, contains), got {other:?}"
            ))),
        }
    }

    fn parse_value(&mut self) -> Result<QueryValue, GDriveError> {
        match self.bump() {
            Some(Token::StringLit(s)) => Ok(QueryValue::Str(s.clone())),
            Some(Token::Ident(s)) if s.eq_ignore_ascii_case("true") => Ok(QueryValue::Bool(true)),
            Some(Token::Ident(s)) if s.eq_ignore_ascii_case("false") => Ok(QueryValue::Bool(false)),
            other => Err(GDriveError::InvalidQuery(format!(
                "expected string literal or boolean value, got {other:?}"
            ))),
        }
    }

    fn parse_has_predicate(&mut self, field: MapField) -> Result<QueryExpr, GDriveError> {
        if !self.is_keyword("has") {
            return Err(GDriveError::InvalidQuery(
                "expected 'has' keyword after appProperties/properties".to_string(),
            ));
        }
        self.bump();

        match self.bump() {
            Some(Token::LBrace) => {}
            _ => {
                return Err(GDriveError::InvalidQuery(
                    "expected '{' after 'has'".to_string(),
                ));
            }
        }

        let mut key: Option<String> = None;
        let mut value: Option<String> = None;

        loop {
            let attr = match self.bump() {
                Some(Token::Ident(s)) => s.as_str(),
                other => {
                    return Err(GDriveError::InvalidQuery(format!(
                        "expected 'key' or 'value' inside has {{ ... }}, got {other:?}"
                    )));
                }
            };
            match self.bump() {
                Some(Token::Eq) => {}
                _ => {
                    return Err(GDriveError::InvalidQuery(
                        "expected '=' after key/value inside has { ... }".to_string(),
                    ));
                }
            }
            let lit = match self.bump() {
                Some(Token::StringLit(s)) => s.clone(),
                other => {
                    return Err(GDriveError::InvalidQuery(format!(
                        "expected string literal inside has {{ ... }}, got {other:?}"
                    )));
                }
            };

            if attr.eq_ignore_ascii_case("key") {
                if key.is_some() {
                    return Err(GDriveError::InvalidQuery(
                        "duplicate 'key' clause inside has { ... }".to_string(),
                    ));
                }
                key = Some(lit);
            } else if attr.eq_ignore_ascii_case("value") {
                if value.is_some() {
                    return Err(GDriveError::InvalidQuery(
                        "duplicate 'value' clause inside has { ... }".to_string(),
                    ));
                }
                value = Some(lit);
            } else {
                return Err(GDriveError::InvalidQuery(format!(
                    "unsupported attribute {attr:?} inside has {{ ... }} (expected 'key' or 'value')"
                )));
            }

            if self.is_keyword("and") {
                self.bump();
                continue;
            }
            break;
        }

        match self.bump() {
            Some(Token::RBrace) => {}
            _ => {
                return Err(GDriveError::InvalidQuery(
                    "expected closing '}' in has { ... } predicate".to_string(),
                ));
            }
        }

        let Some(k) = key else {
            return Err(GDriveError::InvalidQuery(
                "has { ... } predicate requires a 'key' clause".to_string(),
            ));
        };
        if k.is_empty() {
            return Err(GDriveError::InvalidQuery(
                "has { ... } predicate key cannot be empty".to_string(),
            ));
        }
        Ok(QueryExpr::Has {
            field,
            key: k,
            value,
        })
    }
}

fn validate_field_op_value(
    field: ScalarField,
    op: CompareOp,
    value: &QueryValue,
) -> Result<(), GDriveError> {
    match field {
        ScalarField::Name => match value {
            QueryValue::Str(_) => Ok(()),
            QueryValue::Bool(_) => Err(GDriveError::InvalidQuery(
                "field 'name' requires a string literal value".to_string(),
            )),
        },
        ScalarField::MimeType => match (op, value) {
            (CompareOp::Eq | CompareOp::Ne | CompareOp::Contains, QueryValue::Str(_)) => Ok(()),
            (_, QueryValue::Bool(_)) => Err(GDriveError::InvalidQuery(
                "field 'mimeType' requires a string literal value".to_string(),
            )),
            _ => Err(GDriveError::InvalidQuery(format!(
                "operator {op:?} is not supported on field 'mimeType'"
            ))),
        },
        ScalarField::FullText => match (op, value) {
            (CompareOp::Contains | CompareOp::Eq | CompareOp::Ne, QueryValue::Str(_)) => Ok(()),
            (_, QueryValue::Bool(_)) => Err(GDriveError::InvalidQuery(
                "field 'fullText' requires a string literal value".to_string(),
            )),
            _ => Err(GDriveError::InvalidQuery(format!(
                "operator {op:?} is not supported on field 'fullText'"
            ))),
        },
        ScalarField::ModifiedTime => match (op, value) {
            (
                CompareOp::Eq
                | CompareOp::Ne
                | CompareOp::Lt
                | CompareOp::Le
                | CompareOp::Gt
                | CompareOp::Ge,
                QueryValue::Str(_),
            ) => Ok(()),
            (CompareOp::Contains, _) => Err(GDriveError::InvalidQuery(
                "operator 'contains' is not supported on field 'modifiedTime'".to_string(),
            )),
            (_, QueryValue::Bool(_)) => Err(GDriveError::InvalidQuery(
                "field 'modifiedTime' requires an RFC 3339 string literal".to_string(),
            )),
        },
        ScalarField::Trashed | ScalarField::Starred | ScalarField::SharedWithMe => {
            match (op, value) {
                (CompareOp::Eq | CompareOp::Ne, QueryValue::Bool(_)) => Ok(()),
                (_, QueryValue::Str(_)) => Err(GDriveError::InvalidQuery(format!(
                    "boolean field {field:?} requires true or false"
                ))),
                _ => Err(GDriveError::InvalidQuery(format!(
                    "operator {op:?} is not supported on boolean field {field:?}"
                ))),
            }
        }
    }
}

struct SqlCompiler {
    params: Vec<SqlParam>,
}

impl SqlCompiler {
    fn push_text(&mut self, value: String) -> usize {
        self.params.push(SqlParam::Text(value));
        self.params.len()
    }

    fn push_int(&mut self, value: i64) -> usize {
        self.params.push(SqlParam::Int(value));
        self.params.len()
    }

    fn emit(&mut self, expr: &QueryExpr) -> String {
        match expr {
            QueryExpr::And(a, b) => {
                let sa = self.emit(a);
                let sb = self.emit(b);
                format!("({sa} AND {sb})")
            }
            QueryExpr::Or(a, b) => {
                let sa = self.emit(a);
                let sb = self.emit(b);
                format!("({sa} OR {sb})")
            }
            QueryExpr::Not(inner) => {
                let s = self.emit(inner);
                format!("(NOT {s})")
            }
            QueryExpr::Compare { field, op, value } => self.emit_compare(*field, *op, value),
            QueryExpr::In { needle, field } => match field {
                CollectionField::Parents => {
                    let idx = self.push_text(needle.clone());
                    format!(
                        "(items.file_id IN (SELECT file_id FROM item_parents WHERE parent_id = ?{idx}))"
                    )
                }
                CollectionField::Owners => {
                    let idx = self.push_text(needle.to_ascii_lowercase());
                    format!(
                        "(items.file_id IN (SELECT file_id FROM item_owners WHERE owner_email = ?{idx}))"
                    )
                }
            },
            QueryExpr::Has { field, key, value } => {
                let table = match field {
                    MapField::AppProperties => "item_app_properties",
                    MapField::Properties => "item_properties",
                };
                let k_idx = self.push_text(key.clone());
                match value {
                    Some(v) => {
                        let v_idx = self.push_text(v.clone());
                        format!(
                            "(items.file_id IN (SELECT file_id FROM {table} WHERE prop_key = ?{k_idx} AND prop_value = ?{v_idx}))"
                        )
                    }
                    None => {
                        format!(
                            "(items.file_id IN (SELECT file_id FROM {table} WHERE prop_key = ?{k_idx}))"
                        )
                    }
                }
            }
        }
    }

    fn emit_compare(&mut self, field: ScalarField, op: CompareOp, value: &QueryValue) -> String {
        match (field, value) {
            (ScalarField::Name, QueryValue::Str(s)) => {
                self.emit_str_col("items.remote_name", op, s)
            }
            (ScalarField::MimeType, QueryValue::Str(s)) => {
                self.emit_str_col("items.mime_type", op, s)
            }
            (ScalarField::FullText, QueryValue::Str(s)) => {
                match op {
                    CompareOp::Contains => {
                        let pat = format!("%{}%", escape_like_pattern(&s.to_ascii_lowercase()));
                        let idx = self.push_text(pat);
                        format!(
                        "(LOWER(COALESCE(items.full_text, '')) LIKE ?{idx} ESCAPE '\\' OR LOWER(items.remote_name) LIKE ?{idx} ESCAPE '\\')"
                    )
                    }
                    CompareOp::Eq => {
                        let idx = self.push_text(s.clone());
                        format!("(COALESCE(items.full_text, '') = ?{idx} OR items.remote_name = ?{idx})")
                    }
                    CompareOp::Ne => {
                        let idx = self.push_text(s.clone());
                        format!(
                        "(COALESCE(items.full_text, '') != ?{idx} AND items.remote_name != ?{idx})"
                    )
                    }
                    _ => "(0 = 1)".to_string(),
                }
            }
            (ScalarField::ModifiedTime, QueryValue::Str(s)) => {
                let idx = self.push_text(s.clone());
                match op {
                    CompareOp::Eq => format!("(items.modified_time = ?{idx})"),
                    CompareOp::Ne => format!("(items.modified_time != ?{idx})"),
                    CompareOp::Lt => {
                        format!("(items.modified_time != '' AND items.modified_time < ?{idx})")
                    }
                    CompareOp::Le => {
                        format!("(items.modified_time != '' AND items.modified_time <= ?{idx})")
                    }
                    CompareOp::Gt => {
                        format!("(items.modified_time != '' AND items.modified_time > ?{idx})")
                    }
                    CompareOp::Ge => {
                        format!("(items.modified_time != '' AND items.modified_time >= ?{idx})")
                    }
                    CompareOp::Contains => "(0 = 1)".to_string(),
                }
            }
            (ScalarField::Trashed, QueryValue::Bool(b)) => {
                let idx = self.push_int(i64::from(*b));
                let sql_op = if op == CompareOp::Ne { "!=" } else { "=" };
                format!("(items.trashed {sql_op} ?{idx})")
            }
            (ScalarField::Starred, QueryValue::Bool(b)) => {
                let idx = self.push_int(i64::from(*b));
                let sql_op = if op == CompareOp::Ne { "!=" } else { "=" };
                format!("(items.starred {sql_op} ?{idx})")
            }
            (ScalarField::SharedWithMe, QueryValue::Bool(b)) => {
                let idx = self.push_int(i64::from(*b));
                let sql_op = if op == CompareOp::Ne { "!=" } else { "=" };
                format!("(items.shared_with_me {sql_op} ?{idx})")
            }
            _ => "(0 = 1)".to_string(),
        }
    }

    fn emit_str_col(&mut self, col: &str, op: CompareOp, s: &str) -> String {
        match op {
            CompareOp::Eq => {
                let idx = self.push_text(s.to_string());
                format!("({col} = ?{idx})")
            }
            CompareOp::Ne => {
                let idx = self.push_text(s.to_string());
                format!("({col} != ?{idx})")
            }
            CompareOp::Lt => {
                let idx = self.push_text(s.to_string());
                format!("({col} < ?{idx})")
            }
            CompareOp::Le => {
                let idx = self.push_text(s.to_string());
                format!("({col} <= ?{idx})")
            }
            CompareOp::Gt => {
                let idx = self.push_text(s.to_string());
                format!("({col} > ?{idx})")
            }
            CompareOp::Ge => {
                let idx = self.push_text(s.to_string());
                format!("({col} >= ?{idx})")
            }
            CompareOp::Contains => {
                let pat = format!("%{}%", escape_like_pattern(&s.to_ascii_lowercase()));
                let idx = self.push_text(pat);
                format!("(LOWER({col}) LIKE ?{idx} ESCAPE '\\')")
            }
        }
    }
}

/// Escapes SQLite `LIKE` wildcards (`%`, `_`, `\`) using `\` as the escape character.
pub fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

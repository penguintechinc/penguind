//! Safe YAML 1.2 block and flow subset parser and serializer.
//!
//! Converts YAML directly to and from [`serde_json::Value`] with `line:col`
//! error diagnostics so `gshell` avoids the deprecated `serde_yaml` crate.

use serde_json::{Map, Number, Value};
use std::fmt;

/// Diagnostic error produced when parsing malformed YAML input.
///
/// Carries 1-indexed line and column positions plus a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError {
    /// 1-indexed line number where parsing failed.
    pub line: usize,
    /// 1-indexed column number where parsing failed.
    pub column: usize,
    /// Explanation of the syntax failure.
    pub message: String,
}

impl YamlError {
    /// Constructs a new [`YamlError`] at the specified 1-indexed coordinates.
    fn new(line: usize, column: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            column,
            message: message.into(),
        }
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "yaml:{}:{}: {}", self.line, self.column, self.message)
    }
}

impl std::error::Error for YamlError {}

#[derive(Clone, Debug)]
struct Line {
    num: usize,
    indent: usize,
    content: String,
}

/// Parses a YAML 1.2 document into a [`serde_json::Value`].
///
/// Supports comments, nested block maps, block sequences (including compact
/// `- key: val` mapping items), flow arrays/maps, quoted strings, scalars,
/// and literal (`|`) / folded (`>`) block scalars. Rejects tabs in indentation.
pub fn parse_yaml(input: &str) -> Result<Value, YamlError> {
    let mut lines = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_num = idx + 1;
        let without_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let mut indent = 0usize;
        for ch in without_cr.chars() {
            match ch {
                ' ' => indent += 1,
                '\t' => {
                    return Err(YamlError::new(
                        line_num,
                        indent + 1,
                        "tabs are not permitted for YAML indentation",
                    ));
                }
                _ => break,
            }
        }
        let trimmed = without_cr[indent..].trim_end();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Ignore YAML document markers at column 0.
        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            continue;
        }
        lines.push(Line {
            num: line_num,
            indent,
            content: trimmed.to_string(),
        });
    }

    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }

    let raw_lines: Vec<&str> = input
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut parser = Parser {
        lines,
        raw_lines,
        pos: 0,
    };
    let val = parser.parse_node(parser.lines[0].indent)?;
    if parser.pos < parser.lines.len() {
        let extra = &parser.lines[parser.pos];
        return Err(YamlError::new(
            extra.num,
            extra.indent + 1,
            format!("unexpected trailing content: {}", extra.content),
        ));
    }
    Ok(val)
}

struct Parser<'a> {
    lines: Vec<Line>,
    raw_lines: Vec<&'a str>,
    pos: usize,
}

impl<'a> Parser<'a> {
    /// Parses a YAML value starting at the current line with minimum `indent`.
    fn parse_node(&mut self, indent: usize) -> Result<Value, YamlError> {
        let line = self.lines[self.pos].clone();
        if line.indent != indent {
            return Err(YamlError::new(
                line.num,
                line.indent + 1,
                format!("expected indentation {indent}, got {}", line.indent),
            ));
        }
        if is_seq_item(&line.content) {
            self.parse_sequence(indent)
        } else if split_mapping_entry(&line.content, line.num, line.indent + 1)?.is_some() {
            self.parse_mapping(indent)
        } else {
            self.pos += 1;
            let cleaned = strip_inline_comment(&line.content, line.num, line.indent + 1)?;
            parse_scalar(&cleaned, line.num, line.indent + 1)
        }
    }

    /// Parses a block sequence at `indent`, including inline `- key: value` items.
    fn parse_sequence(&mut self, indent: usize) -> Result<Value, YamlError> {
        let mut items = Vec::new();
        while self.pos < self.lines.len() {
            let line = self.lines[self.pos].clone();
            if line.indent < indent {
                break;
            }
            if line.indent > indent {
                return Err(YamlError::new(
                    line.num,
                    line.indent + 1,
                    format!("unexpected indentation {} in sequence", line.indent),
                ));
            }
            if !is_seq_item(&line.content) {
                break;
            }
            self.pos += 1;
            let rest = if line.content == "-" {
                ""
            } else {
                line.content[1..].trim_start()
            };
            let rest_col = line.indent + 1 + (line.content.len() - rest.len());

            if rest.is_empty() {
                if self.pos < self.lines.len() && self.lines[self.pos].indent > indent {
                    let next_indent = self.lines[self.pos].indent;
                    items.push(self.parse_node(next_indent)?);
                } else {
                    items.push(Value::Null);
                }
                continue;
            }

            if rest == "|" || rest == "|-" || rest == ">" || rest == ">-" {
                items.push(Value::String(
                    self.parse_block_scalar(line.num, indent, rest)?,
                ));
                continue;
            }

            if let Some((k, v_part)) = split_mapping_entry(rest, line.num, rest_col)? {
                let mut map = Map::new();
                let key = unquote_key(&k, line.num, rest_col)?;
                let item_indent = rest_col - 1;
                let value = self.parse_mapping_value(line.num, item_indent, &v_part, rest_col)?;
                map.insert(key, value);
                // Merge subsequent sibling keys aligned with the inline mapping key.
                while self.pos < self.lines.len() {
                    let next = self.lines[self.pos].clone();
                    if next.indent < item_indent {
                        break;
                    }
                    if next.indent != item_indent {
                        return Err(YamlError::new(
                            next.num,
                            next.indent + 1,
                            format!(
                                "expected mapping key indentation {item_indent}, got {}",
                                next.indent
                            ),
                        ));
                    }
                    if is_seq_item(&next.content) {
                        break;
                    }
                    let (nk, nv) = split_mapping_entry(&next.content, next.num, next.indent + 1)?
                        .ok_or_else(|| {
                        YamlError::new(
                            next.num,
                            next.indent + 1,
                            "expected mapping entry inside sequence item",
                        )
                    })?;
                    self.pos += 1;
                    let nkey = unquote_key(&nk, next.num, next.indent + 1)?;
                    let nval =
                        self.parse_mapping_value(next.num, item_indent, &nv, next.indent + 1)?;
                    map.insert(nkey, nval);
                }
                items.push(Value::Object(map));
            } else {
                let cleaned = strip_inline_comment(rest, line.num, rest_col)?;
                items.push(parse_scalar(&cleaned, line.num, rest_col)?);
            }
        }
        Ok(Value::Array(items))
    }

    /// Parses a block mapping whose keys sit at `indent`.
    fn parse_mapping(&mut self, indent: usize) -> Result<Value, YamlError> {
        let mut map = Map::new();
        while self.pos < self.lines.len() {
            let line = self.lines[self.pos].clone();
            if line.indent < indent {
                break;
            }
            if line.indent > indent {
                return Err(YamlError::new(
                    line.num,
                    line.indent + 1,
                    format!("unexpected indentation {} in mapping", line.indent),
                ));
            }
            if is_seq_item(&line.content) {
                break;
            }
            let (raw_key, raw_val) = split_mapping_entry(&line.content, line.num, line.indent + 1)?
                .ok_or_else(|| {
                    YamlError::new(
                        line.num,
                        line.indent + 1,
                        format!("expected 'key: value', found '{}'", line.content),
                    )
                })?;
            self.pos += 1;
            let key = unquote_key(&raw_key, line.num, line.indent + 1)?;
            let val = self.parse_mapping_value(line.num, indent, &raw_val, line.indent + 1)?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }

    /// Parses the value portion of a mapping entry, handling nested blocks and scalars.
    fn parse_mapping_value(
        &mut self,
        parent_line_num: usize,
        parent_indent: usize,
        raw_val: &str,
        col: usize,
    ) -> Result<Value, YamlError> {
        let trimmed = raw_val.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if self.pos < self.lines.len() {
                let next_indent = self.lines[self.pos].indent;
                if next_indent > parent_indent {
                    return self.parse_node(next_indent);
                }
                // YAML permits sequences at the same indent as the mapping key.
                if next_indent == parent_indent && is_seq_item(&self.lines[self.pos].content) {
                    return self.parse_sequence(next_indent);
                }
            }
            return Ok(Value::Null);
        }
        let cleaned = strip_inline_comment(trimmed, parent_line_num, col)?;
        if cleaned == "|" || cleaned == "|-" || cleaned == ">" || cleaned == ">-" {
            return Ok(Value::String(self.parse_block_scalar(
                parent_line_num,
                parent_indent,
                &cleaned,
            )?));
        }
        parse_scalar(&cleaned, parent_line_num, col)
    }

    /// Reads a literal (`|`/`|-`) or folded (`>`/`>-`) block scalar from raw lines.
    fn parse_block_scalar(
        &mut self,
        header_line_num: usize,
        parent_indent: usize,
        style: &str,
    ) -> Result<String, YamlError> {
        let keep_trailing_newline = !style.ends_with('-');
        let folded = style.starts_with('>');
        let mut block_indent: Option<usize> = None;
        let mut collected: Vec<String> = Vec::new();
        let mut raw_idx = header_line_num; // 0-indexed next line after header.

        while raw_idx < self.raw_lines.len() {
            let line = self.raw_lines[raw_idx];
            let spaces = line.chars().take_while(|c| *c == ' ').count();
            let is_blank = line.trim().is_empty();
            if is_blank {
                if block_indent.is_some() {
                    collected.push(String::new());
                }
                raw_idx += 1;
                continue;
            }
            if spaces <= parent_indent {
                break;
            }
            let bi = *block_indent.get_or_insert(spaces);
            if spaces < bi {
                return Err(YamlError::new(
                    raw_idx + 1,
                    spaces + 1,
                    format!("inconsistent block scalar indentation (expected >= {bi})"),
                ));
            }
            collected.push(line[bi..].to_string());
            raw_idx += 1;
        }

        // Advance logical parser cursor past all lines consumed by this block scalar.
        while self.pos < self.lines.len() && self.lines[self.pos].num <= raw_idx {
            self.pos += 1;
        }

        while collected.last().map(|s| s.is_empty()).unwrap_or(false) {
            collected.pop();
        }
        let mut out = if folded {
            let mut acc = String::new();
            for (i, line) in collected.iter().enumerate() {
                if i > 0 {
                    if line.is_empty() || collected[i - 1].is_empty() {
                        acc.push('\n');
                    } else {
                        acc.push(' ');
                    }
                }
                acc.push_str(line);
            }
            acc
        } else {
            collected.join("\n")
        };
        if keep_trailing_newline && !out.is_empty() {
            out.push('\n');
        }
        Ok(out)
    }
}

/// Returns true when a trimmed line introduces a YAML block sequence item.
fn is_seq_item(s: &str) -> bool {
    s == "-" || s.starts_with("- ")
}

/// Splits a YAML mapping line into `(key, raw_value)` outside quotes and flow brackets.
///
/// Returns `Ok(None)` when the line is not a mapping entry.
fn split_mapping_entry(
    s: &str,
    line: usize,
    col: usize,
) -> Result<Option<(String, String)>, YamlError> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut depth = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if s.starts_with('[') || s.starts_with('{') {
        return Ok(None);
    }
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' | '{' => depth += 1,
                ']' | '}' => depth = depth.saturating_sub(1),
                ':' if depth == 0 => {
                    let is_delim = i + 1 == bytes.len() || (bytes[i + 1] as char).is_whitespace();
                    if is_delim {
                        let key = s[..i].trim().to_string();
                        if key.is_empty() {
                            return Err(YamlError::new(line, col + i, "empty mapping key"));
                        }
                        let val = s[i + 1..].trim_start().to_string();
                        return Ok(Some((key, val)));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_single || in_double {
        return Err(YamlError::new(line, col, "unterminated quoted string"));
    }
    Ok(None)
}

/// Strips trailing `# ...` comments that lie outside single or double quotes.
///
/// Requires whitespace before `#` (unless `#` is at start) so URLs with
/// fragments stay intact.
fn strip_inline_comment(s: &str, line: usize, col: usize) -> Result<String, YamlError> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                if i + 1 < chars.len() && chars[i + 1] == '\'' {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' if i == 0 || chars[i - 1].is_whitespace() => {
                    let prefix: String = chars[..i].iter().collect();
                    return Ok(prefix.trim_end().to_string());
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_single || in_double {
        return Err(YamlError::new(line, col, "unterminated quoted string"));
    }
    Ok(s.trim().to_string())
}

/// Removes matching single or double quotes from a YAML mapping key.
fn unquote_key(raw: &str, line: usize, col: usize) -> Result<String, YamlError> {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        parse_double_quoted(raw, line, col)
    } else if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        Ok(raw[1..raw.len() - 1].replace("''", "'"))
    } else {
        Ok(raw.to_string())
    }
}

/// Parses a YAML scalar or flow collection (`[...]`, `{...}`) into JSON.
fn parse_scalar(raw: &str, line: usize, col: usize) -> Result<Value, YamlError> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(Value::Null);
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        return Ok(Value::String(parse_double_quoted(s, line, col)?));
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Ok(Value::String(s[1..s.len() - 1].replace("''", "'")));
    }
    if s.starts_with('[') {
        return parse_flow_array(s, line, col);
    }
    if s.starts_with('{') {
        return parse_flow_map(s, line, col);
    }
    match s {
        "null" | "Null" | "NULL" | "~" => return Ok(Value::Null),
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        _ => {}
    }
    if let Ok(i) = s.parse::<i64>() {
        return Ok(Value::Number(Number::from(i)));
    }
    if s.contains('.')
        && let Ok(fv) = s.parse::<f64>()
        && let Some(num) = Number::from_f64(fv)
    {
        return Ok(Value::Number(num));
    }
    Ok(Value::String(s.to_string()))
}

/// Decodes a double-quoted YAML string with standard escape sequences.
fn parse_double_quoted(s: &str, line: usize, col: usize) -> Result<String, YamlError> {
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('/') => out.push('/'),
                Some(other) => {
                    return Err(YamlError::new(
                        line,
                        col,
                        format!("unsupported escape sequence '\\{other}'"),
                    ));
                }
                None => {
                    return Err(YamlError::new(line, col, "trailing backslash in string"));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Splits a flow-collection body on top-level commas outside quotes and nested brackets.
fn split_flow_items(body: &str, line: usize, col: usize) -> Result<Vec<String>, YamlError> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for (i, ch) in body.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' | '{' => depth += 1,
                ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let piece = body[start..i].trim();
                    if !piece.is_empty() {
                        items.push(piece.to_string());
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if in_single || in_double || depth != 0 {
        return Err(YamlError::new(line, col, "unterminated flow collection"));
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        items.push(tail.to_string());
    }
    Ok(items)
}

/// Parses a YAML flow sequence (`[a, b, c]`).
fn parse_flow_array(s: &str, line: usize, col: usize) -> Result<Value, YamlError> {
    if !s.ends_with(']') {
        return Err(YamlError::new(line, col, "unterminated flow array"));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::new();
    for item in split_flow_items(inner, line, col)? {
        out.push(parse_scalar(&item, line, col)?);
    }
    Ok(Value::Array(out))
}

/// Parses a YAML flow mapping (`{k: v, ...}`).
fn parse_flow_map(s: &str, line: usize, col: usize) -> Result<Value, YamlError> {
    if !s.ends_with('}') {
        return Err(YamlError::new(line, col, "unterminated flow mapping"));
    }
    let inner = &s[1..s.len() - 1];
    let mut map = Map::new();
    for entry in split_flow_items(inner, line, col)? {
        let (k, v) = split_mapping_entry(&entry, line, col)?.ok_or_else(|| {
            YamlError::new(line, col, format!("invalid flow mapping entry '{entry}'"))
        })?;
        map.insert(unquote_key(&k, line, col)?, parse_scalar(&v, line, col)?);
    }
    Ok(Value::Object(map))
}

/// Serializes a [`serde_json::Value`] into clean, human-readable block YAML.
///
/// Quotes strings that contain YAML syntax characters or start with wildcard
/// sigils so output always round-trips through [`parse_yaml`].
pub fn to_yaml(val: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(val, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Recursively renders a JSON value at the given indentation depth.
fn write_yaml_value(val: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&format_yaml_string(s)),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str("- ");
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        let mut iter = map.iter();
                        if let Some((fk, fv)) = iter.next() {
                            out.push_str(&format_yaml_key(fk));
                            write_map_rhs(fv, indent + 2, out);
                        }
                        for (k, v) in iter {
                            out.push('\n');
                            out.push_str(&" ".repeat(indent + 2));
                            out.push_str(&format_yaml_key(k));
                            write_map_rhs(v, indent + 2, out);
                        }
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push('\n');
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => write_yaml_value(item, indent + 2, out),
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str(&format_yaml_key(k));
                write_map_rhs(v, indent, out);
            }
        }
    }
}

/// Writes `: <value>` or `:\n<nested>` for a mapping entry.
fn write_map_rhs(v: &Value, key_indent: usize, out: &mut String) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            out.push_str(":\n");
            write_yaml_value(v, key_indent + 2, out);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push_str(":\n");
            write_yaml_value(v, key_indent + 2, out);
        }
        _ => {
            out.push_str(": ");
            write_yaml_value(v, key_indent + 2, out);
        }
    }
}

/// Quotes mapping keys only when they contain special YAML characters.
fn format_yaml_key(key: &str) -> String {
    if needs_quotes(key) {
        format_double_quoted(key)
    } else {
        key.to_string()
    }
}

/// Formats a scalar string, quoting when empty, numeric-like, boolean-like, or special.
fn format_yaml_string(s: &str) -> String {
    if needs_quotes(s) {
        format_double_quoted(s)
    } else {
        s.to_string()
    }
}

/// Returns true if a string must be double-quoted to remain a YAML string scalar.
fn needs_quotes(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if matches!(
        s,
        "true" | "false" | "True" | "False" | "TRUE" | "FALSE" | "null" | "Null" | "NULL" | "~"
    ) {
        return true;
    }
    if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
        return true;
    }
    let first = s.chars().next().unwrap_or(' ');
    if matches!(
        first,
        '*' | '&' | '!' | '[' | ']' | '{' | '}' | '>' | '|' | '%' | '@' | '`' | '\'' | '"' | '#'
    ) || first.is_whitespace()
    {
        return true;
    }
    s.ends_with(char::is_whitespace)
        || s.contains('\n')
        || s.contains('\r')
        || s.contains(": ")
        || s.contains(" #")
        || s.contains('"')
}

/// Encodes a string as a double-quoted YAML literal.
fn format_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_trip_openshell_agent_policy() {
        let sample = "\
version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /usr
network_policies:
  penguintech_cloud:
    name: penguintech-cloud
    endpoints:
      - host: \"*.penguintech.cloud\"
        port: 443
";
        let parsed = parse_yaml(sample).expect("parse openshell policy");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["filesystem_policy"]["include_workdir"], true);
        assert_eq!(
            parsed["network_policies"]["penguintech_cloud"]["endpoints"][0]["host"],
            "*.penguintech.cloud"
        );
        assert_eq!(
            parsed["network_policies"]["penguintech_cloud"]["endpoints"][0]["port"],
            443
        );
        let emitted = to_yaml(&parsed);
        let reparsed = parse_yaml(&emitted).expect("reparse emitted yaml");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn test_block_scalars_and_flow_collections() {
        let input = "\
name: demo
flags: [\"a\", 'b', true, 42]
meta: {k1: v1, k2: 2}
script: |
  #!/bin/sh
  echo \"hi\"
";
        let val = parse_yaml(input).expect("parse");
        assert_eq!(val["name"], "demo");
        assert_eq!(val["flags"][0], "a");
        assert_eq!(val["flags"][1], "b");
        assert_eq!(val["flags"][2], true);
        assert_eq!(val["flags"][3], 42);
        assert_eq!(val["meta"]["k1"], "v1");
        assert_eq!(val["meta"]["k2"], 2);
        assert_eq!(val["script"], "#!/bin/sh\necho \"hi\"\n");
    }

    #[test]
    fn test_rejects_tabs_and_reports_coords() {
        let err = parse_yaml("a:\n\tb: 1\n").expect_err("tab error");
        assert_eq!(err.line, 2);
        assert_eq!(err.column, 1);
        assert!(err.message.contains("tab"));
    }

    #[test]
    fn test_inline_comment_and_empty_doc() {
        assert_eq!(
            parse_yaml("# just a comment\n").expect("empty"),
            serde_json::json!({})
        );
        let val = parse_yaml("host: example.com # allowed\nurl: https://a.test/x#frag\n")
            .expect("comments");
        assert_eq!(val["host"], "example.com");
        assert_eq!(val["url"], "https://a.test/x#frag");
    }
}

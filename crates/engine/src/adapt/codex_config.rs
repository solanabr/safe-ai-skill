//! A line reader for the parts of a Codex `config.toml` that `doctor --codex` checks: the hooks
//! feature switch, the hooks' approval state (`[hooks.state."<key>"]`) and hooks defined in the
//! file (`[[hooks.<Event>]]` / `[[hooks.<Event>.hooks]]`).
//!
//! It reads table headers, array-of-table headers and `key = value` lines (bare, quoted and
//! dotted keys; basic and literal strings, booleans, integers, one-line inline tables). Arrays
//! and multi-line strings are skipped as [`Value::Other`], whatever lines they span. It is not a
//! TOML parser: a file it can't follow yields fewer items, never wrong ones for the keys above.

/// A value as far as the checks need it.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
    Other,
}

/// One item of the file, in order.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// A `[table]` (`array: false`) or `[[array.of.tables]]` header.
    Table { path: Vec<String>, array: bool },
    /// A key with its full path (the table's, then the key's; an inline table's keys are
    /// flattened under it).
    Pair { path: Vec<String>, value: Value },
}

/// The items of `text`, in order.
pub fn items(text: &str) -> Vec<Item> {
    let mut out = Vec::new();
    let mut table: Vec<String> = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[[") {
            if let Some((path, _)) = keys(rest).filter(|(_, r)| r.trim_start().starts_with("]]")) {
                table = path.clone();
                out.push(Item::Table { path, array: true });
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if let Some((path, _)) = keys(rest).filter(|(_, r)| r.trim_start().starts_with(']')) {
                table = path.clone();
                out.push(Item::Table { path, array: false });
            }
            continue;
        }
        let Some((key, rest)) = keys(line) else {
            continue;
        };
        let Some(raw) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let raw = raw.trim_start();
        let mut path = table.clone();
        path.extend(key);
        skip_continuation(raw, &mut lines);
        match inline_table(raw) {
            Some(pairs) => {
                for (k, v) in pairs {
                    let mut p = path.clone();
                    p.extend(k);
                    out.push(Item::Pair { path: p, value: v });
                }
            }
            None => out.push(Item::Pair {
                path,
                value: value(raw).map_or(Value::Other, |(v, _)| v),
            }),
        }
    }
    out
}

/// A dotted key at the start of `s` and the text after it.
fn keys(s: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = s.trim_start();
    loop {
        let (part, after) = match rest.chars().next()? {
            '"' => basic_string(&rest[1..])?,
            '\'' => {
                let end = rest[1..].find('\'')?;
                (rest[1..1 + end].to_string(), &rest[2 + end..])
            }
            _ => {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .unwrap_or(rest.len());
                if end == 0 {
                    return None;
                }
                (rest[..end].to_string(), &rest[end..])
            }
        };
        parts.push(part);
        let after = after.trim_start();
        match after.strip_prefix('.') {
            Some(more) => rest = more.trim_start(),
            None => return Some((parts, after)),
        }
    }
}

/// A basic string's content after its opening `"`, and the text after its closing one.
fn basic_string(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => {
                let (_, e) = chars.next()?;
                match e {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    '"' | '\\' => out.push(e),
                    'u' | 'U' => {
                        let n = if e == 'u' { 4 } else { 8 };
                        let hex: String = (0..n)
                            .filter_map(|_| chars.next().map(|(_, h)| h))
                            .collect();
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
    }
    None
}

/// A scalar value at the start of `s` and the text after it.
fn value(s: &str) -> Option<(Value, &str)> {
    if s.starts_with("\"\"\"") || s.starts_with("'''") {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let (text, after) = basic_string(rest)?;
        return Some((Value::Str(text), after));
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let end = rest.find('\'')?;
        return Some((Value::Str(rest[..end].to_string()), &rest[end + 1..]));
    }
    let end = s
        .find(|c: char| c.is_whitespace() || c == ',' || c == '}' || c == '#')
        .unwrap_or(s.len());
    let word = &s[..end];
    let v = match word {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => word
            .replace('_', "")
            .parse::<i64>()
            .map_or(Value::Other, Value::Int),
    };
    Some((v, &s[end..]))
}

/// The pairs of a one-line inline table (`{ a = 1, b.c = "x" }`) at the start of `s`.
fn inline_table(s: &str) -> Option<Vec<(Vec<String>, Value)>> {
    let mut rest = s.strip_prefix('{')?.trim_start();
    let mut pairs = Vec::new();
    loop {
        if let Some(after) = rest.strip_prefix('}') {
            let _ = after;
            return Some(pairs);
        }
        let (key, after) = keys(rest)?;
        let after = after.trim_start().strip_prefix('=')?.trim_start();
        let (v, after) = match after.chars().next()? {
            '[' | '{' => return None,
            _ => value(after)?,
        };
        pairs.push((key, v));
        rest = after.trim_start();
        if let Some(more) = rest.strip_prefix(',') {
            rest = more.trim_start();
        }
    }
}

/// Skip the lines a value that began on this line spans: a multi-line string, or an array
/// (or inline table) whose brackets close later.
fn skip_continuation<'a>(raw: &str, lines: &mut impl Iterator<Item = &'a str>) {
    for quote in ["\"\"\"", "'''"] {
        if let Some(rest) = raw.strip_prefix(quote) {
            if !rest.contains(quote) {
                for line in lines.by_ref() {
                    if line.contains(quote) {
                        break;
                    }
                }
            }
            return;
        }
    }
    if !(raw.starts_with('[') || raw.starts_with('{')) {
        return;
    }
    let mut depth = bracket_depth(raw, 0);
    while depth > 0 {
        let Some(line) = lines.next() else {
            return;
        };
        depth = bracket_depth(line, depth);
    }
}

/// `depth` after the brackets of `line`, outside strings and comments.
fn bracket_depth(line: &str, mut depth: i32) -> i32 {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                '#' => break,
                _ => {}
            },
        }
    }
    depth
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(path: &[&str], value: Value) -> Item {
        Item::Pair {
            path: path.iter().map(|s| s.to_string()).collect(),
            value,
        }
    }

    #[test]
    fn headers_keys_and_values() {
        let text = "model = \"gpt-5\" # comment\n\
                    features.hooks = false\n\
                    [features]\nhooks = false\ncodex_hooks=true\n\
                    [hooks.state.\"/h/.codex/hooks.json:pre_tool_use:0:1\"]\n\
                    trusted_hash = 'sha256:x'\nenabled = false\n\
                    [[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n\
                    [[hooks.PreToolUse.hooks]]\ntype = \"command\"\n\
                    command = \"/b/safe-ai-skill adapt codex gate-bash || printf '%s\\\\n' x\"\n\
                    timeout = 20\n";
        let got = items(text);
        assert!(got.contains(&pair(&["model"], Value::Str("gpt-5".into()))));
        assert!(got.contains(&pair(&["features", "hooks"], Value::Bool(false))));
        assert!(got.contains(&pair(&["features", "codex_hooks"], Value::Bool(true))));
        let key = "/h/.codex/hooks.json:pre_tool_use:0:1";
        assert!(got.contains(&pair(
            &["hooks", "state", key, "trusted_hash"],
            Value::Str("sha256:x".into())
        )));
        assert!(got.contains(&pair(
            &["hooks", "state", key, "enabled"],
            Value::Bool(false)
        )));
        assert!(got.contains(&Item::Table {
            path: vec!["hooks".into(), "PreToolUse".into(), "hooks".into()],
            array: true
        }));
        assert!(got.contains(&pair(
            &["hooks", "PreToolUse", "hooks", "command"],
            Value::Str("/b/safe-ai-skill adapt codex gate-bash || printf '%s\\n' x".into())
        )));
        assert!(got.contains(&pair(
            &["hooks", "PreToolUse", "hooks", "timeout"],
            Value::Int(20)
        )));
    }

    #[test]
    fn inline_tables_are_flattened() {
        let got = items("features = { hooks = false, other = \"x\" }\n");
        assert!(got.contains(&pair(&["features", "hooks"], Value::Bool(false))));
        let got = items("[hooks.state]\n\"k:pre_tool_use:0:0\" = { enabled = false }\n");
        assert!(got.contains(&pair(
            &["hooks", "state", "k:pre_tool_use:0:0", "enabled"],
            Value::Bool(false)
        )));
    }

    #[test]
    fn multi_line_values_are_skipped_whole() {
        let text = "notes = \"\"\"\n[features]\nhooks = false\n\"\"\"\n\
                    list = [\n  \"[features]\",\n  \"hooks = false\",\n]\nafter = 1\n";
        let got = items(text);
        assert!(!got
            .iter()
            .any(|i| matches!(i, Item::Pair { path, .. } if path.len() > 1)));
        assert!(got.contains(&pair(&["after"], Value::Int(1))));
    }
}

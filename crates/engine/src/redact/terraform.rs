//! What `terraform output` prints. With the name of one output (`-raw`, `-json` or neither) it prints that
//! value alone, with nothing that says it is sensitive: it is blanked whole when the name is that of a
//! secret ([`is_secret_value`], as in a dump) or the project marks the output `sensitive = true`.
//! `terraform output -json` prints every output with its `"sensitive"` mark: those values are blanked, and
//! so are the values of secret names. A plain path stays, whatever the name or the mark.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::literal::{is_plain_path, is_secret_value, Source};
use super::{command_words, Link, ENV_MARKER};

/// Most `.tf` files of a directory read for the mark, and the largest read.
const MAX_FILES: usize = 64;
const MAX_FILE: u64 = 1024 * 1024;

/// The Bash `response` with what `command` printed blanked, when it is a `terraform output` that
/// printed a secret. `cwd` is the hook's; the config is looked for there and in the directory a
/// leading `cd DIR &&` or `-chdir=DIR` names.
pub(super) fn blank_output(command: &str, response: &Value, cwd: &Path) -> Option<Value> {
    let output = read_command(command)?;
    let stdout = response.get("stdout")?.as_str()?;
    let blanked = match &output.name {
        Some(name) => blank_value(stdout, name, || marked_sensitive(&output.dirs(cwd), name))?,
        None if output.json => blank_json(stdout)?,
        None => return None,
    };
    let mut response = response.clone();
    response["stdout"] = Value::String(blanked);
    Some(response)
}

/// A `terraform output` command line.
#[derive(Debug, PartialEq, Eq)]
struct Output {
    /// The output it prints, if one.
    name: Option<String>,
    json: bool,
    /// The directory of a leading `cd DIR &&` and of `-chdir=DIR`.
    cd: Option<String>,
    chdir: Option<String>,
}

impl Output {
    /// The directories the config can be in.
    fn dirs(&self, cwd: &Path) -> Vec<PathBuf> {
        let mut bases = vec![cwd.to_path_buf()];
        bases.extend(self.cd.iter().map(|dir| cwd.join(dir)));
        let mut dirs: Vec<PathBuf> = match &self.chdir {
            Some(chdir) => bases.iter().map(|base| base.join(chdir)).collect(),
            None => bases,
        };
        dirs.dedup();
        dirs
    }
}

/// Read `command` as `[cd DIR &&] terraform [-chdir=DIR] output [options] [NAME]`, with nothing after it.
fn read_command(command: &str) -> Option<Output> {
    let stages = command_words(command)?;
    let (cd, stages) = match stages.split_first()? {
        ((words, Link::And), rest) => match words.as_slice() {
            [cd, dir] if cd == "cd" && !dir.starts_with('-') => (Some(dir.clone()), rest),
            _ => return None,
        },
        _ => (None, stages.as_slice()),
    };
    let [(words, Link::End)] = stages else {
        return None;
    };
    let (program, args) = words.split_first()?;
    if program.rsplit('/').next() != Some("terraform") {
        return None;
    }
    let mut args = args.iter();
    let mut chdir = None;
    loop {
        let arg = args.next()?;
        if arg == "output" {
            break;
        }
        chdir = Some(arg.strip_prefix("-chdir=")?.to_string());
    }
    let mut output = Output {
        name: None,
        json: false,
        cd,
        chdir,
    };
    for arg in args {
        match arg.as_str() {
            "-json" | "--json" => output.json = true,
            "-raw" | "--raw" | "-no-color" | "--no-color" => {}
            option if option.starts_with("-state=") || option.starts_with("--state=") => {}
            name if !name.starts_with('-') && output.name.is_none() => {
                output.name = Some(name.to_string());
            }
            _ => return None,
        }
    }
    Some(output)
}

/// `stdout` blanked when the value it holds is a secret: under the name of one, or `sensitive`.
fn blank_value(stdout: &str, name: &str, sensitive: impl FnOnce() -> bool) -> Option<String> {
    let value = stdout.trim();
    // `terraform output NAME` and `-json NAME` quote a string.
    let text = match serde_json::from_str::<Value>(value) {
        Ok(Value::String(text)) => text,
        _ => value.to_string(),
    };
    if text.is_empty() || is_plain_path(&text) {
        return None;
    }
    if !is_secret_value(name, &text, Source::Environment) && !sensitive() {
        return None;
    }
    let start = stdout.len() - stdout.trim_start().len();
    let end = stdout.trim_end().len();
    Some(format!(
        "{}{ENV_MARKER}{}",
        &stdout[..start],
        &stdout[end..]
    ))
}

/// The output of `terraform output -json` with the value of each output marked `"sensitive": true` or
/// named as a secret blanked.
fn blank_json(stdout: &str) -> Option<String> {
    let Ok(Value::Object(mut outputs)) = serde_json::from_str::<Value>(stdout) else {
        return None;
    };
    let mut changed = false;
    for (name, output) in outputs.iter_mut() {
        let Some(value) = output.get("value") else {
            continue;
        };
        let text = match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        let marked = output.get("sensitive") == Some(&Value::Bool(true));
        let secret = marked || is_secret_value(name, &text, Source::Environment);
        if secret && !text.is_empty() && !is_plain_path(&text) {
            output["value"] = Value::String(ENV_MARKER.to_string());
            changed = true;
        }
    }
    if !changed {
        return None;
    }
    let mut out = serde_json::to_string_pretty(&outputs).ok()?;
    out.push_str(&stdout[stdout.trim_end().len()..]);
    Some(out)
}

/// Whether a `.tf` file in one of `dirs` marks the output `name` `sensitive = true`.
fn marked_sensitive(dirs: &[PathBuf], name: &str) -> bool {
    dirs.iter().any(|dir| {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        entries
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tf"))
            .take(MAX_FILES)
            .filter(|entry| {
                entry
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE)
            })
            .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
            .any(|config| marks_sensitive(&config, name))
    })
}

/// Whether the HCL `config` declares `output "<name>"` with `sensitive = true` among its arguments.
fn marks_sensitive(config: &str, name: &str) -> bool {
    let mut from = 0;
    while let Some(found) = config[from..].find("output") {
        let at = from + found;
        from = at + "output".len();
        let line = config[..at].rsplit('\n').next().unwrap_or_default();
        if !line.trim().is_empty() {
            continue;
        }
        let rest = config[from..].trim_start_matches([' ', '\t']);
        let label = rest
            .strip_prefix('"')
            .and_then(|r| r.strip_prefix(name))
            .and_then(|r| r.strip_prefix('"'));
        let body = label.and_then(|r| r.trim_start_matches([' ', '\t']).strip_prefix('{'));
        if let Some(body) = body {
            return sets_sensitive(body);
        }
    }
    false
}

/// Whether the block whose body starts `body` (past its `{`) sets `sensitive = true` among its own
/// arguments. Strings, interpolations, comments, heredocs and nested blocks are skipped.
fn sets_sensitive(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut depth = 1usize;
    let mut starts = true;
    let mut i = 0;
    while i < bytes.len() {
        let rest = &body[i..];
        match bytes[i] {
            b'\n' => starts = true,
            b' ' | b'\t' | b'\r' => {}
            b'"' => {
                i = string_end(bytes, i);
                starts = false;
                continue;
            }
            // Each ends before the line break that follows it, which starts the next argument.
            b'#' => {
                i = line_end(bytes, i);
                continue;
            }
            b'/' if rest.starts_with("//") => {
                i = line_end(bytes, i);
                continue;
            }
            b'/' if rest.starts_with("/*") => {
                i = rest.find("*/").map_or(bytes.len(), |e| i + e + 2);
                continue;
            }
            b'<' if rest.starts_with("<<") => {
                i = heredoc_end(body, i);
                continue;
            }
            b'{' | b'[' | b'(' => {
                depth += 1;
                starts = true;
            }
            b'}' | b']' | b')' => {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            }
            _ => {
                if starts && depth == 1 && sets_true(rest) {
                    return true;
                }
                starts = false;
                let word = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                i += word.max(rest.chars().next().map_or(1, char::len_utf8));
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Whether `text` starts with `sensitive = true`.
fn sets_true(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("sensitive") else {
        return false;
    };
    let value = rest
        .trim_start_matches([' ', '\t'])
        .strip_prefix('=')
        .map(|v| v.trim_start_matches([' ', '\t']));
    value.is_some_and(|v| {
        v.strip_prefix("true").is_some_and(|after| {
            !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

/// Where the line at `at` ends (its `\n`).
fn line_end(bytes: &[u8], at: usize) -> usize {
    bytes[at..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(bytes.len(), |n| at + n)
}

/// Past the string whose quote is at `at`: its closing quote, past escapes and the braces of `${…}`, or
/// the end of its line.
fn string_end(bytes: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    let mut braces = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => return i,
            b'\\' => i += 1,
            b'$' | b'%' if bytes.get(i + 1) == Some(&b'{') => {
                braces += 1;
                i += 1;
            }
            b'}' if braces > 0 => braces -= 1,
            b'"' if braces == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// Past the heredoc that opens at `at` (`<<EOT` or `<<-EOT`): the end of the line that holds its marker
/// alone.
fn heredoc_end(body: &str, at: usize) -> usize {
    let rest = &body[at + 2..];
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    let len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let marker = &rest[..len];
    if marker.is_empty() {
        return at + 2;
    }
    let mut line = line_end(body.as_bytes(), at);
    while line < body.len() {
        let next = line_end(body.as_bytes(), line + 1);
        if body[line + 1..next].trim() == marker {
            return next;
        }
        line = next;
    }
    body.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let read = |c: &str| read_command(c).map(|o| (o.name, o.json, o.cd, o.chdir));
        let some = |s: &str| Some(s.to_string());
        assert_eq!(
            read("terraform output -raw db"),
            Some((some("db"), false, None, None))
        );
        assert_eq!(
            read("terraform output -json"),
            Some((None, true, None, None))
        );
        assert_eq!(
            read("cd infra && /usr/bin/terraform -chdir=prod output -no-color db 2>/dev/null"),
            Some((some("db"), false, some("infra"), some("prod")))
        );
        for line in [
            "terraform output -raw db | wc -c",
            "terraform output -raw db > pw",
            "terraform output a b",
            "terraform output -raw -x db",
            "terraform plan",
            "terraform -v output db",
            "cd a && cd b && terraform output db",
            "terraform output -raw db && echo",
            "tf output -raw db",
        ] {
            assert_eq!(read(line), None, "{line}");
        }
    }

    #[test]
    fn sensitive_outputs_in_a_config() {
        let config = r#"
output "a" {
  value = "${x}" # }
  sensitive = true
}
output "b" {
  value = <<-EOT
    sensitive = true
  EOT
  # sensitive = true
  // sensitive = true
  /* sensitive = true */
  sensitive = false
}
output "c" {
  value = { sensitive = true }
  precondition {
    condition = true
    sensitive = true
  }
}
output "d" { sensitive   =   true }
output "e" {
  value = "}"
  sensitive = truest
}
  output "f" {
    description = "a \"quoted\" {brace} and ${lookup(var.m, "k")}"
    sensitive = true
  }
"#;
        for (name, want) in [
            ("a", true),
            ("b", false),
            ("c", false),
            ("d", true),
            ("e", false),
            ("f", true),
            ("g", false),
        ] {
            assert_eq!(marks_sensitive(config, name), want, "{name}");
        }
        assert!(!marks_sensitive("x = 1\noutput \"a\" {", "a"));
        assert!(!marks_sensitive("output \"a\" {\n  value = <<EOT\n", "a"));
        assert!(!marks_sensitive("output \"a\" {\n  value = \"", "a"));
        // Configs built at random from its pieces and multi-byte characters: no panic.
        const PIECES: &[&str] = &[
            "output \"a\" {",
            "sensitive = true",
            "<<-EOT\n",
            "<<",
            "EOT",
            "\"${",
            "%{",
            "\"",
            "\\",
            "}",
            "{",
            "]",
            "(",
            "#",
            "//",
            "/*",
            "*/",
            "\n",
            " ",
            "\u{e9}",
            "\u{20ac}",
            "x",
        ];
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 40) as usize;
            let config: String = (0..len)
                .map(|_| PIECES[(next() % PIECES.len() as u64) as usize])
                .collect();
            let _ = marks_sensitive(&config, "a");
        }
    }

    #[test]
    fn values_and_json() {
        let never = || false;
        assert_eq!(
            blank_value("Xk2)9vLqZ8\n", "db_password", never).as_deref(),
            Some("***REDACTED:env***\n")
        );
        assert_eq!(
            blank_value("\"hunter\"\n", "admin_password", never).as_deref(),
            Some("***REDACTED:env***\n")
        );
        assert_eq!(
            blank_value("1.2.3.4", "ip", || true).as_deref(),
            Some("***REDACTED:env***")
        );
        assert_eq!(blank_value("1.2.3.4", "ip", never), None);
        assert_eq!(blank_value("/home/a/.ssh/id", "private_key", || true), None);
        assert_eq!(blank_value("  \n", "db_password", || true), None);
        let json = "{\n  \"a\": {\n    \"sensitive\": true,\n    \"type\": [\"list\", \"string\"],\n    \"value\": [\"x1\", \"y2\"]\n  },\n  \"b\": {\n    \"sensitive\": false,\n    \"type\": \"string\",\n    \"value\": \"z\"\n  }\n}\n";
        let out = blank_json(json).unwrap_or_default();
        assert!(
            out.contains("\"value\": \"***REDACTED:env***\"") && out.contains("\"value\": \"z\""),
            "{out}"
        );
        assert!(out.ends_with("}\n"), "{out}");
        assert_eq!(
            blank_json("{\"b\": {\"sensitive\": false, \"value\": \"z\"}}"),
            None
        );
        assert_eq!(blank_json("Warning: no outputs"), None);
    }
}

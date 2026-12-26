//! Writes over a Solana keypair that is there: `open(p, 'w')`, `fs.writeFileSync(p, …)`, `> p`. What the
//! file held cannot be had back, whatever the call is named, so the path is not only told there (decision
//! 432). A keypair written where none is, or only where the code found none, is ordinary work.

use std::ops::Range;
use std::path::{Path, PathBuf};

use super::discovery::Kind;
use super::source::is_name;
use super::wrappers::{expression_end, matching};
use crate::context::shell;

/// Whether the file `path` names, from one of `folders` or in a home, is there and a Solana keypair, by its
/// name or by what it holds ([`crate::gates::wipe::named_keypair`]).
pub(super) fn is_a_key_there(path: &str, folders: &[PathBuf]) -> bool {
    let in_home = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|home| path.strip_prefix(home));
    // What a file holds is read only while this lives.
    let _keypairs = crate::gates::wipe::NamedKeypairs::enter(None);
    let named = super::is_keypair(path);
    // `x.js/../k/id.json` starts from the script itself ([`super::programs::SCRIPT`]).
    let there = |path: &Path| {
        let path = crate::adapt::lexical(path);
        crate::localfs::exists(&path) && (named || crate::gates::wipe::named_keypair(&path))
    };
    match in_home {
        Some(rest) => {
            let homes = crate::gates::credpaths::home_dirs();
            homes.iter().any(|home| there(&home.join(rest)))
        }
        None => folders.iter().any(|dir| there(&dir.join(path))),
    }
}

/// The keypair that shell `line`, run in `dir`, writes over by a redirect: `echo x > p`, `cat > p <<E`.
pub(super) fn redirected_over(line: &str, dir: &Path) -> Option<String> {
    if !line.contains('>') {
        return None;
    }
    let parsed = shell::parse(line);
    let folders = [dir.to_path_buf()];
    let mut files = parsed.output_files.iter();
    files.find(|file| is_a_key_there(file, &folders)).cloned()
}

/// Whether shell `line`, with the lines `before` it, runs only where the file `path` is missing:
/// `[ -f p ] || …`, `[ ! -f p ] && …`, or in the block of an `if [ ! -f p ]`.
pub(super) fn shell_where_missing<'a>(
    line: &str,
    before: impl DoubleEndedIterator<Item = &'a str>,
    path: &str,
) -> bool {
    let test = |line: &str, not: bool| {
        let bare: String = line.chars().filter(|c| !matches!(c, '"' | '\'')).collect();
        ["-f", "-e", "-s"].iter().any(|flag| {
            let asked = match not {
                true => format!("! {flag} {path} ]"),
                false => format!("[ {flag} {path} ]"),
            };
            bare.contains(&asked)
        })
    };
    if (test(line, false) && line.contains("||")) || (test(line, true) && line.contains("&&")) {
        return true;
    }
    if test(line, true) && line.trim_start().starts_with("if ") {
        return true;
    }
    for line in before.rev() {
        let start = line.trim_start();
        if start.starts_with("fi") || start.starts_with("else") {
            return false;
        }
        if start.starts_with("if ") {
            return test(line, true);
        }
    }
    false
}

/// Whether the write at `at` of `code`, to the file its argument `path` names as the code spells it, runs
/// only where the code found no such file: `if not os.path.exists(p): …`, `if (!fs.existsSync(p)) …`, in the
/// `else` of a check, or after a check whose block leaves (`if (fs.existsSync(p)) return load(p);`).
pub(super) fn only_where_missing(code: &str, kind: Kind, path: &str, at: usize) -> bool {
    const CHECKS: &[&str] = &["existsSync(", "exists(", "lexists(", "isfile(", "is_file("];
    let python = kind == Kind::Python;
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
    let path = path.trim();
    let checks = CHECKS.iter().flat_map(|name| {
        code.match_indices(name)
            .map(|(found, _)| (found, found + name.len() - 1))
    });
    checks
        .filter(|(found, _)| *found < at)
        .any(|(found, open)| {
            let Some(close) = matching(code, open) else {
                return false;
            };
            let start = found - (code[..found].len() - code[..found].trim_end_matches(part).len());
            let asked = code[open + 1..close].trim();
            // `p.exists()`
            let of_it =
                asked.is_empty() && is_name(path) && code[start..found] == format!("{path}.");
            if asked != path && !of_it {
                return false;
            }
            let before = code[..start].trim_end();
            let negated = before
                .strip_suffix('!')
                .or_else(|| before.strip_suffix("not"));
            let lead = negated.unwrap_or(before).trim_end();
            // `fs.existsSync(p) || fs.writeFileSync(p, …)`
            let after = code[close + 1..].trim_start();
            let joined = match negated {
                Some(_) => after.starts_with("&&"),
                None => after.starts_with("||"),
            };
            if joined && at < expression_end(code, close + 1) {
                return true;
            }
            let blocks = match python {
                true => python_blocks(code, lead, close),
                false => node_blocks(code, lead),
            };
            let Some((then, other, end)) = blocks else {
                return false;
            };
            match negated {
                Some(_) => then.contains(&at),
                None => {
                    let leaves = ["return", "exit", "throw", "raise", "continue", "break"];
                    let left = super::source::has_word(&code[then.clone()], &leaves);
                    other.is_some_and(|other| other.contains(&at))
                        || (left && at > then.end && at < end)
                }
            }
        })
}

/// What an `if` runs, what its `else` does, and where the block it stands in ends.
type Blocks = (Range<usize>, Option<Range<usize>>, usize);

/// The blocks of the Python `if` that `lead` ends with, whose check closes at `close`.
fn python_blocks(code: &str, lead: &str, close: usize) -> Option<Blocks> {
    if !lead.ends_with("if") {
        return None;
    }
    let line = lead.rfind('\n').map_or(0, |i| i + 1);
    let indent = |text: &str| text.len() - text.trim_start_matches([' ', '\t']).len();
    let depth = indent(&code[line..]);
    let colon = close + code[close..].find(':')?;
    let line_end = |from: usize| code[from..].find('\n').map_or(code.len(), |i| from + i);
    // `if a or not os.path.exists(p):` may run where it is there.
    if code[line..colon].contains(" or ") {
        return None;
    }
    // Where the lines after `from` that are indented deeper than `depth` end; with `same`, as deep.
    let block = |from: usize, same: bool| {
        let mut end = line_end(from);
        while end < code.len() {
            let next = &code[end + 1..line_end(end + 1)];
            let inside = indent(next) > depth || (same && indent(next) == depth);
            if !inside && !next.trim().is_empty() {
                break;
            }
            end = line_end(end + 1);
        }
        end
    };
    let then = colon + 1..block(colon, false);
    let next = (then.end + 1).min(code.len());
    let other = code[next..].trim_start_matches([' ', '\t']);
    let other = other.starts_with("else").then(|| next..block(next, false));
    let end = block(next.min(line_end(colon)), true);
    Some((then, other, end))
}

/// The blocks of the Node `if` that `lead` ends with, its `(` last.
fn node_blocks(code: &str, lead: &str) -> Option<Blocks> {
    let head = lead.strip_suffix('(')?;
    if !head.trim_end().ends_with("if") {
        return None;
    }
    let close = matching(code, head.len())?;
    if code[head.len()..close].contains("||") {
        return None;
    }
    // The block or the one statement that starts after `from`.
    let block = |from: usize| {
        let start = from + (code[from..].len() - code[from..].trim_start().len());
        match code[start..].starts_with('{') {
            true => matching(code, start).map(|end| start..end + 1),
            false => Some(start..(expression_end(code, start) + 1).min(code.len())),
        }
    };
    let then = block(close + 1)?;
    let rest = code[then.end..].trim_start();
    let other = match rest.strip_prefix("else") {
        Some(rest) => block(code.len() - rest.len()),
        None => None,
    };
    // The block the `if` stands in ends with the first bracket that closes without opening.
    let mut depth = 0usize;
    let mut end = code.len();
    for (at, c) in code[then.end..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => {
                end = then.end + at;
                break;
            }
            '}' => depth -= 1,
            _ => {}
        }
    }
    Some((then, other, end))
}

/// The programs that hand on, or put in a container, a folder they are given.
const HANDS_ON: &[&str] = &[
    "docker", "podman", "nerdctl", "tar", "zip", "cp", "rsync", "scp", "ditto",
];

/// What a shell `line` does with the folder of the Solana wallet, or its keypair, in a script: a mount in a
/// container (`docker run -v ~/.config/solana:/k …`), an archive or a copy of it.
pub(super) fn hands_on_the_folder(line: &str) -> Option<String> {
    if !line.contains(".config/solana") {
        return None;
    }
    let parsed = shell::parse(line);
    parsed.commands.iter().find_map(|cmd| {
        let program = cmd.program();
        if !HANDS_ON.contains(&program.as_str()) {
            return None;
        }
        let container = matches!(program.as_str(), "docker" | "podman" | "nerdctl");
        let words = &cmd.words[1..];
        let unpacks = program == "tar"
            && words.first().is_some_and(|word| {
                word.text == "--extract"
                    || (!word.text.starts_with("--") && word.text.contains('x'))
            });
        // What a copy goes to is not handed on.
        let given = match program.as_str() {
            _ if unpacks => &[],
            "cp" | "rsync" | "scp" | "ditto" => &words[..words.len().saturating_sub(1)],
            _ => words,
        };
        let named = given.iter().find(|word| {
            let Some((_, rest)) = word.text.split_once(".config/solana") else {
                return false;
            };
            let end = rest.find([':', ',']).unwrap_or(rest.len());
            // A mount has the place in the container after it.
            let mounted = !container || end < rest.len();
            let inner = rest[..end].trim_matches('/');
            mounted
                && (matches!(inner, "" | "*")
                    || super::is_keypair(&word.text[..word.text.len() - (rest.len() - end)])
                        && inner.ends_with(".json"))
        })?;
        let what = match container {
            true => "gives a container",
            false => "copies or archives",
        };
        let shown = named
            .text
            .split([':', ','])
            .find(|part| part.contains(".config/solana"));
        let shown = shown.map(|part| part.rsplit('=').next().unwrap_or(part));
        Some(format!(
            "it {what} `{}`, which holds the key of the Solana wallet",
            shown.unwrap_or(&named.text)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::{hands_on_the_folder, only_where_missing, shell_where_missing, Kind};

    fn guarded(code: &str, kind: Kind) -> bool {
        let at = code.find("WRITE").unwrap();
        only_where_missing(code, kind, "p", at)
    }

    #[test]
    fn a_write_only_where_the_file_is_missing() {
        for code in [
            "if not os.path.exists(p):\n    k = new()\n    WRITE\n",
            "if not p.exists(): WRITE\n",
            "if os.path.isfile(p):\n    k = load(p)\nelse:\n    k = new()\n    WRITE\n",
            "def key(p):\n    if os.path.exists(p):\n        return load(p)\n    k = new()\n    WRITE\n    return k\n",
        ] {
            assert!(guarded(code, Kind::Python), "{code}");
        }
        for code in [
            "if (!fs.existsSync(p)) WRITE;\n",
            "if (!fs.existsSync(p)) {\n  const k = f();\n  WRITE;\n}\n",
            "if (fs.existsSync(p)) { k = load(p); } else { k = f(); WRITE; }\n",
            "function key(p) { if (fs.existsSync(p)) return load(p); const k = f(); WRITE; return k; }\n",
            "fs.existsSync(p) || WRITE;\n",
            "!existsSync(p) && WRITE;\n",
        ] {
            assert!(guarded(code, Kind::Node), "{code}");
        }
        for code in [
            "if not os.path.exists(p):\n    make(p)\nWRITE\n",
            "if os.path.exists(p):\n    WRITE\n",
            "if not os.path.exists(q):\n    WRITE\n",
            "if force or not os.path.exists(p):\n    WRITE\n",
            "def key(p):\n    if os.path.exists(p):\n        return load(p)\nWRITE\n",
            "print(os.path.exists(p))\nWRITE\n",
        ] {
            assert!(!guarded(code, Kind::Python), "{code}");
        }
        for code in [
            "if (!fs.existsSync(p)) { f(); }\nWRITE;\n",
            "if (fs.existsSync(p)) WRITE;\n",
            "if (force || !fs.existsSync(p)) WRITE;\n",
            "function a() { if (fs.existsSync(p)) return; }\nWRITE;\n",
            "console.log(fs.existsSync(p));\nWRITE;\n",
        ] {
            assert!(!guarded(code, Kind::Node), "{code}");
        }
    }

    #[test]
    fn a_shell_line_only_where_the_file_is_missing() {
        let missing = |lines: &[&str]| {
            let (line, before) = lines.split_last().unwrap();
            shell_where_missing(line, before.iter().copied(), "k/a-keypair.json")
        };
        assert!(missing(&[
            "[ -f k/a-keypair.json ] || echo x > k/a-keypair.json"
        ]));
        assert!(missing(&[
            "[ ! -e \"k/a-keypair.json\" ] && echo x > k/a-keypair.json"
        ]));
        assert!(missing(&[
            "if [ ! -f k/a-keypair.json ]; then",
            "echo x > k/a-keypair.json"
        ]));
        assert!(!missing(&[
            "if [ -f k/a-keypair.json ]; then",
            "echo x > k/a-keypair.json"
        ]));
        assert!(!missing(&[
            "if [ ! -f k/a-keypair.json ]; then",
            "ls",
            "fi",
            "echo x > k/a-keypair.json"
        ]));
        assert!(!missing(&[
            "[ -f k/a-keypair.json ] && echo x > k/a-keypair.json"
        ]));
    }

    #[test]
    fn the_wallets_folder_handed_on() {
        for line in [
            "docker run -v ~/.config/solana:/k alpine sh",
            "docker run --rm -v \"$HOME/.config/solana:/root/.config/solana\" img anchor deploy",
            "podman run --mount type=bind,source=$HOME/.config/solana,target=/k alpine sh",
            "docker run -v ~/.config/solana/id.json:/k:ro alpine sh",
            "tar czf b.tgz ~/.config/solana",
            "cp -R ~/.config/solana \"$B\"",
        ] {
            assert!(hands_on_the_folder(line).is_some(), "{line}");
        }
        for line in [
            "docker run -v \"$PWD:/app\" node:20 npm test",
            "docker run -v ~/.config/solana/cli:/k alpine sh",
            "docker exec app ls /root/.config/solana",
            "tar xzf b.tgz -C ~/.config/solana",
            "cp b.json ~/.config/solana/",
            "mkdir -p ~/.config/solana",
            "export D=~/.config/solana",
        ] {
            assert!(hands_on_the_folder(line).is_none(), "{line}");
        }
    }
}

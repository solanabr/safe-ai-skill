//! Writes over a Solana keypair that is there: `open(p, 'w')`, `fs.writeFileSync(p, …)`, `> p`. What the
//! file held cannot be had back, whatever the call is named, so the path is not only told there (decision
//! 432). A keypair written where none is, or only where the code found none, is ordinary work.

use std::ops::Range;
use std::path::{Path, PathBuf};

use super::discovery::Kind;
use super::key_use::{last_name, loads_a_keypair, PASSES};
use super::source::is_name;
use super::wrappers::{expression_end, matching};
use crate::context::shell;
use crate::gates::envread::calls;

/// Whether the file `path` names, from one of `folders` or in a home, is there and a Solana keypair, by its
/// name or by what it holds ([`crate::gates::wipe::named_keypair`]).
pub(super) fn is_a_key_there(path: &str, folders: &[PathBuf]) -> bool {
    // What a file holds is read only while this lives.
    let _keypairs = crate::gates::wipe::NamedKeypairs::enter(None);
    // The CLI's config lies below the wallet's folder and is no key, unless a link of its name leads to one.
    let config = crate::gates::secretpath::is_cli_config(path);
    let named = super::is_keypair(path) && !config;
    let mut places = places_of(path, folders).into_iter();
    places.any(|path| named || crate::gates::wipe::named_keypair(&path))
}

/// Whether a file that is there which `path` names, from the folder `dir` or in a home, holds a Solana
/// keypair, whatever it is called.
pub(super) fn holds_a_key(path: &str, dir: &Path) -> bool {
    let _keypairs = crate::gates::wipe::NamedKeypairs::enter(None);
    let mut places = places_of(path, &[dir.to_path_buf()]).into_iter();
    places.any(|path| crate::gates::wipe::named_keypair(&path))
}

/// The files that are there which `path` names, from each of `folders` or in each home.
fn places_of(path: &str, folders: &[PathBuf]) -> Vec<PathBuf> {
    let in_home = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|home| path.strip_prefix(home));
    let places: Vec<PathBuf> = match in_home {
        Some(rest) => {
            let homes = crate::gates::credpaths::home_dirs();
            homes.iter().map(|home| home.join(rest)).collect()
        }
        None => folders.iter().map(|dir| dir.join(path)).collect(),
    };
    // `x.js/../k/id.json` starts from the script itself ([`super::programs::SCRIPT`]).
    let places = places.iter().map(|path| crate::adapt::lexical(path));
    places.filter(|path| crate::localfs::exists(path)).collect()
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
    let depth = indent(&code[line..]);
    let colon = close + code[close..].find(':')?;
    // `if a or not os.path.exists(p):` may run where it is there.
    if code[line..colon].contains(" or ") {
        return None;
    }
    let then = colon + 1..indented_end(code, colon, depth);
    let next = (then.end + 1).min(code.len());
    let other = code[next..].trim_start_matches([' ', '\t']);
    let other = other
        .starts_with("else")
        .then(|| next..indented_end(code, next, depth));
    let from = next.min(line_end(code, colon));
    // The lines that are as deep are in the same block as the `if`.
    let end = match depth.checked_sub(1) {
        Some(above) => indented_end(code, from, above),
        None => code.len(),
    };
    Some((then, other, end))
}

/// How far the first line of Python `text` is indented.
fn indent(text: &str) -> usize {
    text.len() - text.trim_start_matches([' ', '\t']).len()
}

/// Where the line of `code` that holds `from` ends.
fn line_end(code: &str, from: usize) -> usize {
    code[from..].find('\n').map_or(code.len(), |i| from + i)
}

/// Where the lines of Python `code` after the one of `from` that are indented deeper than `depth` end.
fn indented_end(code: &str, from: usize, depth: usize) -> usize {
    let mut end = line_end(code, from);
    while end < code.len() {
        let next = &code[end + 1..line_end(code, end + 1)];
        if indent(next) <= depth && !next.trim().is_empty() {
            break;
        }
        end = line_end(code, end + 1);
    }
    end
}

/// Whether the write at `at` of `code`, to the file its argument `path` names as the code spells it, runs
/// only where the file could not be loaded: in the `catch` or `except` of a block that does nothing but load
/// it (`try { return load(p); } catch { save(p, make()); }`). A block that does more may fail for
/// another reason, with the file there.
pub(super) fn only_where_unread(code: &str, kind: Kind, path: &str, at: usize) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
    let path = path.trim();
    let mut tries = code[..at].match_indices("try").filter(|(found, word)| {
        !code[..*found].ends_with(part) && !code[found + word.len()..].starts_with(part)
    });
    tries.any(|(found, word)| {
        let after = found + word.len();
        let blocks = match kind {
            Kind::Python => python_handlers(code, found, after),
            _ => node_handler(code, after),
        };
        blocks
            .is_some_and(|(tried, handler)| handler.contains(&at) && only_loads(&code[tried], path))
    })
}

/// What a Node `try` whose word ends at `after` runs, and its `catch`.
fn node_handler(code: &str, after: usize) -> Option<(Range<usize>, Range<usize>)> {
    let skip = |from: usize| code.len() - code[from..].trim_start().len();
    let open = skip(after);
    let close = code[open..]
        .starts_with('{')
        .then(|| matching(code, open))??;
    let caught = skip(close + 1);
    let mut next = skip(
        caught
            + code[caught..]
                .strip_prefix("catch")
                .map(|_| "catch".len())?,
    );
    if code[next..].starts_with('(') {
        next = skip(matching(code, next)? + 1);
    }
    let end = code[next..]
        .starts_with('{')
        .then(|| matching(code, next))??;
    Some((open + 1..close, next..end))
}

/// What a Python `try` at `found..after` runs, and its handlers.
fn python_handlers(code: &str, found: usize, after: usize) -> Option<(Range<usize>, Range<usize>)> {
    let line = code[..found].rfind('\n').map_or(0, |i| i + 1);
    let alone = code[line..found].trim().is_empty() && code[after..].starts_with(':');
    if !alone {
        return None;
    }
    let depth = indent(&code[line..]);
    let tried = after + 1..indented_end(code, after, depth);
    let mut end = tried.end;
    while code[(end + 1).min(code.len())..]
        .trim_start_matches([' ', '\t'])
        .starts_with("except")
    {
        end = indented_end(code, end + 1, depth);
    }
    Some((tried.clone(), tried.end..end))
}

/// Whether the code `tried` reads the file `path` names and does nothing else that may fail: it decodes what
/// it read, makes a keypair of it, or tells of it. Not where it decodes base58, which fails on a key as the
/// CLI writes it.
fn only_loads(tried: &str, path: &str) -> bool {
    const PLAIN: &[&str] = &[
        "",
        "access",
        "accessSync",
        "await",
        "catch",
        "debug",
        "error",
        "exists",
        "existsSync",
        "for",
        "if",
        "info",
        "list",
        "log",
        "print",
        "read",
        "return",
        "stat",
        "statSync",
        "strip",
        "trim",
        "warn",
        "while",
    ];
    /// Words of a call that loads the file it is given, and of one that does more.
    const LOADS: &[&str] = &["from", "get", "load", "open", "parse", "read"];
    const SENDS: &[&str] = &["deploy", "exec", "fetch", "run", "send", "upload", "write"];
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
    let mut loads = false;
    let plain = tried.match_indices('(').all(|(open, _)| {
        let function = &tried[tried[..open].trim_end_matches(part).len()..open];
        let name = last_name(function);
        let given = matching(tried, open).map_or("", |close| &tried[open + 1..close]);
        let mut named = given.match_indices(path).map(|(at, _)| at);
        let given = !path.is_empty()
            && named.any(|at| {
                !given[..at].ends_with(part) && !given[at + path.len()..].starts_with(part)
            });
        let words = calls::name_words(name);
        let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
        let reads = given && has(LOADS) && !has(SENDS);
        loads |= reads;
        reads || PLAIN.contains(&name) || PASSES.contains(&name) || loads_a_keypair(function)
    });
    let leaves = super::source::has_word(tried, &["assert", "raise", "throw"]);
    plain && loads && !leaves && !tried.contains("58")
}

/// Whether the file `path` names, from one of `folders` or in a home, is one that code which loads a keypair
/// as the CLI writes it can read: a JSON list. Else its handler runs with the key there
/// ([`only_where_unread`]).
pub(super) fn reads_as_a_list(path: &str, folders: &[PathBuf]) -> bool {
    let starts = |path: PathBuf| {
        use std::io::Read;
        let mut first = [0u8; 1];
        let file = match crate::localfs::metadata(&path) {
            Ok(meta) if meta.is_file() => std::fs::File::open(&path),
            _ => return false,
        };
        file.is_ok_and(|mut file| file.read_exact(&mut first).is_ok()) && first == *b"["
    };
    places_of(path, folders).into_iter().all(starts)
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
    use super::{
        hands_on_the_folder, only_where_missing, only_where_unread, shell_where_missing, Kind,
    };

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
    fn a_write_only_where_the_file_could_not_be_loaded() {
        let unread = |code: &str, kind: Kind| {
            let at = code.find("WRITE").unwrap();
            only_where_unread(code, kind, "p", at)
        };
        for (code, kind) in [
            ("try {\n  return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));\n} catch {\n  const k = f();\n  WRITE;\n}\n", Kind::Node),
            ("try { k = loadKeypair(p); console.log('loaded'); } catch (e) { WRITE; }\n", Kind::Node),
            ("try:\n    with open(p) as f:\n        return Keypair.from_bytes(bytes(json.load(f)))\nexcept FileNotFoundError:\n    k = new()\n    WRITE\n", Kind::Python),
            ("def key():\n    try:\n        return load(p)\n    except ValueError:\n        raise\n    except OSError as e:\n        WRITE\n", Kind::Python),
        ] {
            assert!(unread(code, kind), "{code}");
        }
        for (code, kind) in [
            // It may fail with the file there.
            ("try { k = load(p); await send(k); } catch { WRITE; }\n", Kind::Node),
            ("try { k = decode(bs58, fs.readFileSync(p)); } catch { WRITE; }\n", Kind::Node),
            ("try { deploy(p); } catch { WRITE; }\n", Kind::Node),
            ("try { k = load(p); if (!k) throw k; } catch { WRITE; }\n", Kind::Node),
            ("try { k = load(q); } catch { WRITE; }\n", Kind::Node),
            ("try { k = load(p); } catch { log(); }\nWRITE;\n", Kind::Node),
            ("try { k = load(p); WRITE; } catch { log(); }\n", Kind::Node),
            ("try:\n    k = load(p)\n    client.request_airdrop(k)\nexcept Exception:\n    WRITE\n", Kind::Python),
            ("try:\n    k = load(p)\nexcept Exception:\n    pass\nWRITE\n", Kind::Python),
        ] {
            assert!(!unread(code, kind), "{code}");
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

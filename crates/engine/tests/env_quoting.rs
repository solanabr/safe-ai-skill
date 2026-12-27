//! `env set` writes each value so that the shells that source the file (`sh`, `bash`, `dash`,
//! `zsh`, `ksh`) read it back exactly, and so do Node's `--env-file` parser and python-dotenv
//! wherever one spelling serves them all (H02).
//!
//! A value that needs quotes gets single quotes unless it holds a `'`, or a `\\` pair that
//! python-dotenv reads as one backslash inside them; then double quotes. A leading `~` or `=`,
//! and a `:~` or `:=`, are quoted too (tilde expansion, and zsh's `=command`). Where no spelling
//! serves every reader, the value is written for the shells and `env set` names each reader that
//! reads it differently and how, by key and never by value; python-dotenv's `${…}` substitution
//! counts, inside single quotes too. A value that a reader would read past its own line (a final
//! backslash, a multi-line value Node ends at a `"`), or whose line a reader would read as part
//! of a line already in the file, is refused with nothing written. Each row is checked byte for
//! byte, then read back by the shells (`set -a; . ./FILE`, as scripts and direnv load `.env`
//! and `.envrc`), by Node's `util.parseEnv` (the `--env-file` parser) and by python-dotenv with
//! its default settings, where they are installed. Each new value is followed by lines holding
//! both quote characters, so a quote that a reader closes elsewhere than the shell does shows up
//! as a changed sentinel. Random shell-sourced files, with syntax errors, pipelines, background
//! commands and later statements that set the key, check that every shell the message says
//! reads the value exactly ends up with it: no shell may stop before the line, nor set the key
//! again after it.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempDir;
use safe_ai_skill::env;

const NODE: &str = "Node's --env-file parser";
const PYTHON: &str = "python-dotenv";

struct Row {
    value: &'static str,
    /// How `env set` writes it for a new key.
    spelling: &'static str,
    /// The loaders its warning names.
    misread_by: &'static [&'static str],
}

const ROWS: &[Row] = &[
    Row {
        value: "https://api.example.com/v1?key=abc&cluster=devnet",
        spelling: "'https://api.example.com/v1?key=abc&cluster=devnet'",
        misread_by: &[],
    },
    Row {
        value: "plain-value_1.x/y:z@h%2B,=?&~",
        spelling: "'plain-value_1.x/y:z@h%2B,=?&~'",
        misread_by: &[],
    },
    Row {
        value: "plain-value_1.x/y:z@h%2B,=?~",
        spelling: "plain-value_1.x/y:z@h%2B,=?~",
        misread_by: &[],
    },
    Row {
        value: "has space",
        spelling: "'has space'",
        misread_by: &[],
    },
    Row {
        value: "a#b c",
        spelling: "'a#b c'",
        misread_by: &[],
    },
    Row {
        value: "it is $5",
        spelling: "'it is $5'",
        misread_by: &[],
    },
    Row {
        value: "=ls",
        spelling: "'=ls'",
        misread_by: &[],
    },
    Row {
        value: "/opt/bin:=ls",
        spelling: "'/opt/bin:=ls'",
        misread_by: &[],
    },
    Row {
        value: "back`tick",
        spelling: "'back`tick'",
        misread_by: &[],
    },
    Row {
        value: "q\"uo\\te",
        spelling: "'q\"uo\\te'",
        misread_by: &[],
    },
    Row {
        value: "C:\\temp\\new",
        spelling: "'C:\\temp\\new'",
        misread_by: &[],
    },
    Row {
        value: "it's",
        spelling: "\"it's\"",
        misread_by: &[],
    },
    Row {
        value: "'",
        spelling: "\"'\"",
        misread_by: &[],
    },
    Row {
        value: "\"",
        spelling: "'\"'",
        misread_by: &[],
    },
    Row {
        value: "~/keys/id.json",
        spelling: "'~/keys/id.json'",
        misread_by: &[],
    },
    Row {
        value: "/opt/bin:~/bin",
        spelling: "'/opt/bin:~/bin'",
        misread_by: &[],
    },
    Row {
        value: "  spaced  ",
        spelling: "'  spaced  '",
        misread_by: &[],
    },
    Row {
        value: "semi;colon|pipe<gt>(x)!",
        spelling: "'semi;colon|pipe<gt>(x)!'",
        misread_by: &[],
    },
    Row {
        value: "",
        spelling: "",
        misread_by: &[],
    },
    Row {
        value: "devnet",
        spelling: "devnet",
        misread_by: &[],
    },
    Row {
        value: "l1\nl2",
        spelling: "'l1\nl2'",
        misread_by: &[],
    },
    Row {
        value: "-----BEGIN KEY-----\nMIIE\n-----END KEY-----",
        spelling: "'-----BEGIN KEY-----\nMIIE\n-----END KEY-----'",
        misread_by: &[],
    },
    // No spelling reads alike everywhere: written for the shell, the other readers named.
    Row {
        value: "x'y$z",
        spelling: "\"x'y\\$z\"",
        misread_by: &[NODE, PYTHON],
    },
    Row {
        value: "it's `x`",
        spelling: "\"it's \\`x\\`\"",
        misread_by: &[NODE, PYTHON],
    },
    Row {
        value: "a\"b'c",
        spelling: "\"a\\\"b'c\"",
        misread_by: &[NODE],
    },
    Row {
        value: "a\\\\b",
        spelling: "\"a\\\\\\\\b\"",
        misread_by: &[NODE],
    },
    Row {
        value: "${HOME}/x",
        spelling: "'${HOME}/x'",
        misread_by: &[PYTHON],
    },
];

/// Lines after the value that hold both quote characters, and what they read as.
const TRAILER: &str = "S1=sentinel-1\nS2='q1'\nS3=\"q2\"\nS4=sentinel-4\n";
const SENTINELS: &[(&str, &str)] = &[
    ("S0", "start"),
    ("S1", "sentinel-1"),
    ("S2", "q1"),
    ("S3", "q2"),
    ("S4", "sentinel-4"),
];

/// `env set FILE KEY [extra…]` with `value` on stdin, in process: (exit code, stdout, stderr).
fn set(file: &Path, key: &str, value: &str, extra: &[&str]) -> (u8, String, String) {
    let mut args = vec![
        "set".to_string(),
        file.to_string_lossy().into_owned(),
        key.to_string(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let mut reader: &[u8] = value.as_bytes();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let stdin = env::Stdin {
        reader: &mut reader,
        is_tty: false,
    };
    let code = env::run(&args, stdin, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn multiline(value: &str) -> &'static [&'static str] {
    if value.contains('\n') {
        &["--multiline"]
    } else {
        &[]
    }
}

/// A fresh `name` holding `S0=start`, then K set to `row.value`, then [`TRAILER`].
fn written(dir: &Path, name: &str, row: &Row) -> (PathBuf, String) {
    let file = dir.join(name);
    fs::write(&file, "S0=start\n").unwrap();
    let (code, _, err) = set(&file, "K", row.value, multiline(row.value));
    assert_eq!(code, 0, "{:?} in {name}: {err}", row.value);
    let mut bytes = fs::read(&file).unwrap();
    bytes.extend_from_slice(TRAILER.as_bytes());
    fs::write(&file, &bytes).unwrap();
    (file, err)
}

/// The warning lines of `stderr` name `key` and exactly the loaders of `row`, never the value.
fn assert_warning(row: &Row, key: &str, stderr: &str) {
    let lines: Vec<&str> = stderr.lines().filter(|l| l.contains("warning")).collect();
    if row.misread_by.is_empty() {
        assert!(
            lines.is_empty(),
            "{:?}: unexpected warning:\n{stderr}",
            row.value
        );
        return;
    }
    assert_eq!(
        lines.len(),
        1,
        "{:?}: one warning expected:\n{stderr}",
        row.value
    );
    let line = lines[0];
    assert!(line.contains(&format!("{key}:")), "{:?}: {line}", row.value);
    for loader in [NODE, PYTHON] {
        assert_eq!(
            line.contains(loader),
            row.misread_by.contains(&loader),
            "{:?} and {loader}: {line}",
            row.value
        );
    }
    if row.value.len() >= 4 {
        assert!(!stderr.contains(row.value), "{:?}: {stderr}", row.value);
    }
}

#[test]
fn new_keys_are_spelled_by_the_rule() {
    for row in ROWS {
        for name in [".env", ".envrc"] {
            let dir = TempDir::new("quote-new");
            let (file, err) = written(dir.path(), name, row);
            let export = if name == ".envrc" { "export " } else { "" };
            // Node reads `export K=` as the key `export K`: an exported empty value is quoted.
            let spelling = match (export, row.spelling) {
                ("export ", "") => "''",
                (_, spelling) => spelling,
            };
            assert_eq!(
                fs::read_to_string(&file).unwrap(),
                format!("S0=start\n{export}K={spelling}\n{TRAILER}"),
                "{:?} in {name}",
                row.value
            );
            assert_warning(row, "K", &err);
        }
    }
}

#[test]
fn crlf_files_get_the_same_spellings_with_crlf() {
    let dir = TempDir::new("quote-crlf");
    let file = dir.join(".env.local");
    fs::write(&file, "A=1\r\n").unwrap();
    let url = "https://api.example.com/v1?key=abc&cluster=devnet";
    assert_eq!(set(&file, "URL", url, &[]).0, 0);
    assert_eq!(set(&file, "PEM", "l1\nl2", &["--multiline"]).0, 0);
    assert_eq!(set(&file, "S", "it's", &[]).0, 0);
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        format!("A=1\r\nURL='{url}'\r\nPEM='l1\r\nl2'\r\nS=\"it's\"\r\n")
    );
}

#[test]
fn a_spelling_every_loader_reads_alike_is_kept() {
    let dir = TempDir::new("quote-kept");
    let file = dir.join(".env.local");
    fs::write(
        &file,
        "A=\"same value\" # keep\nB='x'\nC=\"has space\"\nD=\"old\"  # note\n",
    )
    .unwrap();
    let (code, out, err) = set(&file, "A", "same value", &[]);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (0, "unchanged A L1\n", "")
    );
    assert_eq!(set(&file, "B", "y z", &[]).0, 0);
    assert_eq!(set(&file, "C", "new value", &[]).0, 0);
    assert_eq!(set(&file, "D", "devnet", &[]).0, 0);
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "A=\"same value\" # keep\nB='y z'\nC=\"new value\"\nD=\"devnet\"  # note\n"
    );
}

#[test]
fn a_spelling_a_loader_misreads_is_rewritten_even_for_an_equal_value() {
    let dir = TempDir::new("quote-requote");
    let file = dir.join(".env.local");
    fs::write(&file, "K=\"it is \\$5\"  # note\nB='a\\\\b'\n").unwrap();
    let (code, out, err) = set(&file, "K", "it is $5", &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "requoted K L1 (same value)\n");
    assert_eq!(err, "");
    // A `\\` pair python-dotenv reads as one backslash inside single quotes: double quotes,
    // which only Node misreads, and the warning says so.
    let (code, out, err) = set(&file, "B", "a\\\\b", &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "requoted B L2 (same value)\n");
    assert!(
        err.contains("B:") && err.contains(NODE) && !err.contains(PYTHON),
        "{err}"
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "K='it is $5'  # note\nB=\"a\\\\\\\\b\"\n"
    );
    // Written the way the rule writes it, it stays put.
    let (code, out, _) = set(&file, "K", "it is $5", &[]);
    assert_eq!((code, out.as_str()), (0, "unchanged K L1\n"));
}

#[test]
fn the_warning_names_the_key_once_with_all() {
    let dir = TempDir::new("quote-all");
    let file = dir.join(".env.local");
    fs::write(&file, "K=1\nB=2\nK='3'\n").unwrap();
    let (code, _, err) = set(&file, "K", "x'y$z", &["--all"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        err.lines().filter(|l| l.contains("warning")).count(),
        1,
        "{err}"
    );
    assert!(
        err.contains("K:") && err.contains(NODE) && err.contains(PYTHON),
        "{err}"
    );
    assert!(!err.contains("x'y$z"), "{err}");
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "K=\"x'y\\$z\"\nB=2\nK=\"x'y\\$z\"\n"
    );
}

/// What `bash --norc --noprofile -c 'set -a; . ./FILE'` assigns to K, the sentinels and
/// `cluster` (`None`: unset), in an environment cleared of everything but `PATH`.
#[cfg(unix)]
fn bash_read(file: &Path) -> BTreeMap<String, Option<String>> {
    let name = file.file_name().unwrap().to_string_lossy();
    let script = format!(
        "set -a\n. ./{name}\nfor k in K S0 S1 S2 S3 S4 cluster; do\n  \
         if [ -n \"${{!k+x}}\" ]; then printf 'set\\0%s\\0' \"${{!k}}\"; \
         else printf 'unset\\0\\0'; fi\ndone\n"
    );
    let out = Command::new("bash")
        .args(["--norc", "--noprofile", "-c", &script])
        .current_dir(file.parent().unwrap())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run bash");
    let mut fields = out.stdout.split(|b| *b == 0);
    let mut vars = BTreeMap::new();
    for key in ["K", "S0", "S1", "S2", "S3", "S4", "cluster"] {
        let state = fields.next().unwrap_or_default();
        let value = fields.next().unwrap_or_default();
        let value = String::from_utf8_lossy(value).into_owned();
        vars.insert(key.to_string(), (state == b"set").then_some(value));
    }
    vars
}

#[cfg(unix)]
fn assert_bash_reads(file: &Path, row: &Row, case: &str) {
    let vars = bash_read(file);
    let got = |k: &str| vars.get(k).cloned().flatten();
    assert_eq!(got("K").as_deref(), Some(row.value), "{case}: {vars:?}");
    for (key, want) in SENTINELS {
        assert_eq!(got(key).as_deref(), Some(*want), "{case}: {key} {vars:?}");
    }
    assert_eq!(got("cluster"), None, "{case}: {vars:?}");
}

#[cfg(unix)]
#[test]
fn bash_reads_every_new_key_back_exactly() {
    for row in ROWS {
        for name in [".env", ".envrc"] {
            let dir = TempDir::new("quote-bash-new");
            let (file, _) = written(dir.path(), name, row);
            assert_bash_reads(&file, row, &format!("{:?} in {name}", row.value));
        }
    }
}

#[cfg(unix)]
#[test]
fn bash_reads_every_update_back_exactly() {
    let existing = [
        (".env", "K=old"),
        (".env", "K='old'"),
        (".env", "K=\"old\""),
        (".env", "K=\"old\"  # note"),
        (".envrc", "export K='old' # note"),
    ];
    for row in ROWS {
        for (name, line) in existing {
            let dir = TempDir::new("quote-bash-update");
            let file = dir.join(name);
            fs::write(&file, format!("S0=start\n{line}\n{TRAILER}")).unwrap();
            let (code, _, err) = set(&file, "K", row.value, multiline(row.value));
            let case = format!("{:?} over `{line}`", row.value);
            assert_eq!(code, 0, "{case}: {err}");
            assert_warning(row, "K", &err);
            assert_bash_reads(&file, row, &case);
        }
    }
}

/// What a loader script printed as JSON for `file`, or `None` when it is not installed.
fn loader_read(program: &str, args: &[&str], file: &Path) -> Option<BTreeMap<String, String>> {
    let out = Command::new(program)
        .args(args)
        .arg(file)
        .output()
        .ok()
        .filter(|out| out.status.success())?;
    let map: BTreeMap<String, Option<String>> = serde_json::from_slice(&out.stdout).ok()?;
    Some(
        map.into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect(),
    )
}

const NODE_SCRIPT: &str = "const u = require('util'); \
    if (typeof u.parseEnv !== 'function') process.exit(3); \
    const text = require('fs').readFileSync(process.argv[1], 'utf8'); \
    process.stdout.write(JSON.stringify(u.parseEnv(text)));";

const PYTHON_SCRIPT: &str = "import json, sys\n\
try:\n    from dotenv import dotenv_values\n\
except ImportError:\n    sys.exit(3)\n\
print(json.dumps(dotenv_values(sys.argv[1])))\n";

#[test]
fn loaders_read_back_every_value_the_warning_leaves_out() {
    let mut checked = BTreeMap::new();
    for row in ROWS {
        let dir = TempDir::new("quote-loaders");
        let (file, _) = written(dir.path(), ".env", row);
        let readers = [
            (NODE, loader_read("node", &["-e", NODE_SCRIPT], &file)),
            (
                PYTHON,
                loader_read("python3", &["-I", "-c", PYTHON_SCRIPT], &file),
            ),
        ];
        for (loader, vars) in readers {
            let Some(vars) = vars else {
                continue;
            };
            *checked.entry(loader).or_insert(0) += 1;
            let exact = vars.get("K").map(String::as_str) == Some(row.value);
            let named = row.misread_by.contains(&loader);
            assert_eq!(exact, !named, "{loader} on {:?}: {vars:?}", row.value);
            if !named {
                for (key, want) in SENTINELS {
                    assert_eq!(
                        vars.get(*key).map(String::as_str),
                        Some(*want),
                        "{loader} on {:?}: {key} {vars:?}",
                        row.value
                    );
                }
            }
        }
    }
    // The evidence says which loaders this machine had.
    println!("loader rows checked: {checked:?} of {} rows", ROWS.len());
}

// ---- Every reader, refusals and the whole file (H02 findings 2-4) ------------------------------

const SHELLS: &str = "sh, bash, dash, zsh and ksh";

/// `env set FILE KEY [extra…]` with raw `value` bytes on stdin: (exit code, stdout, stderr).
fn set_bytes(file: &Path, key: &str, value: &[u8], extra: &[&str]) -> (u8, String, String) {
    let mut args = vec![
        "set".to_string(),
        file.to_string_lossy().into_owned(),
        key.to_string(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    if value.contains(&b'\n') && !extra.contains(&"--multiline") {
        args.push("--multiline".to_string());
    }
    let mut reader: &[u8] = value;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let stdin = env::Stdin {
        reader: &mut reader,
        is_tty: false,
    };
    let code = env::run(&args, stdin, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

/// The readers of the matrix: the shells sourcing the file, Node's parser and python-dotenv.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reader {
    Sh,
    Bash,
    Dash,
    Zsh,
    Ksh,
    Node,
    Python,
}

impl Reader {
    const ALL: [Reader; 7] = [
        Reader::Sh,
        Reader::Bash,
        Reader::Dash,
        Reader::Zsh,
        Reader::Ksh,
        Reader::Node,
        Reader::Python,
    ];

    fn is_shell(self) -> bool {
        !matches!(self, Reader::Node | Reader::Python)
    }

    /// Whether the warning line `line` names this reader as one that does not end up with the
    /// value: a clause after `KEY: ` that starts with its name, or a list of shells holding it.
    fn named_in(self, line: &str) -> bool {
        let clauses = line
            .split_once(": warning: ")
            .map_or(line, |(_, rest)| rest);
        let clauses = clauses.split_once(": ").map_or(clauses, |(_, rest)| rest);
        clauses.split("; ").any(|clause| {
            let shells: Vec<&str> = clause
                .split([',', ' '])
                .filter(|w| !w.is_empty())
                .take_while(|w| matches!(*w, "sh" | "bash" | "dash" | "zsh" | "ksh" | "and"))
                .collect();
            let has = |name: &str| shells.contains(&name);
            match self {
                Reader::Node => clause.starts_with(NODE),
                Reader::Python => clause.starts_with(PYTHON),
                // sh is dash on some systems, bash on others.
                Reader::Sh => has("sh") || has("dash") || has("bash"),
                Reader::Bash => has("bash"),
                Reader::Dash => has("dash"),
                Reader::Zsh => has("zsh"),
                Reader::Ksh => has("ksh"),
            }
        })
    }
}

/// A scratch `pwn` command on PATH that leaves a marker when anything runs it.
struct Tripwire {
    bin: PathBuf,
    marks: PathBuf,
}

impl Tripwire {
    fn new(dir: &Path) -> Tripwire {
        let bin = dir.join("tripwire-bin");
        let marks = dir.join("tripwire-marks");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&marks).unwrap();
        let pwn = bin.join("pwn");
        fs::write(&pwn, "#!/bin/sh\n: > \"$MARKS/ran-$$\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pwn, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Tripwire { bin, marks }
    }

    fn tripped(&self) -> Vec<String> {
        fs::read_dir(&self.marks)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }
}

/// How `reader` reads `keys` from `file`: key → value (`None`: not set). `None` when the reader
/// is not installed here.
fn read_keys(
    reader: Reader,
    file: &Path,
    keys: &[String],
    trip: &Tripwire,
) -> Option<BTreeMap<String, Option<Vec<u8>>>> {
    let dir = file.parent().unwrap();
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    if !reader.is_shell() {
        let (program, args): (&str, Vec<&str>) = match reader {
            Reader::Node => ("node", vec!["-e", NODE_SCRIPT]),
            _ => ("python3", vec!["-I", "-c", PYTHON_SCRIPT]),
        };
        let out = Command::new(program)
            .args(&args)
            .arg(file)
            .current_dir(dir)
            .output()
            .ok()?;
        if out.status.code() == Some(3) {
            return None;
        }
        // A reader that fails on the file reads none of it.
        let map: BTreeMap<String, Option<String>> =
            serde_json::from_slice(&out.stdout).unwrap_or_default();
        return Some(
            keys.iter()
                .map(|k| {
                    let v = map.get(k).cloned().flatten().map(String::into_bytes);
                    (k.clone(), v)
                })
                .collect(),
        );
    }
    let (program, flags): (&str, &[&str]) = match reader {
        Reader::Sh => ("sh", &[]),
        Reader::Bash => ("bash", &["--norc", "--noprofile"]),
        Reader::Dash => ("dash", &[]),
        Reader::Zsh => ("zsh", &["-f"]),
        _ => ("ksh", &[]),
    };
    // What the file prints (a bare `export` lists the variables) goes nowhere: the keys' values
    // are this script's only output.
    let shown = format!(
        r#"for k in {keys}; do
  if eval "[ -n \"\${{$k+x}}\" ]"; then eval "printf 'set\\0%s\\0' \"\${{$k}}\""; else printf 'unset\0\0'; fi
done
"#,
        keys = keys.join(" ")
    );
    let path = format!("{}:/usr/bin:/bin", trip.bin.display());
    let run = |script: String| {
        Command::new(program)
            .args(flags)
            .arg("-c")
            .arg(script)
            .current_dir(dir)
            .env_clear()
            .env("PATH", &path)
            .env("HOME", dir)
            .env("MARKS", &trip.marks)
            .output()
            .ok()
    };
    let mut out = run(format!("set -a\n. ./{name} >/dev/null\n{shown}"))?;
    // bash 5.2 leaves a script at a syntax error in a `$(…)` of a file it sources, with what it read of the file
    // by then: asked again, it shows that as it leaves. Only then, since a job in the background that fails leaves
    // bash 3.2 by the same trap.
    if reader == Reader::Bash && out.stdout.is_empty() {
        out = run(format!(
            "show() {{\n{shown}}}\ntrap show EXIT\nset -a\n. ./{name} >/dev/null\n"
        ))?;
    }
    let mut fields = out.stdout.split(|b| *b == 0);
    Some(
        keys.iter()
            .map(|k| {
                let state = fields.next().unwrap_or_default();
                let value = fields.next().unwrap_or_default().to_vec();
                (k.clone(), (state == b"set").then_some(value))
            })
            .collect(),
    )
}

/// Every installed reader reads each of `want` exactly, except where `skip` names it for that
/// key, and nothing ran. Returns the readers that ran.
fn assert_read(
    file: &Path,
    want: &BTreeMap<String, Vec<u8>>,
    skip: &BTreeMap<String, Vec<Reader>>,
    trip: &Tripwire,
    case: &str,
) -> Vec<Reader> {
    let keys: Vec<String> = want.keys().cloned().collect();
    let mut ran = Vec::new();
    for reader in Reader::ALL {
        let Some(got) = read_keys(reader, file, &keys, trip) else {
            continue;
        };
        ran.push(reader);
        for (key, value) in want {
            if skip.get(key).is_some_and(|named| named.contains(&reader)) {
                continue;
            }
            assert_eq!(
                got.get(key).cloned().flatten().as_deref(),
                Some(value.as_slice()),
                "{case}: {reader:?} reads {key} differently; file {:?}",
                String::from_utf8_lossy(&fs::read(file).unwrap())
            );
        }
    }
    assert!(
        trip.tripped().is_empty(),
        "{case}: a value ran as a command"
    );
    ran
}

/// The readers the warning of `stderr` names for `key`.
fn named(stderr: &str, key: &str) -> Vec<Reader> {
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("warning") && l.contains(&format!("{key}:")))
        .collect();
    Reader::ALL
        .into_iter()
        .filter(|r| lines.iter().any(|l| r.named_in(l)))
        .collect()
}

/// A refusal: exit 1, the file as it was, a message naming `reader` and never the value.
fn assert_refused(file: &Path, key: &str, value: &[u8], reader: &str, case: &str) {
    let before = fs::read(file).unwrap_or_default();
    let (code, out, err) = set_bytes(file, key, value, &[]);
    assert_eq!(code, 1, "{case}: refusal expected\n{out}{err}");
    assert_eq!(
        fs::read(file).unwrap_or_default(),
        before,
        "{case}: the file changed"
    );
    assert!(
        err.contains("refusing") && err.contains(reader),
        "{case}: the refusal should name {reader}: {err}"
    );
    if value.len() >= 4 {
        assert!(
            !err.contains(&*String::from_utf8_lossy(value)),
            "{case}: {err}"
        );
    }
}

#[test]
fn the_warning_says_how_each_reader_misreads() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        ("${HOME}/x", &[(PYTHON, "replaces each ${…} in it")]),
        (
            "x'y$z",
            &[
                (NODE, "keeps the backslash of each escape in it"),
                (
                    PYTHON,
                    "keeps the backslash before each $ and backtick in it",
                ),
            ],
        ),
        ("a\"b'c", &[(NODE, "ends it at its first double quote")]),
        (
            "a\\\\b",
            &[(NODE, "keeps the backslash of each escape in it")],
        ),
        (
            "it's \\n",
            &[(NODE, "reads each backslash-n in it as a line break")],
        ),
        (
            "${X}a\\\\b",
            &[
                (PYTHON, "replaces each ${…} in it"),
                (PYTHON, "reads each pair of backslashes in it as one"),
            ],
        ),
    ];
    for (value, hows) in cases {
        let dir = TempDir::new("quote-how");
        let file = dir.join(".env");
        let (code, _, err) = set(&file, "K", value, &[]);
        assert_eq!(code, 0, "{value:?}: {err}");
        let line = err
            .lines()
            .find(|l| l.contains("warning") && l.contains("K:"))
            .unwrap_or_else(|| panic!("{value:?}: no warning: {err}"));
        assert!(line.contains(SHELLS), "{value:?}: {line}");
        for (reader, how) in *hows {
            let at = line
                .find(reader)
                .unwrap_or_else(|| panic!("{value:?}: {reader} not named: {line}"));
            assert!(
                line[at..].contains(how),
                "{value:?}: {reader} {how}: {line}"
            );
        }
        assert!(
            !line.contains("can read it differently"),
            "{value:?}: {line}"
        );
    }
}

#[test]
fn a_value_no_spelling_serves_is_refused_with_nothing_written() {
    let dir = TempDir::new("quote-refused");
    let file = dir.join(".env");
    fs::write(&file, "S0=start\n").unwrap();
    // A final backslash: python-dotenv reads `\"` and `\'` as escaped quotes and runs on.
    assert_refused(&file, "WIN_DIR", b"C:\\dir\\", PYTHON, "final backslash");
    assert_refused(&file, "WIN_DIR", b"\\", PYTHON, "lone backslash");
    // Node ends a double-quoted value at its first `"` and reads the lines after it as new
    // assignments; with a `'` too, no other spelling holds it.
    assert_refused(
        &file,
        "MSG",
        b"it's \"x\"\nNODE_INJ=--require=/tmp/evil.js #",
        NODE,
        "multi-line with both quotes",
    );
    // python-dotenv reads none of a file that is not UTF-8.
    assert_refused(&file, "BIN", b"\xff\xfe-not-utf8", PYTHON, "not UTF-8");
    assert_eq!(fs::read_to_string(&file).unwrap(), "S0=start\n");
}

#[cfg(unix)]
#[test]
fn a_final_backslash_never_costs_the_keys_after_it() {
    let dir = TempDir::new("quote-windir");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    fs::write(&file, "S0=start\n").unwrap();
    assert_refused(&file, "WIN_DIR", b"C:\\dir\\", PYTHON, "WIN_DIR");
    for (key, value) in [("API_KEY", "k1"), ("NOTE", "say \"hi\"")] {
        let (code, _, err) = set(&file, key, value, &[]);
        assert_eq!((code, err.as_str()), (0, ""), "{key}");
    }
    let want: BTreeMap<String, Vec<u8>> =
        [("S0", "start"), ("API_KEY", "k1"), ("NOTE", "say \"hi\"")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
    let ran = assert_read(&file, &want, &BTreeMap::new(), &trip, "WIN_DIR sequence");
    println!("readers: {ran:?}");
}

#[cfg(unix)]
#[test]
fn a_line_an_older_version_wrote_is_never_read_into() {
    // 1.3.12 wrote a final backslash as `"…\\"`: python-dotenv reads it right only while no
    // later line holds a `"`.
    let dir = TempDir::new("quote-older");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    fs::write(&file, "WIN_DIR=\"C:\\\\dir\\\\\"\n").unwrap();
    let (code, _, err) = set(&file, "API_KEY", "k1", &[]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert_refused(
        &file,
        "NOTE",
        b"say \"hi\"",
        PYTHON,
        "a quote after WIN_DIR",
    );
    let want: BTreeMap<String, Vec<u8>> = [("WIN_DIR", "C:\\dir\\"), ("API_KEY", "k1")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
        .collect();
    // Node keeps the escapes of WIN_DIR's double quotes: it misread WIN_DIR before this too.
    let skip = BTreeMap::from([("WIN_DIR".to_string(), vec![Reader::Node])]);
    assert_read(&file, &want, &skip, &trip, "older line");
}

#[test]
fn a_line_node_reads_on_into_is_never_written_after() {
    // Node reads past the end of a value of blanks only, into the next line.
    let dir = TempDir::new("quote-node-blank");
    let file = dir.join(".env");
    fs::write(&file, "BLANK=   \n").unwrap();
    assert_refused(&file, "X", b"1", NODE, "after a blank value");
}

#[cfg(unix)]
#[test]
fn a_line_the_shells_read_into_an_open_quote_is_refused() {
    let dir = TempDir::new("quote-open");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    fs::write(&file, "A=1\nX=\"abc\n").unwrap();
    assert_refused(&file, "K", b"a\"; pwn; \"b", "sh", "closes the open quote");
    assert_refused(&file, "K", b"plain", "sh", "inside the open quote");
    let envrc = dir.join(".envrc");
    fs::write(&envrc, "export A=1\ncat <<EOF\nbody\n").unwrap();
    assert_refused(&envrc, "K", b"v", "sh", "inside an open here-document");
    assert!(trip.tripped().is_empty());
}

#[cfg(unix)]
#[test]
fn a_shell_syntax_error_names_the_shells_that_stop() {
    let dir = TempDir::new("quote-syntax");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    fs::write(&file, "A=1\nK=old\nfi\n").unwrap();
    // After the line: bash and zsh read it and stop at the error; dash exits there; ksh runs
    // none of the file. The warning names dash and ksh.
    let (code, _, err) = set(&file, "K", "new value", &[]);
    assert_eq!(code, 0, "{err}");
    let readers = named(&err, "K");
    assert!(
        readers.contains(&Reader::Dash) && readers.contains(&Reader::Ksh),
        "{err}"
    );
    let want = BTreeMap::from([("K".to_string(), b"new value".to_vec())]);
    let skip = BTreeMap::from([("K".to_string(), readers)]);
    assert_read(&file, &want, &skip, &trip, "syntax error after the line");
    // Before the line: no shell reads it, every loader does. Written, every shell named.
    let (code, _, err) = set(&file, "NEW", "v", &[]);
    assert_eq!(code, 0, "{err}");
    let line = err
        .lines()
        .find(|l| l.contains("warning: NEW: "))
        .unwrap_or_else(|| panic!("no warning: {err}"));
    assert!(line.contains("line 3"), "{line}");
    let readers = named(&err, "NEW");
    for shell in [Reader::Bash, Reader::Dash, Reader::Zsh, Reader::Ksh] {
        assert!(readers.contains(&shell), "{shell:?}: {err}");
    }
    let want = BTreeMap::from([("NEW".to_string(), b"v".to_vec())]);
    let skip = BTreeMap::from([("NEW".to_string(), readers)]);
    assert_read(&file, &want, &skip, &trip, "syntax error before the line");
}

// ---- Lines already in the file: named, not refused ---------------------------------------------

/// `env unset FILE KEY`, in process: (exit code, stdout, stderr).
fn unset(file: &Path, key: &str) -> (u8, String, String) {
    let args = vec![
        "unset".to_string(),
        file.to_string_lossy().into_owned(),
        key.to_string(),
    ];
    let mut reader: &[u8] = b"";
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let stdin = env::Stdin {
        reader: &mut reader,
        is_tty: false,
    };
    let code = env::run(&args, stdin, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

/// A line already in the file that may stop some shells before the key, or that sets the key
/// again after it, never refuses the value: the warning names those shells and the line, and
/// every shell it does not name, and every loader, ends up with the value.
#[cfg(unix)]
#[test]
fn a_line_already_in_the_file_is_named_not_refused() {
    use Reader::{Bash, Dash, Ksh, Zsh};
    let dir = TempDir::new("quote-named");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    let all: &[Reader] = &[Bash, Dash, Zsh, Ksh];
    let cases: &[(&str, &[Reader], &str)] = &[
        // Before the key: a syntax error to every shell, which every loader reads.
        ("NOTE=hello (world)\n", all, "line 1"),
        ("A=1\n;\n", &[Bash, Dash], "line 2"),
        ("PASSWORD=~abcxyz\n", &[Zsh], "line 1"),
        (
            "export spring.datasource.url=jdbc\n",
            &[Dash, Zsh, Ksh],
            "line 1",
        ),
        ("X=${NOPE:?missing}\n", all, "line 1"),
        ("readonly A=1\nA=2\n", &[Dash, Zsh, Ksh], "line 2"),
        // An array: bash exports none, zsh stops at a declaration's value for one, dash at the
        // `(`. dash ends the list in backquotes at a `fi` and ignores the rest; zsh and ksh stop.
        ("K=(1 2)\nK=old\n", &[Bash, Dash], "line 1"),
        ("K=(1 2)\nexport K=old\n", &[Bash, Dash, Zsh], "line 1"),
        ("A_1=`fi`\nK=old\n", &[Zsh, Ksh], "line 1"),
        // After the key: a statement that sets it again.
        ("K=old\nA_1=1 K=evil\n", all, "line 2"),
        ("K=old\nA_1=1; K=evil\n", all, "line 2"),
        ("K=old\nunset K\n", all, "line 2"),
        ("K=old\nK+=more\n", &[Bash, Zsh, Ksh], "line 2"),
        ("K=old\nX=1 | K=evil\n", &[Zsh, Ksh], "line 2"),
        // After an error bash reads on past (in an array's words), a line that sets it again.
        ("K=old\nA_1=(a|b)\nA_1=1 K=evil\n", &[Bash], "line 3"),
    ];
    for (before, shells, line) in cases {
        fs::write(&file, before).unwrap();
        let (code, _, err) = set(&file, "K", "new", &[]);
        assert_eq!(code, 0, "{before:?}: {err}");
        let warning = err
            .lines()
            .find(|l| l.contains("warning: K: "))
            .unwrap_or_else(|| panic!("{before:?}: no warning: {err}"));
        assert!(warning.contains(line), "{before:?}: {warning}");
        let readers = named(&err, "K");
        for shell in *shells {
            assert!(
                readers.contains(shell),
                "{before:?}: {shell:?} not named: {err}"
            );
        }
        let want = BTreeMap::from([("K".to_string(), b"new".to_vec())]);
        let skip = BTreeMap::from([("K".to_string(), readers)]);
        assert_read(&file, &want, &skip, &trip, before);
    }
}

/// After the key, a line already in the file that the old value took in (a backquote it left
/// open, a line it continued onto) and the shells stop at once it no longer does: the value is
/// written and the warning names the shells that never read it. A warning names a shell only
/// where it really stops (ksh reads `}~` as a command; zsh `~name=` as a word, no `~name`).
#[cfg(unix)]
#[test]
fn a_shell_is_named_only_where_it_misses_the_key() {
    use Reader::{Bash, Dash, Ksh, Zsh};
    let dir = TempDir::new("quote-only-named");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    let cases: &[(&str, &[Reader], &[Reader])] = &[
        ("export K=`\nfi\n() &\n", &[Dash, Ksh], &[Bash, Zsh]),
        // A read-only variable assigned in the background: the job fails, the shell reads on (read
        // with the shell waiting for its jobs).
        (
            "B_2=}\nreadonly A_1=1\nA_1=&#\nK=%)x y",
            &[Zsh],
            &[Bash, Dash, Ksh],
        ),
        (
            "export A_1=\nA_1=?}\n }~\nB_2= #c'\"'\"",
            &[],
            &[Bash, Dash, Zsh, Ksh],
        ),
        ("export B_2=\n~A_1=\n", &[], &[Bash, Dash, Zsh, Ksh]),
        ("A_1=1\n}x\n", &[], &[Bash, Dash, Zsh, Ksh]),
        // ksh, which parses the file whole, finds no `)` for this `$(` (the `case` in it takes
        // it) and reads none of the file; nor of one with a function name it takes for a
        // syntax error.
        (
            "B_2=$%~\nK='\"'\n\n$(case  then\n# comment\n)$'a\\tb'",
            &[Ksh],
            &[Bash, Zsh],
        ),
        ("K=\n[\\\"f()\nA_1=*\n\n", &[Ksh], &[Bash, Zsh]),
        (
            "A_1=1; K=evil\n# comment\nK=\n# comment\nv~{f()\nB_2=",
            &[Ksh],
            &[Bash, Zsh],
        ),
        // A function name ksh rejects only as it runs the definition: it reads the key first.
        ("K=\nmy-f() { :; }\nA_1=1\n", &[Dash], &[Bash, Zsh, Ksh]),
        // A syntax error ksh meets on a line before the key, not a quote or a group it leaves open
        // across it: ksh reads none of the file, which is named, not refused. A pattern group with
        // a stray `}` or `]` in it; `NAME=(` after a command that declares nothing; a lone `;` in
        // an `if`'s condition.
        ("!(K}#\n\nB_2=$';é\n", &[Ksh], &[]),
        ("x y=($(\nexport B_2=&`\n\nB_2=?)\n\n", &[Ksh], &[]),
        (
            "export B_2=\t?\n'#'${A_1}\n;\nB_2=\n*( '#'${#A_1}]",
            &[Ksh],
            &[],
        ),
        ("A_1=1\nif ;\nthen :; fi\n", &[Ksh], &[Zsh]),
        // What ksh reads past: a reserved word glued to an empty quote is none; `!` before
        // `|&`; a `&` on the line after a `|`.
        ("}''\n", &[], &[Bash, Dash, Zsh, Ksh]),
        ("# comment\ndone\"\"&\n\nK #c", &[], &[Bash, Dash, Zsh, Ksh]),
        ("\n\nE\n!|&;\nK+=more\nK=x y\n\\\nv<<E\n }\\\\", &[], &[Ksh]),
        ("B_2=\n${#A_1}|\n &\n\n\\'\n", &[], &[Ksh]),
        // A `&` after a `!` alone, then a word: ksh may stop there as it runs it.
        ("# comment\nB_2=\n\n!&${#A_1}export \n", &[Ksh], &[]),
        // zsh reads on past a pattern's group glued to a word when the command is in the
        // background (the job stops, not zsh); past a function name with a `=` in it that is no
        // assignment; and past `NAME=()` glued to more.
        (" }A_1é!~(\\\n\\${N:-d}x y }||&export  \n", &[], &[Zsh]),
        (
            "]${#A_1}\\\"A_1=&$((1))esac\"$A_1\"=  in()#!\n\\\\\\\" = \nA_1=\n",
            &[],
            &[Zsh],
        ),
        ("#do \nA_1='#'do ;$((1))=():=\n", &[], &[Zsh]),
        // A `!` after a `|`: dash, bash and zsh take it for a syntax error, ksh reads on; one for
        // zsh's anonymous function's body too.
        ("A_1=1\nx | ! y\n", &[Bash, Dash, Zsh], &[Ksh]),
        (
            "A_1=1\n$((1))é=v|!\tB_2=${N:-d}do \n",
            &[Bash, Dash, Zsh],
            &[Ksh],
        ),
        ("A_1=1\n()!\nE\n", &[Zsh], &[]),
        // A group with a line break or a `$(` in it, or glued to a `$`: zsh finds a syntax error,
        // in the background too.
        ("A_1=1\n$((1));!$$(\ndo \nexport  &\n", &[Zsh], &[]),
        (
            "A_1=1\n==(]\nB_2=#\\)f() thenvexport \"$A_1\"$( =v &\n",
            &[Zsh],
            &[],
        ),
    ];
    let mut failed = Vec::new();
    for (before, stop, read) in cases {
        fs::write(&file, before).unwrap();
        let (code, _, err) = set(&file, "K", "new", &[]);
        if code != 0 {
            failed.push(format!("{before:?}: refused: {err}"));
            continue;
        }
        let readers = named(&err, "K");
        for shell in *stop {
            if !readers.contains(shell) {
                failed.push(format!("{before:?}: {shell:?} not named: {err}"));
            }
        }
        for shell in *read {
            if readers.contains(shell) {
                failed.push(format!("{before:?}: {shell:?} named: {err}"));
            }
        }
        let want = BTreeMap::from([("K".to_string(), b"new".to_vec())]);
        let skip = BTreeMap::from([("K".to_string(), readers)]);
        assert_read(&file, &want, &skip, &trip, before);
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A line the old value took in (a line it continued onto) that the shells stop at once it no
/// longer does, so that they no longer read the lines after it: refused (rule A), naming both.
#[test]
fn a_write_that_cuts_lines_off_is_refused() {
    let dir = TempDir::new("quote-cuts-off");
    let file = dir.join(".env");
    let before = "K=\\\n &\nA_1=1\nB_2=2\n";
    fs::write(&file, before).unwrap();
    let (code, _, err) = set(&file, "K", "new", &[]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(fs::read_to_string(&file).unwrap(), before);
    // zsh stops at `K= &` already (an assignment alone in the background), and still does.
    assert!(
        err.contains(
            "sh, bash and dash would stop reading the file at line 2, a line the old value took \
             in, (an ampersand with no command before it) and no longer read lines 3–4: fix line \
             2 first"
        ),
        "{err}"
    );
}

/// A line before ours that the file ends in the middle of (an operator waiting for its command,
/// a quote it never closes) takes in what we would write: refused, naming that line.
#[test]
fn a_line_left_open_before_the_key_refuses_it() {
    let dir = TempDir::new("quote-left-open");
    let file = dir.join(".env");
    for (before, line) in [
        ("\\n#\nA_1=;* #c\nA_1= #c\néK=K=||\n", "line 4"),
        ("A_1=1 &&\n", "line 1"),
        ("A_1=\"x\n", "line 1"),
        // ksh reads on past `x |` and a `&` on the next line, to a pipe into the key's line.
        ("B_2=\n${#A_1}|\n &\n\n\\'\nA_1=if |\n\nK=%\n", "line 6"),
        // A subshell the file never closes, which zsh reads to its end (ksh and bash stop at
        // the `if ;` in it first).
        (
            "\nA_1=export \n(f()if $((1))|`\n()\\'&&\n# comment\n#`\nE\nif ;\n",
            "line 3",
        ),
        // A `[` in a ksh pattern group that the file ends in, in an `if` it never finishes.
        (":=\nA_1={\n\nif \nA_1=?${N:-d}([\nv\nK=\\nv", "line 4"),
    ] {
        fs::write(&file, before).unwrap();
        let (code, _, err) = set(&file, "K", "new", &[]);
        assert_eq!(code, 1, "{before:?}: {err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        assert!(
            err.contains(&format!("would read this line as part of {line}")),
            "{before:?}: {err}"
        );
    }
}

/// `KEY = value`: the shells run the line as a command. `env set` rewrites it as `KEY=value`,
/// says so without the value, and every reader then reads the key.
#[cfg(unix)]
#[test]
fn a_blank_before_equals_is_rewritten_without_it() {
    let dir = TempDir::new("quote-rewrite");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    for (before, after) in [
        ("K = old\nA=1\n", "K='new value'\nA=1\n"),
        ("export K =old\n", "export K='new value'\n"),
        ("  K  =  \"old\"  # note\n", "  K=\"new value\"  # note\n"),
    ] {
        fs::write(&file, before).unwrap();
        let (code, _, err) = set(&file, "K", "new value", &[]);
        assert_eq!(code, 0, "{before:?}: {err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), after, "{before:?}");
        assert!(err.contains("rewr"), "{before:?}: {err}");
        assert!(!err.contains("new value"), "{before:?}: {err}");
        let want = BTreeMap::from([("K".to_string(), b"new value".to_vec())]);
        assert_read(&file, &want, &BTreeMap::new(), &trip, before);
    }
}

/// `env unset` refuses, naming the reader and the line, a removal that would change how a
/// reader reads another line: a run-on that stopped at the removed line.
#[test]
fn unset_refuses_a_removal_that_changes_another_line() {
    let dir = TempDir::new("quote-unset");
    let file = dir.join(".env");
    for (before, reader) in [
        // python-dotenv reads an older final backslash on into K's quote.
        ("W=\"C:\\\\dir\\\\\"\nK=\"x\"\n", PYTHON),
        // Node reads a value of blanks on into the next line.
        ("BLANK=   \nK=1\n", NODE),
    ] {
        fs::write(&file, before).unwrap();
        let (code, out, err) = unset(&file, "K");
        assert_eq!(code, 1, "{before:?}: {out}{err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        assert!(
            err.contains("refusing") && err.contains(reader) && err.contains("line 1"),
            "{before:?}: {err}"
        );
    }
    fs::write(&file, "A=1\nK=2\nB=3\n").unwrap();
    let (code, out, err) = unset(&file, "K");
    assert_eq!(code, 0, "{err}");
    assert_eq!(fs::read_to_string(&file).unwrap(), "A=1\nB=3\n");
    assert!(out.contains("removed K"), "{out}");
}

#[cfg(unix)]
#[test]
fn a_value_after_a_blank_never_runs() {
    let dir = TempDir::new("quote-blank-eq");
    let trip = Tripwire::new(dir.path());
    let file = dir.join(".env");
    fs::write(&file, "K= old\n").unwrap();
    let (code, _, _) = set(&file, "K", "pwn", &[]);
    let want = BTreeMap::from([("K".to_string(), b"pwn".to_vec())]);
    if code == 0 {
        assert_read(&file, &want, &BTreeMap::new(), &trip, "K= old");
    } else {
        for reader in [
            Reader::Sh,
            Reader::Bash,
            Reader::Dash,
            Reader::Zsh,
            Reader::Ksh,
        ] {
            read_keys(reader, &file, &["K".to_string()], &trip);
        }
    }
    assert!(trip.tripped().is_empty(), "the value ran as a command");
}

/// Pieces of values: the characters and sequences quoting has to get right.
const PIECES: &[&str] = &[
    "a",
    "b",
    " ",
    "'",
    "\"",
    "\\",
    "$",
    "`",
    "{",
    "}",
    "(",
    ")",
    ";",
    "&",
    "|",
    "#",
    "=",
    ":",
    "~",
    "\n",
    "!",
    "*",
    "?",
    "[",
    "]",
    "<",
    ">",
    "\t",
    "%",
    "-",
    "pwn",
    "$(pwn)",
    "`pwn`",
    "${HOME}",
    "${X:-d}",
    "\\n",
    ";pwn",
    "&pwn",
    "\npwn",
    "'\npwn\n'",
    "\\\n",
    "\u{2028}",
    "é",
    "^",
    ",",
    "@",
    "\"\n",
    "\n\"",
    "=pwn",
    ":=x",
    "\\\\",
    "\nS0=injected #",
];

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn random_value(rng: &mut Lcg) -> Vec<u8> {
    let mut value = Vec::new();
    for _ in 0..rng.below(8) {
        value.extend_from_slice(PIECES[rng.below(PIECES.len())].as_bytes());
    }
    if rng.below(4) == 0 {
        let ends = ["", " ", "\\", "'", "=", "\"", "~"];
        let mut framed = ends[rng.below(ends.len())].as_bytes().to_vec();
        framed.extend_from_slice(&value);
        framed.extend_from_slice(ends[rng.below(ends.len())].as_bytes());
        value = framed;
    }
    if rng.below(30) == 0 {
        value.push(0xff);
    }
    // stdin loses one final line break
    if value.ends_with(b"\n") {
        value.push(b'z');
    }
    value
}

/// What the model of `reader` sets in `text`: key → value (`None`: a key without one), the last
/// assignment winning; python-dotenv's values before interpolation.
fn model_read(reader: env::write::readers::Reader, text: &str) -> BTreeMap<String, Option<String>> {
    use env::write::readers::{Value, What};
    let mut out = BTreeMap::new();
    for read in reader.read(text.as_bytes()).unwrap_or_default() {
        if let What::Set { key, value, raw } = read.what {
            let value = match value {
                Value::Absent => None,
                Value::Exact(v) => Some(String::from_utf8_lossy(&v).into_owned()),
                Value::Computed => Some(String::from_utf8_lossy(&raw).into_owned()),
            };
            out.insert(String::from_utf8_lossy(&key).into_owned(), value);
        }
    }
    out
}

/// What an installed reader sets in each of `texts`, or `None` when it is not installed.
fn real_reads(
    program: &str,
    args: &[&str],
    texts: &[String],
) -> Option<Vec<BTreeMap<String, Option<String>>>> {
    use std::io::Write as _;
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let input = serde_json::to_vec(texts).unwrap();
    // One that exits before it reads them all (python3 without python-dotenv) is none either.
    let written = child.stdin.take().map(|mut stdin| stdin.write_all(&input));
    let out = child.wait_with_output().ok()?;
    if !matches!(written, Some(Ok(()))) || !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

/// Lines a dotenv file may hold, in pieces: keys, separators, quotes, escapes and blanks.
const FILE_PIECES: &[&str] = &[
    "K", "A_1", "x.y", "export ", "export\t", "=", " = ", "= ", "'", "\"", "`", "\\", "\\\\",
    "\\\"", "\\'", "\\n", "#", " #c", "$", "${A_1}", "${N:-d}", " ", "\t", "\n", "\r\n", "\r", "v",
    "é", "\u{a0}", "\u{2028}", "\u{feff}", "=",
];

#[test]
fn the_reader_models_read_as_the_installed_readers_do() {
    use env::write::readers::Reader as Model;
    let mut rng = Lcg(0x0d07_e5e7);
    let texts: Vec<String> = (0..3000)
        .map(|_| {
            let mut text = String::new();
            for _ in 0..rng.below(24) {
                text.push_str(FILE_PIECES[rng.below(FILE_PIECES.len())]);
            }
            text
        })
        .collect();
    let node = "process.stdin.setEncoding('utf8');let s='';\
        process.stdin.on('data',d=>s+=d).on('end',()=>{const u=require('util');\
        if(typeof u.parseEnv!=='function')process.exit(3);\
        process.stdout.write(JSON.stringify(JSON.parse(s).map(t=>u.parseEnv(t))))})";
    // A file is read with universal newlines; a stream is not, so they are applied here.
    let python = "import io, json, sys\n\
try:\n    from dotenv import dotenv_values\n\
except ImportError:\n    sys.exit(3)\n\
texts = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n\
out = []\n\
for t in texts:\n    t = t.replace('\\r\\n', '\\n').replace('\\r', '\\n')\n    \
out.append(dotenv_values(stream=io.StringIO(t), interpolate=False))\n\
print(json.dumps(out))\n";
    // The Node model follows Node 24's parser; Node 20 and 22 read some malformed lines
    // differently (the lines `env set` writes they read alike: the random-values test).
    let node_major = Command::new("node")
        .args(["-p", "process.versions.node.split('.')[0]"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|v| v.trim().parse::<u32>().ok());
    let mut checked = Vec::new();
    for (model, program, args) in [
        (Model::Node, "node", ["-e", node].as_slice()),
        (
            Model::PythonDotenv,
            "python3",
            ["-I", "-c", python].as_slice(),
        ),
    ] {
        if model == Model::Node && node_major.is_some_and(|major| major < 24) {
            println!("Node {node_major:?} predates the parser the model follows: skipped");
            continue;
        }
        let Some(real) = real_reads(program, args, &texts) else {
            continue;
        };
        checked.push(model);
        let mut wrong = Vec::new();
        for (text, real) in texts.iter().zip(&real) {
            let modelled = model_read(model, text);
            if &modelled != real {
                wrong.push(format!("{text:?}\n  model {modelled:?}\n  real  {real:?}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "{model:?}: {} of {} files read differently, e.g.\n{}",
            wrong.len(),
            texts.len(),
            wrong[..wrong.len().min(5)].join("\n")
        );
    }
    println!("reader models checked against: {checked:?}");
}

/// 360 values from a fixed seed into twelve files, two of them CRLF: every reader reads each
/// key exactly, or `env set` named that reader for it, or refused the value with nothing
/// written; no set changes how any reader reads another key, and nothing runs.
#[cfg(unix)]
#[test]
fn random_values_read_back_exactly_or_are_named_or_refused() {
    const FILES: usize = 12;
    const KEYS: usize = 30;
    let mut rng = Lcg(0x5a5_1313);
    let mut files = Vec::new();
    for n in 0..FILES {
        let keys = (0..KEYS).map(|k| {
            let key = if k > 3 && rng.below(5) == 0 {
                format!("K{}", rng.below(k))
            } else {
                format!("K{k}")
            };
            (key, random_value(&mut rng))
        });
        files.push((n, keys.collect::<Vec<_>>()));
    }
    let said = common::pooled(&files, |(n, keys)| {
        let n = *n;
        let (mut written, mut refused, mut warned) = (0, 0, 0);
        let mut ran = Vec::new();
        let dir = TempDir::new("quote-fuzz");
        let trip = Tripwire::new(dir.path());
        let name = if n % 2 == 0 { ".env" } else { ".envrc" };
        let crlf = n % 6 == 5;
        let file = dir.join(name);
        fs::write(&file, if crlf { "S0=start\r\n" } else { "S0=start\n" }).unwrap();
        let mut want = BTreeMap::from([("S0".to_string(), b"start".to_vec())]);
        let mut skip: BTreeMap<String, Vec<Reader>> = BTreeMap::new();
        if crlf {
            let shells = Reader::ALL.into_iter().filter(|r| r.is_shell()).collect();
            skip.insert("S0".to_string(), shells);
        }
        for (k, (key, value)) in keys.iter().enumerate() {
            let (key, value) = (key.clone(), value.clone());
            let case = format!(
                "file {n} {name}, {key} = {:?}",
                String::from_utf8_lossy(&value)
            );
            let before = fs::read(&file).unwrap();
            let (code, out, err) = set_bytes(&file, &key, &value, &[]);
            if code != 0 {
                refused += 1;
                assert_eq!(code, 1, "{case}: {out}{err}");
                assert_eq!(
                    fs::read(&file).unwrap(),
                    before,
                    "{case}: refused yet written"
                );
                assert!(
                    err.contains("refusing")
                        && [NODE, PYTHON, "dash", "bash", "zsh", "ksh"]
                            .iter()
                            .any(|name| err.contains(name)),
                    "{case}: a refusal names the reader: {err}"
                );
                continue;
            }
            written += 1;
            let readers = named(&err, &key);
            if !readers.is_empty() {
                warned += 1;
            }
            assert!(
                crlf || readers.iter().all(|r| !r.is_shell()),
                "{case}: the shells must read it exactly: {err}"
            );
            if value.len() >= 4 {
                assert!(
                    !err.contains(&*String::from_utf8_lossy(&value)),
                    "{case}: {err}"
                );
            }
            want.insert(key.clone(), value);
            skip.insert(key, readers);
            if k % 6 == 5 || k == KEYS - 1 {
                ran = assert_read(&file, &want, &skip, &trip, &case);
            }
        }
        (written, refused, warned, ran)
    });
    let sum = |part: fn(&(i32, i32, i32, _)) -> i32| said.iter().map(part).sum::<i32>();
    let (written, refused, warned) = (sum(|f| f.0), sum(|f| f.1), sum(|f| f.2));
    let ran = &said[FILES - 1].3;
    println!(
        "random values: {written} written ({warned} with a warning), {refused} refused; readers: {ran:?}"
    );
}

// ---- The shells, end to end ---------------------------------------------------------------------

/// Pieces of shell-sourced files: keys, quotes, operators, reserved words, here-documents,
/// functions, continuations.
const SHELL_PIECES: &[&str] = &[
    "K", "A_1", "export ", "=", " = ", "= ", "'", "\"", "`", "\\", "\\\\", "\\\"", "\\'", "\\n",
    "#", " #c", "$", "${A_1}", "${N:-d}", "$(", ")", ";", "&", "|", "{", "}", "(", " ", "\t", "\n",
    "\n", "\n", "v", "é", "x y", "=v", ":=", "~", "$'a\\tb'", "fi", "if ", " then", "done", "do ",
    "esac", "case ", " in", ";;", "<<E\n", "\nE\n", "\\\n", "()", "f()", "{ ", " }", "!", "*", "[",
    "]", "?", "&&", "||", " &\n", " | ", "K=", "A_1=", "\nK=", "\nA_1=", "=(", "$((1))", "${#A_1}",
    "\"$A_1\"", "'#'",
];

/// Whole lines that matter: a later statement that sets K on a line filed under another key,
/// zsh's parse error at an assignment in the background, pipelines (zsh and ksh run the last
/// part in the shell), syntax errors, a lone `;`, here-documents, functions, arrays.
const SHELL_SNIPPETS: &[&str] = &[
    "A_1=1 K=evil",
    "A_1=1; K=evil",
    "A_1=1 && K=evil",
    "X=1 &",
    "X=1 | K=evil",
    "fi",
    ";",
    ")",
    "if true; then",
    "f() { K=fn; }",
    "cat <<E\nK=in\nE",
    "K=(1 2)",
    "A_1=$(K=sub)",
    "export K",
    "unset K",
    "readonly A_1=1",
    "K+=more",
];

const SHELL_VALUE_PIECES: &[&str] = &[
    "v", "x y", "'", "\"", "$", "\\", "#", " #c", "`", "$(", ")", "${A_1}", "é", "\t", "=", ";",
    "&", "|", "~", "*", "?", "[", "!", "\n", "\\n", "$'", "'\"'", "%", "{", "}",
];

fn shell_line(rng: &mut Lcg) -> String {
    let keys = ["K", "A_1", "B_2"];
    match rng.below(10) {
        0..=3 => {
            let mut line = String::new();
            if rng.below(4) == 0 {
                line.push_str("export ");
            }
            line.push_str(keys[rng.below(keys.len())]);
            line.push('=');
            for _ in 0..rng.below(4) {
                line.push_str(SHELL_VALUE_PIECES[rng.below(SHELL_VALUE_PIECES.len())]);
            }
            line.replace('\n', "")
        }
        4..=6 => {
            let mut line = String::new();
            for _ in 0..1 + rng.below(6) {
                line.push_str(SHELL_PIECES[rng.below(SHELL_PIECES.len())]);
            }
            line
        }
        7 => "# comment".to_string(),
        8 => String::new(),
        _ => SHELL_SNIPPETS[rng.below(SHELL_SNIPPETS.len())].to_string(),
    }
}

/// The shells `env set`'s message says end up with K as written: all of them with no warning
/// for K, those after "written so that" with one, none when it names every shell.
fn exact_shells(err: &str) -> Vec<Reader> {
    let shells = [
        Reader::Sh,
        Reader::Bash,
        Reader::Dash,
        Reader::Zsh,
        Reader::Ksh,
    ];
    let Some(line) = err.lines().find(|l| l.contains("warning: K: ")) else {
        return shells.to_vec();
    };
    // A note that the line was rewritten claims what no warning claims: every shell reads it.
    let notes = &line[line.find("warning: K: ").unwrap_or(0) + "warning: K: ".len()..];
    if notes.split("; ").all(|n| n.contains(" rewritten as K=")) {
        return shells.to_vec();
    }
    let Some(at) = line.find("written so that ") else {
        return Vec::new();
    };
    let rest = &line[at + "written so that ".len()..];
    let list = &rest[..rest.find(" read it exactly").unwrap_or(0)];
    let names: Vec<&str> = list.split([',', ' ']).filter(|w| !w.is_empty()).collect();
    shells
        .into_iter()
        .filter(|shell| {
            let name = match shell {
                Reader::Sh => "sh",
                Reader::Bash => "bash",
                Reader::Dash => "dash",
                Reader::Zsh => "zsh",
                _ => "ksh",
            };
            names.contains(&name)
        })
        .collect()
}

fn find_program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

/// K as `program` exports it after `set -a; . ./.env` in `dir`, with nothing on PATH (`None`:
/// unset). An EXIT trap writes the environment to a file, so a shell that exits at an error
/// shows it too; the shell waits for its background jobs first, as bash runs the trap in one
/// that exits at an error too, which must not write last. The shell runs in its own process
/// group, killed after it; it may write files of 1 MiB at most, and has 30 s: `Err` when it is
/// still running then (a machine under load).
#[cfg(unix)]
fn sourced_k(program: &Path, flags: &[&str], dir: &Path) -> Result<Option<Vec<u8>>, ()> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let dump = dir.join("env.dump");
    let _ = fs::remove_file(&dump);
    let script = format!(
        "trap '/usr/bin/env -0 > {}' EXIT; set -a; . ./.env; wait",
        dump.display()
    );
    let mut cmd = Command::new(program);
    cmd.args(flags)
        .arg("-c")
        .arg(&script)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/nonexistent")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: the closure runs in the child before exec and only calls setrlimit, which is
    // async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            let cap = libc::rlimit {
                rlim_cur: 1 << 20,
                rlim_max: 1 << 20,
            };
            libc::setrlimit(libc::RLIMIT_FSIZE, &cap);
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|_| ())?;
    let group = child.id() as libc::pid_t;
    let started = Instant::now();
    let mut done = false;
    while !done && started.elapsed() < Duration::from_secs(30) {
        done = child.try_wait().map_err(|_| ())?.is_some();
        std::thread::sleep(Duration::from_millis(1));
    }
    // SAFETY: signals only the process group the child leads, which nothing else is in.
    unsafe { libc::killpg(group, libc::SIGKILL) };
    let _ = child.wait();
    if !done {
        return Err(());
    }
    let env = fs::read(&dump).unwrap_or_default();
    Ok(env
        .split(|&b| b == 0)
        .find_map(|entry| entry.strip_prefix(b"K=").map(<[u8]>::to_vec)))
}

/// 400 random shell-sourced files from a fixed seed, each given a random value for K: every
/// installed shell that the message says reads K exactly ends up with it. No shell may stop
/// before the line (an `exit`, a syntax error, a `${X?}`, zsh at a pattern no file matches), nor
/// set K again after it (`A=1 K=evil`, `unset K`, a pipeline's last part in zsh and ksh).
#[cfg(unix)]
#[test]
fn the_shells_end_up_with_every_value_env_set_says_they_read_exactly() {
    /// Of one file: written, refused, checked, stalled, and what was read otherwise.
    type Shells = (i32, i32, i32, i32, Vec<String>);
    const FILES: usize = 400;
    let installed: Vec<(Reader, PathBuf, &[&str])> = [
        (Reader::Sh, "sh", &[][..]),
        (Reader::Bash, "bash", &["--norc", "--noprofile"][..]),
        (Reader::Dash, "dash", &[][..]),
        (Reader::Zsh, "zsh", &["-f"][..]),
        (Reader::Ksh, "ksh", &[][..]),
    ]
    .into_iter()
    .filter_map(|(reader, name, flags)| Some((reader, find_program(name)?, flags)))
    .collect();
    if installed.is_empty() {
        println!("no shell installed: skipped");
        return;
    }
    let mut rng = Lcg(0x00c0_ffee);
    let mut files = Vec::new();
    for _ in 0..FILES {
        let mut lines: Vec<String> = (0..rng.below(7)).map(|_| shell_line(&mut rng)).collect();
        if rng.below(2) == 0 {
            lines.push(String::new());
        }
        let text = lines.join("\n");
        let mut value = String::new();
        for _ in 0..rng.below(5) {
            value.push_str(SHELL_VALUE_PIECES[rng.below(SHELL_VALUE_PIECES.len())]);
        }
        if value.ends_with('\n') {
            value.push('x');
        }
        files.push((text, value));
    }
    // Each file in a folder of its own: how many were written, refused, checked and stalled, and
    // what was read otherwise.
    let said = common::pooled(&files, |(text, value)| {
        let dir = TempDir::new("quote-shells");
        let file = dir.join(".env");
        let (mut checked, mut stalled, mut wrong) = (0, 0, Vec::new());
        fs::write(&file, text).unwrap();
        let (code, out, err) = set_bytes(&file, "K", value.as_bytes(), &[]);
        if code != 0 {
            assert_eq!(code, 1, "{text:?}: {out}{err}");
            assert_eq!(fs::read(&file).unwrap(), text.as_bytes(), "{text:?}");
            return (0, 1, 0, 0, wrong);
        }
        let exact = exact_shells(&err);
        for (reader, program, flags) in &installed {
            if !exact.contains(reader) {
                continue;
            }
            checked += 1;
            let Ok(got) = sourced_k(program, flags, dir.path()) else {
                stalled += 1;
                continue;
            };
            if got.as_deref() != Some(value.as_bytes()) {
                wrong.push(format!(
                    "{reader:?}: file {text:?}, value {value:?}, written {:?}, read {:?}; {}",
                    String::from_utf8_lossy(&fs::read(&file).unwrap()),
                    got.map(|g| String::from_utf8_lossy(&g).into_owned()),
                    err.trim()
                ));
            }
        }
        (1, 0, checked, stalled, wrong)
    });
    let sum = |part: fn(&Shells) -> i32| said.iter().map(part).sum::<i32>();
    let (written, refused) = (sum(|f| f.0), sum(|f| f.1));
    let (checked, stalled) = (sum(|f| f.2), sum(|f| f.3));
    let wrong: Vec<String> = said.into_iter().flat_map(|file| file.4).collect();
    println!(
        "shells end to end: {written} written, {refused} refused, {checked} checked, {stalled} \
         stalled; shells: {:?}",
        installed.iter().map(|(r, _, _)| r).collect::<Vec<_>>()
    );
    assert!(
        wrong.is_empty(),
        "{} of {checked} read K otherwise than the message says, e.g.\n{}",
        wrong.len(),
        wrong[..wrong.len().min(5)].join("\n")
    );
    // A shell that never finishes is the machine, not the file: only a few may.
    assert!(
        stalled * 20 <= checked,
        "{stalled} of {checked} shells ran past 30 s"
    );
}

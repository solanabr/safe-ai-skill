//! `env set` writes each value so that `source` reads it back exactly, and so do the dotenv
//! loaders wherever one spelling serves them all (H02).
//!
//! A value that needs quotes gets single quotes unless it holds a `'`, a `\\` pair or ends in a
//! backslash (python-dotenv reads those differently inside single quotes); then double quotes,
//! which every loader reads alike only without `\ " $ ``. A value no spelling serves everywhere is
//! written for the shell, and `env set` names the loaders that read it differently, by key and
//! never by value. Each row is checked byte for byte, then read back by `bash` (`set -a; . ./FILE`,
//! as scripts and direnv load `.env` and `.envrc`), by Node's `util.parseEnv` (the `--env-file`
//! parser) and by python-dotenv (literal parsing, `interpolate=False`) where they are installed.
//! Each new value is followed by lines holding both quote characters, so a quote that a loader
//! closes elsewhere than the shell does shows up as a changed sentinel.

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
        value: "${HOME}/x",
        spelling: "'${HOME}/x'",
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
        value: "abc\\",
        spelling: "\"abc\\\\\"",
        misread_by: &[NODE, PYTHON],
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
            assert_eq!(
                fs::read_to_string(&file).unwrap(),
                format!("S0=start\n{export}K={}\n{TRAILER}", row.spelling),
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
print(json.dumps(dotenv_values(sys.argv[1], interpolate=False)))\n";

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

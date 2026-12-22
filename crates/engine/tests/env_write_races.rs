//! What `env set|unset|init-schema` write when the file changes while they work (H01), and when
//! what they write would outgrow what the readers of env files take (H04).
//!
//! `env set` reads the value on stdin, which can take seconds while the user types it. Anything
//! another process does to the file meanwhile (creating it, editing it, tightening its mode,
//! pointing its link elsewhere) is either kept or the edit is refused with nothing written. The
//! races are made deterministic with a stdin that acts before it hands over the value. The
//! narrow window between the last comparison and the rename is the writer's own business
//! (unit tests in `env::tests`); see the H01 note in `env/mod.rs`.

mod common;

use std::cell::Cell;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::env;

/// A stdin that runs `act` on its first read, before it hands over `value`: something another
/// process does while the user types.
struct Typing<'a> {
    act: Option<Box<dyn FnOnce() + 'a>>,
    value: &'a [u8],
}

impl Read for Typing<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(act) = self.act.take() {
            act();
        }
        let n = self.value.len().min(buf.len());
        buf[..n].copy_from_slice(&self.value[..n]);
        self.value = &self.value[n..];
        Ok(n)
    }
}

/// `env <args>` in process with `reader` as stdin: (exit code, stdout, stderr).
fn run(args: &[&str], reader: &mut dyn Read) -> (u8, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let stdin = env::Stdin {
        reader,
        is_tty: false,
    };
    let code = env::run(&args, stdin, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// No temp file of the writer is left in `dir`.
fn assert_no_temp_files(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        assert!(!name.ends_with(".tmp"), "leftover temp file {name}");
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

// ---------------------------------------------------------------------------------------
// H01: the file changes while the value is typed
// ---------------------------------------------------------------------------------------

#[test]
fn a_file_created_while_the_value_is_typed_is_kept() {
    let dir = TempDir::new("race-created");
    let file = dir.join(".env");
    let made = file.clone();
    let mut stdin = Typing {
        act: Some(Box::new(move || {
            fs::write(&made, "B_KEY=keep-me\n").unwrap();
            #[cfg(unix)]
            chmod(&made, 0o640);
        })),
        value: b"a-value\n",
    };
    let (code, out, err) = run(&["set", &arg(&file), "A_KEY"], &mut stdin);
    assert_eq!(code, 0, "{err}");
    assert_eq!(read(&file), "B_KEY=keep-me\nA_KEY=a-value\n");
    assert!(out.starts_with("added A_KEY L2 "), "{out}");
    assert!(
        !out.contains("created"),
        "it was there by the time it was written: {out}"
    );
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o640, "the file's own mode stays");
    assert_no_temp_files(dir.path());
}

#[cfg(unix)]
#[test]
fn a_mode_tightened_while_the_value_is_typed_is_kept() {
    let dir = TempDir::new("race-mode");
    let file = dir.join(".env");
    fs::write(&file, "A=1\n").unwrap();
    chmod(&file, 0o644);
    let tightened = file.clone();
    let mut stdin = Typing {
        act: Some(Box::new(move || chmod(&tightened, 0o600))),
        value: b"v",
    };
    let (code, _, err) = run(&["set", &arg(&file), "B"], &mut stdin);
    assert_eq!(code, 0, "{err}");
    assert_eq!(read(&file), "A=1\nB=v\n");
    assert_eq!(mode(&file), 0o600, "the tighter mode set meanwhile stays");
    assert_no_temp_files(dir.path());
}

#[test]
fn an_edit_made_while_the_value_is_typed_is_kept() {
    let dir = TempDir::new("race-edited");
    let file = dir.join(".env.local");
    fs::write(&file, "A=1\n").unwrap();
    let edited = file.clone();
    let mut stdin = Typing {
        act: Some(Box::new(move || {
            fs::write(&edited, "A=1\nB=2\n").unwrap();
        })),
        value: b"v",
    };
    let (code, _, err) = run(&["set", &arg(&file), "C"], &mut stdin);
    assert_eq!(code, 0, "{err}");
    assert_eq!(read(&file), "A=1\nB=2\nC=v\n");
    assert_no_temp_files(dir.path());
}

#[cfg(unix)]
#[test]
fn a_link_pointed_elsewhere_while_the_value_is_typed_is_refused() {
    let dir = TempDir::new("race-relink");
    let (a, b, link) = (dir.join("a.env"), dir.join("b.env"), dir.join(".env"));
    fs::write(&a, "A=1\n").unwrap();
    fs::write(&b, "B=1\n").unwrap();
    std::os::unix::fs::symlink("a.env", &link).unwrap();
    let moved = link.clone();
    let mut stdin = Typing {
        act: Some(Box::new(move || {
            fs::remove_file(&moved).unwrap();
            std::os::unix::fs::symlink("b.env", &moved).unwrap();
        })),
        value: b"v",
    };
    let (code, out, err) = run(&["set", &arg(&link), "K"], &mut stdin);
    assert_eq!(code, 1, "{out}{err}");
    assert!(
        err.contains("changed while being edited") && err.contains("nothing written"),
        "{err}"
    );
    assert_eq!((read(&a), read(&b)), ("A=1\n".into(), "B=1\n".into()));
    assert_no_temp_files(dir.path());
}

#[test]
fn a_file_refused_before_the_value_is_read_consumes_no_input() {
    let dir = TempDir::new("race-preflight");
    fs::write(dir.join(".env.example"), "A=1\n").unwrap();
    fs::write(dir.join("notes.txt"), "A=1\n").unwrap();
    fs::create_dir(dir.join("folder.env")).unwrap();
    let cases = [
        dir.join("notes.txt"),
        dir.join(".env.example"),
        dir.join(".env.schema"),
        dir.join("folder.env"),
        dir.join("no-such-dir").join(".env"),
    ];
    for file in cases {
        let touched = Cell::new(false);
        let mut stdin = Typing {
            act: Some(Box::new(|| touched.set(true))),
            value: b"secret-value-1234",
        };
        let (code, _, err) = run(&["set", &arg(&file), "K"], &mut stdin);
        assert_eq!(code, 1, "{}: {err}", file.display());
        assert!(!touched.get(), "{}: stdin was read", file.display());
        assert!(!err.contains("secret-value-1234"), "{err}");
    }
}

#[test]
fn a_key_that_is_no_shell_name_is_refused_before_the_value_is_read() {
    let dir = TempDir::new("race-dotted");
    let file = dir.join(".env");
    fs::write(&file, "app.token=old\n").unwrap();
    for key in ["app.token", "new.key"] {
        let touched = Cell::new(false);
        let mut stdin = Typing {
            act: Some(Box::new(|| touched.set(true))),
            value: b"secret-value-1234",
        };
        let (code, _, err) = run(&["set", &arg(&file), key], &mut stdin);
        assert_eq!(code, 1, "{key}: {err}");
        assert!(!touched.get(), "{key}: stdin was read");
        assert!(err.contains("shell variable name"), "{err}");
        assert_eq!(read(&file), "app.token=old\n");
    }
}

/// Two `env set` on a file that does not exist yet: one creates it, the other one finds it there
/// and edits what it holds. Both keys stay.
#[test]
fn two_sets_creating_the_same_file_keep_both_keys() {
    for round in 0..20 {
        let dir = TempDir::new("race-create-two");
        let file = dir.join(".env");
        let start = std::sync::Barrier::new(2);
        let results: Vec<(u8, String, String)> = std::thread::scope(|s| {
            let handles: Vec<_> = ["A", "B"]
                .into_iter()
                .map(|key| {
                    let (file, start) = (&file, &start);
                    s.spawn(move || {
                        start.wait();
                        let mut value: &[u8] = b"v";
                        run(&["set", &arg(file), key], &mut value)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (code, _, err) in &results {
            assert_eq!(*code, 0, "round {round}: {err}");
        }
        let text = read(&file);
        assert!(
            text == "A=v\nB=v\n" || text == "B=v\nA=v\n",
            "round {round}: {text:?}"
        );
        assert_no_temp_files(dir.path());
    }
}

// ---------------------------------------------------------------------------------------
// H04: what env writes stays within what its readers take
// ---------------------------------------------------------------------------------------

const SCHEMA_LIMIT: usize = 64 * 1024;

/// A `.env` whose `init-schema` output is `size` bytes: the header is measured with one short
/// key, then filled with keys of 30 characters and one longer key for the rest.
fn env_for_schema_of(dir: &Path, size: usize) -> PathBuf {
    let file = dir.join(".env");
    fs::write(&file, "A=1\n").unwrap();
    let mut none: &[u8] = b"";
    let (code, _, err) = run(&["init-schema", &arg(&file)], &mut none);
    assert_eq!(code, 0, "{err}");
    let schema = dir.join(".env.schema");
    let header = fs::metadata(&schema).unwrap().len() as usize - "A=\n".len();
    fs::remove_file(&schema).unwrap();
    let room = size - header;
    let (count, rest) = (room / 32, room % 32);
    let mut keys: Vec<String> = (1..count).map(|i| format!("K{i:029}")).collect();
    keys.push(format!("L{:0width$}", 0, width = 29 + rest));
    let body: String = keys.iter().map(|k| format!("{k}=1\n")).collect();
    fs::write(&file, body).unwrap();
    file
}

#[test]
fn init_schema_writes_64_kib_and_refuses_one_byte_more() {
    let dir = TempDir::new("schema-limit");
    let file = env_for_schema_of(dir.path(), SCHEMA_LIMIT);
    let schema = dir.join(".env.schema");
    let mut none: &[u8] = b"";
    let (code, _, err) = run(&["init-schema", &arg(&file)], &mut none);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fs::metadata(&schema).unwrap().len() as usize, SCHEMA_LIMIT);
    // `env keys` uses it.
    let (code, out, err) = run(&["keys", &arg(&file), "--json"], &mut none);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema"], ".env.schema", "{v}");
    assert!(v.get("schema_ignored").is_none(), "{v}");

    let over = TempDir::new("schema-over");
    let file = env_for_schema_of(over.path(), SCHEMA_LIMIT + 1);
    let (code, out, err) = run(&["init-schema", &arg(&file)], &mut none);
    assert_eq!(code, 1, "{out}");
    assert!(
        err.contains(
            "would be 65537 bytes, over the 64 KiB that env keys and the read gate accept"
        ),
        "{err}"
    );
    assert!(!over.join(".env.schema").exists(), "nothing is written");
    assert_no_temp_files(over.path());
}

/// `env keys` text and JSON for `file`, with no `--require`.
fn keys_both(file: &Path) -> (String, serde_json::Value) {
    let mut none: &[u8] = b"";
    let (code, text, err) = run(&["keys", &arg(file)], &mut none);
    assert_eq!(code, 0, "{err}");
    let (code, json, err) = run(&["keys", &arg(file), "--json"], &mut none);
    assert_eq!(code, 0, "{err}");
    (text, serde_json::from_str(&json).unwrap())
}

#[test]
fn keys_says_why_a_schema_beside_the_file_is_ignored() {
    let dir = TempDir::new("schema-ignored");
    let file = dir.join(".env");
    fs::write(&file, "API_KEY=abcdef123456\n").unwrap();
    let schema = dir.join(".env.schema");

    // Absent: nothing to say.
    let (text, v) = keys_both(&file);
    assert!(!text.contains("ignored"), "{text}");
    assert!(v.get("schema_ignored").is_none(), "{v}");

    // Too large.
    let mut big = String::from("# @defaultSensitive=true\nAPI_KEY=\n");
    big.push_str(&"#".repeat(SCHEMA_LIMIT + 1 - big.len() - 1));
    big.push('\n');
    assert_eq!(big.len(), SCHEMA_LIMIT + 1);
    fs::write(&schema, &big).unwrap();
    let (text, v) = keys_both(&file);
    let why = "65537 bytes, over the 64 KiB that env keys and the read gate accept";
    assert!(
        text.contains(&format!("# .env.schema ignored: {why}")),
        "{text}"
    );
    assert_eq!(v["schema_ignored"], why, "{v}");
    assert!(v.get("schema").is_none(), "{v}");
    // `--require` exits as before.
    let mut none: &[u8] = b"";
    let (code, _, _) = run(&["keys", &arg(&file), "--require", "API_KEY"], &mut none);
    assert_eq!(code, 0);
    let (code, _, _) = run(&["keys", &arg(&file), "--require", "NOPE"], &mut none);
    assert_eq!(code, 3);

    // Not a regular file.
    fs::remove_file(&schema).unwrap();
    fs::create_dir(&schema).unwrap();
    let (text, v) = keys_both(&file);
    assert!(
        text.contains("# .env.schema ignored: not a regular file"),
        "{text}"
    );
    assert_eq!(v["schema_ignored"], "not a regular file", "{v}");
    fs::remove_dir(&schema).unwrap();

    #[cfg(unix)]
    {
        // A link to nothing.
        std::os::unix::fs::symlink("gone.schema", &schema).unwrap();
        let (text, v) = keys_both(&file);
        assert!(text.contains("# .env.schema ignored: "), "{text}");
        assert!(
            v["schema_ignored"]
                .as_str()
                .is_some_and(|s| s.contains("cannot be read")),
            "{v}"
        );
        fs::remove_file(&schema).unwrap();

        // Unreadable (skipped where permissions do not bind, as for root).
        fs::write(&schema, "API_KEY=\n").unwrap();
        chmod(&schema, 0o000);
        if fs::File::open(&schema).is_err() {
            let (text, v) = keys_both(&file);
            assert!(
                text.contains("# .env.schema ignored: cannot be read"),
                "{text}"
            );
            assert!(
                v["schema_ignored"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("cannot be read")),
                "{v}"
            );
        }
        chmod(&schema, 0o644);
    }

    // A good schema is used again.
    fs::write(&schema, "# @defaultSensitive=true\nAPI_KEY=\n").unwrap();
    let (text, v) = keys_both(&file);
    assert!(!text.contains("ignored"), "{text}");
    assert_eq!(v["schema"], ".env.schema", "{v}");
}

const REDACT_LIMIT: usize = 1 << 20;

#[test]
fn set_warns_when_it_leaves_the_file_over_1_mib() {
    let dir = TempDir::new("redact-limit");
    let file = dir.join(".env");
    // A comment line, so that `K=v` brings the file to exactly 1 MiB.
    let filler = format!("#{}\n", "x".repeat(REDACT_LIMIT - "K=v\n".len() - 2));
    fs::write(&file, &filler).unwrap();
    let mut value: &[u8] = b"v";
    let (code, _, err) = run(&["set", &arg(&file), "K"], &mut value);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fs::metadata(&file).unwrap().len() as usize, REDACT_LIMIT);
    assert!(!err.contains("1 MiB"), "{err}");

    let mut value: &[u8] = b"vv";
    let (code, _, err) = run(&["set", &arg(&file), "K"], &mut value);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        fs::metadata(&file).unwrap().len() as usize,
        REDACT_LIMIT + 1
    );
    assert!(
        err.contains(".env is 1048577 bytes, over 1 MiB") && err.contains("redact"),
        "{err}"
    );

    // Removing a key from a file that stays over 1 MiB says so too.
    fs::write(&file, format!("{filler}K=vv\nX=1\n")).unwrap();
    let mut none: &[u8] = b"";
    let (code, _, err) = run(&["unset", &arg(&file), "X"], &mut none);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("over 1 MiB"), "{err}");
}

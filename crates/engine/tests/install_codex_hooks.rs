//! `install.sh` and the Codex hooks: Codex hooks copied from the template before 1.3.9 run
//! `safe-ai-skill adapt codex …` by name, so the first `safe-ai-skill` on `PATH` runs them. The
//! installer points those commands at the shim it just installed and changes nothing else.
//!
//! Each case runs the real `install.sh` against a local fake release: a `curl` first on `PATH`
//! copies the asset named by the URL's last part from a fixture dir, so nothing is fetched. The
//! Claude Code plugin step is off (`SAFE_AI_SKILL_PLUGIN=0`), and `HOME` is a temp dir.

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempDir;
use serde_json::Value;
use sha2::{Digest, Sha256};

const INSTALL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../install.sh");
const TEMPLATE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../adapters/codex/hooks.json"
);

/// install.sh's name for this machine, when it supports it.
fn platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        _ => None,
    }
}

/// A hooks file as the template before 1.3.9 wrote it (the shim by name, no redaction, no prompt
/// guard or session end), plus a hook of the user's own.
fn old_hooks() -> String {
    let template = std::fs::read_to_string(TEMPLATE).unwrap();
    let mut v: Value = serde_json::from_str(&template).unwrap();
    for added in ["PostToolUse", "UserPromptSubmit", "SessionEnd"] {
        v["hooks"].as_object_mut().unwrap().remove(added);
    }
    let text = v.to_string();
    let by_name = text.replace(
        "~/.local/bin/safe-ai-skill adapt codex",
        "safe-ai-skill adapt codex",
    );
    v = serde_json::from_str(&by_name).unwrap();
    v["hooks"]["Stop"] = serde_json::json!([
        {"hooks": [{"type": "command", "command": "my-notifier --done", "timeout": 5}]}
    ]);
    serde_json::to_string_pretty(&v).unwrap()
}

struct Setup {
    _dir: TempDir,
    home: PathBuf,
    release: PathBuf,
    fakebin: PathBuf,
}

fn setup(tag: &str) -> Option<Setup> {
    let plat = platform()?;
    let dir = TempDir::new(tag);
    let (home, release, fakebin) = (dir.join("home"), dir.join("release"), dir.join("fakebin"));
    for d in [&home, &release, &fakebin] {
        std::fs::create_dir_all(d).unwrap();
    }
    let assets = [
        (format!("safe-ai-skill-{plat}"), "#!/bin/sh\necho engine\n"),
        ("safe-ai-skill-shim".to_string(), "#!/bin/sh\necho shim\n"),
    ];
    let mut sums = String::new();
    for (name, body) in &assets {
        std::fs::write(release.join(name), body).unwrap();
        sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(body.as_bytes())));
    }
    std::fs::write(release.join("SHA256SUMS"), sums).unwrap();
    let curl = fakebin.join("curl");
    std::fs::write(
        &curl,
        "#!/bin/sh\nout=; url=\nwhile [ $# -gt 0 ]; do\n  case $1 in\n    -o) out=$2; shift 2 ;;\n    -*) shift ;;\n    *) url=$1; shift ;;\n  esac\ndone\nexec cp \"$FAKE_RELEASE/${url##*/}\" \"$out\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
    Some(Setup {
        _dir: dir,
        home,
        release,
        fakebin,
    })
}

struct Out {
    code: Option<i32>,
    stderr: String,
}

impl Setup {
    fn install(&self, bin_dir: &Path, codex_home: Option<&Path>) -> Out {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(INSTALL)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.fakebin.display()))
            .env("TMPDIR", std::env::temp_dir())
            .env("FAKE_RELEASE", &self.release)
            .env("SAFE_AI_SKILL_BIN_DIR", bin_dir)
            .env("SAFE_AI_SKILL_PLUGIN", "0");
        if let Some(c) = codex_home {
            cmd.env("CODEX_HOME", c);
        }
        let out = cmd.output().unwrap();
        Out {
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

/// Every safe-ai-skill hook command in `text`.
fn commands(text: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(text).expect("still JSON");
    let mut out = Vec::new();
    for groups in v["hooks"].as_object().unwrap().values() {
        for group in groups.as_array().unwrap() {
            for hook in group["hooks"].as_array().unwrap() {
                let command = hook["command"].as_str().unwrap();
                if command.contains("safe-ai-skill adapt codex") {
                    out.push(command.to_string());
                }
            }
        }
    }
    out
}

#[test]
fn hooks_that_call_the_shim_by_name_get_its_path() {
    let Some(s) = setup("install-codex-pin") else {
        return;
    };
    let hooks = s.home.join(".codex/hooks.json");
    std::fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    let before = old_hooks();
    std::fs::write(&hooks, &before).unwrap();
    std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o600)).unwrap();

    let out = s.install(&s.home.join(".local/bin"), None);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(s.home.join(".local/bin/safe-ai-skill").is_file());

    let after = std::fs::read_to_string(&hooks).unwrap();
    let found = commands(&after);
    assert_eq!(found.len(), commands(&before).len());
    for command in &found {
        assert!(
            command.starts_with("~/.local/bin/safe-ai-skill adapt codex "),
            "{command}"
        );
    }
    assert!(after.contains("my-notifier --done"), "{after}");
    assert_eq!(
        after.replace(
            "~/.local/bin/safe-ai-skill adapt codex",
            "safe-ai-skill adapt codex"
        ),
        before,
        "nothing else changes"
    );
    let mode = std::fs::metadata(&hooks).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "the file keeps its mode");
    assert!(out.stderr.contains("/hooks"), "{}", out.stderr);
    assert!(out.stderr.contains("doctor --codex"), "{}", out.stderr);
    // No redaction group is added; install.sh says once that it is off, with the group to add.
    assert!(after.find("PostToolUse").is_none(), "{after}");
    assert_eq!(
        out.stderr.matches(REDACTION_OFF).count(),
        1,
        "{}",
        out.stderr
    );
    assert!(
        out.stderr
            .contains("~/.local/bin/safe-ai-skill adapt codex redact --block-with-redaction"),
        "{}",
        out.stderr
    );

    // The group printed is the template's.
    let line = out
        .stderr
        .lines()
        .find_map(|l| l.strip_prefix("safe-ai-skill:   \"PostToolUse\": "))
        .expect("the group to add");
    let printed: Value = serde_json::from_str(line).expect("the group is JSON");
    let template: Value =
        serde_json::from_str(&std::fs::read_to_string(TEMPLATE).unwrap()).unwrap();
    assert_eq!(printed, template["hooks"]["PostToolUse"]);
    // And once that the prompt guard and the session end are off, with their groups.
    assert_eq!(out.stderr.matches(GROUPS_OFF).count(), 1, "{}", out.stderr);
    assert_eq!(
        printed_groups(&out.stderr),
        ["UserPromptSubmit", "SessionEnd"]
    );

    // Run again: already by path, so the file is left alone; the redaction note stays.
    let out = s.install(&s.home.join(".local/bin"), None);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(std::fs::read_to_string(&hooks).unwrap(), after);
    assert!(!out.stderr.contains("now run the shim"), "{}", out.stderr);
    assert_eq!(
        out.stderr.matches(REDACTION_OFF).count(),
        1,
        "{}",
        out.stderr
    );
}

/// What install.sh says about a Codex hooks file without the redaction group.
const REDACTION_OFF: &str = "don't redact secrets in tool results";

/// What install.sh says about a Codex hooks file without the prompt guard or the session end.
const GROUPS_OFF: &str = "have no ";

/// The groups install.sh prints to add for the prompt guard and the session end, checked against
/// the template's: their names, in order.
fn printed_groups(stderr: &str) -> Vec<String> {
    let template: Value =
        serde_json::from_str(&std::fs::read_to_string(TEMPLATE).unwrap()).unwrap();
    let mut names = Vec::new();
    for event in ["UserPromptSubmit", "SessionEnd"] {
        let prefix = format!("safe-ai-skill:   \"{event}\": ");
        if let Some(line) = stderr.lines().find_map(|l| l.strip_prefix(prefix.as_str())) {
            let printed: Value = serde_json::from_str(line).expect("the group is JSON");
            assert_eq!(printed, template["hooks"][event], "{event}");
            names.push(event.to_string());
        }
    }
    names
}

/// A hooks file of 1.3.9 to 1.3.12 (the shim by path, redaction on): install.sh says once which of
/// the prompt guard and the session end it lacks, with the groups to add, and changes nothing.
#[test]
fn a_hooks_file_without_the_prompt_guard_or_the_session_end_gets_the_groups_to_add() {
    let Some(s) = setup("install-codex-groups") else {
        return;
    };
    let hooks = s.home.join(".codex/hooks.json");
    std::fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    let template: Value =
        serde_json::from_str(&std::fs::read_to_string(TEMPLATE).unwrap()).unwrap();
    for (missing, want) in [
        (
            &["UserPromptSubmit", "SessionEnd"][..],
            &["UserPromptSubmit", "SessionEnd"][..],
        ),
        (&["SessionEnd"], &["SessionEnd"]),
        (&["UserPromptSubmit"], &["UserPromptSubmit"]),
    ] {
        let mut v = template.clone();
        for event in missing {
            v["hooks"].as_object_mut().unwrap().remove(*event);
        }
        let before = serde_json::to_string_pretty(&v).unwrap();
        std::fs::write(&hooks, &before).unwrap();
        let out = s.install(&s.home.join(".local/bin"), None);
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        assert_eq!(std::fs::read_to_string(&hooks).unwrap(), before);
        assert_eq!(out.stderr.matches(GROUPS_OFF).count(), 1, "{}", out.stderr);
        assert_eq!(printed_groups(&out.stderr), want, "{}", out.stderr);
        assert!(!out.stderr.contains(REDACTION_OFF), "{}", out.stderr);
        assert!(!out.stderr.contains("now run the shim"), "{}", out.stderr);
    }
}

/// A hooks file copied from the current template (shim by path, redaction on): nothing to say.
#[test]
fn a_current_hooks_file_is_left_alone() {
    let Some(s) = setup("install-codex-current") else {
        return;
    };
    let hooks = s.home.join(".codex/hooks.json");
    std::fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    let template = std::fs::read_to_string(TEMPLATE).unwrap();
    std::fs::write(&hooks, &template).unwrap();
    let out = s.install(&s.home.join(".local/bin"), None);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(std::fs::read_to_string(&hooks).unwrap(), template);
    assert!(!out.stderr.contains("Codex"), "{}", out.stderr);
}

#[test]
fn codex_home_and_a_bin_dir_outside_the_home() {
    let Some(s) = setup("install-codex-home") else {
        return;
    };
    let codex_home = s.home.join("cx");
    std::fs::create_dir_all(&codex_home).unwrap();
    std::fs::write(codex_home.join("hooks.json"), old_hooks()).unwrap();
    // Codex reads $CODEX_HOME instead of ~/.codex, so this one is not touched.
    std::fs::create_dir_all(s.home.join(".codex")).unwrap();
    std::fs::write(s.home.join(".codex/hooks.json"), old_hooks()).unwrap();
    let bin = s._dir.join("opt-bin");

    let out = s.install(&bin, Some(&codex_home));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let after = std::fs::read_to_string(codex_home.join("hooks.json")).unwrap();
    let shim = bin.join("safe-ai-skill");
    for command in commands(&after) {
        assert!(
            command.starts_with(&format!("{} adapt codex ", shim.display())),
            "{command}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(s.home.join(".codex/hooks.json")).unwrap(),
        old_hooks()
    );
}

#[test]
fn a_path_a_hook_command_cannot_hold_is_left_to_the_user() {
    let Some(s) = setup("install-codex-space") else {
        return;
    };
    let hooks = s.home.join(".codex/hooks.json");
    std::fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    std::fs::write(&hooks, old_hooks()).unwrap();
    let bin = s._dir.join("my bin");

    let out = s.install(&bin, None);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(std::fs::read_to_string(&hooks).unwrap(), old_hooks());
    assert!(out.stderr.contains("by name"), "{}", out.stderr);
    assert!(
        out.stderr.contains(&hooks.display().to_string()),
        "{}",
        out.stderr
    );
    // The groups are named, with no command a hook could not hold.
    assert!(
        out.stderr
            .contains("put these groups of adapters/codex/hooks.json in it"),
        "{}",
        out.stderr
    );
    assert!(printed_groups(&out.stderr).is_empty(), "{}", out.stderr);
}

#[test]
fn no_codex_hooks_file_is_created() {
    let Some(s) = setup("install-codex-none") else {
        return;
    };
    let out = s.install(&s.home.join(".local/bin"), None);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(!s.home.join(".codex").exists());
    assert!(!out.stderr.contains("Codex"), "{}", out.stderr);
}

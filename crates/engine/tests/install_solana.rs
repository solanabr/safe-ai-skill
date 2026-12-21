//! Exercise the real `install.sh --solana` against the engine's user and project policy readers.

#![cfg(unix)]

mod common;
#[path = "install_plugin/harness.rs"]
mod harness;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

use harness::{setup, Out, Setup, INSTALLS};
use safe_ai_skill::policy::{solana, Policy};

fn installer() -> Option<(Setup, PathBuf)> {
    let mut s = setup("install-solana")?;
    s.solana = true;
    let path = s.dir.join("home").join(solana::USER_CONFIG);
    Some((s, path))
}

fn assert_refused(out: &Out) {
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("the Solana rules are NOT on"),
        "{}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("the Solana rules are on"),
        "{}",
        out.stderr
    );
}

/// Even when the switch is already on, keep exactly one copy.
#[test]
fn plain_settings_turn_on_and_keep_their_lines() {
    for (before, after) in [
        (None, "solana: on\n"),
        (Some(""), "solana: on\n"),
        (Some("tier: high\n"), "tier: high\nsolana: on\n"),
        (Some("solana: off\n"), "solana: on\n"),
        (Some("solana: on\n"), "solana: on\n"),
        (Some("solana: \"off\"\n"), "solana: on\n"),
        (Some("solana: 'off' # mine\n"), "# mine\nsolana: on\n"),
        (Some("# mine\n\n"), "# mine\n\nsolana: on\n"),
        (Some("tier: high"), "tier: high\nsolana: on\n"),
        (Some("tier: high\r\n"), "tier: high\r\nsolana: on\r\n"),
        (
            Some("solana: off\r\n# mine\r\n"),
            "solana: on\r\n# mine\r\n",
        ),
    ] {
        let Some((s, path)) = installer() else { return };
        if let Some(text) = before {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
        }
        let out = s.install("[]", "[]");
        assert_eq!(out.code, Some(0), "{before:?}: {}", out.stderr);
        assert_eq!(out.calls, INSTALLS);
        assert!(out
            .stderr
            .contains("the Solana rules are on for every project"));
        assert!(solana::user_on(&s.dir.join("home")), "{before:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), after, "{before:?}");
    }
}

/// When HOME is also the project, this file tightens the project policy.
#[test]
fn a_private_overlay_keeps_its_mode_and_tightening() {
    let Some((s, path)) = installer() else { return };
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "solana: off\nsecrets:\n  env_read: deny\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let out = s.install("[]", "[]");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let home = s.dir.join("home");
    assert!(solana::user_on(&home));
    let policy = Policy::load(&home);
    assert_eq!(policy.secrets.env_read, "deny");
    assert_eq!(policy.ignored_notice(), None);
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

fn refuse(text: &str) {
    let Some((s, path)) = installer() else { return };
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    let out = s.install("[]", "[]");
    assert_eq!(out.calls, INSTALLS);
    assert_refused(&out);
    assert!(out.stderr.contains("add `solana: on`"), "{}", out.stderr);
    assert_eq!(fs::read(&path).unwrap(), text.as_bytes());
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    assert!(!solana::user_on(&s.dir.join("home")));
}

#[test]
fn an_unusable_policy_path_still_runs_the_plugin_step() {
    let Some((s, path)) = installer() else { return };
    fs::create_dir_all(&path).unwrap();
    let out = s.install("[]", "[]");
    assert_eq!(out.calls, INSTALLS);
    assert_refused(&out);
    assert!(path.is_dir());
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

#[test]
fn flow_mapping_is_left_alone() {
    refuse("{solana: off}\n");
}

#[test]
fn json_is_left_alone() {
    refuse("{\"solana\": \"off\"}\n");
}

#[test]
fn quoted_key_is_left_alone() {
    refuse("\"solana\": off\n");
}

#[test]
fn spaced_key_is_left_alone() {
    refuse("solana : off\n");
}

#[test]
fn document_end_is_left_alone() {
    refuse("tier: high\n...\n");
}

#[test]
fn byte_order_mark_is_left_alone() {
    refuse("\u{feff}solana: off\n");
}

#[test]
fn ambiguous_settings_are_left_alone() {
    for text in [
        "---\nsolana: off\n",
        "solana: off\nsolana: off\n",
        "  solana: off\n",
        "solana: |\n  off\n",
        "solana: off\n  nested: value\n",
        "tier: high\ntier: medium\n",
    ] {
        refuse(text);
    }
}

#[test]
fn an_edit_must_fit_the_user_policy_reader() {
    let boundary = format!("#{}\n", "x".repeat(256 * 1024 - 2));
    refuse(&boundary);
}

#[test]
fn symlinks_and_their_targets_are_left_alone() {
    let Some((s, path)) = installer() else { return };
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let target = s.dir.join("private");
    symlink(&target, &path).unwrap();
    fs::write(&target, "solana: off\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let out = s.install("[]", "[]");
    assert_refused(&out);
    assert_eq!(out.calls, INSTALLS);
    assert_eq!(fs::read_link(&path).unwrap(), target);
    assert_eq!(fs::read_to_string(&target).unwrap(), "solana: off\n");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_file(&target).unwrap();
    assert_refused(&s.install("[]", "[]"));
    assert_eq!(fs::read_link(&path).unwrap(), target);
    assert!(!target.exists());
}

#[test]
fn skipping_the_plugin_cannot_hide_a_failed_policy_edit() {
    let Some((mut s, path)) = installer() else {
        return;
    };
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text = "{solana: off}\n";
    fs::write(&path, text).unwrap();
    for list in [
        r#"[{"id":"safe-ai-skill@safe-ai-skill","scope":"user"}]"#,
        r#"[{"id":"safe-ai-skill@stbr","scope":"user"}]"#,
        r#"[{"id":"safe-ai-skill@stbr","scope":"project"}]"#,
        r#"{"plugins":[{"id":"safe-ai-skill@stbr"}]}"#,
    ] {
        let out = s.install(list, "[]");
        assert_refused(&out);
        assert!(out.calls.is_empty());
    }
    s.plugin = false;
    let out = s.install("[]", "[]");
    assert_refused(&out);
    assert!(out.calls.is_empty());
    assert!(out.stderr.contains("SAFE_AI_SKILL_PLUGIN=0"));
    assert_eq!(fs::read_to_string(path).unwrap(), text);
}

//! A gate that panics still answers `ask`. Release builds abort on panic, so a
//! panic hook writes the answer before the abort. Needs the `test-hooks` feature:
//! `cargo test --features test-hooks --test panic_hook` (add `--release` for the abort path).
#![cfg(feature = "test-hooks")]

mod common;

use common::{permission_decision, Invocation, TempDir};

/// Through the plugin shim, the way `hooks.json` runs the gates: the gates a crash would skip
/// keep the panic's ask. A release build dies by SIGABRT after writing it, which the shim sees
/// as a crash; an unwinding build exits 0 and the shim passes the answer on as usual.
#[cfg(unix)]
#[test]
fn panicking_gates_keep_their_ask_through_the_shim() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let plat = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-x64",
        ("linux", "x86_64") => "linux-x64",
        ("linux", "aarch64") => "linux-arm64",
        _ => return,
    };
    let plugin = TempDir::new("panic-shim");
    let bin = plugin.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let shim = bin.join("safe-ai-skill");
    let engine = bin.join(format!("safe-ai-skill-{plat}"));
    std::fs::copy(
        format!("{root}/plugins/safe-ai-skill/bin/safe-ai-skill"),
        &shim,
    )
    .unwrap();
    std::fs::copy(common::bin(), &engine).unwrap();
    for f in [&shim, &engine] {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let stamped = Command::new("/bin/sh")
        .arg(format!("{root}/scripts/stamp-shim.sh"))
        .arg(&bin)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(stamped.success(), "stamp-shim.sh failed");

    for sub in [
        "gate-read",
        "gate-bash-secrets",
        "gate-tamper",
        "gate-webfetch",
    ] {
        let data = TempDir::new("panic-shim-data");
        let home = TempDir::new("panic-shim-home");
        let payload = serde_json::json!({
            "session_id": "it-panic",
            "cwd": home.path().to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": home.join("notes.md").to_str().unwrap() }
        })
        .to_string();
        let mut child = Command::new("/bin/sh")
            .arg(&shim)
            .arg(sub)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
            .env("CLAUDE_PLUGIN_DATA", data.path())
            .env("SAFE_AI_SKILL_TEST_PANIC", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{sub}: {stderr}");
        let json: serde_json::Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("{sub}: {e}: {stdout:?} {stderr}"));
        assert_eq!(permission_decision(&json).as_deref(), Some("ask"), "{sub}");
        if !cfg!(debug_assertions) {
            assert!(
                stderr.contains("engine crashed (signal 6) after answering"),
                "{sub}: {stderr}"
            );
        }
    }
}

#[test]
fn panicking_gates_answer_ask() {
    for sub in [
        "gate-bash",
        "gate-bash-secrets",
        "gate-read",
        "gate-mcp",
        "gate-skill",
    ] {
        let data = TempDir::new("panic-data");
        let home = TempDir::new("panic-home");
        let payload = serde_json::json!({
            "session_id": "it-panic",
            "cwd": home.path().to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" }
        })
        .to_string();
        let run = Invocation::new(&[sub])
            .plugin_data(data.path())
            .home(home.path())
            .env("SAFE_AI_SKILL_TEST_PANIC", "1")
            .stdin(payload)
            .run();
        if sub == "gate-tamper" && run.code == Some(3) {
            // Not registered on this branch yet (added later); the hook list already covers it.
            continue;
        }
        // Unwinding builds exit 0; `panic = "abort"` builds die by SIGABRT. Either way the
        // single line on stdout is the ask.
        let line = run.stdout.lines().next().unwrap_or_default();
        let json: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("{sub}: {e}: {:?} {}", run.stdout, run.stderr));
        assert_eq!(permission_decision(&json).as_deref(), Some("ask"), "{sub}");
        assert_eq!(run.stdout.lines().count(), 1, "{sub}: {}", run.stdout);
        assert!(run.stderr.contains("test panic"), "{sub}: {}", run.stderr);
    }
}

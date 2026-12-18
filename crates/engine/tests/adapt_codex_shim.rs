//! Codex hooks run `safe-ai-skill adapt codex …` through the plugin shim
//! (`plugins/safe-ai-skill/bin/safe-ai-skill`), the one entry point for every client: it finds
//! and checks the engine, and turns any engine failure into Codex's deny (or, for the opt-in
//! redaction, a block) with exit 0. These tests install the real shim beside the engine under
//! test, stamped as a release would, and run it the way Codex does (`sh -c "<command>"`, the
//! shim found on `PATH`). The fake-engine failure matrix lives in `scripts/test-shim.sh`.

#![cfg(unix)]

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::TempDir;
use serde_json::{json, Value};

const SHIM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/safe-ai-skill/bin/safe-ai-skill"
);
const STAMP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/stamp-shim.sh");

/// The shim's name for this machine's prebuilt, when the shim supports it.
fn platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        _ => None,
    }
}

struct Layout {
    _dir: TempDir,
    bin: PathBuf,
    home: TempDir,
    proj: TempDir,
}

/// A bin dir holding the shim and the engine under test as its prebuilt, stamped.
fn install(tag: &str) -> Option<Layout> {
    let plat = platform()?;
    let dir = TempDir::new(tag);
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::copy(SHIM, bin.join("safe-ai-skill")).unwrap();
    std::fs::copy(common::bin(), bin.join(format!("safe-ai-skill-{plat}"))).unwrap();
    for f in ["safe-ai-skill".to_string(), format!("safe-ai-skill-{plat}")] {
        std::fs::set_permissions(bin.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ok = Command::new("/bin/sh")
        .arg(STAMP)
        .arg(&bin)
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "stamp-shim.sh failed");
    Some(Layout {
        _dir: dir,
        bin,
        home: TempDir::new(&format!("{tag}-home")),
        proj: TempDir::new(&format!("{tag}-proj")),
    })
}

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Out {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim())
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", self.stdout, self.stderr))
    }
}

impl Layout {
    fn payload(&self, event: &str, extra: Value) -> String {
        let mut v = json!({
            "session_id": "019a0000-0000-7000-8000-000000000000",
            "transcript_path": null,
            "cwd": self.proj.path(),
            "hook_event_name": event,
            "model": "gpt-5-codex",
            "permission_mode": "default",
            "turn_id": "turn-1",
        });
        if let (Some(v), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
            v.extend(extra.clone());
        }
        v.to_string()
    }

    /// Run `command` as Codex does: through a shell, with the bin dir on `PATH`.
    fn sh(&self, command: &str, stdin: &str, env: &[(&str, &str)]) -> Out {
        let path = format!("{}:/usr/bin:/bin", self.bin.display());
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(command)
            .current_dir(self.proj.path())
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.home.path())
            .env("CLAUDE_CONFIG_DIR", self.home.join(".claude"))
            .env(
                "SAFE_AI_SKILL_DATA",
                common::standalone_data(self.home.path()),
            )
            .env(common::SOLANA_ENV, "on")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn bash(&self, gate: &str, command: &str) -> Out {
        let body = self.payload(
            "PreToolUse",
            json!({"tool_name": "Bash", "tool_use_id": "c1", "tool_input": {"command": command}}),
        );
        self.sh(&format!("safe-ai-skill adapt codex {gate}"), &body, &[])
    }
}

fn deny_reason(out: &Out) -> String {
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let v = out.json();
    assert_eq!(
        v["hookSpecificOutput"]["permissionDecision"], "deny",
        "{}",
        out.stdout
    );
    v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn the_template_commands_run_through_the_shim() {
    let Some(l) = install("shim-template") else {
        return;
    };
    let deploy = l.bash("gate-bash", "solana program deploy x.so --url mainnet-beta");
    assert!(
        deny_reason(&deploy).ends_with(safe_ai_skill::adapt::CODEX_ASK_SUFFIX),
        "{}",
        deploy.stdout
    );
    let benign = l.bash("gate-bash", "ls -la");
    assert_eq!(
        (benign.code, benign.stdout.as_str()),
        (Some(0), ""),
        "{}",
        benign.stderr
    );
    let shell = l.bash("gate-bash-secrets", "cat | bash");
    assert!(deny_reason(&shell).contains("write_stdin"));
}

#[test]
fn a_usage_error_reaches_codex_as_a_deny() {
    let Some(l) = install("shim-usage") else {
        return;
    };
    let body = l.payload(
        "PreToolUse",
        json!({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
    );
    let out = l.sh("safe-ai-skill adapt codex gate-read", &body, &[]);
    assert!(
        deny_reason(&out).contains("misconfigured"),
        "{}",
        out.stdout
    );
}

#[test]
fn a_tampered_engine_never_runs_and_denies() {
    let Some(l) = install("shim-tamper") else {
        return;
    };
    let plat = platform().unwrap();
    let engine = l.bin.join(format!("safe-ai-skill-{plat}"));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&engine)
        .unwrap()
        .write_all(b"\0")
        .unwrap();
    let out = l.bash("gate-bash", "ls");
    assert!(deny_reason(&out).contains("sha256"), "{}", out.stdout);
}

#[test]
fn a_missing_engine_denies() {
    let Some(l) = install("shim-missing") else {
        return;
    };
    std::fs::remove_file(l.bin.join(format!("safe-ai-skill-{}", platform().unwrap()))).unwrap();
    let out = l.bash("gate-mcp", "ls");
    assert!(
        deny_reason(&out).contains("no engine binary"),
        "{}",
        out.stdout
    );
}

#[test]
fn session_start_answers_in_the_codex_shape() {
    let Some(l) = install("shim-session") else {
        return;
    };
    let body = l.payload("SessionStart", json!({"source": "startup"}));
    let out = l.sh("safe-ai-skill adapt codex session-start", &body, &[]);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    if out.stdout.trim().is_empty() {
        return;
    }
    let v = out.json();
    let obj = v.as_object().unwrap();
    assert!(
        obj.keys()
            .all(|k| k == "systemMessage" || k == "hookSpecificOutput"),
        "Codex rejects unknown fields: {}",
        out.stdout
    );
    if let Some(h) = obj.get("hookSpecificOutput") {
        let h = h.as_object().unwrap();
        assert_eq!(h["hookEventName"], "SessionStart");
        assert!(h
            .keys()
            .all(|k| k == "hookEventName" || k == "additionalContext"));
    }
    assert!(
        !out.stdout.contains("Claude Code sandbox"),
        "{}",
        out.stdout
    );
}

#[test]
fn redaction_blocks_with_the_redacted_text() {
    let Some(l) = install("shim-redact") else {
        return;
    };
    let secret = "AKIAIOSFODNN7EXAMPLE";
    let body = l.payload(
        "PostToolUse",
        json!({"tool_name": "Bash", "tool_use_id": "c1", "tool_input": {"command": "cat creds"},
               "tool_response": format!("key: {secret}\nok\n")}),
    );
    let out = l.sh(
        "safe-ai-skill adapt codex redact --block-with-redaction",
        &body,
        &[],
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let v = out.json();
    assert_eq!(v["decision"], "block");
    let reason = v["reason"].as_str().unwrap();
    assert!(
        reason.starts_with(safe_ai_skill::adapt::codex::REDACTED_PREFIX),
        "{reason}"
    );
    assert!(
        reason.contains("ok") && !reason.contains(secret),
        "{reason}"
    );
    let clean = l.payload(
        "PostToolUse",
        json!({"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": "a\nb\n"}),
    );
    let out = l.sh(
        "safe-ai-skill adapt codex redact --block-with-redaction",
        &clean,
        &[],
    );
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (Some(0), ""),
        "{}",
        out.stderr
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_panicking_engine_still_denies_through_the_shim() {
    let Some(l) = install("shim-panic") else {
        return;
    };
    let body = l.payload(
        "PreToolUse",
        json!({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
    );
    let out = l.sh(
        "safe-ai-skill adapt codex gate-bash",
        &body,
        &[("SAFE_AI_SKILL_TEST_PANIC", "1")],
    );
    deny_reason(&out);
}

/// The shim keeps `$0`'s directory: a copy reached through a symlinked dir still finds its
/// engine.
#[test]
fn the_shim_is_found_by_path_lookup() {
    let Some(l) = install("shim-path") else {
        return;
    };
    let link = l.home.join("bin-link");
    std::os::unix::fs::symlink(&l.bin, &link).unwrap();
    let body = l.payload(
        "PreToolUse",
        json!({"tool_name": "Bash", "tool_input": {"command": "bash"}}),
    );
    let out = l.sh(
        &format!(
            "PATH={}:/usr/bin:/bin safe-ai-skill adapt codex gate-bash-secrets",
            common::sh_path(Path::new(&link))
        ),
        &body,
        &[],
    );
    deny_reason(&out);
}

/// `doctor --codex` runs each configured hook as Codex would and fails on one that can't start.
#[test]
fn doctor_codex_checks_the_configured_hooks() {
    let Some(l) = install("shim-doctor") else {
        return;
    };
    let template = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/codex/hooks.json"
    ))
    .unwrap();
    let shim = l.bin.join("safe-ai-skill");
    let wired = template.replace(
        TEMPLATE_PROGRAM,
        &format!("{} adapt codex", common::sh_path(&shim)),
    );
    put_user_hooks(&l, &wired);
    let env = [("SHELL", "/bin/sh")];
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("all hooks answered"), "{}", out.stdout);
    assert!(!out.stdout.contains("FAIL"), "{}", out.stdout);
    assert!(!out.stdout.contains("onFailure"), "{}", out.stdout);

    // Without `onFailure: block` Codex 0.173+ runs the call when the hook times out or crashes.
    let open = wired.replace(r#""onFailure": "block""#, r#""onFailure": "continue""#);
    assert_ne!(open, wired);
    std::fs::write(l.home.join(".codex/hooks.json"), open).unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("WARN PreToolUse gate-bash: no `onFailure: \"block\"`"),
        "{}",
        out.stdout
    );

    // A path that no longer exists (an update removed it): Codex would fail open.
    let gone = template.replace(
        TEMPLATE_PROGRAM,
        &format!(
            "{}/gone/safe-ai-skill adapt codex",
            common::sh_path(l.home.path())
        ),
    );
    std::fs::write(l.home.join(".codex/hooks.json"), gone).unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(out.stdout.contains("FAIL"), "{}", out.stdout);
}

/// How the template runs the shim: by its path, where install.sh puts it.
const TEMPLATE_PROGRAM: &str = "~/.local/bin/safe-ai-skill adapt codex";

/// The template as shipped passes with the shim where install.sh puts it; the same hooks
/// calling `safe-ai-skill` by name fail, since any file of that name earlier on `PATH` would
/// run in place of the shim.
#[test]
fn doctor_codex_wants_the_shim_by_its_path() {
    let Some(l) = install("shim-doctor-path") else {
        return;
    };
    std::fs::create_dir_all(l.home.join(".local")).unwrap();
    std::os::unix::fs::symlink(&l.bin, l.home.join(".local/bin")).unwrap();
    let template = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/codex/hooks.json"
    ))
    .unwrap();
    assert!(template.contains(TEMPLATE_PROGRAM));
    put_user_hooks(&l, &template);
    let env = [("SHELL", "/bin/sh")];
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}\n{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("FAIL"), "{}", out.stdout);

    let by_name = template.replace(TEMPLATE_PROGRAM, "safe-ai-skill adapt codex");
    std::fs::write(l.home.join(".codex/hooks.json"), by_name).unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(out.stdout.contains("FAIL"), "{}", out.stdout);
    assert!(out.stdout.contains("by name"), "{}", out.stdout);
}

fn template() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/codex/hooks.json"
    ))
    .unwrap()
}

/// The template with the layout's shim path in it.
fn wired(l: &Layout) -> String {
    let shim = l.bin.join("safe-ai-skill");
    template().replace(
        TEMPLATE_PROGRAM,
        &format!("{} adapt codex", common::sh_path(&shim)),
    )
}

/// Codex's key for a hook's approval state: `<file>:<event>:<group>:<handler>`, the event in
/// snake case (`hooks/src/lib.rs` `hook_key`).
fn hook_key(file: &Path, event: &str, group: usize, handler: usize) -> String {
    let mut label = String::new();
    for (i, c) in event.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            label.push('_');
        }
        label.push(c.to_ascii_lowercase());
    }
    format!("{}:{label}:{group}:{handler}", file.display())
}

/// The `[hooks.state]` tables `/hooks` writes into the user's `config.toml` when every hook in
/// the hooks file `file` (holding `hooks`) is approved.
fn approvals(file: &Path, hooks: &str) -> String {
    let v: Value = serde_json::from_str(hooks).unwrap();
    let mut out = String::new();
    for (event, groups) in v["hooks"].as_object().unwrap() {
        for (g, group) in groups.as_array().unwrap().iter().enumerate() {
            for h in 0..group["hooks"].as_array().unwrap().len() {
                let key = hook_key(file, event, g, h);
                out.push_str(&format!(
                    "[hooks.state.\"{key}\"]\ntrusted_hash = \"sha256:test\"\n\n"
                ));
            }
        }
    }
    out
}

/// `hooks` without its PostToolUse groups (the redaction), as the template was before 1.3.9.
fn without_redaction(hooks: &str) -> String {
    let mut v: Value = serde_json::from_str(hooks).unwrap();
    v["hooks"].as_object_mut().unwrap().remove("PostToolUse");
    serde_json::to_string_pretty(&v).unwrap()
}

/// Redaction is on in the template; a hooks file without it gets a warning and the group to
/// add, not a failure.
#[test]
fn doctor_codex_warns_when_redaction_is_off() {
    let Some(l) = install("shim-doctor-redact") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    put_user_hooks(&l, &wired(&l));
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert!(
        out.stdout.contains("ok   PostToolUse redact"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("redaction is off"), "{}", out.stdout);

    put_user_hooks(&l, &without_redaction(&wired(&l)));
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert!(
        out.stdout.contains("WARN redaction is off"),
        "{}",
        out.stdout
    );
    let shim = common::sh_path(&l.bin.join("safe-ai-skill"));
    assert!(
        out.stdout.contains(&format!(
            "\"command\": \"{shim} adapt codex redact --block-with-redaction"
        )),
        "the group to add, with this setup's shim: {}",
        out.stdout
    );
}

/// Write `hooks` as the user's Codex hooks file and approve every hook in it.
fn put_user_hooks(l: &Layout, hooks: &str) {
    let dir = l.home.join(".codex");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hooks.json"), hooks).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        approvals(&dir.join("hooks.json"), hooks),
    )
    .unwrap();
}

/// The Solana switch is off by default; the template still passes (the deploy probe does not
/// depend on the user's switch).
#[test]
fn doctor_codex_passes_with_the_solana_switch_off() {
    let Some(l) = install("shim-doctor-solana") else {
        return;
    };
    put_user_hooks(&l, &wired(&l));
    let env = [("SHELL", "/bin/sh"), (common::SOLANA_ENV, "off")];
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}\n{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("FAIL"), "{}", out.stdout);
}

/// A hook under a matcher Codex never fires for the tool, or under the wrong event, never runs.
#[test]
fn doctor_codex_fails_hooks_codex_never_runs() {
    let Some(l) = install("shim-doctor-matcher") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    let never = wired(&l)
        .replace(r#""^Bash$""#, r#""^shell$""#)
        .replace(r#""^mcp__.*""#, r#""^mcp_tool$""#);
    put_user_hooks(&l, &never);
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    for gate in ["gate-bash", "gate-bash-secrets", "gate-mcp"] {
        assert!(
            out.stdout
                .contains(&format!("FAIL PreToolUse {gate}: its matcher")),
            "{gate}: {}",
            out.stdout
        );
    }
    // Codex's aliases and its exact-name form still fire.
    let aliased = wired(&l)
        .replace(r#""^apply_patch$""#, r#""Write|Edit""#)
        .replace(r#""^Bash$""#, r#""Bash""#);
    put_user_hooks(&l, &aliased);
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);

    let moved = without_redaction(&wired(&l)).replace(r#""PreToolUse""#, r#""PostToolUse""#);
    put_user_hooks(&l, &moved);
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("FAIL PostToolUse gate-bash: on PostToolUse"),
        "{}",
        out.stdout
    );
}

/// Codex skips every hook when `[features] hooks = false`, and a hook not approved in `/hooks`
/// or turned off there.
#[test]
fn doctor_codex_fails_hooks_codex_skips() {
    let Some(l) = install("shim-doctor-skip") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    let hooks = wired(&l);
    put_user_hooks(&l, &hooks);
    let config = l.home.join(".codex/config.toml");
    let approved = std::fs::read_to_string(&config).unwrap();
    for off in [
        "[features]\nhooks = false\n",
        "[features]\ncodex_hooks = false\n",
        "features.hooks = false\n",
        "features = { hooks = false }\n",
    ] {
        std::fs::write(&config, format!("{off}\n{approved}")).unwrap();
        let out = l.sh("safe-ai-skill doctor --codex", "", &env);
        assert_eq!(out.code, Some(1), "{off}: {}", out.stdout);
        assert!(out.stdout.contains("turned off"), "{off}: {}", out.stdout);
    }
    std::fs::write(&config, "model = \"gpt-5\"\n").unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(out.stdout.contains("not approved"), "{}", out.stdout);

    let file = l.home.join(".codex/hooks.json");
    let disabled = approved.replace(
        &format!(
            "[hooks.state.\"{}\"]\ntrusted_hash = \"sha256:test\"\n",
            hook_key(&file, "PreToolUse", 0, 0)
        ),
        &format!(
            "[hooks.state.\"{}\"]\ntrusted_hash = \"sha256:test\"\nenabled = false\n",
            hook_key(&file, "PreToolUse", 0, 0)
        ),
    );
    assert_ne!(disabled, approved);
    std::fs::write(&config, disabled).unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("FAIL PreToolUse gate-bash: turned off in /hooks"),
        "{}",
        out.stdout
    );
}

/// Hooks defined in `config.toml` are run and judged like those in `hooks.json`.
#[test]
fn doctor_codex_reads_hooks_in_config_toml() {
    let Some(l) = install("shim-doctor-toml") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    let dir = l.home.join(".codex");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    let shim = common::sh_path(&l.bin.join("safe-ai-skill"));
    let hooks = |program: &str| {
        format!(
            "model = \"gpt-5\" # a comment\n\n\
             [[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n\n\
             [[hooks.PreToolUse.hooks]]\ntype = \"command\"\n\
             command = \"{program} adapt codex gate-bash\"\ntimeout = 20\nonFailure = \"block\"\n\n\
             [hooks.state.\"{}\"]\ntrusted_hash = \"sha256:test\"\n",
            hook_key(&config, "PreToolUse", 0, 0)
        )
    };
    std::fs::write(&config, hooks(&shim)).unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert!(
        out.stdout.contains("ok   PreToolUse gate-bash"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("FAIL"), "{}", out.stdout);

    std::fs::write(&config, hooks("safe-ai-skill")).unwrap();
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(out.stdout.contains("by name"), "{}", out.stdout);
}

/// Codex reads project `.codex/` layers from the working dir up to the repository root only.
#[test]
fn doctor_codex_reads_project_layers_up_to_the_repository_root() {
    let Some(l) = install("shim-doctor-layers") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    put_user_hooks(&l, &wired(&l));
    let outer = l.proj.join("outer");
    let repo = outer.join("repo");
    let sub = repo.join("sub");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(&sub).unwrap();
    // Above the repository: not a layer Codex loads, so its broken hook is not reported.
    std::fs::create_dir_all(outer.join(".codex")).unwrap();
    let broken = template().replace(TEMPLATE_PROGRAM, "/nowhere/safe-ai-skill adapt codex");
    std::fs::write(outer.join(".codex/hooks.json"), &broken).unwrap();
    let cmd = format!(
        "cd {} && safe-ai-skill doctor --codex",
        common::sh_path(&sub)
    );
    let out = l.sh(&cmd, "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert!(!out.stdout.contains("nowhere"), "{}", out.stdout);
    // At the repository root it is one.
    std::fs::create_dir_all(repo.join(".codex")).unwrap();
    std::fs::write(repo.join(".codex/hooks.json"), &broken).unwrap();
    let out = l.sh(&cmd, "", &env);
    assert_eq!(out.code, Some(1), "{}", out.stdout);
    assert!(out.stdout.contains("FAIL"), "{}", out.stdout);
}

/// Codex loads a project's `.codex/` disabled until the user trusts the project, by its root
/// (live check on 0.177.4: an entry for the folder the session is in, below the root, or for one
/// above it does not count), so hooks there never run. `doctor --codex` fails them, and passes
/// once the user's `config.toml` trusts the root.
#[test]
fn doctor_codex_fails_project_hooks_in_an_untrusted_project() {
    let Some(l) = install("shim-doctor-trust") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    std::fs::create_dir_all(l.proj.join(".git")).unwrap();
    std::fs::write(l.proj.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let sub = l.proj.join("src");
    std::fs::create_dir_all(&sub).unwrap();
    let hooks = wired(&l);
    std::fs::create_dir_all(l.proj.join(".codex")).unwrap();
    std::fs::write(l.proj.join(".codex/hooks.json"), &hooks).unwrap();
    // Approved in /hooks, keyed by the path Codex reads (the dir as the session resolves it).
    let file = std::fs::canonicalize(l.proj.join(".codex/hooks.json")).unwrap();
    let user = l.home.join(".codex");
    std::fs::create_dir_all(&user).unwrap();
    let approved = approvals(&file, &hooks);
    let trust = |path: &Path, level: &str| {
        format!(
            "[projects.\"{}\"]\ntrust_level = \"{level}\"\n\n",
            path.display()
        )
    };
    let cmd = format!(
        "cd {} && safe-ai-skill doctor --codex",
        common::sh_path(&sub)
    );
    for config in [
        approved.clone(),
        format!("{}{approved}", trust(&sub, "trusted")),
        format!("{}{approved}", trust(l.proj.path(), "untrusted")),
    ] {
        std::fs::write(user.join("config.toml"), &config).unwrap();
        let out = l.sh(&cmd, "", &env);
        assert_eq!(out.code, Some(1), "{config}\n{}", out.stdout);
        for gate in ["gate-bash", "gate-bash-secrets", "gate-tamper", "gate-mcp"] {
            assert!(
                out.stdout
                    .contains(&format!("FAIL PreToolUse {gate}: the project ")),
                "{gate}: {}",
                out.stdout
            );
        }
        assert!(
            out.stdout.contains("is not trusted in Codex"),
            "{}",
            out.stdout
        );
    }
    std::fs::write(
        user.join("config.toml"),
        format!("{}{approved}", trust(l.proj.path(), "trusted")),
    )
    .unwrap();
    let out = l.sh(&cmd, "", &env);
    assert_eq!(out.code, Some(0), "{}\n{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("FAIL"), "{}", out.stdout);
    assert!(!out.stdout.contains("not trusted"), "{}", out.stdout);
}

/// The template without its `event` groups, as an older copy of it is.
fn without_event(hooks: &str, event: &str) -> String {
    let mut v: Value = serde_json::from_str(hooks).unwrap();
    v["hooks"].as_object_mut().unwrap().remove(event);
    serde_json::to_string_pretty(&v).unwrap()
}

/// Through the shim, the prompt guard answers Codex's UserPromptSubmit in the one form Codex
/// honours there: a prompt that pastes a seed phrase gets `{"decision":"block","reason":…}`
/// (a PreToolUse-shaped answer would be ignored, and the prompt sent), a plain one nothing. The
/// session end prints nothing.
#[test]
fn the_prompt_guard_and_session_end_answer_codex_through_the_shim() {
    let Some(l) = install("shim-prompt") else {
        return;
    };
    let words = "session twin stem shop glass chat dune switch upset such noble wave";
    let prompt = |text: &str| l.payload("UserPromptSubmit", json!({ "prompt": text }));
    let out = l.sh(
        "safe-ai-skill adapt codex prompt-guard",
        &prompt(&format!("my words are {words}")),
        &[],
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stdout.lines().count(), 1, "{}", out.stdout);
    let v = out.json();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["decision", "reason"], "{}", out.stdout);
    assert_eq!(v["decision"], "block");
    assert!(!out.stdout.contains("twin stem"), "{}", out.stdout);

    let out = l.sh(
        "safe-ai-skill adapt codex prompt-guard",
        &prompt("list the files"),
        &[],
    );
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (Some(0), ""),
        "{}",
        out.stderr
    );

    let end = l.payload("SessionEnd", json!({ "reason": "other" }));
    let out = l.sh("safe-ai-skill adapt codex session-end", &end, &[]);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (Some(0), ""),
        "{}",
        out.stderr
    );
}

/// `doctor --codex` runs the prompt guard as Codex would and passes it; a hooks file without
/// the group gets a warning and the group to add, as for the redaction and the session report.
#[test]
fn doctor_codex_checks_the_prompt_guard_and_warns_without_it() {
    let Some(l) = install("shim-doctor-prompt") else {
        return;
    };
    let env = [("SHELL", "/bin/sh")];
    put_user_hooks(&l, &wired(&l));
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert!(
        out.stdout.contains(
            "ok   UserPromptSubmit prompt-guard: a prompt that pastes a seed phrase is blocked"
        ),
        "{}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("prompt guard is off"),
        "{}",
        out.stdout
    );

    put_user_hooks(&l, &without_event(&wired(&l), "UserPromptSubmit"));
    let out = l.sh("safe-ai-skill doctor --codex", "", &env);
    assert_eq!(out.code, Some(0), "{}", out.stdout);
    assert!(
        out.stdout.contains("WARN the prompt guard is off"),
        "{}",
        out.stdout
    );
    let shim = common::sh_path(&l.bin.join("safe-ai-skill"));
    assert!(
        out.stdout
            .contains(&format!("\"command\": \"{shim} adapt codex prompt-guard\"")),
        "the group to add, with this setup's shim: {}",
        out.stdout
    );
}

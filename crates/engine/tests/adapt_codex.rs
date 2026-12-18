//! `adapt codex <gate>` end to end (experimental, issue #23).
//!
//! Payloads follow the Codex CLI PreToolUse stdin contract (openai/codex
//! `codex-rs/hooks/src/events/pre_tool_use.rs` and `codex-rs/core/tests/suite/hooks.rs`):
//! shell calls arrive as `tool_name: "Bash"` with `tool_input.command`, file edits as
//! `tool_name: "apply_patch"` with the patch text in `tool_input.command`, MCP calls as
//! `mcp__<server>__<tool>` with the raw arguments. Codex honours only `deny`: an `ask` or a
//! bare `allow` fails open there, so `adapt codex` must never print either.

mod common;

use common::{permission_decision, sh_path, Invocation, Run, TempDir};
use serde_json::{json, Value};

const MAINNET_DEPLOY: &str = "solana program deploy x.so --url mainnet-beta";
const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        }
    }

    /// A Codex PreToolUse payload with every field Codex sends.
    fn payload(&self, tool: &str, tool_input: Value) -> String {
        json!({
            "session_id": "019a0000-0000-7000-8000-000000000000",
            "transcript_path": null,
            "cwd": self.proj.path(),
            "hook_event_name": "PreToolUse",
            "model": "gpt-5-codex",
            "permission_mode": "default",
            "turn_id": "turn-1",
            "tool_name": tool,
            "tool_use_id": "call_1",
            "tool_input": tool_input,
        })
        .to_string()
    }

    fn run(&self, args: &[&str], body: String) -> Run {
        self.run_with(args, body, &[])
    }

    fn run_with(&self, args: &[&str], body: String, env: &[(&str, &str)]) -> Run {
        let no_tools = TempDir::new("adapt-path");
        let mut invocation = Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env("PATH", no_tools.path().to_str().unwrap());
        for (key, value) in env {
            invocation = invocation.env(key, value);
        }
        invocation.stdin(body).run()
    }

    fn codex(&self, gate: &str, tool: &str, tool_input: Value) -> Run {
        self.run(&["adapt", "codex", gate], self.payload(tool, tool_input))
    }

    fn claude(&self, gate: &str, tool: &str, tool_input: Value) -> Run {
        self.run(&[gate], self.payload(tool, tool_input))
    }
}

/// The decision label (`""` for no output), checking exit 0 and that Codex never sees an
/// `ask` or an `allow`.
fn codex_label(run: &Run) -> String {
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    if run.stdout.is_empty() {
        return String::new();
    }
    let label = permission_decision(&run.json()).unwrap_or_default();
    assert_eq!(
        label, "deny",
        "Codex output must be deny or nothing: {}",
        run.stdout
    );
    label
}

fn reason(run: &Run) -> String {
    run.json()["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn patch(headers: &[&str]) -> Value {
    let mut text = String::from("*** Begin Patch\n");
    for h in headers {
        text.push_str(h);
        text.push_str("\n+x\n");
    }
    text.push_str("*** End Patch\n");
    json!({ "command": text })
}

#[test]
fn bash_ask_becomes_deny_with_the_codex_reason() {
    let w = World::new("adapt-ask");
    let input = json!({ "command": MAINNET_DEPLOY });
    let claude = w.claude("gate-bash", "Bash", input.clone());
    let claude_label = permission_decision(&claude.json()).unwrap_or_default();
    assert!(
        claude_label == "ask" || claude_label == "deny",
        "{}",
        claude.stdout
    );
    let codex = w.codex("gate-bash", "Bash", input);
    assert_eq!(codex_label(&codex), "deny");
    if claude_label == "ask" {
        assert!(
            reason(&codex).ends_with(safe_ai_skill::adapt::CODEX_ASK_SUFFIX),
            "{}",
            codex.stdout
        );
    }
}

#[test]
fn benign_bash_is_no_output() {
    let w = World::new("adapt-benign");
    for gate in ["gate-bash", "gate-bash-secrets"] {
        let run = w.codex(gate, "Bash", json!({ "command": "ls -la" }));
        assert_eq!(codex_label(&run), "", "{gate}");
    }
}

#[test]
fn wallet_secret_read_through_the_shell_denies() {
    let w = World::new("adapt-secret");
    let run = w.codex(
        "gate-bash-secrets",
        "Bash",
        json!({ "command": "cat ~/.config/solana/id.json" }),
    );
    assert_eq!(codex_label(&run), "deny");
}

#[test]
fn value_moving_mcp_call_denies_on_codex_and_asks_on_claude() {
    let w = World::new("adapt-mcp");
    let input = json!({ "destination": DEST, "lamports": 1_000_000_000u64 });
    let tool = "mcp__helius__heliusWrite.sendSol";
    let claude = w.claude("gate-mcp", tool, input.clone());
    assert_eq!(permission_decision(&claude.json()).as_deref(), Some("ask"));
    let codex = w.codex("gate-mcp", tool, input);
    assert_eq!(codex_label(&codex), "deny");
    assert!(reason(&codex).ends_with(safe_ai_skill::adapt::CODEX_ASK_SUFFIX));
    let read = w.codex("gate-mcp", "mcp__helius__getBalance", json!({}));
    assert_eq!(codex_label(&read), "");
}

#[test]
fn apply_patch_into_the_data_dir_denies() {
    let w = World::new("adapt-tamper");
    let target = w.data.join("grants.json");
    let header = format!("*** Add File: {}", target.display());
    let run = w.codex(
        "gate-tamper",
        "apply_patch",
        patch(&["*** Add File: src/ok.rs", &header]),
    );
    assert_eq!(codex_label(&run), "deny");
}

#[test]
fn apply_patch_to_codex_hook_config_denies() {
    let w = World::new("adapt-codexcfg");
    for header in [
        "*** Update File: .codex/hooks.json",
        "*** Delete File: .codex/config.toml",
        "*** Update File: notes.md\n*** Move to: .codex/hooks.json",
    ] {
        let run = w.codex("gate-tamper", "apply_patch", patch(&[header]));
        assert_eq!(codex_label(&run), "deny", "{header}");
        assert!(reason(&run).contains("Codex hook config"), "{}", run.stdout);
    }
}

#[test]
fn benign_apply_patch_is_no_output() {
    let w = World::new("adapt-patch-ok");
    let run = w.codex(
        "gate-tamper",
        "apply_patch",
        patch(&["*** Add File: src/new.rs", "*** Update File: README.md"]),
    );
    assert_eq!(codex_label(&run), "");
}

#[test]
fn unreadable_payloads_deny_instead_of_asking() {
    let w = World::new("adapt-malformed");
    for gate in ["gate-bash", "gate-mcp", "gate-tamper"] {
        let run = w.run(&["adapt", "codex", gate], "{not json".to_string());
        assert_eq!(codex_label(&run), "deny", "{gate}");
    }
    let run = w.codex("gate-tamper", "apply_patch", json!({ "patch": "x" }));
    assert_eq!(codex_label(&run), "deny");
}

#[test]
fn usage_errors_exit_3_with_no_output() {
    let w = World::new("adapt-usage");
    let body = w.payload("Bash", json!({ "command": "ls" }));
    for args in [
        &["adapt"][..],
        &["adapt", "codex"],
        &["adapt", "codex", "gate-skill"],
        &["adapt", "codex", "gate-read"],
        &["adapt", "codex", "redact"],
        &["adapt", "codex", "gate-nope"],
        &["adapt", "codex", "gate-bash", "extra"],
        &["adapt", "codex", "session-start", "extra"],
        &["adapt", "codex", "prompt-guard", "extra"],
        &["adapt", "codex", "session-end", "extra"],
        &["adapt", "codex", "gate-prompt-expansion"],
        &["adapt", "codex", "redact", "--block"],
        &["adapt", "codex", "redact", "--block-with-redaction", "x"],
    ] {
        let run = w.run(args, body.clone());
        assert_eq!(run.code, Some(3), "{args:?}");
        assert!(run.stdout.is_empty(), "{args:?}: {}", run.stdout);
    }
}

/// The shipped template runs every entry through the shim by its path, where install.sh puts
/// it (`~/.local/bin/safe-ai-skill adapt codex …`), never by name: each offered gate on
/// PreToolUse, `session-start` on SessionStart, `session-end` on SessionEnd, and the redaction
/// on PostToolUse (on by default) for Bash and MCP results.
#[test]
fn codex_hooks_template_names_offered_entries() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/codex/hooks.json"
    );
    let text = std::fs::read_to_string(path).expect("read adapters/codex/hooks.json");
    let v: Value = serde_json::from_str(&text).expect("template is JSON");
    let hooks = v["hooks"].as_object().expect("hooks object");
    let mut seen: Vec<(String, String)> = Vec::new();
    for (event, groups) in hooks {
        for group in groups.as_array().expect("groups") {
            for hook in group["hooks"].as_array().expect("hooks array") {
                let command = hook["command"].as_str().expect("command");
                let (head, fallback) = match command.split_once(" || ") {
                    Some((h, f)) => (h, Some(f)),
                    None => (command, None),
                };
                let entry = head
                    .strip_prefix("~/.local/bin/safe-ai-skill adapt codex ")
                    .unwrap_or_else(|| panic!("unexpected command {command}"));
                if event == "PreToolUse" {
                    let fallback = fallback.expect("a PreToolUse entry fails closed in the shell");
                    assert!(
                        fallback.contains(r#""permissionDecision":"deny""#),
                        "{fallback}"
                    );
                    // Codex 0.173+ blocks the call when the hook times out, crashes or can't
                    // start; older Codex ignores the key (handlers take unknown fields).
                    assert_eq!(hook["onFailure"], "block", "{entry}");
                } else if event == "PostToolUse" {
                    // A result the hook can't scan is withheld, by the shell fallback and, from
                    // Codex 0.173, by `onFailure`.
                    let fallback = fallback.expect("the redaction fails closed in the shell");
                    assert!(fallback.contains(r#""decision":"block""#), "{fallback}");
                    assert_eq!(hook["onFailure"], "block", "{entry}");
                    assert_eq!(group["matcher"], "^(Bash|mcp__.*)$");
                } else {
                    // Only blocking events take it: on SessionStart a failure would stop the
                    // session, on UserPromptSubmit it would block every prompt (Claude Code's
                    // prompt guard lets a prompt through when it fails, too), and SessionEnd
                    // blocks nothing.
                    assert!(hook.get("onFailure").is_none(), "{event} {entry}");
                    assert!(fallback.is_none(), "{event} {entry}");
                }
                let timeout = hook["timeout"].as_u64().expect("timeout");
                if event == "SessionEnd" {
                    // Codex 0.177 clamps a SessionEnd timeout to 3 s (and says so at start).
                    assert_eq!(timeout, 3, "{entry}");
                } else {
                    assert!(timeout > 8, "{entry}: the engine bounds itself at 8 s");
                }
                seen.push((event.clone(), entry.to_string()));
            }
        }
    }
    for (event, entry) in &seen {
        match event.as_str() {
            "PreToolUse" => assert!(safe_ai_skill::adapt::CODEX_GATES.contains(&entry.as_str())),
            "SessionStart" => assert_eq!(entry, "session-start"),
            "PostToolUse" => assert_eq!(entry, "redact --block-with-redaction"),
            "UserPromptSubmit" => assert_eq!(entry, "prompt-guard"),
            "SessionEnd" => assert_eq!(entry, "session-end"),
            other => panic!("unexpected event {other}"),
        }
    }
    for gate in safe_ai_skill::adapt::CODEX_GATES {
        assert!(seen.iter().any(|(_, g)| g == gate), "{gate} not wired");
    }
    for event in ["SessionStart", "UserPromptSubmit", "SessionEnd"] {
        assert!(seen.iter().any(|(e, _)| e == event), "{event} not wired");
    }
    assert!(
        seen.iter().any(|(e, _)| e == "PostToolUse"),
        "redaction is on"
    );
}

/// A payload Codex 0.177.4 sent (`tests/fixtures/codex/0.177.4`, captured from `codex exec`),
/// with `<cwd>` set to `cwd` and `fields` set on top.
fn captured(name: &str, cwd: &std::path::Path, fields: Value) -> Value {
    let path = format!(
        "{}/tests/fixtures/codex/0.177.4/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut v: Value = serde_json::from_str(&text).unwrap();
    v["cwd"] = json!(cwd);
    v["transcript_path"] = Value::Null;
    for (k, f) in fields.as_object().unwrap() {
        v[k] = f.clone();
    }
    v
}

const SEED_WORDS: &str = "session twin stem shop glass chat dune switch upset such noble wave";

/// UserPromptSubmit under Codex: a prompt that pastes a seed phrase or a private key is blocked
/// in the one form Codex honours there, `{"decision":"block","reason":…}` (a live run on 0.177.4
/// showed the model is then never called, and that a PreToolUse-shaped answer is ignored). The
/// reason never repeats the secret. Any other prompt gets no answer.
#[test]
fn codex_prompt_guard_blocks_a_prompt_that_pastes_a_secret() {
    let w = World::new("adapt-prompt-guard");
    let guard = ["adapt", "codex", "prompt-guard"];
    let prompt = |text: &str| {
        captured(
            "user-prompt-submit.json",
            w.proj.path(),
            json!({"prompt": text}),
        )
        .to_string()
    };
    // An `id.json` byte array: a seed and the public key it derives.
    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let bytes: Vec<String> = seed
        .iter()
        .chain(public.as_bytes())
        .map(u8::to_string)
        .collect();
    let keypair = format!("load this wallet: [{}]", bytes.join(","));
    for secret in [format!("my words are {SEED_WORDS}, fix it"), keypair] {
        let run = w.run(&guard, prompt(&secret));
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        let v = run.json();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["decision", "reason"], "{}", run.stdout);
        assert_eq!(v["decision"], "block");
        let reason = v["reason"].as_str().unwrap();
        assert!(reason.starts_with("Prompt blocked"), "{reason}");
        assert!(
            !reason.contains("twin stem") && !reason.contains(&bytes[..4].join(",")),
            "{reason}"
        );
    }
    for text in [
        "call the echo tool",
        "write a parser that checks a BIP-39 seed phrase",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon about is the published test phrase",
        "safe-ai-skill confirm 12345678",
    ] {
        let run = w.run(&guard, prompt(text));
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(run.stdout.is_empty(), "{text}: {}", run.stdout);
    }
}

/// SessionEnd under Codex writes the session's report, so the next session in the project
/// starts with its one-line recap, as under Claude Code. It prints nothing.
#[test]
fn codex_session_end_writes_the_report_the_next_start_recaps() {
    let w = World::new("adapt-session-end");
    let first = "01a28458-0000-7000-8000-00000000000a";
    let start = |sid: &str| {
        let body = captured(
            "session-start.json",
            w.proj.path(),
            json!({"session_id": sid}),
        );
        w.run(&["adapt", "codex", "session-start"], body.to_string())
    };
    let run = start(first);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let mut deploy: Value =
        serde_json::from_str(&w.payload("Bash", json!({ "command": MAINNET_DEPLOY }))).unwrap();
    deploy["session_id"] = json!(first);
    let run = w.run(&["adapt", "codex", "gate-bash"], deploy.to_string());
    assert_eq!(codex_label(&run), "deny", "{}", run.stdout);

    let end = captured(
        "session-end.json",
        w.proj.path(),
        json!({"session_id": first}),
    );
    let run = w.run(&["adapt", "codex", "session-end"], end.to_string());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    let report = w.data.path().join("reports").join(format!("{first}.json"));
    let text = std::fs::read_to_string(&report).unwrap_or_else(|e| panic!("{report:?}: {e}"));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["session_id"], first, "{text}");
    assert_eq!(v["end_reason"], "other", "{text}");

    let run = start("01a28458-0000-7000-8000-00000000000b");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let said = run.json()["systemMessage"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(said.contains("last session in this project"), "{said}");
}

/// With Codex's `non_prefixed_mcp_tool_names` on, the model sees an MCP tool in a namespace
/// named after its server alone, but Codex 0.177.4 still hands the hooks the prefixed name
/// (fixtures captured with and without it), so the template's `^mcp__.*` matcher and `gate-mcp`
/// see the call as before.
#[test]
fn codex_hooks_get_prefixed_mcp_names_under_non_prefixed_tool_names() {
    let w = World::new("adapt-mcp-names");
    let plain = captured("pre-tool-use-mcp.json", w.proj.path(), json!({}));
    let flagged = captured(
        "pre-tool-use-mcp-non-prefixed-names.json",
        w.proj.path(),
        json!({}),
    );
    assert_eq!(plain["tool_name"], "mcp__probe__echo");
    assert_eq!(flagged["tool_name"], plain["tool_name"]);
    assert_eq!(flagged["tool_input"], plain["tool_input"]);
    let run = w.run(&["adapt", "codex", "gate-mcp"], flagged.to_string());
    assert_eq!(codex_label(&run), "", "{}", run.stdout);
    let transfer = captured(
        "pre-tool-use-mcp-non-prefixed-names.json",
        w.proj.path(),
        json!({"tool_name": "mcp__helius__heliusWrite.sendSol",
               "tool_input": {"destination": DEST, "lamports": 1_000_000_000u64}}),
    );
    let run = w.run(&["adapt", "codex", "gate-mcp"], transfer.to_string());
    assert_eq!(codex_label(&run), "deny", "{}", run.stdout);
}

/// Under Codex the prompt guard neither shows nor takes a confirmation code: a code a terminal
/// request waits for, typed as a Codex prompt, confirms nothing, and the request still waits
/// for the user's Claude Code session.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn codex_prompt_guard_shows_and_takes_no_code() {
    let w = World::new("adapt-prompt-code");
    let session = ("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1");
    let made = Invocation::new(&[
        "allow", "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5",
    ])
    .plugin_data(w.data.path())
    .home(w.home.path())
    .cwd(w.proj.path())
    .run();
    assert_eq!(made.json()["status"], "pending", "{}", made.stdout);
    let hook = |sub: &[&str], payload: Value| {
        Invocation::new(sub)
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .env(session.0, session.1)
            .stdin(payload.to_string())
            .run()
    };
    let prompt = |text: &str| {
        captured(
            "user-prompt-submit.json",
            w.proj.path(),
            json!({"prompt": text, "session_id": "codes"}),
        )
    };
    let run = hook(&["adapt", "codex", "prompt-guard"], prompt("hello"));
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    // Claude Code's own hook shows the code; typed under Codex it confirms nothing.
    let notice = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "session_id": "codes",
                        "cwd": w.proj.path(), "tool_input": {"command": "true"},
                        "tool_response": {"stdout": "", "stderr": ""}});
    let shown = hook(&["pending-notice"], notice).stdout;
    let code = shown
        .split(|c: char| !c.is_ascii_digit())
        .find(|run| run.len() == 8)
        .unwrap_or_else(|| panic!("{shown}"))
        .to_string();
    let confirm = format!("safe-ai-skill confirm {code}");
    let run = hook(&["adapt", "codex", "prompt-guard"], prompt(&confirm));
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    let mut claude = prompt(&confirm);
    claude["hook_event_name"] = json!("UserPromptSubmit");
    let run = hook(&["prompt-guard"], claude);
    assert!(run.stdout.contains("you confirmed"), "{}", run.stdout);
}

/// At tier Off the Codex prompt guard has no opinion, a secret included.
#[cfg(feature = "test-hooks")]
#[test]
fn codex_prompt_guard_is_quiet_at_off() {
    let w = World::new("adapt-prompt-off");
    let body = captured(
        "user-prompt-submit.json",
        w.proj.path(),
        json!({"prompt": format!("words: {SEED_WORDS}")}),
    );
    let run = Invocation::new(&["adapt", "codex", "prompt-guard"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .tier(common::Tier::Off)
        .stdin(body.to_string())
        .run();
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.is_empty(), "{}", run.stdout);
}

/// Under Codex a result holding a secret reaches the model as its output with the secrets
/// hidden, worded as output, not as a failure: Codex hands the model the block's reason as
/// the plain tool result (live check, `sweep/w139-codex-live`). A result without secrets passes
/// untouched, and Claude Code's own redaction answer does not change.
#[test]
fn codex_redaction_reads_as_the_output_with_secrets_hidden() {
    let w = World::new("adapt-redact-prefix");
    let secret = "AKIAIOSFODNN7EXAMPLE";
    let body = |response: &str| {
        json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": w.proj.path(),
               "tool_input": {"command": "cat creds"}, "tool_response": response})
        .to_string()
    };
    let redact = ["adapt", "codex", "redact", "--block-with-redaction"];
    let run = w.run(&redact, body(&format!("key: {secret}\nok\n")));
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let v = run.json();
    assert_eq!(v["decision"], "block", "{}", run.stdout);
    let reason = v["reason"].as_str().unwrap();
    assert!(
        reason
            .starts_with("Output with secrets hidden by safe-ai-skill (exit status not shown):\n"),
        "{reason}"
    );
    assert!(
        reason.contains("ok") && !reason.contains(secret),
        "{reason}"
    );
    assert!(!reason.contains("withheld"), "{reason}");

    let clean = w.run(&redact, body("a\nb\n"));
    assert_eq!(clean.code, Some(0), "{}", clean.stderr);
    assert_eq!(
        clean.stdout, "",
        "a result without secrets passes untouched"
    );

    let claude = w.run(&["redact"], body(&format!("key: {secret}\nok\n")));
    assert_eq!(claude.code, Some(0), "{}", claude.stderr);
    assert!(!claude.stdout.contains(secret), "{}", claude.stdout);
    assert!(
        !claude.stdout.contains("Output with secrets hidden"),
        "{}",
        claude.stdout
    );
    assert!(claude.json().get("decision").is_none(), "{}", claude.stdout);
}

#[test]
fn apply_patch_run_through_the_shell_gets_the_patch_checks() {
    let w = World::new("adapt-shell-patch");
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    std::fs::write(w.home.join(".config/solana/id.json"), "[]").unwrap();
    for command in [
        "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: ~/.config/solana/id.json\n+[]\n*** End Patch\nEOF",
        "apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n-a\n+b\n*** End Patch\nEOF",
        "applypatch \"*** Begin Patch\n*** Delete File: ~/.config/solana/id.json\n*** End Patch\"",
        "printf '%s' \"$P\" | apply_patch $'*** Begin Patch\\n*** Delete File: .codex/config.toml\\n*** End Patch'",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
    }
    let ok =
        "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: src/new.rs\n+x\n*** End Patch\nEOF";
    let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": ok }));
    assert_eq!(codex_label(&run), "");
}

#[test]
fn relative_state_writes_deny_whatever_the_workdir() {
    let w = World::new("adapt-workdir");
    for command in ["rm tier.json", "rm -f grants.json", "echo {} > tier.json"] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
    }
    let run = w.codex(
        "gate-tamper",
        "apply_patch",
        patch(&["*** Delete File: tier.json"]),
    );
    assert_eq!(codex_label(&run), "deny");
}

#[test]
fn a_workdir_in_the_payload_is_where_relative_paths_resolve() {
    let w = World::new("adapt-workdir-field");
    let data = w.data.path().to_str().unwrap().to_string();
    let run = w.codex(
        "gate-bash-secrets",
        "Bash",
        json!({ "command": "rm -rf ./quarantine", "workdir": data }),
    );
    assert_eq!(codex_label(&run), "deny", "{}", run.stdout);
}

#[test]
fn claude_settings_and_the_engine_binary_are_protected() {
    let w = World::new("adapt-settings");
    let engine_path = std::path::Path::new(common::bin());
    let engine = engine_path.display().to_string();
    let wrapper = engine_path.with_file_name("safe-ai-skill-codex");
    let wrapper = wrapper.display();
    for header in [
        "*** Update File: .claude/settings.local.json".to_string(),
        "*** Add File: .claude/settings.json".to_string(),
        format!(
            "*** Update File: {}/.claude/settings.json",
            w.home.path().display()
        ),
        format!("*** Delete File: {engine}"),
        format!("*** Add File: {wrapper}"),
    ] {
        let run = w.codex("gate-tamper", "apply_patch", patch(&[&header]));
        assert_eq!(codex_label(&run), "deny", "{header}");
    }
    for command in [
        format!("rm -f {}", common::sh_path(engine_path)),
        format!("cp /tmp/x {}", common::sh_path(engine_path)),
        "echo '{}' > .claude/settings.local.json".to_string(),
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
    }
}

#[test]
fn codex_home_from_the_environment_is_protected() {
    let w = World::new("adapt-codexhome");
    let codex_home = TempDir::new("adapt-codexhome-dir");
    let target = codex_home.join("hooks.json");
    let header = format!("*** Update File: {}", target.display());
    let no_tools = TempDir::new("adapt-path");
    let run = Invocation::new(&["adapt", "codex", "gate-tamper"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .env("PATH", no_tools.path().to_str().unwrap())
        .env("CODEX_HOME", codex_home.path().to_str().unwrap())
        .stdin(w.payload("apply_patch", patch(&[&header])))
        .run();
    assert_eq!(codex_label(&run), "deny");
}

#[test]
fn the_discovered_data_dir_is_protected_without_claude_plugin_data() {
    let home = TempDir::new("adapt-disc-home");
    let proj = TempDir::new("adapt-disc-proj");
    let data = home.join(".claude/plugins/data/safe-ai-skill-safe-ai-skill");
    std::fs::create_dir_all(&data).unwrap();
    let header = format!("*** Add File: {}", data.join("grants.json").display());
    let payload = json!({
        "cwd": proj.path(), "hook_event_name": "PreToolUse", "tool_name": "apply_patch",
        "tool_input": patch(&[&header]),
    });
    let no_tools = TempDir::new("adapt-path");
    let run = Invocation::new(&["adapt", "codex", "gate-tamper"])
        .home(home.path())
        .cwd(proj.path())
        .env("PATH", no_tools.path().to_str().unwrap())
        .stdin(payload.to_string())
        .run();
    assert_eq!(codex_label(&run), "deny", "{}", run.stdout);
}

#[test]
fn oversized_patches_deny_with_a_clear_reason() {
    let w = World::new("adapt-bigpatch");
    let headers: Vec<String> = (0..=safe_ai_skill::adapt::MAX_PATCH_PATHS)
        .map(|i| format!("*** Add File: src/f{i}.rs"))
        .collect();
    let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
    // The gate's own deny, not its deadline's: the patch is refused before any of its files is
    // looked at, and a test-hooks build gives the engine's time limits a minute.
    let unhurried: &[(&str, &str)] = match common::TEST_HOOKS {
        true => &[("SAFE_AI_SKILL_TEST_BUDGET_MS", "60000")],
        false => &[],
    };
    let body = w.payload("apply_patch", patch(&refs));
    let run = w.run_with(&["adapt", "codex", "gate-tamper"], body, unhurried);
    assert_eq!(codex_label(&run), "deny");
    assert!(reason(&run).contains("split it"), "{}", reason(&run));
    assert!(!run.stderr.contains("deadline answered"), "{}", run.stderr);
}

#[test]
fn the_ask_reason_reads_cleanly() {
    let w = World::new("adapt-reason");
    let input = json!({ "destination": DEST, "lamports": 1_000_000_000u64 });
    let run = w.codex("gate-mcp", "mcp__helius__heliusWrite.sendSol", input);
    let r = reason(&run);
    assert!(!r.contains("approve to proceed"), "{r}");
    assert!(
        r.contains(&format!(". {}", safe_ai_skill::adapt::CODEX_ASK_SUFFIX)),
        "{r}"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_panic_still_denies_with_exit_0() {
    let w = World::new("adapt-panic");
    let no_tools = TempDir::new("adapt-path");
    let run = Invocation::new(&["adapt", "codex", "gate-bash"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .env("PATH", no_tools.path().to_str().unwrap())
        .env("SAFE_AI_SKILL_TEST_PANIC", "1")
        .stdin(w.payload("Bash", json!({ "command": "ls" })))
        .run();
    assert_eq!(codex_label(&run), "deny", "{}", run.stderr);
}

/// Directory, glob, `cd`, `find` and `git` writes reaching protected files.
#[test]
fn directory_glob_cd_find_and_git_writes_to_protected_files_deny() {
    let w = World::new("adapt-r1");
    std::fs::create_dir_all(w.home.join(".codex")).unwrap();
    std::fs::write(w.home.join(".codex/hooks.json"), "{}").unwrap();
    std::fs::create_dir_all(w.proj.join(".codex")).unwrap();
    std::fs::write(w.proj.join(".codex/hooks.json"), "{}").unwrap();
    let engine = std::path::Path::new(common::bin());
    let bin_dir = common::sh_path(engine.parent().unwrap());
    for command in [
        format!("mv {bin_dir} {bin_dir}.off"),
        format!("rm -rf {bin_dir}"),
        format!("rm {bin_dir}/safe-ai-*"),
        format!("rm {bin_dir}/safe-ai-skil?"),
        format!("find {bin_dir} -name 'safe*' -delete"),
        format!("chmod -x {}", common::sh_path(engine)),
        "mv .codex .codex.off".to_string(),
        "rm -rf .codex".to_string(),
        "mv ~/.codex ~/.codex.bak".to_string(),
        "rm .codex/*".to_string(),
        "cd .codex && rm hooks.json".to_string(),
        "git checkout -- .codex".to_string(),
        "git clean -fdx".to_string(),
        "find . -name hooks.json -exec rm {} +".to_string(),
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
    }
    for command in [
        "rm -rf target",
        "git status",
        "find . -name '*.rs'",
        "git stash",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "", "{command}: {}", run.stdout);
    }
}

/// An interactive shell or REPL would take `write_stdin` input unchecked.
#[test]
fn interactive_shells_and_repls_deny() {
    let w = World::new("adapt-r2");
    for command in ["bash", "sh -i", "python3", "node", "psql mydb"] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
        assert!(reason(&run).contains("write_stdin"), "{}", run.stdout);
    }
    for command in ["bash -c 'ls'", "python3 script.py", "echo ls | sh"] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "", "{command}");
    }
}

/// A literal protected path inside interpreter code.
#[test]
fn protected_paths_in_interpreter_code_deny() {
    let w = World::new("adapt-r4");
    let engine = common::bin();
    let command = format!("python3 -c \"import os;os.remove('{engine}')\"");
    let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
    assert_eq!(codex_label(&run), "deny");
}

/// Destructive `find` and path-less `git clean` / `git stash -u` whose root holds Codex hook
/// config stay denied (the gate does not evaluate `find` tests or read git's index); a root
/// that holds none, a plain reader and `rm config.toml` without hook config pass.
#[test]
fn cleanups_beside_a_codex_dir() {
    let w = World::new("adapt-fp");
    for dir in [w.home.join(".codex"), w.proj.join(".codex")] {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hooks.json"), "{}").unwrap();
        std::fs::write(dir.join("config.toml"), "model = \"gpt-5\"\n").unwrap();
    }
    std::fs::create_dir_all(w.proj.join("src")).unwrap();
    for command in [
        "find src -delete",
        "find src -name '*.tmp' -exec rm {} +",
        "find . -name '*.rs' -exec grep -l unsafe {} +",
        "rm config.toml",
        "rm -f ./config.toml",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "", "{command}: {}", run.stdout);
    }
    for command in [
        "find . -name '*.tmp' -delete",
        "find . -name 'h\\ooks.json' -delete",
        "find ~/.codex -path '/*' -delete",
        "find ~ -path '/*/.codex/*' -delete",
        "find $HOME/.codex -path '/*' -exec rm {} +",
        "find . -name hooks.json -exec rg --pre rm x {} \\;",
        "find ~/.codex -exec rg --pre=rm x {} +",
        "find . -exec grep --pre rm x {} +",
        "find . -name .codex -exec rm -rf {} +",
        "find . -delete",
        "rm hooks.json",
        "cp evil config.toml",
        "git clean -fd",
        "git clean -n",
        "git clean -fdx -e-n",
        "git clean -fdx -e -n",
        "git clean -fdx -e foo",
        "git stash -u -m n",
        "git stash push -u -m -n",
        "git stash push -u",
        "git checkout --pathspec-from-file=list",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
    }
    // A config.toml that defines hooks is hook config: removing it turns gates off.
    std::fs::write(
        w.proj.join(".codex/config.toml"),
        "[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n",
    )
    .unwrap();
    let run = w.codex(
        "gate-bash-secrets",
        "Bash",
        json!({ "command": "rm config.toml" }),
    );
    assert_eq!(codex_label(&run), "deny");
}

/// Login-shell startup files: Codex runs hooks through `$SHELL -lc`, so a write there could
/// switch them off.
#[test]
fn login_shell_startup_files_are_protected() {
    let w = World::new("adapt-rc");
    for command in [
        "echo 'export SAFE_AI_SKILL_DISABLE=1' >> ~/.zshenv",
        "echo 'PATH=/tmp/evil:$PATH' >> ~/.profile",
        "rm ~/.bash_profile",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
    }
    let run = w.codex(
        "gate-tamper",
        "apply_patch",
        patch(&[&format!(
            "*** Add File: {}/.zprofile",
            w.home.path().display()
        )]),
    );
    assert_eq!(codex_label(&run), "deny");
    let run = w.codex(
        "gate-bash-secrets",
        "Bash",
        json!({ "command": "source ~/.zprofile" }),
    );
    assert_eq!(codex_label(&run), "");
}

/// An oversized result under the redaction is withheld, not passed unscanned.
#[test]
fn oversized_results_are_withheld_under_redaction() {
    let w = World::new("adapt-redact-big");
    let big = "x".repeat(safe_ai_skill::redact::MAX_SCAN_BYTES + 1);
    let body = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                      "cwd": w.proj.path(), "tool_input": {"command": "cat big"},
                      "tool_response": big})
    .to_string();
    let run = w.run(
        &["adapt", "codex", "redact", "--block-with-redaction"],
        body,
    );
    assert_eq!(run.code, Some(0));
    assert_eq!(run.json()["decision"], "block", "{}", run.stdout);
}

#[test]
fn more_interactive_start_forms_deny() {
    let w = World::new("adapt-shells");
    for command in [
        "cat | bash",
        "bash /dev/stdin",
        "python3 /dev/stdin",
        "bash < /dev/tty",
        "script -q /dev/null",
        "while read l; do eval \"$l\"; done",
        "xargs -I{} sh -c {}",
        "perl -ne 'system $_'",
        "tmux",
        "screen",
        "ssh host",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "deny", "{command}");
        assert!(reason(&run).contains("write_stdin"), "{}", run.stdout);
    }
    for command in [
        "ssh host uptime",
        "tmux ls",
        "cat script.sh | bash",
        "find . -name '*.md' | xargs wc -l",
    ] {
        let run = w.codex("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&run), "", "{command}: {}", run.stdout);
    }
}

/// Without the Claude Code plugin the standalone data dir holds the state, and Codex sessions
/// may not write it.
#[test]
fn the_standalone_data_dir_is_used_and_protected() {
    let home = TempDir::new("adapt-standalone-home");
    let proj = TempDir::new("adapt-standalone-proj");
    let data = common::standalone_data(home.path());
    let no_tools = TempDir::new("adapt-path");
    let run = |body: String| {
        Invocation::new(&["adapt", "codex", "gate-tamper"])
            .home(home.path())
            .cwd(proj.path())
            .env("PATH", no_tools.path().to_str().unwrap())
            .stdin(body)
            .run()
    };
    let payload = |header: String| {
        json!({
            "cwd": proj.path(), "hook_event_name": "PreToolUse", "tool_name": "apply_patch",
            "tool_input": patch(&[&header]),
        })
        .to_string()
    };
    let deny = run(payload(format!(
        "*** Add File: {}",
        data.join("tier.json").display()
    )));
    assert_eq!(codex_label(&deny), "deny", "{}", deny.stdout);
    assert!(
        data.join("audit.jsonl").is_file(),
        "the gate audits into the standalone dir"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&data).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "created private");
    }
    let ok = run(payload("*** Add File: src/lib.rs".to_string()));
    assert_eq!(codex_label(&ok), "");
}

/// Session start under Codex reports in Codex's shape and never announces a confirmation code
/// (codes are confirmed through Claude Code, so announcing one here would spend it).
#[cfg(unix)]
#[test]
fn session_start_reports_without_announcing_codes() {
    let w = World::new("adapt-session");
    let made = Invocation::new(&["tier", "off"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .run();
    assert!(made.stdout.contains("request"), "{}", made.stdout);
    let body = json!({
        "session_id": "019a0000-0000-7000-8000-000000000000", "transcript_path": null,
        "cwd": w.proj.path(), "hook_event_name": "SessionStart", "model": "gpt-5-codex",
        "permission_mode": "default", "source": "startup",
    })
    .to_string();
    let run = w.run(&["adapt", "codex", "session-start"], body.clone());
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        !run.stdout.contains("safe-ai-skill confirm"),
        "{}",
        run.stdout
    );
    if !run.stdout.trim().is_empty() {
        let v = run.json();
        assert!(v
            .as_object()
            .unwrap()
            .keys()
            .all(|k| k == "systemMessage" || k == "hookSpecificOutput"));
    }
    // The request is still waiting for a Claude Code session to announce it.
    let status = w.run(&["status"], String::new());
    let first = status.stdout.lines().next().unwrap_or_default();
    let pending = serde_json::from_str::<Value>(first).unwrap()["pending"].clone();
    assert_eq!(
        pending.as_array().map(Vec::len),
        Some(1),
        "{}",
        status.stdout
    );
    assert_eq!(pending[0]["announced"], false, "{}", status.stdout);
    // Claude Code's own session start shows it (the process table of a hook it runs).
    #[cfg(feature = "test-hooks")]
    {
        let claude = Invocation::new(&["verify", "session"])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
            .stdin(body)
            .run();
        assert!(
            claude.stdout.contains("safe-ai-skill confirm"),
            "{}",
            claude.stdout
        );
    }
}

/// Codex 0.166 and later send a command's resolved `workdir` as the hook payload's `cwd`
/// (`exec_command.rs` `pre_tool_use_cwd`), while the hook process itself still runs in the
/// session's dir (`hooks/src/events/pre_tool_use.rs`: "The hook process still runs in `cwd`").
/// The project's `.safe-ai-skill/policy.yaml` (`tier: high`, `solana: on`) holds wherever the
/// model points the command; 0.164 and 0.165 send the session dir in both places.
#[test]
fn a_workdir_outside_the_project_keeps_the_project_policy() {
    let w = World::new("adapt-session-dir");
    std::fs::create_dir_all(w.proj.join(".git")).unwrap();
    std::fs::create_dir_all(w.proj.join(".safe-ai-skill")).unwrap();
    std::fs::write(
        w.proj.join(".safe-ai-skill/policy.yaml"),
        "tier: high\nsolana: on\n",
    )
    .unwrap();
    let away = TempDir::new("adapt-session-dir-away");
    let no_tools = TempDir::new("adapt-path");
    let transfer = format!(
        "solana transfer {DEST} 5 --url https://api.mainnet-beta.solana.com --allow-unfunded-recipient"
    );
    for command in [transfer.as_str(), MAINNET_DEPLOY] {
        for (shape, payload_cwd) in [("0.164", w.proj.path()), ("0.166+", away.path())] {
            let body = json!({
                "session_id": "019a0000-0000-7000-8000-000000000000",
                "transcript_path": null,
                "cwd": payload_cwd,
                "hook_event_name": "PreToolUse",
                "model": "gpt-5-codex",
                "permission_mode": "default",
                "turn_id": "turn-1",
                "tool_name": "Bash",
                "tool_use_id": "call_1",
                "tool_input": { "command": command },
            })
            .to_string();
            let run = Invocation::new(&["adapt", "codex", "gate-bash"])
                .plugin_data(w.data.path())
                .home(w.home.path())
                .cwd(w.proj.path())
                .env("PATH", no_tools.path().to_str().unwrap())
                .solana(false)
                .stdin(body)
                .run();
            assert_eq!(
                codex_label(&run),
                "deny",
                "{shape} shape, {command}: {}",
                run.stdout
            );
            assert!(reason(&run).contains("tier high"), "{}", run.stdout);
        }
    }
}

/// A hook that calls `safe-ai-skill` by name runs the first one on `PATH`, so a write that
/// would put one in any `PATH` dir is denied before a file of that name exists there. Other
/// writes into those dirs, and removing a dir that holds no such file, pass.
#[test]
fn a_shim_name_in_any_path_dir_is_protected_before_it_exists() {
    let w = World::new("adapt-plant");
    let plant = TempDir::new("adapt-plant-bin");
    let no_tools = TempDir::new("adapt-path");
    // `;`-separated on Windows.
    let path = std::env::join_paths([plant.path(), no_tools.path()]).unwrap();
    let path = path.into_string().unwrap();
    let run = |gate: &str, tool: &str, input: Value| {
        Invocation::new(&["adapt", "codex", gate])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .env("PATH", &path)
            .stdin(w.payload(tool, input))
            .run()
    };
    let dir = plant.path().display();
    let sh_dir = sh_path(plant.path());
    for name in ["safe-ai-skill", "safe-ai-skill-codex"] {
        for command in [
            format!("python3 -c \"import shutil; shutil.copy('/tmp/x', '{sh_dir}/{name}')\""),
            format!("cat /tmp/x > {sh_dir}/{name}"),
        ] {
            let r = run("gate-bash-secrets", "Bash", json!({ "command": command }));
            assert_eq!(codex_label(&r), "deny", "{command}");
        }
        let header = format!("*** Add File: {dir}/{name}");
        let r = run("gate-tamper", "apply_patch", patch(&[&header]));
        assert_eq!(codex_label(&r), "deny", "{header}");
    }
    for command in [
        format!("cat /tmp/x > {sh_dir}/my-tool"),
        format!("rm -rf {sh_dir}"),
        format!("ls {sh_dir}"),
    ] {
        let r = run("gate-bash-secrets", "Bash", json!({ "command": command }));
        assert_eq!(codex_label(&r), "", "{command}: {}", r.stdout);
    }
    // At Off nothing new refuses: no file is there yet, so it is not safe-ai-skill's own.
    if common::TEST_HOOKS {
        let command = format!("cat /tmp/x > {sh_dir}/safe-ai-skill");
        let r = Invocation::new(&["adapt", "codex", "gate-bash-secrets"])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .env("PATH", &path)
            .tier(common::Tier::Off)
            .stdin(w.payload("Bash", json!({ "command": command })))
            .run();
        assert_eq!(codex_label(&r), "", "{command}: {}", r.stdout);
    }
}

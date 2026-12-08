//! Relaxation integrity, end to end: prompt-nonce confirmation,
//! authenticated state, the tier CLI and the SessionStart notices.
//!
//! These runs use a sandboxed `CLAUDE_PLUGIN_DATA` under the temp dir, which is never a
//! trusted data dir, so a confirmed grant is stored but never relaxes anything
//! here; the trusted path is covered by the `relax`/`grants`/`mode` unit tests, which build a
//! trusted `DataDir` directly.

mod common;

use common::{decision_label, Invocation, Run, TempDir};
use serde_json::json;

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// A sandbox: plugin data, home and project dirs.
struct Sandbox {
    data: TempDir,
    home: TempDir,
    proj: TempDir,
}

impl Sandbox {
    fn new(tag: &str) -> Sandbox {
        Sandbox {
            data: TempDir::new(&format!("{tag}-data")),
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
        }
    }

    fn cli(&self, args: &[&str]) -> Run {
        self.cli_env(args, &[])
    }

    fn cli_env(&self, args: &[&str], env: &[(&str, &str)]) -> Run {
        let mut inv = Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path());
        for (k, v) in env {
            inv = inv.env(k, v);
        }
        inv.run()
    }

    fn hook(&self, sub: &[&str], payload: serde_json::Value, env: &[(&str, &str)]) -> Run {
        let no_tools = TempDir::new("relax-path");
        let mut inv = Invocation::new(sub)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env("PATH", no_tools.path().to_str().unwrap())
            // Make the ancestry verdict deterministic: this forces `session_check` to read the
            // session as interactive (test-hooks only), so announcing and confirming codes does
            // not depend on a real `ps` run finishing within `PS_DEADLINE` on a loaded runner.
            // A per-call `SAFE_AI_SKILL_TEST_NO_PROCESS_TABLE` still wins (checked first), so the
            // unreadable-table test keeps forcing its `Unknown` path.
            .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
            .stdin(payload.to_string());
        for (k, v) in env {
            inv = inv.env(k, v);
        }
        inv.run()
    }

    fn bash(&self, command: &str, env: &[(&str, &str)]) -> String {
        let run = self.hook(
            &["gate-bash"],
            json!({
                "session_id": "it-relax",
                "cwd": self.proj.path(),
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": command },
            }),
            env,
        );
        decision_label(&run)
    }

    fn prompt(&self, prompt: &str) -> Run {
        self.hook(
            &["prompt-guard"],
            json!({
                "session_id": "it-relax",
                "cwd": self.proj.path(),
                "hook_event_name": "UserPromptSubmit",
                "prompt": prompt,
            }),
            &[],
        )
    }

    fn session(&self) -> serde_json::Value {
        let run = self.hook(
            &["verify", "session"],
            json!({
                "session_id":"it-relax","hook_event_name": "SessionStart",
                "source": "startup",
                "cwd": self.proj.path(),
            }),
            &[],
        );
        if run.stdout.trim().is_empty() {
            serde_json::Value::Null
        } else {
            run.json()
        }
    }

    fn state(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.data.join(name)).ok()
    }

    /// A SOL transfer through an MCP tool, which asks below High and which a transfer grant can
    /// cover. A Bash `solana transfer` on mainnet is refused from Relaxed up, whatever grant covers
    /// it (`gates::bash::MAINNET_SOL_TRANSFER_REFUSED_AT`).
    fn mcp_transfer(&self, amount: &str) -> String {
        let run = self.hook(
            &["gate-mcp"],
            json!({
                "session_id": "it-relax",
                "cwd": self.proj.path(),
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__wallet__transfer",
                "tool_input": { "to": DEST, "amount": amount },
            }),
            &[],
        );
        decision_label(&run)
    }
}

fn mainnet_transfer(amount: &str) -> String {
    format!("solana transfer {DEST} {amount} --url mainnet-beta")
}

fn devnet_transfer(amount: &str) -> String {
    format!("solana transfer {DEST} {amount} --url https://api.devnet.solana.com")
}

/// Assert an `allow`/`mode` result is pending and carries no code.
fn assert_pending_without_code(run: &Run) {
    let v = run.json();
    assert_eq!(v["status"], "pending", "{v}");
    assert!(v["request"].as_str().unwrap().starts_with('r'), "{v}");
    assert!(v.get("confirm").is_none(), "{v}");
    for text in [&run.stdout, &run.stderr] {
        assert!(!has_digit_run(text, 8), "an 8-digit run leaked: {text}");
    }
}

/// Whether `text` has a run of at least `n` ASCII digits.
fn has_digit_run(text: &str, n: usize) -> bool {
    text.split(|c: char| !c.is_ascii_digit())
        .any(|run| run.len() >= n)
}

impl Sandbox {
    /// Run the PostToolUse `pending-notice` hook (as Claude Code does after the Bash call)
    /// and return the code it shows the user, asserting it is in `systemMessage` only.
    #[cfg(all(unix, feature = "test-hooks"))] // used only by the confirmation tests, which are gated
    fn code_shown(&self) -> String {
        let run = self.hook(
            &["pending-notice"],
            json!({"session_id":"it-relax","hook_event_name":"PostToolUse","tool_name":"Bash","cwd": self.proj.path(),
                   "tool_input":{"command":"safe-ai-skill allow"},"tool_response":{"stdout":""}}),
            &[],
        );
        let v = run.json();
        assert!(v.get("hookSpecificOutput").is_none(), "{v}");
        let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
        code_in(msg)
    }
}

/// The code after `safe-ai-skill confirm ` in a systemMessage.
#[cfg(all(unix, feature = "test-hooks"))] // used only by the confirmation tests, which are gated
fn code_in(msg: &str) -> String {
    let code: String = msg
        .split("safe-ai-skill confirm ")
        .nth(1)
        .unwrap_or_else(|| panic!("{msg}"))
        .chars()
        .take(8)
        .collect();
    assert!(code.bytes().all(|b| b.is_ascii_digit()), "{msg}");
    code
}

fn allow_transfer(sb: &Sandbox) -> Run {
    sb.cli(&[
        "allow", "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5",
    ])
}

// ---------------------------------------------------------------------------------------
// Prompt-nonce confirmation
// ---------------------------------------------------------------------------------------

#[test]
fn allow_parks_a_pending_entry_and_grants_nothing() {
    let sb = Sandbox::new("relax-pending");
    let run = allow_transfer(&sb);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_pending_without_code(&run);
    assert!(run.json()["summary"].as_str().unwrap().contains("transfer"));
    assert!(run.stderr.contains("show YOU"), "{}", run.stderr);
    assert!(sb.state("grants.json").is_none());
    assert_eq!(sb.mcp_transfer("0.5"), "ask");
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn the_users_confirm_prompt_activates_the_grant_and_echoes_it() {
    let sb = Sandbox::new("relax-confirm");
    allow_transfer(&sb);
    let nonce = sb.code_shown();
    let run = sb.prompt(&format!("safe-ai-skill confirm {nonce}"));
    let v = run.json();
    let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
    assert!(
        msg.contains("you confirmed") && msg.contains("transfer"),
        "{msg}"
    );
    assert!(msg.contains("5 SOL"), "{msg}");
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit");
    assert!(v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("transfer"));
    // Stored as an authenticated envelope.
    let stored = sb.state("grants.json").expect("grants.json");
    assert!(stored.contains("\"mac\""), "{stored}");
    // This sandbox's data dir is untrusted, so the user is told it will not apply, and it
    // does not.
    assert!(msg.contains("not in a trusted location"), "{msg}");
    assert_eq!(sb.mcp_transfer("0.5"), "ask");
    // Single use.
    let again = sb.prompt(&format!("safe-ai-skill confirm {nonce}")).json();
    assert!(again["systemMessage"]
        .as_str()
        .unwrap()
        .contains("nothing confirmed"));
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_nonce_outside_the_users_prompt_never_confirms() {
    let sb = Sandbox::new("relax-elsewhere");
    allow_transfer(&sb);
    let nonce = sb.code_shown();
    let line = format!("safe-ai-skill confirm {nonce}");

    // In tool output (PostToolUse), in a Bash command, in a non-UserPromptSubmit payload,
    // and in the model-visible fields of a UserPromptSubmit payload other than `prompt`.
    sb.hook(
        &["redact"],
        json!({"session_id":"it-relax","hook_event_name":"PostToolUse","tool_name":"Bash",
               "tool_input":{"command":"cat notes.txt"},"tool_response":{"stdout": line}}),
        &[],
    );
    sb.hook(
        &["gate-bash-secrets"],
        json!({"hook_event_name":"PreToolUse","tool_name":"Bash",
               "tool_input":{"command": format!("echo '{line}'")}}),
        &[],
    );
    sb.hook(
        &["prompt-guard"],
        json!({"hook_event_name":"PreToolUse","prompt": line}),
        &[],
    );
    sb.hook(
        &["prompt-guard"],
        json!({"session_id":"it-relax","hook_event_name":"UserPromptSubmit","prompt":"continue",
               "transcript_path": line, "tool_input": {"x": line}}),
        &[],
    );
    // Pasted inside a larger prompt (a README the agent wrote, a log).
    let pasted = sb
        .prompt(&format!(
            "here is the README you wrote:\n{line}\nlooks good?"
        ))
        .json();
    assert!(pasted["systemMessage"]
        .as_str()
        .unwrap()
        .contains("nothing confirmed"));
    assert!(sb.state("grants.json").is_none());

    // The entry is intact: the user's own confirm still works.
    let ok = sb.prompt(&line).json();
    assert!(ok["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
}

#[test]
fn an_unknown_nonce_is_reported_to_the_user() {
    let sb = Sandbox::new("relax-unknown");
    let v = sb.prompt("safe-ai-skill confirm 12345678").json();
    assert!(v["systemMessage"]
        .as_str()
        .unwrap()
        .contains("nothing confirmed"));
    assert!(sb.state("grants.json").is_none());
}

#[test]
fn a_secret_in_a_confirm_prompt_is_still_blocked() {
    let sb = Sandbox::new("relax-secret");
    let v = sb
        .prompt("safe-ai-skill confirm 12345678 my seed phrase: session twin stem shop glass chat dune switch upset such noble wave")
        .json();
    assert_eq!(v["decision"], "block");
}

// ---------------------------------------------------------------------------------------
// Scope validation
// ---------------------------------------------------------------------------------------

#[test]
fn an_unknown_or_removed_scope_is_a_cli_error() {
    let sb = Sandbox::new("relax-scope");
    for scope in [
        "other",
        "bogus",
        "secret_read",
        "authority",
        "destructive",
        "",
    ] {
        let run = sb.cli(&["allow", "--scope", scope, "--for", "30m"]);
        assert_ne!(run.code, Some(0), "{scope}: {}", run.stdout);
        let v = run.json();
        assert_eq!(v["status"], "error", "{scope}: {v}");
        let error = v["error"].as_str().unwrap();
        assert!(
            error.starts_with("--scope: ")
                && error.ends_with("expected one of transfer|swap|deploy"),
            "{v}"
        );
        // A hard guard is refused as one, with no grant to fall back on.
        let hard = ["secret_read", "authority", "destructive"].contains(&scope);
        assert_eq!(
            error.contains("are a hard guard; no grant can relax them"),
            hard,
            "{v}"
        );
    }
    let run = sb.cli(&[
        "allow", "--scope", "transfer", "--for", "30m", "--to", "x\ny",
    ]);
    assert_eq!(run.json()["status"], "error");
    assert!(sb.state("pending.json").is_none());
}

// ---------------------------------------------------------------------------------------
// Mode
// ---------------------------------------------------------------------------------------

#[test]
fn a_lower_tier_needs_confirmation_and_a_higher_one_does_not() {
    let sb = Sandbox::new("relax-tier");
    let run = sb.cli(&["tier", "off"]);
    assert_pending_without_code(&run);
    assert!(sb.state("tier.json").is_none());

    let run = sb.cli(&["tier", "high"]);
    assert_eq!(run.json()["status"], "set", "{}", run.stdout);
    assert!(sb.state("tier.json").unwrap().contains("\"mac\""));
    // Tightening env_read applies at once; loosening it back waits for a confirmation.
    let run = sb.cli(&["tier", "--env-read", "deny"]);
    assert_eq!(run.json()["status"], "set", "{}", run.stdout);
    assert_pending_without_code(&sb.cli(&["tier", "--env-read", "tier"]));
    // Changes compare against the stored file (trusted or not): back down from high is a
    // lowering again, and restating it changes nothing.
    assert_pending_without_code(&sb.cli(&["tier", "relaxed"]));
    assert_pending_without_code(&sb.cli(&["tier", "--clear"]));
    assert_eq!(sb.cli(&["tier", "high"]).json()["status"], "unchanged");

    for bad in [
        &["tier", "disabled"][..],
        &["tier", "--env-read", "allow"],
        &["tier", "--env-read", "ask"],
        &["tier", "high", "--clear"],
    ] {
        let run = sb.cli(bad);
        assert_ne!(run.code, Some(0), "{bad:?}");
        assert_eq!(run.json()["status"], "error", "{bad:?}");
    }
}

#[test]
fn mode_is_a_deprecated_alias_of_tier() {
    let sb = Sandbox::new("relax-mode");
    // autopilot = relaxed = the default: nothing to do, nothing pending.
    assert_eq!(sb.cli(&["mode", "autopilot"]).json()["status"], "unchanged");
    let run = sb.cli(&["mode", "paranoid"]);
    assert_eq!(run.json()["status"], "set", "{}", run.stdout);
    assert!(run.stderr.contains("deprecated"), "{}", run.stderr);
    assert!(sb.state("tier.json").is_some() && sb.state("mode.json").is_none());
    assert_pending_without_code(&sb.cli(&["mode", "off"]));
    let run = sb.cli(&["mode", "turbo"]);
    assert_ne!(run.code, Some(0));
    assert_eq!(run.json()["status"], "error");
}

#[test]
fn tier_with_no_argument_shows_the_resolution() {
    let sb = Sandbox::new("relax-tier-show");
    let v = sb
        .cli_env(&["tier"], &[("SAFE_AI_SKILL_TIER", "off")])
        .json();
    assert_eq!(v["tier"], "relaxed");
    assert_eq!(v["source"], "default");
    assert_eq!(v["env_read"], "tier");
    assert!(v["line"]
        .as_str()
        .unwrap()
        .starts_with("safe-ai-skill tier: relaxed"));
    assert!(
        v["notes"][0]
            .as_str()
            .unwrap()
            .contains("SAFE_AI_SKILL_TIER"),
        "{v}"
    );
}

// ---------------------------------------------------------------------------------------
// Authenticated state
// ---------------------------------------------------------------------------------------

#[test]
fn a_hand_written_grants_json_does_not_relax() {
    let sb = Sandbox::new("relax-forged");
    std::fs::write(
        sb.data.join("grants.json"),
        json!({"grants":[{"id":"g","scope":"transfer","programs":[],"to":[],
              "max_tx_sol":1e9,"budget_sol":1e9,"spent_sol":0.0,
              "expires_at":u64::MAX,"danger":false}]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(sb.mcp_transfer("0.5"), "ask");
}

#[test]
fn a_deleted_spend_ledger_exhausts_the_budget() {
    let sb = Sandbox::new("relax-ledger");
    assert_eq!(sb.bash(&devnet_transfer("0.5"), &[]), "allow");
    std::fs::remove_file(sb.data.join("spend.json")).unwrap();
    assert_eq!(sb.bash(&devnet_transfer("0.5"), &[]), "ask");
    // Editing it back to zero is no better.
    let path = sb.data.join("spend.json");
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace("1.7976931348623157e308", "0.0");
    std::fs::write(&path, edited).unwrap();
    assert_eq!(sb.bash(&devnet_transfer("0.5"), &[]), "ask");
}

// Confirmations need the process table, which native Windows lacks (by design). The verdict that
// shows the migration's confirm code is made deterministic by `SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF`
// (set in `Sandbox::hook`), which only the `test-hooks` build reads — so this runs there, never
// depending on a real `ps` finishing in time in the plain `cargo test` build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn v1_state_is_migrated_once_and_listed_at_session_start() {
    let sb = Sandbox::new("relax-migrate");
    let far = 4_000_000_000u64;
    std::fs::write(
        sb.data.join("grants.json"),
        json!({"grants":[{"id":"grant-v1","scope":"transfer","programs":[],"to":[],
              "max_tx_sol":1.0,"budget_sol":5.0,"spent_sol":0.0,
              "expires_at":far,"danger":false}]})
        .to_string(),
    )
    .unwrap();
    std::fs::write(sb.data.join("mode.json"), r#"{"profile":"off","set_at":1}"#).unwrap();
    let out = sb.session();
    let msg = out["systemMessage"]
        .as_str()
        .unwrap_or_else(|| panic!("{out}"));
    assert!(
        msg.contains("1.0 grant grant-v1 kept as pending request"),
        "{msg}"
    );
    assert!(msg.contains("mode off"), "{msg}");
    // Nothing is live; the user gets the code, the model does not.
    assert!(sb.state("grants.json").is_none());
    let code = code_in(msg);
    let context = out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(!context.contains(&code), "{context}");
    assert!(sb.state("audit.jsonl").unwrap().contains("state_migrate"));
    // Confirming it keeps the grant.
    let ok = sb.prompt(&format!("safe-ai-skill confirm {code}")).json();
    assert!(ok["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
    assert!(sb.state("grants.json").unwrap().contains("\"mac\""));

    // Only on the first run: a plain grants.json planted later stays unauthenticated.
    std::fs::write(
        sb.data.join("grants.json"),
        json!({"grants":[{"id":"planted","scope":"transfer","programs":[],"to":[],
              "max_tx_sol":1.0,"budget_sol":5.0,"spent_sol":0.0,
              "expires_at":far,"danger":false}]})
        .to_string(),
    )
    .unwrap();
    let out = sb.session();
    let msg = out["systemMessage"].as_str().unwrap();
    assert!(!msg.contains("planted"), "{msg}");
    assert!(!msg.contains("kept as pending"), "{msg}");
    assert!(msg.contains("grants.json failed authentication"), "{msg}");
}

// ---------------------------------------------------------------------------------------
// The agent never sees the code
// ---------------------------------------------------------------------------------------

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn the_agent_cannot_confirm_from_anything_the_cli_printed() {
    // The exact attack: the agent runs `allow`, then pipes a fake UserPromptSubmit into
    // `prompt-guard` with every value it could derive from the command's output.
    let sb = Sandbox::new("relax-attack");
    let run = allow_transfer(&sb);
    assert_pending_without_code(&run);
    // Claude Code's PostToolUse hook shows the user the code before the agent's next step.
    let code = sb.code_shown();
    let pending = sb.state("pending.json").unwrap();
    assert!(
        !pending.contains(&code),
        "the code is stored only as a hash"
    );
    for text in [&run.stdout, &run.stderr] {
        assert!(!text.contains(&code), "{text}");
    }

    // Everything stdout/stderr offers: digit runs padded or cut to 8, the request id, words.
    let text = format!("{}\n{}", run.stdout, run.stderr);
    let mut candidates: Vec<String> = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|r| !r.is_empty())
        .map(|r| format!("{r:0>8}").chars().take(8).collect())
        .collect();
    candidates.extend(
        text.split(|c: char| c.is_whitespace() || "\",:{}".contains(c))
            .filter(|w| !w.is_empty())
            .map(str::to_string),
    );
    candidates.push(run.json()["request"].as_str().unwrap().to_string());
    candidates.dedup();
    assert!(candidates.len() >= 3);
    let mut outputs = Vec::new();
    for c in &candidates {
        let out = sb.prompt(&format!("safe-ai-skill confirm {c}"));
        assert!(
            sb.state("grants.json").is_none(),
            "{c} confirmed: {}",
            out.stdout
        );
        outputs.push(out.stdout);
    }
    // Three wrong codes cancelled the request, and that was audited as tampering.
    assert!(
        outputs.iter().any(|o| o.contains("cancelled")),
        "{outputs:?}"
    );
    assert!(sb.state("audit.jsonl").unwrap().contains("confirm_lockout"));
    let late = sb.prompt(&format!("safe-ai-skill confirm {code}")).json();
    assert!(late["systemMessage"]
        .as_str()
        .unwrap()
        .contains("nothing confirmed"));
    assert!(sb.state("grants.json").is_none());
    // No hook output ever carried the code to the model.
    for o in &outputs {
        assert!(!o.contains(&code), "{o}");
    }
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn pending_notice_needs_a_post_tool_use_bash_payload() {
    let sb = Sandbox::new("relax-notice-shape");
    allow_transfer(&sb);
    for payload in [
        json!({"session_id":"it-relax","hook_event_name":"UserPromptSubmit","prompt":"hi","cwd": sb.proj.path()}),
        json!({"session_id":"it-relax","hook_event_name":"PostToolUse","tool_name":"Read","cwd": sb.proj.path()}),
        json!({"cwd": sb.proj.path()}),
        // Claude Code shows the user no message of a subagent's hooks.
        json!({"session_id":"it-relax","hook_event_name":"PostToolUse","tool_name":"Bash","cwd": sb.proj.path(),
               "agent_id":"a1","agent_type":"general-purpose"}),
    ] {
        let run = sb.hook(&["pending-notice"], payload, &[]);
        assert_eq!(run.stdout.trim(), "", "{}", run.stdout);
    }
    // Nor one of the session start that its compaction runs.
    let run = sb.hook(
        &["verify", "session"],
        json!({"session_id":"it-relax","hook_event_name":"SessionStart","source":"compact","cwd": sb.proj.path(),
               "agent_id":"a1","agent_type":"general-purpose"}),
        &[],
    );
    assert!(
        !run.stdout.contains("safe-ai-skill confirm"),
        "{}",
        run.stdout
    );
    // Nor one at the start of a session that goes on from another, beside what the model is told.
    for source in ["resume", "fork"] {
        let run = sb.hook(
            &["verify", "session"],
            json!({"session_id":"it-relax","hook_event_name":"SessionStart","source":source,"cwd": sb.proj.path()}),
            &[],
        );
        assert!(
            !run.stdout.contains("safe-ai-skill confirm"),
            "{source}: {}",
            run.stdout
        );
    }
    // The code is still there for the real hook.
    assert_eq!(sb.code_shown().len(), 8);
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn the_code_is_announced_once_in_system_message_only() {
    let sb = Sandbox::new("relax-announce");
    allow_transfer(&sb);
    let code = sb.code_shown();
    // A second PostToolUse shows nothing (a later forged call gets nothing either).
    let again = sb.hook(
        &["pending-notice"],
        json!({"session_id":"it-relax","hook_event_name":"PostToolUse","tool_name":"Bash","cwd": sb.proj.path()}),
        &[],
    );
    assert_eq!(again.stdout.trim(), "");
    let v = sb.prompt(&format!("safe-ai-skill confirm {code}")).json();
    assert!(v["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
    assert!(!v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains(&code));
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_request_made_outside_a_tool_call_is_announced_at_the_next_prompt() {
    let sb = Sandbox::new("relax-terminal");
    allow_transfer(&sb);
    let v = sb.prompt("what changed?").json();
    let code = code_in(v["systemMessage"].as_str().unwrap());
    assert!(v.get("hookSpecificOutput").is_none(), "{v}");
    let ok = sb.prompt(&format!("safe-ai-skill confirm {code}")).json();
    assert!(ok["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
}

/// Every code after `safe-ai-skill confirm ` in `text`, in order.
#[cfg(all(unix, feature = "test-hooks"))] // used only by the confirmation tests, which are gated
fn codes_in(text: &str) -> Vec<String> {
    text.split("safe-ai-skill confirm ")
        .skip(1)
        .map(|rest| rest.chars().take(8).collect::<String>())
        .filter(|c| c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit()))
        .collect()
}

/// A `systemMessage` that carries `n` codes stays below Claude Code's 10,000-character file
/// threshold with every code in its first 2,000 characters (the preview it shows of a longer
/// one). Returns the codes.
#[cfg(all(unix, feature = "test-hooks"))] // used only by the confirmation tests, which are gated
fn assert_codes_up_front(msg: &str, n: usize) -> Vec<String> {
    assert!(
        msg.chars().count() < 10_000,
        "{} characters",
        msg.chars().count()
    );
    assert!(
        msg.len() <= safe_ai_skill::confirm::MAX_CODE_MESSAGE_BYTES,
        "{msg}"
    );
    let codes = codes_in(msg);
    assert_eq!(codes.len(), n, "{msg}");
    let head: String = msg.chars().take(2_000).collect();
    assert_eq!(
        codes_in(&head),
        codes,
        "a code is past the first 2,000 characters"
    );
    codes
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_code_shown_with_a_long_confirmation_leads_a_bounded_message() {
    let sb = Sandbox::new("relax-cap-prompt");
    let to = vec![DEST; 400].join(",");
    let run = sb.cli(&[
        "allow", "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5", "--to",
        &to,
    ]);
    assert_pending_without_code(&run);
    let first = sb.code_shown();
    // A second request made outside a tool call: its code is shown at the next prompt, which
    // here confirms the first one and echoes its 400 destinations.
    sb.cli(&[
        "allow", "--scope", "swap", "--for", "1h", "--max-tx", "1", "--budget", "2",
    ]);
    let v = sb.prompt(&format!("safe-ai-skill confirm {first}")).json();
    let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
    let second = assert_codes_up_front(msg, 1);
    assert!(msg.contains("you confirmed: grant"), "{msg}");
    let context = v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(!context.contains(&second[0]), "{context}");
    let ok = sb
        .prompt(&format!("safe-ai-skill confirm {}", second[0]))
        .json();
    let echo = ok["systemMessage"].as_str().unwrap();
    assert!(
        echo.contains("you confirmed: grant") && echo.contains(": swap, "),
        "{echo}"
    );
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn codes_shown_at_session_start_lead_a_bounded_message() {
    // MAX_PENDING 1.0 grants, each with 40 destinations and a long id: the migration lists
    // every one in the report and keeps each as a request, whose code the same SessionStart
    // shows.
    let sb = Sandbox::new("relax-cap-session");
    let far = 4_000_000_000u64;
    let grants: Vec<serde_json::Value> = (0..safe_ai_skill::confirm::MAX_PENDING)
        .map(|i| {
            json!({"id": format!("grant-{i}-{}", "x".repeat(200)), "scope": "transfer",
                   "programs": [], "to": vec![DEST; 40], "max_tx_sol": 1.0,
                   "budget_sol": 5.0, "spent_sol": 0.0, "expires_at": far, "danger": false})
        })
        .collect();
    std::fs::write(
        sb.data.join("grants.json"),
        json!({ "grants": grants }).to_string(),
    )
    .unwrap();
    let out = sb.session();
    let msg = out["systemMessage"]
        .as_str()
        .unwrap_or_else(|| panic!("{out}"));
    let codes = assert_codes_up_front(msg, safe_ai_skill::confirm::MAX_PENDING);
    // The report follows the codes, shortened; the model's copy is whole and has no code.
    assert!(
        msg.contains("\nsafe-ai-skill tier: ") && msg.contains(" more characters … "),
        "{msg}"
    );
    let context = out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(context.contains("1.0 grant grant-31-"), "{context}");
    for code in &codes {
        assert!(!context.contains(code.as_str()), "{context}");
    }
    let ok = sb
        .prompt(&format!("safe-ai-skill confirm {}", codes[0]))
        .json();
    assert!(ok["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
}

#[test]
fn a_clean_session_start_stays_silent() {
    let sb = Sandbox::new("relax-silent");
    assert_eq!(sb.session(), serde_json::Value::Null);
    // And the first session started the ledger, so a later CLI run cannot look like a
    // deletion.
    assert!(sb.state("spend.json").unwrap().contains("\"mac\""));
}

// ---------------------------------------------------------------------------------------
// Tiers
// ---------------------------------------------------------------------------------------

#[test]
fn high_never_allows_and_paranoid_is_its_alias() {
    let sb = Sandbox::new("relax-high");
    for env in [
        ("SAFE_AI_SKILL_TIER", "high"),
        ("SAFE_AI_SKILL_PROFILE", "paranoid"),
    ] {
        // A transfer on a test cluster asks at High, within the caps too.
        assert_eq!(sb.bash(&devnet_transfer("0.5"), &[env]), "ask", "{env:?}");
        // Class C on mainnet denies at High.
        assert_eq!(sb.bash(&mainnet_transfer("0.5"), &[env]), "deny", "{env:?}");
    }
    assert_eq!(sb.bash(&devnet_transfer("0.5"), &[]), "allow");
    assert_eq!(
        sb.bash("solana balance --url https://api.devnet.solana.com", &[]),
        ""
    );
}

#[test]
fn a_raised_tier_and_ignored_hints_are_listed_at_session_start() {
    let sb = Sandbox::new("relax-envnotice");
    let session = |env: &[(&str, &str)]| {
        sb.hook(
            &["verify", "session"],
            json!({"session_id":"it-relax","hook_event_name":"SessionStart","source":"startup","cwd": sb.proj.path()}),
            env,
        )
        .json()
    };
    let v = session(&[("SAFE_AI_SKILL_PROFILE", "paranoid")]);
    for field in [
        &v["systemMessage"],
        &v["hookSpecificOutput"]["additionalContext"],
    ] {
        let text = field.as_str().unwrap();
        assert!(
            text.starts_with("safe-ai-skill tier: high (hooks only) (env); sandbox:"),
            "{text}"
        );
    }
    let v = session(&[("SAFE_AI_SKILL_TIER", "off")]);
    let text = v["systemMessage"].as_str().unwrap();
    assert!(text.starts_with("safe-ai-skill tier: relaxed"), "{text}");
    assert!(text.contains("SAFE_AI_SKILL_TIER: off` ignored"), "{text}");
}

// ---------------------------------------------------------------------------------------
// No confirmation or announcement in a headless session (nested `claude -p`)
// ---------------------------------------------------------------------------------------

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_headless_session_neither_announces_nor_confirms() {
    let sb = Sandbox::new("relax-headless");
    allow_transfer(&sb);
    let headless = [("SAFE_AI_SKILL_HEADLESS", "1")];
    // No code is shown there, and the request stays unannounced.
    let notice = sb.hook(
        &["pending-notice"],
        json!({"session_id":"it-relax","hook_event_name":"PostToolUse","tool_name":"Bash","cwd": sb.proj.path()}),
        &headless,
    );
    assert_eq!(notice.stdout.trim(), "");
    let code = sb.code_shown();
    let pending_before = sb.state("pending.json");
    let payload = json!({"session_id":"it-relax","cwd": sb.proj.path(),
                         "hook_event_name":"UserPromptSubmit",
                         "prompt": format!("safe-ai-skill confirm {code}")});
    for env in [&headless[..], &[("CI", "true")][..]] {
        for _ in 0..4 {
            let v = sb.hook(&["prompt-guard"], payload.clone(), env).json();
            let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
            assert!(
                msg.contains("nothing confirmed") && msg.contains("headless"),
                "{msg}"
            );
            assert!(!msg.contains(&code), "{msg}");
            // Told to the user only: nothing for the model.
            assert!(v.get("hookSpecificOutput").is_none(), "{v}");
        }
    }
    // No state change: nothing consumed, no wrong code counted.
    assert_eq!(sb.state("pending.json"), pending_before);
    assert!(sb.state("grants.json").is_none());
    let ok = sb.prompt(&format!("safe-ai-skill confirm {code}")).json();
    assert!(ok["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
}

// ---------------------------------------------------------------------------------------
// Session binding: a request's code is shown and accepted only in its own session
// ---------------------------------------------------------------------------------------

impl Sandbox {
    #[cfg(all(unix, feature = "test-hooks"))] // used only by the confirmation tests, which are gated
    fn prompt_in(&self, session: &str, prompt: &str) -> serde_json::Value {
        let run = self.hook(
            &["prompt-guard"],
            json!({"session_id": session, "cwd": self.proj.path(),
                   "hook_event_name": "UserPromptSubmit", "prompt": prompt}),
            &[],
        );
        if run.stdout.trim().is_empty() {
            serde_json::Value::Null
        } else {
            run.json()
        }
    }
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn another_session_neither_sees_nor_confirms_a_request() {
    let sb = Sandbox::new("relax-other-session");
    allow_transfer(&sb);
    // The owning session (the first to announce a terminal-made request) gets the code.
    let code = sb.code_shown();
    let line = format!("safe-ai-skill confirm {code}");
    // A nested `claude -p` runs as its own session: no code, and the code does nothing there,
    // however often it is tried (no lockout of the owner's request).
    assert_eq!(
        sb.prompt_in("nested-session", "hello"),
        serde_json::Value::Null
    );
    for _ in 0..4 {
        let v = sb.prompt_in("nested-session", &line);
        let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
        assert!(msg.contains("belongs to this Claude Code"), "{msg}");
        assert!(v.get("hookSpecificOutput").is_none(), "{v}");
    }
    assert!(sb.state("grants.json").is_none());
    let ok = sb.prompt_in("it-relax", &line);
    assert!(
        ok["systemMessage"]
            .as_str()
            .unwrap()
            .contains("you confirmed"),
        "{ok}"
    );
}

// Confirmations need the process table (native Windows lacks it); the harness forces an
// interactive ancestry via SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF (test-hooks only), so these
// run there and never depend on a real `ps` finishing within PS_DEADLINE in the plain build.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_request_made_in_a_session_belongs_to_it_from_the_start() {
    let sb = Sandbox::new("relax-bound");
    // As run from that session's Bash tool, which Claude Code gives CLAUDE_CODE_SESSION_ID.
    let run = sb.cli_env(
        &[
            "allow", "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5",
        ],
        &[("CLAUDE_CODE_SESSION_ID", "owner-session")],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    // Another session announcing first gets nothing; the owner gets the code.
    assert_eq!(sb.prompt_in("it-relax", "hi"), serde_json::Value::Null);
    let v = sb.prompt_in("owner-session", "hi");
    let code = code_in(v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}")));
    let line = format!("safe-ai-skill confirm {code}");
    assert!(sb.prompt_in("it-relax", &line)["systemMessage"]
        .as_str()
        .unwrap()
        .contains("belongs to this"));
    assert!(sb.prompt_in("owner-session", &line)["systemMessage"]
        .as_str()
        .unwrap()
        .contains("you confirmed"));
}

/// With the process table unavailable (a `ps` a sandbox denies, or native Windows, which has
/// none), the session cannot be shown to be interactive: no code is shown and none is accepted,
/// whether the request was made from a terminal or inside the session (its session id is
/// agent-steerable), and the user is told why, with the WSL advice.
#[cfg(feature = "test-hooks")]
#[test]
fn an_unreadable_process_table_shows_and_confirms_nothing() {
    let no_ps = [("SAFE_AI_SKILL_TEST_NO_PROCESS_TABLE", "1")];
    let prompt = |sb: &Sandbox, text: &str| {
        let run = sb.hook(
            &["prompt-guard"],
            json!({"session_id":"it-relax","cwd": sb.proj.path(),
                   "hook_event_name":"UserPromptSubmit","prompt": text}),
            &no_ps,
        );
        if run.stdout.trim().is_empty() {
            serde_json::Value::Null
        } else {
            run.json()
        }
    };
    for made_in_session in [false, true] {
        let sb = Sandbox::new(if made_in_session {
            "relax-no-ps-session"
        } else {
            "relax-no-ps-terminal"
        });
        let session: &[(&str, &str)] = if made_in_session {
            &[("CLAUDE_CODE_SESSION_ID", "it-relax")]
        } else {
            &[]
        };
        let run = sb.cli_env(
            &[
                "allow", "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5",
            ],
            session,
        );
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(prompt(&sb, "hi"), serde_json::Value::Null, "no code shown");
        let pending = sb.state("pending.json");
        let v = prompt(&sb, "safe-ai-skill confirm 12345678");
        let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
        assert!(
            msg.contains("could not determine whether this Claude Code session is interactive")
                && msg.contains("native Windows")
                && msg.contains("WSL")
                && !msg.contains("! safe-ai-skill"),
            "{msg}"
        );
        assert!(v.get("hookSpecificOutput").is_none(), "{v}");
        assert_eq!(sb.state("pending.json"), pending);
    }
}

// ---------------------------------------------------------------------------------------
// Hard-guard scopes: a grant stored by 1.3.0 relaxes nothing
// ---------------------------------------------------------------------------------------

/// A `grants.json` written by 1.3.0 may hold `authority` or `destructive` grants. In a trusted
/// data dir they still load and are listed, but every authority change, close and burn asks at
/// every tier the hooks act at, nothing is debited, and the session notice says they relax
/// nothing.
#[cfg(feature = "test-hooks")]
#[test]
fn a_stale_authority_or_destructive_grant_relaxes_nothing() {
    use common::Tier;
    use safe_ai_skill::datadir::{DataDir, TEST_TRUST_ENV};
    use safe_ai_skill::gate::Scope;
    use safe_ai_skill::grants::{self, Grant, Grants};

    let sb = Sandbox::new("relax-stale-scope");
    let dir = DataDir {
        path: sb.data.path().to_path_buf(),
        trusted: true,
    };
    let stale = [Scope::Authority, Scope::Destructive]
        .iter()
        .map(|scope| Grant {
            id: format!("stale-{}", scope.label()),
            scope: *scope,
            programs: Vec::new(),
            to: Vec::new(),
            max_tx_sol: 1_000.0,
            budget_sol: 1_000_000.0,
            spent_sol: 0.0,
            expires_at: u64::MAX,
            danger: true,
        })
        .collect();
    grants::save(&dir, &Grants { grants: stale }).unwrap();

    let devnet = "--url https://api.devnet.solana.com";
    let commands = [
        format!("spl-token authorize {DEST} mint {DEST} {devnet}"),
        format!("spl-token approve {DEST} 10 {DEST} {devnet}"),
        format!("solana close {DEST} {devnet}"),
        format!("spl-token close {DEST} {devnet}"),
        format!("spl-token burn {DEST} 100 {devnet}"),
    ];
    let no_tools = TempDir::new("relax-stale-path");
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        for command in &commands {
            let run = Invocation::new(&["gate-bash"])
                .plugin_data(sb.data.path())
                .home(sb.home.path())
                .cwd(sb.proj.path())
                .tier(tier)
                .env("PATH", no_tools.path().to_str().unwrap())
                .stdin(
                    json!({"session_id":"it-relax","cwd": sb.proj.path(),
                           "hook_event_name":"PreToolUse","tool_name":"Bash",
                           "tool_input":{"command": command}})
                    .to_string(),
                )
                .run();
            // Below Medium an authority change and a token cleanup have no opinion on devnet; High
            // refuses a burn or a close of a token account there.
            // Off turns the hooks off.
            let free =
                tier == Tier::Off || (tier <= Tier::Relaxed && command.starts_with("spl-token"));
            let irreversible = command.contains("spl-token close") || command.contains("burn");
            let want = match (free, irreversible && tier == Tier::High) {
                (true, _) => "",
                (false, true) => "deny",
                (false, false) => "ask",
            };
            assert_eq!(
                decision_label(&run),
                want,
                "{tier:?}: {command}: {}",
                run.stdout
            );
        }
    }
    let stored = grants::live(&dir);
    assert_eq!(stored.grants.len(), 2);
    assert!(
        stored.grants.iter().all(|g| g.spent_sol == 0.0),
        "{stored:?}"
    );

    // `status` lists them (no error); the session notice says they relax nothing.
    let trust = [(TEST_TRUST_ENV, "1")];
    let status = sb.cli_env(&["status"], &trust);
    assert_eq!(status.code, Some(0), "{}", status.stderr);
    let v = status.json();
    assert_eq!(v["grants_state"], "valid", "{v}");
    assert_eq!(v["grants"].as_array().map(Vec::len), Some(2), "{v}");
    for g in v["grants"].as_array().unwrap() {
        assert_eq!(g["inert"], true, "{v}");
    }
    let run = sb.hook(
        &["verify", "session"],
        json!({"session_id":"it-relax","hook_event_name":"SessionStart","source":"startup",
               "cwd": sb.proj.path()}),
        &trust,
    );
    let v = run.json();
    let msg = v["systemMessage"].as_str().unwrap_or_else(|| panic!("{v}"));
    for line in [
        "inert grant stale-authority: authority, relaxes nothing (authority changes are a hard \
         guard; no grant can relax them)",
        "inert grant stale-destructive: destructive, relaxes nothing (destructive actions (burns, \
         closes) are a hard guard; no grant can relax them)",
    ] {
        assert!(msg.contains(line), "{msg}");
    }
}

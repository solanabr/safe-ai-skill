//! What the model is told about Claude Code's sandbox, through the hooks: after a command that can't work
//! inside has failed there, why ([`safe_ai_skill::sandbox::failure`]), and before a call it sends outside,
//! where `$TMPDIR` is then. No hook changes a call or takes it out of the sandbox.
//!
//! The sandbox state and the tiers need `--features test-hooks`.
#![cfg(all(unix, feature = "test-hooks"))]

mod common;

use common::{Invocation, SandboxMode, TempDir, Tier};
use serde_json::{json, Value};

/// `gh` is excluded, so it can't work inside on Linux either.
const SETTINGS: &str =
    r#"{"sandbox":{"enabled":true,"excludedCommands":["git push *","git fetch *","gh pr *"]}}"#;

/// The user's own, where a call has it outside.
const TMPDIR: &str = "/var/tmp/own";

/// What `docker` prints where it can't reach its socket.
const NO_SOCKET: &str = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.";

/// What the model is told after `docker` failed inside.
const DOCKER: &str =
    "Sandbox blocked the Docker daemon for `docker`; Docker may be running, it works outside the sandbox.";

/// What avm 1.x prints inside where the project names another Solana version than the active one.
const AVM: &str =
    "Error: setting up Solana 3.1.9 resolved from [toolchain] solana_version in /p/Anchor.toml\n\n\
                   Caused by:\n    Failed to activate Solana 3.1.9 with `agave-install`";

/// What the model is told after that.
const ANCHOR: &str =
    "Sandbox blocked `anchor` from switching the Solana version; the project is fine, it works \
                      outside the sandbox.";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

/// How a session runs.
#[derive(Clone, Copy)]
struct Session {
    tier: Tier,
    sandbox: SandboxMode,
    mode: &'static str,
}

const RELAXED: Session = Session {
    tier: Tier::Relaxed,
    sandbox: SandboxMode::On,
    mode: "default",
};

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::create_dir_all(w.proj.join(".claude")).unwrap();
        w.settings(SETTINGS);
        w
    }

    fn settings(&self, text: &str) {
        std::fs::write(self.proj.join(".claude/settings.json"), text).unwrap();
    }

    /// What the hook `sub` answers to `event`; `Null` for nothing.
    fn hook(&self, sub: &[&str], event: &str, session: Session, fields: Value) -> Value {
        let mut payload = json!({
            "session_id": "s", "transcript_path": "/dev/null", "cwd": self.proj.path(),
            "permission_mode": session.mode, "hook_event_name": event, "tool_name": "Bash",
            "tool_use_id": "t",
        });
        let payload_fields = payload.as_object_mut().unwrap();
        payload_fields.extend(fields.as_object().unwrap().clone());
        let no_tools = TempDir::new("sentence-path");
        let run = Invocation::new(sub)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env("PATH", no_tools.path().to_str().unwrap())
            .env("TMPDIR", TMPDIR)
            .env("CLAUDE_PROJECT_DIR", self.proj.path().to_str().unwrap())
            .tier(session.tier)
            .sandbox(session.sandbox)
            .stdin(payload.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{sub:?}: {}", run.stderr);
        match run.stdout.is_empty() {
            true => Value::Null,
            false => run.json(),
        }
    }

    /// The answers of the two hooks on a Bash call, `gate-bash` first.
    fn before(&self, session: Session, input: Value) -> [Value; 2] {
        ["gate-bash", "gate-bash-secrets"].map(|gate| {
            self.hook(
                &[gate],
                "PreToolUse",
                session,
                json!({ "tool_input": input }),
            )
        })
    }

    /// The answer to a Bash call that printed `output` and failed, or ended with 0.
    fn after(&self, session: Session, input: Value, output: &str, failed: bool) -> Value {
        let fields = match failed {
            true => json!({ "tool_input": input, "error": format!("Exit code 1\n{output}") }),
            false => json!({
                "tool_input": input,
                "tool_response": { "stdout": output, "stderr": "", "interrupted": false },
            }),
        };
        match failed {
            true => self.hook(&["failure-notice"], "PostToolUseFailure", session, fields),
            false => self.hook(&["pending-notice"], "PostToolUse", session, fields),
        }
    }
}

fn told(event: &str, text: &str) -> Value {
    json!({"hookSpecificOutput": {"hookEventName": event, "additionalContext": text}})
}

#[test]
fn after_a_failure_inside_the_model_hears_why_at_every_tier() {
    let w = World::new("sentence-after");
    let input = json!({ "command": "npm test; docker ps 2>&1 | head -3" });
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        for mode in ["default", "auto"] {
            let session = Session {
                tier,
                mode,
                ..RELAXED
            };
            // Off turns the hooks off.
            let want = |event: &str| match tier {
                Tier::Off => Value::Null,
                _ => told(event, DOCKER),
            };
            let failed = w.after(session, input.clone(), NO_SOCKET, true);
            assert_eq!(failed, want("PostToolUseFailure"), "{tier:?} {mode}");
            // The pipe ends with 0.
            let piped = w.after(session, input.clone(), NO_SOCKET, false);
            assert_eq!(piped, want("PostToolUse"), "{tier:?} {mode}");
        }
    }
}

#[test]
fn a_build_that_needs_another_solana_version_is_explained() {
    let w = World::new("sentence-anchor");
    let release = w.home.join(".local/share/solana/install/active_release");
    std::fs::create_dir_all(&release).unwrap();
    std::fs::write(release.join("version.yml"), "channel: v3.1.10\n").unwrap();
    let pin = |version: &str| {
        let text = format!("[toolchain]\nsolana_version = \"{version}\"\n");
        std::fs::write(w.proj.join("Anchor.toml"), text).unwrap();
    };
    pin("3.1.9");
    let piped = json!({ "command": "anchor build 2>&1 | tail -15" });
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let session = Session { tier, ..RELAXED };
        let after = w.after(session, piped.clone(), AVM, false);
        assert_eq!(after, told("PostToolUse", ANCHOR), "{tier:?}");
        let alone = json!({ "command": "anchor build" });
        let after = w.after(session, alone, AVM, true);
        assert_eq!(after, told("PostToolUseFailure", ANCHOR), "{tier:?}");
    }
    // It wants the active version, so something else stopped it.
    pin("3.1.10");
    assert_eq!(w.after(RELAXED, piped, AVM, false), Value::Null);
}

#[test]
fn a_quiet_command_that_found_nothing_is_explained() {
    let w = World::new("sentence-quiet");
    let input = json!({ "command": "lsof -ti:3000 | head" });
    let said =
        "Sandbox shows `lsof` only this command's own processes; others may be running, it works \
                outside the sandbox.";
    assert_eq!(
        w.after(RELAXED, input.clone(), "", false),
        told("PostToolUse", said)
    );
    assert_eq!(w.after(RELAXED, input, "41213", false), Value::Null);
}

/// What the model is told on Linux after a call that didn't reach a server on `localhost`.
const LOCALHOST: &str =
    "Sandbox on Linux gives each command its own localhost; the server may be running, in another \
     command or outside. Start the server and what talks to it in one command, or run both outside the \
     sandbox.";

/// What the model is told after a call whose client didn't find a host by itself.
const LOOKUP: &str =
    "Sandbox lets the network out only through its proxy, which this client doesn't use, so it finds no \
     host, even an allowed one; the host may be up, it works outside the sandbox.";

/// A client that looks a host up by itself finds none in the sandbox, on Linux and on a Mac. On Linux and WSL2
/// every sandboxed command has a `localhost` of its own as well; on a Mac, where it doesn't, nothing is said
/// about that.
#[test]
fn the_network_of_the_sandbox_is_explained() {
    let w = World::new("sentence-network");
    let linux = cfg!(target_os = "linux");
    let refused = "Error: failed to get recent blockhash: FetchError: request to \
                   http://127.0.0.1:8899/ failed, reason: connect ECONNREFUSED 127.0.0.1:8899";
    let not_found = "Error: getaddrinfo ENOTFOUND db.abcdefgh.supabase.co\n  code: 'ENOTFOUND',";
    for (command, output, said, told_here) in [
        ("npx tsx scripts/init.ts", refused, LOCALHOST, linux),
        ("npx prisma migrate deploy", not_found, LOOKUP, true),
    ] {
        let want = |event: &str| match told_here {
            true => told(event, said),
            false => Value::Null,
        };
        let alone = json!({ "command": command });
        let piped = json!({ "command": format!("{command} 2>&1 | tail -5") });
        for tier in [Tier::Relaxed, Tier::High] {
            let session = Session { tier, ..RELAXED };
            let failed = w.after(session, alone.clone(), output, true);
            assert_eq!(failed, want("PostToolUseFailure"), "{command} {tier:?}");
            let hidden = w.after(session, piped.clone(), output, false);
            assert_eq!(hidden, want("PostToolUse"), "{command} {tier:?}");
        }
        // Nothing hid the status of a call that worked.
        assert_eq!(w.after(RELAXED, alone, output, false), Value::Null);
        let outside = json!({ "command": command, "dangerouslyDisableSandbox": true });
        assert_eq!(w.after(RELAXED, outside, output, true), Value::Null);
    }
    // The line started the validator, on the `localhost` of what talks to it.
    let serving = "solana-test-validator -r >/dev/null 2>&1 & sleep 5 && npx tsx scripts/init.ts";
    let answer = w.after(RELAXED, json!({ "command": serving }), refused, true);
    assert_eq!(answer, Value::Null);
    // `gh`, which can't work inside, is told as a login, once: on a Mac by its own rule (its login
    // is in the keychain), on Linux by the settings' `gh pr *` entry, since a login in a file works there.
    let gh = json!({ "command": "gh pr checks 1 | head; npx prisma migrate deploy" });
    let output = format!("error connecting to api.github.com: Could not resolve host\n{not_found}");
    let named = if linux { "`gh pr`" } else { "`gh`" };
    let login = format!(
        "Sandbox blocked the login for {named}; not a login problem, it works outside the sandbox."
    );
    let answer = w.after(RELAXED, gh, &output, true);
    assert_eq!(answer, told("PostToolUseFailure", &login));
}

/// `solana` is told that the sandbox closed its RPC host only where the settings close it: the plugin's block closes
/// mainnet's at every tier and devnet's from Medium, in `sandbox.network.deniedDomains`.
#[test]
fn an_rpc_host_is_closed_where_the_settings_close_it() {
    let w = World::new("sentence-cluster");
    let unreached = |url: &str| format!("Error: error sending request for url ({url})");
    let cluster =
        "Sandbox blocked `solana` from the cluster's RPC host; not a network problem, it works \
                   outside the sandbox.";
    let devnet = unreached("https://api.devnet.solana.com/");
    let mainnet = unreached("https://api.mainnet-beta.solana.com/");
    let input = json!({ "command": "solana balance 2>&1 | tail -1" });
    for (denied, host, said) in [
        (r#"["api.mainnet-beta.solana.com"]"#, &devnet, None),
        (
            r#"["api.mainnet-beta.solana.com"]"#,
            &mainnet,
            Some(cluster),
        ),
        (
            r#"["api.mainnet-beta.solana.com","api.devnet.solana.com"]"#,
            &devnet,
            Some(cluster),
        ),
    ] {
        w.settings(&format!(
            r#"{{"sandbox":{{"enabled":true,"network":{{"deniedDomains":{denied}}}}}}}"#
        ));
        let answer = w.after(RELAXED, input.clone(), host, false);
        let want = said.map_or(Value::Null, |said| told("PostToolUse", said));
        assert_eq!(answer, want, "{denied} {host}");
    }
}

/// A file that quotes an old failure, read on a line where nothing connects: no command failed, so nothing
/// is told. The same text from a program that may have connected is explained.
#[test]
fn a_file_that_quotes_a_failure_gets_nothing() {
    let w = World::new("sentence-quoted");
    let text = "- Behind a proxy the download failed with `getaddrinfo ENOTFOUND github.com`.\n";
    for (line, silent) in [
        ("sed -n '1,40p' CHANGELOG.md | cut -c1-500", true),
        ("for f in docs/*.md; do head -5 \"$f\" | cat; done", true),
        ("date; cat CHANGELOG.md | head", true),
        ("export A=1; cat CHANGELOG.md | head", true),
        ("cp CHANGELOG.md out.md && cat out.md | head", true),
        (
            "mkdir -p out && cat CHANGELOG.md | head > out/c.txt; cat out/c.txt",
            true,
        ),
        ("npm run seed 2>&1 | tail -5", false),
        (
            "for s in a b; do node \"$s.js\" 2>&1 | tail -1; done",
            false,
        ),
    ] {
        let answer = w.after(RELAXED, json!({ "command": line }), text, false);
        assert_eq!(answer == Value::Null, silent, "{line}: {answer}");
    }
}

#[test]
fn a_failure_of_another_cause_or_outside_gets_nothing() {
    let w = World::new("sentence-none");
    let input = json!({ "command": "npm test && docker ps" });
    let outside = json!({ "command": "npm test && docker ps", "dangerouslyDisableSandbox": true });
    let off = Session {
        sandbox: SandboxMode::Off,
        ..RELAXED
    };
    for failed in [true, false] {
        for (session, input, output) in [
            (RELAXED, &input, "1 failing"),
            (off, &input, NO_SOCKET),
            (RELAXED, &outside, NO_SOCKET),
            // The settings have let it out.
            (
                RELAXED,
                &json!({ "command": "gh pr list" }),
                "To get started with GitHub CLI, please run:  gh auth login",
            ),
            (RELAXED, &json!({ "command": "npm test" }), NO_SOCKET),
            (RELAXED, &json!({ "pattern": "docker ps" }), NO_SOCKET),
        ] {
            let answer = w.after(session, input.clone(), output, failed);
            assert_eq!(answer, Value::Null, "{input} {output}");
        }
    }
    // The sandbox lets nothing out.
    w.settings(r#"{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}"#);
    assert_eq!(w.after(RELAXED, input, NO_SOCKET, true), Value::Null);
}

#[test]
fn a_secret_and_the_sandbox_are_told_in_one_answer() {
    let w = World::new("sentence-secret");
    let key = format!("-----BEGIN PRIVATE KEY-----\n{}\n", "A1b2C3d4".repeat(8));
    let input = json!({ "command": "./x.sh; docker ps" });
    let answer = w.after(RELAXED, input, &format!("{key}{NO_SOCKET}"), true);
    assert!(answer["systemMessage"].is_string(), "{answer}");
    let told = answer["hookSpecificOutput"]["additionalContext"].as_str();
    let told = told.unwrap_or_default();
    assert!(told.contains("could not be redacted"), "{answer}");
    assert!(told.ends_with(DOCKER), "{answer}");
}

/// After a call that ended with 0 the redact hook has taken the secrets out of what the model sees, and the sentence
/// that names the files git could not replace takes them out as well: git's words, which name them, are the
/// command's own output.
#[test]
fn the_files_git_names_are_told_as_redaction_leaves_them() {
    let w = World::new("sentence-unlink");
    std::fs::write(w.proj.join(".env"), "HELIUS_API_KEY=abcd1234efgh5678\n").unwrap();
    let token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    let input = json!({ "command": "git stash pop; sed -n 's/^token: //p' config/app.yml" });
    for name in [token, "abcd1234efgh5678"] {
        let output = format!("error: unable to unlink old '{name}': Operation not permitted");
        let answer = w.after(RELAXED, input.clone(), &output, false);
        let told = answer["hookSpecificOutput"]["additionalContext"].as_str();
        let told = told.unwrap_or_default();
        assert!(
            told.starts_with("Sandbox blocked `git stash` from replacing `"),
            "{answer}"
        );
        assert!(!told.contains(name), "{told}");
    }
    let output = "error: unable to unlink old '.mcp.json': Operation not permitted";
    let answer = w.after(RELAXED, input, output, false);
    let told = answer["hookSpecificOutput"]["additionalContext"].as_str();
    assert!(
        told.is_some_and(|t| t.contains("from replacing `.mcp.json`, a file Claude Code protects")),
        "{answer}"
    );
}

#[test]
fn no_hook_takes_a_call_out_of_the_sandbox() {
    let w = World::new("sentence-stays");
    let input = json!({ "command": "cd app && gh pr list | head -3", "allowed_domains": ["api.github.com"] });
    for tier in [Tier::Off, Tier::Relaxed] {
        for mode in [
            "default",
            "acceptEdits",
            "dontAsk",
            "bypassPermissions",
            "auto",
        ] {
            let session = Session {
                tier,
                mode,
                ..RELAXED
            };
            let answers = w.before(session, input.clone());
            assert_eq!(answers, [Value::Null, Value::Null], "{tier:?} {mode}");
        }
    }
}

/// A file that an earlier call wrote inside, or that the next one looks for there, is elsewhere.
#[test]
fn a_call_sent_outside_that_names_tmpdir_is_told_where_that_is() {
    let w = World::new("sentence-tmpdir");
    let note = "This call runs outside Claude Code's sandbox, where $TMPDIR is /var/tmp/own, not the folder it is inside.";
    let body = "gh pr create --title x --body-file \"$TMPDIR/body.md\"";
    let outside = json!({ "command": body, "dangerouslyDisableSandbox": true });
    for mode in ["default", "auto"] {
        let session = Session { mode, ..RELAXED };
        let [first, second] = w.before(session, outside.clone());
        assert_eq!(first, Value::Null, "{mode}");
        assert_eq!(second, told("PreToolUse", note), "{mode}");
    }
    // An ask carries it, a deny doesn't.
    let ask = "git fetch origin && git reset --hard origin/main; ls \"$TMPDIR\"";
    let [_, asked] = w.before(
        RELAXED,
        json!({ "command": ask, "dangerouslyDisableSandbox": true }),
    );
    assert_eq!(
        asked["hookSpecificOutput"]["permissionDecision"], "ask",
        "{asked}"
    );
    assert_eq!(
        asked["hookSpecificOutput"]["additionalContext"], note,
        "{asked}"
    );
    let deny = "git push --receive-pack=./x | cat; ls \"$TMPDIR\"";
    let [_, denied] = w.before(
        RELAXED,
        json!({ "command": deny, "dangerouslyDisableSandbox": true }),
    );
    assert_eq!(
        denied["hookSpecificOutput"]["permissionDecision"], "deny",
        "{denied}"
    );
    assert_eq!(denied["hookSpecificOutput"].get("additionalContext"), None);
    // Inside it is the folder that the call means, and without the sandbox there is no other.
    let inside = json!({ "command": body });
    assert_eq!(w.before(RELAXED, inside)[1], Value::Null);
    let off = Session {
        sandbox: SandboxMode::Off,
        ..RELAXED
    };
    assert_eq!(w.before(off, outside.clone())[1], Value::Null);
    let plain = json!({ "command": "gh pr create --fill", "dangerouslyDisableSandbox": true });
    assert_eq!(w.before(RELAXED, plain)[1], Value::Null);
}

/// Claude Code's sandbox wraps no other client's commands.
#[test]
fn another_client_is_told_nothing() {
    let w = World::new("sentence-codex");
    let line = "gh pr create --body-file \"$TMPDIR/b.md\"";
    for (client, input) in [
        (
            "codex",
            json!({ "tool_input": { "command": line, "dangerouslyDisableSandbox": true } }),
        ),
        (
            "opencode",
            json!({ "tool": "bash", "args": { "command": line, "dangerouslyDisableSandbox": true }, "directory": w.proj.path() }),
        ),
    ] {
        let sub = ["adapt", client, "gate-bash-secrets"];
        let answer = w.hook(&sub, "PreToolUse", RELAXED, input);
        assert_eq!(answer, Value::Null, "{client}");
    }
}

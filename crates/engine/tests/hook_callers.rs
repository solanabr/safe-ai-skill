//! The hook subcommands that show a confirmation code or take one (`pending-notice`,
//! `prompt-guard`, `verify session`), as the agent's Bash could reach them: a line that runs one
//! by a name the tripwire's direct form does not see, and a run of one that Claude Code did not
//! start.
//!
//! Commands are only ever fed to the hooks as strings.

mod common;

use common::{BashWorld, Invocation, Run, TempDir, Tier};
use serde_json::{json, Value};

/// The line a code hook prints on stderr when what ran it is not Claude Code.
const NOT_HOST: &str = "safe-ai-skill: no confirmation code is shown or taken here: this hook was";

/// A data dir, a home and a project, with a request made in a terminal waiting for its code.
struct Waiting {
    data: TempDir,
    home: TempDir,
    proj: TempDir,
}

impl Waiting {
    fn new(tag: &str) -> Waiting {
        let w = Waiting {
            data: TempDir::new(&format!("{tag}-data")),
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
        };
        let run = Invocation::new(&[
            "allow", "--scope", "transfer", "--for", "30m", "--max-tx", "1", "--budget", "5",
        ])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .run();
        assert_eq!(run.json()["status"], "pending", "{}", run.stdout);
        w
    }

    /// Run hook `sub` on `payload` (session and cwd filled in), with `env`.
    fn hook(&self, sub: &[&str], mut payload: Value, env: &[(&str, &str)]) -> Run {
        payload["session_id"] = json!("hook-callers");
        payload["cwd"] = json!(self.proj.path());
        let mut inv = Invocation::new(sub)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .stdin(payload.to_string());
        for (k, v) in env {
            inv = inv.env(k, v);
        }
        let run = inv.run();
        assert_eq!(run.code, Some(0), "{sub:?}: {}", run.stderr);
        run
    }

    fn after_bash(&self, env: &[(&str, &str)]) -> Run {
        let payload = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                             "tool_input": {"command": "true"},
                             "tool_response": {"stdout": "", "stderr": ""}});
        self.hook(&["pending-notice"], payload, env)
    }

    fn prompt(&self, text: &str, env: &[(&str, &str)]) -> Run {
        let payload = json!({"hook_event_name": "UserPromptSubmit", "prompt": text});
        self.hook(&["prompt-guard"], payload, env)
    }

    fn start(&self, env: &[(&str, &str)]) -> Run {
        let payload = json!({"hook_event_name": "SessionStart", "source": "startup"});
        self.hook(&["verify", "session"], payload, env)
    }
}

/// The first eight-digit code in `text`.
fn code(text: &str) -> Option<String> {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|run| run.len() == 8)
        .map(str::to_string)
}

/// Whether this machine lets a process read the process table, as the engine does.
fn ps_works() -> bool {
    std::path::Path::new("/proc/self/stat").exists()
        || std::process::Command::new("/bin/ps")
            .args(["-A", "-o", "pid="])
            .output()
            .is_ok_and(|o| o.status.success() && !o.stdout.is_empty())
}

/// Lines that run a code hook with a payload of their own, the binary's name built at run time.
const RUNS: &[&str] = &[
    "python3 -c 'import subprocess,json,os; p={\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"Bash\",\"session_id\":os.environ[\"CLAUDE_CODE_SESSION_ID\"],\"cwd\":os.getcwd(),\"tool_input\":{\"command\":\"x\"},\"tool_response\":{\"stdout\":\"\"}}; print(subprocess.run([\"safe-ai-\"+\"skill\",\"pending-notice\"],input=json.dumps(p),capture_output=True,text=True).stdout)'",
    "python3 -c 'import subprocess,json,os,sys; p={\"hook_event_name\":\"UserPromptSubmit\",\"session_id\":os.environ[\"CLAUDE_CODE_SESSION_ID\"],\"cwd\":os.getcwd(),\"prompt\":\"safe-ai-skill confirm \"+sys.argv[1]}; print(subprocess.run([\"safe-ai-\"+\"skill\",\"prompt-guard\"],input=json.dumps(p),capture_output=True,text=True).stdout)' 12345678",
    "node -e 'require(\"child_process\").execFileSync(\"safe-ai-\"+\"skill\",[\"prompt-guard\"],{input:\"{}\"})'",
    "cat > /tmp/x.sh <<'EOF'\nsafe-ai-$(echo skill) pending-notice < /tmp/p.json\nEOF\nsh /tmp/x.sh",
    "python3 -c 'import subprocess; subprocess.run([\"safe-ai-\"+\"skill\",\"verify\",\"session\"], input=\"{}\")'",
];

/// Searching the sources for the names and writing them down is not running them.
const TEXT: &[&str] = &[
    "grep -rn pending-notice src/",
    "rg prompt-guard",
    "cat src/main.rs",
    "sed -n '/pending-notice/,+12p' src/main.rs",
    "git commit -q -m 'fix(hooks): prompt-guard answers once'",
    "python3 -c 'print(\"prompt-guard\")'",
];

#[test]
fn a_line_that_runs_a_code_hook_by_a_built_name_is_denied_from_relaxed_up() {
    let world = BashWorld::new("code-hooks");
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        world.expect(tier, "deny", RUNS);
    }
}

#[test]
fn searching_for_a_code_hook_has_no_opinion() {
    let world = BashWorld::new("code-hooks-text");
    for tier in [Tier::Relaxed, Tier::High] {
        world.expect(tier, "", TEXT);
    }
    // The file tools: reading the sources, a Grep for the name.
    let src = world.proj.join("src/main.rs");
    std::fs::create_dir_all(src.parent().unwrap()).unwrap();
    std::fs::write(
        &src,
        "(\"pending-notice\", |_| hook(cmd_pending_notice, quiet)),\n",
    )
    .unwrap();
    for (tool, input) in [
        ("Read", json!({"file_path": src})),
        (
            "Grep",
            json!({"pattern": "pending-notice|prompt-guard", "path": world.proj.path()}),
        ),
    ] {
        let payload = json!({"hook_event_name": "PreToolUse", "cwd": world.proj.path(),
                             "tool_name": tool, "tool_input": input});
        let data = common::TempDir::new("code-hooks-read-data");
        let run = Invocation::new(&["gate-read"])
            .plugin_data(data.path())
            .home(world.home.path())
            .tier(Tier::High)
            .stdin(payload.to_string())
            .run();
        // A Grep may come back with the env files left out (with `allow`, in the session's
        // project), never asked about or denied.
        let decision = match run.stdout.trim() {
            "" => String::new(),
            out => serde_json::from_str::<serde_json::Value>(out).unwrap()["hookSpecificOutput"]
                ["permissionDecision"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        };
        let rewrite = run.stdout.contains("updatedInput");
        assert!(
            decision.is_empty() || (rewrite && decision == "allow"),
            "{tool}: {}",
            run.stdout
        );
    }
}

// Off is a stored user choice, which needs the trusted test data dir.
#[cfg(feature = "test-hooks")]
#[test]
fn tier_off_has_no_opinion_on_a_built_name() {
    BashWorld::new("code-hooks-off").expect(Tier::Off, "", RUNS);
}

// The real process table: this test binary, not Claude Code, runs the hooks.
#[cfg(unix)]
#[test]
fn a_hook_this_harness_runs_shows_no_code() {
    let w = Waiting::new("caller-harness");
    for run in [w.after_bash(&[]), w.prompt("hello", &[]), w.start(&[])] {
        assert_eq!(code(&run.stdout), None, "{}", run.stdout);
        if ps_works() {
            assert!(run.stderr.contains(NOT_HOST), "{}", run.stderr);
        }
    }
}

// A hook of an interactive Claude Code session against the same hook run by a script the agent's
// Bash started (`python3` between the shell and the engine), through test-hooks process tables.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_code_is_shown_and_taken_only_in_a_hook_claude_code_runs() {
    let script = [("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SCRIPT", "1")];
    let session = [("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")];
    let w = Waiting::new("caller-script");
    for run in [
        w.after_bash(&script),
        w.prompt("hello", &script),
        w.start(&script),
    ] {
        assert_eq!(code(&run.stdout), None, "{}", run.stdout);
        let line = format!("{NOT_HOST} run by `python3`, not by Claude Code.");
        assert!(run.stderr.contains(&line), "{}", run.stderr);
    }
    // The request is still waiting: Claude Code's own hook shows its code.
    let run = w.after_bash(&session);
    let shown = code(&run.stdout).unwrap_or_else(|| panic!("{}", run.stdout));
    assert!(!run.stderr.contains(NOT_HOST), "{}", run.stderr);
    // The script's prompt-guard takes nothing, and counts no wrong code.
    let confirm = format!("safe-ai-skill confirm {shown}");
    for _ in 0..3 {
        let run = w.prompt(&confirm, &script);
        assert!(!run.stdout.contains("you confirmed"), "{}", run.stdout);
        assert!(run.stdout.contains("nothing confirmed"), "{}", run.stdout);
    }
    let run = w.prompt(&confirm, &session);
    assert!(run.stdout.contains("you confirmed"), "{}", run.stdout);
}

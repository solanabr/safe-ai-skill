//! The hook subcommands that show a confirmation code or take one (`pending-notice`,
//! `prompt-guard`, `verify session`), as the agent's Bash could reach them: a line that runs one
//! by a name the tripwire's direct form does not see.
//!
//! Commands are only ever fed to the hooks as strings.

mod common;

use common::{BashWorld, Invocation, Tier};
use serde_json::json;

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
        // A Grep may come back with the env files left out, never with a decision.
        assert!(
            !run.stdout.contains("permissionDecision"),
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

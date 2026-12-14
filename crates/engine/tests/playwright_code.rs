//! Playwright MCP's code runner, `browser_run_code_unsafe`, runs JavaScript in the Playwright server
//! process (#96). `gate-mcp` and the `PermissionRequest` gate keep the verdicts they gave its `code` at
//! every tier; where the shell parser cannot read that code, the reason says JavaScript runs, not that a
//! shell form does. Shell code an MCP server runs keeps the shell form's reason.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gates::permreq::{self, Class};
use safe_ai_skill::policy::Policy;
use serde_json::json;

const RUNNER: &str = "mcp__playwright__browser_run_code_unsafe";
const PLUGIN_RUNNER: &str = "mcp__plugin_playwright_playwright__browser_run_code_unsafe";
/// The issue's call: a shell parser reads a form in it that it cannot read.
const DEPOSIT: &str =
    "async (page) => { await page.getByRole('button', { name: 'Deposit' }).click(); \
                       return await page.title(); }";
/// Code the shell parser reads through.
const TITLE: &str = "async (page) => { return await page.title(); }";
const JAVASCRIPT: &str =
    "`browser_run_code_unsafe` runs this JavaScript in the Playwright server process";
const SHELL_FORM: &str = "a shell form the gate cannot read";

/// `gate-mcp` on `tool` with `input`, at `tier` (`None`: Relaxed, the default) and headless or not:
/// the decision (`""` for none) and its reason.
fn gate(
    tool: &str,
    input: serde_json::Value,
    tier: Option<Tier>,
    headless: bool,
) -> (String, String) {
    let data = TempDir::new("pw-data");
    let home = TempDir::new("pw-home");
    let proj = TempDir::new("pw-proj");
    let payload = json!({
        "session_id": "pw",
        "cwd": proj.path(),
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
    });
    let mut run = Invocation::new(&["gate-mcp"])
        .plugin_data(data.path())
        .home(home.path())
        .cwd(proj.path())
        .headless(headless)
        .stdin(payload.to_string());
    if let Some(tier) = tier {
        run = run.tier(tier);
    }
    let out = run.run();
    let label = decision_label(&out);
    let reason = match out.stdout.is_empty() {
        true => String::new(),
        false => out.json()["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    };
    (label, reason)
}

#[test]
fn the_code_runner_keeps_its_verdicts_and_says_javascript_runs() {
    for tool in [RUNNER, PLUGIN_RUNNER] {
        let code = json!({ "code": DEPOSIT });
        let (label, reason) = gate(tool, code.clone(), None, false);
        assert_eq!(label, "ask", "{tool}: {reason}");
        assert!(reason.contains(JAVASCRIPT), "{tool}: {reason}");
        assert!(!reason.contains(SHELL_FORM), "{tool}: {reason}");
        // Headless, nobody can approve the ask.
        let (label, reason) = gate(tool, code.clone(), None, true);
        assert_eq!(label, "deny", "{tool}: {reason}");
        assert!(reason.contains(JAVASCRIPT), "{tool}: {reason}");
        // From Medium up the tool is refused by name, whatever its code.
        for tier in [Tier::Medium, Tier::High] {
            let (label, reason) = gate(tool, code.clone(), Some(tier), false);
            assert_eq!(label, "deny", "{tool} {tier:?}: {reason}");
            assert!(reason.contains("by name"), "{tool} {tier:?}: {reason}");
        }
        if TEST_HOOKS {
            assert_eq!(
                gate(tool, code, Some(Tier::Off), false),
                (String::new(), String::new())
            );
        }
        // Code the parser reads through has no opinion at Relaxed, as before.
        assert_eq!(
            gate(tool, json!({ "code": TITLE }), None, false).0,
            "",
            "{tool}"
        );
    }
}

#[test]
fn shell_code_keeps_the_shell_form_reason() {
    let (label, reason) = gate(
        "mcp__context-mode__ctx_execute",
        json!({ "language": "shell", "code": "print ${(e)X}" }),
        None,
        false,
    );
    assert_eq!(label, "ask", "{reason}");
    assert!(reason.contains(SHELL_FORM), "{reason}");
    // The runner's code under another server's tool of that name is read as shell code.
    let (label, reason) = gate(
        "mcp__browser__browser_run_code_unsafe",
        json!({ "code": DEPOSIT }),
        None,
        false,
    );
    assert_eq!(label, "ask", "{reason}");
    assert!(reason.contains(SHELL_FORM), "{reason}");
}

/// The `PermissionRequest` gate gives the same reason as `gate-mcp`. It runs in this process: the
/// data folder the environment names is a temporary one, never that of the account the tests run under.
#[test]
fn the_permission_request_says_javascript_runs() {
    let tmp = TempDir::outside_home("pw-permreq");
    std::env::set_var("CLAUDE_PLUGIN_DATA", tmp.join("state"));
    let proj = tmp.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let dir = DataDir {
        path: tmp.join("data"),
        trusted: true,
    };
    let class = permreq::classify(
        RUNNER,
        Some(&json!({ "code": DEPOSIT })),
        &proj,
        &Policy::default(),
        &dir,
    );
    match class {
        Class::HardGuard { reason, denied } => {
            assert!(!denied, "{reason}");
            assert!(reason.contains(JAVASCRIPT), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}

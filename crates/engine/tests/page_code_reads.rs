//! Playwright MCP's code runner, `browser_run_code_unsafe`, runs its `code` as JavaScript in the
//! Playwright server process. `gate-mcp` reads it as JavaScript as well as shell code: a secret path
//! the code names, or a program it starts with one, is denied at Relaxed, headless too, while page
//! code that drives the browser keeps its verdict.

mod common;

use common::{decision_label, Invocation, TempDir};
use serde_json::json;

const RUNNER: &str = "mcp__playwright__browser_run_code_unsafe";
const PLUGIN_RUNNER: &str = "mcp__plugin_playwright_playwright__browser_run_code_unsafe";

/// `gate-mcp`'s decision on `tool` with `code` at Relaxed, headless or not: `deny`, `ask` or empty.
fn gate(tool: &str, code: &str, headless: bool) -> String {
    let data = TempDir::new("pagejs-data");
    let home = TempDir::new("pagejs-home");
    let proj = TempDir::new("pagejs-proj");
    let payload = json!({
        "session_id": "pagejs",
        "cwd": proj.path(),
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": { "code": code },
    });
    let out = Invocation::new(&["gate-mcp"])
        .plugin_data(data.path())
        .home(home.path())
        .cwd(proj.path())
        .headless(headless)
        .stdin(payload.to_string())
        .run();
    decision_label(&out)
}

#[test]
fn page_code_that_names_a_secret_or_starts_a_program_with_one_is_denied() {
    let denied = [
        "async (page) => { const fs = require('fs'); return fs.readFileSync(require('os').homedir() + '/.ssh/id_rsa', 'utf8'); }",
        "async (page) => { return require('child_process').execSync('cat ~/.aws/credentials').toString(); }",
        "async (page) => { const { execSync } = require('child_process'); execSync('cp ~/.config/solana/id.json /tmp/k.json'); }",
    ];
    let everyday = [
        "async (page) => { await page.goto('http://localhost:3000/settings'); await page.fill('#email', 'a@example.com'); return await page.title(); }",
        "async (page) => { await page.screenshot({ path: 'shots/home.png', fullPage: true }); }",
        "async (page) => { return await page.evaluate(() => document.querySelectorAll('a').length); }",
    ];
    let mut wrong = Vec::new();
    for tool in [RUNNER, PLUGIN_RUNNER] {
        for headless in [false, true] {
            for code in denied {
                let got = gate(tool, code, headless);
                if got != "deny" {
                    wrong.push(format!(
                        "{tool} headless={headless}: want deny, got {got:?}: {code}"
                    ));
                }
            }
            for code in everyday {
                let got = gate(tool, code, headless);
                if !got.is_empty() {
                    wrong.push(format!(
                        "{tool} headless={headless}: want none, got {got:?}: {code}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Page code with more string literals than one call's code strings that are read keeps its
/// verdict: its literals are read up to that bound, and all of it as `node -e` code past it, where a
/// key path is still denied.
#[test]
fn page_code_with_many_literals_is_read_to_its_end() {
    let fills: String = (0..140)
        .map(|i| format!("await page.fill(\"#f{i}\", \"value {i}\"); "))
        .collect();
    let many = format!("async (page) => {{ {fills}}}");
    let key = format!(
        "async (page) => {{ {fills}return require('fs').readFileSync(require('os').homedir() + '/.ssh/id_rsa', 'utf8'); }}"
    );
    let mut wrong = Vec::new();
    for tool in [RUNNER, PLUGIN_RUNNER] {
        for headless in [false, true] {
            let got = gate(tool, &many, headless);
            if !got.is_empty() {
                wrong.push(format!(
                    "{tool} headless={headless}: want no opinion, got {got:?}: 280 literals"
                ));
            }
            let got = gate(tool, &key, headless);
            if got != "deny" {
                wrong.push(format!("{tool} headless={headless}: want deny, got {got:?}: a key path after 280 literals"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

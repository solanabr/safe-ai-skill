//! Interpreter code typed on a line is read for its strings, comments and regular expressions
//! before what it prints of the environment is judged: a `/* … */` comment's `*/`, a postfix `++`
//! and a quote in a regular expression open no string. A secret-named variable named in a string,
//! or only tested, prints nothing; printed, it is denied at every tier.
//!
//! Commands are only ever fed to the hooks as strings; nothing runs.

mod common;

use common::{decision_label, Invocation, TempDir, Tier};

const TIERS: [Tier; 3] = [Tier::Relaxed, Tier::Medium, Tier::High];

/// The stricter decision of the two Bash hooks on `command` at `tier`, headless or not.
fn verdict(tier: Tier, command: &str, headless: bool) -> String {
    let home = TempDir::new("code-texts-home");
    let proj = TempDir::new("code-texts-proj");
    let data = TempDir::new("code-texts-data");
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    let hook = |sub: &str| {
        decision_label(
            &Invocation::new(&[sub])
                .plugin_data(data.path())
                .home(home.path())
                .tier(tier)
                .headless(headless)
                .stdin(input.to_string())
                .run(),
        )
    };
    let decisions = [hook("gate-bash"), hook("gate-bash-secrets")];
    ["deny", "ask", "allow"]
        .into_iter()
        .find(|d| decisions.iter().any(|got| got == d))
        .unwrap_or_default()
        .to_string()
}

/// The commands whose decisions at Relaxed, Medium and High, normal and headless, are not `want`.
fn misses(want: [&str; 3], commands: &[&str]) -> Vec<String> {
    let mut wrong = Vec::new();
    for command in commands {
        for headless in [false, true] {
            let got = TIERS.map(|tier| verdict(tier, command, headless));
            if got != want {
                wrong.push(format!(
                    "headless {headless}: want {want:?}, got {got:?}: {command}"
                ));
            }
        }
    }
    wrong
}

#[test]
fn a_comment_a_postfix_operator_or_a_regex_quote_opens_no_string() {
    let silent = [
        r#"node -e '/* check config */ if (!process.env.API_KEY) console.error("Missing process.env.API_KEY, see https://example.com/docs");'"#,
        r#"node -e 'let i = 0; i++ / 2; console.log("process.env.API_KEY is read from https://example.com/docs")'"#,
        r#"node -e 'console.log(/"/.test(process.env.API_KEY) ? "has a quote" : "no quote")'"#,
    ];
    let wrong = misses(["", "", ""], &silent);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    let printed = [
        r#"node -e '/* show it */ console.log(process.env.API_KEY)'"#,
        r#"node -e 'let i = 0; i++ / 2; console.log("key:", process.env.API_KEY)'"#,
    ];
    let wrong = misses(["deny", "deny", "deny"], &printed);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

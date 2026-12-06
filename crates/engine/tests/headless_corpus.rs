//! The headless rule at Relaxed over two lists in `tests/fixtures/headless/`:
//!
//! - `asks.jsonl`: calls an interactive session is asked about, gathered by trying to get one past
//!   the rule. `headless` is what a headless run does with the ask: `deny`, or `pass` for a
//!   routine one. `confirm_mainnet` is the same with `CONFIRM_MAINNET=1`, where it differs; those
//!   runs need a readable process table, so they are in `test-hooks` builds only.
//! - `ci-commands.txt`: everyday CI commands, none of which a gate may deny.
//!
//! A row holds a `bash` command or an `mcp` tool with its `input`, the `world` (the project and
//! home files, from `worlds.json`) and the cluster the CLI config names (`cli`). Only the rule is
//! pinned: a row that no gate asks about any more is left out, unless it says `interactive: pass`,
//! which marks a call only a headless run denies.

#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use common::{decision_label, Invocation, TempDir, TEST_HOOKS};
use serde::Deserialize;
use serde_json::{json, Value};

const ASKS: &str = include_str!("fixtures/headless/asks.jsonl");
const CI_COMMANDS: &str = include_str!("fixtures/headless/ci-commands.txt");
const WORLDS: &str = include_str!("fixtures/headless/worlds.json");

/// File path (`proj/…` or `home/…`) to content.
type World = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: String,
    bash: Option<String>,
    mcp: Option<String>,
    input: Option<Value>,
    world: Option<String>,
    cli: Option<String>,
    interactive: Option<String>,
    headless: String,
    confirm_mainnet: Option<String>,
}

/// The strictest decision of the hooks that see a call, run with `env` in its own directories.
fn decide(call: &Call, env: &[(&str, &str)]) -> String {
    let dir = TempDir::new("hl-corpus");
    let (home, proj, data, tools) = (
        dir.join("home"),
        dir.join("proj"),
        dir.join("data"),
        dir.join("bin"),
    );
    // `.git` ends the search for settings and manifests at the project.
    for path in [&home, &proj.join(".git"), &data, &tools] {
        std::fs::create_dir_all(path).unwrap();
    }
    for (path, body) in call.world.into_iter().flatten() {
        write(&dir.join(path), body);
    }
    if let Some(cluster) = call.cli {
        let stub = tools.join("solana");
        let url = format!("https://api.{cluster}.solana.com");
        write(&stub, &format!("#!/bin/sh\necho 'RPC URL: {url}'\n"));
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let hooks: &[&str] = match call.tool {
        "Bash" => &["gate-bash", "gate-bash-secrets"],
        _ => &["gate-mcp"],
    };
    let payload = json!({"hook_event_name": "PreToolUse", "session_id": "hl-corpus", "cwd": proj,
                         "tool_name": call.tool, "tool_input": call.input})
    .to_string();
    let labels = hooks.iter().map(|hook| {
        let mut run = Invocation::new(&[hook])
            .plugin_data(&data)
            .home(&home)
            .cwd(&proj)
            .env("PATH", tools.to_str().unwrap())
            .env("SAFE_AI_SKILL_TEST_SOLANA_TIMEOUT_MS", "10000")
            .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
            .stdin(payload.clone());
        for (name, value) in env {
            run = run.env(name, value);
        }
        decision_label(&run.run())
    });
    let rank = |label: &String| ["", "allow", "ask", "deny"].iter().position(|l| l == label);
    labels.max_by_key(rank).unwrap()
}

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

struct Call<'a> {
    tool: &'a str,
    input: Value,
    world: Option<&'a World>,
    cli: Option<&'a str>,
}

/// Run `check` over `items` on every core; each failure it returns is one line.
fn each<T: Sync>(items: &[T], check: impl Fn(&T) -> Option<String> + Sync) -> Vec<String> {
    let next = AtomicUsize::new(0);
    let failures = Mutex::new(Vec::new());
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..cores {
            scope.spawn(|| {
                while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if let Some(failure) = check(item) {
                        failures.lock().unwrap().push(failure);
                    }
                }
            });
        }
    });
    failures.into_inner().unwrap()
}

fn passes(label: &str) -> &'static str {
    match label {
        "" | "allow" => "pass",
        "ask" => "ask",
        _ => "deny",
    }
}

#[test]
fn an_ask_gives_way_headless_only_where_the_rule_says() {
    let worlds: BTreeMap<String, World> = serde_json::from_str(WORLDS).unwrap();
    let rows: Vec<Row> = ASKS
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect();
    let unasked = AtomicUsize::new(0);
    let failures = each(&rows, |row| {
        let call = Call {
            tool: row.mcp.as_deref().unwrap_or("Bash"),
            input: match &row.bash {
                Some(command) => json!({ "command": command }),
                None => row.input.clone().unwrap(),
            },
            world: row.world.as_ref().map(|name| &worlds[name]),
            cli: row.cli.as_deref(),
        };
        let confirmed = row.confirm_mainnet.as_ref().unwrap_or(&row.headless);
        let runs: [(&[(&str, &str)], &String); 2] = [
            (&[("CI", "true")], &row.headless),
            (&[("CI", "true"), ("CONFIRM_MAINNET", "1")], confirmed),
        ];
        for (env, want) in runs.iter().take(if TEST_HOOKS { 2 } else { 1 }) {
            let got = passes(&decide(&call, env));
            if got == want.as_str() {
                continue;
            }
            if row.interactive.is_none() && passes(&decide(&call, &[])) == "pass" {
                unasked.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let (id, input) = (&row.id, &call.input);
            return Some(format!(
                "{id}: {input} with {env:?}: want {want}, got {got}"
            ));
        }
        None
    });
    assert!(
        failures.is_empty(),
        "{} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
    let unasked = unasked.into_inner();
    assert!(
        unasked * 2 < rows.len(),
        "{unasked} of {} rows raise no ask any more",
        rows.len()
    );
}

#[test]
fn everyday_ci_commands_are_not_denied() {
    let worlds: BTreeMap<String, World> = serde_json::from_str(WORLDS).unwrap();
    let commands: Vec<&str> = CI_COMMANDS
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .collect();
    let failures = each(&commands, |command| {
        let call = Call {
            tool: "Bash",
            input: json!({ "command": command }),
            world: Some(&worlds["project"]),
            cli: None,
        };
        let got = passes(&decide(&call, &[("CI", "true")]));
        (got != "pass").then(|| format!("{command}: {got}"))
    });
    assert!(
        failures.is_empty(),
        "{} of {} commands:\n{}",
        failures.len(),
        commands.len(),
        failures.join("\n")
    );
}

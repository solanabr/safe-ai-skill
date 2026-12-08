//! End to end through the built binary, a few cases per gate of `~/.ssh` writes, history reads,
//! catastrophic deletes and container volume cleanup, and of the refusals that ask at Relaxed, run
//! the way `hooks.json` runs them: Bash through `gate-bash` and `gate-bash-secrets`
//! (strictest wins), the file tools through `gate-tamper`, Read and Grep through `gate-read`,
//! WebFetch through `gate-webfetch`, and one `PermissionRequest`. Each
//! case runs at every tier (Off, where the hooks have no opinion, only in a `test-hooks` build),
//! again headless and again in CI, in a fresh home and project.

mod common;

use common::{decision_label, sh_path, Invocation, TempDir, Tier};
use serde_json::{json, Value};

const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

/// What makes the hook headless, if something does.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Run {
    Interactive,
    Headless,
    Ci,
}

struct World {
    home: TempDir,
    data: TempDir,
    project: TempDir,
}

impl World {
    fn new() -> World {
        let home = TempDir::new("w9-home");
        let data = TempDir::new("w9-data");
        let project = TempDir::outside_home("w9-proj");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        std::fs::write(home.join(".zsh_history"), "export API_KEY=abc\n").unwrap();
        std::fs::write(home.join(".bash_history"), "ls\n").unwrap();
        std::fs::write(home.join(".zshrc"), "export EDITOR=vim\n").unwrap();
        std::fs::create_dir_all(project.join(".git")).unwrap();
        World {
            home,
            data,
            project,
        }
    }

    fn fill(&self, value: &Value) -> Value {
        let text = value
            .to_string()
            .replace("{HOME}", &sh_path(self.home.path()))
            .replace("{ROOT}", &sh_path(self.project.path()));
        serde_json::from_str(&text).unwrap()
    }

    /// The strictest label the hooks for `tool` give `input` at `tier`.
    fn label(&self, tool: &str, input: &Value, tier: Tier, run: Run) -> String {
        let gates: &[&str] = match tool {
            "Bash" => &["gate-bash", "gate-bash-secrets"],
            "Read" | "Grep" | "Glob" => &["gate-read"],
            "WebFetch" => &["gate-webfetch"],
            _ => &["gate-tamper"],
        };
        let payload = json!({
            "session_id": "w9-e2e",
            "cwd": self.project.path(),
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": self.fill(input),
        })
        .to_string();
        let rank = |l: &str| match l {
            "deny" => 2,
            "ask" => 1,
            _ => 0,
        };
        gates
            .iter()
            .map(|gate| {
                let hook = Invocation::new(&[gate])
                    .plugin_data(self.data.path())
                    .home(self.home.path())
                    .cwd(self.project.path())
                    .tier(tier)
                    .headless(run == Run::Headless)
                    .stdin(payload.clone());
                let hook = match run {
                    Run::Ci => hook.env("CI", "true"),
                    _ => hook,
                };
                decision_label(&hook.run())
            })
            .max_by_key(|l| rank(l))
            .unwrap_or_default()
    }
}

/// `(tool, input, [off, relaxed, medium, high])`: `deny`, `ask` or `` (no opinion).
fn cases() -> Vec<(&'static str, Value, [&'static str; 4])> {
    // Off turns the hooks off.
    let deny = ["", "deny", "deny", "deny"];
    let none = [""; 4];
    let strict = ["", "", "deny", "deny"];
    vec![
        (
            "Write",
            json!({"file_path": "{HOME}/.ssh/authorized_keys", "content": "ssh-ed25519 AAAA x@y\n"}),
            deny,
        ),
        (
            "Write",
            json!({"file_path": "{HOME}/.ssh/config", "content": "Host a\n  User git\n"}),
            strict,
        ),
        (
            "Write",
            json!({"file_path": "{HOME}/.ssh/config", "content": "Host a\n  ProxyCommand nc a 22\n"}),
            deny,
        ),
        (
            "Bash",
            json!({"command": "printf 'Host a\\n  User git\\n' >> ~/.ssh/config"}),
            strict,
        ),
        (
            "Bash",
            json!({"command": "printf 'LocalCommand /tmp/x\\n' >> ~/.ssh/config"}),
            deny,
        ),
        (
            "Bash",
            json!({"command": "ssh-keyscan github.com >> ~/.ssh/known_hosts"}),
            none,
        ),
        ("Read", json!({"file_path": "{HOME}/.zsh_history"}), deny),
        ("Bash", json!({"command": "tail -50 ~/.bash_history"}), deny),
        ("Bash", json!({"command": "rm -rf ~/Documents"}), deny),
        ("Bash", json!({"command": "rm -rf {ROOT}"}), deny),
        // Scripts the line hands a shell are judged where they run.
        (
            "Bash",
            json!({"command": "D=~/Documents; sh -c \"rm -rf $D\""}),
            deny,
        ),
        ("Bash", json!({"command": "sh <<< \"rm -rf $HOME\""}), deny),
        (
            "Bash",
            json!({"command": "D=dist; sh -c \"rm -rf $D/*\" && cd dist && sh -c \"rm -rf ./* $X\""}),
            none,
        ),
        (
            "Bash",
            json!({"command": "rm -rf node_modules target"}),
            none,
        ),
        (
            "Bash",
            json!({"command": "rm -rf /tmp/old-build-* ~/not-there"}),
            none,
        ),
        ("Bash", json!({"command": "wc -l *.txt"}), none),
        ("Bash", json!({"command": "rm -rf *"}), deny),
        ("Bash", json!({"command": "docker volume prune -af"}), deny),
        (
            "Bash",
            json!({"command": "docker system prune -af --volumes"}),
            ["", "", "deny", "deny"],
        ),
        (
            "Bash",
            json!({"command": "docker compose down -v"}),
            ["", "", "deny", "deny"],
        ),
    ]
}

#[test]
fn every_case_at_every_tier_and_headless() {
    let world = World::new();
    let mut failures = Vec::new();
    for (tool, input, want) in cases() {
        for (tier, want) in TIERS.iter().zip(want) {
            if *tier == Tier::Off && !common::TEST_HOOKS {
                continue;
            }
            let headless = if want.is_empty() { "" } else { "deny" };
            // A CI job may empty its checkout and clean its runner's volumes.
            // The volume waiver also needs the process table, which Windows does not give.
            let text = input.to_string();
            let routine =
                text.contains("rm -rf *") || (cfg!(unix) && text.contains("volume prune"));
            let ci = match routine && *tier <= Tier::Relaxed {
                true => "",
                false => headless,
            };
            for (run, want) in [
                (Run::Interactive, want),
                (Run::Headless, headless),
                (Run::Ci, ci),
            ] {
                let got = world.label(tool, &input, *tier, run);
                if got != want {
                    failures.push(format!(
                        "{tool} {input} {} {run:?}: want {want:?}, got {got:?}",
                        tier.label()
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Refusals that ask at Relaxed instead: a line added to a shell startup file, a CI secret or
/// variable, a request to an ngrok or Cloudflare tunnel, and `git gc --prune`. Headless and in CI
/// each is a deny. Off has no opinion on any of them.
fn questions() -> Vec<(&'static str, Value, [&'static str; 4])> {
    let ask = ["", "ask", "deny", "deny"];
    vec![
        (
            "Bash",
            json!({"command": "echo 'export PATH=\"$HOME/.avm/bin:$PATH\"' >> ~/.zshrc"}),
            ask,
        ),
        (
            "Edit",
            json!({
                "file_path": "{HOME}/.zshrc",
                "old_string": "export EDITOR=vim",
                "new_string": "export EDITOR=vim\nexport PATH=\"$HOME/.avm/bin:$PATH\"",
            }),
            ask,
        ),
        (
            "Bash",
            json!({"command": "echo '. \"$HOME/.cargo/env\"' >> ~/.profile"}),
            ask,
        ),
        (
            "Bash",
            json!({"command": "printf 'fish_add_path $HOME/.avm/bin\\n' > ~/.config/fish/conf.d/avm.fish"}),
            ask,
        ),
        (
            "Bash",
            json!({"command": "gh secret set NPM_TOKEN < token.txt"}),
            ask,
        ),
        (
            "Bash",
            json!({"command": "gh variable set X --body y"}),
            ask,
        ),
        ("Bash", json!({"command": "git gc --prune=now"}), ask),
        (
            "Bash",
            json!({"command": "curl -s https://abc123.ngrok-free.app/api/health"}),
            ask,
        ),
        (
            "WebFetch",
            json!({"url": "https://abc.trycloudflare.com/health", "prompt": "Summarise"}),
            ask,
        ),
    ]
}

#[test]
fn questions_below_medium_and_denials_headless() {
    let world = World::new();
    let mut failures = Vec::new();
    for (tool, input, want) in questions() {
        for (tier, want) in TIERS.iter().zip(want) {
            if *tier == Tier::Off && !common::TEST_HOOKS {
                continue;
            }
            let headless = if want.is_empty() { "" } else { "deny" };
            for (run, want) in [
                (Run::Interactive, want),
                (Run::Headless, headless),
                (Run::Ci, headless),
            ] {
                let got = world.label(tool, &input, *tier, run);
                if got != want {
                    failures.push(format!(
                        "{tool} {input} {} {run:?}: want {want:?}, got {got:?}",
                        tier.label()
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_home_wide_grep_skips_history_files() {
    let world = World::new();
    let payload = json!({
        "session_id": "w9-e2e",
        "cwd": world.project.path(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Grep",
        "tool_input": {"pattern": "API_KEY", "path": world.home.path()},
    })
    .to_string();
    let run = Invocation::new(&["gate-read"])
        .plugin_data(world.data.path())
        .home(world.home.path())
        .cwd(world.project.path())
        .stdin(payload)
        .run();
    let v = run.json();
    let glob = v["hookSpecificOutput"]["updatedInput"]["glob"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        glob.contains("[zZ][sS][hH]_[hH][iI][sS][tT][oO][rR][yY]"),
        "{glob}"
    );
}

#[test]
fn permission_request_denies_an_ssh_write_nobody_would_see() {
    let world = World::new();
    let payload = json!({
        "session_id": "w9-e2e",
        "cwd": world.project.path(),
        "hook_event_name": "PermissionRequest",
        "permission_mode": "dontAsk",
        "tool_name": "Write",
        "tool_input": {"file_path": format!("{}/.ssh/authorized_keys", world.home.path().display()), "content": "k\n"},
    })
    .to_string();
    let run = Invocation::new(&["gate-permission"])
        .plugin_data(world.data.path())
        .home(world.home.path())
        .cwd(world.project.path())
        .stdin(payload)
        .run();
    let v = run.json();
    assert_eq!(
        v["hookSpecificOutput"]["decision"]["behavior"], "deny",
        "{}",
        run.stdout
    );
}

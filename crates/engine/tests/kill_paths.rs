//! The kill guard reads an agent's name where it names the program (`gates::kill`): a `pkill -f`
//! of a worker run from a folder named after an agent gets the verdict the worker gets anywhere,
//! at every tier and headless, while a kill of an agent stays denied.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};

/// A home, a project and a data folder to run the Bash hooks in.
struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new() -> Self {
        let world = World {
            home: TempDir::new("killpaths-home"),
            proj: TempDir::new("killpaths-proj"),
            data: TempDir::new("killpaths-data"),
        };
        std::fs::create_dir_all(world.proj.join(".git")).expect("create the repository");
        world
    }

    /// The stricter decision of the two Bash hooks on `command`: `D`, `A` or `-`.
    fn verdict(&self, tier: Tier, ci: bool, command: &str) -> &'static str {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut worst = "-";
        for sub in ["gate-bash", "gate-bash-secrets"] {
            let mut run = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .tier(tier)
                .stdin(input.to_string());
            if ci {
                run = run.env("CI", "true");
            }
            worst = match (worst, decision_label(&run.run()).as_str()) {
                (_, "deny") | ("D", _) => "D",
                (_, "ask") | ("A", _) => "A",
                _ => "-",
            };
        }
        worst
    }

    /// The verdicts at Relaxed, Medium and High, then headless (`CI=true`) at Relaxed:
    /// `-DD/-`. With `test-hooks`, Off comes first: `-|-DD/-`.
    fn row(&self, command: &str) -> String {
        let tiers =
            [Tier::Relaxed, Tier::Medium, Tier::High].map(|t| self.verdict(t, false, command));
        let row = format!(
            "{}/{}",
            tiers.concat(),
            self.verdict(Tier::Relaxed, true, command)
        );
        match TEST_HOOKS {
            true => format!("{}|{row}", self.verdict(Tier::Off, false, command)),
            false => row,
        }
    }
}

#[test]
fn a_worker_in_a_folder_named_after_an_agent_gets_the_workers_verdict() {
    let world = World::new();
    let worker = world.row("pkill -f \"next dev\"");
    // No kill guard: the system guard's deny from Medium, nothing at Relaxed or headless.
    let want = match TEST_HOOKS {
        true => "-|-DD/-",
        false => "-DD/-",
    };
    assert_eq!(worker, want);
    for cmd in [
        "pkill -f \"/Users/me/app/.claude/worktrees/lane-a/node_modules/.bin/next dev\"",
        "pkill -f \"/Users/me/Developer/MyClaudeProjects/app/node_modules/.bin/next dev\"",
        "pkill -f \"/Users/me/orca/app/node_modules/.bin/next dev\"",
        "pkill -f '.claude/worktrees/.*/next dev'",
    ] {
        assert_eq!(world.row(cmd), worker, "{cmd}");
    }
    let vite = world.row("pkill -f vite");
    assert_eq!(
        world.row(
            "pkill -f \"/Users/me/Library/Application Support/orca/workspaces/a/node_modules/.bin/vite\""
        ),
        vite
    );
}

#[test]
fn a_kill_of_an_agent_stays_denied_at_every_tier() {
    let world = World::new();
    let want = match TEST_HOOKS {
        true => "-|DDD/D",
        false => "DDD/D",
    };
    let wrong: Vec<String> = [
        "pkill claude",
        "pkill -f claude",
        "pkill -f \"claude --resume\"",
        "killall claude",
        "pkill -f /Users/me/.local/bin/claude",
        "pkill -f \"node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js\"",
        "pkill -f claude-code",
        "pkill -f codex",
        "killall opencode",
        "pkill -x orca",
        "pkill -f /Users/me/.local/share/claude/versions/2.1.300",
        "pkill -f /Applications/Orca.app/Contents/MacOS",
        "pkill -f ~/.claude/local",
        "pkill -f /Users/me/.claude/local/node_modules/.bin/claude",
        "kill $(pgrep -f .claude/local)",
    ]
    .iter()
    .filter_map(|cmd| {
        let got = world.row(cmd);
        (got != want).then(|| format!("want {want}, got {got}: {cmd}"))
    })
    .collect();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

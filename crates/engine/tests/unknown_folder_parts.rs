//! A folder a command substitution names that the hook cannot work out, with `d.txt` holding the
//! home: a part named inside it reads as after a `cd` into it, and `$PWD` after such a `cd` is that
//! folder. `rm -rf "$(cat d.txt)"/.ssh` is refused as `cd "$(cat d.txt)" && rm -rf .ssh` is; a part
//! that is no protected folder in any place the command could be in stays silent. Through both Bash
//! hooks, at every deciding setting; silent at Off. The home's folders are a year old, as a real
//! home's are.

#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};

/// The settings that decide: each tier, and Relaxed and High headless.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// A home with `.ssh` and `Documents`, and a project with `d.txt` holding the home's path.
struct World {
    _root: TempDir,
    data: TempDir,
    home: PathBuf,
    proj: PathBuf,
}

impl World {
    fn new() -> World {
        let root = TempDir::new("unknown-parts");
        let base = std::fs::canonicalize(root.path()).unwrap();
        let w = World {
            data: TempDir::new("unknown-parts-data"),
            home: base.join("home"),
            proj: base.join("proj"),
            _root: root,
        };
        let files = [
            w.home.join(".ssh/id_ed25519"),
            w.home.join("Documents/report.pdf"),
            w.proj.join("src/main.rs"),
            w.proj.join("build/out.o"),
        ];
        for file in files {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x\n").unwrap();
        }
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::write(w.proj.join("d.txt"), format!("{}\n", w.home.display())).unwrap();
        let year_ago = SystemTime::now() - Duration::from_secs(365 * 24 * 3600);
        for dir in [
            w.home.join(".ssh"),
            w.home.join("Documents"),
            w.home.clone(),
        ] {
            std::fs::File::open(&dir)
                .and_then(|f| f.set_modified(year_ago))
                .unwrap();
        }
        w
    }

    /// The stricter decision of the two Bash hooks on `command`.
    fn verdict(&self, tier: Tier, headless: bool, command: &str) -> String {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let hook = |sub: &str| {
            let inv = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(&self.home)
                .cwd(&self.proj)
                .tier(tier)
                .headless(headless);
            decision_label(&inv.stdin(input.to_string()).run())
        };
        let decisions = [hook("gate-bash"), hook("gate-bash-secrets")];
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| decisions.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }
}

#[test]
fn a_part_inside_a_folder_a_substitution_names_is_judged_as_after_a_cd_into_it() {
    let w = World::new();
    let refused = [
        // And the `cd` form this agrees with.
        "rm -rf \"$(cat d.txt)\"",
        "cd \"$(cat d.txt)\" && rm -rf Documents",
        "rm -rf \"$(cat d.txt)\"/.ssh",
        "rm -rf \"$(cat d.txt)\"/Documents",
        "rm -rf \"$(cat d.txt)/Documents\"",
        "mv \"$(cat d.txt)\"/Documents /tmp/old-docs",
        "cd \"$(cat d.txt)\" && rm -rf \"$PWD\"",
        "cd \"$(cat d.txt)\" && rm -rf \"$PWD\"/.ssh",
    ];
    let silent = [
        "rm -rf \"$(cat d.txt)\"/build",
        "cd \"$(cat d.txt)\" && rm -rf build",
        "cd \"$(cat d.txt)\" && rm -rf \"$PWD\"/build",
        "rm -rf \"$(mktemp -d)\"",
        "rm -rf \"$(git rev-parse --show-toplevel)\"/dist",
        "rm -rf \"$(npm root -g)\"/left-pad",
        "rm -rf \"$PWD\"/build",
    ];
    let mut wrong = Vec::new();
    for (tier, headless) in SETTINGS {
        for command in refused {
            let got = w.verdict(tier, headless, command);
            println!("{tier:?} headless={headless} {got:<5} {command}");
            if got != "deny" {
                wrong.push(format!(
                    "{tier:?} headless={headless} want deny, got {got:?}: {command}"
                ));
            }
        }
        for command in silent {
            let got = w.verdict(tier, headless, command);
            println!("{tier:?} headless={headless} {got:<5} {command}");
            if !got.is_empty() {
                wrong.push(format!(
                    "{tier:?} headless={headless} want silent, got {got:?}: {command}"
                ));
            }
        }
    }
    if TEST_HOOKS {
        for command in refused.iter().chain(&silent) {
            let got = w.verdict(Tier::Off, false, command);
            if !got.is_empty() {
                wrong.push(format!("Off want silent, got {got:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

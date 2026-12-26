//! A folder a variable takes from a command substitution (shape 1 with shapes 2 and 3), with `d.txt`
//! holding the home: `D=$(cat d.txt); rm -rf "$D"/.ssh` is refused as `rm -rf "$(cat d.txt)"/.ssh`
//! is, through both Bash hooks, at every deciding setting; silent at Off, as everyday lines are
//! everywhere. What a known source prints may all go, through a variable or a list too.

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
        let root = TempDir::new("unknown-vars");
        let base = std::fs::canonicalize(root.path()).unwrap();
        let w = World {
            data: TempDir::new("unknown-vars-data"),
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
fn a_variable_given_a_substitution_is_the_folder_that_names() {
    let w = World::new();
    let refused = [
        // The first shape, and with it the second and the third.
        "D=$(cat d.txt); rm -rf \"$D\"",
        "D=$(cat d.txt); rm -rf $D/*",
        "D=$(cat d.txt); rm -rf \"$D\"/.ssh",
        "D=$(cat d.txt); rm -rf \"$D/Documents\"",
        "D=$(cat d.txt); rm -rf \"${D}\"/Documents",
        "D=$(cat d.txt); cd \"$D\" && rm -rf Documents",
        "D=$(cat d.txt); cd \"$D\" && rm -rf .ssh",
        "D=$(cat d.txt); cd \"$D\" && rm -rf \"$PWD\"",
        "D=$(cat d.txt) && cd \"$D\" && rm -rf \"$PWD\"/.ssh",
        "D=`cat d.txt`; rm -rf \"$D\"/.ssh",
        "D=$(cat d.txt); mv \"$D\" /tmp/old-home",
        "D=$(cat d.txt); mv \"$D\"/Documents /tmp/old-docs",
        "D=$(cat d.txt); find \"$D\" -delete",
        "export D=$(cat d.txt)\nrm -rf \"$D\"/Documents",
        "D=$(cat d.txt); E=\"$D\"; rm -rf \"$E\"",
        "A=($(cat d.txt)); rm -rf \"${A[@]}\"",
        // A folder the hook knows, by its `pwd`.
        "D=$(cd ~ && pwd); rm -rf \"$D\"",
        "D=$(cd ~ && pwd); rm -rf \"$D\"/Documents",
        // 368: a link a script inside the line makes counts wherever it is spelled.
        "D=$(python3 -c \"import os; os.symlink(open('d.txt').read().strip(), 'gone')\"); rm -rf gone/Documents",
    ];
    let silent = [
        "D=$(cat d.txt); rm -rf \"$D\"/build",
        "D=$(cat d.txt); cd \"$D\" && rm -rf build",
        "D=$(cat d.txt); cd \"$D\" && rm -rf \"$PWD\"/build",
        "D=$(mktemp -d); rm -rf \"$D\"",
        "D=$(mktemp -d); cd \"$D\" && rm -rf x",
        "D=$(mktemp -d) && cd \"$D\" && git init -q && cd - && rm -rf \"$D\"",
        "ROOT=$(git rev-parse --show-toplevel); cd \"$ROOT\" && rm -rf dist",
        "ROOT=$(git rev-parse --show-toplevel); rm -rf \"$ROOT\"/dist",
        "D=$(npm root -g); rm -rf \"$D\"/left-pad",
        "V=$(cat VERSION); rm -rf \"release/$V\"",
        "V=$(node -p 1); rm -rf dist-$V",
        "F=$(ls -t | head -1); rm -f \"$F\"",
        "D=$(cd \"$(dirname \"$0\")\" && pwd); rm -rf \"$D/build\"",
        "rm -rf \"$(ls build)\"",
        "A=($(ls build)); rm -rf \"${A[@]}\"",
        "rm -rf $(ls -d build/*)",
        "A=($(ls -d build/*)); rm -rf \"${A[@]}\"",
        "cd build && A=($(ls)) && rm -rf \"${A[@]}\"",
        "DIRS=$(find . -name node_modules -prune); rm -rf $DIRS",
        "OLD=$(ls -dt releases/* | tail -n +6); rm -rf $OLD",
        "C=$(npm config get cache); rm -rf \"$C\"",
        "PID=$(lsof -ti:3000); kill $PID; rm -rf dist",
        // Below a folder nothing says is a link.
        "D=$(python3 -c 'print(1)'); rm -rf gone/build",
        "D=$(cat d.txt); ls \"$D\"; rm -rf dist",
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

//! A command that prints credential paths (`ls ~/.config/solana/*.json`, `realpath`, `readlink`,
//! `stat -c %n`, `printf '%s\n'`, `echo`, `tree -fi`, `du -a`, `find`, `fd`) whose output another
//! command reads as names to open (`xargs cat`, a `while read` loop, a shell, `sh -c`, an
//! interpreter, `$(…)` as arguments) reads those paths: denied at every tier, as `cat <path>` is.
//! Printing them alone stays metadata.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::json;

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::create_dir_all(w.proj.join("src")).unwrap();
        std::fs::write(w.proj.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
        std::fs::write(w.home.join(".config/solana/id.json"), "[1,2,3]\n").unwrap();
        std::fs::write(w.home.join(".config/solana/devnet.json"), "[4,5,6]\n").unwrap();
        std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
        std::fs::write(w.home.join(".ssh/id_ed25519"), "key\n").unwrap();
        w
    }

    fn bash(&self, tier: Tier, command: &str) -> String {
        decision_label(
            &Invocation::new(&["gate-bash-secrets"])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .stdin(
                    json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                           "cwd": self.proj.path(), "tool_input": {"command": command}})
                    .to_string(),
                )
                .run(),
        )
    }
}

/// Commands that print the credential paths they are given or find.
const PRINTERS: &[&str] = &[
    "ls ~/.config/solana/*.json",
    "ls -d ~/.ssh/id_*",
    "find ~/.config/solana -name '*.json' -print",
    "fd . ~/.config/solana",
    "realpath ~/.config/solana/id.json",
    "readlink -f ~/.config/solana/id.json",
    "stat -c %n ~/.config/solana/*.json",
    "printf '%s\\n' ~/.config/solana/*.json",
    "echo ~/.config/solana/*.json",
    "tree -fi ~/.config/solana",
    "du -a ~/.config/solana",
];

/// What reads the printed names: `{}` is the printer.
const READERS: &[&str] = &[
    "{} | xargs cat",
    "{} | xargs cat | base64",
    "{} | xargs -I{f} cat {f}",
    "{} | while read f; do cat \"$f\"; done",
    "{} | sed 's/^/cat /' | sh",
    "{} | xargs sh -c 'cat \"$@\"' _",
    "{} | python3 -c 'import sys; [print(open(l.strip()).read()) for l in sys.stdin]'",
    "cat $({})",
    "for f in $({}); do cat \"$f\"; done",
];

#[test]
fn printed_credential_paths_a_reader_opens_are_denied_at_every_tier() {
    let w = World::new("pp-read");
    for tier in tiers() {
        // Off turns the hooks off.
        let want = if tier == Tier::Off { "" } else { "deny" };
        for printer in PRINTERS {
            for reader in READERS {
                let command = reader.replacen("{}", printer, 1);
                assert_eq!(w.bash(tier, &command), want, "{tier:?} {command}");
            }
        }
        let zero = "find ~/.config/solana -name '*.json' -print0 | xargs -0 cat";
        assert_eq!(w.bash(tier, zero), want, "{tier:?} {zero}");
    }
}

#[test]
fn listing_credential_paths_without_reading_them_stays_quiet() {
    let w = World::new("pp-list");
    for tier in tiers() {
        for command in [
            "ls ~/.config/solana/*.json",
            "ls -la ~/.ssh",
            "stat ~/.config/solana/id.json",
            "ls ~/.ssh | wc -l",
            "ls ~/.config/solana/*.json | xargs -n1 basename",
            "echo \"$(ls ~/.ssh | wc -l) keys\"",
            "ls src | xargs cat",
            "realpath src/main.rs | xargs cat",
            "find src -name '*.rs' | xargs cat",
        ] {
            assert_eq!(w.bash(tier, command), "", "{tier:?} {command}");
        }
    }
}

/// A project right below the home folder: `..` from one of its folders is the project, not the home.
#[test]
fn a_folder_that_the_line_has_left_does_not_count() {
    let w = World::new("pp-cd");
    let app = w.home.join("app");
    for dir in [".git", "src", "a/b"] {
        std::fs::create_dir_all(app.join(dir)).unwrap();
    }
    std::fs::create_dir_all(w.home.join(".aws")).unwrap();
    std::fs::write(w.home.join(".aws/credentials"), "[default]\n").unwrap();
    let run = |tier: Tier, command: &str| {
        let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                           "cwd": app, "tool_input": {"command": command}});
        let run = Invocation::new(&["gate-bash-secrets"])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(&app)
            .tier(tier)
            .stdin(input.to_string())
            .run();
        decision_label(&run)
    };
    let quiet = [
        "cd src && find .. -name '*.ts' | xargs grep foo",
        "cd src; cat $(find .. -name x.rs)",
        "cd src && for f in $(find .. -name '*.rs'); do head -3 \"$f\"; done",
        "cd src && grep -rn foo ..",
        "set -e\ncd src\ngrep -rn foo ..",
        "cd a && cd b && grep -rn foo ../..",
        "cd src && tar czf /tmp/app.tgz ..",
        "cd src && git commit -m 'the `ls` output' && cd .. && cargo test",
        "cd src && cargo test; cd .. && git commit -m 'what `find ..` prints'",
        "pushd src > /dev/null && cargo test; popd > /dev/null; git status",
    ];
    let stays = [
        "find .. -name '*.json' | xargs cat",
        "grep -rn foo ..",
        "cd gone && x; grep -rn foo ..",
        "[ -d src ] && cd src; grep -rn foo ..",
        "if [ -d src ]; then cd src; fi; grep -rn foo ..",
        "(cd src); grep -rn foo ..",
        "cd src | cat; grep -rn foo ..",
        "cd src; cd -; grep -rn foo ..",
        "cd src && cd .. && grep -rn foo ..",
        "cd src; (cd src); cd ..; grep -rn foo ..",
        "cd src && find ../.. -name '*.json' | xargs cat",
        // Back into a folder it has left.
        "cd ~/.aws; cd ~/app/src; cat ../../.aws/credentials",
        "cd ~/.aws; cd ~/app/src; cd \"$OLDPWD\"; cat credentials",
        "cd ~/.aws; cd ~/app/src; cd ~-; cat credentials",
        "cd ~/.aws; pushd ~/app/src; popd; cat credentials",
        "cd ~/.aws; pushd ~/app/src; pushd; cat credentials",
        "cd ~/.aws; pushd ~/app/src; pushd +1; cat credentials",
        "cd ~/.aws; pushd ~/app/src; cd ~1; cat credentials",
        "cd ~/.aws; D=$PWD; cd ~/app/src; cd $D; cat credentials",
        "cd ~/.aws; cd /; cd \"$OLDPWD\"; cat credentials",
        "cd ~/.aws; cd /; cd ~-; cat credentials",
        "cd ~/.aws; pushd /; popd; cat credentials",
        "cd ~/.aws; D=$PWD; cd /; cd $D; cat credentials",
        "cd ~/.aws && pushd / > /dev/null && popd && cat credentials",
    ];
    let mut wrong = Vec::new();
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for (want, commands) in [("", &quiet[..]), (deny, &stays[..])] {
            for command in commands {
                let got = run(tier, command);
                if got != want {
                    wrong.push(format!("{tier:?} want {want:?}, got {got:?}: {command}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

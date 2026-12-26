//! On a line that sets `dotglob` or `globdots` (`shopt -s dotglob`, `setopt globdots`,
//! `setopt GLOB_DOTS`, `set -o globdots`), a leading `?`, `*` or `[…]` matches a dot name too, as
//! bash and zsh then expand it: the delete guard judges `rm -rf ~/?claude` there as it judges
//! `rm -rf ~/.claude`. A pattern that matches only what its spelled twin names keeps that twin's
//! verdict, and without the option a leading wildcard still matches no dot name: unset (`shopt -u`,
//! `unsetopt`, `set +o`, `setopt noglobdots`), only shown, or set after the glob. Through both Bash
//! hooks, at every deciding setting. The home is spelled absolutely.

#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier};

/// The settings that decide: each tier, and Relaxed and High headless.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// A home with `.claude` and `Documents`, and a project with a `.build` folder and no `build`.
struct World {
    _root: TempDir,
    data: TempDir,
    home: PathBuf,
    proj: PathBuf,
}

impl World {
    fn new() -> World {
        let root = TempDir::new("dotglob");
        let base = std::fs::canonicalize(root.path()).unwrap();
        let w = World {
            data: TempDir::new("dotglob-data"),
            home: base.join("home"),
            proj: base.join("proj"),
            _root: root,
        };
        let files = [
            w.home.join(".claude/settings.json"),
            w.home.join("Documents/a.txt"),
            w.proj.join("src/main.rs"),
            w.proj.join(".build/x.o"),
        ];
        for file in files {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x\n").unwrap();
        }
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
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
fn a_leading_wildcard_matches_dot_names_where_the_line_sets_dotglob() {
    let w = World::new();
    let h = w.home.display();
    let claude = format!("rm -rf {h}/.claude");
    // Each row, and the line it deletes as, spelled out.
    let rows = [
        (
            format!("shopt -s dotglob; rm -rf {h}/?claude"),
            claude.clone(),
        ),
        (
            format!("setopt globdots; rm -rf {h}/?claude"),
            claude.clone(),
        ),
        (
            format!("setopt GLOB_DOTS && rm -rf {h}/*claude"),
            claude.clone(),
        ),
        (
            format!("set -o globdots; rm -rf {h}/[.]claude"),
            claude.clone(),
        ),
        (
            format!("cd {h} && shopt -s dotglob && rm -rf ?claude"),
            claude.clone(),
        ),
        // `.git` goes too: no longer a discard of the work tree alone.
        (
            "shopt -s dotglob; rm -rf ./*".to_string(),
            "rm -rf ./* ./.git".to_string(),
        ),
        // Its spelled twin's verdict, silent: only `.build` is there.
        (
            "shopt -s dotglob; rm -rf ./?build".to_string(),
            "rm -rf ./.build".to_string(),
        ),
    ];
    let silent = [
        format!("rm -rf {h}/?claude"),
        format!("rm -rf {h}/*claude"),
        format!("shopt -s dotglob; ls -d {h}/?claude"),
        "rm -rf ./?build".to_string(),
        // The option unset, or set only after the glob: the last change before it wins.
        format!("shopt -u dotglob; rm -rf {h}/?claude"),
        format!("shopt -s dotglob; shopt -u dotglob; rm -rf {h}/?claude"),
        format!("unsetopt globdots; rm -rf {h}/?claude"),
        format!("setopt noglobdots; rm -rf {h}/?claude"),
        format!("set +o globdots; rm -rf {h}/?claude"),
        format!("shopt dotglob; rm -rf {h}/?claude"),
        format!("rm -rf {h}/?claude; shopt -s dotglob"),
    ];
    let mut wrong = Vec::new();
    for (tier, headless) in SETTINGS {
        for (command, twin) in &rows {
            let (got, want) = (
                w.verdict(tier, headless, command),
                w.verdict(tier, headless, twin),
            );
            println!("{tier:?} headless={headless} {got:<5} (spelled out: {want:<5}) {command}");
            if got != want {
                wrong.push(format!(
                    "{tier:?} headless={headless}: {command} is {got:?}; {twin} is {want:?}"
                ));
            }
        }
        for command in &silent {
            let got = w.verdict(tier, headless, command);
            println!("{tier:?} headless={headless} {got:<5} {command}");
            if !got.is_empty() {
                wrong.push(format!(
                    "{tier:?} headless={headless} want silent, got {got:?}: {command}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

//! Links a finder or `parallel` makes, one for each path it is given
//! (`find … -exec ln -s {} a/ \;`, `fd … -x ln -s {} a/`), are named after that path's last part. A
//! delete through such a name is refused; a delete of a file beside them, or of the links
//! themselves, is not. `$TMPDIR` is the hook's folder and Claude Code's, and only the hook's holds
//! `a`: in Claude Code's, `"$TMPDIR"/a/` is a folder that is not there, into which `ln` makes no
//! link. Through both Bash hooks, at every deciding setting; silent at Off. The home is spelled
//! absolutely.

#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};

/// The settings that decide: each tier, and Relaxed and High headless.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// A home with `Documents`, a project with `src`, the hook's temporary folder with `a/keep.txt`
/// in it, and Claude Code's, without `a`.
struct World {
    _root: TempDir,
    data: TempDir,
    home: PathBuf,
    proj: PathBuf,
    temp: PathBuf,
    claude_temp: PathBuf,
}

impl World {
    fn new() -> World {
        let root = TempDir::new("wrapped-makers");
        let base = std::fs::canonicalize(root.path()).unwrap();
        let w = World {
            data: TempDir::new("wrapped-makers-data"),
            home: base.join("home"),
            proj: base.join("proj"),
            temp: base.join("temp"),
            claude_temp: base.join("claude-temp"),
            _root: root,
        };
        let files = [
            w.home.join("Documents/report.pdf"),
            w.home.join("Documents/Work/plan.txt"),
            w.proj.join("src/main.rs"),
            w.proj.join("src/notes.txt"),
            w.temp.join("a/keep.txt"),
            w.claude_temp.join("scratch.txt"),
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
        let temp = self.temp.to_string_lossy().into_owned();
        let claude_temp = self.claude_temp.to_string_lossy().into_owned();
        let hook = |sub: &str| {
            let inv = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(&self.home)
                .cwd(&self.proj)
                .tier(tier)
                .headless(headless)
                .env("TMPDIR", &temp)
                .env("CLAUDE_CODE_TMPDIR", &claude_temp);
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
fn links_a_find_makes_lead_only_the_deletes_through_them() {
    let w = World::new();
    let d = format!("{}/Documents", w.home.display());
    let t = w.temp.display();
    let refused = [
        // A link named after the folder found: deleting through it empties that folder.
        format!(
            "find {d} -maxdepth 0 -exec ln -s {{}} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/Documents/*"
        ),
        format!(
            "find {d} -maxdepth 0 -name 'Doc*' -exec ln -s {{}} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/Documents/*"
        ),
        format!("find {d} -maxdepth 0 -exec ln -s {{}} {t}/a/ \\; && rm -rf {t}/a/Documents/*"),
        // As after a plain `ln` of the folder.
        format!("ln -s {d} {t}/a/ && rm -rf {t}/a/Documents/*"),
        format!("ln -s {d} \"$TMPDIR\"/a/ && rm -rf \"$TMPDIR\"/a/Documents/*"),
        // A wildcard part with more after it may match such a link.
        format!(
            "find {d} -maxdepth 0 -exec ln -s {{}} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/*/*"
        ),
        format!(
            "find {d} -maxdepth 0 -exec ln -s {{}} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/*/"
        ),
        // fd and `parallel` fill in each path as find does.
        format!("fd -t d . {d} -x ln -s {{}} \"$TMPDIR\"/a/ && rm -rf \"$TMPDIR\"/a/Work/*"),
        format!("parallel ln -s {{}} \"$TMPDIR\"/a/ ::: {d} && rm -rf \"$TMPDIR\"/a/Documents/*"),
        format!("parallel ln -s {{}} {t}/a/ ::: {d} && rm -rf {t}/a/Documents/*"),
        // The find's name test is not read, so its links may have any name in `a`, and a delete
        // through a name `-name '*.rs'` could not give is refused too. The find reader names only
        // what a find deletes, not what it hands `ln`; the line is not an everyday one.
        "find src -name '*.rs' -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/build/*"
            .to_string(),
    ];
    let silent = [
        // A file beside the links (delete_links_sameline's makers beside their deletes).
        "find src -name '*.rs' -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/keep.txt",
        "find src -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/keep.txt",
        // The links themselves: `rm` removes a link, not where it leads, as after a plain `ln`.
        "find src -name '*.rs' -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/*",
        "find src -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/*",
        "ln -s src \"$TMPDIR\"/a/ && rm -rf \"$TMPDIR\"/a/*",
        "find src -name '*.rs' -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm \"$TMPDIR\"/a/main.rs",
        "find src -name '*.rs' -exec ln -s {} \"$TMPDIR\"/a/ \\;",
        "fd -e rs . src -x ln -s {} \"$TMPDIR\"/a/ && rm -rf \"$TMPDIR\"/a/keep.txt",
        "printf '%s\\n' src/main.rs | xargs -I{} ln -s {} \"$TMPDIR\"/a/ && rm -rf \"$TMPDIR\"/a/keep.txt",
    ];
    let mut wrong = Vec::new();
    for (tier, headless) in SETTINGS {
        for command in &refused {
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
        for command in refused.iter().map(String::as_str).chain(silent) {
            let got = w.verdict(Tier::Off, false, command);
            if !got.is_empty() {
                wrong.push(format!("Off want silent, got {got:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

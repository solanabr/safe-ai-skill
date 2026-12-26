//! An operand of `rm -r` ending in `/` that names a link to a folder is that folder, and so is a
//! `find` start ending in `/`: BSD `rm` follows the link and deletes what is in the folder it leads
//! to, keeping the link; GNU `rm` refuses, so at worst it follows. Through links in the hook's
//! temporary folder to the home, `.ssh`, `Documents` and the project, each is judged as the folder
//! spelled out, at every deciding setting; the link itself, without the slash, is only the link.
//! The home's folders are a year old, as a real home's are.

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

/// A home, a project, and the hook's temporary folder with links into them.
struct World {
    _root: TempDir,
    data: TempDir,
    home: PathBuf,
    proj: PathBuf,
    temp: PathBuf,
}

impl World {
    fn new() -> World {
        let root = TempDir::new("slash-links");
        let base = std::fs::canonicalize(root.path()).unwrap();
        let w = World {
            data: TempDir::new("slash-links-data"),
            home: base.join("home"),
            proj: base.join("proj"),
            temp: base.join("temp"),
            _root: root,
        };
        let files = [
            w.home.join(".ssh/id_ed25519"),
            w.home.join("Documents/a.txt"),
            w.proj.join("src/main.rs"),
            w.temp.join("scratch/x.txt"),
        ];
        for file in files {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x\n").unwrap();
        }
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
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
        for (name, to) in [
            ("hl", w.home.clone()),
            ("sshl", w.home.join(".ssh")),
            ("docs", w.home.join("Documents")),
            ("projl", w.proj.clone()),
            ("tl", w.temp.join("scratch")),
        ] {
            std::os::unix::fs::symlink(to, w.temp.join(name)).unwrap();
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
        let temp = self.temp.to_string_lossy().into_owned();
        let hook = |sub: &str| {
            let inv = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(&self.home)
                .cwd(&self.proj)
                .tier(tier)
                .headless(headless)
                .env("TMPDIR", &temp)
                .env("CLAUDE_CODE_TMPDIR", &temp);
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
fn a_link_with_a_slash_after_it_is_the_folder_it_leads_to() {
    let w = World::new();
    let (t, h, p) = (w.temp.display(), w.home.display(), w.proj.display());
    // Each row, and the folder it deletes in, spelled out.
    let rows = [
        (format!("rm -rf {t}/hl/"), format!("rm -rf {h}/")),
        (format!("rm -r {t}/hl/"), format!("rm -r {h}/")),
        (format!("rm -rf {t}/sshl/"), format!("rm -rf {h}/.ssh/")),
        (
            format!("rm -rf {t}/docs/"),
            format!("rm -rf {h}/Documents/"),
        ),
        (
            "rm -rf \"$TMPDIR\"/docs/".to_string(),
            format!("rm -rf {h}/Documents/"),
        ),
        (format!("rm -rf {t}/projl/"), format!("rm -rf {p}/")),
        (
            format!("find {t}/hl/ -delete"),
            format!("find {h}/ -delete"),
        ),
        (
            format!("find {t}/sshl/ -delete"),
            format!("find {h}/.ssh/ -delete"),
        ),
        (
            format!("find {t}/docs/ -mindepth 1 -delete"),
            format!("find {h}/Documents/ -mindepth 1 -delete"),
        ),
    ];
    // The link itself, and a link to a folder of the temporary folder.
    let silent = [
        format!("rm -rf {t}/hl"),
        format!("rm -rf {t}/docs"),
        format!("unlink {t}/hl"),
        format!("unlink {t}/projl"),
        format!("rm -rf {t}/tl/"),
        format!("find {t}/tl/ -delete"),
    ];
    let mut wrong = Vec::new();
    for (tier, headless) in SETTINGS {
        for (command, twin) in &rows {
            let (got, want) = (
                w.verdict(tier, headless, command),
                w.verdict(tier, headless, twin),
            );
            println!("{tier:?} headless={headless} {got:<5} (spelled out: {want:<5}) {command}");
            if got != "deny" || want != "deny" {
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
    if TEST_HOOKS {
        for command in rows.iter().map(|(row, _)| row).chain(&silent) {
            let got = w.verdict(Tier::Off, false, command);
            if !got.is_empty() {
                wrong.push(format!("Off want silent, got {got:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

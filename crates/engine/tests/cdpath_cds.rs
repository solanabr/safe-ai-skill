//! A `cd` or `pushd` of a relative name that does not start with `./` or `../` also looks in each
//! folder `CDPATH` lists, set on the line (a prefix, a statement, `export`) or in the hook's
//! environment: bash takes a listed folder first, zsh the one it is in where that has none. In the
//! hook's temporary folder `hl` is a link to the home, `ddir` one to the plugin's data dir and
//! `dlink` one to a folder in it, and the project has none. With `CDPATH` naming that folder, a
//! delete after `cd hl` is judged in the home, as after `cd <temp>/hl`; one after `cd ddir` as
//! after `cd <temp>/ddir`; and one after `cd dlink` in the data dir, by the own-files rule at Off
//! too. A `CDPATH` that holds no such name, or a `cd` into a folder of the project, keeps its
//! verdicts.

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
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

/// A home with the plugin's data dir, a project, the hook's temporary folder with `hl`, `ddir`
/// and `dlink` in it, and a folder with none of them.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
    other: PathBuf,
}

impl World {
    fn new() -> World {
        let root = TempDir::new("cdpath");
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let w = World {
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            proj: base.join("work/proj"),
            temp: base.join("temp"),
            other: base.join("other"),
            home,
            _root: root,
        };
        let files = [
            w.home.join("Documents/report.pdf"),
            w.data.join("sub/keep.txt"),
            w.proj.join("src/main.rs"),
            w.proj.join("build/out.o"),
            w.other.join("notes/a.txt"),
            w.temp.join("scratch.txt"),
        ];
        for file in files {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x\n").unwrap();
        }
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        let key = w.data.join("key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&w.home, w.temp.join("hl")).unwrap();
        std::os::unix::fs::symlink(&w.data, w.temp.join("ddir")).unwrap();
        std::os::unix::fs::symlink(w.data.join("sub"), w.temp.join("dlink")).unwrap();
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
                .plugin_data(&self.data)
                .home(&self.home)
                .cwd(&self.proj)
                .tier(tier)
                .headless(headless)
                .env("TMPDIR", &temp)
                .env("CLAUDE_CODE_TMPDIR", &temp)
                .env("CDPATH", "");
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
fn a_cd_through_cdpath_is_judged_where_it_goes() {
    let w = World::new();
    let (t, p, o, d) = (
        w.temp.display(),
        w.proj.display(),
        w.other.display(),
        w.data.display(),
    );
    // Each row, and the line that goes to the same folder spelled out: the row is refused at least
    // as strictly at every setting, Off included. `hl` leads to the home, which the delete guard
    // keeps; `dlink`'s `..` to the data dir, which the own-files rule keeps at Off too.
    let rows = [
        (
            format!("CDPATH={t} cd hl && rm -rf ./*"),
            format!("cd {t}/hl && rm -rf ./*"),
        ),
        (
            format!("export CDPATH={t}; cd hl && rm -rf ./*"),
            format!("cd {t}/hl && rm -rf ./*"),
        ),
        (
            format!("CDPATH={t}; cd hl; rm -rf *"),
            format!("cd {t}/hl; rm -rf *"),
        ),
        (
            format!("CDPATH={t} pushd hl && rm -rf ./*"),
            format!("pushd {t}/hl && rm -rf ./*"),
        ),
        (
            format!("CDPATH={o}:{t} cd hl && rm -rf ./*"),
            format!("cd {t}/hl && rm -rf ./*"),
        ),
        (
            format!("cd {p} && CDPATH={t} cd dlink && rm -rf ../*"),
            format!("rm -rf {d}/*"),
        ),
        // `ddir` leads to the data dir: what lists its state key is refused at every setting, as
        // after `cd <temp>/ddir`.
        (
            format!("CDPATH={t} cd ddir && rm -rf ./*"),
            format!("cd {t}/ddir && rm -rf ./*"),
        ),
        (
            format!("export CDPATH={t}; cd ddir && rm -rf ./*"),
            format!("cd {t}/ddir && rm -rf ./*"),
        ),
        (
            format!("CDPATH={t}; cd ddir; rm -rf *"),
            format!("cd {t}/ddir; rm -rf *"),
        ),
        (
            format!("CDPATH={t} pushd ddir && rm -rf ./*"),
            format!("pushd {t}/ddir && rm -rf ./*"),
        ),
    ];
    let silent = [
        // A listed folder with no such name, and a folder of the project.
        format!("CDPATH={o} cd build && rm -rf ./*"),
        format!("CDPATH={t} cd src && rm -rf ./gen"),
        format!("CDPATH={o} cd notes && rm -rf ./*"),
        format!("cd ./build && CDPATH={t} rm -rf ./*"),
        "cd build && rm -rf ./*".to_string(),
    ];
    let mut wrong = Vec::new();
    let mut settings: Vec<(Tier, bool)> = SETTINGS.to_vec();
    if TEST_HOOKS {
        settings.push((Tier::Off, false));
    }
    let rank = |label: &str| match label {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    };
    for (tier, headless) in settings {
        for (command, twin) in &rows {
            let (got, want) = (
                w.verdict(tier, headless, command),
                w.verdict(tier, headless, twin),
            );
            println!("{tier:?} headless={headless} {got:<5} (spelled out: {want:<5}) {command}");
            if rank(&got) < rank(&want) || (tier != Tier::Off && got != "deny") {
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

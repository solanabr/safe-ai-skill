//! A personal folder's name spelled out below a folder that a variable nothing in sight sets names
//! (`rm -rf "$X/Documents"`), and names a program lists that a delete takes: `ls` of another folder,
//! and a `find` or a `grep -rl` that lists all there is. Through both Bash hooks, at every deciding
//! setting; silent at Off. The home's folders are a year old, as a real home's are.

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

/// A home with personal folders, and a project with work in its git folder.
struct World {
    _root: TempDir,
    data: TempDir,
    home: PathBuf,
    proj: PathBuf,
}

impl World {
    fn new(name: &str) -> World {
        let root = TempDir::new(name);
        let base = std::fs::canonicalize(root.path()).unwrap();
        let w = World {
            data: TempDir::new(&format!("{name}-data")),
            home: base.join("home"),
            proj: base.join("proj"),
            _root: root,
        };
        for file in [
            w.home.join(".ssh/id_ed25519"),
            w.home.join(".claude/settings.json"),
            w.home.join(".config/solana/cli/config.yml"),
            w.home.join("Documents/report.pdf"),
            w.home.join("Library/x"),
            w.home.join("Public/x"),
            w.home.join("build/x"),
            w.home.join("server/x"),
            w.proj.join("src/main.rs"),
            w.proj.join("build/out.o"),
            w.proj.join(".git/HEAD"),
            w.proj.join(".git/refs/heads/main"),
        ] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x\n").unwrap();
        }
        let year_ago = SystemTime::now() - Duration::from_secs(365 * 24 * 3600);
        let below = std::fs::read_dir(&w.home).unwrap();
        for dir in below.map(|e| e.unwrap().path()).chain([w.home.clone()]) {
            let dir = std::fs::File::open(dir).unwrap();
            dir.set_modified(year_ago).unwrap();
        }
        w
    }

    /// What the two hooks decide on `command` together, and the reason's start.
    fn decides(&self, command: &str, tier: Tier, headless: bool) -> (String, String) {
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
            let ran = inv.stdin(input.to_string()).run();
            let why: String = ran.stdout.chars().take(420).collect();
            (decision_label(&ran).to_string(), why)
        };
        let decisions = [hook("gate-bash"), hook("gate-bash-secrets")];
        let mut found = ["deny", "ask", "allow"].iter();
        let found = found.find_map(|d| decisions.iter().find(|(got, _)| got == d));
        found.cloned().unwrap_or_default()
    }

    /// Fails with each of `rows` that decides otherwise than it says, or anything at Off.
    fn check(&self, rows: &[(&str, &str)]) {
        let mut wrong = Vec::new();
        let off = TEST_HOOKS.then_some((Tier::Off, false));
        for (tier, headless) in SETTINGS.into_iter().chain(off) {
            for (command, want) in rows {
                let want = match tier {
                    Tier::Off => "",
                    _ => want,
                };
                let (got, why) = self.decides(command, tier, headless);
                if got != want {
                    wrong.push(format!(
                        "{tier:?} headless={headless} want {want:?}, got {got:?}: {command}\n    {why}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }
}

#[test]
fn a_personal_folder_spelled_out_below_an_unseen_folder_is_refused() {
    World::new("unseen-refused").check(&[
        ("rm -rf \"$SAS_X/Documents\"", "deny"),
        ("rm -rf \"$SAS_X\"/Documents/", "deny"),
        ("rm -rf $SAS_X/Documents/*", "deny"),
        ("rm -rf \"$SAS_X/.ssh\"", "deny"),
        ("rm -rf \"${SAS_X}/a/../.ssh\"", "deny"),
        ("rm -rf \"$SAS_X/$SAS_Y/Documents\"", "deny"),
        ("D=\"$SAS_X/Documents\"; rm -rf \"$D\"", "deny"),
        ("find \"$SAS_X/Documents\" -delete", "deny"),
        // Unquoted, an empty one leaves `find` in the folder the command is in.
        ("find $SAS_X -delete", "deny"),
        ("find $SAS_X -mindepth 1 -delete", "deny"),
        ("cd \"$SAS_X\" && rm -rf Documents", "deny"),
        ("cd \"$SAS_X\" && rm -rf ./.ssh", "deny"),
        ("cd \"$SAS_X\"/sub && rm -rf Documents", "deny"),
    ]);
}

#[test]
fn other_names_below_an_unseen_folder_are_silent() {
    World::new("unseen-silent").check(&[
        // Names a project or a build has too, one of the home's other folders, and a name a personal
        // folder does not spell that way.
        ("rm -rf \"$SAS_X/dist\"", ""),
        ("rm -rf \"$SAS_X/server\"", ""),
        ("rm -rf \"$SAS_X/public\"", ""),
        ("rm -rf \"$SAS_X/.config\"", ""),
        ("rm -rf \"$SAS_X/.git\"", ""),
        ("rm -rf \"$SAS_X/backup/Documents\"", ""),
        ("rm -rf \"$SAS_X/Documents/old\"", ""),
        ("rm -rf \"$SAS_X\"/*.log", ""),
        ("find \"$SAS_X\" -delete", ""),
        ("find \"$SAS_X\" -type f -delete", ""),
        ("find \"$SAS_X\" -type f -mtime +7 -delete", ""),
        ("find \"$SAS_X/logs\" -delete", ""),
        ("find \"$SAS_X\" -type d -name solana -exec rm -rf {} +", ""),
        ("fd -e log . \"$SAS_X\" -X rm", ""),
        ("cd \"$SAS_X\" && rm -rf dist", ""),
        ("cd \"$SAS_X\" && rm -rf ../dist", ""),
        ("cd \"$SAS_X\" && rm -rf public", ""),
        ("cd \"$SAS_X\" && rm -rf Library", ""),
        ("cd \"$SAS_X\" && find . -name '*.log' -delete", ""),
        ("(cd \"$SAS_X\" && ls); rm -rf Documents", ""),
        ("cd \"$SAS_X\" && ls; cd - && rm -rf Documents", ""),
        // A copy kept elsewhere is mirrored there.
        ("rsync -a --delete src/ \"$SAS_X/Documents/\"", ""),
    ]);
}

#[test]
fn names_ls_prints_of_another_folder_are_silent_in_a_project() {
    World::new("listed-names").check(&[
        ("rm -rf $(ls build)", ""),
        ("rm -rf $(ls -1 build/ | sort)", ""),
        ("ls build | xargs rm -rf", ""),
        ("cd build && rm -rf $(ls)", ""),
        // Of the folder the command is in.
        ("rm -rf $(ls)", "deny"),
        ("rm -rf $(ls .)", "deny"),
        ("rm -rf $(ls build/..)", "deny"),
        ("rm -rf $(ls ../proj)", "deny"),
        ("ls | xargs rm -rf", "deny"),
        ("ls -A | xargs rm -rf", "deny"),
        // In a home, and above it.
        ("cd ~ && rm -rf $(ls build)", "deny"),
        ("cd ~ && ls build | xargs rm -rf", "deny"),
        ("cd ~/.. && rm -rf $(ls proj)", "deny"),
    ]);
}

#[test]
fn a_list_of_all_there_is_or_of_gits_folder_is_refused() {
    World::new("listed-all").check(&[
        ("rm -rf $(grep -rl '' .)", "deny"),
        ("grep -rl '' . | xargs rm -rf", "deny"),
        ("rm -rf $(find . -name '.g*')", "deny"),
        ("rm -rf \"$(grep -rl . ./)\"", "deny"),
        ("rm -rf $(grep -rl TODO src)", ""),
        ("rm -rf $(grep -rl 'TODO ~' src)", ""),
        ("rm -rf $(grep -rl '' build)", ""),
        ("rm -rf $(find . -name '*.g*')", ""),
        ("find . -name '.gitkeep' -delete", ""),
        // `ls` names with a folder put before them.
        ("rm -rf $(ls -A build | sed 's/^/build\\//')", ""),
        ("ls build | sed 's|^|build/|' | xargs rm -rf", ""),
        ("rm -rf $(ls -A | sed 's/^/.\\//')", "deny"),
        ("cd ~ && rm -rf $(ls | sed 's|^|./|')", "deny"),
        ("rm -rf $(ls ~ | sed 's|^|build/|')", "deny"),
        ("rm -rf $(ls build | sed 's/x/../')", "deny"),
        // A program's own file is no folder of the user's.
        ("chmod 000 \"$(which foo)\"", ""),
        ("rm -rf \"$(which foo)\"", ""),
        // It prints nothing where there is no such program: all below it is the root's.
        ("rm -rf \"$(which foo)\"/*", "deny"),
        ("rm -rf \"$(which foo)/Documents\"", "deny"),
        ("chmod -R 000 \"$(which foo)/\"", "deny"),
        ("chown -R nobody \"$(which foo)/\"", "deny"),
        // The shell finds what the pattern matches before `ls` runs.
        ("ls -d ~/D* | xargs chmod 000", "deny"),
    ]);
}

/// All that `git ls-files` lists is asked about as a `git clean` is: what was never committed is lost.
#[test]
fn what_git_lists_is_deleted_as_git_clean_would() {
    let w = World::new("git-files");
    let mut wrong = Vec::new();
    for (tier, headless, want) in [
        (Tier::Relaxed, false, "ask"),
        (Tier::Medium, false, "deny"),
        (Tier::High, false, "deny"),
        (Tier::Relaxed, true, "deny"),
    ] {
        for (command, listed) in [
            (
                "git ls-files --others --exclude-standard | xargs rm -rf",
                true,
            ),
            ("git ls-files -o -z | xargs -0 rm -rf", true),
            ("rm -rf $(git ls-files)", true),
            ("rm -rf $(git ls-files -x '*.log' -o .)", true),
            ("rm -rf $(git ls-files --others build)", false),
            ("git ls-files '*.orig' | xargs rm -rf", false),
            ("git ls-files -o --exclude-standard | xargs rm -f", false),
            ("git ls-files -d | xargs rm -rf", false),
        ] {
            let want = if listed { want } else { "" };
            let (got, why) = w.decides(command, tier, headless);
            if got != want {
                wrong.push(format!(
                    "{tier:?} headless={headless} want {want:?}, got {got:?}: {command}\n    {why}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

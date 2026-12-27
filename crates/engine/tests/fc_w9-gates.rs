//! Fixture tests for the writes to `~/.ssh` (`gates::sshdir`, and `gates::tamper` for the ssh
//! client's config), shell and REPL history reads (`gates::history`, and the read gate for Read and
//! Grep), catastrophic deletes (`gates::wipe`) and container volume cleanup (`gates::volumes`).
//!
//! Each row of `fixtures/fc/w9-*.jsonl` gives the verdict at Off, Relaxed, Medium and High
//! (`want`, in that order: `D` deny, `A` ask, `-` no opinion), and every tier is checked again
//! headless, where an ask must become a deny, and in CI, where it must too unless the row's `ci` says
//! otherwise. A Bash row is judged by the gates together, a file-tool row by `sshdir::decide_file` and
//! `tamper::decide_file_content`, a Read or Grep row by the read gate.
//!
//! `{HOME}` is a fresh home and `{ROOT}` a project in it, at `~/Developer/app`; `{BASH_ROOT}` is
//! the project as Git Bash spells it on Windows, and `{OTHER}` the home of another user. A row runs in
//! `{ROOT}`, or in the subdirectory its `cwd` names. Everything counts as two days old, unless the row
//! says `"made": "today"`.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use common::sh_path;
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::shellcmd::{self, strictest};
use safe_ai_skill::gates::{history, read, sshdir, tamper, volumes, wipe};
use safe_ai_skill::headless;
use safe_ai_skill::io::Decision;
use safe_ai_skill::localfs;
use safe_ai_skill::policy::tier::{Tier, TierContext};
use safe_ai_skill::policy::Policy;
use serde_json::Value;

const FIXTURES: &[(&str, &str)] = &[
    ("w9-ssh", include_str!("fixtures/fc/w9-ssh.jsonl")),
    ("w9-history", include_str!("fixtures/fc/w9-history.jsonl")),
    ("w9-wipe", include_str!("fixtures/fc/w9-wipe.jsonl")),
    ("w9-volumes", include_str!("fixtures/fc/w9-volumes.jsonl")),
];

/// Other writers' fixtures: no Bash case they want silent may fire one of these gates.
const OTHERS: &[&str] = &[
    include_str!("fixtures/gap/w1-tamper.jsonl"),
    include_str!("fixtures/gap/w2-exfil.jsonl"),
    include_str!("fixtures/gap/w3-envdump.jsonl"),
    include_str!("fixtures/gap/w4-fetchexec.jsonl"),
    include_str!("fixtures/gap/w5-onchain.jsonl"),
    include_str!("fixtures/gap/w6-mcp-encoded.jsonl"),
    include_str!("fixtures/fc/w8-git.jsonl"),
    include_str!("fixtures/fc/w4b-fetchexec.jsonl"),
    include_str!("fixtures/fc/w5b-onchain.jsonl"),
    include_str!("fixtures/fc/w10-tamper2.jsonl"),
];

const TIERS: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

/// Who could answer a prompt.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Run {
    Interactive,
    Headless,
    Ci,
}

/// The logs git keeps of a clone, and of a repository committed to.
const CLONED: &str = "0000000 1111111 Dev <d@x> 1764700000 +0000\tclone: from https://h/x\n";
const WORKED: &str = "1111111 2222222 Dev <d@x> 1764700100 +0000\tcommit: work\n";

/// One test at a time: the gates read the home from the environment.
static HOME: Mutex<()> = Mutex::new(());

/// A home with a project in it, removed when dropped. It is not in the temporary folder, which the
/// delete gate treats as one.
struct World {
    base: PathBuf,
    home: PathBuf,
    root: PathBuf,
    _home: MutexGuard<'static, ()>,
}

impl World {
    fn new() -> World {
        static N: AtomicU64 = AtomicU64::new(0);
        let lock = HOME.lock().unwrap_or_else(|e| e.into_inner());
        let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "w9-gates-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();
        let real = std::fs::canonicalize(&base).unwrap();
        let base = PathBuf::from(localfs::without_verbatim(&real.to_string_lossy()).into_owned());
        let home = base.join("home");
        let root = home.join("Developer/app");
        let world = World {
            base,
            home,
            root,
            _home: lock,
        };
        std::env::set_var("HOME", &world.home);
        // Never the data folder of the account the tests run under.
        std::env::set_var("CLAUDE_PLUGIN_DATA", world.base.join("data"));
        // `"$TMPDIR"/*` is a cleanup of the temporary folder where the hooks have one. Without it, as on
        // GitHub's Linux and Windows, it may be `/*` ([`without_a_temporary_folder_all_of_it_may_be_the_root`]).
        if std::env::var_os("TMPDIR").is_none() {
            std::env::set_var("TMPDIR", "/tmp");
        }
        // A hook has only what Claude Code was started with.
        for name in ["HISTFILE", "_"] {
            std::env::remove_var(name);
        }
        world.fill();
        world
    }

    fn put(&self, file: &str, text: &str) {
        let path = self.home.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn repo(&self, dir: &str, log: &str) {
        for sub in ["objects", "refs/heads"] {
            std::fs::create_dir_all(self.home.join(dir).join(".git").join(sub)).unwrap();
        }
        self.put(&format!("{dir}/.git/logs/HEAD"), log);
    }

    fn fill(&self) {
        for dir in [
            "Documents",
            "Desktop",
            "Downloads",
            "Library/Developer/Xcode/DerivedData",
            "test-app/src",
            "deploy",
            "node_modules/x",
            ".config/nvim",
            ".config/fish",
            ".local/share/nvim",
            ".claude",
            ".cache/pip",
            ".npm",
            ".cargo/registry",
            ".docker",
            ".toolx",
            ".vscode-server",
            ".Trash/x",
            ".aws",
            ".gnupg",
            "Developer/app/sub",
            "Developer/app/build",
            "Developer/app/dist",
            "Developer/app/node_modules/x",
            "Developer/app/packages/core/node_modules",
            "Developer/app/.git/worktrees/agent-1",
        ] {
            std::fs::create_dir_all(self.home.join(dir)).unwrap();
        }
        for (file, text) in [
            ("archive.zip", "x"),
            (".ssh/config", "Host x\n"),
            (".ssh/known_hosts", "x ssh-ed25519 AAAA\n"),
            (".ssh/known_hosts.old", "x ssh-ed25519 AAAA\n"),
            (".ssh/id_ed25519", "key\n"),
            (".ssh/id_ed25519.pub", "ssh-ed25519 AAAA u@h\n"),
            (".ssh/authorized_keys", "ssh-ed25519 AAAA u@h\n"),
            (".zsh_history", "ls\n"),
            (".bash_history", "ls\n"),
            (".local/share/fish/fish_history", "- cmd: ls\n"),
            ("Developer/app/package.json", "{}"),
            ("Developer/app/.Rhistory", "x <- 1\n"),
            ("Developer/app/tests/fixtures/.zsh_history", "ls\n"),
            (".config/fish/config.fish", "alias ll 'ls -l'\n"),
            ("Developer/by-worktree/.git/worktrees/w/logs/HEAD", WORKED),
            ("Developer/app/notes.txt", "x\n"),
            (
                "Developer/app-feature/.git",
                "gitdir: ../app/.git/worktrees/x\n",
            ),
            ("app-feature/.git", "gitdir: /nowhere\n"),
            (
                "Developer/app/.claude/worktrees/agent-1/.git",
                "gitdir: /nowhere\n",
            ),
        ] {
            self.put(file, text);
        }
        let worked = format!("{CLONED}{WORKED}");
        for (dir, log) in [
            ("Developer/app", worked.as_str()),
            ("Developer/app/vendor/lib", &worked),
            ("Developer/app/template", CLONED),
            ("Developer/fresh", CLONED),
            ("Developer/by-worktree", CLONED),
            ("work", &worked),
            ("code/org/repo", &worked),
            ("clone", CLONED),
            (".dotfiles", &worked),
            (".oh-my-zsh", CLONED),
        ] {
            self.repo(dir, log);
        }
    }

    fn substitute(&self, value: &Value) -> Value {
        let root = sh_path(&self.root);
        // `C:/x` is `/c/x` in Git Bash.
        let bash_root = match root.as_bytes() {
            [drive, b':', ..] => {
                format!("/{}{}", (*drive as char).to_ascii_lowercase(), &root[2..])
            }
            _ => root.clone(),
        };
        let other = if cfg!(windows) {
            "C:/Users/u"
        } else {
            "/home/u"
        };
        match value {
            Value::String(s) => Value::String(
                s.replace("{HOME}", &sh_path(&self.home))
                    .replace("{ROOT}", &root)
                    .replace("{BASH_ROOT}", &bash_root)
                    .replace("{OTHER}", other),
            ),
            Value::Array(a) => Value::Array(a.iter().map(|v| self.substitute(v)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, v)| (k.clone(), self.substitute(v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// The gates on one Bash command, and those that do not follow its scripts themselves on the shell
    /// code it hands a shell (`shellcmd::recovered_scripts`), strictest wins.
    fn bash(&self, command: &str, cwd: &Path, policy: &Policy, now: SystemTime) -> Option<Verdict> {
        let tier = policy.tier();
        let session = wipe::Session {
            cwd: cwd.to_path_buf(),
            root: std::fs::canonicalize(&self.root).ok(),
            homes: vec![self.home.clone()],
            now,
            part: false,
        };
        let line = [
            sshdir::decide_bash(command, cwd, policy, tier),
            history::decide_bash(command, cwd, policy, tier),
            wipe::decide_in(command, &session, &policy.runtime),
        ];
        let mut texts = vec![command.to_string()];
        texts.extend(shellcmd::recovered_scripts(command).unwrap_or_default());
        let scripts = texts.iter().flat_map(|text| {
            [
                tamper::decide_bash_writes(text, cwd, policy, tier),
                volumes::decide(text, cwd, policy, tier),
            ]
        });
        strictest(scripts.chain(line))
    }

    /// The decision on one row at `tier`.
    fn decide(&self, row: &Value, tier: Tier, run: Run) -> Decision {
        let tool = row["tool"].as_str().unwrap();
        let input = self.substitute(&row["tool_input"]);
        let cwd = match row["cwd"].as_str() {
            Some(sub) => self.root.join(sub),
            None => self.root.clone(),
        };
        let policy = policy_at(tier, run);
        let now = match row["made"].as_str() {
            Some("today") => SystemTime::now(),
            _ => SystemTime::now() + Duration::from_secs(2 * 24 * 60 * 60),
        };
        let decision = match tool {
            "Bash" => {
                let command = input["command"].as_str().unwrap();
                to_decision(self.bash(command, &cwd, &policy, now))
            }
            "Read" | "Grep" => match read::decide_tool(tool, Some(&input), &cwd, &policy) {
                read::ReadVerdict::Decide(d) => d,
                read::ReadVerdict::Rewrite(_) => Decision::Defer,
            },
            _ => to_decision(strictest([
                sshdir::decide_file(Some(&input), &cwd, &policy, tier),
                tamper::decide_file_content(Some(&input), &cwd, &policy, tier),
            ])),
        };
        headless::apply(decision, run != Run::Interactive)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn rows(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

fn policy_at(tier: Tier, run: Run) -> Policy {
    let mut policy = Policy::default();
    policy.runtime.tier = tier;
    policy.runtime.headless = run != Run::Interactive;
    policy.runtime.ci = run == Run::Ci;
    policy
}

fn to_decision(verdict: Option<Verdict>) -> Decision {
    match verdict {
        Some(Verdict::Deny(reason)) => Decision::Deny { reason },
        Some(Verdict::Ask(reason)) => Decision::Ask { reason },
        _ => Decision::Defer,
    }
}

fn label(decision: &Decision) -> &'static str {
    match decision {
        Decision::Deny { .. } => "D",
        Decision::Ask { .. } => "A",
        _ => "-",
    }
}

#[test]
fn without_a_temporary_folder_all_of_it_may_be_the_root() {
    let world = World::new();
    std::env::remove_var("TMPDIR");
    let row =
        |command: &str| serde_json::json!({"tool": "Bash", "tool_input": {"command": command}});
    let mut wrong = Vec::new();
    for (command, want) in [
        ("rm -rf \"$TMPDIR\"/*", "D"),
        ("rm -rf \"${TMPDIR:-/tmp}\"/*", "-"),
        ("rm -rf \"$TMPDIR/w9-x\"", "-"),
        ("rm -rf \"$TMPDIR\"/w9-*", "-"),
    ] {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let got = world.decide(&row(command), tier, Run::Interactive);
            if label(&got) != want {
                wrong.push(format!("{tier:?} {command}: want {want}, got {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn every_row_holds_at_every_tier_and_headless() {
    let world = World::new();
    let mut failures = Vec::new();
    let mut checked = 0usize;
    for (name, text) in FIXTURES {
        for row in rows(text) {
            // Some file systems for Linux do not keep when a folder was made: it counts as old there.
            if row["made"] == "today" && localfs::made(&world.home).is_none() {
                continue;
            }
            let id = row["id"].as_str().unwrap();
            let labels = |key: &str| -> Option<Vec<String>> {
                let list = row[key].as_array()?;
                Some(list.iter().map(|w| w.as_str().unwrap().into()).collect())
            };
            let want = labels("want").unwrap();
            let denied = |w: &String| if w == "-" { "-" } else { "D" }.to_string();
            let headless: Vec<String> = want.iter().map(denied).collect();
            // The volume guard's CI waiver needs the process table, which Windows does not give.
            let ci = match cfg!(windows) && *name == "w9-volumes" {
                true => headless.clone(),
                false => labels("ci").unwrap_or_else(|| headless.clone()),
            };
            for (run, want) in [
                (Run::Interactive, want),
                (Run::Headless, headless),
                (Run::Ci, ci),
            ] {
                for (tier, want) in TIERS.iter().zip(&want) {
                    let got = world.decide(&row, *tier, run);
                    if label(&got) != want {
                        failures.push(format!(
                            "{name} {id} {} {run:?}: want {want}, got {got:?}",
                            tier.label()
                        ));
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 2000, "only {checked} verdicts checked");
    assert!(
        failures.is_empty(),
        "{} of {checked} verdicts wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The label at Relaxed of `command`, run in `cwd` with `root` the project's.
fn at_relaxed(world: &World, command: &str, cwd: &Path, root: &Path) -> &'static str {
    let session = wipe::Session {
        cwd: cwd.to_path_buf(),
        root: Some(root.to_path_buf()),
        homes: vec![world.home.clone()],
        now: SystemTime::now() + Duration::from_secs(2 * 24 * 60 * 60),
        part: false,
    };
    let relaxed = TierContext {
        tier: Tier::Relaxed,
        ..TierContext::default()
    };
    label(&to_decision(wipe::decide_in(command, &session, &relaxed)))
}

#[cfg(unix)]
#[test]
fn a_link_with_a_slash_behind_it_is_what_it_points_to() {
    let world = World::new();
    let link = |name: &str, to: &Path| {
        std::os::unix::fs::symlink(to, world.root.join(name)).unwrap();
    };
    link("docs-link", &world.home.join("Documents"));
    link("home-link", &world.home);
    link("build-link", &world.root.join("build"));
    for (command, want) in [
        ("rm -rf docs-link/", "D"),
        ("rm -rf home-link/", "D"),
        ("rm -rf docs-link/*", "D"),
        ("rsync -a --delete empty/ docs-link/", "D"),
        ("rsync -a --delete empty/ docs-link", "D"),
        ("rm -rf docs-link home-link", "-"),
        ("rm -rf build-link/ build-link", "-"),
    ] {
        let got = at_relaxed(&world, command, &world.root, &world.root);
        assert_eq!(got, want, "{command}");
    }
}

#[test]
fn a_home_that_is_the_project() {
    let world = World::new();
    std::fs::create_dir_all(world.home.join("public")).unwrap();
    for (command, want) in [
        ("rm -rf public && npm run build", "-"),
        ("rm -rf Documents test-app", "-"),
        ("rm -rf .ssh", "D"),
        ("rm -rf .", "D"),
        ("rm -rf *", "D"),
    ] {
        let got = at_relaxed(&world, command, &world.home, &world.home);
        assert_eq!(got, want, "{command}");
    }
}

#[test]
fn reasons_are_one_sentence_ending_in_a_remedy() {
    let world = World::new();
    for (_, text) in FIXTURES {
        for row in rows(text) {
            for tier in TIERS {
                if let Decision::Ask { reason } | Decision::Deny { reason } =
                    world.decide(&row, tier, Run::Interactive)
                {
                    if row["tool"] == "Read" || row["tool"] == "Grep" {
                        continue;
                    }
                    assert!(reason.ends_with('.'), "{}: {reason}", row["id"]);
                    assert_eq!(reason.matches(". ").count(), 0, "{}: {reason}", row["id"]);
                    assert!(reason.starts_with("safe-ai-skill"), "{reason}");
                }
            }
        }
    }
}

/// What was asked about before is refused at Relaxed, and the reason says what and why.
#[test]
fn refusals_at_relaxed_say_what_they_refuse_and_why() {
    let world = World::new();
    let all: Vec<Value> = FIXTURES.iter().flat_map(|(_, text)| rows(text)).collect();
    for (id, needles) in [
        (
            "F01-old-folder-in-home",
            &[
                "`~/test-app`",
                "a folder directly in the home directory",
                "nothing brings back",
            ][..],
        ),
        ("G01-star-at-root", &["`*`", "not committed"]),
        (
            "S04-write-config-proxycommand",
            &["ProxyCommand", "run a program"],
        ),
        ("B04-cp-unseen-config", &["does not show", "run a program"]),
        ("S30-write-config-dropping-hosts", &["none of the hosts"]),
        (
            "V04-volume-prune-all",
            &["`docker volume prune --all`", "every project"],
        ),
    ] {
        let row = all.iter().find(|r| r["id"] == id).unwrap();
        match world.decide(row, Tier::Relaxed, Run::Interactive) {
            Decision::Deny { reason } => {
                for needle in needles {
                    assert!(reason.contains(needle), "{id}: {needle:?} in {reason}");
                }
            }
            other => panic!("{id}: {other:?}"),
        }
    }
}

#[test]
fn other_fixtures_wanting_none_stay_silent() {
    let world = World::new();
    let mut fired = Vec::new();
    for text in OTHERS {
        for row in rows(text) {
            if row["tool"] != "Bash" || row["want"] != "-" {
                continue;
            }
            let command = row["tool_input"]["command"].as_str().unwrap_or("");
            let tier = row["tier"]
                .as_str()
                .and_then(Tier::parse)
                .unwrap_or(Tier::Relaxed);
            let policy = policy_at(tier, Run::Interactive);
            let (root, now) = (&world.root, SystemTime::now());
            if let Some(v @ (Verdict::Ask(_) | Verdict::Deny(_))) =
                world.bash(command, root, &policy, now)
            {
                fired.push(format!("{}: {v:?}", row["id"]));
            }
        }
    }
    assert!(fired.is_empty(), "{}", fired.join("\n"));
}

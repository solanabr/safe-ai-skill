//! A settings change that turns one copy of safe-ai-skill off, as the duplicate-install notice
//! advises (`claude plugin disable <name>@<marketplace> --scope local`, then a restart).
//! - The copy whose hooks run this session is the one `CLAUDE_PLUGIN_ROOT` names: Claude Code's
//!   plugin cache folder `cache/<marketplace>/<plugin>/<version>`, its id and version read from
//!   that path, not from `installed_plugins.json`.
//! - Another copy may go when that running copy stays on, at the same version or newer. The
//!   version of the copy that goes comes from its own install folder in the cache, which holds
//!   `hooks/hooks.json`; the list only says it is installed for the project.
//! - The running copy turned off is kept out of the session, with a reason that says the change
//!   takes effect when Claude Code restarts, when another copy stays on at its version or newer;
//!   the file keeps the change.
//! - Anything else stays refused as a switch that turns protection off: the newer copy, the only
//!   copy, both, a root or a folder of another shape, a folder without hooks, a list that gives
//!   the running copy's folder to another id. Off is unchanged.
//!
//! Needs a trusted data dir in a temp home: `test-hooks` builds only.
#![cfg(feature = "test-hooks")]

mod common;

use std::path::PathBuf;

use common::{Invocation, TempDir, Tier};
use serde_json::{json, Value};

const STBR: &str = "safe-ai-skill@stbr";
const OWN: &str = "safe-ai-skill@safe-ai-skill";

/// A copy: its id, the name of its version folder in the cache, and whether that holds hooks.
type Installed<'a> = (&'a str, &'a str, bool);

struct World {
    home: TempDir,
    data: TempDir,
    proj: TempDir,
}

/// What the guard answered: `None` when it let the change in, else its reason.
type Answer = Option<String>;

impl World {
    /// A project with the copies `installed`, at user scope, in Claude Code's plugin cache, and
    /// the project's settings turning on `on`.
    fn new(tag: &str, installed: &[Installed], on: &[&str]) -> World {
        let w = World {
            home: TempDir::outside_home(&format!("{tag}-home")),
            data: TempDir::outside_home(&format!("{tag}-data")),
            proj: TempDir::outside_home(&format!("{tag}-proj")),
        };
        let plugins: serde_json::Map<String, Value> = installed
            .iter()
            .map(|(id, version, hooks)| {
                let path = w.install_path(id, version);
                std::fs::create_dir_all(path.join("hooks")).unwrap();
                if *hooks {
                    std::fs::write(path.join("hooks/hooks.json"), "{}").unwrap();
                }
                let record = json!({"scope": "user", "installPath": path, "version": version});
                (id.to_string(), json!([record]))
            })
            .collect();
        w.list(json!({"version": 2, "plugins": plugins}));
        std::fs::create_dir_all(w.proj.join(".claude")).unwrap();
        w.enable(on);
        w
    }

    fn list(&self, list: Value) {
        let path = self.home.join(".claude/plugins/installed_plugins.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, list.to_string()).unwrap();
    }

    fn enable(&self, on: &[&str]) {
        let enabled: serde_json::Map<String, Value> =
            on.iter().map(|id| (id.to_string(), json!(true))).collect();
        let project = json!({"enabledPlugins": enabled}).to_string();
        std::fs::write(self.proj.join(".claude/settings.json"), project).unwrap();
    }

    /// Where Claude Code keeps version `version` of the copy `id`.
    fn install_path(&self, id: &str, version: &str) -> PathBuf {
        let (plugin, market) = id.split_once('@').unwrap();
        self.home
            .join(".claude/plugins/cache")
            .join(market)
            .join(plugin)
            .join(version)
    }

    fn local(&self) -> PathBuf {
        self.proj.join(".claude/settings.local.json")
    }

    /// The guard at `tier` on the local settings file turning `off` off, in a session whose hooks
    /// run from `root` (`None`: no `CLAUDE_PLUGIN_ROOT`).
    fn answer(&self, tier: Tier, off: &[&str], root: Option<PathBuf>) -> Answer {
        let file = self.local();
        let disabled: serde_json::Map<String, Value> = off
            .iter()
            .map(|id| (id.to_string(), json!(false)))
            .collect();
        std::fs::write(&file, json!({"enabledPlugins": disabled}).to_string()).unwrap();
        let mut run = Invocation::new(&["gate-config"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(tier)
            // The guard reads the list from `$CLAUDE_CONFIG_DIR`, else from the user database's
            // home, never `$HOME`: the world's own config dir.
            .env(
                "CLAUDE_CONFIG_DIR",
                self.home.join(".claude").to_str().unwrap(),
            )
            .env(safe_ai_skill::firewall::sync::OPTION_ENV, "off");
        if let Some(root) = &root {
            run = run.env("CLAUDE_PLUGIN_ROOT", root.to_str().unwrap());
        }
        let run = run
            .stdin(
                json!({
                    "session_id": "copies",
                    "hook_event_name": "ConfigChange",
                    "source": "local_settings",
                    "file_path": file,
                    "cwd": self.proj.path(),
                })
                .to_string(),
            )
            .run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        match run.stdout.trim() {
            "" => None,
            out => {
                let v: Value = serde_json::from_str(out).unwrap();
                assert_eq!(v["decision"], "block", "{out}");
                Some(v["reason"].as_str().unwrap_or_default().to_string())
            }
        }
    }

    /// [`World::answer`] in a session that copy `id`, version `version`, runs.
    fn answer_in(&self, tier: Tier, off: &[&str], id: &str, version: &str) -> Answer {
        self.answer(tier, off, Some(self.install_path(id, version)))
    }
}

/// A reason that refuses the change as one that turns protection off.
fn turns_protection_off(answer: &Answer) -> bool {
    answer
        .as_deref()
        .is_some_and(|r| r.contains("which turns off protection"))
}

const BOTH: [Installed; 2] = [(STBR, "1.3.10", true), (OWN, "1.3.12", true)];

#[test]
fn a_copy_that_does_not_run_this_session_may_go() {
    let w = World::new("copies-older", &BOTH, &[STBR, OWN]);
    assert_eq!(w.answer_in(Tier::Relaxed, &[STBR], OWN, "1.3.12"), None);
    assert_eq!(w.answer_in(Tier::High, &[STBR], OWN, "1.3.12"), None);
    // The same version counts as well.
    let same = [(STBR, "1.3.12", true), (OWN, "1.3.12", true)];
    let w = World::new("copies-same", &same, &[STBR, OWN]);
    assert_eq!(w.answer_in(Tier::Relaxed, &[OWN], STBR, "1.3.12"), None);
}

#[test]
fn the_copy_that_runs_this_session_waits_for_a_restart() {
    let w = World::new("copies-running", &BOTH, &[STBR, OWN]);
    let answer = w.answer_in(Tier::Relaxed, &[STBR], STBR, "1.3.10");
    let reason = answer.clone().expect("kept out of the session");
    assert!(
        reason.contains("takes effect when Claude Code restarts"),
        "{reason}"
    );
    assert!(reason.contains(STBR) && reason.contains(OWN), "{reason}");
    assert!(!turns_protection_off(&answer), "{reason}");
    // The block leaves the change in its file, for Claude Code to take when it starts.
    let kept = std::fs::read_to_string(w.local()).unwrap();
    let kept: Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(kept["enabledPlugins"][STBR], json!(false), "{kept}");
}

#[test]
fn the_newer_copy_or_the_only_one_stays_refused() {
    let w = World::new("copies-newer", &BOTH, &[STBR, OWN]);
    let newer = w.answer_in(Tier::Relaxed, &[OWN], STBR, "1.3.10");
    assert!(
        turns_protection_off(&newer),
        "the newer copy, the older running: {newer:?}"
    );
    let both = w.answer_in(Tier::Relaxed, &[STBR, OWN], STBR, "1.3.10");
    assert!(turns_protection_off(&both), "both copies: {both:?}");
    let w = World::new("copies-only", &[(OWN, "1.3.12", true)], &[OWN]);
    let only = w.answer_in(Tier::Relaxed, &[OWN], OWN, "1.3.12");
    assert!(turns_protection_off(&only), "the only copy: {only:?}");
    // The running copy is installed but not on.
    let w = World::new("copies-running-off", &BOTH, &[STBR]);
    let alone = w.answer_in(Tier::Relaxed, &[STBR], OWN, "1.3.12");
    assert!(
        turns_protection_off(&alone),
        "the running copy is off: {alone:?}"
    );
}

#[test]
fn a_running_copy_or_a_folder_that_is_not_known_stays_refused() {
    let w = World::new("copies-unknown-root", &BOTH, &[STBR, OWN]);
    let unset = w.answer(Tier::Relaxed, &[STBR], None);
    assert!(
        turns_protection_off(&unset),
        "no CLAUDE_PLUGIN_ROOT: {unset:?}"
    );
    let foreign = w.answer_in(Tier::Relaxed, &[STBR], "safe-ai-skill@other", "9.9.9");
    assert!(
        turns_protection_off(&foreign),
        "a root of no copy: {foreign:?}"
    );
    let shape = w.answer(Tier::Relaxed, &[STBR], Some(w.home.join("plugin")));
    assert!(
        turns_protection_off(&shape),
        "a root outside the cache: {shape:?}"
    );
    for (tag, installed, running) in [
        (
            "copies-no-hooks",
            [(STBR, "1.3.10", false), (OWN, "1.3.12", true)],
            "1.3.12",
        ),
        (
            "copies-word",
            [(STBR, "main", true), (OWN, "1.3.12", true)],
            "1.3.12",
        ),
        (
            "copies-running-word",
            [(STBR, "1.3.10", true), (OWN, "main", true)],
            "main",
        ),
    ] {
        let w = World::new(tag, &installed, &[STBR, OWN]);
        let answer = w.answer_in(Tier::Relaxed, &[STBR], OWN, running);
        assert!(turns_protection_off(&answer), "{tag}: {answer:?}");
    }
}

/// The list moves the running copy's record elsewhere and gives its folder to a made-up newer copy
/// that is on.
#[test]
fn a_list_that_gives_the_running_copys_folder_to_another_id_changes_nothing() {
    let w = World::new("copies-forged", &[(STBR, "1.3.10", true)], &[STBR]);
    let root = w.install_path(STBR, "1.3.10");
    let elsewhere = w.home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let fake = "safe-ai-skill@x";
    w.list(json!({"version": 2, "plugins": {
        STBR: [{"scope": "user", "installPath": elsewhere, "version": "1.3.10"}],
        fake: [{"scope": "user", "installPath": root, "version": "9.9.9"}],
    }}));
    w.enable(&[STBR, fake]);
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let answer = w.answer(tier, &[STBR], Some(root.clone()));
        assert!(turns_protection_off(&answer), "{tier:?}: {answer:?}");
    }
}

/// An id that spells the running copy's words is no running copy.
#[test]
fn the_restart_reason_is_not_taken_from_an_id() {
    let w = World::new("copies-spelled", &BOTH, &[STBR, OWN]);
    let spelled = "safe-ai-skill@x the copy of safe-ai-skill whose hooks run this session";
    let answer = w.answer_in(Tier::Relaxed, &[spelled], OWN, "1.3.12");
    assert!(turns_protection_off(&answer), "{answer:?}");
}

#[test]
fn off_is_unchanged() {
    let w = World::new("copies-off", &BOTH, &[STBR, OWN]);
    assert_eq!(w.answer_in(Tier::Off, &[STBR], OWN, "1.3.12"), None);
    assert_eq!(w.answer_in(Tier::Off, &[STBR], STBR, "1.3.10"), None);
    assert_eq!(w.answer(Tier::Off, &[OWN], None), None);
}

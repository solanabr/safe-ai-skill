//! The sandbox block safe-ai-skill owns in `.claude/settings.local.json`: written at session start
//! at every tier but Off, kept in line with the kit's tier file, put back when entries go missing,
//! and guarded against edits that weaken it.
//!
//! Library-level on temp projects. The hook wiring is driven end to end through the binary in
//! `hooks`, which needs a trusted data dir (`test-hooks` builds). Not on native Windows: Claude Code has no
//! sandbox there, and the hooks write no block.
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::firewall::asked::Asked;
use safe_ai_skill::firewall::sync::{self, Event, Input, SandboxOption};
use safe_ai_skill::firewall::{self, domain, json, rules, Command, Ctx, Outcome};
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::configchange;
use safe_ai_skill::gates::tamper::{self, ConfigHomes, StateDir};
use safe_ai_skill::policy::tier::{self, Tier};
use safe_ai_skill::{sandbox, statefile, tierstate};
use serde_json::{json as j, Value};

/// The tiers that write a block, by themselves.
const ON: [Tier; 3] = [Tier::Relaxed, Tier::Medium, Tier::High];

/// What a project whose shared settings turn the sandbox off has there.
const OFF: &str = r#"{"sandbox":{"enabled":false}}"#;

struct Env {
    _root: TempDir,
    home: PathBuf,
    project: PathBuf,
    data: DataDir,
}

impl Env {
    fn new(tag: &str) -> Env {
        let root = TempDir::outside_home(&format!("w15-{tag}"));
        // Spelled as the firewall spells it (no Windows verbatim prefix).
        let real = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
        let (home, project) = (real.join("home"), real.join("proj"));
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let data = std::fs::canonicalize(root.path()).unwrap().join("data");
        std::fs::create_dir_all(&data).unwrap();
        Env {
            _root: root,
            home,
            project,
            data: DataDir {
                path: data,
                trusted: true,
            },
        }
    }

    /// A kit project at `tier`, synced once as its first session start does.
    fn applied(tag: &str, tier: Tier) -> Env {
        let e = Env::new(&format!("{tag}-{}", tier.label()));
        e.kit_tier(tier);
        assert_eq!(e.first().applied, Some(tier), "{tag}");
        e
    }

    /// The first session start.
    fn first(&self) -> sync::Outcome {
        self.sync(Event::Startup)
    }

    /// Have the project's shared settings turn the sandbox off.
    fn shared_off(&self) {
        write(&self.project.join(".claude/settings.json"), OFF);
    }

    fn kit(&self, body: &str) {
        write(&self.project.join(tier::KIT_SECURITY), body);
    }

    fn kit_tier(&self, tier: Tier) {
        self.kit(&j!({ "tier": tier.label() }).to_string());
    }

    /// Select `tier` as the user's own, for every project.
    fn user_tier(&self, tier: Tier) {
        let change = tierstate::Change {
            project: None,
            tier: Some(tier),
            env_read: None,
            clear: false,
        };
        tierstate::apply(&self.data, &change, 900).unwrap();
    }

    fn asked(&self) -> Asked {
        firewall::asked_at(&self.data, &self.project, Some(&self.home))
    }

    /// The state file with this project's record.
    fn record_file(&self) -> String {
        firewall::record_file(&self.settings().to_string_lossy())
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            dir: &self.data,
            cwd: &self.project,
            effective: self.asked().tier(),
            home: Some(&self.home),
            now: 1_000,
            solana: true,
        }
    }

    fn input(&self, event: Event, option: SandboxOption) -> Input<'_> {
        let files = sandbox::settings_files_with(&self.project, None, Some(self.home.clone()));
        Input {
            ctx: self.ctx(),
            asked: self.asked(),
            option,
            event,
            session: None,
            sandbox_os: true,
            missing: None,
            declared: sandbox::declared_in(&files),
            interactive: &|| true,
            loss: None,
        }
    }

    fn sync(&self, event: Event) -> sync::Outcome {
        sync::run(&self.input(event, SandboxOption::Ask))
    }

    /// Joined part by part: the record is keyed by the path's own spelling.
    fn settings(&self) -> PathBuf {
        self.project.join(".claude").join("settings.local.json")
    }

    fn text(&self) -> String {
        std::fs::read_to_string(self.settings()).unwrap_or_default()
    }

    fn set_text(&self, text: &str) {
        write(&self.settings(), text);
    }

    fn doc(&self) -> json::Json {
        json::parse(&self.text()).unwrap()
    }

    fn list(&self, path: &str) -> Vec<String> {
        self.doc()
            .at(path)
            .map(|v| v.strings().into_iter().map(str::to_string).collect())
            .unwrap_or_default()
    }

    fn record(&self) -> Option<firewall::Record> {
        match statefile::load::<firewall::RecordFile>(&self.data, &self.record_file()) {
            statefile::Loaded::Valid(f) => f
                .targets
                .get(&self.settings().to_string_lossy().into_owned())
                .cloned(),
            _ => None,
        }
    }

    /// `firewall apply <tier>`, confirmed when it waits for the code.
    fn user_applies(&self, tier: Tier) {
        let apply = Command::Apply {
            tier: Some(tier),
            project: true,
            dry_run: false,
        };
        match firewall::run(&apply, &self.ctx()) {
            Outcome::Ok(_) => {}
            Outcome::Park { payload, .. } => self.confirm(&payload),
            other => panic!("{other:?}"),
        }
    }

    fn confirm(&self, payload: &Value) {
        firewall::apply_confirmed(&self.data, payload, Some(&self.home), true, 2_000).unwrap();
    }

    /// The gates' view of this project: its home, its project dir and its data dir.
    fn homes(&self) -> ConfigHomes {
        ConfigHomes {
            home: Some(self.home.clone()),
            config_dir: None,
            project_dir: Some(self.project.clone()),
            session_id: None,
            state: StateDir::At(self.data.clone()),
        }
    }

    fn file_tool(&self, input: &Value, tier: Tier) -> Option<Verdict> {
        tamper::decide_file_content_at(Some(input), &self.project, &self.homes(), tier)
    }

    fn bash(&self, command: &str, tier: Tier) -> Option<Verdict> {
        tamper::decide_bash_writes_at(command, &self.project, &self.homes(), tier)
    }

    /// Note what the settings files hold, as a session start does.
    fn session_starts(&self) {
        let homes = self.homes();
        configchange::record_baseline(None, "startup", Some(&self.project), &homes, &self.data);
    }

    fn config_change(&self, source: &str, file: &Path) -> Option<Verdict> {
        let payload = j!({
            "hook_event_name": "ConfigChange",
            "source": source,
            "file_path": file.to_string_lossy(),
            "cwd": self.project.to_string_lossy(),
        });
        configchange::decide_with(&payload, &self.homes(), &self.data)
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn denied(v: &Option<Verdict>) -> bool {
    matches!(v, Some(Verdict::Deny(_)))
}

/// What tells a tier's block from the one below it.
fn assert_block_of(e: &Env, tier: Tier) {
    let deny_read = e.list("sandbox.filesystem.denyRead");
    let has = |entry: &str| deny_read.iter().any(|d| d == entry);
    assert_eq!(
        e.doc().at("sandbox.enabled"),
        Some(&json::Json::Bool(true)),
        "{tier:?}"
    );
    assert!(has("~/.ssh"), "{tier:?}");
    assert!(has("~/.npmrc"), "{tier:?}");
    assert_eq!(
        has("~/.claude/history.jsonl"),
        tier >= Tier::Medium,
        "{tier:?}"
    );
    assert_eq!(has("~/"), tier == Tier::High, "{tier:?}");
    assert_eq!(
        !e.list("permissions.deny").is_empty(),
        tier == Tier::High,
        "{tier:?}"
    );
    assert_eq!(e.record().map(|r| r.tier), Some(tier));
}

/// `text` with the project's root masked, to compare blocks written for two projects.
fn masked(e: &Env) -> Value {
    masked_of(&e.text(), e)
}

// ---------------------------------------------------------------------------------------------
// First session, and the kit's tier file.
// ---------------------------------------------------------------------------------------------

#[test]
fn the_first_session_writes_the_kits_tier_at_every_tier_but_off() {
    for tier in Tier::ALL {
        let e = Env::new(&format!("first-{}", tier.label()));
        e.kit_tier(tier);
        let out = e.sync(Event::Startup);
        assert!(out.lowering.is_none(), "{tier:?}: {out:?}");
        assert_eq!(out.offer, None, "{tier:?}: {out:?}");
        if tier == Tier::Off {
            assert_eq!(out.applied, None);
            assert!(out.notes.is_empty(), "{out:?}");
            assert!(!e.settings().exists());
            assert!(!statefile::was_stored(&e.data, &e.record_file()));
            continue;
        }
        assert_eq!(out.applied, Some(tier));
        assert_block_of(&e, tier);
        let note = out.notes.join("\n");
        assert!(note.contains("turned on"), "{note}");
        assert!(note.contains(tier.label()), "{note}");
        assert!(note.contains("settings.local.json"), "{note}");
        // SAS's own tier is the kit's hint for this project only: nothing is stored for others.
        assert_eq!(
            tierstate::user_choice(&e.data, &e.project).tier,
            None,
            "a hook stores no tier"
        );

        let first = e.text();
        let again = e.sync(Event::Startup);
        assert_eq!(again.applied, None, "{tier:?}");
        assert!(again.notes.is_empty(), "{tier:?}: {again:?}");
        assert_eq!(e.text(), first);
    }
}

#[test]
fn both_forms_of_the_kits_tier_file_are_read() {
    for (body, want) in [
        (r#"{"tier":"relaxed","maintainer":true}"#, Tier::Relaxed),
        (r#"{"tier":"maintainer"}"#, Tier::Relaxed),
        (r#"{"declared":{"tier":"maintainer"}}"#, Tier::Relaxed),
        (
            r#"{"declared":{"tier":"medium"},"enforced":{"tier":"relaxed"}}"#,
            Tier::Medium,
        ),
        (r#"{"version":1,"tier":"HIGH"}"#, Tier::High),
    ] {
        let e = Env::new("forms");
        e.kit(body);
        assert_eq!(
            tier::kit_declared(&e.project),
            Some(tier::KitDeclared { tier: Some(want) }),
            "{body}"
        );
        let hints = tier::kit_hints(&e.project).unwrap();
        assert!(hints.iter().all(|h| h.tier.is_some()), "{body}: {hints:?}");
        assert_eq!(e.first().applied, Some(want), "{body}");
        assert_block_of(&e, want);
    }
    // A file that names no tier is a kit project whose tier is unknown: nothing to go by.
    for body in [r#"{"tier":"strongest"}"#, "{}", "[]", "not json"] {
        let e = Env::new("forms-bad");
        e.kit(body);
        assert_eq!(
            tier::kit_declared(&e.project),
            Some(tier::KitDeclared { tier: None }),
            "{body}"
        );
        // It is at the default tier, as anywhere.
        let out = e.sync(Event::Startup);
        assert_eq!(
            (out.applied, &out.offer),
            (Some(Tier::Relaxed), &None),
            "{body}"
        );
        assert_block_of(&e, Tier::Relaxed);
    }
    assert_eq!(tier::kit_declared(&Env::new("forms-none").project), None);
}

#[test]
fn hooks_write_nothing_where_they_must_not() {
    for tier in ON {
        let mut e = Env::new("untrusted");
        e.kit_tier(tier);
        e.data.trusted = false;
        let out = e.sync(Event::Startup);
        assert_eq!(out, sync::Outcome::default(), "untrusted data dir");
        assert!(!e.settings().exists());

        let e = Env::new("no-os-sandbox");
        e.kit_tier(tier);
        let out = sync::run(&Input {
            sandbox_os: false,
            ..e.input(Event::Startup, SandboxOption::On)
        });
        assert_eq!((out.applied, out.offer), (None, None));
        assert!(!e.settings().exists());

        // The home directory itself, where `.claude` is the user's own config dir.
        let e = Env::new("home");
        write(
            &e.home.join(tier::KIT_SECURITY),
            &j!({"tier": tier}).to_string(),
        );
        let ctx = Ctx {
            cwd: &e.home,
            effective: tier,
            ..e.ctx()
        };
        let out = sync::run(&Input {
            ctx,
            ..e.input(Event::Startup, SandboxOption::On)
        });
        assert_eq!(out, sync::Outcome::default(), "the home directory");
        assert!(!e.home.join(".claude/settings.local.json").exists());
    }
}

#[cfg(unix)]
#[test]
fn a_linked_claude_dir_is_reported_and_left_alone() {
    let e = Env::new("link");
    let elsewhere = e.home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, e.project.join(".claude")).unwrap();
    e.kit_tier(Tier::Medium);
    let out = e.sync(Event::Startup);
    assert_eq!(out.applied, None);
    assert!(out.notes.join("\n").contains("symlink"), "{out:?}");
    assert!(!elsewhere.join("settings.local.json").exists());
}

// ---------------------------------------------------------------------------------------------
// Live tier switches.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_raised_kit_tier_applies_at_once() {
    for from in Tier::ALL {
        for to in ON.into_iter().filter(|t| *t > from) {
            let e = Env::new(&format!("raise-{}-{}", from.label(), to.label()));
            e.kit_tier(from);
            e.first();
            e.kit_tier(to);
            let out = e.sync(Event::FileChanged);
            assert_eq!(out.applied, Some(to), "{from:?} -> {to:?}");
            assert!(out.lowering.is_none(), "{from:?} -> {to:?}");
            assert!(out.notes.join("\n").contains(to.label()), "{out:?}");
            assert_block_of(&e, to);
        }
    }
}

#[test]
fn a_lowered_kit_tier_waits_for_the_code() {
    for from in ON {
        for to in Tier::ALL.into_iter().filter(|t| *t < from) {
            let e = Env::applied(&format!("lower-{}", to.label()), from);
            let before = e.text();
            e.kit_tier(to);
            for event in [Event::FileChanged, Event::Startup] {
                let out = e.sync(event);
                assert_eq!(out.applied, None, "{from:?} -> {to:?}");
                assert_eq!(
                    e.text(),
                    before,
                    "{from:?} -> {to:?}: written before the code"
                );
                let low = out.lowering.expect("a lowering to confirm");
                let named = format!("firewall apply {} for this project (", to.label());
                assert!(low.summary.starts_with(&named), "{}", low.summary);
                // Only the block goes down: the user's own tier is not the kit's to change.
                assert_eq!(low.payload["projects"], j!([]), "{}", low.payload);
            }
            let low = e.sync(Event::FileChanged).lowering.unwrap();
            e.confirm(&low.payload);
            assert_eq!(tierstate::user_choice(&e.data, &e.project).tier, None);
            if to == Tier::Off {
                assert!(e.doc().at("sandbox").is_none(), "{}", e.text());
            } else {
                let fresh = Env::applied(&format!("lower-fresh-{}", to.label()), to);
                assert_eq!(masked(&e), masked(&fresh), "{from:?} -> {to:?}");
            }
            // Confirmed means settled: the next session has nothing to do or to say.
            let after = e.text();
            let next = e.sync(Event::Startup);
            assert_eq!((next.applied, &next.lowering), (None, &None), "{next:?}");
            assert!(next.notes.is_empty(), "{next:?}");
            assert_eq!(e.text(), after);
        }
    }
}

#[test]
fn the_users_own_tier_holds_the_block_up_when_the_kit_goes_lower() {
    for (own, kit) in [
        (Tier::Medium, Tier::Relaxed),
        (Tier::High, Tier::Relaxed),
        (Tier::High, Tier::Off),
    ] {
        let e = Env::new("own");
        e.user_tier(own);
        e.kit_tier(Tier::High);
        e.sync(Event::Startup);
        e.kit_tier(kit);
        let out = e.sync(Event::FileChanged);
        match out.lowering {
            None => assert_eq!(own, Tier::High),
            Some(low) => assert!(low.summary.contains(own.label()), "{}", low.summary),
        }
    }
}

#[test]
fn a_lower_tier_the_user_confirmed_is_kept_until_the_kits_rises() {
    for kit in [Tier::Relaxed, Tier::Medium, Tier::High] {
        for to in Tier::ALL.into_iter().filter(|t| *t < kit) {
            let e = Env::applied(&format!("kept-{}", to.label()), kit);
            e.user_applies(to);
            let after = e.text();
            for event in [Event::Startup, Event::FileChanged, Event::Resumed] {
                let out = e.sync(event);
                assert_eq!(
                    (out.applied, &out.lowering),
                    (None, &None),
                    "{kit:?}/{to:?}"
                );
                assert!(out.notes.is_empty(), "{kit:?}/{to:?}: {out:?}");
            }
            assert_eq!(e.text(), after, "{kit:?}/{to:?}");
            assert_eq!(e.record().map(|r| r.tier), Some(to));
        }
    }
    // Going part of the way back up is the user's choice as well.
    let e = Env::applied("kept-part", Tier::High);
    e.user_applies(Tier::Off);
    e.user_applies(Tier::Medium);
    assert_block_of(&e, Tier::Medium);
    assert_eq!(e.sync(Event::Startup).applied, None);
    assert_block_of(&e, Tier::Medium);

    let e = Env::applied("kept-rise", Tier::Medium);
    e.user_applies(Tier::Relaxed);
    e.kit_tier(Tier::High);
    assert_eq!(e.sync(Event::FileChanged).applied, Some(Tier::High));
    // A kit tier that went down and up again is a new choice, so it applies.
    let e = Env::applied("kept-again", Tier::High);
    e.user_applies(Tier::Relaxed);
    e.kit_tier(Tier::Medium);
    assert_eq!(e.sync(Event::FileChanged).applied, None);
    e.kit_tier(Tier::High);
    assert_eq!(e.sync(Event::FileChanged).applied, Some(Tier::High));
}

#[test]
fn the_hooks_watch_the_kits_tier_file_and_the_packs() {
    let e = Env::applied("watch", Tier::Relaxed);
    let security = e.project.join(tier::KIT_SECURITY);
    // The project's policy file may turn the Solana rules on too.
    let overlay = e.project.join(".safe-ai-skill").join("policy.yaml");
    let first = e.sync(Event::Resumed).watch;
    assert_eq!(first, [security.clone(), overlay]);
    pack(&e, "relaxed", "");
    let watch = e.sync(Event::Resumed).watch;
    for file in [
        security,
        e.project.join(".safe-ai-skill/packs/solana/MANIFEST"),
        e.project.join(".safe-ai-skill/packs/solana/sandbox.list"),
    ] {
        assert!(watch.contains(&file), "{}: {watch:?}", file.display());
    }
    assert!(watch.iter().all(|p| p.is_absolute()));
}

// A linked worktree shares the main checkout's settings file, on every platform but Windows.
#[cfg(not(windows))]
#[test]
fn a_linked_worktree_never_lowers_the_file_it_shares() {
    for from in [Tier::Medium, Tier::High] {
        let e = Env::new(&format!("worktree-{}", from.label()));
        e.kit_tier(from);
        let wt = worktree(&e);
        assert_eq!(e.sync(Event::Startup).applied, Some(from));
        let before = e.text();
        write(&wt.join(tier::KIT_SECURITY), r#"{"tier":"relaxed"}"#);
        let out = sync_in(&e, &wt);
        assert_eq!((out.applied, &out.lowering), (None, &None), "{out:?}");
        assert!(out.notes.is_empty(), "{out:?}");
        assert_eq!(e.text(), before);
    }
}

/// A linked worktree of `e`'s project, as `git worktree add` leaves both.
#[cfg(not(windows))]
fn worktree(e: &Env) -> PathBuf {
    let wt = e.project.with_file_name("wt");
    let entry = e.project.join(".git/worktrees/w");
    write(&e.project.join(".git/index"), "");
    write(&entry.join("commondir"), "../..\n");
    write(
        &entry.join("gitdir"),
        &format!("{}\n", wt.join(".git").display()),
    );
    write(&wt.join(".git"), &format!("gitdir: {}\n", entry.display()));
    wt
}

/// A session start in `dir`, with `e`'s home and data dir.
fn sync_in(e: &Env, dir: &Path) -> sync::Outcome {
    let asked = firewall::asked_at(&e.data, dir, Some(&e.home));
    let ctx = Ctx {
        cwd: dir,
        effective: asked.tier(),
        ..e.ctx()
    };
    sync::run(&Input {
        ctx,
        asked,
        ..e.input(Event::Startup, SandboxOption::Ask)
    })
}

// Where the file lives decides who may start a block in it: the main checkout, not its worktree. At
// the main checkout's own tier the block comes by itself, and the worktree's raises it.
#[cfg(not(windows))]
#[test]
fn a_worktree_starts_a_block_in_the_main_checkout_only_where_that_one_has_it() {
    for tier in ON {
        let e = Env::new("foreign");
        e.kit_tier(Tier::Off);
        let wt = worktree(&e);
        let kit = j!({ "tier": tier.label() }).to_string();
        write(&wt.join(tier::KIT_SECURITY), &kit);
        assert_eq!(sync_in(&e, &wt).applied, None, "{tier:?}");
        assert!(!e.settings().exists(), "{tier:?}");
        std::fs::remove_file(e.project.join(tier::KIT_SECURITY)).unwrap();
        assert_eq!(sync_in(&e, &wt).applied, Some(tier), "{tier:?}");
        assert_block_of(&e, tier);
        std::fs::remove_dir_all(e.project.join(".claude")).unwrap();
        // A `.git` file the other repository does not know makes no worktree of it.
        let here = e.project.with_file_name("here");
        let link = format!("gitdir: {}\n", e.project.join(".git/worktrees/w").display());
        write(&here.join(".git"), &link);
        write(&here.join(tier::KIT_SECURITY), &kit);
        assert_eq!(sync_in(&e, &here).applied, Some(tier));
        assert!(!e.project.join(".claude").exists(), "{tier:?}");
        assert!(here.join(".claude/settings.local.json").exists());
    }
}

// The kit's file in a home directory that is a repository is nobody's but the home's.
#[cfg(not(windows))]
#[test]
fn a_project_below_a_home_that_is_a_repository_has_its_own_kit_or_none() {
    for tier in [Tier::Medium, Tier::High] {
        let e = Env::new("homerepo");
        write(&e.home.join(".git/HEAD"), "ref: refs/heads/main\n");
        write(&e.home.join(tier::KIT_SECURITY), r#"{"tier":"high"}"#);
        let plain = e.home.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        // At the default tier, as anywhere.
        let out = sync_in(&e, &plain);
        assert_eq!(
            (out.applied, &out.offer),
            (Some(Tier::Relaxed), &None),
            "{out:?}"
        );
        let kit = e.home.join("kit");
        let body = j!({ "tier": tier.label() }).to_string();
        write(&kit.join(tier::KIT_SECURITY), &body);
        assert_eq!(sync_in(&e, &kit).applied, Some(tier));
        assert!(!e.home.join(".claude/settings.local.json").exists());
    }
}

#[test]
fn missing_linux_packages_are_named_with_the_install_command() {
    let missing = || {
        Some(sandbox::Missing {
            packages: vec!["bubblewrap", "socat"],
            install: "sudo apt-get install bubblewrap socat".to_string(),
        })
    };
    let start = |e: &Env, event: Event| {
        let out = sync::run(&Input {
            missing: missing(),
            ..e.input(event, SandboxOption::Ask)
        });
        out.notes.join("\n")
    };
    for tier in ON {
        // When the block is written, once in a project: it would come back at every start until they are there.
        let e = Env::new("packages");
        e.kit_tier(tier);
        let note = start(&e, Event::Startup);
        assert!(
            note.contains("sudo apt-get install bubblewrap socat"),
            "{tier:?}: {note}"
        );
        assert_eq!(
            note.contains("does not start"),
            tier == Tier::High,
            "{note}"
        );
        for event in [Event::Startup, Event::Resumed, Event::Startup] {
            assert_eq!(start(&e, event), "", "{tier:?}/{event:?}");
        }
        assert!(e.sync(Event::Startup).notes.is_empty(), "{tier:?}");
        // Also where the block was there before them.
        let e = Env::applied("packages-later", tier);
        let note = start(&e, Event::Startup);
        assert!(
            note.contains("sudo apt-get install bubblewrap socat"),
            "{tier:?}: {note}"
        );
        assert_eq!(start(&e, Event::Startup), "", "{tier:?}");
    }
    // Nobody read it in a run without a user: the next session says it.
    let e = Env::new("packages-unread");
    e.kit_tier(Tier::Medium);
    let unread = sync::run(&Input {
        missing: missing(),
        interactive: &|| false,
        ..e.input(Event::Startup, SandboxOption::Ask)
    });
    assert!(unread.notes.join("\n").contains("socat"), "{unread:?}");
    assert!(start(&e, Event::Startup).contains("socat"));
    assert_eq!(start(&e, Event::Startup), "");
}

#[test]
fn a_block_whose_data_dir_is_gone_is_taken_over() {
    for tier in ON {
        for option in [SandboxOption::Ask, SandboxOption::On] {
            let mut e = Env::applied("reinstall", tier);
            let before = e.text();
            // A reinstalled plugin starts with an empty data dir.
            let fresh = e.data.path.with_file_name("data2");
            std::fs::create_dir_all(&fresh).unwrap();
            e.data.path = fresh;
            let out = sync::run(&e.input(Event::Startup, option));
            assert_eq!(e.text(), before, "{tier:?}");
            assert_eq!((out.applied, &out.offer), (None, &None), "{out:?}");
            assert!(out.notes.is_empty(), "{out:?}");
            let rec = e.record().expect("taken over");
            assert_eq!(rec.tier, tier);
            assert!(firewall::check(&e.ctx()).drift.is_empty());
            // So it is still safe-ai-skill's to take away, with the code.
            e.kit_tier(Tier::Off);
            let low = e.sync(Event::FileChanged).lowering.expect("a lowering");
            e.confirm(&low.payload);
            assert!(e.doc().at("sandbox").is_none(), "{tier:?}: {}", e.text());
        }
    }
    // A user's own few rules are not a block: the block comes beside them, and they stay theirs.
    let e = Env::new("own-rules");
    let own = r#"{"sandbox":{"enabled":true,"filesystem":{"denyWrite":["~/.ssh","~/.aws"]}}}"#;
    e.set_text(own);
    assert_eq!(e.sync(Event::Startup).applied, Some(Tier::Relaxed));
    let rec = e.record().expect("a block of its own");
    let owned = rec.rule_ids.get("sandbox.filesystem.denyWrite");
    assert!(
        !owned.is_some_and(|o| o.contains(&"~/.ssh".to_string())),
        "{owned:?}"
    );
    e.user_applies(Tier::Off);
    let left: Value = serde_json::from_str(&e.text()).unwrap();
    assert_eq!(left, serde_json::from_str::<Value>(own).unwrap());
}

// ---------------------------------------------------------------------------------------------
// Self-heal.
// ---------------------------------------------------------------------------------------------

#[test]
fn missing_entries_come_back_at_every_tier_and_never_count_as_lowering() {
    for tier in ON {
        for event in [
            Event::Startup,
            Event::Resumed,
            Event::FileChanged,
            Event::SettingsChanged,
        ] {
            let e = Env::applied("heal", tier);
            let whole = e.text();
            // One entry, every sandbox setting, the whole file.
            let one = whole.replacen("        \"~/.ssh\",\n", "", 1);
            assert_ne!(one, whole);
            let mut no_sandbox: Value = serde_json::from_str(&whole).unwrap();
            no_sandbox.as_object_mut().unwrap().remove("sandbox");
            no_sandbox["model"] = j!("opus");
            for broken in [Some(one), Some(no_sandbox.to_string()), None] {
                match &broken {
                    Some(text) => e.set_text(text),
                    None => std::fs::remove_file(e.settings()).unwrap(),
                }
                let out = e.sync(event);
                assert_eq!(out.applied, Some(tier), "{event:?}: {broken:?}");
                assert!(out.lowering.is_none(), "{out:?}");
                assert!(out.notes.join("\n").contains("restored"), "{out:?}");
                assert_block_of(&e, tier);
                let keeps_model = broken.as_deref().is_some_and(|b| b.contains("opus"));
                assert_eq!(e.text().contains("opus"), keeps_model, "{}", e.text());
                assert!(firewall::check(&e.ctx()).drift.is_empty());
            }
        }
        // The record stays at its tier while a lowering waits: a heal restores that tier.
        let e = Env::applied("heal-above", tier);
        let whole = e.text();
        e.kit_tier(Tier::Off);
        std::fs::remove_file(e.settings()).unwrap();
        let out = e.sync(Event::Resumed);
        assert_eq!(e.text(), whole, "{tier:?}");
        assert!(out.lowering.is_some(), "{out:?}");
    }
}

/// Claude Code's `/sandbox` menu writes `sandbox.enabled: true` into the same file, so the user may
/// have part of the block before it comes. Those settings are never safe-ai-skill's to remove, and
/// the block needs them like any other.
#[test]
fn settings_the_user_already_had_are_guarded_and_restored_and_stay_theirs() {
    let own = concat!(
        r#"{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true,"#,
        r#""filesystem":{"denyRead":["~/.ssh"]}}}"#
    );
    for tier in ON {
        let set_up = || {
            let e = Env::new("theirs");
            e.set_text(own);
            e.kit_tier(tier);
            assert_eq!(e.first().applied, Some(tier));
            e.session_starts();
            e
        };
        let e = set_up();
        let whole = e.text();
        for gone in ["    \"enabled\": true,\n", "        \"~/.ssh\",\n"] {
            let without = whole.replacen(gone, "", 1);
            assert_ne!(without, whole, "{gone}");
            let write = j!({"file_path": e.settings(), "content": without});
            assert!(denied(&e.file_tool(&write, tier)), "{tier:?}: {gone}");
            e.set_text(&without);
            let v = e.config_change("local_settings", &e.settings());
            assert!(denied(&v), "{tier:?}: {gone}");
            assert_eq!(e.sync(Event::Resumed).applied, Some(tier), "{gone}");
            assert_block_of(&e, tier);
        }
        // A switch the user set and then took away again: the block's value is back.
        let e = set_up();
        let whole = e.text();
        e.set_text(&whole.replace("\"enabled\": true", "\"enabled\": false"));
        assert_eq!(e.sync(Event::Startup).applied, None);
        e.set_text(&whole.replacen("    \"enabled\": true,\n", "", 1));
        assert_eq!(e.sync(Event::Startup).applied, Some(tier));
        assert_block_of(&e, tier);
        // Taking the block away leaves what was theirs.
        let e = set_up();
        e.user_applies(Tier::Off);
        let left: Value = serde_json::from_str(&e.text()).unwrap();
        assert_eq!(left, serde_json::from_str::<Value>(own).unwrap());
    }
}

/// A kit project at Relaxed whose own settings turn the sandbox on gets the block, switch and all: when the kit's
/// settings stop turning it on, it stays on. An agent may not write a `false` there; one written by hand changes
/// nothing while the block's own file says `true`.
#[test]
fn at_relaxed_the_block_keeps_the_sandbox_on_where_the_kit_turned_it_on() {
    let on = r#"{"sandbox":{"enabled":true}}"#;
    let e = Env::new("relaxed-kit-on");
    let shared = e.project.join(".claude/settings.json");
    e.kit_tier(Tier::Relaxed);
    write(&shared, on);
    let out = e.sync(Event::Startup);
    assert_eq!(out.applied, Some(Tier::Relaxed), "{out:?}");
    assert_block_of(&e, Tier::Relaxed);
    assert!(e
        .list("sandbox.excludedCommands")
        .contains(&"docker *".to_string()));
    assert!(firewall::check(&e.ctx()).drift.is_empty());
    e.session_starts();
    let input = j!({"file_path": shared, "content": OFF});
    assert!(denied(&e.file_tool(&input, Tier::Relaxed)));
    write(&shared, OFF);
    assert_eq!(e.config_change("project_settings", &shared), None);
    write(&shared, "{}");
    for event in [Event::Startup, Event::Resumed, Event::FileChanged] {
        assert_eq!(e.sync(event).applied, None, "{event:?}");
    }
    assert_block_of(&e, Tier::Relaxed);
    // Its own switch is kept up like the rest of the block.
    let input = j!({"file_path": e.settings(), "content": e.text().replace("\"enabled\": true", "\"enabled\": false")});
    assert!(denied(&e.file_tool(&input, Tier::Relaxed)));
}

/// However the block came to Relaxed, it turns the sandbox on: the hooks, the command, the option at `on`, a lowering
/// the kit asked for and the user confirmed.
#[test]
fn at_relaxed_every_block_turns_the_sandbox_on() {
    let on = |e: &Env| e.doc().at("sandbox.enabled") == Some(&json::Json::Bool(true));
    let hooks = Env::applied("relaxed-hooks", Tier::Relaxed);
    let command = Env::new("relaxed-command");
    command.kit_tier(Tier::Relaxed);
    command.user_applies(Tier::Relaxed);
    let option = Env::new("relaxed-option");
    option.kit_tier(Tier::Relaxed);
    let out = sync::run(&option.input(Event::Startup, SandboxOption::On));
    assert!(out.notes.join("\n").contains("turned on"), "{out:?}");
    let lowered = Env::applied("relaxed-lowered", Tier::High);
    lowered.kit_tier(Tier::Relaxed);
    let low = lowered
        .sync(Event::FileChanged)
        .lowering
        .expect("a lowering");
    lowered.confirm(&low.payload);
    for e in [&hooks, &command, &option, &lowered] {
        assert!(on(e), "{}", e.text());
        for event in [Event::Startup, Event::Resumed] {
            assert_eq!(e.sync(event).applied, None, "{event:?}");
        }
        assert_block_of(e, Tier::Relaxed);
    }
}

/// A Relaxed block that an earlier build of this one wrote without the switch gets it at the next start, and nothing
/// else changes. Its record says that the user didn't turn the sandbox on: no longer a question.
#[test]
fn a_relaxed_block_from_before_without_the_switch_gets_it_at_the_next_start() {
    let e = Env::applied("before", Tier::Relaxed);
    let whole = e.text();
    let mut without: Value = serde_json::from_str(&whole).unwrap();
    without["sandbox"]
        .as_object_mut()
        .unwrap()
        .remove("enabled");
    e.set_text(&serde_json::to_string_pretty(&without).unwrap());
    let mut file: Value = match statefile::load(&e.data, &e.record_file()) {
        statefile::Loaded::Valid(f) => f,
        _ => panic!(),
    };
    for rec in file["targets"].as_object_mut().unwrap().values_mut() {
        rec["chosen"] = j!(false);
        rec["sha256"] = j!("0".repeat(64));
        rec["scalars"]
            .as_array_mut()
            .unwrap()
            .retain(|s| *s != rules::ENABLED);
    }
    statefile::store(&e.data, &e.record_file(), &file).unwrap();
    let out = e.sync(Event::Startup);
    assert_eq!(out.applied, Some(Tier::Relaxed), "{out:?}");
    assert!(out.lowering.is_none(), "{out:?}");
    assert!(out.notes.join("\n").contains("turned on"), "{out:?}");
    assert_eq!(
        serde_json::from_str::<Value>(&e.text()).unwrap(),
        serde_json::from_str::<Value>(&whole).unwrap()
    );
    assert!(e.sync(Event::Startup).notes.is_empty());
    assert!(firewall::check(&e.ctx()).drift.is_empty());
}

/// A `null` holds nothing of the user's, and the block goes in its place.
#[test]
fn a_null_where_the_block_goes_is_no_setting() {
    for text in [
        r#"{"sandbox":null}"#,
        r#"{"sandbox":{"filesystem":null},"env":null}"#,
    ] {
        let e = Env::new("null");
        e.set_text(text);
        e.kit_tier(Tier::Medium);
        let out = e.sync(Event::Startup);
        assert_eq!(out.applied, Some(Tier::Medium), "{text}");
        assert_block_of(&e, Tier::Medium);
        let notes = out.notes.join("\n");
        assert!(notes.contains("turned on"), "{text}: {notes}");
        assert!(!notes.contains("ignores"), "{text}: {notes}");
        assert!(firewall::check(&e.ctx()).drift.is_empty(), "{text}");
    }
}

/// No Sandbox in `/sandbox` is the way down: the plugin leaves it alone and says nothing more of it.
#[test]
fn the_users_own_switch_is_kept_and_not_talked_about() {
    for tier in ON {
        let e = Env::applied("held", tier);
        let off = e.text().replace("\"enabled\": true", "\"enabled\": false");
        e.set_text(&off);
        for _ in 0..2 {
            let out = e.sync(Event::Startup);
            assert_eq!(out.applied, None, "{tier:?}");
            assert_eq!(e.text(), off, "{tier:?}: the user's value is theirs");
            assert!(out.notes.is_empty(), "{tier:?}: {:?}", out.notes);
        }
    }
}

#[test]
fn an_older_rule_set_is_brought_up_to_date() {
    for tier in ON {
        let e = Env::applied("ruleset", tier);
        let mut file: firewall::RecordFile = match statefile::load(&e.data, &e.record_file()) {
            statefile::Loaded::Valid(f) => f,
            _ => panic!(),
        };
        for rec in file.targets.values_mut() {
            rec.rule_set_version = 2;
            rec.sha256 = String::new();
        }
        statefile::store(&e.data, &e.record_file(), &file).unwrap();
        let before = e.text();
        let out = e.sync(Event::Resumed);
        assert!(out.lowering.is_none());
        assert_eq!(e.text(), before, "same rules, same bytes");
        assert_eq!(
            e.record().map(|r| r.rule_set_version),
            Some(rules::RULE_SET_VERSION)
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Git hygiene.
// ---------------------------------------------------------------------------------------------

// On Windows Claude Code keeps the file in the starting directory, not at the repository root,
// so the firewall knows no `.git` to write an exclude line in.
#[cfg(not(windows))]
#[test]
fn a_file_safe_ai_skill_creates_is_kept_out_of_git() {
    const LINE: &str = "/.claude/settings.local.json";
    let lines = |p: &Path| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .filter(|l| *l == LINE)
            .count()
    };
    for tier in ON {
        let e = Env::new("exclude");
        let exclude = e.project.join(".git/info/exclude");
        write(&exclude, "# a comment\n*.log");
        e.kit_tier(tier);
        e.first();
        assert_eq!(lines(&exclude), 1, "{tier:?}");
        assert!(std::fs::read_to_string(&exclude)
            .unwrap()
            .starts_with("# a comment\n*.log\n"));
        std::fs::remove_file(e.settings()).unwrap();
        e.sync(Event::Resumed);
        assert_eq!(lines(&exclude), 1, "{tier:?}: added once");

        // No info dir yet.
        let e = Env::new("exclude-new");
        std::fs::create_dir_all(e.project.join(".git")).unwrap();
        e.kit_tier(tier);
        e.first();
        assert_eq!(lines(&e.project.join(".git/info/exclude")), 1, "{tier:?}");

        // With the block in it, a file that was there already names the user's folders too.
        let e = Env::new("exclude-theirs");
        std::fs::create_dir_all(e.project.join(".git")).unwrap();
        e.set_text("{}\n");
        e.kit_tier(tier);
        e.first();
        assert_block_of(&e, tier);
        assert_eq!(lines(&e.project.join(".git/info/exclude")), 1, "{tier:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Projects without the kit.
// ---------------------------------------------------------------------------------------------

#[test]
fn without_the_kit_every_tier_but_off_turns_it_on_unless_the_option_says_off() {
    for own in Tier::ALL {
        for event in [Event::Startup, Event::Resumed, Event::FileChanged] {
            for option in [SandboxOption::Ask, SandboxOption::Off] {
                let e = Env::new("plain");
                e.user_tier(own);
                let out = sync::run(&e.input(event, option));
                assert!(out.offer.is_none(), "{own:?}/{event:?}/{option:?}: {out:?}");
                if own != Tier::Off && option == SandboxOption::Ask {
                    assert_eq!(out.applied, Some(own), "{own:?}/{event:?}");
                    assert_block_of(&e, own);
                    continue;
                }
                assert_eq!(out.applied, None, "{own:?}/{event:?}/{option:?}");
                assert!(out.notes.is_empty(), "{out:?}");
                assert!(!e.project.join(".claude").exists(), "{own:?}/{event:?}");
                assert!(!statefile::was_stored(&e.data, &e.record_file()));
            }
        }
        // Asked to manage it everywhere, it does, at the user's own tier.
        let e = Env::new("plain-on");
        e.user_tier(own);
        let out = sync::run(&e.input(Event::Startup, SandboxOption::On));
        if own == Tier::Off {
            assert_eq!(out.applied, None);
            assert!(!e.settings().exists());
        } else {
            assert_eq!(out.applied, Some(own));
            assert_block_of(&e, own);
        }
        assert!(out.offer.is_none());
    }
    // Nobody chose a tier: the default.
    let e = Env::new("plain-default");
    assert_eq!(e.first().applied, Some(Tier::Relaxed));
    assert_block_of(&e, Tier::Relaxed);
}

/// The user's ways to have it off win: `firewall apply off`, No Sandbox in `/sandbox`, a `false` in a settings file
/// before the block comes, and the option at `off` before it comes.
#[test]
fn the_users_ways_to_have_it_off_win_at_relaxed() {
    let e = Env::new("off-command");
    assert_eq!(e.first().applied, Some(Tier::Relaxed));
    e.user_applies(Tier::Off);
    for event in [Event::Startup, Event::Resumed, Event::FileChanged] {
        let out = e.sync(event);
        assert_eq!((out.applied, &out.offer), (None, &None), "{event:?}");
    }
    assert!(e.doc().at("sandbox").is_none(), "{}", e.text());

    let e = Env::new("off-menu");
    assert_eq!(e.first().applied, Some(Tier::Relaxed));
    let off = e.text().replace("\"enabled\": true", "\"enabled\": false");
    e.set_text(&off);
    let out = e.sync(Event::Startup);
    assert_eq!((out.applied, &out.notes), (None, &Vec::new()));
    assert_eq!(e.text(), off);

    let e = Env::new("off-shared");
    e.shared_off();
    assert_eq!(e.first().applied, None);
    assert!(!e.settings().exists());

    let e = Env::new("off-option");
    let out = sync::run(&e.input(Event::Startup, SandboxOption::Off));
    assert_eq!((out.applied, out.offer), (None, None));
    assert!(!e.project.join(".claude").exists());
}

#[test]
fn the_option_at_on_covers_a_project_whatever_its_kit_file_says() {
    for body in ["{}", "not json", r#"{"tier":"strongest"}"#] {
        for own in ON {
            let e = Env::new("on-nothing");
            e.user_tier(own);
            e.kit(body);
            let out = sync::run(&e.input(Event::Startup, SandboxOption::On));
            assert_eq!(out.applied, Some(own), "{body}");
            assert_block_of(&e, own);
        }
        // At the default tier when the user chose none.
        let e = Env::new("on-default");
        e.kit(body);
        let out = sync::run(&e.input(Event::Startup, SandboxOption::On));
        assert_eq!(out.applied, Some(Tier::Relaxed), "{body}");
    }
    // Where only the kit says anything, and that is off, it is off. The user is told once.
    let e = Env::new("on-off");
    e.kit_tier(Tier::Off);
    let start = || sync::run(&e.input(Event::Startup, SandboxOption::On));
    let out = start();
    assert_eq!(out.applied, None);
    let said = out.offer.expect("why there is none");
    assert!(said.contains("tier is off in this project"), "{said}");
    assert_eq!(start().offer, None);
    // Their own tier is their word against it.
    e.user_tier(Tier::Medium);
    assert_eq!(start().applied, Some(Tier::Medium));
}

#[test]
fn an_applied_block_is_kept_up_with_or_without_the_option_until_it_is_taken_back() {
    for tier in ON {
        for option in [SandboxOption::Ask, SandboxOption::On, SandboxOption::Off] {
            let e = Env::new("kept-up");
            e.user_applies(tier);
            let whole = e.text();
            std::fs::remove_file(e.settings()).unwrap();
            let out = sync::run(&e.input(Event::Startup, option));
            assert_eq!(out.offer, None, "{tier:?}/{option:?}");
            assert_eq!(
                e.text(),
                whole,
                "{tier:?}/{option:?}: an applied block is kept up"
            );
        }
    }
    let e = Env::new("taken-back");
    e.user_applies(Tier::Medium);
    e.user_applies(Tier::Off);
    let out = e.sync(Event::Startup);
    assert_eq!((out.applied, out.offer), (None, None));
    assert!(e.doc().at("sandbox").is_none());
}

#[test]
fn a_line_for_the_user_is_said_once_in_a_project_and_to_a_user() {
    let e = Env::new("told-once");
    e.shared_off();
    let unread = sync::run(&Input {
        interactive: &|| false,
        ..e.input(Event::Startup, SandboxOption::Ask)
    });
    assert_eq!(unread.offer, None, "nobody reads it");
    let said = e.sync(Event::Startup).offer.expect("said");
    assert!(said.contains("`sandbox.enabled` is false"), "{said}");
    assert!(said.contains("tier relaxed"), "{said}");
    for event in [Event::Startup, Event::Resumed, Event::Startup] {
        assert_eq!(e.sync(event).offer, None, "{event:?}");
    }
    // Another project is another question.
    let other = e.home.join("other");
    write(&other.join(".claude/settings.json"), OFF);
    assert!(sync_in(&e, &other).offer.is_some());
    assert_eq!(sync_in(&e, &other).offer, None);

    // What cannot be remembered would come back at every session.
    let e = Env::new("told-unremembered");
    e.shared_off();
    write(&e.data.path.join("tips"), "in the way");
    assert_eq!(e.sync(Event::Startup).offer, None);
}

#[test]
fn each_thing_there_is_to_say_is_said() {
    // The project's settings turn it off: said once, whatever tier comes later.
    let e = Env::new("each");
    e.shared_off();
    let first = e.sync(Event::Startup).offer.unwrap_or_default();
    assert!(first.contains("`sandbox.enabled` is false"), "{first}");
    assert!(first.contains("tier relaxed"), "{first}");
    e.kit_tier(Tier::Medium);
    assert_eq!(e.sync(Event::Startup).offer, None);

    // What a running session hears of a pack is one line, cut off: the next start says it whole.
    let e = Env::applied("each-pack", Tier::Relaxed);
    pack(&e, "relaxed", "relaxed ~/.ssh-agent-tools");
    for event in [Event::FileChanged, Event::FileChanged, Event::Startup] {
        let notes = e.sync(event).notes.join("\n");
        assert!(notes.contains("1 carve-out"), "{event:?}: {notes}");
    }
    assert!(e.sync(Event::Startup).notes.is_empty());
}

// On macOS a directory is told from a later one by its inode, elsewhere by when it was made.
#[test]
fn a_new_project_in_an_old_ones_place_is_told_anew() {
    let e = Env::new("place");
    e.shared_off();
    assert!(e.sync(Event::Startup).offer.is_some());
    assert!(e.sync(Event::Startup).offer.is_none());
    std::fs::remove_dir_all(&e.project).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir(&e.project).unwrap();
    e.shared_off();
    assert!(e.sync(Event::Startup).offer.is_some());
}

#[test]
fn a_sandbox_turned_off_by_hand_stays_off_in_a_kit_project() {
    let off = r#"{"sandbox":{"enabled":false}}"#;
    for tier in ON {
        for file in [
            "proj/.claude/settings.local.json",
            "proj/.claude/settings.json",
            "home/.claude/settings.json",
        ] {
            let e = Env::new("by-hand");
            let file = e.home.parent().unwrap().join(file);
            e.kit_tier(tier);
            write(&file, off);
            for event in [Event::Startup, Event::Resumed, Event::FileChanged] {
                let out = e.sync(event);
                assert_eq!((out.applied, &out.notes), (None, &Vec::new()), "{file:?}");
                assert_eq!(out.offer.is_some(), event == Event::Startup, "{file:?}");
                if let Some(said) = out.offer {
                    assert!(said.contains("`sandbox.enabled` is false"), "{said}");
                    assert!(said.contains("/sandbox"), "{said}");
                }
            }
            assert_eq!(e.sync(Event::Startup).offer, None, "{file:?}: said once");
            assert_eq!(e.record(), None, "{file:?}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), off);
            // Picked in Claude Code's `/sandbox`, which writes this file: kept up from then on.
            e.set_text(r#"{"sandbox":{"enabled":true}}"#);
            assert_eq!(e.sync(Event::Startup).applied, Some(tier), "{file:?}");
            assert_block_of(&e, tier);
        }
        // The user's option asks for it in every project.
        let e = Env::new("by-hand-on");
        e.kit_tier(tier);
        write(&e.project.join(".claude/settings.json"), off);
        let out = sync::run(&e.input(Event::Startup, SandboxOption::On));
        assert_eq!(out.applied, Some(tier));
        assert_block_of(&e, tier);
        // So does the command.
        let e = Env::new("by-hand-command");
        write(&e.project.join(".claude/settings.json"), off);
        e.user_applies(tier);
        assert_eq!(e.sync(Event::Startup).applied, None);
        assert_block_of(&e, tier);
    }
}

#[test]
fn what_may_well_stay_as_it_is_is_said_once() {
    // A pack with more than the engine takes from it.
    let e = Env::applied("once-pack", Tier::Relaxed);
    pack(&e, "relaxed", "relaxed ~/.ssh-agent-tools");
    let notes = |event: Event| e.sync(event).notes.join("\n");
    assert!(notes(Event::Startup).contains("1 carve-out"));
    for event in [Event::Startup, Event::FileChanged, Event::Resumed] {
        assert_eq!(notes(event), "", "{event:?}");
    }
    pack(&e, "relaxed", "relaxed ~/.ssh-agent-tools\nrelaxed ~/.more");
    assert!(notes(Event::Startup).contains("2 carve-out"), "that is new");

    // A settings file that is no file of its own.
    #[cfg(unix)]
    {
        let e = Env::new("once-link");
        let elsewhere = e.home.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, e.project.join(".claude")).unwrap();
        e.kit_tier(Tier::Medium);
        let unread = sync::run(&Input {
            interactive: &|| false,
            ..e.input(Event::Startup, SandboxOption::Ask)
        });
        assert!(unread.notes.join("\n").contains("symlink"), "{unread:?}");
        let first = e.sync(Event::Startup);
        assert!(first.notes.join("\n").contains("symlink"), "{first:?}");
        for event in [Event::Startup, Event::FileChanged, Event::Resumed] {
            assert!(e.sync(event).notes.is_empty(), "{event:?}");
        }
    }
}

#[test]
fn the_engines_own_commands_run_outside_the_sandbox_one_by_one() {
    let leaves = |command: &str| {
        rules::EXCLUDED_COMMANDS.iter().any(|pattern| {
            let words = pattern.strip_suffix(" *");
            words.map_or(command == *pattern, |w| {
                command == w || command.starts_with(&format!("{w} "))
            })
        })
    };
    for command in [
        "safe-ai-skill allow --scope deploy --for 30m",
        "safe-ai-skill tier",
        "safe-ai-skill tier medium",
        "safe-ai-skill firewall apply off --project",
        "safe-ai-skill session init --cap 1",
        "safe-ai-skill status",
        "safe-ai-skill doctor",
    ] {
        assert!(leaves(command), "{command}");
    }
    // These read, copy or run what the project or the command line names.
    for command in [
        "safe-ai-skill",
        "safe-ai-skill doctor --codex",
        "safe-ai-skill install --from x.tgz",
        "safe-ai-skill verify check .",
        "safe-ai-skill env set .env KEY",
        "safe-ai-skill adapt codex gate-bash",
        "safe-ai-skill-x tier",
    ] {
        assert!(!leaves(command), "{command}");
    }
}

#[test]
fn the_option_words() {
    assert_eq!(SandboxOption::parse(Some("on")), SandboxOption::On);
    assert_eq!(SandboxOption::parse(Some(" OFF ")), SandboxOption::Off);
    for ask in [Some("ask"), Some(""), Some("yes"), None] {
        assert_eq!(SandboxOption::parse(ask), SandboxOption::Ask, "{ask:?}");
    }
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../plugins/safe-ai-skill/.claude-plugin/plugin.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let option = &manifest["userConfig"]["sandbox"];
    assert_eq!(option["type"], "string", "{manifest}");
    assert_eq!(option["default"], "ask");
    // Claude Code before 2.1.271 refuses the manifest of a plugin with any other field, `options` among them, and then
    // runs none of its hooks without a word (tried with 2.1.270).
    let older_takes = |keys: &[&str], value: &Value| {
        let object = value.as_object().unwrap();
        object.keys().all(|k| keys.contains(&k.as_str()))
    };
    let top = [
        "name",
        "version",
        "description",
        "author",
        "license",
        "keywords",
        "userConfig",
        "hooks",
    ];
    assert!(older_takes(&top, &manifest), "{manifest}");
    for (name, option) in manifest["userConfig"].as_object().unwrap() {
        let fields = ["type", "title", "description", "default"];
        assert!(older_takes(&fields, option), "{name}: {option}");
    }
    assert_eq!(sync::OPTION_ENV, "CLAUDE_PLUGIN_OPTION_SANDBOX");
    // An off in the user's plugin options stops the kit's first apply too.
    for tier in ON {
        let e = Env::new("option-off-kit");
        e.kit_tier(tier);
        let out = sync::run(&e.input(Event::Startup, SandboxOption::Off));
        assert_eq!((out.applied, out.offer), (None, None));
        assert!(!e.settings().exists());
    }
}

// ---------------------------------------------------------------------------------------------
// Domain data.
// ---------------------------------------------------------------------------------------------

/// Write a valid `solana` pack whose `sandbox.list` denies the CLI's keypairs to sandboxed reads
/// from `tier`, plus `extra` lines.
fn pack(e: &Env, tier: &str, extra: &str) {
    let dir = e.project.join(domain::PACKS_DIR).join("solana");
    let list = format!(
        "[allow-write]\nrelaxed ~/.cache/solana\n{extra}\n[deny-read]\n{tier} \
         ~/.config/solana/*.json\n"
    );
    let records = list
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('['))
        .count();
    let sha = safe_ai_skill::audit::sha256_hex(list.as_bytes());
    let sha = sha.strip_prefix("sha256:").unwrap_or(&sha).to_string();
    write(&dir.join("sandbox.list"), &list);
    write(
        &dir.join("MANIFEST"),
        &format!("format 1.0\npack solana 1.0.0\nsandbox.list {records} sha256:{sha}\n"),
    );
}

#[test]
fn carve_outs_are_data_not_code() {
    let words = ["solana", "anchor", "surfpool", ".avm"];
    let solana = |entries: Vec<String>| -> BTreeSet<String> {
        entries
            .into_iter()
            .filter(|e| words.iter().any(|w| e.contains(w)))
            .collect()
    };
    let entries = |tier: Tier, machine: &rules::MachineInputs| -> Vec<String> {
        rules::plan(tier, &[], machine)
            .lists
            .into_iter()
            .flat_map(|(_, v)| v)
            .collect()
    };
    for tier in Tier::ALL {
        let bare = rules::MachineInputs::default();
        assert_eq!(solana(entries(tier, &bare)), BTreeSet::new(), "{tier:?}");
        let with = rules::MachineInputs {
            domain: domain::builtin().clone(),
            ..rules::MachineInputs::default()
        };
        assert_eq!(solana(entries(tier, &with)).is_empty(), tier == Tier::Off);
    }
    // The block keeps the carve-outs it had when they were code.
    for tier in ON {
        let e = Env::applied("data", tier);
        let excluded = e.list("sandbox.excludedCommands");
        for c in ["surfpool *", "anchor test*", "git push *", "gh pr *"] {
            assert!(excluded.iter().any(|x| x == c), "{tier:?}: {c}");
        }
        let writes = e.list("sandbox.filesystem.allowWrite");
        for p in ["~/.anchor", "~/.config/solana", "~/.rustup"] {
            assert!(writes.iter().any(|x| x == p), "{tier:?}: {p}");
        }
        let reads = e.list("sandbox.filesystem.allowRead");
        assert_eq!(
            reads.contains(&"~/.config/solana/cli/**".to_string()),
            tier == Tier::High
        );
    }
}

/// At Relaxed and Medium `solana` and the deploys of `anchor` sign outside the sandbox, which closes the wallet (from
/// Medium every keypair file beside it); High's fence closes it too. Writes are closed at every tier.
#[test]
fn the_default_wallet_is_closed_inside_and_what_signs_runs_outside() {
    for tier in ON {
        let e = Env::applied("wallet", tier);
        let reads = e.list("sandbox.filesystem.denyRead");
        let wallet: Vec<&String> = reads
            .iter()
            .filter(|g| g.starts_with("~/.config/solana"))
            .collect();
        let closed: &[&str] = match tier {
            Tier::Relaxed => &["~/.config/solana/id.json"],
            _ => &["~/.config/solana/*.json", "~/.config/solana/id.json"],
        };
        assert_eq!(wallet, closed, "{tier:?}");
        let out = e.list("sandbox.excludedCommands");
        assert_eq!(
            out.contains(&"solana *".to_string()),
            tier != Tier::High,
            "{tier:?}"
        );
        assert!(
            e.list("sandbox.filesystem.denyWrite")
                .contains(&"~/.config/solana/id.json".to_string()),
            "{tier:?}"
        );
    }
}

#[test]
fn a_kit_pack_changes_the_block_within_the_baseline() {
    const KEYPAIRS: &str = "~/.config/solana/*.json";
    for tier in ON {
        let e = Env::applied("pack", tier);
        let before = e.text();
        pack(&e, "medium", "relaxed ~/.ssh-agent-tools");
        let out = e.sync(Event::FileChanged);
        assert_eq!(out.applied, Some(tier), "{tier:?}: {out:?}");
        assert!(out.lowering.is_none());
        // From Medium the pack hides the keypairs as well.
        assert_eq!(
            e.list("sandbox.filesystem.denyRead")
                .contains(&KEYPAIRS.to_string()),
            tier >= Tier::Medium,
            "{tier:?}"
        );
        // It drops the carve-outs it leaves out, and adds none the engine does not ship.
        let writes = e.list("sandbox.filesystem.allowWrite");
        assert!(writes.contains(&"~/.cache/solana".to_string()));
        assert!(!writes.contains(&"~/.anchor".to_string()), "{tier:?}");
        assert!(!writes.iter().any(|w| w.contains("ssh-agent")), "{tier:?}");
        assert!(!e
            .list("sandbox.excludedCommands")
            .contains(&"surfpool *".to_string()));
        assert!(
            out.notes.join("\n").contains("1 carve-out"),
            "the held entry is reported: {out:?}"
        );
        // Without the pack the embedded baseline is back, and the pack's own deny is gone.
        std::fs::remove_dir_all(e.project.join(".safe-ai-skill")).unwrap();
        assert_eq!(e.sync(Event::FileChanged).applied, Some(tier));
        assert_eq!(masked(&e), masked_of(&before, &e), "{tier:?}");
    }
}

/// The settings in `text` without the project's own path in them. Where a key stands does not count.
fn masked_of(text: &str, e: &Env) -> Value {
    let root = Value::String(e.project.to_string_lossy().into_owned()).to_string();
    serde_json::from_str(&text.replace(root.trim_matches('"'), "<root>")).unwrap()
}

#[test]
fn a_broken_pack_is_ignored_whole_and_named() {
    for tier in ON {
        let e = Env::applied("badpack", tier);
        let before = e.text();
        pack(&e, "relaxed", "");
        let list = e
            .project
            .join(domain::PACKS_DIR)
            .join("solana/sandbox.list");
        let text = std::fs::read_to_string(&list).unwrap();
        write(&list, &format!("{text}relaxed ~/secret-name\n"));
        let out = e.sync(Event::FileChanged);
        assert_eq!(out.applied, None);
        assert_eq!(e.text(), before, "{tier:?}");
        let note = out.notes.join("\n");
        assert!(note.contains("`solana`"), "{note}");
        assert!(!note.contains("secret-name"), "no file text: {note}");
    }
}

// ---------------------------------------------------------------------------------------------
// High needs a sandbox that works.
// ---------------------------------------------------------------------------------------------

#[test]
fn only_high_refuses_to_start_without_the_sandbox() {
    const KEY: &str = "sandbox.failIfUnavailable";
    for tier in Tier::ALL {
        for os in [true, false] {
            let machine = rules::MachineInputs {
                sandbox_os: os,
                ..rules::MachineInputs::default()
            };
            assert_eq!(
                rules::plan(tier, &[], &machine).scalars.contains(&KEY),
                tier == Tier::High && os,
                "{tier:?}, an OS Claude Code can sandbox: {os}"
            );
        }
    }
    assert!(rules::SCALARS.contains(&KEY));
    for tier in ON {
        let e = Env::applied("fail", tier);
        assert_eq!(
            e.doc().at(KEY).is_some(),
            tier == Tier::High && sandbox::os_has_sandbox(),
            "{tier:?}"
        );
    }
    let e = Env::applied("fail-lower", Tier::High);
    e.user_applies(Tier::Medium);
    assert!(e.doc().at(KEY).is_none(), "it goes with high");
}

#[test]
fn both_linux_packages_are_checked_and_the_install_command_fits_the_distribution() {
    assert_eq!(sandbox::missing_packages(&|_| true), Vec::<&str>::new());
    assert_eq!(sandbox::missing_packages(&|t| t == "bwrap"), ["socat"]);
    assert_eq!(sandbox::missing_packages(&|t| t == "socat"), ["bubblewrap"]);
    let both = sandbox::missing_packages(&|_| false);
    assert_eq!(both, ["bubblewrap", "socat"]);
    for (manager, want) in [
        ("apt-get", "sudo apt-get install bubblewrap socat"),
        ("dnf", "sudo dnf install bubblewrap socat"),
        ("pacman", "sudo pacman -S bubblewrap socat"),
        ("zypper", "sudo zypper install bubblewrap socat"),
        ("apk", "sudo apk add bubblewrap socat"),
    ] {
        assert_eq!(sandbox::install_command(&both, &|t| t == manager), want);
    }
    let unknown = sandbox::install_command(&both, &|_| false);
    assert!(unknown.contains("bubblewrap") && unknown.contains("socat"));
}

// ---------------------------------------------------------------------------------------------
// The guards.
// ---------------------------------------------------------------------------------------------

#[test]
fn file_tools_cannot_weaken_the_managed_sandbox_at_any_tier() {
    for tier in ON {
        let e = Env::applied("tool", tier);
        let local = e.settings().to_string_lossy().into_owned();
        let whole = e.text();
        let user = e.home.join(".claude/settings.json");
        let project = e.project.join(".claude/settings.json");
        let off = r#"{"sandbox":{"enabled":false}}"#;
        let unfenced = r#"{"sandbox":{"filesystem":{"disabled":true}}}"#;
        let weakening = [
            j!({"file_path": local, "content": "{}"}),
            j!({"file_path": local, "content": ""}),
            j!({"file_path": local, "content": "{ broken"}),
            j!({"file_path": local, "content": whole.replace("\"enabled\": true", "\"enabled\": false")}),
            j!({"file_path": ".claude/settings.local.json", "content": off}),
            j!({"file_path": local, "old_string": "        \"~/.ssh\",\n", "new_string": ""}),
            j!({"file_path": local, "old_string": "\"enabled\": true", "new_string": "\"enabled\": false"}),
            j!({"file_path": local, "edits": [
                {"old_string": "\"~/.aws\"", "new_string": "\"~/.nothing\""},
            ]}),
            j!({"file_path": project, "content": off}),
            j!({"file_path": user, "content": off}),
            j!({"file_path": user, "content": unfenced}),
            // A repeated key: Claude Code reads the last one.
            j!({"file_path": local, "content": format!(
                "{},\n  \"sandbox\": {{}}\n}}\n",
                whole.trim_end().trim_end_matches('}').trim_end()
            )}),
        ];
        for input in &weakening {
            let v = e.file_tool(input, tier);
            assert!(denied(&v), "{tier:?}: {input}: {v:?}");
        }
        let Some(Verdict::Deny(reason)) = e.file_tool(&weakening[0], tier) else {
            panic!()
        };
        // Not a lower tier, which would not make the change.
        assert!(reason.contains("restart Claude Code"), "{reason}");
        assert!(reason.contains("No Sandbox in /sandbox"), "{reason}");
        assert!(
            reason.ends_with('.') && reason.matches(". ").count() == 0,
            "{reason}"
        );

        let mut more: Value = serde_json::from_str(&whole).unwrap();
        more["permissions"]["allow"] = j!(["Bash(npm test)"]);
        more["sandbox"]["network"]["allowedDomains"] = j!(["example.com"]);
        for input in [
            j!({"file_path": local, "content": whole}),
            j!({"file_path": local, "content": more.to_string()}),
            j!({"file_path": project, "content": r#"{"sandbox":{"enabled":true}}"#}),
            j!({"file_path": project, "content": r#"{"model":"opus"}"#}),
            j!({"file_path": e.project.join("other/settings.local.json"), "content": "{}"}),
        ] {
            assert_eq!(e.file_tool(&input, tier), None, "{tier:?}: {input}");
        }
    }
}

#[test]
fn shell_commands_cannot_weaken_the_managed_sandbox_at_any_tier() {
    for tier in ON {
        let e = Env::applied("bash", tier);
        for command in [
            "rm .claude/settings.local.json",
            "rm -rf .claude",
            "echo '{}' > .claude/settings.local.json",
            "printf '{\"sandbox\":{\"enabled\":false}}' > .claude/settings.local.json",
            "echo '{\"sandbox\":{\"enabled\":false}}' > .claude/settings.json",
            "echo '{\"sandbox\":{\"enabled\":false}}' > ~/.claude/settings.json",
            "sed -i 's/\"enabled\": true/\"enabled\": false/' .claude/settings.local.json",
        ] {
            let v = e.bash(command, tier);
            assert!(denied(&v), "{tier:?}: {command}: {v:?}");
        }
        for command in [
            "cat .claude/settings.local.json",
            "echo '{\"model\":\"opus\"}' > .claude/settings.json",
        ] {
            assert_eq!(e.bash(command, tier), None, "{tier:?}: {command}");
        }
    }
}

#[test]
fn a_settings_change_from_anywhere_cannot_weaken_the_managed_sandbox() {
    for tier in ON {
        let e = Env::applied("config", tier);
        let whole = e.text();
        let (local, project) = (e.settings(), e.project.join(".claude/settings.json"));
        let user = e.home.join(".claude/settings.json");
        e.session_starts();

        assert_eq!(e.config_change("local_settings", &local), None, "{tier:?}");
        for text in [
            whole.replacen("        \"~/.ssh\",\n", "", 1),
            whole.replace("\"enabled\": true", "\"enabled\": false"),
            "{}".to_string(),
            String::new(),
        ] {
            e.set_text(&text);
            let v = e.config_change("local_settings", &local);
            assert!(denied(&v), "{tier:?}: {text}");
        }
        std::fs::remove_file(&local).unwrap();
        assert!(
            denied(&e.config_change("local_settings", &local)),
            "deleted"
        );
        e.set_text(&whole);
        assert_eq!(e.config_change("local_settings", &local), None, "put back");

        let off = r#"{"sandbox":{"enabled":false}}"#;
        let unfenced = r#"{"sandbox":{"filesystem":{"disabled":true}}}"#;
        for (source, file) in [("project_settings", &project), ("user_settings", &user)] {
            // Claude Code honours this one in the user's file only.
            write(file, unfenced);
            let v = e.config_change(source, file);
            assert_eq!(denied(&v), file == &user, "{tier:?}: {source}");
            // The local file outranks this one, so as long as it says `true` a `false` here does
            // nothing; the kit writes one when its tier goes to Off.
            e.set_text("{}");
            write(file, off);
            assert!(denied(&e.config_change(source, file)), "{tier:?}: {source}");
            e.set_text(&whole);
            assert_eq!(e.config_change(source, file), None, "{tier:?}: {source}");
            write(file, r#"{"sandbox":{"enabled":true},"model":"opus"}"#);
            assert_eq!(e.config_change(source, file), None, "{tier:?}: {source}");
        }
        assert_eq!(e.config_change("policy_settings", &project), None);
    }
}

/// Every tier closes the host logins and the cloud CLIs' folders, so opening one to reads takes something back at each.
#[test]
fn a_read_opened_counts_only_over_what_the_tier_closes() {
    let opens = |entry: &str| j!({"sandbox": {"filesystem": {"allowRead": [entry]}}}).to_string();
    for (entry, closed_from) in [
        ("~/.cargo", Tier::Relaxed),
        ("~/.kube", Tier::Relaxed),
        ("~/.ssh", Tier::Relaxed),
    ] {
        for tier in ON {
            let e = Env::applied("reads", tier);
            let project = e.project.join(".claude/settings.json");
            let input = j!({"file_path": project, "content": opens(entry)});
            let closed = tier >= closed_from;
            assert_eq!(
                denied(&e.file_tool(&input, tier)),
                closed,
                "{entry} at {tier:?}"
            );
            e.session_starts();
            write(&project, &opens(entry));
            let v = e.config_change("project_settings", &project);
            assert_eq!(denied(&v), closed, "{entry} at {tier:?}: {v:?}");
        }
    }
    // There at the start of a session at Relaxed, it is no news after a raise.
    let e = Env::applied("reads-raised", Tier::Relaxed);
    let project = e.project.join(".claude/settings.json");
    write(&project, &opens("~/.cargo"));
    e.session_starts();
    e.kit_tier(Tier::Medium);
    assert_eq!(e.sync(Event::FileChanged).applied, Some(Tier::Medium));
    let mut more: Value = serde_json::from_str(&opens("~/.cargo")).unwrap();
    more["model"] = j!("opus");
    write(&project, &more.to_string());
    assert_eq!(e.config_change("project_settings", &project), None);
}

#[test]
fn a_switch_that_was_there_before_the_session_blocks_nothing_later() {
    for tier in ON {
        let e = Env::new("baseline");
        let user = e.home.join(".claude/settings.json");
        write(&user, r#"{"sandbox":{"enabled":false}}"#);
        // As at a first session start: the baseline is taken before the block is written.
        e.session_starts();
        e.kit_tier(tier);
        let out = sync::run(&e.input(Event::Startup, SandboxOption::On));
        assert_eq!(out.applied, Some(tier));
        write(&user, r#"{"sandbox":{"enabled":false},"model":"opus"}"#);
        assert_eq!(e.config_change("user_settings", &user), None, "{tier:?}");
    }
}

#[test]
fn where_nothing_is_managed_the_sandbox_is_the_users_to_set() {
    let off = r#"{"sandbox":{"enabled":false}}"#;
    let check = |e: &Env, tier: Tier| {
        let local = e.settings();
        let input = j!({"file_path": local, "content": off});
        assert_eq!(e.file_tool(&input, tier), None, "{tier:?}");
        let command = format!("echo '{off}' > .claude/settings.local.json");
        assert_eq!(e.bash(&command, tier), None, "{tier:?}");
        e.set_text(off);
        assert_eq!(e.config_change("local_settings", &local), None, "{tier:?}");
    };
    for tier in Tier::ALL {
        check(&Env::new("unmanaged"), tier);
    }
    // Turned off with the code, it is no longer managed.
    for tier in ON {
        let e = Env::new("unmanaged-off");
        e.user_applies(tier);
        e.user_applies(Tier::Off);
        check(&e, tier);
    }
}

#[test]
fn a_lost_record_still_guards_the_block() {
    for tier in ON {
        let e = Env::applied("lost", tier);
        let whole = e.text();
        std::fs::remove_file(e.data.path.join(e.record_file())).unwrap();
        let local = e.settings();
        for content in [
            "{}".to_string(),
            whole.replace("\"enabled\": true", "\"enabled\": false"),
            whole.replacen("        \"~/.ssh\",\n", "", 1),
        ] {
            let v = e.file_tool(&j!({"file_path": local, "content": content}), tier);
            assert!(denied(&v), "{tier:?}: {content}");
        }
        assert_eq!(
            e.file_tool(&j!({"file_path": local, "content": whole}), tier),
            None
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The hooks, end to end.
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "test-hooks")]
mod hooks {
    use super::*;
    use common::{Invocation, Run};

    struct World {
        home: TempDir,
        data: TempDir,
        proj: TempDir,
    }

    impl World {
        fn new(tag: &str) -> World {
            World {
                home: TempDir::outside_home(&format!("w15-{tag}-home")),
                data: TempDir::outside_home(&format!("w15-{tag}-data")),
                proj: TempDir::outside_home(&format!("w15-{tag}-proj")),
            }
        }

        fn kit(&self, tier: Tier) {
            let body = j!({ "tier": tier.label() }).to_string();
            write(&self.proj.join(tier::KIT_SECURITY), &body);
        }

        fn settings(&self) -> String {
            std::fs::read_to_string(self.proj.join(".claude/settings.local.json"))
                .unwrap_or_default()
        }

        fn run(&self, args: &[&str], payload: Value, env: &[(&str, &str)]) -> Run {
            // What the sandbox needs on Linux, and a test machine may not have.
            let bin = self.home.join("bin");
            for program in ["bwrap", "socat"] {
                write(&bin.join(program), "");
            }
            let machine = std::env::var("PATH").unwrap_or_default();
            let path = format!("{}:{machine}", bin.display());
            let mut payload = payload;
            payload["session_id"] = j!("w15");
            payload["cwd"] = j!(self.proj.path());
            let mut inv = Invocation::new(args)
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
                // The session counts as interactive whatever started the test run.
                .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
                .env("CLAUDE_CODE_SESSION_ID", "w15")
                // As Claude Code gives them to every hook of an interactive session (2.1.330).
                .env("CLAUDE_CODE_SESSION_ATTENDED", "1")
                .env("CLAUDE_CODE_ENTRYPOINT", "cli")
                .env("PATH", &path)
                .stdin(payload.to_string());
            for (k, v) in env {
                inv = inv.env(k, v);
            }
            let run = inv.run();
            assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
            run
        }

        fn session(&self, env: &[(&str, &str)]) -> Value {
            let run = self.run(
                &["verify", "session"],
                j!({"hook_event_name": "SessionStart", "source": "startup"}),
                env,
            );
            parsed(&run)
        }

        /// The first session of a kit project at `tier`.
        fn first_session(&self, tier: Tier) -> Value {
            self.kit(tier);
            self.session(&[])
        }

        fn file_changed(&self, rel: &str) -> Value {
            let run = self.run(
                &["firewall-sync"],
                j!({
                    "hook_event_name": "FileChanged",
                    "event": "change",
                    "file_path": self.proj.join(rel),
                }),
                &[],
            );
            parsed(&run)
        }

        fn prompt(&self, text: &str) -> Value {
            let run = self.run(
                &["prompt-guard"],
                j!({"hook_event_name": "UserPromptSubmit", "prompt": text}),
                &[],
            );
            parsed(&run)
        }
    }

    fn parsed(run: &Run) -> Value {
        match run.stdout.trim() {
            "" => Value::Null,
            _ => run.json(),
        }
    }

    fn message(v: &Value) -> &str {
        v["systemMessage"].as_str().unwrap_or("")
    }

    /// The eight-digit code in a message, if it shows one.
    fn code(text: &str) -> Option<String> {
        text.split(|c: char| !c.is_ascii_digit())
            .find(|run| run.len() == 8)
            .map(str::to_string)
    }

    #[test]
    fn a_kit_projects_first_session_turns_the_sandbox_on_and_watches_the_tier() {
        if !sandbox::os_has_sandbox() {
            return;
        }
        for tier in Tier::ALL {
            let w = World::new("start");
            w.kit(tier);
            let out = w.session(&[]);
            let watch = out["hookSpecificOutput"]["watchPaths"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            assert!(
                watch
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|p| Path::new(p).is_absolute() && p.ends_with("security.json")),
                "{tier:?}: {out}"
            );
            assert_eq!(out["hookSpecificOutput"]["hookEventName"], "SessionStart");
            assert_eq!(w.settings().contains("\"sandbox\""), tier != Tier::Off);
            if tier != Tier::Off {
                assert!(message(&out).contains("turned on"), "{out}");
                let context = out["hookSpecificOutput"]["additionalContext"].as_str();
                assert!(context.unwrap_or("").contains("turned on"), "{out}");
            }
            assert!(!message(&out).contains("firewall apply`"), "{out}");
        }
    }

    #[test]
    fn a_tier_switch_in_the_session_raises_at_once_and_lowers_with_the_code() {
        if !sandbox::os_has_sandbox() {
            return;
        }
        let w = World::new("live");
        w.kit(Tier::Relaxed);
        w.session(&[]);
        w.kit(Tier::High);
        let out = w.file_changed(tier::KIT_SECURITY);
        assert!(message(&out).contains("high"), "{out}");
        assert!(w.settings().contains("\"~/\""), "{}", w.settings());

        let high = w.settings();
        w.kit(Tier::Medium);
        for _ in 0..3 {
            let out = w.file_changed(tier::KIT_SECURITY);
            // A brief notification: it says what waits, never the code.
            assert!(message(&out).contains("medium"), "{out}");
            assert_eq!(code(message(&out)), None, "{out}");
            assert_eq!(w.settings(), high);
        }
        let out = w.prompt("what next?");
        let shown = code(message(&out)).expect("the next prompt shows the code");
        assert_eq!(
            message(&out).matches("firewall apply medium").count(),
            1,
            "one request, however many events: {out}"
        );
        w.prompt(&format!("safe-ai-skill confirm {shown}"));
        assert!(!w.settings().contains("\"~/\""), "{}", w.settings());
        assert!(w.settings().contains("\"~/.npmrc\""), "{}", w.settings());

        // A change of mind takes the request back.
        w.kit(Tier::Relaxed);
        w.file_changed(tier::KIT_SECURITY);
        w.kit(Tier::Medium);
        w.file_changed(tier::KIT_SECURITY);
        assert_eq!(code(message(&w.prompt("hello"))), None);
    }

    #[test]
    fn other_files_and_other_events_are_ignored() {
        let w = World::new("other");
        w.kit(Tier::Medium);
        w.session(&[]);
        let before = w.settings();
        w.kit(Tier::High);
        assert_eq!(w.file_changed(".envrc"), Value::Null);
        let run = w.run(
            &["firewall-sync"],
            j!({"hook_event_name": "SessionEnd", "reason": "other"}),
            &[],
        );
        assert_eq!(run.stdout.trim(), "");
        assert_eq!(w.settings(), before);
    }

    #[test]
    fn a_blocked_settings_change_is_undone_in_the_file_too() {
        if !sandbox::os_has_sandbox() {
            return;
        }
        for tier in ON {
            let w = World::new("undo");
            w.first_session(tier);
            let whole = w.settings();
            let file = w.proj.join(".claude/settings.local.json");
            let mut broken: Value = serde_json::from_str(&whole).unwrap();
            broken.as_object_mut().unwrap().remove("sandbox");
            broken["model"] = j!("opus");
            write(&file, &broken.to_string());
            let change = j!({
                "hook_event_name": "ConfigChange",
                "source": "local_settings",
                "file_path": file,
            });
            let out = parsed(&w.run(&["gate-config"], change.clone(), &[]));
            assert_eq!(out["decision"], "block", "{tier:?}: {out}");
            let now = w.settings();
            assert!(now.contains("\"~/.ssh\"") && now.contains("opus"), "{now}");
            // Claude Code reads the file again because it changed: now it passes.
            let out = parsed(&w.run(&["gate-config"], change, &[]));
            assert_eq!(out, Value::Null, "{tier:?}");
        }
    }

    #[test]
    fn a_first_block_only_a_run_nobody_reads_saw_is_told_in_the_next_session() {
        if !sandbox::os_has_sandbox() {
            return;
        }
        let w = World::new("unread");
        w.kit(Tier::Medium);
        // As Claude Code tells the hooks of a `claude -p` run.
        let unread = [("CLAUDE_CODE_SESSION_ATTENDED", "0")];
        let out = w.session(&unread);
        assert!(w.settings().contains("\"sandbox\""));
        assert!(message(&out).contains("turned on"), "{out}");
        // Another such run leaves it for the user.
        assert!(!message(&w.session(&unread)).contains("turned on"));
        let out = w.session(&[]);
        assert!(message(&out).contains("turned on"), "{out}");
        assert!(!message(&w.session(&[])).contains("turned on"));
    }

    #[test]
    fn without_the_kit_the_session_turns_it_on_unless_the_option_says_off() {
        if !sandbox::os_has_sandbox() {
            return;
        }
        let w = World::new("plain-off");
        let out = w.session(&[(sync::OPTION_ENV, "off")]);
        assert!(!message(&out).contains("firewall apply"), "{out}");
        assert_eq!(w.settings(), "");

        for option in ["ask", "on"] {
            let w = World::new("plain");
            let out = w.session(&[(sync::OPTION_ENV, option)]);
            assert!(message(&out).contains("turned on"), "{option}: {out}");
            assert!(message(&out).contains("tier relaxed"), "{option}: {out}");
            assert!(w.settings().contains("\"enabled\": true"), "{option}");
        }
    }

    #[test]
    fn the_gates_hold_the_line_through_the_binary() {
        if !sandbox::os_has_sandbox() {
            return;
        }
        for tier in ON {
            let w = World::new("gates");
            w.first_session(tier);
            let file = w.proj.join(".claude/settings.local.json");
            let label = |run: Run| common::decision_label(&run);
            let write_off = j!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": file, "content": r#"{"sandbox":{"enabled":false}}"#},
            });
            assert_eq!(label(w.run(&["gate-tamper"], write_off, &[])), "deny");
            let rm = j!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "rm .claude/settings.local.json"},
            });
            assert_eq!(label(w.run(&["gate-bash-secrets"], rm, &[])), "deny");
        }
    }
}

#[test]
fn a_confirmed_lowering_takes_the_solana_switch_as_it_is_then() {
    let cases = [
        (Some(true), true, true),
        (Some(true), false, false),
        (Some(false), true, false),
        // Parked before the field existed: as the switch is.
        (None, true, true),
        (None, false, false),
    ];
    for (i, (previewed, now, opened)) in cases.into_iter().enumerate() {
        let e = Env::applied(&format!("confirm-switch-{i}"), Tier::Medium);
        e.kit_tier(Tier::Relaxed);
        let mut payload = e
            .sync(Event::FileChanged)
            .lowering
            .expect("a lowering")
            .payload;
        match previewed {
            Some(on) => payload["solana"] = j!(on),
            None => {
                payload.as_object_mut().unwrap().remove("solana");
            }
        }
        firewall::apply_confirmed(&e.data, &payload, Some(&e.home), now, 2_000).unwrap();
        let case = format!("previewed {previewed:?}, now {now}");
        assert!(e.text().contains("\"sandbox\""), "{case}: {}", e.text());
        assert_eq!(
            e.text().contains("surfpool"),
            opened,
            "{case}: {}",
            e.text()
        );
    }
}

//! Native files that a pack's own build or install made ([`rules`], `built.rs`), through the sweep,
//! the gates and an approval.

use super::*;
use crate::gate::Verdict;
use std::fs;
use std::time::Duration;

const ELF: &[u8] = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0";

fn tempdir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "safe-ai-skill-setup-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base.canonicalize().unwrap()
}

struct World {
    data: DataDir,
    project: PathBuf,
    tier: Tier,
}

impl World {
    /// A project with the pack `.claude/skills/browser`, which installs with npm.
    fn new(tag: &str, tier: Tier) -> World {
        let project = tempdir(tag);
        let data = DataDir {
            path: tempdir(&format!("{tag}-data")),
            trusted: true,
        };
        let w = World {
            data,
            project,
            tier,
        };
        w.write("SKILL.md", b"---\nname: browser\n---\n# browser\n");
        w.write("package.json", b"{}\n");
        w
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let at = self.pack().join(rel);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, bytes).unwrap();
    }

    fn pack(&self) -> PathBuf {
        self.project.join(".claude/skills/browser")
    }

    fn policy(&self) -> crate::policy::Policy {
        let mut p = crate::policy::Policy::default();
        p.supply_chain.verify_skills_dirs = vec![".claude/skills".into()];
        p.runtime.tier = self.tier;
        p
    }

    fn user(&self) -> PathBuf {
        self.project.join("no-user-skills")
    }

    fn sweep(&self) -> SessionResult {
        sweep_within(
            &self.data,
            &self.project,
            &self.user(),
            &self.policy(),
            grading::scan_pack_until,
            Duration::from_secs(20),
        )
    }

    fn skill(&self) -> Verdict {
        let v = enforce::skill_verdict_in(
            &self.data,
            &self.project,
            &self.user(),
            &self.policy(),
            "browser",
            grading::scan_pack_until,
            enforce::Limits::default(),
        );
        tier_action(v, self.tier)
    }

    fn entry(&self) -> PackEntry {
        state::load(&self.data).state.packs[&state::key_of(&self.pack())].clone()
    }

    fn request(&self) -> Result<PendingRequest, EngineError> {
        let policy = self.policy();
        request_approve_in(&self.data, &self.project, &self.user(), "browser", &policy)
    }
}

/// The pause between a pack's arrival and its setup.
fn pause() {
    std::thread::sleep(Duration::from_millis(2_300));
}

#[cfg(unix)]
#[test]
fn a_pack_loads_after_its_own_setup_at_relaxed() {
    let w = World::new("relaxed", Tier::Relaxed);
    w.sweep();
    assert_eq!(w.entry().state, PackStatus::Clean);
    pause();
    w.write("node_modules/fsevents/fsevents.node", ELF);
    let r = w.sweep();
    assert!(r.blocked.is_empty(), "{r:?}");
    assert!(
        r.system_message.contains("re-pinned 1 changed skill pack")
            && r.system_message.contains("high severity: native_binary"),
        "{}",
        r.system_message
    );
    assert_eq!(w.entry().state, PackStatus::Unreviewed);
    assert_eq!(w.skill(), Verdict::NoOpinion);
    // Said once.
    assert!(!w.sweep().system_message.contains("browser"));
}

#[cfg(unix)]
#[test]
fn from_medium_an_approval_clears_the_files_of_a_setup() {
    for tier in [Tier::Medium, Tier::High] {
        let w = World::new(&format!("{tier:?}"), tier);
        w.sweep();
        pause();
        w.write("node_modules/fsevents/fsevents.node", ELF);
        let r = w.sweep();
        assert_eq!(r.blocked, vec![".claude/skills/browser".to_string()]);
        assert!(r.system_message.contains("verify approve"), "{r:?}");
        assert_eq!(w.entry().reason, Some(Reason::Drift), "{tier:?}");
        assert!(matches!(w.skill(), Verdict::Deny(_)), "{tier:?}");
        let request = w.request().unwrap();
        let code = orchestration_tests::code_for(&w.data, &request);
        let prompt = format!("safe-ai-skill confirm {code}");
        let confirmed = confirm::confirm_from_prompt(&w.data, &prompt, now_secs()).unwrap();
        let said = apply_confirmed(&w.data, &confirmed).unwrap();
        assert!(said.contains("safe-ai-skill: approved"), "{tier:?}: {said}");
        assert!(w.sweep().blocked.is_empty(), "{tier:?}");
        assert_eq!(w.skill(), Verdict::NoOpinion, "{tier:?}");
    }
}

#[test]
fn files_git_tracks_stay_blocked_and_no_approval_is_offered() {
    for tier in [Tier::Relaxed, Tier::Medium] {
        let w = World::new(&format!("tracked-{tier:?}"), tier);
        w.sweep();
        pause();
        w.write("node_modules/fsevents/fsevents.node", ELF);
        // The project's repository lists it: it came with a pull.
        let name = b".claude/skills/browser/node_modules/fsevents/fsevents.node";
        let mut index = b"DIRC\0\0\0\x02\0\0\0\x01".to_vec();
        index.extend([0u8; 60]);
        index.extend((name.len() as u16).to_be_bytes());
        index.extend(name);
        index.resize(12 + ((index.len() - 12) / 8 + 1) * 8, 0);
        index.extend([0u8; 20]);
        fs::create_dir_all(w.project.join(".git")).unwrap();
        fs::write(w.project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(w.project.join(".git/index"), index).unwrap();
        let r = w.sweep();
        assert_eq!(r.blocked, vec![".claude/skills/browser".to_string()]);
        assert_eq!(w.entry().reason, Some(Reason::Combo), "{tier:?}");
        assert!(matches!(w.skill(), Verdict::Deny(_)), "{tier:?}");
        let why = w.request().unwrap_err().to_string();
        assert!(
            why.contains("no approval clears a combination rule")
                && why
                    .contains("remove .claude/skills/browser/node_modules and run the setup again"),
            "{why}"
        );
    }
}

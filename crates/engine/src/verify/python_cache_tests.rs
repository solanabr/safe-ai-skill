//! The files Python caches in a pack when one of its scripts runs, through the sweep and the
//! gates: no drift and no finding, and no cover for bytecode that came with the pack.

use super::*;
use crate::gate::Verdict;
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn tempdir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "safe-ai-skill-pycache-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base.canonicalize().unwrap()
}

/// `text` as Python's marshal writes a string it refers to again: an ASCII one under 256 bytes
/// with its length in one byte, a longer one or one with other letters in four.
fn marshal_text(text: &str) -> Vec<u8> {
    const REF: u8 = 0x80;
    let mut out = match (text.is_ascii(), u8::try_from(text.len())) {
        (true, Ok(len)) => vec![b'z' | REF, len],
        (ascii, _) => {
            let kind = if ascii { b'a' } else { b'u' };
            let len = u32::try_from(text.len()).unwrap();
            [&[kind | REF][..], &len.to_le_bytes()].concat()
        }
    };
    out.extend_from_slice(text.as_bytes());
    out
}

struct World {
    data: DataDir,
    project: PathBuf,
    pack: PathBuf,
}

impl World {
    /// A project with the pack `.claude/skills/forms`: a script and the module it imports.
    fn new(tag: &str) -> World {
        World::at(tempdir(tag), tag)
    }

    /// [`World::new`] with the project in `project`, which is made.
    fn at(project: PathBuf, tag: &str) -> World {
        let data = DataDir {
            path: tempdir(&format!("{tag}-data")),
            trusted: true,
        };
        let pack = project.join(".claude/skills/forms");
        fs::create_dir_all(pack.join("scripts")).unwrap();
        fs::write(pack.join("SKILL.md"), "---\nname: forms\n---\n# forms\n").unwrap();
        fs::write(pack.join("scripts/fill.py"), "import helpers\n").unwrap();
        fs::write(pack.join("scripts/helpers.py"), "def hi():\n    return 1\n").unwrap();
        World {
            data,
            project,
            pack,
        }
    }

    fn policy(tier: Tier) -> crate::policy::Policy {
        let mut p = crate::policy::Policy::default();
        p.supply_chain.verify_skills_dirs = vec![".claude/skills".into()];
        p.runtime.tier = tier;
        p
    }

    fn sweep(&self, tier: Tier) -> SessionResult {
        sweep_within(
            &self.data,
            &self.project,
            &self.project.join("no-user-skills"),
            &World::policy(tier),
            grading::scan_pack_until,
            Duration::from_secs(20),
        )
    }

    fn skill(&self, tier: Tier) -> Verdict {
        let v = enforce::skill_verdict_in(
            &self.data,
            &self.project,
            &self.project.join("no-user-skills"),
            &World::policy(tier),
            "forms",
            grading::scan_pack_until,
            enforce::Limits::default(),
        );
        tier_action(v, tier)
    }

    fn entry(&self) -> state::PackEntry {
        state::load(&self.data).state.packs[&state::key_of(&self.pack)].clone()
    }

    /// The bytecode of `helpers.py`, as a Python that compiled it under `path` writes it.
    fn cache(&self, path: &str) {
        self.cache_recording(&[path]);
    }

    /// [`World::cache`], with each of `paths` recorded as a file the code came from.
    fn cache_recording(&self, paths: &[&str]) {
        let source = self.pack.join("scripts/helpers.py");
        let meta = fs::metadata(&source).unwrap();
        let mtime = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap();
        self.write_cache(mtime.as_secs() as u32, paths);
    }

    fn cache_for(&self, mtime: u32, path: &str) {
        self.write_cache(mtime, &[path]);
    }

    fn write_cache(&self, mtime: u32, paths: &[&str]) {
        let size = fs::metadata(self.pack.join("scripts/helpers.py"))
            .unwrap()
            .len() as u32;
        let mut bytes = b"\xa7\x0d\x0d\x0a\0\0\0\0".to_vec();
        bytes.extend_from_slice(&mtime.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        for path in paths {
            bytes.push(0xe3);
            bytes.extend_from_slice(&marshal_text(path));
        }
        let dir = self.pack.join("scripts/__pycache__");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("helpers.cpython-311.pyc"), bytes).unwrap();
    }

    fn source(&self) -> String {
        let path = self.pack.join("scripts/helpers.py");
        path.to_str()
            .unwrap()
            .trim_start_matches(r"\\?\")
            .to_string()
    }
}

#[test]
fn running_a_packs_own_script_changes_nothing_about_the_pack() {
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let w = World::new(&format!("run-{tier:?}"));
        w.sweep(tier);
        let pinned = w.entry();
        assert_eq!(pinned.state, state::PackStatus::Clean, "{tier:?}");
        w.cache(&w.source());
        // The Skill gate verifies a touched pack on the spot, the sweep every one.
        assert_eq!(w.skill(tier), Verdict::NoOpinion, "{tier:?}");
        let r = w.sweep(tier);
        assert!(
            r.blocked.is_empty() && r.reported.is_empty(),
            "{tier:?}: {r:?}"
        );
        assert!(!r.system_message.contains("forms"), "{tier:?}: {r:?}");
        let now = w.entry();
        assert_eq!(
            (now.state, now.tree_hash),
            (pinned.state, pinned.tree_hash),
            "{tier:?}"
        );
    }
}

#[test]
fn a_pack_first_seen_with_its_caches_is_clean() {
    let w = World::new("first");
    w.cache(&w.source());
    assert_eq!(w.skill(Tier::Relaxed), Verdict::NoOpinion);
    assert!(w.sweep(Tier::Relaxed).reported.is_empty());
    assert_eq!(w.entry().state, state::PackStatus::Clean);
}

/// The source's path as the cache records it, whatever its letters: a `z` followed by a byte that
/// counts the rest of the path looks like the start of a string too, and a path of 256 bytes or
/// more has its length in four bytes. Each pack is first seen with its cache, which is clean.
#[test]
fn a_cache_recording_its_sources_path_is_clean_whatever_the_path() {
    let cases = [
        // 97 bytes after `za`, as many as `a` counts.
        ("za", "za/".to_string() + &"p".repeat(56), Some("za")),
        // 195 bytes after `z` and the first byte of `é`: from there the text is no UTF-8.
        ("zutf", "zé/".to_string() + &"p".repeat(153), Some("zé")),
        ("long", "q".repeat(200), None),
    ];
    let mut wrong = Vec::new();
    for (tag, below, marked) in cases {
        let w = World::at(tempdir(tag).join(below), tag);
        let source = w.source();
        match marked {
            // The byte after the `z` counts what follows it.
            Some(marked) => {
                let folder = format!("{0}{marked}{0}", std::path::MAIN_SEPARATOR);
                let at = source.find(&folder).unwrap() + 2;
                let counted = usize::from(source.as_bytes()[at]);
                assert_eq!(source.len() - (at + 1), counted, "{tag}");
            }
            None => assert!(source.len() >= 256, "{tag}: {}", source.len()),
        }
        w.cache(&source);
        let verdict = w.skill(Tier::Relaxed);
        if verdict != Verdict::NoOpinion {
            wrong.push(format!("{tag}: {verdict:?}"));
            continue;
        }
        assert!(w.sweep(Tier::Relaxed).reported.is_empty(), "{tag}");
        assert_eq!(w.entry().state, state::PackStatus::Clean, "{tag}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A cache that records no path of the source, here, came with the pack and still blocks: a path
/// of another machine, another file of the source's name, or two paths.
#[test]
fn a_cache_recording_another_path_blocks() {
    let other = tempdir("elsewhere").join("scripts/helpers.py");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, "def hi():\n    return 1\n").unwrap();
    let other = other.to_str().unwrap().to_string();
    for (tag, what) in [
        ("foreign", "a path of another machine"),
        ("namesake", "another file of the source's name"),
        ("twice", "two paths"),
    ] {
        let w = World::new(tag);
        let source = w.source();
        let paths: Vec<&str> = match tag {
            "foreign" => vec!["/home/author/forms/scripts/helpers.py"],
            "namesake" => vec![&other],
            _ => vec![&source, &other],
        };
        w.cache_recording(&paths);
        assert!(matches!(w.skill(Tier::Relaxed), Verdict::Deny(_)), "{what}");
        let r = w.sweep(Tier::Relaxed);
        let pack = ".claude/skills/forms".to_string();
        assert_eq!(r.blocked, vec![pack], "{what}: {r:?}");
        assert_eq!(w.entry().reason, Some(state::Reason::Combo), "{what}");
    }
}

#[test]
fn shipped_bytecode_that_comes_alive_blocks() {
    let w = World::new("alive");
    // Prepared for a time the source does not have yet: Python ignores it, and it warns.
    let chosen = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    w.cache_for(1_700_000_000, "/home/author/forms/helpers.py");
    w.sweep(Tier::Relaxed);
    let before = w.entry();
    assert_eq!(before.state, state::PackStatus::Warned, "{before:?}");
    assert_eq!(w.skill(Tier::Relaxed), Verdict::NoOpinion);
    // The same content with the chosen time: an archive of it unpacked over the pack.
    let set = |time: SystemTime| {
        fs::File::options()
            .write(true)
            .open(w.pack.join("scripts/helpers.py"))
            .unwrap()
            .set_modified(time)
            .unwrap();
    };
    set(chosen);
    assert!(matches!(w.skill(Tier::Relaxed), Verdict::Deny(_)));
    let r = w.sweep(Tier::Relaxed);
    assert_eq!(r.blocked, vec![".claude/skills/forms".to_string()], "{r:?}");
    let now = w.entry();
    assert_eq!(now.reason, Some(state::Reason::Combo));
    assert_eq!(
        now.tree_hash, before.tree_hash,
        "the content is still the pinned one"
    );
}

#[test]
fn only_checked_cache_files_beside_their_source_are_no_content() {
    let w = World::new("hash");
    let base = state::tree_hash(&w.pack);
    let cached = w.pack.join("scripts/__pycache__/helpers.cpython-311.pyc");
    w.cache(&w.source());
    assert_eq!(state::tree_hash(&w.pack), base);
    // Any other file there, or the same one elsewhere, is.
    let bytes = fs::read(&cached).unwrap();
    for (what, rel, body) in [
        (
            "without its source",
            "scripts/__pycache__/gone.cpython-311.pyc",
            bytes.clone(),
        ),
        (
            "outside the cache folder",
            "scripts/helpers.pyc",
            bytes.clone(),
        ),
        (
            "another file",
            "scripts/__pycache__/helpers.py",
            b"x = 1\n".to_vec(),
        ),
        (
            "tied to a hash",
            "scripts/__pycache__/helpers.cpython-312.pyc",
            [&bytes[..4], &[1, 0, 0, 0], &bytes[8..]].concat(),
        ),
    ] {
        let at = w.pack.join(rel);
        fs::write(&at, body).unwrap();
        assert_ne!(state::tree_hash(&w.pack), base, "{what}");
        fs::remove_file(&at).unwrap();
    }
    assert_eq!(state::tree_hash(&w.pack), base);
}

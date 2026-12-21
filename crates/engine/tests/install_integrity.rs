//! The local installer must keep the last usable pack and all earlier pins on a failed update.

mod common;

use common::{Invocation, Run, TempDir};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

struct World {
    project: TempDir,
    home: TempDir,
    data: TempDir,
}

impl World {
    fn new() -> Self {
        Self {
            project: TempDir::new("install-project"),
            home: TempDir::new("install-home"),
            data: TempDir::new("install-data"),
        }
    }

    fn skills(&self) -> PathBuf {
        self.home.join(".claude/skills")
    }

    fn source(&self) -> PathBuf {
        self.project.join(".claude/skills")
    }

    fn pins(&self) -> PathBuf {
        self.data.join("lockfile.json")
    }

    fn install(&self, from: Option<&Path>) -> Invocation<'_> {
        let mut args = vec!["install"];
        if let Some(dir) = from {
            args.extend([
                "--from",
                dir.to_str().unwrap(),
                "--home",
                self.home.path().to_str().unwrap(),
            ]);
        }
        Invocation::new(&args)
            .cwd(self.project.path())
            .home(self.home.path())
            .plugin_data(self.data.path())
            .env("XDG_DATA_HOME", self.home.join("xdg").to_str().unwrap())
    }
}

fn pack(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("SKILL.md"), body).unwrap();
    path
}

fn failure(output: Run, status: &str) -> Value {
    let result = output.json();
    assert_eq!(result["status"], status, "{result}");
    assert_eq!(output.code, Some(1), "{result}");
    result
}

#[test]
fn same_root_refuses_before_either_pack_is_touched() {
    let world = World::new();
    let a = pack(&world.skills(), "alpha", "# Alpha");
    let b = pack(&world.skills(), "beta", "# Beta");
    let result = failure(world.install(Some(&world.skills())).run(), "error");
    assert!(result["error"].as_str().unwrap().contains("overlap"));
    let alias = world.home.join(".CLAUDE/SKILLS");
    if alias.is_dir() {
        failure(world.install(Some(&alias)).run(), "error");
    }
    assert_eq!(fs::read_to_string(a.join("SKILL.md")).unwrap(), "# Alpha");
    assert_eq!(fs::read_to_string(b.join("SKILL.md")).unwrap(), "# Beta");
    assert!(!world.pins().exists());
}

#[test]
fn reject_both_directions_of_nesting_including_a_missing_target() {
    let world = World::new();
    pack(world.home.path(), "alpha", "# Alpha");
    failure(world.install(Some(world.home.path())).run(), "error");
    assert!(!world.skills().exists());
    let nested = world.skills().join("source");
    pack(&nested, "beta", "# Beta");
    failure(world.install(Some(&nested)).run(), "error");
    assert!(!world.skills().join("beta").exists());
    assert!(!world.pins().exists());
}

#[cfg(unix)]
#[test]
fn aliases_of_the_root_or_a_single_destination_are_refused_up_front() {
    use std::os::unix::fs::symlink;
    let world = World::new();
    let old = pack(&world.skills(), "alpha", "# Old");
    symlink(world.skills(), world.project.join("alias")).unwrap();
    failure(
        world.install(Some(&world.project.join("alias"))).run(),
        "error",
    );
    pack(&world.source(), "beta", "# Beta");
    symlink(&old, world.source().join("alpha")).unwrap();
    failure(world.install(Some(&world.source())).run(), "error");
    assert_eq!(fs::read_to_string(old.join("SKILL.md")).unwrap(), "# Old");
    assert!(!world.skills().join("beta").exists());
    assert!(!world.pins().exists());
}

#[cfg(unix)]
#[test]
fn a_destination_link_back_to_the_source_stays_intact() {
    use std::os::unix::fs::symlink;
    let world = World::new();
    let source = pack(&world.source(), "alpha", "# New");
    fs::create_dir_all(world.skills()).unwrap();
    let link = world.skills().join("alpha");
    symlink(&source, &link).unwrap();
    failure(world.install(Some(&world.source())).run(), "error");
    assert_eq!(fs::read_link(link).unwrap(), source);
    assert_eq!(
        fs::read_to_string(source.join("SKILL.md")).unwrap(),
        "# New"
    );
}

#[test]
fn unwritable_lockfile_names_the_unpinned_pack_in_both_modes() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Alpha");
    fs::create_dir(world.pins()).unwrap();
    for source in [Some(world.source().as_path()), None] {
        let result = failure(world.install(source).run(), "partial");
        assert_eq!(result["unpinned"], json!(["alpha"]), "{result}");
        assert!(result["error"].as_str().unwrap().contains("lockfile.json"));
        assert!(world.pins().is_dir());
    }
}

#[test]
fn one_invalid_field_does_not_erase_other_pins_in_either_mode() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Alpha");
    for malformed in [
        r#"{"skills":{"old":{"sha256":"abc"},"bad":{"sha256":42}}}"#,
        "[]",
        "{",
    ] {
        fs::write(world.pins(), malformed).unwrap();
        for source in [Some(world.source().as_path()), None] {
            let result = failure(world.install(source).run(), "error");
            assert!(result["error"].as_str().unwrap().contains("lockfile.json"));
            assert_eq!(fs::read_to_string(world.pins()).unwrap(), malformed);
            assert!(!world.skills().join("alpha").exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn a_link_at_the_lockfile_is_neither_followed_nor_replaced() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Alpha");
    let other = world.data.join("other");
    fs::write(&other, "{}").unwrap();
    std::os::unix::fs::symlink(&other, world.pins()).unwrap();
    failure(world.install(Some(&world.source())).run(), "error");
    assert_eq!(fs::read_link(world.pins()).unwrap(), other);
    assert_eq!(fs::read_to_string(other).unwrap(), "{}");
    assert!(!world.skills().join("alpha").exists());
}

#[test]
fn a_positional_array_is_not_a_valid_pin() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Alpha");
    for malformed in [
        r#"{"skills":{"prior":["not-an-object"]}}"#,
        r#"{"mcps":{"prior":["bad"]}}"#,
        r#"{"ext":{"prior":["bad"]}}"#,
    ] {
        fs::write(world.pins(), malformed).unwrap();
        failure(world.install(Some(&world.source())).run(), "error");
        assert_eq!(fs::read_to_string(world.pins()).unwrap(), malformed);
        assert!(!world.skills().join("alpha").exists());
    }
}

#[test]
fn untouched_pins_keep_their_extra_fields() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Alpha");
    let old = json!({"sha256":"abc", "future": {"source_id": 7}});
    let pins = json!({"skills":{"prior":old}, "extra":[1]});
    fs::write(world.pins(), pins.to_string()).unwrap();
    let run = world.install(Some(&world.source())).run();
    assert_eq!(run.code, Some(0), "{}", run.stdout);
    let pins: Value = serde_json::from_slice(&fs::read(world.pins()).unwrap()).unwrap();
    assert_eq!(pins["skills"]["prior"], old);
    assert_eq!(pins["extra"], json!([1]));
    assert_eq!(pins["skills"]["alpha"]["origin"], "install");
}

#[test]
fn an_in_place_name_collision_cannot_replace_a_managed_user_pin() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Installed");
    let copy = world.install(Some(&world.source())).run();
    assert_eq!(copy.code, Some(0), "{}", copy.stdout);
    let before = fs::read(world.pins()).unwrap();
    pack(
        &world.source(),
        "alpha",
        "# Another pack with the same name",
    );
    let result = failure(world.install(None).run(), "partial");
    assert_eq!(result["failed"][0]["skill"], "alpha", "{result}");
    assert!(result["failed"][0]["error"]
        .as_str()
        .unwrap()
        .contains("installed"));
    assert_eq!(result["verified"], json!([]), "{result}");
    assert_eq!(fs::read(world.pins()).unwrap(), before);
}

#[test]
fn verifying_the_user_pack_itself_keeps_its_install_origin_and_source() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Installed");
    let copy = world.install(Some(&world.source())).run();
    assert_eq!(copy.code, Some(0), "{}", copy.stdout);
    let checked = world.install(None).cwd(world.home.path()).run();
    assert_eq!(checked.code, Some(0), "{}", checked.stdout);
    assert_eq!(checked.json()["verified"], json!(["alpha"]));
    let pins: Value = serde_json::from_slice(&fs::read(world.pins()).unwrap()).unwrap();
    assert_eq!(pins["skills"]["alpha"]["origin"], "install");
    assert_eq!(
        pins["skills"]["alpha"]["source"],
        world.source().canonicalize().unwrap().to_str().unwrap()
    );
}

#[test]
fn a_preexisting_shared_temp_file_is_never_used_or_removed() {
    let world = World::new();
    pack(&world.source(), "alpha", "# Alpha");
    let temp = world.data.join("lockfile.json.tmp");
    fs::write(&temp, "owned by another process").unwrap();
    let run = world.install(Some(&world.source())).run();
    assert_eq!(run.code, Some(0), "{}", run.stdout);
    assert!(world.pins().is_file());
    assert_eq!(
        fs::read_to_string(temp).unwrap(),
        "owned by another process"
    );
}

#[cfg(unix)]
#[test]
fn a_failed_copy_preserves_old_files_and_pin_and_other_packs_can_install() {
    use std::os::unix::fs::PermissionsExt;
    let world = World::new();
    let old = pack(&world.skills(), "alpha", "# Old");
    fs::write(old.join("extra"), "keep").unwrap();
    fs::write(world.pins(), r#"{"skills":{"alpha":{"sha256":"old"}}}"#).unwrap();
    let file = pack(&world.source(), "alpha", "# New").join("unreadable.txt");
    fs::write(&file, "secret").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&file).is_ok() {
        // Root can still copy a mode-000 file.
        return;
    }
    pack(&world.source(), "beta", "# Beta");
    let result = failure(world.install(Some(&world.source())).run(), "partial");
    assert_eq!(result["failed"][0]["skill"], "alpha", "{result}");
    assert_eq!(result["installed"], json!(["beta"]), "{result}");
    assert_eq!(fs::read_to_string(old.join("SKILL.md")).unwrap(), "# Old");
    assert_eq!(fs::read_to_string(old.join("extra")).unwrap(), "keep");
    assert_eq!(fs::read_dir(world.skills()).unwrap().count(), 2);
    let pins: Value = serde_json::from_slice(&fs::read(world.pins()).unwrap()).unwrap();
    assert_eq!(pins["skills"]["alpha"]["sha256"], "old");
    assert_eq!(pins["skills"]["beta"]["origin"], "install");
}

#[test]
fn a_non_directory_target_is_preserved_and_reported() {
    let world = World::new();
    pack(&world.source(), "alpha", "# New");
    fs::create_dir_all(world.skills()).unwrap();
    let target = world.skills().join("alpha");
    fs::write(&target, "other file").unwrap();
    let result = failure(world.install(Some(&world.source())).run(), "partial");
    assert_eq!(result["failed"][0]["skill"], "alpha", "{result}");
    assert_eq!(fs::read_to_string(target).unwrap(), "other file");
    assert_eq!(fs::read_dir(world.skills()).unwrap().count(), 1);
}

#[test]
fn simultaneous_installs_wait_for_the_writer_and_keep_both_pins() {
    let world = World::new();
    let a = world.project.join("one");
    let b = world.project.join("two");
    pack(&a, "alpha", "# Alpha");
    pack(&b, "beta", "# Beta");
    // Occupy the install lock so both commands reach the same barrier before copying.
    let path = world.data.join("install.lock");
    let lock = fs::File::create_new(&path).unwrap();
    #[cfg(unix)]
    lock.lock().unwrap();
    let early = thread::scope(|s| {
        let first = s.spawn(|| world.install(Some(&a)).run());
        let second = s.spawn(|| world.install(Some(&b)).run());
        thread::sleep(Duration::from_millis(300));
        let early = first.is_finished() || second.is_finished();
        drop(lock);
        #[cfg(not(unix))]
        fs::remove_file(path).unwrap();
        for worker in [first, second] {
            let result = worker.join().unwrap();
            assert_eq!(result.code, Some(0), "{}", result.stdout);
        }
        early
    });
    assert!(!early, "an install ignored the writer lock");
    let pins: Value = serde_json::from_slice(&fs::read(world.pins()).unwrap()).unwrap();
    assert_eq!(pins["skills"]["alpha"]["origin"], "install");
    assert_eq!(pins["skills"]["beta"]["origin"], "install");
}

#[cfg(feature = "test-hooks")]
fn during_swap(world: &World, action: impl FnOnce()) -> Run {
    let barrier = world.data.join("pause");
    fs::write(&barrier, "").unwrap();
    thread::scope(|s| {
        let child = s.spawn(|| {
            world
                .install(Some(&world.source()))
                .env(
                    "SAFE_AI_SKILL_TEST_INSTALL_PAUSE",
                    barrier.to_str().unwrap(),
                )
                .run()
        });
        let start = std::time::Instant::now();
        while !barrier.with_extension("ready").exists() {
            assert!(
                !child.is_finished(),
                "installer never paused at replacement"
            );
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "never reached replacement"
            );
            thread::sleep(Duration::from_millis(5));
        }
        action();
        fs::remove_file(&barrier).unwrap();
        child.join().unwrap()
    })
}

#[cfg(feature = "test-hooks")]
#[test]
fn failed_final_rename_restores_the_previous_directory() {
    let world = World::new();
    let old = pack(&world.skills(), "alpha", "# Old");
    pack(&world.source(), "alpha", "# New");
    let run = during_swap(&world, || {
        assert!(!old.exists());
        let staged = fs::read_dir(world.skills())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".alpha.sas-new-")
            })
            .unwrap();
        fs::remove_dir_all(staged.join("new")).unwrap();
    });
    let result = failure(run, "partial");
    assert_eq!(result["failed"][0]["skill"], "alpha", "{result}");
    assert_eq!(fs::read_to_string(old.join("SKILL.md")).unwrap(), "# Old");
    assert_eq!(fs::read_dir(world.skills()).unwrap().count(), 1);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_second_installer_waits_while_the_first_replaces_a_pack() {
    let world = World::new();
    pack(&world.source(), "alpha", "# New");
    let other = world.project.join("other");
    pack(&other, "beta", "# Beta");
    thread::scope(|s| {
        let mut second = None;
        let first = during_swap(&world, || {
            let lock = fs::File::open(world.data.join("install.lock")).unwrap();
            #[cfg(unix)]
            assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
            drop(lock);
            let child = s.spawn(|| world.install(Some(&other)).run());
            thread::sleep(Duration::from_millis(150));
            assert!(!child.is_finished());
            second = Some(child);
        });
        assert_eq!(first.code, Some(0), "{}", first.stdout);
        let result = second.unwrap().join().unwrap();
        assert_eq!(result.code, Some(0), "{}", result.stdout);
    });
    let pins: Value = serde_json::from_slice(&fs::read(world.pins()).unwrap()).unwrap();
    assert_eq!(pins["skills"]["alpha"]["origin"], "install");
    assert_eq!(pins["skills"]["beta"]["origin"], "install");
}

#[cfg(feature = "test-hooks")]
#[test]
fn in_place_discovery_waits_until_the_new_version_is_visible() {
    let world = World::new();
    pack(&world.skills(), "alpha", "# Old");
    pack(&world.skills(), "beta", "# Already here");
    pack(&world.source(), "alpha", "# New");
    thread::scope(|s| {
        let mut verifier = None;
        let first = during_swap(&world, || {
            assert!(!world.skills().join("alpha").exists());
            verifier = Some(s.spawn(|| world.install(None).cwd(world.home.path()).run()));
            thread::sleep(Duration::from_millis(150));
        });
        assert_eq!(first.code, Some(0), "{}", first.stdout);
        let checked = verifier.unwrap().join().unwrap();
        assert_eq!(checked.code, Some(0), "{}", checked.stdout);
        let result = checked.json();
        let names = result["verified"].as_array().unwrap();
        assert_eq!(names.len(), 2, "{result}");
        assert!(
            names.contains(&json!("alpha")) && names.contains(&json!("beta")),
            "{result}"
        );
    });
}

#[cfg(feature = "test-hooks")]
#[test]
fn failed_pin_rename_after_a_successful_copy_is_partial() {
    let world = World::new();
    pack(&world.source(), "alpha", "# New");
    let run = during_swap(&world, || fs::create_dir(world.pins()).unwrap());
    let result = failure(run, "partial");
    assert_eq!(result["installed"], json!(["alpha"]), "{result}");
    assert_eq!(result["unpinned"], json!(["alpha"]), "{result}");
    assert!(result["error"].as_str().unwrap().contains("lockfile.json"));
    assert!(world.skills().join("alpha/SKILL.md").is_file());
    assert!(!fs::read_dir(world.data.path()).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with(".tmp")));
}

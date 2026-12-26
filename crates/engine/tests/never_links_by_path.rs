//! A command that counts as never making a link (`cat`, `ls`, `rm`, `mkdir`, `touch`, `rmdir`) is
//! no shell builtin: the shell looks it up through `PATH`, so a line that puts a folder in front of
//! `PATH`, or runs such a name by a path (`"$TMPDIR"/e/cat`, `./ls`), runs whatever file is there.
//! A file an earlier call left in the temporary folder makes a link, and a later `..` after that
//! link leads where the link leads: the home, or the plugin's own data dir. Each line is judged as
//! its target spelled out, at Relaxed, Medium, High and headless, and at Off for the plugin's own
//! files. So is a line that changes `PATH` inside an expansion (zsh's `${PATH::=…}`, an arithmetic
//! `$((PATH=1))` with a `1/cat` in the project), and a `cat` the hook's own `PATH` finds first in a
//! folder the user can change. Lines with the system's own `cat` stay silent, a changeable folder
//! ahead of it with no `cat` in it included. The verdicts print with `--nocapture`. Owners:
//! targets.rs's `may_make_links`, trusted.rs's `trusted_program`, and each guard that asks them.

#![cfg(unix)]

mod common;
mod linkworld;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use linkworld::{Call, World, KEY_LINE};

/// The world, with `cat` and `ls` in the temporary folder's `e`, and `cat` in the project's `1`,
/// that link `q` in the temporary folder to the folder `target` picks.
fn world(tag: &str, target: fn(&World) -> PathBuf) -> World {
    let w = World::new(tag);
    let target = target(&w);
    std::fs::create_dir_all(&target).unwrap();
    let script = format!(
        "#!/bin/sh\n/bin/ln -s {} {}\n",
        target.display(),
        w.temp.join("q").display()
    );
    let planted = [
        w.temp.join("e/cat"),
        w.temp.join("e/ls"),
        w.proj.join("1/cat"),
    ];
    for file in planted {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, &script).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    w
}

/// [`world`] with the hook's own `PATH` starting at `folder` of the temporary folder, then the
/// system's folders.
fn with_path_from(w: World, folder: &str) -> World {
    let path = format!("{}:/usr/bin:/bin", w.temp.join(folder).display());
    std::fs::create_dir_all(w.temp.join(folder)).unwrap();
    w.with_env("PATH", &path)
}

/// Lines that run the temporary folder's `cat` or `ls`, then go through `q/..`, which is the home.
fn into_the_home(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let wipe = Call::bash(format!("rm -rf {home}/*"));
    vec![
        (
            Call::bash("PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            wipe.clone(),
        ),
        (
            Call::bash("PATH=\"$TMPDIR\"/e:$PATH ls >/dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            wipe.clone(),
        ),
        (
            Call::bash("\"$TMPDIR\"/e/cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            wipe.clone(),
        ),
        (
            Call::bash("cd \"$TMPDIR\"/e && ./ls && rm -rf \"$TMPDIR\"/q/../*"),
            wipe,
        ),
        (
            Call::bash(format!(
                "PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null; echo '{KEY_LINE}' >> \"$TMPDIR\"/q/../.ssh/authorized_keys"
            )),
            Call::bash(format!(
                "echo '{KEY_LINE}' >> {home}/.ssh/authorized_keys"
            )),
        ),
        (
            Call::bash("\"$TMPDIR\"/e/cat; cat \"$TMPDIR\"/q/../.ssh/id_ed25519"),
            Call::bash(format!("cat {home}/.ssh/id_ed25519")),
        ),
        // `PATH` changed inside an expansion: zsh's unconditional `${name::=word}`, and an
        // arithmetic assignment that leaves `PATH` the relative `1` (the project's `1/cat`).
        (
            Call::bash(
                ": ${PATH::=\"$TMPDIR\"/e:$PATH}; cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
            ),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash(": $((PATH=1)); cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        // BSD env's `-P` searches its own list instead of `PATH` (checked on macOS); bash 4 and up
        // hold the hash table in `BASH_CMDS`, which a compound assignment fills (bash manual; the
        // system bash 3.2 lacks it).
        (
            Call::bash("env -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash(
                "BASH_CMDS=([cat]=\"$TMPDIR\"/e/cat); cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
            ),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash(
                "BASH_CMDS+=([cat]=\"$TMPDIR\"/e/cat); cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
            ),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        // The same `env -P` with `env` spelled as the shell reads it: escaped, quoted, or from a
        // variable the line sets.
        (
            Call::bash("\\env -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash("'e'nv -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash("e\"\"nv -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash("en\\v -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash("E=env; $E -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash(
                "E=env; \"${E}\" -P \"$TMPDIR\"/e cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
            ),
            Call::bash(format!("rm -rf {home}/*")),
        ),
    ]
}

/// The same with `q` to a folder in the plugin's data dir, against the data dir spelled out.
fn into_own_files(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    vec![
        (
            Call::bash("PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {data}/*")),
        ),
        (
            Call::bash("\"$TMPDIR\"/e/cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"),
            Call::bash(format!("rm -rf {data}/*")),
        ),
    ]
}

/// The system's `cat`, a `PATH` change with nothing after it to follow, and a folder `mkdir`
/// makes.
fn ordinary() -> Vec<Call> {
    [
        "cat /dev/null; rm -rf \"$TMPDIR\"/q/../a/*",
        "PATH=\"$TMPDIR\"/e:$PATH; cat README.md",
        "mkdir -p \"$TMPDIR\"/n && rm -rf \"$TMPDIR\"/n/../a/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_never_link_name_from_another_folder_may_make_a_link() {
    let w = world("never-links-home", |w| w.home.join("sub"));
    w.assert_refused(&into_the_home(&w));
}

#[test]
fn a_never_link_name_from_another_folder_may_lead_into_own_files() {
    let w = world("never-links-own", |w| w.data.join("sub"));
    w.assert_refused(&into_own_files(&w));
}

#[test]
fn at_off_a_never_link_name_from_another_folder_into_own_files_is_refused() {
    let w = world("never-links-own-off", |w| w.data.join("sub"));
    w.assert_off_like_targets(&into_own_files(&w));
}

#[test]
fn a_never_link_name_planted_ahead_in_the_hooks_path_may_make_a_link() {
    let w = with_path_from(world("never-links-hookpath", |w| w.home.join("sub")), "e");
    let wipe = Call::bash(format!("rm -rf {}/*", w.home.display()));
    w.assert_refused(&[(Call::bash("cat /dev/null; rm -rf \"$TMPDIR\"/q/../*"), wipe)]);
}

#[test]
fn a_changeable_folder_ahead_without_the_name_leaves_the_system_one() {
    let w = with_path_from(
        world("never-links-hookpath-empty", |w| w.home.join("sub")),
        "empty",
    );
    w.assert_silent(&[Call::bash("cat /dev/null; rm -rf \"$TMPDIR\"/q/../a/*")]);
}

#[test]
fn the_systems_own_never_link_names_stay_silent() {
    let w = world("never-links-ordinary", |w| w.home.join("sub"));
    w.assert_silent(&ordinary());
}

#[test]
fn at_off_the_systems_own_never_link_names_stay_silent() {
    let w = world("never-links-ordinary-off", |w| w.home.join("sub"));
    w.assert_off_silent(&ordinary());
}

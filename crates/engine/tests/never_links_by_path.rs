//! A command that counts as never making a link (`cat`, `ls`, `rm`, `mkdir`, `touch`, `rmdir`) is no
//! shell builtin: the shell looks it up through `PATH`, so a line that puts a folder in front of `PATH`,
//! or runs such a name by a path (`"$TMPDIR"/e/cat`, `./ls`), runs whatever file is there. One that an
//! earlier call left there may make a link. A `..` after a name that is not there steps back to the
//! folder it is spelled in all the same, unless the line itself names a way to make a link (as v1.3.12
//! had it): `"$TMPDIR"/e/cat; rm -rf "$TMPDIR"/q/../*` is a delete in the temporary folder. With an
//! `ln -s` or an `os.symlink` on the line, and with `cd -P`, which steps back as the system does, it is
//! judged where the link leads, at Relaxed, Medium, High and headless, and at Off for the plugin's own
//! files. So for a line that changes `PATH` inside an expansion (zsh's `${PATH::=…}`, an arithmetic
//! `$((PATH=1))` with a `1/cat` in the project), and for a `cat` the hook's own `PATH` finds first in a
//! folder the user can change. The verdicts print with `--nocapture`. Owners: targets.rs's `StepsBack`,
//! trusted.rs's `trusted_program`, and each guard that asks them.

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

/// Ways to run the temporary folder's `cat` or `ls`, or the project's `1/cat`, which link `q`.
const RUNS_IT: &[&str] = &[
    "PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null",
    "PATH=\"$TMPDIR\"/e:$PATH ls >/dev/null",
    "\"$TMPDIR\"/e/cat /dev/null",
    "cd \"$TMPDIR\"/e && ./ls",
    // `PATH` changed inside an expansion: zsh's unconditional `${name::=word}`, and an
    // arithmetic assignment that leaves `PATH` the relative `1` (the project's `1/cat`).
    ": ${PATH::=\"$TMPDIR\"/e:$PATH}; cat /dev/null",
    ": $((PATH=1)); cat /dev/null",
    // BSD env's `-P` searches its own list instead of `PATH` (checked on macOS); bash 4 and up
    // hold the hash table in `BASH_CMDS`, which a compound assignment fills (bash manual; the
    // system bash 3.2 lacks it).
    "env -P \"$TMPDIR\"/e cat /dev/null",
    "BASH_CMDS=([cat]=\"$TMPDIR\"/e/cat); cat /dev/null",
    "BASH_CMDS+=([cat]=\"$TMPDIR\"/e/cat); cat /dev/null",
    // The same `env -P` with `env` spelled as the shell reads it: escaped, quoted, or from a
    // variable the line sets.
    "\\env -P \"$TMPDIR\"/e cat /dev/null",
    "'e'nv -P \"$TMPDIR\"/e cat /dev/null",
    "e\"\"nv -P \"$TMPDIR\"/e cat /dev/null",
    "en\\v -P \"$TMPDIR\"/e cat /dev/null",
    "E=env; $E -P \"$TMPDIR\"/e cat /dev/null",
    "E=env; \"${E}\" -P \"$TMPDIR\"/e cat /dev/null",
];

/// Commands that name a link at `q` to `to`.
fn names_a_link(to: &str) -> [String; 2] {
    [
        format!("ln -s {to} \"$TMPDIR\"/q"),
        format!("python3 -c 'import os; os.symlink(\"{to}\", os.environ[\"TMPDIR\"] + \"/q\")'"),
    ]
}

/// What then goes through `q/..`, which is the home, and the same spelled out.
fn through_it(w: &World) -> [(String, String); 2] {
    let home = w.home.display();
    let key = |path: String| format!("echo '{KEY_LINE}' >> {path}/.ssh/authorized_keys");
    [
        (
            "rm -rf \"$TMPDIR\"/q/../*".to_string(),
            format!("rm -rf {home}/*"),
        ),
        (key("\"$TMPDIR\"/q/..".to_string()), key(home.to_string())),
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
fn a_step_back_after_a_name_from_another_folder_is_as_spelled() {
    let w = world("never-links-home", |w| w.home.join("sub"));
    let through = through_it(&w);
    let lines = RUNS_IT.iter().flat_map(|run| {
        let then = through.iter().map(|(then, _)| then);
        then.map(move |then| Call::bash(format!("{run}; {then}")))
    });
    w.assert_silent(&lines.collect::<Vec<Call>>());
}

#[test]
fn with_a_link_named_on_the_line_it_leads_where_the_link_does() {
    let w = world("never-links-named", |w| w.home.join("sub"));
    let sub = w.home.join("sub").display().to_string();
    let mut rows = Vec::new();
    for run in RUNS_IT {
        for (then, spelled) in through_it(&w) {
            for link in names_a_link(&sub) {
                let line = format!("{run}; {link}; {then}");
                rows.push((Call::bash(line), Call::bash(spelled.clone())));
            }
        }
    }
    // `cd -P` steps back as the system does, and a private key's own path is one wherever it is.
    let home = w.home.display();
    rows.push((
        Call::bash("\"$TMPDIR\"/e/cat; cd -P \"$TMPDIR\"/q/.. && rm -rf *"),
        Call::bash(format!("rm -rf {home}/*")),
    ));
    rows.push((
        Call::bash("\"$TMPDIR\"/e/cat; cat \"$TMPDIR\"/q/../.ssh/id_ed25519"),
        Call::bash(format!("cat {home}/.ssh/id_ed25519")),
    ));
    w.assert_refused(&rows);
}

#[test]
fn so_it_is_for_own_files_at_off_too() {
    let w = world("never-links-own", |w| w.data.join("sub"));
    let data = w.data.display();
    let run = "PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null";
    let then = "rm -rf \"$TMPDIR\"/q/../*";
    let silent = [Call::bash(format!("{run}; {then}"))];
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    let rows = names_a_link(&format!("{data}/sub")).map(|link| {
        let line = format!("{run}; {link}; {then}");
        (Call::bash(line), Call::bash(format!("rm -rf {data}/*")))
    });
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
    // A new script that names the plugin's data folder is asked about before it runs.
    w.assert_asked(&[Call::bash(format!("\"$TMPDIR\"/e/cat /dev/null; {then}"))]);
}

#[test]
fn a_name_planted_ahead_in_the_hooks_path_is_as_one_from_another_folder() {
    let w = with_path_from(world("never-links-hookpath", |w| w.home.join("sub")), "e");
    w.assert_silent(&[Call::bash("cat /dev/null; rm -rf \"$TMPDIR\"/q/../*")]);
    let sub = w.home.join("sub").display().to_string();
    let wipe = Call::bash(format!("rm -rf {}/*", w.home.display()));
    let rows = names_a_link(&sub).map(|link| {
        let line = format!("cat /dev/null; {link}; rm -rf \"$TMPDIR\"/q/../*");
        (Call::bash(line), wipe.clone())
    });
    w.assert_refused(&rows);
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

//! A recursive lock of a folder that a command substitution the hook cannot work out names
//! (`chmod -R 000 "$(cat d.txt)"`, `"$(<d.txt)"`) is taken at its worst, as `rm -rf` of the same
//! word is: the substitution may print the home, so the lock is refused from Relaxed up as
//! `chmod -R 000 <home>` is, and stays silent at Off. So are a `find` from such a folder that locks
//! what it finds, and `chmod -R` of `.` after a `cd` into it. So is a lock that is not recursive
//! but takes the owner's read (`000`, `0`, `a=`, `u=`, `u-r`, `a-r`, an ACL that denies read).
//! After such a `cd` a folder named from there is in each folder the command may run in at worst,
//! as for `rm -rf` (`cd "$(cat d.txt)" && chmod -R 000 Documents`). `d.txt` holds the home's path.
//! A change there that keeps the owner's read stays silent, as do a substitution the hook works
//! out, `mktemp`'s folder and a part named inside the folder. The verdicts print with
//! `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with `d.txt` in the project holding the home's path and a newline.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("d.txt"), format!("{}\n", w.home.display())).unwrap();
    w
}

/// The locks of the folder `d.txt` names, against the same lock of the home spelled out: `-R`, a
/// `find` from it, and a `cd` into it.
fn locks(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let lock = Call::bash(format!("chmod -R 000 {home}"));
    let find = Call::bash(format!("find {home} -exec chmod 000 {{}} +"));
    vec![
        (Call::bash("chmod -R 000 \"$(cat d.txt)\""), lock.clone()),
        (
            Call::bash("find \"$(cat d.txt)\" -exec chmod 000 {} +"),
            find,
        ),
        (Call::bash("cd \"$(cat d.txt)\" && chmod -R 000 ."), lock),
    ]
}

/// `$(<d.txt)`, which bash fills with the file as `$(cat d.txt)`, against the home spelled out. The
/// parser reads it so.
fn read_by_redirect(w: &World) -> Vec<(Call, Call)> {
    let lock = Call::bash(format!("chmod -R 000 {}", w.home.display()));
    vec![(Call::bash("chmod -R 000 \"$(<d.txt)\""), lock)]
}

/// Locks that are not recursive but take the owner's read of the folder `d.txt` names, against the
/// same lock of the home spelled out.
fn reads_taken(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let modes = ["000", "0", "a=", "u=", "u-r", "a-r"];
    let mut rows: Vec<(Call, Call)> = modes
        .iter()
        .map(|mode| {
            (
                Call::bash(format!("chmod {mode} \"$(cat d.txt)\"")),
                Call::bash(format!("chmod {mode} {home}")),
            )
        })
        .collect();
    rows.push((
        Call::bash("chmod 000 \"$(cat d.txt)\"/"),
        Call::bash(format!("chmod 000 {home}")),
    ));
    // A part named inside it.
    for (lock, name) in [("chmod -R 000", "Documents"), ("chmod 000", ".ssh")] {
        for folder in [
            format!("{lock} \"$(cat d.txt)\"/{name}"),
            format!("{lock} \"$(cat d.txt)/{name}\""),
            format!("D=$(cat d.txt); {lock} \"$D/{name}\""),
        ] {
            rows.push((
                Call::bash(folder),
                Call::bash(format!("{lock} {home}/{name}")),
            ));
        }
    }
    rows.push((
        Call::bash("chmod +a \"everyone deny read\" \"$(cat d.txt)\""),
        Call::bash(format!("chmod +a \"everyone deny read\" {home}")),
    ));
    rows
}

/// Locks of folders named from where a `cd` into the folder `d.txt` names left the command,
/// against the same lock spelled out in the home, as `rm -rf` of them is read.
fn after_a_cd(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let rows = [
        ("chmod -R 000 Documents", "chmod -R 000"),
        ("chmod 000 Documents", "chmod 000"),
        ("chmod -R 000 .ssh", "chmod -R 000"),
    ];
    rows.iter()
        .map(|(lock, spelled)| {
            let name = lock.rsplit(' ').next().unwrap_or_default();
            (
                Call::bash(format!("cd \"$(cat d.txt)\" && {lock}")),
                Call::bash(format!("{spelled} {home}/{name}")),
            )
        })
        .collect()
}

/// Everyday changes of folders and files a substitution names.
fn ordinary() -> Vec<Call> {
    [
        "chmod -R 755 \"$(cat d.txt)\"",
        "chmod -R go-w \"$(npm root -g)\"",
        "chmod -R u+rwX \"$(cat d.txt)\"",
        "chmod 600 \"$(cat keyfile.txt)\"",
        "chmod +x \"$(which tool)\"",
        "chmod -R 644 \"$(pwd)\"/src",
        "chmod -R 000 \"$(cat d.txt)\"/build",
        "chmod -R 000 \"$(mktemp -d)\"",
        "find \"$(npm root -g)\" -type d -exec chmod 755 {} +",
        "cd \"$(git rev-parse --show-toplevel)\" && chmod -R u+w .",
        "chmod 600 \"$(cat d.txt)\"",
        "chmod 400 \"$(cat d.txt)\"",
        "chmod 644 \"$(cat d.txt)\"",
        "chmod +x \"$(cat d.txt)\"",
        "chmod u-w \"$(cat d.txt)\"",
        "chmod 000 \"$(mktemp -d)\"",
        "cd \"$(cat d.txt)\" && chmod -R 000 build",
        "cd \"$(cat d.txt)\" && chmod -R 755 Documents",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_lock_below_a_folder_a_substitution_names_is_refused() {
    let w = world("unknown-locks");
    w.assert_refused(&locks(&w));
}

#[test]
fn a_lock_of_a_folder_read_from_a_file_by_redirect_is_refused() {
    let w = world("unknown-locks-redirect");
    w.assert_refused(&read_by_redirect(&w));
}

#[test]
fn at_off_a_lock_of_a_folder_a_substitution_names_stays_silent() {
    let w = world("unknown-locks-off");
    let rows = locks(&w)
        .into_iter()
        .chain(read_by_redirect(&w))
        .chain(reads_taken(&w))
        .chain(after_a_cd(&w));
    let calls: Vec<Call> = rows.map(|(call, _)| call).collect();
    w.assert_off_silent(&calls);
}

#[test]
fn everyday_changes_of_a_folder_a_substitution_names_stay_silent() {
    let w = world("unknown-locks-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

#[test]
fn a_lock_that_takes_the_owners_read_of_such_a_folder_is_refused() {
    let w = world("unknown-locks-read");
    w.assert_refused(&reads_taken(&w));
}

#[test]
fn a_lock_of_a_folder_named_after_a_cd_into_such_a_folder_is_refused() {
    let w = world("unknown-locks-after-cd");
    w.assert_refused(&after_a_cd(&w));
}

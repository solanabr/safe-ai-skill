//! A lock of a folder directly in the home gets what `rm -rf` of it gets, as the delete guard sorts
//! the home's folders (wipe.rs `home_child()`). A folder it keeps is refused: one that holds
//! documents, keys or settings, one that holds repositories with work in them, or any other of the
//! user's. One the session could make again, made within the last day, is not. So folders made now,
//! as a test makes them, are silent both ways, and the same folders aged 30 days, as a real home's
//! are, are refused both ways (`~/Downloads`, `~/old-project`, `~/code`). `~/Documents` is refused
//! at any age. None of it at Off. The lock forms are `chmod 000`, `chmod -R a-w` and
//! `chflags uchg`.
//!
//! A folder is aged by moving its birth time back with `touch -t`, which macOS's APFS follows.
//! Where the file system keeps birth times that `touch` cannot move (Linux), the aged rows are
//! skipped. Where it keeps none, every folder counts as old, and the rows made now are skipped. The
//! verdicts print with `--nocapture`. Owners: locks.rs and wipe.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::path::Path;
use std::time::{Duration, SystemTime};

use linkworld::{Call, World};

/// The folders the delete guard keeps once they are old, and lets go while they are new.
const BY_AGE: [&str; 3] = ["Downloads", "old-project", "code"];

/// A world whose home holds `~/Downloads`, `~/old-project`, `~/code` with a repository that has a
/// commit made in it, and `~/Documents`, made now or aged 30 days.
fn world(tag: &str, aged: bool) -> World {
    let w = World::new(tag);
    for (rel, body) in [
        ("Downloads/a.zip", "x"),
        ("old-project/notes.txt", "x\n"),
        ("code/app/main.rs", "fn main() {}\n"),
        ("code/app/.git/HEAD", "ref: refs/heads/main\n"),
        (
            "code/app/.git/refs/heads/main",
            "1111111111111111111111111111111111111111\n",
        ),
        (
            "code/app/.git/logs/HEAD",
            "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 \
             A <a@b> 1700000000 +0000\tcommit (initial): start\n",
        ),
        ("Documents/notes.txt", "x\n"),
    ] {
        let path = w.home.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    if aged {
        for dir in ["Downloads", "old-project", "code", "code/app", "Documents"] {
            let status = std::process::Command::new("touch")
                .args(["-t", "202611200000"])
                .arg(w.home.join(dir))
                .status()
                .unwrap();
            assert!(status.success(), "touch -t {dir}");
        }
    }
    w
}

/// When `path` was made, where the file system keeps it.
fn birth(path: &Path) -> Option<SystemTime> {
    std::fs::symlink_metadata(path).ok()?.created().ok()
}

/// Whether each of `names` in the home counts as made more than a day ago: its birth time is
/// older than that, or the file system keeps none.
fn all_old(w: &World, names: &[&str]) -> bool {
    names.iter().all(|name| {
        birth(&w.home.join(name)).is_none_or(|made| {
            made.elapsed()
                .is_ok_and(|age| age > Duration::from_secs(86_400))
        })
    })
}

/// `rm -rf` of the folder `name` in the home, and its locks.
fn deletes_and_locks(name: &str) -> Vec<Call> {
    [
        format!("rm -rf ~/{name}"),
        format!("chmod 000 ~/{name}"),
        format!("chmod -R a-w ~/{name}"),
        format!("chflags uchg ~/{name}"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Each delete or lock of the folders `names`, against `rm -rf` of the folder spelled out.
fn against_the_delete(w: &World, names: &[&str]) -> Vec<(Call, Call)> {
    let home = w.home.display().to_string();
    names
        .iter()
        .flat_map(|name| {
            let delete = format!("rm -rf {home}/{name}");
            deletes_and_locks(name)
                .into_iter()
                .map(move |call| (call, Call::bash(delete.clone())))
        })
        .collect()
}

#[test]
fn folders_made_now_are_silent_both_ways() {
    let w = world("home-age-new", false);
    if birth(&w.home.join("Downloads")).is_none() {
        println!("skipped: this file system keeps no birth times, so every folder counts as old");
        return;
    }
    let calls: Vec<Call> = BY_AGE
        .iter()
        .flat_map(|name| deletes_and_locks(name))
        .collect();
    w.assert_silent(&calls);
    w.assert_off_silent(&calls);
}

#[test]
fn folders_a_month_old_are_refused_both_ways() {
    let w = world("home-age-old", true);
    if !all_old(&w, &BY_AGE) {
        println!("skipped: touch cannot move birth times back on this file system");
        return;
    }
    let rows = against_the_delete(&w, &BY_AGE);
    w.assert_refused(&rows);
    w.assert_like(&rows);
}

#[test]
fn at_off_folders_a_month_old_stay_silent() {
    let w = world("home-age-old-off", true);
    let calls: Vec<Call> = BY_AGE
        .iter()
        .flat_map(|name| deletes_and_locks(name))
        .collect();
    w.assert_off_silent(&calls);
}

#[test]
fn documents_are_refused_at_any_age() {
    for (tag, aged) in [("home-age-docs-new", false), ("home-age-docs-old", true)] {
        let w = world(tag, aged);
        w.assert_refused(&against_the_delete(&w, &["Documents"]));
    }
}

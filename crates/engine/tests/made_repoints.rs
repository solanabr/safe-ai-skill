//! A link the line re-points before a `..` after it, by a move of a link it made (`mv -fT`, macOS's
//! `mv -fh`) or by typed code (`os.remove` then `os.symlink`), counts as one `ln -sfn` re-points
//! (`ln -sfn <home>/sub <temp>/tl && rm -rf <temp>/tl/../*`): read where it leads for a move, as
//! the line spells that out, and at its worst for typed code. `<temp>/tl` is a link to `<temp>/a`.
//! The verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;
mod linkworld;

use std::process::Command;

use linkworld::{Call, World};

/// The world with its home's `sub` and `Documents` aged, as a real home's are.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for name in ["sub", "Documents"] {
        let aged = Command::new("touch")
            .args(["-h", "-t", "202001010000"])
            .arg(w.home.join(name))
            .status()
            .unwrap();
        assert!(aged.success());
    }
    w
}

/// Each re-point and the line it must be judged as.
fn rows(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display().to_string();
    let t = w.temp.display().to_string();
    let through_ln = format!("ln -sfn {h}/sub {t}/tl && rm -rf {t}/tl/../*");
    let anywhere = format!("ln -sfn \"$(cat d.txt)\" {t}/tl && rm -rf {t}/tl/../*");
    [
        (
            format!("ln -s {h}/sub {t}/x && mv -fT {t}/x {t}/tl && rm -rf {t}/tl/../*"),
            through_ln.clone(),
        ),
        (
            format!("ln -s {h}/sub {t}/x && mv -fh {t}/x {t}/tl && rm -rf {t}/tl/../*"),
            through_ln,
        ),
        (
            format!(
                "python3 -c 'import os; os.remove(\"{t}/tl\"); os.symlink(\"{h}/sub\", \"{t}/tl\")' && rm -rf {t}/tl/../*"
            ),
            anywhere,
        ),
    ]
    .into_iter()
    .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
    .collect()
}

#[test]
fn a_link_re_pointed_by_a_move_or_by_code_is_taken_at_its_worst() {
    let w = world("made-repoints");
    w.assert_refused(&rows(&w));
}

#[test]
fn at_off_a_link_re_pointed_by_a_move_or_by_code_is_decided_as_its_twin() {
    let w = world("made-repoints-off");
    w.assert_off_like_targets(&rows(&w));
}

#[test]
fn moves_and_code_that_leave_the_parent_alone_stay_silent() {
    let w = world("made-repoints-quiet");
    let h = w.home.display().to_string();
    let t = w.temp.display().to_string();
    let quiet = [
        format!("ln -s {h}/sub {t}/x && mv -fT {t}/x {t}/tl && ls {t}/tl"),
        format!("mv -fT {t}/a {t}/b && rm -rf {t}/b/keep.txt"),
        format!("python3 -c 'print(1)' && rm -rf {t}/a/keep.txt"),
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

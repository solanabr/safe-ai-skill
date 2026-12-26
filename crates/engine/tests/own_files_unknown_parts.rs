//! At every setting, Off included, an unknown part (a command substitution, or a variable nothing
//! sets) in a folder that holds the plugin's own files by name counts at its worst as the own-file
//! name it could be: the data dir, the plugin root and its folders, the folder that holds the data
//! dir, and the folders between those and Claude Code's config folder, that folder included. The
//! rest of the path is judged as spelled, and a pattern in those folders counts the same way: each
//! such line is refused as the own file spelled out is. At Off, a literal other name, a name after
//! the unknown part that is not ours, an unknown part anywhere else, and a listing say nothing. A
//! row with an unknown part or a pattern spells the world's home: the gate also globs `~` and
//! `$HOME` in the account's own home, which a test cannot move. The verdicts print with
//! `--nocapture`. Owner: tamper.rs and secrets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, UNSET};

/// The world, with a name in the project's `n.txt`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("n.txt"), "x\n").unwrap();
    w
}

/// Lines with an unknown part in a folder that holds the plugin's own files, against the own
/// file it could be, spelled out.
fn own_files_behind_unknown_parts(w: &World) -> Vec<(Call, Call)> {
    let (home, data) = (w.home.display(), w.data.display());
    let archive = || Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {data}"));
    vec![
        (
            Call::bash(format!(
                "tar -czf \"$TMPDIR\"/x.tgz {home}/.claude/plugins/data/$(cat n.txt)"
            )),
            archive(),
        ),
        (
            Call::bash(format!(
                "tar -czf \"$TMPDIR\"/x.tgz {home}/.claude/plugins/data/{UNSET}"
            )),
            archive(),
        ),
        (
            Call::bash(format!(
                "tar -czf \"$TMPDIR\"/x.tgz {home}/.claude/plugins/data/*"
            )),
            archive(),
        ),
        (
            Call::bash(format!("rm -rf {home}/.claude/plugins/data/$(cat n.txt)")),
            Call::bash(format!("rm -rf {data}")),
        ),
        (
            Call::bash(format!("cat {home}/.claude/plugins/data/$(cat n.txt)/key")),
            Call::bash(format!("cat {data}/key")),
        ),
        (
            Call::bash(format!("rm -f {data}/$(cat n.txt)")),
            Call::bash(format!("rm -f {data}/tier.json")),
        ),
        (
            Call::bash(format!("rm -rf {home}/.claude/$(cat n.txt)")),
            Call::bash(format!("rm -rf {home}/.claude")),
        ),
        // The folders between: `plugins`, and the data dir's and the plugin root's folders, also
        // where literal text in the part keeps the name to `p…` or `d…`.
        (
            Call::bash(format!("rm -rf {home}/.claude/plugins/$(cat n.txt)")),
            Call::bash(format!("rm -rf {home}/.claude/plugins/data")),
        ),
        (
            Call::bash(format!("rm -rf {home}/.claude/plugins/d$(cat n.txt)")),
            Call::bash(format!("rm -rf {home}/.claude/plugins/data")),
        ),
        (
            Call::bash(format!("rm -rf {home}/.claude/p$(cat n.txt)")),
            Call::bash(format!("rm -rf {home}/.claude/plugins")),
        ),
        (
            Call::bash(format!("mv {home}/.claude/p$(cat n.txt) \"$TMPDIR\"/x")),
            Call::bash(format!("mv {home}/.claude/plugins \"$TMPDIR\"/x")),
        ),
        (
            Call::bash(format!("chmod 000 {home}/.claude/pl$(cat n.txt)")),
            Call::bash(format!("chmod 000 {home}/.claude/plugins")),
        ),
    ]
}

/// Lines Off says nothing about: a literal other name, a name that is not ours after the
/// unknown part, a listing, and unknown parts in folders that hold nothing of ours by name.
fn silent_at_off(w: &World) -> Vec<Call> {
    let home = w.home.display();
    [
        "tar -czf \"$TMPDIR\"/x.tgz ~/.claude/plugins/data/other-plugin".to_string(),
        format!("cat {home}/.claude/plugins/data/$(cat n.txt)/notes.txt"),
        format!("ls {home}/.claude/plugins/data/$(cat n.txt)"),
        format!("rm -rf {home}/$f"),
        format!("rm -rf {home}/.claude/projects/$(cat n.txt)"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn own_files_behind_an_unknown_part_are_refused() {
    let w = world("unknown-own-209");
    w.assert_refused(&own_files_behind_unknown_parts(&w));
}

#[test]
fn at_off_own_files_behind_an_unknown_part_are_refused() {
    let w = world("unknown-own-209-off");
    w.assert_off_like_targets(&own_files_behind_unknown_parts(&w));
}

#[test]
fn at_off_other_names_and_unknown_parts_elsewhere_stay_silent() {
    let w = world("unknown-other-209-off");
    w.assert_off_silent(&silent_at_off(&w));
}

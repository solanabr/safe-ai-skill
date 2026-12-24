//! Claude Code's transcripts and the plugin's state key, through a part the hook cannot work out
//! (as the tamper guard reads them). A part that may print nothing names the folder itself; one in
//! a folder that holds a guarded place may be each guarded name; a partly spelled part reads as the
//! next part toward a guarded folder (`pro$(…)` as `projects`, `p$(…)` as `plugins`). Each is
//! refused as the folder spelled out is, at every deciding setting; a part that cannot reach a
//! guarded folder stays silent. Every row spells the world's home: the gate also globs `~` and
//! `$HOME` in the account's own home, which a test cannot move. The verdicts print with
//! `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a transcript in Claude Code's projects folder.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let transcript = w.home.join(".claude/projects/-p/t.jsonl");
    std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    std::fs::write(transcript, "{}\n").unwrap();
    w
}

/// Reads, archives and deletes of what a part the hook cannot work out may name, against the
/// folder spelled out.
fn by_an_unknown_part(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let tar = |what: &str| Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {home}/.claude/{what}"));
    let rm = |what: &str| Call::bash(format!("rm -rf {home}/.claude/{what}"));
    vec![
        (tar("$(cat n.txt)"), tar("plugins")),
        (tar("projects/$(cat n.txt)"), tar("projects")),
        (tar("pro$(cat n.txt)"), tar("projects")),
        (tar("p$(cat n.txt)"), tar("plugins")),
        (
            Call::bash(format!(
                "zip -qr \"$TMPDIR\"/x.zip {home}/.claude/plugins/$(cat n.txt)"
            )),
            tar("plugins"),
        ),
        (rm("projects/$(cat n.txt)"), rm("projects")),
        (rm("pro$(cat n.txt)"), rm("projects")),
    ]
}

/// Parts that cannot reach a guarded folder.
fn elsewhere(w: &World) -> Vec<Call> {
    let home = w.home.display();
    vec![
        Call::bash(format!(
            "tar -czf \"$TMPDIR\"/x.tgz {home}/Documents/$(cat n.txt)"
        )),
        Call::bash("tar -czf \"$TMPDIR\"/x.tgz ./build/$(cat n.txt)"),
        Call::bash("rm -rf ./dist/$(cat n.txt)"),
    ]
}

#[test]
fn transcripts_and_the_state_key_by_an_unknown_part_are_refused() {
    let w = world("cred-state-parts");
    w.assert_refused(&by_an_unknown_part(&w));
}

#[test]
fn a_part_that_cannot_reach_them_stays_silent() {
    let w = world("cred-state-parts-other");
    std::fs::create_dir_all(w.home.join("Documents")).unwrap();
    w.assert_silent(&elsewhere(&w));
}

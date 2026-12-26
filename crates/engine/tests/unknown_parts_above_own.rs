//! A part the hook cannot know in Claude Code's config folder or a folder between it and the
//! plugin's own folders counts as each next part toward one of them (`~/.claude/$(cat n.txt)` as
//! `~/.claude/plugins`), the rest as spelled, at every setting and at Off; in an own folder it
//! stays any name, all of which are ours. Each line is judged as the same spelled out. What names
//! nothing of ours there stays silent at Off, as does a listing. The verdicts print with
//! `--nocapture`. Owner: tamper.rs (the own-files rule).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a name in the project's `n.txt`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("n.txt"), "x\n").unwrap();
    std::fs::write(w.proj.join("x.txt"), "x\n").unwrap();
    w
}

/// Lines with an unknown part above or in an own folder, against the same spelled out.
fn above_own_folders(w: &World) -> Vec<(Call, Call)> {
    let (home, data, root) = (w.home.display(), w.data.display(), w.plugin_root.display());
    vec![
        (
            Call::bash("rm -rf ~/.claude/plugins/cache/$(cat n.txt)"),
            Call::bash(format!("rm -rf {home}/.claude/plugins/cache/stbr")),
        ),
        (
            Call::bash("cp x.txt ~/.claude/plugins/data/$(cat n.txt)/tier.json"),
            Call::bash(format!("cp x.txt {data}/tier.json")),
        ),
        (
            Call::bash(format!("rm -f {root}/hooks/$(cat n.txt)")),
            Call::bash(format!("rm -f {root}/hooks/hooks.json")),
        ),
    ]
}

/// Lines Off says nothing about: a name that is not ours after the part, and a listing.
fn silent_at_off() -> Vec<Call> {
    [
        "cat ~/.claude/$(cat n.txt)/notes.txt",
        "ls ~/.claude/plugins/$(cat n.txt)",
        "cat ~/.claude/projects/$(cat n.txt)/x.jsonl",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn an_unknown_part_above_an_own_folder_is_judged_as_the_next_part_toward_it() {
    let w = world("unknown-above-own");
    w.assert_as_strict(&above_own_folders(&w));
}

#[test]
fn at_off_an_unknown_part_above_an_own_folder_is_judged_as_the_next_part_toward_it() {
    let w = world("unknown-above-own-off");
    w.assert_off_like_targets(&above_own_folders(&w));
}

#[test]
fn at_off_other_names_and_listings_stay_silent() {
    let w = world("unknown-above-off-silent");
    w.assert_off_silent(&silent_at_off());
}

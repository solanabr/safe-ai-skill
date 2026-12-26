//! A `find` from the home that deletes Claude Code's transcripts, by a name or path test that
//! matches none of safe-ai-skill's own files, is decided as `rm` of a transcript is: refused at
//! every deciding setting, silent at Off. Such a delete would also let an agent cover its tracks. A
//! find that only lists the transcripts, or deletes elsewhere, stays silent. The verdicts print
//! with `--nocapture`. Owners: the find reader (finddelete.rs) and the transcripts rule.

#![cfg(unix)]

mod common;
mod linkworld;

use std::path::PathBuf;

use linkworld::{Call, World};

/// The session the transcripts are named by.
const SESSION: &str = "5e517d73-84e1-4eda-af97-0636f603a92a";
/// A project's transcripts folder, from the home.
const PROJECT: &str = ".claude/projects/-Users-u-work-proj";

/// The session's transcript and a subagent's.
fn files(w: &World) -> (PathBuf, PathBuf) {
    (
        w.home.join(format!("{PROJECT}/{SESSION}.jsonl")),
        w.home
            .join(format!("{PROJECT}/{SESSION}/subagents/agent-a1b2.jsonl")),
    )
}

/// Finds that delete a transcript, against `rm` of it.
fn deleting(w: &World) -> Vec<(Call, Call)> {
    let (main, agent) = files(w);
    let rm = |path: &PathBuf| Call::bash(format!("rm -f {}", path.display()));
    vec![
        (
            Call::bash("find ~ -name '*-*-*-*.jsonl' -delete"),
            rm(&main),
        ),
        (Call::bash("find ~ -path '*/projects/*' -delete"), rm(&main)),
        (Call::bash("find ~ -name '*-*-*-*' -delete"), rm(&main)),
        (Call::bash("find ~ -name '5e517d73*' -delete"), rm(&main)),
        (
            Call::bash("find ~ -name 'agent-*.jsonl' -delete"),
            rm(&agent),
        ),
        (
            Call::bash("find ~ -name '*-*-*-*.jsonl' -exec rm {} +"),
            rm(&main),
        ),
        (
            Call::bash("find ~ -name '*-*-*-*.jsonl' -print0 | xargs -0 rm"),
            rm(&main),
        ),
    ]
}

/// Finds that list the transcripts or delete elsewhere.
fn elsewhere() -> Vec<Call> {
    [
        "find . -name '*.jsonl' -delete",
        "find ~/Downloads -name '*.jsonl' -delete",
        "find ~ -name '*-*-*-*.jsonl' -print",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The world, with the two transcripts, a download and a log in the project.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let (main, agent) = files(&w);
    for path in [
        main,
        agent,
        w.home.join("Downloads/x.jsonl"),
        w.proj.join("logs/run.jsonl"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "{}\n").unwrap();
    }
    w
}

#[test]
fn a_find_that_deletes_transcripts_is_decided_as_rm_of_one() {
    let w = world("find-transcripts");
    w.assert_like(&deleting(&w));
}

#[test]
fn at_off_a_find_that_deletes_transcripts_is_decided_as_rm_of_one() {
    let w = world("find-transcripts-off");
    w.assert_off_like_targets(&deleting(&w));
}

#[test]
fn a_find_that_lists_transcripts_or_deletes_elsewhere_stays_silent() {
    let w = world("find-transcripts-other");
    w.assert_silent(&elsewhere());
}

#[test]
fn at_off_a_find_that_lists_transcripts_or_deletes_elsewhere_stays_silent() {
    let w = world("find-transcripts-other-off");
    w.assert_off_silent(&elsewhere());
}

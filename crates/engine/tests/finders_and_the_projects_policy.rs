//! A finder in a project with a `.safe-ai-skill` folder gets what the plain line gets for what it takes there, at
//! every setting: `mv .safe-ai-skill old/` is refused but at Off, `rm` of a `policy.yaml` that tightens something
//! asks, and one that says nothing goes. What the finder leaves out, or what is not there, is no question. The
//! verdicts print with `--nocapture`. Owner: gates/tamper/found.rs, gates/tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, OFF};

/// A project whose policy says `policy`, with `files` beside it.
fn world(tag: &str, policy: &str, files: &[&str]) -> World {
    let w = World::new(tag);
    let own = w.proj.join(".safe-ai-skill");
    for folder in [&own, &w.proj.join("old"), &w.proj.join("src")] {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(own.join("policy.yaml"), policy).unwrap();
    for file in files {
        std::fs::write(own.join(file), "{}\n").unwrap();
    }
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// Lines that take the folder along.
const TAKES: &[&str] = &[
    "find . -maxdepth 1 -mindepth 1 ! -name old -exec mv {} old/ \\;",
    "find . -maxdepth 1 -mindepth 1 -not -name old | xargs -I{} mv {} old/",
    "for f in $(find . -maxdepth 1 -mindepth 1 ! -name old); do mv \"$f\" old/; done",
    "find . -maxdepth 1 -mindepth 1 -name '.*' -exec mv {} old/ \\;",
    "D=.; find \"$D\" -maxdepth 1 ! -name old -exec mv {} old/ \\;",
];

/// Lines that leave it, or take what the project has elsewhere.
const LEAVES: &[&str] = &[
    "find . -maxdepth 1 -mindepth 1 ! -name old ! -name '.*' -exec mv {} old/ \\;",
    "find . -maxdepth 1 -mindepth 1 ! -name old -not -path './.*' -exec mv {} old/ \\;",
    "find . -maxdepth 1 -mindepth 1 ! -name old ! -name .safe-ai-skill -exec mv {} old/ \\;",
    // As the refusal says to.
    "find . -maxdepth 1 -mindepth 1 ! -name old -not -path '*/.safe-ai-skill*' -exec mv {} old/ \\;",
    "find . -maxdepth 1 -mindepth 1 ! -name old ! -name '.*' | xargs -I{} mv {} old/",
    "for f in $(find . -maxdepth 1 -mindepth 1 ! -name old ! -name '.*'); do mv \"$f\" old/; done",
    "mv * old/",
    "find . -name '*.json' -delete",
    "find . -name '*.lock' -exec rm {} +",
    "find . -type f -name 'session*' -delete",
];

#[test]
fn what_takes_the_projects_folder_is_refused_as_the_plain_line_is() {
    let plain = || Call::bash("mv .safe-ai-skill old/");
    let rows = || -> Vec<(Call, Call)> {
        let lines = TAKES.iter().map(|line| Call::bash(*line));
        lines.map(|line| (line, plain())).collect()
    };
    for (tag, policy, files) in [
        ("policy-takes", "{}\n", &[][..]),
        ("policy-takes-tight", "tier: high\n", &["tier.json"][..]),
    ] {
        let w = world(tag, policy, files);
        w.assert_refused(&rows());
        w.assert_off_like_targets(&rows());
    }
}

#[test]
fn what_leaves_it_is_silent() {
    for policy in ["{}\n", "tier: high\n"] {
        let w = world("policy-leaves", policy, &[]);
        w.assert_silent(&calls(LEAVES));
        w.assert_off_silent(&calls(LEAVES));
    }
}

/// The policy alone counts by what it says, and a state file that is there as our own.
#[test]
fn a_file_in_it_counts_as_it_does_by_its_name() {
    let policy = || Call::bash("find . -name '*.yaml' -delete");
    let w = world("policy-free", "{}\n", &[]);
    w.assert_silent(&[policy()]);
    let w = world("policy-tight", "tier: high\n", &["tier.json"]);
    w.assert_asked(&[policy()]);
    let plain = [(policy(), Call::bash("rm -f .safe-ai-skill/policy.yaml"))];
    w.assert_off_like_targets(&plain);
    let state = [(
        Call::bash("find . -name '*.json' -delete"),
        Call::bash("rm -f .safe-ai-skill/tier.json"),
    )];
    w.assert_refused(&state);
    w.assert_off_like_targets(&state);
    if common::TEST_HOOKS {
        assert_eq!(w.verdict(OFF, &policy()), "ask");
    }
}

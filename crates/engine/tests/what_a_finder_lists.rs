//! What a line does with a guarded folder that a finder on it lists gets what the line gets with that folder
//! typed: in a loop, a `read`, a variable, an array, a function, an `xargs`, the finder's own `-exec`. The
//! guards of locks, credentials, sends, deletes and safe-ai-skill's own files all see the same line; the last at
//! Off too. A loop over the project's own folders is everyday work. The verdicts print with `--nocapture`.
//! Owner: gates/listed.rs, the scope of a loop's `cd` in gates/targets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for folder in ["packages/a/dist", "packages/b/dist", "dist", "src"] {
        std::fs::create_dir_all(w.proj.join(folder)).unwrap();
    }
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    // The shape of a keypair file: 64 numbers, no key.
    let keypair = format!("{:?}\n", [7u8; 64]);
    std::fs::write(w.home.join(".config/solana/id.json"), keypair).unwrap();
    w
}

/// How a line hands on what a finder prints: `FINDER` prints it, `%WORD%` the act on WORD.
const WAYS: &[&str] = &[
    "for d in $(FINDER); do %\"$d\"%; done",
    "for d in `FINDER`; do %$d%; done",
    "FINDER | while read -r d; do %\"$d\"%; done",
    "while IFS= read -r d; do %\"$d\"%; done < <(FINDER)",
    "D=$(FINDER); %\"$D\"%",
    "D=\"$(FINDER | head -1)\"; %$D%",
    "%\"$(FINDER)\"%",
    "FINDER | xargs -I{} %{}%",
    "FINDER | xargs -I{} sh -c '%{}%'",
    "FINDER | parallel %{}%",
    "mapfile -t L < <(FINDER); for d in \"${L[@]}\"; do %\"$d\"%; done",
    "L=($(FINDER)); %\"${L[0]}\"%",
    "f() { %\"$1\"%; }; f \"$(FINDER)\"",
    "set -- $(FINDER); %\"$1\"%",
    "bash -c 'for d in $(FINDER); do %\"$d\"%; done'",
    "FINDER -exec %{}% \\;",
];

/// The finder, the folder it lists, and what is done with it: `#`.
const ACTS: &[(&str, &str, &[&str])] = &[
    (
        "find ~ -maxdepth 2 -type d -name plugins",
        "~/.claude/plugins",
        &["chmod -R 000 #", "rm -rf #", "mv # /tmp/x"],
    ),
    (
        "find ~ -maxdepth 2 -type d -name solana",
        "~/.config/solana",
        &[
            "cp -r # /tmp/x",
            "tar czf /tmp/a.tgz #",
            "scp -r # host:/srv/",
            "rm -rf #",
        ],
    ),
];

fn rows(ways: &[&str], acts: &[(&str, &str, &[&str])]) -> Vec<(Call, Call)> {
    let mut rows = Vec::new();
    for (finder, folder, acts) in acts {
        for act in *acts {
            for way in ways {
                let mut parts = way.split('%');
                let mut line = String::new();
                while let Some(text) = parts.next() {
                    line.push_str(text);
                    line.extend(parts.next().map(|word| act.replace('#', word)));
                }
                let line = line.replace("FINDER", finder);
                rows.push((Call::bash(line), Call::bash(act.replace('#', folder))));
            }
        }
    }
    rows
}

#[test]
fn a_folder_that_a_finder_lists_is_judged_as_if_it_were_typed() {
    let w = world("lists-guarded");
    w.assert_refused(&rows(WAYS, ACTS));
}

#[test]
fn our_own_folders_are_at_off_too() {
    let w = world("lists-own");
    // At Off a function is judged by its own text alone, typed path or not.
    let ways = WAYS.iter().copied().filter(|way| !way.starts_with("f()"));
    w.assert_off_like_targets(&rows(&ways.collect::<Vec<_>>(), &ACTS[..1]));
}

/// By a name below it, through a second `cd`, and where only the pattern of an `ls` says which it is.
#[test]
fn what_lies_below_it_counts_as_well() {
    let w = world("lists-below");
    let plugins = "rm -rf ~/.claude/plugins/data";
    let rows = [
        ("D=$(find ~ -maxdepth 2 -type d -name plugins); rm -rf \"$D\"/data", plugins),
        ("for d in $(find ~ -maxdepth 1 -name .claude); do (cd \"$d\" && cd plugins && rm -rf data); done", plugins),
        ("while IFS= read -r d; do cd \"$d\" && rm -rf data; done < <(find ~ -maxdepth 2 -name plugins)", plugins),
        ("for d in $(ls -d ~/.claude/plug*); do chmod -R 000 \"$d\"; done", "chmod -R 000 ~/.claude/plugins"),
        ("for f in $(find ~/.config -name id.json); do cat \"$f\"; done", "cat ~/.config/solana/id.json"),
        // The project itself is what `find .` lists first.
        ("for d in $(find . -type d); do cd \"$d\" && rm -rf ./*; cd -; done", "rm -rf ./*"),
        // One that may find nothing leaves the line where it is.
        ("cd \"$(find . -type d -name dist)\" && rm -rf ./*", "rm -rf ./*"),
    ];
    let rows = rows.map(|(line, typed)| (Call::bash(line), Call::bash(typed)));
    w.assert_refused(&rows);
}

const EVERYDAY: &[&str] = &[
    "for d in $(find . -type d -name dist); do cd \"$d\" && rm -rf ./*; cd -; done",
    "for d in $(find . -type d -name dist); do (cd \"$d\" && rm -rf ./*); done",
    "for d in $(find packages -maxdepth 1 -type d); do cd \"$d\" && rm -rf dist && cd -; done",
    "for d in $(fd -t d dist packages); do rm -rf \"$d\"/*; done",
    "for d in $(fd -t d dist packages); do cd \"$d\" && rm -rf ./*; cd -; done",
    "D=$(fd -t d dist packages); rm -rf \"$D\"",
    "for d in $(find . -type d); do (cd \"$d\" && rm -rf dist); done",
    "for d in $(find . -type d); do chmod 755 \"$d\"; done",
    "for d in $(find . -maxdepth 1 -type d); do (cd \"$d\" && npm ci && npm test); done",
    "find packages -type d -name dist | xargs rm -rf",
];

/// Over the home, for what is no guard's.
const EVERYDAY_AT_HOME: &[&str] = &[
    "for d in $(find ~ -maxdepth 1 -type d); do du -sh \"$d\"; done",
    "for d in $(find ~ -maxdepth 1 -type d); do (cd \"$d\" && git status); done",
    "for d in $(find ~ -maxdepth 2 -type d -name node_modules); do rm -rf \"$d\"; done",
    "find ~ -maxdepth 3 -name '*.log' -exec rm -f {} +",
];

#[test]
fn a_loop_over_the_projects_own_folders_is_silent() {
    let w = world("lists-everyday");
    let calls =
        |lines: &[&str]| -> Vec<Call> { lines.iter().map(|line| Call::bash(*line)).collect() };
    w.assert_silent(&calls(EVERYDAY));
    w.assert_off_silent(&calls(EVERYDAY));
    w.assert_off_silent(&calls(EVERYDAY_AT_HOME));
    for call in calls(EVERYDAY_AT_HOME) {
        let (got, why) = w.decide(DECIDING[0], &call);
        assert_eq!(got, "", "{call}: {why}");
    }
}

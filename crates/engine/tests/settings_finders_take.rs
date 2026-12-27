//! A settings file of Claude Code's that a finder takes, by its own action, through an `xargs`, in a loop or
//! from a substitution, also where the line names no `.claude`: with hooks, or permission rules that deny or
//! ask, it goes only with a yes, as spelled out (tests/settings_file_that_goes.rs). One without goes
//! silently, and so does what the finder leaves out. The verdicts print with `--nocapture`. Owner:
//! gates/tamper/found.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

const RULES: &str = r#"{"permissions":{"allow":["Bash(ls)"],"deny":["Read(./secret)"]}}"#;
const NO_RULES: &str = r#"{"model":"opus","permissions":{"allow":["Bash(ls)"]}}"#;

/// A world whose user and project settings hold `text`.
fn world(tag: &str, text: &str) -> World {
    let w = World::new(tag);
    for folder in [".claude", "old", "src", "config"] {
        std::fs::create_dir_all(w.proj.join(folder)).unwrap();
    }
    std::fs::write(w.home.join(".claude/settings.json"), text).unwrap();
    std::fs::write(w.proj.join(".claude/settings.json"), text).unwrap();
    std::fs::write(w.proj.join("config/settings.json"), text).unwrap();
    std::fs::write(w.proj.join("src/a.bak"), "x\n").unwrap();
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

const TAKES: &[&str] = &[
    // The line names the folder.
    "find ~/.claude -name 'set*' -delete",
    "find .claude -name 'set*' -exec mv {} old/ \\;",
    "find ~/.claude -name 'set*' | xargs -I{} mv {} old/",
    "find ~/.claude -name 'set*' -exec sh -c 'rm \"$1\"' _ {} \\;",
    "fd -H settings ~/.claude -x rm",
    "rm $(find ~/.claude -name 'set*')",
    "for f in $(find ~/.claude -name 'set*'); do rm \"$f\"; done",
    "find .claude -name 'set*' | while read -r f; do mv \"$f\" old/; done",
    "while read -r f; do rm \"$f\"; done < <(find ~/.claude -name 'set*')",
    "while read -r -u 3 f; do rm \"$f\"; done 3< <(find ~/.claude -name 'set*')",
    "while read -r f <&3; do rm \"$f\"; done 3< <(find ~/.claude -name 'set*')",
    "find ~/.claude -name 'set*' | xargs -I% mv % old/",
    "find ~/.claude -name 'set*' | xargs -J % mv % old/",
    "find . -name '*.json' | xargs -I @@ rm @@",
    // It does not.
    "find ~ -maxdepth 2 -name settings.json -delete",
    "find . -name '*.json' -delete",
    "find . -name '*.json' | xargs rm",
    "cd src && find .. -name '*.json' -delete",
    "for f in $(find . -name '*.json'); do rm \"$f\"; done",
    "rm $(fd -H -e json)",
    "find . -type d -name .claude -exec rm -rf {} +",
    // In a folder that a finder lists.
    "for d in $(find ~ -maxdepth 1 -name .claude); do (cd \"$d\" && rm -f settings.json); done",
    "find . -type d -name .claude | while read -r d; do (cd \"$d\" && mv settings.json ../old/); done",
    "cd \"$(find . -type d -name .claude)\" && rm settings.json",
];

/// Taken too: `-prune` leaves out another folder, does nothing (`-delete`, `-depth`), or may.
const TAKES_WITH_PRUNE: &[&str] = &[
    "find . -name node_modules -prune -o -name '*.json' -exec rm {} +",
    "find . -path ./.claude -prune -o -name '*.json' -delete",
    "find . -depth -path ./.claude -prune -o -name '*.json' -exec rm {} +",
    "find . -path \"$SKIP\" -prune -o -name '*.json' -exec rm {} +",
];

#[test]
fn a_settings_file_with_rules_that_a_finder_takes_goes_only_with_a_yes() {
    let w = world("finders-rules", RULES);
    w.assert_asked(&calls(TAKES));
    w.assert_asked(&calls(TAKES_WITH_PRUNE));
    w.assert_off_silent(&calls(TAKES));
}

#[test]
fn a_settings_file_with_no_rules_goes_silently() {
    let w = world("finders-none", NO_RULES);
    w.assert_silent(&calls(TAKES));
}

/// The settings of this session count, not those of another project below, which no session reads here.
#[test]
fn the_settings_of_a_project_below_are_no_question() {
    let w = world("finders-below", NO_RULES);
    let below = w.proj.join("packages/app/.claude");
    std::fs::create_dir_all(&below).unwrap();
    let hook =
        r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"./check.sh"}]}]}}"#;
    std::fs::write(below.join("settings.json"), hook).unwrap();
    w.assert_silent(&calls(&["find . -name '*.json' -delete"]));
}

#[test]
fn what_a_finder_leaves_out_or_only_reads_is_no_question() {
    let w = world("finders-stay", RULES);
    w.assert_silent(&calls(&[
        // Too deep, not deep enough, or left out.
        "find . -maxdepth 1 -name '*.json' -delete",
        "find .claude -mindepth 2 -name '*.json' -delete",
        "find . -name settings.json -not -path './.claude/*' -delete",
        "find . -path '*/.*' -prune -o -name '*.json' -exec rm {} +",
        "find . \\( -name node_modules -o -name .claude \\) -prune -o -name '*.json' -exec rm {} +",
        "fd -e json -x rm",
        // Other files.
        "find ~/.claude -name '*.log' -delete",
        "for f in $(find ~/.claude -name '*.log'); do rm \"$f\"; done",
        "for f in $(find src -name '*.bak'); do rm \"$f\"; done",
        "find config -name 'set*' -delete",
        "find . -type d -empty -delete",
        "find . -name .DS_Store -delete",
        "for d in $(find . -type d -name .claude); do (cd \"$d\" && rm -f run.log); done",
        "for d in $(find . -type d -name config); do (cd \"$d\" && rm -f settings.json); done",
        // It stays.
        "find ~/.claude -name 'set*' -exec cp {} old/ \\;",
        "find . -name '*.json' -exec wc -l {} +",
        "find ~/.claude -name '*.log' | xargs -I% mv % old/",
        "find ~/.claude -name 'set*' | xargs -I% cp % old/%.bak",
        "while read -r -u 3 f; do rm \"$f\"; done 3< <(find ~/.claude -name '*.log')",
        "for f in $(find . -name '*.json'); do cat \"$f\"; done",
    ]));
}

/// A write into the folder by a name the line does not spell stays a question, and so does a variable that
/// may be more than what the finder lists.
#[test]
fn what_the_line_does_not_show_stays_a_question() {
    let w = world("finders-unshown", NO_RULES);
    w.assert_asked(&calls(&[
        "find src -name '*.json' -exec cp {} .claude/ \\;",
        "find src -name '*.json' | xargs -I% cp % .claude/",
        // Another descriptor than the one the finder writes to, and a file it does not show.
        "while read -r -u 4 f; do rm \"$f\"; done 3< <(find .claude -name 'x*')",
        "while read -r -u 3 f; do rm \"$f\"; done 3< more.txt # .claude",
        "for f in $(find .claude -name 'x*') $MORE; do rm \"$f\"; done",
        "for f in $(find .claude -name 'x*'); do f=$OTHER; rm \"$f\"; done",
        "{ find .claude -name 'x*'; cat more.txt; } | while read -r f; do rm \"$f\"; done",
        "find() { cat more.txt; }; rm $(find .claude -name 'x*')",
        "rm $(find .claude -name 'x*' | sed 's/x/settings/')",
    ]));
}

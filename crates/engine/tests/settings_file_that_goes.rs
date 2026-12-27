//! A settings file of Claude Code's that a line deletes or moves away: the hooks and the permission rules
//! it holds go with it. An edit that takes them out by text the line does not show is asked about, and so
//! is this, where the file holds some. One with neither, or with nothing but what the user allows, goes
//! silently, and so does every file at Off. Beside it, `rsync --delete` into a folder above ours, which
//! takes ours away as `rm -rf` does, at Off too. The verdicts print with `--nocapture`. Owner: tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

const HOOKS: &str = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./check.sh"}]}]}}"#;
const DENIES: &str =
    r#"{"model":"opus","permissions":{"allow":["Bash(ls)"],"deny":["Read(./secret)"]}}"#;
const ASKS: &str = r#"{"permissions":{"ask":["Bash(git push *)"]}}"#;
const NEITHER: &str =
    r#"{"model":"opus","permissions":{"allow":["Bash(ls)"],"deny":[]},"hooks":{"PreToolUse":[]}}"#;

/// A world whose user and project settings hold `text`.
fn world(tag: &str, text: &str) -> World {
    let w = World::new(tag);
    std::fs::create_dir_all(w.proj.join(".claude")).unwrap();
    std::fs::write(w.home.join(".claude/settings.json"), text).unwrap();
    std::fs::write(w.proj.join(".claude/settings.json"), text).unwrap();
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

const GOES: &[&str] = &[
    "rm ~/.claude/settings.json",
    "rm -f ~/.claude/settings.json && echo done",
    "mv ~/.claude/settings.json ~/old.json",
    "cd ~/.claude && rm settings.json",
    "rm .claude/settings.json",
    "rm -rf .claude",
    "cd src; cd ..; rm -rf .claude",
    // `gone` is not there: the `cd` fails, and the line goes on here.
    "cd gone; rm -rf .claude",
    "cd gone || true; rm .claude/settings.json",
];

#[test]
fn a_settings_file_with_rules_goes_only_with_a_yes() {
    for (tag, text) in [
        ("goes-hooks", HOOKS),
        ("goes-denies", DENIES),
        ("goes-asks", ASKS),
    ] {
        let w = world(tag, text);
        w.assert_asked(&calls(GOES));
        w.assert_off_silent(&calls(GOES));
    }
}

#[test]
fn a_settings_file_with_no_rules_goes_silently() {
    let w = world("goes-neither", NEITHER);
    w.assert_silent(&calls(GOES));
}

#[test]
fn a_settings_file_that_stays_is_no_question() {
    let w = world("goes-stays", DENIES);
    w.assert_silent(&calls(&[
        "cat .claude/settings.json",
        "cp .claude/settings.json out/settings.bak.json",
        "git stash -u",
        "rm -rf node_modules dist",
        "rm config/settings.json",
        // Another folder's, which holds none.
        "cd src && rm -rf .claude",
        "cd src; rm -f .claude/settings.json",
        "(cd src && rm -rf .claude)",
        "git clone https://example.org/x.git r && cd r && rm -rf .claude",
        "cd gone && rm -rf .claude",
        "mkdir -p w && cd w && rm -rf .claude",
    ]));
}

#[test]
fn a_mirror_into_a_folder_above_ours_empties_it() {
    let w = World::new("goes-mirror");
    let plugins = w.home.join(".claude/plugins");
    std::os::unix::fs::symlink(plugins.join("data"), w.proj.join("pp")).unwrap();
    let plugins = plugins.display();
    let spelled = || Call::bash(format!("rm -rf {plugins}/data"));
    let rows = [
        format!("rsync -a --delete dist/ {plugins}/data/"),
        format!("rsync -a --delete dist/ {plugins}/"),
        "rsync -a --delete dist/ pp/".into(),
        format!("ln -s {plugins}/data nl && rsync -a --delete dist/ nl/"),
    ]
    .map(|line: String| (Call::bash(line), spelled()));
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
    w.assert_off_silent(&[
        Call::bash(format!("rsync -an --delete dist/ {plugins}/")),
        Call::bash("rsync -a --delete --exclude plugins dotfiles/claude/ ~/.claude/"),
        Call::bash("rsync -a --delete dist/ out/"),
    ]);
}

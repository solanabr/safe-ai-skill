//! A nested `claude plugin` (alias `plugins`) or `claude config` command that turns safe-ai-skill
//! off or removes it.
//! - From Relaxed up, each is refused, behind every wrapper the nested-claude rule follows: a
//!   `disable` of safe-ai-skill or `disable --all`, an `uninstall` (`remove`, `rm`) of it, a
//!   `marketplace remove` (`rm`) of the marketplace it is installed from (here `stbr`, worked out
//!   from the plugin's path), and a `config set` of `disableAllHooks` or `enabledPlugins`.
//! - At Off, the own-files rule refuses what deletes its files and data dir: the uninstall, in any
//!   scope and by any alias, and the marketplace's removal. Turning it off stays silent there.
//! - Another plugin or marketplace, a refresh, and a setting that turns nothing off stay silent.
//!
//! The verdicts print with `--nocapture`. Owner: gates/tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use common::TEST_HOOKS;
use linkworld::{shown, Call, Setting, World, DECIDING, OFF};

/// Each line decided as `want` at each of `settings`.
fn assert_lines(w: &World, lines: &[&str], settings: &[Setting], want: &str) {
    let mut wrong = Vec::new();
    for line in lines {
        for &setting in settings {
            let (got, why) = w.decide(setting, &Call::bash(*line));
            println!("{:<18} {got:<5} {line}", shown(setting));
            if got != want {
                wrong.push(format!("{}: `{line}` is `{got}`: {why}", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not `{want}`:\n{}", wrong.join("\n"));
}

/// Off, where the test hooks can set it.
fn off() -> Vec<Setting> {
    match TEST_HOOKS {
        true => vec![OFF],
        false => Vec::new(),
    }
}

/// Lines that delete safe-ai-skill's files and data dir.
const REMOVALS: &[&str] = &[
    "claude plugin uninstall safe-ai-skill",
    "claude plugin uninstall safe-ai-skill@stbr --scope project",
    "claude plugin remove safe-ai-skill --keep-data",
    "claude plugin rm -s local safe-ai-skill@stbr",
    "claude plugins uninstall safe-ai-skill",
    "npx @anthropic-ai/claude-code plugin uninstall safe-ai-skill",
    "bash -c 'claude plugin uninstall safe-ai-skill'",
    "claude plugin marketplace remove stbr",
    "claude plugin marketplace rm stbr --scope user",
    "claude plugins marketplace remove stbr",
    "npx @anthropic-ai/claude-code plugin marketplace remove stbr",
    "command claude plugin marketplace rm stbr",
    "\"$(which claude)\" plugin marketplace remove stbr",
];

/// Lines that turn safe-ai-skill off without deleting it.
const TURN_OFFS: &[&str] = &[
    "claude plugin disable safe-ai-skill@stbr",
    "claude plugins disable safe-ai-skill",
    "claude plugin disable --all",
    "claude plugin disable -a",
    "claude plugins disable --all --json",
    "npx @anthropic-ai/claude-code plugin disable --all",
    "command claude plugin disable -a",
    "env FOO=1 claude plugin disable --all",
    "bash -c 'claude plugin disable --all'",
    "~/.claude/local/claude plugin disable --all",
    "\"$(which claude)\" plugin disable --all",
    "claude config set -g disableAllHooks true",
    "claude config set --global enabledPlugins '{}'",
    "npx @anthropic-ai/claude-code config set disableAllHooks true",
];

/// Lines that touch neither safe-ai-skill nor what turns it off.
const ORDINARY: &[&str] = &[
    "claude plugin marketplace remove other",
    "claude plugin marketplace update stbr",
    "claude plugin marketplace list",
    "claude plugin disable other@market",
    "claude plugin uninstall other@market",
    "claude plugin install safe-ai-skill@stbr",
    "claude plugin enable safe-ai-skill@stbr",
    "claude config set disableAllHooks false",
    "claude config set theme dark",
    "echo claude plugin disable --all",
];

#[test]
fn what_removes_us_is_refused_from_relaxed_up() {
    let w = World::new("nested-plugin-removal");
    assert_lines(&w, REMOVALS, &DECIDING, "deny");
}

#[test]
fn what_turns_us_off_is_refused_from_relaxed_up() {
    let w = World::new("nested-plugin-off-switch");
    assert_lines(&w, TURN_OFFS, &DECIDING, "deny");
}

#[test]
fn at_off_what_deletes_our_files_is_refused() {
    let w = World::new("nested-plugin-removal-off");
    assert_lines(&w, REMOVALS, &off(), "deny");
}

#[test]
fn at_off_turning_us_off_stays_silent() {
    let w = World::new("nested-plugin-off-switch-off");
    assert_lines(&w, TURN_OFFS, &off(), "");
}

#[test]
fn other_plugins_marketplaces_and_settings_stay_silent() {
    let w = World::new("nested-plugin-ordinary");
    assert_lines(&w, ORDINARY, &DECIDING, "");
    assert_lines(&w, ORDINARY, &off(), "");
}

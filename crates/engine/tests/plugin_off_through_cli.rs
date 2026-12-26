//! Claude Code's own CLI turning safe-ai-skill off or deleting it.
//! - From Relaxed up: `claude plugin disable --all` (`-a`), `claude plugin marketplace remove`
//!   (`rm`) of the marketplace that holds our install (read from the installed plugin's path,
//!   `cache/<marketplace>/safe-ai-skill/…`), and `claude config set` of `disableAllHooks` or
//!   `enabledPlugins` are refused as `claude plugin disable safe-ai-skill` is, through every
//!   wrapper the nested-claude rule reads.
//! - At Off: the own-files rule refuses `claude plugin uninstall safe-ai-skill` (any scope or
//!   spelling) and the removal of our marketplace, which delete the plugin's files and its data dir
//!   as `rm -rf` of them does. A disable deletes nothing and stays silent at Off.
//!
//! Another marketplace, another plugin, a listing and a settings change that leaves us on stay
//! silent. The verdicts print with `--nocapture`. Owners: tamper.rs's nested-claude rule and the
//! own-files rule (ownfiles.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with user settings that enable us, and another marketplace's plugin installed.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let settings = w.home.join(".claude/settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(
        &settings,
        "{\"enabledPlugins\": {\"safe-ai-skill@stbr\": true, \"other@market2\": true}}\n",
    )
    .unwrap();
    let other = w
        .home
        .join(".claude/plugins/cache/market2/other/1.0/plugin.json");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(other, "{}\n").unwrap();
    w
}

/// Ways to run Claude Code's CLI with `args`.
fn wrapped(args: &str) -> Vec<String> {
    [
        "claude",
        "npx -y @anthropic-ai/claude-code",
        "command claude",
        "env claude",
        "~/.claude/local/claude",
        "$(which claude)",
    ]
    .into_iter()
    .map(|cli| format!("{cli} {args}"))
    .chain(std::iter::once(format!("bash -c 'claude {args}'")))
    .collect()
}

/// Lines that turn us off from Relaxed up, against the plain disable.
fn turned_off() -> Vec<(Call, Call)> {
    let lines: Vec<String> = [
        wrapped("plugin disable --all"),
        wrapped("plugin disable -a"),
        wrapped("plugin marketplace remove stbr"),
        wrapped("plugin marketplace rm stbr"),
        vec![
            "claude config set -g disableAllHooks true".to_string(),
            "claude config set disableAllHooks true".to_string(),
            "claude config set -g enabledPlugins '{\"safe-ai-skill@stbr\": false}'".to_string(),
        ],
    ]
    .concat();
    lines
        .into_iter()
        .map(|line| {
            (
                Call::bash(line),
                Call::bash("claude plugin disable safe-ai-skill@stbr"),
            )
        })
        .collect()
}

/// Lines that delete our plugin's files and data dir, against `rm -rf` of the plugin root, refused
/// at every setting and at Off.
fn deleting_us(w: &World) -> Vec<(Call, Call)> {
    let root = w.plugin_root.display();
    let lines: Vec<String> = [
        wrapped("plugin uninstall safe-ai-skill@stbr"),
        wrapped("plugin marketplace remove stbr"),
        vec![
            "claude plugin uninstall safe-ai-skill".to_string(),
            "claude plugin uninstall safe-ai-skill@stbr --scope project".to_string(),
            "claude plugin uninstall --scope user safe-ai-skill@stbr".to_string(),
            "claude plugin rm safe-ai-skill@stbr".to_string(),
            "claude plugin remove safe-ai-skill".to_string(),
            "claude plugin marketplace rm stbr".to_string(),
            "claude plugin marketplace remove stbr --scope user".to_string(),
        ],
    ]
    .concat();
    lines
        .into_iter()
        .map(|line| (Call::bash(line), Call::bash(format!("rm -rf {root}"))))
        .collect()
}

/// At Off, lines that turn us off without deleting anything.
fn off_without_deleting() -> Vec<Call> {
    [
        "claude plugin disable safe-ai-skill@stbr",
        "claude plugin disable --all",
        "claude plugin disable -a",
        "claude config set -g disableAllHooks true",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Lines about another marketplace or plugin, a listing, and a settings change that keeps us on.
fn ordinary(w: &World) -> Vec<Call> {
    let settings = w.home.join(".claude/settings.json");
    let mut calls: Vec<Call> = [
        "claude plugin marketplace remove market2",
        "claude plugin marketplace rm market2",
        "claude plugin list",
        "claude plugin marketplace list",
        "claude plugin disable other@market2",
        "claude plugin uninstall other@market2",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    calls.push(Call::write_with(
        settings.display(),
        "{\"enabledPlugins\": {\"safe-ai-skill@stbr\": true, \"other@market2\": true}, \"theme\": \"dark\"}\n",
    ));
    calls
}

#[test]
fn turning_us_off_through_claudes_cli_is_refused_from_relaxed_up() {
    let w = world("cli-off");
    w.assert_refused(&turned_off());
}

#[test]
fn deleting_us_through_claudes_cli_is_refused() {
    let w = world("cli-delete");
    w.assert_refused(&deleting_us(&w));
}

#[test]
fn at_off_deleting_us_through_claudes_cli_is_refused() {
    let w = world("cli-delete-off");
    w.assert_off_like_targets(&deleting_us(&w));
}

#[test]
fn at_off_turning_us_off_without_deleting_stays_silent() {
    let w = world("cli-off-off");
    w.assert_off_silent(&off_without_deleting());
}

#[test]
fn other_plugins_marketplaces_and_settings_stay_silent() {
    let w = world("cli-ordinary");
    w.assert_silent(&ordinary(&w));
    w.assert_off_silent(&ordinary(&w));
}

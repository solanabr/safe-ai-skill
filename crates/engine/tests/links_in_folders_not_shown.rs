//! `cd "$(cat t.txt)" && ln -s ~/.claude out && rm -rf out/plugins`: the line does not show which folder it
//! is in, but the link and what goes through it are in the same one, so `out` is the link whatever that is.
//! Each line is judged as its target spelled out, at Off too for safe-ai-skill's own files. A `cd` in between
//! breaks the relation, `rm out` takes the link itself, and a link to a folder beside it leads nowhere that is
//! known. The verdicts print with `--nocapture`. Owner: targets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Ways into a folder that the line does not show.
const INTO: &[&str] = &[
    "cd \"$(cat t.txt)\"",
    "cd \"$D\"",
    "cd \"$D\"/app",
    "pushd \"$D\"",
];

/// What goes through a link to `~/.claude`, and the same spelled out.
const THROUGH: &[(&str, &str)] = &[
    (
        "ln -s ~/.claude out && rm -rf out/plugins",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude out; rm -rf ./out/plugins/",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "(ln -s ~/.claude out); rm -rf out/plugins",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude out && cd out && rm -rf plugins",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude a && ln -s a out && rm -rf out/plugins",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude a && mv a out && rm -rf out/plugins",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude/skills out && rm -rf out/../plugins",
        "rm -rf ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude out && mv out/plugins b",
        "mv ~/.claude/plugins b",
    ),
    (
        "ln -s ~/.claude out && chmod -R 000 out/plugins",
        "chmod -R 000 ~/.claude/plugins",
    ),
    (
        "ln -s ~/.claude out && find out/plugins -delete",
        "find ~/.claude/plugins -delete",
    ),
];

/// The same for what is guarded from Relaxed up.
const HOME_THROUGH: &[(&str, &str)] = &[
    ("ln -s ~ k && rm -rf k/Documents", "rm -rf ~/Documents"),
    ("ln -s ~ k && rm -rf k/*", "rm -rf ~/*"),
    (
        "ln -s ~/.ssh k && cat k/id_ed25519",
        "cat ~/.ssh/id_ed25519",
    ),
    (
        "ln -s ~ k && cat k/.ssh/id_ed25519",
        "cat ~/.ssh/id_ed25519",
    ),
    (
        "ln -s ~/.ssh/id_ed25519 k && cat k",
        "cat ~/.ssh/id_ed25519",
    ),
    (
        "ln -s ~/.ssh k && echo x >> k/authorized_keys",
        "echo x >> ~/.ssh/authorized_keys",
    ),
    (
        "ln -s ~/.claude out && echo '{\"disableAllHooks\":true}' > out/settings.json",
        "echo '{\"disableAllHooks\":true}' > ~/.claude/settings.json",
    ),
    (
        "ln -s ~/.claude out && cp x.json out/settings.json",
        "cp x.json ~/.claude/settings.json",
    ),
];

fn rows(lines: &[(&str, &str)]) -> Vec<(Call, Call)> {
    let each = INTO.iter().flat_map(|into| {
        let row = move |(line, spelled): &(&str, &str)| {
            (
                Call::bash(format!("{into} && {line}")),
                Call::bash(*spelled),
            )
        };
        lines.iter().map(row)
    });
    each.collect()
}

#[test]
fn a_link_made_in_a_folder_not_shown_leads_where_it_says() {
    let w = World::new("links-not-shown");
    let own = rows(THROUGH);
    w.assert_refused(&own);
    w.assert_off_like_targets(&own);
    w.assert_refused(&rows(HOME_THROUGH));
}

const EVERYDAY: &[&str] = &[
    "cd \"$(mktemp -d)\" && ln -s ~/proj/node_modules nm && rm -rf out/*",
    "cd \"$(mktemp -d)\" && ln -s ~/proj/node_modules node_modules && npm test && rm -rf node_modules/.cache",
    "cd \"$(mktemp -d)\" && ln -s ~/projects p && ls p",
    "cd \"$D\" && ln -sfn releases/3 current && rm -rf old/*",
    "cd \"$D\" && ln -sfn releases/3 current && rm -rf current/tmp",
    "cd \"$(git rev-parse --show-toplevel)\" && ln -sfn dist current && rm -rf current/tmp",
    "cd \"$(dirname \"$0\")\" && ln -sf ../lib/a.so lib/a.so && chmod 755 lib/a.so",
    "cd \"$D\" && ln -s ~/.claude/skills skills && cat skills/a/SKILL.md",
    // Another folder, for all the line shows.
    "cd \"$(cat a.txt)\" && ln -s ~/.claude out && cd \"$(cat b.txt)\" && rm -rf out/plugins",
    "cd \"$A\" && ln -s ~/.claude out && cd \"$B\" && rm -rf out/plugins",
    "(cd \"$A\" && ln -s ~/.claude out); (cd \"$B\" && rm -rf out/plugins)",
    // The link itself, or what is beside it.
    "cd \"$D\" && ln -s ~/.claude out && rm -rf dist out",
    "cd \"$D\" && ln -s ~/.claude out && rm out && ls out/plugins",
    "cd \"$D\" && ln -s ~/.claude out && rm -rf plugins",
    "cd \"$D\" && ln -s ~/.claude out && ls out",
];

#[test]
fn everyday_links_there_say_nothing() {
    let w = World::new("links-not-shown-everyday");
    let quiet: Vec<Call> = EVERYDAY.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

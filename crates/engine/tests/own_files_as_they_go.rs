//! What a delete takes of safe-ai-skill's own folders, by where the line is and what the command goes by: a link
//! to them goes without them, a `cd` in a subshell is gone after it, a finder takes what its name test
//! matches. And what it takes without naming it: through a link that `find -L` follows, or as the list
//! of a loop or a substitution. The same at Off, where these files stay protected. The verdicts print
//! with `--nocapture`. Owner: tamper.rs, tamper/found.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// `pp` and `small/p1/k` lead to the folder that holds the plugins' data, `config` to Claude Code's own.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let claude = w.home.join(".claude");
    std::fs::create_dir_all(w.proj.join("small/p1")).unwrap();
    std::fs::create_dir_all(w.proj.join("plugins/dist")).unwrap();
    std::fs::write(claude.join("plugins/app.js.map"), "x\n").unwrap();
    for (link, to) in [
        ("pp", "plugins/data"),
        ("small/p1/k", "plugins/data"),
        ("config", ""),
    ] {
        std::os::unix::fs::symlink(claude.join(to), w.proj.join(link)).unwrap();
    }
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// Lines that leave our files as they are, though each names Claude Code's folder.
const LEAVES: &[&str] = &[
    // The link goes, not what it leads to.
    "rm pp # .claude",
    "unlink small/p1/k # .claude",
    "mv pp qq # .claude",
    "find pp -delete # .claude",
    // The line is back in the project.
    "(cd ~/.claude); rm -rf plugins",
    "(cd ~/.claude && ls) && rm -rf plugins",
    "cd ~/.claude && ls; cd - && rm -rf plugins",
    "cd ~/.claude && cd \"$OLDPWD\" && rm -rf plugins",
    // Nothing of ours has such a name.
    "find ~/.claude/plugins -name '*.map' -delete",
    "find ~/.claude/plugins -name '*.map' -exec rm {} +",
    "rm -rf $(find . -name dist)",
    // A loop's finder runs where the loop reads it, not in the folder its body goes to; and a `cd` or a test
    // opens nothing.
    "find . -maxdepth 1 -type d | while read -r d; do (cd \"$d\" && ls); done",
    "find . -maxdepth 1 -type d | while read -r d; do cd \"$d\" && npm test; cd ..; done",
    "find . -maxdepth 1 -type d | while read -r d; do (cd \"$d\" && npm test); done",
    "find . -name package.json -maxdepth 2 | while read f; do (cd \"$(dirname \"$f\")\" && npm ci); done",
    "for d in $(find . -maxdepth 1 -type d); do (cd \"$d\" && git pull && make && cat x); done",
    "for d in $(find . -maxdepth 1 -type d); do (cd \"$d\" && rm -rf dist); done",
    "for d in $(find . -maxdepth 2 -name src); do (cd \"$d\" && rm -f \"$d\"/x.o); done",
    "for d in $(find ~/.claude/plugins -maxdepth 1 -type d); do [[ -d \"$d\" ]] && export D=\"$d\"; done",
    "cd \"$OUT\" && for f in $(find . -name '*.o'); do rm -f \"$f\"; done",
    "cd \"$OUT\" && rm -f $(find . -name '*.o')",
];

/// Lines that take them.
const TAKES: &[&str] = &[
    "rm -rf pp/ # .claude",
    "find pp/ -delete # .claude",
    "(cd ~/.claude; rm -rf plugins)",
    "{ cd ~/.claude; }; rm -rf plugins",
    "cd ~/.claude && cd - && cd - && rm -rf plugins",
    // The way back may not have been taken.
    "cd ~/.claude || cd -; rm -rf plugins",
    "cd ~/.claude && make && cd -; rm -rf plugins",
    "cd ~/.claude; if [ -e x ]; then cd -; fi; rm -rf plugins",
    "back() { cd -; }; cd ~/.claude; rm -rf plugins",
    "cd ~/.claude; cd gone; cd -; cd -; rm -rf plugins",
    "cd ~/.claude && (cd -); rm -rf plugins",
    "CDPATH=~ cd .claude && rm -rf plugins",
    "find ~/.claude/plugins ! -name '*.map' -delete",
    "find ~/.claude/plugins -name '*' -delete",
    "find ~/.claude/plugins -name 'd*' -exec rm -rf {} +",
    // Through a link a finder follows.
    "find -L small -delete",
    "find -L small -type f -delete",
    // As what a finder lists.
    "rm -rf $(find -L . -name plugins)",
    "for f in $(find -L . -name plugins); do rm -rf \"$f\"; done",
    "find -L . -name plugins | while read -r f; do rm -rf \"$f\"; done",
    "cat $(find -L . -name tier.json)",
    "cd ~ && for f in $(find .claude -name tier.json); do (cd src && rm -f \"$f\"); done",
    "cd ~/.claude && find . -name plugins | while read -r d; do (cd /tmp && rm -rf \"$d\"); done",
    "cd \"$OUT\" && rm -f $(find . -name tier.json)",
    "for d in $(find ~/.claude/plugins/data -maxdepth 1 -type d); do (cd \"$d\" && rm -f tier.json); done",
];

#[test]
fn what_leaves_our_files_as_they_are_is_silent() {
    let w = world("own-leaves");
    w.assert_silent(&calls(LEAVES));
    w.assert_off_silent(&calls(LEAVES));
}

/// The start of a name of ours, or an everyday word, below a folder that names nothing is any script's own
/// file. All of a name only ours have counts there, and below our own folder every start does (decision
/// 400).
#[test]
fn the_start_of_a_name_below_an_unknown_folder_names_nothing() {
    let w = World::new("own-starts");
    let mut quiet: Vec<Call> = Vec::new();
    for start in [
        "t", "ti", "tie", "tier", "r", "re", "n", "i", "in", "install", "trust", "g", "gr",
        "grants", "sp", "spend", "s", ".s",
    ] {
        quiet.push(Call::bash(format!("rm -f \"$OUT/{start}$N\"")));
    }
    quiet.extend(calls(&[
        "cat \"$OUT/t$N\"",
        "echo x > \"$OUT/t$N\"",
        "mkdir -p \"$OUT/t$N\"",
        "cp a.txt \"$OUT/r$N.json\"",
        "chmod 000 \"$PREFIX/t$NAME\"",
        "rm -rf \"$OUT\"/install$N/x",
        "git clone https://example.org/x.git r && rm -f r/t$N",
        "mkdir -p \"$OUT/tier$(date +%s)\"",
        "cat \"$OUT\"/grant*",
        // A script that keeps its output folder in a file.
        "rm -f \"$(cat d.txt)/t$N\"",
        "O=$(cat d.txt); mkdir -p \"$O/install$N\"",
        // A script or a pattern is no path.
        "full=$(git rev-parse HEAD); sed -i.bak \"s/dc53135f6eec/$full/g; s/^\\*\\*As of:\\*\\* 8 May  $/**As of:** 10 May  /\" STATE.md",
        "v=$(cat v.txt); sed \"s/A/$v/g; s/key/id/\" a.txt",
        "P=$(cat p.txt); grep -rn \"$P/key\" src",
    ]));
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    let state = || Call::bash(format!("cat {}/tier.json", w.data.display()));
    let rows = [
        "cat \"$OUT/tier$N.json\"".to_string(),
        "cat \"$OUT\"/tier.*".to_string(),
        "cat \"$(cat d.txt)/tier$N\"".to_string(),
        "cat \"$(cat d.txt)/key\"".to_string(),
        "rm -f \"$OUT/grants$N.json\"".to_string(),
        "cat \"$OUT\"/spend$N.json".to_string(),
        "cat \"$OUT\"/tier.json".to_string(),
        format!("cat {}/t$N", w.data.display()),
        format!("rm -f {}/i$N", w.data.display()),
    ]
    .map(|line| (Call::bash(line), state()));
    w.assert_refused(&rows);
}

#[test]
fn what_takes_our_files_is_refused_at_off_too() {
    let w = world("own-takes");
    let spelled = || Call::bash(format!("rm -rf {}", w.data.display()));
    let rows: Vec<(Call, Call)> = TAKES
        .iter()
        .map(|line| (Call::bash(*line), spelled()))
        .collect();
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
}

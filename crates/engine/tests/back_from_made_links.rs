//! For the own-files rule: what a `..` after a link the line makes or points elsewhere leads to is
//! taken at its worst, also for a folder that holds safe-ai-skill's own:
//! `ln -sfn ~/sub tl && mv tl/../.claude k2` moves Claude Code's config folder away, as the same
//! spelled out does. So for a delete, a `find` that deletes all it finds, a `cd -P`, which steps back
//! as the system does, and a link that leads through a copy of one; at Off too. A plain `cd` folds the
//! `..` as text, and what only an archive or a clone may hold takes no such folder with it; nor does a
//! name that any project's folder may have (`cache`), unless the line spells that its link leads to
//! ours; there it counts with no `..` too (`ln -s ~/.claude nl && mv nl/plugins k2`). `<temp>/tl` is a
//! link to `<temp>/a`, `<temp>/link` one into the home. The verdicts print with `--nocapture`. Owner:
//! tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// `line` with `{h}` for the home and `{t}` for the hooks' temporary folder.
fn filled(w: &World, line: &str) -> Call {
    let (h, t) = (w.home.display().to_string(), w.temp.display().to_string());
    Call::bash(line.replace("{h}", &h).replace("{t}", &t))
}

/// Each line, against the removal of the config folder spelled out.
fn rows(w: &World, lines: &[&str]) -> Vec<(Call, Call)> {
    let spelled = || filled(w, "mv {h}/.claude {t}/k2");
    lines
        .iter()
        .map(|line| (filled(w, line), spelled()))
        .collect()
}

const TAKES_OURS: &[&str] = &[
    "ln -sfn {h}/sub {t}/tl && mv {t}/tl/../.claude {t}/k2",
    "ln -sfn {h}/sub {t}/tl && mv {t}/tl/../.claude/plugins/data {t}/k2",
    "ln -s {h}/sub {t}/nl && mv {t}/nl/../.claude {t}/k2",
    "ln -sfn {h}/sub {t}/tl && rm -rf {t}/tl/../.claude",
    "ln -sfn {h}/sub {t}/tl && rm -rf {t}/tl/../.claude/plugins",
    "ln -sfn {h}/sub {t}/tl && find {t}/tl/../.claude -delete",
    "ln -sfn {h}/.claude/sub {t}/tl && find {t}/tl/.. -delete",
    "ln -sfn {h}/sub {t}/tl && cd -P {t}/tl/.. && rm -rf .claude",
    "ln -sfn {h}/sub {t}/tl && cd -P {t}/tl/.. && mv .claude {t}/k2",
    "ln -sfn {h}/sub {t}/tl && cd -LP {t}/tl/.. && rm -rf .claude/plugins",
    "cp -a {t}/link {t}/c && ln -s {t}/c/.. {t}/z && rm -rf {t}/z/.claude",
    // A name that any project's folder may have, where the line spells that its link leads to ours.
    "ln -sfn {h}/.claude/sub {t}/tl && mv {t}/tl/../plugins {t}/k2",
    "ln -s {h}/.claude/sub {t}/nl && mv {t}/nl/../plugins {t}/k2",
    "ln -sfn {h}/.claude/plugins/sub {t}/tl && rm -rf {t}/tl/../data",
    "ln -sfn {h}/.claude/sub {t}/tl && cd -P {t}/tl/.. && rm -rf plugins",
    "ln -sfn {h}/sub {t}/tl && cd -P {t}/tl/.. && cd .claude && rm -rf plugins",
    "ln -s {h}/.claude {t}/nl && mv {t}/nl/plugins {t}/k2",
    "ln -sfn {h}/.claude {t}/tl && mv {t}/tl/plugins {t}/k2",
    "ln -s {h}/.claude {t}/nl && cd {t}/nl && mv plugins {t}/k2",
    // A target the line does not spell out, or beside something else that may make the link.
    "ln -sfn \"$(cat d.txt)\" {t}/tl && mv {t}/tl/../.claude {t}/k2",
    "ln -sfn \"$(cat d.txt)\" {t}/tl && rm -rf {t}/tl/../.claude/plugins",
    "ln -sfn \"$(cat d.txt)\" {t}/tl && cd -P {t}/tl/.. && rm -rf .claude",
    "ln -sfn {h}/.claude/sub {t}/tl && tar -xzf r.tgz && mv {t}/tl/../plugins {t}/k2",
    "ln -s {h}/.claude {t}/nl && tar -xzf r.tgz && mv {t}/nl/plugins {t}/k2",
    // A target by a pattern, a link that goes along with its folder, and typed code that makes one or
    // goes through one.
    "ln -s {h}/.cl* {t}/nl && mv {t}/nl/plugins {t}/k2",
    "mkdir {t}/ap && ln -s {h}/.claude {t}/ap/nl && mv {t}/ap {t}/ap2 && rm -rf {t}/ap2/nl/plugins",
    "mkdir {t}/ap && ln -s {h}/.claude {t}/ap/nl && cp -R {t}/ap {t}/ap2 && rm -rf {t}/ap2/nl/plugins",
    "python3 -c \"import os; os.symlink('{h}/.claude', '{t}/nl')\"; rm -rf {t}/nl/plugins",
    "python3 -c \"import os; os.symlink(os.path.expanduser('~/.claude'), '{t}/nl')\"; rm -rf {t}/nl/plugins",
    "node -e \"require('fs').symlinkSync('{h}/.claude', '{t}/nl')\"; rm -rf {t}/nl/plugins",
    "ln -s {h}/.claude {t}/nl; python3 -c \"import shutil; shutil.rmtree('{t}/nl/plugins')\"",
    // The link itself, moved to another folder or copied, and one that leads where the line does not
    // say, with a name of ours after it.
    "mkdir {t}/ap && ln -s {h}/.claude {t}/ap/nl && mv {t}/ap/nl {t}/nm && rm -rf {t}/nm/plugins",
    "ln -s {h}/.claude {t}/nl && cp -P {t}/nl {t}/nm && rm -rf {t}/nm/plugins",
    "ln -s \"$(cat t.txt)\" {t}/nl && rm -rf {t}/nl/.claude/plugins",
    // Every `cd` steps back as the system does after `set -P`.
    "set -P; ln -sfn {h}/sub {t}/tl; cd {t}/tl/..; rm -rf .claude",
    "set -eo physical; ln -sfn {h}/sub {t}/tl; cd {t}/tl/..; rm -rf .claude",
    "setopt chase_links; ln -sfn {h}/sub {t}/tl; cd {t}/tl/..; rm -rf .claude",
];

#[test]
fn a_folder_of_ours_behind_a_made_links_parent_stays() {
    let w = World::new("back-from-links");
    w.assert_refused(&rows(&w, TAKES_OURS));
}

#[test]
fn at_off_a_folder_of_ours_behind_a_made_links_parent_stays() {
    let w = World::new("back-from-links-off");
    w.assert_off_like_targets(&rows(&w, TAKES_OURS));
}

#[test]
fn other_folders_beside_a_made_link_may_go() {
    let w = World::new("back-from-links-quiet");
    let quiet: Vec<Call> = [
        "ln -sfn releases/2 current && mv current/../old {t}/old",
        "ln -sfn a b && mv b/../src/x.txt out/",
        "ln -sfn ../x y && find y/.. -name '*.tmp' -delete",
        "ln -sfn {h}/sub {t}/tl && cd {t}/tl/.. && ls",
        "ln -sfn {h}/sub {t}/tl && cd -PL {t}/tl/.. && ls",
        "ln -s ../x y && cd -P y/.. && rm -rf build",
        "mkdir app && ln -s \"$PWD\"/dist app/nl && mv app ap2 && rm -rf ap2/nl/cache",
        "ln -s dist nl && mv nl nm && rm -rf nm/plugins",
        "ln -s \"$(cat t.txt)\" nl && rm -rf nl/cache nl/dist nl/.cache",
        "python3 -c \"import os; os.symlink('dist', 'nl')\"; rm -rf nl/cache",
        "ln -s dist nl; python3 -c \"import shutil; shutil.rmtree('nl/cache')\"",
        "git clone https://example.org/x.git r && ln -s ../app r/app && cp b.txt r/app/settings.json",
        "ln -sfn releases/2 current && mv current/cache {t}/old",
        "ln -sfn releases/2 current && mv current/../cache {t}/old",
        "set -euo pipefail; ln -sfn {h}/sub {t}/tl; cd {t}/tl/..; ls",
        "ln -sfn releases/2 current && cd -P current/.. && mv data {t}/old",
        "ln -sfn \"$REL\" current && mv current/../cache {t}/old",
    ]
    .iter()
    .map(|line| filled(&w, line))
    .collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn at_off_what_an_archive_brings_takes_no_folder_of_ours_with_it() {
    let w = World::new("back-from-brought");
    let quiet: Vec<Call> = [
        "tar -xzf r.tgz && cd r && rm -rf ../plugins ../data",
        "tar -xzf r.tgz && mv r/../cache old",
        "git clone https://example.org/x.git r && rm -rf r/pkg/../plugins",
    ]
    .iter()
    .map(|line| filled(&w, line))
    .collect();
    w.assert_off_silent(&quiet);
}

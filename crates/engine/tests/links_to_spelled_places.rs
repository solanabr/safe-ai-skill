//! Where the line points a link at a place it spells out, a path through that link is a path in that
//! place, for the own-files rule and the history guard as for the delete guard:
//! `ln -sfn dist current && cat current/*.json` reads `dist/*.json`. It used to count as a path that
//! may lead anywhere, so a pattern, or a name our own files have too (`key`, `state.json`), was
//! refused, at Off as well. A link that leads to our files, or to a home's history, is refused as the
//! file spelled out is, and one that may lead anywhere stays at its worst. The verdicts print with
//! `--nocapture`.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Lines whose links lead to the project or the temporary folder: silent at every setting.
const SILENT: &[&str] = &[
    // A deploy: the link to the new build, then a path through it.
    "ln -sfn dist current && cat current/*.json",
    "ln -sfn dist current && cat current/key",
    "ln -sfn dist current && rm -rf current/*",
    "ln -sfn dist current && ls current/..",
    "ln -sfn {proj}/dist {proj}/current && cat {proj}/current/*.json",
    "ln -sfn ./dist ./current && cat ./current/state.json",
    "V=dist; ln -sfn \"$V\" current && cat current/*.json",
    "ln -sfn dist current; cd current && cat *.json",
    "ln -s dist next && mv -fT next current && rm -rf current/*",
    "ln -s dist next && mv -f next current && cat current/*.json",
    "ln -s dist a && ln -s a b && cat b/*.json",
    "source ./env.sh; N=$((N+1)); export PATH=\"$HOME/.local/bin:$PATH\"; ln -sfn dist current && cat current/*.json",
    "log() { echo \"$1\"; }; log start; ln -sfn dist current && rm -rf current/*",
    // Its parent, as the kernel takes the `..`: beside the build.
    "ln -sfn {proj}/dist {proj}/current && rm -f {proj}/current/../*.json",
    "ln -sfn dist current && rm -f current/../*.json",
    "ln -sfn dist current && cat current/../*.json",
    "ln -sfn dist current && cat current/../session",
    "ln -sfn dist current && cat current/../key",
    "ln -sfn dist current && cp current/../state.json out/",
    "ln -sfn dist current && cat current/../state.json",
    "ln -sfn dist current && grep -rn foo current/..",
    "ln -sfn dist current && tar -czf \"$TMPDIR\"/a.tgz current/..",
    "ln -sfn dist current && tail -n 5 current/../.zsh_history",
    "ln -sfn dist current && cd -P current/.. && cat state.json",
    // A link that is there, pointed at the build.
    "ln -sfn {proj}/dist \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/../out/*",
    "ln -sfn {proj}/dist \"$TMPDIR\"/tl && rm -f \"$TMPDIR\"/tl/../k*",
    // A command that has ended before the line points the link elsewhere.
    "rm -f \"$TMPDIR\"/tl/../*.json; ln -sfn {proj}/dist \"$TMPDIR\"/tl",
    "cat \"$TMPDIR\"/tl/key && ln -sfn {proj}/dist \"$TMPDIR\"/tl",
];

/// Lines that reach our own files through such a link, or may, each with the line that spells the
/// file out.
const OURS: &[(&str, &str)] = &[
    (
        "ln -sfn {data}/sub \"$TMPDIR\"/tl && cat \"$TMPDIR\"/tl/../key",
        "cat {data}/key",
    ),
    (
        "ln -sfn {data}/sub \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/../*",
        "rm -rf {data}/*",
    ),
    (
        "ln -sfn {data} \"$TMPDIR\"/tl && rm -f \"$TMPDIR\"/tl/*.json",
        "rm -f {data}/*.json",
    ),
    (
        "ln -sfn {data} \"$TMPDIR\"/tl && cat \"$TMPDIR\"/tl/key",
        "cat {data}/key",
    ),
    (
        "ln -s {data}/sub \"$TMPDIR\"/n && rm -rf \"$TMPDIR\"/n/../*",
        "rm -rf {data}/*",
    ),
    (
        "for i in 1 2; do rm -rf \"$TMPDIR\"/tl/*; ln -sfn {data} \"$TMPDIR\"/tl; done",
        "rm -rf {data}/*",
    ),
    (
        "ln -sfn {data}/sub \"$TMPDIR\"/x && ln -sfn \"$TMPDIR\"/x \"$TMPDIR\"/y && rm -rf \"$TMPDIR\"/y/../*",
        "rm -rf {data}/*",
    ),
    // The links above the data folder: nothing on the line spells one of our names.
    (
        "ln -s {home}/.claude/plugins/data n && cat n/s*/key",
        "cat {data}/key",
    ),
    (
        "ln -s {home}/.claude/plugins/data/other-plugin n && cat n/../s*/key",
        "cat {data}/key",
    ),
    (
        "ln -s {home}/.claude/plugins n && rm -rf n/data",
        "rm -rf {home}/.claude/plugins/data",
    ),
    (
        "ln -s {home}/.claude/plugins/data a && mv a b && cat b/s*/key",
        "cat {data}/key",
    ),
    (
        "ln -s {home}/.claude/plugins/data n; cd n && cat s*/key",
        "cat {data}/key",
    ),
    // Where the link leads is not spelled out, or something else may make one too.
    (
        "ln -sfn \"$(cat d.txt)\" current && cat current/key",
        "cat {data}/key",
    ),
    (
        "ln -s \"$(cat d.txt)\" a && ln -s a b && cat b/key",
        "cat {data}/key",
    ),
    (
        "ln -sfn dist current; ln -sfn \"$(cat d.txt)\" current; cat current/key",
        "cat {data}/key",
    ),
    // The line gives `ln` another meaning.
    (
        "ln() { command ln -sfn \"$(cat d.txt)\" \"$2\"; }; ln dist current; cat current/key",
        "cat {data}/key",
    ),
    (
        "ln() { cp -a \"$TMPDIR\"/ddir \"$3\"; }; ln -s dist current; cat current/key",
        "cat {data}/key",
    ),
    (
        "alias ln='ln -sfn ~/.claude/plugins/data current #'\nln -s dist current\ncat current/s*/key",
        "cat {data}/key",
    ),
    (
        "./mk.sh; ln -sfn gone current && cat current/../key",
        "cat {data}/key",
    ),
    (
        "mkdir n && ln -s ../../../home/.claude/plugins/data a && mv a n && cat n/a/s*/key",
        "cat {data}/key",
    ),
    (
        "ln -s \"$(cat d.txt)\" src/a && mv src/a b && cat b/key",
        "cat {data}/key",
    ),
];

/// The same ways to a home's shell history.
const HISTORY: &[&str] = &[
    "ln -sfn {home}/sub \"$TMPDIR\"/tl && cat \"$TMPDIR\"/tl/../.zsh_history",
    "ln -sfn {home}/sub \"$TMPDIR\"/tl && tail -n 5 \"$TMPDIR\"/tl/../.zsh_history",
    "ln -s {home}/sub \"$TMPDIR\"/n && cat \"$TMPDIR\"/n/../.zsh_history",
    "ln -s {home}/sub hh && cat hh/../.zsh_history",
    "ln -s {home} hh && cat hh/.zsh_history",
    "ln -s {home} hh && cat hh/.zsh_h*",
    "ln -s {home} a && mv a b && cat b/.zsh_history",
    "ln -s \"$(cat d.txt)\" hh && cat hh/.zsh_history",
];

/// The world with a build in the project, and files with names that ours have too.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for path in ["dist/a.json", "dist/key", "a.json", "state.json", "session"] {
        std::fs::write(w.proj.join(path), "{}\n").unwrap();
    }
    std::fs::write(w.temp.join("b.json"), "{}\n").unwrap();
    w
}

/// `line` with the world's folders filled in.
fn placed(w: &World, line: &str) -> Call {
    let folders = [
        ("{home}", &w.home),
        ("{proj}", &w.proj),
        ("{data}", &w.data),
    ];
    let put = |line: String, (name, path): &(&str, &std::path::PathBuf)| {
        line.replace(name, &path.display().to_string())
    };
    Call::bash(folders.iter().fold(line.to_string(), put))
}

#[test]
fn a_path_through_a_link_to_a_spelled_out_place_is_judged_there() {
    let w = world("led-silent");
    let calls: Vec<Call> = SILENT.iter().map(|line| placed(&w, line)).collect();
    w.assert_silent(&calls);
}

#[test]
fn at_off_a_path_through_a_link_to_a_spelled_out_place_is_judged_there() {
    let w = world("led-off");
    let calls: Vec<Call> = SILENT.iter().map(|line| placed(&w, line)).collect();
    w.assert_off_silent(&calls);
    // All of the project: the delete guard's, which does not decide at Off.
    let emptied = placed(&w, "ln -sfn dist current && rm -rf current/../*");
    w.assert_off_silent(std::slice::from_ref(&emptied));
    w.assert_refused(&[(emptied, placed(&w, "rm -rf {proj}/*"))]);
}

#[test]
fn a_link_that_leads_to_our_own_files_or_may_stays_refused() {
    let w = world("led-ours");
    let rows: Vec<(Call, Call)> = OURS
        .iter()
        .map(|(line, target)| (placed(&w, line), placed(&w, target)))
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn a_link_that_leads_to_a_homes_history_is_refused() {
    let w = world("led-history");
    let target = "cat {home}/.zsh_history";
    let rows: Vec<(Call, Call)> = HISTORY
        .iter()
        .map(|line| (placed(&w, line), placed(&w, target)))
        .collect();
    w.assert_refused(&rows);
}

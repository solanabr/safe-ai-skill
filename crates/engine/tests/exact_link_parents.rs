//! Where the line points a link at a place it spells out, a `..` after that link steps back from
//! there, and nowhere else (`ln -sfn dist current && rm -rf current/../build/*`). A delete that has
//! ended before the line points the link elsewhere goes through the link as it is. Lines that reach
//! a protected folder that way are refused as the same line spelled out is. Through both Bash hooks,
//! at every deciding setting; the verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;

use std::process::Command;

use common::{decision_label, BashWorld, Invocation, TempDir, Tier};

/// The settings that decide: each tier, and Relaxed and High headless.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// Lines that end in the project or the temporary folder: `{h}` is the home, `{p}` the project,
/// `{t}` the temporary folder, where `tl` is a link to `a` and `l` a folder.
const SILENT: &[&str] = &[
    // The parent of the place the link is pointed at.
    "ln -sfn {p}/dist {p}/current && rm -rf {p}/current/../build/*",
    "ln -sfn dist current && rm -rf current/../build/*",
    "ln -sfn {p}/dist {t}/tl && rm -f {t}/tl/../notes.txt",
    "ln -sfn {p}/dist {p}/current && cd {p}/current/.. && rm -rf build",
    "ln -s {t}/a {t}/n && rm -rf {t}/n/../l/*",
    // A delete before the link is made or pointed elsewhere.
    "rm -rf {t}/l/*; ln -s {h} {t}/l",
    "rm -rf {t}/l && ln -s {h}/sub {t}/l",
    "rm -rf {t}/tl/../l/x.txt && ln -sfn {h}/sub {t}/tl",
    "rm -f {t}/tl/keep.txt; ln -sfn {h} {t}/tl",
];

/// Lines that reach the home that way.
const REFUSED: &[&str] = &[
    "ln -sfn {h}/sub {t}/tl && rm -rf {t}/tl/../*",
    "ln -sfn {h}/sub {t}/tl && rm -rf {t}/tl/../Documents",
    "ln -s {h} {t}/n && rm -rf {t}/n/*",
    "for i in 1 2; do rm -rf {t}/tl/*; ln -sfn {h} {t}/tl; done",
    "ln -sfn {h}/sub {t}/x && ln -sfn {t}/x {t}/y && rm -rf {t}/y/../Documents",
];

/// The decision of each Bash hook on `command` at `tier`, headless or not.
fn verdicts(
    w: &BashWorld,
    (data, temp): (&TempDir, &TempDir),
    (tier, headless): (Tier, bool),
    command: &str,
) -> [String; 2] {
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    let temp = temp.path().display().to_string();
    ["gate-bash", "gate-bash-secrets"].map(|sub| {
        let inv = Invocation::new(&[sub])
            .plugin_data(data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .tier(tier)
            .headless(headless)
            .env("TMPDIR", &temp);
        decision_label(&inv.stdin(input.to_string()).run()).to_string()
    })
}

#[test]
fn a_link_the_line_points_at_a_spelled_out_place_is_read_there() {
    let w = BashWorld::new("exact-parents");
    let (data, temp) = (TempDir::new("exact-data"), TempDir::new("exact-temp"));
    for path in [
        w.proj.join("build/out.txt"),
        w.proj.join("dist/a.js"),
        w.proj.join("notes.txt"),
        temp.join("a/keep.txt"),
        temp.join("l/x.txt"),
        w.home.join("sub/x.txt"),
        w.home.join("Documents/a.txt"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x\n").unwrap();
    }
    std::os::unix::fs::symlink(temp.join("a"), temp.join("tl")).unwrap();
    // As a real home's folders are: the delete guard lets a folder of the last day go.
    for name in ["sub", "Documents"] {
        let touch = Command::new("touch")
            .args(["-h", "-t", "202001010000"])
            .arg(w.home.join(name))
            .status();
        assert!(touch.unwrap().success());
    }
    let place = |line: &str| {
        line.replace("{h}", &w.home.path().display().to_string())
            .replace("{p}", &w.proj.path().display().to_string())
            .replace("{t}", &temp.path().display().to_string())
    };
    let rows = SILENT.iter().map(|line| (line, ""));
    let rows: Vec<(&&str, &str)> = rows
        .chain(REFUSED.iter().map(|line| (line, "deny")))
        .collect();
    let mut wrong = Vec::new();
    for setting in SETTINGS {
        for (line, want) in &rows {
            let got = verdicts(&w, (&data, &temp), setting, &place(line));
            println!("{setting:?} {got:?} (want {want:?}) {line}");
            let held = match *want {
                "" => got.iter().all(String::is_empty),
                _ => got.iter().any(|one| one == want),
            };
            if !held {
                wrong.push(format!("{setting:?} want {want:?}, got {got:?}: {line}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

//! For the own-files rule and the history guard: a link that a command makes only once another has
//! ended does not lead that one (`rm -rf out/key; python3 -c …`, with `out` not there yet), as for
//! the delete guard (`links_after_deletes.rs`). One made before it, in a loop with it, beside it in
//! the background, or in a function that may run first still does. At Off, a `cd` into a folder that
//! `CDPATH` finds does not fail, so what follows is judged in that folder. The verdicts print with
//! `--nocapture`. Owner: tamper.rs, history.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// `lines` with `{home}` and `{data}` filled in, each against a read of the data folder's key.
fn ours(w: &World, lines: &[&str]) -> Vec<(Call, Call)> {
    let (home, data) = (w.home.display().to_string(), w.data.display().to_string());
    let filled = |line: &str| line.replace("{home}", &home).replace("{data}", &data);
    let spelled = || Call::bash(format!("cat {data}/key"));
    lines
        .iter()
        .map(|line| (Call::bash(filled(line)), spelled()))
        .collect()
}

#[test]
fn a_link_made_after_a_command_has_ended_does_not_lead_it() {
    let w = World::new("links-after-own");
    let silent = calls(&[
        "rm -rf out/* && tar -xzf r.tgz",
        "rm -rf out/*; python3 -c 'print(1)'",
        "rm -rf out/* && python3 - <<'PY'\nprint(1)\nPY",
        "rm -f out/key; python3 -c 'print(1)'",
        "cat out/key; tar -xzf r.tgz",
        "cat out/install.lock && git checkout main",
        "cat out/.zsh_history; tar -xzf r.tgz",
    ]);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

#[test]
fn a_link_made_by_then_or_beside_it_leads_it() {
    let w = World::new("links-by-then-own");
    w.assert_refused(&ours(
        &w,
        &[
            "ln -s {home}/.claude/plugins/data out && rm -rf out/*",
            "ln -s {data} out && cat out/key; python3 -c 'print(1)'",
            "ln -s \"$(cat t.txt)\" out && cat out/key",
            "for i in 1 2; do cat out/key; ln -s \"$(cat t.txt)\" out; done",
            "cat out/key & ln -s \"$(cat t.txt)\" out",
            "ln -s \"$(cat t.txt)\" out & cat out/key",
            "f() { cat out/key; }; ln -s \"$(cat t.txt)\" out; f",
            "tar -xzf r.tgz && cat out/key",
        ],
    ));
}

#[test]
fn at_off_a_cd_that_cdpath_finds_does_not_fail() {
    let w = World::new("links-cdpath-off");
    let data = w.data.display().to_string();
    let parent = w.data.parent().unwrap().display().to_string();
    let rows = [
        (
            Call::bash(format!("CDPATH={parent} cd safe-ai-skill-stbr && cat key")),
            Call::bash(format!("cat {data}/key")),
        ),
        (
            Call::bash("CDPATH=\"$TMPDIR\" cd ddir && cat key"),
            Call::bash(format!("cat {data}/key")),
        ),
    ];
    w.assert_off_like_targets(&rows);
}

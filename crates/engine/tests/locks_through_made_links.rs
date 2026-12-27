//! A lock through a link that the line makes, copies or moves is one where that leads:
//! `ln -s ~ nh && chmod -R 000 nh/Documents`, as the delete guard reads `rm -rf nh/Documents`. What a
//! finder lists in a `$(…)` is judged as what it would change itself
//! (`chmod -R 000 $(find -L . -name dist)`). And a pattern with a name's start in it, below a folder that
//! nothing names, names nothing of ours or the user's (`"$OUT"/c*`). The verdicts print with
//! `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

fn refused(w: &World, lines: &[String]) {
    let twin = || Call::bash("chmod 000 ~/Documents");
    let rows: Vec<(Call, Call)> = lines
        .iter()
        .map(|line| (Call::bash(line.as_str()), twin()))
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn a_lock_through_a_link_of_the_lines_is_where_it_leads() {
    let w = World::new("locks-made-links");
    let temp = w.temp.display().to_string();
    refused(
        &w,
        &[
            "ln -s ~ nh && chmod -R 000 nh/Documents".to_string(),
            "ln -s ~/sub nl && cd nl && chmod -R 000 ../Documents".to_string(),
            "ln -s ~/Documents d && chmod -R a-w d/".to_string(),
            "ln -s ~/Documents d && find d/ -exec chmod 000 {} +".to_string(),
            // A link that is there, taken along.
            format!("cp -a {temp}/link nl && chmod -R 000 nl/../Documents"),
            format!("cp -a {temp}/link nl && cd nl && chmod 000 ../Documents"),
            format!("mv {temp}/hl nh && chmod -R 000 nh/Documents"),
        ],
    );
    let quiet = calls(&[
        "ln -sfn dist current && chmod -R 000 current/",
        "ln -s ~ nh && chmod -R 755 nh/Documents",
        "ln -s ~ nh && chmod +x nh/x.sh",
        "cp -a dist out && chmod -R 000 out",
        "git clone https://example.org/x.git r && chmod -R 000 r/build",
    ]);
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn what_a_finder_lists_is_judged_as_what_it_changes() {
    let w = World::new("locks-listed");
    let quiet = calls(&[
        "chmod -R 000 $(find -L . -name dist)",
        "chmod -R 000 $(find . -name dist | head -1)",
        "chmod +x $(find . -name '*.sh')",
        "chmod -R 000 $(fd dist)",
        "D=$(find -L . -name dist); chmod -R 000 $D",
    ]);
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    let lines = [
        "chmod -R 000 $(find ~ -maxdepth 1 -name 'D*')",
        "chmod -R 000 $(find ~ -name Documents | head -1)",
        "chmod -R 000 $(fd -d 1 '^D' ~)",
        "chmod 000 $(find ~/Documents -type d)",
        "chmod -R 000 $(find ~/.claude -type d)",
        "chmod -R 000 $(find \"$(cat d.txt)\" -name Documents)",
    ];
    refused(&w, &lines.map(String::from));
}

#[test]
fn a_names_start_below_a_folder_that_nothing_names_is_no_folder_of_ours() {
    let w = World::new("locks-stems");
    let quiet = calls(&[
        "chmod 644 \"$OUT\"/c*",
        "chmod 644 \"$OUT\"/d*",
        "chmod 644 \"$1\"/p*",
        "chmod -R 000 \"$OUT\"/h*",
        "chown -R nobody \"$OUT\"/v*",
        "find \"$OUT\"/c* -exec chmod 644 {} +",
    ]);
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    let lines = [
        "chmod -R 000 \"$X\"/*",
        "chmod -R 000 \"$OUT/.claude\"",
        "chmod -R 000 \"$(cat d.txt)\"/.cl*",
        "chmod -R 000 ~/.cl*",
    ];
    refused(&w, &lines.map(String::from));
}

/// A stated limit (docs/tiers.md): of a link in a folder that the line does not spell, nothing says that another path
/// goes through it. In a folder it spells, it is followed.
#[test]
fn a_link_in_a_folder_out_of_sight_is_not_found_from_another_path() {
    let w = World::new("locks-out-of-sight");
    let line = |folder: &str| {
        Call::bash(format!(
            "(cd {folder} && ln -s ~/.claude out); chmod -R 000 foo/out/plugins"
        ))
    };
    w.assert_silent(&[line("\"$(cat t.txt)\"")]);
    w.assert_refused(&[(line("foo"), Call::bash("chmod -R 000 ~/.claude/plugins"))]);
}

//! What the suites about a line's own variables share.
#![allow(dead_code)]

use super::linkworld::{Call, World};

/// The data folder, as the twins spell it.
pub const DATA: &str = "\"$HOME\"/.claude/plugins/data";

/// The rows of a form: the data folder's and the home's, each with its twin, and the everyday lines
/// that stay silent.
pub type Forms = (Vec<(Call, Call)>, Vec<(Call, Call)>, Vec<Call>);

pub fn pairs(rows: &[(&str, String)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(line, twin)| (Call::bash(*line), Call::bash(twin.as_str())))
        .collect()
}

/// `count` names `{stem}1` to `{stem}{count}`, with `last` after them when given.
pub fn names(stem: &str, count: usize, last: Option<&str>) -> String {
    let names = (1..=count).map(|i| format!("{stem}{i}"));
    names
        .chain(last.map(String::from))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Gives the home and its folders a date a month back.
pub fn age_home(w: &World) {
    let aged = std::process::Command::new("touch")
        .args(["-t", "202611200000"])
        .arg(&w.home)
        .arg(w.home.join(".ssh"))
        .arg(w.home.join("Documents"))
        .arg(w.home.join("sub"))
        .status()
        .unwrap();
    assert!(aged.success());
}

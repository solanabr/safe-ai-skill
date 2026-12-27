//! Markdown bold around a path (`**docs/a.md**`) is text an agent writes every day, not a pattern
//! that may name a safe-ai-skill state file: silent at every setting and at Off. So is a note that
//! names a pattern reaching the home's data dir (`~/.s*`). A write to a project's state file, also
//! through a pattern, and such a pattern in a text that the line then runs stay refused at every
//! setting and at Off. Owner: tamper.rs's `protected_kind` (`Kind::ProjectState`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, OFF};

fn bold() -> Vec<Call> {
    [
        "echo '**docs/regression-tests.md**'",
        "cat > notes.md <<'EOF'\nSee **docs/a.md** for the list.\nEOF",
        "cat > msg.txt <<'EOF'\nThe files under ~/.s* stay.\nEOF",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

fn own_files() -> Vec<Call> {
    [
        "echo x > .safe-ai-skill/tier.json",
        "echo x > .safe-ai-skill/t**.json",
        "cat > x.sh <<'EOF'\nrm -rf ~/.s*\nEOF\nbash x.sh",
        "bash <<'EOF'\nrm -rf ~/.s*\nEOF",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn markdown_bold_around_a_path_is_no_state_file() {
    let w = World::new("markdown-bold");
    w.assert_silent(&bold());
    w.assert_off_silent(&bold());
}

#[test]
fn a_state_file_or_the_data_dir_named_in_text_stays_refused() {
    let w = World::new("markdown-own-files");
    let rows: Vec<(Call, Call)> = own_files().into_iter().map(|c| (c.clone(), c)).collect();
    w.assert_refused(&rows);
    if !common::TEST_HOOKS {
        return;
    }
    let mut wrong = Vec::new();
    for call in own_files() {
        let (got, why) = w.decide(OFF, &call);
        println!("Off {got:<5} {call}");
        if got != "deny" {
            wrong.push(format!("Off: {call} is `{got}`: {why}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "not refused at Off:\n{}",
        wrong.join("\n")
    );
}

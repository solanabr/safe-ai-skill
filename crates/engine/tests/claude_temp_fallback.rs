//! Claude Code keeps its temporary folder in `/tmp/claude-<uid>` only when `CLAUDE_CODE_TMPDIR` is
//! not set (as Claude Code's docs describe it); when it is set, that folder and the `claude-<uid>`
//! folder Claude Code makes there count instead (tests/claude_temp_folders.rs). A delete through a
//! link in the fallback folder is judged where the link leads, at Relaxed, Medium, High and
//! headless, when it counts, and stays silent when it does not. The fallback is checked through the
//! test builds' stand-in for its `/tmp` ([`FALLBACK_ROOT_ENV`]), never through this machine's own
//! folder. The verdicts print with `--nocapture`. Owner: the temporary-folder functions.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The test builds' stand-in for `/tmp` in Claude Code's fallback folder, `/tmp/claude-<uid>`.
const FALLBACK_ROOT_ENV: &str = "SAFE_AI_SKILL_TEST_CLAUDE_TMP_ROOT";

/// `rm -rf "$TMPDIR"/fhome/*`, against the home's entries spelled out.
fn through_the_fallback(w: &World) -> (Call, Call) {
    (
        Call::bash("rm -rf \"$TMPDIR\"/fhome/*"),
        Call::bash(format!("rm -rf {}/*", w.home.display())),
    )
}

/// The world with the fallback folder's stand-in, `<base>/troot/claude-<uid>`, holding `fhome`, a
/// link to the home.
fn fallback_world(tag: &str) -> World {
    let w = World::new(tag);
    let root = w.base.join("troot");
    let folder = root.join(format!("claude-{}", w.uid()));
    std::fs::create_dir_all(&folder).unwrap();
    std::os::unix::fs::symlink(&w.home, folder.join("fhome")).unwrap();
    let root = root.to_string_lossy().into_owned();
    w.with_env(FALLBACK_ROOT_ENV, &root)
}

#[test]
fn with_no_claude_code_tmpdir_the_fallback_folder_counts() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = fallback_world("ctemp-fallback").without_claude_code_tmpdir();
    w.assert_refused(&[through_the_fallback(&w)]);
}

#[test]
fn with_claude_code_tmpdir_the_fallback_folder_does_not_count() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = fallback_world("ctemp-given");
    w.assert_silent(&[through_the_fallback(&w).0]);
}

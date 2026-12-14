//! A directory Grep's exclusion rewrite carries `allow` where Claude Code runs the search without
//! asking anyone: its root, as given and as resolved, lies in the directory the session started in
//! (`CLAUDE_PROJECT_DIR`, else the hook `cwd`). Claude Code can deny a changed call in auto mode
//! when the rewrite comes with no decision; with `allow` there is none to deny. Anywhere else the
//! rewrite comes alone, as before, so the user's own permission flow still decides a search
//! Claude Code would ask about: outside the project, from a session started in a home, through
//! a link out of the project, under Grok, and at tier Off.

mod common;

use std::path::Path;

use common::{Invocation, TempDir, Tier};
use serde_json::{json, Value};

struct World {
    home: TempDir,
    data: TempDir,
    proj: TempDir,
    other: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            data: TempDir::new(&format!("{tag}-data")),
            proj: TempDir::new(&format!("{tag}-proj")),
            other: TempDir::new(&format!("{tag}-other")),
        };
        for root in [w.proj.path(), w.other.path()] {
            std::fs::create_dir_all(root.join(".git")).unwrap();
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::write(root.join(".env"), "HELIUS_KEY=placeholder\n").unwrap();
            std::fs::write(root.join("src/lib.rs"), "// HELIUS_KEY\n").unwrap();
        }
        w
    }

    /// `hookSpecificOutput` of gate-read for a Grep of `path` (none: no `path`) from `cwd`, in a
    /// session started in `project` (none: `CLAUDE_PROJECT_DIR` unset), at `tier` (headless with
    /// `headless`); `Value::Null` for no output.
    fn grep(
        &self,
        cwd: &Path,
        project: Option<&Path>,
        path: Option<&Path>,
        tier: Tier,
        headless: bool,
    ) -> Value {
        let mut input = json!({"pattern": "HELIUS_KEY"});
        if let Some(path) = path {
            input["path"] = json!(path);
        }
        let payload = json!({"hook_event_name": "PreToolUse", "tool_name": "Grep",
                             "permission_mode": "auto", "cwd": cwd, "tool_input": input});
        self.run(cwd, project, payload.to_string(), tier, headless)
    }

    fn run(
        &self,
        cwd: &Path,
        project: Option<&Path>,
        stdin: String,
        tier: Tier,
        headless: bool,
    ) -> Value {
        let mut inv = Invocation::new(&["gate-read"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(cwd)
            .headless(headless)
            .stdin(stdin);
        if tier != Tier::Relaxed {
            inv = inv.tier(tier);
        }
        if let Some(project) = project {
            inv = inv.env("CLAUDE_PROJECT_DIR", &project.to_string_lossy());
        }
        let run = inv.run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        if run.stdout.trim().is_empty() {
            return Value::Null;
        }
        run.json()["hookSpecificOutput"].clone()
    }
}

/// The rewrite's decision (`""` for none), checking that it is a rewrite that excludes `.env`.
fn rewritten(out: &Value) -> String {
    let glob = out["updatedInput"]["glob"].as_str().unwrap_or_default();
    assert!(
        glob.contains("**/.[eE][nN][vV],"),
        "no env exclusion: {out}"
    );
    assert_eq!(out["updatedInput"]["pattern"], "HELIUS_KEY", "{out}");
    out.get("permissionDecision")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

const TIERS: [(Tier, bool); 4] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
];

#[test]
fn a_directory_grep_in_the_project_is_rewritten_with_allow() {
    let w = World::new("grw-in");
    let proj = w.proj.path();
    let src = proj.join("src");
    for (tier, headless) in TIERS {
        for project in [Some(proj), None] {
            for path in [Some(proj), Some(src.as_path()), None] {
                let out = w.grep(proj, project, path, tier, headless);
                assert_eq!(
                    rewritten(&out),
                    "allow",
                    "{tier:?} headless {headless}, project {project:?}, path {path:?}"
                );
            }
        }
        // A relative path, from a cwd below the session's project.
        let payload = json!({"hook_event_name": "PreToolUse", "tool_name": "Grep", "cwd": src,
                             "tool_input": {"pattern": "HELIUS_KEY", "path": ".."}});
        let out = w.run(&src, Some(proj), payload.to_string(), tier, headless);
        assert_eq!(rewritten(&out), "allow", "{tier:?} headless {headless}");
    }
}

#[test]
fn a_directory_grep_claude_code_may_ask_about_keeps_no_decision() {
    let w = World::new("grw-out");
    let (proj, other) = (w.proj.path(), w.other.path());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(other.join("src"), proj.join("out")).unwrap();
        std::os::unix::fs::symlink(proj.join("src"), other.join("into")).unwrap();
    }
    for (tier, headless) in TIERS {
        let case = format!("{tier:?} headless {headless}");
        // Outside the session's project.
        let out = w.grep(proj, Some(proj), Some(other), tier, headless);
        assert_eq!(rewritten(&out), "", "outside, {case}");
        // The session's project is the hook cwd when CLAUDE_PROJECT_DIR is unset.
        let out = w.grep(proj, None, Some(other), tier, headless);
        assert_eq!(rewritten(&out), "", "outside, no project dir, {case}");
        // A cwd in the project does not widen a session started elsewhere.
        let out = w.grep(proj, Some(other), Some(proj), tier, headless);
        assert_eq!(rewritten(&out), "", "other session, {case}");
        // A session started in a home: Claude Code asks about none of it, but no allow there.
        let home = w.home.path();
        let inside = home.join("work");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::write(inside.join(".env"), "K=v\n").unwrap();
        let out = w.grep(home, Some(home), Some(&inside), tier, headless);
        assert_eq!(rewritten(&out), "", "session in a home, {case}");
        #[cfg(unix)]
        {
            // A link out of the project, and a link into it from outside.
            let out = w.grep(proj, Some(proj), Some(&proj.join("out")), tier, headless);
            assert_eq!(rewritten(&out), "", "link out, {case}");
            let out = w.grep(proj, Some(proj), Some(&other.join("into")), tier, headless);
            assert_eq!(rewritten(&out), "", "link in, {case}");
        }
    }
}

#[test]
fn a_grok_grep_keeps_no_decision() {
    let w = World::new("grw-grok");
    let proj = w.proj.path();
    let payload = json!({"hookEventName": "pre_tool_use", "toolName": "grep", "cwd": proj,
                         "toolInput": {"pattern": "HELIUS_KEY", "path": proj}});
    for (tier, headless) in TIERS {
        let out = w.run(proj, Some(proj), payload.to_string(), tier, headless);
        assert_eq!(rewritten(&out), "", "{tier:?} headless {headless}");
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn at_off_a_directory_grep_gets_no_allow() {
    let base = TempDir::new("grw-off-base");
    let home = TempDir::new("grw-off-home");
    let data = base.join("data");
    let src = base.join("src");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(base.join(".git")).unwrap();
    std::fs::write(base.join(".env"), "K=v\n").unwrap();
    let grep = |path: &Path| {
        let run = Invocation::new(&["gate-read"])
            .plugin_data(&data)
            .home(home.path())
            .cwd(base.path())
            .tier(Tier::Off)
            .env("CLAUDE_PROJECT_DIR", &base.path().to_string_lossy())
            .stdin(
                json!({"hook_event_name": "PreToolUse", "tool_name": "Grep",
                       "cwd": base.path(), "tool_input": {"pattern": "x", "path": path}})
                .to_string(),
            )
            .run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        run.stdout
    };
    // Over the data dir, in the session's project: the state key's exclusion alone, with no
    // decision, as before.
    let stdout = grep(base.path());
    let out: Value = serde_json::from_str(&stdout).expect("a rewrite");
    let glob = out["hookSpecificOutput"]["updatedInput"]["glob"]
        .as_str()
        .unwrap_or_default();
    assert!(glob.contains("[kK][eE][yY]"), "{stdout}");
    assert!(!glob.contains("[eE][nN][vV]"), "{stdout}");
    assert!(
        out["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none(),
        "{stdout}"
    );
    // Beside it: nothing at all.
    assert_eq!(grep(&src).trim(), "");
}

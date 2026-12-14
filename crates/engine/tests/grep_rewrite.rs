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
        self.run_with(cwd, project, stdin, tier, headless, &[])
    }

    fn run_with(
        &self,
        cwd: &Path,
        project: Option<&Path>,
        stdin: String,
        tier: Tier,
        headless: bool,
        env: &[(&str, &str)],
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
        for (k, v) in env {
            inv = inv.env(k, v);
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

/// A payload for a Grep of the `path` string as Claude wrote it, from `cwd`.
fn grep_of(cwd: &Path, path: &str, glob: Option<&str>) -> String {
    let mut input = json!({"pattern": "HELIUS_KEY", "path": path});
    if let Some(glob) = glob {
        input["glob"] = json!(glob);
    }
    json!({"hook_event_name": "PreToolUse", "tool_name": "Grep", "permission_mode": "auto",
           "cwd": cwd, "tool_input": input})
    .to_string()
}

/// Claude Code trims `path` and folds `..` before it follows a link: the gate judges that root.
#[cfg(unix)]
#[test]
fn a_path_is_read_as_claude_code_reads_it() {
    let w = World::new("grw-path");
    let (proj, other) = (w.proj.path(), w.other.path());
    // `link/../out` is `out`, a link out of the project, not `a/b/../out`, a folder in it.
    std::fs::create_dir_all(proj.join("a/b")).unwrap();
    std::fs::create_dir_all(proj.join("a/out")).unwrap();
    std::os::unix::fs::symlink(proj.join("a/b"), proj.join("link")).unwrap();
    std::os::unix::fs::symlink(other, proj.join("out")).unwrap();
    std::fs::write(
        other.join(".env.schema"),
        "# @sensitive\nHELIUS_KEY=Zq8vN3xK7pL2mR9tW4yB6cD1fH5jS0aE\n",
    )
    .unwrap();
    // `far/../src` is the project's `src` to Claude Code, and `<other>/src` to a reader that
    // follows `far` first: no allow either.
    std::os::unix::fs::symlink(other.join("src"), proj.join("far")).unwrap();
    // ` ../<other>` is `../<other>`, not a folder named ` ..` in the project.
    let name = other.file_name().unwrap().to_string_lossy().to_string();
    std::fs::create_dir_all(proj.join(" ..").join(&name)).unwrap();
    std::fs::write(proj.join(".env.schema"), "# @required\nHELIUS_KEY=\n").unwrap();
    for (tier, headless) in TIERS {
        let case = format!("{tier:?} headless {headless}");
        let out = w.run(
            proj,
            Some(proj),
            grep_of(proj, "link/../out", None),
            tier,
            headless,
        );
        assert_eq!(rewritten(&out), "", "link/../out, {case}");
        let glob = out["updatedInput"]["glob"].as_str().unwrap_or_default();
        assert!(!glob.contains("[s][!ac]*"), "a bad schema there: {glob}");
        let out = w.run(
            proj,
            Some(proj),
            grep_of(proj, "far/../src", None),
            tier,
            headless,
        );
        assert_eq!(rewritten(&out), "", "far/../src, {case}");
        let spaced = format!(" ../{name}");
        let out = w.run(
            proj,
            Some(proj),
            grep_of(proj, &spaced, None),
            tier,
            headless,
        );
        assert_eq!(rewritten(&out), "", "{spaced:?}, {case}");
        // A path of blanks around `.` is the project: it gets the rewrite, not silence.
        for spelled in [" .", ". ", "\t.", "\u{feff}."] {
            let out = w.run(
                proj,
                Some(proj),
                grep_of(proj, spelled, None),
                tier,
                headless,
            );
            assert_eq!(rewritten(&out), "allow", "{spelled:?}, {case}");
        }
    }
}

/// No `allow` for a search aimed at env files, from a worktree for the project outside it, from
/// a cwd outside the project, or when Grok started the hook.
#[test]
fn other_searches_claude_code_may_ask_about_keep_no_decision() {
    let w = World::new("grw-more");
    let (proj, other) = (w.proj.path(), w.other.path());
    let tree = proj.join(".claude/worktrees/wt");
    std::fs::create_dir_all(tree.join("src")).unwrap();
    std::fs::write(tree.join(".env"), "HELIUS_KEY=placeholder\n").unwrap();
    let src = proj.join("src");
    let (src_s, tree_s, proj_s) = (
        src.to_string_lossy().to_string(),
        tree.to_string_lossy().to_string(),
        proj.to_string_lossy().to_string(),
    );
    let relaxed = |cwd: &Path, payload: String, env: &[(&str, &str)]| {
        w.run_with(cwd, Some(proj), payload, Tier::Relaxed, false, env)
    };
    // At Relaxed a search for project env files runs, rewritten, with no decision.
    let out = relaxed(proj, grep_of(proj, &proj_s, Some(".env.local")), &[]);
    assert_eq!(out["permissionDecision"], Value::Null, "{out}");
    assert!(out["updatedInput"]["glob"].is_string(), "{out}");
    // From a worktree under the project: the worktree is the working directory.
    let out = relaxed(&tree, grep_of(&tree, &src_s, None), &[]);
    assert_eq!(rewritten(&out), "", "project from its worktree");
    let out = relaxed(&tree, grep_of(&tree, &tree_s, None), &[]);
    assert_eq!(rewritten(&out), "allow", "the worktree itself");
    // From a cwd outside the session's project.
    let out = relaxed(other, grep_of(other, &proj_s, None), &[]);
    assert_eq!(rewritten(&out), "", "cwd outside");
    // Started by Grok, whatever the payload's shape.
    let grok = [("GROK_HOOK_EVENT", "pre_tool_use")];
    let out = relaxed(proj, grep_of(proj, &proj_s, None), &grok);
    assert_eq!(rewritten(&out), "", "under Grok");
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

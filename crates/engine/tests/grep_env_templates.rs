//! A directory Grep searches the env templates the policy keeps readable (`.env.example`,
//! `.env.sample`, `.env.template`, `.env.dist`, as written), and `.env.schema` when every one under
//! the root passes the content guard a Read of it passes, and still leaves out every env file and
//! every other spelling. Judged by running the rewritten glob through ripgrep
//! the way Claude Code's Grep tool does (`--hidden --no-follow`, the glob field split on
//! whitespace, a braced token kept whole), with the search root as ripgrep's cwd (target `.`,
//! paths printed relative) and as an absolute target.
//!
//! ripgrep comes from `SAFE_AI_SKILL_TEST_RG` (a ripgrep binary, or Claude Code's, which runs
//! as ripgrep when started as `rg`), else `rg` on `PATH`; without one the rg checks are skipped.

#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{Invocation, TempDir};
use serde_json::json;

const NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    ".env.development.local",
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.schema",
    "main.rs",
    "notes.md",
];

/// Names a case-insensitive filesystem would merge with the ones above, in their own directory.
const CASED: &[&str] = &[".ENV", ".ENV.LOCAL", ".ENV.EXAMPLE", ".Env.Schema"];

fn ripgrep() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SAFE_AI_SKILL_TEST_RG").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join("rg"))
            .find(|rg| rg.is_file())
    })
}

struct World {
    home: TempDir,
    data: TempDir,
    root: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            data: TempDir::new(&format!("{tag}-data")),
            root: TempDir::new(&format!("{tag}-root")),
        };
        std::fs::create_dir_all(w.root.join(".git")).unwrap();
        for dir in ["", "sub", "sub/deep"] {
            std::fs::create_dir_all(w.root.join(dir)).unwrap();
            for name in NAMES {
                std::fs::write(w.root.join(dir).join(name), "HELIUS_KEY=placeholder\n").unwrap();
            }
        }
        std::fs::create_dir_all(w.root.join("case")).unwrap();
        for name in CASED {
            std::fs::write(w.root.join("case").join(name), "HELIUS_KEY=placeholder\n").unwrap();
        }
        w
    }

    /// The glob field the read gate rewrites a Grep of the root to.
    fn rewritten(&self, user_glob: Option<&str>) -> String {
        let mut input = json!({"pattern": "HELIUS", "path": self.root.path()});
        if let Some(glob) = user_glob {
            input["glob"] = json!(glob);
        }
        let run = Invocation::new(&["gate-read"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.root.path())
            .stdin(
                json!({"hook_event_name":"PreToolUse","tool_name":"Grep",
                       "cwd": self.root.path(), "tool_input": input})
                .to_string(),
            )
            .run();
        run.json()["hookSpecificOutput"]["updatedInput"]["glob"]
            .as_str()
            .unwrap_or_else(|| panic!("no rewrite: {}", run.stdout))
            .to_string()
    }
}

/// The files `rg` lists for `glob_field` as Claude Code passes it, relative to `root`: with
/// `cwd` = root and target `.` when `relative`, else from the root's parent with the absolute
/// root as target.
fn search(rg: &Path, glob_field: &str, root: &Path, relative: bool) -> BTreeSet<String> {
    let mut args: Vec<String> = ["--hidden", "--no-follow", "--glob", "!.git", "-l"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for token in glob_field.split_whitespace() {
        if token.contains('{') && token.contains('}') {
            args.extend(["--glob".to_string(), token.to_string()]);
        } else {
            for part in token.split(',').filter(|p| !p.is_empty()) {
                args.extend(["--glob".to_string(), part.to_string()]);
            }
        }
    }
    args.push("HELIUS".to_string());
    let (cwd, target) = if relative {
        (root.to_path_buf(), ".".to_string())
    } else {
        (
            root.parent().unwrap().to_path_buf(),
            root.to_string_lossy().into_owned(),
        )
    };
    args.push(target);
    let out = Command::new(rg)
        .arg0("rg")
        .args(&args)
        .current_dir(&cwd)
        .output()
        .expect("run ripgrep");
    assert!(
        out.status.code().is_some_and(|c| c <= 1),
        "ripgrep failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let prefix = format!("{}/", root.to_string_lossy());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| {
            l.trim_start_matches("./")
                .trim_start_matches(prefix.as_str())
                .to_string()
        })
        .collect()
}

fn expect(names: &[&str]) -> BTreeSet<String> {
    ["", "sub/", "sub/deep/"]
        .iter()
        .flat_map(|dir| names.iter().map(move |n| format!("{dir}{n}")))
        .collect()
}

#[test]
fn a_directory_grep_searches_the_templates_and_no_env_file() {
    let Some(rg) = ripgrep() else {
        eprintln!("skipped: no ripgrep (set SAFE_AI_SKILL_TEST_RG)");
        return;
    };
    let w = World::new("grep-tmpl");
    let templates = [
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        ".env.schema",
    ];
    let cases: [(Option<&str>, BTreeSet<String>); 5] = [
        (None, {
            let mut all: Vec<&str> = templates.to_vec();
            all.extend(["main.rs", "notes.md"]);
            expect(&all)
        }),
        (Some("*.rs"), expect(&["main.rs"])),
        (Some("*.example"), expect(&[".env.example"])),
        (Some("**/*.sample"), expect(&[".env.sample"])),
        (Some("*.schema"), expect(&[".env.schema"])),
    ];
    for (user_glob, want) in cases {
        let field = w.rewritten(user_glob);
        for relative in [true, false] {
            let found = search(&rg, &field, w.root.path(), relative);
            assert_eq!(
                found, want,
                "glob {user_glob:?}, relative {relative}: field {field}"
            );
        }
    }
}

#[test]
fn a_schema_its_guard_denies_keeps_every_schema_out() {
    let Some(rg) = ripgrep() else {
        eprintln!("skipped: no ripgrep (set SAFE_AI_SKILL_TEST_RG)");
        return;
    };
    let mut want: Vec<&str> = vec![".env.example", ".env.sample", ".env.template", ".env.dist"];
    want.extend(["main.rs", "notes.md"]);
    /// What spoils a tree's deepest folder.
    type Spoil = fn(&Path);
    // A schema with a value in it, one named so that is another file, and a link to a folder.
    let bad: [(&str, Spoil); 3] = [
        ("value", |deep| {
            let secret = "# @sensitive\nHELIUS_KEY=abcdefghijklmnopqrstuvwxyz0123456789\n";
            std::fs::write(deep.join(".env.schema"), secret).unwrap()
        }),
        ("link", |deep| {
            std::fs::remove_file(deep.join(".env.schema")).unwrap();
            std::os::unix::fs::symlink(deep.join(".env"), deep.join(".env.schema")).unwrap();
        }),
        ("folder", |deep| {
            std::fs::create_dir(deep.join("linked")).unwrap();
            std::os::unix::fs::symlink(deep.join("linked"), deep.join("dir-link")).unwrap();
        }),
    ];
    for (what, spoil) in bad {
        let w = World::new(&format!("grep-schema-{what}"));
        spoil(&w.root.join("sub/deep"));
        let field = w.rewritten(None);
        for relative in [true, false] {
            let found = search(&rg, &field, w.root.path(), relative);
            assert_eq!(found, expect(&want), "{what}, relative {relative}: {field}");
        }
    }
}

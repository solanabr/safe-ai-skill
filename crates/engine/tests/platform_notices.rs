//! SessionStart platform notices: duplicate installs and an old Claude
//! Code, driven through the real `verify session` binary.

mod common;

use common::{Invocation, TempDir};

fn session(home: &TempDir, cc_version: &str) -> common::Run {
    session_in(home, &home.join("project"), cc_version)
}

/// A session started in `project`, as the hook's `cwd` and the process's working folder.
fn session_in(home: &TempDir, project: &std::path::Path, cc_version: &str) -> common::Run {
    let data = home.join("data");
    std::fs::create_dir_all(project).unwrap();
    Invocation::new(&["verify", "session"])
        .stdin(format!(
            r#"{{"hook_event_name":"SessionStart","source":"startup","cwd":"{}"}}"#,
            project.display()
        ))
        .plugin_data(&data)
        .home(home.path())
        .cwd(project)
        .env("CLAUDE_CONFIG_DIR", home.join(".claude").to_str().unwrap())
        .env("CLAUDE_CODE_VERSION", cc_version)
        .run()
}

fn write_installed(home: &TempDir, json: &str) {
    let dir = home.join(".claude").join("plugins");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("installed_plugins.json"), json).unwrap();
}

/// The session's project, as the hook's `cwd` spells it.
fn here(home: &TempDir) -> String {
    home.join("project").display().to_string()
}

/// `enabledPlugins` entries (`"id":bool,…`) for the user's settings (`CLAUDE_CONFIG_DIR`), the
/// project's and the project's local file; an empty one is not written.
fn enable(home: &TempDir, user: &str, project: &str, local: &str) {
    for (path, ids) in [
        (home.join(".claude/settings.json"), user),
        (home.join("project/.claude/settings.json"), project),
        (home.join("project/.claude/settings.local.json"), local),
    ] {
        if !ids.is_empty() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, format!(r#"{{"enabledPlugins":{{{ids}}}}}"#)).unwrap();
        }
    }
}

/// The duplicate-install notice, checked in both outputs; `None` when the session says nothing
/// about it.
fn duplicate_notice(run: &common::Run) -> Option<String> {
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    if !run.stdout.contains("more than once") {
        return None;
    }
    let v = run.json();
    let lines: Vec<String> = [
        &v["systemMessage"],
        &v["hookSpecificOutput"]["additionalContext"],
    ]
    .iter()
    .map(|field| {
        let text = field.as_str().unwrap_or_default();
        let line = text.lines().find(|l| l.contains("more than once"));
        line.unwrap_or_else(|| panic!("{v}")).to_string()
    })
    .collect();
    assert_eq!(lines[0], lines[1], "{v}");
    Some(lines[0].clone())
}

/// The notice names both copies and says how to turn one off for this project only.
fn assert_reports_both(notice: &str) {
    for part in [
        "safe-ai-skill@safe-ai-skill, safe-ai-skill@stbr",
        "more than once for this project",
        "`claude plugin disable <name>@<marketplace> --scope local`, then restart Claude Code.",
    ] {
        assert!(notice.contains(part), "{part}: {notice}");
    }
    assert!(!notice.contains("uninstall"), "{notice}");
}

#[test]
fn duplicate_install_and_old_claude_code_are_reported() {
    let home = TempDir::new("platform-dup");
    write_installed(
        &home,
        r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}],
            "safe-ai-skill@safe-ai-skill":[{"scope":"user"}]}}"#,
    );
    enable(
        &home,
        r#""safe-ai-skill@stbr":true,"safe-ai-skill@safe-ai-skill":true"#,
        "",
        "",
    );
    let run = session(&home, "2.1.200");
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let v = run.json();
    for field in [
        &v["systemMessage"],
        &v["hookSpecificOutput"]["additionalContext"],
    ] {
        let text = field.as_str().unwrap_or_default();
        assert!(text.contains("more than once for this project"), "{v}");
        assert!(text.contains("safe-ai-skill@stbr"), "{v}");
        assert!(text.contains("older than 2.1.295"), "{v}");
    }
}

/// This project installs one copy; the other copy's installs are other projects'. Claude Code
/// loads only installs that apply to the project, so there is one copy here.
#[test]
fn another_projects_copy_is_not_reported() {
    let home = TempDir::new("platform-other");
    let other = home.join("other-project").display().to_string();
    write_installed(
        &home,
        &serde_json::json!({"version": 2, "plugins": {
            "safe-ai-skill@stbr": [
                {"scope": "project", "projectPath": other},
                {"scope": "local", "projectPath": format!("{other}-2")},
            ],
            "safe-ai-skill@safe-ai-skill": [{"scope": "project", "projectPath": here(&home)}],
        }})
        .to_string(),
    );
    enable(
        &home,
        r#""safe-ai-skill@stbr":true"#,
        r#""safe-ai-skill@safe-ai-skill":true"#,
        "",
    );
    let notice = duplicate_notice(&session(&home, "2.1.304"));
    assert_eq!(notice, None);
}

#[test]
fn two_copies_installed_and_on_here_are_reported() {
    let home = TempDir::new("platform-both");
    write_installed(
        &home,
        &serde_json::json!({"version": 2, "plugins": {
            "safe-ai-skill@stbr": [{"scope": "project", "projectPath": here(&home)}],
            "safe-ai-skill@safe-ai-skill": [{"scope": "local", "projectPath": here(&home)}],
        }})
        .to_string(),
    );
    enable(
        &home,
        "",
        r#""safe-ai-skill@stbr":true"#,
        r#""safe-ai-skill@safe-ai-skill":true"#,
    );
    let notice = duplicate_notice(&session(&home, "2.1.304")).expect("a notice");
    assert_reports_both(&notice);
}

/// Both copies are installed here and the project turns both on, but the local file turns one
/// off: Claude Code loads one copy. This project's own settings, as the user switched it.
#[test]
fn a_copy_turned_off_here_is_not_reported() {
    let home = TempDir::new("platform-off");
    write_installed(
        &home,
        &serde_json::json!({"version": 2, "plugins": {
            "safe-ai-skill@stbr": [
                {"scope": "project", "projectPath": here(&home)},
                {"scope": "project", "projectPath": home.join("elsewhere").display().to_string()},
            ],
            "safe-ai-skill@safe-ai-skill": [{"scope": "project", "projectPath": here(&home)}],
        }})
        .to_string(),
    );
    enable(
        &home,
        r#""safe-ai-skill@stbr":true"#,
        r#""safe-ai-skill@stbr":true,"safe-ai-skill@safe-ai-skill":true"#,
        r#""safe-ai-skill@stbr":false"#,
    );
    assert_eq!(duplicate_notice(&session(&home, "2.1.304")), None);
    // Turned off in the project's settings, with no local file.
    let home = TempDir::new("platform-off-project");
    write_installed(
        &home,
        &serde_json::json!({"version": 2, "plugins": {
            "safe-ai-skill@stbr": [{"scope": "user"}],
            "safe-ai-skill@safe-ai-skill": [{"scope": "project", "projectPath": here(&home)}],
        }})
        .to_string(),
    );
    enable(
        &home,
        r#""safe-ai-skill@stbr":true"#,
        r#""safe-ai-skill@stbr":false,"safe-ai-skill@safe-ai-skill":true"#,
        "",
    );
    assert_eq!(duplicate_notice(&session(&home, "2.1.304")), None);
}

#[test]
fn a_user_copy_and_a_project_copy_both_on_are_reported() {
    let home = TempDir::new("platform-user-project");
    write_installed(
        &home,
        &serde_json::json!({"version": 2, "plugins": {
            "safe-ai-skill@stbr": [{"scope": "user"}],
            "safe-ai-skill@safe-ai-skill": [{"scope": "project", "projectPath": here(&home)}],
        }})
        .to_string(),
    );
    enable(
        &home,
        r#""safe-ai-skill@stbr":true"#,
        r#""safe-ai-skill@safe-ai-skill":true"#,
        "",
    );
    let notice = duplicate_notice(&session(&home, "2.1.304")).expect("a notice");
    assert_reports_both(&notice);
}

/// A settings file that is there but that the hook does not read may be what turns a copy off:
/// with one, nothing is said.
#[test]
fn a_settings_file_the_hook_cannot_read_says_nothing() {
    let off = r#"{"enabledPlugins":{"safe-ai-skill@stbr":false}}"#;
    let big = format!(
        r#"{{"enabledPlugins":{{"safe-ai-skill@stbr":false}},"pad":"{}"}}"#,
        "x".repeat(3 << 20)
    );
    let mut locals = vec![("readable", off.to_string()), ("over 2 MiB", big)];
    locals.push(("not JSON", "{not json".to_string()));
    #[cfg(unix)]
    locals.push(("mode 000", off.to_string()));
    for (what, text) in locals {
        let home = TempDir::new("platform-unread");
        write_installed(
            &home,
            r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}],
                "safe-ai-skill@safe-ai-skill":[{"scope":"user"}]}}"#,
        );
        enable(
            &home,
            "",
            r#""safe-ai-skill@stbr":true,"safe-ai-skill@safe-ai-skill":true"#,
            "",
        );
        let local = home.join("project/.claude/settings.local.json");
        std::fs::write(&local, text).unwrap();
        #[cfg(unix)]
        if what == "mode 000" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let notice = duplicate_notice(&session(&home, "2.1.304"));
        assert_eq!(notice, None, "{what}");
    }
}

/// The project's folder spelled through a link on one side and as it is on the other.
#[cfg(unix)]
#[test]
fn a_project_folder_through_a_link_is_the_same_project() {
    let home = TempDir::new("platform-link");
    let real = home.join("real/app");
    std::fs::create_dir_all(&real).unwrap();
    std::os::unix::fs::symlink(home.join("real"), home.join("link")).unwrap();
    let linked = home.join("link/app");
    for (recorded, session_dir) in [(&real, &linked), (&linked, &real)] {
        write_installed(
            &home,
            &serde_json::json!({"version": 2, "plugins": {
                "safe-ai-skill@stbr": [{"scope": "user"}],
                "safe-ai-skill@safe-ai-skill": [
                    {"scope": "project", "projectPath": recorded.display().to_string()},
                ],
            }})
            .to_string(),
        );
        let settings = real.join(".claude/settings.json");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(&settings, BOTH_ON).unwrap();
        let run = session_in(&home, session_dir, "2.1.304");
        let notice = duplicate_notice(&run).unwrap_or_else(|| {
            panic!("no notice, record {recorded:?}, session in {session_dir:?}")
        });
        assert_reports_both(&notice);
    }
}

const BOTH_ON: &str =
    r#"{"enabledPlugins":{"safe-ai-skill@stbr":true,"safe-ai-skill@safe-ai-skill":true}}"#;

/// Past 256 install records for one copy the list is not read, and nothing is said.
#[test]
fn a_copy_with_too_many_records_says_nothing() {
    for (others, says) in [(255, true), (300, false)] {
        let home = TempDir::new("platform-records");
        let mut records: Vec<serde_json::Value> = (0..others)
            .map(|n| serde_json::json!({"scope": "project", "projectPath": format!("/elsewhere/{n}")}))
            .collect();
        records.push(serde_json::json!({"scope": "user"}));
        write_installed(
            &home,
            &serde_json::json!({"version": 2, "plugins": {
                "safe-ai-skill@stbr": records,
                "safe-ai-skill@safe-ai-skill": [{"scope": "user"}],
            }})
            .to_string(),
        );
        enable(
            &home,
            "",
            r#""safe-ai-skill@stbr":true,"safe-ai-skill@safe-ai-skill":true"#,
            "",
        );
        let notice = duplicate_notice(&session(&home, "2.1.304"));
        assert_eq!(notice.is_some(), says, "{} records", others + 1);
    }
}

#[test]
fn single_install_on_current_claude_code_says_nothing_about_the_platform() {
    let home = TempDir::new("platform-ok");
    write_installed(
        &home,
        r#"{"version":2,"plugins":{"safe-ai-skill@safe-ai-skill":[{}]}}"#,
    );
    let run = session(&home, "2.1.304");
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        !run.stdout.contains("installed more than once"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("older than"), "{}", run.stdout);
}

#[test]
fn a_fifo_installed_plugins_does_not_stall_the_session() {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let home = TempDir::new("platform-fifo");
        let dir = home.join(".claude").join("plugins");
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("installed_plugins.json");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let run = session(&home, "2.1.304");
        assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    }
}

/// The harness strips the Windows notice from `verify session` output on Windows (see
/// `common::without_windows_notice`); check that rewrite on fixed inputs, on every platform.
#[test]
fn the_harness_reads_a_windows_session_as_unix_would() {
    let notice = "safe-ai-skill on Windows: the shell gates cover the Bash tool (Git Bash) only; \
                  PowerShell tool calls are not gated.";
    let tier = "safe-ai-skill tier: relaxed (hooks only) (default); sandbox: off; lists: x";
    let emit = |sys: &str, ctx: &str| {
        serde_json::json!({
            "systemMessage": sys,
            "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": ctx},
        })
        .to_string()
    };
    let quiet = format!("{tier}\n{notice}");
    assert_eq!(common::without_windows_notice(&emit(&quiet, &quiet)), "");
    let tipped = common::without_windows_notice(&emit(&format!("{quiet}\ntip"), &quiet));
    let v: serde_json::Value = serde_json::from_str(&tipped).unwrap();
    assert_eq!(v, serde_json::json!({"systemMessage": "tip"}));
    // Reported to the user alone.
    let repinned =
        common::without_windows_notice(&emit(&format!("{tier}\npacks\n{notice}"), &quiet));
    let v: serde_json::Value = serde_json::from_str(&repinned).unwrap();
    assert_eq!(v["systemMessage"], format!("{tier}\npacks"));
    assert_eq!(v["hookSpecificOutput"]["additionalContext"], tier);
    let busy = format!("{tier}\nBLOCK x\n{notice}");
    let v: serde_json::Value =
        serde_json::from_str(&common::without_windows_notice(&emit(&busy, &busy))).unwrap();
    let kept = format!("{tier}\nBLOCK x");
    assert_eq!(v["systemMessage"], kept.as_str());
    assert_eq!(v["hookSpecificOutput"]["additionalContext"], kept.as_str());
    let high = "safe-ai-skill tier: high (project); sandbox: off; lists: x";
    let v: serde_json::Value = serde_json::from_str(&common::without_windows_notice(&emit(
        &format!("{high}\n{notice}"),
        &format!("{high}\n{notice}"),
    )))
    .unwrap();
    assert_eq!(v["systemMessage"], high);
    assert_eq!(common::without_windows_notice(""), "");
}

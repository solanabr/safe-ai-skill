//! `install.sh` and the Claude Code plugin: which copy is installed decides what it does. This
//! marketplace's copy for the user, or another marketplace's (the kit's `stbr`), is left as it
//! is. Copies installed only in some projects get nothing for the user either: another
//! marketplace's would make two copies there, and this marketplace's is then listed twice
//! there. Each case says how to install anyway.
//!
//! Each case runs the real `install.sh` against a local fake release (a `curl` first on `PATH`
//! copies the asset named by the URL's last part) and a fake `claude` that prints canned plugin
//! and marketplace lists and records every other call. Nothing is fetched, and no Claude Code
//! configuration is read or written.

#![cfg(unix)]

mod common;

#[path = "install_plugin/harness.rs"]
mod harness;

use harness::{setup, INSTALLS, VERSION};

const KIT_MARKET: &str =
    r#"[{"name":"stbr","source":"github","repo":"solanabr/ai-kit","installLocation":"/m/stbr"}]"#;

#[test]
fn with_no_copy_this_marketplaces_copy_is_installed() {
    let Some(s) = setup("install-plugin-none") else {
        return;
    };
    let out = s.install("[]\n", "[]\n");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.calls, INSTALLS, "{}", out.stderr);
}

#[test]
fn this_marketplaces_copy_for_the_user_is_left_as_it_is() {
    let Some(s) = setup("install-plugin-own") else {
        return;
    };
    let list = format!(
        "[\n  {{\n    \"id\": \"safe-ai-skill@safe-ai-skill\",\n    \"version\": \"{VERSION}\",\n    \"scope\": \"user\",\n    \"enabled\": true\n  }}\n]\n"
    );
    let out = s.install(&list, "[]\n");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(
        out.stderr
            .contains("already installed for your user as safe-ai-skill@safe-ai-skill 9.9.9"),
        "{}",
        out.stderr
    );
    assert!(!out.stderr.contains("To update it"), "{}", out.stderr);

    // An older one is left too, with the commands that update it.
    let older = list.replace(VERSION, "1.3.10");
    let out = s.install(&older, "[]\n");
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(
        out.stderr.contains("To update it to 9.9.9"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr
            .contains("claude plugin update safe-ai-skill@safe-ai-skill"),
        "{}",
        out.stderr
    );
}

#[test]
fn another_marketplaces_copy_for_the_user_is_left_as_it_is() {
    let Some(s) = setup("install-plugin-kit-user") else {
        return;
    };
    let list = r#"[{"id":"safe-ai-skill@stbr","version":"1.3.10","scope":"user","enabled":true}]"#;
    let out = s.install(list, KIT_MARKET);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    for said in [
        "already installed for your user as safe-ai-skill@stbr, from solanabr/ai-kit",
        "only one copy's hooks register",
        "upgrading.md#moving-from-safe-ai-skillstbr",
    ] {
        assert!(out.stderr.contains(said), "{said}: {}", out.stderr);
    }
}

/// The kit installs its copy per project. A copy for the user would be a second one in those
/// projects, so nothing is installed, and install.sh says where the kit's copy is and how to
/// install anyway (it used to say "already installed").
#[test]
fn a_kit_copy_in_projects_only_is_not_doubled() {
    let Some(s) = setup("install-plugin-kit-project") else {
        return;
    };
    let list = r#"[{"id":"safe-ai-skill@stbr","version":"1.3.10","scope":"project","enabled":false,"projectPath":"/work/kit app","projectEnabled":false,"userConfig":{"sandbox":"on","nested":["}",{"x":1}]}}]"#;
    let out = s.install(list, KIT_MARKET);
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    for said in [
        "NOT installed for your user",
        "safe-ai-skill@stbr (project scope) in /work/kit app",
        "claude plugin install safe-ai-skill@safe-ai-skill",
    ] {
        assert!(out.stderr.contains(said), "{said}: {}", out.stderr);
    }
    assert!(!out.stderr.contains("already installed"), "{}", out.stderr);
}

/// This marketplace's copy in a project only: Claude Code 2.1.330 lists the same plugin twice
/// there once it is installed for the user too, so nothing is installed, and install.sh says
/// where it is and how to install anyway (it used to say "already installed").
#[test]
fn this_marketplaces_copy_in_a_project_only_is_not_doubled() {
    let Some(s) = setup("install-plugin-own-project") else {
        return;
    };
    let list = r#"[{"id":"safe-ai-skill@safe-ai-skill","version":"1.3.12","scope":"local","projectPath":"/work/app"}]"#;
    let out = s.install(list, "[]");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    for said in [
        "NOT installed for your user: it is installed in these projects only",
        "safe-ai-skill@safe-ai-skill (local scope) in /work/app",
        "lists it twice in those projects",
        "claude plugin install safe-ai-skill@safe-ai-skill",
    ] {
        assert!(out.stderr.contains(said), "{said}: {}", out.stderr);
    }
    assert!(!out.stderr.contains("already installed"), "{}", out.stderr);
}

/// A list in a layout the reader doesn't know that still names a copy: left as it is, as
/// before.
#[test]
fn a_list_in_another_layout_that_names_a_copy_is_left_as_it_is() {
    let Some(s) = setup("install-plugin-layout") else {
        return;
    };
    let list = r#"{"plugins":[{"id":"safe-ai-skill@stbr","scope":"project"}]}"#;
    let out = s.install(list, "[]");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(out.stderr.contains("already installed"), "{}", out.stderr);
}

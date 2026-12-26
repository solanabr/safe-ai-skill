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

use std::fs;
use std::os::unix::fs::PermissionsExt;

use harness::{setup, Out, INSTALLS, VERSION};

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
    assert_eq!(
        fs::read_to_string(s.dir.join("home/.local/bin/safe-ai-skill")).unwrap(),
        "#!/bin/sh\necho shim\n"
    );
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
    assert!(!out.stderr.contains("disabled"), "{}", out.stderr);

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

/// `setup` asks for version 9.9.9 (`SAFE_AI_SKILL_VERSION`), and the plugin is left at another or
/// not installed: exit status 1, after what the installer says about it. Without a version it is 0
/// (tests/install_versions.rs).
fn asked_for_another(out: &Out) {
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("INSTALL FAILED — 9.9.9 was asked for: the CLI is 9.9.9, but"),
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
    asked_for_another(&out);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(!out.stderr.contains("disabled"), "{}", out.stderr);
    for said in [
        "already installed for your user as safe-ai-skill@stbr, from solanabr/ai-kit",
        "only one copy's hooks register",
        "upgrading.md#moving-from-safe-ai-skillstbr",
    ] {
        assert!(out.stderr.contains(said), "{said}: {}", out.stderr);
    }
}

/// A copy that is there without a version in Claude Code's list is not one that is missing: what the
/// installer says at the end agrees with its first line.
#[test]
fn a_copy_whose_version_is_not_listed_is_not_called_missing() {
    let Some(s) = setup("install-plugin-no-version") else {
        return;
    };
    for id in ["safe-ai-skill@safe-ai-skill", "safe-ai-skill@stbr"] {
        let list = format!(r#"[{{"id":"{id}","scope":"user","enabled":true}}]"#);
        let out = s.install(&list, KIT_MARKET);
        asked_for_another(&out);
        for said in [
            format!("already installed for your user as {id}"),
            "is of a version claude plugin list --json does not show".to_string(),
        ] {
            assert!(out.stderr.contains(&said), "{said}: {}", out.stderr);
        }
        let missing = out.stderr.contains("is not installed for your user");
        assert!(!missing, "{}", out.stderr);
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
    asked_for_another(&out);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    for said in [
        "NOT installed for your user",
        "safe-ai-skill@stbr (project scope) in /work/kit app",
        "claude plugin install safe-ai-skill@safe-ai-skill",
    ] {
        assert!(out.stderr.contains(said), "{said}: {}", out.stderr);
    }
    assert!(!out.stderr.contains("already installed"), "{}", out.stderr);
    assert!(!out.stderr.contains("plugin enable"), "{}", out.stderr);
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
    asked_for_another(&out);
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

fn listing_failed(out: &Out) {
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(
        out.stderr
            .contains("could not read which copies of the plugin are installed, so none was added"),
        "{}",
        out.stderr
    );
    for command in INSTALLS {
        assert!(
            out.stderr.contains(&format!("claude {command}")),
            "{}",
            out.stderr
        );
    }
}

#[test]
fn a_failed_listing_cannot_authorize_an_install_even_with_an_empty_array() {
    let Some(s) = setup("install-plugin-status") else {
        return;
    };
    let out = s.install_with_listing("[]", "[]", 1, "failed to load plugin settings\n");
    listing_failed(&out);
    assert!(out.stderr.contains("failed to load plugin settings"));
    assert!(s.dir.join("home/.local/bin/safe-ai-skill").is_file());
}

#[test]
fn an_unsupported_listing_explains_the_compatibility_error() {
    let Some(s) = setup("install-plugin-unsupported") else {
        return;
    };
    let out = s.install_with_listing("", "[]", 2, "error: unknown option '--json'\n");
    listing_failed(&out);
    assert!(out.stderr.contains("unknown option '--json'"));
    assert!(out.stderr.contains("too old"), "{}", out.stderr);
}

#[test]
fn invalid_listings_never_install_or_echo_the_plugin_configuration() {
    let Some(s) = setup("install-plugin-invalid") else {
        return;
    };
    for text in [
        "oops",
        "",
        "[",
        "[] trailing",
        "[null]",
        "[{}]",
        r#"[{"id":"other@m","scope":"user"},]"#,
        r#"[{"id":"other@m","scope":"user"}"#,
        r#"[{"id":"other@m","scope":"user","nested":{"secret":"private-value",}}]"#,
        r#"[{"id":"other@m","scope":"user","value":"\q"}]"#,
        r#"[{"id":"other@m","scope":"user","value":01}]"#,
        r#"[{"id":"other@m","scope":"user","enabled":"false"}]"#,
        r#"[{"id":"safe-ai-skill@stbr","id":"other@m","scope":"user"}]"#,
        r#"[{"id":"safe-ai-skill\u0040stbr","scope":"user"}]"#,
    ] {
        let out = s.install(text, "[]");
        listing_failed(&out);
        assert!(!out.stderr.contains("private-value"));
    }
}

/// A different top-level layout cannot establish which copies are installed.
#[test]
fn a_list_in_another_layout_that_names_a_copy_is_left_as_it_is() {
    let Some(s) = setup("install-plugin-layout") else {
        return;
    };
    let list = r#"{"plugins":[{"id":"safe-ai-skill@stbr","scope":"project"}]}"#;
    listing_failed(&s.install(list, "[]"));
}

fn disabled_user_copy(id: &str, guidance: &str) {
    let Some(s) = setup("install-plugin-disabled") else {
        return;
    };
    let list = format!(
        r#"[{{"id":"{id}","scope":"user","version":"1.3.10","enabled":false,
              "userConfig":{{"enabled":true,"other":["\"}}",true,null,-1.0e-3]}}}},
            {{"id":"other@m","scope":"user","enabled":true}}]"#
    );
    let out = s.install(&list, KIT_MARKET);
    asked_for_another(&out);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(
        out.stderr.contains("disabled, so its hooks don't run"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr
            .contains(&format!("claude plugin enable {id} --scope user")),
        "{}",
        out.stderr
    );
    assert!(out.stderr.contains(guidance), "{}", out.stderr);
}

#[test]
fn a_disabled_user_copy_keeps_the_update_guidance() {
    disabled_user_copy("safe-ai-skill@safe-ai-skill", "To update it");
}

#[test]
fn a_disabled_kit_copy_keeps_the_move_guidance() {
    disabled_user_copy(
        "safe-ai-skill@stbr",
        "upgrading.md#moving-from-safe-ai-skillstbr",
    );
}

fn fail_shim_step(command: &str, check: &str) {
    let Some(s) = setup("install-shim-failure") else {
        return;
    };
    let release = s.dir.join("release");
    let engine_name = fs::read_dir(&release)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .find(|n| n.to_string_lossy().starts_with("safe-ai-skill-") && n != "safe-ai-skill-shim")
        .unwrap();
    let bin = s.dir.join("home/.local/bin");
    fs::create_dir_all(&bin).unwrap();
    let engine = bin.join(&engine_name);
    let shim = bin.join("safe-ai-skill");
    fs::write(&engine, "old engine").unwrap();
    fs::write(&shim, "old shim").unwrap();
    // The local downloader also runs cp. Fail only the shim's final copy or rename.
    let fake = s.dir.join("fakebin").join(command);
    fs::write(
        &fake,
        format!("#!/bin/sh\n{check}\nexec /bin/{command} \"$@\"\n"),
    )
    .unwrap();
    fs::set_permissions(fake, fs::Permissions::from_mode(0o755)).unwrap();
    let out = s.install("[]", "[]");
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.calls.is_empty());
    assert_eq!(fs::read(&shim).unwrap(), b"old shim");
    if command == "cp" {
        assert_eq!(fs::read(&engine).unwrap(), b"old engine");
    } else {
        assert_eq!(
            fs::read(&engine).unwrap(),
            fs::read(release.join(engine_name)).unwrap()
        );
        assert!(
            out.stderr
                .contains("the engine was updated but the shim was not"),
            "{}",
            out.stderr
        );
        assert!(
            out.stderr
                .contains("sha256 error until you run the installer again"),
            "{}",
            out.stderr
        );
    }
    assert_eq!(
        fs::read_dir(bin).unwrap().count(),
        2,
        "staging file left behind"
    );
}

#[test]
fn a_failed_shim_copy_preserves_both_installed_files() {
    fail_shim_step(
        "cp",
        r#"case "$2" in */.safe-ai-skill.install.*) exit 1 ;; esac"#,
    );
}

#[test]
fn a_failed_shim_rename_explains_the_partial_update_and_cleans_up() {
    fail_shim_step("mv", r#"case "$3" in */bin/safe-ai-skill) exit 1 ;; esac"#);
}

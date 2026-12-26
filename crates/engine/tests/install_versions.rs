//! Install.sh installs a given release. `--version X.Y.Z`, `--version=X.Y.Z` or
//! `SAFE_AI_SKILL_VERSION` picks it (the flag wins); a version that is not three numbers is refused
//! before anything is downloaded, and a release that does not exist fails loudly and installs
//! nothing. A given version also pins the plugin: its catalog is added at the tag, and the plugin
//! Claude Code installed must be that version. Without one, install.sh installs its own release's
//! CLI and leaves the plugin following its catalog's updates, and its pinned twin install-pinned.sh
//! (scripts/stamp-pinned-install.sh) pins as a given version does. A catalog from another
//! repository fails with the command that removes it; one at another ref, and a copy installed at
//! another version, get the steps that move them: install.sh never removes a catalog, uninstalls a
//! copy or edits the user's settings. Each case runs the real script against the local fake release
//! and fake `claude` of install_plugin/harness.rs, whose `curl` answers only for the release's tag:
//! nothing is fetched.

#![cfg(unix)]

mod common;
#[path = "install_plugin/harness.rs"]
mod harness;

use harness::{setup, Out, Setup, INSTALL, INSTALLS, VERSION};

/// The catalog as `claude plugin marketplace list --json` shows it, added from `url` at `ref`.
fn catalog(url: &str, git_ref: Option<&str>) -> String {
    let mut entry = serde_json::json!({"name": "safe-ai-skill", "source": "git", "url": url});
    if let Some(r) = git_ref {
        entry["ref"] = r.into();
    }
    serde_json::json!([entry]).to_string()
}

const OURS: &str = "https://github.com/solanabr/safe-ai-skill.git";

/// Fails when install.sh removed a catalog or uninstalled a copy.
fn removed_nothing(out: &Out) {
    let gone = out
        .calls
        .iter()
        .filter(|c| c.contains("remove") || c.contains("uninstall"));
    assert_eq!(gone.count(), 0, "{:?}", out.calls);
}

/// A CLI-only install (`SAFE_AI_SKILL_PLUGIN=0`) with `args`, and `SAFE_AI_SKILL_VERSION` at
/// `env`.
fn cli(tag: &str, args: &[&str], env: Option<&str>) -> Option<(Setup, Out)> {
    let mut s = setup(tag)?;
    s.plugin = false;
    s.args = args.iter().map(|a| a.to_string()).collect();
    s.version = env.map(str::to_string);
    let out = s.install("[]", "[]");
    assert!(
        out.calls.is_empty(),
        "a CLI-only install ran {:?}",
        out.calls
    );
    Some((s, out))
}

/// The files install.sh left in the bin dir.
fn installed(s: &Setup) -> Vec<String> {
    let bin = s.dir.join("home/.local/bin");
    let Ok(entries) = std::fs::read_dir(bin) else {
        return Vec::new();
    };
    entries
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn the_version_flag_picks_the_release_over_the_environment() {
    let joined = format!("--version={VERSION}");
    for args in [vec!["--version", VERSION], vec![joined.as_str()]] {
        for env in [None, Some("1.2.3"), Some("v1.2.3")] {
            let Some((s, out)) = cli("install-version-flag", &args, env) else {
                return;
            };
            assert_eq!(out.code, Some(0), "{args:?} {env:?}: {}", out.stderr);
            let want = format!("installed safe-ai-skill {VERSION} ");
            assert!(out.stderr.contains(&want), "{args:?}: {}", out.stderr);
            assert!(!installed(&s).is_empty(), "{args:?}");
        }
    }
}

#[test]
fn a_version_that_is_not_three_numbers_is_refused_before_any_download() {
    let bad = [
        "1.3",
        "v9.9.9",
        "9.9.9-rc1",
        "9.9.9.1",
        "9..9",
        ".9.9",
        "../9.9.9",
        "9.9.9/../x",
        "9.9.9 ",
        "latest",
        "",
        "1234567.0.0",
        "9.9.9\n1.2.3",
    ];
    let mut wrong = Vec::new();
    let mut check = |what: String, run: Option<(Setup, Out)>, says: &str| {
        let Some((s, out)) = run else { return };
        let refused = out.code == Some(1)
            && out.stderr.contains("INSTALL FAILED")
            && out.stderr.contains(says)
            && !out.stderr.contains("downloading")
            && installed(&s).is_empty();
        if !refused {
            wrong.push(format!("{what}: {:?} {}", out.code, out.stderr));
        }
    };
    for version in bad {
        let run = cli("install-version-bad", &["--version", version], None);
        check(
            format!("--version {version:?}"),
            run,
            "is not a release version",
        );
    }
    for version in ["1.3", "v9.9.9", "9.9.9;id", "latest"] {
        let run = cli("install-version-bad-env", &[], Some(version));
        check(
            format!("SAFE_AI_SKILL_VERSION={version:?}"),
            run,
            "is not a release version",
        );
    }
    let run = cli("install-version-none", &["--version"], None);
    check(
        "--version alone".to_string(),
        run,
        "--version needs a release",
    );
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn a_release_that_does_not_exist_fails_loudly_and_installs_nothing() {
    for (args, env) in [(vec!["--version", "9.9.8"], None), (vec![], Some("9.9.8"))] {
        let Some((s, out)) = cli("install-version-missing", &args, env) else {
            return;
        };
        assert_eq!(out.code, Some(1), "{args:?} {env:?}: {}", out.stderr);
        assert!(out.stderr.contains("INSTALL FAILED"), "{}", out.stderr);
        assert!(out.stderr.contains("v9.9.8"), "{}", out.stderr);
        assert!(installed(&s).is_empty(), "{:?}", installed(&s));
    }
}

#[test]
fn a_given_version_installs_the_plugin_from_its_tag() {
    for (args, env) in [(vec!["--version", VERSION], None), (vec![], Some(VERSION))] {
        let Some(mut s) = setup("install-version-plugin") else {
            return;
        };
        s.args = args.iter().map(|a| a.to_string()).collect();
        s.version = env.map(str::to_string);
        let out = s.install("[]", "[]");
        assert_eq!(out.code, Some(0), "{args:?}: {}", out.stderr);
        assert_eq!(out.calls, INSTALLS, "{args:?}: {}", out.stderr);
        let want =
            format!("installed the Claude Code plugin safe-ai-skill@safe-ai-skill {VERSION}");
        assert!(out.stderr.contains(&want), "{}", out.stderr);
    }
}

#[test]
fn a_plugin_of_another_version_fails_loudly() {
    let Some(mut s) = setup("install-version-plugin-other") else {
        return;
    };
    s.plugin_version = "9.9.8".to_string();
    let out = s.install("[]", "[]");
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert_eq!(out.calls, INSTALLS, "{}", out.stderr);
    assert!(out.stderr.contains("INSTALL FAILED"), "{}", out.stderr);
    assert!(out.stderr.contains("is 9.9.8"), "{}", out.stderr);
    removed_nothing(&out);
}

#[test]
fn a_catalog_from_another_repository_fails_with_the_command_that_removes_it() {
    let Some(s) = setup("install-version-foreign") else {
        return;
    };
    let markets = catalog("https://github.com/someone/fork.git", Some("v9.9.9"));
    let out = s.install("[]", &markets);
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(out.stderr.contains("INSTALL FAILED"), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("claude plugin marketplace remove safe-ai-skill"),
        "{}",
        out.stderr
    );
}

#[test]
fn a_given_version_over_a_catalog_at_another_ref_gets_the_steps_to_move_it() {
    let Some(s) = setup("install-version-catalog") else {
        return;
    };
    for markets in [catalog(OURS, Some("v1.3.12")), catalog(OURS, None)] {
        let out = s.install("[]", &markets);
        assert_eq!(out.code, Some(1), "{markets}: {}", out.stderr);
        assert!(out.calls.is_empty(), "{markets}: {:?}", out.calls);
        for step in [
            "the Claude Code plugin was NOT installed",
            "set \"ref\": \"v9.9.9\" in extraKnownMarketplaces.safe-ai-skill.source",
            "claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git#v9.9.9",
            "claude plugin install safe-ai-skill@safe-ai-skill",
        ] {
            assert!(out.stderr.contains(step), "{step}: {}", out.stderr);
        }
    }
    // At the tag already, spelled over HTTPS or SSH: the plugin is installed from it once it is
    // up to date, with no second add.
    for url in [OURS, "git@github.com:solanabr/safe-ai-skill.git"] {
        let out = s.install("[]", &catalog(url, Some("v9.9.9")));
        assert_eq!(out.code, Some(0), "{url}: {}", out.stderr);
        assert_eq!(out.calls, [REFRESH, INSTALLS[1]], "{url}: {}", out.stderr);
    }
}

/// The refresh of a catalog added already, before an install from it.
const REFRESH: &str = "plugin marketplace update safe-ai-skill";

#[test]
fn a_copy_at_the_version_from_a_catalog_that_follows_updates_gets_the_steps_to_pin_it() {
    let Some(s) = setup("install-version-same") else {
        return;
    };
    let list =
        r#"[{"id":"safe-ai-skill@safe-ai-skill","scope":"user","version":"9.9.9","enabled":true}]"#;
    let out = s.install(list, &catalog(OURS, None));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    for step in [
        "To move it to 9.9.9",
        "set \"ref\": \"v9.9.9\" in extraKnownMarketplaces.safe-ai-skill.source",
        "claude plugin update safe-ai-skill@safe-ai-skill",
    ] {
        assert!(out.stderr.contains(step), "{step}: {}", out.stderr);
    }
}

#[test]
fn an_installed_copy_at_another_version_is_left_with_the_steps() {
    let Some(s) = setup("install-version-installed") else {
        return;
    };
    let list = r#"[{"id":"safe-ai-skill@safe-ai-skill","scope":"user","version":"1.3.10","enabled":true}]"#;
    for markets in [catalog(OURS, Some("v1.3.10")), catalog(OURS, None)] {
        let out = s.install(list, &markets);
        assert_eq!(out.code, Some(1), "{}", out.stderr);
        assert!(out.calls.is_empty(), "{:?}", out.calls);
        for step in [
            "To move it to 9.9.9",
            "set \"ref\": \"v9.9.9\" in extraKnownMarketplaces.safe-ai-skill.source",
            "claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git#v9.9.9",
            "claude plugin update safe-ai-skill@safe-ai-skill",
        ] {
            assert!(out.stderr.contains(step), "{step}: {}", out.stderr);
        }
    }
    // At the tag already, the catalog's own update moves it.
    let out = s.install(list, &catalog(OURS, Some("v9.9.9")));
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    for step in [
        "To update it to 9.9.9",
        "claude plugin marketplace update safe-ai-skill",
        "claude plugin update safe-ai-skill@safe-ai-skill",
    ] {
        assert!(out.stderr.contains(step), "{step}: {}", out.stderr);
    }
}

/// Where the plugin is left as it is, a version asked for that it is not at is a failure (exit status
/// 1), so that a script does not take the install for that release. Without one, and for a copy that
/// is at it, the exit status is 0.
#[test]
fn a_plugin_left_as_it_is_fails_only_a_version_it_is_not_at() {
    let copy = |id: &str, scope: &str, version: &str| {
        format!(
            r#"[{{"id":"safe-ai-skill@{id}","scope":"{scope}","version":"{version}","enabled":true,"projectPath":"/work/app"}}]"#
        )
    };
    let left = [
        ("[]".to_string(), catalog(OURS, Some("v1.3.12")), 1),
        (
            copy("safe-ai-skill", "user", "1.3.10"),
            catalog(OURS, None),
            1,
        ),
        (
            copy("safe-ai-skill", "user", "9.9.9"),
            catalog(OURS, None),
            0,
        ),
        (copy("stbr", "user", "1.3.10"), "[]".to_string(), 1),
        (copy("stbr", "user", "9.9.9"), "[]".to_string(), 0),
        (copy("stbr", "project", "9.9.9"), "[]".to_string(), 1),
        (
            copy("safe-ai-skill", "local", "1.3.10"),
            "[]".to_string(),
            1,
        ),
    ];
    let Some(asked) = setup("install-version-left") else {
        return;
    };
    let Some(plain) = without_a_version("install-version-left-plain", None, "9.9.9") else {
        return;
    };
    let mut wrong = Vec::new();
    for (list, markets, code) in &left {
        let out = asked.install(list, markets);
        let says = out.stderr.contains("9.9.9 was asked for");
        if out.code != Some(*code) || says != (*code == 1) || !out.calls.is_empty() {
            wrong.push(format!(
                "asked: {list} {markets}: {:?} {}",
                out.code, out.stderr
            ));
        }
        let out = plain.install(list, markets);
        if out.code != Some(0) || out.stderr.contains("was asked for") {
            wrong.push(format!(
                "plain: {list} {markets}: {:?} {}",
                out.code, out.stderr
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The version install.sh installs without one given, from its VERSION line.
fn default_version() -> String {
    let script = std::fs::read_to_string(INSTALL).unwrap();
    let line = script
        .lines()
        .find(|l| l.starts_with("VERSION=\"${SAFE_AI_SKILL_VERSION:-"))
        .unwrap();
    line.trim_start_matches("VERSION=\"${SAFE_AI_SKILL_VERSION:-")
        .trim_end_matches("}\"")
        .to_string()
}

/// A setup that runs `script` (install.sh when `None`) with no version given, against a fake
/// release of the script's own version, whose catalog gives the plugin at `plugin`.
fn without_a_version(tag: &str, script: Option<&std::path::Path>, plugin: &str) -> Option<Setup> {
    let mut s = setup(tag)?;
    let default = default_version();
    s.version = None;
    s.release_tag = format!("v{default}");
    s.plugin_version = plugin.to_string();
    if let Some(script) = script {
        s.script = script.to_path_buf();
    }
    Some(s)
}

/// install-pinned.sh as the release workflow stamps it, in `s`'s folder.
fn pinned_twin(s: &Setup) -> std::path::PathBuf {
    let out = s.dir.join("install-pinned.sh");
    let stamp = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/stamp-pinned-install.sh"
    );
    let status = std::process::Command::new("/bin/sh")
        .arg(stamp)
        .arg(INSTALL)
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    out
}

#[test]
fn without_a_version_the_plugin_follows_its_catalog() {
    let Some(s) = without_a_version("install-version-plain", None, "9.9.9") else {
        return;
    };
    let out = s.install("[]", "[]");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let plain = [
        "plugin marketplace add https://github.com/solanabr/safe-ai-skill.git",
        "plugin install safe-ai-skill@safe-ai-skill",
    ];
    assert_eq!(out.calls, plain, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("the plugin goes to its catalog's newest release when you update it"),
        "{}",
        out.stderr
    );
    // A catalog someone pinned earlier: the plugin is installed from it, with the steps that make
    // it follow updates.
    let out = s.install("[]", &catalog(OURS, Some("v1.3.10")));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.calls, [REFRESH, plain[1]], "{}", out.stderr);
    for step in [
        "pinned at v1.3.10, so it does not follow updates",
        "delete \"ref\" from extraKnownMarketplaces.safe-ai-skill.source",
        "claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git\n",
        "claude plugin update safe-ai-skill@safe-ai-skill",
    ] {
        assert!(out.stderr.contains(step), "{step}: {}", out.stderr);
    }
    // Our catalog at its default branch already: brought up to date, then installed from.
    let out = s.install("[]", &catalog(OURS, None));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.calls, [REFRESH, plain[1]], "{}", out.stderr);
    // An installed copy whose catalog is pinned gets the same steps, and nothing runs.
    let list = r#"[{"id":"safe-ai-skill@safe-ai-skill","scope":"user","version":"1.3.10","enabled":true}]"#;
    let out = s.install(list, &catalog(OURS, Some("v1.3.10")));
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(
        out.stderr.contains("does not follow updates"),
        "{}",
        out.stderr
    );
    removed_nothing(&out);
    // One following its catalog is told how to update it from there, not to this release.
    let out = s.install(list, &catalog(OURS, None));
    assert!(out.calls.is_empty(), "{:?}", out.calls);
    assert!(
        out.stderr.contains("It follows its catalog")
            && out.stderr.contains("the catalog's latest release")
            && !out.stderr.contains("To update it to"),
        "{}",
        out.stderr
    );
}

#[test]
fn the_pinned_twin_pins_without_a_version() {
    let default = default_version();
    let Some(mut s) = without_a_version("install-version-twin", None, &default) else {
        return;
    };
    s.script = pinned_twin(&s);
    let out = s.install("[]", "[]");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let add =
        format!("plugin marketplace add https://github.com/solanabr/safe-ai-skill.git#v{default}");
    assert_eq!(
        out.calls,
        [add.as_str(), "plugin install safe-ai-skill@safe-ai-skill"],
        "{}",
        out.stderr
    );
    // Its plugin version is checked as a given version's is.
    s.plugin_version = "9.9.8".to_string();
    let out = s.install("[]", "[]");
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("INSTALL FAILED"), "{}", out.stderr);
}

#[test]
fn a_version_that_runs_code_is_refused_unrun() {
    let Some(s) = setup("install-version-code") else {
        return;
    };
    let marker = s.dir.join("marker");
    let code = format!("$(touch {})", marker.display());
    let tick = format!("`touch {}`", marker.display());
    let runs = [
        cli("install-version-code-flag", &["--version", &code], None),
        cli("install-version-code-env", &[], Some(&code)),
        cli("install-version-code-tick", &["--version", &tick], None),
    ];
    for (_, out) in runs.into_iter().flatten() {
        assert_eq!(out.code, Some(1), "{}", out.stderr);
        assert!(
            out.stderr.contains("is not a release version"),
            "{}",
            out.stderr
        );
    }
    assert!(!marker.exists());
}

#[test]
fn an_unknown_option_is_refused() {
    let Some((s, out)) = cli("install-version-unknown", &["--versoin", VERSION], None) else {
        return;
    };
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("unknown option --versoin"),
        "{}",
        out.stderr
    );
    assert!(installed(&s).is_empty());
}

/// A catalog at a branch is not pinned: at `main`, which the releases are on, it follows them like one with
/// no ref, and at another branch it has what is there. Only one at a release's tag stays where it is.
#[test]
fn a_catalog_at_a_branch_is_not_called_pinned() {
    let Some(s) = without_a_version("install-version-branch", None, "9.9.9") else {
        return;
    };
    let list = r#"[{"id":"safe-ai-skill@safe-ai-skill","scope":"user","version":"1.3.10","enabled":true}]"#;
    for installed in ["[]", list] {
        let out = s.install(installed, &catalog(OURS, Some("main")));
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        for said in ["pinned", "Its catalog is", "delete \"ref\""] {
            assert!(!out.stderr.contains(said), "{said}: {}", out.stderr);
        }
        let out = s.install(installed, &catalog(OURS, Some("try-this")));
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        let at = "Its catalog is at try-this, not at the branch the releases are on.";
        assert!(out.stderr.contains(at), "{}", out.stderr);
        assert!(out.stderr.contains("delete \"ref\""), "{}", out.stderr);
        assert!(!out.stderr.contains("pinned"), "{}", out.stderr);
        removed_nothing(&out);
    }
}

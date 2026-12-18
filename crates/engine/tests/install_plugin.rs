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

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use common::TempDir;
use sha2::{Digest, Sha256};

const INSTALL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../install.sh");

/// The version the cases install, so they don't follow the release's own.
const VERSION: &str = "9.9.9";

/// install.sh's name for this machine, when it supports it.
fn platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        _ => None,
    }
}

struct Setup {
    dir: TempDir,
    release: PathBuf,
    fakebin: PathBuf,
}

fn setup(tag: &str) -> Option<Setup> {
    let plat = platform()?;
    let dir = TempDir::new(tag);
    let (release, fakebin) = (dir.join("release"), dir.join("fakebin"));
    for d in [&release, &fakebin, &dir.join("home")] {
        std::fs::create_dir_all(d).unwrap();
    }
    let assets = [
        (format!("safe-ai-skill-{plat}"), "#!/bin/sh\necho engine\n"),
        ("safe-ai-skill-shim".to_string(), "#!/bin/sh\necho shim\n"),
    ];
    let mut sums = String::new();
    for (name, body) in &assets {
        std::fs::write(release.join(name), body).unwrap();
        sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(body.as_bytes())));
    }
    std::fs::write(release.join("SHA256SUMS"), sums).unwrap();
    let scripts = [
        (
            "curl",
            "#!/bin/sh\nout=; url=\nwhile [ $# -gt 0 ]; do\n  case $1 in\n    -o) out=$2; shift 2 ;;\n    -*) shift ;;\n    *) url=$1; shift ;;\n  esac\ndone\nexec cp \"$FAKE_RELEASE/${url##*/}\" \"$out\"\n",
        ),
        (
            "claude",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$FAKE_CLAUDE_LOG\"\ncase \"$*\" in\n  'plugin list --json') cat \"$FAKE_CLAUDE_PLUGINS\" ;;\n  'plugin marketplace list --json') cat \"$FAKE_CLAUDE_MARKETPLACES\" ;;\nesac\nexit 0\n",
        ),
    ];
    for (name, body) in scripts {
        let path = fakebin.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Some(Setup {
        dir,
        release,
        fakebin,
    })
}

struct Out {
    code: Option<i32>,
    stderr: String,
    /// The `claude` calls besides the two lists.
    calls: Vec<String>,
}

impl Setup {
    /// Run install.sh with `plugins` as `claude plugin list --json` and `marketplaces` as
    /// `claude plugin marketplace list --json`.
    fn install(&self, plugins: &str, marketplaces: &str) -> Out {
        let (list, markets, log) = (
            self.dir.join("plugins.json"),
            self.dir.join("marketplaces.json"),
            self.dir.join("claude.log"),
        );
        std::fs::write(&list, plugins).unwrap();
        std::fs::write(&markets, marketplaces).unwrap();
        let _ = std::fs::remove_file(&log);
        let home = self.dir.join("home");
        let out = Command::new("/bin/sh")
            .arg(INSTALL)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.fakebin.display()))
            .env("TMPDIR", std::env::temp_dir())
            .env("FAKE_RELEASE", &self.release)
            .env("FAKE_CLAUDE_PLUGINS", &list)
            .env("FAKE_CLAUDE_MARKETPLACES", &markets)
            .env("FAKE_CLAUDE_LOG", &log)
            .env("SAFE_AI_SKILL_BIN_DIR", home.join(".local/bin"))
            .env("SAFE_AI_SKILL_VERSION", VERSION)
            .output()
            .unwrap();
        let calls = std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.ends_with("list --json"))
            .map(str::to_string)
            .collect();
        Out {
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            calls,
        }
    }
}

const INSTALLS: [&str; 2] = [
    "plugin marketplace add https://github.com/solanabr/safe-ai-skill.git",
    "plugin install safe-ai-skill@safe-ai-skill",
];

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

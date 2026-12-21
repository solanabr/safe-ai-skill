//! Local release and fake Claude Code for the installer tests.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use crate::common::TempDir;
use sha2::{Digest, Sha256};

const INSTALL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../install.sh");

/// The version the cases install, so they don't follow the release's own.
pub(super) const VERSION: &str = "9.9.9";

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

pub(super) struct Setup {
    pub(super) dir: TempDir,
    release: PathBuf,
    fakebin: PathBuf,
    pub(super) solana: bool,
    pub(super) plugin: bool,
}

pub(super) fn setup(tag: &str) -> Option<Setup> {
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
            r#"#!/bin/sh
printf '%s\n' "$*" >>"$FAKE_CLAUDE_LOG"
case "$*" in
  'plugin list --json')
    cat "$FAKE_CLAUDE_PLUGINS"
    printf '%s' "$FAKE_CLAUDE_LIST_ERROR" >&2
    exit "$FAKE_CLAUDE_LIST_STATUS" ;;
  'plugin marketplace list --json') cat "$FAKE_CLAUDE_MARKETPLACES" ;;
esac
exit 0
"#,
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
        solana: false,
        plugin: true,
    })
}

pub(super) struct Out {
    pub(super) code: Option<i32>,
    pub(super) stderr: String,
    /// The `claude` calls besides the two lists.
    pub(super) calls: Vec<String>,
}

impl Setup {
    /// Run install.sh with `plugins` as `claude plugin list --json` and `marketplaces` as
    /// `claude plugin marketplace list --json`.
    pub(super) fn install(&self, plugins: &str, marketplaces: &str) -> Out {
        self.install_with_listing(plugins, marketplaces, 0, "")
    }

    pub(super) fn install_with_listing(
        &self,
        plugins: &str,
        marketplaces: &str,
        status: u8,
        diagnostic: &str,
    ) -> Out {
        let (list, markets, log) = (
            self.dir.join("plugins.json"),
            self.dir.join("marketplaces.json"),
            self.dir.join("claude.log"),
        );
        std::fs::write(&list, plugins).unwrap();
        std::fs::write(&markets, marketplaces).unwrap();
        let _ = std::fs::remove_file(&log);
        let home = self.dir.join("home");
        let env = TempDir::new("install-env");
        for folder in ["claude", "data", "xdg"] {
            std::fs::create_dir(env.join(folder)).unwrap();
        }
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(INSTALL)
            .args(self.solana.then_some("--solana"))
            .env_clear()
            .env("CLAUDE_CONFIG_DIR", env.join("claude"))
            .env("CLAUDE_PLUGIN_DATA", env.join("data"))
            .env("XDG_DATA_HOME", env.join("xdg"))
            .env("HOME", &home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.fakebin.display()))
            .env("TMPDIR", std::env::temp_dir())
            .env("FAKE_RELEASE", &self.release)
            .env("FAKE_CLAUDE_PLUGINS", &list)
            .env("FAKE_CLAUDE_LIST_STATUS", status.to_string())
            .env("FAKE_CLAUDE_LIST_ERROR", diagnostic)
            .env("FAKE_CLAUDE_MARKETPLACES", &markets)
            .env("FAKE_CLAUDE_LOG", &log)
            .env("SAFE_AI_SKILL_BIN_DIR", home.join(".local/bin"))
            .env("SAFE_AI_SKILL_VERSION", VERSION);
        if !self.plugin {
            cmd.env("SAFE_AI_SKILL_PLUGIN", "0");
        }
        let out = cmd.output().unwrap();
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

pub(super) const INSTALLS: [&str; 2] = [
    "plugin marketplace add https://github.com/solanabr/safe-ai-skill.git",
    "plugin install safe-ai-skill@safe-ai-skill",
];

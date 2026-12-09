//! What `anchor` does to the Solana version in Claude Code's sandbox, for the sentence after a failure
//! ([`super::failure`]). It goes to the kit's domain pack with the Solana data.
//!
//! Before it builds, `anchor` makes the Solana version a project needs the active one: the `solana_version` under
//! `[toolchain]` in `Anchor.toml`, else, with avm 1.x, the version avm takes for the project's Anchor. The switch
//! writes Solana's `install` folder and its installer's configuration, which the Solana data closes inside at every
//! tier. avm then stops; Anchor run without avm 1.x goes on with the active version. Their own words say so.
//!
//! The Solana data closes the clusters' RPC hosts inside, too ([`names_a_closed_host`]).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::line::Place;
use crate::context;
use crate::firewall::domain;
use crate::gates::exfil;
use crate::policy::tier::Tier;

/// What avm 1.x prints when it could not make the version the active one, and stops: "Failed to activate Solana 3.1.9
/// with `agave-install`". In lowercase, as [`super::failure`] compares.
pub(super) const STOPPED: &[&str] = &["failed to activate solana "];

/// What shows that a switch failed where `anchor` goes on with the active version, which may still work: Anchor's
/// "Failed to override `solana` version to 3.1.9, using 3.1.10 instead", and agave-install's "Unable to save
/// …/solana/install/config.yml". A sign only after a call that failed.
pub(super) const WENT_ON: &[&str] = &[
    "failed to override `solana` version",
    "solana/install/config.yml",
];

/// What the Solana CLI, `spl-token` and `anchor deploy` print before the URL of an RPC host they couldn't reach.
const UNREACHED: &str = "error sending request for url (";

/// Whether `output` (in lowercase) shows a request that didn't reach one of the RPC hosts the Solana data closes
/// inside. A host it leaves open, such as a local validator, may be down instead. The commands that print it run
/// inside at High, where every one of them is closed, and at Medium when a line does not leave the sandbox whole.
pub(super) fn names_a_closed_host(output: &str) -> bool {
    let closed = domain::builtin().deny_domains_at(Tier::High);
    output.match_indices(UNREACHED).any(|(at, _)| {
        let url = &output[at + UNREACHED.len()..];
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        let host = rest.split(['/', ':', ')', '?']).next().unwrap_or_default();
        closed
            .iter()
            .any(|pattern| exfil::host_matches(host, pattern))
    })
}

/// Where Solana's installer keeps the active release, in the home folder.
const ACTIVE_RELEASE: &str = ".local/share/solana/install/active_release";

/// The longest that the active `solana` may take to say its version.
const VERSION_LIMIT: Duration = Duration::from_secs(2);

/// Whether `anchor` may have to switch the Solana version in the project in `cwd`: its `Anchor.toml` names none under
/// `[toolchain]`, so that avm takes one, or another one than the active one. The active one is in the home folder
/// where Solana's installer and avm look for it, `$HOME`.
pub(super) fn may_switch(place: &Place, cwd: &Path) -> bool {
    let set = (place.env)("HOME").filter(|home| !home.is_empty());
    let home = set.map(PathBuf::from).or_else(|| place.home.clone());
    switches(cwd, home.as_deref())
}

/// [`may_switch`] for the project in `cwd`, with the home folder `home`.
fn switches(cwd: &Path, home: Option<&Path>) -> bool {
    switches_within(cwd, home, VERSION_LIMIT)
}

/// [`switches`], waiting at most `limit` for the active `solana` to say its version.
fn switches_within(cwd: &Path, home: Option<&Path>, limit: Duration) -> bool {
    match context::toolchain_solana_version(cwd) {
        None => false,
        Some(None) => true,
        Some(Some(wanted)) => {
            let active = home.and_then(|home| active(&home.join(ACTIVE_RELEASE), limit));
            active.is_none_or(|active| bare(&active) != bare(&wanted))
        }
    }
}

/// The version of the active release: its channel, or what its `solana` says within `limit` where the channel
/// is a name (`stable`).
fn active(release: &Path, limit: Duration) -> Option<String> {
    let text = crate::policy::tier::read_bounded(&release.join("version.yml"), 4096)?;
    let channel = text
        .lines()
        .find_map(|line| line.strip_prefix("channel:"))?;
    let channel = channel.trim().trim_matches(['"', '\'']);
    match channel.strip_prefix('v').unwrap_or(channel) {
        version if version.starts_with(|c: char| c.is_ascii_digit()) => Some(version.to_string()),
        _ => said_version(&release.join("bin/solana"), limit),
    }
}

/// What `solana --version` says its version is (`solana-cli 3.1.10 (src:…)`), within `limit`.
fn said_version(solana: &Path, limit: Duration) -> Option<String> {
    let mut child = Command::new(solana)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut said = String::new();
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_string(&mut said)
        .ok()?;
    let version = said.split_whitespace().nth(1)?;
    Some(version.to_string())
}

/// A version without what may stand before it.
fn bare(version: &str) -> &str {
    version.trim().trim_start_matches(['=', 'v'])
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    use super::*;

    /// A project and a home folder with Solana's active release.
    struct Machine {
        root: PathBuf,
    }

    impl Machine {
        fn new(tag: &str) -> Machine {
            let root = std::env::temp_dir().join(format!("solana-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("project/programs/x")).unwrap();
            std::fs::create_dir_all(
                root.join("home/.local/share/solana/install/active_release/bin"),
            )
            .unwrap();
            Machine { root }
        }

        /// `[toolchain]` of the project's `Anchor.toml`; `None` for a project without the file.
        fn anchor_toml(&self, toolchain: Option<&str>) -> &Machine {
            let file = self.root.join("project/Anchor.toml");
            match toolchain {
                Some(lines) => {
                    let text =
                        format!("[toolchain]\n{lines}\n\n[provider]\ncluster = \"localnet\"\n");
                    std::fs::write(file, text).unwrap();
                }
                None => {
                    let _ = std::fs::remove_file(file);
                }
            }
            self
        }

        fn channel(&self, channel: &str) -> &Machine {
            let text =
                format!("channel: {channel}\ncommit: 0000000\ntarget: aarch64-apple-darwin\n");
            std::fs::write(self.release().join("version.yml"), text).unwrap();
            self
        }

        /// The `solana` of the active release, which prints `printed`.
        fn solana(&self, printed: &str) -> &Machine {
            let path = self.release().join("bin/solana");
            std::fs::write(&path, format!("#!/bin/sh\necho '{printed}'\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            self
        }

        /// The `solana` of the active release, which would print `printed` only after minutes of work in the
        /// shell itself, so that the kill at the limit leaves no process behind.
        fn slow_solana(&self, printed: &str) -> &Machine {
            let path = self.release().join("bin/solana");
            let spin = "i=0\nwhile [ $i -lt 20000000 ]; do i=$((i+1)); done\n";
            std::fs::write(&path, format!("#!/bin/sh\n{spin}echo '{printed}'\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            self
        }

        fn release(&self) -> PathBuf {
            self.root
                .join("home/.local/share/solana/install/active_release")
        }

        fn home(&self) -> PathBuf {
            self.root.join("home")
        }

        /// What a project with `Anchor.toml` asks of `anchor`: whether it may switch, seen from `cwd`.
        fn switches(&self, cwd: &Path) -> bool {
            switches(cwd, Some(&self.home()))
        }

        fn project(&self) -> PathBuf {
            self.root.join("project")
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn anchor_may_switch_where_the_project_wants_another_version_or_names_none() {
        let m = Machine::new("switch");
        m.channel("v3.1.10");
        let deep = m.project().join("programs/x");
        for (toolchain, switches) in [
            (Some("solana_version = \"3.1.9\""), true),
            (Some("solana_version = \"3.1.10\""), false),
            (Some("solana_version = \"v3.1.10\""), false),
            (Some("anchor_version = \"0.32.1\""), true),
            (Some("solana_version = \"^3.1\""), true),
            (None, false),
        ] {
            m.anchor_toml(toolchain);
            assert_eq!(m.switches(&deep), switches, "{toolchain:?}");
        }
        m.anchor_toml(Some("solana_version = \"3.1.9\""));
        m.channel("v3.1.9");
        assert!(!m.switches(&m.project()));
    }

    #[test]
    fn a_stable_channel_is_asked_for_its_version_within_a_limit() {
        // Room for a loaded machine to start the stub; the production limit is shorter.
        let roomy = Duration::from_secs(120);
        let m = Machine::new("stable");
        m.channel("stable")
            .anchor_toml(Some("solana_version = \"3.1.9\""));
        m.solana("solana-cli 3.1.9 (src:00000000; feat:1, client:Agave)");
        assert!(!switches_within(&m.project(), Some(&m.home()), roomy));
        m.solana("solana-cli 3.1.10 (src:00000000; feat:1, client:Agave)");
        assert!(switches_within(&m.project(), Some(&m.home()), roomy));
        // The same version said too late is as good as unknown, so the version may differ, and the wait ends
        // at the limit rather than when the stub would answer.
        m.slow_solana("solana-cli 3.1.9 (src:00000000; feat:1, client:Agave)");
        let started = Instant::now();
        let limit = Duration::from_millis(200);
        assert!(switches_within(&m.project(), Some(&m.home()), limit));
        assert!(started.elapsed() < Duration::from_secs(60));
    }

    #[test]
    fn without_an_active_release_the_version_may_differ() {
        let m = Machine::new("none");
        m.anchor_toml(Some("solana_version = \"3.1.10\""));
        assert!(m.switches(&m.project()));
        assert!(switches(&m.project(), None));
    }
}

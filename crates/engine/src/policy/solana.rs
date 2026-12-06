//! The Solana switch: whether the Solana rules run. Off by default.
//!
//! The Solana rules are the on-chain gates (mainnet asks and denies, spend caps, grants, the
//! devnet allow), the handling of the `solana`, `spl-token` and `anchor` CLIs (their cluster,
//! `solana config get`, `Anchor.toml`), MCP grants and Solana token-authority names (an MCP
//! value move asks either way), the mainnet Node script check, and the Solana sandbox
//! carve-outs. Gates ask [`crate::policy::Policy::solana`].
//!
//! Any one source turns the switch on ([`resolve`]); nothing turns it off once one does:
//!
//! - a solana-ai-kit project: a `.claude/security.json` at the project root;
//! - `solana: on` in the project's `.safe-ai-skill/policy.yaml`;
//! - `solana: on` in the user's `~/.safe-ai-skill/policy.yaml` (`install.sh --solana` writes it);
//! - `SAFE_AI_SKILL_SOLANA=on` in the hook's environment.
//!
//! Key-file protection does not depend on it: a Solana wallet is a secret like an SSH key.
//!
//! A project that looks like Solana work while the switch is off (an `Anchor.toml`, or a
//! `solana`, `spl-token` or `anchor` command seen by `gate-bash`) gets one line at the next
//! session start saying how to turn it on ([`session_hint`]), once per project.

use std::path::Path;

use serde_yaml::Value as Yaml;

use crate::datadir::DataDir;

/// The policy key, in the user's and the project's `.safe-ai-skill/policy.yaml`.
pub const KEY: &str = "solana";

/// The user's config file, relative to the home directory.
pub const USER_CONFIG: &str = ".safe-ai-skill/policy.yaml";

/// Env var that turns the switch on (`on`, `true`, `yes` or `1`); it cannot turn it off.
pub const ENV: &str = "SAFE_AI_SKILL_SOLANA";

/// Largest user config read; a bigger one is ignored.
const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;

/// Where the switch was turned on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A solana-ai-kit project: its `.claude/security.json`.
    Kit,
    /// `solana: on` in the project's `.safe-ai-skill/policy.yaml`.
    Project,
    /// `solana: on` in `~/.safe-ai-skill/policy.yaml`.
    User,
    /// [`ENV`].
    Env,
}

impl Source {
    /// A stable label for `status`.
    pub fn label(self) -> &'static str {
        match self {
            Source::Kit => "kit .claude/security.json",
            Source::Project => "repo .safe-ai-skill/policy.yaml",
            Source::User => "user ~/.safe-ai-skill/policy.yaml",
            Source::Env => "env SAFE_AI_SKILL_SOLANA",
        }
    }
}

/// What a `solana` value says: `Some(true)` for on (`on`, `true`, `yes`, `1`), `Some(false)` for
/// off (`off`, `false`, `no`, `0`), `None` for anything else.
pub fn word(value: &Yaml) -> Option<bool> {
    match value {
        Yaml::Bool(on) => Some(*on),
        Yaml::String(text) => text_word(text),
        Yaml::Number(n) => match n.as_u64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn text_word(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(true),
        "off" | "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// Whether a policy file's text says `solana: on`.
pub fn on_in_text(text: &str) -> bool {
    match serde_yaml::from_str::<Yaml>(text) {
        Ok(Yaml::Mapping(map)) => map.get(KEY).and_then(word) == Some(true),
        _ => false,
    }
}

/// Whether the user's config under `home` says `solana: on`.
pub fn user_on(home: &Path) -> bool {
    super::tier::read_bounded(&home.join(USER_CONFIG), MAX_USER_CONFIG_BYTES)
        .is_some_and(|text| on_in_text(&text))
}

/// Whether `root` is a solana-ai-kit project: it holds a `.claude/security.json`.
pub fn kit_project(root: &Path) -> bool {
    std::fs::symlink_metadata(root.join(super::tier::KIT_SECURITY)).is_ok()
}

/// Where the switch is turned on, or `None` when it is off: a kit project among `roots`, then
/// `project` (an overlay that says `solana: on`), then the user's config under `HOME`, then
/// [`ENV`]. `env` looks up an environment variable.
pub fn resolve(
    roots: &[&Path],
    project: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<Source> {
    if roots.iter().any(|root| kit_project(root)) {
        return Some(Source::Kit);
    }
    if project {
        return Some(Source::Project);
    }
    let home = env("HOME").filter(|h| !h.is_empty());
    if home.is_some_and(|h| user_on(Path::new(&h))) {
        return Some(Source::User);
    }
    env(ENV)
        .and_then(|v| text_word(&v))
        .filter(|on| *on)
        .map(|_| Source::Env)
}

/// The marker name for `kind` in the project at `root`, under `<data>/tips/`.
fn marker(kind: &str, root: &Path) -> String {
    let id = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut hash = crate::audit::sha256_hex(id.to_string_lossy().as_bytes());
    hash.truncate(16);
    format!("solana-{kind}-{hash}")
}

/// Whether `command` runs a `solana`, `spl-token` or `anchor` command.
pub fn runs_family(command: &str) -> bool {
    crate::context::parse_line(command, command)
        .commands
        .iter()
        .any(crate::context::shell::SimpleCommand::is_family)
}

/// Note that `gate-bash` saw a Solana command in the project at `root` while the switch was off,
/// for the next session's [`session_hint`]. Best effort.
pub fn note_use(dir: &DataDir, root: &Path) {
    let tips = dir.path.join("tips");
    let name = marker("used", root);
    if tips.join(&name).exists() || std::fs::create_dir_all(&tips).is_err() {
        return;
    }
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tips.join(name));
}

/// The one line a session in the project at `root` gets while the switch is off and the project
/// looks like Solana work: an `Anchor.toml` in `cwd` or a directory above it up to `root`, or a
/// Solana command an earlier session ran ([`note_use`]). Once per project: a marker under
/// `<data>/tips/` records it, and when the marker cannot be written the line is skipped.
pub fn session_hint(dir: &DataDir, root: &Path, cwd: &Path) -> Option<String> {
    let tips = dir.path.join("tips");
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (root, cwd) = (real(root), real(cwd));
    let anchor = cwd
        .ancestors()
        .take_while(|d| d.starts_with(&root))
        .chain(std::iter::once(root.as_path()))
        .any(|d| crate::localfs::exists(d.join("Anchor.toml")));
    if !anchor && !tips.join(marker("used", &root)).exists() {
        return None;
    }
    std::fs::create_dir_all(&tips).ok()?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tips.join(marker("hint", &root)))
        .ok()?;
    Some(HINT.to_string())
}

/// The session line of [`session_hint`].
pub const HINT: &str = "safe-ai-skill: this looks like a Solana project, and the Solana rules \
                        (mainnet asks, spend caps, grants) are off. To turn them on, add \
                        `solana: on` to ~/.safe-ai-skill/policy.yaml, or to \
                        .safe-ai-skill/policy.yaml for this project only.";

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sas-solana-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn words_on_and_off() {
        for on in [
            "solana: on",
            "solana: true",
            "solana: yes",
            "solana: 1",
            "solana: ON",
        ] {
            assert!(on_in_text(on), "{on}");
        }
        for off in [
            "solana: off",
            "solana: false",
            "solana: 0",
            "solana: maybe",
            "solana: [on]",
            "tier: high",
            "",
            "- solana: on",
            "not: [valid",
        ] {
            assert!(!on_in_text(off), "{off}");
        }
    }

    #[test]
    fn off_by_default() {
        let root = temp("default");
        let home = temp("default-home");
        let h = home.to_string_lossy().into_owned();
        assert_eq!(resolve(&[&root], false, &env_of(&[("HOME", &h)])), None);
        assert_eq!(resolve(&[&root], false, &env_of(&[])), None);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn each_source_turns_it_on() {
        let root = temp("sources");
        let home = temp("sources-home");
        let h = home.to_string_lossy().into_owned();
        let env = env_of(&[("HOME", &h)]);

        assert_eq!(resolve(&[&root], true, &env), Some(Source::Project));

        std::fs::create_dir_all(home.join(".safe-ai-skill")).unwrap();
        std::fs::write(home.join(USER_CONFIG), "# mine\nsolana: on\n").unwrap();
        assert_eq!(resolve(&[&root], false, &env), Some(Source::User));
        std::fs::write(home.join(USER_CONFIG), "solana: off\n").unwrap();
        assert_eq!(resolve(&[&root], false, &env), None);

        for word in ["on", "1", "true", "yes"] {
            let env = env_of(&[("HOME", &h), (ENV, word)]);
            assert_eq!(resolve(&[&root], false, &env), Some(Source::Env), "{word}");
        }
        for word in ["off", "0", "", "later"] {
            let env = env_of(&[("HOME", &h), (ENV, word)]);
            assert_eq!(resolve(&[&root], false, &env), None, "{word}");
        }

        let other = temp("sources-other");
        std::fs::create_dir_all(other.join(".claude")).unwrap();
        std::fs::write(other.join(".claude/security.json"), "{}").unwrap();
        assert_eq!(resolve(&[&root, &other], false, &env), Some(Source::Kit));
        for dir in [root, home, other] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn nothing_turns_it_off_once_on() {
        let root = temp("off");
        let home = temp("off-home");
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::write(root.join(".claude/security.json"), r#"{"tier":"relaxed"}"#).unwrap();
        std::fs::create_dir_all(home.join(".safe-ai-skill")).unwrap();
        std::fs::write(home.join(USER_CONFIG), "solana: off\n").unwrap();
        let h = home.to_string_lossy().into_owned();
        let env = env_of(&[("HOME", &h), (ENV, "off")]);
        assert_eq!(resolve(&[&root], false, &env), Some(Source::Kit));
        for dir in [root, home] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn the_hint_comes_once_per_project() {
        let data = temp("hint-data");
        let dir = DataDir {
            path: data.clone(),
            trusted: true,
        };
        let plain = temp("hint-plain");
        assert_eq!(session_hint(&dir, &plain, &plain), None);

        let anchor = temp("hint-anchor");
        std::fs::write(anchor.join("Anchor.toml"), "[provider]\n").unwrap();
        let sub = anchor.join("programs");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(session_hint(&dir, &anchor, &sub).as_deref(), Some(HINT));
        assert_eq!(session_hint(&dir, &anchor, &sub), None);

        note_use(&dir, &plain);
        assert_eq!(session_hint(&dir, &plain, &plain).as_deref(), Some(HINT));
        assert_eq!(session_hint(&dir, &plain, &plain), None);
        for d in [data, plain, anchor] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn solana_commands_are_told_from_mentions() {
        for used in [
            "solana balance",
            "cd app && anchor build",
            "spl-token accounts --url devnet",
        ] {
            assert!(runs_family(used), "{used}");
        }
        for not in ["grep -r solana src", "echo anchor", "cargo build-sbf"] {
            assert!(!runs_family(not), "{not}");
        }
    }
}

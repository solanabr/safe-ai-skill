//! `safe-ai-skill doctor`: setup checks, read-only.
//!
//! Secrets section: the read gate and the Bash reader list are nudges against a careless or
//! prompt-injected model; Claude Code's sandbox is the only hard boundary. `doctor` reports
//! whether the sandbox is enabled in the user / project settings and which of the recommended
//! `sandbox.filesystem.denyRead` globs are missing, and prints a snippet to add. It never reads
//! env files or keys.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::LazyLock;

use serde_json::Value;

use crate::firewall;
use crate::gates::credpaths;
use crate::lists::SbTier;
use crate::policy::tier::Tier;

/// Globs recommended for `sandbox.filesystem.denyRead` beyond the credential stores: the
/// hard-deny and env classes. `~/.config/solana/*.json` (not `**`) keeps `cli/config.yml`
/// readable for the Solana CLI; `**/.env.*` also hides `.env.example` from sandboxed commands
/// (the Read tool still sees it). Claude Code transcripts and the data dir's state key are
/// listed because transcripts record the hook messages that carry confirmation codes, and the
/// key signs safe-ai-skill's state.
const BASE_DENY_READ: &[&str] = &[
    "~/.claude/projects/**",
    "~/.claude/plugins/data/safe-ai-skill-*/key",
    "**/*-keypair.json",
    "~/.config/solana/*.json",
    "~/.ssh/id_*",
    "~/.superstack/config.json",
    "~/.config/varlock/**",
    "~/.varlock/**",
    "**/.env",
    "**/.env.*",
    "**/*.env",
    "**/.envrc",
    "**/.dev.vars",
    "**/.dev.vars.*",
    "**/.varlock-frozen-env",
];

/// The recommended `denyRead` globs: [`BASE_DENY_READ`] plus one per shared-list credential
/// record with `sb` = relaxed, generated from [`crate::lists::credentials`] for this OS. Host
/// tokens (`~/.npmrc`, `gh/hosts.yml`, `~/.docker/config.json`, …) are sandbox-denied only
/// from Medium, because denying them at Relaxed breaks subprocess `gh`, `npm`, `git` and
/// `docker`: see [`MEDIUM_DENY_READ`].
pub static RECOMMENDED_DENY_READ: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut all: Vec<String> = BASE_DENY_READ.iter().map(|g| g.to_string()).collect();
    for glob in credpaths::sandbox_deny_read(SbTier::Relaxed) {
        if !all.contains(&glob) {
            all.push(glob);
        }
    }
    all
});

/// The additional globs for a Medium or High sandbox (`sb` = medium and high records).
pub static MEDIUM_DENY_READ: LazyLock<Vec<String>> = LazyLock::new(|| {
    credpaths::sandbox_deny_read(SbTier::High)
        .into_iter()
        .filter(|g| !RECOMMENDED_DENY_READ.contains(g))
        .collect()
});

/// Settings files read, in Claude Code's precedence order (lowest first).
fn settings_files(home: Option<&Path>, cwd: &Path) -> Vec<PathBuf> {
    let mut files = crate::sandbox::settings_files_with(cwd, None, home.map(Path::to_path_buf));
    files.reverse();
    files
}

/// What the settings say about the sandbox.
#[derive(Debug, Default)]
struct SandboxState {
    /// The file that last set `sandbox.enabled`, and its value.
    enabled: Option<(PathBuf, bool)>,
    deny_read: Vec<String>,
}

fn read_state(files: &[PathBuf]) -> SandboxState {
    let mut state = SandboxState::default();
    for file in files {
        let Some(json) = std::fs::read_to_string(file)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            continue;
        };
        let sandbox = &json["sandbox"];
        if let Some(on) = sandbox["enabled"].as_bool() {
            state.enabled = Some((file.clone(), on));
        }
        let list = sandbox["filesystem"]["denyRead"].as_array();
        for glob in list.into_iter().flatten().filter_map(Value::as_str) {
            // Two of the files may be one under two names.
            if !state.deny_read.iter().any(|d| d == glob) {
                state.deny_read.push(glob.to_string());
            }
        }
    }
    state
}

/// The sandbox block safe-ai-skill keeps up in the project at `cwd`: its tier, and what is in the way of
/// it. `Err` when that cannot be read here.
fn kept_up(cwd: &Path) -> Result<Option<(Tier, Vec<String>)>, String> {
    let Ok(dir) = crate::datadir::data_dir_with_cwd(Some(cwd)) else {
        return Ok(None);
    };
    crate::statefile::check_readable(&dir.path).map_err(|e| e.to_string())?;
    let home = crate::datadir::passwd_home();
    let env = |k: &str| std::env::var(k).ok();
    let off = crate::sandbox::SandboxState::Off;
    let (policy, _) = crate::policy::load_runtime(cwd, &dir, &env, off, false);
    let report = firewall::check(&firewall::Ctx {
        dir: &dir,
        cwd,
        effective: firewall::asked_at(&dir, cwd, home.as_deref()).tier(),
        home: home.as_deref(),
        now: 0,
        solana: policy.solana(),
    });
    let tier = report.enforced.map_or(Tier::Off, |record| record.tier);
    let wrong = report.drift.into_iter().map(|d| d.message).collect();
    Ok((tier != Tier::Off).then_some((tier, wrong)))
}

/// Where the tier and the Solana switch come from, when that is the main checkout of the linked
/// worktree the session's project is ([`crate::policy::tier::main_checkout`]).
fn main_checkout_line(cwd: &Path) -> Option<String> {
    use crate::policy::tier::{self, TierSource};
    let main = tier::main_checkout(&tier::session_root(cwd))?;
    let dir = crate::datadir::data_dir_with_cwd(Some(cwd)).ok()?;
    let env = |k: &str| std::env::var(k).ok();
    let off = crate::sandbox::SandboxState::Off;
    let (_, r) = crate::policy::load_runtime(cwd, &dir, &env, off, false);
    let main_tier = matches!(r.source, TierSource::MainProject | TierSource::MainPolicy);
    let main_switch = r.solana == Some(crate::policy::solana::Source::MainCheckout);
    let switch = match r.solana {
        Some(source) => format!("on ({})", source.label()),
        None => "off".to_string(),
    };
    (main_tier || main_switch).then(|| {
        format!(
            "worktree: a linked worktree of the main checkout {}, whose tier and Solana rules hold \
             here as a floor: tier {} ({}), Solana rules {switch}\n\n",
            main.display(),
            r.tier.label(),
            r.source.label(),
        )
    })
}

/// The doctor report text for `home` / `cwd`.
pub fn report(home: Option<&Path>, cwd: &Path) -> String {
    let state = read_state(&settings_files(home, cwd));
    let enabled = matches!(state.enabled, Some((_, true)));
    let mut out = String::from("safe-ai-skill doctor\n\n");
    out.extend(main_checkout_line(cwd));
    out.push_str("secrets:\n");
    let kept_up = kept_up(cwd);
    let about: Vec<String> = match &kept_up {
        Ok(None) => Vec::new(),
        Ok(Some((tier, wrong))) => {
            let kept = format!("kept up by safe-ai-skill at tier {}", tier.label());
            match wrong.is_empty() {
                true => vec![format!("{kept}, see `safe-ai-skill firewall show`")],
                false => wrong.iter().map(|w| format!("{kept}, but {w}")).collect(),
            }
        }
        Err(e) => vec![e.clone()],
    };
    for line in about {
        out.push_str(&format!("  sandbox: {line}\n"));
    }
    // One that is kept up has the rules of its tier.
    let by_hand = matches!(kept_up, Ok(None));
    match &state.enabled {
        Some((file, true)) => {
            out.push_str(&format!("  sandbox: enabled ({})\n", file.display()));
        }
        Some((file, false)) => out.push_str(&format!(
            "  sandbox: not enabled (disabled in {}). The hooks stop a careless or prompt-injected model; only the sandbox stops a command that reads secrets some other way.\n",
            file.display()
        )),
        None => out.push_str(
            "  sandbox: not enabled. The hooks stop a careless or prompt-injected model; only the sandbox stops a command that reads secrets some other way. `safe-ai-skill firewall apply` turns it on for this project.\n",
        ),
    }
    if let Some(missing) = crate::sandbox::missing_dependencies() {
        out.push_str(&format!(
            "  sandbox: it cannot run on this machine without {} (install: {})\n",
            missing.packages.join(" and "),
            missing.install
        ));
    }
    let missing: Vec<&str> = RECOMMENDED_DENY_READ
        .iter()
        .map(String::as_str)
        .filter(|g| by_hand && !state.deny_read.iter().any(|d| d == g))
        .collect();
    if !missing.is_empty() {
        out.push_str(&format!(
            "  sandbox.filesystem.denyRead: {} of {} recommended globs missing: {}\n",
            missing.len(),
            RECOMMENDED_DENY_READ.len(),
            missing.join(", ")
        ));
    } else if by_hand {
        out.push_str("  sandbox.filesystem.denyRead: all recommended globs present\n");
    }
    if by_hand && (!enabled || !missing.is_empty()) {
        // A relocated `$CLAUDE_CONFIG_DIR` keeps its login file under that path.
        let mut deny_read: Vec<String> = RECOMMENDED_DENY_READ.clone();
        deny_read.extend(credpaths::config_dir_deny_read(SbTier::Relaxed));
        let snippet = serde_json::json!({
            "sandbox": {
                "enabled": true,
                "filesystem": { "denyRead": deny_read },
            }
        });
        out.push_str(
            "\nrecommended (merge into ~/.claude/settings.json; sandboxed commands then cannot read these files, including your own tools run by the agent, e.g. a dev server loading .env):\n",
        );
        out.push_str(&serde_json::to_string_pretty(&snippet).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(
        "\nenv files: project `.env`/`.env.*` follow the tier (raw reads open at off, relaxed and medium and denied at high; writes denied at medium); `safe-ai-skill tier --env-read deny` denies the raw reads at every tier. Other env files (`.envrc`, `*.env`, `.dev.vars`, env files outside the project) stay read-denied. `safe-ai-skill env keys|set|unset` work at every tier.\n",
    );
    if by_hand && !MEDIUM_DENY_READ.is_empty() {
        out.push_str(&format!(
            "\nadd for a Medium or High sandbox (host tokens: denying them also stops subprocess `gh`, `npm install` from a private registry, `git push` over a credential file, `docker pull`, and cargo/pypi/gem publish from reading their own login): {}\n",
            MEDIUM_DENY_READ.join(", ")
        ));
    }
    out.push_str(
        "\ncredential stores: the hooks deny the agent's reads of home credential stores (~/.ssh keys, ~/.aws, ~/.npmrc and other host tokens, keychains, browser profiles, wallet extension data) at every tier: Read, file Grep, MCP path arguments, any Bash command that names such a path (metadata-only commands such as `ls` excepted), a recursive search or archive rooted at or above a store, and command-form readers (gh auth token, git credential fill, security find-generic-password -w, pass show, op read, bw get, ...). Residual: the hook's analysis of a command line is incomplete (variables, eval, encodings, scripts that build the path, subprocess and compiled reads are not seen). The sandbox denyRead list above is the real control.\n",
    );
    out
}

/// `safe-ai-skill doctor` entry point. Always exits 0 (it only reports). `--codex` runs the
/// Codex hook check instead ([`crate::adapt::codex_doctor`]), which exits 1 on a failure.
pub fn main(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) == Some("--codex") {
        return crate::adapt::codex_doctor::main();
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut text = report(home.as_deref(), &cwd);
    let grok_home = std::env::var_os("GROK_HOME").map(PathBuf::from);
    if let Some(setup) = home
        .as_deref()
        .and_then(|h| crate::grok::Setup::read(h, grok_home.as_deref()))
    {
        text.push('\n');
        text.push_str(&setup.report());
    }
    let _ = std::io::stdout().lock().write_all(text.as_bytes());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcripts_and_state_key_are_recommended() {
        let out = report(None, std::path::Path::new("/nonexistent"));
        for glob in [
            "~/.claude/projects/**",
            "~/.claude/plugins/data/safe-ai-skill-*/key",
        ] {
            assert!(RECOMMENDED_DENY_READ.iter().any(|g| g == glob), "{glob}");
            assert!(out.contains(glob), "{out}");
        }
    }

    #[test]
    fn the_snippet_is_generated_from_the_credential_list() {
        let out = report(None, std::path::Path::new("/nonexistent"));
        for glob in ["~/.aws/**", "~/.gnupg/**", "~/.ssh/**"] {
            assert!(RECOMMENDED_DENY_READ.iter().any(|g| g == glob), "{glob}");
            assert!(out.contains(glob), "{glob}: {out}");
        }
        // Host tokens are sandbox-denied from Medium: printed apart, with what they break.
        for glob in [
            "~/.npmrc",
            "~/.docker/config.json",
            "~/.config/gh/hosts.yml",
        ] {
            assert!(!RECOMMENDED_DENY_READ.iter().any(|g| g == glob), "{glob}");
            assert!(MEDIUM_DENY_READ.iter().any(|g| g == glob), "{glob}");
            assert!(out.contains(glob), "{glob}: {out}");
        }
        assert!(out.contains("add for a Medium or High sandbox"), "{out}");
        // sb=never entries (the Solana CLI must read them) stay out of the generated part.
        assert!(!RECOMMENDED_DENY_READ
            .iter()
            .any(|g| g == "~/.config/solana/**"));
        assert!(
            out.contains("Residual: the hook's analysis of a command line is incomplete"),
            "{out}"
        );
    }

    #[test]
    fn later_files_override_enabled_and_lists_merge() {
        let dir = std::env::temp_dir().join(format!("doctor-unit-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("home/.claude")).unwrap();
        std::fs::create_dir_all(dir.join("proj/.claude")).unwrap();
        std::fs::write(
            dir.join("home/.claude/settings.json"),
            r#"{"sandbox":{"enabled":true,"filesystem":{"denyRead":["**/.env"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("proj/.claude/settings.local.json"),
            r#"{"sandbox":{"enabled":false,"filesystem":{"denyRead":["**/.envrc"]}}}"#,
        )
        .unwrap();
        let state = read_state(&settings_files(Some(&dir.join("home")), &dir.join("proj")));
        assert!(matches!(state.enabled, Some((_, false))));
        assert_eq!(state.deny_read, vec!["**/.env", "**/.envrc"]);
        let text = report(Some(&dir.join("home")), &dir.join("proj"));
        assert!(text.contains("sandbox: not enabled (disabled in"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

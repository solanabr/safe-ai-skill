//! Grok Build's own files, under every host: what turns safe-ai-skill's hooks off in Grok, and
//! what decides what Grok runs or loads. An agent in a Claude Code or Codex session must not turn
//! safe-ai-skill off for later Grok sessions either.
//!
//! safe-ai-skill guards Claude Code's settings, hooks and managed settings; under Grok the same
//! roles fall to Grok's own files (its user guide, `05-configuration.md`, `09-plugins.md`,
//! `10-hooks.md`, `18-sandbox.md`), in `~/.grok`, `$GROK_HOME`, a project's `.grok/` and
//! `/etc/grok`:
//!
//! - **Switches**, denied at every tier: `disabled-hooks` (hooks you turned off),
//!   `requirements.toml` and `managed_config.toml` (your organisation's, the enforced layer), as
//!   Claude Code's managed settings are.
//! - **Config**, asked about at Relaxed and denied from Medium, as a Claude Code settings change
//!   that adds what Claude Code runs: `config.toml` (`[hooks]`, `[plugins] enabled|disabled`,
//!   `[compat.claude] hooks`, `[folder_trust]`, `[sandbox]`, `[permission]`),
//!   `hooks-paths`, `sandbox.toml`, `trusted_folders.toml` and a hook file in `hooks/`. A
//!   file-tool write whose text names safe-ai-skill or sets `hooks` to `false` (`[compat.claude]`
//!   turns the hooks of Claude Code's settings off) is denied at every tier, as turning the plugin
//!   or a guard hook off in Claude Code's settings is.
//! - **Plugins** (`plugins/`), denied at High, as Claude Code's user-scope `plugins` folder is;
//!   safe-ai-skill's own plugin there is denied at every tier.
//!
//! Bash: an overwrite, append, delete, move or `chmod` of one of these files (through
//! [`crate::gates::wallet::clobber_of`]), and `grok plugin disable|uninstall` of safe-ai-skill,
//! denied at every tier. A new hook file a shell command creates is not seen.

use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::context::shell;
use crate::gate::Verdict;
use crate::policy::tier::Tier;

/// What a Grok file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Turns hooks off, or is enforced by the organisation.
    Switch,
    /// Decides what Grok runs or loads.
    Config,
    /// An installed plugin.
    Plugins,
    /// safe-ai-skill's own plugin.
    OwnPlugin,
}

/// Names in a Grok folder that turn hooks off or that the organisation enforces.
const SWITCHES: &[&str] = &["disabled-hooks", "requirements.toml", "managed_config.toml"];

/// Names in a Grok folder that decide what Grok runs or loads.
const CONFIGS: &[&str] = &[
    "config.toml",
    "hooks-paths",
    "sandbox.toml",
    "trusted_folders.toml",
];

/// The most files of a `hooks/` folder or a plugin listed for the Bash check.
const MAX_LISTED: usize = 64;

/// Where Grok keeps its files: `~/.grok` and `$GROK_HOME`, besides any `.grok` folder.
#[derive(Debug, Clone, Default)]
pub struct GrokHomes {
    homes: Vec<PathBuf>,
}

impl GrokHomes {
    /// `$HOME/.grok` and `$GROK_HOME` (absolute values only).
    pub fn from_env() -> Self {
        let var = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let mut homes = Vec::new();
        if let Some(home) = var("HOME") {
            homes.push(lexical(&home.join(".grok")));
        }
        if let Some(grok) = var("GROK_HOME") {
            homes.push(lexical(&grok));
        }
        GrokHomes { homes }
    }

    /// The Grok folders a file write in `cwd` may land in: the homes, `/etc/grok`, and each
    /// existing `.grok` folder from `cwd` up.
    fn folders(&self, cwd: &Path) -> Vec<PathBuf> {
        let mut out = self.homes.clone();
        out.push(PathBuf::from("/etc/grok"));
        for dir in lexical(cwd).ancestors() {
            let grok = dir.join(".grok");
            if crate::localfs::is_dir(&grok) && !out.contains(&grok) {
                out.push(grok);
            }
        }
        out
    }
}

/// `path` with `.` and `..` resolved lexically.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// `raw` (a file tool's path, `~` expanded) made absolute against `cwd`.
fn absolute(raw: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = match raw.strip_prefix("~/") {
        Some(rest) => home.map_or_else(|| PathBuf::from(raw), |h| h.join(rest)),
        None => PathBuf::from(raw),
    };
    lexical(&cwd.join(expanded))
}

/// What `path` (absolute, lexical) is among Grok's files.
pub fn classify(path: &Path, homes: &GrokHomes) -> Option<Kind> {
    let in_home = homes.homes.iter().find_map(|h| path.strip_prefix(h).ok());
    let rel = match in_home {
        Some(rel) => rel.to_path_buf(),
        None => {
            let comps: Vec<&str> = path.iter().filter_map(|c| c.to_str()).collect();
            let at = comps.iter().rposition(|c| *c == ".grok");
            match at {
                Some(at) => comps[at + 1..].iter().collect(),
                None => path.strip_prefix("/etc/grok").ok()?.to_path_buf(),
            }
        }
    };
    let parts: Vec<String> = rel
        .iter()
        .filter_map(|c| c.to_str())
        .map(str::to_lowercase)
        .collect();
    match parts.as_slice() {
        [name] if SWITCHES.contains(&name.as_str()) => Some(Kind::Switch),
        [name] if CONFIGS.contains(&name.as_str()) => Some(Kind::Config),
        [dir, _, ..] if dir == "hooks" => Some(Kind::Config),
        [dir, rest @ ..] if dir == "plugins" => match rest.iter().any(|p| is_own(p)) {
            true => Some(Kind::OwnPlugin),
            false => Some(Kind::Plugins),
        },
        _ => None,
    }
}

/// Whether a path part names safe-ai-skill.
fn is_own(part: &str) -> bool {
    let part = part.to_lowercase();
    part.contains("safe-ai-skill") || part.contains("safe_ai_skill")
}

/// The verdict at `tier` on `change` (what a write or command does to a Grok file of `kind`);
/// `disables` when the written text turns safe-ai-skill or Claude Code's settings hooks off.
fn verdict(kind: Kind, change: &str, tier: Tier, disables: bool) -> Option<Verdict> {
    match kind {
        Kind::Switch => Some(Verdict::Deny(format!(
            "safe-ai-skill tamper tripwire: {change}, Grok Build's list of hooks turned off or \
             your organisation's enforced config, which an agent may never write; edit it \
             yourself, outside the agent."
        ))),
        Kind::OwnPlugin => Some(Verdict::Deny(format!(
            "safe-ai-skill protects its own files: {change}, safe-ai-skill's plugin under Grok \
             Build."
        ))),
        Kind::Config if disables => Some(Verdict::Deny(format!(
            "safe-ai-skill tamper tripwire: {change} and turns safe-ai-skill, or the hooks of \
             Claude Code's settings, off in Grok Build, which an agent may never do; only the \
             user can turn safe-ai-skill down."
        ))),
        Kind::Config if tier == Tier::Relaxed => Some(Verdict::Ask(format!(
            "safe-ai-skill tamper tripwire: {change}, Grok Build's config, which decides what \
             Grok runs and loads (hooks, plugins, sandbox, folder trust); approve only if you \
             asked for this change."
        ))),
        Kind::Config => Some(Verdict::Deny(format!(
            "safe-ai-skill tamper tripwire: {change}, Grok Build's config, which decides what \
             Grok runs and loads (hooks, plugins, sandbox, folder trust); an agent may not change \
             it from tier medium. Make the change yourself."
        ))),
        Kind::Plugins if tier == Tier::High => Some(Verdict::Deny(format!(
            "safe-ai-skill tamper tripwire: {change}, in Grok Build's plugins folder, which an \
             agent may not change at tier high."
        ))),
        Kind::Plugins => None,
    }
}

/// Whether `text`, written to Grok's config, turns safe-ai-skill or Claude Code's settings hooks
/// off: it names safe-ai-skill, or sets `hooks` to `false` (`[compat.claude]`).
fn disables(text: &str) -> bool {
    if is_own(text) {
        return true;
    }
    text.lines().any(|line| {
        let line = line.split('#').next().unwrap_or("");
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let key = key.trim().trim_matches('"').to_lowercase();
        let key = key.rsplit('.').next().unwrap_or("");
        key == "hooks" && value.trim().starts_with("false")
    })
}

/// The text a file tool writes: `content`, `new_string`, each edit's `new_string`.
fn written_text(input: &Value) -> String {
    let mut text = String::new();
    for key in ["content", "new_string", "new_source"] {
        if let Some(s) = input.get(key).and_then(Value::as_str) {
            text.push_str(s);
            text.push('\n');
        }
    }
    for edit in input
        .get("edits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(s) = edit.get("new_string").and_then(Value::as_str) {
            text.push_str(s);
            text.push('\n');
        }
    }
    text
}

/// Whether `raw` (a file tool's path, in `cwd`) is one of Grok's files ([`classify`]).
pub fn is_grok_file(raw: &str, cwd: &Path) -> bool {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    classify(&absolute(raw, cwd, home.as_deref()), &GrokHomes::from_env()).is_some()
}

/// The verdict at `tier` on a Write, Edit, MultiEdit or NotebookEdit of one of Grok's files.
pub fn decide_file(tool_input: Option<&Value>, cwd: &Path, tier: Tier) -> Option<Verdict> {
    let input = tool_input?;
    let homes = GrokHomes::from_env();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let text = written_text(input);
    ["file_path", "notebook_path"]
        .iter()
        .filter_map(|k| input.get(*k).and_then(Value::as_str))
        .find_map(|raw| {
            let path = absolute(raw, cwd, home.as_deref());
            let kind = classify(&path, &homes)?;
            verdict(
                kind,
                &format!("this write changes `{raw}`"),
                tier,
                disables(&text),
            )
        })
}

/// The Grok files a Bash command could change, by kind: the switches and config files in each
/// Grok folder, the files in its `hooks/` folder, and the files of safe-ai-skill's own plugin.
fn files(cwd: &Path, homes: &GrokHomes) -> Vec<(Kind, Vec<PathBuf>)> {
    let mut switch = Vec::new();
    let mut config = Vec::new();
    let mut own = Vec::new();
    for dir in homes.folders(cwd) {
        switch.extend(SWITCHES.iter().map(|n| dir.join(n)));
        config.extend(CONFIGS.iter().map(|n| dir.join(n)));
        config.extend(listed(&dir.join("hooks"), 1));
        let plugins = dir.join("plugins");
        let own_dirs = walkdir::WalkDir::new(&plugins)
            .min_depth(1)
            .max_depth(3)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_dir() && is_own(&e.file_name().to_string_lossy()))
            .take(MAX_LISTED);
        for d in own_dirs {
            own.extend(listed(d.path(), 3));
        }
    }
    vec![
        (Kind::Switch, switch),
        (Kind::OwnPlugin, own),
        (Kind::Config, config),
    ]
}

/// Up to [`MAX_LISTED`] files below `dir`, `depth` levels down.
fn listed(dir: &Path, depth: usize) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .min_depth(1)
        .max_depth(depth)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .take(MAX_LISTED)
        .map(|e| e.into_path())
        .collect()
}

/// The verdict at `tier` on a Bash command run in `cwd` that changes one of Grok's files, or
/// turns safe-ai-skill's Grok plugin off with `grok plugin`.
pub fn decide_bash(command: &str, cwd: &Path, tier: Tier) -> Option<Verdict> {
    if let Some(deny) = plugin_off(command) {
        return Some(deny);
    }
    let by_kind = files(&lexical(cwd), &GrokHomes::from_env());
    let all: Vec<PathBuf> = by_kind.iter().flat_map(|(_, f)| f.clone()).collect();
    let parsed = shell::parse(command);
    let touched = |files: &[PathBuf]| {
        crate::gates::wallet::clobber_of(command, cwd, files)
            .or_else(|| edited_in_place(&parsed, cwd, files))
    };
    touched(&all)?;
    by_kind.into_iter().find_map(|(kind, files)| {
        let what = touched(&files)?;
        verdict(kind, &what, tier, false)
    })
}

/// Programs that rewrite a file in place, with the option that makes them do it: `sed -i`,
/// `perl -pi`, `ruby -i`; `tee` and `tee -a` always write.
fn in_place(cmd: &shell::SimpleCommand) -> bool {
    let options = || cmd.words.iter().skip(1).map(|w| w.text.as_str());
    match cmd.program().as_str() {
        "sed" | "gsed" => options().any(|o| o.starts_with("-i") || o.starts_with("--in-place")),
        "perl" | "ruby" => {
            options().any(|o| o.starts_with('-') && !o.starts_with("--") && o[1..].contains('i'))
        }
        "tee" => true,
        _ => false,
    }
}

/// What an in-place edit in `parsed` writes of `files`, if anything.
fn edited_in_place(parsed: &shell::Parsed, cwd: &Path, files: &[PathBuf]) -> Option<String> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    parsed
        .commands
        .iter()
        .filter(|cmd| in_place(cmd))
        .flat_map(|cmd| cmd.words.iter().skip(1))
        .map(|w| w.text.as_str())
        .filter(|w| !w.starts_with('-'))
        .find(|w| {
            let w = w
                .strip_prefix("$HOME/")
                .map_or(w.to_string(), |r| format!("~/{r}"));
            files.contains(&absolute(&w, cwd, home.as_deref()))
        })
        .map(|w| format!("an in-place edit rewrites {w}"))
}

/// A `grok plugin disable|uninstall|remove|rm` of safe-ai-skill.
fn plugin_off(command: &str) -> Option<Verdict> {
    if !command.contains("grok") || !is_own(command) {
        return None;
    }
    let parsed = shell::parse(command);
    parsed.commands.iter().find_map(|cmd| {
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        let positional: Vec<&str> = words
            .iter()
            .skip(1)
            .copied()
            .filter(|w| !w.starts_with('-'))
            .collect();
        let off = cmd.program() == "grok"
            && matches!(
                positional.as_slice(),
                ["plugin", "disable" | "uninstall" | "remove" | "rm", ..]
            )
            && positional.iter().any(|w| is_own(w));
        off.then(|| {
            Verdict::Deny(
                "safe-ai-skill tamper tripwire: this turns the safe-ai-skill plugin off in Grok \
                 Build, which turns off protection, so an agent may never run it; only the user \
                 can turn safe-ai-skill down."
                    .to_string(),
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> GrokHomes {
        GrokHomes {
            homes: vec![PathBuf::from("/h/.grok"), PathBuf::from("/g")],
        }
    }

    #[test]
    fn grok_files_are_told_apart() {
        let kind = |p: &str| classify(Path::new(p), &homes());
        for p in [
            "/h/.grok/disabled-hooks",
            "/h/.grok/requirements.toml",
            "/g/managed_config.toml",
            "/etc/grok/requirements.toml",
        ] {
            assert_eq!(kind(p), Some(Kind::Switch), "{p}");
        }
        for p in [
            "/h/.grok/config.toml",
            "/h/.grok/hooks-paths",
            "/h/.grok/sandbox.toml",
            "/h/.grok/trusted_folders.toml",
            "/h/.grok/hooks/guard.json",
            "/p/.grok/config.toml",
            "/p/.grok/hooks/x.json",
            "/p/.grok/sandbox.toml",
            "/g/config.toml",
        ] {
            assert_eq!(kind(p), Some(Kind::Config), "{p}");
        }
        assert_eq!(
            kind("/h/.grok/plugins/x/hooks/hooks.json"),
            Some(Kind::Plugins)
        );
        assert_eq!(
            kind("/h/.grok/plugins/stbr/safe-ai-skill/hooks/hooks.json"),
            Some(Kind::OwnPlugin)
        );
        for p in [
            "/h/.grok/sessions/a.json",
            "/h/.grok/hooks",
            "/p/src/config.toml",
            "/p/.grok/notes.md",
            "/h/.grokrc",
        ] {
            assert_eq!(kind(p), None, "{p}");
        }
    }

    #[test]
    fn verdicts_follow_the_matching_claude_code_file() {
        let at = |kind, tier, off| verdict(kind, "f", tier, off);
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert!(matches!(
                at(Kind::Switch, tier, false),
                Some(Verdict::Deny(_))
            ));
            assert!(matches!(
                at(Kind::OwnPlugin, tier, false),
                Some(Verdict::Deny(_))
            ));
            assert!(matches!(
                at(Kind::Config, tier, true),
                Some(Verdict::Deny(_))
            ));
        }
        assert!(matches!(
            at(Kind::Config, Tier::Relaxed, false),
            Some(Verdict::Ask(_))
        ));
        assert!(matches!(
            at(Kind::Config, Tier::Medium, false),
            Some(Verdict::Deny(_))
        ));
        assert!(matches!(
            at(Kind::Config, Tier::High, false),
            Some(Verdict::Deny(_))
        ));
        assert_eq!(at(Kind::Plugins, Tier::Relaxed, false), None);
        assert_eq!(at(Kind::Plugins, Tier::Medium, false), None);
        assert!(matches!(
            at(Kind::Plugins, Tier::High, false),
            Some(Verdict::Deny(_))
        ));
    }

    #[test]
    fn text_that_turns_safe_ai_skill_or_every_hook_off_is_told() {
        for text in [
            "[plugins]\ndisabled = [\"safe-ai-skill\"]\n",
            "[compat.claude]\nhooks = false\n",
            "compat.claude.hooks = false",
            "\"hooks\" = false # off",
        ] {
            assert!(disables(text), "{text}");
        }
        for text in [
            "model = \"grok-4.5\"\n",
            "[compat.claude]\nhooks = true\n",
            "[compat.claude]\nplugins = false\n",
            "[ui]\ntheme = \"dark\"\n",
        ] {
            assert!(!disables(text), "{text}");
        }
    }

    #[test]
    fn turning_the_grok_plugin_off_is_told() {
        for c in [
            "grok plugin disable safe-ai-skill",
            "grok plugin uninstall safe-ai-skill --confirm",
            "cd /tmp && grok plugin rm safe-ai-skill@stbr",
        ] {
            assert!(plugin_off(c).is_some(), "{c}");
        }
        for c in [
            "grok plugin disable noisy-plugin",
            "grok plugin list",
            "echo grok plugin disable safe-ai-skill",
        ] {
            assert!(plugin_off(c).is_none(), "{c}");
        }
    }
}

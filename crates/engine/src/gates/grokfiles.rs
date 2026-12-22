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
//! Bash: a redirect, `tee`, `sed -i`, `truncate`, `dd of=` or copy onto one of these files, a
//! delete, move or `chmod` of one or of a folder in a Grok folder that holds one, a copy into a
//! folder that holds a Grok folder by what it brings there (`cp -r dotfiles/. ~/` with a
//! `dotfiles/.grok/hooks/`), and `grok plugin disable|uninstall` of safe-ai-skill, denied at every
//! tier. A path a command computes is not seen.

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

/// The deepest working folder a Bash command's `cd`s are followed to.
const MAX_DEPTH: usize = 256;

/// The most of safe-ai-skill's own plugin folders looked for in a Grok `plugins/` folder.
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

    /// `path`, resolved, under the Grok folder it lies in as the environment names that folder:
    /// where a link leads is resolved, and `$GROK_HOME` or `/etc/grok` (`/private/etc/grok` on
    /// macOS) may be named through a link. Looked up only for such a path.
    fn named(&self, path: PathBuf) -> PathBuf {
        let etc = PathBuf::from("/etc/grok");
        for folder in self.homes.iter().chain([&etc]) {
            let real = crate::localfs::canonicalize(folder);
            if let Some(rest) = real.ok().and_then(|real| path.strip_prefix(real).ok()) {
                return folder.join(rest);
            }
        }
        path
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

/// The places in each Grok folder ([`GrokHomes::folders`]) a Bash command is judged on, by kind:
/// the switch and config files, the `hooks/` and `plugins/` folders, and safe-ai-skill's own
/// plugin folders.
fn places(cwd: &Path, homes: &GrokHomes) -> Vec<(PathBuf, Kind)> {
    let mut out = Vec::new();
    for dir in homes.folders(cwd) {
        out.extend(SWITCHES.iter().map(|n| (dir.join(n), Kind::Switch)));
        out.extend(CONFIGS.iter().map(|n| (dir.join(n), Kind::Config)));
        out.push((dir.join("hooks"), Kind::Config));
        out.push((dir.join("plugins"), Kind::Plugins));
        let own = walkdir::WalkDir::new(dir.join("plugins"))
            .min_depth(1)
            .max_depth(3)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_dir() && is_own(&e.file_name().to_string_lossy()))
            .take(MAX_LISTED);
        out.extend(own.map(|e| (e.into_path(), Kind::OwnPlugin)));
    }
    out
}

/// How strict a kind's verdict is, at its strictest.
fn rank(kind: Kind) -> u8 {
    match kind {
        Kind::Switch | Kind::OwnPlugin => 3,
        Kind::Config => 2,
        Kind::Plugins => 1,
    }
}

/// What a Bash command does to a path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    /// Writes the file (a redirect, `tee`, `sed -i`, the destination of `cp`).
    Write,
    /// Removes, moves away or changes the mode of the path, a folder with all it holds.
    Remove,
}

/// The verdict at `tier` on a Bash command run in `cwd` that changes one of Grok's files, or
/// turns safe-ai-skill's Grok plugin off with `grok plugin`. A copy into a folder that holds a
/// Grok folder (`cp -r dotfiles/. ~/`) counts by what it brings there, as the tamper tripwire
/// judges a copied folder.
pub fn decide_bash(command: &str, cwd: &Path, tier: Tier) -> Option<Verdict> {
    if let Some(deny) = plugin_off(command) {
        return Some(deny);
    }
    let homes = GrokHomes::from_env();
    let places = places(&lexical(cwd), &homes);
    let parsed = shell::parse(command);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let dots = crate::gates::tamper::folders::dotglob(&parsed.commands);
    let mut here = Some(lexical(cwd));
    let mut found: Vec<(Kind, String)> = Vec::new();
    // Past `MAX_DEPTH` the working folder is not known: a relative write or removal there asks.
    let mut beyond = false;
    let mut unsure = false;
    // A word past what the kernel takes in one lookup, named as one of Grok's files.
    let mut unlooked: Option<String> = None;
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let program = cmd.program();
        let resolve = |word: &str| resolve(word, here.as_deref(), home.as_deref());
        let land = |word: &str| resolve_word(word, here.as_deref(), home.as_deref(), &homes);
        if matches!(program.as_str(), "cd" | "pushd" | "popd") {
            here = match (program.as_str(), cmd.words.get(1)) {
                ("popd", _) => None,
                (_, None) => home.clone(),
                (_, Some(dir)) => resolve(&dir.text),
            };
            // A folder deeper than any real one is not followed (a chain of `cd x`), so the
            // tripwire's budget, not this, bounds the work; a relative write after it asks.
            match here.as_ref().map(|h| h.components().count() > MAX_DEPTH) {
                Some(true) => {
                    here = None;
                    beyond = true;
                }
                Some(false) => beyond = false,
                None => {}
            }
            continue;
        }
        let mut judge = |word: &str, op: Op| {
            let paths = land(word);
            if paths.is_empty() {
                unsure |= beyond && is_relative(word);
            }
            let past = || {
                rooted(word, here.as_deref(), home.as_deref())
                    .is_some_and(|p| crate::localfs::landing_of(&p).over_cap)
            };
            if unlooked.is_none() && grok_named(word) && past() {
                unlooked = Some(word.to_string());
            }
            let hit = paths
                .iter()
                .find_map(|path| Some((kind_of(path, op, &places, &homes)?, path)));
            if let Some((kind, path)) = hit {
                found.push((kind, format!("`{program}` changes {}", path.display())));
            }
        };
        if let Some(streams) = parsed.streams_of(at) {
            for word in streams.written() {
                judge(&word.text, Op::Write);
            }
        }
        let operands: Vec<&str> = cmd
            .words
            .iter()
            .skip(1)
            .map(|w| w.text.as_str())
            .filter(|w| !w.starts_with('-'))
            .collect();
        match program.as_str() {
            "rm" | "unlink" | "shred" | "rmdir" | "trash" | "srm" | "chmod" | "chown" | "chgrp"
            | "chflags" | "xattr" | "truncate" | "touch" => {
                let op = match program.as_str() {
                    "truncate" | "touch" => Op::Write,
                    _ => Op::Remove,
                };
                for word in &operands {
                    judge(word, op);
                }
            }
            _ if in_place(cmd) => {
                for word in &operands {
                    judge(word, Op::Write);
                }
            }
            "find" if find_changes(cmd) => {
                let starts = operands.iter().take_while(|w| !w.starts_with(['(', '!']));
                for word in starts {
                    judge(word, Op::Remove);
                }
            }
            "dd" => {
                for word in cmd.words.iter().filter_map(|w| w.text.strip_prefix("of=")) {
                    judge(word, Op::Write);
                }
            }
            "cp" | "mv" | "install" | "ln" | "rsync" | "ditto" | "scp" => {
                let (dest, sources) = copy_operands(cmd, &operands);
                if program == "mv" {
                    for word in &sources {
                        judge(word, Op::Remove);
                    }
                }
                let Some(dest_word) = dest else {
                    continue;
                };
                judge(dest_word, Op::Write);
                let dests = land(dest_word);
                if dests.is_empty() {
                    continue;
                }
                for dest in &dests {
                    for source in &sources {
                        let name = Path::new(source).file_name().map(|n| dest.join(n));
                        if let Some(inside) = name.filter(|_| crate::localfs::is_dir(dest)) {
                            judge(&inside.to_string_lossy(), Op::Write);
                        }
                    }
                }
                // Into a folder that holds a Grok folder: what the copy brings there.
                let holds = |to: &Path| places.iter().any(|(p, _)| p.starts_with(to));
                let resolve_all = |word: &str| land(word);
                let copies = crate::gates::tamper::folders::copied(cmd, dots, &resolve_all, &holds);
                let there = |file: &Path| crate::localfs::symlink_metadata(file).is_ok();
                for copy in &copies {
                    for (place, kind) in &places {
                        if let Some(file) = copy.brings(place, &there) {
                            found.push((
                                *kind,
                                format!(
                                    "`{program}` brings {} to {}",
                                    file.display(),
                                    place.display()
                                ),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let strictest = found
        .into_iter()
        .max_by_key(|(kind, _)| rank(*kind))
        .and_then(|(kind, what)| verdict(kind, &what, tier, false));
    strictest
        .or_else(|| {
            unsure.then(|| {
                Verdict::Ask(format!(
                    "safe-ai-skill tamper tripwire: this command goes more than {MAX_DEPTH} \
                     folders deep with `cd`, so where its relative write lands is not known (it \
                     may be one of Grok Build's files); review it manually."
                ))
            })
        })
        .or_else(|| {
            unlooked.map(|word| {
                Verdict::Ask(format!(
                    "safe-ai-skill tamper tripwire: `{word}` has more `..` steps or links than the \
                     system follows in one lookup, so where it lands is not known (it may be one \
                     of Grok Build's files); review it manually."
                ))
            })
        })
}

/// Whether `word` could name one of Grok's files by its name alone: a `.grok` folder in it, or
/// the name of a switch or a config a Grok folder holds.
fn grok_named(word: &str) -> bool {
    let word = word.trim_matches(['"', '\'']);
    let parts: Vec<&str> = word.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts
        .last()
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    parts.contains(&".grok")
        || SWITCHES.contains(&name.as_str())
        || CONFIGS.contains(&name.as_str())
}

/// Whether `word` is a relative path as written: not absolute, not from the home folder, no
/// expansion.
fn is_relative(word: &str) -> bool {
    let word = word.trim_matches(['"', '\'']);
    !word.is_empty() && word != "-" && !word.starts_with(['/', '~']) && !word.contains(['$', '`'])
}

/// What a Bash command's `op` on `path` reaches of Grok's files, at its strictest: a write of a
/// file Grok reads ([`classify`]); a removal or mode change of such a file, or of a folder in a
/// Grok folder (or one itself) that holds one. A folder above a Grok folder counts only by what
/// lands in it.
fn kind_of(path: &Path, op: Op, places: &[(PathBuf, Kind)], homes: &GrokHomes) -> Option<Kind> {
    let direct = classify(path, homes);
    if op == Op::Write {
        return direct;
    }
    let in_grok = |p: &Path| {
        homes.homes.iter().any(|h| p.starts_with(h))
            || p.starts_with("/etc/grok")
            || p.iter().any(|c| c == ".grok")
    };
    let held = places
        .iter()
        .filter(|(place, _)| in_grok(path) && place.starts_with(path))
        .map(|(_, kind)| *kind);
    direct.into_iter().chain(held).max_by_key(|k| rank(*k))
}

/// A `find` that deletes or runs a command on what it finds.
fn find_changes(cmd: &shell::SimpleCommand) -> bool {
    cmd.words.iter().any(|w| {
        matches!(
            w.text.as_str(),
            "-delete" | "-exec" | "-execdir" | "-ok" | "-okdir"
        )
    })
}

/// The destination and the sources of a copy, move or link: `-t DIR` / `--target-directory`,
/// else the last operand.
fn copy_operands<'a>(
    cmd: &'a shell::SimpleCommand,
    operands: &[&'a str],
) -> (Option<&'a str>, Vec<&'a str>) {
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let flag = words
        .iter()
        .position(|w| *w == "-t" || *w == "--target-directory")
        .and_then(|i| words.get(i + 1).copied())
        .or_else(|| {
            words
                .iter()
                .find_map(|w| w.strip_prefix("--target-directory="))
        });
    match flag {
        Some(dir) => (
            Some(dir),
            operands.iter().copied().filter(|o| *o != dir).collect(),
        ),
        None => match operands.split_last() {
            Some((dest, sources)) => (Some(*dest), sources.to_vec()),
            None => (None, Vec::new()),
        },
    }
}

/// The path a Bash word names, from `here`: a leading `~`, `$HOME` or `${HOME}` expanded, `..`
/// folded as the shell's `cd` does. `None` for a word that holds another expansion, or a
/// relative one where the folder is not known.
fn resolve(word: &str, here: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    rooted(word, here, home).map(|path| lexical(&path))
}

/// [`resolve`] for a word a command hands a program: as its text folds, and where the kernel takes a
/// `..` after a link, from where the link leads ([`crate::localfs::landing`]), named as the Grok
/// folders are ([`GrokHomes::named`]). Both count.
fn resolve_word(
    word: &str,
    here: Option<&Path>,
    home: Option<&Path>,
    homes: &GrokHomes,
) -> Vec<PathBuf> {
    let Some(path) = rooted(word, here, home) else {
        return Vec::new();
    };
    let folded = lexical(&path);
    // A link to what is not there yet counts from where it points too.
    match crate::localfs::landing_of(&path).into_place() {
        Some(landed) => vec![folded, homes.named(landed)],
        None => vec![folded],
    }
}

/// The word `word` joined to `here`, with a leading `~`, `$HOME` or `${HOME}` expanded.
fn rooted(word: &str, here: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let word = word.trim_matches(['"', '\'']);
    let rest = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|p| word.strip_prefix(p));
    let path = match (word, rest) {
        ("~" | "$HOME" | "${HOME}", _) => home?.to_path_buf(),
        (_, Some(rest)) => home?.join(rest),
        _ => PathBuf::from(word),
    };
    if path.to_string_lossy().contains(['$', '`']) || word.is_empty() {
        return None;
    }
    match path.is_absolute() {
        true => Some(path),
        false => Some(here?.join(path)),
    }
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

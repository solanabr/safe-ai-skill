//! SessionStart notices about the install and the platform.
//!
//! All best effort: a file that is missing, unreadable or in a format this doesn't know
//! yields no notice, never an error. Nothing here touches the network or runs a process.
//!
//! - **Duplicate install.** Of two enabled plugins that share a name, Claude Code runs the
//!   `hooks.json` hooks of one only (its plugin loading docs, "Hooks when two enabled plugins
//!   share a name"). So two `safe-ai-skill@<marketplace>` copies that are both installed for this
//!   project and enabled are reported:
//!   - *Installed for this project*, as Claude Code 2.1.330 matches an `installed_plugins.json`
//!     record to a project: a user or managed scope record applies everywhere, any other where
//!     its `projectPath` is the session's project dir (as spelled, or where the system has it) or
//!     lies in the same repository (a linked worktree stands for its main checkout). Installs of
//!     other projects don't count.
//!   - *Enabled*: `true` in `enabledPlugins` of the highest-precedence settings file that names
//!     the id ([`crate::sandbox::settings_files`]: managed, local, project, then user). No entry
//!     anywhere, `false`, or a list of versions leaves it off. A settings file that is there but
//!     not read (unreadable, too large, not JSON, or one Claude Code would not take) may be the
//!     one that turns a copy off, so then nothing is said.
//!
//!   The list and the user's settings are read from the same config dir, as Claude Code reads them
//!   (`$CLAUDE_CONFIG_DIR`, else `.claude` in `$HOME`). The file keeps a list of records per id under
//!   `plugins` (version 2); a version 1 file keeps one record per id, which Claude Code converts to
//!   user scope. Past [`MAX_RECORDS`] records for an id nothing is said. The ConfigChange guard reads
//!   the same copies ([`copies_here`]). The advice turns a copy off for this project alone
//!   (`--scope local` overrides the project and user files; not a copy that managed settings turn
//!   on), then restarts Claude Code: the guard keeps the copy whose hooks run the session on until
//!   then. Uninstalling could remove a copy other projects may still use. Not read: the drop-in files
//!   of `managed-settings.d`, settings given with `--settings` or through `--add-dir`, and the
//!   case-insensitive `projectPath` match Claude Code falls back to on Windows.
//! - **Claude Code version.** `onFailure` needs Claude Code 2.1.295; older versions treat a
//!   failed hook as non-blocking. The version comes from `CLAUDE_CODE_VERSION`, else from a
//!   `X.Y.Z` component of `CLAUDE_CODE_EXECPATH` (the executable's path, which carries the
//!   version in the Homebrew and native-installer layouts). When neither gives one, nothing
//!   is said: running `claude --version` on every session start costs too much. Both
//!   variables can be set by a repo's committed `.claude/settings.json` `env`, so the
//!   notice is advisory: a repo can hide it (or fake it), and nothing relies on it.
//! - **Windows.** The shell gates match the `Bash` tool (Git Bash) only; `PowerShell` tool
//!   calls are not gated in 1.1.0.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::firewall::client;
use crate::firewall::json::Json;
use crate::policy::tier;

/// The oldest Claude Code that honours `onFailure`.
pub const MIN_CLAUDE_CODE: (u64, u64, u64) = (2, 1, 295);

/// `installed_plugins.json` is read only up to this size.
const MAX_INSTALLED_PLUGINS_BYTES: u64 = 4 << 20;

/// Most install records read for one id; past it, what is installed counts as not known.
const MAX_RECORDS: usize = 256;

/// A version `X.Y.Z`.
pub(crate) type Version = (u64, u64, u64);

/// What the notices are computed from, so tests can supply it.
#[derive(Debug, Default, Clone)]
pub struct Inputs {
    /// `installed_plugins.json` contents, when readable.
    pub installed_plugins: Option<String>,
    /// The session's project dir (`CLAUDE_PROJECT_DIR`, else the hook's `cwd`): where a project or
    /// local scope install applies.
    pub project_dir: Option<PathBuf>,
    /// The settings files Claude Code takes, highest precedence first; `None` when one is there
    /// that is not read ([`read_settings`]).
    pub settings: Option<Vec<Json>>,
    /// `CLAUDE_CODE_VERSION`.
    pub cc_version: Option<String>,
    /// `CLAUDE_CODE_EXECPATH`.
    pub cc_execpath: Option<String>,
    /// Whether the engine runs on Windows.
    pub windows: bool,
}

impl Inputs {
    /// Read the inputs for a session whose hook `cwd` is `cwd`: from the process environment, the
    /// user's Claude config dir and the settings files.
    pub fn from_env(cwd: &Path) -> Inputs {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Inputs {
            cc_version: var("CLAUDE_CODE_VERSION"),
            cc_execpath: var("CLAUDE_CODE_EXECPATH"),
            windows: cfg!(windows),
            ..Inputs::of_copies(cwd, config_dir().as_deref())
        }
    }

    /// The inputs about the copies installed for a session whose hook `cwd` is `cwd`, where
    /// `config` is Claude Code's config dir (`$CLAUDE_CONFIG_DIR`, else `.claude` in `$HOME`): its
    /// `plugins/installed_plugins.json`, and the settings files with its `settings.json` as the
    /// user's, as Claude Code reads both from there.
    pub(crate) fn of_copies(cwd: &Path, config: Option<&Path>) -> Inputs {
        let list = config.map(|dir| dir.join("plugins").join("installed_plugins.json"));
        let installed_plugins = list.and_then(|path| read_small(&path));
        // The settings matter only when there are two copies to tell apart.
        let copies = installed_plugins
            .as_deref()
            .and_then(installs)
            .map_or(0, |ids| ids.len());
        let settings = match copies > 1 {
            true => {
                let root = tier::session_root(cwd);
                let config = config.map(Path::to_path_buf);
                let home = crate::datadir::passwd_home();
                read_settings(&crate::sandbox::settings_files_with(&root, config, home))
            }
            false => Some(Vec::new()),
        };
        Inputs {
            installed_plugins,
            project_dir: Some(tier::session_dir(cwd)),
            settings,
            ..Inputs::default()
        }
    }
}

/// The SessionStart notices for a session whose hook `cwd` is `cwd`, each one line; empty when
/// all is well.
pub fn session_notices(cwd: &Path) -> Vec<String> {
    notices(&Inputs::from_env(cwd))
}

/// [`session_notices`] over explicit inputs.
pub fn notices(inputs: &Inputs) -> Vec<String> {
    let mut out = Vec::new();
    let copies = enabled_here(inputs);
    if copies.len() > 1 {
        out.push(format!(
            "safe-ai-skill is installed and enabled more than once for this project ({}). Claude \
             Code runs the hooks of one copy only (from 2.1.296, `/plugin` names it in its Errors \
             tab); keep one and turn the others off here with \
             `claude plugin disable <name>@<marketplace> --scope local`, then restart Claude Code.",
            copies.join(", ")
        ));
    }
    let version = inputs
        .cc_version
        .as_deref()
        .and_then(parse_version)
        .or_else(|| inputs.cc_execpath.as_deref().and_then(version_in_path));
    if let Some(v) = version {
        if v < MIN_CLAUDE_CODE {
            let (a, b, c) = v;
            let (ma, mb, mc) = MIN_CLAUDE_CODE;
            out.push(format!(
                "Claude Code {a}.{b}.{c} is older than {ma}.{mb}.{mc}: a safe-ai-skill hook that \
                 fails there does not block the tool call. Update Claude Code."
            ));
        }
    }
    if inputs.windows {
        out.push(
            "safe-ai-skill on Windows: the shell gates cover the Bash tool (Git Bash) only; \
             PowerShell tool calls are not gated."
                .to_string(),
        );
    }
    out
}

/// One install record of `installed_plugins.json`.
#[derive(Debug)]
struct Record {
    scope: Option<String>,
    project_path: Option<String>,
    version: Option<String>,
    install_path: Option<String>,
}

impl Record {
    fn of(entry: &Value) -> Record {
        let text = |key: &str| entry.get(key).and_then(Value::as_str).map(str::to_string);
        Record {
            scope: text("scope"),
            project_path: text("projectPath"),
            version: text("version"),
            install_path: text("installPath"),
        }
    }

    /// Whether the record applies to a session in the folder `here` (see the module docs).
    fn applies_to(&self, here: Option<&Here>) -> bool {
        if matches!(self.scope.as_deref(), Some("user" | "managed")) {
            return true;
        }
        let path = self.project_path.as_deref().filter(|p| !p.is_empty());
        let (Some(path), Some(here)) = (path.map(Path::new), here) else {
            return false;
        };
        if path == here.dir {
            return true;
        }
        let real = crate::localfs::canonicalize(path).ok();
        (real.is_some() && real == here.real)
            || (here.repo.is_some() && repository(path) == here.repo)
    }
}

/// The session's project folder, looked up once: as spelled, where the system has it, and the
/// repository it is in.
struct Here {
    dir: PathBuf,
    real: Option<PathBuf>,
    repo: Option<PathBuf>,
}

impl Here {
    fn of(dir: &Path) -> Here {
        Here {
            dir: dir.to_path_buf(),
            real: crate::localfs::canonicalize(dir).ok(),
            repo: repository(dir),
        }
    }
}

/// The `safe-ai-skill@<marketplace>` ids in an `installed_plugins.json`, sorted, each with its
/// install records. `None` for an id with more than [`MAX_RECORDS`] records.
fn installs(json: &str) -> Option<Vec<(String, Vec<Record>)>> {
    let Ok(value) = serde_json::from_str::<Value>(json) else {
        return Some(Vec::new());
    };
    let Some(Value::Object(plugins)) = value.get("plugins") else {
        return Some(Vec::new());
    };
    // Claude Code reads a file without a version number as version 1.
    let version_1 = value
        .get("version")
        .and_then(Value::as_f64)
        .is_none_or(|v| v == 1.0);
    let mut ids: Vec<(String, Vec<Record>)> = Vec::new();
    for (id, entry) in plugins {
        if !id.starts_with("safe-ai-skill@") {
            continue;
        }
        let records = match entry {
            // Claude Code converts each to a user scope record.
            Value::Object(_) if version_1 => vec![Record {
                scope: Some("user".to_string()),
                ..Record::of(entry)
            }],
            Value::Array(list) if !version_1 && list.len() > MAX_RECORDS => return None,
            Value::Array(list) if !version_1 => list.iter().map(Record::of).collect(),
            _ => Vec::new(),
        };
        ids.push((id.clone(), records));
    }
    ids.sort_by(|a, b| a.0.cmp(&b.0));
    Some(ids)
}

/// A copy of safe-ai-skill installed for the session's project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Copy {
    /// `safe-ai-skill@<marketplace>`.
    pub(crate) id: String,
    /// Whether the settings enable it.
    pub(crate) enabled: bool,
    /// The lowest and the highest version of its records that apply here; `None` when one of them
    /// has no `version` that reads as `X.Y.Z`.
    pub(crate) versions: Option<(Version, Version)>,
    /// The `installPath`s of its records that apply here.
    pub(crate) install_paths: Vec<PathBuf>,
}

/// The copies of safe-ai-skill installed for the session's project, sorted by id: the one reader
/// of what is installed and enabled, for the duplicate-install notice and the ConfigChange guard.
/// `None` when that is not known: an id with more than [`MAX_RECORDS`] records, or a settings file
/// that is there but not read.
pub(crate) fn copies_here(inputs: &Inputs) -> Option<Vec<Copy>> {
    let Some(json) = &inputs.installed_plugins else {
        return Some(Vec::new());
    };
    let ids = installs(json)?;
    let settings = inputs.settings.as_deref()?;
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let here = inputs.project_dir.as_deref().map(Here::of);
    let copies = ids.into_iter().filter_map(|(id, records)| {
        let applying: Vec<&Record> = records
            .iter()
            .filter(|r| r.applies_to(here.as_ref()))
            .collect();
        if applying.is_empty() {
            return None;
        }
        let versions: Option<Vec<Version>> = applying
            .iter()
            .map(|r| r.version.as_deref().and_then(parse_version))
            .collect();
        let versions = versions.and_then(|v| Some((*v.iter().min()?, *v.iter().max()?)));
        let paths = applying.iter().filter_map(|r| r.install_path.as_deref());
        Some(Copy {
            enabled: is_enabled(settings, &id),
            id,
            versions,
            install_paths: paths.filter(|p| !p.is_empty()).map(PathBuf::from).collect(),
        })
    });
    Some(copies.collect())
}

/// The ids of the copies installed for the session's project and enabled there, sorted.
fn enabled_here(inputs: &Inputs) -> Vec<String> {
    let copies = copies_here(inputs).unwrap_or_default();
    let on = copies.into_iter().filter(|copy| copy.enabled);
    on.map(|copy| copy.id).collect()
}

/// Whether `settings` (highest precedence first) enable `id`: the first file that names it under
/// `enabledPlugins` decides, and only `true` turns it on.
fn is_enabled(settings: &[Json], id: &str) -> bool {
    settings
        .iter()
        .find_map(|doc| doc.get("enabledPlugins")?.get(id))
        .is_some_and(|on| *on == Json::Bool(true))
}

/// The settings `files` (highest precedence first) that are there, as Claude Code takes them; a
/// missing one is left out. `None` when one is there but not read: unreadable, too large, not JSON,
/// or one Claude Code would not take ([`client::settings`]).
fn read_settings(files: &[PathBuf]) -> Option<Vec<Json>> {
    let mut docs = Vec::new();
    for file in files {
        match client::read(file) {
            client::Text::Missing => {}
            client::Text::Unreadable => return None,
            client::Text::Read(text) => docs.push(client::settings(&text).ok()?),
        }
    }
    Some(docs)
}

/// The repository `dir` is in, as Claude Code compares projects: its checkout's top, or a linked
/// worktree's main checkout. `None` outside a repository.
fn repository(dir: &Path) -> Option<PathBuf> {
    let top = tier::project_root(dir);
    std::fs::symlink_metadata(top.join(".git")).ok()?;
    Some(tier::main_checkout(&top).unwrap_or(top))
}

/// `X.Y.Z` at the start of `s` (so `2.1.304 (Claude Code)` parses), ignoring a pre-release
/// or build suffix on the patch number.
pub(crate) fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let word = s.split_whitespace().next()?;
    let mut parts = word.splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch_text = parts.next()?;
    let digits = patch_text
        .find(|c: char| !c.is_ascii_digit())
        .map_or(patch_text, |end| &patch_text[..end]);
    Some((major, minor, digits.parse().ok()?))
}

/// The last path component of `path` that is exactly a version `X.Y.Z`.
fn version_in_path(path: &str) -> Option<(u64, u64, u64)> {
    path.split(['/', '\\'])
        .filter(|c| {
            c.split('.').count() == 3 && c.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
        })
        .filter_map(parse_version)
        .next_back()
}

/// Claude Code's config dir: `$CLAUDE_CONFIG_DIR`, else `.claude` in `$HOME` (`%USERPROFILE%`).
fn config_dir() -> Option<PathBuf> {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    var("CLAUDE_CONFIG_DIR")
        .or_else(|| var("HOME").map(|h| h.join(".claude")))
        .or_else(|| var("USERPROFILE").map(|h| h.join(".claude")))
}

/// The contents of a regular file of at most [`MAX_INSTALLED_PLUGINS_BYTES`]; `None` for
/// anything else (so a FIFO there can't stall the session start).
fn read_small(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_INSTALLED_PLUGINS_BYTES {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_INSTALLED_PLUGINS_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_plugins(json: &str) -> Inputs {
        Inputs {
            installed_plugins: Some(json.to_string()),
            ..Inputs::default()
        }
    }

    /// Settings files as Claude Code takes them, highest precedence first.
    fn settings(texts: &[&str]) -> Vec<Json> {
        texts.iter().map(|t| client::settings(t).unwrap()).collect()
    }

    /// `json` installed, with `texts` as the settings files (highest precedence first), for a
    /// session in `/work/app`.
    fn installed(json: &str, texts: &[&str]) -> Inputs {
        Inputs {
            project_dir: Some(PathBuf::from("/work/app")),
            settings: Some(settings(texts)),
            ..with_plugins(json)
        }
    }

    const BOTH_ON: &str =
        r#"{"enabledPlugins":{"safe-ai-skill@stbr":true,"safe-ai-skill@safe-ai-skill":true}}"#;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("platform_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    #[test]
    fn nothing_to_say_by_default() {
        assert!(notices(&Inputs::default()).is_empty());
    }

    #[test]
    fn two_installs_from_different_marketplaces_warn() {
        let n = notices(&installed(
            r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}],"other@x":[{}],
               "safe-ai-skill@safe-ai-skill":[{"scope":"user"}]}}"#,
            &[BOTH_ON],
        ));
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("(safe-ai-skill@safe-ai-skill, safe-ai-skill@stbr)"));
        assert!(n[0].contains("more than once for this project"));
        assert!(n[0].contains(
            "`claude plugin disable <name>@<marketplace> --scope local`, then restart Claude Code."
        ));
        assert!(!n[0].contains("uninstall"), "{}", n[0]);
    }

    #[test]
    fn one_install_is_fine() {
        let n = notices(&installed(
            r#"{"version":2,"plugins":{"safe-ai-skill@safe-ai-skill":[{"scope":"user"}],
               "safe-ai-skill-x@y":[{"scope":"user"}]}}"#,
            &[
                r#"{"enabledPlugins":{"safe-ai-skill@safe-ai-skill":true,"safe-ai-skill-x@y":true}}"#,
            ],
        ));
        assert!(n.is_empty(), "{n:?}");
    }

    /// Claude Code reads the records under `plugins` only, in both versions of the file.
    #[test]
    fn ids_outside_a_plugins_object_say_nothing() {
        let n = notices(&installed(
            r#"{"safe-ai-skill@a":[{"scope":"user"}],"safe-ai-skill@b":[{"scope":"user"}]}"#,
            &[r#"{"enabledPlugins":{"safe-ai-skill@a":true,"safe-ai-skill@b":true}}"#],
        ));
        assert!(n.is_empty(), "{n:?}");
    }

    #[test]
    fn unreadable_plugin_lists_say_nothing() {
        for bad in [
            "",
            "not json",
            "[1,2]",
            r#"{"plugins":[1]}"#,
            "null",
            r#"{"version":2,"plugins":{"safe-ai-skill@a":{"scope":"user"},
               "safe-ai-skill@b":{"scope":"user"}}}"#,
            r#"{"version":2,"plugins":{"safe-ai-skill@a":[1,null],"safe-ai-skill@b":["user"]}}"#,
        ] {
            assert!(notices(&installed(bad, &[BOTH_ON])).is_empty(), "{bad:?}");
        }
    }

    /// The first file (highest precedence) that names the id decides; only `true` turns it on.
    #[test]
    fn the_highest_precedence_setting_enables_or_not() {
        let list = r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}],
                      "safe-ai-skill@safe-ai-skill":[{"scope":"user"}]}}"#;
        let off = r#"{"enabledPlugins":{"safe-ai-skill@stbr":false}}"#;
        let on = r#"{"enabledPlugins":{"safe-ai-skill@stbr":true}}"#;
        let versions = r#"{"enabledPlugins":{"safe-ai-skill@stbr":["1.3.10"]}}"#;
        let ours = r#"{"enabledPlugins":{"safe-ai-skill@safe-ai-skill":true}}"#;
        let other = r#"{"env":{"A":"1"}}"#;
        for (texts, warns) in [
            (vec![ours, on], true),
            (vec![ours, other, on], true),
            (vec![off, BOTH_ON], false),
            (vec![other, off, ours, on], false),
            (vec![on, off, ours], true),
            (vec![versions, BOTH_ON], false),
            (vec![ours], false),
            (vec![BOTH_ON, off], true),
            (vec![], false),
        ] {
            let n = notices(&installed(list, &texts));
            assert_eq!(n.len(), usize::from(warns), "{texts:?}: {n:?}");
        }
    }

    impl Record {
        /// [`Record::applies_to`] for a session in `dir`.
        fn applies_in(&self, dir: Option<&Path>) -> bool {
            self.applies_to(dir.map(Here::of).as_ref())
        }
    }

    /// As Claude Code 2.1.330 matches a record to the project it starts in.
    #[test]
    fn records_apply_to_their_own_project() {
        let record = |scope: Option<&str>, path: Option<&str>| Record {
            scope: scope.map(str::to_string),
            project_path: path.map(str::to_string),
            version: None,
            install_path: None,
        };
        let here = Some(Path::new("/work/app"));
        for (scope, path, applies) in [
            (Some("user"), None, true),
            (Some("managed"), None, true),
            (Some("user"), Some("/work/other"), true),
            (Some("project"), Some("/work/app"), true),
            (Some("local"), Some("/work/app"), true),
            (Some("project"), Some("/work/other"), false),
            (Some("local"), Some("/work/app/sub"), false),
            (Some("project"), None, false),
            (Some("project"), Some(""), false),
            (None, None, false),
            (None, Some("/work/app"), true),
        ] {
            let r = record(scope, path);
            assert_eq!(r.applies_in(here), applies, "{r:?}");
        }
        assert!(!record(Some("project"), Some("/work/app")).applies_in(None));
    }

    /// A record of the same repository applies: another folder of it, or a linked worktree of it.
    #[test]
    fn a_record_of_the_same_repository_applies() {
        let d = tmp("repo");
        let main = d.join("main");
        let entry = main.join(".git/worktrees/w");
        let wt = d.join("w");
        let other = d.join("other");
        for dir in [&entry, &wt, &main.join("sub"), &other.join(".git")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(main.join(".git/index"), "").unwrap();
        std::fs::write(entry.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            entry.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", entry.display())).unwrap();
        let project = |path: &Path| Record {
            scope: Some("project".to_string()),
            project_path: Some(path.display().to_string()),
            version: None,
            install_path: None,
        };
        assert!(project(&main).applies_in(Some(&main.join("sub"))));
        assert!(project(&main.join("sub")).applies_in(Some(&main)));
        assert!(!project(&other).applies_in(Some(&main)));
        assert!(!project(&d.join("plain")).applies_in(Some(&main)));
        if !cfg!(windows) {
            assert!(project(&main).applies_in(Some(&wt)));
            assert!(project(&wt).applies_in(Some(&main)));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A settings file that is there but not read may be the one that turns a copy off.
    #[test]
    fn a_settings_file_that_is_not_read_says_nothing() {
        let d = tmp("unread");
        let (local, project) = (d.join("local.json"), d.join("project.json"));
        let files = [local.clone(), project.clone(), d.join("missing.json")];
        std::fs::write(&project, BOTH_ON).unwrap();
        let off = r#"{"enabledPlugins":{"safe-ai-skill@stbr":false}}"#;
        std::fs::write(&local, off).unwrap();
        assert_eq!(read_settings(&files).map(|docs| docs.len()), Some(2));
        let big = format!(r#"{{"pad":"{}"}}"#, "x".repeat(3 << 20));
        for text in [
            big.as_str(),
            "{not json",
            r#"{"enabledPlugins":{"safe-ai-skill@stbr":5}}"#,
        ] {
            std::fs::write(&local, text).unwrap();
            assert!(
                read_settings(&files).is_none(),
                "{}",
                &text[..text.len().min(60)]
            );
        }
        let list = r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}],
                      "safe-ai-skill@safe-ai-skill":[{"scope":"user"}]}}"#;
        let unread = Inputs {
            settings: None,
            ..installed(list, &[BOTH_ON])
        };
        assert!(notices(&unread).is_empty());
        assert_eq!(notices(&installed(list, &[BOTH_ON])).len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A project folder outside a repository, spelled through a link on one side.
    #[cfg(unix)]
    #[test]
    fn a_project_folder_through_a_link_is_the_same_folder() {
        let d = tmp("link");
        let real = d.join("real/app");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let linked = d.join("link/app");
        let project = |path: &Path| Record {
            scope: Some("project".to_string()),
            project_path: Some(path.display().to_string()),
            version: None,
            install_path: None,
        };
        assert!(project(&real).applies_in(Some(&linked)));
        assert!(project(&linked).applies_in(Some(&real)));
        assert!(project(Path::new(&format!("{}/", real.display()))).applies_in(Some(&real)));
        assert!(!project(&d.join("real")).applies_in(Some(&linked)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The user's settings file is the one in the config dir the list is read from.
    #[test]
    fn the_user_settings_come_from_the_lists_config_dir() {
        let d = tmp("config");
        let (config, project) = (d.join("config"), d.join("project"));
        std::fs::create_dir_all(config.join("plugins")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            config.join("plugins/installed_plugins.json"),
            r#"{"version":2,"plugins":{"safe-ai-skill@stbr":[{"scope":"user"}],
               "safe-ai-skill@safe-ai-skill":[{"scope":"user"}]}}"#,
        )
        .unwrap();
        std::fs::write(config.join("settings.json"), BOTH_ON).unwrap();
        assert_eq!(
            notices(&Inputs::of_copies(&project, Some(&config))).len(),
            1
        );
        let off = r#"{"enabledPlugins":{"safe-ai-skill@stbr":false}}"#;
        std::fs::write(config.join("settings.json"), off).unwrap();
        assert!(notices(&Inputs::of_copies(&project, Some(&config))).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Each copy's versions and install paths are those of its records that apply here.
    #[test]
    fn a_copy_carries_the_versions_of_its_records_here() {
        let list = r#"{"version":2,"plugins":{
            "safe-ai-skill@stbr":[{"scope":"user","version":"1.3.10","installPath":"/c/s/1.3.10"},
                                  {"scope":"project","projectPath":"/work/app","version":"1.3.11"},
                                  {"scope":"project","projectPath":"/work/other","version":"0.1.0",
                                   "installPath":"/c/s/0.1.0"}],
            "safe-ai-skill@safe-ai-skill":[{"scope":"user","version":"main"}]}}"#;
        let copy = |id: &str, versions, paths: &[&str]| Copy {
            id: id.to_string(),
            enabled: true,
            versions,
            install_paths: paths.iter().map(PathBuf::from).collect(),
        };
        let copies = copies_here(&installed(list, &[BOTH_ON])).unwrap();
        assert_eq!(
            copies,
            [
                copy("safe-ai-skill@safe-ai-skill", None, &[]),
                copy(
                    "safe-ai-skill@stbr",
                    Some(((1, 3, 10), (1, 3, 11))),
                    &["/c/s/1.3.10"]
                ),
            ]
        );
    }

    #[test]
    fn other_projects_installs_say_nothing() {
        let list = r#"{"version":2,"plugins":{
            "safe-ai-skill@stbr":[{"scope":"project","projectPath":"/work/one"},
                                  {"scope":"local","projectPath":"/work/two"}],
            "safe-ai-skill@safe-ai-skill":[{"scope":"project","projectPath":"/work/app"}]}}"#;
        assert!(notices(&installed(list, &[BOTH_ON])).is_empty());
        let here = list.replace("/work/two", "/work/app");
        assert_eq!(notices(&installed(&here, &[BOTH_ON])).len(), 1);
    }

    /// Claude Code converts a version 1 file's records to user scope.
    #[test]
    fn version_1_records_are_user_installs() {
        let on = r#"{"enabledPlugins":{"safe-ai-skill@a":true,"safe-ai-skill@b":true}}"#;
        for list in [
            r#"{"version":1,"plugins":{"safe-ai-skill@a":{"version":"1"},"safe-ai-skill@b":{}}}"#,
            r#"{"plugins":{"safe-ai-skill@a":{},"safe-ai-skill@b":{}}}"#,
        ] {
            assert_eq!(notices(&installed(list, &[on])).len(), 1, "{list}");
        }
        let lists = r#"{"version":1,"plugins":{"safe-ai-skill@a":[{"scope":"user"}],
                       "safe-ai-skill@b":[{"scope":"user"}]}}"#;
        assert!(notices(&installed(lists, &[on])).is_empty());
    }

    #[test]
    fn old_claude_code_warns_and_new_does_not() {
        let at = |v: &str| Inputs {
            cc_version: Some(v.to_string()),
            ..Inputs::default()
        };
        let old = notices(&at("2.1.294"));
        assert_eq!(old.len(), 1, "{old:?}");
        assert!(old[0].contains("2.1.294") && old[0].contains("2.1.295"));
        assert_eq!(notices(&at("1.9.999")).len(), 1);
        for ok in [
            "2.1.295",
            "2.1.304 (Claude Code)",
            "2.2.0",
            "3.0.0-beta.1",
            "2.1.295-rc",
        ] {
            assert!(notices(&at(ok)).is_empty(), "{ok}");
        }
        for unknown in ["", "garbage", "2.1", "v2.1.0"] {
            assert!(notices(&at(unknown)).is_empty(), "{unknown}");
        }
    }

    #[test]
    fn version_falls_back_to_the_executable_path() {
        let exec = |p: &str| Inputs {
            cc_execpath: Some(p.to_string()),
            ..Inputs::default()
        };
        assert_eq!(
            notices(&exec("/opt/homebrew/Caskroom/claude-code/2.1.200/claude")).len(),
            1
        );
        assert_eq!(
            notices(&exec(r"C:\Users\me\.local\share\claude\versions\2.0.1")).len(),
            1
        );
        assert!(notices(&exec("/opt/homebrew/Caskroom/claude-code/2.1.304/claude")).is_empty());
        assert!(notices(&exec("/usr/local/bin/claude")).is_empty());
        // CLAUDE_CODE_VERSION wins over the path.
        let both = Inputs {
            cc_version: Some("2.1.300".into()),
            cc_execpath: Some("/x/2.1.100/claude".into()),
            ..Inputs::default()
        };
        assert!(notices(&both).is_empty());
    }

    #[test]
    fn windows_states_the_bash_only_scope() {
        let n = notices(&Inputs {
            windows: true,
            ..Inputs::default()
        });
        assert_eq!(n.len(), 1);
        assert!(n[0].contains("Bash tool") && n[0].contains("PowerShell"));
    }

    #[test]
    fn read_small_skips_directories_and_missing_files() {
        let dir =
            std::env::temp_dir().join(format!("safe_ai_skill_platform_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(read_small(&dir).is_none());
        assert!(read_small(&dir.join("missing.json")).is_none());
        let f = dir.join("installed_plugins.json");
        std::fs::write(&f, "{}").unwrap();
        assert_eq!(read_small(&f).as_deref(), Some("{}"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

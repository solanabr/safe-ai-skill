//! Writes to `~/.ssh`, except to `known_hosts`.
//!
//! | What a write changes | Off, Relaxed | Medium, High |
//! |---|---|---|
//! | `authorized_keys`, `authorized_keys2`: one appended line grants whoever holds the key a login | deny | deny |
//! | `rc`, `environment`: run code, or set the environment, at every SSH login | deny | deny |
//! | An existing key, `*.pub` or other file, and `config` removed or moved away: an identity lost | deny | deny |
//! | The text of `config` and `config.d/*` that sets a program, text the command does not show, a rewrite that keeps none of its hosts ([`crate::gates::tamper`]) | deny | deny |
//! | Other text of `config` and `config.d/*` | no opinion | deny |
//! | A new file: a key made there, a copy | no opinion | deny |
//!
//! `known_hosts` and its copies stay open: `ssh-keyscan host >> ~/.ssh/known_hosts` is a routine
//! setup step. Reads are not this module's: `config`, `known_hosts` and `*.pub` stay readable.
//!
//! A path is in `~/.ssh` when it sits in the `.ssh` directory of a home: `$HOME` (as given and
//! resolved) or, by convention, `/home/<u>`, `/Users/<u>`, `/root` or `/var/root`; a `.ssh`
//! directory anywhere else (a project's deploy templates) is not. Names are compared without case.
//!
//! [`decide_file`] judges Write, Edit, MultiEdit and NotebookEdit (and so Codex `apply_patch` and
//! opencode's write tools), on the path as its text folds and as the system opens it, a `..` after
//! a link stepping back from where the link leads, each also symlink-resolved; a file tool makes no
//! link, so a `..` after a name that is not there yet folds as text. In a shell command such a
//! `..`, which a link the line makes could lead anywhere, is taken at its worst. A written word
//! whose last part names an ssh file (a login file, `config`, a key) or that is a pattern is also
//! read through the links of its existing part. [`decide_bash`] judges where a Bash command writes,
//! by position from the shell parser: a redirect or here-document onto the file, `tee`, the
//! destination of `cp`, `mv`, `install`, `ln`, `rsync`, `ditto` and `scp` (a directory destination
//! takes the source's name), `mv`'s source, `dd of=`, `truncate`, `rm`, `unlink`, `shred`, an
//! in-place `sed -i`, `perl -i` or `ruby -i`, an editor, `curl -o`, `wget -O`/`-P`,
//! `aria2c -o`/`-d`, `ssh-keygen -f` (the key and its `.pub`), and interpreter code that gives a
//! file there to a call that writes. Variables the line assigns and `cd` targets are followed.
//!
//! Call lines: `main::file_write_decision` and `main::strictest_verdict_of` (the file tools and
//! `apply_patch`), `permreq::classify` (the file tools), and the `shellcmd` list (Bash).
//!
//! Residuals: a write through a path the command builds at run time, a script file that writes
//! it, a program that edits it on its own (`ssh-copy-id` to this machine, an installer), and a
//! hard link made before the session.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::codeuse::{self, names_home, Call};
use crate::gates::targets::{self, Scope};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Files in `~/.ssh` that grant a login or run code at one (lowercase).
pub const LOGIN_FILES: &[&str] = &["authorized_keys", "authorized_keys2", "rc", "environment"];

/// The files in `~/.ssh` an agent may write: `known_hosts` and the copies `ssh-keygen` leaves.
pub const OPEN_FILE: &str = "known_hosts";

/// Where a file in `~/.ssh` sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A file in [`LOGIN_FILES`].
    Login,
    /// The client's `config`, or a file in a folder it commonly includes.
    Config,
    /// A key or any other file there.
    Other,
}

/// What a command does to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Write,
    /// Deleted, emptied or moved away.
    Remove,
}

/// Largest ssh config file read for the commands it runs.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Most config files read for one `-F`, the files it includes with it: ssh's own depth limit.
const MAX_CONFIG_FILES: usize = 16;

/// The command lines a config file that `ssh`, `scp` or `sftp` is given with `-F` has this machine
/// run, for the Bash gates to judge as commands: its `ProxyCommand`, `LocalCommand` and
/// `KnownHostsCommand` lines and each `Match … exec` command, and those of the files it includes. The
/// file is read as it is when the hook runs (a regular file of at most 256 KiB, relative to `cwd`);
/// one the same line writes first is not seen.
pub(crate) fn config_commands(command: &str, cwd: &Path) -> Vec<String> {
    let lower = command.to_ascii_lowercase();
    if command.len() > MAX_PARSE_BYTES
        || !command.contains('F')
        || !["ssh", "scp", "sftp"].iter().any(|p| lower.contains(p))
    {
        return Vec::new();
    }
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let mut out = Vec::new();
    for cmd in &shell::parse(command).commands {
        let program = cmd.program();
        let args = cmd.words.get(1..).unwrap_or_default();
        for file in shell::ssh_config_files(&program, args) {
            let Some(path) = crate::context::named_file(&file, Some(cwd)) else {
                continue;
            };
            let mut left = MAX_CONFIG_FILES;
            config_file_commands(&path, home, &mut left, &mut out);
        }
    }
    out
}

/// The command lines of the config file at `path` and of those it includes, reading at most `left`
/// more files. An included path is in `~/.ssh` unless it starts with `/` or `~`, as ssh takes it in a
/// user's config; a pattern in it is expanded.
fn config_file_commands(path: &Path, home: Option<&Path>, left: &mut usize, out: &mut Vec<String>) {
    let Some(rest) = left.checked_sub(1) else {
        return;
    };
    *left = rest;
    let small =
        crate::localfs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_CONFIG_BYTES);
    let Some(text) = small.then(|| std::fs::read_to_string(path).ok()).flatten() else {
        return;
    };
    out.extend(config_text_commands(&text));
    for included in config_includes(&text) {
        let full = match included.strip_prefix("~/") {
            Some(rest) => home.map(|home| home.join(rest)),
            None if Path::new(&included).is_absolute() => Some(PathBuf::from(&included)),
            None => home.map(|home| home.join(".ssh").join(&included)),
        };
        let Some(full) = full else {
            continue;
        };
        let found = glob::glob(&full.to_string_lossy())
            .into_iter()
            .flatten()
            .flatten();
        for file in found.take(*left).collect::<Vec<_>>() {
            config_file_commands(&file, home, left, out);
        }
    }
}

/// The paths the `Include` lines of an ssh config text name, as written: several to a line,
/// each quoted or not.
fn config_includes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let end = line.find(['=', ' ', '\t']).unwrap_or(line.len());
        let (key, rest) = line.split_at(end);
        if !key.eq_ignore_ascii_case("include") {
            continue;
        }
        let rest = rest.trim_start_matches([' ', '\t']);
        let mut rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        while !rest.is_empty() {
            let (word, after) = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
                None => rest.split_once([' ', '\t']).unwrap_or((rest, "")),
            };
            if !word.is_empty() {
                out.push(word.to_string());
            }
            rest = after.trim_start();
        }
    }
    out
}

/// The command lines of an ssh config text ([`config_commands`]).
fn config_text_commands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if let Some(command) = shell::ssh_setting_command(line) {
            out.push(command.to_string());
            continue;
        }
        // `Match host x exec "cmd"`: the criterion runs its command.
        let lower = line.to_ascii_lowercase();
        if !lower.starts_with("match") {
            continue;
        }
        let Some(at) = lower.find(" exec ").or_else(|| lower.find("\texec ")) else {
            continue;
        };
        let rest = line[at + " exec ".len()..].trim_start();
        let command = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => rest.split_whitespace().next().unwrap_or_default(),
        };
        if !command.is_empty() {
            out.push(command.to_string());
        }
    }
    out
}

/// The verdict on a file-tool write (`file_path`, or a notebook's `notebook_path`) that lands in
/// `~/.ssh` (see the module docs).
pub fn decide_file(
    tool_input: Option<&Value>,
    cwd: &Path,
    _policy: &Policy,
    tier: Tier,
) -> Option<Verdict> {
    let input = tool_input?;
    let path = input
        .get("file_path")
        .or_else(|| input.get("notebook_path"))
        .and_then(Value::as_str)?;
    if path.trim().is_empty() {
        return None;
    }
    let homes = targets::session_homes();
    let expanded = expanded(path, homes.first().map(PathBuf::as_path));
    let raw = targets::absolute(&expanded, Some(cwd))?;
    let mut places: Vec<PathBuf> = std::iter::once(raw.clone()).chain(resolved(&raw)).collect();
    // A file tool's path counts both ways: Claude Code folds `..` as text, while Codex's
    // `apply_patch` opens the path as it is, a `..` after a link stepping back from where the link
    // leads. A file tool makes no link, and `apply_patch` makes a folder that is not there yet as a
    // folder: a `..` after one folds as text.
    let rooted = match Path::new(&expanded).has_root() {
        true => PathBuf::from(&expanded),
        false => cwd.join(&expanded),
    };
    if let Some(real) = crate::localfs::landing(&rooted).into_moved() {
        places.extend(resolved(&real).into_iter().chain([real]));
    }
    places
        .iter()
        .find_map(|file| judge(path, file, Change::Write, &homes, tier))
}

/// The verdict on where a Bash command writes in `~/.ssh` (see the module docs).
pub fn decide_bash(command: &str, cwd: &Path, _policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, concerns) {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let parsed = shell::parse(command);
    let judged = |shown: &str, files: Vec<PathBuf>, change: Change| {
        let mut files = files.iter();
        files.find_map(|file| judge(shown, file, change, &homes, tier))
    };
    let mut found: Option<Verdict> = None;
    let start = Scope::new(&env, home, None, cwd, true);
    let end = targets::walk(&parsed, start, &mut |cmd, streams, scope| {
        if found.is_some() {
            return;
        }
        let mut written = written(cmd).into_iter();
        let mut redirected = streams.iter().flat_map(|s| s.written());
        found = written
            .find_map(|(target, change)| {
                judged(&target.shown(), target.all_files(scope, &homes), change)
            })
            .or_else(|| {
                redirected.find_map(|w| {
                    let files = Target::Path(w.clone()).all_files(scope, &homes);
                    judged(&w.text, files, Change::Write)
                })
            });
    });
    // What a loop, a group or a redirect with no command writes.
    let mut others = parsed.output_files.iter().filter(|f| !parsed.is_claimed(f));
    found
        .or_else(|| {
            others.find_map(|f| {
                let files = Target::Path(Word::spelled(f)).all_files(&end, &homes);
                judged(f, files, Change::Write)
            })
        })
        .or_else(|| {
            code(&parsed).iter().find_map(|code| {
                let written = code_written(code, &homes).into_iter();
                let mut written = written.map(|(shown, file)| (shown, vec![file]));
                written.find_map(|(shown, files)| judged(&shown, files, Change::Write))
            })
        })
}

/// Whether a command of the line that names `.ssh` sees the session's home. After `export
/// HOME=$(mktemp -d)`, `~/.ssh` is no folder of the user's.
pub(crate) fn sees_session_home(command: &str) -> bool {
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let Some(home) = homes.first() else {
        return true;
    };
    let is_home = |scope: &Scope| {
        let texts = scope.texts(&Word::spelled("~"));
        let mut paths = texts
            .iter()
            .filter_map(|t| targets::absolute(&t.text, None));
        paths.any(|path| targets::same(&path, home))
    };
    let mut seen = false;
    let parsed = shell::parse(command);
    let start = Scope::new(&env, Some(home), None, Path::new("/"), true);
    let end = targets::walk(&parsed, start, &mut |cmd, streams, scope| {
        let redirected = streams.iter().flat_map(|s| s.written());
        let mut words = cmd.words.iter().chain(redirected);
        seen |= words.any(|w| w.text.contains(".ssh")) && is_home(scope);
    });
    seen || is_home(&end)
}

/// The verdict on a `change` to `path` (absolute), shown as the command spells it.
fn judge(
    shown: &str,
    path: &Path,
    change: Change,
    homes: &[PathBuf],
    tier: Tier,
) -> Option<Verdict> {
    let exists = || crate::localfs::symlink_metadata(path).is_ok();
    let what = match classify(path, homes)? {
        Kind::Login => "grants a login or runs code at one",
        Kind::Config if change == Change::Remove && exists() => {
            "holds the hosts and keys the user connects with"
        }
        Kind::Other if exists() => "is a key or another file the user connects with",
        _ if tier >= Tier::Medium => "is in `~/.ssh`, where keys and login files live",
        _ => return None,
    };
    Some(Verdict::Deny(format!(
        "safe-ai-skill ssh guard: this changes `{shown}`, which {what}, so an agent may not \
         write it; ask the user to make the change."
    )))
}

/// Where `path` (absolute) sits in `~/.ssh`; `None` outside it and for `known_hosts`.
fn classify(path: &Path, homes: &[PathBuf]) -> Option<Kind> {
    let (_, rest) = targets::split_home(path, homes)?;
    let rest = targets::folded(&rest);
    let inner = rest.strip_prefix(".ssh/")?.trim_end_matches('/');
    if inner.is_empty() || inner.starts_with(OPEN_FILE) {
        return None;
    }
    Some(if LOGIN_FILES.contains(&inner) {
        Kind::Login
    } else if is_config(&rest) {
        Kind::Config
    } else {
        Kind::Other
    })
}

/// Whether the home-relative path `rel` (lowercase) is the ssh client's `config`, or a file in a
/// folder it commonly includes.
pub(crate) fn is_config(rel: &str) -> bool {
    rel == ".ssh/config" || rel.starts_with(".ssh/config.d/") || rel.starts_with(".ssh/conf.d/")
}

/// Settings of the ssh client that name a program, a library or the permission to run one
/// (lowercase).
const PROGRAM_SETTINGS: &[&str] = &[
    "proxycommand",
    "localcommand",
    "permitlocalcommand",
    "knownhostscommand",
    "pkcs11provider",
    "securitykeyprovider",
    "xauthlocation",
];

/// The lines of ssh client configuration `text` that make ssh run a program: a setting that names
/// one ([`PROGRAM_SETTINGS`], unless it is `none`, `no` or `internal`), a `Match … exec`, and an
/// `Include` from outside `~/.ssh`, which may hold any of them.
pub(crate) fn programs(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            let key_end = lower
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(lower.len());
            let (key, value) = lower.split_at(key_end);
            let key = key.trim_matches('"');
            let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            let first = value.trim().trim_matches('"');
            match key {
                "match" => value
                    .split(|c: char| c.is_whitespace() || c == '=')
                    .any(|w| w.trim_matches('"').trim_start_matches('!') == "exec"),
                "include" => value.split_whitespace().any(is_outside),
                _ => {
                    PROGRAM_SETTINGS.contains(&key)
                        && !matches!(first, "" | "none" | "no" | "internal")
                }
            }
        })
        .map(str::to_string)
        .collect()
}

/// Whether a path in an `Include` is outside `~/.ssh`, where a relative one starts.
fn is_outside(path: &str) -> bool {
    let path = path.trim_matches(['"', '\'']);
    let drive = path.as_bytes().get(1) == Some(&b':');
    let rooted = drive || path.starts_with(['/', '\\', '~', '$', '%']);
    path.contains("..") || (rooted && !path.starts_with("~/.ssh/"))
}

/// Whether a command's text names a setting [`programs`] looks for, for a rewrite of a
/// configuration it cannot read.
pub(crate) fn mentions_program(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let mut included = lower.split("include").skip(1).map(|rest| {
        let path = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        path.split_whitespace().next().unwrap_or_default()
    });
    PROGRAM_SETTINGS.iter().any(|k| lower.contains(k))
        || included.any(is_outside)
        || (lower.contains("match") && lower.contains("exec"))
}

/// Whether ssh client configuration that says `before` keeps none of its hosts once it says `after`.
pub(crate) fn loses_hosts(before: &str, after: &str) -> bool {
    let hosts = |text: &str| -> BTreeSet<String> {
        let lines = text.lines().map(|l| l.trim().to_ascii_lowercase());
        let blocks = lines.filter(|l| l.starts_with("host ") || l.starts_with("match "));
        blocks.collect()
    };
    let before = hosts(before);
    !before.is_empty() && before.is_disjoint(&hosts(after))
}

/// A file tool's path with a leading `~` or `$HOME` expanded.
fn expanded(path: &str, home: Option<&Path>) -> String {
    match (path.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.to_string_lossy())
        }
        _ => match (
            ["$HOME", "${HOME}"]
                .iter()
                .find_map(|p| path.strip_prefix(p)),
            home,
        ) {
            (Some(rest), Some(home)) => format!("{}{rest}", home.to_string_lossy()),
            _ => path.to_string(),
        },
    }
}

/// Whether `text`, a command as written or as the parser resolves its words
/// ([`shell::either_spelling`]), may write into `~/.ssh`: it names `.ssh`, or has a word that may
/// reach it through a link (one ending in an [`ssh_name`], a pattern, or one the hook cannot fill
/// in, which counts at its worst).
fn concerns(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let names = [
        ".ssh",
        "authorized_keys",
        "config",
        "id_",
        "environment",
        "/rc",
    ];
    names.iter().any(|needle| lower.contains(needle)) || text.contains(['*', '?', '[', '$', '`'])
}

/// Whether `name`, a path's last part, can name a file in `~/.ssh` that matters: a login file, the
/// client's `config` or a key (`id_…`). A written word that ends in one is also read through the
/// links of its existing part.
fn ssh_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    LOGIN_FILES.contains(&name.as_str()) || name == "config" || name.starts_with("id_")
}

/// Where `rest`, what follows a part of a path that is not there yet (which a link the line makes
/// could lead anywhere), may be at worst: in each home, and for an [`ssh_name`] in each home's
/// `.ssh`.
fn worst(rest: &Path, homes: &[PathBuf]) -> Vec<PathBuf> {
    let named = rest
        .file_name()
        .is_some_and(|name| ssh_name(&name.to_string_lossy()));
    let mut out = Vec::new();
    for home in homes {
        out.push(home.join(rest));
        if named {
            out.push(home.join(".ssh").join(rest));
        }
    }
    out
}

/// `path` with symlinks resolved: the file itself when it exists, else its nearest existing
/// directory with the rest joined.
fn resolved(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = crate::localfs::canonicalize(path) {
        return (real != path).then_some(real);
    }
    let name = path.file_name()?;
    let parent = crate::localfs::canonicalize(path.parent()?).ok()?;
    let real = parent.join(name);
    (real != path).then_some(real)
}

/// The name a file the command does not name may have at worst: one that grants a login.
const WORST_NAME: &str = "authorized_keys";

/// A place a command writes.
enum Target<'a> {
    /// A file path.
    Path(Word),
    /// Files named `names` written into the directory `word` names.
    Into(&'a Word, Vec<String>),
    /// Files the command does not name, written into the directory `word` names: an archive
    /// unpacked, a folder's contents copied or synced. At worst one is [`WORST_NAME`].
    Contents(Word),
}

impl Target<'_> {
    /// The files it names in a command that sees `scope`.
    fn files(&self, scope: &Scope) -> Vec<PathBuf> {
        match self {
            Target::Path(word) => scope.paths(word),
            Target::Into(word, names) => {
                let dirs = scope.paths(word);
                let files = dirs.iter().flat_map(|d| names.iter().map(|n| d.join(n)));
                files.collect()
            }
            Target::Contents(word) => scope
                .paths(word)
                .iter()
                .map(|d| d.join(WORST_NAME))
                .collect(),
        }
    }

    /// [`Target::files`], and where else they may be. A file whose last part is an [`ssh_name`], or
    /// that a pattern matches, is also read through the links of its existing part. Where a `..`
    /// steps back from a name that is not there yet, which a link the line makes could lead
    /// anywhere, the rest after it counts at its worst ([`worst`]); so does a word the hook cannot
    /// fill in ([`unfilled`]).
    fn all_files(&self, scope: &Scope, homes: &[PathBuf]) -> Vec<PathBuf> {
        let (word, names): (&Word, Vec<String>) = match self {
            Target::Path(word) => (word, Vec::new()),
            Target::Into(word, names) => (word, names.clone()),
            Target::Contents(word) => (word, vec![WORST_NAME.to_string()]),
        };
        let names = &names[..];
        let texts = scope.texts(word);
        let pattern = texts.iter().any(|t| t.pattern);
        let mut out = self.files(scope);
        if texts.is_empty() && !matches!(self, Target::Into(..)) {
            out.extend(unfilled(word, names, scope));
        }
        let through: Vec<PathBuf> = out
            .iter()
            .filter(|file| {
                pattern
                    || file
                        .file_name()
                        .is_some_and(|name| ssh_name(&name.to_string_lossy()))
            })
            .filter_map(|file| resolved(file))
            .collect();
        out.extend(through);
        for tail in texts
            .iter()
            .filter_map(|t| t.unplaced(scope.dir.as_deref()))
        {
            let rests: Vec<PathBuf> = match names {
                [] => vec![tail],
                names => names.iter().map(|name| tail.join(name)).collect(),
            };
            out.extend(rests.iter().flat_map(|rest| worst(rest, homes)));
        }
        out
    }

    fn shown(&self) -> String {
        match self {
            Target::Path(word) | Target::Contents(word) => word.text.clone(),
            Target::Into(word, names) => match names.first() {
                Some(n) => format!("{}/{n}", word.text.trim_end_matches('/')),
                None => word.text.clone(),
            },
        }
    }
}

/// Where a written word whose last part the hook cannot fill in (`"$TMPDIR"/sshl/$f`, `$f` from a
/// substitution) may write, at worst: a file named `names` (else [`WORST_NAME`]) in the folder its
/// other parts name, also through that folder's links. A folder that cannot be filled in either
/// (`~` after `export HOME=$(mktemp -d)`) says nothing.
fn unfilled(word: &Word, names: &[String], scope: &Scope) -> Vec<PathBuf> {
    let names: Vec<&str> = match names {
        [] => vec![WORST_NAME],
        names => names.iter().map(String::as_str).collect(),
    };
    let folder = match word.text.rsplit_once('/') {
        Some(("", _)) => Some("/"),
        Some((folder, _)) => Some(folder),
        None => None,
    };
    let dirs: Vec<PathBuf> = match folder {
        Some(folder) => {
            let texts = scope.texts_of(word, folder);
            let rooted = |text: &str| match Path::new(text).has_root() {
                true => Some(PathBuf::from(text)),
                false => scope.dir.as_ref().map(|dir| dir.join(text)),
            };
            texts.iter().filter_map(|t| rooted(&t.text)).collect()
        }
        None => scope.dir.iter().cloned().collect(),
    };
    let mut out = Vec::new();
    for dir in dirs {
        for name in &names {
            let file = dir.join(name);
            out.extend(resolved(&file));
            out.push(file);
        }
    }
    out
}

/// Whether the `tar` command `cmd` unpacks an archive: `-x`, `--extract`, `--get`, or an `x` among
/// the letters of its first word (`xzf`) or of a short option (`-xf`).
fn tar_extracts(cmd: &SimpleCommand) -> bool {
    cmd.words.iter().skip(1).enumerate().any(|(i, w)| {
        let text = w.text.as_str();
        match text.strip_prefix("--") {
            Some(long) => matches!(long, "extract" | "get"),
            None => match text.strip_prefix('-') {
                Some(short) => short.contains('x'),
                None => i == 0 && text.contains('x'),
            },
        }
    })
}

/// Whether the `unzip` command `cmd` unpacks: not when it only lists, tests or shows (`-l`, `-t`,
/// `-v`, `-z`, `-Z`).
fn unzip_extracts(cmd: &SimpleCommand) -> bool {
    !cmd.words
        .iter()
        .skip(1)
        .any(|w| matches!(w.text.as_str(), "-l" | "-t" | "-v" | "-z" | "-Z"))
}

/// The folder the unpacking command `cmd` writes into when `unpacks`: the value of one of `flags`
/// (`-C dir`, `--directory=dir`, `-Cdir`), else the folder it runs in.
fn unpacked_into(cmd: &SimpleCommand, flags: &[&str], unpacks: bool) -> Option<Word> {
    if !unpacks {
        return None;
    }
    for (i, w) in cmd.words.iter().enumerate() {
        for flag in flags {
            if w.text == *flag {
                return cmd.words.get(i + 1).cloned();
            }
            if let Some(value) = w.text.strip_prefix(&format!("{flag}=")) {
                return Some(Word::spelled(value));
            }
            let short = flag.len() == 2 && !w.text.starts_with("--");
            if short && w.text.len() > 2 && w.text.starts_with(flag) {
                return Some(Word::spelled(&w.text[2..]));
            }
        }
    }
    Some(Word::spelled("."))
}

/// Flags that take the next word as their value, by program.
fn value_flags(program: &str) -> &'static [&'static str] {
    match program {
        "cp" | "mv" | "ln" | "install" => &[
            "-t",
            "--target-directory",
            "-S",
            "--suffix",
            "-m",
            "--mode",
            "-o",
            "--owner",
            "-g",
            "--group",
        ],
        "rsync" => &[
            "-e",
            "--rsh",
            "-f",
            "--filter",
            "--exclude",
            "--include",
            "--exclude-from",
            "--include-from",
            "--files-from",
            "-T",
            "--temp-dir",
            "--partial-dir",
            "--backup-dir",
            "--suffix",
            "--log-file",
            "--port",
            "--chmod",
            "--chown",
            "--rsync-path",
            "-B",
            "--block-size",
            "--timeout",
            "--bwlimit",
            "--compare-dest",
            "--copy-dest",
            "--link-dest",
            "--password-file",
        ],
        "scp" => &["-i", "-F", "-o", "-P", "-c", "-l", "-S", "-J"],
        "truncate" => &["-s", "--size", "-r", "--reference"],
        "shred" => &["-n", "--iterations", "-s", "--size", "--random-source"],
        "sed" => &["-e", "--expression", "-f", "--file", "-l", "--line-length"],
        "perl" | "ruby" => &["-e", "-E", "-I", "-M", "-m", "-r"],
        "curl" => &[
            "-o",
            "--output",
            "--output-dir",
            "-d",
            "--data",
            "-H",
            "--header",
            "-u",
            "-X",
        ],
        "wget" => &[
            "-O",
            "--output-document",
            "-P",
            "--directory-prefix",
            "-o",
            "-a",
        ],
        "aria2c" => &["-o", "--out", "-d", "--dir"],
        "tee" => &["--output-error"],
        "ssh-keygen" => &[
            "-f", "-t", "-b", "-C", "-N", "-P", "-a", "-Z", "-O", "-n", "-I", "-V", "-z", "-s",
            "-m",
        ],
        _ => &[],
    }
}

/// The program `cmd` runs, with a GNU `g` prefix (`gsed`, `gcp`) dropped for the programs here.
fn program_of(cmd: &SimpleCommand) -> String {
    let program = cmd.program();
    match program.strip_prefix('g') {
        Some(rest)
            if matches!(
                rest,
                "cp" | "mv"
                    | "ln"
                    | "install"
                    | "rm"
                    | "dd"
                    | "tee"
                    | "truncate"
                    | "shred"
                    | "sed"
                    | "unlink"
            ) =>
        {
            rest.to_string()
        }
        _ => program,
    }
}

/// The non-flag words of `cmd` after the program, skipping the values of `program`'s value
/// flags; and the flag words.
fn operands<'a>(cmd: &'a SimpleCommand, program: &str) -> (Vec<&'a Word>, Vec<&'a Word>) {
    let takes_value = value_flags(program);
    let mut ops = Vec::new();
    let mut flags = Vec::new();
    let mut words = cmd.words.iter().skip(1);
    let mut after_dd = false;
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if word.dynamic && text == "$XARGS" {
            continue;
        }
        if after_dd || !text.starts_with('-') || text == "-" {
            ops.push(word);
            continue;
        }
        if text == "--" {
            after_dd = true;
            continue;
        }
        flags.push(word);
        if takes_value.contains(&text) {
            if let Some(value) = words.next() {
                flags.push(value);
            }
        }
    }
    (ops, flags)
}

/// The value of flag `name` (`-o X`, `--output X`, `--output=X`, `-oX`) in `cmd`.
fn flag_value(cmd: &SimpleCommand, names: &[&str]) -> Option<String> {
    let words: Vec<&Word> = cmd.words.iter().collect();
    for (i, word) in words.iter().enumerate() {
        let text = word.text.as_str();
        for name in names {
            if text == *name {
                return words.get(i + 1).map(|w| w.text.clone());
            }
            if let Some(v) = text.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
            if name.len() == 2 && !name.starts_with("--") {
                if let Some(v) = text.strip_prefix(name).filter(|v| !v.is_empty()) {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Where `cmd` writes (see the module docs), and what it does there.
fn written(cmd: &SimpleCommand) -> Vec<(Target<'_>, Change)> {
    let program = program_of(cmd);
    let (ops, flags) = operands(cmd, &program);
    let has_flag = |pred: &dyn Fn(&str) -> bool| flags.iter().any(|w| pred(&w.text));
    let path = |w: &Word| Target::Path(w.clone());
    if matches!(
        program.as_str(),
        "truncate" | "rm" | "unlink" | "shred" | "srm"
    ) {
        return ops.iter().map(|w| (path(w), Change::Remove)).collect();
    }
    let mut out: Vec<Target> = Vec::new();
    let mut moved: Vec<Target> = Vec::new();
    match program.as_str() {
        "tee" | "sponge" => {
            out.extend(ops.iter().map(|w| path(w)));
        }
        "vi" | "vim" | "nvim" | "nano" | "pico" | "emacs" | "ed" | "ex" | "micro" | "kak"
        | "hx" | "joe" | "mcedit" => {
            out.extend(ops.iter().map(|w| path(w)));
        }
        "sed" => {
            if has_flag(&|t| {
                t.starts_with("--in-place")
                    || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i'))
            }) {
                out.extend(ops.iter().map(|w| path(w)));
            }
        }
        "perl" | "ruby" => {
            if has_flag(&|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i')) {
                out.extend(ops.iter().map(|w| path(w)));
            }
        }
        "dd" => {
            for w in &ops {
                if let Some(v) = w.text.strip_prefix("of=") {
                    out.push(Target::Path(Word::spelled(v)));
                }
            }
        }
        "cp" | "mv" | "install" | "ln" | "rsync" | "ditto" | "scp" => {
            if program == "install" && has_flag(&|t| t == "-d" || t == "--directory") {
                return Vec::new();
            }
            let local: Vec<&Word> = ops
                .iter()
                .copied()
                .filter(|w| !matches!(program.as_str(), "scp" | "rsync") || !remote(&w.text))
                .collect();
            let names = |words: &[&Word]| -> Vec<String> {
                words
                    .iter()
                    .filter_map(|w| {
                        Path::new(w.text.trim_end_matches('/'))
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                    })
                    .collect()
            };
            // What `ditto` copies, and a source spelled with a trailing `/` (`rsync`, BSD `cp`),
            // is a folder's contents, whose names the line does not give.
            let contents = |sources: &[&Word]| {
                program == "ditto"
                    || (matches!(program.as_str(), "rsync" | "cp")
                        && sources.iter().any(|w| w.text.ends_with('/')))
            };
            if let Some(dir) = cmd.words.iter().enumerate().find_map(|(i, w)| {
                if w.text == "-t" || w.text == "--target-directory" {
                    cmd.words.get(i + 1)
                } else {
                    None
                }
            }) {
                out.push(Target::Into(dir, names(&local)));
                if contents(&local) {
                    out.push(Target::Contents(dir.clone()));
                }
            } else if let Some((dest, sources)) = local.split_last() {
                if !sources.is_empty() || program == "ln" {
                    out.push(path(dest));
                    out.push(Target::Into(dest, names(sources)));
                }
                if !sources.is_empty() && contents(sources) {
                    out.push(Target::Contents((*dest).clone()));
                }
                if program == "mv" {
                    moved.extend(sources.iter().map(|w| path(w)));
                }
            }
        }
        "tar" | "gtar" | "bsdtar" => {
            if let Some(dir) = unpacked_into(cmd, &["-C", "--directory"], tar_extracts(cmd)) {
                out.push(Target::Contents(dir));
            }
        }
        "unzip" => {
            if let Some(dir) = unpacked_into(cmd, &["-d"], unzip_extracts(cmd)) {
                out.push(Target::Contents(dir));
            }
        }
        "curl" => {
            if let Some(v) = flag_value(cmd, &["-o", "--output"]) {
                out.push(Target::Path(Word::spelled(&v)));
            }
            if let Some(dir) = dir_flag(cmd, &["--output-dir"]) {
                out.push(Target::Into(dir, vec!["download".into()]));
            }
        }
        "wget" => {
            if let Some(v) = flag_value(cmd, &["-O", "--output-document"]) {
                out.push(Target::Path(Word::spelled(&v)));
            }
            if let Some(dir) = dir_flag(cmd, &["-P", "--directory-prefix"]) {
                out.push(Target::Into(dir, vec!["download".into()]));
            }
        }
        "aria2c" => {
            if let Some(v) = flag_value(cmd, &["-o", "--out"]) {
                out.push(Target::Path(Word::spelled(&v)));
            }
            if let Some(dir) = dir_flag(cmd, &["-d", "--dir"]) {
                out.push(Target::Into(dir, vec!["download".into()]));
            }
        }
        // An account's data, which `solana` dumps into a file it names.
        "solana" => {
            let files = crate::gates::bash::solana_written(cmd);
            out.extend(files.into_iter().map(|(_, w)| Target::Path(w)));
        }
        "ssh-keygen" => {
            let reads = ["-y", "-l", "-F", "-R", "-H", "-r", "-e", "-i", "-B", "-Q"];
            if !has_flag(&|t| reads.contains(&t)) {
                if let Some(v) = flag_value(cmd, &["-f"]) {
                    out.push(Target::Path(Word::spelled(&format!("{v}.pub"))));
                    out.push(Target::Path(Word::spelled(&v)));
                }
            }
        }
        _ => {}
    }
    let written = out.into_iter().map(|t| (t, Change::Write));
    written
        .chain(moved.into_iter().map(|t| (t, Change::Remove)))
        .collect()
}

/// The word after a directory flag (`-P DIR`).
fn dir_flag<'a>(cmd: &'a SimpleCommand, names: &[&str]) -> Option<&'a Word> {
    cmd.words
        .iter()
        .enumerate()
        .find_map(|(i, w)| {
            names
                .contains(&w.text.as_str())
                .then(|| cmd.words.get(i + 1))
        })
        .flatten()
}

/// `host:path` or `user@host:path` (not a local path holding a colon after a slash).
fn remote(text: &str) -> bool {
    match text.split_once(':') {
        Some((host, _)) => !host.is_empty() && !host.contains('/'),
        None => false,
    }
}

/// The interpreter code of a command line: what `-c` and `-e` carry, and what standard input
/// feeds.
fn code(parsed: &shell::Parsed) -> Vec<&str> {
    let mut out: Vec<&str> = parsed.stdin_code.iter().map(String::as_str).collect();
    for cmd in &parsed.commands {
        let Some(at) = shell::interpreter_at(&cmd.words) else {
            continue;
        };
        out.extend(
            cmd.words
                .iter()
                .skip(at + 1)
                .map(|w| w.text.as_str())
                .filter(|t| names_ssh(t)),
        );
    }
    out
}

/// Whether `code` names `.ssh` or an [`ssh_name`] a link may lead into it.
fn names_ssh(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    let names = [
        ".ssh",
        "authorized_keys",
        "id_",
        "environment",
        "config",
        "/rc",
    ];
    names.iter().any(|name| lower.contains(name))
}

/// `quoted`, a path in code, with a leading `~/`, `$HOME` or temporary-folder variable filled in.
fn filled(quoted: &str, home: &Path) -> PathBuf {
    let temp = std::env::var("TMPDIR").ok();
    let vars = [
        ("~/", Some(home.to_string_lossy().into_owned() + "/")),
        ("${HOME}", Some(home.to_string_lossy().into_owned())),
        ("$HOME", Some(home.to_string_lossy().into_owned())),
        ("${TMPDIR}", temp.clone()),
        ("$TMPDIR", temp),
    ];
    for (var, value) in vars {
        if let (Some(rest), Some(value)) = (quoted.strip_prefix(var), value) {
            return PathBuf::from(format!("{value}{rest}"));
        }
    }
    PathBuf::from(quoted)
}

/// The files in `~/.ssh` that `code` gives a call that writes, as it spells them.
fn code_written(code: &str, homes: &[PathBuf]) -> Vec<(String, PathBuf)> {
    if !names_ssh(code) {
        return Vec::new();
    }
    let home = homes
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/home/user"));
    let joined = names_home(code);
    let file = |quoted: &str| -> Option<PathBuf> {
        let Some(at) = quoted.find(".ssh/") else {
            // A file with an ssh name through a link to `~/.ssh`, as the shell fills in its
            // variables before the code runs.
            let name = Path::new(quoted)
                .file_name()?
                .to_string_lossy()
                .into_owned();
            let real = resolved(&filled(quoted, &home)).filter(|_| ssh_name(&name))?;
            return classify(&real, homes).map(|_| real);
        };
        let (before, rest) = quoted.split_at(at);
        // `'~/.ssh/x'`, and what the code puts behind the home: `homedir() + '/.ssh/x'`,
        // `f'{home}/.ssh/x'`.
        let path = match before {
            "~/" => home.join(rest),
            "" | "/" if joined => home.join(rest),
            _ if joined && before.ends_with("}/") => home.join(rest),
            _ => PathBuf::from(quoted),
        };
        classify(&path, homes).map(|_| path)
    };
    codeuse::taken(code, &|quoted| file(quoted).is_some())
        .into_iter()
        .filter(|(_, call)| writes(call))
        .filter_map(|(quoted, _)| file(&quoted).map(|path| (quoted, path)))
        .collect()
}

/// Calls that write, move or remove the file they are given, and what each is made on; none when that
/// does not matter (lowercase).
const WRITERS: &[(&str, &[&str])] = &[
    ("writefile", &[]),
    ("writefilesync", &[]),
    ("appendfile", &[]),
    ("appendfilesync", &[]),
    ("createwritestream", &[]),
    ("file_put_contents", &[]),
    ("unlink", &[]),
    ("unlinksync", &[]),
    ("rmsync", &[]),
    ("renamesync", &[]),
    ("truncatesync", &[]),
    ("truncate", &["os", "fs", "file"]),
    ("write_text", &["path"]),
    ("write_bytes", &["path"]),
    ("touch", &["path"]),
    ("replace", &["os", "path"]),
    (
        "rename",
        &["", "os", "fs", "fsp", "promises", "file", "path"],
    ),
    ("remove", &["", "os"]),
    ("rm", &["", "fs", "fsp", "promises", "fileutils"]),
    ("rm_f", &["fileutils"]),
    ("move", &["", "shutil"]),
    ("mv", &["", "fileutils"]),
    ("delete", &["file"]),
    ("write", &["file", "io"]),
    ("binwrite", &["file", "io"]),
];

/// Calls whose second argument is the file they write (lowercase).
const COPIERS: &[&str] = &[
    "copy",
    "copy2",
    "copyfile",
    "copyfilesync",
    "cp",
    "cpsync",
    "symlink",
    "symlinksync",
    "link",
    "linksync",
];

/// Whether `call` writes, moves or removes the file it takes.
fn writes(call: &Call) -> bool {
    if call.name.ends_with("open") {
        return opens_to_write(&call.arguments);
    }
    let named = WRITERS.iter().any(|(name, receivers)| {
        call.name == *name && (receivers.is_empty() || receivers.contains(&call.receiver.as_str()))
    });
    named || (call.argument > 0 && COPIERS.contains(&call.name.as_str()))
}

/// Whether the `arguments` of an `open` hold a mode that writes.
fn opens_to_write(arguments: &str) -> bool {
    let mut modes = arguments.split(['\'', '"', '`']).map(str::trim);
    modes.any(|mode| {
        mode.starts_with('>')
            || mode.starts_with("+<")
            || (mode.len() <= 4
                && mode.chars().all(|c| "rwaxbtu+".contains(c))
                && mode.chars().any(|c| "wax+".contains(c)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Vec<PathBuf> {
        vec![PathBuf::from("/home/u")]
    }

    #[test]
    fn files_by_kind() {
        let h = homes();
        let kind = |p: &str| classify(Path::new(p), &h);
        assert_eq!(kind("/home/u/.ssh/authorized_keys"), Some(Kind::Login));
        assert_eq!(kind("/home/u/.ssh/Config"), Some(Kind::Config));
        assert_eq!(kind("/home/u/.ssh/config.d/work"), Some(Kind::Config));
        assert_eq!(kind("/root/.ssh/rc"), Some(Kind::Login));
        assert_eq!(kind("/Users/v/.ssh/environment"), Some(Kind::Login));
        assert_eq!(kind("/home/u/.ssh/id_ed25519"), Some(Kind::Other));
        assert_eq!(kind("/home/u/.ssh/id_ed25519.pub"), Some(Kind::Other));
        for none in [
            "/home/u/.ssh/known_hosts",
            "/home/u/.ssh/known_hosts.old",
            "/home/u/.ssh",
            "/srv/proj/.ssh/config",
            "/home/u/proj/.ssh/config",
        ] {
            assert_eq!(kind(none), None, "{none}");
        }
    }

    #[test]
    fn a_login_file_is_denied_at_every_tier_and_a_new_file_from_medium() {
        let h = homes();
        let deny = |p: &str, change: Change, tier: Tier| {
            judge(p, Path::new(p), change, &h, tier).is_some()
        };
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
            let strict = tier >= Tier::Medium;
            let auth = "/home/u/.ssh/authorized_keys";
            assert!(deny(auth, Change::Write, tier) && deny(auth, Change::Remove, tier));
            // `/home/u` does not exist: a key made there, a first `config`.
            for new in ["/home/u/.ssh/id_work", "/home/u/.ssh/config"] {
                assert_eq!(deny(new, Change::Write, tier), strict, "{new}");
            }
            assert!(!deny("/home/u/.ssh/known_hosts", Change::Write, tier));
        }
    }

    #[test]
    fn settings_that_run_a_program() {
        for text in [
            "Host x\n  ProxyCommand nc %h %p\n",
            "proxycommand=nc %h %p",
            "ProxyCommand = \"nc %h %p\"",
            "Host *\n\tLocalCommand /tmp/x\n",
            "PermitLocalCommand yes",
            "Match host a exec \"touch /tmp/x\"",
            "Match !exec \"x\" host a",
            "KnownHostsCommand /tmp/x",
            "PKCS11Provider /tmp/x.so",
            "Include /tmp/x",
            "Include ~/Developer/app/ssh_config",
            "Include ../../tmp/x",
            "Include C:/Users/me/ssh_config",
            r"Include \\host\share\ssh_config",
        ] {
            assert_eq!(programs(text).len(), 1, "{text}");
            assert!(mentions_program(text), "{text}");
        }
        for text in [
            "",
            "# ProxyCommand nc %h %p",
            "Host gh-work\n  HostName github.com\n  User git\n  IdentityFile ~/.ssh/id_work\n",
            "Host *\n  AddKeysToAgent yes\n  UseKeychain yes\n  ServerAliveInterval 60\n",
            "Host a\n  ProxyJump bastion\n  ProxyCommand none\n",
            "PermitLocalCommand no",
            "Match host a user b",
            "Include config.d/*",
            "Include ~/.ssh/config.d/*",
        ] {
            assert!(programs(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn hosts_that_a_rewrite_drops() {
        let before = "Host a\n  User x\nHost b c\n";
        assert!(loses_hosts(before, ""));
        assert!(loses_hosts(before, "Host new\n"));
        assert!(!loses_hosts(before, "Host a\n"));
        assert!(!loses_hosts(before, "# x\nhost b c\n  User y\n"));
        assert!(!loses_hosts("# nothing\n", "Host new\n"));
        assert!(!mentions_program("sed -i '1i Include config.d/*' f"));
        assert!(mentions_program("sed -i '1i Include /tmp/x' f"));
    }

    #[test]
    fn write_positions() {
        let parsed = shell::parse("cp -t ~/.ssh a b && mv x ~/.ssh/config && dd of=/y");
        let shown: Vec<(String, Change)> = parsed
            .commands
            .iter()
            .flat_map(written)
            .map(|(t, change)| (t.shown(), change))
            .collect();
        for (file, change) in [
            ("~/.ssh/a", Change::Write),
            ("~/.ssh/config", Change::Write),
            ("x", Change::Remove),
            ("/y", Change::Write),
        ] {
            assert!(shown.contains(&(file.to_string(), change)), "{shown:?}");
        }
        assert_eq!(parsed.commands[0].program(), "cp");
    }

    #[test]
    fn code_that_writes() {
        let h = homes();
        let files = |code: &str| code_written(code, &h).len();
        for code in [
            "open('/home/u/.ssh/config','a').write('x')",
            "open(os.path.expanduser('~/.ssh/authorized_keys'), 'a').write(k)",
            "fs.appendFileSync(os.homedir()+'/.ssh/authorized_keys','k')",
            "fs.appendFileSync(path.join(os.homedir(), '.ssh/authorized_keys'), 'k')",
            "fs.writeFileSync(`${os.homedir()}/.ssh/rc`, 'x')",
            "Path('~/.ssh/rc').expanduser().write_text('x')",
            "p = os.path.expanduser('~/.ssh/authorized_keys')\nwith open(p, 'a') as f:\n    f.write(k)",
            "shutil.copy('k.pub', '/home/u/.ssh/authorized_keys')",
            "os.remove('/home/u/.ssh/id_rsa')",
            "File.write(File.expand_path('~/.ssh/rc'), 'x')",
        ] {
            assert!(files(code) > 0, "{code}");
        }
        for code in [
            "print(open('/home/u/.ssh/config').read())",
            "open('/home/u/.ssh/known_hosts','a').write('x')",
            "open('out','w').write(open(os.path.expanduser('~/.ssh/id_rsa.pub')).read())",
            "shutil.copy('/home/u/.ssh/config', '/tmp/x')",
            "p = 'tests/a.rs'\ns = open(p).read() + \"cat '~/.ssh/authorized_keys'\"\nopen(p, 'w').write(s)",
            "rows.append('~/.ssh/authorized_keys')\nopen('f', 'w').write(str(rows))",
            "s = '''\nopen('/home/u/.ssh/rc', 'w')\n'''\nopen('f', 'w').write(s)",
        ] {
            assert_eq!(files(code), 0, "{code}");
        }
    }
}

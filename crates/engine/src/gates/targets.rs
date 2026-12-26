//! Shell words as filesystem paths, for the gates that judge where a command writes, reads or
//! deletes ([`crate::gates::sshdir`], [`crate::gates::history`], [`crate::gates::wipe`]).
//!
//! [`walk`] takes a command line in the order it runs ([`Step`]) and shows each command with the
//! [`Scope`] it runs in: its directory (`cd`, `pushd` and `popd` followed, a subshell's moves gone
//! with it) and the variables the line gave by then. A word is expanded as the agent's shell would, as
//! far as the hook can know it: brace groups, a leading `~` or `~user`, variables of the line and of
//! the hook's own environment, the `${V:-w}` family, `$(pwd)` and `$(git rev-parse
//! --show-toplevel)`. It may stand for several texts ([`Text`]: the words of a `for`), or for none
//! when something in it cannot be known (another command substitution, a positional or `read`
//! variable, `${V:?}`). A named variable that nothing sets reads as empty, as in the shell, and the
//! text lists it, unless a command tested it or sourced a file first. A process the line starts
//! (`sh -c`) sees only what is exported.
//!
//! Relative paths join the directory, and `.` folds. A path is read as its text folds and as the
//! kernel takes it ([`readings`]): a `..` after a link steps back from where the link leads, so
//! `$TMPDIR/l/..` is also the home's folder when `l` links into the home, and the stricter verdict
//! counts. Before a folder, `..` lands in the same folder either way. After a name that is not
//! there yet, where it leads is not known ([`Text::unplaced`]): a link the line makes there may
//! point anywhere. `cd` keeps the shell's logical directory unless it is `cd -P`. On Windows, where
//! Claude Code runs Git Bash, `..` folds lexically, `/c/x` is `C:/x` and `/tmp` the temporary
//! folder ([`native`]).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use crate::context::shell::{self, Parsed, SimpleCommand, Step, Streams, Word};
use crate::gates::bash::dynamic_script;
use crate::gates::secretpath;
use crate::gates::tamper::TEMP_ROOTS;
use crate::gates::trusted::{may_rebind, trusted_name};
use crate::localfs::Landing;

/// Variables the shell sets itself: never empty, but their value is not the hook's to know. `_` also
/// stands in a script for what a substitution prints when the line does not say
/// ([`shell::Parsed::opaque_shell_scripts`]).
const SHELL_SET: &[&str] = &[
    "_",
    "RANDOM",
    "LINENO",
    "SECONDS",
    "PPID",
    "UID",
    "EUID",
    "SHLVL",
    "BASHPID",
    "EPOCHSECONDS",
    "EPOCHREALTIME",
    "HOSTNAME",
    "HOSTTYPE",
    "OSTYPE",
    "MACHTYPE",
    "REPLY",
    "OPTARG",
    "OPTIND",
    "PIPESTATUS",
    "BASH_SOURCE",
    "FUNCNAME",
    "BASH_REMATCH",
    "COLUMNS",
    "LINES",
    UNKNOWN,
];

/// Stands in a script for what the hook cannot know.
const UNKNOWN: &str = "SAS_UNKNOWN";

/// Most nested `${…:-…}` defaults and scripts inside scripts followed.
const MAX_DEPTH: usize = 8;

/// Most texts one word stands for.
const MAX_TEXTS: usize = 64;

/// Longest text whose expansions are made: a script in a variable, not a path, which is far shorter.
const MAX_TEXT: usize = 32 * 1024;

/// Most scripts made of expansions (`sh -c "…$D…"`) read in one line.
const MAX_SCRIPTS: usize = 32;

/// Most directory entries looked at for one pattern.
const MAX_ENTRIES: usize = 4096;

/// A text a word or a variable stands for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Text {
    pub(crate) text: String,
    /// The shell expands it to the files it matches.
    pub(crate) pattern: bool,
    /// The variables in it that read as empty because nothing sets them.
    pub(crate) empty: Vec<String>,
}

impl Text {
    fn of(text: &str) -> Text {
        Text {
            text: text.to_string(),
            ..Text::default()
        }
    }

    fn then(&self, next: &Text) -> Text {
        Text {
            text: format!("{}{}", self.text, next.text),
            pattern: self.pattern || next.pattern,
            empty: [&self.empty[..], &next.empty[..]].concat(),
        }
    }

    /// The paths it names for a command running in `dir`: as its text folds and, where a `..`
    /// follows a link, where the kernel takes it ([`readings`]); a pattern's matches either way.
    pub(crate) fn paths(&self, dir: Option<&Path>) -> Vec<PathBuf> {
        match self.pattern {
            true => matches(&self.text, dir),
            false => readings(&self.text, dir),
        }
    }

    /// Where it lands for a command running in `dir` when a `..` in it follows a part that is not
    /// there or cannot be looked up ([`crate::localfs::Landing::Unknown`]): the rest after that
    /// `..`, which may be anywhere a link the line makes leads. In a pattern only the part before
    /// its first wildcard counts; a `..` after a wildcard steps back from each match. A guard takes
    /// it only where the line could make a link, or past what the kernel takes
    /// ([`Scope::unplaced`]).
    pub(crate) fn unplaced(&self, dir: Option<&Path>) -> Option<PathBuf> {
        self.unplaced_of(dir).map(|(tail, _)| tail)
    }

    /// [`Text::unplaced`], and whether the path is past what the kernel takes in one lookup
    /// ([`crate::localfs::Landed::over_cap`]).
    pub(crate) fn unplaced_of(&self, dir: Option<&Path>) -> Option<(PathBuf, bool)> {
        let text = match self.pattern {
            true => literal_part(&self.text),
            false => self.text.as_str(),
        };
        if !names_parent(text) {
            return None;
        }
        let rest = self.text[text.len()..].trim_start_matches('/');
        let path = rooted(text, dir)?;
        let landed = crate::localfs::landing_of(&path);
        if landed.landing.is_unknown() && there_in_a_temp(&path, &landed) {
            return None;
        }
        match landed.landing {
            Landing::Unknown { tail } if rest.is_empty() => Some((tail, landed.over_cap)),
            Landing::Unknown { tail } => Some((tail.join(rest), landed.over_cap)),
            _ => None,
        }
    }

    /// Every part of it, for a command running in `dir`, that is not there now (or cannot be looked
    /// up, a link to what is not there yet included) and that the path goes on through: the first
    /// such part and each one after it.
    fn missing_parts(&self, dir: Option<&Path>) -> Vec<PathBuf> {
        let literal = match self.pattern {
            true => literal_part(&self.text),
            false => self.text.as_str(),
        };
        let goes_on = literal.len() < self.text.len() || self.text.ends_with('/');
        let readings = match literal {
            "" => dir.map(|dir| vec![dir.to_path_buf()]).unwrap_or_default(),
            _ => readings(literal, dir),
        };
        let mut parts = Vec::new();
        for path in &readings {
            let Some((first, _)) = first_missing(path) else {
                continue;
            };
            let mut on: Vec<&Path> = path
                .ancestors()
                .take_while(|part| part.starts_with(&first))
                .collect();
            on.reverse();
            if !goes_on {
                // The last part is removed itself, a link included.
                on.pop();
            }
            parts.extend(on.into_iter().map(Path::to_path_buf));
        }
        parts
    }
}

impl Text {
    /// The first part of it, for a command running in `dir`, that the line may make or re-point
    /// and that the path goes on through ([`LineLinks`]): one that is not there now where the line
    /// may make a link ([`Text::missing_parts`]); one the line makes or re-points a link at, there
    /// now or not, a `..` after it included; or, in a pattern, a wildcard part with more after it
    /// that could match such a name, or any name where the line makes links where it does not say.
    /// `None` on a line that makes no links.
    pub(crate) fn made_part(&self, dir: Option<&Path>, links: &LineLinks) -> Option<PathBuf> {
        if !links.makes {
            return None;
        }
        // A part not there now may be a link where the line makes links it does not place, where it
        // names one, inside a folder it fills, or where a link to what is not there yet leads; a
        // folder it makes is none.
        let may_link = |part: &PathBuf| {
            links.anywhere
                || links.made.contains(part)
                || links
                    .within
                    .iter()
                    .any(|w| part.starts_with(w) && part != w)
                || crate::localfs::symlink_metadata(part).is_ok_and(|m| m.file_type().is_symlink())
        };
        self.missing_parts(dir)
            .into_iter()
            .find(may_link)
            .or_else(|| self.re_pointed_part(dir, links))
    }

    /// The part [`Text::made_part`] finds that is there now: a link the line re-points, or a
    /// wildcard part that may match a link it makes.
    fn re_pointed_part(&self, dir: Option<&Path>, links: &LineLinks) -> Option<PathBuf> {
        let path = rooted(&self.text, dir)?;
        let parts: Vec<Component> = path.components().collect();
        let goes_on = self.text.ends_with('/');
        let mut at = PathBuf::new();
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len() && !goes_on;
            let name = match part {
                Component::ParentDir => {
                    at.pop();
                    continue;
                }
                Component::CurDir => continue,
                Component::Normal(name) => name.to_string_lossy(),
                other => {
                    at.push(other.as_os_str());
                    continue;
                }
            };
            if self.pattern && is_pattern(&name) {
                // A last part a pattern matches is removed itself, a link included.
                if last {
                    return None;
                }
                if links.anywhere {
                    return Some(at.join(name.as_ref()));
                }
                let pattern = glob::Pattern::new(&name).ok()?;
                let matches = |made: &&PathBuf| {
                    made.parent() == Some(at.as_path())
                        && made
                            .file_name()
                            .is_some_and(|n| pattern.matches(&n.to_string_lossy()))
                };
                return links.made.iter().find(matches).cloned();
            }
            at.push(name.as_ref());
            if !last && links.made.contains(&at) {
                return Some(at);
            }
        }
        None
    }
}

/// The first part of the absolute `path` that is not there (or cannot be looked up), a link to what
/// is not there yet included, and whether it is the last part. A part in one of the folders
/// `$TMPDIR` may name is there when it is there in any of them: the line runs in one of them.
fn first_missing(path: &Path) -> Option<(PathBuf, bool)> {
    first_missing_in(path, &temp_spellings(&temp_folders()))
}

/// [`first_missing`] with the temporary folders `temps` ([`temp_spellings`]).
fn first_missing_in(path: &Path, temps: &[PathBuf]) -> Option<(PathBuf, bool)> {
    let mut at = PathBuf::new();
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        let missing = || !crate::localfs::exists(&at) && !there_elsewhere(&at, temps);
        if matches!(part, Component::Normal(_)) && missing() {
            return Some((at, parts.peek().is_none()));
        }
    }
    None
}

/// The temporary folders `folders` as given and resolved, each once.
fn temp_spellings(folders: &[PathBuf]) -> Vec<PathBuf> {
    let mut spellings: Vec<PathBuf> = Vec::new();
    for folder in folders {
        let resolved = crate::localfs::canonicalize(folder).ok();
        for spelled in std::iter::once(folder.clone()).chain(resolved) {
            if !spellings.contains(&spelled) {
                spellings.push(spelled);
            }
        }
    }
    spellings
}

/// Whether `path`, below one of the temporary folders `temps`, is there below another.
fn there_elsewhere(path: &Path, temps: &[PathBuf]) -> bool {
    let Some(rel) = temps.iter().find_map(|t| path.strip_prefix(t).ok()) else {
        return false;
    };
    if rel.as_os_str().is_empty() {
        return false;
    }
    let other = |t: &&PathBuf| !path.starts_with(t);
    temps
        .iter()
        .filter(other)
        .any(|t| crate::localfs::exists(t.join(rel)))
}

/// Whether each `..` in the absolute `path` steps back from a part that is there, below one of the
/// temporary folders `temps` in any of them: a `..` the walk could not take for want of a part only
/// one of them lacks then folds as text.
fn steps_back_from_parts_there(path: &Path, temps: &[PathBuf]) -> bool {
    let mut at = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                if !crate::localfs::exists(&at) && !there_elsewhere(&at, temps) {
                    return false;
                }
                at.pop();
            }
            Component::CurDir => {}
            other => at.push(other.as_os_str()),
        }
    }
    true
}

/// Whether an Unknown landing of `path` (`landed`) is only a part one temporary folder lacks and
/// another holds: it then folds as text.
fn there_in_a_temp(path: &Path, landed: &crate::localfs::Landed) -> bool {
    !landed.over_cap
        && landed.pointed.is_none()
        && steps_back_from_parts_there(path, &temp_spellings(&temp_folders()))
}

/// Every text of `first` followed by every one of `second`; none when they get too long.
fn joined(first: &[Text], second: &[Text]) -> Vec<Text> {
    let longest = |texts: &[Text]| texts.iter().map(|t| t.text.len()).max().unwrap_or(0);
    let count = first.len().saturating_mul(second.len()).min(MAX_TEXTS);
    if count.saturating_mul(longest(first) + longest(second)) > MAX_TEXT {
        return Vec::new();
    }
    let pairs = first
        .iter()
        .flat_map(|a| second.iter().map(move |b| a.then(b)));
    pairs.take(MAX_TEXTS).collect()
}

/// What a variable holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Set(Vec<Text>),
    /// Nothing sets it.
    Unset,
    /// Something may, to what the hook cannot know.
    Unknown,
}

#[derive(Debug, Clone)]
struct Variable {
    value: Value,
    exported: bool,
}

/// What a command of a line sees.
#[derive(Clone)]
pub(crate) struct Scope<'a> {
    env: &'a dyn Fn(&str) -> Option<String>,
    /// The project root, which `$(git rev-parse --show-toplevel)` prints.
    root: Option<PathBuf>,
    /// The directory it runs in, as the shell spells it (`$PWD`); `None` when that cannot be known.
    pub(crate) dir: Option<PathBuf>,
    /// Where that directory is for the system, when a `cd` through a link put it elsewhere
    /// ([`Physical`]).
    physical: Physical,
    /// Where `cd -` goes, with its [`Physical`].
    left: Option<PathBuf>,
    left_physical: Physical,
    /// Where `popd` goes, the next one last, each with its [`Physical`].
    pushed: Vec<(Option<PathBuf>, Physical)>,
    /// The last `cd` went into a folder a substitution names that the hook cannot work out
    /// ([`Scope::in_unknown_folder`]).
    unknown_cd: bool,
    variables: HashMap<String, Variable>,
    /// What only the next command and the scripts it starts see.
    prefix: Vec<(String, Variable)>,
    /// Every assignment exports (`set -a`).
    exports: bool,
    /// Variables a command tested: one that nothing sets in sight may hold something.
    tested: HashSet<String>,
    /// Any of them may: a file was sourced, or the line is a part of another one.
    open: bool,
    /// A command of the line could make a link ([`may_make_links`]): only then is a `..` after a
    /// name that is not there taken at its worst ([`Text::unplaced`]); else it folds as text.
    /// [`walk`] sets it for the line; elsewhere it stays on. With [`Scope::in_order`], for each
    /// command from what runs before it and itself.
    links_may: bool,
    /// At tier Off: what could make a link or a folder counts only from where it runs on
    /// ([`Scope::in_order`]). [`walk`] turns it off for a line that may run its commands out of the
    /// order it spells them ([`runs_in_order`]).
    in_order: bool,
    /// A command before this one could make a folder (a link among them, or `mkdir`). Only with
    /// [`Scope::in_order`]; else it stays on.
    folders_may: bool,
    /// What the temporary folder's variables name on this pass over the line ([`walk`]).
    temp: TempPass,
    /// What they were read as on the hook's own pass, which other passes follow
    /// ([`Scope::other_passes`]).
    temp_read: Rc<RefCell<TempRead>>,
}

/// What the temporary folder's variables name on one pass over a line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TempPass {
    /// As the hook's environment has them.
    Own,
    /// `TMPDIR` unset, where the hook's environment has none: a command outside Claude Code's
    /// sandbox may have none either.
    NoTmpdir,
    /// `TMP` and `TEMP` unset, where the hook's environment has them: Claude Code gives them to no
    /// command, and its sandbox may take them away.
    NoTmp,
    /// One of Claude Code's temporary folders, which a command in its sandbox reads `TMPDIR` as.
    Claude(String),
}

/// What the temporary folder's variables were read as on the hook's own pass.
#[derive(Debug, Default)]
struct TempRead {
    /// What `TMPDIR` was read as.
    folders: Vec<String>,
    /// `TMPDIR`, which the hook's environment does not have.
    no_tmpdir: bool,
    /// `TMP` or `TEMP`, which it has.
    tmp_set: bool,
}

impl<'a> Scope<'a> {
    /// What the first command of a line sees in `cwd`: `env` is the hook's environment, `home` the
    /// session's home and `root` the project's. `part`: the line is a part of another one, whose
    /// variables it may use.
    pub(crate) fn new(
        env: &'a dyn Fn(&str) -> Option<String>,
        home: Option<&Path>,
        root: Option<&Path>,
        cwd: &Path,
        part: bool,
    ) -> Self {
        let home = home.map(|home| Variable {
            value: Value::Set(vec![Text::of(&spelled(home))]),
            exported: true,
        });
        Scope {
            env,
            root: root.map(Path::to_path_buf),
            dir: Some(cwd.to_path_buf()),
            physical: Physical::Same,
            left: None,
            left_physical: Physical::Same,
            pushed: Vec::new(),
            unknown_cd: false,
            variables: home.into_iter().map(|v| ("HOME".into(), v)).collect(),
            prefix: Vec::new(),
            exports: false,
            tested: HashSet::new(),
            open: part,
            links_may: true,
            in_order: false,
            folders_may: true,
            temp: TempPass::Own,
            temp_read: Rc::default(),
        }
    }

    /// At tier Off (narrowing 171): a `..` after a part that is not there is taken at its worst
    /// only where a command before the one that takes it, or that one, could make a link there, and
    /// a `cd` into a folder that is not there, which nothing before it could make, fails: the line
    /// stays where it was. [`walk`] keeps the line-wide reading for a line that may run its
    /// commands out of the order it spells them ([`runs_in_order`]).
    pub(crate) fn in_order(mut self) -> Self {
        self.in_order = true;
        self
    }

    /// Whether a command of the line could make a link ([`may_make_links`]); with
    /// [`Scope::in_order`], one that runs before this one, or this one.
    pub(crate) fn links_may(&self) -> bool {
        self.links_may
    }

    /// The passes over the line after the hook's own, from what that one read the temporary
    /// folder's variables as ([`walk`]): with `TMPDIR` unset where the hook has none, and with them
    /// naming each of Claude Code's temporary folders that is another folder than one read.
    fn other_passes(&self) -> Vec<TempPass> {
        let read = self.temp_read.borrow();
        if self.temp != TempPass::Own {
            return Vec::new();
        }
        let other = |folder: &String| {
            let folder = folder.trim_end_matches('/');
            read.folders
                .iter()
                .any(|own| own.trim_end_matches('/') != folder)
        };
        let claude = shell::claude_temps().into_iter().filter(other);
        let unset = [
            read.no_tmpdir.then_some(TempPass::NoTmpdir),
            read.tmp_set.then_some(TempPass::NoTmp),
        ];
        let unset = unset.into_iter().flatten();
        unset.chain(claude.map(TempPass::Claude)).collect()
    }

    /// What a script sees that starts here, in a `process` of its own or not.
    fn inner(&self, process: bool) -> Self {
        let mut inner = self.clone();
        inner.variables.extend(std::mem::take(&mut inner.prefix));
        if process {
            inner.variables.retain(|_, v| v.exported);
        }
        inner
    }

    /// A script a command of the line runs (`sh -c '…'`, `eval`): the order of the line does not
    /// reach into it, so what it could make counts throughout it.
    fn script_inner(&self, process: bool) -> Self {
        let mut inner = self.inner(process);
        if inner.in_order {
            inner.in_order = false;
            inner.links_may = true;
            inner.folders_may = true;
        }
        inner
    }

    /// What `word` stands for; nothing when that cannot be known.
    pub(crate) fn texts(&self, word: &Word) -> Vec<Text> {
        self.texts_of(word, &word.text)
    }

    /// [`Scope::texts`] of `part`, a part of `word`.
    pub(crate) fn texts_of(&self, word: &Word, part: &str) -> Vec<Text> {
        if part.len() > MAX_TEXT {
            return Vec::new();
        }
        let spelled = match word.splits {
            true => unqualified(part)
                .iter()
                .flat_map(|p| braces(p))
                .flat_map(|p| crate::localfs::glob_forms(&p))
                .collect(),
            false => vec![part.to_string()],
        };
        let texts = spelled.iter().flat_map(|text| self.expanded(word, text));
        texts.take(MAX_TEXTS).collect()
    }

    /// The paths `word` names, from each directory the command may be in ([`Scope::dirs`]); none
    /// when that cannot be known.
    pub(crate) fn paths(&self, word: &Word) -> Vec<PathBuf> {
        let texts = self.texts(word);
        let dirs = self.dirs();
        let paths = dirs
            .iter()
            .flat_map(|dir| texts.iter().flat_map(|t| t.paths(*dir)));
        let mut out: Vec<PathBuf> = Vec::new();
        for path in paths {
            if !out.contains(&path) {
                out.push(path);
            }
        }
        out
    }

    /// The directories a relative path is taken from: as the shell spells the directory (`dir`),
    /// and where it is for the system when a `cd` through a link put it elsewhere. The stricter
    /// verdict of the two counts. One `None` when the directory cannot be known.
    pub(crate) fn dirs(&self) -> Vec<Option<&Path>> {
        match &self.physical {
            Physical::At(real) => vec![self.dir.as_deref(), Some(real.as_path())],
            Physical::Same | Physical::Unknown => vec![self.dir.as_deref()],
        }
    }

    /// Whether a `cd` took the command where the hook cannot place it: into a folder a command
    /// substitution or a variable it cannot read names, or through a `..` after a name that is not
    /// there, on a line that could make a link there. A relative path is then judged in each folder
    /// it could be in at worst.
    pub(crate) fn unplaced_dir(&self) -> bool {
        self.physical == Physical::Unknown
    }

    /// Where the texts `word` stands for land when a `..` in them follows a link or a part that is
    /// not there ([`crate::localfs::landing`]): the places their spelling hides. A text with no
    /// `..` is not looked up, and one whose `..` follows folders gives nothing. A link to what is
    /// not there yet counts from where it points too. Where it lands is not known only where the
    /// line could make a link there ([`may_make_links`]), or past what the kernel takes
    /// ([`crate::localfs::Landed::over_cap`]).
    pub(crate) fn landings(&self, word: &Word) -> Vec<Landing> {
        if !word.dynamic && !names_parent(&word.text) {
            return Vec::new();
        }
        let texts = self.texts(word);
        let dirs = self.dirs();
        let rooted = dirs
            .iter()
            .flat_map(|dir| texts.iter().filter_map(|t| rooted(&t.text, *dir)));
        let mut found = Vec::new();
        for path in rooted {
            let landed = crate::localfs::landing_of(&path);
            let held = landed.landing.is_unknown() && there_in_a_temp(&path, &landed);
            if let Some(pointed) = landed.pointed {
                found.push(Landing::Moved(pointed));
            }
            match landed.landing {
                Landing::Plain => {}
                Landing::Unknown { .. } if held => {}
                Landing::Unknown { .. } if !self.links_may && !landed.over_cap => {}
                landing => found.push(landing),
            }
        }
        found
    }

    /// [`Text::unplaced`] of `text` where the line could make a link there ([`may_make_links`]),
    /// or past what the kernel takes, whatever the line makes; else `None`, and its `..` folds as
    /// text.
    // The ssh guard calls it; the delete guard takes [`Scope::unplaced_of`].
    #[allow(dead_code)]
    pub(crate) fn unplaced(&self, text: &Text) -> Option<PathBuf> {
        self.unplaced_of(text).map(|(tail, _)| tail)
    }

    /// [`Scope::unplaced`], and whether it is past what the kernel takes in one lookup.
    pub(crate) fn unplaced_of(&self, text: &Text) -> Option<(PathBuf, bool)> {
        let dirs = self.dirs();
        let found = dirs.into_iter().filter_map(|dir| text.unplaced_of(dir));
        found
            .filter(|(_, over_cap)| self.links_may || *over_cap)
            .max_by_key(|(_, over_cap)| *over_cap)
    }

    fn expanded(&self, word: &Word, text: &str) -> Vec<Text> {
        let nothing = (vec![Text::default()], text);
        let (heads, rest) = match text.strip_prefix('~') {
            // `'~'` is a name.
            Some("") if word.quoted => nothing,
            Some(after) => match self.home_of(after) {
                Some(found) => found,
                None => return Vec::new(),
            },
            None => nothing,
        };
        let rest = match word.dynamic {
            true => self.filled(rest, 0),
            false => Some(vec![Text::of(rest)]),
        };
        let mut texts = joined(&heads, &rest.unwrap_or_default());
        for text in &mut texts {
            text.pattern |= word.splits && is_pattern(&text.text);
        }
        texts
    }

    /// The directory a `~` before `after` stands for, and the rest of the text; `None` when that
    /// cannot be known.
    fn home_of<'t>(&self, after: &'t str) -> Option<(Vec<Text>, &'t str)> {
        let (user, rest) = after.split_at(after.find('/').unwrap_or(after.len()));
        let path = |path: &Option<PathBuf>| Some(vec![Text::of(&spelled(path.as_ref()?))]);
        let home = match user {
            "" => match self.value("HOME") {
                Value::Set(texts) => texts,
                _ => return None,
            },
            "+" => path(&self.dir)?,
            "-" => path(&self.left)?,
            user if user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) =>
            {
                vec![Text::of(&other_home(user))]
            }
            _ => return Some((vec![Text::of("~")], after)),
        };
        Some((home, rest))
    }

    /// `text` with its expansions in place; `None` when one cannot be known.
    fn filled(&self, text: &str, depth: usize) -> Option<Vec<Text>> {
        let mut found = vec![Text::default()];
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, expansion) = rest.split_at(at);
            let (spelled, after) = spelled_expansion(expansion)?;
            found = joined(&found, &[Text::of(before)]);
            found = joined(&found, &self.expansion(spelled, depth)?);
            rest = after;
        }
        Some(joined(&found, &[Text::of(rest)]))
    }

    /// The code a shell gets as the script `text`, whose expansions this shell makes: those of a
    /// variable that nothing sets are left to the script, which may set it.
    fn script(&self, text: &str) -> Vec<String> {
        if text.len() > MAX_TEXT {
            return Vec::new();
        }
        let mut found = vec![Text::default()];
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, expansion) = rest.split_at(at);
            let Some((spelled, after)) = spelled_expansion(expansion) else {
                break;
            };
            let values = match self.expansion(spelled, 0) {
                Some(values) if values.iter().all(|v| v.empty.is_empty()) => values,
                Some(_) => vec![Text::of(spelled)],
                None if spelled.starts_with(['`', '$']) && !is_parameter(spelled) => {
                    vec![Text::of(&format!("${{{UNKNOWN}}}"))]
                }
                None => vec![Text::of(spelled)],
            };
            found = joined(&joined(&found, &[Text::of(before)]), &values);
            rest = after;
        }
        let texts = joined(&found, &[Text::of(rest)]);
        texts.into_iter().map(|t| t.text).collect()
    }

    /// What one expansion (`$NAME`, `${…}`, `$(…)`, `` `…` ``) stands for.
    fn expansion(&self, spelled: &str, depth: usize) -> Option<Vec<Text>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let inside = |open: &str, close: char| spelled.strip_prefix(open)?.strip_suffix(close);
        if let Some(code) = inside("$(", ')').or_else(|| inside("`", '`')) {
            return self.substitution(code);
        }
        if let Some(parameter) = inside("${", '}') {
            return self.braced(parameter, depth);
        }
        match spelled {
            "$" => Some(vec![Text::of("$")]),
            _ => self.named(spelled.strip_prefix('$').filter(|n| is_name(n))?),
        }
    }

    /// What `$name` stands for.
    fn named(&self, name: &str) -> Option<Vec<Text>> {
        let empty = || Text {
            empty: vec![name.to_string()],
            ..Text::default()
        };
        match self.value(name) {
            Value::Set(texts) if texts.iter().any(|t| !t.text.is_empty()) => Some(texts),
            Value::Unset if self.open || self.tested.contains(name) => None,
            Value::Set(_) | Value::Unset => Some(vec![empty()]),
            Value::Unknown => None,
        }
    }

    /// What `${parameter}` stands for (`NAME`, `NAME:-word`, `NAME:?`, `NAME%/`, …).
    fn braced(&self, parameter: &str, depth: usize) -> Option<Vec<Text>> {
        let name = leading_name(parameter);
        let (colon, op) = match parameter[name.len()..].strip_prefix(':') {
            Some(op) => (true, op),
            None => (false, &parameter[name.len()..]),
        };
        if name.is_empty() {
            return None;
        }
        let value = self.value(name);
        let holds = match &value {
            Value::Set(texts) => !colon || texts.iter().all(|t| !t.text.is_empty()),
            _ => false,
        };
        match (op.chars().next(), value) {
            (None, _) if !colon => self.named(name),
            // Every element of a list.
            (Some('['), _) if matches!(op, "[@]" | "[*]") => self.named(name),
            (Some('%'), _) if matches!(op, "%/" | "%%/") => {
                let mut texts = self.named(name)?;
                for text in &mut texts {
                    text.text = text.text.strip_suffix('/').unwrap_or(&text.text).into();
                }
                Some(texts)
            }
            (Some('-' | '=' | '+'), Value::Unknown) => None,
            (Some('-' | '='), Value::Set(texts)) if holds => Some(texts),
            (Some('-' | '='), _) => {
                let word = Word {
                    text: op[1..].to_string(),
                    dynamic: true,
                    ..Word::default()
                };
                let texts = match depth < MAX_DEPTH {
                    true => self.expanded(&word, &word.text),
                    false => Vec::new(),
                };
                (!texts.is_empty()).then_some(texts)
            }
            // `${V:?}` stops the command when V is empty: it never is here.
            (Some('?'), Value::Set(texts)) if holds => Some(texts),
            (Some('+'), _) if holds => self.filled(&op[1..], depth + 1),
            (Some('+'), _) => Some(vec![Text::default()]),
            _ => None,
        }
    }

    /// What the hook can know of a command substitution without running anything: `pwd` (`-P`:
    /// where the system has the folder), `git rev-parse --show-toplevel`, `echo` of words it
    /// expands, `realpath`, `readlink -f` and `dirname` of such a path, and the fresh path `mktemp`
    /// makes.
    fn substitution(&self, code: &str) -> Option<Vec<Text>> {
        let parsed = shell::parse(code);
        let [cmd] = parsed.commands.as_slice() else {
            return None;
        };
        let (_, args) = cmd.words.split_first()?;
        let options = args
            .iter()
            .take_while(|w| w.text.starts_with('-') && w.text.len() > 1);
        let options: Vec<&str> = options.map(|w| w.text.as_str()).collect();
        let operands = &args[options.len()..];
        // The one text a word stands for, as a path the system would be handed.
        let one = |word: &Word| match &self.texts(word)[..] {
            [text] if !text.pattern => Some(text.text.clone()),
            _ => None,
        };
        let single = || match operands {
            [word] => one(word),
            _ => None,
        };
        let path: PathBuf = match cmd.program().as_str() {
            "pwd" => {
                let last = options.iter().rev().find(|o| matches!(**o, "-P" | "-L"));
                return match (last, &self.physical) {
                    (Some(&"-P"), Physical::At(real)) => Some(vec![Text::of(&spelled(real))]),
                    (Some(&"-P"), _) => Some(vec![Text::of(&spelled(self.dir.as_ref()?))]),
                    // `$PWD`, as the shell has it.
                    _ => match self.pwd() {
                        Value::Set(texts) => Some(texts),
                        Value::Unset | Value::Unknown => None,
                    },
                };
            }
            "git" => {
                let texts: Vec<String> = args.iter().map(|w| w.text.clone()).collect();
                match texts
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
                {
                    ["rev-parse", "--show-toplevel"] => self.root.clone()?,
                    _ => return None,
                }
            }
            "echo" => {
                let words: Option<Vec<String>> = operands.iter().map(one).collect();
                return Some(vec![Text::of(&words?.join(" "))]);
            }
            "realpath" | "grealpath" => resolved(&single()?, self.dir.as_deref())?,
            "readlink" | "greadlink" => {
                let canonical = |o: &&str| {
                    o.starts_with("--canonicalize")
                        || (!o.starts_with("--") && o.contains(['f', 'e', 'm']))
                };
                if !options.iter().any(canonical) {
                    return None;
                }
                resolved(&single()?, self.dir.as_deref())?
            }
            // `basename X`, with the ending it cuts off after it.
            "basename" | "gbasename" => {
                let words: Option<Vec<String>> = operands.iter().map(one).collect();
                let (path, ending) = match words?.as_slice() {
                    [path] if options.is_empty() => (path.clone(), String::new()),
                    [path, ending] if options.is_empty() => (path.clone(), ending.clone()),
                    _ => return None,
                };
                let name = path.trim_end_matches('/').rsplit('/').next()?;
                let name = match name.strip_suffix(ending.as_str()) {
                    Some(cut) if !cut.is_empty() => cut,
                    _ => name,
                };
                return (!name.is_empty()).then(|| vec![Text::of(name)]);
            }
            "dirname" | "gdirname" => {
                let path = PathBuf::from(single()?);
                match path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                    Some(_) => PathBuf::from("."),
                    None => path,
                }
            }
            // A fresh path in a temporary folder, as `shell::with_temp_paths` has what `mktemp`
            // prints, with `-d`, `-t` or a template: never one that is there.
            "mktemp" => {
                let words: Option<Vec<String>> = args.iter().map(one).collect();
                let code = format!("$(mktemp {})", words?.join(" "));
                let fresh = shell::with_temp_paths(&code);
                if fresh.contains("mktemp") {
                    return None;
                }
                PathBuf::from(fresh.as_ref())
            }
            _ => return None,
        };
        Some(vec![Text::of(&spelled(&path))])
    }

    /// Whether `word` names all of a folder through a command substitution the hook cannot work
    /// out: `"$(cmd)"`, `"$(cmd)"/*`, but not `mktemp`'s, a fresh folder, and not a part named
    /// inside it (`"$(cmd)"/build`).
    pub(crate) fn unknown_folder(&self, word: &Word) -> bool {
        let text: String = word
            .text
            .chars()
            .filter(|c| !matches!(c, '"' | '\''))
            .collect();
        if !text.starts_with(['$', '`']) {
            return false;
        }
        let Some((spelled, after)) = spelled_expansion(&text) else {
            return false;
        };
        let code = spelled
            .strip_prefix("$(")
            .and_then(|c| c.strip_suffix(')'))
            .or_else(|| spelled.strip_prefix('`').and_then(|c| c.strip_suffix('`')));
        let Some(code) = code else {
            return false;
        };
        let whole = matches!(after, "" | "/" | "/*" | "/." | "/.*" | "/*/");
        let fresh = known_source(code) == Some(KnownSource::Fresh);
        whole && !fresh && self.texts(word).is_empty()
    }

    /// Whether a `cd` took the command into a folder a substitution names that the hook cannot
    /// work out ([`Scope::unknown_folder`]).
    pub(crate) fn in_unknown_folder(&self) -> bool {
        self.unknown_cd
    }

    /// `$PWD` after the line's `cd`s: the folder as the shell spells it, and where the system has
    /// it when that differs. bash and zsh set `$PWD` to the latter when the spelled folder is not
    /// there, as a physical shell always does; not known where the shell's is not.
    fn pwd(&self) -> Value {
        let Some(dir) = &self.dir else {
            return Value::Unknown;
        };
        let mut texts = vec![Text::of(&spelled(dir))];
        if let Physical::At(real) = &self.physical {
            texts.push(Text::of(&spelled(real)));
        }
        Value::Set(texts)
    }

    fn value(&self, name: &str) -> Value {
        if let Some(variable) = self.variables.get(name) {
            return variable.value.clone();
        }
        let path = |path: &Option<PathBuf>| match path {
            Some(path) => Value::Set(vec![Text::of(&spelled(path))]),
            None => Value::Unknown,
        };
        match name {
            "PWD" => return self.pwd(),
            "OLDPWD" => return path(&self.left),
            _ if SHELL_SET.contains(&name) => return Value::Unknown,
            _ => {}
        }
        let temp = shell::TEMP_VARS.contains(&name);
        let tmpdir = name == "TMPDIR";
        match &self.temp {
            TempPass::Claude(folder) if tmpdir => return Value::Set(vec![Text::of(folder)]),
            TempPass::NoTmpdir if tmpdir => return Value::Unset,
            TempPass::NoTmp if temp && !tmpdir => return Value::Unset,
            _ => {}
        }
        let value = (self.env)(name).filter(|v| !v.is_empty());
        let mut read = self.temp_read.borrow_mut();
        let folder = match (value, temp) {
            (Some(value), true) => spelled(Path::new(&value)),
            (Some(value), false) => return Value::Set(vec![Text::of(&value)]),
            // Claude Code sets `TMPDIR` for the commands it runs, not for its hooks; outside its
            // sandbox a command may have none ([`TempPass::NoTmpdir`]).
            (None, true) if tmpdir => {
                read.no_tmpdir = true;
                shell::TEMP_DIR.to_string()
            }
            // `TMP` and `TEMP` are no folder unless the environment gives one.
            (None, _) => return Value::Unset,
        };
        match tmpdir {
            // A command in Claude Code's sandbox reads it as Claude Code's folder ([`walk`]).
            true if !read.folders.contains(&folder) => read.folders.push(folder.clone()),
            true => {}
            // A command may have it unset ([`TempPass::NoTmp`]).
            false => read.tmp_set = true,
        }
        Value::Set(vec![Text::of(&folder)])
    }

    /// The variable and what `word` (`NAME=value`, `NAME+=value`) gives it.
    fn given(&self, word: &Word) -> Option<(String, Value)> {
        let (name, value) = word.text.split_once('=')?;
        let added = name.strip_suffix('+');
        let name = added.unwrap_or(name);
        if !is_name(name) {
            return None;
        }
        let list = value.strip_prefix('(').and_then(|v| v.strip_suffix(')'));
        let whole = Word {
            splits: false,
            ..word.clone()
        };
        let texts: Vec<Text> = match list {
            Some(list) => {
                let words = shell::parse(&format!(": {list}")).commands;
                let words = words.iter().flat_map(|c| c.words.iter().skip(1));
                words.flat_map(|w| self.texts(w)).take(MAX_TEXTS).collect()
            }
            None => self.texts_of(&whole, value),
        };
        let before = match (added, self.value(name)) {
            (None, _) | (_, Value::Unset) => vec![Text::default()],
            (_, Value::Set(texts)) => texts,
            (_, Value::Unknown) => Vec::new(),
        };
        let texts = joined(&before, &texts);
        let value = match texts.is_empty() {
            true => Value::Unknown,
            false => Value::Set(texts),
        };
        Some((name.to_string(), value))
    }

    fn assign(&mut self, word: &Word, export: bool) {
        if let Some((name, value)) = self.given(word) {
            self.set(&name, value, export);
        }
    }

    fn set(&mut self, name: &str, value: Value, export: bool) {
        let before = match self.variables.get(name) {
            Some(variable) => variable.exported,
            None => (self.env)(name).is_some(),
        };
        let exported = export || before || self.exports;
        let variable = Variable { value, exported };
        self.variables.insert(name.to_string(), variable);
    }

    /// Take what running `cmd` changes.
    fn after(&mut self, cmd: &SimpleCommand) {
        self.prefix.clear();
        for word in cmd.words.iter().filter(|w| w.dynamic) {
            self.after_defaults(&word.text);
        }
        let args = cmd.words.get(1..).unwrap_or_default();
        let program = cmd.program();
        match program.as_str() {
            "cd" | "chdir" | "pushd" => self.go(args, program == "pushd"),
            "popd" => {
                let (back, physical) = self.pushed.pop().unwrap_or((None, Physical::Same));
                self.left = std::mem::replace(&mut self.dir, back);
                self.left_physical = std::mem::replace(&mut self.physical, physical);
            }
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                let flagged = |w: &Word| w.text.starts_with('-') && w.text.contains('x');
                let export = program == "export" || args.iter().any(flagged);
                // `declare -n R=HOME`: R's value is one the hook cannot know.
                let nameref = args.iter().any(|w| shell::makes_nameref(&program, &w.text));
                for word in args {
                    let name = word
                        .text
                        .split_once('=')
                        .map_or(word.text.as_str(), |(n, _)| n);
                    if nameref && is_name(name) {
                        self.set(name, Value::Unknown, export);
                        continue;
                    }
                    self.assign(word, export);
                    if export && is_name(&word.text) {
                        let value = self.value(&word.text);
                        self.set(&word.text, value, true);
                    }
                    // `export $(grep -v '^#' .env | xargs)`.
                    self.open |= word.text.starts_with(['$', '`']);
                }
            }
            "set" => {
                self.exports |= args.iter().any(|w| {
                    w.text == "allexport"
                        || (w.text.starts_with('-') && w.text.contains('a') && w.text.len() < 8)
                });
                // fish: `set -l out dist`.
                let name = args.iter().find(|w| !w.text.starts_with('-'));
                if let Some(name) = name.filter(|w| is_name(&w.text)) {
                    self.set(&name.text, Value::Unknown, false);
                }
            }
            "for" | "foreach" | "select" => {
                let Some((name, words)) = args.split_first() else {
                    return;
                };
                // zsh: `for d (dist build)`.
                let list: Vec<Word> = match words.first() {
                    Some(first) if first.text == "in" => words[1..].to_vec(),
                    Some(first) if first.text.starts_with('(') => {
                        let names = first.text.trim_matches(['(', ')']).split_whitespace();
                        names.map(Word::spelled).collect()
                    }
                    _ => Vec::new(),
                };
                let texts: Vec<Text> = list.iter().flat_map(|w| self.texts(w)).collect();
                let value = match texts.is_empty() {
                    true => Value::Unknown,
                    false => Value::Set(texts.into_iter().take(MAX_TEXTS).collect()),
                };
                self.set(&name.text, value, false);
            }
            "read" | "mapfile" | "readarray" | "getopts" | "vared" => {
                for word in args.iter().filter(|w| is_name(&w.text)) {
                    self.set(&word.text, Value::Unknown, false);
                }
            }
            "printf" if args.first().is_some_and(|w| w.text == "-v") => {
                if let Some(name) = args.get(1) {
                    self.set(&name.text, Value::Unknown, false);
                }
            }
            "unset" => {
                for word in args.iter().filter(|w| is_name(&w.text)) {
                    self.set(&word.text, Value::Unset, false);
                }
            }
            "source" | "." | "eval" => self.open = true,
            "[" | "[[" | "test" => {
                let names = args.iter().flat_map(|w| w.text.split('$').skip(1));
                self.tested.extend(names.map(|n| {
                    let name = n.strip_prefix('{').unwrap_or(n);
                    leading_name(name).to_string()
                }));
            }
            _ => {}
        }
    }

    /// Take what the `${NAME:=word}` and `${NAME:?}` in `text` change.
    fn after_defaults(&mut self, text: &str) {
        for parameter in text.split("${").skip(1) {
            let name = leading_name(parameter);
            let op = parameter[name.len()..].trim_start_matches(':');
            if name.is_empty() {
                continue;
            }
            if op.starts_with('?') {
                self.tested.insert(name.to_string());
            } else if op.starts_with('=') {
                let end = op.find('}').unwrap_or(op.len());
                if self.value(name) == Value::Unset {
                    let value = match self.filled(&op[1..end], 1) {
                        Some(texts) => Value::Set(texts),
                        None => Value::Unknown,
                    };
                    self.set(name, value, false);
                }
            }
        }
    }

    /// `cd` or `pushd` with `args`: the directory as the shell spells it in `$PWD`, its `..`
    /// stepping back over what the line names, and where it is for the system, its `..` stepping
    /// back from where a link leads ([`Physical`]). Both count, whatever the options say: `-P`
    /// anywhere in them, `set -P` or a shell's own settings make the second one `$PWD`, and a shell
    /// falls back to it where the first is not there. An option, alone or in a cluster (`-LP`), is
    /// never the directory; `--` ends them.
    fn go(&mut self, args: &[Word], push: bool) {
        let mut targets = Vec::new();
        let mut options = true;
        for word in args {
            match word.text.as_str() {
                "--" if options => options = false,
                text if options && text.len() > 1 && text.starts_with('-') => {}
                _ => targets.push(word),
            }
        }
        let home = || match self.value("HOME") {
            Value::Set(texts) => texts.first().map(|t| PathBuf::from(&t.text)),
            _ => None,
        };
        if matches!(targets.as_slice(), [word] if self.fails_to_enter(word)) {
            return;
        }
        let unknown_cd = matches!(targets.as_slice(), [word] if self.unknown_folder(word));
        let (to, physical) = match targets.as_slice() {
            [] if push => self.pushed.pop().unwrap_or((None, Physical::Same)),
            [] => (home(), Physical::Same),
            [word] if word.text == "-" => (self.left.clone(), self.left_physical.clone()),
            [word] => self.place(word, home),
            _ => (None, Physical::Same),
        };
        if push {
            self.pushed.push((self.dir.clone(), self.physical.clone()));
        }
        self.unknown_cd = unknown_cd;
        self.left = std::mem::replace(&mut self.dir, to);
        self.left_physical = std::mem::replace(&mut self.physical, physical);
    }

    /// Whether `cd word` fails ([`Scope::in_order`]): it names a folder that is not there, which
    /// nothing before it on the line could make. A word the hook cannot work out, a pattern, and a
    /// place the system has elsewhere than it can tell are not judged.
    fn fails_to_enter(&self, word: &Word) -> bool {
        if !self.in_order || self.folders_may || word.text == "-" {
            return false;
        }
        let texts = self.texts(word);
        let [text] = &texts[..] else {
            return false;
        };
        if text.text.is_empty() || text.pattern || !text.empty.is_empty() {
            return false;
        }
        let base = match &self.physical {
            Physical::At(real) => Some(real.as_path()),
            Physical::Same => self.dir.as_deref(),
            Physical::Unknown => None,
        };
        rooted(&text.text, base).is_some_and(|path| {
            crate::localfs::metadata(&path)
                .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
        })
    }

    /// Where `cd word` takes the command: the directory as the shell spells it, and where it is
    /// for the system ([`Scope::go`]).
    fn place(
        &self,
        word: &Word,
        home: impl Fn() -> Option<PathBuf>,
    ) -> (Option<PathBuf>, Physical) {
        let dir = self.dir.as_deref();
        let texts = self.texts(word);
        let text = match &texts[..] {
            // `cd $D` with no `D` is `cd`; `cd "$D"` stays where it is.
            [text] if text.text.is_empty() && word.splits => return (home(), Physical::Same),
            [text] if text.text.is_empty() => return (self.dir.clone(), self.physical.clone()),
            // A part of the folder from a variable nothing in sight sets, which may hold any
            // folder: `cd "$D"/x`.
            [text] if !text.empty.is_empty() => return (None, Physical::Unknown),
            [text] if text.pattern => {
                return (text.paths(dir).into_iter().next(), Physical::Same);
            }
            [text] => text,
            // A substitution or a variable the hook cannot work out: any folder.
            _ => return (None, Physical::Unknown),
        };
        let logical = absolute(&text.text, dir);
        // From where the system has the command now.
        let base = match &self.physical {
            Physical::At(real) => Some(real.as_path()),
            Physical::Same => dir,
            Physical::Unknown => None,
        };
        let Some(path) = rooted(&text.text, base) else {
            let physical = match self.physical {
                Physical::Unknown => Physical::Unknown,
                _ => Physical::Same,
            };
            return (logical, physical);
        };
        let landed = crate::localfs::landing_of(&path);
        let held = landed.landing.is_unknown() && there_in_a_temp(&path, &landed);
        let real = match landed.landing {
            Landing::Moved(real) => real,
            Landing::Unknown { .. } if held => lexical(&path),
            Landing::Unknown { .. } if self.links_may || landed.over_cap => {
                return (logical, Physical::Unknown)
            }
            // A link to what is not there yet, from where it points.
            Landing::Unknown { .. } => landed.pointed.unwrap_or_else(|| lexical(&path)),
            Landing::Plain => lexical(&path),
        };
        match logical.as_deref() == Some(real.as_path()) {
            true => (logical, Physical::Same),
            false => (logical, Physical::At(real)),
        }
    }
}

/// Where the directory a command runs in is for the system, beside how the shell spells it
/// ([`Scope::go`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Physical {
    /// Where the shell spells it.
    Same,
    /// Elsewhere: a `cd` through a link and `..` took it there.
    At(PathBuf),
    /// Not known: a `cd` into a folder a command substitution or a variable the hook cannot read
    /// names, or through a `..` after a name that is not there, on a line that could make a link
    /// there.
    Unknown,
}

/// What the commands of a line do to the links a path may go through.
#[derive(Debug, Clone, Default)]
pub(crate) struct LineLinks {
    /// A command makes or re-points a link: `ln`, a copy or move of a link, an unpacker, a `git`
    /// clone or checkout, or code an interpreter is handed that calls symlink.
    pub(crate) makes: bool,
    /// Where those commands make or re-point a link, where the line names it: the link `ln` makes,
    /// where a copy or move of a link goes.
    pub(crate) made: Vec<PathBuf>,
    /// Folders they make links in under names the line does not give: the folder a clone makes,
    /// one a copy or move of links whose names are patterns goes into. The folder itself is none.
    pub(crate) within: Vec<PathBuf>,
    /// One of them makes links where the line does not say: an unpacker, a checkout, typed code.
    pub(crate) anywhere: bool,
}

/// What the commands of the line `parsed`, whose start sees `start`, do to links ([`LineLinks`]).
pub(crate) fn line_links(parsed: &Parsed, start: &Scope) -> LineLinks {
    let mut links = LineLinks::default();
    walk(
        parsed,
        start.clone(),
        &mut |cmd, _, scope| match link_maker(cmd, scope) {
            Some(Made::At {
                links: paths,
                within,
            }) => {
                links.makes = true;
                links.made.extend(paths);
                links.within.extend(within);
            }
            Some(Made::Anywhere) => {
                links.makes = true;
                links.anywhere = true;
            }
            None => {}
        },
    );
    links
}

/// Whether a command of the line `parsed`, whose start sees `start`, makes or re-points a link a
/// path may go through ([`LineLinks::makes`]).
// The ssh guard calls it on its own branch; the delete guard takes all of [`line_links`].
#[allow(dead_code)]
pub(crate) fn makes_links(parsed: &Parsed, start: &Scope) -> bool {
    line_links(parsed, start).makes
}

/// Where a command makes links ([`link_maker`]).
enum Made {
    /// At these paths, and in these folders under names the line does not give.
    At {
        links: Vec<PathBuf>,
        within: Vec<PathBuf>,
    },
    /// Where the line does not say.
    Anywhere,
}

/// The folders `$TMPDIR` may name for the commands of a line: the hook's own, Claude Code's for the
/// commands it runs ([`shell::claude_temps`]: `CLAUDE_CODE_TMPDIR` and the `claude-<uid>` folder it
/// makes there, or `/tmp/claude-<uid>`), and `/tmp`, where it is unset ([`shell::TEMP_DIR`]); each
/// once, without a `/` behind it.
pub(crate) fn temp_folders() -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = Vec::new();
    let own = std::env::var("TMPDIR").ok().filter(|v| !v.is_empty());
    let spelled = own
        .into_iter()
        .chain(shell::claude_temps())
        .chain([shell::TEMP_DIR.to_string()]);
    for text in spelled {
        let trimmed = text.trim_end_matches('/');
        let folder = PathBuf::from(if trimmed.is_empty() { "/" } else { trimmed });
        if !folders.contains(&folder) {
            folders.push(folder);
        }
    }
    folders
}

/// The folder `git clone <url>` makes when none is named: the last part of `url`'s path without
/// `.git`, as git names it; `None` where the url does not say.
fn clone_folder(url: &str) -> Option<String> {
    let path = url.trim_end_matches('/');
    let path = path.rsplit_once("://").map_or(path, |(_, rest)| rest);
    let last = path.rsplit(['/', ':']).next()?;
    let name = last.strip_suffix(".git").unwrap_or(last);
    let plain = !name.is_empty()
        && !matches!(name, "." | "..")
        && !name.contains(['$', '`', '*', '?', '[']);
    plain.then(|| name.to_string())
}

/// Interpreters that run the code they are handed on the line, named as [`shell::base_name`] has
/// them.
const INTERPRETERS: &[&str] = &[
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "perl",
    "ruby",
    "php",
    "deno",
    "bun",
    "lua",
    "rscript",
    "julia",
    "osascript",
    "pwsh",
    "powershell",
];

/// Options of GNU `parallel` that take the next word as their value.
const PARALLEL_VALUES: &[&str] = &[
    "-a",
    "-C",
    "-d",
    "-E",
    "-I",
    "-j",
    "-L",
    "-N",
    "-n",
    "-P",
    "-S",
    "-s",
    "--arg-file",
    "--arg-file-sep",
    "--arg-sep",
    "--basefile",
    "--bf",
    "--colsep",
    "--delay",
    "--delimiter",
    "--env",
    "--eof",
    "--header",
    "--jobs",
    "--joblog",
    "--load",
    "--max-args",
    "--max-chars",
    "--max-procs",
    "--max-replace-args",
    "--memfree",
    "--nice",
    "--res",
    "--results",
    "--retries",
    "--return",
    "--slf",
    "--sshdelay",
    "--sshlogin",
    "--sshloginfile",
    "--tag-string",
    "--tagstring",
    "--tf",
    "--timeout",
    "--tmpdir",
    "--transferfile",
    "--wd",
    "--workdir",
];

/// The command `parallel` runs (its `words`): from its first word that is no option or an option's
/// value up to the arguments it is given (`:::`, `::::`), and what in it stands for each argument:
/// `-I`'s string, else `{}` and the like.
fn parallel_command(words: &[Word]) -> (&[Word], Option<String>) {
    let mut fill = None;
    let mut at = 1;
    while let Some(word) = words.get(at) {
        let text = word.text.as_str();
        if !text.starts_with('-') || text == "-" {
            break;
        }
        if text == "-I" {
            fill = words.get(at + 1).map(|w| w.text.clone());
        } else if let Some(attached) = text.strip_prefix("-I") {
            fill = Some(attached.to_string());
        }
        at += match PARALLEL_VALUES.contains(&text) {
            true => 2,
            false => 1,
        };
    }
    let rest = words.get(at..).unwrap_or_default();
    let end = rest
        .iter()
        .position(|w| matches!(w.text.as_str(), ":::" | "::::" | ":::+" | "::::+"))
        .unwrap_or(rest.len());
    (&rest[..end], fill)
}

/// The command `fd` runs on what it finds (its `words`): what follows `-x`/`--exec` (once for each
/// path) or `-X`/`--exec-batch` (once for all of them), up to a `;`.
fn fd_command(words: &[Word]) -> Option<&[Word]> {
    let at = words
        .iter()
        .position(|w| matches!(w.text.as_str(), "-x" | "--exec" | "-X" | "--exec-batch"))?;
    let rest = words.get(at + 1..)?;
    let end = rest
        .iter()
        .position(|w| matches!(w.text.as_str(), ";" | "\\;"))
        .unwrap_or(rest.len());
    Some(&rest[..end]).filter(|run| !run.is_empty())
}

/// Where `cmd`, run with `scope`, makes or re-points links ([`Made`]); `None` where it makes none.
fn link_maker(cmd: &SimpleCommand, scope: &Scope) -> Option<Made> {
    // `fd … -x ln -s {} dir/`: the command it runs on each path it finds, with what it adds (its
    // `$LAUNCHER`). With nothing of fd's filled in (`{}`, `{/}` and the like), fd adds the path at
    // the end, where a destination goes: the link may be anywhere.
    if matches!(cmd.program().as_str(), "fd" | "fdfind") {
        let run = fd_command(&cmd.words)?;
        let mut words = run.to_vec();
        words.push(Word {
            text: "$LAUNCHER".into(),
            dynamic: true,
            splits: true,
            quoted: false,
        });
        let inner = SimpleCommand {
            words,
            ..cmd.clone()
        };
        let made = link_maker(&inner, scope)?;
        return match run.iter().any(|w| w.text.contains('{')) {
            true => Some(made),
            false => Some(Made::Anywhere),
        };
    }
    // What a wrapper fills in for each of its arguments (`parallel ln -s {} l ::: ~`).
    let mut fills: Option<String> = None;
    let words = match cmd.program().as_str() {
        "busybox" | "toybox" => cmd.words.get(1..).unwrap_or_default(),
        "parallel" => {
            let (words, fill) = parallel_command(&cmd.words);
            fills = Some(fill.unwrap_or_else(|| "{".to_string()));
            words
        }
        _ => &cmd.words[..],
    };
    let (first, args) = words.split_first()?;
    let program = shell::base_name(&first.text);
    let operands: Vec<&Word> = args.iter().filter(|w| !w.text.starts_with('-')).collect();
    // With a target directory flag every operand is a source; else all but the last.
    let to_dir = args.iter().find_map(|w| match w.text.as_str() {
        "-t" => Some(None),
        text => text.strip_prefix("--target-directory=").map(Some),
    });
    let paths = |word: &Word| scope.paths(word);
    let named = |word: &Word| {
        let texts = scope.texts(word);
        let dir = scope.dir.as_deref();
        texts
            .iter()
            .filter_map(|t| absolute(&t.text, dir))
            .collect::<Vec<_>>()
    };
    // Where a link with source `from` lands in `dest`: inside a folder that is there now (not a
    // link to one) under the source's name, or under any name there where the name is not known (a
    // pattern, an expansion left in it); else `dest` itself, or inside it by the source's name.
    let into = |dest: &[PathBuf], from: &Word| -> Made {
        let names: Option<Vec<PathBuf>> = scope
            .texts(from)
            .iter()
            .map(|t| {
                let name = Path::new(t.text.trim_end_matches('/')).file_name()?;
                let shown = name.to_string_lossy();
                let known = !(t.pattern && is_pattern(&shown)) && !shown.contains(['$', '`']);
                known.then(|| PathBuf::from(name))
            })
            .collect();
        let names = names.filter(|names| !names.is_empty());
        let folder = |d: &&PathBuf| {
            crate::localfs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_dir())
        };
        let (folders, others): (Vec<&PathBuf>, Vec<&PathBuf>) = dest.iter().partition(folder);
        let inside =
            |d: &&PathBuf| -> Vec<PathBuf> { names.iter().flatten().map(|n| d.join(n)).collect() };
        let mut links: Vec<PathBuf> = folders.iter().flat_map(inside).collect();
        links.extend(others.iter().map(|d| d.to_path_buf()));
        links.extend(others.iter().flat_map(inside));
        let within = match names {
            Some(_) => Vec::new(),
            None => folders.into_iter().cloned().collect(),
        };
        Made::At { links, within }
    };
    let all = |made: Vec<Made>| -> Made {
        let mut out = (Vec::new(), Vec::new());
        for one in made {
            match one {
                Made::At { links, within } => {
                    out.0.extend(links);
                    out.1.extend(within);
                }
                Made::Anywhere => return Made::Anywhere,
            }
        }
        Made::At {
            links: out.0,
            within: out.1,
        }
    };
    // Operands the input adds (`xargs ln -s`, `find … -exec ln -s {} … \;`): the link is made at an
    // operand the line gives after the first, or, where none is, at one only the input names.
    let appended = |w: &&Word| w.dynamic && matches!(w.text.as_str(), "$XARGS" | "$LAUNCHER");
    match program.as_str() {
        // `parallel` with what it fills in for its arguments in a destination (`{2}`, `l/{}`):
        // the link may be anywhere they name.
        "ln" | "gln"
            if fills.as_deref().is_some_and(|fill| {
                operands
                    .iter()
                    .skip(1)
                    .any(|w| w.text.contains(fill) || w.text.contains('{'))
            }) =>
        {
            Some(Made::Anywhere)
        }
        "ln" | "gln" if to_dir.is_none() && operands.last().is_some_and(appended) => {
            let given = &operands[..operands.len() - 1];
            let dests = given.get(1..).unwrap_or_default();
            // A word the input gives as it was printed (`echo ~ "$D"/l | xargs ln -s`) is not
            // expanded here, and one that starts with what the input fills in (`{}/x`) may be
            // anywhere: where it leads is not known.
            let printed = |w: &&Word| !w.dynamic && w.text.contains(['$', '`', '"', '\'']);
            let filled = |w: &&Word| w.text.starts_with('{');
            if dests.is_empty() || dests.iter().any(printed) || dests.iter().any(filled) {
                return Some(Made::Anywhere);
            }
            // What `xargs -I` fills in may be any part of a destination's last name (`l/{}`, `l/@`),
            // as `{}` may be for `find -exec`: a link of any name in its folder.
            let xargs = operands.last().is_some_and(|w| w.text == "$XARGS");
            let made = dests.iter().map(|dest| {
                let sources = given.iter().filter(|w| !std::ptr::eq(**w, *dest));
                let at = all(sources.map(|from| into(&named(dest), from)).collect());
                let within = match xargs || dest.text.contains("{}") {
                    true => named(dest)
                        .iter()
                        .filter_map(|p| p.parent().map(Path::to_path_buf))
                        .collect(),
                    false => Vec::new(),
                };
                all(vec![
                    at,
                    Made::At {
                        links: Vec::new(),
                        within,
                    },
                ])
            });
            Some(all(made.collect()))
        }
        "ln" | "gln" => {
            let (sources, dest): (&[&Word], Vec<PathBuf>) = match (to_dir, operands.split_last()) {
                (Some(Some(dir)), _) => (&operands[..], named(&Word::spelled(dir))),
                (Some(None), Some((first, rest))) => (rest, named(first)),
                (None, Some((last, rest))) if !rest.is_empty() => (rest, named(last)),
                // One operand: a link of that name in the folder the line is in.
                (None, Some((only, _))) => {
                    let name = Path::new(only.text.trim_end_matches('/')).file_name();
                    let here = scope.dir.iter().zip(name).map(|(d, n)| d.join(n));
                    return Some(Made::At {
                        links: here.collect(),
                        within: Vec::new(),
                    });
                }
                _ => return Some(Made::Anywhere),
            };
            Some(all(sources.iter().map(|from| into(&dest, from)).collect()))
        }
        "cp" | "gcp" | "mv" | "gmv" | "rsync" | "ditto" => {
            let (sources, dest) = match operands.split_last() {
                Some((last, sources)) if to_dir.is_none() => (sources, named(last)),
                _ => (&operands[..], Vec::new()),
            };
            let is_link = |path: &PathBuf| {
                crate::localfs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
            };
            let links: Vec<&&Word> = sources
                .iter()
                .filter(|w| paths(w).iter().any(is_link))
                .collect();
            match (links.is_empty(), dest.is_empty()) {
                (true, _) => None,
                (false, true) => Some(Made::Anywhere),
                (false, false) => Some(all(links.iter().map(|w| into(&dest, w)).collect())),
            }
        }
        "tar" | "gtar" | "bsdtar" => {
            let mode = |w: &&Word| {
                let text = w.text.as_str();
                matches!(text, "--extract" | "--get")
                    || (!text.starts_with("--") && text.trim_start_matches('-').contains('x'))
            };
            // The mode is the first word, with or without a dash, or an option anywhere.
            let first_word = args.first().filter(|w| !w.text.starts_with("--"));
            let extracts = first_word.is_some_and(|w| mode(&w))
                || args.iter().any(|w| w.text.starts_with('-') && mode(&w));
            extracts.then_some(Made::Anywhere)
        }
        "unzip" => {
            let lists = args
                .iter()
                .any(|w| matches!(w.text.as_str(), "-l" | "-t" | "-v" | "-Z"));
            (!lists).then_some(Made::Anywhere)
        }
        "7z" | "7za" | "7zz" | "7zr" => {
            let extracts = operands
                .first()
                .is_some_and(|w| matches!(w.text.as_str(), "x" | "e"));
            extracts.then_some(Made::Anywhere)
        }
        "cpio" => {
            let copies = args.iter().any(|w| {
                matches!(w.text.as_str(), "--extract" | "--pass-through")
                    || (w.text.starts_with('-')
                        && !w.text.starts_with("--")
                        && w.text.contains(['i', 'p']))
            });
            copies.then_some(Made::Anywhere)
        }
        "git" => {
            // The subcommand, past `-C dir` and the like.
            let mut rest = args.iter();
            let sub = loop {
                let word = rest.next()?;
                match word.text.as_str() {
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" => {
                        rest.next();
                    }
                    text if text.starts_with('-') => {}
                    text => break text,
                }
            };
            match sub {
                // The folder a clone makes holds what the repository has, links included, under
                // names the line does not give; the folder itself is one.
                "clone" => {
                    let operands: Vec<&Word> = rest.filter(|w| !w.text.starts_with('-')).collect();
                    let folder = match operands.as_slice() {
                        [_, dir, ..] => named(dir),
                        [url] => match clone_folder(&url.text) {
                            Some(name) => named(&Word::spelled(&name)),
                            None => return Some(Made::Anywhere),
                        },
                        _ => return Some(Made::Anywhere),
                    };
                    Some(Made::At {
                        links: Vec::new(),
                        within: folder,
                    })
                }
                "checkout" | "switch" => Some(Made::Anywhere),
                _ => None,
            }
        }
        name if is_interpreter(name) => {
            let calls = args.iter().any(|w| w.text.contains("symlink"));
            (calls || runs_typed_code(&program, args)).then_some(Made::Anywhere)
        }
        // awk's own program, typed on the line; one it reads from a file is not.
        "awk" | "gawk" | "mawk" | "nawk" => awk_runs_typed(args).then_some(Made::Anywhere),
        // A runner in front of an interpreter it hands typed code (`uv run python -c …`).
        "uv" | "poetry" | "pipx" if args.first().is_some_and(|w| w.text == "run") => {
            let at = args
                .iter()
                .position(|w| is_interpreter(&shell::base_name(&w.text)))?;
            let interpreter = shell::base_name(&args[at].text);
            let rest = &args[at + 1..];
            let calls = rest.iter().any(|w| w.text.contains("symlink"));
            (calls || runs_typed_code(&interpreter, rest)).then_some(Made::Anywhere)
        }
        _ => None,
    }
}

/// Whether `name`, a program's base name, is an interpreter that runs code it is handed
/// ([`INTERPRETERS`], or one of their versioned names).
fn is_interpreter(name: &str) -> bool {
    INTERPRETERS.contains(&name)
        || ["python", "ruby", "perl", "node", "php"]
            .iter()
            .any(|p| name.starts_with(p))
}

/// Whether awk runs a program typed on the line: its first operand, or one `-e` or `--source`
/// gives; not one `-f` reads from a file.
fn awk_runs_typed(args: &[Word]) -> bool {
    let mut words = args.iter().map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        match word {
            "-f" | "--file" => return false,
            "-e" | "--source" => return true,
            "--" => return words.next().is_some(),
            // Options whose value is the next word.
            "-F" | "-v" | "--field-separator" | "--assign" => {
                words.next();
            }
            _ if word.starts_with("--file=") || word.starts_with("-f") => return false,
            _ if word.starts_with("--source=") => return true,
            _ if word.starts_with('-') && word.len() > 1 => {}
            _ => return true,
        }
    }
    false
}

/// Whether the interpreter `program` runs code typed on the line, which may make a link whatever
/// its text says: inline (`python3 -c`, `node -e`, `perl -le`, `ruby -e`), or read from standard
/// input, where a pipe or a heredoc hands it (no script named, or `-`). A script, a module, or a
/// version or help request is not.
fn runs_typed_code(program: &str, args: &[Word]) -> bool {
    let family = |name: &str| program.starts_with(name);
    if family("pwsh") || family("powershell") {
        return pwsh_runs_typed_code(args);
    }
    // Option letters that take code (alone or last in a group), long options that do, and options
    // whose value is the next word or the rest of their group.
    let (letters, long, valued): (&[char], &[&str], &[char]) = if family("python") {
        (&['c'], &[], &['W', 'X'])
    } else if family("node") || family("bun") {
        (&['e', 'p'], &["--eval", "--print"], &['r', 'C'])
    } else if family("deno") {
        let first = args.iter().find(|w| !w.text.starts_with('-'));
        return first.is_none_or(|w| matches!(w.text.as_str(), "eval" | "repl" | "-"));
    } else if family("perl") {
        (&['e', 'E'], &[], &['I', 'M', 'm'])
    } else if family("ruby") {
        (&['e'], &[], &['I', 'r', 'C', 'E'])
    } else if family("php") {
        (&['r'], &[], &['c', 'd', 'z'])
    } else if family("julia") {
        (&['e', 'E'], &["--eval", "--print"], &['J', 'L'])
    } else {
        (&['e'], &[], &[])
    };
    let mut words = args.iter().map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        if word == "-" {
            return true;
        }
        if let Some(name) = word.strip_prefix("--") {
            let name = name.split('=').next().unwrap_or(name);
            if long.iter().any(|l| l.strip_prefix("--") == Some(name)) {
                return true;
            }
            if name.is_empty() {
                // `--` ends the options: what follows is the script.
                return words.next().is_none_or(|next| next == "-");
            }
            continue;
        }
        let Some(group) = word.strip_prefix('-') else {
            // The script, or the module or file an option took.
            return false;
        };
        let mut chars = group.chars();
        while let Some(letter) = chars.next() {
            if letters.contains(&letter) {
                return true;
            }
            if valued.contains(&letter) {
                if chars.as_str().is_empty() {
                    words.next();
                }
                break;
            }
        }
    }
    // No script named: the code comes on standard input, unless it only asks for a version or
    // help.
    let asks = |w: &Word| match w.text.as_str() {
        "-V" | "--version" | "-h" | "--help" | "-?" => true,
        "-v" => !family("python"),
        _ => false,
    };
    !args.iter().any(asks)
}

/// [`runs_typed_code`] for PowerShell, whose options are words: `-Command` (and `-c`, `-ec`,
/// `-EncodedCommand`) takes code, `-File` a script, and with neither it reads standard input.
fn pwsh_runs_typed_code(args: &[Word]) -> bool {
    for word in args {
        match word.text.to_ascii_lowercase().as_str() {
            "-c" | "-command" | "-ec" | "-encodedcommand" | "-" => return true,
            "-f" | "-file" => return false,
            text if !text.starts_with('-') => return false,
            _ => {}
        }
    }
    true
}

/// Take the line `parsed` in the order it runs: `visit` gets each command, and what it reads and
/// writes, with what it sees. Returns what the line's end sees.
///
/// In Claude Code's sandbox a command reads the temporary folder's variables as Claude Code's
/// temporary folder, while its hook reads its own ([`shell::temp_folders`]), and outside it a
/// command may have no `TMPDIR` where the hook has none: where the line read one of them, `visit`
/// gets each command again for each other folder it may name, and with `TMPDIR` unset.
pub(crate) fn walk<'a>(
    parsed: &Parsed,
    start: Scope<'a>,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let mut start = start;
    start.links_may = may_make_links(parsed);
    start.in_order = start.in_order && runs_in_order(parsed);
    let again = start.clone();
    let mut scripts = MAX_SCRIPTS;
    let end = walk_at(parsed, start, 0, &mut scripts, visit);
    for temp in again.other_passes() {
        let mut scripts = MAX_SCRIPTS;
        let pass = Scope {
            temp,
            ..again.clone()
        };
        walk_at(parsed, pass, 0, &mut scripts, visit);
    }
    end
}

/// Commands that never make a link, whatever they are given, with those that change a file's mode,
/// owner, flags or access list and plain readers, which run no other program.
const NEVER_LINKS: &[&str] = &[
    "mkdir",
    "touch",
    "cd",
    "pushd",
    "popd",
    "echo",
    "printf",
    "cat",
    "ls",
    "rm",
    "rmdir",
    "test",
    "[",
    "true",
    "false",
    ":",
    "pwd",
    "export",
    "set",
    "unset",
    "chmod",
    "chown",
    "chgrp",
    "chflags",
    "chattr",
    "setfacl",
    "head",
    "tail",
    "wc",
    "stat",
    "file",
    "du",
    "df",
    "grep",
    "egrep",
    "fgrep",
    "diff",
    "cmp",
    "md5",
    "md5sum",
    "shasum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "cksum",
    "readlink",
    "realpath",
    "basename",
    "dirname",
    "od",
    "hexdump",
    "strings",
    "nl",
    "cut",
    "uniq",
    "comm",
];

/// Whether a command of the line `parsed` could make a link: any but those that never do
/// ([`NEVER_LINKS`]) and an archiver that makes none ([`archiver_makes_no_link`]), and those only
/// where the name runs that program: the line leaves names bound as they were ([`may_rebind`], read
/// once for the line), and the name is bare and the hook's PATH leads to it safely
/// ([`trusted_name`]). A script, an interpreter, a package manager or a build tool may, as `ln` and
/// the copies [`makes_links`] sees do; so may a script the parse does not see into.
pub(crate) fn may_make_links(parsed: &Parsed) -> bool {
    if !parsed.opaque_shell_scripts.is_empty() {
        return true;
    }
    let rebinds = std::cell::OnceCell::new();
    parsed
        .commands
        .iter()
        .any(|cmd| may_make_link(parsed, cmd, &rebinds))
}

/// Whether `cmd`, a command of the line `parsed`, could make a link ([`may_make_links`]);
/// `rebinds` keeps [`may_rebind`] of the line once it is read.
fn may_make_link(
    parsed: &Parsed,
    cmd: &SimpleCommand,
    rebinds: &std::cell::OnceCell<bool>,
) -> bool {
    let program = cmd.program();
    let never = (NEVER_LINKS.contains(&program.as_str()) || archiver_makes_no_link(cmd))
        && !*rebinds.get_or_init(|| may_rebind(parsed))
        && cmd.words.first().is_some_and(trusted_name);
    !program.is_empty() && !never
}

/// Whether no command of the line `parsed` runs after one spelled later: it defines no function, has
/// no loop, no script the parse does not see into and no job in the background.
pub(crate) fn runs_as_spelled(parsed: &Parsed) -> bool {
    if !parsed.functions.is_empty()
        || !parsed.opaque_shell_scripts.is_empty()
        || parsed.background
        || parsed.source.is_empty()
    {
        return false;
    }
    // A loop runs its body again after what follows in it. Any such word counts, quoted or not.
    let mut words = parsed
        .source
        .split(|c: char| c.is_whitespace() || ";&|(){}".contains(c));
    !words.any(|w| {
        matches!(
            w,
            "for" | "while" | "until" | "select" | "foreach" | "repeat"
        )
    })
}

/// Whether the line `parsed` runs its commands in the order it spells them, as far as what could
/// make a link goes ([`Scope::in_order`]): it defines no function, has no loop, no script the parse
/// does not see into and no job in the background, and no command that could make a link runs in
/// a pipe or is run by another command, beside or after one spelled later.
fn runs_in_order(parsed: &Parsed) -> bool {
    if !runs_as_spelled(parsed) {
        return false;
    }
    let rebinds = std::cell::OnceCell::new();
    parsed.commands.iter().enumerate().all(|(at, cmd)| {
        let beside = parsed
            .streams_of(at)
            .is_some_and(|s| s.pipes_in || s.pipes_out || s.carried);
        !beside || !may_make_link(parsed, cmd, &rebinds)
    })
}

/// Whether the archiver `cmd` makes no link: an archiver makes links only where it unpacks
/// (`tar -x`, `cpio -i` or `-p`, `pax -r`, `unzip` but to list or print, `7z x`), and `zip` never
/// does, unless it is told to run a program of the line's choosing
/// (`tar --checkpoint-action=exec=…`, `tar -I`, `zip -TT`).
fn archiver_makes_no_link(cmd: &SimpleCommand) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    // A short option cluster (`-czf`), or the first word of `tar`'s old style (`czf`).
    let short = |at: usize, word: &Word| {
        let text = word.text.as_str();
        match text.strip_prefix('-') {
            Some(flags) => !flags.starts_with('-'),
            None => at == 0 && text.chars().all(|c| c.is_ascii_alphabetic()),
        }
    };
    let flags = || {
        let clusters = args.iter().enumerate().filter(|(at, w)| short(*at, w));
        clusters.map(|(_, w)| w.text.trim_start_matches('-'))
    };
    let long = |names: &[&str]| {
        args.iter().any(|w| {
            let name = w.text.strip_prefix("--").unwrap_or_default();
            names.contains(&name.split('=').next().unwrap_or(name))
        })
    };
    match cmd.program().as_str() {
        "tar" | "gtar" | "bsdtar" => {
            let runs = [
                "to-command",
                "use-compress-program",
                "checkpoint-action",
                "info-script",
                "new-volume-script",
                "rsh-command",
                "rmt-command",
            ];
            let unpacks = long(&["extract", "get"]) || flags().any(|f| f.contains('x'));
            !unpacks && !long(&runs) && !flags().any(|f| f.contains(['I', 'F']))
        }
        "cpio" => {
            let creates = long(&["create"]) || flags().any(|f| f.contains('o'));
            let other = long(&["extract", "pass-through", "rsh-command"])
                || flags().any(|f| f.contains(['i', 'p']));
            creates && !other
        }
        "pax" => !flags().any(|f| f.contains('r')),
        "zip" => !long(&["unzip-command"]) && !args.iter().any(|w| w.text == "-TT"),
        "unzip" => args
            .iter()
            .any(|w| matches!(w.text.as_str(), "-l" | "-t" | "-v" | "-Z" | "-p" | "-c")),
        "7z" | "7za" | "7zz" => {
            let mut operands = args.iter().filter(|w| !w.text.starts_with('-'));
            !operands
                .next()
                .is_some_and(|w| matches!(w.text.as_str(), "x" | "e"))
        }
        _ => false,
    }
}

fn walk_at<'a>(
    parsed: &Parsed,
    start: Scope<'a>,
    depth: usize,
    scripts: &mut usize,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let mut outer: Vec<Scope<'a>> = Vec::new();
    let mut scope = start;
    // With `in_order`, what the commands run so far could make.
    let (mut made_links, mut made_folders) = (false, false);
    let rebinds = std::cell::OnceCell::new();
    // The first step enters the line itself, and the last one leaves it.
    for step in parsed.steps.iter().skip(1) {
        match step {
            Step::Enter { process } => {
                let inner = scope.inner(*process);
                outer.push(std::mem::replace(&mut scope, inner));
            }
            Step::Leave => scope = outer.pop().unwrap_or(scope),
            Step::Assign(word) => scope.assign(word, false),
            Step::Prefix(words) => {
                let given = words.iter().filter_map(|w| scope.given(w));
                let given = given.map(|(name, value)| {
                    let exported = true;
                    (name, Variable { value, exported })
                });
                scope.prefix = given.collect();
            }
            Step::Run(at) => {
                let Some(cmd) = parsed.commands.get(*at) else {
                    continue;
                };
                let makes = scope.in_order && may_make_link(parsed, cmd, &rebinds);
                if scope.in_order {
                    scope.links_may = made_links || makes;
                    scope.folders_may = made_folders;
                }
                visit(cmd, parsed.streams_of(*at), &scope);
                // `sh -c "rm -rf $D"`: this shell makes the text that one runs.
                if let Some(text) = dynamic_script(cmd) {
                    let process = cmd.program() != "eval";
                    walk_script(&text, &scope, process, depth, scripts, visit);
                }
                scope.after(cmd);
                made_links |= makes;
                made_folders |= makes || cmd.program() == "mkdir";
            }
            // `sh <<< "rm -rf $D"`, `watch "…"`, `echo '…' | sh`.
            Step::Script(at) => {
                if let Some(text) = parsed.opaque_shell_scripts.get(*at) {
                    walk_script(text, &scope, true, depth, scripts, visit);
                }
            }
        }
    }
    // The line's end comes after all it runs.
    if scope.in_order {
        scope.links_may = made_links;
        scope.folders_may = made_folders;
    }
    scope
}

/// Walk the script `text`, which a shell that sees `scope` makes and hands another one.
fn walk_script<'a>(
    text: &str,
    scope: &Scope<'a>,
    process: bool,
    depth: usize,
    scripts: &mut usize,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) {
    if depth >= MAX_DEPTH {
        return;
    }
    for code in scope.script(text) {
        let Some(left) = scripts.checked_sub(1) else {
            return;
        };
        *scripts = left;
        let inner = scope.script_inner(process);
        walk_at(&shell::parse(&code), inner, depth + 1, scripts, visit);
    }
}

/// What the commands of a known source print ([`known_source`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KnownSource {
    /// A new path of its own (`mktemp`), nothing in it.
    Fresh,
    /// A name or a path of a known kind: a date, the last or the folder part of a path, where the
    /// command is, a repository's folder, files or commit, a program's place, npm's folders.
    Names,
}

/// Whether the command substitution `code` prints a known kind of thing, which names nothing guarded
/// by itself: the one list of such sources, for every guard. `None` for any other, which stays at
/// worst: the session may have written what it prints a step earlier (`$(cat d.txt)`).
///
/// - `mktemp`; `date` with no letters of its own in its format; `basename`, `dirname`, `pwd`;
///   `git rev-parse` of its options and `HEAD`, `git ls-files`; `which`, `command -v`; `npm root`,
///   `npm bin`, `npm prefix`.
/// - One after another, or one where another fails (`||`); after a `cd` (`cd "$(dirname "$0")" &&
///   pwd`); and through `head`, `tail`, `sort`, `uniq` or `cut`.
/// - Each with words that name nothing either ([`names_nothing`]): `dirname "$(cat f)"` is none.
///
/// Ask it for a substitution [`Scope::texts`] cannot work out: `$(basename ~/.ssh)` is `.ssh`.
pub(crate) fn known_source(code: &str) -> Option<KnownSource> {
    let parsed = shell::parse(code);
    if parsed.unparseable || !parsed.opaque_shell_scripts.is_empty() {
        return None;
    }
    // The parser keeps no lookup (`command -v node`).
    let looks_up = code.contains("command -v") || code.contains("command -V");
    let mut found = looks_up.then_some(KnownSource::Names);
    // Those of a substitution in a word or of a subshell among them.
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let args = cmd.words.get(1..).unwrap_or_default();
        let quiet = || args.iter().all(names_nothing);
        let source = match cmd.program().as_str() {
            "mktemp" | "gmktemp" => KnownSource::Fresh,
            "date" | "gdate" if args.iter().all(prints_only_digits) => KnownSource::Names,
            // `basename PATH ENDING`: the ending it cuts off is none of what it prints.
            "basename" | "gbasename" if cuts_an_ending(args) => KnownSource::Names,
            "basename" | "gbasename" | "dirname" | "gdirname" | "which" if quiet() => {
                KnownSource::Names
            }
            "pwd" => KnownSource::Names,
            "git" if git_names_nothing(args) => KnownSource::Names,
            "npm" if quiet() && npm_folder(args) => KnownSource::Names,
            // It prints nothing.
            "cd" if quiet() => continue,
            // A part of what the source before it prints.
            "head" | "tail" | "sort" | "uniq" | "cut"
                if parsed.streams_of(at).is_some_and(|s| s.pipes_in)
                    && args.iter().all(is_option) =>
            {
                continue
            }
            _ => return None,
        };
        // One that is not fresh makes all of it so.
        if found != Some(KnownSource::Names) {
            found = Some(source);
        }
    }
    found
}

/// Whether what `word` spells out names nothing guarded: beside its expansions it holds no `~`, no
/// path from the root and no dot name other than `.` and `..`. The parser records the commands of
/// a substitution in it on their own.
fn names_nothing(word: &Word) -> bool {
    let quoted = |c: &char| matches!(c, '"' | '\'');
    let text: String = word.text.chars().filter(|c| !quoted(c)).collect();
    let mut spelled = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find(['$', '`']) {
        spelled.push_str(&rest[..at]);
        let Some((_, after)) = spelled_expansion(&rest[at..]) else {
            return false;
        };
        // An expansion stands for a part of a name.
        spelled.push('_');
        rest = after;
    }
    spelled.push_str(rest);
    let dot_name = |part: &str| part.starts_with('.') && !matches!(part, "." | "..");
    !spelled.starts_with('/') && !spelled.contains('~') && !spelled.split('/').any(dot_name)
}

/// Whether `args` of `basename` are a path that names nothing and an ending to cut off.
fn cuts_an_ending(args: &[Word]) -> bool {
    matches!(args, [path, _] if !path.text.starts_with('-') && names_nothing(path))
}

/// Whether `word` is an option or a number.
fn is_option(word: &Word) -> bool {
    word.text.starts_with('-') || word.text.chars().all(|c| c.is_ascii_digit())
}

/// Whether `word`, an operand or option of `date`, puts no letters of its own in what it prints: a
/// format of its fields and of `T`, `Z` and marks (`+%Y%m%dT%H%M%S`), or an option.
fn prints_only_digits(word: &Word) -> bool {
    let Some(format) = word.text.strip_prefix('+') else {
        return !word.text.contains('+');
    };
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => {
                while chars.next_if(|c| "-_0^#:".contains(*c)).is_some() {}
                chars.next();
            }
            'T' | 'Z' | '_' | '-' | ':' | '.' | ' ' | '"' | '\'' => {}
            c if c.is_ascii_digit() => {}
            _ => return false,
        }
    }
    true
}

/// Whether `git` with `args` prints a known kind of thing: `ls-files`, or `rev-parse` of its options
/// and of `HEAD` or `@` (another name that is no commit prints as it is).
fn git_names_nothing(args: &[Word]) -> bool {
    let mut words = args.iter();
    let sub = loop {
        match words.next().map(|w| w.text.as_str()) {
            // The folder it runs in, a setting.
            Some("-C" | "-c") => {
                words.next();
            }
            Some(text) if text.starts_with('-') => {}
            Some(text) => break text,
            None => return false,
        }
    };
    let commit = |text: &str| text.starts_with("HEAD") || text.starts_with('@');
    match sub {
        "ls-files" => words.all(names_nothing),
        "rev-parse" => words.all(|w| {
            let text = w.text.as_str();
            (text.starts_with("--") && text != "--sq-quote") || text == "-q" || commit(text)
        }),
        _ => false,
    }
}

/// Whether `npm` with `args` prints one of its folders (`npm root -g`).
fn npm_folder(args: &[Word]) -> bool {
    let mut words = args.iter().filter(|w| !w.text.starts_with('-'));
    let sub = words.next().map(|w| w.text.as_str());
    matches!(sub, Some("root" | "bin" | "prefix")) && words.next().is_none()
}

/// The expansion that `text` starts with, as spelled (`$NAME`, `${…}`, `$(…)`, `` `…` ``, a lone
/// `$`), and what follows it; `None` when it does not end or is arithmetic.
fn spelled_expansion(text: &str) -> Option<(&str, &str)> {
    let end = if let Some(code) = text.strip_prefix('`') {
        code.find('`')? + 2
    } else if text.starts_with("$((") {
        return None;
    } else if text.starts_with("$(") {
        closing(text, '(', ')')? + 1
    } else if text.starts_with("${") {
        closing(text, '{', '}')? + 1
    } else {
        let name = leading_name(&text[1..]);
        match text[1..].chars().next() {
            Some(c) if name.is_empty() && (c.is_ascii_digit() || "@*#?-$!'\"".contains(c)) => 2,
            _ => 1 + name.len(),
        }
    };
    Some(text.split_at(end))
}

/// The index of the `close` that ends the group `text` opens with its first `open`.
fn closing(text: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in text.char_indices() {
        if c == open {
            depth += 1;
        } else if c == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// Whether `spelled` is a positional or special parameter (`$1`, `$@`, `${1:-x}`).
fn is_parameter(spelled: &str) -> bool {
    let name = spelled.trim_start_matches(['$', '{']);
    !spelled.starts_with(['`']) && !spelled.starts_with("$(") && leading_name(name).is_empty()
}

/// The variable name `text` starts with; empty when it starts with none.
fn leading_name(text: &str) -> &str {
    let end = text.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    let name = &text[..end.unwrap_or(text.len())];
    match name.starts_with(|c: char| c.is_ascii_digit()) {
        true => "",
        false => name,
    }
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && leading_name(text) == text
}

/// Whether the shell expands `text`, unquoted, to the files it matches.
pub(crate) fn is_pattern(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// `text` without zsh's qualifiers behind a pattern (`*(N)`); with `D` among them it matches dot
/// names too.
fn unqualified(text: &str) -> Vec<String> {
    let whole = || vec![text.to_string()];
    let Some((pattern, qualifiers)) = text.strip_suffix(')').and_then(|t| t.rsplit_once('('))
    else {
        return whole();
    };
    let are_qualifiers = !qualifiers.is_empty()
        && qualifiers
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "./@^#%+-=,:".contains(c));
    if !(are_qualifiers && is_pattern(pattern)) {
        return whole();
    }
    let mut found = vec![pattern.to_string()];
    if qualifiers.contains('D') {
        let (dir, name) = pattern.split_at(pattern.rfind('/').map_or(0, |i| i + 1));
        found.push(format!("{dir}.{name}"));
    }
    found
}

/// `text` with its brace groups expanded, as the shell does first (`a{b,c{d,e}}`).
fn braces(text: &str) -> Vec<String> {
    let mut from = 0;
    while let Some(open) = text[from..].find('{').map(|i| from + i) {
        let Some(close) = closing(&text[open..], '{', '}').map(|i| open + i) else {
            break;
        };
        if text[..open].ends_with('$') {
            from = close + 1;
            continue;
        }
        let mut depth = 0usize;
        let alternatives: Vec<&str> = text[open + 1..close]
            .split(|c| {
                match c {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                c == ',' && depth == 0
            })
            .collect();
        if alternatives.len() < 2 {
            from = open + 1;
            continue;
        }
        let (before, after) = (&text[..open], &text[close + 1..]);
        let texts = alternatives.iter().flat_map(|alternative| {
            let rest = braces(&format!("{alternative}{after}"));
            rest.into_iter().map(move |rest| format!("{before}{rest}"))
        });
        return texts.take(MAX_TEXTS).collect();
    }
    vec![text.to_string()]
}

/// The home of user `name` by the platform's convention.
fn other_home(name: &str) -> String {
    match (name, cfg!(target_os = "macos")) {
        ("root", true) => "/var/root".into(),
        ("root", false) => "/root".into(),
        (u, true) => format!("/Users/{u}"),
        (u, false) => format!("/home/{u}"),
    }
}

/// `text` made absolute against `cwd` and folded as text, as the shell's own `cd` and Claude
/// Code's file tools take it. Where the system opens a path, a `..` after a link steps back from
/// where the link leads: a caller that judges that place takes [`readings`]. `None` for an empty
/// text or a relative one with no known `cwd`.
pub(crate) fn absolute(text: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    rooted(text, cwd).map(|path| lexical(&path))
}

/// Where the word `text`, run in `cwd`, lands when a `..` in it follows a link or a name that is
/// not there ([`crate::localfs::landing`]), for a gate that reads words without the line's
/// [`Scope`]: `~`, `$HOME`, `$PWD` and the temporary folder's variables are filled in as a line's
/// first command sees them, those once for each folder they may name ([`walk`]). Nothing where the
/// text names the place itself, and when it holds another expansion or stands for several paths,
/// which the hook cannot place.
pub(crate) fn landed(text: &str, cwd: Option<&Path>) -> Vec<Landing> {
    if !names_parent(text) {
        return Vec::new();
    }
    let env = |name: &str| std::env::var(name).ok();
    let homes = session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let mut scope = Scope::new(&env, home, None, Path::new("/"), false);
    scope.dir = cwd.map(Path::to_path_buf);
    let word = Word::spelled(text);
    let one = |scope: &Scope| match <[Landing; 1]>::try_from(scope.landings(&word)) {
        Ok([only]) => Some(only),
        Err(_) => None,
    };
    let mut found: Vec<Landing> = one(&scope).into_iter().collect();
    for temp in scope.other_passes() {
        found.extend(one(&Scope {
            temp,
            ..scope.clone()
        }));
    }
    found
}

/// The places the path `text` names for a command in `cwd`: its text folded as now and, where a
/// `..` in it follows a link, where the kernel takes it ([`crate::localfs::landing`]). Judged
/// both ways, the stricter verdict counts: a link the line points elsewhere before it runs is
/// judged by its text too. Empty for an empty text or a relative one with no known `cwd`.
pub(crate) fn readings(text: &str, cwd: Option<&Path>) -> Vec<PathBuf> {
    let Some(path) = rooted(text, cwd) else {
        return Vec::new();
    };
    let folded = lexical(&path);
    // A link to what is not there yet counts from where it points too.
    match crate::localfs::landing_of(&path).into_place() {
        Some(real) if real != folded => vec![folded, real],
        _ => vec![folded],
    }
}

/// The parts of the pattern `text` before its first wildcard part (`/a/b` of `/a/b/*/c`), the
/// root kept; all of it when no part has one.
fn literal_part(text: &str) -> &str {
    let mut start = 0;
    for part in text.split('/') {
        if is_pattern(part) {
            let before = &text[..start];
            return match before.len() > 1 {
                true => before.trim_end_matches('/'),
                false => before,
            };
        }
        start += part.len() + 1;
    }
    text
}

/// Whether `text` is a URL (`scheme://…`): a scheme of a letter then letters, digits, `+`, `-` or
/// `.`, as RFC 3986 spells one.
fn is_url(text: &str) -> bool {
    let Some((scheme, _)) = text.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Whether `text` has a `..` part.
pub(crate) fn names_parent(text: &str) -> bool {
    text.split(['/', '\\']).any(|part| part == "..")
}

/// `text` as `realpath` prints it: joined to `cwd`, its deepest existing part resolved (links
/// followed, `..` from where they lead) and the rest as spelled ([`crate::localfs::resolved_prefix`]).
fn resolved(text: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let path = rooted(text, cwd)?;
    Some(crate::localfs::resolved_prefix(&path))
}

/// `text` joined to `cwd` where it is relative; `None` for an empty text, a URL, which names no
/// file here, or a relative one with no known `cwd`.
fn rooted(text: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    if text.is_empty() || is_url(text) {
        return None;
    }
    let text = native(text);
    let path = Path::new(text.as_ref());
    if path.has_root() {
        return Some(path.to_path_buf());
    }
    cwd.map(|c| c.join(path))
}

/// The existing paths the unquoted pattern `text` matches for a command running in `cwd` (as in the
/// shell, a name's leading dot matches only a dot; `**` is one directory or none), each followed by
/// where its links lead when that is elsewhere ([`crate::localfs::with_link_readings`]). At most
/// [`MAX_ENTRIES`] directory entries are listed ([`matches_within`]).
pub(crate) fn matches(text: &str, cwd: Option<&Path>) -> Vec<PathBuf> {
    let found = matched(text, cwd);
    let pattern = match (Path::new(text).has_root(), cwd) {
        (false, Some(cwd)) => cwd.join(text).to_string_lossy().into_owned(),
        _ => text.to_string(),
    };
    crate::localfs::with_link_readings(found, &pattern)
}

/// The paths [`matches`] gives, as matched only: for a guard that resolves each one itself and
/// knows whether its command follows a link at the end (`rm` does not).
pub(crate) fn matched(text: &str, cwd: Option<&Path>) -> Vec<PathBuf> {
    matches_within(text, cwd, MAX_ENTRIES).0
}

/// [`matches`] listing at most `limit` directory entries, with whether it listed all there were:
/// `false` when it stopped with entries left unseen. A listing gives names; only the paths that
/// match are looked up.
pub(crate) fn matches_within(text: &str, cwd: Option<&Path>, limit: usize) -> (Vec<PathBuf>, bool) {
    // Each pattern a form the `glob` crate reads otherwise stands for, the entries shared.
    let mut entries_left = limit;
    let mut found: Vec<PathBuf> = Vec::new();
    let mut complete = true;
    for form in crate::localfs::glob_forms(text) {
        let (more, all) = form_matches_within(&form, cwd, &mut entries_left);
        complete &= all;
        for path in more {
            if !found.contains(&path) {
                found.push(path);
            }
        }
    }
    (found, complete)
}

/// [`matches_within`] of one pattern in the `glob` crate's own reading.
fn form_matches_within(
    text: &str,
    cwd: Option<&Path>,
    entries_left: &mut usize,
) -> (Vec<PathBuf>, bool) {
    let text = native(text);
    let path = Path::new(text.as_ref());
    let mut found = match (path.has_root(), cwd) {
        (true, _) => vec![PathBuf::new()],
        (false, Some(cwd)) => vec![cwd.to_path_buf()],
        (false, None) => return (Vec::new(), true),
    };
    let mut complete = true;
    // Whether the paths are entries just listed, which are there without a look.
    let mut listed = false;
    for part in path.components() {
        let name = match part {
            Component::Normal(name) => name.to_string_lossy(),
            Component::CurDir => continue,
            // As the text folds, and as the kernel steps back: from where a link leads
            // ([`readings`]).
            Component::ParentDir => {
                let moved: Vec<PathBuf> = found
                    .iter()
                    .filter_map(|p| crate::localfs::landing_of(&p.join("..")).into_place())
                    .collect();
                for p in &mut found {
                    p.pop();
                }
                found.extend(moved);
                // Many matches step back to few folders: each is kept once.
                let mut seen = std::collections::HashSet::new();
                found.retain(|p| seen.insert(p.clone()));
                listed = false;
                continue;
            }
            root => {
                found.iter_mut().for_each(|p| p.push(root.as_os_str()));
                continue;
            }
        };
        if !is_pattern(&name) {
            found.iter_mut().for_each(|p| p.push(name.as_ref()));
            listed = false;
            continue;
        }
        listed = true;
        let Ok(pattern) = glob::Pattern::new(&name.replace("**", "*").replace("[^", "[!")) else {
            return (Vec::new(), true);
        };
        let mut next = match name.as_ref() {
            "**" => found.clone(),
            _ => Vec::new(),
        };
        for dir in &found {
            // One listing of a folder for all the checks of a line ([`crate::localfs::listed`]).
            let Some(listed) = crate::localfs::listed(dir) else {
                continue;
            };
            complete &= listed.complete;
            for entry in &listed.names {
                let Some(left) = entries_left.checked_sub(1) else {
                    complete = false;
                    break;
                };
                *entries_left = left;
                let entry_name = entry.to_string_lossy();
                if name.starts_with('.') == entry_name.starts_with('.')
                    && pattern.matches(&entry_name)
                {
                    next.push(dir.join(entry));
                }
            }
        }
        found = next;
    }
    if !listed {
        found.retain(|p| crate::localfs::symlink_metadata(p).is_ok());
    }
    (found, complete)
}

/// `text` as the filesystem spells it: what Git Bash calls `/c/x` and `/tmp/x` is elsewhere on
/// Windows. Unchanged on other systems.
fn native(text: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        let temp = std::env::temp_dir();
        if let Some(path) = windows_path(text, &temp.to_string_lossy()) {
            return Cow::Owned(path);
        }
    }
    Cow::Borrowed(text)
}

/// `path` as the shell has it in a variable: on Windows with `/`, as Git Bash has its home and the
/// directory it is in. A script made of one with `\` would lose them.
fn spelled(path: &Path) -> String {
    let text = path.to_string_lossy();
    match cfg!(windows) {
        true => crate::localfs::without_verbatim(&text).replace('\\', "/"),
        false => text.into_owned(),
    }
}

/// The Windows path Git Bash means by `text`, with `temp` the temporary folder: a drive for a
/// first part of one letter, `temp` for `/tmp`. `None` for anything else: the rest of its `/` is
/// its own installation.
fn windows_path(text: &str, temp: &str) -> Option<String> {
    let rest = text.strip_prefix('/')?;
    let (first, after) = rest.split_once('/').unwrap_or((rest, ""));
    match first.as_bytes() {
        [drive] if drive.is_ascii_alphabetic() => Some(format!("{first}:/{after}")),
        b"tmp" => Some(format!("{}/{after}", temp.trim_end_matches(['/', '\\']))),
        _ => None,
    }
}

/// Whether `path` (absolute) is a temporary folder or in one.
pub(crate) fn is_temp(path: &Path) -> bool {
    let text = format!("{}/", folded(path).trim_end_matches('/'));
    TEMP_ROOTS.iter().any(|root| text.starts_with(root)) || (cfg!(windows) && windows_temp(&text))
}

/// Whether the folded Windows path `text` (with a trailing `/`) is in a user's, the system's or a
/// drive's temporary folder.
fn windows_temp(text: &str) -> bool {
    let on_drive = text.split_once(":/").map_or("", |(_, rest)| rest);
    text.contains("/appdata/local/temp/")
        || ["windows/temp/", "temp/", "tmp/"]
            .iter()
            .any(|root| on_drive.starts_with(root))
}

/// `path` with `.` dropped and `..` folded into its parent (never above the root).
pub(crate) fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The home directories of this session: `$HOME` (`%USERPROFILE%` when unset) as given and
/// resolved.
pub(crate) fn session_homes() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let var = |name: &str| std::env::var_os(name).filter(|h| !h.is_empty());
    if let Some(home) = var("HOME").or_else(|| var("USERPROFILE")) {
        let home = PathBuf::from(native(&home.to_string_lossy()).into_owned());
        if home.has_root() {
            if let Ok(real) = crate::localfs::canonicalize(&home) {
                if real != home {
                    out.push(real);
                }
            }
            out.insert(0, home);
        }
    }
    out
}

/// Lowercased `/`-separated text of `path`, for comparing on case-insensitive filesystems.
pub(crate) fn folded(path: &Path) -> String {
    secretpath::normalize(&path.to_string_lossy(), None)
}

/// Whether two directories are the same, by name.
pub(crate) fn same(a: &Path, b: &Path) -> bool {
    folded(a).trim_end_matches('/') == folded(b).trim_end_matches('/')
}

/// Whether `path` (absolute, folded by [`lexical`]) is a home directory: one of `homes`, or by
/// convention `/home/<u>`, `/Users/<u>`, `/root`, `/var/root`, `X:/Users/<u>`.
pub(crate) fn is_home(path: &Path, homes: &[PathBuf]) -> bool {
    let text = folded(path);
    let text = text.trim_end_matches('/');
    if homes
        .iter()
        .any(|h| folded(h).trim_end_matches('/') == text)
    {
        return true;
    }
    let segs: Vec<&str> = text.split('/').filter(|s| !s.is_empty()).collect();
    match segs.as_slice() {
        ["root"] | ["var", "root"] => true,
        // macOS' folder for every user.
        ["users", "shared"] => false,
        ["home" | "users", user] => !user.is_empty(),
        [drive, "users", user] => drive.ends_with(':') && !user.is_empty(),
        // Windows' own, seen from WSL.
        ["mnt", drive, "users", user] => drive.len() == 1 && !user.is_empty(),
        _ => false,
    }
}

/// The home `path` sits directly or deeper in, and the rest of it: `(home, rest)`.
pub(crate) fn split_home(path: &Path, homes: &[PathBuf]) -> Option<(PathBuf, PathBuf)> {
    path.ancestors()
        .skip(1)
        .find(|a| is_home(a, homes))
        .and_then(|home| {
            path.strip_prefix(home)
                .ok()
                .map(|rest| (home.to_path_buf(), rest.to_path_buf()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `path` with `/` separators, as on every system.
    fn shown(path: &Path) -> String {
        path.to_string_lossy().replace('\\', "/")
    }

    fn scope<'a>(env: &'a dyn Fn(&str) -> Option<String>, part: bool) -> Scope<'a> {
        let home = Some(Path::new("/home/u"));
        let root = Some(Path::new("/work/proj"));
        Scope::new(env, home, root, Path::new("/work/proj"), part)
    }

    /// The arguments of every `show` that `command` runs, each with the texts it stands for (`?`:
    /// none), and the variables in them that read as empty.
    fn shows_in(command: &str, part: bool) -> (Vec<String>, Vec<String>) {
        let env = |name: &str| (name == "BASE").then(|| "/srv/it's".to_string());
        let (mut seen, mut empty) = (Vec::new(), Vec::new());
        targets_walk(command, scope(&env, part), &mut |cmd, scope| {
            if cmd.program() != "show" {
                return;
            }
            for word in &cmd.words[1..] {
                let texts = scope.texts(word);
                empty.extend(texts.iter().flat_map(|t| t.empty.clone()));
                let texts: Vec<String> = texts.into_iter().map(|t| t.text).collect();
                seen.push(match texts.is_empty() {
                    true => "?".to_string(),
                    false => texts.join(" "),
                });
            }
        });
        (seen, empty)
    }

    fn targets_walk<'a>(
        command: &str,
        start: Scope<'a>,
        visit: &mut dyn FnMut(&SimpleCommand, &Scope<'a>),
    ) {
        walk(&shell::parse(command), start, &mut |cmd, _, scope| {
            visit(cmd, scope)
        });
    }

    #[track_caller]
    fn assert_shows(command: &str, want: &[&str]) {
        assert_eq!(shows_in(command, false).0, want, "{command}");
    }

    #[test]
    fn homes_directories_and_the_environment() {
        let root = if cfg!(target_os = "macos") {
            "/var/root"
        } else {
            "/root"
        };
        assert_shows(
            "show ~ ~/x ~root \"$HOME/x\" '~'",
            &["/home/u", "/home/u/x", root, "/home/u/x", "~"],
        );
        assert_shows(
            "show $(pwd)/x \"$PWD\" `pwd`",
            &["/work/proj/x", "/work/proj", "/work/proj"],
        );
        assert_shows(
            "show $(git rev-parse --show-toplevel 2>/dev/null)/x",
            &["/work/proj/x"],
        );
        // `TMPDIR`, which the hook does not have: `/tmp`, and unset on a pass of its own.
        assert_shows(
            "show $BASE/x ${TMPDIR}/x",
            &["/srv/it's/x", "/tmp/x", "/srv/it's/x", "/x"],
        );
        assert_shows("show $(cat list) $1 \"$@\" $RANDOM", &["?", "?", "?", "?"]);
    }

    /// A line whose temporary folder's variable names another folder than Claude Code's is
    /// walked again with it naming Claude Code's, which a command in its sandbox reads: a `cd`
    /// into it holds on each pass.
    #[test]
    fn a_temporary_folder_is_the_hooks_and_claude_codes() {
        let base = std::env::temp_dir().join(format!("sas-targets-temp-{}", std::process::id()));
        let claude = base.join("claude-501");
        std::fs::create_dir_all(&claude).unwrap();
        let claude = shown(&claude);
        let shows = |command: &str, env: &dyn Fn(&str) -> Option<String>| {
            let mut seen = Vec::new();
            targets_walk(command, scope(env, false), &mut |cmd, scope| {
                if cmd.program() == "show" {
                    let paths = cmd.words[1..].iter().flat_map(|w| scope.paths(w));
                    seen.extend(paths.map(|path| shown(&path)));
                }
            });
            seen
        };
        let own = |name: &str| (name == "TMPDIR").then(|| "/var/t".to_string());
        // `TMP` and `TEMP` that the hook does not have are unset.
        let line = "show $TMPDIR/x \"${TMP}\"/y ${TEMP:-/z}/w";
        assert_eq!(shows(line, &own), ["/var/t/x", "/y", "/z/w"]);
        // `TMPDIR` that it does not have is `/tmp`, and unset on a pass of its own.
        let none = |_: &str| None;
        assert_eq!(
            shows("show $TMPDIR/x $TMP/y", &none),
            ["/tmp/x", "/y", "/x", "/y"]
        );
        // `TMP` that it has is its value, and unset on a pass of its own.
        let tmp = |name: &str| (name == "TMP").then(|| "/var/x".to_string());
        assert_eq!(
            shows("show $TMP/y ${TMP:-/z}/w", &tmp),
            ["/var/x/y", "/var/x/w", "/y", "/z/w"]
        );
        // Claude Code's folder names `TMPDIR` alone.
        shell::with_claude_temp(&claude, || {
            assert_eq!(
                shows(line, &own),
                [
                    "/var/t/x".to_string(),
                    "/y".to_string(),
                    "/z/w".to_string(),
                    format!("{claude}/x"),
                    "/y".to_string(),
                    "/z/w".to_string(),
                ]
            );
            assert_eq!(
                shows("cd \"$TMPDIR\"/a && show ../x", &own),
                ["/var/t/x".to_string(), format!("{claude}/x")]
            );
            // The line's own value on each pass, and the hook's where Claude Code's is the same
            // folder.
            let given = shows("TMPDIR=/w; show $TMPDIR/x", &own);
            assert!(given.iter().all(|path| path == "/w/x"), "{given:?}");
            let same = |name: &str| (name == "TMPDIR").then(|| format!("{claude}/"));
            assert_eq!(shows("show $TMPDIR/x", &same), [format!("{claude}/x")]);
        });
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_variable_that_nothing_sets_reads_as_empty() {
        let (seen, empty) = shows_in("show $NOPE/usr \"${NOPE}\"", false);
        assert_eq!(seen, ["/usr", ""]);
        assert_eq!(empty, ["NOPE", "NOPE"]);
        let (_, empty) = shows_in("X=; show \"$X/etc\"", false);
        assert_eq!(empty, ["X"]);
        // Something may have set it.
        for line in [
            "export $(grep -v '^#' .env | xargs); show $NOPE",
            "fish -c 'set NOPE a; show $NOPE'",
            "source env.sh; show $NOPE",
            ". ./env.sh && show $NOPE",
            "[ -n \"$NOPE\" ] && show $NOPE",
            "if [[ -z ${NOPE} ]]; then exit; fi; show $NOPE",
            "test -d \"$NOPE\" && show $NOPE",
            ": \"${NOPE:?}\"; show $NOPE",
            "read -r NOPE; show $NOPE",
        ] {
            assert_shows(line, &["?"]);
        }
        assert_eq!(
            shows_in("show ${NOPE:-a}", true).0,
            ["a"],
            "a default is one anywhere"
        );
        assert_eq!(
            shows_in("show $NOPE", true).0,
            ["?"],
            "a part of another line"
        );
        assert_shows("unset BASE; show \"$BASE\"", &[""]);
    }

    #[test]
    fn defaults_errors_and_alternatives() {
        assert_shows(
            "show ${NOPE:-/srv/d}/x ${NOPE-~/d} ${NOPE:+/a}/x",
            &["/srv/d/x", "/home/u/d", "/x"],
        );
        assert_shows(
            "show ${NOPE:?} ${NOPE?unset} ${NOPE:-$(x)} ${BASE#/}",
            &["?"; 4],
        );
        assert_shows(
            "D=/a/; show ${D:?} ${D%/}/b ${D:+/c}",
            &["/a/", "/a/b", "/c"],
        );
        assert_shows(": \"${D:=dist}\"; show $D", &["dist"]);
    }

    #[test]
    fn what_the_line_assigns() {
        assert_shows("D=~/x; show \"$D\"/y", &["/home/u/x/y"]);
        assert_shows("H=$HOME; D=\"$H/x\" && show $D", &["/home/u/x"]);
        assert_shows(
            "D=$(pwd); cd /srv/a && show $D $PWD",
            &["/work/proj", "/srv/a"],
        );
        assert_shows(
            "D=$(mktemp -d); show $D; D=$PWD; show $D",
            &["/tmp/safe-ai-skill-temp", "/work/proj"],
        );
        assert_shows("D=a; show $D; D+=/b; show $D", &["a", "a/b"]);
        assert_shows("D=a show $D", &[""]);
        assert_shows("D=a true; show $D", &[""]);
        assert_shows("if true; then D=a; fi; show $D", &["a"]);
        assert_shows("a=(x ~/y \"b c\"); show \"${a[@]}\"", &["x /home/u/y b c"]);
        assert_shows(
            "a=(x y); for d in \"${a[@]}\"; do show $d/z; done",
            &["x/z y/z"],
        );
        assert_shows("a=($(ls)); show \"${a[@]}\"", &["?"]);
        assert_shows(
            "export HOME=$(mktemp -d); show ~/x",
            &["/tmp/safe-ai-skill-temp/x"],
        );
        // What `mktemp` prints is a fresh path in a temporary folder, with a template too; one it
        // may not make there stays unknown.
        assert_shows(
            "D=$(mktemp -d -t x.XXXXXX); show $D/.ssh/authorized_keys `mktemp`",
            &[
                "/tmp/safe-ai-skill-temp/.ssh/authorized_keys",
                "/tmp/safe-ai-skill-temp",
            ],
        );
        assert_shows("show $(mktemp -d $(get-dir)/x.XX)", &["?"]);
        assert_shows("export HOME=/h; show ~/x", &["/h/x"]);
        assert_shows("D=a # it's\nshow $D", &["a"]);
    }

    #[test]
    fn loops_stand_for_each_word() {
        assert_shows(
            "for d in a ~/b; do show \"$d\"/x; done",
            &["a/x /home/u/b/x"],
        );
        assert_shows("for d in $(ls); do show $d; done", &["?"]);
        assert_shows("for d; do show $d; done", &["?"]);
        assert_shows("foreach d (a ~/b); show $d; end", &["a /home/u/b"]);
        assert_shows(
            "for a in x y; do for b in 1 2; do show $a$b; done; done",
            &["x1 x2 y1 y2"],
        );
        assert_shows("while read -r d; do show $d; done < f", &["?"]);
    }

    #[test]
    fn scripts_inside_the_line() {
        // A subshell sees the line's variables, and what it sets is gone with it.
        assert_shows("D=a; (show $D; D=b; show $D); show $D", &["a", "b", "a"]);
        assert_shows("D=a; x=$(show $D)", &["a"]);
        assert_shows("D=a; eval 'show $D'", &["a"]);
        // A process sees what is exported.
        assert_shows("D=a; sh -c 'show $D'", &[""]);
        assert_shows("export D=a; sh -c 'show $D'", &["a"]);
        assert_shows("D=a; export D; sh -c 'show $D'", &["a"]);
        assert_shows("set -a; D=a; sh -c 'show $D'", &["a"]);
        assert_shows("D=a sh -c 'show $D'; show $D", &["a", ""]);
        assert_shows(
            "bash -c 'D=a; for e in x y; do show $D/$e; done'",
            &["a/x a/y"],
        );
        let find = "find . -exec sh -c 'for d; do show \"$d\"/x; done' _ {} +";
        let (seen, _) = shows_in(find, false);
        assert!(
            !seen.is_empty() && seen.iter().all(|s| s == "?"),
            "{seen:?}"
        );
        assert_shows("bash <<'EOF'\nD=a\nshow $D\nEOF", &["a"]);
        assert_shows("D=a; bash <<'EOF'\nshow $D\nEOF", &[""]);
        assert_shows("D=a; bash <<EOF\nshow $D\nEOF", &["a"]);
        // Lines that this shell reads and runs itself.
        for run in ["eval \"$c\"", "$c"] {
            let line = format!("D=a; while read -r c; do {run}; done <<'EOF'\nshow $D\nEOF");
            assert_shows(&line, &["a"]);
        }
        // This shell makes the text of a double-quoted script.
        assert_shows("D=a; sh -c \"show $D/x\"", &["a/x"]);
        assert_shows("D=a; sudo bash -c \"E=b; show $D/\\$E\"", &["a/b"]);
        assert_shows("sh -c \"show $(x)/y $NOPE/z\"", &["?", "/z"]);
        // What a substitution prints is as little known through a variable.
        for line in [
            "T=$(x); sh -c \"show $T/y\"",
            "T=$(x) && eval \"show $T/y\"",
            "T=$(x); sh <<< \"show $T/y\"",
            "T=$(x); echo \"show $T/y\" | sh",
            "T=$(x); bash <<EOF\nshow $T/y\nEOF",
            "for t in $(x); do sh -c \"show $t/y\"; done",
            "x | while read -r t; do sh -c \"show $t/y\"; done",
            "show $_/y",
        ] {
            assert_shows(line, &["?"]);
        }
        // Once for each value, the last one first.
        assert_shows("for d in a b; do sh -c \"show $d\"; done", &["b", "a"]);
    }

    /// The directories each `show` in `command` runs in.
    #[track_caller]
    fn assert_runs_in(command: &str, want: &[&str]) {
        let env = |_: &str| None;
        let mut seen = Vec::new();
        targets_walk(command, scope(&env, false), &mut |cmd, scope| {
            if cmd.program() == "show" {
                seen.push(scope.dir.as_deref().map_or("?".to_string(), shown));
            }
        });
        assert_eq!(seen, want, "{command}");
    }

    #[test]
    fn directories_are_followed() {
        assert_runs_in(
            "cd sub && show; cd ..; show",
            &["/work/proj/sub", "/work/proj"],
        );
        assert_runs_in("cd; show; cd -; show", &["/home/u", "/work/proj"]);
        assert_runs_in("cd ~/x/../y && show", &["/home/u/y"]);
        assert_runs_in(
            "cd \"$NOPE\" && show; cd $NOPE && show",
            &["/work/proj", "/home/u"],
        );
        assert_runs_in("cd $(mktemp -d) && show", &["/tmp/safe-ai-skill-temp"]);
        assert_runs_in("cd a b; show", &["?"]);
        assert_runs_in("pushd a; show; popd; show", &["/work/proj/a", "/work/proj"]);
        // What a subshell or a substitution does stays in it.
        assert_runs_in("(cd a && show) && show", &["/work/proj/a", "/work/proj"]);
        assert_runs_in("B=$(cd a && show); show", &["/work/proj/a", "/work/proj"]);
        assert_runs_in(
            "cd a && (cd .. && show) && show",
            &["/work/proj", "/work/proj/a"],
        );
        assert_runs_in("sh -c 'cd a; show'; show", &["/work/proj/a", "/work/proj"]);
        assert_runs_in("{ cd a; show; }; show", &["/work/proj/a", "/work/proj/a"]);
        assert_runs_in("cd a; sh -c \"show $X\"", &["/work/proj/a"]);
        // A script runs where the line hands it to a shell, and once.
        for line in [
            "cd a; echo show | sh; cd ..",
            "cd a; sh <<< \"show $X\"; cd ..",
            "cd a; D=b; sh -c \"show $D\"; cd ..",
            "cd a; D=b; sh <<< \"show $D\"; cd ..",
            "cd a; { echo :; echo show; } | sh; cd ..",
            "cd a; run() { bash -s; }; echo show | run; cd ..",
            "cd a; echo c2hvdw== | base64 -d | sh; cd ..",
            "cd a; echo show > >(sh); cd ..",
        ] {
            assert_runs_in(line, &["/work/proj/a"]);
        }
    }

    #[test]
    fn brace_groups() {
        for (text, want) in [
            ("~/{Documents,Desktop}", "~/Documents ~/Desktop"),
            ("./{*,.*}", "./* ./.*"),
            ("{,.[!.],..?}*", "* .[!.]* ..?*"),
            ("{a,b}/{c,d}", "a/c a/d b/c b/d"),
            ("x{a,b{c,d}}", "xa xbc xbd"),
            ("${HOME}/{a,b}", "${HOME}/a ${HOME}/b"),
            ("${X:-{a,b}}", "${X:-{a,b}}"),
            ("plain", "plain"),
            ("{a}", "{a}"),
            ("a{1..3}", "a{1..3}"),
            ("{a,b", "{a,b"),
        ] {
            assert_eq!(braces(text).join(" "), want, "{text}");
        }
        assert_eq!(braces(&"{a,b}".repeat(40)).len(), MAX_TEXTS);
    }

    #[test]
    fn glob_qualifiers_of_zsh() {
        for (text, want) in [
            ("~/*(N)", "~/*"),
            ("./*(DN)", "./* ./.*"),
            ("*(.)", "*"),
            ("f(x)", "f(x)"),
            ("*(a|b)", "*(a|b)"),
            ("*", "*"),
        ] {
            assert_eq!(unqualified(text).join(" "), want, "{text}");
        }
    }

    #[test]
    fn long_lines_are_walked_in_time() {
        let words = "export const a = 1; local readonly read\n".repeat(3000);
        let line = format!("cat > x.ts <<'EOF'\n{words}EOF\nshow $(pwd)");
        assert_shows(&line, &["/work/proj"]);
        // A value that doubles, or a word of many lists, is given up.
        let long = "D=xxxxxxxx; ".to_string() + &"D=$D$D; ".repeat(60) + "show $D";
        assert_shows(&long, &["?"]);
        let many = "D=a; ".to_string() + &"D=$D/x; ".repeat(2000) + "show $D";
        assert_eq!(shows_in(&many, false).0.len(), 1);
        let wide = "{a,b}".repeat(60) + "/*";
        assert_eq!(braces(&wide).len(), MAX_TEXTS);
    }

    #[test]
    fn git_bash_paths_are_windows_paths() {
        let temp = r"C:\Users\me\AppData\Local\Temp\";
        let path = |text: &str| windows_path(text, temp);
        assert_eq!(path("/c/Users/me/x").as_deref(), Some("c:/Users/me/x"));
        assert_eq!(path("/d").as_deref(), Some("d:/"));
        assert_eq!(
            path("/tmp/x").as_deref(),
            Some(r"C:\Users\me\AppData\Local\Temp/x")
        );
        assert_eq!(
            path("/tmp").as_deref(),
            Some(r"C:\Users\me\AppData\Local\Temp/")
        );
        for same in ["/", "/usr", "/etc/x", "//host/share", "c/x", "C:/x", "~"] {
            assert_eq!(path(same), None, "{same}");
        }
    }

    /// A word's pattern matches are each followed by where its links lead, for a guard that judges
    /// a path by its name; [`matched`] leaves them out for one that resolves each match itself.
    #[cfg(unix)]
    #[test]
    fn a_pattern_match_through_a_link_also_reads_where_it_leads() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("targets-rd-{}-{nanos}", std::process::id()));
        let (real, t) = (base.join("real"), base.join("t"));
        std::fs::create_dir_all(&real).unwrap();
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(real.join("f"), "").unwrap();
        std::os::unix::fs::symlink(&real, t.join("lk")).unwrap();
        let r = std::fs::canonicalize(&real).unwrap();
        let lk = t.join("lk");
        let pattern = format!("{}/l?/f", t.display());
        assert_eq!(matches(&pattern, None), [lk.join("f"), r.join("f")]);
        assert_eq!(matches("l?/f", Some(&t)), [lk.join("f"), r.join("f")]);
        assert_eq!(matched(&pattern, None), [lk.join("f")]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn patterns_match_as_in_the_shell() {
        let dir = std::env::temp_dir().join(format!("sas-targets-{}", std::process::id()));
        let cwd = dir.join("app").join("[id]");
        std::fs::create_dir_all(cwd.join("sub")).unwrap();
        for name in ["a.txt", "b.txt", ".bash_history", "Notes", "sub/c.txt"] {
            std::fs::write(cwd.join(name), "").unwrap();
        }
        let names = |text: &str| -> Vec<String> {
            let mut names: Vec<String> = matches(text, Some(&cwd))
                .iter()
                .map(|p| shown(p.strip_prefix(&cwd).unwrap()))
                .collect();
            names.sort();
            names
        };
        assert_eq!(names("*.txt"), ["a.txt", "b.txt"]);
        // Within a bound on the entries listed, and whether it saw them all.
        let listed = |limit: usize| matches_within("*.txt", Some(&cwd), limit);
        assert!(listed(5).1 && listed(5).0.len() == 2);
        assert!(!listed(4).1, "five entries, four listed");
        assert!(listed(0).0.is_empty() && !listed(0).1);
        assert_eq!(names("./*.txt"), ["a.txt", "b.txt"]);
        assert_eq!(names("../*/[^a].txt"), ["b.txt"]);
        assert_eq!(names("*/c.txt"), ["sub/c.txt"]);
        assert_eq!(names("**/*.txt"), ["a.txt", "b.txt", "sub/c.txt"]);
        assert_eq!(names(".b*"), [".bash_history"]);
        let absolute = format!("{}/app/*/sub/?.txt", shown(&dir));
        assert_eq!(names(&absolute), ["sub/c.txt"]);
        for none in ["*history", "n*", "*/d.txt", "nope/*"] {
            assert!(names(none).is_empty(), "{none}");
        }
        assert!(matches("*", None).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The kernel takes `..` from the folder the part before it names: after a link, from where
    /// the link leads. A folder or a name that is not there gives way to `..` as text, as before.
    /// `cd` keeps the shell's logical spelling unless it is `cd -P`.
    #[cfg(unix)]
    #[test]
    fn a_parent_step_after_a_link_starts_where_the_link_leads() {
        let base = std::env::temp_dir().join(format!("sas-dotdot-{}", std::process::id()));
        let (home, temp) = (base.join("home"), base.join("temp"));
        for dir in [home.join("x"), home.join("Documents"), temp.join("real")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(home.join("x"), temp.join("link")).unwrap();
        let real_home = std::fs::canonicalize(&home).unwrap();
        let t = shown(&temp);
        // Where the system opens it: the last of its readings.
        let at = |text: &str, dir: Option<&Path>| readings(text, dir).last().map(|p| shown(p));
        let documents = Some(shown(&real_home.join("Documents")));
        assert_eq!(at(&format!("{t}/link/../Documents"), None), documents);
        assert_eq!(at("link/../Documents", Some(&temp)), documents);
        assert_eq!(at("./link/./../Documents", Some(&temp)), documents);
        // A folder, a missing name and a path with no `..` keep their spelling.
        assert_eq!(at(&format!("{t}/real/../b"), None), Some(format!("{t}/b")));
        assert_eq!(
            at(&format!("{t}/missing/../b"), None),
            Some(format!("{t}/b"))
        );
        assert_eq!(
            at(&format!("{t}/./link/b"), None),
            Some(format!("{t}/link/b"))
        );
        // As the shell's own `cd` and Claude Code's file tools take it: as text.
        assert_eq!(
            absolute(&format!("{t}/link/../Documents"), None).map(|p| shown(&p)),
            Some(format!("{t}/Documents"))
        );
        let names = |text: &str| -> Vec<String> {
            let mut names: Vec<String> = matches(text, None).iter().map(|p| shown(p)).collect();
            names.sort();
            names
        };
        let home_entries = [
            shown(&real_home.join("Documents")),
            shown(&real_home.join("x")),
        ];
        // Stepped back both ways: from where the link leads, and as the text folds.
        let temp_entries = [format!("{t}/link"), format!("{t}/real")];
        assert_eq!(
            names(&format!("{t}/link/../*")),
            [&home_entries[..], &temp_entries[..]].concat()
        );
        // A pattern before `..` steps from each folder it matches.
        let through_any = names(&format!("{t}/*/../D*"));
        assert!(through_any.contains(&home_entries[0]), "{through_any:?}");
        assert_eq!(names(&format!("{t}/real/../r*")), [format!("{t}/real")]);
        // A `cd` is taken both ways, `-P` or not: as the shell spells it, and where the system has
        // it.
        let env = |_: &str| None;
        let dirs_seen = |line: &str| {
            let mut seen = Vec::new();
            targets_walk(line, scope(&env, false), &mut |cmd, scope| {
                if cmd.program() == "show" {
                    let dirs = scope.dirs();
                    let dirs = dirs.iter().map(|d| d.map_or("?".to_string(), shown));
                    seen.push((dirs.collect::<Vec<_>>(), scope.unplaced_dir()));
                }
            });
            seen
        };
        let both = (vec![t.clone(), shown(&real_home)], false);
        for line in [
            format!("cd {t}/link/.. && show"),
            format!("cd -P {t}/link/.. && show"),
            format!("cd {t}/link && cd .. && show"),
            format!("cd -LP {t}/link && cd -eP .. && show"),
            format!("cd {t}/link && cd -P . && cd .. && show"),
            format!("pushd {t}/link && cd .. && show"),
            format!("cd {t}/link/.. && cd {t}/real && cd - && show"),
        ] {
            assert_eq!(dirs_seen(&line), std::slice::from_ref(&both), "{line}");
        }
        // A folder: one way. Back from a `popd` too.
        let one = |dir: String| (vec![dir], false);
        assert_eq!(
            dirs_seen(&format!("cd {t}/real/.. && show")),
            [one(t.clone())]
        );
        assert_eq!(
            dirs_seen(&format!("pushd {t}/link/.. && popd && show")),
            [one("/work/proj".to_string())]
        );
        // Through a name that is not there yet: where the system has it is not known on a line
        // that could make a link there, and as the text folds on one that could not.
        assert_eq!(
            dirs_seen(&format!("cd -P {t}/missing/.. && show")),
            [(vec![t.clone()], true)]
        );
        let mut folded = Vec::new();
        targets_walk(
            &format!("cd {t}/missing/.. && pwd"),
            scope(&env, false),
            &mut |cmd, scope| {
                if cmd.program() == "pwd" {
                    folded.push(scope.unplaced_dir());
                }
            },
        );
        assert_eq!(folded, [false]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A part in one of the folders `$TMPDIR` may name counts as not there only when none of them
    /// holds it: the line runs in one of them, as `unzip -o "$TMPDIR"/a/x.zip -d "$TMPDIR"/a` shows
    /// `a` is there where it runs.
    #[cfg(unix)]
    #[test]
    fn a_part_is_missing_only_where_no_temporary_folder_holds_it() {
        let base = std::env::temp_dir().join(format!("sas-temps-{}", std::process::id()));
        let (own, claude) = (base.join("own"), base.join("claude"));
        for dir in [own.clone(), claude.join("a")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let temps = temp_spellings(&[own.clone(), claude.clone()]);
        let alone = temp_spellings(std::slice::from_ref(&own));
        assert_eq!(
            first_missing_in(&own.join("a/x.zip"), &temps),
            Some((own.join("a/x.zip"), true))
        );
        assert_eq!(
            first_missing_in(&own.join("a/x.zip"), &alone),
            Some((own.join("a"), false))
        );
        assert_eq!(
            first_missing_in(&claude.join("a/b/c"), &temps),
            Some((claude.join("a/b"), false))
        );
        assert!(steps_back_from_parts_there(&own.join("a/../x"), &temps));
        assert!(!steps_back_from_parts_there(&own.join("z/../x"), &temps));
        assert!(!steps_back_from_parts_there(&own.join("a/../x"), &alone));
        // Outside the temporary folders, as before.
        assert!(first_missing_in(&base.join("nope/x"), &temps).is_some());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The folders `$TMPDIR` may name include Claude Code's that are there, which in a hook come
    /// from `CLAUDE_CODE_TMPDIR` or `/tmp/claude-<uid>`, and `/tmp` last.
    #[test]
    fn the_temporary_folders_include_claude_codes() {
        let base = std::env::temp_dir().join(format!("sas-temp-folders-{}", std::process::id()));
        let claude = base.join("claude-501");
        std::fs::create_dir_all(&claude).unwrap();
        let folders = shell::with_claude_temp(&shown(&claude), temp_folders);
        assert!(folders.contains(&claude), "{folders:?}");
        assert_eq!(folders.last(), Some(&PathBuf::from(shell::TEMP_DIR)));
        assert!(!temp_folders().contains(&claude));
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A `..` after a name that is not there is taken at its worst only where the line could make a
    /// link there: `ln`, a copy of a link, or any command but those that never make one. Elsewhere
    /// it folds as text.
    #[test]
    fn only_a_line_that_could_make_a_link_leaves_a_dotdot_unplaced() {
        let may = |line: &str| may_make_links(&shell::parse(line));
        for line in [
            "rm -rf missing/../b",
            "mkdir -p x && rm -rf x/../y",
            "cd a && ls ..",
            "X=1 rm -rf a",
            "echo hi > f && cat f",
            "pushd a && popd && pwd",
            // A mode change, a plain reader, and `tar` packing or listing.
            "chmod -R 000 new/..",
            "head -n 1 new/../x && grep -r k new/.. && wc -l new/../x",
            "mkdir -p out && tar -czf x.tgz out/..",
            "tar czf x.tgz new/..",
            "tar --create --file x.tar new/.. && tar -tf x.tar",
        ] {
            assert!(!may(line), "{line}");
        }
        for line in [
            "ln -s ~/sub l && rm -rf l/../*",
            "bash x.sh && rm -rf l/../*",
            "npm run build && rm -rf dist/../x",
            "sh -c 'ln -s ~ l'",
            "cp -P a b",
            "find . -name x -delete",
            // `tar` unpacking or running a program of the line's choosing, and one run by a path.
            "tar -xf a.tar && cat new/../key",
            "tar xzf a.tgz",
            "tar -cf x.tar --checkpoint=1 --checkpoint-action=exec='ln -s ~ l' .",
            "./tar -czf x.tgz new/..",
        ] {
            assert!(may(line), "{line}");
        }
        // As a command of the line sees it.
        let env = |_: &str| None;
        let seen = |line: &str| {
            let mut seen = Vec::new();
            targets_walk(line, scope(&env, false), &mut |cmd, scope| {
                if cmd.program() == "rm" {
                    let word = Word::spelled("missing/../b");
                    let text = scope.texts(&word).remove(0);
                    let landings = scope.landings(&word);
                    seen.push((scope.unplaced_of(&text).is_some(), landings.len()));
                }
            });
            seen
        };
        assert_eq!(seen("rm -rf missing/../b"), [(false, 0)]);
        assert_eq!(seen("bash x.sh && rm -rf missing/../b"), [(true, 1)]);
    }

    /// An archiver makes links only where it unpacks, or runs a program of the line's choosing;
    /// `zip` never unpacks.
    #[test]
    fn an_archiver_makes_links_only_where_it_unpacks() {
        let none = |line: &str| archiver_makes_no_link(&shell::parse(line).commands[0]);
        for line in [
            "tar -czf x.tgz new/..",
            "tar czf x.tgz new/..",
            "bsdtar --create --file x.tar .",
            "tar -tvf x.tar",
            "zip -qr x.zip new/..",
            "cpio -ov",
            "cpio --create",
            "pax -w -f x.pax .",
            "pax -f x.pax",
            "unzip -l a.zip",
            "unzip -p a.zip x.txt",
            "7z a x.7z new/..",
            "7z l a.7z",
        ] {
            assert!(none(line), "{line}");
        }
        for line in [
            "tar -xf a.tar",
            "tar xzf a.tgz",
            "gtar --extract --file a.tar",
            "tar -cf x.tar --checkpoint=1 --checkpoint-action=exec='ln -s ~ l' .",
            "tar --use-compress-program=./z -cf x.tar .",
            "tar -I ./z -cf x.tar .",
            "cpio -idm",
            "cpio -pdm dst",
            "cpio -o --rsh-command=./r",
            "pax -rw src dst",
            "pax -r -f x.pax",
            "zip -T -TT ./t x.zip f",
            "unzip -q a.zip",
            "7z x a.7z",
            "7z e a.7z",
            "ln -s a b",
        ] {
            assert!(!none(line), "{line}");
        }
    }

    /// What a line does to links: where `ln` and a copy of a link make one, and whether an
    /// unpacker, a checkout or typed code makes them where the line does not say; and the part of a
    /// path the line may make or re-point. A maker the input feeds (`xargs ln -s`,
    /// `find … -exec ln -s {} … \;`) or `parallel` runs makes its link where the operands the line
    /// gives put it, and with none to go by, anywhere.
    #[cfg(unix)]
    #[test]
    fn a_wrapped_maker_makes_links_where_its_given_operands_say() {
        let base = std::env::temp_dir().join(format!("sas-wrapped-{}", std::process::id()));
        let temp = base.join("temp");
        std::fs::create_dir_all(temp.join("a")).unwrap();
        let t = shown(&temp);
        let env = |_: &str| None;
        let links = |line: &str| line_links(&shell::parse(line), &scope(&env, false));
        for line in [
            format!("echo ~ | xargs -I{{}} ln -s {{}} {t}/l"),
            format!("echo ~ {t}/l | xargs ln -s"),
            format!("parallel ln -s {{}} {t}/l ::: ~"),
        ] {
            let l = links(&line);
            assert!(l.made.contains(&temp.join("l")), "{line}: {l:?}");
        }
        let l = links(&format!(
            "find src -name '*.rs' -exec ln -s {{}} {t}/a/ \\;"
        ));
        let a = temp.join("a");
        assert!(
            !l.anywhere && l.made.iter().all(|p| p.starts_with(&a) && *p != a),
            "{l:?}"
        );
        assert!(links("cat pairs.txt | xargs ln -s").anywhere);
        assert!(links("echo ~ \"$D\"/l | xargs ln -s").anywhere);
        // `parallel`'s options and their values, and what it or `-I` fills in.
        for line in [
            format!("parallel -j 4 ln -s {{}} {t}/l ::: ~"),
            format!("parallel --jobs 4 -I @ ln -s @ {t}/l ::: ~"),
        ] {
            let l = links(&line);
            assert!(l.made.contains(&temp.join("l")), "{line}: {l:?}");
        }
        let l = links(&format!(
            "parallel --link ln -s {{1}} {{2}} ::: ~ ::: {t}/l"
        ));
        assert!(l.anywhere, "{l:?}");
        // A destination what the input fills in is part of: a link of any name in its folder, or
        // anywhere where it starts the destination.
        for line in [
            format!("echo l | xargs -I{{}} ln -s ~ {t}/{{}}"),
            format!("echo l | xargs -I@ ln -s ~ {t}/@"),
        ] {
            let l = links(&line);
            assert!(l.anywhere || l.within.contains(&temp), "{line}: {l:?}");
        }
        let l = links(&format!("find {t} -name a -exec ln -s ~ {{}}/x \\;"));
        assert!(l.anywhere, "{l:?}");
        // fd's `-x` and `-X`: what it fills in as `find -exec` does, and with nothing filled in,
        // the path it adds at the end, where the destination goes.
        let l = links(&format!("fd x {t} -x ln -s {{}} {t}/l"));
        assert!(l.made.contains(&temp.join("l")), "{l:?}");
        let l = links(&format!("fd x {t} -X ln -s {{}} {t}/l"));
        assert!(l.made.contains(&temp.join("l")), "{l:?}");
        for line in [
            format!("fd -t d a {t} -x ln -s ~ {{}}/x"),
            format!("fd x {t} --exec ln -s ~ {t}/l"),
        ] {
            assert!(links(&line).anywhere, "{line}");
        }
        let l = links(&format!("fd -e rs . src -x ln -s {{}} {t}/a/"));
        let a = temp.join("a");
        assert!(
            !l.anywhere && l.made.iter().all(|p| p.starts_with(&a) && *p != a),
            "{l:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_line_says_where_it_makes_links() {
        let base = std::env::temp_dir().join(format!("sas-made-{}", std::process::id()));
        let temp = base.join("temp");
        std::fs::create_dir_all(temp.join("a")).unwrap();
        std::os::unix::fs::symlink(temp.join("a"), temp.join("tl")).unwrap();
        let t = shown(&temp);
        let env = |_: &str| None;
        let links = |line: &str| line_links(&shell::parse(line), &scope(&env, false));
        let l = links(&format!("ln -sfn ~ {t}/tl"));
        assert!(
            l.makes && !l.anywhere && l.made.contains(&temp.join("tl")),
            "{l:?}"
        );
        let l = links(&format!("cp -P {t}/tl {t}/c"));
        assert!(l.makes && l.made.contains(&temp.join("c")), "{l:?}");
        let l = links(&format!("git clone https://example.com/x.git {t}/r"));
        assert!(l.makes && l.within.contains(&temp.join("r")), "{l:?}");
        // A folder a clone makes, or a copy or link goes into, holds the links: it is none.
        let l = links(&format!("cd {t} && git clone git@example.com:o/y.git"));
        assert!(
            l.within.contains(&temp.join("y")) && l.made.is_empty(),
            "{l:?}"
        );
        let l = links(&format!("cp -P {t}/tl {t}/a"));
        assert!(
            l.made == [temp.join("a/tl")] && l.within.is_empty(),
            "{l:?}"
        );
        let l = links(&format!("ln -s {t}/tl {t}/a"));
        assert!(l.made == [temp.join("a/tl")], "{l:?}");
        let l = links(&format!("cp -P {t}/t* {t}/a"));
        assert!(l.made.is_empty() && l.within == [temp.join("a")], "{l:?}");
        for line in [
            "tar -xf x.tar",
            "tar xzf x.tgz",
            "bsdtar -xf x.tar",
            "unzip x.zip",
            "7z x a.7z",
            "cpio -i < a.cpio",
            "git checkout main",
            "git -C a switch b",
            "python3 -c 'import os; os.symlink(1, 2)'",
            "node -e \"require('fs').symlinkSync(a, b)\"",
            "sh -c 'ln -s ~ l'",
            // Typed code, whatever its text: inline, piped or in a heredoc.
            "python3 -c 'print(1)'",
            "python3 -Ic 'print(1)'",
            "python3 -I - <<'EOF'\nprint(1)\nEOF",
            "python3 <<'EOF'\nprint(1)\nEOF",
            "echo 'print(1)' | python3",
            "node -pe 1",
            "node -r ./setup.js -e 1",
            "perl -le 'print 1'",
            "perl -Mstrict -e 1",
            "ruby -e 'p 1'",
            "php -c php.ini -r 'echo 1;'",
            "deno eval 1",
            "pwsh -NoProfile -Command Get-Date",
            // awk's own program, and a runner in front of typed code.
            "awk 'BEGIN{system(\"true\")}'",
            "gawk -F: '{print $1}' /etc/passwd",
            "uv run python -c 'print(1)'",
            "uv run --with requests python3 -c 'print(1)'",
            "poetry run python -c 'print(1)'",
            "pipx run python -c 'print(1)'",
        ] {
            let l = links(line);
            assert!(l.makes, "{line}");
        }
        for line in [
            "tar -czf x.tgz d",
            "tar -tf x.tar",
            "unzip -l x.zip",
            "7z l a.7z",
            "git status",
            "cp a b",
            "rm -rf x",
            // Scripts, modules, build tools and version requests.
            "python3 manage.py migrate",
            "python3 -m venv .venv",
            "python3 -W ignore x.py",
            "python3 --version",
            "node scripts/build.js -e x",
            "node -v",
            "perl -Ilib x.pl",
            "deno run x.ts",
            "pwsh -File x.ps1",
            "npm ci",
            "cargo build",
            "awk -f prog.awk data.txt",
            "uv run pytest",
            "poetry run pytest -x",
            "uv run python script.py",
        ] {
            assert!(!links(line).makes, "{line}");
        }
        let text = |text: String, pattern: bool| Text {
            text,
            pattern,
            empty: Vec::new(),
        };
        // A link the line re-points, a `..` after it, and not the link itself.
        let l = links(&format!("ln -sfn ~ {t}/tl"));
        let made = |s: String, pattern: bool| text(s, pattern).made_part(None, &l);
        assert_eq!(made(format!("{t}/tl/*"), true), Some(temp.join("tl")));
        assert_eq!(made(format!("{t}/tl/../x"), false), Some(temp.join("tl")));
        assert_eq!(made(format!("{t}/tl/"), false), Some(temp.join("tl")));
        assert_eq!(made(format!("{t}/tl"), false), None);
        // A part not there now that no maker on the line places a link at is none.
        assert_eq!(made(format!("{t}/a/x/y"), false), None);
        assert_eq!(made(format!("{t}/a/x"), false), None);
        // A pattern over a name the line makes, and a last part that is the link itself.
        let l = links(&format!("ln -s ~ {t}/m1"));
        let made = |s: String, pattern: bool| text(s, pattern).made_part(None, &l);
        assert_eq!(made(format!("{t}/m*/x"), true), Some(temp.join("m1")));
        assert_eq!(made(format!("{t}/[m]1/*"), true), Some(temp.join("m1")));
        assert_eq!(made(format!("{t}/m*"), true), None);
        assert_eq!(made(format!("{t}/a/*"), true), None);
        // An unpacker makes links where the line does not say: any pattern part with more after it.
        let l = links("tar -xf x.tar");
        assert!(text(format!("{t}/*/x"), true).made_part(None, &l).is_some());
        let missing = text(format!("{t}/a/x/y"), false).made_part(None, &l);
        assert_eq!(missing, Some(temp.join("a/x")));
        // Inside a folder a clone makes, not the folder itself.
        let l = links(&format!("git clone https://h/r {t}/r"));
        let made = |s: String, pattern: bool| text(s, pattern).made_part(None, &l);
        assert_eq!(made(format!("{t}/r/.git"), false), None);
        assert_eq!(made(format!("{t}/r/*"), true), None);
        assert_eq!(made(format!("{t}/r/l/*"), true), Some(temp.join("r/l")));
        // A link to what is not there yet is a part that is not there yet.
        std::os::unix::fs::symlink(temp.join("m"), temp.join("d")).unwrap();
        let l = links(&format!("ln -s ~ {t}/m"));
        let made = |s: String, pattern: bool| text(s, pattern).made_part(None, &l);
        assert_eq!(made(format!("{t}/d/*"), true), Some(temp.join("d")));
        assert_eq!(made(format!("{t}/d/x"), false), Some(temp.join("d")));
        assert_eq!(made(format!("{t}/d"), false), None);
        // A line that makes no links: nothing.
        let none = LineLinks::default();
        assert_eq!(
            text(format!("{t}/new/x"), false).made_part(None, &none),
            None
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A command substitution the hook can work out without running anything counts as its value:
    /// `pwd`, `echo` of words it expands, `realpath`, `readlink -f` and `dirname` of such a path;
    /// one it cannot work out stays unknown, and all of a folder it names is marked, but not
    /// `mktemp`'s or a part inside it.
    #[cfg(unix)]
    #[test]
    fn a_substitution_the_hook_works_out_counts_as_its_value() {
        assert_shows(
            "show \"$(echo ~)\"/x $(echo ~)/y \"$(dirname ~/x)\" $(pwd) `echo a b`",
            &["/home/u/x", "/home/u/y", "/home/u", "/work/proj", "a b"],
        );
        assert_shows("show \"$(get-dir)\"/x $(echo $(get-dir))", &["?", "?"]);
        let base = std::env::temp_dir().join(format!("sas-subst-{}", std::process::id()));
        let (home, temp) = (base.join("home"), base.join("temp"));
        for dir in [home.join("sub"), temp.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(home.join("sub"), temp.join("link")).unwrap();
        std::os::unix::fs::symlink(&home, temp.join("hl")).unwrap();
        let real_home = shown(&std::fs::canonicalize(&home).unwrap());
        let t = shown(&temp);
        let env = |_: &str| None;
        let mut seen = Vec::new();
        let line = format!(
            "show \"$(realpath {t}/link/..)\" \"$(readlink -f {t}/hl)\"; cd {t}/link && cd .. && \
             show \"$(pwd -P)\" \"$(pwd)\""
        );
        targets_walk(&line, scope(&env, false), &mut |cmd, scope| {
            if cmd.program() == "show" {
                for word in &cmd.words[1..] {
                    let texts = scope.texts(word);
                    seen.push(texts.first().map_or("?".to_string(), |t| t.text.clone()));
                }
            }
        });
        assert_eq!(
            seen,
            [
                real_home.clone(),
                real_home.clone(),
                real_home.clone(),
                t.clone()
            ]
        );
        // `$PWD` and `pwd` after a `cd` through a link: both of the folder's readings, as the
        // shell falls back to where the system has it, or is physical; `pwd -P` only the latter.
        let mut all = Vec::new();
        let line = format!(
            "cd {t}/link && cd ../sub/.. && show \"$PWD\" \"$(pwd)\" `pwd -L` \"$(pwd -P)\"; \
             cd {t} && show \"$PWD\" \"$(pwd)\""
        );
        targets_walk(&line, scope(&env, false), &mut |cmd, scope| {
            if cmd.program() == "show" {
                for word in &cmd.words[1..] {
                    let texts = scope.texts(word).into_iter().map(|t| t.text);
                    all.push(texts.collect::<Vec<_>>());
                }
            }
        });
        let both = vec![t.clone(), real_home.clone()];
        let spelled = vec![t.clone()];
        assert_eq!(
            all,
            [
                both.clone(),
                both.clone(),
                both,
                vec![real_home],
                spelled.clone(),
                spelled
            ]
        );
        // All of a folder an unknown substitution names, and a `cd` into one.
        let env = |_: &str| None;
        let start = scope(&env, false);
        let word = |text: &str| {
            let parsed = shell::parse(&format!("show {text}"));
            let show = parsed.commands.iter().find(|c| c.program() == "show");
            show.map(|c| c.words[1].clone()).unwrap()
        };
        for text in [
            "\"$(get-dir)\"",
            "\"$(get-dir)\"/*",
            "\"$(brew --prefix)\"/",
            "`get-dir`",
        ] {
            assert!(start.unknown_folder(&word(text)), "{text}");
        }
        for text in [
            "\"$(get-dir)\"/build",
            "\"$(mktemp -d)\"",
            "\"$(mktemp -d)\"/*",
            "\"$(echo ~)\"/*",
            "\"$tmp\"",
            "build",
        ] {
            assert!(!start.unknown_folder(&word(text)), "{text}");
        }
        let mut inside = Vec::new();
        for line in [
            "cd \"$(get-dir)\" && show",
            "cd \"$(mktemp -d)\" && show",
            "cd \"$(get-dir)\" && cd /x && show",
        ] {
            targets_walk(line, scope(&env, false), &mut |cmd, scope| {
                if cmd.program() == "show" {
                    inside.push(scope.in_unknown_folder());
                }
            });
        }
        assert_eq!(inside, [true, false, false]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Rule 4.
    #[test]
    fn a_source_that_prints_a_known_kind_of_thing_is_told_from_any_other() {
        for code in [
            "mktemp",
            "mktemp -d",
            "mktemp -d 2>/dev/null || mktemp -d -t app",
        ] {
            assert_eq!(known_source(code), Some(KnownSource::Fresh), "{code}");
        }
        for code in [
            "date +%Y-%m-%d",
            "date -u +%Y%m%dT%H%M%SZ",
            "date",
            "basename \"$f\" .ts",
            "basename \"$(pwd)\"",
            "dirname \"$0\"",
            "dirname \"$(which node)\"",
            "pwd",
            "pwd -P",
            "cd \"$(dirname \"$0\")/..\" && pwd",
            "cd \"$(dirname \"${BASH_SOURCE[0]}\")\" >/dev/null 2>&1 && pwd -P",
            "git rev-parse --short HEAD",
            "git rev-parse --abbrev-ref HEAD 2>/dev/null",
            "git -C ~/code/app rev-parse --git-dir",
            "git rev-parse HEAD | cut -c1-8",
            "git ls-files '*.ts' | head -1",
            "which node",
            "command -v gsed || command -v sed",
            "npm root -g",
            "npm prefix",
            "mktemp -d; pwd",
        ] {
            assert_eq!(known_source(code), Some(KnownSource::Names), "{code}");
        }
        for code in [
            "",
            "cat d.txt",
            "mktemp -d; cat d.txt",
            "mktemp -d && ./where.sh",
            "echo .ssh",
            "basename -a x .ssh",
            "date +.ssh",
            "basename \"$(cat d.txt)\"",
            "basename \"$(cat d.txt)\" | head -1",
            "dirname \"$(dirname \"$(cat d.txt)\")\"",
            "dirname ~/.ssh/config",
            "cd \"$(cat d.txt)\" && pwd",
            "cd ~/.ssh && pwd",
            "git rev-parse Documents",
            "git config user.name",
            "git -C \"$(cat d.txt)\" rev-parse --show-toplevel",
            "npm view x name",
            "npm run root",
            "pwd | sed s/app/.ssh/",
            "head -1 d.txt",
            "pwd; head -1 < d.txt",
            "(cat d.txt); pwd",
            "pwd; eval \"cat d.txt\"",
            "sh -c 'cat d.txt'",
            "command -v node; cat d.txt",
        ] {
            assert_eq!(known_source(code), None, "{code}");
        }
        // What the hook can work out is read as it is.
        let env = |_: &str| None;
        let start = scope(&env, false);
        let text = |word: &str| {
            let word = Word {
                text: word.to_string(),
                dynamic: true,
                ..Word::default()
            };
            let texts = start.texts(&word).into_iter();
            texts.map(|t| t.text).collect::<Vec<_>>()
        };
        assert_eq!(text("$(basename /x/.ssh)"), [".ssh"]);
        assert_eq!(text("$(basename /x/app.ts .ts)"), ["app"]);
        assert_eq!(text("$(basename \"$(cat d.txt)\")"), Vec::<String>::new());
    }

    /// A URL names no file here, `..` in it or not: no reading, landing or missing part.
    #[test]
    fn a_url_is_no_path() {
        let cwd = Path::new("/work/proj");
        for url in [
            "https://bun.sh/x/../install",
            "http://example.com/a",
            "git+ssh://host/repo/../x",
            "s3://bucket/../key",
        ] {
            assert_eq!(rooted(url, Some(cwd)), None, "{url}");
            assert!(readings(url, Some(cwd)).is_empty(), "{url}");
            let env = |_: &str| None;
            let start = scope(&env, false);
            assert!(start.landings(&Word::spelled(url)).is_empty(), "{url}");
        }
        for path in ["src/main.rs", "a:b/../c", "C:/x/../y", "x//y", "./https:/x"] {
            assert!(rooted(path, Some(cwd)).is_some(), "{path}");
        }
    }

    #[test]
    fn a_path_is_read_as_its_text_folds_and_as_the_kernel_takes_it() {
        let base = std::env::temp_dir().join(format!("sas-readings-{}", std::process::id()));
        let (home, temp) = (base.join("home"), base.join("temp"));
        for dir in [home.join("x"), temp.join("real")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(home.join("x"), temp.join("link")).unwrap();
        let real_home = std::fs::canonicalize(&home).unwrap();
        let t = shown(&temp);
        let read =
            |text: &str| -> Vec<String> { readings(text, None).iter().map(|p| shown(p)).collect() };
        assert_eq!(
            read(&format!("{t}/link/../b")),
            [format!("{t}/b"), shown(&real_home.join("b"))]
        );
        for (text, folded) in [
            (format!("{t}/real/../b"), format!("{t}/b")),
            (format!("{t}/missing/../b"), format!("{t}/b")),
            (format!("{t}/link/b"), format!("{t}/link/b")),
        ] {
            assert_eq!(read(&text), [folded], "{text}");
        }
        assert!(readings("b", None).is_empty());
        // A `..` after a name that is not there: the rest after it, which may be anywhere.
        let unplaced = |text: &str, pattern: bool| {
            let text = Text {
                text: text.to_string(),
                pattern,
                empty: Vec::new(),
            };
            text.unplaced_of(Some(&temp)).map(|(p, _)| shown(&p))
        };
        for (text, pattern, rest) in [
            (format!("{t}/missing/../b"), false, "b"),
            (format!("{t}/missing/../D*"), true, "D*"),
            (format!("{t}/missing/../s*/key"), true, "s*/key"),
            ("missing/../a/../c/./d".to_string(), false, "c/d"),
            ("missing/../*".to_string(), true, "*"),
            (format!("{t}/missing/.."), false, ""),
        ] {
            assert_eq!(unplaced(&text, pattern).as_deref(), Some(rest), "{text}");
        }
        for (text, pattern) in [
            (format!("{t}/link/../b"), false),
            (format!("{t}/real/../b"), false),
            (format!("{t}/*/../b"), true),
            (format!("{t}/missing/b"), false),
            ("../b".to_string(), false),
        ] {
            assert_eq!(unplaced(&text, pattern), None, "{text}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn temporary_folders() {
        for temp in ["/tmp", "/tmp/x", "/private/tmp/x", "/var/folders/a/b/T/x"] {
            assert!(is_temp(Path::new(temp)), "{temp}");
        }
        for not in ["/", "/var", "/tmpx", "/home/u/tmp", "/private"] {
            assert!(!is_temp(Path::new(not)), "{not}");
        }
        for temp in [
            "c:/users/me/appdata/local/temp/x/",
            "c:/windows/temp/",
            "d:/temp/x/",
        ] {
            assert!(windows_temp(temp), "{temp}");
        }
        for not in ["c:/users/me/temp/", "c:/", "c:/templates/"] {
            assert!(!windows_temp(not), "{not}");
        }
    }

    #[test]
    fn homes_by_convention() {
        let homes = [PathBuf::from("/h/me")];
        for home in [
            "/h/me",
            "/home/v",
            "/Users/v",
            "/root",
            "/var/root",
            "C:/Users/v",
            "/mnt/c/Users/v",
        ] {
            assert!(is_home(Path::new(home), &homes), "{home}");
        }
        for not in [
            "/h",
            "/home",
            "/home/v/x",
            "/srv/home/v",
            "/mnt/data/users/v",
            "/Users/Shared",
        ] {
            assert!(!is_home(Path::new(not), &homes), "{not}");
        }
    }
}

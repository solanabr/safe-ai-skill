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
//! there yet, where it leads is not known ([`Text::unplaced_of`]): a link the line makes there may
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
use crate::gates::codeuse;
use crate::gates::copyargs::{copy_args, CopyArgs, Dest};
use crate::gates::creddump::option_letters;
use crate::gates::fetchexec;
use crate::gates::finddelete::{self, Finder};
use crate::gates::secretpath;
use crate::gates::secrets::READER_COMMANDS;
use crate::gates::tamper::{self, TEMP_ROOTS};
use crate::gates::trusted::{may_rebind, trusted_name};
use crate::localfs::Landing;

pub(crate) mod moved;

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
    // The shell's name; a file zsh sources has its own ([`sourced`]).
    "0",
    UNKNOWN,
    PRINTED,
];

/// Stands in a script for what the hook cannot know.
const UNKNOWN: &str = "SAS_UNKNOWN";

/// Stands in a script for what a program prints that the hook cannot know, which is no file's text
/// ([`prints_a_text`]).
const PRINTED: &str = "SAS_PRINTED";

/// Most nested `${…:-…}` defaults and scripts inside scripts followed.
const MAX_DEPTH: usize = 8;

/// Most texts one word stands for.
const MAX_TEXTS: usize = 64;

/// What stands for a folder that a `cd` went into and the line does not show, where the links made in it are
/// kept ([`Scope::linked_here`]): no path of a system.
const HERE: &str = "/\u{1}the folder a cd went into";

/// Most links that a copy or move which does not name them takes along ([`moved`]).
const MAX_CARRIED: usize = 1024;

/// How many links after another are followed in a folder the line does not show.
const MAX_HOPS_HERE: usize = 4;

/// Programs that take a link they are given as itself.
const TAKE_LINKS: &[&str] = &[
    "rm", "grm", "srm", "unlink", "trash", "mv", "gmv", "ln", "gln", "ls", "readlink", "stat",
    "test", "[", "[[", "find", "gfind", "bfs", "fd", "fdfind", "rsync", "tar", "gtar", "bsdtar",
    "git",
];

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
    /// The variables in it that nothing sets read as any name there ([`Scope::filled`]).
    pub(crate) any: Vec<String>,
    /// It starts at `/` only because the variable before that is empty, nothing in sight setting it
    /// (`"$PREFIX/v$VERSION"`), also as the value of another one.
    pub(crate) rooted_by_nothing: bool,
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
            any: [&self.any[..], &next.any[..]].concat(),
            rooted_by_nothing: match self.text.is_empty() {
                true if self.empty.is_empty() => next.rooted_by_nothing,
                true => next.text.starts_with('/'),
                false => self.rooted_by_nothing,
            },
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
    ///
    /// With it, whether the path is past what the kernel takes in one lookup
    /// ([`crate::localfs::Landed::over_cap`]).
    pub(crate) fn unplaced_of(&self, dir: Option<&Path>) -> Option<(PathBuf, bool)> {
        let (tail, landed) = self.unplaced_by(dir)?;
        Some((tail, landed.over_cap))
    }

    /// [`Text::unplaced_of`], with what its lookup found.
    fn unplaced_by(&self, dir: Option<&Path>) -> Option<(PathBuf, crate::localfs::Landed)> {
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
        let tail = match &landed.landing {
            Landing::Unknown { tail } if rest.is_empty() => tail.clone(),
            Landing::Unknown { tail } => tail.join(rest),
            _ => return None,
        };
        Some((tail, landed))
    }

    /// Every part of it, for a command running in `dir`, that is not there now (or cannot be looked
    /// up, a link to what is not there yet included) and that the path goes on through: the first
    /// such part and each one after it, each with what follows it.
    fn missing_parts(&self, dir: Option<&Path>) -> Vec<(PathBuf, String)> {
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
            // What the path goes on with: the rest of this reading, and the pattern after it.
            let pattern = self.text[literal.len()..].trim_start_matches('/');
            parts.extend(on.into_iter().map(|part| {
                let rest = path.strip_prefix(part).unwrap_or(Path::new(""));
                let mut rest = rest.to_string_lossy().into_owned();
                if goes_on && !rest.is_empty() {
                    rest.push('/');
                }
                rest.push_str(pattern);
                (part.to_path_buf(), rest)
            }));
        }
        parts
    }
}

/// A part of a path that the line may make or re-point as a link ([`Text::made_parts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MadePart {
    pub(crate) part: PathBuf,
    /// What the path goes on with after it, a `/` at the end kept; empty for all it leads to.
    pub(crate) rest: String,
    /// Where the link leads, when the line spells it out for each link it makes there
    /// (`ln -sfn app current`); else it may lead anywhere.
    pub(crate) leads: Option<Vec<PathBuf>>,
}

impl Text {
    /// The first part of it, for a command running in `dir`, that the line may make or re-point
    /// and that the path goes on through ([`LineLinks`]): one that is not there now where the line
    /// may make a link ([`Text::missing_parts`]); one the line makes or re-points a link at, there
    /// now or not, a `..` after it included; or, in a pattern, a wildcard part with more after it
    /// that could match such a name, or any name where the line makes links where it does not say
    /// or in a folder it makes links in under names it does not give.
    /// `None` on a line that makes no links.
    // Other guards call it on their own branches; the delete guard takes [`Text::made_parts`].
    #[allow(dead_code)]
    pub(crate) fn made_part(&self, dir: Option<&Path>, links: &LineLinks) -> Option<PathBuf> {
        let first = self.made_parts(dir, links).into_iter().next()?;
        Some(first.part)
    }

    /// Each part [`Text::made_part`] could name, with what follows it and where it leads.
    pub(crate) fn made_parts(&self, dir: Option<&Path>, links: &LineLinks) -> Vec<MadePart> {
        if !links.makes {
            return Vec::new();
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
        let missing = self.missing_parts(dir).into_iter();
        let mut found: Vec<(PathBuf, String)> = missing.filter(|(p, _)| may_link(p)).collect();
        found.extend(self.re_pointed_parts(dir, links));
        found
            .into_iter()
            .map(|(part, rest)| MadePart {
                leads: links.leads_of(&part),
                part,
                rest,
            })
            .collect()
    }

    /// The parts [`Text::made_parts`] finds that are there now: a link the line re-points, or a
    /// wildcard part that may match a link it makes. Each `..` steps back as the text spells it.
    fn re_pointed_parts(&self, dir: Option<&Path>, links: &LineLinks) -> Vec<(PathBuf, String)> {
        let mut found = Vec::new();
        let Some(path) = rooted(&self.text, dir) else {
            return found;
        };
        let parts: Vec<Component> = path.components().collect();
        let after = |i: usize| {
            let rest = parts[i + 1..]
                .iter()
                .map(|c| c.as_os_str().to_string_lossy());
            let mut rest = rest.collect::<Vec<_>>().join("/");
            if self.text.ends_with('/') && !rest.is_empty() {
                rest.push('/');
            }
            rest
        };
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
                    return found;
                }
                // Links of names the line does not give, anywhere or in this folder.
                if links.anywhere || links.within.contains(&at) {
                    found.push((at.join(name.as_ref()), after(i)));
                }
                if let Ok(pattern) = glob::Pattern::new(&name) {
                    let matches = |made: &&PathBuf| {
                        made.parent() == Some(at.as_path())
                            && made
                                .file_name()
                                .is_some_and(|n| pattern.matches(&n.to_string_lossy()))
                    };
                    let made = links.made.iter().filter(matches);
                    found.extend(made.map(|made| (made.clone(), after(i))));
                }
                // A name in quotes is text (`ln -s ~/x "n[x]"; rm -rf "n[x]"/*`), and one that no file
                // matches stays as it is.
                let spelled = at.join(name.as_ref());
                if links.made.contains(&spelled) {
                    found.push((spelled, after(i)));
                    return found;
                }
                // So is a folder's that the line makes one in.
                if links.made.iter().any(|made| made.starts_with(&spelled)) {
                    at = spelled;
                    continue;
                }
                return found;
            }
            at.push(name.as_ref());
            if !last && links.made.contains(&at) {
                found.push((at.clone(), after(i)));
            }
        }
        found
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

/// A function or an alias that the line or a file it sources defines.
#[derive(Debug, Clone)]
struct Defined {
    name: String,
    /// Calling it may move the shell, where its body is not walked: the body changes folder, runs
    /// code the hook does not read, or calls a function. An alias may run anything.
    moves: bool,
    /// The text that defines it and its place among the text's functions, once that text has
    /// run: a call from elsewhere walks its body.
    body: Option<(Rc<Parsed>, usize)>,
    /// A call judges the body's commands: not for a sourced file's function.
    judged: bool,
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
    /// A `cd` took the command into a folder that a variable nothing in sight sets names (`cd "$X"`),
    /// or below it.
    unseen_cd: bool,
    /// The `cd`, `pushd` or `popd` that took it where it is, by number ([`Scope::moved`]), and how
    /// many the line has run.
    moved: usize,
    moves: Rc<std::cell::Cell<usize>>,
    /// The links that the line makes in folders it does not show, each with the `cd` that went there
    /// ([`Scope::moved`]): `cd "$D" && ln -s ~/.claude out && rm -rf out/plugins` goes through `out`
    /// whatever `$D` is.
    here: Rc<RefCell<Vec<(usize, LineLinks)>>>,
    /// Each word that goes through one of them, as written, with the place it leads to.
    led: Rc<RefCell<Vec<(String, String)>>>,
    /// What `CDPATH` holds for the command [`walk`] is at, a `cd`.
    cdpath: Cdpath,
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
    /// name that is not there taken at its worst ([`Text::unplaced_of`]); else it folds as text.
    /// [`walk`] sets it for the line; elsewhere it stays on. With [`Scope::in_order`], for each
    /// command from what runs before it and itself.
    links_may: bool,
    /// Which `..` of the line, after a name that is not there, may step back from a link ([`StepsBack`]).
    /// [`walk`] sets it for the line; elsewhere it stays at any.
    pub(crate) steps: StepsBack,
    /// At tier Off: what could make a link or a folder counts only from where it runs on
    /// ([`Scope::in_order`]). [`walk`] turns it off for a line that may run its commands out of the
    /// order it spells them ([`runs_in_order`]).
    in_order: bool,
    /// A command before this one could make a folder (a link among them, or `mkdir`). Only with
    /// [`Scope::in_order`]; else it stays on.
    folders_may: bool,
    /// On this pass a `cd` to a folder that is not there, and that nothing before it on the line makes,
    /// fails ([`walk_failed_cds`]).
    cds_fail: bool,
    /// One has, before this command in the same shell.
    cd_failed: bool,
    /// The line runs in the order it spells its commands, but is read line-wide (not
    /// [`Scope::in_order`]), and its container runs ([`runs_a_container`]) count as link makers
    /// only from where they run on: [`walk`] leaves them out of [`Scope::links_may`] until it
    /// passes one.
    containers_later: bool,
    /// What the temporary folder's variables name on this pass over the line ([`walk`]).
    temp: TempPass,
    /// What they were read as on the hook's own pass, which other passes follow
    /// ([`Scope::other_passes`]).
    temp_read: Rc<RefCell<TempRead>>,
    /// What the line's loops give their variables on this pass over it ([`walk`]).
    round: Rc<Round>,
    /// What the line changes about the programs its substitutions run ([`Scope::known_source`]).
    retooled: Rc<Retooled>,
    /// The last parts of the files the line has written text into so far: one of them that `source`
    /// reads now is not what runs.
    wrote: Vec<String>,
    /// The variables the line gives the text of a file ([`prints_a_text`]).
    from_texts: Vec<String>,
    /// The variables of loops over what a finder lists from where the line spells out ([`KnownSource::Listed`]).
    from_lists: Vec<String>,
    /// A `cd` took it into a folder that such a finder lists ([`Scope::goes_to_listed`]).
    listed_cd: bool,
    /// The functions and aliases defined so far, the latest last.
    defined: Vec<Defined>,
    /// One of them stands for `builtin` or `command`, which the parse takes off the commands they
    /// run: any command may be a call of it.
    wrappers_defined: bool,
}

/// What the temporary folder's variables name on one pass over a line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TempPass {
    /// What `TMPDIR` names.
    tmpdir: Tmpdir,
    /// `TMP` and `TEMP` unset, where the hook's environment has them: Claude Code gives them to no
    /// command, and its sandbox may take them away.
    no_tmp: bool,
}

/// What `TMPDIR` names on one pass over a line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tmpdir {
    /// As the hook's environment has it.
    Own,
    /// Unset, where the hook's environment has none: a command outside Claude Code's sandbox may
    /// have none either.
    Unset,
    /// One of Claude Code's temporary folders, which a command in its sandbox reads it as.
    Claude(String),
}

impl TempPass {
    /// The hook's own pass: the variables as its environment has them.
    const OWN: TempPass = TempPass {
        tmpdir: Tmpdir::Own,
        no_tmp: false,
    };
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
            unseen_cd: false,
            moved: 0,
            moves: Rc::default(),
            here: Rc::default(),
            led: Rc::default(),
            cdpath: Cdpath::Unset,
            variables: home.into_iter().map(|v| ("HOME".into(), v)).collect(),
            prefix: Vec::new(),
            exports: false,
            tested: HashSet::new(),
            open: part,
            links_may: true,
            steps: StepsBack::Any,
            in_order: false,
            folders_may: true,
            cds_fail: false,
            cd_failed: false,
            containers_later: false,
            temp: TempPass::OWN,
            temp_read: Rc::default(),
            round: Rc::default(),
            retooled: Rc::default(),
            wrote: Vec::new(),
            from_texts: Vec::new(),
            from_lists: Vec::new(),
            listed_cd: false,
            defined: Vec::new(),
            wrappers_defined: false,
        }
    }

    /// Whether a `cd` before this command failed, on the pass [`walk_failed_cds`] makes.
    pub(crate) fn after_failed_cd(&self) -> bool {
        self.cd_failed
    }

    /// The number of the pass [`walk`] is on: a visitor that keeps what commands before one did
    /// starts over with each.
    pub(crate) fn pass(&self) -> usize {
        self.round.pass
    }

    /// Which `cd`, `pushd` or `popd` took the command where it is: a number of its own for each, 0
    /// where the line started. A subshell's go with it, so a guard that keeps what each one means
    /// ([`crate::gates::cds::ByCd`]) finds the one before it again.
    pub(crate) fn moved(&self) -> usize {
        self.moved
    }

    fn moves_on(&mut self) {
        self.moves.set(self.moves.get() + 1);
        self.moved = self.moves.get();
    }

    /// The same command in the folder `dir`.
    pub(crate) fn place_in(&mut self, dir: &Path) {
        self.dir = Some(dir.to_path_buf());
        self.physical = Physical::Same;
        self.unknown_cd = false;
        self.unseen_cd = false;
        self.listed_cd = false;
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
    /// folder's variables as ([`walk`]): `TMPDIR` as the hook has it, unset where the hook has
    /// none, and naming each of Claude Code's temporary folders that is another folder than one
    /// read; each with `TMP` and `TEMP` as the hook has them and, where it has them, unset.
    fn other_passes(&self) -> Vec<TempPass> {
        let read = self.temp_read.borrow();
        if self.temp != TempPass::OWN {
            return Vec::new();
        }
        let other = |folder: &String| {
            let folder = folder.trim_end_matches('/');
            read.folders
                .iter()
                .any(|own| own.trim_end_matches('/') != folder)
        };
        let claude = shell::claude_temps().into_iter().filter(other);
        let tmpdirs = std::iter::once(Tmpdir::Own)
            .chain(read.no_tmpdir.then_some(Tmpdir::Unset))
            .chain(claude.map(Tmpdir::Claude));
        let no_tmps: &[bool] = if read.tmp_set {
            &[false, true]
        } else {
            &[false]
        };
        let passes = tmpdirs.flat_map(|tmpdir| {
            no_tmps.iter().map(move |&no_tmp| TempPass {
                tmpdir: tmpdir.clone(),
                no_tmp,
            })
        });
        passes.filter(|pass| *pass != TempPass::OWN).collect()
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
        let plain = word.plain_parens;
        let spelled = match word.splits {
            true => match plain {
                true => vec![part.to_string()],
                false => unqualified(part),
            }
            .iter()
            .flat_map(|p| braces(p))
            .flat_map(|p| crate::localfs::glob_readings(&p, plain))
            .collect(),
            false => vec![part.to_string()],
        };
        let texts = spelled.iter().flat_map(|text| self.expanded(word, text));
        texts.take(MAX_TEXTS).collect()
    }

    /// Whether the command is in a folder that the line does not show: after a `cd` to one that a substitution
    /// or a variable nothing in sight sets names.
    fn in_folder_not_shown(&self) -> bool {
        self.dir.is_none() || self.unseen_cd
    }

    /// `cmd`, with its `streams`, as it is with each link that the line made in this folder, which it does not
    /// show, spelled as the place that the link leads to (`rm -rf out/plugins` as `rm -rf ~/.claude/plugins`):
    /// once for each place one may lead to, and not at all where the command goes through none.
    fn through_links_here(
        &self,
        cmd: &SimpleCommand,
        streams: Option<&Streams>,
    ) -> Vec<(SimpleCommand, Option<Streams>)> {
        if !self.in_folder_not_shown() || self.here.borrow().is_empty() {
            return Vec::new();
        }
        let itself = TAKE_LINKS.contains(&cmd.program().as_str());
        // The `nth` place that `word` leads to, or the last one.
        let led = |word: &Word, last: bool, nth: usize| -> Option<Word> {
            let (key, value) = match word.text.split_once('=') {
                Some((key, value)) if !key.contains('/') => (format!("{key}="), value),
                _ => (String::new(), word.text.as_str()),
            };
            let texts = self.texts_of(word, value);
            let led = texts.iter().flat_map(|text| self.led_here(text, last));
            let led: Vec<Text> = led.collect();
            let place = led.get(nth).or(led.last())?;
            let known = (word.text.clone(), format!("{key}{}", place.text));
            self.led.borrow_mut().push(known);
            Some(Word {
                text: format!("{key}{}", place.text),
                dynamic: false,
                splits: place.pattern,
                quoted: !place.pattern,
                ..word.clone()
            })
        };
        let mut out: Vec<(SimpleCommand, Option<Streams>)> = Vec::new();
        for nth in 0..MAX_HOPS_HERE {
            let (mut cmd, mut streams) = (cmd.clone(), streams.cloned());
            let mut goes = false;
            for word in cmd.words.iter_mut().skip(1) {
                if let Some(place) = led(word, !itself, nth) {
                    (*word, goes) = (place, true);
                }
            }
            let files = streams.iter_mut().flat_map(|s| &mut s.redirections);
            for file in files.filter_map(|r| r.target.as_mut()) {
                if let Some(place) = led(file, true, nth) {
                    (*file, goes) = (place, true);
                }
            }
            let new = !out
                .iter()
                .any(|(known, of)| *known == cmd && *of == streams);
            if !goes || !new {
                break;
            }
            out.push((cmd, streams));
        }
        out
    }

    /// Where `text` leads through a link that the line made in the folder the command is in, one it does not
    /// show; with `last`, also where it names the link itself.
    fn led_here(&self, text: &Text, last: bool) -> Vec<Text> {
        let here = self.here.borrow();
        let links = here.iter().find(|(moved, _)| *moved == self.moved);
        let relative = !text.text.is_empty() && !Path::new(&text.text).has_root();
        let Some((_, links)) = links.filter(|_| relative) else {
            return Vec::new();
        };
        let goes_on = text.text.ends_with('/');
        let start = Path::new(HERE).join(&text.text);
        if !last && !goes_on && links.made.contains(&start) {
            return Vec::new();
        }
        // One link may lead to another there.
        let mut paths = vec![start];
        for _ in 0..MAX_HOPS_HERE {
            let next = paths.iter().flat_map(|path| match path.starts_with(HERE) {
                true => links.led(path).unwrap_or_default(),
                false => vec![path.clone()],
            });
            paths = next.take(MAX_TEXTS).collect();
        }
        paths.retain(|path| !path.starts_with(HERE));
        let slash = if goes_on { "/" } else { "" };
        let led = paths.iter().map(|path| Text {
            text: format!("{}{slash}", spelled(path)),
            ..text.clone()
        });
        led.collect()
    }

    /// Note the links that `cmd` makes in the folder it runs in, where the line does not show that.
    /// `known` as [`with_leads`] has it.
    fn links_here(&self, cmd: &SimpleCommand, known: bool) {
        let mut there = self.clone();
        there.place_in(Path::new(HERE));
        let mut here = self.here.borrow_mut();
        let at = here.iter().position(|(moved, _)| *moved == self.moved);
        let before = at.map(|at| here[at].1.clone()).unwrap_or_default();
        let mut links = LineLinks::default();
        if let Some(made @ Made::At { .. }) = link_maker(cmd, &there, &before.made) {
            for (made, leads) in with_leads(cmd, &there, made, &before, known) {
                links.add(&made, &leads, there.dir.as_deref());
            }
        }
        if links.made.is_empty() {
            return;
        }
        match at {
            Some(at) => here[at].1.join(&links),
            None => here.push((self.moved, links)),
        }
    }

    /// The paths `word` names, from each directory the command may be in ([`Scope::dirs`]); none
    /// when that cannot be known.
    pub(crate) fn paths(&self, word: &Word) -> Vec<PathBuf> {
        let texts = self.texts(word);
        let dirs = self.dirs();
        if let [dir] = dirs[..] {
            return texts.iter().flat_map(|t| t.paths(dir)).collect();
        }
        let paths = dirs
            .iter()
            .flat_map(|dir| texts.iter().flat_map(|t| t.paths(*dir)));
        // Each once, in a time that grows with the count: a pattern may match tens of thousands.
        let mut seen = std::collections::HashSet::new();
        paths.filter(|path| seen.insert(path.clone())).collect()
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
        let rooted = dirs.iter().flat_map(|dir| {
            let places = texts.iter();
            places.filter_map(|t| rooted(&t.text, *dir))
        });
        let mut found = Vec::new();
        for path in rooted {
            let landed = crate::localfs::landing_of(&path);
            let held = landed.landing.is_unknown() && there_in_a_temp(&path, &landed);
            let from_a_link = self.steps_back_from_a_link(&landed);
            if let Some(pointed) = landed.pointed {
                found.push(Landing::Moved(pointed));
            }
            match landed.landing {
                Landing::Plain => {}
                Landing::Unknown { .. } if held => {}
                Landing::Unknown { .. } if !from_a_link => {}
                landing => found.push(landing),
            }
        }
        found
    }

    /// Whether a name that is not there may be a link, which a `..` after it steps back from: on a line
    /// that could make one by then ([`may_make_links`]) and that goes by its links ([`StepsBack`]).
    pub(crate) fn steps_back_from_links(&self) -> bool {
        self.links_may && self.steps == StepsBack::Any
    }

    /// The same for the `..` whose lookup is `landed`, also past what the kernel takes.
    fn steps_back_from_a_link(&self, landed: &crate::localfs::Landed) -> bool {
        landed.over_cap || (self.links_may && self.steps.leaves_a_link(landed))
    }

    /// [`Text::unplaced_of`] of `text` where the line could make a link there ([`may_make_links`]),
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
        let found = dirs.into_iter().filter_map(|dir| text.unplaced_by(dir));
        found
            .filter(|(_, landed)| self.steps_back_from_a_link(landed))
            .map(|(tail, landed)| (tail, landed.over_cap))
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

    /// `text` with its expansions in place; `None` when one cannot be known. A variable that
    /// nothing sets reads as empty and, after a literal part of a name in its part, as any name
    /// too: `~/.s$N` may be `~/.ssh`. Where nothing comes before it in its part, the empty reading
    /// is that folder already.
    fn filled(&self, text: &str, depth: usize) -> Option<Vec<Text>> {
        let mut found = vec![Text::default()];
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, expansion) = rest.split_at(at);
            let (spelled, after) = spelled_expansion(expansion)?;
            found = joined(&found, &[Text::of(before)]);
            let mut values = self.expansion(spelled, depth)?;
            let named_before = before
                .rsplit('/')
                .next()
                .is_some_and(|part| !part.is_empty());
            if let Some(name) = self.unset_name(spelled).filter(|_| named_before) {
                values.push(Text {
                    text: "*".to_string(),
                    pattern: true,
                    any: vec![name.to_string()],
                    ..Text::default()
                });
            }
            found = joined(&found, &values);
            rest = after;
        }
        Some(joined(&found, &[Text::of(rest)]))
    }

    /// The name of the variable `$NAME` or `${NAME}` spells, when neither the line nor the hook sets
    /// it and nothing tested it or may have set it.
    fn unset_name<'t>(&self, spelled: &'t str) -> Option<&'t str> {
        let name = spelled.strip_prefix('$')?;
        let name = match name.strip_prefix('{') {
            Some(braced) => braced.strip_suffix('}')?,
            None => name,
        };
        let unset = matches!(self.value(name), Value::Unset);
        (is_name(name) && unset && !self.may_be_set(name)).then_some(name)
    }

    /// Whether `word` is a path made only of variables that nothing in sight sets, with a temporary
    /// folder's among them or not, and slashes (`"$OUT/$NAME"`).
    pub(crate) fn only_unseen(&self, word: &Word) -> bool {
        let quoted = |c: &char| matches!(c, '"' | '\'');
        let text: String = word.text.chars().filter(|c| !quoted(c)).collect();
        let (mut rest, mut unseen) = (text.as_str(), false);
        while let Some(at) = rest.find(['$', '`']) {
            let (before, expansion) = rest.split_at(at);
            let Some((spelled, after)) = spelled_expansion(expansion) else {
                return false;
            };
            let name = spelled.trim_start_matches(['$', '{']).trim_end_matches('}');
            let is_unseen = self.unset_name(spelled).is_some();
            if !before.trim_matches('/').is_empty()
                || !(is_unseen || shell::TEMP_VARS.contains(&name))
            {
                return false;
            }
            unseen |= is_unseen;
            rest = after;
        }
        unseen && rest.trim_matches('/').is_empty()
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
                    let code = spelled.trim_start_matches("$(").trim_start_matches('`');
                    let code = code.strip_suffix([')', '`']).unwrap_or(code);
                    let name = match prints_a_text(code) {
                        true => UNKNOWN,
                        false => PRINTED,
                    };
                    vec![Text::of(&format!("${{{name}}}"))]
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
            "$0" => self.named("0"),
            _ => self.named(spelled.strip_prefix('$').filter(|n| is_name(n))?),
        }
    }

    /// Whether something the hook does not see may have set `name`, or the line tests it. What typed
    /// code computes into a command it starts ([`codeuse::CODE_PART`]) is no such variable: it reads as one that
    /// nothing sets, as the command typed would.
    fn may_be_set(&self, name: &str) -> bool {
        (self.open && !codeuse::is_code_part(name)) || self.tested.contains(name)
    }

    /// What `$name` stands for.
    fn named(&self, name: &str) -> Option<Vec<Text>> {
        self.reads_as(name, self.value(name))
    }

    /// What `$name` stands for where it holds `value`.
    fn reads_as(&self, name: &str, value: Value) -> Option<Vec<Text>> {
        let empty = || Text {
            empty: vec![name.to_string()],
            ..Text::default()
        };
        match value {
            Value::Set(texts) if texts.iter().any(|t| !t.text.is_empty()) => Some(texts),
            Value::Unset if self.may_be_set(name) => None,
            Value::Set(_) | Value::Unset => Some(vec![empty()]),
            Value::Unknown => None,
        }
    }

    /// What `${parameter}` stands for (`NAME`, `NAME:-word`, `NAME:?`, `NAME%/`, …).
    fn braced(&self, parameter: &str, depth: usize) -> Option<Vec<Text>> {
        // `${0}`: the shell's name, or the file zsh sources ([`sourced`]).
        let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let name = match parameter.strip_prefix('0') {
            Some(rest) if !rest.starts_with(word_char) => "0",
            _ => leading_name(parameter),
        };
        if name.is_empty() {
            return None;
        }
        let mut rest = &parameter[name.len()..];
        let mut value = self.value(name);
        // `${BASH_SOURCE[0]}`: the file bash sources; the list is bash's alone.
        if name == "BASH_SOURCE" {
            if let Some(after) = rest.strip_prefix("[0]") {
                rest = after;
                value = match value {
                    Value::Set(texts) => texts
                        .into_iter()
                        .next()
                        .map_or(Value::Unset, |first| Value::Set(vec![first])),
                    other => other,
                };
            }
        }
        let (colon, op) = match rest.strip_prefix(':') {
            Some(op) => (true, op),
            None => (false, rest),
        };
        let holds = match &value {
            Value::Set(texts) => !colon || texts.iter().all(|t| !t.text.is_empty()),
            _ => false,
        };
        let named = || self.reads_as(name, value.clone());
        // A suffix or prefix the shell takes off each text: `%/`, `%/*` and `%%/*` up to the last
        // or first `/`, `#*/` and `##*/` after it.
        let cut = |op: &str, text: &str| -> Option<String> {
            let cut = match op {
                "%/" | "%%/" => text.strip_suffix('/').unwrap_or(text),
                "%/*" => text.rsplit_once('/').map_or(text, |(head, _)| head),
                "%%/*" => text.split_once('/').map_or(text, |(head, _)| head),
                "#*/" => text.split_once('/').map_or(text, |(_, tail)| tail),
                "##*/" => text.rsplit_once('/').map_or(text, |(_, tail)| tail),
                _ => return None,
            };
            Some(cut.to_string())
        };
        match (op.chars().next(), value.clone()) {
            (None, _) if !colon => named(),
            // Every element of a list.
            (Some('['), _) if matches!(op, "[@]" | "[*]") => named(),
            (Some('%' | '#'), _) if !colon && cut(op, "").is_some() => {
                let mut texts = named()?;
                for text in &mut texts {
                    text.text = cut(op, &text.text)?;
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

    /// The project root, while the command is still inside the project.
    fn root_here(&self) -> Option<PathBuf> {
        let at = match &self.physical {
            Physical::At(real) => real,
            Physical::Same => self.dir.as_ref()?,
            Physical::Unknown => return None,
        };
        // Where the system has each, by the nearest folder that is there: a link in the project may
        // lead out of it, and the line may be in a folder it is yet to make.
        let real = |path: &Path| {
            let mut there = path.ancestors();
            there.find_map(|p| crate::localfs::canonicalize(p).ok())
        };
        let root = self.root.as_ref()?;
        let inside = real(at)?.starts_with(real(root)?);
        inside.then(|| root.clone())
    }

    /// What `pwd` given `options` prints here: the folder as `$PWD` has it, with `-P` where the
    /// system has it.
    fn printed_pwd(&self, options: &[&str]) -> Option<Vec<Text>> {
        let last = options.iter().rev().find(|o| matches!(**o, "-P" | "-L"));
        match (last, &self.physical) {
            (Some(&"-P"), Physical::At(real)) => Some(vec![Text::of(&spelled(real))]),
            (Some(&"-P"), _) => Some(vec![Text::of(&spelled(self.dir.as_ref()?))]),
            // `$PWD`, as the shell has it.
            _ => match self.pwd() {
                Value::Set(texts) => Some(texts),
                Value::Unset | Value::Unknown => None,
            },
        }
    }

    /// `text` as `realpath` prints it here ([`resolved`]). From a folder the line made, one that steps
    /// back first goes to where the shell was ([`Scope::steps_back_from_links`]).
    fn resolved(&self, text: &str) -> Option<PathBuf> {
        let dir = self.dir.as_deref();
        let made = || dir.is_some_and(|dir| !crate::localfs::exists(dir));
        let first = !Path::new(text).has_root() && only_steps_back(text);
        match first && !self.steps_back_from_links() && made() {
            true => resolved(&lexical(&rooted(text, dir)?).to_string_lossy(), dir),
            false => resolved(text, dir),
        }
    }

    /// What the hook can know of a command substitution without running anything: `pwd` (`-P`:
    /// where the system has the folder), `git rev-parse --show-toplevel`, `echo` of words it
    /// expands, `realpath`, `readlink -f` and `dirname` of such a path, and the fresh path `mktemp`
    /// makes.
    fn substitution(&self, code: &str) -> Option<Vec<Text>> {
        let parsed = shell::parse(code);
        // `$(cd "$(dirname "$0")" && pwd)`: the folder the code before a last `pwd` takes the
        // subshell to, files it would source unread.
        if let Some(pwd) = last_pwd(&parsed).filter(|_| !self.retooled.renames("pwd")) {
            let mut none = 0;
            let start = self.clone();
            let mut judged = |_: &SimpleCommand, _: Option<&Streams>, _: &Scope<'a>| {};
            let there = walk_at(
                &parsed,
                None,
                false,
                start,
                MAX_DEPTH,
                &mut none,
                &mut judged,
            );
            // The subshell's folder, which `.` out here does not name where the hook cannot place it.
            there.dir.as_ref().filter(|_| !there.unplaced_dir())?;
            let options: Vec<&str> = pwd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
            return there.printed_pwd(&options);
        }
        let [cmd] = parsed.commands.as_slice() else {
            return None;
        };
        let (first, args) = cmd.words.split_first()?;
        // A program of the line's own under a known name prints what it likes.
        if !runs_by_name(first) || self.retooled.renames(&cmd.program()) {
            return None;
        }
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
            "pwd" => return self.printed_pwd(&options),
            "git" => {
                let texts: Vec<String> = args.iter().map(|w| w.text.clone()).collect();
                match texts
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
                {
                    ["rev-parse", "--show-toplevel"] => self.root_here()?,
                    _ => return None,
                }
            }
            "echo" => {
                let words: Option<Vec<String>> = operands.iter().map(one).collect();
                return Some(vec![Text::of(&words?.join(" "))]);
            }
            "realpath" | "grealpath" => self.resolved(&single()?)?,
            "readlink" | "greadlink" => {
                let canonical = |o: &&str| {
                    o.starts_with("--canonicalize")
                        || (!o.starts_with("--") && o.contains(['f', 'e', 'm']))
                };
                if !options.iter().any(canonical) {
                    return None;
                }
                self.resolved(&single()?)?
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
    /// inside it (`"$(cmd)"/build`, [`Scope::unknown_folder_rest`]). After a `cd` into such a
    /// folder, `$PWD` is that folder too. So does `"$d"/*` with a `d` that a `read` fills: an empty
    /// line makes it all of the root.
    pub(crate) fn unknown_folder(&self, word: &Word) -> bool {
        let after = self.after_unknown_folder(word);
        after.is_some_and(|after| matches!(after.as_str(), "" | "/" | "/*" | "/." | "/.*" | "/*/"))
            || self.all_below_a_read(word).is_some()
    }

    /// The variable a `read` fills and what follows it, where `word` names everything in the folder it
    /// holds (`"$d"/*`): with an empty line that is everything in the root. `"${d:?}"/*` stops there.
    pub(crate) fn all_below_a_read(&self, word: &Word) -> Option<(String, String)> {
        let (spelled, after) = leading_expansion(word)?;
        let inner = spelled.trim_start_matches(['$', '{']);
        let name = leading_name(inner);
        let stops = inner[name.len()..].starts_with(":?");
        let all = !stops
            && matches!(after.as_str(), "/*" | "/.*" | "/*/")
            && self.from_texts.iter().any(|known| known == name)
            && self.texts(word).is_empty();
        all.then(|| (name.to_string(), after))
    }

    /// The part `word` names inside a folder [`Scope::unknown_folder`] reads it to start with,
    /// without the slash before it: `.ssh` of `"$(cat d.txt)"/.ssh`, and of `"$PWD"/.ssh` after a
    /// `cd` into such a folder. A guard judges it as it judges that part after a `cd` into the
    /// folder, in each folder the command could be in at worst. `None` for all of the folder and
    /// where the word starts with no such folder.
    pub(crate) fn unknown_folder_rest(&self, word: &Word) -> Option<String> {
        let after = self.after_unknown_folder(word)?;
        let rest = after.strip_prefix('/')?.trim_start_matches('/');
        let whole = rest
            .split('/')
            .all(|part| matches!(part, "" | "." | "*" | ".*"));
        (!whole).then(|| rest.to_string())
    }

    /// What follows a leading part of `word` that names a folder the hook cannot work out: a
    /// command substitution it cannot read (not `mktemp`'s, a fresh folder), or `$PWD` after a
    /// `cd` into such a folder. `None` where it starts with no such part.
    fn after_unknown_folder(&self, word: &Word) -> Option<String> {
        let (spelled, after) = leading_expansion(word)?;
        if self.unknown_cd && matches!(spelled, "$PWD" | "${PWD}") {
            return Some(after);
        }
        let code = spelled
            .strip_prefix("$(")
            .and_then(|c| c.strip_suffix(')'))
            .or_else(|| spelled.strip_prefix('`').and_then(|c| c.strip_suffix('`')))?;
        // All of what these print may go too. Those that may print nothing (a program that is not
        // there, no match) name the root with a `/` after them.
        let known = match self.known_source(code) {
            Some(KnownSource::Fresh) => true,
            Some(KnownSource::Own) => after.is_empty(),
            Some(KnownSource::Listed) => after.is_empty() && self.lists_in_the_open(code),
            Some(KnownSource::Names) | None => false,
        };
        let unknown = !known && self.texts(word).is_empty();
        unknown.then_some(after)
    }

    /// Whether the name `program` may run something of the line's own: a function, an alias, a folder it
    /// puts in PATH.
    pub(crate) fn renames(&self, program: &str) -> bool {
        self.retooled.renames(program)
    }

    /// [`Retooled::known_source`] of `code`, a command substitution of this line.
    pub(crate) fn known_source(&self, code: &str) -> Option<KnownSource> {
        self.retooled.known_source(code)
    }

    /// Whether the `find` and `ls` commands of `code`, a [`KnownSource::Listed`], start in no guarded
    /// folder from where the command is.
    fn lists_in_the_open(&self, code: &str) -> bool {
        let parsed = shell::parse(code);
        listers(&parsed).is_some_and(|lists| self.in_the_open(&lists))
    }

    /// Whether an `ls` or a `grep -rl` of `code` lists what a guarded folder holds, whatever the ones
    /// after it make of the names (`ls ~ | awk '{print $1}'`). A finder is its own reader's.
    pub(crate) fn lists_a_guarded_folder(&self, code: &str) -> bool {
        let parsed = shell::parse(code);
        let lister = |cmd: &&SimpleCommand| {
            let args = cmd.words.get(1..).unwrap_or_default();
            match cmd.program().as_str() {
                "ls" | "gls" => true,
                "grep" | "egrep" | "fgrep" => lists_files(args),
                _ => false,
            }
        };
        let lists: Vec<&SimpleCommand> = parsed.commands.iter().filter(lister).collect();
        !lists.is_empty() && !self.in_the_open(&lists)
    }

    /// Whether each of `lists`, commands that list paths, starts in no guarded folder.
    fn in_the_open(&self, lists: &[&SimpleCommand]) -> bool {
        let dirs = self.dirs();
        let mut homes = session_homes();
        if let Value::Set(texts) = self.value("HOME") {
            homes.extend(texts.iter().map(|t| PathBuf::from(&t.text)));
        }
        !self.unplaced_dir()
            && lists.iter().all(|cmd| {
                let open =
                    |dir: &Option<&Path>| dir.is_some() && lists_from_the_open(cmd, *dir, &homes);
                dirs.iter().all(open)
            })
    }

    /// What lists the paths `word` is, all of it or a part each takes the same way after it, when that
    /// is the output of [`listers`]; `None` for a word of another kind. A guard judges what they list
    /// as spelled out.
    pub(crate) fn listing(&self, word: &Word) -> Option<Listing> {
        let (spelled, _) = leading_expansion(word)?;
        let code = spelled
            .strip_prefix("$(")
            .and_then(|c| c.strip_suffix(')'))
            .or_else(|| spelled.strip_prefix('`').and_then(|c| c.strip_suffix('`')))?;
        if self.known_source(code) != Some(KnownSource::Listed) {
            return None;
        }
        let parsed = shell::parse(code);
        let lists: Vec<SimpleCommand> = listers(&parsed)?.into_iter().cloned().collect();
        let passes_on = |cmd: &&SimpleCommand| !lists.contains(cmd);
        let mut filters = parsed.commands.iter().filter(passes_on);
        let some = filters
            .clone()
            .any(|cmd| !matches!(cmd.program().as_str(), "sort" | "uniq" | "sed" | "gsed"));
        let prefixes = filters.clone().filter(|cmd| cmd.program().ends_with("sed"));
        // The last one's stands first.
        let prefix = prefixes.fold(None, |after: Option<String>, cmd| {
            let before = sed_prefix(cmd.words.get(1..).unwrap_or_default());
            before.map(|before| before + after.as_deref().unwrap_or_default())
        });
        let leaves_git = filters.any(|cmd| {
            let words = || cmd.words.iter().map(|w| w.text.as_str());
            words().any(|w| w.contains("git"))
                && words().any(|w| w.starts_with('-') && w.contains('v'))
        });
        Some(Listing {
            lists,
            some,
            leaves_git,
            prefix,
        })
    }

    /// Whether `word` is what `git ls-files` prints, the files of the repository the command is in, and
    /// then whether that is all of them: no path or pattern after it, and nothing that passes on only
    /// some of its lines.
    pub(crate) fn git_files(&self, word: &Word) -> Option<bool> {
        let code = substitution(word)?;
        if self.known_source(code) != Some(KnownSource::Names) {
            return None;
        }
        let parsed = shell::parse(code);
        let (git, filters) = parsed.commands.split_first()?;
        let mut words = git.words.iter().map(|w| w.text.as_str());
        words.find(|text| *text == "ls-files")?;
        let mut all = git.program() == "git";
        while let Some(text) = words.next() {
            match text {
                "-x" | "--exclude" | "-X" | "--exclude-from" | "--exclude-per-directory" => {
                    words.next();
                }
                // Those that are gone already.
                "-d" | "--deleted" => all = false,
                "--" | "." | "./" | ":/" => {}
                text => all &= text.starts_with('-'),
            }
        }
        let passes_all = |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "sort" | "uniq");
        Some(all && filters.iter().all(passes_all))
    }

    /// Whether a `cd` took the command into a folder a substitution names that the hook cannot
    /// work out ([`Scope::unknown_folder`]).
    pub(crate) fn in_unknown_folder(&self) -> bool {
        self.unknown_cd
    }

    /// Whether a `cd` took the command into a folder that a finder lists from where the line spells out: one
    /// of the project's, say, not any folder.
    pub(crate) fn in_listed_folder(&self) -> bool {
        self.listed_cd
    }

    /// The folder the shell was in before its last `cd` (`$OLDPWD`), where the hook knows it.
    pub(crate) fn oldpwd(&self) -> Option<&Path> {
        self.left.as_deref()
    }

    /// The same, with `left` as the folder the shell was in before (`$OLDPWD`): a scope of its
    /// own reads that variable as the walk of the line has it.
    pub(crate) fn with_oldpwd(mut self, left: Option<PathBuf>) -> Self {
        self.left = left;
        self
    }

    /// `$PWD` after the line's `cd`s: the folder as the shell spells it, and where the system has
    /// it when that differs. bash and zsh set `$PWD` to the latter when the spelled folder is not
    /// there, as a physical shell always does. After a `cd` the hook cannot place, `.`, where the
    /// command is; else not known where the shell's is not.
    fn pwd(&self) -> Value {
        let Some(dir) = &self.dir else {
            return match self.physical {
                Physical::Unknown => Value::Set(vec![Text::of(".")]),
                _ => Value::Unknown,
            };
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
        // zsh's `$path` and `$cdpath`: `PATH` and `CDPATH` split at `:`.
        if let Some((scalar, true)) = tied(name) {
            return match self.value(scalar) {
                Value::Set(texts) => {
                    let parts = texts.iter().flat_map(|t| t.text.split(':'));
                    Value::Set(parts.map(Text::of).collect())
                }
                other => other,
            };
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
        match &self.temp.tmpdir {
            Tmpdir::Claude(folder) if tmpdir => return Value::Set(vec![Text::of(folder)]),
            Tmpdir::Unset if tmpdir => return Value::Unset,
            _ if self.temp.no_tmp && temp && !tmpdir => return Value::Unset,
            _ => {}
        }
        let value = (self.env)(name).filter(|v| !v.is_empty());
        let mut read = self.temp_read.borrow_mut();
        let folder = match (value, temp) {
            (Some(value), true) => spelled(Path::new(&value)),
            (Some(value), false) => return Value::Set(vec![Text::of(&value)]),
            // Claude Code sets `TMPDIR` for the commands it runs, not for its hooks; outside its
            // sandbox a command may have none ([`Tmpdir::Unset`]).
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
            // A command may have it unset ([`TempPass::no_tmp`]).
            false => read.tmp_set = true,
        }
        Value::Set(vec![Text::of(&folder)])
    }

    /// The variable and what `word` (`NAME=value`, `NAME+=value`) gives it.
    fn given(&self, word: &Word) -> Option<(String, Value)> {
        let (name, value) = word.text.split_once('=')?;
        let added = name.strip_suffix('+');
        let name = added.unwrap_or(name);
        // `path[1]=~/bin`, `path[1,0]=(~/bin)`: an element or a slice.
        if let Some((array, subscript)) = name.strip_suffix(']').and_then(|n| n.split_once('[')) {
            if !is_name(array) {
                return None;
            }
            let value = match added {
                None => self.spliced(array, subscript, value, word),
                Some(_) => Value::Unknown,
            };
            return Some((array.to_string(), value));
        }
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
                let mut elements: Vec<Text> = Vec::new();
                for word in words {
                    let texts = self.texts(word);
                    // An element the hook cannot read: so is the list.
                    if texts.is_empty() {
                        return Some((name.to_string(), Value::Unknown));
                    }
                    elements.extend(texts);
                }
                // A list's elements follow those it had (`L+=(…)`); `L=()` empties it.
                let before = match (added, self.value(name)) {
                    (None, _) | (_, Value::Unset) => Vec::new(),
                    (_, Value::Set(texts)) => texts,
                    (_, Value::Unknown) => return Some((name.to_string(), Value::Unknown)),
                };
                let all = before.into_iter().chain(elements);
                return Some((name.to_string(), Value::Set(all.take(MAX_TEXTS).collect())));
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

    /// zsh's `path` or `cdpath` after `NAME[N]=value` or `NAME[N,M]=(list)`: the elements from
    /// the `N`th to the `M`th, counted from 1 and from the end where negative, give way to the
    /// value's; a slice that ends before it starts puts them before the `N`th. Any other array,
    /// subscript or value is one the hook cannot read.
    fn spliced(&self, array: &str, subscript: &str, value: &str, word: &Word) -> Value {
        if !matches!(tied(array), Some((_, true))) {
            return Value::Unknown;
        }
        let mut elements = match self.value(array) {
            Value::Set(texts) => texts,
            Value::Unset => Vec::new(),
            Value::Unknown => return Value::Unknown,
        };
        let number = |text: &str| text.trim().parse::<i64>().ok();
        let (from, to) = match subscript.split_once(',') {
            Some((from, to)) => (number(from), number(to)),
            None => (number(subscript), number(subscript)),
        };
        let (Some(from), Some(to)) = (from, to) else {
            return Value::Unknown;
        };
        let len = i64::try_from(elements.len()).unwrap_or(i64::MAX);
        // 1-based, and from the end where negative; 0 is no element.
        let at = |n: i64| match n {
            n if n < 0 => len.saturating_add(n).saturating_add(1),
            n => n,
        };
        let (from, to) = (at(from), at(to));
        if from < 1 {
            return Value::Unknown;
        }
        let new: Vec<Text> = match value.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
            Some(list) => {
                let words = shell::parse(&format!(": {list}")).commands;
                let words = words.iter().flat_map(|c| c.words.iter().skip(1));
                let mut out = Vec::new();
                for word in words {
                    let texts = self.texts(word);
                    if texts.is_empty() {
                        return Value::Unknown;
                    }
                    out.extend(texts);
                }
                out
            }
            None => {
                let whole = Word {
                    splits: false,
                    ..word.clone()
                };
                match self.texts_of(&whole, value).as_slice() {
                    [one] => vec![one.clone()],
                    _ => return Value::Unknown,
                }
            }
        };
        let start = usize::try_from(from - 1).unwrap_or(usize::MAX);
        let end = usize::try_from(to.max(from - 1)).unwrap_or(usize::MAX);
        if start > MAX_TEXTS || end > MAX_TEXTS {
            return Value::Unknown;
        }
        if elements.len() < end {
            elements.resize(end, Text::default());
        }
        elements.splice(start..end, new);
        Value::Set(elements.into_iter().take(MAX_TEXTS).collect())
    }

    fn assign(&mut self, word: &Word, export: bool) {
        if let Some((name, value)) = self.given(word) {
            let text = word.text.split_once('=').map_or("", |(_, value)| value);
            let holds = value == Value::Unknown && from_a_text(text, self);
            self.from_texts.retain(|n| *n != name || holds);
            if holds && !self.from_texts.contains(&name) {
                self.from_texts.push(name.clone());
            }
            self.set(&name, value, export);
        }
    }

    /// Whether `text` is all of what a finder lists from where the line spells out, in no guarded folder.
    fn is_listed(&self, text: &str) -> bool {
        let text = text.trim_matches('"');
        let code = text
            .strip_prefix("$(")
            .and_then(|code| code.strip_suffix(')'));
        let code = code.or_else(|| {
            text.strip_prefix('`')
                .and_then(|code| code.strip_suffix('`'))
        });
        code.is_some_and(|code| {
            self.known_source(code) == Some(KnownSource::Listed) && self.lists_in_the_open(code)
        })
    }

    /// Whether `word` names a folder that a loop has from such a finder, or one below it that names nothing guarded:
    /// a `cd` there goes to no folder of the user's own (`for d in $(find . -name dist); do cd "$d" && rm -rf
    /// ./*`). Not `cd "$(find . -name dist)"`, which stays where it is when nothing is found. A guarded place that
    /// a finder could list is judged as spelled out ([`crate::gates::listed`]).
    fn goes_to_listed(&self, word: &Word) -> bool {
        let below = self.listed_cd && !word.dynamic && !word.text.starts_with(['/', '~', '-']);
        if below && names_nothing(word) && !names_parent(&word.text) {
            return true;
        }
        let Some((spelled, after)) = leading_expansion(word) else {
            return false;
        };
        let name = spelled
            .strip_prefix("${")
            .and_then(|name| name.strip_suffix('}'));
        let name = name.or_else(|| spelled.strip_prefix('$'));
        name.is_some_and(|name| self.from_lists.iter().any(|known| known == name))
            && (after.is_empty() || names_nothing(&Word::spelled(&after)))
    }

    fn set(&mut self, name: &str, value: Value, export: bool) {
        self.from_lists.retain(|known| known != name);
        let before = match self.variables.get(name) {
            Some(variable) => variable.exported,
            None => (self.env)(name).is_some(),
        };
        let exported = export || before || self.exports;
        // zsh ties the arrays `path` and `cdpath` to `PATH` and `CDPATH`: giving the array gives
        // the variable its elements joined at `:`, and a new `PATH` is read back as the array.
        match tied(name) {
            Some((scalar, true)) => {
                let joined = match &value {
                    Value::Set(texts) => {
                        let parts: Vec<&str> = texts.iter().map(|t| t.text.as_str()).collect();
                        Value::Set(vec![Text::of(&parts.join(":"))])
                    }
                    other => other.clone(),
                };
                self.set(scalar, joined, false);
            }
            Some((array, false)) => {
                self.variables.remove(array);
            }
            None => {}
        }
        let variable = Variable { value, exported };
        self.variables.insert(name.to_string(), variable);
    }

    /// The last name the pattern `text` matches on disk.
    fn last_match(&self, text: &str) -> Option<Text> {
        let pattern = self.dir.as_deref().unwrap_or(Path::new("")).join(text);
        let options = glob::MatchOptions {
            require_literal_leading_dot: true,
            ..glob::MatchOptions::new()
        };
        let pattern = pattern.to_string_lossy();
        let (found, _) = crate::localfs::expand_matched(&pattern, options, usize::MAX).ok()?;
        Some(Text::of(&found.last()?.to_string_lossy()))
    }

    /// What `$_` holds once `cmd` has run: its last word, as it read there, and after a pipe in bash
    /// nothing. `None` where it stays what it was: a test, the head of a loop, a command that feeds a
    /// pipe, and an `eval`, whose text sets it.
    fn last_word(&self, cmd: &SimpleCommand, streams: Option<&Streams>) -> Option<Value> {
        const LEAVES_IT: [&str; 6] = ["[[", "for", "foreach", "select", "case", "eval"];
        let feeds = streams.is_some_and(|s| s.pipes_out);
        if feeds || LEAVES_IT.contains(&cmd.program().as_str()) {
            return None;
        }
        let last = cmd.words.last()?;
        let given = Word {
            text: format!("_={}", last.text),
            ..last.clone()
        };
        let (_, mut value) = self.given(&given)?;
        if let Value::Set(texts) = &mut value {
            // zsh keeps a pattern there, bash the last name it matched.
            let patterns = texts.iter().filter(|t| last.splits && is_pattern(&t.text));
            let matched: Vec<Text> = patterns.filter_map(|t| self.last_match(&t.text)).collect();
            texts.extend(matched);
            texts.extend(streams.filter(|s| s.pipes_in).map(|_| Text {
                empty: vec!["_".to_string()],
                ..Text::default()
            }));
        }
        Some(value)
    }

    /// What `CDPATH` holds for the command this is the scope of: `CDPATH=… cd x` sees its own.
    fn cdpath_now(&self) -> Cdpath {
        let given = self.prefix.iter().rev().find(|(name, _)| name == "CDPATH");
        let value = match given {
            Some((_, variable)) => variable.value.clone(),
            None => self.value("CDPATH"),
        };
        let home = match self.value("HOME") {
            Value::Set(texts) if texts.len() == 1 => texts.first().map(|t| t.text.clone()),
            _ => None,
        };
        Cdpath::of(&value, home.as_deref())
    }

    /// Take what running `cmd` changes; nothing where it runs `apart` from this shell, in the
    /// background or as a program another one starts.
    fn after(&mut self, cmd: &SimpleCommand, apart: bool) {
        self.cdpath = self.cdpath_now();
        self.prefix.clear();
        if apart {
            return;
        }
        // zsh's `path[1]=~/bin`, which the parse takes for a command's name.
        if let [word] = cmd.words.as_slice() {
            let subscripted = word.text.split_once('=').is_some_and(|(name, _)| {
                let name = name.strip_suffix('+').unwrap_or(name);
                name.ends_with(']') && name.contains('[')
            });
            if subscripted {
                self.assign(word, false);
                return;
            }
        }
        for word in cmd.words.iter().filter(|w| w.dynamic) {
            self.after_defaults(&word.text);
        }
        let args = cmd.words.get(1..).unwrap_or_default();
        let program = cmd.program();
        match program.as_str() {
            "cd" | "chdir" | "pushd" => self.go(args, program == "pushd"),
            "popd" => self.popd(args),
            // `dirs -c` empties the stack: a `popd` after it fails and leaves the shell where it is.
            "dirs" if args.iter().any(|w| is_option_with(&w.text, 'c')) => self.pushed.clear(),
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
                let Some(name) = args.first() else {
                    return;
                };
                let mut texts = self.loop_texts(args);
                // Read word by word: this pass's one.
                if let Some(at) = self.round.words.get(&loop_key(args)) {
                    let word = texts.get(at % texts.len().max(1)).cloned();
                    texts = word.into_iter().collect();
                }
                let value = match texts.is_empty() {
                    true => Value::Unknown,
                    false => Value::Set(texts.into_iter().take(MAX_TEXTS).collect()),
                };
                let list = args.get(2..).unwrap_or_default();
                let listed = value == Value::Unknown
                    && !list.is_empty()
                    && list.iter().all(|word| self.is_listed(&word.text));
                self.set(&name.text, value, false);
                if listed {
                    self.from_lists.push(name.text.clone());
                }
            }
            "read" | "mapfile" | "readarray" | "getopts" | "vared" => {
                for word in args.iter().filter(|w| is_name(&w.text)) {
                    self.set(&word.text, Value::Unknown, false);
                    if program != "getopts" {
                        self.from_texts.push(word.text.clone());
                    }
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

    /// The words a loop with `args` (`d in app site`; zsh's `d (app site)`) goes over.
    fn loop_texts(&self, args: &[Word]) -> Vec<Text> {
        let words = args.get(1..).unwrap_or_default();
        let list: Vec<Word> = match words.first() {
            Some(first) if first.text == "in" => words[1..].to_vec(),
            Some(first) if first.text.starts_with('(') => {
                let names = first.text.trim_matches(['(', ')']).split_whitespace();
                names.map(Word::spelled).collect()
            }
            _ => Vec::new(),
        };
        list.iter().flat_map(|w| self.texts(w)).collect()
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
        let mut args = args.to_vec();
        if self.in_folder_not_shown() {
            // Through a link that the line made there, the folder it leads to is known.
            for word in args.iter_mut().filter(|word| !word.dynamic) {
                if let [led] = &self.led_here(&Text::of(&word.text), true)[..] {
                    word.text.clone_from(&led.text);
                    word.quoted = true;
                }
            }
        }
        let mut targets = Vec::new();
        let mut options = true;
        // `pushd -n`: only the stack changes, and the shell stays where it is.
        let mut stay = false;
        for word in &args {
            match word.text.as_str() {
                "--" if options => options = false,
                "-n" if options && push => stay = true,
                text if options && is_stack_word(text) => targets.push(word),
                text if options && text.len() > 1 && text.starts_with('-') => {}
                _ => targets.push(word),
            }
        }
        // `pushd -n`: bash changes only the stack, turning it or adding below the top; zsh has no
        // `-n`, takes the words as its two-word form, and fails. The folder stays, and a stack
        // entry the hook cannot know may be any of them.
        if push && stay {
            let added = !matches!(targets.as_slice(), [word] if is_stack_word(&word.text));
            let entries = self.pushed.len() + usize::from(added);
            self.pushed = vec![(None, Physical::Unknown); entries];
            return;
        }
        // `+N` or `-N`: pushd turns the stack to that entry; zsh's cd goes there too while bash's
        // refuses it, so the folder after it is one the hook cannot place.
        if let [word] = targets.as_slice() {
            if !word.dynamic && is_stack_word(&word.text) {
                match push {
                    true => self.rotate(&word.text),
                    false => self.lose_dir(),
                }
                return;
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
        let unseen_cd = matches!(targets.as_slice(), [word] if self.enters_unseen(word));
        let listed = matches!(targets.as_slice(), [word] if self.goes_to_listed(word));
        let (to, physical) = match targets.as_slice() {
            [] if push => self.pushed.pop().unwrap_or((None, Physical::Same)),
            [] => (home(), Physical::Same),
            [word] if word.text == "-" => (self.left.clone(), self.left_physical.clone()),
            [word] => self
                .searched(word)
                .unwrap_or_else(|| self.place(word, home)),
            _ => (None, Physical::Same),
        };
        if push {
            self.pushed.push((self.dir.clone(), self.physical.clone()));
        }
        // A `HOME`, `OLDPWD` or stack entry the hook cannot read, or a `cd` the shells take apart
        // (zsh's `cd old new`): a folder it cannot place, in every guard. One a variable that nothing
        // sets names is no such folder.
        let named_by_nothing = |word: &&Word| {
            let texts = self.texts(word);
            !texts.is_empty() && texts.iter().any(|t| !t.empty.is_empty())
        };
        let lost = to.is_none() && !targets.iter().any(named_by_nothing);
        let physical = match to {
            Some(_) => physical,
            None => Physical::Unknown,
        };
        self.unknown_cd = !listed && (unknown_cd || lost);
        self.listed_cd = listed;
        self.unseen_cd = unseen_cd;
        self.left = std::mem::replace(&mut self.dir, to);
        self.left_physical = std::mem::replace(&mut self.physical, physical);
        self.moves_on();
    }

    /// Whether `cd word` goes into a folder that a variable nothing in sight sets names, or from one
    /// into a folder below it.
    fn enters_unseen(&self, word: &Word) -> bool {
        let texts = self.texts(word);
        let below = |t: &Text| t.empty.is_empty() && !t.text.is_empty() && !t.text.starts_with('/');
        let enters = |t: &Text| !t.empty.is_empty() && matches!(t.text.as_str(), "" | "/");
        word.text != "-"
            && texts
                .iter()
                .any(|t| enters(t) || (self.unseen_cd && below(t)))
    }

    /// What `word` names below a folder that a variable nothing in sight sets names: `/Documents` of
    /// `"$X/Documents"`, and `Documents` after `cd "$X"`.
    pub(crate) fn below_unseen(&self, word: &Word) -> Vec<String> {
        let expands = word.text.trim_start_matches(['"', '\'']).starts_with('$');
        let below = |t: &Text| match t.text.starts_with('/') {
            true => expands && !t.empty.is_empty(),
            false => self.unseen_cd,
        };
        let texts = self.texts(word).into_iter();
        texts.filter(below).map(|t| t.text).collect()
    }

    /// Where `cd word` takes the command through `CDPATH` ([`cdpath_search`]): one folder that
    /// holds the operand is where it goes; more than one, or a value or a folder the hook cannot
    /// read, may be any of them: at worst. `None` where `CDPATH` does not apply or no folder holds
    /// it.
    fn searched(&self, word: &Word) -> Option<(Option<PathBuf>, Physical)> {
        let at_worst = Some((None, Physical::Unknown));
        let texts = self.texts(word);
        let [operand] = texts.as_slice() else {
            return None;
        };
        if operand.pattern {
            return None;
        }
        match cdpath_search(&operand.text, self.dir.as_deref(), &self.cdpath) {
            Searched::Not => None,
            Searched::Anywhere => at_worst,
            Searched::In(found) => match found.as_slice() {
                [] => None,
                [path] => Some(self.place(&Word::spelled(&path.to_string_lossy()), || None)),
                _ => at_worst,
            },
        }
    }

    /// Whether `name` runs a function or an alias here, not the builtin or the program of that name.
    pub(crate) fn redefines(&self, name: &str) -> bool {
        self.wrappers_defined || self.called(name).is_some()
    }

    /// Whether `cd word`, which sees this scope, goes through `CDPATH` or to an entry of the directory
    /// stack, not to the folder `word` names from here.
    pub(crate) fn goes_elsewhere(&self, word: &Word) -> bool {
        let mut there = self.clone();
        there.cdpath = self.cdpath_now();
        (!word.dynamic && is_stack_word(&word.text)) || there.searched(word).is_some()
    }

    /// Whether `cd word` fails ([`Scope::in_order`]): it names a folder that is not there, which
    /// nothing before it on the line could make. A word the hook cannot work out, a pattern, and a
    /// place the system has elsewhere than it can tell are not judged.
    fn fails_to_enter(&self, word: &Word) -> bool {
        self.in_order && !self.folders_may && self.missing_folder(word).is_some()
    }

    /// The folder that `cd word` names, when the hook can work it out and it is not there.
    fn missing_folder(&self, word: &Word) -> Option<PathBuf> {
        // A folder `CDPATH` lists holds it, or may.
        if word.text == "-" || self.searched(word).is_some() {
            return None;
        }
        let texts = self.texts(word);
        let [text] = &texts[..] else {
            return None;
        };
        if text.text.is_empty() || text.pattern || !text.empty.is_empty() {
            return None;
        }
        let base = match &self.physical {
            Physical::At(real) => Some(real.as_path()),
            Physical::Same => self.dir.as_deref(),
            Physical::Unknown => None,
        };
        rooted(&text.text, base).filter(|path| {
            crate::localfs::metadata(path)
                .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
        })
    }

    /// After a change of folder the hook cannot read: the folder is one it cannot place.
    fn lose_dir(&mut self) {
        self.left = self.dir.take();
        self.left_physical = std::mem::replace(&mut self.physical, Physical::Unknown);
        self.unknown_cd = true;
        self.unseen_cd = false;
        self.listed_cd = false;
        self.moves_on();
    }

    /// The line writes text into `file` ([`Scope::wrote`]).
    fn writes(&mut self, file: &Word) {
        for text in self.texts(file) {
            let path = Path::new(&text.text);
            if path.starts_with("/dev") {
                continue;
            }
            if let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) {
                if !self.wrote.contains(&name) {
                    self.wrote.push(name);
                }
            }
        }
    }

    /// Take the functions and aliases `parsed` defines, for code that runs elsewhere (`eval "$X"`, a
    /// file the line sources) and for a call before the definition: a function moves the shell where
    /// its body changes folder, runs code the hook does not read (`source`, `eval`, a name it cannot
    /// read) or calls a function, an alias where its text does. A call judges their commands where
    /// `judged`. Returns where they are in [`Scope::defined`].
    fn define(&mut self, parsed: &Parsed, judged: bool) -> std::ops::Range<usize> {
        let from = self.defined.len();
        let names: Vec<&str> = parsed.functions.iter().map(|f| f.name()).collect();
        for function in &parsed.functions {
            let mut moves = false;
            for (at, cmd) in parsed.commands.iter().enumerate() {
                if function.shifted_before(at).is_none() {
                    continue;
                }
                let Some(first) = cmd.words.first() else {
                    continue;
                };
                // One of these functions, perhaps itself, or one defined before.
                let own = names.contains(&first.text.as_str());
                let calls_moving = own || self.called(&first.text).is_some_and(|d| d.moves);
                moves |= calls_moving || first.dynamic || MOVERS.contains(&cmd.program().as_str());
            }
            let name = function.name().to_string();
            self.defined.push(Defined {
                name,
                moves,
                body: None,
                judged,
            });
        }
        for alias in &parsed.aliases {
            let name = alias.name().to_string();
            self.defined.push(Defined {
                moves: may_move(alias.text()) || matches!(name.as_str(), "builtin" | "command"),
                name,
                body: None,
                judged,
            });
        }
        from..self.defined.len()
    }

    /// The function or alias `name` calls, if one is defined.
    fn called(&self, name: &str) -> Option<&Defined> {
        self.defined.iter().rev().find(|d| d.name == name)
    }

    /// The `PATH` that the command which sees this scope is given on its own (`PATH=… git push`).
    pub(crate) fn own_path(&self) -> Vec<Text> {
        let given = self.prefix.iter().rev().find(|(name, _)| name == "PATH");
        match given.map(|(_, variable)| &variable.value) {
            Some(Value::Set(texts)) => texts.clone(),
            _ => Vec::new(),
        }
    }

    /// Whether a folder of `PATH`, other than the one the shell is in, holds `name` or zsh's
    /// compiled `name.zwc`, where bash's `source` and zsh's `.` look first; `None` where the hook
    /// cannot read `PATH`.
    fn on_path(&self, name: &str) -> Option<bool> {
        let given = self.prefix.iter().rev().find(|(n, _)| n == "PATH");
        let path = match given {
            Some((_, variable)) => variable.value.clone(),
            None => self.value("PATH"),
        };
        let texts = match path {
            Value::Unknown => return None,
            Value::Unset => return Some(false),
            Value::Set(texts) => texts,
        };
        let here: Vec<&Path> = self.dirs().into_iter().flatten().collect();
        for entry in texts.iter().flat_map(|t| t.text.split(':')) {
            let folder = match entry.is_empty() {
                true => self.dir.clone()?,
                false => absolute(entry, self.dir.as_deref())?,
            };
            if here.iter().any(|dir| same(dir, &folder)) {
                continue;
            }
            let names = [folder.join(name), folder.join(format!("{name}.zwc"))];
            if names.iter().any(|n| crate::localfs::metadata(n).is_ok()) {
                return Some(true);
            }
        }
        Some(false)
    }

    /// `pushd +N` or `-N`: the stack turns so that its entry N, from the left or the right of what
    /// `dirs` lists, is the folder the shell is in. An index past it changes nothing.
    fn rotate(&mut self, index: &str) {
        let Some(at) = stack_index(index, self.pushed.len()).filter(|at| *at > 0) else {
            return;
        };
        let before = (self.dir.clone(), self.physical.clone());
        let mut listed: Vec<(Option<PathBuf>, Physical)> = std::iter::once(before.clone())
            .chain(self.pushed.iter().rev().cloned())
            .collect();
        listed.rotate_left(at);
        let (dir, physical) = listed.remove(0);
        listed.reverse();
        self.pushed = listed;
        (self.left, self.left_physical) = before;
        self.dir = dir;
        self.physical = physical;
        self.unseen_cd = false;
        self.listed_cd = false;
        self.moves_on();
    }

    /// The same, in the folder `cd dir` takes it to: where `env -C dir` runs its command.
    fn taken_to(&self, dir: &Word) -> Self {
        let mut there = self.clone();
        there.cdpath = Cdpath::Unset;
        there.go(std::slice::from_ref(dir), false);
        there
    }

    /// `popd` with `args`, as bash and zsh run it. [`Scope::pushed`] holds the stack below the
    /// folder the shell is in, the latest last. With no index, `+0`, or the `-N` that names the
    /// folder the shell is in, it removes the latest entry and goes there; another `+N` or `-N`
    /// removes that entry and stays; `-n` stays in any case. An index past the stack, or an empty
    /// stack, fails and changes nothing. An argument the hook cannot read leaves the folder
    /// unplaced.
    fn popd(&mut self, args: &[Word]) {
        let mut stay = false;
        let mut index = None;
        for word in args {
            match word.text.as_str() {
                "--" | "-q" => {}
                "-n" => stay = true,
                _ if word.dynamic => return self.lose_dir(),
                text => match (text.chars().next(), text.get(1..).map(str::parse::<usize>)) {
                    (Some(sign @ ('+' | '-')), Some(Ok(n))) => index = Some((sign, n)),
                    _ => return,
                },
            }
        }
        let len = self.pushed.len();
        let at = match index {
            None | Some(('+', 0)) => None,
            Some(('-', n)) if n == len => None,
            Some(('+', n)) if n <= len => Some(len - n),
            Some(('-', n)) if n < len => Some(n),
            _ => return,
        };
        match at {
            Some(at) => {
                self.pushed.remove(at);
            }
            None => {
                let Some((back, physical)) = self.pushed.pop() else {
                    return;
                };
                if !stay {
                    self.left = std::mem::replace(&mut self.dir, back);
                    self.left_physical = std::mem::replace(&mut self.physical, physical);
                    self.unseen_cd = false;
                    self.listed_cd = false;
                    // Back in a folder the hook knows, whatever the one it left was.
                    self.unknown_cd &= self.dir.is_none();
                    self.moves_on();
                }
            }
        }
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
            Landing::Unknown { .. } if self.steps_back_from_a_link(&landed) => {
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
    /// one a copy or move of links whose names are patterns goes into, one a finder's `ln` makes a
    /// link in for each path it finds. The folder itself is none.
    pub(crate) within: Vec<PathBuf>,
    /// One of them makes links where the line does not say: an unpacker, a checkout, typed code.
    pub(crate) anywhere: bool,
    /// For each of `made`, in its order, where it leads as the line spells it ([`spelled_leads`]);
    /// none where it does not. Shorter where a caller fills `made` itself: not known for the rest.
    pub(crate) leads: Vec<Vec<PathBuf>>,
}

impl LineLinks {
    /// Take the links `made` by a command that leads each as `leads` says ([`spelled_leads`]).
    fn add(&mut self, made: &Made, leads: &[String], dir: Option<&Path>) {
        self.makes = true;
        match made {
            Made::At { links, within } => {
                self.leads.resize(self.made.len(), Vec::new());
                self.made.extend_from_slice(links);
                // `fd … -x ln` is a command of the line, and so is the `ln` it runs.
                for folder in within {
                    if !self.within.contains(folder) {
                        self.within.push(folder.clone());
                    }
                }
                // A relative one counts from the link's folder and, as `ln -r` and a link that is no
                // symbolic one take it, from where the command runs.
                let from = |link: &PathBuf| {
                    let folders = [link.parent(), dir];
                    let mut found: Vec<PathBuf> = Vec::new();
                    // Of several (`ln -s a b dir/`), the one it is named after.
                    let named = |to: &&String| {
                        Path::new(to.trim_end_matches('/')).file_name() == link.file_name()
                    };
                    let one = leads.iter().find(named).filter(|_| leads.len() > 1);
                    for to in leads.iter().filter(|to| one.is_none_or(|one| one == *to)) {
                        for path in folders.iter().filter_map(|dir| rooted(to, *dir)) {
                            // One to its own name leads nowhere.
                            if path != *link && !found.contains(&path) {
                                found.push(path);
                            }
                        }
                    }
                    found
                };
                self.leads.extend(links.iter().map(from));
            }
            Made::Anywhere => self.anywhere = true,
        }
    }

    /// Take the links the code `cmd` hands an interpreter makes at paths it spells ([`code_links`]).
    fn add_code(&mut self, cmd: &SimpleCommand, scope: &Scope) {
        for (link, lead) in code_links(cmd, scope) {
            let leads: Vec<String> = lead.into_iter().collect();
            self.add(&Made::one(link), &leads, scope.dir.as_deref());
        }
    }

    /// Take the links of `other` too.
    fn join(&mut self, other: &LineLinks) {
        self.makes |= other.makes;
        self.anywhere |= other.anywhere;
        self.leads.resize(self.made.len(), Vec::new());
        self.made.extend_from_slice(&other.made);
        self.within.extend_from_slice(&other.within);
        self.leads.extend_from_slice(&other.leads);
    }

    /// The links that an archive on disk holds, read by [`crate::gates::secrets::copied_links`], each as
    /// (where it lands, where it leads).
    pub(crate) fn of_archives(links: Vec<(PathBuf, PathBuf)>) -> LineLinks {
        let mut read = LineLinks::default();
        for (at, to) in links {
            read.makes = true;
            read.made.push(at);
            read.leads.push(vec![to]);
        }
        read
    }

    /// Where `path` leads through the first of these links in it, itself one included, when each says
    /// where it leads ([`LineLinks::leads_of`]): `current/..` after `ln -sfn app current`.
    pub(crate) fn led(&self, path: &Path) -> Option<Vec<PathBuf>> {
        let mut at = PathBuf::new();
        let mut parts = path.components();
        while let Some(part) = parts.next() {
            match part {
                Component::ParentDir => {
                    at.pop();
                }
                Component::CurDir => {}
                other => at.push(other),
            }
            if self.made.contains(&at) {
                let rest = parts.as_path();
                let leads = self.leads_of(&at)?;
                return Some(leads.iter().map(|to| lexical(&to.join(rest))).collect());
            }
        }
        None
    }

    /// Whether a command that does not say where it makes its links may make one at `part`.
    fn may_make(&self, part: &Path) -> bool {
        let filled = |w: &PathBuf| part.starts_with(w) && part != w;
        self.anywhere || self.within.iter().any(filled)
    }

    /// Where the link at `part` leads, when each command that makes one there spells it out; `None`
    /// where one does not, or may make one anywhere or in its folder.
    pub(crate) fn leads_of(&self, part: &Path) -> Option<Vec<PathBuf>> {
        if self.may_make(part) {
            return None;
        }
        let mut out: Vec<PathBuf> = Vec::new();
        for (at, _) in self.made.iter().enumerate().filter(|(_, m)| *m == part) {
            match self.leads.get(at) {
                Some(leads) if !leads.is_empty() => out.extend_from_slice(leads),
                _ => return None,
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Whether the line `parsed` gives a name that makes or moves links another meaning: it defines a
/// function of that name, or an alias.
fn renames_link_makers(parsed: &Parsed) -> bool {
    let named = |name: &str| matches!(name, "ln" | "gln" | "mv" | "gmv");
    !parsed.aliases.is_empty() || parsed.functions.iter().any(|f| named(f.name()))
}

/// The links `cmd`, run with `scope`, `made`, with what they lead to as the line spells it: an `ln`'s
/// ([`spelled_leads`]), or those of a copy or move of a link, `before` being what the line makes before
/// it (`ln -s app tmp && mv -fT tmp current`; [`leads_there`]). Nothing is known unless `known`
/// ([`renames_link_makers`]).
fn with_leads(
    cmd: &SimpleCommand,
    scope: &Scope,
    made: Made,
    before: &LineLinks,
    known: bool,
) -> Vec<(Made, Vec<String>)> {
    if !known {
        return vec![(made, Vec::new())];
    }
    let (made, copy) = match (made, copied(cmd)) {
        (Made::At { links, within }, Some(copy)) => ((links, within), copy),
        (made, _) => return vec![(made, spelled_leads(cmd, scope))],
    };
    let (links, within) = made;
    let texts = copy.sources.iter().flat_map(|source| scope.texts(source));
    let sources = texts.map(|text| match text.pattern {
        true => None,
        false => absolute(&text.text, scope.dir.as_deref()),
    });
    let sources: Option<Vec<PathBuf>> = sources.collect();
    let leads = |link: &Path| -> Option<Vec<String>> {
        let sources = sources.as_deref()?;
        // Of several, the ones it is named after, if any.
        let named = |source: &PathBuf| source.file_name() == link.file_name();
        let any = !sources.iter().any(named);
        let own = |source: &&PathBuf| any || named(source);
        let mut leads = Vec::new();
        for source in sources.iter().filter(own) {
            leads.extend(leads_there(source, link, before)?);
        }
        Some(leads.iter().map(|to| spelled(to)).collect())
    };
    let mut out: Vec<(Made, Vec<String>)> = Vec::new();
    for link in links {
        let leads = leads(&link).unwrap_or_default();
        out.push((Made::one(link), leads));
    }
    let within = Made::At {
        links: Vec::new(),
        within,
    };
    out.push((within, Vec::new()));
    out
}

/// Where the link `from` leads once it is at `to`, as `before` has what the line makes, or as it is on disk
/// where the line makes none there: what it leads to now and, as a relative target counts from the folder
/// that the link is in, the same from its new folder. `None` where that is not known.
fn leads_there(from: &Path, to: &Path, before: &LineLinks) -> Option<Vec<PathBuf>> {
    let leads = match before.made.iter().any(|made| from.starts_with(made)) {
        true => before.leads_of(from)?,
        false if before.may_make(from) => return None,
        false => {
            let target = std::fs::read_link(from).ok()?;
            vec![rooted(&target.to_string_lossy(), from.parent())?]
        }
    };
    let (old, new) = (from.parent()?, to.parent()?);
    let beside = |folder: &Path, target: &Path| beside(folder, target, before);
    let mut out: Vec<PathBuf> = Vec::new();
    for lead in &leads {
        let target = lead.strip_prefix(old).unwrap_or(lead);
        let there = beside(new, &way(old, &lexical(lead)));
        let both = [Some(beside(old, target)), (old != new).then_some(there)];
        for path in both.into_iter().flatten() {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    Some(out)
}

/// The path of `target` from `folder`: with the `..` it starts with folded where each folder it steps out of
/// is no link, neither there nor of those `before` has.
fn beside(folder: &Path, target: &Path, before: &LineLinks) -> PathBuf {
    let steps = target.components();
    let steps = steps
        .take_while(|part| *part == Component::ParentDir)
        .count();
    let link = |path: &Path| crate::localfs::is_link(path) || before.made.iter().any(|m| m == path);
    let path = folder.join(target);
    match folder.ancestors().take(steps).any(link) {
        true => path,
        false => lexical(&path),
    }
}

/// The relative path from the folder `from` to `to`, both full paths.
fn way(from: &Path, to: &Path) -> PathBuf {
    let shared = from.components().zip(to.components());
    let shared = shared.take_while(|(a, b)| a == b).count();
    let up = from.components().skip(shared).map(|_| Component::ParentDir);
    up.chain(to.components().skip(shared)).collect()
}

/// What `cmd`, an `ln` run with `scope`, makes its links lead to, as the line spells it; empty for
/// another command, and where the hook cannot work out one of them.
fn spelled_leads(cmd: &SimpleCommand, scope: &Scope) -> Vec<String> {
    let args = cmd.words.get(1..).unwrap_or_default();
    if !matches!(cmd.program().as_str(), "ln" | "gln") {
        return Vec::new();
    }
    let target = ln_target_dir(args);
    let dir_at = target.as_ref().and_then(|(at, _)| *at);
    let operands = args.iter().enumerate();
    let operands = operands.filter(|&(at, w)| !w.text.starts_with('-') && Some(at) != dir_at);
    let mut sources: Vec<&Word> = operands.map(|(_, w)| w).collect();
    if target.is_none() && sources.len() > 1 {
        sources.pop();
    }
    let mut leads = Vec::new();
    for source in sources {
        let texts = scope.texts(source);
        let known = |t: &Text| t.empty.is_empty() && !t.text.is_empty() && !t.text.contains('{');
        if texts.is_empty() || !texts.iter().all(known) {
            return Vec::new();
        }
        for text in texts {
            if !text.pattern {
                leads.push(text.text);
                continue;
            }
            // What a pattern matches on disk (`ln -s ~/.cl* l`); a shell hands on one that matches
            // nothing as it is.
            let found = matched(&text.text, scope.dir.as_deref());
            if found.is_empty() || found.len() > MAX_TEXTS {
                return Vec::new();
            }
            leads.extend(found.iter().map(|path| path.to_string_lossy().into_owned()));
        }
    }
    leads
}

/// The links that `cmd` takes along with a folder it moves or copies (`ln -s x app/l && mv app new`
/// puts one at `new/l`), each with where it leads, as `before` has what the line makes before it. The
/// folder may become the destination or go into it. A link moved or copied by its own name (`mv app/l
/// new`) counts too, beside what [`link_maker`] says of it. `folders` as [`goes_inside`] has it. At most
/// `most` of them.
fn carried(
    cmd: &SimpleCommand,
    scope: &Scope,
    before: &LineLinks,
    folders: bool,
    most: usize,
) -> Vec<(PathBuf, Vec<String>)> {
    if before.made.is_empty() {
        return Vec::new();
    }
    let copy = copied(cmd).filter(|copy| copy.program != "rsync" || rsync_keeps_links(cmd));
    let Some((copy, dest)) = copy.and_then(|copy| {
        let (Dest::Into(dest) | Dest::Last(dest) | Dest::File(dest)) = copy.dest.clone()?;
        Some((copy, dest))
    }) else {
        return Vec::new();
    };
    // `cp -L` copies what each link leads to.
    let letters = cmd.words.iter().skip(1);
    let mut letters = letters.flat_map(|word| option_letters(&word.text, "St").chars());
    let last = letters.rfind(|c| matches!(c, 'L' | 'P' | 'H' | 'a'));
    if copy.program == "cp" && last == Some('L') {
        return Vec::new();
    }
    // Each with whether a slash follows it: a copy takes what a link leads to there.
    let places = |word: &Word| -> Vec<(PathBuf, bool)> {
        let texts = scope.texts(word).into_iter().filter(|text| !text.pattern);
        let place = |text: Text| {
            let path = absolute(&text.text, scope.dir.as_deref())?;
            Some((path, text.text.ends_with('/') || text.text.ends_with("/.")))
        };
        texts.filter_map(place).collect()
    };
    // Each with whether what is copied goes into it: one a slash follows, or a folder that is there.
    let there = |path: &Path| crate::localfs::is_dir(path) && !crate::localfs::is_link(path);
    let into = matches!(copy.dest, Some(Dest::Into(_)));
    let dests = places(&dest).into_iter();
    let dests: Vec<(PathBuf, bool, bool)> = dests
        .map(|(path, folder)| {
            let there = into || there(&path);
            (path, folder, there)
        })
        .collect();
    let mut out = Vec::new();
    for (source, entered) in copy.sources.iter().flat_map(places) {
        for (at, link) in before.made.iter().enumerate() {
            let Ok(rest) = link.strip_prefix(&source) else {
                continue;
            };
            let itself = rest.as_os_str().is_empty();
            let through = entered || last == Some('H');
            if itself && matches!(copy.program, "cp" | "rsync") && through {
                continue;
            }
            let known = before.leads.get(at).is_some_and(|leads| !leads.is_empty());
            for (dest, folder, there) in &dests {
                let inside = source.file_name().map(|name| dest.join(name));
                // It becomes the destination where that is no folder, unless what is in it goes in
                // (`cp -a app/.`).
                let becomes = match itself {
                    true => !(*there || *folder && (folders || !known)),
                    false => entered || copy.program == "ditto" || !*there,
                };
                let folders = becomes.then(|| dest.clone()).into_iter().chain(inside);
                // Joining an empty rest would end the path in a slash.
                let at = |folder: PathBuf| match itself {
                    true => folder,
                    false => folder.join(rest),
                };
                out.extend(folders.map(at).map(|to| {
                    let leads = known.then(|| leads_there(link, &to, before)).flatten();
                    let leads = leads.unwrap_or_default();
                    (to, leads.iter().map(|lead| spelled(lead)).collect())
                }));
            }
        }
    }
    out.truncate(most);
    out
}

/// What the `cp`, `mv`, `rsync` or `ditto` `cmd` takes, and where to; `None` for another command.
fn copied(cmd: &SimpleCommand) -> Option<CopyArgs> {
    if let Some(copy) = copy_args(cmd) {
        return Some(copy).filter(|copy| matches!(copy.program, "cp" | "mv"));
    }
    let args = cmd.words.get(1..)?;
    let (program, operands) = match cmd.program().as_str() {
        "rsync" => ("rsync", crate::gates::wipe::rsync_operands(args)),
        "ditto" => {
            let operands = args.iter().filter(|w| !w.text.starts_with('-'));
            ("ditto", operands.collect())
        }
        _ => return None,
    };
    let (dest, sources) = operands.split_last()?;
    Some(CopyArgs {
        program,
        sources: sources.iter().map(|word| (*word).clone()).collect(),
        dest: Some(Dest::Last((*dest).clone())),
        folders: false,
    })
}

/// The links `made` by `cmd`, run with `scope`, without the destination of a copy or move that a slash follows,
/// where the line makes folders (`folders`): what goes there goes inside.
fn goes_inside(cmd: &SimpleCommand, scope: &Scope, made: Made, folders: bool) -> Made {
    let dest = copied(cmd).filter(|_| folders).and_then(|copy| copy.dest);
    let (Some(Dest::Last(dest)), Made::At { links, within }) = (dest, &made) else {
        return made;
    };
    let texts = scope.texts(&dest);
    let slashed = texts.iter().filter(|text| text.text.ends_with('/'));
    let dests = slashed.filter_map(|text| absolute(&text.text, scope.dir.as_deref()));
    let dests: Vec<PathBuf> = dests.collect();
    Made::At {
        links: links
            .iter()
            .filter(|link| !dests.contains(link))
            .cloned()
            .collect(),
        within: within.clone(),
    }
}

/// Whether the `rsync` `cmd` copies a link as a link: with `-l` or `-a`, and none of the options that take
/// what one leads to.
fn rsync_keeps_links(cmd: &SimpleCommand) -> bool {
    let has = |letters: [char; 2], names: [&str; 2]| {
        let args = cmd.words.iter().skip(1).map(|word| word.text.as_str());
        args.into_iter()
            .any(|arg| names.contains(&arg) || option_letters(arg, "BefMT").contains(letters))
    };
    has(['a', 'l'], ["--archive", "--links"])
        && !has(['L', 'k'], ["--copy-links", "--copy-dirlinks"])
}

/// What `cmd`, run with `scope`, does to links that it copies or moves without naming them ([`moved`]),
/// `before` being what the line makes before it. `place`: where the command is in the line; `known` as
/// [`with_leads`] has it.
fn unnamed_moves(
    moves: &moved::Moves,
    cmd: &SimpleCommand,
    place: moved::Place,
    scope: &Scope,
    before: &LineLinks,
    known: bool,
) -> LineLinks {
    let mut links = LineLinks::default();
    if moves.too_many() {
        return links;
    }
    for spelled in moves.of(cmd, place.1, scope, &before.made) {
        if !moves.is_new(&spelled, scope.dir.as_deref(), before.made.len(), place) {
            continue;
        }
        let (cmd, folder) = spelled;
        let there = folder.map(|folder| Scope {
            dir: Some(folder),
            ..scope.clone()
        });
        let scope = there.as_ref().unwrap_or(scope);
        let folders = moves.makes_folders();
        if let Some(made) = link_maker(&cmd, scope, &before.made) {
            for (made, leads) in with_leads(&cmd, scope, made, before, known) {
                // One that may lead anywhere is not taken for the destination, which it seldom becomes.
                let made = goes_inside(&cmd, scope, made, folders || leads.is_empty());
                links.add(&made, &leads, scope.dir.as_deref());
            }
        }
        for (link, leads) in carried(&cmd, scope, before, folders, MAX_CARRIED) {
            links.add(&Made::one(link), &leads, None);
        }
    }
    let put = links.made.drain(..).zip(links.leads.drain(..));
    let put: Vec<_> = put.collect();
    for (link, leads) in put {
        if moves.first(&link, &leads, place) {
            links.made.push(link);
            links.leads.push(leads);
        }
    }
    links.anywhere |= moves.too_many();
    links
}

/// Whether `cmd`, a command that makes links ([`link_maker`]), only may make one: an unpacker, a
/// clone or a checkout, whose content the hook has not read, and code typed on a line that names no
/// way to make one (`links_named`, [`names_a_link`]). The folders and files such a command makes are
/// far more often what the line goes on with, so at Relaxed it counts for none. The accepted cost
/// there: code that builds the name of the call from pieces (`getattr(os, 'sym' + 'link')`) passes,
/// as it did before links were looked for.
fn only_may_link(cmd: &SimpleCommand, links_named: bool) -> bool {
    let program = cmd.program();
    let runs_code = is_interpreter(&program) || CODE_RUNNERS.contains(&program.as_str());
    UNPACKERS.contains(&program.as_str()) || (runs_code && !links_named)
}

/// Whether `cmd` is Python or Node with typed code that does nothing but make folders it spells out
/// (`python3 -c "import os; os.makedirs('out/x')"`): each is a folder there, and no link.
fn makes_only_folders(cmd: &SimpleCommand) -> bool {
    const KNOWN: &[&str] = &[
        "",
        "importos",
        "importpathlib",
        "importos,pathlib",
        "frompathlibimportPath",
        "constfs=FS",
        "letfs=FS",
        "varfs=FS",
    ];
    const MAKERS: &[&str] = &[
        "os.makedirs(S",
        "os.mkdir(S",
        "Path(S).mkdir(",
        "pathlib.Path(S).mkdir(",
        "fs.mkdirSync(S",
        "FS.mkdirSync(S",
    ];
    const OPTIONS: &[&str] = &["exist_ok=True", "parents=True", "{recursive:true}", ""];
    let [_, option, code] = &cmd.words[..] else {
        return false;
    };
    let program = cmd.program();
    let typed = match option.text.as_str() {
        "-c" => program.starts_with("python"),
        "-e" | "--eval" => program == "node",
        _ => false,
    };
    if !typed || code.text.contains(['$', '`', '\\']) {
        return false;
    }
    // Each string as `S`, `require('fs')` as `FS`, and no spaces outside strings.
    let (mut plain, mut rest) = (String::new(), code.text.as_str());
    while let Some(at) = rest.find(['\'', '"']) {
        let (before, from) = rest.split_at(at);
        let Some((text, after)) = from[1..].split_once(&from[..1]) else {
            return false;
        };
        plain.extend(before.split([' ', '\t']));
        let builtin = after
            .strip_prefix(')')
            .filter(|_| matches!(text, "fs" | "node:fs") && plain.ends_with("require("));
        match builtin {
            Some(after) => {
                plain.truncate(plain.len() - "require(".len());
                plain.push_str("FS");
                rest = after;
            }
            None => {
                plain.push('S');
                rest = after;
            }
        }
    }
    plain.extend(rest.split([' ', '\t']));
    let makes = |statement: &str| {
        let options = MAKERS
            .iter()
            .find_map(|call| statement.strip_prefix(call)?.strip_suffix(')'));
        options.is_some_and(|given| given.split(',').all(|option| OPTIONS.contains(&option)))
    };
    let mut statements = plain.split([';', '\n']);
    statements.all(|statement| KNOWN.contains(&statement) || makes(statement))
}

/// Whether `text`, a line with the code typed on it, names a way to make a link: `symlink` in a
/// name (`os.symlink`, `symlinkSync`, `symlink_to`), Ruby's `ln_s`, or the program `ln`.
fn names_a_link(text: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || c == '_';
    text.contains("symlink")
        || text
            .split(|c: char| !is_name(c))
            .any(|word| word == "ln" || word.starts_with("ln_s"))
}

/// Whether each `..` of `text`, a path, comes before any name in it (`..`, `../../x`):
/// it steps back from the folder the line is in, not from one it names (`new/..`).
pub(crate) fn only_steps_back(text: &str) -> bool {
    let mut parts = Path::new(text).components();
    parts.any(|part| !matches!(part, Component::ParentDir | Component::CurDir));
    parts.all(|part| part != Component::ParentDir)
}

/// Which `..` of a line, after a name that is not there, may step back from where a link leads: the one
/// question every guard asks, for the `..` of a `cd` and of a path. What a build tool, an unpacker or a clone
/// makes is an ordinary folder, the one the line went into and the one it names (`cd new && cat ../x`,
/// `cat new/../x`: Which narrows 171).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum StepsBack {
    /// None: the `..` is back in the folder it spells.
    #[default]
    Never,
    /// One that goes on through a link that is there, to a name that the line may make a link too (`ln -s
    /// ~/x target && rm -rf dangling/../*`, with `dangling` a link to `target`).
    PastLinks,
    /// Any ([`goes_by_links`]).
    Any,
}

impl StepsBack {
    /// That of the line `parsed`, which starts in `dir`; `may_link` says whether it could make a link at all
    /// ([`may_make_links`]).
    pub(crate) fn of(parsed: &Parsed, may_link: bool, dir: Option<&Path>) -> StepsBack {
        match may_link {
            true if goes_by_links(parsed, dir) => StepsBack::Any,
            true if names_a_link(&parsed.source) && names_a_link(&without_said(parsed)) => {
                StepsBack::PastLinks
            }
            _ => StepsBack::Never,
        }
    }

    /// Whether the `..` whose lookup is `landed` is one of them.
    pub(crate) fn leaves_a_link(self, landed: &crate::localfs::Landed) -> bool {
        match self {
            StepsBack::Never => false,
            StepsBack::PastLinks => landed.pointed.is_some(),
            StepsBack::Any => true,
        }
    }
}

/// Whether a `..` of the line `parsed`, which starts in `dir`, may step back from where a link leads, not
/// from the folder the shell spells: with a `cd -P`, after `set -P` or zsh's `chaselinks`, or where a
/// script that the line's own shell runs (`eval`, `source`) and the parse does not see into may set it. So
/// too on a line that may make a link where it goes ([`enters_a_made_link`]), which a program's own `..`
/// steps back from, and the `cd` of a shell that its user has set so. A build tool, an unpacker or a clone
/// makes ordinary folders far more often: `cd build && cmake .. && make && cd ..` is back where it was,
/// and `make && cp -r dist/. new/..` fills the folder it runs in. Every guard asks through [`StepsBack`].
fn goes_by_links(parsed: &Parsed, dir: Option<&Path>) -> bool {
    let by_system = |cmd: &SimpleCommand| {
        (changes_folder(cmd) && tamper::cd_is_physical(cmd)) || tamper::sets_physical(cmd)
    };
    let own = |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "eval" | "source" | ".");
    let unseen = !parsed.opaque_shell_scripts.is_empty() && parsed.commands.iter().any(own);
    unseen || enters_a_made_link(parsed, dir) || parsed.commands.iter().any(by_system)
}

/// Whether `cmd` takes the shell to another folder.
fn changes_folder(cmd: &SimpleCommand) -> bool {
    matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd")
}

/// The line `parsed` without the words that only say, look for or record text, or name a file to show:
/// `ln` in a commit message, `symlink` in a pattern. What `echo` and `printf` hand on may be run.
fn without_said(parsed: &Parsed) -> String {
    let mut source = parsed.source.clone();
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let program = cmd.program();
        let first = cmd.words.get(1).map(|word| word.text.as_str());
        let says = match program.as_str() {
            "echo" | "printf" => parsed
                .streams_of(at)
                .is_none_or(|streams| !streams.pipes_out && streams.written().next().is_none()),
            "grep" | "egrep" | "fgrep" | "rg" | "ag" | "ack" => true,
            "cat" | "head" | "tail" | "less" | "more" | "wc" | "ls" => true,
            "git" => matches!(first, Some("commit" | "tag" | "grep" | "log")),
            _ => false,
        };
        // A substitution in a word runs, whatever is said of what it prints.
        let runs = |word: &&Word| word.text.contains(['$', '`']) && names_a_link(&word.text);
        for word in cmd.words.iter().skip(1).filter(|_| says) {
            if names_a_link(&word.text) && !runs(&word) {
                source = source.replacen(&word.text, "", 1);
            }
        }
    }
    source
}

/// Whether the link that `cmd`, an `ln` of the line `parsed` in the folder `dir`, makes leads to a folder the
/// line shows, with nothing guarded in it nor in `steps` folders above it: `ln -sfn rel/1 current`. Where a
/// `..` in there leads is no secret then, and the shell's own `cd ..` is back at the link.
fn leads_to_a_plain_folder(parsed: &Parsed, cmd: &SimpleCommand, dir: &Path, steps: usize) -> bool {
    let operands: Vec<&Word> = cmd.words.iter().skip(1).collect();
    let operands = operands.into_iter().filter(|w| !w.text.starts_with('-'));
    let operands: Vec<&Word> = operands.collect();
    let [to, link] = operands[..] else {
        return false;
    };
    // The folder the link is in, which a relative target is taken from. Into a folder that is there it
    // goes under another name, and so it does through a link that is there without `-n` or `-h`.
    let link = lexical(&dir.join(&link.text));
    let options = cmd.words.iter().map(|word| word.text.as_str());
    let mut options = options.filter(|text| text.starts_with('-') && !text.starts_with("--"));
    let replaces = options.any(|text| text.contains(['n', 'h']))
        && crate::localfs::symlink_metadata(&link).is_ok_and(|meta| meta.is_symlink());
    let taken = !replaces && crate::localfs::is_dir(&link);
    let Some(folder) = link.parent().filter(|_| !taken) else {
        return false;
    };
    if to.text.starts_with('~') || !crate::localfs::is_dir(folder) {
        return false;
    }
    let target = lexical(&folder.join(&to.text));
    let made = parsed.commands.iter().any(|other| {
        let operands = other.words.iter().skip(1);
        let mut folders = operands.filter(|word| !word.text.starts_with('-'));
        other.program() == "mkdir"
            && folders.any(|word| lexical(&dir.join(&word.text)).starts_with(&target))
    });
    let there = crate::localfs::canonicalize(&target).ok();
    let Some(real) = there.or_else(|| made.then(|| target.clone())) else {
        return false;
    };
    let homes = session_homes();
    let Some(highest) = real.ancestors().nth(steps) else {
        return false;
    };
    // Claude Code's folders may be elsewhere than in the home.
    let kept = [
        "CLAUDE_CONFIG_DIR",
        "CLAUDE_PLUGIN_ROOT",
        "CLAUDE_PLUGIN_DATA",
    ];
    let kept = kept.iter().filter_map(std::env::var_os);
    let mut kept = kept.map(|path| {
        let path = PathBuf::from(path);
        crate::localfs::canonicalize(&path).unwrap_or(path)
    });
    if kept.any(|kept| kept.starts_with(highest) || highest.starts_with(&kept)) {
        return false;
    }
    let plain = |home: &PathBuf| match highest.strip_prefix(home) {
        Ok(below) => {
            let mut parts = real.strip_prefix(home).unwrap_or(below).components();
            below.components().next().is_some()
                && !parts.any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
        }
        Err(_) => !home.starts_with(highest),
    };
    homes.iter().all(plain)
}

/// Whether a folder that a `cd` of the line `parsed` names, or a path steps back out of (`new/..`), may be a
/// link the line makes: it names a way to make one ([`names_a_link`]), and no `ln` that spells its links
/// makes only others (`cd out && ln -s app current`), or only such as lead to a plain folder
/// ([`leads_to_a_plain_folder`]). A `cp` or `mv` of such a link gives it its own names too.
fn enters_a_made_link(parsed: &Parsed, dir: Option<&Path>) -> bool {
    if !names_a_link(&parsed.source) {
        return false;
    }
    let source = without_said(parsed);
    if !names_a_link(&source) {
        return false;
    }
    let spelled =
        |word: &Word| !word.dynamic && !word.text.contains(['$', '`', '*', '?', '[', '{']);
    // The last names of what `cmd` is given, and whether it spells each; `None` where it does not say
    // where its links go: an `ln` into a folder, by a source's name that is not spelled. One that a
    // pattern moves into a folder keeps its name.
    let names = |cmd: &SimpleCommand| -> Option<(Vec<String>, bool)> {
        let args = cmd.words.iter().skip(1);
        let operands: Vec<&Word> = args.filter(|word| !word.text.starts_with('-')).collect();
        let last = |word: &&&Word| {
            let name = Path::new(word.text.trim_end_matches('/')).file_name();
            name.map(|name| name.to_string_lossy().to_lowercase())
        };
        let all = operands.iter().all(|word| spelled(word));
        let to = operands.last().filter(|_| operands.len() > 1)?;
        let into_folder =
            to.text.ends_with(['/', '.']) && matches!(cmd.program().as_str(), "ln" | "gln");
        if !all && (!spelled(to) || into_folder) {
            return None;
        }
        let known = operands.iter().filter(|word| spelled(word));
        Some((known.filter_map(|word| last(&word)).collect(), all))
    };
    let is_name = |c: char| c.is_alphanumeric() || c == '_';
    let links = |cmd: &&SimpleCommand| matches!(cmd.program().as_str(), "ln" | "gln");
    // One that another program runs, or code names, is not read (`xargs ln -s`, `os.symlink`).
    let named = source.split(|c: char| !is_name(c));
    let named = named.filter(|word| matches!(*word, "ln" | "gln") || word.starts_with("ln_s"));
    if source.contains("symlink") || named.count() != parsed.commands.iter().filter(links).count() {
        return true;
    }
    // A link as the line spells it, in the folder it starts in: no other comes before it, and nothing after
    // it may take it along.
    let steps = parsed.source.matches("..").count();
    let tars = parsed.commands.iter().filter(|c| c.program() == "tar");
    let tars = tars.count();
    let still = |cmd: &SimpleCommand| {
        let at = parsed.commands.iter().position(|c| std::ptr::eq(c, cmd));
        let (before, after) = parsed.commands.split_at(at.unwrap_or_default());
        let takes_along = |c: &SimpleCommand| {
            let program = c.program();
            let moves = ["cp", "mv", "gcp", "gmv", "rsync", "ditto"];
            moves.contains(&program.as_str()) || (program == "tar" && tars > 1)
        };
        !before.iter().any(|c| changes_folder(c) || links(&c))
            && !after.iter().any(takes_along)
            && dir.is_some_and(|dir| leads_to_a_plain_folder(parsed, cmd, dir, steps))
    };
    let mut made: Vec<String> = Vec::new();
    for cmd in &parsed.commands {
        if links(&cmd) && still(cmd) {
            continue;
        }
        let moves = matches!(
            cmd.program().as_str(),
            "cp" | "mv" | "gcp" | "gmv" | "rsync" | "ditto"
        );
        if !links(&cmd) && !moves {
            continue;
        }
        // `ln -s ../app`: a link by that name where the line is.
        let one = links(&cmd)
            && cmd
                .words
                .iter()
                .skip(1)
                .filter(|w| !w.text.starts_with('-'))
                .count()
                == 1;
        let Some((found, all)) = names(cmd).or_else(|| {
            let word = cmd.words.last().filter(|word| one && spelled(word))?;
            let name = Path::new(&word.text).file_name()?;
            Some((vec![name.to_string_lossy().to_lowercase()], true))
        }) else {
            match links(&cmd) || !made.is_empty() {
                true => return true,
                false => continue,
            }
        };
        // A move by a pattern may take the link along.
        let moved = !made.is_empty() && !all;
        if links(&cmd) || moved || found.iter().any(|name| made.contains(name)) {
            made.extend(found);
        }
    }
    // A part that is one of them, or that the line does not spell.
    let goes_through = |text: &str| {
        let open = text.contains(['$', '`', '*', '?', '[', '{']);
        let mut parts = text.split('/').map(str::to_lowercase);
        open || parts.any(|part| made.contains(&part))
    };
    let mut cds = parsed.commands.iter().filter(|cmd| changes_folder(cmd));
    if cds.any(|cmd| {
        cmd.words
            .iter()
            .skip(1)
            .any(|w| w.dynamic || goes_through(&w.text))
    }) {
        return true;
    }
    // What stands before the last `..` of a path, in any word: `cp x new/..`, `> new/../x`, `f=new/../x`,
    // `-v ./new/..:/w`, a path that code quotes.
    let steps_out = |text: &str| {
        let ends = |c: char| c.is_whitespace() || "'\"`(),;:=<>".contains(c);
        let mut paths = text.split(ends).chain([text]);
        paths.any(|path| {
            let before = path.rsplit_once("/..").map(|(before, _)| before);
            !only_steps_back(path) && before.is_some_and(goes_through)
        })
    };
    let words = parsed.commands.iter().flat_map(|cmd| &cmd.words);
    let given = parsed.steps.iter().flat_map(|step| match step {
        Step::Assign(word) => std::slice::from_ref(word),
        Step::Prefix(words) => words.as_slice(),
        _ => &[],
    });
    let files = parsed.input_files.iter().chain(&parsed.output_files);
    let code = parsed.stdin_code.iter();
    let texts = words.chain(given).map(|word| &word.text);
    let mut texts = texts.chain(files).chain(code);
    texts.any(|text| steps_out(text))
}

/// Programs that run code typed on the line, beside the interpreters.
const CODE_RUNNERS: &[&str] = &["awk", "gawk", "mawk", "nawk", "uv", "poetry", "pipx"];

/// Programs whose links, where they make any, are in what they read or fetch.
const UNPACKERS: &[&str] = &[
    "tar", "gtar", "bsdtar", "unzip", "7z", "7za", "7zz", "7zr", "cpio", "git",
];

/// Each word of the line `parsed`, whose start sees `start`, that goes through a link which the line made in a
/// folder that it does not show, with the place it leads to ([`Scope::through_links_here`]): for a guard that
/// follows the line's folders by itself.
pub(crate) fn words_through_links_here(parsed: &Parsed, start: Scope) -> Vec<(String, String)> {
    let named = |names: &[&str]| {
        let mut commands = parsed.commands.iter();
        commands.any(|cmd| names.contains(&cmd.program().as_str()))
    };
    if !named(&["cd", "chdir", "pushd"]) || !named(&["ln", "gln"]) {
        return Vec::new();
    }
    let led = start.led.clone();
    walk(parsed, start, &mut |_, _, _| {});
    let mut found = led.take();
    found.sort();
    found.dedup();
    found
}

/// What the commands of the line `parsed`, whose start sees `start`, do to links ([`LineLinks`]).
pub(crate) fn line_links(parsed: &Parsed, start: &Scope) -> LineLinks {
    let mut links = LineLinks::default();
    let known = !renames_link_makers(parsed);
    let moves = moved::Moves::new(parsed);
    walk(parsed, start.clone(), &mut |cmd, streams, scope| {
        let at = streams.map(|s| s.command);
        let place = (true, at);
        let unnamed = unnamed_moves(&moves, cmd, place, scope, &links, known);
        if let Some(made) = link_maker(cmd, scope, &links.made) {
            let made = in_folders_there(made, parsed, cmd, at);
            let made = goes_inside(cmd, scope, made, moves.makes_folders());
            for (made, leads) in with_leads(cmd, scope, made, &links, known) {
                links.add(&made, &leads, scope.dir.as_deref());
            }
        }
        for (link, leads) in carried(cmd, scope, &links, moves.makes_folders(), MAX_TEXTS) {
            links.add(&Made::one(link), &leads, None);
        }
        links.join(&unnamed);
        // Where typed code makes a link at a path it spells, a later `..` after it is taken at its
        // worst as after one `ln` makes.
        links.add_code(cmd, scope);
    });
    links
}

/// What a line does to links, as each of its commands finds it: what the commands that start only
/// once it has ended make leads it nowhere. A command that may run later than the line spells it,
/// or again, finds all the line does.
#[derive(Default)]
pub(crate) struct LinksByThen {
    /// All the line does.
    line: LineLinks,
    /// For each command that runs where the line spells it, the first command that starts only
    /// once it has ended ([`Parsed::ends`]).
    ends: Vec<Option<usize>>,
    /// What each command at the line's own level makes, by its number, in order.
    makers: Vec<(usize, LineLinks)>,
    /// How many of them [`LinksByThen::by_then`] holds.
    taken: usize,
    /// What the scripts inside the line make: wherever they are spelled, it counts from the start.
    inner: LineLinks,
    /// What is made by the time the command reached last has ended.
    by_then: LineLinks,
    /// That command finds [`LinksByThen::by_then`]; else all the line does.
    placed: bool,
}

impl LinksByThen {
    /// For the commands of the line `parsed`, whose start sees `start`. Those that only may make a
    /// link ([`only_may_link`]) count where `unread` says so.
    pub(crate) fn new(parsed: &Parsed, start: &Scope, unread: bool) -> LinksByThen {
        let mut found = LinksByThen::default();
        let own = own_level(parsed);
        let links_named = names_a_link(&parsed.source);
        let known = !renames_link_makers(parsed);
        let moves = moved::Moves::new(parsed);
        walk(parsed, start.clone(), &mut |cmd, streams, scope| {
            if (!unread && only_may_link(cmd, links_named)) || makes_only_folders(cmd) {
                return;
            }
            let at = streams.map(|s| s.command);
            let mut links = LineLinks::default();
            if let Some(made) = link_maker(cmd, scope, &found.line.made) {
                let made = in_folders_there(made, parsed, cmd, at);
                let made = goes_inside(cmd, scope, made, moves.makes_folders());
                // Code that spells out where each of its links goes makes them there: that it may
                // make others too counts with what the hook has not read.
                if unread || !spells_each_link(cmd, scope) {
                    for (made, leads) in with_leads(cmd, scope, made, &found.line, known) {
                        links.add(&made, &leads, scope.dir.as_deref());
                    }
                }
            }
            for (link, leads) in carried(cmd, scope, &found.line, moves.makes_folders(), MAX_TEXTS)
            {
                links.add(&Made::one(link), &leads, None);
            }
            let place = (at.and_then(|at| own.get(at)) == Some(&true), at);
            links.join(&unnamed_moves(
                &moves,
                cmd,
                place,
                scope,
                &found.line,
                known,
            ));
            links.add_code(cmd, scope);
            if !links.makes {
                return;
            }
            found.line.join(&links);
            match streams.map(|s| s.command) {
                Some(at) if own.get(at) == Some(&true) => found.makers.push((at, links)),
                // What a script inside the line makes may be spelled after where it runs
                // (`bash <<E && x`).
                _ => found.inner.join(&links),
            }
        });
        // [`walk`] may pass over the line more than once ([`Round`]).
        found.makers.sort_by_key(|(at, _)| *at);
        found.by_then = found.inner.clone();
        if found.line.makes && runs_where_spelled(parsed) {
            let carried = |at: usize| parsed.streams_of(at).is_none_or(|s| s.carried);
            let ends = parsed.ends().into_iter().enumerate();
            found.ends = ends
                .map(|(at, end)| (own.get(at) == Some(&true) && !carried(at)).then_some(end))
                .collect();
        }
        found
    }

    /// Take the links an archive on disk puts where the line unpacks it, each as (where it lands, where
    /// it leads), read by [`crate::gates::secrets::copied_links`]: from the start, since it does not
    /// say which command unpacks them. Those the line itself makes, moves or copies count from their
    /// own commands already.
    pub(crate) fn add_read(&mut self, links: Vec<(PathBuf, PathBuf)>) {
        let new = links.into_iter();
        let new = new.filter(|(at, _)| !self.line.made.contains(at));
        let read = LineLinks::of_archives(new.collect());
        self.line.join(&read);
        self.inner.join(&read);
        self.by_then.join(&read);
    }

    /// The command with `streams` runs now: the next one [`walk`] visits.
    pub(crate) fn reach(&mut self, streams: Option<&Streams>) {
        let end = streams.and_then(|s| self.ends.get(s.command).copied().flatten());
        self.placed = end.is_some();
        while let Some((at, made)) = self.makers.get(self.taken) {
            if end.is_none_or(|end| *at >= end) {
                break;
            }
            self.by_then.join(made);
            self.taken += 1;
        }
    }

    /// [`walk`] begins another pass over the line.
    pub(crate) fn restart(&mut self) {
        self.by_then = self.inner.clone();
        self.taken = 0;
    }

    /// What the line does to links, as the command reached last finds it.
    pub(crate) fn now(&self) -> &LineLinks {
        match self.placed {
            true => &self.by_then,
            false => &self.line,
        }
    }
}

/// Which commands of `parsed` the line spells at its own level: in no substitution, subshell or
/// other script inside it.
fn own_level(parsed: &Parsed) -> Vec<bool> {
    let mut own = vec![false; parsed.commands.len()];
    let mut level = 0usize;
    for step in &parsed.steps {
        match step {
            Step::Enter { .. } => level += 1,
            Step::Leave => level = level.saturating_sub(1),
            // The first step enters the line itself.
            Step::Run(at) if level == 1 => {
                if let Some(own) = own.get_mut(*at) {
                    *own = true;
                }
            }
            _ => {}
        }
    }
    own
}

/// Whether the commands at the own level of the line `parsed` run where it spells them, but for the
/// pipelines, compound commands and background lists [`Parsed::ends`] knows: it defines no
/// function, makes no script the parse does not see into, and names neither `coproc`, which runs a
/// command beside the rest, nor zsh's `repeat`, which runs one again. Any such word counts, quoted
/// or not.
fn runs_where_spelled(parsed: &Parsed) -> bool {
    let mut words = parsed
        .source
        .split(|c: char| c.is_whitespace() || ";&|(){}".contains(c));
    !parsed.unparseable
        && !parsed.source.is_empty()
        && parsed.functions.is_empty()
        && parsed.opaque_shell_scripts.is_empty()
        && !parsed
            .commands
            .iter()
            .any(|cmd| dynamic_script(cmd).is_some())
        && !words.any(|word| matches!(word, "coproc" | "repeat"))
}

/// The links code an interpreter is handed on the line makes at a path it spells as a string
/// literal: the second argument of a `symlink` call (Python's `os.symlink(src, dst)`, node's
/// `fs.symlinkSync(target, path)` and `fs.symlink`), where `cmd` runs. Each with where it leads,
/// when the code spells that too, as a literal or one that `expanduser` reads.
fn code_links(cmd: &SimpleCommand, scope: &Scope) -> Vec<(PathBuf, Option<String>)> {
    if !is_interpreter(&cmd.program()) {
        return Vec::new();
    }
    let literal = |arg: &str| -> Option<String> {
        let arg = arg.trim();
        let quote = arg.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let inner = arg.strip_prefix(quote)?.strip_suffix(quote)?;
        (!inner.contains([quote, '\\'])).then(|| inner.to_string())
    };
    let mut out = Vec::new();
    for word in cmd.words.iter().skip(1) {
        let code = word.text.as_str();
        for (at, _) in code.match_indices("symlink") {
            let rest = &code[at + "symlink".len()..];
            let rest = rest.strip_prefix("Sync").unwrap_or(rest);
            let Some(args) = rest.strip_prefix('(').and_then(call_arguments) else {
                continue;
            };
            let dest = args.get(1).and_then(|arg| literal(arg));
            let expanded = |arg: &str| {
                let inner = arg.trim().split_once("expanduser(")?.1.strip_suffix(')')?;
                let texts = scope.texts(&Word::spelled(&literal(inner)?));
                texts.into_iter().next().map(|text| text.text)
            };
            let target = args.first().copied().map(str::trim);
            let lead = target.and_then(|arg| literal(arg).or_else(|| expanded(arg)));
            let link = dest.and_then(|dest| absolute(&dest, scope.dir.as_deref()));
            out.extend(link.map(|link| (link, lead)));
        }
    }
    out
}

/// Whether every way to make a link that the code of `cmd` names is a call whose place
/// [`code_links`] reads.
fn spells_each_link(cmd: &SimpleCommand, scope: &Scope) -> bool {
    let code: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    let code = code.join(" ");
    let spelled = code_links(cmd, scope).len();
    spelled > 0
        && code.matches("symlink").count() == spelled
        && !names_a_link(&code.replace("symlink", ""))
}

/// The top-level arguments of a call whose text after its `(` is `rest`, up to the `)` that
/// closes it; `None` when none does.
fn call_arguments(rest: &str) -> Option<Vec<&str>> {
    let (mut depth, mut quote, mut start) = (0usize, None::<char>, 0usize);
    let mut args = Vec::new();
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some(_) if c == '\\' => _ = chars.next(),
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' if depth == 0 => {
                    args.push(&rest[start..i]);
                    return Some(args);
                }
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    args.push(&rest[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    None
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

impl Made {
    /// A link at `link` alone.
    fn one(link: PathBuf) -> Made {
        Made::At {
            links: vec![link],
            within: Vec::new(),
        }
    }
}

/// Whether `cd` looks for `operand` in the folders `CDPATH` lists, as bash and zsh do: a relative
/// name that does not start with `./` or `../` and is not `.` or `..`. Every guard that follows a
/// `cd` asks it.
pub(crate) fn searches_cdpath(operand: &str) -> bool {
    !(operand.is_empty()
        || matches!(operand, "." | "..")
        || operand.starts_with('/')
        || operand.starts_with("./")
        || operand.starts_with("../"))
}

/// What `CDPATH` holds for a `cd` ([`cdpath_at`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cdpath {
    /// Nothing sets it: a `cd` looks only where it is.
    Unset,
    /// The folders it lists, `:` between them; an empty one is the folder the command is in.
    Set(String),
    /// The line gives it a value the hook cannot read: a `cd` may go anywhere.
    Unknown,
}

impl Cdpath {
    /// The value a [`Scope`] with the home `home` has for it, its variables filled in, and a `~` that
    /// starts one of its folders.
    fn of(value: &Value, home: Option<&str>) -> Cdpath {
        let filled = |folder: &str| match folder.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                home.map(|home| format!("{home}{rest}"))
            }
            Some(_) => None,
            None => Some(folder.to_string()),
        };
        match value {
            Value::Unset => Cdpath::Unset,
            Value::Set(texts) => match texts.as_slice() {
                [text] if text.pattern || !text.empty.is_empty() => Cdpath::Unknown,
                [text] if text.text.is_empty() => Cdpath::Unset,
                [text] => {
                    let folders: Option<Vec<String>> = text.text.split(':').map(filled).collect();
                    folders.map_or(Cdpath::Unknown, |folders| Cdpath::Set(folders.join(":")))
                }
                _ => Cdpath::Unknown,
            },
            Value::Unknown => Cdpath::Unknown,
        }
    }
}

/// What `CDPATH` holds for command `at` of `parsed`, a `cd` or `pushd`: its own prefix
/// (`CDPATH=x cd y`), else the last value a statement of the line gives it before it (`CDPATH=x;`,
/// `export CDPATH=x`), else what `env`, the hook's environment, holds. A `~` or a `$HOME` that
/// starts one of its folders is the home, where the line gives `HOME` no value; a value with another
/// expansion in it is one the hook cannot read. The guards that follow a `cd` without a [`Scope`]
/// read it here; one with a scope has the value it holds ([`Cdpath::of`]).
pub(crate) fn cdpath_at(
    parsed: &Parsed,
    at: usize,
    env: &dyn Fn(&str) -> Option<String>,
) -> Cdpath {
    let sets_home = |step: &Step| match step {
        Step::Assign(word) => word.text.starts_with("HOME="),
        Step::Prefix(words) => words.iter().any(|w| w.text.starts_with("HOME=")),
        Step::Run(i) => parsed.commands.get(*i).is_some_and(|cmd| {
            let mut given = cmd.words.iter().skip(1);
            given.any(|w| w.text.starts_with("HOME="))
        }),
        _ => false,
    };
    let home = env("HOME").filter(|h| !h.is_empty() && !parsed.steps.iter().any(sets_home));
    let read = |word: &Word| -> Option<Cdpath> {
        // zsh ties the list `cdpath` to it: `cdpath=(~ /srv)`.
        let list = word.text.strip_prefix("cdpath=");
        let list = list.and_then(|v| v.strip_prefix('(')?.strip_suffix(')'));
        let value = match list {
            Some(list) => list.split_whitespace().collect::<Vec<_>>().join(":"),
            None => word.text.strip_prefix("CDPATH=")?.to_string(),
        };
        let value = value.trim_matches(['"', '\'']);
        let folders: Option<Vec<String>> = value
            .split(':')
            .map(|folder| {
                let below = ["~", "$HOME", "${HOME}"].iter().find_map(|h| {
                    let rest = folder.strip_prefix(h)?;
                    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
                });
                match below {
                    Some(rest) => Some(format!("{}{rest}", home.as_deref()?)),
                    None => (!folder.contains(['$', '`', '~'])).then(|| folder.to_string()),
                }
            })
            .collect();
        Some(folders.map_or(Cdpath::Unknown, |folders| Cdpath::Set(folders.join(":"))))
    };
    let statement = |cmd: &SimpleCommand| {
        let declares = ["export", "declare", "typeset", "local", "readonly"];
        let words = cmd.words.iter().skip(1);
        declares
            .contains(&cmd.program().as_str())
            .then(|| words.rev().find_map(read))?
    };
    let (mut line, mut prefix) = (None, None);
    for step in &parsed.steps {
        match step {
            Step::Run(i) if *i == at => break,
            Step::Run(i) => {
                prefix = None;
                if let Some(value) = parsed.commands.get(*i).and_then(statement) {
                    line = Some(value);
                }
            }
            Step::Prefix(words) => prefix = words.iter().rev().find_map(read),
            Step::Assign(word) => line = read(word).or(line),
            _ => {}
        }
    }
    prefix.or(line).unwrap_or_else(|| match env("CDPATH") {
        Some(value) if !value.is_empty() => Cdpath::Set(value),
        _ => Cdpath::Unset,
    })
}

/// Where a `cd` may go through `CDPATH` ([`cdpath_search`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Searched {
    /// `CDPATH` does not apply: the `cd` goes where its operand names from where it is.
    Not,
    /// Each folder that holds the operand, where the command is and in each folder `CDPATH`
    /// lists, in that order and once each, as spelled from them.
    In(Vec<PathBuf>),
    /// A folder the hook cannot read: the `cd` may go anywhere.
    Anywhere,
}

/// Where `cd operand` from `here` may go through `cdpath`: bash takes a folder it lists first, zsh
/// the one it is in where that holds the operand, so each that holds it counts. `None` for `here`
/// is a folder the hook cannot place.
pub(crate) fn cdpath_search(operand: &str, here: Option<&Path>, cdpath: &Cdpath) -> Searched {
    if !searches_cdpath(operand) {
        return Searched::Not;
    }
    let value = match cdpath {
        Cdpath::Unset => return Searched::Not,
        Cdpath::Unknown => return Searched::Anywhere,
        Cdpath::Set(value) => value,
    };
    let mut found: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for folder in std::iter::once("").chain(value.split(':')) {
        let base = match folder {
            "" | "." => here.map(Path::to_path_buf),
            _ => absolute(folder, here),
        };
        let Some(base) = base else {
            return Searched::Anywhere;
        };
        let path = lexical(&base.join(operand));
        match crate::localfs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                let real = crate::localfs::canonicalize(&path).ok();
                if !found.iter().any(|(_, r)| r.is_some() && *r == real) {
                    found.push((path, real));
                }
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound) => {}
            Err(_) => return Searched::Anywhere,
        }
    }
    Searched::In(found.into_iter().map(|(path, _)| path).collect())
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
/// The target directory `ln`'s arguments `args` give it (`-t DIR`, `-tDIR`, a cluster ending in it
/// as `-st DIR`, `--target-directory[=]DIR`): the folder's word, `None` where the option has no
/// value, and its place among `args` where it is a word of its own. `-S`, ln's other option with a
/// value, ends a cluster.
fn ln_target_dir(args: &[Word]) -> Option<(Option<usize>, Option<Word>)> {
    let own_word = |at: usize| Some((Some(at + 1), args.get(at + 1).cloned()));
    for (at, word) in args.iter().enumerate() {
        let text = word.text.as_str();
        match text {
            "--" => return None,
            "--target-directory" => return own_word(at),
            _ => {}
        }
        if let Some(dir) = text.strip_prefix("--target-directory=") {
            return Some((None, Some(Word::spelled(dir))));
        }
        let Some(cluster) = text.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        for (i, letter) in cluster.char_indices() {
            match letter {
                'S' => break,
                't' if i + 1 == cluster.len() => return own_word(at),
                't' => return Some((None, Some(Word::spelled(&cluster[i + 1..])))),
                _ => {}
            }
        }
    }
    None
}

pub(crate) fn parallel_command(words: &[Word]) -> (&[Word], Option<String>) {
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

/// Where `cmd`, run with `scope`, makes or re-points links ([`Made`]), `made` being the links the
/// commands before it make; `None` where it makes none.
fn link_maker(cmd: &SimpleCommand, scope: &Scope, made: &[PathBuf]) -> Option<Made> {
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
            ..Word::default()
        });
        let inner = SimpleCommand {
            words,
            ..cmd.clone()
        };
        let found = link_maker(&inner, scope, made)?;
        return match run.iter().any(|w| w.text.contains('{')) {
            true => Some(found),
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
    let paths = |word: &Word| scope.paths(word);
    let named = |word: &Word| {
        let texts = scope.texts(word);
        let dir = scope.dir.as_deref();
        texts
            .iter()
            .filter_map(|t| absolute(&t.text, dir))
            .collect::<Vec<_>>()
    };
    // A last part a finder or `parallel` fills in for each path it is given (`{}`, `src/{}`, fd's
    // `{/}` and `{.}`, `parallel -I`'s string): the path's last part, which the line does not give.
    let launched = operands
        .last()
        .is_some_and(|w| w.dynamic && w.text == "$LAUNCHER");
    let filled_name = |text: &str| {
        let text = ["{//}", "{/.}", "{/}", "{.}"]
            .iter()
            .fold(text.to_string(), |text, fill| text.replace(fill, "{}"));
        let name = Path::new(text.trim_end_matches('/'))
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        (launched && name.contains('{'))
            || fills
                .as_deref()
                .is_some_and(|fill| name.contains(fill) || name.contains('{'))
    };
    // The names of a link's source `from`; `None` where one is not known (a pattern, an expansion left in
    // it, what a wrapper fills in).
    let names_of = |from: &Word| -> Option<Vec<PathBuf>> {
        // One whose folder alone is not known (`"$(brew --prefix)"/include`).
        let end = moved::name_after(from).filter(|name| !from.splits && !is_pattern(name));
        if let Some(name) = end.filter(|_| scope.texts(from).is_empty()) {
            return Some(vec![PathBuf::from(name)]);
        }
        let names: Option<Vec<PathBuf>> = scope
            .texts(from)
            .iter()
            .map(|t| {
                let name = Path::new(t.text.trim_end_matches('/')).file_name()?;
                let shown = name.to_string_lossy();
                let known = !(t.pattern && is_pattern(&shown))
                    && !shown.contains(['$', '`'])
                    && !filled_name(&t.text);
                known.then(|| PathBuf::from(name))
            })
            .collect();
        names.filter(|names| !names.is_empty())
    };
    // Where a link whose source has `names` lands in `dest`: inside a folder that is there now (not a
    // link to one) under the source's name, or under any name there where the name is not known; else
    // `dest` itself, or inside it by the source's name.
    let placed = |dest: &[PathBuf], names: Option<Vec<PathBuf>>| -> Made {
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
    let into = |dest: &[PathBuf], from: &Word| placed(dest, names_of(from));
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
    // Whether `word` is a folder by its spelling: a slash after each text it stands for
    // (`"$TMPDIR"/a/`, `"$OUT"` with `OUT` ending in one). Into one that is not there `ln` fails
    // and makes no link of its name: `made` without the links at `dest` itself.
    let spelled_folder = |word: &Word| {
        let texts = scope.texts(word);
        !texts.is_empty() && texts.iter().all(|t| t.text.ends_with('/'))
    };
    // Where the name of one is not known (`named` false), any there may be it.
    let only_inside = |made: Made, dest: &[PathBuf], named: bool| match made {
        Made::At { links, within } => {
            let unnamed = dest.iter().filter(|_| !named).cloned();
            Made::At {
                links: links.into_iter().filter(|l| !dest.contains(l)).collect(),
                within: within.into_iter().chain(unnamed).collect(),
            }
        }
        made => made,
    };
    let all_named = |sources: &[&Word]| sources.iter().all(|from| names_of(from).is_some());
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
        "ln" | "gln" if ln_target_dir(args).is_none() && operands.last().is_some_and(appended) => {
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
            // as `{}` may be for `find -exec`: a link of any name in its folder. fd's other
            // placeholders fill in as its `{}` does: the found path's last part (`{/}`), that
            // without its extension (`{/.}`), its folder (`{//}`), the path without its extension
            // (`{.}`).
            let xargs = operands.last().is_some_and(|w| w.text == "$XARGS");
            let made = dests.iter().map(|dest| {
                let sources = given.iter().filter(|w| !std::ptr::eq(**w, *dest));
                let sources: Vec<&Word> = sources.copied().collect();
                let dest = &match launched {
                    true => Word {
                        text: ["{//}", "{/.}", "{/}", "{.}"]
                            .iter()
                            .fold(dest.text.clone(), |text, fill| text.replace(fill, "{}")),
                        ..(**dest).clone()
                    },
                    false => (**dest).clone(),
                };
                let at = sources.iter().map(|from| into(&named(dest), from));
                let at = all(at.collect());
                let at = match spelled_folder(dest) {
                    true => only_inside(at, &named(dest), all_named(&sources)),
                    false => at,
                };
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
            // With a target directory every other operand is a source; else all but the last.
            let target = ln_target_dir(args);
            let dir_at = target.as_ref().and_then(|(at, _)| *at);
            let operands: Vec<&Word> = args
                .iter()
                .enumerate()
                .filter(|&(at, w)| !w.text.starts_with('-') && Some(at) != dir_at)
                .map(|(_, w)| w)
                .collect();
            // Whether the destination is a folder by its spelling: a target directory, or one
            // [`spelled_folder`] reads so.
            let mut folder = target.is_some();
            let (sources, dest): (&[&Word], Vec<PathBuf>) = match (target, operands.split_last()) {
                (Some((_, Some(dir))), _) => (&operands[..], named(&dir)),
                (Some((_, None)), _) => return Some(Made::Anywhere),
                (None, Some((last, rest))) if !rest.is_empty() => {
                    folder = spelled_folder(last);
                    (rest, named(last))
                }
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
            // A destination the hook cannot work out (`$(cat n.txt)`) may be anywhere.
            if dest.is_empty() {
                return Some(Made::Anywhere);
            }
            let made = all(sources.iter().map(|from| into(&dest, from)).collect());
            Some(match folder {
                true => only_inside(made, &dest, all_named(sources)),
                false => made,
            })
        }
        "cp" | "gcp" | "mv" | "gmv" | "rsync" | "ditto" => {
            // The parse's own word for what an `xargs` adds stands after the folder that `-I` leaves last
            // (`xargs -I{} mv {} /tmp/`).
            let operands = match operands.split_last() {
                Some((last, given)) if appended(last) && given.len() > 1 => given,
                _ => &operands[..],
            };
            // With a target directory flag every operand is a source; else all but the last.
            let copy = copied(&SimpleCommand {
                words: words.to_vec(),
                ..cmd.clone()
            });
            let target = match copy.and_then(|copy| copy.dest) {
                Some(Dest::Into(target)) => Some(target),
                _ => None,
            };
            let (sources, dest, folder) = match (&target, operands.split_last()) {
                (Some(target), _) => (operands, named(target), true),
                (None, Some((last, sources))) => (sources, named(last), spelled_folder(last)),
                (None, None) => (operands, Vec::new(), false),
            };
            // A link that is there, or one a command before it makes
            // (`ln -s ~/sub x && mv -fT x tl`).
            let is_link = |path: &PathBuf| made.contains(path) || crate::localfs::is_link(path);
            // What a pattern matches is known by name, but in a folder too large to list.
            let names = |w: &Word| -> Option<Vec<PathBuf>> {
                let texts = scope.texts(w);
                if !texts.iter().any(|text| text.pattern) {
                    return names_of(w);
                }
                let dir = scope.dir.as_deref();
                let listed = |text: &Text| matches_within(&text.text, dir, MAX_ENTRIES).1;
                let mut names = Vec::new();
                for path in paths(w).iter().filter(|path| is_link(path)) {
                    let name = path.file_name().map(PathBuf::from);
                    names.extend(name.filter(|name| !names.contains(name)));
                }
                let known = !names.is_empty() && texts.iter().all(listed);
                known.then_some(names)
            };
            // A copy takes what a link leads to where a slash follows the link (`current/`), and rsync
            // with -L (--copy-links). Its -k does so for a link to a folder only, and
            // --copy-unsafe-links for one that leads out of what is copied.
            let copies = !matches!(program.as_str(), "mv" | "gmv");
            let has = |follows: fn(&str) -> bool| args.iter().any(|w| follows(&w.text));
            let follows = program == "rsync"
                && has(|w| w == "--copy-links" || option_letters(w, "BefMT").contains('L'))
                && !has(|w| matches!(w, "--no-copy-links" | "--no-L"));
            let taken_itself = |w: &&&Word| {
                let texts = scope.texts(w);
                let entered = |t: &Text| t.text.ends_with('/') || t.text.ends_with("/.");
                !follows && !(copies && !texts.is_empty() && texts.iter().all(entered))
            };
            let links: Vec<&&Word> = sources
                .iter()
                .filter(taken_itself)
                .filter(|w| {
                    // The matches of a pattern come from a listing, which may tell that none is one.
                    let wild = scope.texts(w).iter().all(|text| text.pattern);
                    let mut folder = PathBuf::new();
                    let mut plain = false;
                    paths(w).iter().any(|path| {
                        let parent = path.parent().unwrap_or(path);
                        if wild && parent != folder {
                            folder = parent.to_path_buf();
                            plain = crate::localfs::listed_without_links(parent);
                        }
                        match wild && plain {
                            true => made.contains(path),
                            false => is_link(path),
                        }
                    })
                })
                .collect();
            match (links.is_empty(), dest.is_empty()) {
                (true, _) => None,
                (false, true) => Some(Made::Anywhere),
                (false, false) => {
                    let all_names: Option<Vec<Vec<PathBuf>>> =
                        links.iter().map(|w| names(w)).collect();
                    let named = all_names.is_some();
                    let made = match all_names {
                        Some(names) => vec![placed(&dest, Some(names.concat()))],
                        None => links.iter().map(|w| placed(&dest, names(w))).collect(),
                    };
                    let made = all(made);
                    // Under a name that is not known, one may be anywhere in the folder.
                    let within = match folder && !named {
                        true => dest.clone(),
                        false => Vec::new(),
                    };
                    let unnamed = Made::At {
                        links: Vec::new(),
                        within,
                    };
                    let made = all(vec![made, unnamed]);
                    // Without a target directory, a link may become the destination where there is none
                    // ([`goes_inside`]).
                    Some(match target {
                        Some(_) => only_inside(made, &dest, true),
                        None => made,
                    })
                }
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
/// writes, with what it sees. Returns what the line's end sees. A line with a loop over spelled-out
/// words that a `cd` goes into is taken once for each word ([`rounds`], [`Scope::pass`]).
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
    let ordered = runs_in_order(parsed);
    // A container makes links on this machine only through what it mounts, once it runs: on a line
    // that runs in order, the line-wide reading counts a container run from there on, as the
    // in-order one counts every command.
    start.containers_later = ordered && !start.in_order;
    start.links_may = match start.containers_later {
        true => may_make_links_but(parsed, runs_a_container),
        false => may_make_links(parsed),
    };
    start.in_order = start.in_order && ordered;
    start.steps = StepsBack::of(parsed, true, start.dir.as_deref());
    if parsed.substitution {
        start.retooled = Rc::new(Retooled::of(parsed));
    }
    let mut passes = 0;
    let mut pass = |round: &Round, temp: TempPass, start: &Scope<'a>| {
        let mut start = start.clone();
        start.round = Rc::new(Round {
            pass: passes,
            ..round.clone()
        });
        start.temp = temp;
        passes += 1;
        let mut scripts = MAX_SCRIPTS;
        walk_at(parsed, None, true, start, 0, &mut scripts, visit)
    };
    let mut end = None;
    for round in rounds(parsed, &start) {
        let mut start = start.clone();
        start.temp_read = Rc::default();
        end = Some(pass(&round, TempPass::OWN, &start));
        for temp in start.other_passes() {
            pass(&round, temp, &start);
        }
    }
    end.unwrap_or(start)
}

/// [`walk`] over the line `parsed` as it runs where a `cd` goes to a folder that is not there and that
/// nothing before it on the line makes: the `cd` fails, the shell stays where it was, and what the line
/// runs regardless runs there (`cd app; rm -rf *`). `visit` gets only the commands after such a one,
/// each round of a loop by itself: `for d in app site; do cd $d; rm -rf *; cd ..; done` climbs by one
/// folder a round. For the guards of deletes, moves and locks, which take what they find here beside
/// what [`walk`] shows them.
pub(crate) fn walk_failed_cds<'a>(
    parsed: &Parsed,
    start: Scope<'a>,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) {
    let goes = |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd");
    let count = parsed.commands.len();
    // One that all after it needs to have worked changes nothing (`cd app && make && ls`).
    let matters = |(at, cmd): (usize, &SimpleCommand)| {
        let runs_anyway = |later: usize| !parsed.succeeded_before(at, later);
        goes(cmd) && (count > MAX_SHORT || (at + 1..count).any(runs_anyway))
    };
    // A script inside the line may hold one too.
    if !parsed.commands.iter().enumerate().any(matters) && !parsed.nested {
        return;
    }
    let mut start = start;
    start.links_may = may_make_links(parsed);
    start.steps = StepsBack::of(parsed, true, start.dir.as_deref());
    start.cds_fail = true;
    start.round = Rc::new(Round {
        pass: usize::MAX,
        ..Round::default()
    });
    let mut scripts = MAX_SCRIPTS;
    let mut after = |cmd: &SimpleCommand, streams: Option<&Streams>, scope: &Scope<'a>| {
        if scope.cd_failed {
            visit(cmd, streams, scope);
        }
    };
    walk_at(parsed, None, true, start, 0, &mut scripts, &mut after);
}

/// Whether the line `parsed` runs something where a `cd` that fails leaves it ([`walk_failed_cds`]).
pub(crate) fn goes_on_after_a_failed_cd(parsed: &Parsed, start: Scope) -> bool {
    let mut any = false;
    walk_failed_cds(parsed, start, &mut |_, _, _| any = true);
    any
}

/// Commands that make no folder, beside those that never make a link ([`NEVER_LINKS`]).
const NEVER_FOLDERS: &[&str] = &[
    "for", "foreach", "select", "case", "[[", "find", "sed", "gsed", "jq", "sort", "sleep", "read",
    "exit", "return", "continue", "break", "local", "shift", "wait", "unlink", "shred", "trash",
];

/// Commands that make a folder only where one of their operands names it.
const FOLDER_MAKERS: &[&str] = &[
    "mkdir", "cp", "gcp", "mv", "gmv", "ln", "gln", "install", "rsync", "ditto",
];

/// Commands that end what a failed `cd` before them would go on with (`cd app || exit 1`), and names that
/// scripts give a function which does.
const LEAVES: &[&str] = &[
    "exit", "return", "continue", "break", "exec", "kill", "die", "fail", "abort",
];

/// The rounds a loop runs.
#[derive(Debug, Clone)]
enum Rounds {
    /// One for each of these words, which its variable holds in turn; empty where only their number is
    /// known.
    Known(usize, Vec<Text>),
    Unknown,
}

/// How many words `text`, one of a loop's, stands for: a range in braces (`{1..5}`), or `$(seq 3)`.
fn counted(text: &str) -> Option<usize> {
    let number = |text: &str| text.trim().parse::<i64>().ok();
    let count = |from: i64, to: i64| usize::try_from(from.abs_diff(to)).ok()?.checked_add(1);
    if let Some(range) = text.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
        let (from, to) = range.split_once("..")?;
        return count(number(from)?, number(to)?);
    }
    let code = text.strip_prefix("$(").and_then(|t| t.strip_suffix(')'));
    let code = code.or_else(|| text.strip_prefix('`')?.strip_suffix('`'))?;
    let words: Vec<&str> = code.split_whitespace().collect();
    match words.as_slice() {
        ["seq", to] => count(1, number(to)?.max(1)),
        ["seq", from, to] => count(number(from)?, number(to)?),
        _ => None,
    }
}

/// How many rounds the head `text` of a loop counts: `((i=0; i<3; i++))`.
fn counted_head(text: &str) -> Option<usize> {
    let head = text.strip_prefix("((")?.strip_suffix("))")?;
    let parts: Vec<String> = head
        .split(';')
        .map(|part| part.split_whitespace().collect())
        .collect();
    let [first, test, step] = parts.as_slice() else {
        return None;
    };
    let (name, from) = first.split_once('=')?;
    let steps = [
        format!("{name}++"),
        format!("++{name}"),
        format!("{name}+=1"),
    ];
    let test = test
        .strip_prefix(name)
        .filter(|_| !name.is_empty() && steps.contains(step))?;
    let from: usize = from.parse().ok()?;
    match test.strip_prefix("<=") {
        Some(to) => (to.parse::<usize>().ok()? + 1).checked_sub(from),
        None => test
            .strip_prefix('<')?
            .parse::<usize>()
            .ok()?
            .checked_sub(from),
    }
}

/// One pass of [`walk`] over a line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Round {
    /// Its number.
    pass: usize,
    /// For each loop read word by word ([`loop_key`]), the number of the word its variable holds.
    words: HashMap<String, usize>,
}

/// The most passes [`walk`] makes over a line for its loops ([`rounds`]).
const MAX_ROUNDS: usize = 16;

/// The most rounds of its loops that one walk over a line's steps takes ([`Walk::steps`]).
const MAX_LOOPED: usize = 32;

/// The most commands like `mkdir` that [`Walk::stays_missing`] compares a folder with; on a line with more,
/// one of them makes it.
const MAX_MAKERS: usize = 64;

/// The longest line, in commands, that [`walk_failed_cds`] looks at for a `cd` that matters before it walks
/// over it.
const MAX_SHORT: usize = 64;

/// The words of a loop's head, which tell it from the line's others.
fn loop_key(args: &[Word]) -> String {
    let words: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    words.join("\n")
}

/// The passes [`walk`] makes over the line `parsed`, whose start sees `start`: a loop over words that
/// are spelled out is read word by word, so that `cd "$d"` goes where each says, one pass for each
/// choice of a word for each such loop. One pass, which holds all of a loop's words for its variable
/// at once, where none has a `cd` to a folder that is not spelled out, past [`MAX_ROUNDS`], where the
/// line may not run as it is spelled ([`runs_where_spelled`]), and where a loop leaves its folder:
/// its next round then starts elsewhere than the first.
fn rounds(parsed: &Parsed, start: &Scope) -> Vec<Round> {
    let once = || vec![Round::default()];
    let goes = |cmd: &SimpleCommand| {
        matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd")
            && cmd.words.iter().skip(1).any(|w| w.dynamic)
    };
    let is_loop = |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "for" | "foreach");
    let commands = &parsed.commands;
    if !(commands.iter().any(is_loop) && commands.iter().any(goes) && runs_where_spelled(parsed)) {
        return once();
    }
    let dry = |mut start: Scope, visit: &mut dyn FnMut(&SimpleCommand, usize, &Scope)| {
        start.temp_read = Rc::default();
        let mut visit = |cmd: &SimpleCommand, streams: Option<&Streams>, scope: &Scope| {
            visit(cmd, streams.map_or(usize::MAX, |s| s.command), scope);
        };
        let mut scripts = MAX_SCRIPTS;
        let end = walk_at(parsed, None, true, start, 0, &mut scripts, &mut visit);
        (end.dir, end.physical)
    };
    let mut loops: Vec<(String, usize)> = Vec::new();
    dry(start.clone(), &mut |cmd, _, scope| {
        let args = cmd.words.get(1..).unwrap_or_default();
        if !is_loop(cmd) || loops.iter().any(|(key, _)| *key == loop_key(args)) {
            return;
        }
        let texts = scope.loop_texts(args);
        let spelled = |t: &Text| !t.pattern && t.empty.is_empty() && !t.text.is_empty();
        if texts.len() > 1 && texts.iter().all(spelled) {
            loops.push((loop_key(args), texts.len()));
        }
    });
    let count = loops
        .iter()
        .try_fold(1usize, |all, (_, words)| all.checked_mul(*words))
        .filter(|count| (2..=MAX_ROUNDS).contains(count));
    let Some(count) = count else {
        return once();
    };
    let rounds: Vec<Round> = (0..count)
        .map(|pass| {
            let mut left = pass;
            let words = loops.iter().map(|(key, words)| {
                let at = left % words;
                left /= words;
                (key.clone(), at)
            });
            Round {
                pass,
                words: words.collect(),
            }
        })
        .collect();
    // Whether each loop ends, on this pass, in the folder it began in.
    let returns = |round: &Round| {
        let mut start = start.clone();
        start.round = Rc::new(round.clone());
        // The loops begun and not ended, each with the command after it and the folder it began in.
        let mut open: Vec<(usize, Option<PathBuf>, Physical)> = Vec::new();
        let mut returns = true;
        let end = dry(start, &mut |cmd, at, scope| {
            open.retain(|(end, dir, physical)| {
                let ended = at >= *end;
                returns &= !ended || (*dir == scope.dir && *physical == scope.physical);
                !ended
            });
            if is_loop(cmd) {
                let end = parsed.compound_end(at);
                open.push((end, scope.dir.clone(), scope.physical.clone()));
            }
        });
        returns
            && open
                .iter()
                .all(|(_, dir, physical)| (dir, physical) == (&end.0, &end.1))
    };
    match rounds.iter().all(returns) {
        true => rounds,
        false => once(),
    }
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
    may_make_links_but(parsed, |_| false)
}

/// [`may_make_links`] leaving out the commands `later` names, which count from where they run.
fn may_make_links_but(parsed: &Parsed, later: impl Fn(&SimpleCommand) -> bool) -> bool {
    if !parsed.opaque_shell_scripts.is_empty() {
        return true;
    }
    let rebinds = std::cell::OnceCell::new();
    parsed
        .commands
        .iter()
        .any(|cmd| !later(cmd) && may_make_link(parsed, cmd, &rebinds))
}

/// Whether nothing on the line `parsed` could make a link but the code typed in its command `cmd`, which
/// names no way to make one ([`names_a_link`]): code that hides one could open the file by itself, and
/// what it spells is no path through a link.
pub(crate) fn only_its_code_may_link(parsed: &Parsed, cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    is_interpreter(&program)
        && runs_typed_code(&program, cmd.words.get(1..).unwrap_or_default())
        && !names_a_link(&parsed.source)
        && !may_make_links_but(parsed, |other| std::ptr::eq(other, cmd))
}

/// Whether a folder that the line `parsed` goes into may be a link one of its commands makes
/// ([`may_make_links`]): before its first container run, and from there on. With `named`, only on a
/// line that names a way to make one ([`names_a_link`]): a build tool or a clone makes ordinary
/// folders far more often.
pub(crate) fn may_link_around_containers(parsed: &Parsed, named: bool) -> (bool, bool) {
    let counts = !named || names_a_link(&parsed.source);
    let after = counts && may_make_links(parsed);
    let before = match runs_in_order(parsed) {
        true => counts && may_make_links_but(parsed, runs_a_container),
        false => after,
    };
    (before, after)
}

/// Whether `cmd` runs a container (`docker run`, `docker container run`, `podman run`): what it
/// makes on this machine, it makes through what it mounts, once it runs.
fn runs_a_container(cmd: &SimpleCommand) -> bool {
    let args: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    matches!(cmd.program().as_str(), "docker" | "podman")
        && matches!(args.as_slice(), ["run", ..] | ["container", "run", ..])
}

/// [`may_make_links`], but for what an `ln` of the line makes, where the line says so itself.
pub(crate) fn others_may_link(parsed: &Parsed) -> bool {
    if !parsed.opaque_shell_scripts.is_empty() {
        return true;
    }
    let rebinds = std::cell::OnceCell::new();
    let mut others = parsed
        .commands
        .iter()
        .filter(|cmd| !matches!(cmd.program().as_str(), "ln" | "gln"));
    others.any(|cmd| may_make_link(parsed, cmd, &rebinds))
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

/// Whether something on the line `parsed` beside `cmd`, its command `at`, could make a folder: a `mkdir`, or a
/// command that could make a link, but not an `ln`, nor what runs `cmd` or `cmd` runs. One of a script
/// inside the line has the line beside it.
fn may_make_folders(parsed: &Parsed, cmd: &SimpleCommand, at: Option<usize>) -> bool {
    let is_it = |at: &usize| {
        parsed
            .commands
            .get(*at)
            .is_some_and(|c| c.words == cmd.words)
    };
    // The parse keeps no streams, and the walk gives no number, for what a finder runs.
    let known = || parsed.commands.iter().position(|c| std::ptr::eq(c, cmd));
    let Some(own) = at.filter(is_it).or_else(known) else {
        return true;
    };
    let carried = |at: usize| parsed.streams_of(at).is_none_or(|s| s.carried);
    let first = (0..own).rev().take_while(|at| carried(*at)).last();
    let last = (own..parsed.commands.len()).find(|at| !carried(*at));
    let run = first.unwrap_or(own)..=last.unwrap_or(own);
    let rebinds = std::cell::OnceCell::new();
    let others = parsed.commands.iter().enumerate();
    let mut others = others.filter(|(at, _)| !run.contains(at)).map(|(_, c)| c);
    let makes = |c: &SimpleCommand| match c.program().as_str() {
        "ln" | "gln" => false,
        "mkdir" | "gmkdir" => true,
        _ => may_make_link(parsed, c, &rebinds),
    };
    !parsed.opaque_shell_scripts.is_empty() || others.any(makes)
}

/// The links `made` by `cmd`, the command `at` of the line `parsed`, without those in a folder that is not
/// there and that nothing on the line could make: there an `ln`, a `cp` or a `mv` of a link fails.
fn in_folders_there(made: Made, parsed: &Parsed, cmd: &SimpleCommand, at: Option<usize>) -> Made {
    const FAIL: &[&str] = &["ln", "gln", "cp", "gcp", "mv", "gmv", "fd", "fdfind"];
    if !FAIL.contains(&cmd.program().as_str()) {
        return made;
    }
    let Made::At { links, mut within } = made else {
        return made;
    };
    let gone = |folder: &PathBuf| crate::localfs::symlink_metadata(folder).is_err();
    if within.iter().any(gone) && !may_make_folders(parsed, cmd, at) {
        within.retain(|folder| !gone(folder));
    }
    Made::At { links, within }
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

/// The `pwd` that `parsed`'s code ends with, after other commands of its own (`cd "$D" && pwd`),
/// not counting those of its substitutions.
fn last_pwd(parsed: &Parsed) -> Option<&SimpleCommand> {
    let mut level = 0usize;
    let mut own: Vec<usize> = Vec::new();
    for step in &parsed.steps {
        match step {
            Step::Enter { .. } => level += 1,
            Step::Leave => level = level.saturating_sub(1),
            Step::Run(at) if level == 1 => own.push(*at),
            _ => {}
        }
    }
    let [_, .., last] = own.as_slice() else {
        return None;
    };
    let pwd = parsed.commands.get(*last)?;
    (pwd.program() == "pwd").then_some(pwd)
}

/// [`walk`] the text `parsed`. `shared` holds it where code that runs after it may call the
/// functions it defines, and a call judges their commands where `judged`.
fn walk_at<'a>(
    parsed: &Parsed,
    shared: Option<&Rc<Parsed>>,
    judged: bool,
    start: Scope<'a>,
    depth: usize,
    scripts: &mut usize,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let mut scope = start;
    let defined = scope.define(parsed, judged);
    let mut walk = Walk::over(parsed, depth);
    // The first step enters the line itself, and the last one leaves it.
    let steps = 1..parsed.steps.len();
    let mut scope = walk.steps(steps, scope, None, scripts, visit);
    // The line's end comes after all it runs.
    if scope.in_order {
        scope.links_may = walk.made_links;
        scope.folders_may = walk.made_folders;
    }
    // Once it has run, a call from elsewhere walks a body it defines.
    if let Some(entries) = scope.defined.get_mut(defined) {
        let functions = entries.iter_mut().take(parsed.functions.len());
        for (at, entry) in functions.enumerate() {
            entry.body = shared.map(|text| (Rc::clone(text), at));
        }
    }
    let wraps = |d: &Defined| matches!(d.name.as_str(), "builtin" | "command");
    scope.wrappers_defined |= scope.defined.iter().any(wraps);
    scope
}

/// A loop of a line that goes to another folder, as numbers of the line's steps.
#[derive(Debug)]
struct Loop {
    /// The number of its `for`, where it is one.
    head: Option<usize>,
    /// Its commands, by their numbers.
    commands: std::ops::Range<usize>,
    /// Its first step, after the `for` and its words where it is one.
    from: usize,
    /// The first step after it.
    to: usize,
}

/// The loops of `parsed` that hold a `cd`, `pushd` or `popd` ([`Parsed::loops`]).
fn loops_that_move(parsed: &Parsed) -> Vec<Loop> {
    let moves = |&[from, to]: &&[usize; 2]| {
        let commands = parsed.commands.get(*from..*to).unwrap_or_default();
        commands
            .iter()
            .any(|cmd| matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd" | "popd"))
    };
    let mut loops = parsed.loops().iter().filter(moves).peekable();
    if loops.peek().is_none() {
        return Vec::new();
    }
    // How many subshells and substitutions each step is in, before it.
    let mut inside = 0usize;
    let levels: Vec<usize> = parsed
        .steps
        .iter()
        .map(|step| {
            let level = inside;
            match step {
                Step::Enter { .. } => inside += 1,
                Step::Leave => inside = inside.saturating_sub(1),
                _ => {}
            }
            level
        })
        .collect();
    loops
        .filter_map(|&[first, end]| {
            let runs = |step: &Step| matches!(step, Step::Run(at) if (first..end).contains(at));
            let last = parsed.steps.iter().rposition(runs)?;
            let begins = parsed.steps.iter().position(runs)?;
            // Its own level: the least one in it, as a substitution or a subshell may begin or end it.
            let level = *levels[begins..=last].iter().min()?;
            let own = (begins..=last).find(|at| levels[*at] == level && runs(&parsed.steps[*at]));
            let head = own.filter(|at| {
                let Step::Run(command) = &parsed.steps[*at] else {
                    return false;
                };
                let program = parsed.commands.get(*command).map(SimpleCommand::program);
                matches!(program.as_deref(), Some("for" | "foreach" | "select"))
            });
            let from = match head {
                Some(at) => at + 1,
                None => (0..=begins).rev().find(|at| levels[*at] == level)?,
            };
            // Past the subshells that its last command ends.
            let after = levels.get(last + 1..)?.iter().position(|at| *at == level);
            let head = head.and_then(|at| match &parsed.steps[at] {
                Step::Run(command) => Some(*command),
                _ => None,
            });
            Some(Loop {
                head,
                commands: first..end,
                from,
                to: after.map_or(parsed.steps.len(), |at| last + 1 + at),
            })
        })
        .collect()
}

/// A walk over the steps of one line ([`walk_at`]).
struct Walk<'p> {
    parsed: &'p Parsed,
    depth: usize,
    loops: Vec<Loop>,
    rebinds: std::cell::OnceCell<bool>,
    /// The line reads `$_`, the last word of the command before.
    takes_last: bool,
    /// With [`Scope::in_order`], what the commands run so far could make.
    made_links: bool,
    made_folders: bool,
    /// The function of `parsed` whose body its steps are, where a call runs it.
    running: Option<usize>,
    /// An `eval` whose text the parse read has just ended.
    read_eval: bool,
    /// With [`Scope::cds_fail`], the `cd`s of this round that failed, and the tests of a folder that is
    /// not there, as numbers of the line's commands.
    failed: Vec<usize>,
    /// How many more rounds of its loops are walked.
    rounds_left: usize,
    makers: std::cell::OnceCell<Makers>,
    /// The commands that end the line or the round of a loop ([`Walk::leaves_after`]), by their numbers.
    leavers: std::cell::OnceCell<Vec<usize>>,
}

/// The commands of a line that could make a folder, by their numbers.
#[derive(Debug, Default)]
struct Makers {
    /// The first that could make any.
    any: Option<usize>,
    /// Those that make one only where an operand names it ([`FOLDER_MAKERS`]).
    named: Vec<usize>,
}

/// The scopes around the one a walk is in, each with whether what changed in it stays
/// ([`Step::Enter`]).
type Outer<'a> = Vec<(Scope<'a>, bool)>;

impl<'p> Walk<'p> {
    fn over(parsed: &'p Parsed, depth: usize) -> Walk<'p> {
        Walk {
            parsed,
            depth,
            loops: loops_that_move(parsed),
            rebinds: std::cell::OnceCell::new(),
            takes_last: parsed.source.contains("$_") || parsed.source.contains("${_}"),
            made_links: false,
            made_folders: false,
            running: None,
            read_eval: false,
            failed: Vec::new(),
            rounds_left: MAX_LOOPED,
            makers: std::cell::OnceCell::new(),
            leavers: std::cell::OnceCell::new(),
        }
    }

    /// The rounds of the loop `number`, whose `for` and words have just run in `scope`.
    fn rounds(&self, number: usize, scope: &Scope) -> Rounds {
        let head = self.loops[number].head;
        let Some(head) = head.and_then(|at| self.parsed.commands.get(at)) else {
            return Rounds::Unknown;
        };
        let args = head.words.get(1..).unwrap_or_default();
        if let Some(count) = args.first().and_then(|word| counted_head(&word.text)) {
            return Rounds::Known(count, Vec::new());
        }
        let listed = args.get(1).is_some_and(|word| word.text == "in");
        let mut count = 0usize;
        for word in args.iter().skip(2).filter(|_| listed) {
            let texts = scope.texts(word);
            let plain = |text: &Text| !text.pattern && text.empty.is_empty();
            count += match counted(&word.text) {
                Some(count) => count,
                None if !texts.is_empty() && texts.iter().all(plain) => texts.len(),
                None => return Rounds::Unknown,
            };
        }
        let texts = scope.loop_texts(args);
        match count {
            0 => Rounds::Unknown,
            _ if texts.len() == count => Rounds::Known(count, texts),
            _ => Rounds::Known(count, Vec::new()),
        }
    }

    /// The variable of the loop `number` holds the word of its round `at`, where the words are known.
    fn takes_word(&self, number: usize, words: &[Text], at: usize, scope: &mut Scope) {
        let head = self.loops[number].head;
        let name = head.and_then(|at| self.parsed.commands.get(at)?.words.get(1));
        if let Some((name, word)) = name.zip(words.get(at)) {
            scope.set(&name.text, Value::Set(vec![word.clone()]), false);
        }
    }

    /// Another round of the loop `number` begins: what failed in the one before may work in it. Not past
    /// the bound on rounds.
    fn begins_round(&mut self, number: usize) -> bool {
        let Some(left) = self.rounds_left.checked_sub(1) else {
            return false;
        };
        self.rounds_left = left;
        let commands = &self.loops[number].commands;
        self.failed.retain(|at| !commands.contains(at));
        true
    }

    /// Whether the `cd` `cmd`, the line's command `index`, fails as [`walk_failed_cds`] has it.
    fn cd_fails(&self, index: usize, cmd: &SimpleCommand, scope: &Scope) -> bool {
        if !matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd") {
            return false;
        }
        let commands = &self.parsed.commands;
        let apart = |s: &Streams| s.pipes_out || s.apart || s.carried;
        let mut operands = cmd
            .words
            .iter()
            .skip(1)
            .filter(|word| !word.text.starts_with('-'));
        let (Some(word), None) = (operands.next(), operands.next()) else {
            return false;
        };
        if self.parsed.streams_of(index).is_some_and(apart) || is_stack_word(&word.text) {
            return false;
        }
        if !self.stays_missing(index, word, scope) {
            return false;
        }
        // Nor does it run where an `exit` follows as it fails, or as a test of its folder does.
        let tested = commands[..index].iter().enumerate().any(|(at, test)| {
            let mut names = test.words.iter().skip(1);
            let named = is_test(test) && names.any(|name| name.text == word.text);
            let negated = test.words.iter().any(|word| word.text == "!");
            named && self.leaves_after(at, !negated)
        });
        !tested && !self.ends_on_failure(index) && !self.leaves_after(index, true)
    }

    /// Whether `set -e`, or a shell started with it (`bash -ec '…'`), ends the line where the command
    /// `index` fails: not one that an `&&` or an `||` follows.
    fn ends_on_failure(&self, index: usize) -> bool {
        let sets = |cmd: &SimpleCommand| {
            let mut words = cmd.words.iter().skip(1).map(|word| word.text.as_str());
            cmd.program() == "set"
                && words.any(|text| is_option_with(text, 'e') || text == "errexit")
        };
        // The parser keeps the script, not the shell that runs it.
        let starts = |source: &str| {
            let mut words = source.split_whitespace();
            while let Some(word) = words.next() {
                let mut options = words.clone().take_while(|word| word.starts_with('-'));
                if shell::is_shell(&shell::base_name(word))
                    && options.any(|option| is_option_with(option, 'e'))
                {
                    return true;
                }
            }
            false
        };
        let followed =
            self.parsed.functions.is_empty() && self.parsed.stands_within(index + 1, index);
        !followed
            && (self.parsed.commands.iter().take(index).any(sets) || starts(&self.parsed.source))
    }

    /// Whether the line, or the round of a loop, ends where the command `index` `fails`, or else where it
    /// succeeds: an `exit` or a `continue` comes before what runs in any case (`cd app || exit 1`), or a
    /// function of the line's, which may hold one.
    fn leaves_after(&self, index: usize, fails: bool) -> bool {
        let commands = &self.parsed.commands;
        let leavers = self.leavers.get_or_init(|| {
            let leaves = |cmd: &SimpleCommand| {
                let program = cmd.program();
                let functions = &self.parsed.functions;
                LEAVES.contains(&program.as_str()) || functions.iter().any(|f| f.name() == program)
            };
            let all = commands.iter().enumerate();
            all.filter(|(_, cmd)| leaves(cmd))
                .map(|(at, _)| at)
                .collect()
        });
        let later = leavers.iter().filter(|at| **at > index);
        let mut later = later
            .filter(|at| self.parsed.succeeded_before(index, **at) != fails)
            .peekable();
        // Most lines have none: what runs in any case after it is looked for only then.
        later.peek().is_some_and(|first| {
            let mut between = index + 1..=**first;
            !between.any(|at| self.parsed.stand_together(index, at))
        })
    }

    /// Whether the test `cmd`, the line's command `index`, fails as the file or folder it asks for is not
    /// there (`[ -d app ]`).
    fn test_fails(&self, index: usize, cmd: &SimpleCommand, scope: &Scope) -> bool {
        const THERE: &[&str] = &["-d", "-e", "-f", "-r", "-w", "-x", "-s"];
        let either = |word: &Word| matches!(word.text.as_str(), "!" | "-o" | "||");
        is_test(cmd)
            && !cmd.words.iter().any(either)
            && cmd.words.windows(2).any(|pair| {
                THERE.contains(&pair[0].text.as_str()) && self.stays_missing(index, &pair[1], scope)
            })
    }

    /// Whether what `word` of the line's command `index` names is not there, and nothing that runs before
    /// it on the line makes it.
    fn stays_missing(&self, index: usize, word: &Word, scope: &Scope) -> bool {
        let commands = &self.parsed.commands;
        let Some(folder) = scope.missing_folder(word) else {
            return false;
        };
        // What runs before it: also what a loop around both runs in the round before.
        let mut loops = self.parsed.loops().iter();
        let looped = loops.rfind(|[from, to]| (*from..*to).contains(&index));
        let before =
            |at: usize| at < index || looped.is_some_and(|[from, to]| (*from..*to).contains(&at));
        let makers = self.makers.get_or_init(|| self.makers());
        if makers.any.is_some_and(before) || makers.named.len() > MAX_MAKERS {
            return false;
        }
        let mut named = makers
            .named
            .iter()
            .filter(|at| **at != index && before(**at));
        !named.any(|at| self.makes_folder(&commands[*at], word, &folder, scope))
    }

    /// The commands of the line that could make a folder.
    fn makers(&self) -> Makers {
        let mut found = Makers::default();
        for (at, cmd) in self.parsed.commands.iter().enumerate() {
            let program = cmd.program();
            if FOLDER_MAKERS.contains(&program.as_str()) {
                found.named.push(at);
                continue;
            }
            let mut words = cmd.words.iter().skip(1);
            let makes = match NEVER_FOLDERS.contains(&program.as_str()) {
                // `find … -exec mkdir`
                true => words.any(|word| matches!(word.text.as_str(), "mkdir" | "cp" | "mv")),
                false => !is_test(cmd) && may_make_link(self.parsed, cmd, &self.rebinds),
            };
            if makes && found.any.is_none() {
                found.any = Some(at);
            }
        }
        found
    }

    /// Whether `cmd`, one of [`FOLDER_MAKERS`], could make the `folder` that a `cd` names as `word`.
    fn makes_folder(&self, cmd: &SimpleCommand, word: &Word, folder: &Path, scope: &Scope) -> bool {
        let operands = cmd.words.iter().skip(1);
        let mut operands = operands
            .filter(|word| !word.text.starts_with('-'))
            .peekable();
        operands.peek().is_none()
            || operands.any(|operand| {
                let paths = scope.paths(operand);
                let near = |path: &PathBuf| path.starts_with(folder) || folder.starts_with(path);
                operand.text == word.text || paths.is_empty() || paths.iter().any(near)
            })
    }

    /// The steps `range`, from a scope as `start`. A loop that ends in another folder than it began in
    /// runs its commands there from its second round on: with `again`, its steps are walked once more
    /// for each round it has left, from where the one before ended, and the line goes on from the last
    /// one's end. Where the number of rounds is not known they are walked once more, and the line goes
    /// on from the first round's end. `of`: the loop that they are a round of, whose own loops run
    /// again in it.
    fn steps<'a>(
        &mut self,
        range: std::ops::Range<usize>,
        start: Scope<'a>,
        of: Option<usize>,
        scripts: &mut usize,
        visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
    ) -> Scope<'a> {
        let place = |scope: &Scope| {
            (
                scope.dir.clone(),
                scope.physical.clone(),
                scope.unknown_cd,
                scope.unseen_cd,
            )
        };
        let mut outer: Outer<'a> = Vec::new();
        let mut scope = start;
        let mut begun: Vec<Option<(_, Rounds)>> = vec![None; self.loops.len()];
        for at in range.start..=range.end {
            for (number, begun) in begun.iter_mut().enumerate() {
                // Those inside it come before it ([`Parsed::loops`]).
                if of.is_some_and(|of| number >= of) {
                    break;
                }
                let (from, to) = (self.loops[number].from, self.loops[number].to);
                if let Some((before, rounds)) = begun.take_if(|_| at == to) {
                    let moved = before != place(&scope);
                    match rounds {
                        Rounds::Known(count, words) if moved || scope.cds_fail => {
                            for round in 1..count.min(MAX_ROUNDS) {
                                let was = place(&scope);
                                if !self.begins_round(number) {
                                    break;
                                }
                                if scope.cds_fail {
                                    self.takes_word(number, &words, round, &mut scope);
                                }
                                scope = self.steps(from..to, scope, Some(number), scripts, visit);
                                if place(&scope) == was && !scope.cds_fail {
                                    break;
                                }
                            }
                        }
                        Rounds::Unknown if moved && self.begins_round(number) => {
                            self.steps(from..to, scope.clone(), Some(number), scripts, visit);
                        }
                        _ => {}
                    }
                }
                if at == from {
                    let rounds = self.rounds(number, &scope);
                    if let (Rounds::Known(_, words), true) = (&rounds, scope.cds_fail) {
                        self.takes_word(number, words, 0, &mut scope);
                    }
                    *begun = Some((place(&scope), rounds));
                }
            }
            let step = match at < range.end {
                true => self.parsed.steps.get(at),
                false => None,
            };
            let Some(step) = step else {
                break;
            };
            // Where a function is defined, its head and its body are judged and change nothing: a
            // call runs them.
            if defining(self.parsed, at, self.running) {
                self.define(at, step, &scope, scripts, visit);
                continue;
            }
            self.step(at, step, &mut scope, &mut outer, scripts, visit);
        }
        scope
    }

    /// Judge the step `at`, one of a function's definition ([`defining`]): its body, at its first step,
    /// as a call from there would run it, its `cd`s followed. What it changes goes, and so does what it
    /// takes of the scripts read, which the line's calls need. Too deep in the line, each command by
    /// itself.
    fn define<'a>(
        &self,
        at: usize,
        step: &Step,
        scope: &Scope<'a>,
        scripts: &mut usize,
        visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
    ) {
        let functions = &self.parsed.functions;
        let of_running = self
            .running
            .and_then(|k| functions.get(k))
            .map(|f| f.steps());
        let here = |body: &std::ops::Range<usize>| {
            let within = |w: &std::ops::Range<usize>| {
                w.start <= body.start && body.end <= w.end && w != body
            };
            of_running.as_ref().is_none_or(within)
        };
        let bodies = functions.iter().map(|f| f.steps()).enumerate();
        let bodies = bodies.filter(|(_, body)| body.contains(&at) && here(body));
        // The outermost: a function defined in it is judged as it runs.
        let outer = bodies.max_by_key(|(_, body)| body.len());
        if let Some((k, body)) = outer.filter(|_| self.depth < MAX_DEPTH) {
            if body.start == at {
                let mut walk = Walk::over(self.parsed, self.depth + 1);
                walk.running = Some(k);
                let mut scripts = *scripts;
                walk.steps(body, scope.clone(), None, &mut scripts, visit);
            }
            return;
        }
        let Step::Run(index) = step else {
            return;
        };
        let Some(cmd) = self.parsed.commands.get(*index) else {
            return;
        };
        visit(cmd, self.parsed.streams_of(*index), scope);
        if let Some(text) = dynamic_script(cmd) {
            walk_script(&text, scope, true, self.depth, scripts, visit);
        }
    }

    fn step<'a>(
        &mut self,
        at: usize,
        step: &Step,
        scope: &mut Scope<'a>,
        outer: &mut Outer<'a>,
        scripts: &mut usize,
        visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
    ) {
        let (parsed, depth) = (self.parsed, self.depth);
        match step {
            Step::Enter { process, kept } => {
                let inner = scope.inner(*process);
                outer.push((std::mem::replace(scope, inner), *kept));
            }
            // What a script that runs in this shell changed stays (`eval`); a file one wrote stays
            // written.
            Step::Leave => match outer.pop() {
                Some((_, true)) => self.read_eval = true,
                Some((mut before, false)) => {
                    before.wrote = std::mem::take(&mut scope.wrote);
                    *scope = before;
                }
                None => {}
            },
            Step::Assign(word) => {
                scope.assign(word, false);
                if self.takes_last {
                    scope.set("_", Value::Set(vec![Text::default()]), false);
                }
            }
            Step::Prefix(words) => {
                let given = words.iter().filter_map(|w| scope.given(w));
                let given = given.map(|(name, value)| {
                    let exported = true;
                    (name, Variable { value, exported })
                });
                scope.prefix = given.collect();
            }
            Step::Run(index) => {
                let Some(cmd) = parsed.commands.get(*index) else {
                    return;
                };
                if scope.cds_fail {
                    let needs = |failed: &usize| parsed.succeeded_before(*failed, *index);
                    let left_out = self.failed.iter().any(needs);
                    // One that a test of its folder keeps from running leaves the shell there as well.
                    if self.cd_fails(*index, cmd, scope) {
                        scope.cd_failed = true;
                        self.failed.push(*index);
                        return;
                    }
                    if left_out {
                        return;
                    }
                    if self.test_fails(*index, cmd, scope) {
                        self.failed.push(*index);
                    }
                }
                let makes = scope.in_order && may_make_link(parsed, cmd, &self.rebinds);
                if scope.in_order {
                    scope.links_may = self.made_links || makes;
                    scope.folders_may = self.made_folders;
                }
                let last = self.takes_last.then(|| parsed.streams_of(*index));
                let last = last.and_then(|streams| scope.last_word(cmd, streams));
                self.run(at, *index, cmd, scope, scripts, visit);
                if let Some(last) = last {
                    scope.set("_", last, false);
                }
                self.made_links |= makes;
                self.made_folders |= makes || cmd.program() == "mkdir";
                if scope.containers_later
                    && runs_a_container(cmd)
                    && may_make_link(parsed, cmd, &self.rebinds)
                {
                    scope.links_may = true;
                }
            }
            // `sh <<< "rm -rf $D"`, `watch "…"`, `echo '…' | sh`.
            Step::Script(at) => {
                if let Some(text) = parsed.opaque_shell_scripts.get(*at) {
                    walk_script(text, scope, true, depth, scripts, visit);
                }
            }
        }
    }

    /// Judge the command `cmd`, the line's `index`th, at its step `at`, and take what running it
    /// changes.
    fn run<'a>(
        &mut self,
        at: usize,
        index: usize,
        cmd: &SimpleCommand,
        scope: &mut Scope<'a>,
        scripts: &mut usize,
        visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
    ) {
        let (parsed, depth) = (self.parsed, self.depth);
        // A redirect of a group, a compound command, a subshell or a function's body, or of no
        // command, is open from its first command on.
        let opened = parsed.group_writes.iter();
        for (_, file) in opened.filter(|(first, _)| *first <= index) {
            scope.writes(&Word::spelled(file));
        }
        let streams = parsed.streams_of(index);
        // `env -C DIR cmd` runs cmd in DIR.
        let there = streams
            .and_then(|s| s.chdir.as_ref())
            .map(|dir| scope.taken_to(dir));
        visit(cmd, streams, there.as_ref().unwrap_or(scope));
        if there.is_none() {
            for (cmd, streams) in scope.through_links_here(cmd, streams) {
                visit(&cmd, streams.as_ref(), scope);
            }
        }
        let makes = matches!(
            cmd.program().as_str(),
            "ln" | "gln" | "cp" | "gcp" | "mv" | "gmv"
        );
        if makes && scope.in_folder_not_shown() {
            scope.links_here(cmd, !renames_link_makers(parsed));
        }
        // What runs apart from this shell changes nothing of it: a command that feeds a pipe, runs in
        // the background, or that a launcher, a wrapper or another command runs.
        let apart = streams.is_some_and(|s| s.pipes_out || s.apart || s.carried);
        let read = std::mem::take(&mut self.read_eval);
        let name = cmd.words.first().map_or("", |w| w.text.as_str());
        let running = self.running.and_then(|k| parsed.functions.get(k));
        // A function runs its body where it is called, as eval's text runs; in the body of one, its
        // own name reaches the builtin or the program (`cd() { builtin cd "$@"; }`).
        if running.map(|f| f.name()) != Some(name) {
            if let Some(k) = defined_before(parsed, name, at) {
                return here(scope, |scope| {
                    call(parsed, k, apart, scope, depth, scripts, visit)
                });
            }
            if let Some(defined) = scope.called(name).cloned() {
                return here(scope, |scope| {
                    call_defined(&defined, apart, scope, depth, scripts, visit)
                });
            }
        }
        // One that stands for `builtin` or `command`, which the parse takes off the commands they
        // run, may run in place of any.
        if scope.wrappers_defined || wraps_before(parsed, at) {
            scope.prefix.clear();
            if !apart {
                scope.lose_dir();
            }
            return;
        }
        let blind = !apart && moves_unseen(cmd, parsed, scope);
        let program = cmd.program();
        if WRITES_TEXT.contains(&program.as_str()) && !writes_no_move(cmd, index, parsed, scope) {
            let tee = cmd.words.iter().skip(1).filter(|_| program == "tee");
            for file in streams.iter().flat_map(|s| s.written()).chain(tee) {
                scope.writes(file);
            }
        }
        if program == "eval" {
            if !read {
                here(scope, |scope| {
                    eval_unread(cmd, scope, depth, scripts, visit)
                });
            }
        } else if matches!(program.as_str(), "source" | ".") && !apart {
            here(scope, |scope| sourced(cmd, streams, scope, depth, scripts));
        } else if let Some(text) = dynamic_script(cmd) {
            // `sh -c "rm -rf $D"`: this shell makes the text that one runs.
            walk_script(&text, scope, true, depth, scripts, visit);
        }
        scope.after(cmd, apart);
        if blind {
            scope.lose_dir();
        }
    }
}

/// Take what `run`, a text that runs in the shell `scope` is of, changes there. The order of the line
/// does not reach into it, so what it could make counts throughout it ([`Scope::script_inner`]).
fn here<'a>(scope: &mut Scope<'a>, run: impl FnOnce(Scope<'a>) -> Scope<'a>) {
    let order = (scope.in_order, scope.links_may, scope.folders_may);
    let mut inner = scope.clone();
    if inner.in_order {
        inner.in_order = false;
        inner.links_may = true;
        inner.folders_may = true;
    }
    *scope = run(inner);
    (scope.in_order, scope.links_may, scope.folders_may) = order;
}

/// The command the step `at` of `parsed` runs, if it runs one.
fn run_at(parsed: &Parsed, at: usize) -> Option<&SimpleCommand> {
    match parsed.steps.get(at)? {
        Step::Run(index) => parsed.commands.get(*index),
        _ => None,
    }
}

/// Whether the step `at` of `parsed` defines a function: its head (`f()`, `f ()`, `function f`), or
/// a step of its body. Where the body of the function `running` runs, only one it defines counts.
fn defining(parsed: &Parsed, at: usize, running: Option<usize>) -> bool {
    let within = running
        .and_then(|k| parsed.functions.get(k))
        .map(|f| f.steps());
    let head = |name: &str| match run_at(parsed, at).map(|c| c.words.as_slice()) {
        Some([.., last]) if !last.quoted && last.text.ends_with("()") => true,
        Some([only]) => only.text == name,
        _ => false,
    };
    parsed.functions.iter().any(|f| {
        let body = f.steps();
        let inside = within
            .as_ref()
            .is_none_or(|w| w.start <= body.start && body.end <= w.end && *w != body);
        inside && (body.contains(&at) || (at + 1 == body.start && head(f.name())))
    })
}

/// The function `name` of `parsed` that the step `at` calls: the last one defined before it.
fn defined_before(parsed: &Parsed, name: &str, at: usize) -> Option<usize> {
    let mut latest = parsed.functions.iter().enumerate().rev();
    let found = latest.find(|(_, f)| f.name() == name && f.steps().end <= at);
    found.map(|(k, _)| k)
}

/// Whether a function of `parsed` named `builtin` or `command` is defined before its step `at`.
fn wraps_before(parsed: &Parsed, at: usize) -> bool {
    let mut functions = parsed.functions.iter();
    functions.any(|f| matches!(f.name(), "builtin" | "command") && f.steps().end <= at)
}

/// Run the body of the function `k` of `parsed` where a command calls it, as `eval`'s text runs: in
/// this shell, or `apart` from it, in a pipe or the background, where only the files it writes
/// stay. The call's own assignments hold while it runs. Past what the walk takes, the folder after
/// it is one the hook cannot place.
fn call<'a>(
    parsed: &Parsed,
    k: usize,
    apart: bool,
    mut scope: Scope<'a>,
    depth: usize,
    scripts: &mut usize,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let given = std::mem::take(&mut scope.prefix);
    let left = scripts.checked_sub(1).filter(|_| depth < MAX_DEPTH);
    let (Some(function), Some(left)) = (parsed.functions.get(k), left) else {
        if !apart {
            scope.lose_dir();
        }
        return scope;
    };
    *scripts = left;
    let kept: Vec<(String, Option<Variable>)> = given
        .iter()
        .map(|(name, _)| (name.clone(), scope.variables.get(name).cloned()))
        .collect();
    let mut inside = scope.clone();
    inside.variables.extend(given);
    let body = function.steps();
    let mut walk = Walk::over(parsed, depth + 1);
    walk.running = Some(k);
    let mut after = walk.steps(body, inside, None, scripts, visit);
    for (name, variable) in kept {
        match variable {
            Some(variable) => after.variables.insert(name, variable),
            None => after.variables.remove(&name),
        };
    }
    if apart {
        scope.wrote = after.wrote;
        return scope;
    }
    after
}

/// A call of `defined`, a function or an alias that another text defined: a function's body is
/// walked where its text is kept, and a sourced file's judges nothing and leaves its values
/// unknown, as the file does ([`sourced`]); otherwise the folder after it is one the hook cannot
/// place where it may move the shell.
fn call_defined<'a>(
    defined: &Defined,
    apart: bool,
    mut scope: Scope<'a>,
    depth: usize,
    scripts: &mut usize,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let Some((text, k)) = &defined.body else {
        scope.prefix.clear();
        if defined.moves && !apart {
            scope.lose_dir();
        }
        return scope;
    };
    if defined.judged {
        return call(text, *k, apart, scope, depth, scripts, visit);
    }
    let variables = scope.variables.clone();
    let mut judged_later = |_: &SimpleCommand, _: Option<&Streams>, _: &Scope<'a>| {};
    let mut scope = call(text, *k, apart, scope, depth, scripts, &mut judged_later);
    unknown_since(&mut scope, &variables);
    scope
}

/// Read every variable of `scope` that changed since `before` as unknown: a value a sourced file
/// gives shows in no reason.
fn unknown_since(scope: &mut Scope, before: &HashMap<String, Variable>) {
    for (name, variable) in scope.variables.iter_mut() {
        if before.get(name).map(|v| &v.value) != Some(&variable.value) {
            variable.value = Value::Unknown;
        }
    }
}

/// What follows an `eval` whose text the parse did not read: the text as this shell makes it. One
/// text runs in this shell, its `cd` too. Of several texts it may get, each is walked as a script
/// of its own, and the folder after them cannot be placed where one of them moves the shell, or
/// where a file's text is in them ([`from_a_text`]).
fn eval_unread<'a>(
    cmd: &SimpleCommand,
    mut scope: Scope<'a>,
    depth: usize,
    scripts: &mut usize,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let args = cmd.words.get(1..).unwrap_or_default();
    let args = match args {
        [dashes, rest @ ..] if dashes.text == "--" => rest,
        all => all,
    };
    if args.is_empty() {
        return scope;
    }
    let text = args
        .iter()
        .map(|w| w.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let codes = scope.script(&text);
    let left = scripts.checked_sub(1).filter(|_| depth < MAX_DEPTH);
    match (codes.as_slice(), left) {
        ([code], Some(left)) => {
            *scripts = left;
            let parsed = Rc::new(shell::parse(code));
            walk_at(
                &parsed,
                Some(&parsed),
                true,
                scope,
                depth + 1,
                scripts,
                visit,
            )
        }
        _ => {
            walk_script(&text, &scope, false, depth, scripts, visit);
            let moves = codes.iter().any(|code| may_move(code));
            if moves || left.is_none() || from_a_text(&text, &scope) {
                scope.lose_dir();
            }
            scope
        }
    }
}

/// What follows `source FILE` or `. FILE`. The file runs in this shell, so where bash and zsh both
/// run the file the hook reads, it is walked here: its `cd`, its assignments and its functions
/// count. Its own commands are not judged, and the values it gives variables read as unknown after
/// it, so that none shows in a reason. A file that is not there runs nothing.
///
/// The folder after it is one the hook cannot place where the line wrote text into the file before
/// (`printf 'cd ~\n' > env.sh; . ./env.sh`), where a file's text names it, and where the shells may
/// run different files (a name without a `/`: bash looks in `PATH` first, zsh's `source` in the folder
/// first and its `.` only in `PATH`; zsh runs a compiled `.zwc` beside the file in its place). Any
/// other file the hook does not read, and what a program prints (`. <(kubectl completion bash)`),
/// names no folder by itself, and neither does one a program may have made
/// (`python3 -m venv .venv && . .venv/bin/activate`): it is taken to leave the shell where it is.
fn sourced<'a>(
    cmd: &SimpleCommand,
    streams: Option<&Streams>,
    mut scope: Scope<'a>,
    depth: usize,
    scripts: &mut usize,
) -> Scope<'a> {
    let lost = |mut scope: Scope<'a>| {
        scope.lose_dir();
        scope
    };
    let Some(file) = cmd.words.iter().skip(1).find(|w| w.text != "--") else {
        return scope;
    };
    // `. <(cat env.sh)`: what the command in it prints.
    if let Some(code) = file.text.strip_prefix(['<', '=']) {
        let code = code.strip_prefix('(').and_then(|c| c.strip_suffix(')'));
        return match code.is_some_and(prints_a_text) {
            true => lost(scope),
            false => scope,
        };
    }
    for written in streams.iter().flat_map(|s| s.written()) {
        scope.writes(written);
    }
    let texts = scope.texts(file);
    let paths = scope.paths(file);
    if texts.is_empty() || paths.is_empty() {
        return match from_a_text(&file.text, &scope) {
            true => lost(scope),
            false => scope,
        };
    }
    let name = |path: &PathBuf| path.file_name().map(|n| n.to_string_lossy().into_owned());
    if paths
        .iter()
        .filter_map(name)
        .any(|n| scope.wrote.contains(&n))
    {
        return lost(scope);
    }
    let [text] = texts.as_slice() else {
        // Several files, or any that a pattern matches, each once a round of a loop.
        let read = paths.iter().take(MAX_READ).filter_map(|p| small_script(p));
        return match read.into_iter().any(|text| may_move(&text)) {
            true => lost(scope),
            false => scope,
        };
    };
    // The file as the shell is given it: bash's BASH_SOURCE and zsh's $0 in it.
    let given = text.text.clone();
    let bare = !text.text.contains('/');
    if bare && !text.pattern && scope.on_path(&text.text) != Some(false) {
        return lost(scope);
    }
    let compiled = |path: &PathBuf| {
        let mut zwc = path.clone().into_os_string();
        zwc.push(".zwc");
        crate::localfs::metadata(Path::new(&zwc)).is_ok()
    };
    if paths.iter().any(compiled) {
        return lost(scope);
    }
    let mut read: Vec<String> = Vec::new();
    for text in paths.iter().take(MAX_READ).filter_map(|p| small_script(p)) {
        if !read.contains(&text) {
            read.push(text);
        }
    }
    let text = match read.as_slice() {
        [] => {
            return match paths
                .iter()
                .take(MAX_READ)
                .any(|p| moves_as_a_large_file(p))
            {
                true => lost(scope),
                false => scope,
            }
        }
        [text] => text,
        several => {
            return match several.iter().any(|text| may_move(text)) {
                true => lost(scope),
                false => scope,
            }
        }
    };
    let Some(left) = scripts.checked_sub(1).filter(|_| depth < MAX_DEPTH) else {
        return lost(scope);
    };
    *scripts = left;
    let parsed = Rc::new(shell::parse(text));
    if parsed.unparseable {
        return scope;
    }
    let before = (
        scope.dir.clone(),
        scope.physical.clone(),
        scope.left.clone(),
        scope.pushed.clone(),
    );
    let variables = scope.variables.clone();
    let walk = |scope: Scope<'a>, scripts: &mut usize, names: &[(&str, Value)]| {
        let mut scope = scope;
        for (name, value) in names {
            let value = value.clone();
            let variable = Variable {
                value,
                exported: false,
            };
            scope.variables.insert(name.to_string(), variable);
        }
        let mut judged_later = |_: &SimpleCommand, _: Option<&Streams>, _: &Scope<'a>| {};
        let shared = Some(&parsed);
        let mut after = walk_at(
            &parsed,
            shared,
            false,
            scope,
            depth + 1,
            scripts,
            &mut judged_later,
        );
        for (name, _) in names {
            match variables.get(*name) {
                Some(before) => after.variables.insert(name.to_string(), before.clone()),
                None => after.variables.remove(*name),
            };
        }
        after
    };
    // A file that names itself (`cd "$(dirname "${BASH_SOURCE[0]:-$0}")"`) is walked as each shell
    // has it: bash's BASH_SOURCE is the file and $0 its own name; zsh's $0 is the file and it has
    // no BASH_SOURCE. The folder after it counts where the two agree.
    let itself = ["BASH_SOURCE", "$0", "${0"]
        .iter()
        .any(|n| text.contains(n));
    let mut scope = match itself {
        false => walk(scope, scripts, &[]),
        true => {
            let file = || Value::Set(vec![Text::of(&given)]);
            let none = Value::Set(vec![Text::default()]);
            let bash_names = [("BASH_SOURCE", file()), ("0", Value::Unknown)];
            let bash = walk(scope.clone(), scripts, &bash_names);
            let zsh = walk(scope, scripts, &[("0", file()), ("BASH_SOURCE", none)]);
            let folder = |s: &Scope| (s.dir.clone(), s.physical.clone(), s.pushed.clone());
            let mut scope = bash;
            scope.wrote.extend(zsh.wrote.iter().cloned());
            if folder(&scope) != folder(&zsh) {
                scope.lose_dir();
            }
            scope
        }
    };
    unknown_since(&mut scope, &variables);
    // zsh's `.` runs a name without a `/` only from `PATH`, where no folder holds it: there it
    // runs nothing. zsh takes an alias the file defines on its later lines, bash does not. Where
    // the file moves the shell, the shells then end up apart.
    let after = (
        scope.dir.clone(),
        scope.physical.clone(),
        scope.left.clone(),
        scope.pushed.clone(),
    );
    let apart = (bare && cmd.program() == ".") || !parsed.aliases.is_empty();
    if apart && after != before {
        scope.lose_dir();
    }
    scope
}

/// The text of the script file at `path`, where the hook reads it: a file of at most
/// [`MAX_SOURCED`] bytes.
fn small_script(path: &Path) -> Option<String> {
    fetchexec::read_capped(path, MAX_SOURCED)
}

/// Whether the script at `path`, too large to walk, moves the shell by a line of its own: one that
/// starts with a `cd`, not one set in, which is most often a function's.
fn moves_as_a_large_file(path: &Path) -> bool {
    let text = fetchexec::read_capped(path, MAX_LARGE);
    text.is_some_and(|text| {
        let mut words = text
            .lines()
            .filter_map(|line| line.split([' ', ';']).next());
        words.any(|word| matches!(word, "cd" | "chdir" | "pushd" | "popd"))
    })
}

/// Whether the shell text `text` has a command in it that moves the shell by name. A `cd` of a
/// subshell counts too.
fn may_move(text: &str) -> bool {
    let commands = shell::parse(text).commands;
    commands
        .iter()
        .any(|cmd| matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd" | "popd"))
}

/// Whether the command substitution `code` prints the text of a file, or text that code on the line
/// makes: the session may have written there what moves the shell. What any other program prints
/// (`ssh-agent -s`, `brew shellenv`) is its own.
fn prints_a_text(code: &str) -> bool {
    // `command -v NAME` prints where a program is.
    if looked_up_name(&format!("$({code})")).is_some() {
        return false;
    }
    let parsed = shell::parse(code);
    let read = |cmd: &SimpleCommand| {
        let program = cmd.program();
        READER_COMMANDS.contains(&program.as_str())
            || WRITES_TEXT.contains(&program.as_str())
            || matches!(program.as_str(), "tr" | "uniq" | "read" | "xargs")
            || (is_interpreter(&program) && runs_typed_code(&program, &cmd.words[1..]))
    };
    let redirected = (0..=parsed.commands.len())
        .filter_map(|at| parsed.streams_of(at))
        .any(|s| s.read().next().is_some());
    parsed.unparseable
        || parsed.commands.is_empty()
        || redirected
        || parsed.commands.iter().any(read)
}

/// Whether an expansion in `text`, for a command that sees `scope`, holds what [`prints_a_text`]: a
/// substitution of such code, or a variable the line gives one.
fn from_a_text(text: &str, scope: &Scope) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        let Some((spelled, after)) = spelled_expansion(&rest[at..]) else {
            return true;
        };
        rest = after;
        let code = spelled
            .strip_prefix("$(")
            .and_then(|c| c.strip_suffix(')'))
            .or_else(|| spelled.strip_prefix('`').and_then(|c| c.strip_suffix('`')));
        let texts = match code {
            Some(code) => prints_a_text(code),
            None => {
                let name = spelled.trim_start_matches(['$', '{']);
                let name = leading_name(name);
                name == UNKNOWN || scope.from_texts.iter().any(|n| n == name)
            }
        };
        if texts {
            return true;
        }
    }
    false
}

/// Whether what `cmd`, the `index`th command of `parsed`, writes is spelled out on the line and moves no
/// shell that sources it (`echo 'A=1' > env.sh`, `cat > env.sh <<'E'`): none of it is a file's text, and
/// no word of it is one of [`MOVERS`].
fn writes_no_move(cmd: &SimpleCommand, index: usize, parsed: &Parsed, scope: &Scope) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let within = |c: char| c.is_ascii_alphanumeric() || "_./-%".contains(c);
    let moves = |text: &str| {
        let mut words = text.split(|c: char| !within(c));
        words.any(|word| MOVERS.contains(&word))
    };
    // As `printf` and `echo -e` write it; another escape, or a `%s` in a word, may spell any.
    let printed = |text: &str| {
        let text = text.replace("\\n", "\n").replace("\\t", "\t");
        let joins = |word: &str| word.contains('%') && !matches!(word, "%s" | "%d");
        text.contains('\\') || moves(&text) || text.split(|c: char| !within(c)).any(joins)
    };
    if matches!(cmd.program().as_str(), "echo" | "printf" | "print") {
        return !args
            .iter()
            .any(|w| printed(&w.text) || from_a_text(&w.text, scope));
    }
    // `cat` or `tee` of a here-document, whose text the parse keeps only in the line's own.
    let operands = args.iter().any(|w| !w.text.starts_with('-'));
    if operands && cmd.program() == "cat" {
        return false;
    }
    let Some(streams) = parsed
        .streams_of(index)
        .filter(|s| !s.pipes_in && s.read().next().is_none())
    else {
        return false;
    };
    let mut ends = streams
        .redirections
        .iter()
        .filter(|r| r.op.starts_with("<<"));
    let (Some(end), None) = (ends.next().and_then(|r| r.target.as_ref()), ends.next()) else {
        return false;
    };
    let mut lines = parsed.source.lines();
    let begins = |line: &str| line.contains("<<") && line.contains(end.text.as_str());
    let mut found = false;
    while let Some(line) = lines.next() {
        if !begins(line) {
            continue;
        }
        found = true;
        // Another of the same end counts too: the line does not say which is this one's.
        let body = lines.by_ref().take_while(|line| line.trim() != end.text);
        let body = body.collect::<Vec<_>>().join("\n");
        if moves(&body) || from_a_text(&body, scope) {
            return false;
        }
    }
    found
}

/// Programs that write text of the line's, or of a file, where a redirect sends it.
const WRITES_TEXT: &[&str] = &["echo", "printf", "print", "cat", "tee"];

/// Most files read of those a `source` may run.
const MAX_READ: usize = 16;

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
        walk_at(
            &shell::parse(&code),
            None,
            true,
            inner,
            depth + 1,
            scripts,
            visit,
        );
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
    /// What a `find` or an `ls` lists from where the line spells out, in no guarded folder
    /// ([`open_start`]).
    Listed,
    /// The folder a tool keeps its own cache or build output in (`npm config get cache`), or the
    /// file a program is (`which foo`).
    Own,
}

/// Whether the command substitution `code` prints a known kind of thing, which names nothing guarded
/// by itself: the one list of such sources, for every guard. `None` for any other, which stays at
/// worst: the session may have written what it prints a step earlier (`$(cat d.txt)`).
///
/// - `mktemp`; `date` with no letters of its own in its format; `basename`, `dirname`, `pwd`;
///   `git rev-parse` of its options and `HEAD`, `git ls-files`; `which`, `command -v`; `npm root`,
///   `npm bin`, `npm prefix`.
/// - `find` and `ls` from where the line spells out ([`lists_from_the_open`]), and tools that print
///   the folder of their own cache or build ([`prints_its_own_folder`]): all of these may go too. A
///   relative start counts from where the command is, which only [`Scope::unknown_folder`] knows.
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
    let named = |cmd: &SimpleCommand| cmd.words.first().is_some_and(runs_by_name);
    if !parsed.commands.iter().all(named) {
        return None;
    }
    if prints_its_own_folder(&parsed) {
        return Some(KnownSource::Own);
    }
    if let Some(lists) = listers(&parsed) {
        let homes = session_homes();
        let open = lists
            .iter()
            .all(|cmd| lists_from_the_open(cmd, None, &homes));
        return open.then_some(KnownSource::Listed);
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

/// Whether `word`, the program of a command, is the name of one, looked up as the shell does, or its
/// path in a folder of the system's: `./find` is the line's own.
fn runs_by_name(word: &Word) -> bool {
    const FOLDERS: &[&str] = &[
        "/bin/",
        "/usr/bin/",
        "/sbin/",
        "/usr/sbin/",
        "/usr/local/bin/",
        "/opt/homebrew/bin/",
    ];
    let text = word.text.as_str();
    let in_folder = |folder: &str| text.strip_prefix(folder).is_some_and(|n| !n.contains('/'));
    !text.contains('/') || FOLDERS.iter().any(|folder| in_folder(folder))
}

/// What a line changes about the programs its command substitutions run.
#[derive(Debug, Default)]
pub(crate) struct Retooled {
    /// The names it gives a function or an alias.
    names: Vec<String>,
    /// It may have a name looked up in a folder of its own first.
    path: bool,
    /// The variables it sets, in lowercase.
    variables: Vec<String>,
    /// The programs whose settings it changes (`npm config set`, `go env -w`).
    settings: Vec<String>,
}

impl Retooled {
    /// [`known_source`] of `code`, a command substitution of the line, unless the line changes what a
    /// program of it runs or prints: it gives a function or an alias its name, puts a folder of its
    /// own ahead in PATH, or changes the settings of a tool asked for its folder. Every guard that
    /// has the line asks here.
    pub(crate) fn known_source(&self, code: &str) -> Option<KnownSource> {
        let source = known_source(code)?;
        let parsed = shell::parse(code);
        let changed = parsed.commands.iter().any(|cmd| {
            let program = cmd.program();
            self.renames(&program) || (source == KnownSource::Own && self.sets(&program))
        });
        (!changed).then_some(source)
    }

    pub(crate) fn of(parsed: &Parsed) -> Retooled {
        let functions = parsed.functions.iter().map(|f| f.name().to_string());
        let mut found = Retooled {
            names: functions.collect(),
            ..Retooled::default()
        };
        let mut given: Vec<&Word> = Vec::new();
        for step in &parsed.steps {
            match step {
                Step::Assign(word) => given.push(word),
                Step::Prefix(words) => given.extend(words),
                _ => {}
            }
        }
        for cmd in &parsed.commands {
            let args = cmd.words.get(1..).unwrap_or_default();
            let has = |names: &[&str]| args.iter().any(|w| names.contains(&w.text.as_str()));
            let program = cmd.program();
            match program.as_str() {
                "alias" => {
                    let names = args.iter().filter_map(|w| w.text.split_once('='));
                    found.names.extend(names.map(|(name, _)| name.to_string()));
                }
                "hash" | "enable" => found.path = true,
                "export" | "declare" | "typeset" | "local" | "readonly" => given.extend(args),
                "go" if has(&["env"]) && has(&["-w", "-u"]) => found.settings.push(program),
                "npm" | "pnpm" | "yarn" | "pip" | "pip3" if has(&["set"]) => {
                    found.settings.push(program)
                }
                "poetry" if has(&["config"]) => found.settings.push(program),
                _ => {}
            }
        }
        for word in given {
            let Some((name, value)) = word.text.split_once('=') else {
                continue;
            };
            let name = name.trim_end_matches('+').to_lowercase();
            if name == "path" {
                let value = value.trim_matches(['"', '\'', '(', ')']);
                let mut folders = value.split(|c: char| c == ':' || c.is_whitespace());
                found.path |= folders.any(is_own_folder);
            }
            found.variables.push(name);
        }
        found
    }

    /// Whether `program` may be one of the line's own.
    pub(crate) fn renames(&self, program: &str) -> bool {
        self.path || self.names.iter().any(|name| name == program)
    }

    /// Whether the line gives the shell's own command `name` to a function or an alias.
    pub(crate) fn redefines(&self, name: &str) -> bool {
        self.names.iter().any(|known| known == name)
    }

    /// Whether the line changes where the tool `program` keeps its cache or build.
    fn sets(&self, program: &str) -> bool {
        let family: &[&str] = match program {
            "npm" | "pnpm" => &["npm", "pnpm"],
            "pip" | "pip3" => &["pip", "pip3"],
            _ => &[program],
        };
        let prefixes: &[&str] = match program {
            "npm" | "pnpm" => &["npm_config_", "pnpm_"],
            "yarn" => &["yarn_", "npm_config_"],
            "pip" | "pip3" => &["pip_"],
            "go" => &["gocache", "gomodcache", "gopath", "goenv"],
            "poetry" => &["poetry_"],
            "brew" => &["homebrew_"],
            "cargo" => &["cargo_"],
            _ => &[],
        };
        let own = |name: &String| {
            name.starts_with("xdg_") || prefixes.iter().any(|prefix| name.starts_with(prefix))
        };
        self.settings
            .iter()
            .any(|name| family.contains(&name.as_str()))
            || self.variables.iter().any(own)
    }
}

/// Whether `folder`, an entry a line gives PATH, may be one the line itself fills: where it runs, one
/// below it by a relative name or `$PWD` (not npm's `$PWD/node_modules/.bin`), a temporary folder, or one a
/// substitution names.
fn is_own_folder(folder: &str) -> bool {
    let folder = folder.trim_matches(['"', '\'']);
    let relative = !folder.starts_with(['/', '~', '$']);
    let here = folder.starts_with("$PWD") || folder.starts_with("${PWD}");
    relative
        || (here && !folder.ends_with("/node_modules/.bin"))
        || folder.starts_with("$(")
        || folder.contains("TMPDIR")
        || ["/tmp", "/private/tmp", "/var/tmp"]
            .iter()
            .any(|temp| folder.starts_with(temp))
}

/// Whether the line `parsed` only asks a tool for the folder of its own cache or build, with no
/// variable given to it that may set one.
fn prints_its_own_folder(parsed: &Parsed) -> bool {
    if parsed.streams.iter().any(|s| !s.assignments.is_empty()) {
        return false;
    }
    // Where a program is: a file.
    if let [cmd] = &parsed.commands[..] {
        let args = cmd.words.get(1..).unwrap_or_default();
        let name = |w: &Word| !w.dynamic && !w.text.contains('/') && names_nothing(w);
        if cmd.program() == "which" && args.iter().all(name) {
            return true;
        }
    }
    let words = |cmd: &SimpleCommand| -> Vec<String> {
        let args = cmd.words.iter().skip(1).map(|w| w.text.clone());
        std::iter::once(cmd.program()).chain(args).collect()
    };
    let commands: Vec<Vec<String>> = parsed.commands.iter().map(words).collect();
    let commands: Vec<Vec<&str>> = commands
        .iter()
        .map(|words| words.iter().map(String::as_str).collect())
        .collect();
    match commands.iter().map(Vec::as_slice).collect::<Vec<_>>()[..] {
        [["npm", "config", "get", "cache"]
        | ["yarn", "cache", "dir"]
        | ["pnpm", "store", "path"]
        | ["pip" | "pip3", "cache", "dir"]
        | ["go", "env", "GOCACHE" | "GOMODCACHE"]
        | ["poetry", "env", "info", "-p" | "--path"]
        | ["brew", "--cache"]] => true,
        [["cargo", "metadata", rest @ ..], ["jq", "-r" | "--raw-output", ".target_directory"]] => {
            rest.iter().all(|w| w.starts_with("--") || *w == "1")
        }
        _ => false,
    }
}

/// What prints the paths a command substitution gives ([`Scope::listing`]).
pub(crate) struct Listing {
    /// The commands that list them ([`listers`]).
    pub(crate) lists: Vec<SimpleCommand>,
    /// Only some of the lines they print go on.
    pub(crate) some: bool,
    /// A `grep -v` leaves git's folder out of them.
    pub(crate) leaves_git: bool,
    /// What a `sed` puts before each name an `ls` prints ([`sed_prefix`]).
    pub(crate) prefix: Option<String>,
}

/// The commands of the line `parsed` that list paths, when it runs nothing else but what passes on
/// some of the lines they print: `find`, `ls` and a `grep -rl`; `head`, `tail`, `sort`, `uniq` and
/// `grep` of what a pipe hands them. `None` for any other line.
fn listers(parsed: &Parsed) -> Option<Vec<&SimpleCommand>> {
    let mut found = Vec::new();
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let args = cmd.words.get(1..).unwrap_or_default();
        let passes_on = || parsed.streams_of(at).is_some_and(|s| s.pipes_in);
        match cmd.program().as_str() {
            "find" | "gfind" | "ls" | "gls" | "bfs" | "fd" | "fdfind" => found.push(cmd),
            "head" | "tail" | "sort" | "uniq" if passes_on() && args.iter().all(is_option) => {}
            "grep" | "egrep" | "fgrep" if passes_on() && filters_lines(args) => {}
            // The names of one `ls`, each with the same text before it.
            "sed" | "gsed" if passes_on() && sed_prefix(args).is_some() => {
                let names = |cmd: &&SimpleCommand| {
                    let options = cmd.words.iter().skip(1);
                    let mut options = options.filter(|w| w.text.starts_with('-'));
                    cmd.program().ends_with("ls") && !options.any(|w| w.text.contains('d'))
                };
                if found.len() != 1 || !found.iter().all(names) {
                    return None;
                }
            }
            "grep" | "egrep" | "fgrep" if lists_files(args) => found.push(cmd),
            _ => return None,
        }
    }
    (!found.is_empty()).then_some(found)
}

/// The text a `sed` with `args` puts before each line, and does nothing else (`s/^/dist\//`), where it
/// names nothing guarded itself ([`names_nothing`]).
fn sed_prefix(args: &[Word]) -> Option<String> {
    let [script] = args else {
        return None;
    };
    let mut chars = script.text.strip_prefix('s')?.chars();
    let end = chars.next().filter(|c| !c.is_alphanumeric())?;
    let mut parts = vec![String::new()];
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next().filter(|next| *next == end || *next == '/')?;
                parts.last_mut()?.push(next);
            }
            '&' => return None,
            c if c == end => parts.push(String::new()),
            c => parts.last_mut()?.push(c),
        }
    }
    let [start, prefix, flags] = &parts[..] else {
        return None;
    };
    let plain = !script.dynamic && start == "^" && flags.is_empty();
    (plain && names_nothing(&Word::spelled(prefix))).then(|| prefix.clone())
}

/// Whether `grep` with `args` prints lines of its input as they are: one pattern, no file, and none
/// of the options that read files or cut a line.
fn filters_lines(args: &[Word]) -> bool {
    let options = args.iter().filter(|w| w.text.starts_with('-'));
    let plain = |w: &Word| w.text.chars().skip(1).all(|c| "viEFGPwxe".contains(c));
    let given = args.iter().filter(|w| !w.text.starts_with('-')).count();
    options.clone().all(plain) && given == 1
}

/// Whether `grep` with `args` prints the files below its folders that match (`grep -rl foo src`),
/// and no line of theirs.
fn lists_files(args: &[Word]) -> bool {
    let options = args.iter().filter(|w| w.text.starts_with('-'));
    let plain = |w: &Word| match w.text.strip_prefix("--") {
        Some(long) => long.starts_with("include=") || long.starts_with("exclude"),
        None => w.text.chars().skip(1).all(|c| "rliEFGPwxsI".contains(c)),
    };
    let given = |letter: char| {
        let short = |w: &Word| !w.text.starts_with("--") && w.text.contains(letter);
        options.clone().any(short)
    };
    options.clone().all(plain) && given('r') && given('l')
}

/// Tests, actions and options of `find` that only choose which paths it prints, each as it is found.
const FIND_WORDS: &[&str] = &[
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-iwholename",
    "-regex",
    "-iregex",
    "-type",
    "-xtype",
    "-maxdepth",
    "-mindepth",
    "-depth",
    "-prune",
    "-print",
    "-print0",
    "-o",
    "-or",
    "-a",
    "-and",
    "-not",
    "-mtime",
    "-mmin",
    "-atime",
    "-amin",
    "-ctime",
    "-cmin",
    "-newer",
    "-size",
    "-empty",
    "-user",
    "-group",
    "-perm",
    "-links",
    "-inum",
    "-samefile",
    "-xdev",
    "-mount",
    "-H",
    "-P",
    "-E",
    "-x",
    "-X",
    "-s",
];

/// Whether `cmd`, one of the [`listers`], lists only paths, from places the line spells out that hold
/// and are nothing guarded for a command in `dir` ([`open_start`]).
fn lists_from_the_open(cmd: &SimpleCommand, dir: Option<&Path>, homes: &[PathBuf]) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let is_option = |w: &&Word| w.text.starts_with('-');
    let starts: Vec<&Word> = match cmd.program().as_str() {
        "find" | "gfind" => {
            let mut options = args.iter().filter(is_option);
            if !options.all(|w| FIND_WORDS.contains(&w.text.as_str())) {
                return false;
            }
            find_starts(args)
        }
        "bfs" | "fd" | "fdfind" => {
            let finder = Finder::read(cmd).filter(|_| finddelete::only_lists(cmd));
            let Some(finder) = finder else {
                return false;
            };
            let open = |w: &Word| !w.dynamic && open_start(&w.text, dir, homes);
            return finder.start_words().iter().all(open);
        }
        "grep" | "egrep" | "fgrep" => {
            // Its pattern first.
            args.iter()
                .filter(|w| !w.text.starts_with('-'))
                .skip(1)
                .collect()
        }
        _ => {
            // Not the long form, which prints owners and dates too.
            let plain = |w: &Word| {
                w.text
                    .chars()
                    .skip(1)
                    .all(|c| "1dtrASaFpUcuvhkqBX".contains(c))
            };
            if !args.iter().filter(is_option).all(plain) {
                return false;
            }
            args.iter().filter(|w| !w.text.starts_with('-')).collect()
        }
    };
    let here = Word::spelled(".");
    let starts = match starts.is_empty() {
        true => vec![&here],
        false => starts,
    };
    starts
        .iter()
        .all(|w| !w.dynamic && open_start(&w.text, dir, homes))
}

/// The start points of a `find` with `args`: what stands before its expression.
fn find_starts(args: &[Word]) -> Vec<&Word> {
    let begins = |w: &&Word| {
        let text = w.text.as_str();
        (text.starts_with('-') && !matches!(text, "-H" | "-P" | "-E" | "-x" | "-X" | "-s"))
            || matches!(text, "(" | "\\(" | "!" | "\\!")
    };
    let starts = args.iter().take_while(|w| !begins(w));
    starts.filter(|w| !w.text.starts_with('-')).collect()
}

/// Whether what lies at or below `text`, a path or a pattern the line spells out, is nothing guarded
/// for a command in `dir`: its folder is no home and above none, and in a home it is no folder of
/// documents itself and in no store of keys or settings. A relative one passes where `dir` is not
/// known: [`Scope::unknown_folder`] asks again with it.
fn open_start(text: &str, dir: Option<&Path>, homes: &[PathBuf]) -> bool {
    let text = match (text.strip_prefix('~'), homes.first()) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.display())
        }
        (Some(_), _) => return false,
        (None, _) => text.to_string(),
    };
    let folder = match is_pattern(&text) {
        true => literal_part(&text),
        false => text.as_str(),
    };
    let folder = if folder.is_empty() { "." } else { folder };
    if dir.is_none() && !Path::new(folder).has_root() {
        return true;
    }
    let guarded = |path: &Path| {
        // Git Bash has every drive below its `/` (`/c/Users`).
        let root = |part: Component| part == Component::RootDir;
        let every_drive = cfg!(windows) && path.components().all(root);
        let above = every_drive || homes.iter().any(|home| home.starts_with(path));
        let stored = split_home(path, homes).is_some_and(|(_, rest)| {
            let mut parts = rest.components();
            let name = parts
                .next()
                .map(|c| c.as_os_str().to_string_lossy().to_lowercase());
            let name = name.unwrap_or_default();
            let kept = crate::gates::wipe::holds_stores(&name);
            kept && (name.starts_with('.') || parts.next().is_none())
        });
        above || is_home(path, homes) || stored
    };
    let paths = readings(folder, dir);
    let real = paths
        .iter()
        .filter_map(|path| crate::localfs::canonicalize(path).ok());
    !paths.is_empty()
        && !paths.iter().any(|path| guarded(path))
        && !real.into_iter().any(|p| guarded(&p))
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

/// Whether `word` is an option or a number (`tail -n +6`).
fn is_option(word: &Word) -> bool {
    let text = word.text.strip_prefix('+').unwrap_or(&word.text);
    text.starts_with('-') || text.chars().all(|c| c.is_ascii_digit())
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

/// The code of the command substitution that is all of `word` (`git ls-files` of `$(git ls-files)`).
pub(crate) fn substitution(word: &Word) -> Option<&str> {
    let (spelled, after) = leading_expansion(word)?;
    let code = spelled
        .strip_prefix("$(")
        .and_then(|c| c.strip_suffix(')'))
        .or_else(|| spelled.strip_prefix('`').and_then(|c| c.strip_suffix('`')));
    code.filter(|_| after.is_empty())
}

/// The expansion `word` starts with, as the line spells it, and what follows it without its quotes:
/// `$(cat d.txt)` and `/.ssh` of `"$(cat d.txt)"/.ssh`. `None` where it starts with none.
fn leading_expansion(word: &Word) -> Option<(&str, String)> {
    let quoted = |c: char| matches!(c, '"' | '\'');
    let text = word.text.trim_start_matches(quoted);
    if !text.starts_with(['$', '`']) {
        return None;
    }
    let (spelled, after) = spelled_expansion(text)?;
    Some((spelled, after.replace(quoted, "")))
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

/// The variable zsh ties `name` to, and whether `name` is the array of the two: `path` and
/// `PATH`, `cdpath` and `CDPATH`.
fn tied(name: &str) -> Option<(&'static str, bool)> {
    match name {
        "path" => Some(("PATH", true)),
        "cdpath" => Some(("CDPATH", true)),
        "PATH" => Some(("path", false)),
        "CDPATH" => Some(("cdpath", false)),
        _ => None,
    }
}

/// Whether `cmd` is a test of the shell's (`[ -d x ]`).
fn is_test(cmd: &SimpleCommand) -> bool {
    matches!(cmd.program().as_str(), "[" | "[[" | "test")
}

/// Whether `text` names an entry of the directory stack: `+N` or `-N`.
fn is_stack_word(text: &str) -> bool {
    text.len() > 1 && text.starts_with(['+', '-']) && text[1..].chars().all(|c| c.is_ascii_digit())
}

/// The entry of a directory stack of `len` entries below the top that `+N` or `-N` names, from
/// the left of what `dirs` lists, where 0 is the folder the shell is in. `None` past the stack.
fn stack_index(text: &str, len: usize) -> Option<usize> {
    let n: usize = text.get(1..)?.parse().ok()?;
    match text.chars().next()? {
        '+' if n <= len => Some(n),
        '-' if n <= len => Some(len - n),
        _ => None,
    }
}

/// Largest sourced script walked, and largest looked at line by line (`nvm.sh` has 150 KB).
const MAX_SOURCED: u64 = 64 * 1024;
const MAX_LARGE: u64 = 1 << 20;

/// Whether `text` is a cluster of short options that holds `letter` (`-c`, `-lc`).
fn is_option_with(text: &str, letter: char) -> bool {
    text.strip_prefix('-')
        .is_some_and(|rest| !rest.starts_with('-') && rest.contains(letter))
}

/// Commands that move this shell, or run code that may: what a function whose body holds one does
/// when called. `builtin cd` and `command cd` reach here as `cd`.
const MOVERS: &[&str] = &[
    "cd", "chdir", "pushd", "popd", "source", ".", "eval", "builtin", "command",
];

/// Whether `cmd` may move the shell where the hook cannot follow: its program word reads as `cd`,
/// another of [`MOVERS`] or a function that may move it, or is a file's text ([`from_a_text`]). A
/// program file (a `/` outside the expansions) cannot move it, a lookup (`$(command -v NAME)`) runs
/// that program or nothing, and one that nothing sets names none.
fn moves_unseen(cmd: &SimpleCommand, parsed: &Parsed, scope: &Scope) -> bool {
    let Some(first) = cmd.words.first().filter(|w| w.dynamic) else {
        return false;
    };
    let moves = |name: &str| {
        let own = parsed.functions.iter().any(|f| f.name() == name);
        let calls = own || scope.called(name).is_some_and(|d| d.moves);
        !name.contains('/') && (calls || MOVERS.contains(&name))
    };
    if let Some(name) = looked_up_name(&first.text) {
        return moves(&name);
    }
    let texts = scope.texts(first);
    match texts.is_empty() {
        true => !spells_a_path(&first.text) && from_a_text(&first.text, scope),
        false => texts.iter().any(|t| moves(&t.text)),
    }
}

/// Whether `text` has a `/` outside its expansions: it names a program file.
fn spells_a_path(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        if rest[..at].contains('/') {
            return true;
        }
        let Some((_, after)) = spelled_expansion(&rest[at..]) else {
            return false;
        };
        rest = after;
    }
    rest.contains('/')
}

/// The program a lookup substitution names, its redirections aside (`$(command -v cygpath &>
/// /dev/null)`), as the parse reads one ([`shell::looked_up`]).
fn looked_up_name(text: &str) -> Option<String> {
    let code = text
        .strip_prefix("$(")
        .and_then(|t| t.strip_suffix(')'))
        .or_else(|| text.strip_prefix('`').and_then(|t| t.strip_suffix('`')))?;
    let mut kept = Vec::new();
    let mut words = code.split_whitespace();
    while let Some(word) = words.next() {
        let op = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        if !op.starts_with(['>', '<']) {
            kept.push(word);
        } else if op.trim_start_matches(['>', '<', '&', '|']).is_empty() {
            // `&> /dev/null`: the file is the next word.
            words.next();
        }
    }
    shell::looked_up(&format!("$({})", kept.join(" ")))
}

/// Whether the shell expands `text`, unquoted, to the files it matches.
pub(crate) fn is_pattern(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// `text` without zsh's qualifiers behind a pattern (`*(N)`); with `D` among them it matches dot
/// names too. Behind a name (`Documents(N)`) both, for the parentheses may be the name's.
fn unqualified(text: &str) -> Vec<String> {
    let whole = || vec![text.to_string()];
    let Some((pattern, qualifiers)) = text.strip_suffix(')').and_then(|t| t.rsplit_once('('))
    else {
        return whole();
    };
    if !crate::localfs::takes_qualifiers(pattern, qualifiers) {
        return whole();
    }
    if !is_pattern(pattern) {
        return vec![text.to_string(), pattern.to_string()];
    }
    let mut found = vec![pattern.to_string()];
    if qualifiers.contains('D') {
        let (dir, name) = pattern.split_at(pattern.rfind('/').map_or(0, |i| i + 1));
        found.push(format!("{dir}.{name}"));
        // A `?` first may be the dot itself.
        if let Some(rest) = name.strip_prefix('?') {
            found.push(format!("{dir}.{rest}"));
        }
    }
    found
}

/// `text` with its brace groups expanded, as the shell does first (`a{b,c{d,e}}`).
pub(crate) fn braces(text: &str) -> Vec<String> {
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
pub(crate) fn landed(text: &str, cwd: Option<&Path>, steps: StepsBack) -> Vec<Landing> {
    if !names_parent(text) {
        return Vec::new();
    }
    let env = |name: &str| std::env::var(name).ok();
    let homes = session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let mut scope = Scope::new(&env, home, None, Path::new("/"), false);
    scope.dir = cwd.map(Path::to_path_buf);
    scope.steps = steps;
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

/// [`matched`] on a line that lets a leading `*`, `?` or `[…]` match a dot name too, where `dots`
/// (`shopt -s dotglob`, `setopt globdots`): `?claude` is `.claude` there.
pub(crate) fn matched_dots(text: &str, cwd: Option<&Path>, dots: bool) -> Vec<PathBuf> {
    matches_within_dots(text, cwd, MAX_ENTRIES, dots).0
}

/// [`matches`] listing at most `limit` directory entries, with whether it listed all there were:
/// `false` when it stopped with entries left unseen. A listing gives names; only the paths that
/// match are looked up.
pub(crate) fn matches_within(text: &str, cwd: Option<&Path>, limit: usize) -> (Vec<PathBuf>, bool) {
    matches_within_dots(text, cwd, limit, false)
}

/// [`matches_within`], with a leading wildcard matching a dot name too where `dots`
/// ([`matched_dots`]).
pub(crate) fn matches_within_dots(
    text: &str,
    cwd: Option<&Path>,
    limit: usize,
    dots: bool,
) -> (Vec<PathBuf>, bool) {
    // Each pattern a form the `glob` crate reads otherwise stands for, the entries shared.
    let mut entries_left = limit;
    let mut found: Vec<PathBuf> = Vec::new();
    let mut complete = true;
    for form in crate::localfs::glob_readings(text, false) {
        let (more, all) = form_matches_within(&form, cwd, &mut entries_left, dots);
        complete &= all;
        // One form lists no path twice; a later one may list those of an earlier one again.
        if found.is_empty() {
            found = more;
            continue;
        }
        let seen: std::collections::HashSet<PathBuf> = found.iter().cloned().collect();
        found.extend(more.into_iter().filter(|path| !seen.contains(path)));
    }
    (found, complete)
}

/// [`matches_within_dots`] of one pattern in the `glob` crate's own reading.
fn form_matches_within(
    text: &str,
    cwd: Option<&Path>,
    entries_left: &mut usize,
    dots: bool,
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
                let dot = name.starts_with('.') == entry_name.starts_with('.');
                // A folder that is named as the part is spelled (`app/[slug]`) is it, too.
                if (dots || dot) && pattern.matches(&entry_name) || entry_name == name {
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
pub(crate) fn native(text: &str) -> Cow<'_, str> {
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
pub(crate) fn spelled(path: &Path) -> String {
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
    is_one_of(
        path,
        &homes.iter().map(|home| folded(home)).collect::<Vec<_>>(),
    )
}

/// [`is_home`], with the homes [`folded`].
fn is_one_of(path: &Path, homes: &[String]) -> bool {
    let text = folded(path);
    let text = text.trim_end_matches('/');
    if homes.iter().any(|home| home.trim_end_matches('/') == text) {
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
    let homes: Vec<String> = homes.iter().map(|home| folded(home)).collect();
    path.ancestors()
        .skip(1)
        .find(|a| is_one_of(a, &homes))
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

    /// Each of `paths` as the system has it: on Windows `/tmp` is the temporary folder, and `/y` a drive.
    fn here<const N: usize>(paths: [&str; N]) -> [String; N] {
        paths.map(|path| absolute(path, None).map_or(path.to_string(), |path| shown(&path)))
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

    /// A relative `cd` also looks in each folder `CDPATH` lists: set as a prefix, a statement or in
    /// the environment. One folder that holds the name is where it goes; two, or a value the hook
    /// cannot read, is a folder it cannot place.
    #[cfg(unix)]
    #[test]
    fn a_cd_looks_in_the_folders_cdpath_lists() {
        let base = std::env::temp_dir().join(format!("sas-cdpath-{}", std::process::id()));
        let (temp, proj, other) = (base.join("temp"), base.join("proj"), base.join("other"));
        for dir in [temp.join("ddir"), proj.join("src"), other.join("src")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let (t, p, o) = (shown(&temp), shown(&proj), shown(&other));
        let env = |_: &str| None;
        let at = |line: &str| -> (Vec<String>, bool) {
            let start = Scope::new(&env, Some(Path::new("/home/u")), None, &proj, false);
            let mut seen = (Vec::new(), false);
            targets_walk(line, start, &mut |cmd, scope| {
                if cmd.program() == "show" {
                    seen = (
                        scope
                            .texts(&cmd.words[1])
                            .into_iter()
                            .map(|t| t.text)
                            .collect(),
                        scope.unplaced_dir(),
                    );
                }
            });
            seen
        };
        let ddir = (vec![format!("{t}/ddir")], false);
        for line in [
            format!("CDPATH={t} cd ddir && show \"$PWD\""),
            format!("export CDPATH={t}; cd ddir && show \"$PWD\""),
            format!("CDPATH={t}; cd ddir; show \"$PWD\""),
            format!("CDPATH={o}:{t} pushd ddir && show \"$PWD\""),
        ] {
            assert_eq!(at(&line), ddir, "{line}");
        }
        // In the folder it is in and in a listed one: either.
        let line = format!("CDPATH={o} cd src && show \"$PWD\"");
        assert!(at(&line).1, "{line}");
        let line = "CDPATH=$(cat p.txt) cd src && show \"$PWD\"";
        assert!(at(line).1, "{line}");
        // Spelled from where it is, or listed nowhere.
        for line in [
            format!("CDPATH={t} cd ./src && show \"$PWD\""),
            format!("CDPATH={o} cd ddir && show \"$PWD\""),
            format!("cd src && CDPATH={t} show \"$PWD\""),
        ] {
            let (texts, unplaced) = at(&line);
            assert!(
                !unplaced && texts.iter().all(|t| t.starts_with(&p)),
                "{line}: {texts:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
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
        assert_eq!(shows(line, &own), here(["/var/t/x", "/y", "/z/w"]));
        // `TMPDIR` that it does not have is `/tmp`, and unset on a pass of its own.
        let none = |_: &str| None;
        assert_eq!(
            shows("show $TMPDIR/x $TMP/y", &none),
            here(["/tmp/x", "/y", "/x", "/y"])
        );
        // `TMP` that it has is its value, and unset on a pass of its own.
        let tmp = |name: &str| (name == "TMP").then(|| "/var/x".to_string());
        assert_eq!(
            shows("show $TMP/y ${TMP:-/z}/w", &tmp),
            here(["/var/x/y", "/var/x/w", "/y", "/z/w"])
        );
        // Claude Code's folder names `TMPDIR` alone.
        let [y, z] = here(["/y", "/z/w"]);
        shell::with_claude_temp(&claude, || {
            assert_eq!(
                shows(line, &own),
                [
                    "/var/t/x".to_string(),
                    y.clone(),
                    z.clone(),
                    format!("{claude}/x"),
                    y.clone(),
                    z.clone(),
                ]
            );
            assert_eq!(
                shows("cd \"$TMPDIR\"/a && show ../x", &own),
                ["/var/t/x".to_string(), format!("{claude}/x")]
            );
            // The line's own value on each pass, and the hook's where Claude Code's is the same
            // folder.
            let given = shows("TMPDIR=/w; show $TMPDIR/x", &own);
            let [w] = here(["/w/x"]);
            assert!(given.iter().all(|path| *path == w), "{given:?}");
            let same = |name: &str| (name == "TMPDIR").then(|| format!("{claude}/"));
            assert_eq!(shows("show $TMPDIR/x", &same), [format!("{claude}/x")]);
            // With `TMP` the hook has, each folder `TMPDIR` names is paired with `TMP` unset too:
            // Claude Code's sandbox may take it away.
            let both = |name: &str| match name {
                "TMPDIR" => Some("/var/t".to_string()),
                "TMP" => Some("/var/x".to_string()),
                _ => None,
            };
            assert_eq!(
                shows("show $TMPDIR/x $TMP/y", &both),
                [
                    "/var/t/x".to_string(),
                    "/var/x/y".to_string(),
                    "/var/t/x".to_string(),
                    y.clone(),
                    format!("{claude}/x"),
                    "/var/x/y".to_string(),
                    format!("{claude}/x"),
                    y.clone(),
                ]
            );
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
        let want: Vec<String> = want.iter().flat_map(|dir| here([dir])).collect();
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
            ("f(x)", "f(x) f"),
            ("~/Documents(N)", "~/Documents(N) ~/Documents"),
            ("~/Documents(#q/)", "~/Documents(#q/) ~/Documents"),
            ("app/(N)", "app/(N) app/"),
            ("app/(auth)", "app/(auth)"),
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
    /// it folds as text. Off unix no program is known as the system's own, so any may make one.
    #[cfg(unix)]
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
        assert_eq!(seen("bash x.sh && rm -rf missing/../b"), [(false, 0)]);
        for line in [
            "ln -s \"$X\" missing && rm -rf missing/../b",
            "ln -s \"$X\" \"$Y\" && rm -rf missing/../b && cd \"$Y\"",
            "set -P; bash x.sh && rm -rf missing/../b",
        ] {
            assert_eq!(seen(line), [(true, 1)], "{line}");
        }
        assert_eq!(seen("ln -s app cur && rm -rf missing/../b"), [(false, 0)]);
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

    /// A copy of a link is a link, but for one a slash follows and for rsync's `-L`, which take what it
    /// leads to. rsync's `-k` does so for a link to a folder only.
    #[cfg(unix)]
    #[test]
    fn a_copy_of_what_a_link_leads_to_makes_none() {
        let dir = std::env::temp_dir().join(format!("sas-copied-links-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::create_dir_all(dir.join("out")).unwrap();
        std::fs::write(dir.join("f"), "x").unwrap();
        std::os::unix::fs::symlink("real", dir.join("l")).unwrap();
        std::os::unix::fs::symlink("f", dir.join("k")).unwrap();
        let env = |_: &str| None;
        let makes = |line: &str| {
            let start = Scope::new(&env, None, None, &dir, true);
            let links = line_links(&shell::parse(line), &start);
            links.anywhere || !links.made.is_empty()
        };
        for line in [
            "cp -a l out/",
            "cp -R l/x l out/",
            "mv l out/",
            "mv l/ out/",
            "rsync -a l out/",
            "rsync -lk k out/",
            "rsync -a --copy-unsafe-links k out/",
            "rsync -aL --no-copy-links k out/",
            "rsync -a -e 'ssh -L 1' k out/",
        ] {
            assert!(makes(line), "{line}");
        }
        for line in [
            "cp -a l/ out/",
            "cp -R l/. out/",
            "rsync -a l/ out/",
            "rsync -aL l out/",
            "rsync -a --copy-links k out/",
        ] {
            assert!(!makes(line), "{line}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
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
        // A link for each path a finder finds, named after it, in a folder that is there: any
        // name in it. Into one that is not there, none.
        let a = temp.join("a");
        let l = links(&format!(
            "find src -name '*.rs' -exec ln -s {{}} {t}/a/ \\;"
        ));
        assert!(
            !l.anywhere && l.made.is_empty() && l.within == [a.clone()],
            "{l:?}"
        );
        let l = links(&format!("find src -exec ln -s {{}} {t}/b/ \\;"));
        assert!(
            !l.anywhere && l.made.is_empty() && l.within.is_empty(),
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
        // fd's other placeholders in a destination: a link of any name in its folder.
        for fill in ["{/}", "{/.}", "{//}", "{.}"] {
            let line = format!("fd -t d -d 1 '^home$' ~/.. -x ln -s {{}} {t}/{fill}");
            let l = links(&line);
            assert!(l.anywhere || l.within.contains(&temp), "{line}: {l:?}");
        }
        for fill in ["{}", "{/}", "{.}"] {
            let l = links(&format!("fd -e rs . src -x ln -s {fill} {t}/a/"));
            assert!(
                !l.anywhere && l.made.is_empty() && l.within == [a.clone()],
                "{l:?}"
            );
        }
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
        // A move of a link the line made, and a link typed code makes at a path it spells, past the
        // brackets and commas of its first argument.
        for line in [
            format!("ln -s ~ {t}/x && mv -fT {t}/x {t}/tl"),
            format!("ln -s ~ {t}/x && mv -fh {t}/x {t}/tl"),
            format!("python3 -c 'import os; os.symlink(\"/h/sub\", \"{t}/tl\")'"),
            format!(
                "python3 -c 'import os; os.symlink(os.path.join(\"/h\", \"a,b\"), \"{t}/tl\")'"
            ),
            format!("node -e 'require(\"fs\").symlinkSync(\"/h/sub\", \"{t}/tl\")'"),
        ] {
            let l = links(&line);
            assert!(
                l.makes && l.made.contains(&temp.join("tl")),
                "{line}: {l:?}"
            );
        }
        // A move of a folder, and code that spells no place for its link, name none.
        for line in [
            format!("mv {t}/a {t}/tl"),
            "python3 -c 'import os; os.symlink(src, dst)'".to_string(),
            format!("python3 -c 'print(\"{t}/tl\")'"),
        ] {
            let l = links(&line);
            assert!(!l.made.contains(&temp.join("tl")), "{line}: {l:?}");
        }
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
        assert!(
            l.made == [temp.join("a/tl")] && l.within.is_empty(),
            "{l:?}"
        );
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
            ..Text::default()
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
            "pushd \"$(get-dir)\" && popd && show",
            "cd \"$(get-dir)\" && pushd \"$(get-dir)\" && popd && show",
        ] {
            targets_walk(line, scope(&env, false), &mut |cmd, scope| {
                if cmd.program() == "show" {
                    inside.push(scope.in_unknown_folder());
                }
            });
        }
        assert_eq!(inside, [true, false, false, false, true]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A loop over spelled-out words that a `cd` goes into is read word by word.
    #[test]
    fn a_loop_over_spelled_out_words_is_read_word_by_word() {
        let env = |_: &str| None;
        // The folder of each `show`, on each pass.
        let dirs = |line: &str| {
            let mut found: Vec<String> = Vec::new();
            walk(
                &shell::parse(line),
                scope(&env, false),
                &mut |cmd, _, scope| {
                    if cmd.program() == "show" {
                        found.push(scope.dir.as_deref().map_or("?".to_string(), shown));
                    }
                },
            );
            found
        };
        let at = |dir: &str| absolute(dir, Some(Path::new("/work/proj"))).unwrap();
        let at = |dir: &str| shown(&at(dir));
        for (line, want) in [
            (
                "for d in a b; do (cd \"$d\" && show); done",
                vec![at("a"), at("b")],
            ),
            (
                "for d in a b; do cd $d; show; cd -; done",
                vec![at("a"), at("b")],
            ),
            ("for d (a b) { (cd $d && show) }", vec![at("a"), at("b")]),
            (
                "for d in a b; do for s in x y; do (cd $d/$s && show); done; done",
                vec![at("a/x"), at("b/x"), at("a/y"), at("b/y")],
            ),
            // One pass: a loop that leaves its folder, words that are not spelled out, no `cd` into
            // one, too many, and a line that may not run as it is spelled.
            (
                "for d in a b; do cd $d; show; done",
                vec!["?".to_string(), "?".to_string()],
            ),
            // Its second round starts where the first one ended, and what follows goes on from there.
            ("for d in a b; do show; cd c; done", vec![at("."), at("c")]),
            (
                "while x; do show; cd c; done; show",
                vec![at("."), at("c"), at("c")],
            ),
            ("until x; do show; (cd c; y); done", vec![at(".")]),
            (
                "(for d in a b; do show; cd c; done); show",
                vec![at("."), at("c"), at(".")],
            ),
            (
                "for d in $(x y); do show; cd c; done",
                vec![at("."), at("c")],
            ),
            (
                "while (x); do show; (cd c); cd c; done",
                vec![at("."), at("c")],
            ),
            (
                "for d in a $X; do (cd $d; show); done",
                vec!["?".to_string()],
            ),
            ("for d in a b; do show $d; done", vec![at(".")]),
            (
                "for d in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do (cd $d; show); done",
                vec!["?".to_string()],
            ),
            (
                // Where it is defined, and where it is called.
                "f() { for d in a b; do (cd $d; show); done; }; f",
                vec!["?".to_string(), "?".to_string()],
            ),
        ] {
            assert_eq!(dirs(line), want, "{line}");
        }
    }

    /// A link made after a delete counts against it on no pass [`walk`] makes over the line: each has a
    /// number of its own ([`Scope::pass`]), by which a visitor starts what it has seen over. A line
    /// that reads the temporary folder's variables, and one with a loop read word by word.
    #[test]
    fn a_link_made_after_a_delete_counts_on_no_pass_over_the_line() {
        let env = |_: &str| None;
        for (line, passes) in [
            ("rm -rf \"$TMPDIR\"/new/*; ln -s ~ \"$TMPDIR\"/new", 1),
            (
                "for d in a b; do cd \"$TMPDIR/$d\" && rm -rf ./* && cd -; done; ln -s ~ \"$TMPDIR\"/b",
                2,
            ),
        ] {
            let parsed = shell::parse(line);
            let mut links = LinksByThen::new(&parsed, &scope(&env, false), true);
            let (mut pass, mut seen) = (0, Vec::new());
            walk(&parsed, scope(&env, false), &mut |cmd, streams, scope| {
                if scope.pass() != pass {
                    pass = scope.pass();
                    links.restart();
                }
                links.reach(streams);
                if cmd.program() == "rm" {
                    // As a guard reads them: a pass for another temporary folder follows.
                    assert!(cmd.words.iter().all(|word| !scope.texts(word).is_empty()));
                    seen.push(links.now().makes);
                }
            });
            assert!(seen.len() >= passes, "{line}: {seen:?}");
            assert!(!seen.contains(&true), "{line}: {seen:?}");
        }
    }

    /// Where the links of an `ln` lead, as far as the line spells it.
    #[test]
    fn a_link_leads_where_the_line_says() {
        let env = |_: &str| None;
        let leads = |line: &str, link: &str| {
            let links = line_links(&shell::parse(line), &scope(&env, false));
            let link = absolute(link, Some(Path::new("/work/proj"))).unwrap();
            links.leads_of(&link)
        };
        let at = |paths: &[&str]| {
            let paths = paths
                .iter()
                .map(|p| rooted(p, Some(Path::new("/work/proj"))).unwrap());
            Some(paths.collect::<Vec<PathBuf>>())
        };
        assert_eq!(leads("ln -sfn app current", "current"), at(&["app"]));
        assert_eq!(leads("ln -s /x/y l", "l"), at(&["/x/y"]));
        assert_eq!(
            leads("ln -s ../a out/l", "out/l"),
            at(&["out/../a", "../a"])
        );
        assert_eq!(leads("ln -s a b links/", "links/b"), at(&["b"]));
        assert_eq!(leads("D=app; ln -s $D l", "l"), at(&["app"]));
        for line in [
            "ln -s $X l",
            "ln -s \"$(cat d.txt)\" l",
            "ln -s app l; ln -s $X l",
            "ln -s app l; tar -xf x.tar",
            "ln -s * l",
        ] {
            assert_eq!(leads(line, "l"), None, "{line}");
        }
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
            "command -v gsed || command -v sed",
            "npm root -g",
            "npm prefix",
            "mktemp -d; pwd",
        ] {
            assert_eq!(known_source(code), Some(KnownSource::Names), "{code}");
        }
        for code in [
            "find . -name node_modules -prune",
            "find . -name '__pycache__' -type d",
            "find app site -type d \\( -name dist -o -name out \\)",
            "find . -name '*.log' -mtime +7 2>/dev/null | sort | head -20",
            "find . -name .git -prune -o -name '*.bak' -print",
            "ls -dt releases/* | tail -n +6",
            "ls -1t | grep -v keep | tail -n +3",
            "ls -d build-*",
            "grep -rl foo src",
            "grep -rl --include=*.ts foo app site | sort",
        ] {
            assert_eq!(known_source(code), Some(KnownSource::Listed), "{code}");
        }
        for code in [
            "npm config get cache",
            "which node",
            "yarn cache dir",
            "pnpm store path",
            "pip cache dir",
            "go env GOCACHE",
            "go env GOMODCACHE",
            "poetry env info -p",
            "brew --cache",
            "cargo metadata --format-version 1 --no-deps | jq -r .target_directory",
        ] {
            assert_eq!(known_source(code), Some(KnownSource::Own), "{code}");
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
            "find ~ -maxdepth 1",
            "find / -name x",
            "find ~/.ssh -name 'id_*'",
            "find ~/Documents",
            "find . -name '*.txt' -exec cat {} +",
            "find . -printf .ssh",
            "find -L . -name x",
            "find \"$X\" -name x",
            "find \"$(cat d.txt)\" -name x",
            "find . -name x | cut -d/ -f1",
            "find . -name x | xargs cat",
            "find . -name x; cat d.txt",
            "ls -d ~/*",
            "ls ~",
            "ls -l",
            "ls | grep x d.txt",
            "ls | grep -o x",
            "grep -l x *",
            "grep -r x src",
            "grep -rl x ~",
            "grep -rlf d.txt src",
            "ls; head -1 < d.txt",
            "GOCACHE=~/Documents go env GOCACHE",
            "npm config get userconfig",
            "go env GOROOT",
            "cargo metadata | jq -r '.packages[0].name'",
            "jq -r .target_directory f.json",
            "./find . -name x",
            "~/bin/ls",
            "/tmp/mktemp -d",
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

    #[cfg(unix)]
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
                ..Text::default()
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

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
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, Parsed, SimpleCommand, Step, Streams, Word};
use crate::gates::bash::dynamic_script;
use crate::gates::secretpath;
use crate::gates::tamper::TEMP_ROOTS;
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
    /// it only where the line could make a link ([`Scope::unplaced`], [`may_make_links`]).
    pub(crate) fn unplaced(&self, dir: Option<&Path>) -> Option<PathBuf> {
        let text = match self.pattern {
            true => literal_part(&self.text),
            false => self.text.as_str(),
        };
        if !names_parent(text) {
            return None;
        }
        let rest = self.text[text.len()..].trim_start_matches('/');
        match crate::localfs::landing(&rooted(text, dir)?) {
            Landing::Unknown { tail } if rest.is_empty() => Some(tail),
            Landing::Unknown { tail } => Some(tail.join(rest)),
            _ => None,
        }
    }

    /// The first part of it, for a command running in `dir`, that is not there now when the path
    /// goes on through it: a name after it, or a `/` behind it, which takes a link there to where
    /// it points. In a pattern only the parts before its first wildcard are looked up, and the
    /// pattern goes on past them. `None` when they are all there, or only the last one is not.
    pub(crate) fn missing_part(&self, dir: Option<&Path>) -> Option<PathBuf> {
        let literal = match self.pattern {
            true => literal_part(&self.text),
            false => self.text.as_str(),
        };
        let goes_on = literal.len() < self.text.len() || self.text.ends_with('/');
        let readings = match literal {
            "" => dir.map(|dir| vec![dir.to_path_buf()]).unwrap_or_default(),
            _ => readings(literal, dir),
        };
        readings.iter().find_map(|path| {
            let (part, last) = first_missing(path)?;
            (!last || goes_on).then_some(part)
        })
    }
}

/// The first part of the absolute `path` that is not there (or cannot be looked up), and whether
/// it is the last part.
fn first_missing(path: &Path) -> Option<(PathBuf, bool)> {
    let mut at = PathBuf::new();
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        if matches!(part, Component::Normal(_)) && crate::localfs::symlink_metadata(&at).is_err() {
            return Some((at, parts.peek().is_none()));
        }
    }
    None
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
    /// The directory it runs in; `None` when that cannot be known.
    pub(crate) dir: Option<PathBuf>,
    /// Where `cd -` goes.
    left: Option<PathBuf>,
    /// Where `popd` goes, the next one last.
    pushed: Vec<Option<PathBuf>>,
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
    /// [`walk`] sets it for the line; elsewhere it stays on.
    links_may: bool,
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
            left: None,
            pushed: Vec::new(),
            variables: home.into_iter().map(|v| ("HOME".into(), v)).collect(),
            prefix: Vec::new(),
            exports: false,
            tested: HashSet::new(),
            open: part,
            links_may: true,
        }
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
            true => unqualified(part).iter().flat_map(|p| braces(p)).collect(),
            false => vec![part.to_string()],
        };
        let texts = spelled.iter().flat_map(|text| self.expanded(word, text));
        texts.take(MAX_TEXTS).collect()
    }

    /// The paths `word` names; none when that cannot be known.
    pub(crate) fn paths(&self, word: &Word) -> Vec<PathBuf> {
        let dir = self.dir.as_deref();
        self.texts(word).iter().flat_map(|t| t.paths(dir)).collect()
    }

    /// Where the texts `word` stands for land when a `..` in them follows a link or a part that
    /// is not there ([`crate::localfs::landing`]): the places their spelling hides. A text with no
    /// `..` is not looked up, and one whose `..` follows folders gives nothing.
    pub(crate) fn landings(&self, word: &Word) -> Vec<Landing> {
        if !word.dynamic && !names_parent(&word.text) {
            return Vec::new();
        }
        let dir = self.dir.as_deref();
        let texts = self.texts(word);
        let rooted = texts.iter().filter_map(|t| rooted(&t.text, dir));
        let kept = |landing: &Landing| match landing {
            Landing::Plain => false,
            Landing::Moved(_) => true,
            Landing::Unknown { .. } => self.links_may,
        };
        rooted
            .map(|path| crate::localfs::landing(&path))
            .filter(kept)
            .collect()
    }

    /// [`Text::unplaced`] of `text` where the line could make a link there
    /// ([`may_make_links`]); else `None`, and its `..` folds as text.
    pub(crate) fn unplaced(&self, text: &Text) -> Option<PathBuf> {
        self.links_may
            .then(|| text.unplaced(self.dir.as_deref()))
            .flatten()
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

    /// What the hook can know of a command substitution: `pwd` and `git rev-parse
    /// --show-toplevel`.
    fn substitution(&self, code: &str) -> Option<Vec<Text>> {
        let mut words: Vec<&str> = code.split_whitespace().collect();
        if words.last() == Some(&"2>/dev/null") {
            words.pop();
        }
        let path = match words.as_slice() {
            ["pwd"] | ["pwd", "-P" | "-L"] => self.dir.as_ref()?,
            ["git", "rev-parse", "--show-toplevel"] => self.root.as_ref()?,
            _ => return None,
        };
        Some(vec![Text::of(&spelled(path))])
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
            "PWD" => return path(&self.dir),
            "OLDPWD" => return path(&self.left),
            _ if SHELL_SET.contains(&name) => return Value::Unknown,
            _ => {}
        }
        let value = (self.env)(name).filter(|v| !v.is_empty());
        match (value, shell::TEMP_VARS.contains(&name)) {
            (Some(value), true) => Value::Set(vec![Text::of(&spelled(Path::new(&value)))]),
            (Some(value), false) => Value::Set(vec![Text::of(&value)]),
            // Claude Code sets it for the commands it runs, not for its hooks.
            (None, true) => Value::Set(vec![Text::of(shell::TEMP_DIR)]),
            (None, false) => Value::Unset,
        }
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
                let back = self.pushed.pop().flatten();
                self.left = std::mem::replace(&mut self.dir, back);
            }
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                let flagged = |w: &Word| w.text.starts_with('-') && w.text.contains('x');
                let export = program == "export" || args.iter().any(flagged);
                for word in args {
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
    /// stepping back over what the line names; with `-P`, over where links lead.
    fn go(&mut self, args: &[Word], push: bool) {
        let mut targets = args
            .iter()
            .filter(|w| !matches!(w.text.as_str(), "-P" | "-L" | "-e" | "-@" | "-q" | "--"));
        let physical = args
            .iter()
            .rev()
            .find(|w| matches!(w.text.as_str(), "-P" | "-L"))
            .is_some_and(|w| w.text == "-P");
        let home = || match self.value("HOME") {
            Value::Set(texts) => texts.first().map(|t| PathBuf::from(&t.text)),
            _ => None,
        };
        let to = match (targets.next(), targets.next()) {
            (None, _) if push => self.pushed.pop().flatten(),
            (None, _) => home(),
            (Some(word), None) if word.text == "-" => self.left.clone(),
            (Some(word), None) => match &self.texts(word)[..] {
                // `cd $D` with no `D` is `cd`; `cd "$D"` stays where it is.
                [text] if text.text.is_empty() && word.splits => home(),
                [text] if text.text.is_empty() => self.dir.clone(),
                [text] if text.pattern => text.paths(self.dir.as_deref()).into_iter().next(),
                [text] if physical => physical_dir(&text.text, self.dir.as_deref()),
                // Without `-P`, `..` steps back over the directory as the line spells it (`$PWD`).
                [text] => absolute(&text.text, self.dir.as_deref()),
                _ => None,
            },
            _ => None,
        };
        if push {
            self.pushed.push(self.dir.clone());
        }
        self.left = std::mem::replace(&mut self.dir, to);
    }
}

/// Whether the line `parsed`, whose start sees `start`, makes a link a path may go through: `ln`,
/// or `cp`, `mv`, `rsync` or `ditto` with a source that is a link now, which it copies or moves as
/// one.
pub(crate) fn makes_links(parsed: &Parsed, start: &Scope) -> bool {
    let mut made = false;
    walk(parsed, start.clone(), &mut |cmd, _, scope| {
        made = made || link_maker(cmd, scope);
    });
    made
}

/// Whether `cmd`, run with `scope`, makes a link ([`makes_links`]).
fn link_maker(cmd: &SimpleCommand, scope: &Scope) -> bool {
    let words = match cmd.program().as_str() {
        "busybox" | "toybox" => cmd.words.get(1..).unwrap_or_default(),
        _ => &cmd.words[..],
    };
    let Some((first, args)) = words.split_first() else {
        return false;
    };
    match shell::base_name(&first.text).as_str() {
        "ln" | "gln" => true,
        "cp" | "gcp" | "mv" | "gmv" | "rsync" | "ditto" => {
            let operands: Vec<&Word> = args.iter().filter(|w| !w.text.starts_with('-')).collect();
            // With a target directory flag every operand is a source; else all but the last.
            let to_dir = args
                .iter()
                .any(|w| w.text == "-t" || w.text.starts_with("--target-directory"));
            let sources = match operands.split_last() {
                Some((_, sources)) if !to_dir => sources,
                _ => &operands[..],
            };
            let is_link = |path: &PathBuf| {
                crate::localfs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
            };
            sources
                .iter()
                .any(|word| scope.paths(word).iter().any(is_link))
        }
        _ => false,
    }
}

/// Take the line `parsed` in the order it runs: `visit` gets each command, and what it reads and
/// writes, with what it sees. Returns what the line's end sees.
pub(crate) fn walk<'a>(
    parsed: &Parsed,
    start: Scope<'a>,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &Scope<'a>),
) -> Scope<'a> {
    let mut scripts = MAX_SCRIPTS;
    let mut start = start;
    start.links_may = may_make_links(parsed);
    walk_at(parsed, start, 0, &mut scripts, visit)
}

/// Commands that never make a link, whatever they are given.
const NEVER_LINKS: &[&str] = &[
    "mkdir", "touch", "cd", "pushd", "popd", "echo", "printf", "cat", "ls", "rm", "rmdir", "test",
    "[", "true", "false", ":", "pwd", "export", "set", "unset",
];

/// Whether a command of the line `parsed` could make a link: any but those that never do
/// ([`NEVER_LINKS`]). A script, an interpreter, a package manager or a build tool may, as `ln` and
/// the copies [`makes_links`] sees do; so may a script the parse does not see into.
pub(crate) fn may_make_links(parsed: &Parsed) -> bool {
    !parsed.opaque_shell_scripts.is_empty()
        || parsed.commands.iter().any(|cmd| {
            let program = cmd.program();
            !program.is_empty() && !NEVER_LINKS.contains(&program.as_str())
        })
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
                visit(cmd, parsed.streams_of(*at), &scope);
                // `sh -c "rm -rf $D"`: this shell makes the text that one runs.
                if let Some(text) = dynamic_script(cmd) {
                    let process = cmd.program() != "eval";
                    walk_script(&text, &scope, process, depth, scripts, visit);
                }
                scope.after(cmd);
            }
            // `sh <<< "rm -rf $D"`, `watch "…"`, `echo '…' | sh`.
            Step::Script(at) => {
                if let Some(text) = parsed.opaque_shell_scripts.get(*at) {
                    walk_script(text, &scope, true, depth, scripts, visit);
                }
            }
        }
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
        let inner = scope.inner(process);
        walk_at(&shell::parse(&code), inner, depth + 1, scripts, visit);
    }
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
/// first command sees them. `None` where the text names the place itself, and when it holds another
/// expansion or stands for several paths, which the hook cannot place.
pub(crate) fn landed(text: &str, cwd: Option<&Path>) -> Option<Landing> {
    if !names_parent(text) {
        return None;
    }
    let env = |name: &str| std::env::var(name).ok();
    let homes = session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let mut scope = Scope::new(&env, home, None, Path::new("/"), false);
    scope.dir = cwd.map(Path::to_path_buf);
    match <[Landing; 1]>::try_from(scope.landings(&Word::spelled(text))) {
        Ok([only]) => Some(only),
        Err(_) => None,
    }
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
    match crate::localfs::landing(&path) {
        Landing::Moved(real) if real != folded => vec![folded, real],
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
fn names_parent(text: &str) -> bool {
    text.split(['/', '\\']).any(|part| part == "..")
}

/// [`absolute`] as `cd -P` takes it: each `..` from where the part before it leads; `None` where
/// that is not known ([`Landing::Unknown`]), as for a directory the hook cannot place.
fn physical_dir(text: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let path = rooted(text, cwd)?;
    match crate::localfs::landing(&path) {
        Landing::Moved(real) => Some(real),
        Landing::Plain => Some(lexical(&path)),
        Landing::Unknown { .. } => None,
    }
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

/// The existing paths the unquoted pattern `text` matches for a command running in `cwd`. As in
/// the shell, a name's leading dot matches only a dot; `**` is one directory or none. At most
/// [`MAX_ENTRIES`] directory entries are listed ([`matches_within`]).
pub(crate) fn matches(text: &str, cwd: Option<&Path>) -> Vec<PathBuf> {
    matches_within(text, cwd, MAX_ENTRIES).0
}

/// [`matches`] listing at most `limit` directory entries, with whether it listed all there were:
/// `false` when it stopped with entries left unseen. A listing gives names; only the paths that
/// match are looked up.
pub(crate) fn matches_within(text: &str, cwd: Option<&Path>, limit: usize) -> (Vec<PathBuf>, bool) {
    let text = native(text);
    let path = Path::new(text.as_ref());
    let mut found = match (path.has_root(), cwd) {
        (true, _) => vec![PathBuf::new()],
        (false, Some(cwd)) => vec![cwd.to_path_buf()],
        (false, None) => return (Vec::new(), true),
    };
    let mut entries_left = limit;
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
                    .filter_map(|p| crate::localfs::landing(&p.join("..")).into_moved())
                    .collect();
                for p in &mut found {
                    p.pop();
                }
                for real in moved {
                    if !found.contains(&real) {
                        found.push(real);
                    }
                }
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
                entries_left = left;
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
        assert_shows("show $BASE/x ${TMPDIR}/x", &["/srv/it's/x", "/tmp/x"]);
        assert_shows("show $(cat list) $1 \"$@\" $RANDOM", &["?", "?", "?", "?"]);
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
            &["?", "/work/proj"],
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
        assert_shows("export HOME=$(mktemp -d); show ~/x", &["?"]);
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
        assert_runs_in("cd $(mktemp -d) && show", &["?"]);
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
        // `cd` is logical in the shell, and physical with `-P`.
        let env = |_: &str| None;
        let mut seen = Vec::new();
        let line = format!("cd {t}/link/.. && show; cd -P {t}/link/.. && show");
        targets_walk(&line, scope(&env, false), &mut |cmd, scope| {
            if cmd.program() == "show" {
                seen.push(scope.dir.as_deref().map_or("?".to_string(), shown));
            }
        });
        assert_eq!(seen, [t.clone(), shown(&real_home)]);
        // `cd -P` through a name that is not there yet goes where the hook cannot place.
        let mut seen = Vec::new();
        let line = format!("cd -P {t}/missing/.. && show");
        targets_walk(&line, scope(&env, false), &mut |cmd, scope| {
            if cmd.program() == "show" {
                seen.push(scope.dir.as_deref().map_or("?".to_string(), shown));
            }
        });
        assert_eq!(seen, ["?"]);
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
                    seen.push((scope.unplaced(&text).is_some(), landings.len()));
                }
            });
            seen
        };
        assert_eq!(seen("rm -rf missing/../b"), [(false, 0)]);
        assert_eq!(seen("bash x.sh && rm -rf missing/../b"), [(true, 1)]);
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
            text.unplaced(Some(&temp)).map(|p| shown(&p))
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

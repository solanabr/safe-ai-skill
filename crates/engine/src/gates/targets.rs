//! Shell words as filesystem paths, for the gates that judge where a command writes, reads or
//! deletes ([`crate::gates::sshdir`], [`crate::gates::history`], [`crate::gates::wipe`]).
//!
//! A word is expanded as the agent's shell would, as far as the hook can know it: a leading `~`
//! or `~user`, a variable the line assigns earlier ([`shell::same_line_assignments`]) or the
//! hook's own environment holds, the `${V:-w}` family, `$(pwd)` and
//! `$(git rev-parse --show-toplevel)`. What it cannot know (another command substitution, a
//! positional, loop or `read` variable, `${V:?}`) leaves the word [`Expanded::Unknown`]. A named
//! variable nothing sets reads as empty, as in the shell, and the expansion lists it. Relative
//! paths join the directory the command runs in (`cd` and `pushd` targets followed in order), and
//! `.` and `..` fold lexically.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, SimpleCommand, Word};

/// Variables the shell sets itself: never empty, but their value is not the hook's to know.
const SHELL_SET: &[&str] = &[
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
    "OLDPWD",
    "REPLY",
    "OPTARG",
    "OPTIND",
    "PIPESTATUS",
    "BASH_SOURCE",
    "FUNCNAME",
    "BASH_REMATCH",
    "COLUMNS",
    "LINES",
];

/// Most nested `${…:-…}` defaults followed.
const MAX_DEPTH: usize = 8;

/// How a word expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expanded {
    /// The text, and the variables that read as empty because nothing sets them.
    Known { text: String, empty: Vec<String> },
    /// Something in it cannot be known before the command runs.
    Unknown,
}

/// A variable's value as the hook can know it.
enum Value {
    Set(String),
    /// Unset or assigned nothing: the name reads as empty.
    Empty,
    Unknown,
}

/// What one command line binds, and the environment the hook sees.
pub(crate) struct Scope<'a> {
    env: &'a dyn Fn(&str) -> Option<String>,
    /// Values the line assigns as statements, earlier references expanded.
    known: HashMap<String, String>,
    /// Every name the line binds in any way (assignments whose value is unknown, loop and
    /// `read` variables, `local`/`export` names).
    bound: HashSet<String>,
    home: Option<PathBuf>,
    root: Option<PathBuf>,
}

impl<'a> Scope<'a> {
    /// The scope of `command`, with `env` the hook's environment, `home` the home `~` means
    /// and `root` the project root `$(git rev-parse --show-toplevel)` means.
    pub(crate) fn new(
        command: &str,
        env: &'a dyn Fn(&str) -> Option<String>,
        home: Option<PathBuf>,
        root: Option<PathBuf>,
    ) -> Self {
        Scope {
            env,
            known: shell::same_line_assignments(command).into_iter().collect(),
            bound: bound_names(command),
            home,
            root,
        }
    }

    /// `word` expanded as the shell would, in a command running in `cwd` (`None`: unknown).
    pub(crate) fn expand(&self, word: &Word, cwd: Option<&Path>) -> Expanded {
        self.expand_text(&word.text, word.dynamic, cwd)
    }

    /// [`Scope::expand`] of raw `text`; `dynamic` says whether it holds expansions at all.
    pub(crate) fn expand_text(&self, text: &str, dynamic: bool, cwd: Option<&Path>) -> Expanded {
        let mut empty = Vec::new();
        let tilde = match self.tilde(text, cwd) {
            Ok(t) => t,
            Err(()) => return Expanded::Unknown,
        };
        let (head, rest) = tilde.unwrap_or((String::new(), text));
        if !dynamic {
            return Expanded::Known {
                text: format!("{head}{rest}"),
                empty,
            };
        }
        match self.vars(rest, cwd, &mut empty, 0) {
            Some(body) => Expanded::Known {
                text: format!("{head}{body}"),
                empty,
            },
            None => Expanded::Unknown,
        }
    }

    /// The absolute, lexically folded path `word` names in a command running in `cwd`, and the
    /// variables that read as empty in it. `None` when it cannot be known, is empty, or is
    /// relative to an unknown directory.
    pub(crate) fn path(&self, word: &Word, cwd: Option<&Path>) -> Option<(PathBuf, Vec<String>)> {
        match self.expand(word, cwd) {
            Expanded::Known { text, empty } => absolute(&text, cwd).map(|p| (p, empty)),
            Expanded::Unknown => None,
        }
    }

    /// The directory a command runs in after `cmd`, when `cmd` changes it (`cd`, `pushd`,
    /// `popd`): `Some(None)` when the new directory cannot be known, `None` when `cmd` does not
    /// change it.
    pub(crate) fn after_cd(
        &self,
        cmd: &SimpleCommand,
        cwd: Option<&Path>,
    ) -> Option<Option<PathBuf>> {
        let program = cmd.program();
        if program == "popd" {
            return Some(None);
        }
        if !matches!(program.as_str(), "cd" | "pushd" | "chdir") {
            return None;
        }
        let args: Vec<&Word> = cmd
            .words
            .iter()
            .skip(1)
            .filter(|w| !matches!(w.text.as_str(), "-P" | "-L" | "-e" | "-@" | "--"))
            .collect();
        let Some(target) = args.first() else {
            return Some(self.home.clone());
        };
        if target.text == "-" || args.len() > 1 {
            return Some(None);
        }
        Some(match self.expand(target, cwd) {
            Expanded::Known { text, .. } if text.is_empty() => self.home.clone(),
            Expanded::Known { text, .. } => absolute(&text, cwd),
            Expanded::Unknown => None,
        })
    }

    /// A leading `~`, `~user`, `~+` expanded: `Ok(Some((head, rest)))`, `Ok(None)` when the
    /// text does not start with one, `Err` when it cannot be known.
    fn tilde<'t>(
        &self,
        text: &'t str,
        cwd: Option<&Path>,
    ) -> Result<Option<(String, &'t str)>, ()> {
        let Some(after) = text.strip_prefix('~') else {
            return Ok(None);
        };
        let end = after.find('/').unwrap_or(after.len());
        let (user, rest) = after.split_at(end);
        let head = match user {
            "" => self
                .home
                .as_ref()
                .map(|h| h.to_string_lossy().into_owned())
                .ok_or(())?,
            "+" => cwd.map(|c| c.to_string_lossy().into_owned()).ok_or(())?,
            u if u
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) =>
            {
                other_home(u)
            }
            _ => return Ok(None),
        };
        Ok(Some((head, rest)))
    }

    /// `text` with `$NAME`, `${…}`, `$(…)` and backtick substitutions expanded; `None` when one
    /// cannot be known.
    fn vars(
        &self,
        text: &str,
        cwd: Option<&Path>,
        empty: &mut Vec<String>,
        depth: usize,
    ) -> Option<String> {
        if depth > MAX_DEPTH {
            return None;
        }
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '`' {
                let end = chars[i + 1..].iter().position(|&c| c == '`')? + i + 1;
                let inner: String = chars[i + 1..end].iter().collect();
                out.push_str(&self.substitution(&inner, cwd)?);
                i = end + 1;
                continue;
            }
            if c != '$' {
                out.push(c);
                i += 1;
                continue;
            }
            match chars.get(i + 1) {
                Some('{') => {
                    let end = matching(&chars, i + 1, '{', '}')?;
                    let inner: String = chars[i + 2..end].iter().collect();
                    out.push_str(&self.braced(&inner, cwd, empty, depth)?);
                    i = end + 1;
                }
                Some('(') => {
                    if chars.get(i + 2) == Some(&'(') {
                        return None;
                    }
                    let end = matching(&chars, i + 1, '(', ')')?;
                    let inner: String = chars[i + 2..end].iter().collect();
                    out.push_str(&self.substitution(&inner, cwd)?);
                    i = end + 1;
                }
                Some(n) if n.is_ascii_alphabetic() || *n == '_' => {
                    let mut j = i + 1;
                    while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                        j += 1;
                    }
                    let name: String = chars[i + 1..j].iter().collect();
                    match self.value(&name, cwd) {
                        Value::Set(v) => out.push_str(&v),
                        Value::Empty => empty.push(name),
                        Value::Unknown => return None,
                    }
                    i = j;
                }
                Some(n) if n.is_ascii_digit() || "@*#?-$!'\"".contains(*n) => return None,
                _ => {
                    out.push('$');
                    i += 1;
                }
            }
        }
        Some(out)
    }

    /// The value of `${inner}` (`NAME`, `NAME:-word`, `NAME:?msg`, …).
    fn braced(
        &self,
        inner: &str,
        cwd: Option<&Path>,
        empty: &mut Vec<String>,
        depth: usize,
    ) -> Option<String> {
        let name_len = inner
            .char_indices()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
            .map_or(inner.len(), |(i, _)| i);
        let name = &inner[..name_len];
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let op = &inner[name_len..];
        let value = self.value(name, cwd);
        let (colon, rest) = match op.strip_prefix(':') {
            Some(r) => (true, r),
            None => (false, op),
        };
        let usable = |v: &Value| match v {
            Value::Set(s) => !colon || !s.is_empty(),
            _ => false,
        };
        match rest.chars().next() {
            None if !colon => match value {
                Value::Set(v) => Some(v),
                Value::Empty => {
                    empty.push(name.to_string());
                    Some(String::new())
                }
                Value::Unknown => None,
            },
            Some('-' | '=') => match value {
                Value::Unknown => None,
                v if usable(&v) => match v {
                    Value::Set(s) => Some(s),
                    _ => None,
                },
                _ => self.vars(&rest[1..], cwd, empty, depth + 1),
            },
            // `${V:?}` stops the command when V is unset or empty: never empty here.
            Some('?') => match value {
                Value::Set(s) if !colon || !s.is_empty() => Some(s),
                _ => None,
            },
            Some('+') => match value {
                Value::Unknown => None,
                v if usable(&v) => self.vars(&rest[1..], cwd, empty, depth + 1),
                _ => Some(String::new()),
            },
            _ => None,
        }
    }

    /// The output of a command substitution the hook can know: `pwd` and
    /// `git rev-parse --show-toplevel`.
    fn substitution(&self, inner: &str, cwd: Option<&Path>) -> Option<String> {
        let words: Vec<&str> = inner.split_whitespace().collect();
        match words.as_slice() {
            ["pwd"] | ["pwd", "-P" | "-L"] => cwd.map(|c| c.to_string_lossy().into_owned()),
            ["git", "rev-parse", "--show-toplevel"] => {
                self.root.as_ref().map(|r| r.to_string_lossy().into_owned())
            }
            _ => None,
        }
    }

    fn value(&self, name: &str, cwd: Option<&Path>) -> Value {
        if let Some(v) = self.known.get(name) {
            if v.is_empty() {
                return Value::Empty;
            }
            // An assignment expands a leading `~` when it is made (`D=~/x`).
            return match self.tilde(v, cwd) {
                Ok(Some((head, rest))) => Value::Set(format!("{head}{rest}")),
                Ok(None) => Value::Set(v.clone()),
                Err(()) => Value::Unknown,
            };
        }
        if self.bound.contains(name) || SHELL_SET.contains(&name) {
            return Value::Unknown;
        }
        match name {
            "PWD" => cwd.map_or(Value::Unknown, |c| {
                Value::Set(c.to_string_lossy().into_owned())
            }),
            "HOME" => self.home.as_ref().map_or(Value::Empty, |h| {
                Value::Set(h.to_string_lossy().into_owned())
            }),
            _ => match (self.env)(name) {
                Some(v) if !v.is_empty() => Value::Set(v),
                _ => Value::Empty,
            },
        }
    }
}

/// The index of the `close` that matches the `open` at `start`.
fn matching(chars: &[char], start: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &c) in chars.iter().enumerate().skip(start) {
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

/// The names `command` binds without a value the hook can know: assignments (`d=$(mktemp -d)`,
/// `export d=…`, prefix assignments), `for`/`select` variables, `read`, `mapfile`, `getopts`
/// targets and `local`/`declare` names. A rough token scan: binding a name the shell would not
/// only makes the name unknown.
fn bound_names(command: &str) -> HashSet<String> {
    let tokens: Vec<&str> = command
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
        .filter(|t| !t.is_empty())
        .collect();
    let is_name = |t: &str| {
        let mut chars = t.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut out = HashSet::new();
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i];
        if let Some((name, _)) = t.split_once('=') {
            let name = name.trim_end_matches('+');
            let name = name.split('[').next().unwrap_or(name);
            if is_name(name) {
                out.insert(name.to_string());
            }
        }
        match t {
            "for" | "select" => {
                if let Some(n) = tokens.get(i + 1).filter(|n| is_name(n)) {
                    out.insert((*n).to_string());
                }
            }
            "read" | "readarray" | "mapfile" | "local" | "declare" | "typeset" | "export"
            | "readonly" | "getopts" => {
                let mut j = i + 1;
                while let Some(n) = tokens.get(j) {
                    if matches!(*n, "do" | "then" | "done" | "<" | ">" | "<<<") {
                        break;
                    }
                    let n = n.split('=').next().unwrap_or(n);
                    if is_name(n) {
                        out.insert(n.to_string());
                    }
                    j += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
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

/// `text` made absolute against `cwd` and folded; `None` for an empty text or a relative one
/// with no known `cwd`.
pub(crate) fn absolute(text: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    if text.is_empty() {
        return None;
    }
    let path = Path::new(text);
    if path.has_root() {
        return Some(lexical(path));
    }
    cwd.map(|c| lexical(&c.join(path)))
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

/// The home directories of this session: `$HOME` as given and resolved.
pub(crate) fn session_homes() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home = PathBuf::from(home);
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
    path.to_string_lossy().replace('\\', "/").to_lowercase()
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
        ["home" | "users", user] => !user.is_empty(),
        [drive, "users", user] => drive.ends_with(':') && !user.is_empty(),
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

    fn word(text: &str) -> Word {
        Word {
            text: text.to_string(),
            dynamic: text.contains(['$', '`']),
            splits: false,
            quoted: false,
        }
    }

    fn scope<'a>(command: &str, env: &'a dyn Fn(&str) -> Option<String>) -> Scope<'a> {
        Scope::new(
            command,
            env,
            Some(PathBuf::from("/home/u")),
            Some(PathBuf::from("/work/proj")),
        )
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn path_of(command: &str, text: &str) -> Option<(String, Vec<String>)> {
        let s = scope(command, &no_env);
        s.path(&word(text), Some(Path::new("/work/proj")))
            .map(|(p, e)| (p.to_string_lossy().into_owned(), e))
    }

    #[test]
    fn tilde_home_and_other_users() {
        assert_eq!(path_of("", "~").unwrap().0, "/home/u");
        assert_eq!(path_of("", "~/x/../y").unwrap().0, "/home/u/y");
        let root = if cfg!(target_os = "macos") {
            "/var/root"
        } else {
            "/root"
        };
        assert_eq!(path_of("", "~root").unwrap().0, root);
    }

    #[test]
    fn unset_names_read_as_empty_and_are_listed() {
        let (p, empty) = path_of("", "$NOPE/usr").unwrap();
        assert_eq!(p, "/usr");
        assert_eq!(empty, ["NOPE"]);
        let (p, empty) = path_of("", "${NOPE}/x").unwrap();
        assert_eq!(p, "/x");
        assert_eq!(empty, ["NOPE"]);
    }

    #[test]
    fn defaults_errors_and_alternatives() {
        assert_eq!(path_of("", "${NOPE:-/tmp/d}/x").unwrap().0, "/tmp/d/x");
        assert!(path_of("", "${NOPE:?}/x").is_none());
        assert!(path_of("", "${NOPE?unset}/x").is_none());
        assert_eq!(path_of("", "${NOPE:+/a}/x").unwrap().0, "/x");
    }

    #[test]
    fn assignments_on_the_line_and_bound_names() {
        assert_eq!(
            path_of("D=/tmp/x; rm -rf \"$D\"", "$D").unwrap().0,
            "/tmp/x"
        );
        assert!(path_of("D=$(mktemp -d); rm -rf \"$D\"", "$D").is_none());
        assert!(path_of("for d in a b; do rm -rf \"$d/\"; done", "$d/").is_none());
        assert!(path_of("while read -r f; do rm -rf \"$f/\"; done", "$f/").is_none());
        let (p, empty) = path_of("X=; rm -rf \"$X/etc\"", "$X/etc").unwrap();
        assert_eq!((p.as_str(), empty.len()), ("/etc", 1));
    }

    #[test]
    fn substitutions_the_hook_knows() {
        assert_eq!(path_of("", "$(pwd)").unwrap().0, "/work/proj");
        assert_eq!(path_of("", "`pwd`/x").unwrap().0, "/work/proj/x");
        assert_eq!(
            path_of("", "$(git rev-parse --show-toplevel)").unwrap().0,
            "/work/proj"
        );
        assert!(path_of("", "$(mktemp -d)").is_none());
        assert!(path_of("", "$1/x").is_none());
        assert!(path_of("", "$RANDOM").is_none());
    }

    #[test]
    fn environment_values_are_used() {
        let env = |k: &str| (k == "BUILD").then(|| "/opt/build".to_string());
        let s = scope("", &env);
        let (p, empty) = s
            .path(&word("$BUILD/out"), Some(Path::new("/work/proj")))
            .unwrap();
        assert_eq!(
            (p.to_string_lossy().as_ref(), empty.len()),
            ("/opt/build/out", 0)
        );
    }

    #[test]
    fn cd_targets_are_followed() {
        let s = scope("", &no_env);
        let parsed = shell::parse("cd build");
        let next = s.after_cd(&parsed.commands[0], Some(Path::new("/work/proj")));
        assert_eq!(next, Some(Some(PathBuf::from("/work/proj/build"))));
        let parsed = shell::parse("cd");
        let next = s.after_cd(&parsed.commands[0], Some(Path::new("/work/proj")));
        assert_eq!(next, Some(Some(PathBuf::from("/home/u"))));
        let parsed = shell::parse("cd \"$(mktemp -d)\"");
        let cd = parsed
            .commands
            .iter()
            .find(|c| c.program() == "cd")
            .unwrap();
        let next = s.after_cd(cd, Some(Path::new("/work/proj")));
        assert_eq!(next, Some(None));
        let parsed = shell::parse("ls");
        assert_eq!(s.after_cd(&parsed.commands[0], None), None);
    }

    #[test]
    fn homes_by_convention() {
        let homes = vec![PathBuf::from("/opt/me")];
        for home in ["/opt/me", "/home/u", "/Users/u", "/root", "/var/root"] {
            assert!(is_home(Path::new(home), &homes), "{home}");
        }
        for not in ["/", "/home", "/Users", "/opt", "/home/u/x"] {
            assert!(!is_home(Path::new(not), &homes), "{not}");
        }
        assert_eq!(
            split_home(Path::new("/home/u/.ssh/config"), &homes),
            Some((PathBuf::from("/home/u"), PathBuf::from(".ssh/config")))
        );
    }
}

//! Shell and REPL history files: reading one is denied at every tier, Off included, as for the
//! credential stores. A history file keeps commands as they were typed, secrets included
//! (`export API_KEY=…`, `mysql -p…`, a token in a `curl -H`), and no credential rule covers it.
//!
//! [`is_history`] matches a normalised path (lowercase, `/`-separated):
//! - a file name that is a history file wherever it sits ([`NAMES`]: `.bash_history`,
//!   `.zsh_history`, `fish_history`, `.python_history`, `.psql_history`, `.Rhistory`, …);
//! - a name that is one only in its tool's directory ([`IN_DIR`]: `fish/*_history`,
//!   `nushell/history.txt`, `atuin/history.db`, `.ipython/<profile>/history.sqlite`, …);
//! - anything in a `.zsh_sessions` or `.bash_sessions` directory (macOS Terminal);
//! - `.history` directly in a home (tcsh; a `.history` directory in a project is an editor's);
//! - the file the hook's own `HISTFILE` names, and the word `$HISTFILE` itself.
//!
//! [`decide_bash`] denies a Bash command that names one, whatever the program, metadata commands
//! excepted (`ls`, `stat`, `test`, …): readers, `cp`, `tar`, editors, a script given the path,
//! interpreter code naming it, an input or output redirect, `xargs -a`, a `NAME=<path>`
//! assignment, a variable the line set, and a recursive reader (`grep -r`, `rg`, `tar`,
//! `find -exec`) rooted at a directory that holds a history file. `git` is left to the key-file
//! staging gate, except its content readers (`show`, `cat-file`, `diff`, `log`). The `history`
//! and `fc` builtins are not gated: a non-interactive shell has no history list.
//!
//! Call lines (in shared files): `secretpath::classify_with_homes` → [`is_history`] (Read, file
//! Grep, MCP path arguments, the secrets gate's readers, key-file staging);
//! `credpaths::grep_exclusions_as` → [`grep_globs`] (a directory Grep at or above a home); and
//! [`decide_bash`] in the `shellcmd` list.
//!
//! Residuals: a history file reached through a name the command builds at run time, a copy
//! under another name, and a process that reads it (a script, a compiled helper).

use std::path::{Path, PathBuf};

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::secretpath;
use crate::gates::targets::{self, Expanded, Scope};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// The class name a history read is denied under.
pub const CLASS: &str = "shell or REPL history";

/// File names that are history files wherever they sit (lowercase).
pub const NAMES: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".zhistory",
    ".histfile",
    ".sh_history",
    ".ksh_history",
    ".mksh_history",
    "fish_history",
    "consolehost_history.txt",
    ".python_history",
    ".node_repl_history",
    ".ts_node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".mariadb_history",
    ".sqlite_history",
    ".rediscli_history",
    ".irb_history",
    ".pry_history",
    ".dbshell",
    "mongosh_repl_history",
    ".duckdb_history",
    ".clickhouse-client-history",
    ".mycli-history",
    ".usql_history",
    "cqlsh_history",
    ".rhistory",
    ".gdb_history",
    "ghci_history",
    ".scala_history",
    ".lua_history",
    ".octave_hist",
    ".lesshst",
];

/// `(directory, name)`: a history file only inside a directory of that name (lowercase).
pub const IN_DIR: &[(&str, &str)] = &[
    ("nushell", "history.txt"),
    ("nushell", "history.sqlite3"),
    ("atuin", "history.db"),
    ("mcfly", "history.db"),
    ("pgcli", "history"),
    ("litecli", "history"),
];

/// Directories everything in is history (lowercase).
pub const TREES: &[&str] = &[".zsh_sessions", ".bash_sessions"];

/// Home-relative directories that hold history files, for recursive readers rooted above one.
const HOME_DIRS: &[&str] = &[
    ".local/share/fish",
    ".config/fish",
    ".zsh_sessions",
    ".bash_sessions",
    ".local/share/atuin",
    ".config/nushell",
    ".local/share/powershell",
    ".ipython",
    ".julia/logs",
    ".config/pgcli",
];

/// Commands that read metadata only, as for the credential stores.
const METADATA: &[&str] = &[
    "ls", "dir", "stat", "test", "[", "[[", "du", "file", "mkdir", "rmdir", "chmod", "chown",
    "chgrp", "touch", "readlink", "realpath", "basename", "dirname", "echo", "printf", "cd",
    "pushd", "popd", "which", "type", "tree", "pwd", "true", "false", "export", "unset", "set",
    "declare", "typeset", "local", "readonly", "alias", "history", "fc",
];

/// `git` subcommands that print file content.
const GIT_READERS: &[&str] = &["show", "cat-file", "diff", "log", "blame", "grep"];

/// Searchers that recurse by default.
const RECURSIVE_SEARCHERS: &[&str] = &["rg", "ag", "ack", "ugrep", "ug"];

/// Programs that read or archive a whole tree below each directory operand.
const TREE_READERS: &[&str] = &[
    "tar", "gtar", "bsdtar", "zip", "7z", "7za", "rsync", "ditto", "cpio", "pax", "rclone",
];

/// Whether the normalised path `full` is a history file (see the module docs). `homes` are the
/// home directories, for `.history`.
pub fn is_history(full: &str, homes: &[String]) -> bool {
    let full = full.trim_end_matches('/');
    let comps: Vec<&str> = full.split('/').filter(|c| !c.is_empty()).collect();
    let Some((name, dirs)) = comps.split_last() else {
        return false;
    };
    if NAMES.contains(name) || matches!(*name, "$histfile" | "${histfile}") {
        return true;
    }
    let parent = dirs.last().copied().unwrap_or("");
    if parent == "fish" && name.ends_with("_history") {
        return true;
    }
    if IN_DIR.contains(&(parent, *name)) {
        return true;
    }
    if *name == "history.sqlite" && dirs.len() >= 2 && dirs[dirs.len() - 2] == ".ipython" {
        return true;
    }
    if *name == "repl_history.jl" && dirs.ends_with(&[".julia", "logs"]) {
        return true;
    }
    if comps.iter().any(|c| TREES.contains(c)) {
        return true;
    }
    if *name == ".history" {
        let parent_path = Path::new(full).parent().unwrap_or(Path::new(""));
        let homes: Vec<PathBuf> = homes.iter().map(PathBuf::from).collect();
        if targets::is_home(parent_path, &homes) {
            return true;
        }
    }
    std::env::var("HISTFILE")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .is_some_and(|h| {
            let home = homes.first().map(String::as_str);
            secretpath::normalize(&h, home).trim_end_matches('/') == full
        })
}

/// Exclusion globs for a directory Grep that reaches a home: every history name, wherever it
/// sits, and the directory-bound ones.
pub fn grep_globs() -> Vec<String> {
    let mut out: Vec<String> = NAMES.iter().map(|n| format!("**/{n}")).collect();
    out.extend(IN_DIR.iter().map(|(d, n)| format!("**/{d}/{n}")));
    out.extend(TREES.iter().map(|t| format!("**/{t}/**")));
    out.push("**/fish/*_history".into());
    out.push("**/.ipython/**/history.sqlite".into());
    out.push("**/.julia/logs/repl_history.jl".into());
    out
}

/// Deny a Bash command that names a history file (see the module docs). The verdict is the same
/// at every tier; `policy` and `tier` keep the gate signature.
pub fn decide_bash(command: &str, cwd: &Path, _policy: &Policy, _tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !may_concern(command) {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let home_names: Vec<String> = homes
        .iter()
        .map(|h| h.to_string_lossy().into_owned())
        .collect();
    let scope = Scope::new(command, &env, homes.first().cloned(), None);
    let judge = Judge {
        scope: &scope,
        homes: &homes,
        home_names: &home_names,
    };
    let parsed = shell::parse(command);
    let mut dir: Option<PathBuf> = Some(cwd.to_path_buf());
    let mut dirs: Vec<PathBuf> = vec![cwd.to_path_buf()];
    for cmd in &parsed.commands {
        if let Some(next) = scope.after_cd(cmd, dir.as_deref()) {
            dir = next;
            if let Some(d) = &dir {
                dirs.push(d.clone());
            }
            continue;
        }
        if let Some(shown) = judge.command(cmd, dir.as_deref()) {
            return Some(deny(&shown));
        }
    }
    let files = parsed
        .assigned_values
        .iter()
        .chain(&parsed.arg_files)
        .chain(&parsed.input_files)
        .chain(&parsed.output_files);
    for file in files {
        for d in &dirs {
            if judge.text(file, true, false, Some(d)) {
                return Some(deny(file));
            }
        }
    }
    for code in &parsed.stdin_code {
        if let Some(shown) = judge.code(code, dir.as_deref()) {
            return Some(deny(&shown));
        }
    }
    None
}

/// Whether `command` can name a history file at all, or run a recursive reader (lowercase
/// needles).
fn may_concern(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    [
        "hist",
        "lesshst",
        "dbshell",
        "consolehost",
        "_sessions",
        "fish",
        "atuin",
        "nushell",
        "ipython",
        "julia",
        "powershell",
        "pgcli",
        "litecli",
    ]
    .iter()
    .any(|n| lower.contains(n))
        || [
            "grep", "rg", "ag", "ack", "tar", "zip", "rsync", "cp", "find", "ditto", "7z", "rclone",
        ]
        .iter()
        .any(|p| lower.contains(p))
}

fn deny(shown: &str) -> Verdict {
    Verdict::Deny(format!(
        "safe-ai-skill history guard: `{shown}` is shell or REPL history, which keeps commands as \
         they were typed, secrets included, so an agent may not read it; ask the user to look \
         up what they need."
    ))
}

/// The checks of one command line, against the homes of the session.
struct Judge<'a> {
    scope: &'a Scope<'a>,
    homes: &'a [PathBuf],
    home_names: &'a [String],
}

impl Judge<'_> {
    /// The word of `cmd` that names a history file, when one does and `cmd` reads or changes it.
    fn command(&self, cmd: &SimpleCommand, dir: Option<&Path>) -> Option<String> {
        let program = cmd.program();
        if METADATA.contains(&program.as_str()) {
            return None;
        }
        if program == "git" {
            let sub = cmd
                .words
                .iter()
                .skip(1)
                .find(|w| !w.text.starts_with('-'))
                .map(|w| w.text.as_str());
            if !sub.is_some_and(|s| GIT_READERS.contains(&s)) {
                return None;
            }
        }
        if let Some(root) = self.tree_root(cmd, &program, dir) {
            return Some(root);
        }
        let code = shell::interpreter_at(&cmd.words).is_some()
            || matches!(program.as_str(), "awk" | "gawk" | "mawk" | "nawk");
        for word in cmd.words.iter().skip(1) {
            for piece in pieces(&word.text) {
                if self.text(piece, word.dynamic, word.splits, dir) {
                    return Some(piece.to_string());
                }
            }
            if code
                && word
                    .text
                    .contains(|c: char| c.is_whitespace() || "()'\";".contains(c))
            {
                if let Some(shown) = self.code(&word.text, dir) {
                    return Some(shown);
                }
            }
        }
        None
    }

    /// Whether the word text `raw` names a history file in a command running in `dir`. Only a
    /// word the shell globs (`globs`: unquoted, with `*`, `?` or `[`) is read as a pattern; a
    /// quoted regex or code text is literal.
    fn text(&self, raw: &str, dynamic: bool, globs: bool, dir: Option<&Path>) -> bool {
        let lower = raw.to_ascii_lowercase();
        if lower.contains('$') && lower.contains("histfile") {
            // `$HISTFILE` the shell expands names the history file; quoted, it is text.
            return dynamic;
        }
        let text = match self.scope.expand_text(raw, dynamic, dir) {
            Expanded::Known { text, .. } => text,
            Expanded::Unknown => return false,
        };
        if text.is_empty() {
            return false;
        }
        let path = targets::absolute(&text, dir).unwrap_or_else(|| PathBuf::from(&text));
        let home = self.home_names.first().map(String::as_str);
        let full = secretpath::normalize(&path.to_string_lossy(), home);
        let name = full.rsplit('/').next().unwrap_or("");
        if globs && name.contains(['*', '?', '[']) {
            return glob_names_history(&full);
        }
        is_history(&full, self.home_names)
    }

    /// The path in interpreter code `code` that names a history file.
    fn code(&self, code: &str, dir: Option<&Path>) -> Option<String> {
        code.split(|c: char| !(c.is_alphanumeric() || "._~/$-{}+".contains(c)))
            .flat_map(|t| t.split('+'))
            .filter(|t| t.to_ascii_lowercase().contains("hist") || t.contains("lesshst"))
            .find(|t| self.text(t, t.contains('$'), false, dir))
            .map(str::to_string)
    }

    /// The directory a recursive reader in `cmd` starts from, when it holds a history file.
    fn tree_root(&self, cmd: &SimpleCommand, program: &str, dir: Option<&Path>) -> Option<String> {
        let args: Vec<&Word> = cmd.words.iter().skip(1).collect();
        let flag = |pred: &dyn Fn(&str) -> bool| args.iter().any(|w| pred(&w.text));
        let recursive = match program {
            "grep" | "egrep" | "fgrep" | "zgrep" => flag(&|t| {
                t == "--recursive"
                    || t == "--dereference-recursive"
                    || t.starts_with("--directories=recurse")
                    || (t.starts_with('-') && !t.starts_with("--") && t.contains(['r', 'R']))
            }),
            "cp" | "scp" => flag(&|t| {
                t == "--recursive"
                    || t == "--archive"
                    || (t.starts_with('-') && !t.starts_with("--") && t.contains(['r', 'R', 'a']))
            }),
            "find" => flag(&|t| matches!(t, "-exec" | "-execdir" | "-ok" | "-okdir")),
            p => RECURSIVE_SEARCHERS.contains(&p) || TREE_READERS.contains(&p),
        };
        if !recursive {
            return None;
        }
        let mut roots: Vec<&Word> = args
            .iter()
            .copied()
            .filter(|w| !w.text.starts_with('-'))
            .collect();
        // A copy's last operand is where it writes, not what it reads.
        if matches!(program, "cp" | "scp" | "rsync" | "ditto" | "rclone") {
            roots.pop();
        }
        for word in roots {
            let Some((path, _)) = self.scope.path(word, dir) else {
                continue;
            };
            if self.holds_history(&path) {
                return Some(word.text.clone());
            }
        }
        None
    }

    /// Whether directory `path` is a home or above one, or at or above a home's history
    /// directory.
    fn holds_history(&self, path: &Path) -> bool {
        let text = targets::folded(path);
        let text = text.trim_end_matches('/');
        let at_or_above = |inner: &str| {
            let inner = inner.trim_end_matches('/');
            inner == text || inner.starts_with(&format!("{text}/")) || text.is_empty()
        };
        self.homes.iter().any(|home| {
            let home = targets::folded(home);
            at_or_above(&home)
                || HOME_DIRS
                    .iter()
                    .any(|d| at_or_above(&format!("{}/{d}", home.trim_end_matches('/'))))
        })
    }
}

/// The words of `text` a path may hide in: the whole, and the parts after `=` and `:`
/// (`--file=~/.zsh_history`, `-v ~/.zsh_history:/h`).
fn pieces(text: &str) -> Vec<&str> {
    let mut out = vec![text];
    for sep in ['=', ':'] {
        if let Some((_, rest)) = text.split_once(sep) {
            if !rest.is_empty() {
                out.push(rest);
            }
        }
    }
    out
}

/// Whether the normalised glob `full` (a pattern in its last part) can match a history file.
fn glob_names_history(full: &str) -> bool {
    let (dirs, pattern) = full.rsplit_once('/').unwrap_or(("", full));
    // Not a pattern the shell could expand to a file name (`**x**`, an unclosed `[`).
    let Ok(pattern) = glob::Pattern::new(pattern) else {
        return false;
    };
    let options = glob::MatchOptions {
        case_sensitive: false,
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };
    let parent = dirs.rsplit('/').next().unwrap_or("");
    // A bare `*` never reaches a dot-name; a name without a dot (`fish_history`) counts only
    // for a pattern that spells part of it, so `cat *` in a project is not a history read.
    let spelled = pattern.as_str().chars().any(char::is_alphanumeric);
    if NAMES
        .iter()
        .any(|n| (n.starts_with('.') || spelled) && pattern.matches_with(n, options))
    {
        return true;
    }
    if parent == "fish" && pattern.matches_with("fish_history", options) {
        return true;
    }
    if TREES.contains(&parent) {
        return true;
    }
    IN_DIR
        .iter()
        .any(|(d, n)| *d == parent && pattern.matches_with(n, options))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Vec<String> {
        vec!["/home/u".to_string()]
    }

    #[test]
    fn names_anywhere_and_in_their_directories() {
        for path in [
            "/home/u/.zsh_history",
            "/home/u/.bash_history",
            "/srv/proj/.rhistory",
            "/home/u/.local/share/fish/fish_history",
            "/home/u/.local/share/fish/work_history",
            "/home/u/.config/nushell/history.txt",
            "/home/u/.local/share/atuin/history.db",
            "/home/u/.ipython/profile_default/history.sqlite",
            "/home/u/.julia/logs/repl_history.jl",
            "/home/u/.zsh_sessions/abc.history",
            "/home/u/.history",
            "relative/.psql_history",
            "$histfile",
        ] {
            assert!(is_history(path, &homes()), "{path}");
        }
        for path in [
            "/srv/proj/.history/src/a.ts",
            "/srv/proj/.history",
            "/srv/proj/history.md",
            "/srv/proj/docs/history.txt",
            "/srv/proj/src/history.rs",
            "/home/u/.config/fish/config.fish",
            "/home/u/.zshrc",
            "/home/u/.local/share/atuin/key",
        ] {
            assert!(!is_history(path, &homes()), "{path}");
        }
    }

    #[test]
    fn grep_globs_are_plain_rg_globs() {
        for glob in grep_globs() {
            assert!(
                !glob.contains([' ', ',', '{', '}', '[', ']']),
                "claude splits the glob field on whitespace and braces: {glob}"
            );
            assert!(glob.starts_with("**/"), "{glob}");
        }
    }

    #[test]
    fn glob_patterns_that_reach_history() {
        assert!(glob_names_history("/home/u/.*_history"));
        assert!(glob_names_history("/home/u/.local/share/fish/*"));
        assert!(glob_names_history("/home/u/.zsh_sessions/*.history"));
        assert!(!glob_names_history("/home/u/*.log"));
        assert!(!glob_names_history("/home/u/*"));
        assert!(!glob_names_history("/srv/proj/*"));
        assert!(glob_names_history("/home/u/.mongodb/mongosh/mongosh*"));
        assert!(!glob_names_history("/srv/proj/**merge.**"));
        assert!(!glob_names_history("/srv/proj/[claude.md,"));
    }

    #[test]
    fn covers_the_settings_manager_and_kit_lists() {
        let mut lists: Vec<&str> = crate::firewall::rules::SB_HISTORY.to_vec();
        // The kit's `.safe-ai-skill/policy.yaml` history globs (kit main `c17266a`).
        lists.extend([
            "~/.zsh_history",
            "~/.zhistory",
            "~/.bash_history",
            "~/.python_history",
            "~/.node_repl_history",
            "~/.psql_history",
            "~/.sqlite_history",
            "~/.mysql_history",
            "~/.rediscli_history",
            "~/.lesshst",
            "~/.local/share/fish/fish_history",
        ]);
        for entry in lists {
            let full = secretpath::normalize(entry, Some("/home/u"));
            assert!(is_history(&full, &homes()), "{entry}");
        }
    }
}

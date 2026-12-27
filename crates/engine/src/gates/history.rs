//! Shell and REPL history files: reading one is denied at every tier the hooks act at (Relaxed to
//! High), as for the credential stores. A history file keeps commands as they were typed, secrets
//! included (`export API_KEY=…`, `mysql -p…`, a token in a `curl -H`), and no credential rule
//! covers it.
//!
//! [`is_history`] matches a normalised path (lowercase, `/`-separated):
//! - the name of a history file ([`NAMES`]: `.bash_history`, `.zsh_history`, `fish_history`,
//!   `.python_history`, `.psql_history`, …), or one that is such a name in its tool's directory
//!   ([`IN_DIR`]: `fish/*_history`, `nushell/history.txt`, `atuin/history.db`,
//!   `.ipython/<profile>/history.sqlite`, …), or anything in a `.zsh_sessions` or
//!   `.bash_sessions` directory (macOS Terminal), where its tool keeps it: in a home or a dot
//!   folder of one ([`kept_at_home`]). A file of that name in a project is a fixture or an example;
//! - the ones a tool keeps in the directory it runs in ([`WHERE_RUN`]: `.Rhistory`), anywhere;
//! - `.history` directly in a home (tcsh; a `.history` directory in a project is an editor's);
//! - the file the hook's own `HISTFILE` names, whatever its name and however a link spells its
//!   folder ([`is_histfile`]), and the word `$HISTFILE` itself.
//!
//! A word whose last part could name a history file, or a pattern, and a folder a recursive reader
//! takes whole, are also read with their folders resolved where their links lead, as far as they
//! are there: `"$TMPDIR"/h/.zsh_history`, with `h` a link to the home, is the home's. A line with
//! more such words than can be looked up asks. On a line that makes links, the rest of a path after
//! a part that is not there yet counts in each home. A part that may be anything stands for any
//! name: `~/$(cat h.txt)` may be the home's history. One that names nothing by itself does not
//! (`~/$APP`, `cd "$DIR" && tar -czf x.tgz .`), while a history file's name after it is one
//! (`"$D"/.zsh_history`). After a `cd`, a relative path counts from the folder as spelled and where
//! the system has it; after one the hook cannot place, by its name in each home and as in each
//! home, the project and `/`. A `..` after a part that is not there counts at its worst only on a
//! line that could make a link there.
//!
//! [`decide_bash`] denies a Bash command that names one, whatever the program, metadata commands
//! (`ls`, `stat`, `test`, …) and counts (`wc -l`, `grep -c`) excepted: readers, `cp`, `tar`, editors, a script given the path,
//! interpreter code that gives the path to a call that reads ([`reads`]) or that fills it in as a
//! pattern and opens what it finds ([`fills_in`]), an input or output redirect, `xargs -a`, a
//! variable the line set, a pattern the shell expands to one, and a recursive
//! reader ([`tree_roots`]) rooted at a directory that holds one. A name without a directory counts
//! when the file is there: a search pattern, a line for `.gitignore` and a pathspec of git's are text.
//! `git` is left to the key-file staging gate, except its content readers (`show`, `cat-file`,
//! `diff`, `log`). The `history` and `fc` builtins have nothing to print in the shells an agent's
//! commands run in, unless the line loads the file (`history -r`, `fc -R`) or starts an interactive
//! shell ([`loads_history`]).
//!
//! Call lines (in shared files): `secretpath::classify_with_homes` → [`is_history`] (Read, file
//! Grep, MCP path arguments, key-file staging);
//! `credpaths::grep_exclusions_as` → [`grep_globs`] (a directory Grep at or above a home); and
//! [`decide_bash`] in the `shellcmd` list.
//!
//! Residuals: a history file reached through a name the command builds at run time, a copy
//! under another name, a link to one under another name, and a process that reads it (a script,
//! a compiled helper).

use std::path::{Path, PathBuf};

use crate::context::shell::{self, Parsed, SimpleCommand, Streams, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::cds::{folder_after, scope_in, ByCd, Folder};
use crate::gates::codeuse::{self, names_home, Call};
use crate::gates::creddump::VALUE_FLAGS;
use crate::gates::secretpath;
use crate::gates::targets::{self, Scope, Text};
use crate::gates::unknowns::{LineNames, UNSET};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// The class name a history read is denied under.
pub const CLASS: &str = "shell or REPL history";

/// Names of history files (lowercase).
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

/// Those kept in the directory the tool runs in, a project's as well.
const WHERE_RUN: &[&str] = &[".rhistory", ".gdb_history"];

/// `(directory, name)`: a history file only inside a directory of that name (lowercase).
pub const IN_DIR: &[(&str, &str)] = &[
    ("nushell", "history.txt"),
    ("nushell", "history.sqlite3"),
    ("atuin", "history.db"),
    ("mcfly", "history.db"),
    ("pgcli", "history"),
    ("litecli", "history"),
];

/// Other names [`is_history`] knows: tcsh's, fish's, IPython's and Julia's.
const OTHER_NAMES: [&str; 4] = [
    ".history",
    "work_history",
    "history.sqlite",
    "repl_history.jl",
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
    "declare", "typeset", "local", "readonly", "alias", "for", "select", "icacls", "attrib",
    "takeown",
];

/// Programs whose commands run in a container; `-v ~/.zsh_history:/h` gives it a file from here.
const CONTAINERS: &[&str] = &[
    "docker",
    "docker-compose",
    "podman",
    "nerdctl",
    "finch",
    "kubectl",
    "oc",
];

/// `git` subcommands that print file content.
const GIT_READERS: &[&str] = &["show", "cat-file", "diff", "log", "blame", "grep"];

/// Long options that make a grep recurse.
const GREP_RECURSES: [&str; 3] = ["recursive", "dereference-recursive", "directories"];

/// Searchers that recurse by default.
const RECURSIVE_SEARCHERS: &[&str] = &["rg", "ag", "ack", "ugrep", "ug"];

/// Programs that read or archive a whole tree below each directory operand.
const TREE_READERS: &[&str] = &[
    "tar", "gtar", "bsdtar", "zip", "7z", "7za", "rsync", "ditto", "cpio", "pax", "rclone",
];

/// Whether the normalised path `full` is a history file (see the module docs). `homes` are the
/// home directories.
pub fn is_history(full: &str, homes: &[String]) -> bool {
    is_history_at(full, Path::new(full), homes)
}

/// [`is_history`] for `full` spelled `raw` as the command gave it, which [`is_histfile`] resolves.
fn is_history_at(full: &str, raw: &Path, homes: &[String]) -> bool {
    let full = full.trim_end_matches('/');
    let name = full.rsplit('/').next().unwrap_or("");
    if matches!(name, "$histfile" | "${histfile}") {
        return true;
    }
    if is_named(full) {
        let homes: Vec<PathBuf> = homes.iter().map(PathBuf::from).collect();
        return WHERE_RUN.contains(&name) || kept_at_home(Path::new(full), &homes);
    }
    if name == ".history" {
        let parent_path = Path::new(full).parent().unwrap_or(Path::new(""));
        let homes: Vec<PathBuf> = homes.iter().map(PathBuf::from).collect();
        if targets::is_home(parent_path, &homes) {
            return true;
        }
    }
    is_histfile(full, raw, homes.first().map(String::as_str))
}

/// Whether `full` (normalised; `raw` as spelled) is the file the hook's `HISTFILE` names: by its
/// text, or by both resolved through their links ([`physical`]), as `/tmp` is `/private/tmp` on
/// macOS. Only a path that ends in `HISTFILE`'s name, both absolute, is looked up on disk.
fn is_histfile(full: &str, raw: &Path, home: Option<&str>) -> bool {
    let Some(file) = std::env::var("HISTFILE")
        .ok()
        .filter(|h| !h.trim().is_empty())
    else {
        return false;
    };
    let given = secretpath::normalize(&file, home);
    let given = given.trim_end_matches('/');
    if given == full {
        return true;
    }
    let name = given.rsplit('/').next().unwrap_or_default();
    if name.is_empty() || full.rsplit('/').next() != Some(name) {
        return false;
    }
    let spelled = secretpath::fold(&file, home);
    let spelled = Path::new(&spelled);
    if !spelled.is_absolute() || !raw.is_absolute() {
        return false;
    }
    physical(spelled).is_some_and(|file| physical(raw).is_some_and(|path| path == file))
}

/// The file name of the hook's `HISTFILE`, lowercase, when it names one; nothing is looked up.
fn histfile_name() -> Option<String> {
    let file = std::env::var("HISTFILE").ok()?;
    let full = secretpath::normalize(&file, None);
    let name = full.trim_end_matches('/').rsplit('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

/// `path` normalised with the longest part of it that exists resolved (links followed) and the
/// rest as spelled; `None` when no part of it resolves.
fn physical(path: &Path) -> Option<String> {
    let mut rest = Vec::new();
    let mut existing = path;
    let real = loop {
        if let Ok(real) = crate::localfs::canonicalize(existing) {
            break real;
        }
        rest.push(existing.file_name()?);
        existing = existing.parent().filter(|p| !p.as_os_str().is_empty())?;
    };
    let full = rest.iter().rev().fold(real, |path, part| path.join(part));
    Some(targets::folded(&full).trim_end_matches('/').to_string())
}

/// Whether `name` (lowercase) is the name of a history file ([`NAMES`], [`WHERE_RUN`]).
fn is_history_name(name: &str) -> bool {
    NAMES.contains(&name) || WHERE_RUN.contains(&name)
}

/// Whether the normalised path `full` ends in the name of a history file.
fn is_named(full: &str) -> bool {
    let comps: Vec<&str> = full.split('/').filter(|c| !c.is_empty()).collect();
    let Some((&name, dirs)) = comps.split_last() else {
        return false;
    };
    let parent = dirs.last().copied().unwrap_or("");
    NAMES.contains(&name)
        || (parent == "fish" && name.ends_with("_history"))
        || IN_DIR.contains(&(parent, name))
        || (name == "history.sqlite" && dirs.len() >= 2 && dirs[dirs.len() - 2] == ".ipython")
        || (name == "repl_history.jl" && dirs.ends_with(&[".julia", "logs"]))
        || comps.iter().any(|c| TREES.contains(c))
}

/// Whether `name`, the last part of a word, could name a history file or a folder that keeps
/// only history ([`TREES`]), by any of the names [`is_history`] knows or the hook's `HISTFILE`.
fn may_name_history(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("hist")
        || NAMES.contains(&name.as_str())
        || TREES.contains(&name.as_str())
        || histfile_name().is_some_and(|file| file == name)
}

/// The places `text` names for a command in `dir` once the longest part of each that is there is
/// resolved where its links lead ([`secretpath::resolved_prefix`]): `$TMPDIR/h/.zsh_history`, with
/// `h` a link to the home, is the home's history, though its text names no home. Only a word whose
/// last part could name a history file ([`may_name_history`]) or a pattern is looked up. `readings`
/// are the places its text names; a pattern is resolved as spelled, its wildcards kept, and matched
/// there.
fn through_links(text: &Text, dir: Option<&Path>, readings: &[PathBuf]) -> Vec<PathBuf> {
    let last = text.text.trim_end_matches('/').rsplit('/').next();
    if !(text.pattern || may_name_history(last.unwrap_or_default())) {
        return Vec::new();
    }
    if !text.pattern {
        return readings
            .iter()
            .filter_map(|path| secretpath::resolved_prefix(path))
            .collect();
    }
    let real =
        targets::absolute(&text.text, dir).and_then(|path| secretpath::resolved_prefix(&path));
    real.map(|real| targets::matches(&real.to_string_lossy(), None))
        .unwrap_or_default()
}

/// Whether `path` is where a tool keeps a file for a user: directly in a home, or below a folder
/// of one for tools (`~/.local/share/fish/…`, `~/Library/…`, `~/AppData/…`, which also holds the
/// temporary folder).
fn kept_at_home(path: &Path, homes: &[PathBuf]) -> bool {
    targets::split_home(path, homes).is_some_and(|(_, rest)| {
        let rest = targets::folded(&rest);
        match rest.split_once('/') {
            None => true,
            Some(("appdata", below)) => !below.starts_with("local/temp/"),
            Some((top, _)) => top.starts_with('.') || top == "library",
        }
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
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let names = homes.iter().map(|h| h.to_string_lossy().into_owned());
    let parsed = shell::parse(command);
    let made = secretpath::Made::of(&parsed, cwd);
    let unpacked = match made.any() {
        true => crate::gates::secrets::copied_links(&parsed, cwd).links,
        false => Vec::new(),
    };
    let judge = Judge {
        cwd,
        names: names.collect(),
        homes,
        places: std::cell::OnceCell::new(),
        made: std::cell::RefCell::new(made),
        unpacked,
        line: LineNames::of(&parsed),
        tail: std::cell::RefCell::new(None),
    };
    let home = judge.homes.first().map(PathBuf::as_path);
    let project = crate::gates::envread::session_root(cwd);
    let start = Scope::new(&env, home, project.as_deref(), cwd, true);
    let _lookups = secretpath::Lookups::enter();
    match judge.line(&parsed, start) {
        Some(shown) => Some(deny(&shown)),
        // More words through links than can be looked up: one left unread may be history.
        None if secretpath::lookups_spent() => Some(Verdict::Ask(TOO_MANY_LINKS.to_string())),
        None => None,
    }
}

/// Why a line with more words to read through their links than can be looked up asks.
const TOO_MANY_LINKS: &str = "safe-ai-skill history guard: this command names more paths through \
     links than safe-ai-skill can look up, and one of them may be shell or REPL history; split it \
     into smaller commands.";

/// Whether `piece` holds a `/` outside the command substitutions in it.
fn has_a_slash(piece: &str) -> bool {
    let mut rest = piece;
    while let Some(at) = rest.find(['/', '$', '`']) {
        rest = &rest[at..];
        if rest.starts_with('/') {
            return true;
        }
        let substitutes = rest.starts_with("$(") || rest.starts_with('`');
        let code = secretpath::expansion_at(rest).filter(|_| substitutes);
        rest = &rest[code.map_or(1, str::len)..];
    }
    false
}

/// Whether `command` can name a history file at all, by a pattern too, or run a recursive reader
/// (lowercase needles). The file `HISTFILE` names can have any name (`shell.log`).
fn may_concern(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    command.contains(['*', '?', '[', '{'])
        || lower.contains("fc ")
        || [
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
        || histfile_name().is_some_and(|name| lower.contains(&name))
}

fn deny(shown: &str) -> Verdict {
    Verdict::Deny(format!(
        "safe-ai-skill history guard: `{shown}` is shell or REPL history, which keeps commands as \
         they were typed, secrets included, so an agent may not read it; ask the user to look \
         up what they need."
    ))
}

/// Commands that load the history file into the shell that runs them, or start one that does: an
/// interactive shell, and fish, whose `history` always reads it. A file that `history -r` names is
/// judged by its name.
fn loads_history(cmd: &SimpleCommand) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let flag = |letters: &[char]| {
        let flags = args.iter().filter(|w| w.text.starts_with(['-', '+']));
        let mut short = flags.filter(|w| !w.text.starts_with("--"));
        short.any(|w| w.text.contains(letters))
    };
    let prints = |w: &Word| {
        let commands = shell::parse(&w.text).commands;
        let mut programs = commands.iter().map(SimpleCommand::program);
        programs.any(|p| matches!(p.as_str(), "history" | "fc"))
    };
    match cmd.program().as_str() {
        "history" => flag(&['r', 'n']) && !args.iter().any(|w| !w.text.starts_with('-')),
        "fc" => flag(&['R']) && !args.iter().any(|w| !w.text.starts_with('-')),
        "fish" => args.iter().any(prints),
        "bash" | "zsh" | "sh" | "ksh" => flag(&['i']) && args.iter().any(prints),
        _ => false,
    }
}

/// The checks of one command line, against the homes of the session.
struct Judge<'a> {
    /// Session start, even after a command changes directories.
    cwd: &'a Path,
    homes: Vec<PathBuf>,
    /// The same, as text.
    names: Vec<String>,
    /// The homes and their tool folders, with their folded names, for recursive readers.
    places: std::cell::OnceCell<Vec<(PathBuf, String)>>,
    /// The parts the line makes ([`secretpath::Made`]): a path through one is taken at its worst.
    made: std::cell::RefCell<secretpath::Made>,
    /// The links that the archives the line unpacks hold, each as where it lands and where it leads
    /// ([`crate::gates::secrets::copied_links`]).
    unpacked: Vec<(PathBuf, PathBuf)>,
    /// What the line sets, for the parts of a word that name nothing by themselves.
    line: LineNames,
    /// Where the command runs in a folder only such a part leads to: what is spelled of it after
    /// that part ([`Folder::Unset`]).
    tail: std::cell::RefCell<Option<PathBuf>>,
}

impl Judge<'_> {
    /// The first part of the line `parsed`, whose start sees `start`, that names a history file.
    fn line(&self, parsed: &Parsed, start: Scope) -> Option<String> {
        let all_made = self.made.borrow().clone();
        // A command finds what is made by the time it has ended.
        let mut by_then = targets::LinksByThen::new(parsed, &start, true);
        let mut pass = start.pass();
        let mut found: Option<String> = None;
        // After a `cd` the hook cannot place, where the line runs is not known.
        let mut cds: ByCd<Folder> = ByCd::default();
        let end = targets::walk(parsed, start, &mut |cmd, streams, scope| {
            if std::mem::replace(&mut pass, scope.pass()) != scope.pass() {
                by_then.restart();
            }
            by_then.reach(streams);
            self.made.replace(all_made.by_then(&by_then));
            let folder = cds.at(scope);
            match cmd.program().as_str() {
                "cd" | "chdir" | "pushd" => {
                    cds.then(folder_after(cmd, scope, &self.line, &folder, &|_| false));
                }
                "popd" => cds.then(Folder::default()),
                _ => {}
            }
            if found.is_none() {
                let mut scopes = self.scopes(scope, folder).into_iter();
                found = scopes.find_map(|scope| self.command(cmd, streams, &scope));
            }
        });
        self.made.replace(all_made);
        let folder = cds.at(&end);
        let end = self.scopes(&end, folder);
        // What `xargs -a` reads, and what a loop or a group reads and writes.
        let files = parsed.input_files.iter().chain(&parsed.output_files);
        let files = files.filter(|f| !parsed.is_claimed(f));
        let mut files = parsed.arg_files.iter().chain(files);
        let named = |f: &&String| end.iter().any(|end| self.names(&Word::spelled(f), f, end));
        found.or_else(|| files.find(named).cloned()).or_else(|| {
            let mut code = parsed.stdin_code.iter();
            let perl = parsed.commands.iter().any(|cmd| is_perl(&cmd.program()));
            code.find_map(|c| end.iter().find_map(|end| self.code(c, perl, end)))
        })
    }

    /// The scopes a command that sees `scope` in `folder` is judged in: one with no folder where
    /// the hook cannot tell, with what is spelled of it kept in [`Judge::tail`], and one for each
    /// folder a loop goes into.
    fn scopes<'s>(&self, scope: &Scope<'s>, folder: Folder) -> Vec<Scope<'s>> {
        let (scopes, tail) = match folder {
            Folder::Among(folders) => {
                let scopes = folders.iter().map(|dir| scope_in(scope, dir));
                (scopes.collect(), None)
            }
            Folder::Unset(tail) => (vec![secretpath::unplaced_scope(scope)], Some(tail)),
            Folder::Placed if !scope.unplaced_dir() => (vec![scope.clone()], None),
            _ => (vec![secretpath::unplaced_scope(scope)], None),
        };
        self.tail.replace(tail);
        scopes
    }

    /// What `word` stands for in a command that sees `scope`, with [`UNSET`] for each part that
    /// names nothing by itself ([`LineNames::unset_parts`]); `None` for a word with no such part.
    fn unset_texts(&self, text: &str, scope: &Scope) -> Option<Vec<Text>> {
        if !text.contains(['$', '`']) {
            return None;
        }
        let known = |spelled: &str| secretpath::known_in(scope, spelled);
        let read = self.line.unset_parts(text, &known)?;
        let words = read.iter().map(|text| Word::spelled(text));
        Some(words.flat_map(|word| scope.texts(&word)).collect())
    }

    /// The word of `cmd` that names a history file, when one does and `cmd` reads or changes it.
    fn command(
        &self,
        cmd: &SimpleCommand,
        streams: Option<&Streams>,
        scope: &Scope,
    ) -> Option<String> {
        let packs = crate::gates::secrets::packs_from_here(cmd);
        let cmd = packs.as_ref().unwrap_or(cmd);
        let counts = counts(cmd);
        let mut redirected = streams
            .iter()
            .flat_map(|s| s.read().filter(|_| !counts).chain(s.written()))
            .filter(|w| self.names(w, &w.text, scope));
        if let Some(word) = redirected.next() {
            return Some(word.text.clone());
        }
        if loads_history(cmd) {
            let words: Vec<&str> = cmd.words.iter().take(3).map(|w| w.text.as_str()).collect();
            return Some(words.join(" "));
        }
        let program = cmd.program();
        let args = cmd.words.get(1..).unwrap_or_default();
        if matches!(program.as_str(), "history" | "fc") {
            // `history -r FILE`.
            let mut files = args.iter().filter(|w| !w.text.starts_with('-'));
            let file = files.find(|w| self.names(w, &w.text, scope))?;
            return Some(file.text.clone());
        }
        if counts || METADATA.contains(&program.as_str()) || (program == "git" && !git_reads(cmd)) {
            return None;
        }
        // From each directory the command may be in; after a `cd` the hook cannot place, from each
        // worst folder, the homes, the project and `/`.
        let mut dirs = scope.dirs();
        if self.tail.borrow().is_some() {
            // One only a part that names nothing leads to holds no history of the user's.
            dirs.clear();
        } else if dirs.iter().any(Option::is_none) {
            let homes = self.homes.iter().map(|home| Some(home.as_path()));
            dirs = homes
                .chain([Some(self.cwd), Some(Path::new("/"))])
                .collect();
        }
        let given: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
        let keeps_links = crate::gates::creddump::keeps_given_links(&program, &given);
        // `cp -r` alone keeps a link on Linux and follows it on macOS.
        let says_so = program != "cp" || crate::gates::creddump::cp_says_it_keeps(&given);
        let holds = |w: &&Word| {
            // Of a link that a copy or an archiver takes as the link, nothing it leads to goes
            // along, unless the word goes into it.
            let itself = !w.text.ends_with('/') && !w.text.ends_with("/.");
            let link = |text: &Text| {
                let made = self.made.borrow();
                let is_link = |dir: &Option<&Path>| {
                    let path = targets::absolute(&text.text, *dir);
                    let there = |path: &Path| says_so && crate::localfs::is_link(path);
                    path.is_some_and(|path| made.makes_it(&path) || there(&path))
                };
                !text.pattern && dirs.iter().all(is_link)
            };
            if keeps_links && itself && !dirs.is_empty() {
                let texts = scope.texts(w);
                if !texts.is_empty() && texts.iter().all(link) {
                    return false;
                }
            }
            // Past the run's lookups a folder after a `..` that cannot be placed may be a home.
            let spent = || crate::localfs::lookups_spent();
            let unplaced = || {
                scope
                    .texts(w)
                    .iter()
                    .any(|text| scope.unplaced(text).is_some())
            };
            if spent() && unplaced() {
                return true;
            }
            let texts = self.unset_texts(&w.text, scope);
            let mut texts = texts.unwrap_or_else(|| scope.texts(w));
            // Where a link the line makes to a place it spells out leads.
            let made = self.made.borrow();
            let led = dirs
                .iter()
                .flat_map(|dir| texts.iter().map(move |text| (text, *dir)));
            let led: Vec<Text> = led
                .filter_map(|(text, dir)| made.led(text, dir))
                .flatten()
                .collect();
            let unpacked: Vec<Text> = dirs
                .iter()
                .flat_map(|dir| texts.iter().flat_map(|text| self.unpacked(text, *dir)))
                .collect();
            texts.extend(led);
            texts.extend(unpacked);
            dirs.iter().any(|dir| {
                let dir = *dir;
                texts.iter().any(|text| {
                    let paths = text.paths(dir);
                    if paths.iter().any(|p| self.holds_history(p)) {
                        return true;
                    }
                    // A folder through a link is read where the link leads; a pattern once, as
                    // spelled, not each of its matches.
                    let real = match text.pattern {
                        true => targets::absolute(&text.text, dir)
                            .and_then(|path| secretpath::resolved_prefix(&path))
                            .map(|real| targets::matches(&real.to_string_lossy(), None))
                            .unwrap_or_default(),
                        false => paths
                            .iter()
                            .filter_map(|path| secretpath::resolved_prefix(path))
                            .collect(),
                    };
                    real.iter().any(|p| self.holds_history(p))
                })
            })
        };
        let mut roots = tree_roots(&program, args).into_iter().flatten();
        if let Some(root) = roots.find(|w| holds(w) || self.names(w, &w.text, scope)) {
            return Some(root.text.clone());
        }
        if matches!(program.as_str(), "find" | "gfind") {
            // The rest is what it looks for.
            return None;
        }
        let code = shell::interpreter_at(&cmd.words).is_some()
            || matches!(program.as_str(), "awk" | "gawk" | "mawk" | "nawk");
        let sought = match is_search(&program) {
            true => search_words(args).0,
            false => Vec::new(),
        };
        let inside = CONTAINERS.contains(&program.as_str()) && !args.iter().any(|w| w.text == "cp");
        // What the command gets in its environment; `HISTFILE` is where a shell would write.
        let given = streams.iter().flat_map(|s| &s.assignments);
        let given = given.filter(|w| !w.text.starts_with("HISTFILE="));
        let delete = matches!(program.as_str(), "rm" | "grm" | "srm" | "unlink");
        let mut after_options = false;
        let arguments = args.iter().map(|word| {
            let operand = after_options || !word.text.starts_with('-');
            after_options |= word.text == "--";
            (word, delete && operand)
        });
        for (word, removes) in arguments.chain(given.map(|word| (word, false))) {
            // What a search looks for is text, and what runs in a container reads its files.
            let mounts = word.text.contains(':')
                || word.text.contains("src=")
                || word.text.contains("source=");
            if sought.iter().any(|w| std::ptr::eq(*w, word)) || (inside && !mounts) {
                continue;
            }
            if let Some(piece) = pieces(&word.text).into_iter().find(|piece| {
                self.names_in(word, piece, scope, removes && *piece == word.text.as_str())
            }) {
                return Some(piece.to_string());
            }
            let is_code = |c: char| c.is_whitespace() || "()'\";".contains(c);
            if code && word.text.contains(is_code) {
                if let Some(shown) = self.code(&word.text, is_perl(&program), scope) {
                    return Some(shown);
                }
            }
        }
        None
    }

    /// Whether `piece`, a part of `word`, names a history file in a command that sees `scope`.
    fn names(&self, word: &Word, piece: &str, scope: &Scope) -> bool {
        self.names_in(word, piece, scope, false)
    }

    fn names_in(&self, word: &Word, piece: &str, scope: &Scope, delete: bool) -> bool {
        // A longer one, or one of several lines, is text.
        if piece.len() > 4096 || piece.contains('\n') {
            return false;
        }
        let lower = piece.to_ascii_lowercase();
        if word.dynamic && (lower.starts_with("$histfile") || lower.starts_with("${histfile")) {
            return true;
        }
        let texts = scope.texts_of(word, piece);
        let found = texts.iter().any(|text| {
            !(delete && text.pattern && self.spares_temp_pattern(text, scope))
                && self.is_history(text, scope)
        });
        let unknown = texts.is_empty() || texts.iter().any(|text| !text.empty.is_empty());
        // A word that is one unknown part names no folder: `$(cat /tmp/list)` too.
        let folder = has_a_slash(piece);
        found || (word.dynamic && unknown && folder && self.any_name_history(piece, scope))
    }

    /// Whether `piece`, which holds a part the hook cannot know, may be a history file with that
    /// part standing for any name ([`secretpath::any_name`]): a history file such a name leads to
    /// (`~/$h`), or, when the word starts with one, what follows it as a history file wherever it
    /// is (`"$D"/.zsh_history`), unless that spells no letter of one (`"$OUT/$NAME".*`).
    fn any_name_history(&self, piece: &str, scope: &Scope) -> bool {
        if let Some(texts) = self.unset_texts(piece, scope) {
            return texts.iter().any(|text| {
                let parts: Vec<&str> = text.text.split('/').collect();
                let only = |part: &&str| !part.is_empty() && part.chars().all(|c| c == UNSET);
                // What is spelled after a part that may be any folder, and beside one.
                let rest = match parts.iter().rposition(only) {
                    Some(at) => parts[at + 1..].join("/"),
                    None => text.text.clone(),
                };
                let rest = rest.replace(UNSET, "*");
                let named = rest.contains(char::is_alphanumeric);
                named && self.may_be_history(Path::new(&rest), targets::is_pattern(&rest))
            });
        }
        let known = |spelled: &str| secretpath::known_in(scope, spelled);
        let Some(any) = secretpath::any_name(piece, &known) else {
            return false;
        };
        let spelled = any.spellings.iter().map(|text| Word::spelled(text));
        let mut texts = spelled.flat_map(|word| scope.texts(&word));
        let pattern = |text: &str| targets::is_pattern(text);
        texts.any(|text| {
            let pattern = pattern(&text.text);
            self.is_history(&Text { pattern, ..text }, scope)
        }) || any
            .rests
            .iter()
            .filter(|rest| rest.contains(char::is_alphanumeric))
            .any(|rest| self.may_be_history(Path::new(rest), pattern(rest)))
    }

    /// A delete of a pattern in a temporary folder outside the project need not list it
    /// for ordinary cleanup patterns. Leave dot names, character classes and directory
    /// patterns to the ordinary matcher, including aliases normalized by secretpath.
    fn spares_temp_pattern(&self, text: &Text, scope: &Scope) -> bool {
        let raw = Path::new(&text.text);
        // A `..` may step back from a link out of the temporary folder: judged where it lands.
        if raw
            .parent()
            .is_some_and(|dir| targets::is_pattern(&dir.to_string_lossy()))
            || text.text.split('/').any(|part| part == "..")
        {
            return false;
        }
        let Some(path) = targets::absolute(&text.text, scope.dir.as_deref()) else {
            return false;
        };
        let Some(dir) = path.parent() else {
            return false;
        };
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        // A broad wildcard can name the literal history variable. Only skip a simple
        // extension pattern or one with an ordinary prefix. A Unix filename such as
        // `$HISTFILE:a.txt` matched by `*.txt` is not a reference to the variable.
        let prefixed = name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && name.bytes().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'*' | b'?')
            });
        // `*.Rhistory` takes `%R%\.Rhistory`, a `.Rhistory` by its Windows spelling.
        let extension = name.strip_prefix("*.").is_some_and(|ext| {
            !ext.is_empty()
                && ext.bytes().all(|c| c.is_ascii_alphanumeric())
                && !is_history_name(&format!(".{}", ext.to_ascii_lowercase()))
        });
        if !prefixed && !extension {
            return false;
        }
        // A temporary spelling can go through a link into a home or the project.
        let Ok(real) = crate::localfs::canonicalize(dir) else {
            return false;
        };
        let clear = |path: &Path| {
            !kept_at_home(path, &self.homes)
                && crate::gates::wipe::temp_outside_project(path, self.cwd)
        };
        if !clear(&path) || (!targets::same(dir, &real) && !clear(&real.join(name))) {
            return false;
        }
        // Protect a custom history filename, including a non-dot name under TMPDIR.
        // A component starting with a Windows variable can introduce separators
        // even in a single Unix filename (see secretpath::separators).
        if let Ok(file) = std::env::var("HISTFILE") {
            let home = self.names.first().map(String::as_str);
            let full = secretpath::normalize(&file, home);
            let here = |dir: &Path, file: &str| {
                Path::new(file)
                    .strip_prefix(targets::folded(dir))
                    .is_ok_and(|relative| {
                        relative.components().count() <= 1
                            || relative.to_string_lossy().starts_with('%')
                    })
            };
            if here(dir, &full) || here(&real, &full) {
                return false;
            }
            // Its folder through a link, looked up only when the pattern can take its name.
            let spelled = secretpath::fold(&file, home);
            let takes = |file: &str| {
                let last = file.rsplit('/').find(|part| !part.is_empty());
                let last = last.unwrap_or_default().to_ascii_lowercase();
                glob::Pattern::new(&name.to_ascii_lowercase())
                    .map_or(true, |pattern| pattern.matches(&last))
            };
            if (takes(&full) || takes(&file))
                && Path::new(&spelled).is_absolute()
                && physical(Path::new(&spelled)).is_some_and(|file| here(&real, &file))
            {
                return false;
            }
        }
        true
    }

    fn is_history(&self, text: &Text, scope: &Scope) -> bool {
        let dirs = scope.dirs();
        // Through links the line makes to places it spells out.
        let made = self.made.borrow();
        let led: Vec<Option<Vec<Text>>> = dirs.iter().map(|dir| made.led(text, *dir)).collect();
        drop(made);
        let all_led =
            !led.is_empty() && led.iter().flatten().filter(|l| !l.is_empty()).count() == led.len();
        // A `..` after a part that is not there, where the line could make a link there.
        if let Some(tail) = scope.unplaced(text).filter(|_| !all_led) {
            if self.may_be_history(&tail, text.pattern) {
                return true;
            }
        }
        // A name alone is a file only where there is one.
        let named = text.pattern || text.text.contains('/');
        let home = self.names.first().map(String::as_str);
        let history = |path: &PathBuf| {
            let full = secretpath::normalize(&path.to_string_lossy(), home);
            is_history_at(&full, path, &self.names) && (named || crate::localfs::exists(path))
        };
        // From each directory the command may be in: as the shell spells it, and where the system
        // has it after a `cd` through a link.
        let unpacked = dirs.iter().flat_map(|dir| self.unpacked(text, *dir));
        let unpacked: Vec<Text> = unpacked.collect();
        if led.iter().flatten().flatten().chain(&unpacked).any(|led| {
            let paths = led.paths(None);
            paths.iter().any(history) || through_links(led, None, &paths).iter().any(history)
        }) {
            return true;
        }
        for dir in dirs.iter().copied() {
            let mut paths = text.paths(dir);
            if paths.is_empty() && !text.pattern && !text.text.is_empty() {
                paths.push(PathBuf::from(&text.text));
            }
            if paths.iter().any(history)
                || through_links(text, dir, &paths).iter().any(history)
                || self.through_made(text, dir, &paths)
            {
                return true;
            }
        }
        // After a `cd` the hook cannot place, a relative path may be anywhere: by its name in each
        // home, and as in each worst folder, the homes, the project and `/`.
        let lost = dirs.iter().any(Option::is_none) || scope.unplaced_dir();
        let relative = !text.text.starts_with(['/', '~', '$', '\\']);
        if !(lost && relative) {
            return false;
        }
        // In a folder only a part that names nothing leads to, by its name alone.
        if let Some(tail) = self.tail.borrow().as_ref() {
            let rest = tail.join(&text.text);
            let last = rest
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            return last.is_some_and(|last| may_name_history(&last.to_lowercase()))
                && self.may_be_history(&rest, text.pattern);
        }
        let worst = self.homes.iter().map(PathBuf::as_path);
        let mut worst = worst.chain([self.cwd, Path::new("/")]);
        self.unplaced_dir(text) || worst.any(|dir| text.paths(Some(dir)).iter().any(history))
    }

    /// Whether the relative `text`, for a command in a directory the hook cannot place, may be a
    /// history file: each rest of it counts in each home, as after a `..` from a name that is not
    /// there. Only for one whose last part could name one, or a pattern.
    fn unplaced_dir(&self, text: &Text) -> bool {
        let relative = !text.text.starts_with(['/', '~', '$', '\\']);
        let last = text.text.trim_end_matches('/').rsplit('/').next();
        if !relative || !(text.pattern || may_name_history(last.unwrap_or_default())) {
            return false;
        }
        let parts: Vec<&str> = text.text.split('/').filter(|p| !p.is_empty()).collect();
        let mut rests = (0..parts.len()).map(|at| PathBuf::from(parts[at..].join("/")));
        rests.any(|rest| self.may_be_history(&rest, text.pattern))
    }

    /// The places `text`, for a command in `dir`, names through the links of an archive the line
    /// unpacks ([`Judge::unpacked`]), one link after another.
    fn unpacked(&self, text: &Text, dir: Option<&Path>) -> Vec<Text> {
        const MOST: usize = 4;
        let mut found: Vec<PathBuf> = Vec::new();
        let mut from: Vec<PathBuf> = match self.unpacked.is_empty() {
            true => return Vec::new(),
            false => targets::absolute(&text.text, dir).into_iter().collect(),
        };
        for _ in 0..MOST {
            let through = |path: &PathBuf| {
                let links = self.unpacked.iter();
                let led = links.filter_map(|(at, to)| Some(to.join(path.strip_prefix(at).ok()?)));
                led.collect::<Vec<_>>()
            };
            from = from.iter().flat_map(through).collect();
            from.retain(|path| !found.contains(path));
            found.extend(from.iter().cloned());
        }
        let named = |path: PathBuf| Text {
            text: path.to_string_lossy().into_owned(),
            pattern: text.pattern,
            ..Text::default()
        };
        found.into_iter().map(named).collect()
    }

    /// Whether `text`, for a command in `dir`, goes through a part the line makes
    /// ([`secretpath::Made`]) to what may be a history file: the rest after it counts in each home
    /// ([`Judge::may_be_history`]). Only for a word whose last part could name one, or a pattern;
    /// `readings` are the places its text names.
    fn through_made(&self, text: &Text, dir: Option<&Path>, readings: &[PathBuf]) -> bool {
        let last = text.text.trim_end_matches('/').rsplit('/').next();
        if !(text.pattern || may_name_history(last.unwrap_or_default())) {
            return false;
        }
        let spelled = match text.pattern {
            true => targets::absolute(&text.text, dir).into_iter().collect(),
            false => readings.to_vec(),
        };
        let made = self.made.borrow();
        let mut rests = spelled.iter().flat_map(|path| made.rests_of(path));
        rests.any(|made| self.may_be_history(&made.rest, text.pattern))
    }

    /// Whether `tail`, the rest of a path after a `..` that steps back from a name that is not
    /// there yet ([`Text::unplaced_of`]), may be a history file: a link the line makes there may lead
    /// into a home, so it counts in each home, and by the name of the hook's `HISTFILE`. A
    /// `pattern` is matched in the homes.
    fn may_be_history(&self, tail: &Path, pattern: bool) -> bool {
        let home = self.names.first().map(String::as_str);
        let named = histfile_name().is_some_and(|name| {
            let last = tail.file_name().map(|n| n.to_string_lossy().to_lowercase());
            last.as_deref() == Some(name.as_str())
        });
        let places = self.homes.iter().map(|h| h.join(tail));
        let places: Vec<PathBuf> = match pattern {
            true => places
                .flat_map(|p| targets::matches(&p.to_string_lossy(), None))
                .collect(),
            false => places.collect(),
        };
        named
            || places.iter().any(|path| {
                let full = secretpath::normalize(&path.to_string_lossy(), home);
                is_history_at(&full, path, &self.names)
            })
    }

    /// The string in interpreter code `code` (Perl's, with `perl`) that names a history file, or a command
    /// line that does, and that the code gives a call that reads or runs it, or one that lists the files a
    /// pattern matches where the code opens what it finds.
    fn code(&self, code: &str, perl: bool, scope: &Scope) -> Option<String> {
        let home = self.names.first()?;
        let opens_found = crate::gates::creddump::opens_found(&code.to_ascii_lowercase());
        let histfile = histfile_name();
        let named = |t: &str| {
            let lower = t.to_ascii_lowercase();
            lower.contains("hist")
                || lower.contains("_sessions")
                || lower.contains("dbshell")
                || histfile.as_deref().is_some_and(|name| lower.contains(name))
        };
        // A pattern may match one whose name it does not spell (`~/.zsh_h*`).
        let wanted = |t: &str| named(t) || (opens_found && t.contains(['*', '?', '[']));
        if !wanted(code) {
            return None;
        }
        let code = &match perl {
            true => perl_as_read(code),
            false => code.to_string(),
        };
        // `filled`: the code has the wildcards in it expanded, as a shell does.
        let is = |text: &str, filled: bool| {
            let word = Word {
                splits: filled,
                ..Word::default()
            };
            self.names(&word, text, scope)
        };
        if perl && opens_found {
            if let Some(found) = angled(code).into_iter().find(|text| is(text, true)) {
                return Some(found);
            }
        }
        let found = codeuse::taken(code, &wanted).into_iter().find(|(t, call)| {
            if t.contains(char::is_whitespace) {
                return runs(call) && self.line(&shell::parse(t), scope.clone()).is_some();
            }
            let address = file_address(t);
            let t = address.unwrap_or(t);
            // `homedir() + '/.zsh_history'`, `f"{home}/.zsh_history"`.
            let end = t.rsplit('}').next().unwrap_or(t).trim_start_matches('/');
            let joined =
                end.starts_with('.') && (names_home(code) || (perl && code.contains("$HOME")));
            let filled = opens_found && fills_in(call);
            // `fetch('file:///home/u/.zsh_history')`
            let fetched = address.is_some() && call.name.contains("fetch");
            (filled || (named(t) && (fetched || reads(call))))
                && (is(t, filled) || (joined && is(&format!("{home}/{end}"), filled)))
        });
        found.map(|(text, _)| text)
    }

    /// Whether the folder `path` holds a history file of a home, on disk.
    fn holds_history(&self, path: &Path) -> bool {
        let text = targets::folded(path);
        let text = text.trim_end_matches('/');
        // A regular file cannot contain a history folder. Its own name is still checked by
        // the caller, and a distinct home or tool folder may have the same folded spelling.
        let file = crate::localfs::symlink_metadata(path).is_ok_and(|meta| meta.is_file());
        if !file
            && kept_at_home(Path::new(&format!("{text}/x")), &self.homes)
            && self.in_folder(path, 1)
        {
            return true;
        }
        let places = self.places.get_or_init(|| {
            let homes = self.homes.iter();
            let tools = homes
                .clone()
                .flat_map(|h| HOME_DIRS.iter().map(|d| h.join(d)));
            homes
                .cloned()
                .chain(tools)
                .map(|place| {
                    let folded = targets::folded(&place);
                    (place, folded)
                })
                .collect()
        });
        places.iter().any(|(place, inner)| {
            let rest = inner.trim_end_matches('/').strip_prefix(text);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                && self.in_folder(place, 1)
        })
    }

    /// Whether `dir` has a history file of a home, or one of its folders does, `depth` levels down.
    fn in_folder(&self, dir: &Path, depth: usize) -> bool {
        let Ok(entries) = crate::localfs::read_dir(dir) else {
            return false;
        };
        let mut entries = entries.filter_map(Result::ok).take(MAX_ENTRIES);
        // A home's own folders are the tools' above.
        let home = targets::is_home(dir, &self.homes);
        entries.any(|entry| {
            let path = entry.path();
            let full = targets::folded(&path);
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => depth > 0 && !home && self.in_folder(&path, depth - 1),
                _ => is_named(&full) && kept_at_home(Path::new(&full), &self.homes),
            }
        })
    }
}

/// Whether `cmd` shows nothing of what it reads but a number, or whether there is something: `wc -l`,
/// `grep -c`, `grep -q`.
fn counts(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    let mut args = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    let counted = |w: &str| match w.strip_prefix('-') {
        Some("-count" | "-quiet" | "-silent") => true,
        Some(long) if long.starts_with('-') => false,
        // Up to the first letter that takes the rest as its value (`-ec`, `-C2`).
        Some(letters) => letters
            .chars()
            .take_while(|c| !"efmABCdDgtTEjMr".contains(*c))
            .any(|c| matches!(c, 'c' | 'q')),
        None => false,
    };
    match program.as_str() {
        "wc" => !args.any(|w| w.starts_with("--files")),
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" => args.any(counted),
        _ => false,
    }
}

/// Whether `cmd`, a git command, prints file content.
fn git_reads(cmd: &SimpleCommand) -> bool {
    let mut words = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        if matches!(
            word,
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            words.next();
        } else if !word.starts_with('-') {
            return GIT_READERS.contains(&word);
        }
    }
    false
}

fn is_perl(program: &str) -> bool {
    program.starts_with("perl")
}

/// Perl code with its home as a shell spells it, since a brace would end what the code gives a call, and
/// `q{…}` and `qq{…}` as the strings they are.
fn perl_as_read(code: &str) -> String {
    let homes = ["$ENV{HOME}", "$ENV{'HOME'}", "$ENV{\"HOME\"}"];
    let code = homes
        .iter()
        .fold(code.to_string(), |code, home| code.replace(home, "$HOME"));
    let mut out = String::with_capacity(code.len());
    let mut rest = code.as_str();
    while let Some(at) = rest.find(['{', '(']) {
        let (before, body) = rest.split_at(at + 1);
        let close = if before.ends_with('{') { '}' } else { ')' };
        let ahead = &before[..at];
        let ahead = ahead.strip_suffix("qq").or(ahead.strip_suffix('q'));
        let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '%' | '&');
        let ahead = ahead.filter(|ahead| !ahead.ends_with(word));
        let end = ahead.and_then(|_| body.find([close, '"', '\n', '{', '(']));
        let end = end.filter(|end| body[*end..].starts_with(close));
        match ahead.zip(end) {
            Some((ahead, end)) => {
                out.extend([ahead, "\"", &body[..end], "\""]);
                rest = &body[end + 1..];
            }
            None => {
                out.push_str(before);
                rest = body;
            }
        }
    }
    out + rest
}

/// Whether `call` lists the files that the pattern it takes matches.
fn fills_in(call: &Call) -> bool {
    let name = call.name.as_str();
    matches!(
        name,
        "glob" | "bsd_glob" | "iglob" | "rglob" | "globsync" | "globby"
    )
}

/// The patterns that Perl code fills in without a call: `<~/.zsh_history>`. A match pattern and a
/// string that hold such text name nothing.
fn angled(code: &str) -> Vec<String> {
    let code = crate::gates::creddump::blank_patterns(code, "perl", false);
    let in_string = crate::gates::creddump::string_bytes(&code);
    let pattern = |(at, _): (usize, &str)| {
        let rest = &code[at + 1..];
        let end = rest.find(|c: char| matches!(c, '<' | '>') || c.is_whitespace())?;
        let text = &rest[..end];
        let path = text.starts_with(['/', '~', '$']) && text.contains('/');
        (path && !in_string[at] && rest[end..].starts_with('>')).then(|| text.to_string())
    };
    code.match_indices('<').filter_map(pattern).collect()
}

/// Whether `call` runs a command line or a program given as a list.
fn runs(call: &Call) -> bool {
    let parts = ["system", "popen", "exec", "spawn", "output", "shell"];
    matches!(call.name.as_str(), "run" | "call" | "check_call")
        || parts.iter().any(|part| call.name.contains(part))
}

/// Whether `call` reads, copies or hands on the file it takes, by its name (`readFileSync`,
/// `read_text`, `copyfile`, `connect`, …). One that only handles the path (`exists`, `getsize`,
/// `replace`, `append`) does not.
fn reads(call: &Call) -> bool {
    let parts = [
        "open", "read", "load", "copy", "import", "connect", "upload", "send", "lines", "database",
        "stream", "contents",
    ];
    let only_lists = || {
        let first = call.arguments.split(['\'', '"']).nth(1).unwrap_or_default();
        METADATA.contains(&first)
    };
    matches!(
        call.name.as_str(),
        "file" | "cp" | "cpsync" | "move" | "rename" | "renamesync" | "link" | "symlink" | "input"
    ) || parts.iter().any(|part| call.name.contains(part))
        || (runs(call) && !only_lists())
}

/// Most entries of a folder looked at for history files.
const MAX_ENTRIES: usize = 512;

/// The words that name what `program` reads with everything below it; `None` when it does not with
/// `args`.
pub(crate) fn tree_roots<'a>(program: &str, args: &'a [Word]) -> Option<Vec<&'a Word>> {
    let flag = |long: &[&str], short: &[char]| {
        args.iter().any(|w| match w.text.strip_prefix("--") {
            Some(name) => long.contains(&name.split('=').next().unwrap_or(name)),
            None => w.text.starts_with('-') && w.text.contains(short),
        })
    };
    let operands = || -> Vec<&Word> {
        let words = args.iter();
        words.filter(|w| !w.text.starts_with('-')).collect()
    };
    match program {
        "grep" | "egrep" | "fgrep" | "zgrep" if !flag(&GREP_RECURSES, &['r', 'R']) => None,
        "cp" | "scp" if !flag(&["recursive", "archive"], &['r', 'R', 'a']) => None,
        // `rg --files` lists names.
        p if is_search(p) && args.iter().any(|w| w.text == "--files") => None,
        p if is_search(p) => Some(search_words(args).1),
        // The last one, or the value of `cp -t`, is where a copy goes.
        "cp" | "scp" | "rsync" | "ditto" | "rclone" => {
            let mut args = args.iter();
            let into = args.find(|w| matches!(w.text.as_str(), "-t" | "--target-directory"));
            let dest = into.filter(|_| program == "cp").and_then(|_| args.next());
            let mut roots = operands();
            match dest {
                Some(dest) => roots.retain(|w| !std::ptr::eq(*w, dest)),
                None => {
                    roots.pop();
                }
            }
            Some(roots)
        }
        "tar" | "gtar" | "bsdtar" => {
            // `tar czf`, `tar -czf`: what unpacks or lists an archive reads no tree.
            let packs = |t: &str| t.contains(['c', 'r', 'u']);
            let bundle = args
                .first()
                .is_some_and(|w| w.text.chars().all(|c| c.is_ascii_alphabetic()) && packs(&w.text));
            let long = ["create", "append", "update", "catenate", "concatenate"];
            (bundle || flag(&long, &['c', 'r', 'u'])).then(operands)
        }
        "find" => {
            if !find_reads(args) {
                return None;
            }
            let starts = args.iter().take_while(|w| {
                !w.text.starts_with('-') && !matches!(w.text.as_str(), "(" | "!" | "\\(" | "\\!")
            });
            Some(starts.collect())
        }
        p => TREE_READERS.contains(&p).then(operands),
    }
}

/// Whether `program` searches files for a pattern.
fn is_search(program: &str) -> bool {
    RECURSIVE_SEARCHERS.contains(&program)
        || matches!(program, "grep" | "egrep" | "fgrep" | "zgrep")
}

/// What a search with `args` looks for (its first operand, or the values of `-e`), and where.
fn search_words(args: &[Word]) -> (Vec<&Word>, Vec<&Word>) {
    let mut sought: Vec<&Word> = Vec::new();
    let mut places: Vec<&Word> = Vec::new();
    let mut given = false;
    let mut args = args.iter();
    while let Some(word) = args.next() {
        let text = word.text.as_str();
        if !text.starts_with('-') {
            places.push(word);
            continue;
        }
        given |= ["-e", "-f", "--regexp", "--file"]
            .iter()
            .any(|f| text.starts_with(f));
        if VALUE_FLAGS.contains(&text) {
            let value = args.next();
            if matches!(text, "-e" | "--regexp") {
                sought.extend(value);
            }
        }
    }
    if !given && !places.is_empty() {
        sought.push(places.remove(0));
    }
    (sought, places)
}

/// Whether a `find` with `args` hands a program that reads files ones that may be history: `-exec
/// cat`, with no `-type d` and no name test that leaves every history name out.
fn find_reads(args: &[Word]) -> bool {
    let tests: Vec<(&str, &str, bool)> = args
        .windows(2)
        .enumerate()
        .map(|(i, pair)| {
            let before = i.checked_sub(1).and_then(|i| args.get(i));
            let negated = before.is_some_and(|w| matches!(w.text.as_str(), "!" | "-not" | "\\!"));
            (pair[0].text.as_str(), pair[1].text.as_str(), negated)
        })
        .collect();
    let reads = tests.iter().any(|(test, program, _)| {
        matches!(*test, "-exec" | "-execdir" | "-ok" | "-okdir")
            && !METADATA.contains(&shell::base_name(program).as_str())
            && !matches!(shell::base_name(program).as_str(), "rm" | "unlink")
    });
    let wanted = |names: &[&str]| -> Vec<&str> {
        let tests = tests
            .iter()
            .filter(|(test, _, not)| !not && names.contains(test));
        tests.map(|(_, value, _)| *value).collect()
    };
    let names = wanted(&["-name", "-iname", "-path", "-ipath", "-wholename"]);
    let spared = !names.is_empty() && !names.iter().any(|name| may_match_history(name));
    reads && !spared && !wanted(&["-type"]).contains(&"d")
}

/// Whether the last part of the pattern `pattern` matches the name of a history file.
fn may_match_history(pattern: &str) -> bool {
    let lower = pattern.to_lowercase();
    let last = lower.rsplit('/').next().unwrap_or(&lower);
    let Ok(last) = glob::Pattern::new(last) else {
        return true;
    };
    let in_dir = IN_DIR.iter().map(|(_, name)| *name);
    let mut names = NAMES.iter().copied().chain(in_dir).chain(OTHER_NAMES);
    names.any(|name| last.matches(name))
}

/// The path of `text`, a `file:` address (`file://localhost/home/u/.zsh_history`).
fn file_address(text: &str) -> Option<&str> {
    let (scheme, rest) = text.split_once(':')?;
    scheme
        .eq_ignore_ascii_case("file")
        .then(|| crate::localfs::file_address_path(rest))
}

/// The words of `text` a path may hide in: the whole, the part after `=` or `@` and those around `:`
/// (`--file=~/.zsh_history`, `-F f=@$HOME/.zsh_history`, `-v ~/.zsh_history:/h`).
fn pieces(text: &str) -> Vec<&str> {
    let mut out = vec![text];
    // `--mount type=bind,src=~/.zsh_history,dst=/h` is a list of them.
    for part in text.split(',') {
        let value = part.split_once('=').map_or(part, |(_, value)| value);
        let value = value.strip_prefix('@').unwrap_or(value);
        out.push(value);
        if let Some((before, after)) = value.split_once(':') {
            out.extend([before, file_address(value).unwrap_or(after)]);
        }
    }
    out.retain(|piece| !piece.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Vec<String> {
        vec!["/home/u".to_string()]
    }

    /// Use a child for a private HOME, TMPDIR and HISTFILE without mutating the environment
    /// of other tests. The history file kept in the run directory counts even in the temp tree.
    #[test]
    fn a_temp_delete_lists_only_patterns_that_can_name_history() {
        const CWD: &str = "SAFE_AI_SKILL_HISTORY_TEST_PROJECT";
        let Some(cwd) = std::env::var_os(CWD) else {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!("history-{}-{stamp}", std::process::id()));
            let temp = root.join("temp");
            let project = root.join("project");
            let home = root.join("home");
            for dir in [temp.join("custom"), project.join(".git"), home.clone()] {
                std::fs::create_dir_all(dir).unwrap();
            }
            for name in [
                "trash.txt",
                ".Rhistory",
                ".gdb_history",
                "custom/retain.txt",
            ] {
                std::fs::write(temp.join(name), "test").unwrap();
            }
            // These are ordinary filenames on Unix, not the file the shell writes.
            #[cfg(unix)]
            for name in [
                "$HISTFILE:a.txt",
                "${HISTFILE}:a.txt",
                r"%F%\.gdb_history",
                r"%F%\.rhistory",
                r"%R%\.Rhistory",
            ] {
                std::fs::write(temp.join(name), "test").unwrap();
            }
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "gates::history::tests::a_temp_delete_lists_only_patterns_that_can_name_history",
                ])
                .env(CWD, project)
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("TMPDIR", &temp)
                .env("TMP", &temp)
                .env("TEMP", &temp)
                .env_remove("CLAUDE_PROJECT_DIR")
                .env_remove("HISTFILE");
            let unset = child.output().unwrap();
            let custom = child
                .env("HISTFILE", temp.join("custom/retain.txt"))
                .output()
                .unwrap();
            let folded = child
                .env("HISTFILE", temp.join("custom/RETAIN.TXT"))
                .output()
                .unwrap();
            std::fs::remove_dir_all(root).unwrap();
            for result in [unset, custom, folded] {
                let stdout = String::from_utf8_lossy(&result.stdout);
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert!(
                    result.status.success() && stdout.contains("1 passed"),
                    "{stdout}\n{stderr}"
                );
            }
            return;
        };
        let check = |line| decide_bash(line, Path::new(&cwd), &Policy::default(), Tier::Relaxed);
        let reads = || crate::localfs::DIRS_READ.with(std::cell::Cell::get);
        let before = reads();
        for command in [
            r#"rm "$TMPDIR"/*.txt"#,
            r#"rm -rf "$TMPDIR"/trash*"#,
            r#"cd "$TMPDIR" && rm -rf trash*"#,
        ] {
            assert_eq!(check(command), None, "{command}");
        }
        let listed = reads() - before;
        #[cfg(unix)]
        assert!(matches!(
            check(r#"rm "$TMPDIR"/%F*"#),
            Some(Verdict::Deny(_))
        ));
        // An extension that is a history file's name is no ordinary cleanup pattern:
        // `*.rhistory` matches `%F%\.rhistory`, which names a `.rhistory`.
        #[cfg(unix)]
        for command in [r#"rm "$TMPDIR"/*.rhistory"#, r#"rm "$TMPDIR"/*.Rhistory"#] {
            assert!(
                matches!(check(command), Some(Verdict::Deny(_))),
                "{command}"
            );
        }
        for command in [
            r#"rm "$TMPDIR"/.Rhist*"#,
            r#"rm -rf "$TMPDIR"/.gdb_*"#,
            r#"rm "$HISTFILE""#,
            r#"zip o.zip "$TMPDIR"/.Rhist*"#,
        ] {
            assert!(
                matches!(check(command), Some(Verdict::Deny(_))),
                "{command}"
            );
        }
        for command in [
            r#"cd "$TMPDIR" && rm custom/*.txt"#,
            r#"tar czf o.tgz "$TMPDIR"/custom/*.txt"#,
        ] {
            let verdict = check(command);
            if std::env::var_os("HISTFILE").is_some() {
                assert!(matches!(verdict, Some(Verdict::Deny(_))), "{command}");
            } else {
                assert_eq!(verdict, None, "{command}");
            }
        }
        assert_eq!(listed, 0);
    }

    /// The file `HISTFILE` names counts however a command spells its folder (through a link to
    /// it, as `/tmp` is to `/private/tmp` on macOS) and whatever its name (`shell.log` holds no
    /// `hist`). In a child, for a private `HISTFILE`.
    #[cfg(unix)]
    #[test]
    fn histfile_is_matched_as_a_file_not_as_text() {
        const ROOT: &str = "SAFE_AI_SKILL_HISTFILE_TEST_ROOT";
        let Some(root) = std::env::var_os(ROOT).map(PathBuf::from) else {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            // No word of the gate's prefilter in the folder names.
            let root = std::env::temp_dir().join(format!("hgap-{}-{stamp}", std::process::id()));
            let (real, home, project) =
                (root.join("real"), root.join("home"), root.join("project"));
            for dir in [real.join("custom"), home.clone(), project.join(".git")] {
                std::fs::create_dir_all(dir).unwrap();
            }
            for file in [
                real.join("myhist.txt"),
                real.join("shell.log"),
                real.join("other.log"),
                real.join("custom/keep.txt"),
                project.join("shell.log"),
            ] {
                std::fs::write(file, "test").unwrap();
            }
            let alias = root.join("alias");
            std::os::unix::fs::symlink(&real, &alias).unwrap();
            let mut runs = Vec::new();
            for histfile in [
                None,
                Some(alias.join("myhist.txt")),
                Some(real.join("myhist.txt")),
                Some(real.join("shell.log")),
                Some(alias.join("shell.log")),
                Some(project.join("shell.log")),
            ] {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap());
                child
                    .args([
                        "--exact",
                        "gates::history::tests::histfile_is_matched_as_a_file_not_as_text",
                    ])
                    .env(ROOT, &root)
                    .env("HOME", &home)
                    .env_remove("CLAUDE_PROJECT_DIR")
                    .env_remove("HISTFILE");
                if let Some(file) = &histfile {
                    child.env("HISTFILE", file);
                }
                runs.push((histfile, child.output().unwrap()));
            }
            std::fs::remove_dir_all(&root).unwrap();
            let failed: Vec<String> = runs
                .iter()
                .filter_map(|(histfile, result)| {
                    let stdout = String::from_utf8_lossy(&result.stdout);
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    let passed = result.status.success() && stdout.contains("1 passed");
                    (!passed).then(|| format!("HISTFILE={histfile:?}\n{stdout}\n{stderr}"))
                })
                .collect();
            assert!(failed.is_empty(), "{}", failed.join("\n---\n"));
            return;
        };
        let (real, alias, project) = (root.join("real"), root.join("alias"), root.join("project"));
        let check = |line: &str| decide_bash(line, &project, &Policy::default(), Tier::Relaxed);
        let denied = |line: &str| assert!(matches!(check(line), Some(Verdict::Deny(_))), "{line}");
        let silent = |line: &str| assert_eq!(check(line), None, "{line}");
        let (r, a) = (real.display(), alias.display());
        silent(&format!("cat {r}/other.log"));
        silent(&format!("rm {a}/custom/*.txt"));
        let Some(file) = std::env::var_os("HISTFILE").map(PathBuf::from) else {
            // Without one, these are ordinary files, and the prefilter passes no such line.
            assert!(!may_concern("cat /x/shell.log"));
            for line in [
                format!("cat {r}/myhist.txt"),
                format!("cat {a}/shell.log"),
                "cat shell.log".to_string(),
            ] {
                silent(&line);
            }
            return;
        };
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        // Only a line that names the file passes the prefilter, which looks at no file.
        assert!(may_concern(&format!("cat /x/{}", name.to_uppercase())));
        assert!(!may_concern("cat /x/other.log"));
        let in_project = file.starts_with(&project);
        let dirs = match in_project {
            true => vec![project.clone()],
            false => vec![real.clone(), alias.clone()],
        };
        for dir in &dirs {
            let d = dir.display();
            denied(&format!("cat {d}/{name}"));
            denied(&format!("rm {d}/{name}"));
            denied(&format!("python3 -c \"print(open('{d}/{name}').read())\""));
            silent(&format!("ls -l {d}/{name}"));
            silent(&format!("cat {d}/{name}.bak"));
        }
        if in_project {
            // A name alone, where the file is.
            denied(&format!("cat {name}"));
            denied(&format!("python3 -c \"print(open('{name}').read())\""));
        } else {
            // A cleanup pattern of its folder, in either spelling, lists the folder.
            let ext = name.rsplit('.').next().unwrap();
            denied(&format!("rm {r}/*.{ext}"));
            denied(&format!("rm {a}/*.{ext}"));
        }
    }

    #[test]
    fn names_anywhere_and_in_their_directories() {
        for path in [
            "/home/u/.zsh_history",
            "/home/u/.bash_history",
            "/home/u/.local/share/fish/fish_history",
            "/home/u/.local/share/fish/work_history",
            "/home/u/.config/nushell/history.txt",
            "/home/u/.local/share/atuin/history.db",
            "/home/u/.ipython/profile_default/history.sqlite",
            "/home/u/.julia/logs/repl_history.jl",
            "/home/u/.zsh_sessions/abc.history",
            "/home/u/.history",
            "/users/other/.psql_history",
            "c:/users/me/appdata/roaming/microsoft/windows/powershell/psreadline/consolehost_history.txt",
            "/srv/proj/.rhistory",
            "$histfile",
        ] {
            assert!(is_history(path, &homes()), "{path}");
        }
        for path in [
            // No tool keeps its history there.
            "/home/u/dev/proj/.bash_history",
            "c:/users/me/appdata/local/temp/h/.bash_history",
            "relative/.psql_history",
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
    fn what_a_reader_starts_from() {
        let roots = |command: &str| -> Option<String> {
            let parsed = shell::parse(command);
            // The command itself comes after those it runs (`find … -exec cat {} +`).
            let cmd = parsed.commands.last()?;
            let roots = tree_roots(&cmd.program(), &cmd.words[1..])?;
            Some(
                roots
                    .iter()
                    .map(|w| w.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        };
        for (command, want) in [
            ("grep -rn -A 3 x ~ b", "~ b"),
            ("grep -r -e x -e y ~", "~"),
            ("rg '~' docs", "docs"),
            ("rg -f patterns ~", "~"),
            ("cp -r a b c", "a b"),
            ("cp -r -t d a b", "a b"),
            ("rsync -a -t a/ b/", "a/"),
            ("tar czf o.tgz a", "czf o.tgz a"),
            ("tar -C d -cf o.tar a", "d o.tar a"),
            ("tar --create --file o.tar a", "o.tar a"),
            ("find a b -exec cat {} +", "a b"),
            ("find a -not -name '*.x' -exec cat {} +", "a"),
            ("find a -name '*_history' -exec cat {} +", "a"),
            ("zip -r o.zip a", "o.zip a"),
        ] {
            assert_eq!(roots(command).as_deref(), Some(want), "{command}");
        }
        for command in [
            "grep x ~",
            "cp a b",
            "tar xzf a.tgz -C ~",
            "tar -xvf a.tar",
            "tar tf a.tar",
            "tar --exclude c -xf a.tar",
            "find ~ -name '*.log'",
            "find ~ -exec ls -la {} +",
            "find ~ -type d -exec tar cf x {} +",
            "find ~ -name '*.log' -o -name '*.md' -exec cat {} +",
            "find ~ -type f -exec rm {} +",
            "ls -R ~",
        ] {
            assert_eq!(roots(command), None, "{command}");
        }
    }

    /// Perl's own spellings of a path: the home, a quote operator, and a pattern between angle brackets.
    #[test]
    fn perl_code_is_read_with_its_paths_as_strings() {
        for (code, read) in [
            ("open(F, q{~/a b})", "open(F, \"~/a b\")"),
            ("glob(qq(~/a))", "glob(\"~/a\")"),
            ("$ENV{HOME}.'/a'", "$HOME.'/a'"),
            (
                "$q{a} + seq{b} + q{\"c\"} + q{d",
                "$q{a} + seq{b} + q{\"c\"} + q{d",
            ),
        ] {
            assert_eq!(perl_as_read(code), read);
        }
        assert_eq!(
            angled("<~/a>; <$HOME/b*>; <F>; <$h>; 1<2"),
            ["~/a", "$HOME/b*"]
        );
        let text = "print '<~/a>'; m{<~/a>}; $x</a && $y>1";
        assert!(angled(text).is_empty(), "{:?}", angled(text));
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

    /// A `..` after a link leads where the link points: a history file in the home it reaches is
    /// one, as when the home is spelled. Behind a folder `..` stays where it was.
    #[cfg(unix)]
    #[test]
    fn a_history_file_reached_through_a_link_and_dotdot_is_one() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("history-dotdot-{}-{stamp}", std::process::id()));
        let (home, temp) = (base.join("home"), base.join("temp"));
        for dir in [home.join("x"), temp.join("real")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(home.join(".zsh_history"), ": 1:0;ls\n").unwrap();
        std::os::unix::fs::symlink(home.join("x"), temp.join("link")).unwrap();
        // As the hook has them: the home as given and resolved.
        let homes = vec![home.clone(), std::fs::canonicalize(&home).unwrap()];
        let judge = Judge {
            cwd: &temp,
            names: homes
                .iter()
                .map(|h| h.to_string_lossy().into_owned())
                .collect(),
            homes,
            places: std::cell::OnceCell::new(),
            made: std::cell::RefCell::default(),
            unpacked: Vec::new(),
            line: LineNames::default(),
            tail: std::cell::RefCell::default(),
        };
        let env = |_: &str| None;
        let found = |line: &str| {
            let start = Scope::new(&env, Some(&home), None, &temp, false);
            judge.line(&shell::parse(line), start)
        };
        let t = temp.display();
        for line in [
            format!("cat {t}/link/../.zsh_history"),
            "cat link/../.zsh_history".to_string(),
            "cat link/../x/../.zsh_history".to_string(),
            format!("tail -n 50 < {t}/link/../.zsh_history"),
            format!("cp {t}/link/../.zsh*y /dev/null"),
            // Where a `..` after a name that is not there yet leads is not known: a link the line
            // makes there may point into the home.
            format!(
                "ln -s {} {t}/new && cat {t}/new/../.zsh_history",
                home.join("x").display()
            ),
            // Only on a line that names a way to make a link there.
            format!("ln -s \"$X\" {t}/missing && cat {t}/missing/../.zsh_history"),
            format!("ln -s \"$X\" {t}/missing && cat {t}/missing/../.zsh*y"),
            "ln -s \"$X\" made && cd made && cat ../.zsh_history".to_string(),
            // After a `cd`, the folder as spelled and where the system has it.
            format!("cd {t}/link/.. && cat .zsh_history"),
        ] {
            assert!(found(&line).is_some(), "{line}");
        }
        for line in [
            format!("cat {t}/real/../.zsh_history"),
            format!("cat {t}/missing/../notes.txt"),
            format!("cat {t}/missing/../*.txt"),
            // A line that makes no link folds such a `..` as text.
            format!("cat {t}/missing/../.zsh_history"),
            format!("cat {t}/missing/../.zsh*y"),
            "mkdir -p made && cd made && cat ../.zsh_history".to_string(),
            format!("./setup.sh && cat {t}/missing/../.zsh_history"),
            format!("python3 x.py && cat {t}/missing/../.zsh*y"),
            "./setup.sh && cd made && cat ../.zsh_history".to_string(),
        ] {
            assert_eq!(found(&line), None, "{line}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A link with no `..` after it leads into the home too: a word whose last part could name a
    /// history file, or a pattern, and a folder a recursive reader takes whole, are also read with
    /// their folders resolved where their links lead. Another word costs no lookup.
    #[cfg(unix)]
    #[test]
    fn a_history_file_reached_through_a_link_without_dotdot_is_one() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("history-nodots-{}-{stamp}", std::process::id()));
        let (home, temp, proj) = (base.join("home"), base.join("temp"), base.join("proj"));
        for dir in [home.join("x"), temp.join("a"), proj.join("src")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(home.join(".zsh_history"), ": 1:0;ls\n").unwrap();
        std::fs::write(home.join("notes.txt"), "n\n").unwrap();
        std::fs::write(temp.join("a/.zsh_history"), ": 1:0;ls\n").unwrap();
        std::fs::write(proj.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::os::unix::fs::symlink(&home, temp.join("h")).unwrap();
        let homes = vec![home.clone(), std::fs::canonicalize(&home).unwrap()];
        let env = |_: &str| None;
        // As the hook judges a line: with what it makes ([`secretpath::Made`]).
        let found = |line: &str| {
            let parsed = shell::parse(line);
            let judge = Judge {
                cwd: &proj,
                names: homes
                    .iter()
                    .map(|h| h.to_string_lossy().into_owned())
                    .collect(),
                homes: homes.clone(),
                places: std::cell::OnceCell::new(),
                made: std::cell::RefCell::new(secretpath::Made::of(&parsed, &proj)),
                unpacked: Vec::new(),
                line: LineNames::of(&parsed),
                tail: std::cell::RefCell::default(),
            };
            let start = Scope::new(&env, Some(&home), None, &proj, false);
            judge.line(&parsed, start)
        };
        let t = temp.display();
        let mut wrong = Vec::new();
        for line in [
            format!("cat {t}/h/.zsh_history"),
            format!("rm {t}/h/.zsh_history"),
            format!("tail -n 50 < {t}/h/.zsh_history"),
            format!("cp {t}/h/.zsh*y {t}/a/copy"),
            format!("cd {t}/h && cat .zsh_history"),
            format!("cd {t} && cat h/.zsh_history"),
            // A folder read whole through a link.
            format!("tar czhf {t}/a/home.tgz {t}/h"),
            format!("tar czf {t}/a/home.tgz {t}/h/"),
            format!("cp -RL {t}/h {t}/a/copy"),
            format!("cp -a {t}/h/ {t}/a/copy"),
            format!("cp -r {t}/h {t}/a/copy"),
            format!("grep -r token {t}/h"),
            // From a folder the hook cannot place, by name.
            "cd \"$(cat dir.txt)\" && cat .zsh_history".to_string(),
            // A name the hook cannot know stands for any name.
            "h=$(printf .zsh_hi; printf story); cat ~/$h".to_string(),
            "cat \"$SAS_LANE_G_UNSET\"/.zsh_history".to_string(),
            // Through a link the line makes.
            format!("ln -s ~ {t}/q && cat {t}/q/.zsh_history"),
        ] {
            if found(&line).is_none() {
                wrong.push(format!("silent: {line}"));
            }
        }
        let lookups = || secretpath::RESOLVED.with(std::cell::Cell::get);
        for line in [
            format!("cat {t}/a/.zsh_history"),
            format!("cat {t}/h/*.txt"),
            "cat src/main.rs".to_string(),
            format!("cat {t}/h/notes.txt"),
            format!("tar czf {t}/a/src.tgz {t}/a"),
            // The link itself, and nothing it leads to.
            format!("tar czf {t}/a/home.tgz {t}/h"),
            format!("cp -a {t}/h {t}/a/copy"),
            format!("rsync -a {t}/h {t}/a/"),
            "grep -r main src".to_string(),
            "cd \"$(mktemp -d)\" && cat notes.txt".to_string(),
            // A fresh temporary folder holds nothing yet.
            "cd \"$(mktemp -d)\" && cat .zsh_history".to_string(),
            "cat \"$SAS_LANE_G_UNSET\"/output.log".to_string(),
            format!("ln -s {t}/a {t}/q && cat {t}/q/notes.txt"),
            "f=$(git rev-parse --short HEAD); echo \"$f\"".to_string(),
            "ls ~/\"Documents\"".to_string(),
        ] {
            if let Some(shown) = found(&line) {
                wrong.push(format!("denied: {line} ({shown})"));
            }
        }
        assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
        // Neither a word that names no history file nor one whose folders are spelled plainly.
        let before = lookups();
        for line in [
            "cat src/main.rs".to_string(),
            format!("cat {t}/h/notes.txt"),
        ] {
            assert_eq!(found(&line), None, "{line}");
        }
        assert_eq!(
            lookups(),
            before,
            "a word that names no history file was looked up"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}

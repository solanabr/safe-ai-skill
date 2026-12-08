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
//! - the file the hook's own `HISTFILE` names, and the word `$HISTFILE` itself.
//!
//! [`decide_bash`] denies a Bash command that names one, whatever the program, metadata commands
//! (`ls`, `stat`, `test`, …) and counts (`wc -l`, `grep -c`) excepted: readers, `cp`, `tar`, editors, a script given the path,
//! interpreter code that gives the path to a call that reads ([`reads`]), an input or output
//! redirect, `xargs -a`, a variable the line set, a pattern the shell expands to one, and a recursive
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
//! under another name, and a process that reads it (a script, a compiled helper).

use std::path::{Path, PathBuf};

use crate::context::shell::{self, Parsed, SimpleCommand, Streams, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::codeuse::{self, names_home, Call};
use crate::gates::creddump::VALUE_FLAGS;
use crate::gates::secretpath;
use crate::gates::targets::{self, Scope, Text};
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
    "declare", "typeset", "local", "readonly", "alias", "for", "select",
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
    std::env::var("HISTFILE")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .is_some_and(|h| {
            let home = homes.first().map(String::as_str);
            secretpath::normalize(&h, home).trim_end_matches('/') == full
        })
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
    let judge = Judge {
        names: names.collect(),
        homes,
    };
    let home = judge.homes.first().map(PathBuf::as_path);
    let start = Scope::new(&env, home, None, cwd, true);
    let shown = judge.line(&shell::parse(command), start)?;
    Some(deny(&shown))
}

/// Whether `command` can name a history file at all, by a pattern too, or run a recursive reader
/// (lowercase needles).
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
struct Judge {
    homes: Vec<PathBuf>,
    /// The same, as text.
    names: Vec<String>,
}

impl Judge {
    /// The first part of the line `parsed`, whose start sees `start`, that names a history file.
    fn line(&self, parsed: &Parsed, start: Scope) -> Option<String> {
        let mut found: Option<String> = None;
        let end = targets::walk(parsed, start, &mut |cmd, streams, scope| {
            if found.is_none() {
                found = self.command(cmd, streams, scope);
            }
        });
        // What `xargs -a` reads, and what a loop or a group reads and writes.
        let files = parsed.input_files.iter().chain(&parsed.output_files);
        let files = files.filter(|f| !parsed.is_claimed(f));
        let mut files = parsed.arg_files.iter().chain(files);
        found
            .or_else(|| {
                let file = files.find(|f| self.names(&Word::spelled(f), f, &end))?;
                Some(file.clone())
            })
            .or_else(|| parsed.stdin_code.iter().find_map(|c| self.code(c, &end)))
    }

    /// The word of `cmd` that names a history file, when one does and `cmd` reads or changes it.
    fn command(
        &self,
        cmd: &SimpleCommand,
        streams: Option<&Streams>,
        scope: &Scope,
    ) -> Option<String> {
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
        let holds = |w: &&Word| scope.paths(w).iter().any(|p| self.holds_history(p));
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
        for word in args.iter().chain(given) {
            // What a search looks for is text, and what runs in a container reads its files.
            let mounts = word.text.contains(':')
                || word.text.contains("src=")
                || word.text.contains("source=");
            if sought.iter().any(|w| std::ptr::eq(*w, word)) || (inside && !mounts) {
                continue;
            }
            if let Some(piece) = pieces(&word.text)
                .into_iter()
                .find(|piece| self.names(word, piece, scope))
            {
                return Some(piece.to_string());
            }
            let is_code = |c: char| c.is_whitespace() || "()'\";".contains(c);
            if code && word.text.contains(is_code) {
                if let Some(shown) = self.code(&word.text, scope) {
                    return Some(shown);
                }
            }
        }
        None
    }

    /// Whether `piece`, a part of `word`, names a history file in a command that sees `scope`.
    fn names(&self, word: &Word, piece: &str, scope: &Scope) -> bool {
        // A longer one, or one of several lines, is text.
        if piece.len() > 4096 || piece.contains('\n') {
            return false;
        }
        let lower = piece.to_ascii_lowercase();
        if word.dynamic && (lower.starts_with("$histfile") || lower.starts_with("${histfile")) {
            return true;
        }
        let texts = scope.texts_of(word, piece);
        texts.iter().any(|text| self.is_history(text, scope))
    }

    fn is_history(&self, text: &Text, scope: &Scope) -> bool {
        let dir = scope.dir.as_deref();
        // A name alone is a file only where there is one.
        let named = text.pattern || text.text.contains('/');
        let mut paths = text.paths(dir);
        if paths.is_empty() && !text.pattern && !text.text.is_empty() {
            paths.push(PathBuf::from(&text.text));
        }
        paths.iter().any(|path| {
            let home = self.names.first().map(String::as_str);
            let full = secretpath::normalize(&path.to_string_lossy(), home);
            is_history(&full, &self.names) && (named || crate::localfs::exists(path))
        })
    }

    /// The string in interpreter code `code` that names a history file, or a command line that does,
    /// and that the code gives a call that reads or runs it.
    fn code(&self, code: &str, scope: &Scope) -> Option<String> {
        let home = self.names.first()?;
        let wanted = |t: &str| {
            let lower = t.to_ascii_lowercase();
            lower.contains("hist") || lower.contains("_sessions") || lower.contains("dbshell")
        };
        if !wanted(code) {
            return None;
        }
        let is = |text: &str| self.names(&Word::default(), text, scope);
        let found = codeuse::taken(code, &wanted).into_iter().find(|(t, call)| {
            if t.contains(char::is_whitespace) {
                return runs(call) && self.line(&shell::parse(t), scope.clone()).is_some();
            }
            // `homedir() + '/.zsh_history'`, `f"{home}/.zsh_history"`.
            let end = t.rsplit('}').next().unwrap_or(t).trim_start_matches('/');
            let joined = end.starts_with('.') && names_home(code);
            reads(call) && (is(t) || (joined && is(&format!("{home}/{end}"))))
        });
        found.map(|(text, _)| text)
    }

    /// Whether the folder `path` holds a history file of a home, on disk.
    fn holds_history(&self, path: &Path) -> bool {
        let text = targets::folded(path);
        let text = text.trim_end_matches('/');
        let below = |inner: &PathBuf| {
            let inner = targets::folded(inner);
            let rest = inner.trim_end_matches('/').strip_prefix(text);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let homes = self.homes.iter();
        let tools = homes
            .clone()
            .flat_map(|h| HOME_DIRS.iter().map(|d| h.join(d)));
        let mut places = homes.cloned().chain(tools).filter(below);
        let tools_own = kept_at_home(Path::new(&format!("{text}/x")), &self.homes);
        (tools_own && self.in_folder(path, 1)) || places.any(|place| self.in_folder(&place, 1))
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
fn tree_roots<'a>(program: &str, args: &'a [Word]) -> Option<Vec<&'a Word>> {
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
            out.extend([before, after]);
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
}

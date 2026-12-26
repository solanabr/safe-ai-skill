//! Env files whose names one command prints and another takes: `for f in $(ls .env*); do cat "$f";
//! done`, `ls .env* | xargs cat`, `find . -name '.env*' | while read -r f; do …`. Each command that takes
//! them is judged as if they were spelled out in it ([`lines`]): `cat .env` is a read, `echo .env` none.
//!
//! What prints a name is followed to what takes it, not to every reader on the line: `ls .env* | wc -l;
//! git ls-files | xargs cat` hands `cat` no env file. A pattern stands for the plainest name it spells
//! (`.env*` for `.env`), so the verdict is that of `cat .env`, whatever else is in the folder. Nothing
//! on disk is looked at.
//!
//! The archives a line hands to an unpacker are followed the same way ([`archives`], [`picked`]): `ls
//! *.tar | xargs -n1 tar xf`, `find . -name '*.tar' -exec tar xf {} \;`. What a finder picks among them
//! is looked for on disk, among the entries nearest its start ([`MAX_ENTRIES`]).

use std::cell::Cell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use super::finds::{expands, is_name, line_with, only_shows, quoted, with_names};
use super::{subcommand, substitutions, METADATA, NAME_FILTERS, PATH_PRINTERS};
use crate::context::shell::{self, Parsed, SimpleCommand, Step, Word};
use crate::gates::finddelete::{self, Finder, Pick};
use crate::gates::secretpath::{self, Class};
use crate::gates::targets;

/// Parts of a name that say it is a template, which holds no values.
const TEMPLATES: &[&str] = &["example", "sample", "template", "dist"];

/// Most entries of folders looked at for the archives a finder picks.
const MAX_ENTRIES: usize = 4096;

/// How the names of archives end, for a finder that asks for none.
const ARCHIVES: &[&str] = &[
    ".tar", ".tgz", ".tbz", ".txz", ".gz", ".bz2", ".xz", ".zst", ".zip", ".cpio", ".pax", ".7z",
];

/// The names looked for, on a line or from the folder `dir` on.
#[derive(Clone, Copy)]
struct Look<'a> {
    kind: Kind,
    dir: &'a Path,
    /// Set where a finder's folders hold more than the hook looks at ([`MAX_ENTRIES`]).
    cut: &'a Cell<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Env files, each as a shell word ([`env_path`]).
    Env,
    /// Archives, each as a path or a pattern of one, as spelled.
    Archive,
}

impl Look<'_> {
    /// Whether `text` may name one at all.
    fn hinted(self, text: &str) -> bool {
        self.kind == Kind::Archive || text.contains(".env")
    }

    /// The one that `word`, which a lister is given, names.
    fn path(self, word: &str) -> Option<String> {
        match self.kind {
            Kind::Env => env_path(word),
            Kind::Archive => {
                let word = word.trim_matches(['"', '\'']);
                let known = !word.contains(['$', '`']) && !word.contains(char::is_whitespace);
                (known && !word.is_empty()).then(|| word.to_string())
            }
        }
    }

    /// The one that a `grep` of a list for `asked` leaves in it.
    fn asked(self, asked: &str) -> Option<String> {
        match self.kind {
            Kind::Env => env_path(asked),
            Kind::Archive => self.path(&format!("*{asked}*")),
        }
    }
}

/// The archives that the command at `at` is handed as `word`, by a substitution, a variable or the pipe
/// into it, each as a path from `dir` or a pattern of one; and whether those are all a finder picks.
pub(in crate::gates) fn archives(
    parsed: &Parsed,
    at: usize,
    word: &Word,
    dir: &Path,
) -> (Vec<String>, bool) {
    let cut = Cell::new(false);
    let look = Look {
        kind: Kind::Archive,
        dir,
        cut: &cut,
    };
    let mut names = match word.text == "$XARGS" {
        true => piped(parsed, at, look),
        false => held_in(&word.text, look),
    };
    if names.is_empty() {
        let set = variables(parsed, look).into_iter();
        let set = set.filter(|(name, _)| expands(&word.text, name));
        names.extend(set.flat_map(|(_, files)| files));
    }
    (names, !cut.get())
}

/// The files below the starts of the finder `cmd` that `picks` match, those nearest a start first; and
/// whether all that is there was looked at ([`MAX_ENTRIES`]).
pub(in crate::gates) fn picked(
    cmd: &SimpleCommand,
    picks: &[Pick],
    dir: &Path,
) -> (Vec<PathBuf>, bool) {
    let starts = Finder::read(cmd).map(|finder| finder.start_words());
    let options = glob::MatchOptions {
        case_sensitive: false,
        ..glob::MatchOptions::new()
    };
    let patterns: Vec<(bool, glob::Pattern)> = picks
        .iter()
        .filter_map(|pick| {
            let (path, pattern) = match pick {
                Pick::Name(name) => (false, name),
                Pick::Path(path) => (true, path),
            };
            glob::Pattern::new(pattern).ok().map(|p| (path, p))
        })
        .collect();
    let mut out = Vec::new();
    let mut left = MAX_ENTRIES;
    for start in starts.unwrap_or_default() {
        let Some(root) = targets::absolute(&start.text, Some(dir)) else {
            continue;
        };
        let mut folders = VecDeque::from([root.clone()]);
        while let Some(folder) = folders.pop_front() {
            // One entry more than may be looked at says that there are more. The guards of a line share
            // the listing.
            let Some(listed) = crate::localfs::listed_through(&folder, left + 1) else {
                continue;
            };
            for (at, name) in listed.names.iter().enumerate() {
                if left == 0 {
                    return (out, false);
                }
                left -= 1;
                let path = folder.join(name);
                if listed.kind(at).is_some_and(|kind| kind.is_dir()) {
                    folders.push_back(path);
                    continue;
                }
                let name = name.to_string_lossy().into_owned();
                let shown = path.strip_prefix(&root).unwrap_or(&path);
                let shown = format!("{}/{}", start.text.trim_end_matches('/'), shown.display());
                let matches = match patterns.is_empty() {
                    true => ARCHIVES
                        .iter()
                        .any(|end| name.to_lowercase().ends_with(end)),
                    false => patterns.iter().any(|(path, pattern)| {
                        let text = if *path { &shown } else { &name };
                        pattern.matches_with(text, options)
                    }),
                };
                if matches {
                    out.push(path);
                }
            }
        }
    }
    (out, true)
}

/// The commands of the line `parsed`, which starts in `cwd`, that take the names of env files another
/// one prints, each with those names in place of what hands them on.
pub(super) fn lines(parsed: &Parsed, cwd: &Path) -> Vec<String> {
    let spells = |cmd: &SimpleCommand| cmd.words.iter().any(|w| w.text.contains(".env"));
    if !parsed.commands.iter().any(spells) {
        return Vec::new();
    }
    let cut = Cell::new(false);
    let look = Look {
        kind: Kind::Env,
        dir: cwd,
        cut: &cut,
    };
    let held = |text: &str| held_in(text, look);
    let set = variables(parsed, look);
    let taken = |word: &Word| -> Option<Vec<String>> {
        with_names(word, &|expansion| {
            let mut names = held(expansion);
            for (name, files) in &set {
                if expands(expansion, name) {
                    names.extend(files.iter().cloned());
                }
            }
            names
        })
    };
    let mut out = Vec::new();
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let program = cmd.program();
        if sets(&program) || Finder::read(cmd).is_some() || only_shows(&cmd.words) {
            continue;
        }
        if program == "parallel" {
            let names = piped(parsed, at, look);
            let runs = cmd.words.iter().skip(1).map(|w| quoted(&w.text, w.dynamic));
            let runs: Vec<String> = runs.chain(names.iter().cloned()).collect();
            out.extend((!names.is_empty()).then(|| runs.join(" ")));
        }
        // `$XARGS` stands for what the pipe brings, which the parser may have put beside it.
        let handed = |w: &&Word| w.text == "$XARGS";
        let words: Vec<Word> = cmd.words.iter().filter(|w| !handed(w)).cloned().collect();
        let line = line_with(&words, &taken);
        if line.is_none() && cmd.words.iter().any(|w| handed(&w)) {
            let names = piped(parsed, at, look);
            let runs = words.iter().map(|w| quoted(&w.text, w.dynamic));
            let runs: Vec<String> = runs.chain(names.iter().cloned()).collect();
            out.extend((!names.is_empty()).then(|| runs.join(" ")));
        }
        out.extend(line);
        let streams = parsed.streams_of(at).into_iter();
        let read = streams.flat_map(|s| s.read()).filter_map(&taken);
        out.extend(read.map(|names| format!("cat {}", names.join(" "))));
    }
    // `while read -r l; do …; done < "$f"`
    let groups = parsed
        .group_reads
        .iter()
        .filter(|group| group.input.op == "<");
    let read = groups.filter_map(|group| group.input.target.as_ref());
    let read = read
        .filter(|word| !word.text.contains("<("))
        .filter_map(taken);
    out.extend(read.map(|names| format!("cat {}", names.join(" "))));
    out.sort();
    out.dedup();
    out
}

/// Whether `program` gives a variable its value.
fn sets(program: &str) -> bool {
    matches!(
        program,
        "for" | "select" | "foreach" | "read" | "mapfile" | "readarray"
    )
}

/// The variables of the line that hold names looked for, each with those.
fn variables(parsed: &Parsed, look: Look) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut add = |name: &str, files: Vec<String>| {
        if !files.is_empty() && is_name(name) {
            out.push((name.to_string(), files));
        }
    };
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let program = cmd.program();
        if !sets(&program) {
            continue;
        }
        let args = cmd.words.get(1..).unwrap_or_default();
        let mut files: Vec<String> = args.iter().flat_map(|w| held_in(&w.text, look)).collect();
        if matches!(program.as_str(), "for" | "select" | "foreach") {
            if let Some(name) = args.first() {
                add(&name.text, files);
            }
            continue;
        }
        let streams = parsed.streams_of(at).into_iter();
        let redirected = streams.flat_map(|s| s.redirections.iter());
        let groups = parsed.group_reads.iter();
        let groups = groups.filter(|group| (group.commands[0]..group.commands[1]).contains(&at));
        let given = redirected.chain(groups.map(|group| &group.input));
        for target in given.filter_map(|r| r.target.as_ref()) {
            files.extend(held_in(&target.text, look));
        }
        files.extend(piped(parsed, at, look));
        let names = args
            .iter()
            .filter(|w| !w.dynamic && !w.text.starts_with('-'));
        names.for_each(|word| add(&word.text, files.clone()));
    }
    let assigned = parsed.steps.iter().flat_map(|step| match step {
        Step::Assign(word) => std::slice::from_ref(word),
        Step::Prefix(words) => words.as_slice(),
        _ => &[],
    });
    for word in assigned {
        if let Some((name, value)) = word.text.split_once('=') {
            add(name.trim_end_matches('+'), held_in(value, look));
        }
    }
    out
}

/// The files looked for that the pipe into the command at `at` names.
fn piped(parsed: &Parsed, at: usize, look: Look) -> Vec<String> {
    let into = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_in);
    let mut from = at;
    while into(from) && from > 0 {
        from -= 1;
    }
    match parsed.commands.get(from..at) {
        Some(stages) if !stages.is_empty() => printed(stages, look),
        _ => Vec::new(),
    }
}

/// The files looked for that the substitutions in `text` name.
fn held_in(text: &str, look: Look) -> Vec<String> {
    let held = look.hinted(text) && (text.contains('(') || text.contains('`'));
    if !held {
        return Vec::new();
    }
    let scripts = substitutions(text).into_iter();
    scripts
        .flat_map(|script| printed(&shell::parse(&script).commands, look))
        .collect()
}

/// Whether `cmd` prints the names of files it looks for and opens none: a finder that deletes nothing and
/// runs at most what shows a file's name or how it is ([`METADATA`]), `git ls-files`, `git check-ignore`,
/// `rg --files`. What takes the names is judged with them ([`lines`]).
pub(super) fn prints_names(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    // The program after each of `options` that runs one.
    let shows = |options: &[&str]| {
        words
            .windows(2)
            .filter(|pair| options.contains(&pair[0]))
            .all(|pair| METADATA.contains(&shell::base_name(pair[1]).as_str()))
            && !words.last().is_some_and(|last| options.contains(last))
    };
    match program.as_str() {
        "find" => shows(&["-exec", "-execdir", "-ok", "-okdir"]) && !words.contains(&"-delete"),
        "fd" | "fdfind" => {
            let alone = ["-x", "-X", "--exec", "--exec-batch"];
            // `--exec=cat`, `-Hxcat`: a program beside the option.
            let beside = |w: &&str| {
                let short = w.starts_with('-') && !w.starts_with("--") && w.contains(['x', 'X']);
                (short || w.starts_with("--exec")) && !alone.contains(w)
            };
            shows(&alone) && !words.iter().skip(1).any(beside)
        }
        "git" => matches!(subcommand("git", &words), Some("ls-files" | "check-ignore")),
        "rg" => words.contains(&"--files"),
        _ => false,
    }
}

/// The names or patterns that `cmd`, which [`prints_names`] and is no finder, looks for.
fn looked_for(cmd: &SimpleCommand) -> Vec<&str> {
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    if cmd.program() == "git" {
        let named = |w: &&&str| matches!(**w, "ls-files" | "check-ignore");
        let after = words.iter().skip_while(|w| !named(w)).skip(1);
        return after.filter(|w| !w.starts_with('-')).copied().collect();
    }
    let mut out = Vec::new();
    for (at, word) in words.iter().enumerate() {
        let given = match *word {
            "-g" | "--glob" | "--iglob" => words.get(at + 1).copied(),
            word => ["--glob=", "--iglob=", "-g"]
                .iter()
                .find_map(|option| word.strip_prefix(option)),
        };
        out.extend(given.filter(|glob| !glob.is_empty() && !glob.starts_with('!')));
    }
    out
}

/// The files looked for that `stages`, a pipeline or the script of a substitution, prints the names of: what a
/// lister is given or a finder's tests pick, and what a `grep` of a list looks for. None where its last
/// command prints something else (`wc -l`), or where a filter asks for a template.
fn printed(stages: &[SimpleCommand], look: Look) -> Vec<String> {
    let filter = |program: &str| NAME_FILTERS.contains(&program);
    let prints = |program: &str| {
        PATH_PRINTERS.contains(&program) && !matches!(program, "stat" | "du") || program == "bfs"
    };
    let last = stages
        .last()
        .map(SimpleCommand::program)
        .unwrap_or_default();
    let looks = stages.last().is_some_and(prints_names);
    if !prints(&last) && !filter(&last) && !looks {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (at, cmd) in stages.iter().enumerate() {
        let program = cmd.program();
        let args = cmd.words.get(1..).unwrap_or_default();
        let operands = || args.iter().filter(|w| !w.text.starts_with('-'));
        if Finder::read(cmd).is_some() {
            out.extend(found(cmd, look));
        } else if prints_names(cmd) {
            out.extend(looked_for(cmd).into_iter().filter_map(|w| look.path(w)));
        } else if matches!(program.as_str(), "echo" | "printf") {
            // A sentence that names one is no list.
            let formats = usize::from(program == "printf" && operands().count() > 1);
            let words: Vec<Option<String>> = operands()
                .skip(formats)
                .map(|w| look.path(&w.text))
                .collect();
            out.extend(
                words
                    .into_iter()
                    .collect::<Option<Vec<String>>>()
                    .unwrap_or_default(),
            );
        } else if prints(&program) {
            out.extend(operands().filter_map(|w| look.path(&w.text)));
            // `ls` of the folder itself.
            if look.kind == Kind::Archive && operands().next().is_none() {
                out.push("*".to_string());
            }
        } else if at > 0 && matches!(program.as_str(), "grep" | "egrep" | "fgrep" | "rg") {
            let short = |w: &Word| w.text.starts_with('-') && !w.text.starts_with("--");
            let inverted = args
                .iter()
                .any(|w| w.text == "--invert-match" || short(w) && w.text.contains('v'));
            let Some(asked) = operands().next().filter(|_| !inverted) else {
                continue;
            };
            let asked = asked.text.replace(['\\', '^', '$'], "");
            if look.kind == Kind::Env && TEMPLATES.iter().any(|t| asked.contains(t)) {
                return Vec::new();
            }
            if look.kind == Kind::Env || out.is_empty() {
                out.extend(look.asked(&asked));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The files looked for that the finder `cmd` prints by its name and path tests.
fn found(cmd: &SimpleCommand, look: Look) -> Vec<String> {
    let env = |name: &str| std::env::var(name).ok();
    let scope = targets::Scope::new(&env, None, None, look.dir, false);
    let handed = finddelete::handed(cmd, &scope);
    if look.kind == Kind::Archive {
        let prints = handed.iter().filter(|h| h.run.is_none());
        let files = prints.flat_map(|h| {
            let (files, all) = picked(cmd, &h.picks, look.dir);
            look.cut.set(look.cut.get() || !all);
            files
        });
        return files.map(|f| f.to_string_lossy().into_owned()).collect();
    }
    let picks = handed
        .iter()
        .filter(|h| h.run.is_none())
        .flat_map(|h| &h.picks);
    let names: Vec<String> = picks
        .filter_map(|pick| match pick {
            Pick::Name(name) => env_path(name),
            Pick::Path(path) => env_path(path.rsplit('/').next().unwrap_or(path)),
        })
        .collect();
    if names.is_empty() {
        return names;
    }
    let starts = Finder::read(cmd)
        .map(|finder| finder.start_words())
        .unwrap_or_default();
    let starts = starts
        .iter()
        .map(|word| folder(word.text.trim_end_matches('/')));
    let starts: Vec<String> = starts.collect();
    let below = |name: &String| {
        let at = starts.iter().map(|start| match start.as_str() {
            "" | "." => name.clone(),
            start => format!("{start}/{name}"),
        });
        at.collect::<Vec<_>>()
    };
    names.iter().flat_map(below).collect()
}

/// The env file that `word`, a path or a pattern, spells the name of: the plainest one the pattern
/// matches, `_` for what it leaves open in a folder's name. None for a template and for any other name.
fn env_path(word: &str) -> Option<String> {
    let word = word.trim_matches(['"', '\'']);
    if word.contains(char::is_whitespace) {
        return None;
    }
    let (dir, last) = word.rsplit_once('/').unwrap_or(("", word));
    let (before, after) = last.split_once(".env")?;
    let wild = |c: char| {
        matches!(
            c,
            '*' | '?' | '[' | ']' | '{' | '}' | '(' | ')' | '|' | '$' | '`'
        )
    };
    let kept = after.split(wild).next().unwrap_or_default();
    let kept = kept.trim_end_matches(['.', '-', '_', ',']);
    let before = before.replace(wild, "_");
    let name = format!("{before}.env{kept}");
    if TEMPLATES.iter().any(|t| after.contains(t)) {
        return None;
    }
    let class = secretpath::classify_in_command(&name, &secretpath::homes());
    if class != Class::Env {
        return None;
    }
    let dir = folder(dir);
    Some(match dir.is_empty() {
        true => quoted(&name, false),
        false => format!("{dir}/{}", quoted(&name, false)),
    })
}

/// The folder `dir` as a shell word, `_` for a pattern in it; empty for one that a variable names,
/// which is taken for the project's.
fn folder(dir: &str) -> String {
    if dir.contains(['$', '`']) {
        return String::new();
    }
    let part = |part: &str| match part.contains(['*', '?', '[', '{']) {
        true => "_".to_string(),
        false => part.to_string(),
    };
    let parts: Vec<String> = dir.split('/').map(part).collect();
    let dir = parts.join("/");
    match dir.strip_prefix("~/") {
        Some(rest) => format!("~/{}", quoted(rest, false)),
        None if dir == "~" => dir,
        None if dir.is_empty() => dir,
        None => quoted(&dir, false),
    }
}

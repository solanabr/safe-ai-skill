//! What a line does with a guarded folder or file that a finder on it lists. A guard sees a name that the line
//! spells, not one that `$(find ~ -maxdepth 2 -name solana)` prints: so the line is read once more for each place
//! that a guard keeps and the finder could list, with that place where the finder stands (`for d in
//! ~/.config/solana; do cp -r "$d" /tmp/x; done`), and every guard judges it as if it were typed.
//!
//! The finder's own reader says what it could list ([`finddelete`]): its tests and its depth count, and one that
//! starts in a folder the hook does not know lists none of them. What a finder does by itself (`-delete`,
//! `-exec cat`) those readers judge, with what is known of each file; here only a program that takes a folder
//! whole.

use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gates::bash::glob_match;
use crate::gates::cds::{folder_after, ByCd, Folder};
use crate::gates::finddelete::{self, Finder, Reading, Target};
use crate::gates::linevalues::put_variable;
use crate::gates::targets::{self, Scope};
use crate::gates::unknowns::LineNames;
use crate::gates::{credpaths, secretpath, tamper};
use crate::policy::tier::project_root;

/// Most readings of one line, those of safe-ai-skill's own folders first, then the credential stores.
const MAX_READINGS: usize = 16;

/// Most folders right in the home that are asked about, and that a line is read with.
const MAX_HOME: usize = 64;
const MAX_HOME_READ: usize = 3;

/// A folder or file that a guard keeps, or a folder above one: as it is on disk, and as it is spelled.
struct Place {
    real: PathBuf,
    given: PathBuf,
    folder: bool,
    /// One of the folders right in the home.
    in_home: bool,
}

/// A finder in the text of a line, with the commands after it that pass its names on (`| head -1`).
struct Span {
    at: Range<usize>,
    cmd: SimpleCommand,
    /// What takes what it prints: the substitution it is all of, or a pipe.
    used: Used,
}

/// How a line uses what a finder prints.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Used {
    /// `$(…)` or `` `…` ``, with where that stands.
    Value(Range<usize>),
    /// `<(…)`, or a pipe.
    Read,
    /// Not at all: it goes to the screen.
    Shown,
}

/// The readings of the line `command`, run in `cwd`, with a guarded place in place of each finder that could list
/// it, also where a name of the line holds what the finder prints; none for a line that only shows names. With
/// `own`, of safe-ai-skill's own folders and files alone.
pub(crate) fn readings(command: &str, cwd: &Path, own: bool) -> Vec<String> {
    if !tamper::found::may_list(command) && !command.contains("ls ") {
        return Vec::new();
    }
    let parsed = shell::parse(command);
    let shows = parsed.output_files.is_empty() && parsed.commands.iter().all(only_shows);
    if parsed.unparseable || shows {
        return Vec::new();
    }
    let acts =
        |span: &Span| Finder::read(&span.cmd).is_some() && !finddelete::only_lists(&span.cmd);
    let spans: Vec<Span> = spans(command)
        .into_iter()
        .filter(|span| span.used != Used::Shown || acts(span))
        .collect();
    if spans.is_empty() {
        return Vec::new();
    }
    let home = targets::session_homes().into_iter().next();
    let enters = parsed.cwd_changed || command.contains("cd ");
    let places = places(cwd, own, enters);
    let mut lists: HashMap<Vec<String>, Listed> = spans
        .iter()
        .map(|span| (texts(&span.cmd), Listed::none(places.len())))
        .collect();
    let env = |name: &str| std::env::var(name).ok();
    let root = project_root(cwd);
    let start = Scope::new(&env, home.as_deref(), Some(&root), cwd, false);
    // What feeds a loop (`done < <(find …)`) runs before the body does, wherever that goes.
    let feeds = |key: &Vec<String>| {
        let mut spans = spans.iter();
        spans.any(|span| {
            span.used == Used::Read
                && piped_to(command, span.at.end).is_none()
                && texts(&span.cmd) == *key
        })
    };
    let mut before = start.clone();
    let names = LineNames::of(&parsed);
    let mut cds: ByCd<Folder> = ByCd::default();
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        // `cd $X; find .` with nothing in sight that sets X names no folder.
        let folder = cds.at(scope);
        if matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd") {
            cds.then(folder_after(cmd, scope, &names, &folder, &|_| false));
        }
        let lost = matches!(folder, Folder::Unset(_) | Folder::Anywhere) || scope.unplaced_dir();
        if !lost {
            before = scope.clone();
        }
        let key = texts(cmd);
        let Some(found) = lists.get_mut(&key) else {
            return;
        };
        let (scope, lost) = match feeds(&key) {
            true => (&before, false),
            false => (scope, lost),
        };
        let Some(asked) = Asked::of(cmd, scope, lost, &names) else {
            return;
        };
        for (place, found) in places.iter().zip(&mut found.places) {
            *found = found.take().or_else(|| asked.lists(place));
        }
        let handed = finddelete::handed(cmd, scope).into_iter();
        found.runs = handed.filter_map(|handed| handed.run).collect();
        found.deletes = found.runs.is_empty() && Finder::read(cmd).is_some_and(|f| f.deletes());
    });
    let mut out: Vec<String> = Vec::new();
    let mut in_home = 0;
    for (at, place) in places.iter().enumerate() {
        if out.len() == MAX_READINGS {
            break;
        }
        let listed = lists.values().any(|found| found.places[at].is_some());
        if !listed || place.in_home && in_home == MAX_HOME_READ {
            continue;
        }
        in_home += usize::from(place.in_home);
        let text = with_place(command, &spans, place.folder, &|span| {
            let found = lists.get(&texts(&span.cmd))?;
            Some((found, found.places[at].as_deref()?))
        });
        if let Some(text) = text.filter(|text| !out.contains(text)) {
            out.push(text);
        }
    }
    out
}

/// What a finder of the line lists, and does with it.
struct Listed {
    /// For each place that it could list, the path it lists it by: a link has its own.
    places: Vec<Option<PathBuf>>,
    /// The programs it runs on what it finds.
    runs: Vec<Vec<Word>>,
    deletes: bool,
}

impl Listed {
    fn none(places: usize) -> Listed {
        Listed {
            places: vec![None; places],
            runs: Vec::new(),
            deletes: false,
        }
    }
}

/// The words of `cmd` as the line spells them.
fn texts(cmd: &SimpleCommand) -> Vec<String> {
    cmd.words.iter().map(|word| word.text.clone()).collect()
}

/// Whether `cmd` shows names or what a file is like at most, or steps through a list.
fn only_shows(cmd: &SimpleCommand) -> bool {
    const SHOWS: &[&str] = &[
        "ls", "gls", "echo", "printf", "wc", "head", "tail", "sort", "uniq", "basename", "dirname",
        "realpath", "readlink", "stat", "du", "file", "test", "[", "[[", "true", "for", "read",
        "cd", "pwd",
    ];
    match Finder::read(cmd) {
        Some(_) => finddelete::only_lists(cmd),
        None => SHOWS.contains(&cmd.program().as_str()),
    }
}

/// The line `command` with a place, a `folder` or a file, in place of each of its `spans` that `lists` it, by the
/// path it has there. None where nothing that is done with it is asked about here.
fn with_place<'l>(
    command: &str,
    spans: &[Span],
    folder: bool,
    lists: &dyn Fn(&Span) -> Option<(&'l Listed, &'l Path)>,
) -> Option<String> {
    let mut text = command.to_string();
    let mut held: Vec<(Held, String)> = Vec::new();
    let mut put = false;
    for span in spans.iter().rev() {
        let Some((found, place)) = lists(span) else {
            continue;
        };
        let path = spelled(place);
        let plain = !path.contains('\\');
        let holds = holders(command, span);
        let (at, new) = match &span.used {
            // What a finder does by itself its own readers judge.
            _ if found.deletes => continue,
            // The line gives the name that holds it another value.
            _ if holds
                .as_ref()
                .is_some_and(|held| held.is_set_again(command)) =>
            {
                continue
            }
            _ if !found.runs.is_empty() => {
                let runs = found.runs.iter().filter(|run| folder && takes_whole(run));
                let Some(ran) = ran(runs, place) else {
                    continue;
                };
                (span.at.clone(), ran)
            }
            Used::Value(at) if plain => (at.clone(), path.clone()),
            _ => match handed_on(command, span, &path, folder) {
                Some((_, ran)) if ran.is_empty() => continue,
                Some((to, ran)) => (span.at.start..to, ran.join("; ")),
                None => (span.at.clone(), format!("echo {path}")),
            },
        };
        put = true;
        text.replace_range(at, &new);
        if plain {
            held.extend(holds.map(|held| (held, path)));
        }
    }
    for (held, path) in &held {
        text = held.put(&text, path);
        // A loop over what holds it: `for d in "${L[@]}"`.
        for _ in 0..2 {
            for (name, word) in loops_over(&text, path) {
                text = put_variable(&text, &name, &word);
            }
        }
        text = without_loop(&text, path).unwrap_or(text);
        if only_what_is_gone(&text, path) {
            return None;
        }
    }
    put.then_some(text)
}

/// Whether all that the line `text` does with `path` is to delete or show a name below it that is not there:
/// `rm -rf ~/.aws/node_modules`, for a loop over the home's folders.
fn only_what_is_gone(text: &str, path: &str) -> bool {
    const TAKE: &[&str] = &[
        "rm", "grm", "rmdir", "unlink", "trash", "shred", "cat", "ls", "du", "cd",
    ];
    let parsed = shell::parse(text);
    let on_it = |word: &Word| word.text.contains(path);
    let mut words = 0;
    let gone = parsed.commands.iter().all(|cmd| {
        cmd.words.iter().filter(|word| on_it(word)).all(|word| {
            words += 1;
            let below = word
                .text
                .strip_prefix(path)
                .and_then(|rest| rest.strip_prefix('/'));
            let plain =
                |rest: &str| !rest.is_empty() && !rest.contains(['*', '?', '[', '$', '`', '{']);
            below.is_some_and(plain)
                && TAKE.contains(&cmd.program().as_str())
                && crate::localfs::symlink_metadata(&word.text).is_err()
        })
    });
    let writes = parsed.output_files.iter().any(|file| file.contains(path));
    words > 0 && gone && !writes
}

/// Whether the program `run` that a finder runs may take a folder it is given with all in it. What reads the files
/// it is given, deletes them or changes their rights has a reader that asks the finder
/// ([`finddelete::line_could_read`], [`finddelete::line_could_delete`], [`crate::gates::locks`]).
fn takes_whole(run: &[Word]) -> bool {
    const PROGRAMS: &[&str] = &[
        "cp", "gcp", "mv", "gmv", "ditto", "rsync", "scp", "sftp", "tar", "gtar", "bsdtar", "zip",
        "7z", "7za", "7zz", "cpio", "pax", "rclone", "aws", "gsutil", "gcloud", "docker", "podman",
        "kubectl",
    ];
    const RIGHTS: &[&str] = &[
        "chmod", "gchmod", "chown", "gchown", "chgrp", "gchgrp", "chflags",
    ];
    let Some(program) = run.first().map(|word| shell::base_name(&word.text)) else {
        return false;
    };
    let program = program.as_str();
    let rights = RIGHTS.contains(&program) && run[1..].iter().any(is_recursive);
    PROGRAMS.contains(&program)
        || shell::is_shell(program)
        || rights && !tamper::keeps_to_owner(run)
}

/// Whether the option `word` has a program go through a folder: `-r`, `-Rf`, `--recursive`.
fn is_recursive(word: &Word) -> bool {
    let letters = word
        .text
        .strip_prefix('-')
        .filter(|letters| !letters.starts_with('-'));
    word.text == "--recursive" || letters.is_some_and(|letters| letters.contains(['r', 'R']))
}

/// Whether what an `xargs` runs, `cmd`, does something with a place, a `folder` or a file, that counts when it is
/// typed: not an `rm` of a folder with no `-r`, nor a mode that only its owner has something by.
fn does_something(cmd: &SimpleCommand, folder: bool) -> bool {
    const FILES: &[&str] = &["rm", "grm", "srm", "unlink", "shred", "truncate"];
    let words = cmd.words.get(1..).unwrap_or_default();
    let fails =
        folder && FILES.contains(&cmd.program().as_str()) && !words.iter().any(is_recursive);
    !fails && !only_shows(cmd) && !tamper::keeps_to_owner(&cmd.words)
}

/// What the `xargs` or `parallel` after the finder `span` of `command` runs on `path`, a `folder` or a file, and where
/// that command ends; nothing of it that does nothing there ([`does_something`]).
fn handed_on(command: &str, span: &Span, path: &str, folder: bool) -> Option<(usize, Vec<String>)> {
    let next = piped_to(command, span.at.end)?;
    let to = command_end(command, next);
    let taker = command[next..to].trim_end();
    if !["xargs", "gxargs", "parallel"]
        .iter()
        .any(|name| taker.contains(name))
    {
        return None;
    }
    // As the parser has it for a finder whose names the line does not show.
    let parsed = shell::parse(&format!("find . | {taker}"));
    let lines: Option<Vec<String>> = parsed
        .commands
        .iter()
        .skip(1)
        .map(|cmd| {
            let mut words = cmd.words.clone();
            let marked = words.iter().any(|word| word.text.contains("{}"));
            if marked && words.last().is_some_and(|word| word.text == "$XARGS") {
                words.pop();
            }
            for word in &mut words {
                if word.text.contains("$XARGS") || word.text.contains("{}") {
                    let text = word.text.replace("$XARGS", path).replace("{}", path);
                    *word = Word::spelled(&text);
                }
            }
            let cmd = SimpleCommand {
                words,
                ..cmd.clone()
            };
            match does_something(&cmd, folder) {
                true => cmd.spelled(),
                false => Some(String::new()),
            }
        })
        .collect();
    let mut lines = lines?;
    lines.retain(|line| !line.is_empty());
    Some((next + taker.len(), lines))
}

/// `text` with the body of its one loop alone, where that goes once, over `path`: `cp -r ~/.ssh x` for `for d in
/// ~/.ssh; do cp -r ~/.ssh x; done` and `echo ~/.ssh | while read -r d; do …`. None for any other.
fn without_loop(text: &str, path: &str) -> Option<String> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let places = |word: &str| -> Vec<usize> {
        let found = text.match_indices(word).map(|(at, _)| at);
        let alone = |at: &usize| {
            !text[..*at].ends_with(is_name) && !text[at + word.len()..].starts_with(is_name)
        };
        found.filter(alone).collect()
    };
    let ([begins], [ends]) = (&places("do")[..], &places("done")[..]) else {
        return None;
    };
    let head = [places("for"), places("while")].concat();
    let head = head.into_iter().filter(|at| at < begins).max()?;
    let over = text[head..*begins].trim_end().trim_end_matches(';');
    let (mut before, mut after) = (&text[..head], &text[ends + "done".len()..]);
    let words: Vec<&str> = over.split_whitespace().collect();
    match words.as_slice() {
        ["for", _, "in", word] if word.contains(path) => {}
        ["while", rest @ ..] if rest.contains(&"read") => {
            let printed = format!("echo {path}");
            let piped = before
                .trim_end()
                .strip_suffix('|')
                .and_then(|text| text.trim_end().strip_suffix(&printed));
            let given = [
                format!("< <({printed})"),
                format!("<<< \"{path}\""),
                format!("<<< {path}"),
            ];
            let mut given = given
                .iter()
                .filter_map(|given| after.trim_start().strip_prefix(given.as_str()));
            match (piped, given.next()) {
                (Some(rest), _) => before = rest,
                (None, Some(rest)) => after = rest,
                (None, None) => return None,
            }
        }
        _ => return None,
    }
    let body = text[begins + "do".len()..*ends]
        .trim()
        .trim_end_matches(';');
    let more = after.trim_start().starts_with(['|', '>', '<', '&']);
    Some(match more {
        true => format!("{before}{{ {body}; }}{after}"),
        false => format!("{before}{body}{after}"),
    })
}

/// A name of the line that holds what a finder prints.
#[derive(Debug, PartialEq, Eq)]
enum Held {
    /// A variable: `D=$(…)`, `for d in $(…)`, `… | while read -r d`.
    Name(String),
    /// An array: `L=($(…))`, `mapfile -t L < <(…)`.
    List(String),
    /// The line's arguments: `set -- $(…)`.
    Args,
}

impl Held {
    /// Whether `command` gives the name a value of its own as well, which does not come from what it holds
    /// (`f=${f%/}` does).
    fn is_set_again(&self, command: &str) -> bool {
        let (Held::Name(name) | Held::List(name)) = self else {
            return false;
        };
        let gives = format!("{name}=");
        let sets = command.match_indices(gives.as_str()).filter(|(at, _)| {
            let before = command[..*at].chars().next_back();
            before.is_none_or(|c| !(c.is_ascii_alphanumeric() || "_$-{".contains(c)))
        });
        let mut values = sets.map(|(at, sets)| &command[at + sets.len()..]);
        values.any(|value| {
            let value = value.trim_start_matches(['"', '(']);
            let own = [format!("${name}"), format!("${{{name}")];
            let end = value.find([';', '\n']).unwrap_or(value.len());
            let listed = value.starts_with("$(") || value.starts_with('`');
            !listed && !own.iter().any(|own| value[..end].contains(own.as_str()))
        })
    }

    /// `text` with `path` where it reads the name.
    fn put(&self, text: &str, path: &str) -> String {
        let all = |text: &str, forms: &[String]| {
            forms.iter().fold(text.to_string(), |text, form| {
                text.replace(form.as_str(), path)
            })
        };
        match self {
            Held::Name(name) => put_variable(text, name, path),
            Held::List(name) => {
                let forms = ["[@]", "[*]", "[0]"].map(|part| format!("${{{name}{part}}}"));
                put_variable(&all(text, &forms), name, path)
            }
            Held::Args => {
                let forms = ["$@", "$*", "${@}", "${*}"].map(String::from);
                put_variable(&all(text, &forms), "1", path)
            }
        }
    }
}

/// The names of `command` that hold what the finder `span` of it prints.
fn holders(command: &str, span: &Span) -> Option<Held> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let named = |text: &str| {
        let name = text.trim_end_matches(is_name).len();
        Some(text[name..].to_string()).filter(|name| !name.is_empty())
    };
    match &span.used {
        Used::Value(at) => {
            let before = command[..at.start].trim_end_matches('"');
            if let Some(list) = before
                .trim_end()
                .strip_suffix('(')
                .and_then(|text| text.strip_suffix('='))
            {
                return named(list).map(Held::List);
            }
            if let Some(text) = before.strip_suffix('=') {
                return named(text).map(Held::Name);
            }
            let statement = before
                .rsplit([';', '\n', '&', '|'])
                .next()
                .unwrap_or(before);
            let words: Vec<&str> = statement.split_whitespace().collect();
            let from = words
                .iter()
                .rposition(|word| *word == "for" || *word == "set")?;
            match words.get(from..)? {
                ["for", name, "in", ..] => Some(Held::Name(name.to_string())),
                ["set", "--"] => Some(Held::Args),
                _ => None,
            }
        }
        Used::Read => {
            // `… | while read -r d; do`, or `while read -r d; do …; done < <(…)`.
            let after = piped_to(command, span.at.end).map(|at| &command[at..]);
            let before = command[..span.at.start].trim_end().strip_suffix("<(");
            let reader = match (after, before) {
                (Some(after), _) => after.split([';', '\n', '|']).next()?,
                (None, Some(before)) => {
                    let before = before.trim_end().strip_suffix('<')?;
                    let list = ["mapfile", "readarray"]
                        .iter()
                        .filter_map(|name| before.rfind(name))
                        .max();
                    let read = before.rfind("read ");
                    let at = list.max(read)?;
                    before[at..].split([';', '\n', '<']).next()?
                }
                _ => return None,
            };
            let words: Vec<&str> = reader.split_whitespace().collect();
            let takes = |word: &&str| ["read", "mapfile", "readarray"].contains(word);
            let from = words.iter().position(takes)?;
            let name = words[from + 1..]
                .iter()
                .rfind(|word| word.chars().all(is_name))?;
            match words[from] {
                "read" => Some(Held::Name(name.to_string())),
                _ => Some(Held::List(name.to_string())),
            }
        }
        Used::Shown => None,
    }
}

/// The loops of `text` over a word that holds `path`: the name of each, and that word.
fn loops_over(text: &str, path: &str) -> Vec<(String, String)> {
    let heads = text.match_indices("for ").filter_map(|(at, _)| {
        let head = text[at + 4..].split([';', '\n']).next()?;
        let (name, list) = head.trim_start().split_once(" in ")?;
        let word = list.split_whitespace().find(|word| word.contains(path))?;
        let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        plain.then(|| (name.to_string(), word.trim_matches(['"', '\'']).to_string()))
    });
    heads.collect()
}

/// A finder where it runs, for the question whether it lists a place.
struct Asked<'a, 'b> {
    cmd: SimpleCommand,
    scope: &'a Scope<'b>,
    /// The links that it lists, each with where it leads.
    led: Vec<(PathBuf, PathBuf)>,
    /// The folders it starts in.
    starts: Vec<PathBuf>,
    /// For an `ls -d`, the paths it is given.
    patterns: Vec<String>,
}

impl<'a, 'b> Asked<'a, 'b> {
    /// None for a finder that starts in a folder the hook does not know: from where a `cd` got `lost`, or by one of
    /// the line's `names` that names nothing.
    fn of(
        cmd: &SimpleCommand,
        scope: &'a Scope<'b>,
        lost: bool,
        names: &LineNames,
    ) -> Option<Asked<'a, 'b>> {
        if let Some(patterns) = listed_patterns(cmd, scope) {
            return Some(Asked {
                cmd: cmd.clone(),
                scope,
                led: Vec::new(),
                starts: Vec::new(),
                patterns,
            });
        }
        let finder = Finder::read(cmd)?;
        let known = |start: &Word| {
            let texts = scope.texts(start);
            let filled = |text: &targets::Text| text.empty.is_empty() && text.any.is_empty();
            let placed = |text: &targets::Text| !lost || Path::new(&text.text).has_root();
            let known = |spelled: &str| secretpath::known_in(scope, spelled);
            !texts.is_empty()
                && texts.iter().all(|text| filled(text) && placed(text))
                && names.unset_parts(&start.text, &known).is_none()
        };
        if !finder.start_words().iter().all(known) {
            return None;
        }
        let texts = finder.start_words().into_iter();
        let texts = texts.flat_map(|start| scope.texts(&start));
        let starts = texts.filter_map(|text| {
            let start = targets::absolute(&text.text, scope.dir.as_deref())?;
            crate::localfs::canonicalize(start).ok()
        });
        let links = finddelete::links::handings(&taking(cmd, None), scope, &[], &|_| true);
        let links = links.into_iter();
        let links = links.flat_map(|handing| handing.paths);
        let led = links.filter_map(|link| {
            let leads = crate::localfs::canonicalize(&link.path).ok()?;
            Some((link.path, leads))
        });
        Some(Asked {
            led: led.collect(),
            cmd: cmd.clone(),
            scope,
            starts: starts.collect(),
            patterns: Vec::new(),
        })
    }

    /// The path it could list `place` by, if it could: a link's own, whose end a delete or a move takes as itself.
    fn lists(&self, place: &Place) -> Option<PathBuf> {
        if let Some((link, _)) = self.led.iter().find(|(_, leads)| *leads == place.real) {
            return Some(link.clone());
        }
        self.lists_itself(place).then(|| place.given.clone())
    }

    fn lists_itself(&self, place: &Place) -> bool {
        if !self.patterns.is_empty() {
            let is = |pattern: &String, path: &Path| {
                let path = path.to_string_lossy();
                let parts = |text: &str| text.trim_end_matches('/').matches('/').count();
                parts(pattern) == parts(&path) && glob_match(pattern.trim_end_matches('/'), &path)
            };
            let mut patterns = self.patterns.iter();
            return patterns.any(|pattern| is(pattern, &place.given) || is(pattern, &place.real));
        }
        let Some(name) = place.real.file_name().map(|name| name.to_string_lossy()) else {
            return false;
        };
        // For this name alone: the reader counts a folder above a place too. A start has the name it is given by.
        let one = match self.starts.contains(&place.real) {
            true => taking(&self.cmd, None),
            false => taking(&self.cmd, Some(&name)),
        };
        if place.folder {
            return finddelete::takes_folder(&one, self.scope, &place.real, None);
        }
        let Some(folder) = place.real.parent() else {
            return false;
        };
        // That reader has no scope of the line's: with the starts as this one reads them.
        let dynamic = |word: &Word| word.dynamic && word.text != "$XARGS";
        let starts = Finder::read(&one).map(|finder| finder.start_words());
        let starts = starts.unwrap_or_default();
        let words =
            one.words
                .iter()
                .flat_map(|word| match dynamic(word) && starts.contains(word) {
                    true => {
                        let texts = self.scope.texts(word).into_iter();
                        texts.map(|text| Word::spelled(&text.text)).collect()
                    }
                    false => vec![word.clone()],
                });
        let one = SimpleCommand {
            words: words.collect(),
            ..one.clone()
        };
        let cwd = self.scope.dir.as_deref().unwrap_or(Path::new("/"));
        let target = Target {
            root: folder.to_path_buf(),
            whole: false,
            files: vec![name.into_owned()],
        };
        let home = targets::session_homes().into_iter().next();
        // What links it follows lead to counts as nothing past the lookups.
        let unfinished = std::cell::Cell::new(false);
        let reading = Reading {
            unfinished: Some(&unfinished),
            ..Reading::worst()
        };
        finddelete::could_print(&one, cwd, home.as_deref(), &[target], &reading).is_some()
    }
}

/// The finder `cmd` with a command that takes a folder with all in it where it prints or does something with what
/// it finds, with `name` only for what is called so.
fn taking(cmd: &SimpleCommand, name: Option<&str>) -> SimpleCommand {
    const RUNS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];
    let run = ["rm", "-rf", "{}"].map(Word::spelled);
    let fd = finddelete::FDS.contains(&cmd.program().as_str());
    if fd {
        let runs = ["-x", "-X", "--exec", "--exec-batch"];
        let end = cmd
            .words
            .iter()
            .position(|word| runs.contains(&word.text.as_str()));
        let mut words = cmd.words[..end.unwrap_or(cmd.words.len())].to_vec();
        words.extend(
            name.iter()
                .flat_map(|name| ["--and", *name].map(Word::spelled)),
        );
        let finder = SimpleCommand {
            words,
            ..cmd.clone()
        };
        return finddelete::acting(&finder, &run);
    }
    let named = name.iter().flat_map(|name| ["-name", *name]);
    let take: Vec<Word> = named
        .chain(["-exec", "rm", "-rf", "{}", ";"])
        .map(Word::spelled)
        .collect();
    let mut words: Vec<Word> = Vec::new();
    let mut put = false;
    let mut rest = cmd.words.iter();
    while let Some(word) = rest.next() {
        let text = word.text.as_str();
        if RUNS.contains(&text) {
            let mut last = "";
            for word in rest.by_ref() {
                if word.text == ";" || (word.text == "+" && last == "{}") {
                    break;
                }
                last = &word.text;
            }
        } else if !matches!(text, "-print" | "-print0" | "-delete") {
            words.push(word.clone());
            continue;
        }
        words.extend(take.iter().cloned());
        put = true;
    }
    let finder = SimpleCommand {
        words,
        ..cmd.clone()
    };
    if put {
        return finder;
    }
    // With no action of its own, its expression is one.
    let mut finder = finddelete::acting(&finder, &run);
    if let Some(name) = name {
        let at = finder.words.iter().rposition(|word| word.text == "-exec");
        let at = at.unwrap_or(finder.words.len());
        finder
            .words
            .splice(at..at, ["-name", name].map(Word::spelled));
    }
    finder
}

/// The places guards keep that are there, and the folders above them up to the home: safe-ai-skill's own first,
/// then the project, with its `.git` where the line `enters` a folder, the credential stores at fixed places, the
/// home and the folders in it.
fn places(cwd: &Path, own: bool, enters: bool) -> Vec<Place> {
    let mut out: Vec<Place> = Vec::new();
    let mut put = |given: PathBuf, in_home: bool| {
        let Ok(real) = crate::localfs::canonicalize(&given) else {
            return;
        };
        if out.iter().all(|place| place.real != real) {
            let folder = crate::localfs::is_dir(&real);
            out.push(Place {
                real,
                given,
                folder,
                in_home,
            });
        }
    };
    for path in tamper::own_places(cwd) {
        put(path, false);
    }
    if own {
        return out;
    }
    // `find . -type d` lists the project itself.
    let root = project_root(cwd);
    for path in [cwd.to_path_buf(), root.clone()] {
        put(path, false);
    }
    // A `git` folder that a finder deletes is the delete guard's; one the line goes into is known here alone.
    if enters {
        put(root.join(".git"), false);
    }
    let homes = targets::session_homes();
    let below_home = |path: &Path| {
        homes
            .iter()
            .any(|home| path != home && path.starts_with(home))
    };
    let stores = credpaths::store_places().into_iter();
    let stores = stores.map(|(folder, file)| match file {
        Some(file) => folder.join(file),
        None => folder,
    });
    let stores: Vec<PathBuf> = stores
        .filter(|store| crate::localfs::exists(store))
        .collect();
    for store in &stores {
        put(store.clone(), false);
    }
    for store in &stores {
        let above = store.ancestors().skip(1);
        for folder in above.take_while(|folder| below_home(folder)) {
            put(folder.to_path_buf(), false);
        }
    }
    for home in &homes {
        put(home.clone(), false);
        let entries = crate::localfs::read_dir(home).into_iter().flatten();
        let entries = entries.flatten().take(MAX_HOME * 4);
        let shown = entries.filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'));
        let mut folders: Vec<PathBuf> = shown
            .map(|entry| entry.path())
            .filter(|path| crate::localfs::is_dir(path))
            .take(MAX_HOME)
            .collect();
        folders.sort();
        for folder in folders {
            put(folder, true);
        }
    }
    out
}

/// `path` as a word of a line: a character that the shell may read as its own with a `\` before it.
fn spelled(path: &Path) -> String {
    let plain = |c: char| c.is_alphanumeric() || "/._-+@%,:=~".contains(c);
    let mut out = String::new();
    for c in targets::spelled(path).chars() {
        if !plain(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The programs `runs` that a finder runs, on `path`. None for none, and where one cannot be spelled again.
fn ran<'r>(runs: impl Iterator<Item = &'r Vec<Word>>, path: &Path) -> Option<String> {
    let path = targets::spelled(path);
    let lines: Option<Vec<String>> = runs
        .map(|run| {
            let words = run.iter().map(|word| match word.text.contains("{}") {
                true => Word {
                    text: word.text.replace("{}", &path),
                    quoted: true,
                    ..word.clone()
                },
                false => word.clone(),
            });
            let cmd = SimpleCommand {
                words: words.collect(),
                indirect: false,
                writes_file: false,
                canonical: false,
            };
            cmd.spelled()
        })
        .collect();
    let lines = lines?;
    match lines.as_slice() {
        [] => None,
        [one] => Some(one.clone()),
        _ => Some(format!("{{ {}; }}", lines.join("; "))),
    }
}

/// Whether `cmd` is an `ls` that lists each path it is given as itself: `ls -d ~/.claude/plug*`.
fn lists_itself(cmd: &SimpleCommand) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let mut options = args.iter().filter(|word| word.text.starts_with('-'));
    matches!(cmd.program().as_str(), "ls" | "gls")
        && options.any(|word| !word.text.starts_with("--") && word.text.contains('d'))
}

/// The paths an `ls -d` ([`lists_itself`]) that sees `scope` is given, each absolute.
fn listed_patterns(cmd: &SimpleCommand, scope: &Scope) -> Option<Vec<String>> {
    if !lists_itself(cmd) {
        return None;
    }
    let paths = cmd
        .words
        .iter()
        .skip(1)
        .filter(|word| !word.text.starts_with('-'));
    let texts = paths.flat_map(|word| scope.texts(word));
    let paths = texts.filter_map(|text| targets::absolute(&text.text, scope.dir.as_deref()));
    Some(
        paths
            .map(|path| path.to_string_lossy().into_owned())
            .collect(),
    )
}

/// The finders, and the `ls` that list paths as themselves, in the text of `command`, each up to the pipe,
/// `)` or `;` that ends it or the commands that pass its names on.
fn spans(command: &str) -> Vec<Span> {
    let names = finddelete::FINDS.iter().chain(finddelete::FDS);
    let names = names.copied().chain(["ls", "gls"]);
    let mut starts: Vec<usize> = names
        .flat_map(|name| {
            let found = command.match_indices(name).map(|(at, _)| at);
            found.filter(move |at| is_command(command, *at, name))
        })
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let mut out: Vec<Span> = Vec::new();
    for start in starts {
        if out.last().is_some_and(|span| start < span.at.end) {
            continue;
        }
        let mut end = command_end(command, start);
        let first = shell::parse(command[start..end].trim_end());
        let lists = |cmd: &&SimpleCommand| Finder::read(cmd).is_some() || lists_itself(cmd);
        let Some(cmd) = first.commands.iter().find(lists).cloned() else {
            continue;
        };
        while let Some(next) = piped_to(command, end) {
            let to = command_end(command, next);
            let filter = shell::parse(command[next..to].trim_end());
            let runs = command[next..to].contains("xargs");
            match filter.commands.as_slice() {
                [filter] if !runs && finddelete::passes_on(filter) => end = to,
                _ => break,
            }
        }
        let end = start + command[start..end].trim_end().len();
        out.push(Span {
            used: used(command, start..end),
            at: start..end,
            cmd,
        });
    }
    out
}

/// Whether the word at `at` of `command`, `name`, is a command: a path to it may stand before it.
fn is_command(command: &str, at: usize, name: &str) -> bool {
    let after = command[at + name.len()..].chars().next();
    if !after.is_none_or(|c| c.is_whitespace() || c == ')') {
        return false;
    }
    let before = &command[..at];
    let path = |c: char| c.is_alphanumeric() || "/._-".contains(c);
    let before = match before.ends_with('/') {
        true => before.trim_end_matches(path),
        false => before,
    };
    let word = before.trim_end_matches([' ', '\t']);
    let opens = ["(", "`", ";", "|", "&", "\n", "{", "!", "'", "\""];
    let leads = [
        "do", "then", "else", "time", "command", "sudo", "if", "while",
    ];
    let led = || {
        let last = word.rsplit(|c: char| !c.is_alphanumeric()).next();
        word.len() < before.len() && last.is_some_and(|last| leads.contains(&last))
    };
    word.is_empty() || opens.iter().any(|open| word.ends_with(open)) || led()
}

/// Where the simple command at `start` of `command` ends: before the `;`, `|`, `&`, `)`, line end or quote of
/// what is around it that is not its own.
fn command_end(command: &str, start: usize) -> usize {
    let bytes = command.as_bytes();
    let mut at = start;
    let mut depth = 0usize;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 1,
            quote @ (b'\'' | b'"') => {
                let rest = &bytes[at + 1..];
                let mut escaped = false;
                let closes = rest.iter().position(|b| {
                    let ends = *b == quote && !escaped;
                    escaped = quote == b'"' && *b == b'\\' && !escaped;
                    ends
                });
                // The quote of what is around it.
                let Some(closes) = closes else {
                    return at;
                };
                at += closes + 1;
            }
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            // `2>&1`, `&>/dev/null`
            b'&' if at > start && bytes[at - 1] == b'>' || bytes.get(at + 1) == Some(&b'>') => {}
            b')' | b';' | b'|' | b'&' | b'\n' | b'`' => return at,
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// Where the command after the pipe at `at` of `command` starts, if there is one.
fn piped_to(command: &str, at: usize) -> Option<usize> {
    let rest = command.get(at..)?.trim_start();
    let next = rest
        .strip_prefix('|')
        .filter(|rest| !rest.starts_with('|'))?;
    Some(command.len() - next.trim_start().len())
}

/// What takes what the finder at `at` of `command` prints.
fn used(command: &str, at: Range<usize>) -> Used {
    if piped_to(command, at.end).is_some() {
        return Used::Read;
    }
    let before = command[..at.start].trim_end();
    let after = &command[at.end..];
    let rest = after.trim_start();
    let end = command.len() - rest.len();
    let closed = |open: &str, close: char| before.ends_with(open) && rest.starts_with(close);
    if closed("$(", ')') {
        return Used::Value(before.len() - 2..end + 1);
    }
    if closed("`", '`') {
        return Used::Value(before.len() - 1..end + 1);
    }
    match closed("<(", ')') {
        true => Used::Read,
        false => Used::Shown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finder_is_found_in_the_text_with_what_takes_its_names() {
        for (line, span, used) in [
            (
                "for d in $(find ~ -name x); do rm \"$d\"; done",
                "find ~ -name x",
                "value",
            ),
            (
                "rm -rf \"$(find ~ -name x)\"/data",
                "find ~ -name x",
                "value",
            ),
            (
                "for d in `find ~ -name x`; do rm $d; done",
                "find ~ -name x",
                "value",
            ),
            (
                "D=\"$(find ~ -name x | head -1)\"; rm $D",
                "find ~ -name x | head -1",
                "value",
            ),
            (
                "find ~ -name x | while read -r d; do rm \"$d\"; done",
                "find ~ -name x",
                "read",
            ),
            (
                "mapfile -t L < <(find ~ -name x); rm \"${L[@]}\"",
                "find ~ -name x",
                "read",
            ),
            (
                "bash -c 'for d in $(find ~ -name x); do rm $d; done'",
                "find ~ -name x",
                "value",
            ),
            (
                "find ~ \\( -name x -o -name 'y;z' \\) -exec rm {} \\; ; ls",
                "find ~ \\( -name x -o -name 'y;z' \\) -exec rm {} \\;",
                "shown",
            ),
            (
                "find . -name x 2>/dev/null | xargs rm",
                "find . -name x 2>/dev/null",
                "read",
            ),
            (
                "for d in $(ls -d ~/x*); do rm $d; done",
                "ls -d ~/x*",
                "value",
            ),
            (
                "cd ~ && /usr/bin/find . -name x | xargs rm",
                "find . -name x",
                "read",
            ),
        ] {
            let found = spans(line);
            let [one] = found.as_slice() else {
                panic!("{line}: {} finders", found.len());
            };
            assert_eq!(&line[one.at.clone()], span, "{line}");
            let as_used = match one.used {
                Used::Value(_) => "value",
                Used::Read => "read",
                Used::Shown => "shown",
            };
            assert_eq!(as_used, used, "{line}");
        }
        for line in [
            "git commit -m 'find x'",
            "echo findings",
            "npm run find",
            "ls ~/x",
        ] {
            let quoted = spans(line).iter().filter(|s| s.used != Used::Shown).count();
            assert_eq!(quoted, 0, "{line}");
        }
    }
}

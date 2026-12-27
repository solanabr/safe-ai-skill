//! What a finder takes of Claude Code's settings files. One that holds hooks, or permission rules that deny or
//! ask, goes only with a yes, as spelled out (`rm ~/.claude/settings.json`), also where the line does not
//! name it: `find . -name '*.json' -delete`, `find ~ -maxdepth 2 -name 'set*' | xargs rm`, a loop over
//! `$(fd -H settings)`, `mv` out of the folder. The finder's own reader says what it takes
//! ([`finddelete::line_could_delete`]): its depth, `-not` and `-prune` count.
//!
//! And which words of a command stand for nothing but what finders list, so that they are no paths the
//! line computes.

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::{
    ended_words, guarded_paths, holds_rules, judge_content, lexical_path, line_assignments,
    own_only, read_old, removed_words, rules_go_reason, shown_path, ConfigHomes, Guarded, Old,
};
use crate::context::shell::{self, Parsed, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::cds::ByCd;
use crate::gates::finddelete::{self, Finder, Reading, Target};
use crate::gates::readfrom::loops::{self, Loop, Turn};
use crate::gates::secretpath;
use crate::gates::targets::{self, Scope};
use crate::policy::tier::project_root;

/// The verdict on a finder of the line `command` that could take a settings file with rules, or a project's
/// `policy.yaml` that tightens something: by its own action, through an `xargs`, or as the list a loop or a
/// command goes over.
pub(super) fn rules_go(command: &str, cwd: &Path, homes: &ConfigHomes) -> Option<Verdict> {
    if !may_list(command) || !may_take(command) {
        return None;
    }
    let (verdicts, targets) = with_rules(cwd, homes);
    if targets.is_empty() {
        return None;
    }
    let unfinished = Cell::new(false);
    let reading = Reading {
        unset_anywhere: false,
        unfinished: Some(&unfinished),
        ..Reading::worst()
    };
    let home = homes.home.as_deref();
    let taken = |line: &str, dir: Option<&Path>| {
        finddelete::line_could_delete(line, dir, home, &targets, &reading).map(|reach| reach.target)
    };
    let on_lists = || {
        let runs = runs_on_lists(command, cwd, home);
        runs.iter()
            .find_map(|(line, dir)| taken(line, dir.as_deref()))
    };
    let found = taken(command, Some(cwd)).or_else(on_lists)?;
    verdicts.get(found).cloned()
}

/// Whether the finders of the line `command` that delete or move leave `path`, which is there, where it is with
/// all in it: each picks by name or path, and none could take it (`find . -maxdepth 1 ! -name '.*' -exec mv {} old/
/// \\;`). What the hook does not know of one counts as taking it.
pub(super) fn leaves(command: &str, cwd: &Path, home: Option<&Path>, path: &Path) -> bool {
    let parsed = shell::parse(command);
    let lists = runs_on_lists(command, cwd, home);
    let own = |line: &str| {
        let parsed = shell::parse(line);
        let mut commands = parsed.commands.iter().enumerate();
        commands.all(|(at, cmd)| {
            let finder = Finder::read(cmd);
            let takes =
                |finder: &Finder| finder.deletes() || finddelete::feeds_deleter(&parsed, at);
            finder.filter(takes).is_none_or(|finder| finder.named())
        })
    };
    let handed = |(at, cmd): (usize, &SimpleCommand)| {
        let looped = loops::loops(&parsed);
        run_on_lists(&parsed, at, cmd, &looped).len()
    };
    let runs: usize = parsed.commands.iter().enumerate().map(handed).sum();
    // One it could not spell again is not asked about.
    if runs > lists.len() || !own(command) || !lists.iter().all(|(line, _)| own(line)) {
        return false;
    }
    let Ok(real) = crate::localfs::canonicalize(path) else {
        return false;
    };
    let target = match (
        crate::localfs::is_dir(&real),
        real.parent(),
        real.file_name(),
    ) {
        (true, ..) => Target {
            root: real,
            whole: true,
            files: Vec::new(),
        },
        (false, Some(folder), Some(name)) => Target {
            root: folder.to_path_buf(),
            whole: false,
            files: vec![name.to_string_lossy().into_owned()],
        },
        _ => return false,
    };
    // A project's `policy.yaml` is judged by what it says, wherever else its folder is asked about.
    let policy = target.root.join("policy.yaml");
    let counts = |_: usize, entry: &Path| !path.ends_with(".safe-ai-skill") || entry != policy;
    let reading = Reading {
        counts: &counts,
        ..Reading::worst()
    };
    let taken = |line: &str, dir: Option<&Path>| {
        let targets = std::slice::from_ref(&target);
        finddelete::line_could_delete(line, dir, home, targets, &reading).is_some()
    };
    let mut lists = lists.iter();
    !taken(command, Some(cwd)) && !lists.any(|(line, dir)| taken(line, dir.as_deref()))
}

/// Whether the line may run a finder at all, by its text.
pub(crate) fn may_list(command: &str) -> bool {
    let lower = command.to_lowercase();
    let names = finddelete::FINDS.iter().chain(finddelete::FDS);
    names.into_iter().any(|name| lower.contains(name))
}

/// Whether anything on the line may take a file away, by its text: a finder's own action, or a program it or
/// a loop runs.
fn may_take(command: &str) -> bool {
    let lower = command.to_lowercase();
    [
        "-delete", "rm", "mv", "unlink", "shred", "trash", "truncate",
    ]
    .iter()
    .any(|name| lower.contains(name))
}

/// The verdict on taking away each settings file with rules that a session in `cwd` has: the project's, where the
/// session is and at the top of its repository, and the user's; and on the project's `policy.yaml` where it
/// tightens something. Each with the file as a finder's reader takes it. Of the settings none where only
/// safe-ai-skill's own files are judged.
fn with_rules(cwd: &Path, homes: &ConfigHomes) -> (Vec<Verdict>, Vec<Target>) {
    let names = ["settings.json", "settings.local.json"];
    let top = project_root(cwd);
    let tops = names.map(|name| top.join(".claude").join(name));
    let all = guarded_paths(cwd, homes).into_iter().chain(tops);
    let all = all.chain([top.join(".safe-ai-skill/policy.yaml")]);
    let mut verdicts = Vec::new();
    let mut targets: Vec<Target> = Vec::new();
    for file in all {
        let Some(name) = file.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let policy = file.ends_with(".safe-ai-skill/policy.yaml");
        if !policy && (own_only() || !names.contains(&name)) {
            continue;
        }
        let folder = file.parent().map(crate::localfs::canonicalize);
        let Some(Ok(root)) = folder else {
            continue;
        };
        let target = Target {
            root,
            whole: false,
            files: vec![name.to_string()],
        };
        if targets.contains(&target) {
            continue;
        }
        let Old::Text(text) = read_old(Some(&file)) else {
            continue;
        };
        let shown = shown_path(&file, homes);
        let verdict = match policy {
            true => judge_content(Guarded::ProjectPolicy, &shown, &text, "", true),
            false => holds_rules(&text).then(|| Verdict::Ask(rules_go_reason(&shown))),
        };
        if let Some(verdict) = verdict {
            targets.push(target);
            verdicts.push(verdict);
        }
    }
    (verdicts, targets)
}

/// The commands of the line `command` that run on what a finder lists (`rm $(find …)`, a loop over it), each as
/// the line of that finder with the command run on what it finds, and the folder that line starts in. A loop's
/// finder runs where the loop reads it, whatever folder its body goes to. Where the finder's folder is not
/// known, the `cd` before it leads the line, so its reader judges that as it does on any line.
pub(super) fn runs_on_lists(
    command: &str,
    cwd: &Path,
    home: Option<&Path>,
) -> Vec<(String, Option<PathBuf>)> {
    let lists = command.contains(['$', '`']);
    if !lists || !may_list(command) {
        return Vec::new();
    }
    let parsed = shell::parse(command);
    let looped = loops::loops(&parsed);
    let env = |name: &str| std::env::var(name).ok();
    let root = project_root(cwd);
    let start = Scope::new(&env, home, Some(&root), cwd, false);
    let mut found = Vec::new();
    // Where each command is: its folder, where that is known, and the last `cd` before it.
    let mut places: HashMap<usize, (Option<PathBuf>, Option<String>)> = HashMap::new();
    let mut moved: Option<String> = None;
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        let Some(at) = number(&parsed, cmd) else {
            return;
        };
        let dir = scope.dir.clone().filter(|_| !scope.unplaced_dir());
        places.insert(at, (dir, moved.clone()));
        for (head, run) in run_on_lists(&parsed, at, cmd, &looped) {
            let place = places.get(&head.unwrap_or(at)).cloned();
            let Some(line) = as_arguments(&run).spelled() else {
                continue;
            };
            let line = match place.unwrap_or_default() {
                (None, Some(cd)) => (format!("{cd} && {line}"), Some(cwd.to_path_buf())),
                (dir, _) => (line, dir),
            };
            if !found.contains(&line) {
                found.push(line);
            }
        }
        if matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd") {
            moved = cmd.spelled();
        }
    });
    found
}

/// `cmd` with its arguments in quotes where they would read as a word of the shell's own (`find . ! -name x`).
fn as_arguments(cmd: &SimpleCommand) -> SimpleCommand {
    let mut words = cmd.words.clone();
    for word in words.iter_mut().skip(1) {
        word.quoted |= !word.dynamic && !word.text.contains(['*', '?', '[', '{']);
    }
    SimpleCommand {
        words,
        ..cmd.clone()
    }
}

/// Which of the commands of `parsed` `cmd` is; none for one of a script inside the line.
fn number(parsed: &Parsed, cmd: &SimpleCommand) -> Option<usize> {
    parsed.commands.iter().position(|c| std::ptr::eq(c, cmd))
}

/// Commands that may take the shell to another folder, or run what the line does not spell.
const MAY_MOVE: &[&str] = &["eval", "source", ".", "trap", "exec"];

/// The folder each command of a line that changes folders surely runs in, by its number: a subshell's `cd` is
/// gone after it (`(cd ~/.claude); rm -rf plugins`), and `cd -` goes back. `None` where a `cd` before it may
/// not have run or may have failed, and for every command of a line with a loop, a function or an `||`.
pub(super) fn surely_in(parsed: &Parsed, cwd: &Path, home: Option<&Path>) -> Vec<Option<PathBuf>> {
    let moves: Vec<usize> = (0..parsed.commands.len())
        .filter(|&at| {
            let program = parsed.commands[at].program();
            matches!(program.as_str(), "cd" | "chdir" | "pushd" | "popd")
        })
        .collect();
    let mut out = vec![None; parsed.commands.len()];
    let hidden = |cmd: &SimpleCommand| MAY_MOVE.contains(&cmd.program().as_str());
    let plain = !parsed.unparseable
        && parsed.functions.is_empty()
        && parsed.aliases.is_empty()
        && parsed.loops().is_empty()
        && parsed.opaque_shell_scripts.is_empty()
        && !parsed.source.contains("||")
        && !parsed.commands.iter().any(hidden);
    if moves.is_empty() || !plain {
        return out;
    }
    let env = |name: &str| std::env::var(name).ok();
    let root = project_root(cwd);
    let start = Scope::new(&env, home, Some(&root), cwd, false);
    if targets::goes_on_after_a_failed_cd(parsed, start.clone()) {
        return out;
    }
    let mut unsure = Vec::new();
    targets::walk(parsed, start, &mut |cmd, _, scope| {
        let Some(at) = number(parsed, cmd) else {
            return;
        };
        let mut before = moves.iter().take_while(|&&of| of < at);
        let ran = before.all(|&of| parsed.ran_before_strictly(of, at));
        let dir = scope.dir.clone().filter(|_| ran && !scope.unplaced_dir());
        match (&out[at], dir) {
            (None, Some(dir)) if !unsure.contains(&at) => out[at] = Some(dir),
            (Some(known), Some(dir)) if *known == dir => {}
            _ => {
                unsure.push(at);
                out[at] = None;
            }
        }
    });
    out
}

/// The finders whose names the command `at` of `parsed`, `cmd`, is given by a loop it is in or by a
/// substitution among its words, each with the command run on what it finds, and the number of the loop's head.
/// None for a command that the shell keeps to itself ([`OWN_TO_THE_SHELL`]).
pub(crate) fn run_on_lists(
    parsed: &Parsed,
    at: usize,
    cmd: &SimpleCommand,
    looped: &[Loop],
) -> Vec<(Option<usize>, SimpleCommand)> {
    if OWN_TO_THE_SHELL.contains(&cmd.program().as_str()) {
        return Vec::new();
    }
    let before = parsed.commands.get(..at).unwrap_or_default();
    let names = cmd.words.iter().skip(1).filter_map(variable);
    let mut heads = names.filter_map(|name| before.iter().rposition(|cmd| fills(cmd, name)));
    let head = heads.next();
    let finder = |turn| match turn {
        Turn::Finder(finder, _) => Some((head, finder)),
        Turn::Command(_) => None,
    };
    let turns = loops::turns(looped, parsed, at, cmd).into_iter();
    let mut out: Vec<_> = turns.filter_map(finder).collect();
    for (i, word) in cmd.words.iter().enumerate().skip(1) {
        let Some((finder, _)) = substituted(&word.text).and_then(lister) else {
            continue;
        };
        let mut run = cmd.words.clone();
        run[i] = Word::spelled("{}");
        out.push((None, finddelete::acting(&finder, &run)));
    }
    out
}

/// The deletes and moves that the line `command` runs in one of `folders` which a finder on it lists, each as a
/// line that goes there: `cd ~/.claude/plugins && rm -rf data` for `for d in $(find ~/.claude -name plugins); do
/// (cd "$d" && rm -rf data); done`.
pub(super) fn in_listed(
    command: &str,
    cwd: &Path,
    home: Option<&Path>,
    folders: &dyn Fn() -> Vec<PathBuf>,
) -> Vec<String> {
    let moves = ["cd ", "chdir ", "pushd "];
    let moves = moves.iter().any(|name| command.contains(name));
    let lists = command.contains(['$', '`']) && may_list(command);
    if !moves || !lists || !may_take(command) {
        return Vec::new();
    }
    let parsed = shell::parse(command);
    let looped = loops::loops(&parsed);
    let assigned = line_assignments(&parsed);
    let real = |folder: PathBuf| Some((crate::localfs::canonicalize(&folder).ok()?, folder));
    let folders: Vec<(PathBuf, PathBuf)> = folders().into_iter().filter_map(real).collect();
    let env = |name: &str| std::env::var(name).ok();
    let root = project_root(cwd);
    let start = Scope::new(&env, home, Some(&root), cwd, false);
    let mut lines = Vec::new();
    let mut ran_in: HashMap<usize, Scope> = HashMap::new();
    let mut cds: ByCd<Vec<PathBuf>> = ByCd::default();
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        let here = cds.at(scope);
        let at = number(&parsed, cmd);
        if let Some(at) = at.filter(|_| !scope.unplaced_dir()) {
            ran_in.insert(at, scope.clone());
        }
        if matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd") {
            let to = cmd.words.iter().skip(1).find(|w| !w.text.starts_with('-'));
            let below = to.filter(|w| !w.dynamic && !w.text.starts_with(['/', '~', '$', '`']));
            let below = below
                .into_iter()
                .flat_map(|w| here.iter().map(|dir| dir.join(&w.text)));
            let mut next: Vec<PathBuf> = below.map(|path| lexical_path(&path)).collect();
            if let Some(at) = at {
                let place = |head: Option<usize>| ran_in.get(&head.unwrap_or(at)).cloned();
                next.extend(entered(
                    &parsed, at, cmd, &looped, &assigned, &folders, &place,
                ));
            }
            cds.then(next);
            return;
        }
        if here.is_empty() {
            return;
        }
        // What a variable holds the line may say elsewhere, so only the words it spells here count.
        let spelled = SimpleCommand {
            words: cmd.words.iter().filter(|w| !w.dynamic).cloned().collect(),
            ..cmd.clone()
        };
        let cmd = &spelled;
        let finder = || Finder::read(cmd).is_some_and(|finder| finder.deletes());
        let named = || [removed_words(cmd, false), ended_words(cmd, false)].concat();
        let relative = |word: &String| !word.starts_with(['/', '~']);
        let goes = finder() || named().iter().any(relative);
        let Some(run) = cmd.spelled().filter(|_| goes) else {
            return;
        };
        for dir in &here {
            let cd = SimpleCommand {
                words: vec![Word::spelled("cd"), Word::spelled(&dir.to_string_lossy())],
                ..cmd.clone()
            };
            let line = cd.spelled().map(|cd| format!("{cd} && {run}"));
            lines.extend(line.filter(|line| !lines.contains(line)));
        }
    });
    lines
}

/// Those of `folders`, each as it is on disk and as given, that the `cd` `cmd`, the command `at` of `parsed`, may
/// go to as one that a finder lists: by the variable of a loop over it (`for d in $(find …); do (cd "$d" && …)`),
/// by one the line `assigned` what it prints, or by a substitution, each with what the word says after it (`cd
/// "$d"/data`). `place` is where the command of that number runs, or this one, where the hook knows it: a finder
/// that starts in a folder it does not know lists none.
fn entered<'s>(
    parsed: &Parsed,
    at: usize,
    cmd: &SimpleCommand,
    looped: &[Loop],
    assigned: &[(String, String)],
    folders: &[(PathBuf, PathBuf)],
    place: &dyn Fn(Option<usize>) -> Option<Scope<'s>>,
) -> Vec<PathBuf> {
    let mut args = cmd.words.iter().skip(1);
    let to = args.find(|word| !word.text.starts_with('-'));
    let to = to.filter(|word| word.text.starts_with(['$', '`']));
    let listed = to.and_then(|word| {
        let by = secretpath::expansion_at(&word.text)?;
        Some((by, &word.text[by.len()..]))
    });
    let plain =
        |rest: &str| (rest.is_empty() || rest.starts_with('/')) && !rest.contains(['$', '`']);
    let Some((by, rest)) = listed.filter(|(_, rest)| plain(rest)) else {
        return Vec::new();
    };
    let named = variable(&Word::spelled(by)).and_then(|name| {
        let mut given = assigned.iter().rev();
        given.find(|(given, value)| given == name && substituted(value).is_some())
    });
    let by = named.map_or(by, |(_, value)| value.as_str());
    let run = SimpleCommand {
        words: ["rm", "-rf", by].map(Word::spelled).to_vec(),
        ..cmd.clone()
    };
    let mut out = Vec::new();
    for (head, finder) in run_on_lists(parsed, at, &run, looped) {
        let Some(scope) = place(head) else {
            continue;
        };
        let known = |start: &Word| {
            let texts = scope.texts(start);
            let filled = |text: &targets::Text| text.empty.is_empty() && text.any.is_empty();
            !texts.is_empty() && texts.iter().all(filled)
        };
        let starts = Finder::read(&finder).map(|finder| finder.start_words());
        if !starts.is_some_and(|starts| starts.iter().all(known)) {
            continue;
        }
        // Links it lists may lead to one under any name.
        let links = finddelete::links::handings(&finder, &scope, &[], &|_| true).into_iter();
        let links = links.flat_map(|handing| handing.paths);
        let led: Vec<PathBuf> = links
            .filter_map(|link| crate::localfs::canonicalize(link.path).ok())
            .collect();
        let lists = |(folder, _): &&(PathBuf, PathBuf)| {
            let name = folder.file_name().map(|name| name.to_string_lossy());
            let one = name.map(|name| called(&finder, &name));
            led.contains(folder)
                || one.is_some_and(|one| finddelete::takes_folder(&one, &scope, folder, None))
        };
        let rest = rest.trim_start_matches('/');
        out.extend(
            folders
                .iter()
                .filter(lists)
                .map(|(_, given)| lexical_path(&given.join(rest))),
        );
    }
    out
}

/// The finder `finder`, which runs a command on what it finds, for what is called `name` alone.
fn called(finder: &SimpleCommand, name: &str) -> SimpleCommand {
    let (test, runs) = match finddelete::FDS.contains(&finder.program().as_str()) {
        true => ("--and", "-x"),
        false => ("-name", "-exec"),
    };
    let mut words = finder.words.clone();
    let at = words.iter().rposition(|word| word.text == runs);
    let at = at.unwrap_or(words.len());
    words.splice(at..at, [test, name].map(Word::spelled));
    SimpleCommand {
        words,
        ..finder.clone()
    }
}

/// Commands that open no file they are given: they change the shell, or test a word, or head a loop.
const OWN_TO_THE_SHELL: &[&str] = &[
    "cd", "chdir", "pushd", "popd", "[[", "export", "local", "declare", "typeset", "readonly",
    "set", "unset", "let", "read", "return", "case", "if", "for", "foreach", "select",
];

/// The variable that starts `word`.
fn variable(word: &Word) -> Option<&str> {
    let name = word.text.strip_prefix('$')?;
    let name = name.strip_prefix('{').unwrap_or(name);
    let end = name.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    Some(&name[..end.unwrap_or(name.len())]).filter(|name| !name.is_empty())
}

/// The words of the command `at` of `parsed`, `cmd`, that stand for nothing but names that finders on the line
/// print: a substitution, or the variable of a loop over them. Those [`run_on_lists`] answers for. None on
/// a line that gives names a meaning of its own.
pub(crate) fn only_listed(
    parsed: &Parsed,
    at: usize,
    cmd: &SimpleCommand,
    looped: &[Loop],
) -> Vec<String> {
    if !parsed.aliases.is_empty() || !parsed.functions.is_empty() {
        return Vec::new();
    }
    let listed = |code: &str| lister(code).is_some_and(|(_, all)| all);
    let substitution = |word: &Word| substituted(&word.text).is_some_and(listed);
    let turns = loops::turns(looped, parsed, at, cmd);
    let looped = !turns.is_empty() && turns.iter().all(|t| matches!(t, Turn::Finder(..)));
    let variable = |word: &Word| {
        let name = word.text.strip_prefix('$').unwrap_or_default();
        let name = name
            .strip_prefix('{')
            .map_or(name, |name| name.trim_end_matches('}'));
        let before = parsed.commands.get(..at).unwrap_or_default();
        let head = before.iter().rposition(|cmd| fills(cmd, name));
        looped && !name.is_empty() && head.is_some_and(|head| goes_over_lists(parsed, head))
    };
    // A script's `$1`: the parser has the command again, with what the finder or `xargs` hands the script.
    let next = parsed.commands.get(at + 1);
    let next = next.filter(|next| next.words.len() == cmd.words.len());
    let handed = |i: usize, word: &Word| {
        let put = next.and_then(|next| next.words.get(i));
        word.text.starts_with('$') && put.is_some_and(|put| HANDED.contains(&put.text.as_str()))
    };
    let words = cmd.words.iter().enumerate().skip(1);
    let words = words.filter(|(i, word)| substitution(word) || variable(word) || handed(*i, word));
    words.map(|(_, word)| word.text.clone()).collect()
}

/// What the parser has for the name a finder or an `xargs` hands a command.
const HANDED: &[&str] = &["{}", "$XARGS", "$LAUNCHER"];

/// The arguments `args` of a copy or a move with the name a finder or an `xargs` hands it where the line
/// writes the `{}`: the parser adds it after the last one, where the folder it goes to stands.
pub(crate) fn handed_in_place(args: &[Word]) -> Vec<Word> {
    let placed = args.split_last().filter(|(last, before)| {
        HANDED[1..].contains(&last.text.as_str()) && before.iter().any(|w| w.text.contains("{}"))
    });
    let Some((name, before)) = placed else {
        return args.to_vec();
    };
    let put = |word: &Word| match word.text.contains("{}") {
        true => Word {
            text: word.text.replace("{}", &name.text),
            ..name.clone()
        },
        false => word.clone(),
    };
    before.iter().map(put).collect()
}

/// Whether `cmd` is the head of a loop over words.
fn heads_a_loop(cmd: &SimpleCommand) -> bool {
    matches!(cmd.program().as_str(), "for" | "foreach" | "select")
}

/// Whether `cmd` gives the variable `name` what a loop goes over.
fn fills(cmd: &SimpleCommand, name: &str) -> bool {
    let named = |word: &Word| word.text == name;
    match heads_a_loop(cmd) {
        true => cmd.words.get(1).is_some_and(named),
        false => cmd.program() == "read" && cmd.words.iter().skip(1).any(named),
    }
}

/// Whether the loop head `parsed.commands[head]` goes over nothing but what finders print.
fn goes_over_lists(parsed: &Parsed, head: usize) -> bool {
    let Some(cmd) = parsed.commands.get(head) else {
        return false;
    };
    let all = |code: &str| lister(code).is_some_and(|(_, all)| all);
    if heads_a_loop(cmd) {
        let list = cmd.words.get(3..).unwrap_or_default();
        return !list.is_empty()
            && list
                .iter()
                .all(|word| substituted(&word.text).is_some_and(all));
    }
    // `while read -r f; do …; done < <(find …)`, or a pipe into it.
    let [from, to] = match loops::taken_by(parsed, head) {
        Some(loops::From::Code(code)) => return all(&code),
        Some(loops::From::Pipe(commands)) => commands,
        None => return false,
    };
    let Some(([first], rest)) = parsed
        .commands
        .get(from..to)
        .and_then(|commands| commands.split_first_chunk::<1>())
    else {
        return false;
    };
    let piped = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_in);
    Finder::read(first).is_some() && rest.iter().all(picks_lines) && (from + 1..to).all(piped)
}

/// The code of the substitution that is all of `text`.
fn substituted(text: &str) -> Option<&str> {
    let within = |open: &str, close: &str| text.strip_prefix(open)?.strip_suffix(close);
    within("$(", ")").or_else(|| within("`", "`"))
}

/// The finder whose names `code` prints, past commands that pass them on, and whether each line it prints is
/// one of them.
fn lister(code: &str) -> Option<(SimpleCommand, bool)> {
    let parsed = shell::parse(code);
    let (first, rest) = parsed.commands.split_first()?;
    let piped = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_in);
    let read = !parsed.unparseable
        && Finder::read(first).is_some()
        && rest.iter().all(finddelete::passes_on)
        && (1..parsed.commands.len()).all(piped);
    read.then(|| (first.clone(), rest.iter().all(picks_lines)))
}

/// Whether `cmd` prints lines of its input as they are, and nothing else.
fn picks_lines(cmd: &SimpleCommand) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let options = args.iter().filter_map(|w| w.text.strip_prefix('-'));
    let mut options = options.flat_map(str::chars);
    match cmd.program().as_str() {
        "head" | "tail" | "sort" | "uniq" | "tac" => {
            args.iter().all(|w| w.text.starts_with('-')) && !options.any(|c| "oc".contains(c))
        }
        "grep" | "egrep" | "fgrep" => {
            let patterns = args.iter().filter(|w| !w.text.starts_with('-')).count();
            patterns == 1 && options.all(|c| "viEFwxz".contains(c))
        }
        _ => false,
    }
}

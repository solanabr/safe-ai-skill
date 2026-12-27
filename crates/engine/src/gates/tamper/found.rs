//! What a finder takes of Claude Code's settings files. One that holds hooks, or permission rules that deny or
//! ask, goes only with a yes, as spelled out (`rm ~/.claude/settings.json`), also where the line does not
//! name it: `find . -name '*.json' -delete`, `find ~ -maxdepth 2 -name 'set*' | xargs rm`, a loop over
//! `$(fd -H settings)`, `mv` out of the folder. The finder's own reader says what it takes
//! ([`finddelete::line_could_delete`]): its depth, `-not` and `-prune` count.
//!
//! And which words of a command stand for nothing but what finders list, so that they are no paths the
//! line computes.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use super::{guarded_paths, holds_rules, read_old, rules_go_reason, shown_path, ConfigHomes, Old};
use crate::context::shell::{self, Parsed, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::finddelete::{self, Finder, Reading, Target};
use crate::gates::readfrom::loops::{self, Loop, Turn};
use crate::gates::targets::{self, Scope};
use crate::policy::tier::project_root;

/// The ask for a finder of the line `command` that could take a settings file with rules: by its own action,
/// through an `xargs`, or as the list a loop or a command goes over.
pub(super) fn rules_go(command: &str, cwd: &Path, homes: &ConfigHomes) -> Option<Verdict> {
    if !may_list(command) || !may_take(command) {
        return None;
    }
    let (files, targets) = with_rules(cwd, homes);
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
    let found = taken(command, Some(cwd)).or_else(|| on_lists(command, cwd, home, &taken))?;
    let reason = rules_go_reason(&shown_path(files.get(found)?, homes));
    Some(Verdict::Ask(reason))
}

/// Whether the line may run a finder at all, by its text.
pub(super) fn may_list(command: &str) -> bool {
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

/// The settings files with rules that a session in `cwd` has: the project's, where the session is and at the
/// top of its repository, and the user's; and each as a finder's reader takes it.
fn with_rules(cwd: &Path, homes: &ConfigHomes) -> (Vec<PathBuf>, Vec<Target>) {
    let names = ["settings.json", "settings.local.json"];
    let top = project_root(cwd).join(".claude");
    let all = guarded_paths(cwd, homes).into_iter();
    let all = all.chain(names.map(|name| top.join(name)));
    let mut files = Vec::new();
    let mut targets: Vec<Target> = Vec::new();
    for file in all {
        let name = file.file_name().and_then(|name| name.to_str());
        let Some(name) = name.filter(|name| names.contains(name)) else {
            continue;
        };
        let folder = file.parent().map(crate::localfs::canonicalize);
        let Some(Ok(root)) = folder else {
            continue;
        };
        let target = Target {
            root,
            whole: false,
            files: vec![name.to_string()],
        };
        let rules = || matches!(read_old(Some(&file)), Old::Text(text) if holds_rules(&text));
        if !targets.contains(&target) && rules() {
            targets.push(target);
            files.push(file);
        }
    }
    (files, targets)
}

/// The first of the targets that `taken` gives for a command run on what a finder lists: each with the folder
/// the command is in.
fn on_lists(
    command: &str,
    cwd: &Path,
    home: Option<&Path>,
    taken: &dyn Fn(&str, Option<&Path>) -> Option<usize>,
) -> Option<usize> {
    let parsed = shell::parse(command);
    let looped = loops::loops(&parsed);
    let env = |name: &str| std::env::var(name).ok();
    let root = project_root(cwd);
    let start = Scope::new(&env, home, Some(&root), cwd, false);
    let mut found = None;
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        if found.is_some() {
            return;
        }
        let Some(at) = parsed.commands.iter().position(|c| std::ptr::eq(c, cmd)) else {
            return;
        };
        let dir = scope.dir.as_deref().filter(|_| !scope.unplaced_dir());
        let runs = run_on_lists(&parsed, at, cmd, &looped);
        let mut lines = runs.iter().filter_map(SimpleCommand::spelled);
        found = lines.find_map(|line| taken(&line, dir));
    });
    found
}

/// The finders whose names the command `at` of `parsed`, `cmd`, is given by a loop it is in or by a
/// substitution among its words, each with the command run on what it finds.
pub(super) fn run_on_lists(
    parsed: &Parsed,
    at: usize,
    cmd: &SimpleCommand,
    looped: &[Loop],
) -> Vec<SimpleCommand> {
    let finder = |turn| match turn {
        Turn::Finder(finder, _) => Some(finder),
        Turn::Command(_) => None,
    };
    let turns = loops::turns(looped, parsed, at, cmd).into_iter();
    let mut out: Vec<SimpleCommand> = turns.filter_map(finder).collect();
    if heads_a_loop(cmd) {
        return out;
    }
    for (i, word) in cmd.words.iter().enumerate().skip(1) {
        let Some((finder, _)) = substituted(&word.text).and_then(lister) else {
            continue;
        };
        let mut run = cmd.words.clone();
        run[i] = Word::spelled("{}");
        out.push(finddelete::acting(&finder, &run));
    }
    out
}

/// The words of the command `at` of `parsed`, `cmd`, that stand for nothing but names that finders on the line
/// print: a substitution, or the variable of a loop over them. Those [`run_on_lists`] answers for. None on
/// a line that gives names a meaning of its own.
pub(super) fn only_listed(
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
pub(super) fn handed_in_place(args: &[Word]) -> Vec<Word> {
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
    // `while read -r f; do …; done < <(find …)`, or a pipe into it. A `read` with a descriptor of its own, or
    // with more than one name, is not read here.
    let mut words = cmd
        .words
        .iter()
        .skip(1)
        .filter(|w| !w.text.starts_with('-'));
    let mut words = words.by_ref().filter(|w| !w.text.is_empty());
    let (_, from) = (words.next(), words.next());
    if words.next().is_some() || cmd.words.iter().any(|w| w.text.starts_with("-u")) {
        return false;
    }
    if let Some(from) = from {
        let code = from.text.strip_prefix("<(");
        return code
            .and_then(|code| code.strip_suffix(')'))
            .is_some_and(all);
    }
    let given = parsed
        .streams_of(head)
        .is_some_and(|s| s.redirections.is_empty());
    // What the loop around it is given comes first.
    let holds = |[from, to]: [usize; 2]| (from..to).contains(&head);
    let around = parsed.group_reads.iter();
    let around = around.filter(|group| holds(group.commands));
    if let Some(group) = around.max_by_key(|group| group.commands[0]) {
        let input = &group.input;
        let code = input
            .target
            .as_ref()
            .filter(|_| input.op == "<" && input.fd.is_none());
        let code = code.and_then(|w| w.text.strip_prefix("<(")?.strip_suffix(')'));
        return given && code.is_some_and(all);
    }
    let Some([from, to]) = parsed.piped_from(head).filter(|_| given) else {
        return false;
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

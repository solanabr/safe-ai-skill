//! What a loop's variable goes over, where the line shows it: the names that `echo ~/a | while read -r f`,
//! a here-string, a here-document or a file the line itself wrote spells, and what a finder or an `ls`
//! lists (`find ~ -name 'D*' | while read -r f`, `for f in $(ls -d ~/D*)`). The delete guard judges a command
//! of the loop with those in the variable's place, as it does what an `xargs` hands on. A list the line does
//! not show (`done < list`, `cat list |`) gives nothing.

use std::ops::Range;

use super::{input_of, Form, Input};
use crate::context::shell::{self, Parsed, SimpleCommand, Step, Word};
use crate::gates::finddelete::{self, Finder};
use crate::gates::secretpath;

/// Most names a loop is read with, and how deep a list's own substitutions are read.
const MAX_ITEMS: usize = 32;
const MAX_DEPTH: usize = 3;

/// What stands after a variable that a word cuts the last part off (`${f%/*}`, `$(dirname "$f")`).
const PARENT: &str = "/..";

/// Commands of a loop that decide nothing about what comes after them.
const PASSES: &[&str] = &[
    "echo", "printf", "print", ":", "true", "sleep", "continue", "break", "rm", "mv", "sudo",
];

/// What a loop goes over, or a substitution prints.
#[derive(Debug, Clone)]
pub(crate) enum Item {
    /// A name as the line spells it.
    Name(Word),
    /// What the pipeline that starts with this `ls` prints.
    Listing(String),
    /// What this finder prints, and whether only some of that gets to the loop.
    Finder(SimpleCommand, bool),
}

/// A `read` or a `for`, with what it takes that the line shows.
#[derive(Debug, Clone)]
pub(crate) struct Loop {
    names: Vec<String>,
    /// The command itself, and the first past those that see its variables.
    commands: [usize; 2],
    items: Vec<Item>,
}

/// A command of a loop as it runs on what the loop goes over.
#[derive(Debug, Clone)]
pub(crate) enum Turn {
    /// With a name or a listing where the variable stands.
    Command(SimpleCommand),
    /// The finder with the command run on what it finds, and whether only some of that gets there.
    Finder(SimpleCommand, bool),
}

/// The loops of the line `parsed`, and each `read` outside of one, in the order the line spells them.
pub(crate) fn loops(parsed: &Parsed) -> Vec<Loop> {
    let mut out = Vec::new();
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let mut items = Vec::new();
        let args = cmd.words.get(1..).unwrap_or_default();
        let names = match (cmd.program().as_str(), args) {
            ("read", _) => {
                let Some(form) = Form::of(cmd) else {
                    continue;
                };
                let input = input_of(parsed, at, &form.fd);
                if let Some(input) = input.or_else(|| of_call(parsed, at, &form.fd)) {
                    input.items(parsed, &mut items);
                }
                form.names
            }
            ("for" | "foreach" | "select", [name, list @ ..]) => {
                let codes = list.iter().filter_map(|word| substituted(&word.text));
                codes.for_each(|code| of_code(parsed, code, 1, &mut items));
                vec![name.text.clone()]
            }
            _ => continue,
        };
        items.truncate(MAX_ITEMS);
        let holds = |[from, to]: &&[usize; 2]| (*from..*to).contains(&at);
        let around = parsed.loops().iter().find(holds);
        let end = around.map_or(parsed.commands.len(), |[_, to]| *to);
        out.push(Loop {
            names,
            commands: [at, end],
            items,
        });
    }
    out
}

/// Where the lines come from that a `read` takes, all of them ([`taken_by`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum From {
    /// What this code prints: `< <(find …)`.
    Code(String),
    /// What the commands from the first to the second print, through a pipe.
    Pipe([usize; 2]),
}

/// Where the `read` `commands[at]` takes its lines from, each into one variable, on the descriptor it reads
/// (`-u 3`, `<&3`): `None` for a file, a text, or what the line does not show.
pub(crate) fn taken_by(parsed: &Parsed, at: usize) -> Option<From> {
    let form = Form::of(parsed.commands.get(at)?).filter(|form| form.single)?;
    match input_of(parsed, at, &form.fd)? {
        Input::File(file, _) => {
            let code = file.text.strip_prefix("<(")?.strip_suffix(')')?;
            Some(From::Code(code.to_string()))
        }
        Input::Pipe(commands) => Some(From::Pipe(commands)),
        Input::Text(_) | Input::Document(_) => None,
    }
}

/// What a call gives the function whose body `commands[at]` is in on the descriptor `fd` (`d() { while
/// read -r f; do …; done; }; find ~ | d`).
fn of_call<'p>(parsed: &'p Parsed, at: usize, fd: &str) -> Option<Input<'p>> {
    let mut functions = parsed.functions.iter();
    let function = functions.find(|f| f.shifted_before(at).is_some())?;
    let calls = |cmd: &SimpleCommand| cmd.words.first().is_some_and(|w| w.text == function.name());
    let mut commands = parsed.commands.iter().enumerate();
    commands.find_map(|(at, cmd)| calls(cmd).then(|| input_of(parsed, at, fd))?)
}

/// `cmd`, the command `at` of the line `parsed` or one of a script it runs, on what the loops around it go
/// over; empty for one with none of their variables at the start of a word.
pub(crate) fn turns(loops: &[Loop], parsed: &Parsed, at: usize, cmd: &SimpleCommand) -> Vec<Turn> {
    let mut out = Vec::new();
    let mut seen: Vec<&String> = Vec::new();
    // The last one before the command gives a name its value.
    for of in loops.iter().rev() {
        if !(of.commands[0] + 1..of.commands[1]).contains(&at) {
            continue;
        }
        for name in &of.names {
            if seen.contains(&name) {
                continue;
            }
            seen.push(name);
            let placed: Vec<Option<String>> =
                cmd.words.iter().map(|w| after(&w.text, name)).collect();
            if placed.iter().skip(1).any(Option::is_some)
                && !set_between(parsed, [of.commands[0], at], name)
            {
                of.turns_of(parsed, at, cmd, name, &placed, &mut out);
            }
        }
    }
    out
}

impl Loop {
    /// Adds the turns of `cmd`, the line's command `at`, whose words `placed` start with the variable
    /// `name`, each with what follows it.
    fn turns_of(
        &self,
        parsed: &Parsed,
        at: usize,
        cmd: &SimpleCommand,
        name: &str,
        placed: &[Option<String>],
        out: &mut Vec<Turn>,
    ) {
        let whole = |rest: &String| {
            rest.split('/')
                .all(|part| matches!(part, "" | "." | "*" | ".*"))
        };
        let all = placed.iter().flatten().all(whole);
        let above = |rest: &String| rest.trim_end_matches('/') == PARENT;
        let above = placed.iter().flatten().all(above);
        let before = parsed.commands.get(self.commands[0] + 1..at);
        // The parse keeps no command for a `case` or a `((…))`.
        let mut words = parsed.source.split_whitespace();
        let chosen = words.any(|word| word == "case" || word.starts_with("(("))
            || !before
                .unwrap_or_default()
                .iter()
                .all(|cmd| decides_nothing(cmd, name));
        let with = |put: &dyn Fn(&Word, &String) -> Word| SimpleCommand {
            words: cmd
                .words
                .iter()
                .zip(placed)
                .map(|(word, rest)| rest.as_ref().map_or(word.clone(), |rest| put(word, rest)))
                .collect(),
            ..cmd.clone()
        };
        for item in &self.items {
            match item {
                Item::Name(spelled) => out.push(Turn::Command(with(&|_, rest| Word {
                    text: format!("{}{rest}", spelled.text),
                    dynamic: spelled.dynamic || rest.contains(['$', '`']),
                    splits: true,
                    quoted: spelled.quoted && rest.is_empty(),
                }))),
                Item::Listing(code) if all => {
                    let some = if chosen { " | grep ." } else { "" };
                    out.push(Turn::Command(with(&|_, rest| Word {
                        text: format!("$({code}{some}){rest}"),
                        dynamic: true,
                        splits: true,
                        quoted: false,
                    })));
                }
                Item::Finder(finder, some) if all => {
                    let run = with(&|_, _| Word::spelled("{}"));
                    // `mv "$f" "${f// /_}"` gives it another name where it is.
                    let named = |(word, rest): (&Word, &Option<String>)| {
                        rest.is_none() && names(&word.text, name)
                    };
                    let renames = cmd.words.iter().zip(placed).any(named);
                    let run = finddelete::acting(finder, &run.words);
                    out.push(Turn::Finder(run, *some || chosen || renames));
                }
                // The folder a name is in: at worst the one the finder starts from.
                Item::Finder(finder, _) if above => {
                    let starts = Finder::read(finder).map(|finder| finder.start_words());
                    let starts = starts.into_iter().flatten().filter(|w| w.text != ".");
                    out.extend(starts.map(|start| Turn::Command(with(&|_, _| start.clone()))));
                }
                _ => {}
            }
        }
    }
}

impl Input<'_> {
    /// Adds what the line `line` shows of it.
    fn items(&self, line: &Parsed, items: &mut Vec<Item>) {
        match self {
            Input::File(file, _) => {
                let code = file.text.strip_prefix("<(");
                match code.and_then(|code| code.strip_suffix(')')) {
                    Some(code) => of_code(line, code, 1, items),
                    None => written(line, &format!("cat {}", file.text), 1, items),
                }
            }
            Input::Text(text) => name(line, text, 1, items),
            Input::Document(end) => document(line, end, 1, items),
            Input::Pipe([from, to]) => printed(line, line, *from..*to, 1, items),
        }
    }
}

/// Adds the name `word`, or what the substitution it is prints.
fn name(line: &Parsed, word: &Word, depth: usize, items: &mut Vec<Item>) {
    match substituted(&word.text) {
        Some(code) => of_code(line, code, depth + 1, items),
        None => items.push(Item::Name(word.clone())),
    }
}

/// Adds what the script `code` prints.
fn of_code(line: &Parsed, code: &str, depth: usize, items: &mut Vec<Item>) {
    if depth <= MAX_DEPTH && items.len() < MAX_ITEMS {
        let parsed = shell::parse(code);
        printed(line, &parsed, 0..parsed.commands.len(), depth, items);
    }
}

/// Adds what the line wrote to the files that `source` names.
fn written(line: &Parsed, source: &str, depth: usize, items: &mut Vec<Item>) {
    let words = line.written_back(source);
    words.iter().for_each(|word| name(line, word, depth, items));
}

/// Adds the lines of the here-document that `end` ends.
fn document(line: &Parsed, end: &Word, depth: usize, items: &mut Vec<Item>) {
    let begins = |text: &str| text.contains("<<") && text.contains(end.text.as_str());
    let mut lines = line.source.lines();
    while lines.any(begins) {
        let body = lines.by_ref().map(str::trim);
        let body = body.take_while(|text| *text != end.text);
        let texts = body.filter(|text| !text.is_empty()).take(MAX_ITEMS);
        for text in texts.collect::<Vec<&str>>() {
            let word = Word {
                text: text.to_string(),
                dynamic: !end.quoted && text.contains(['$', '`']),
                splits: false,
                quoted: true,
            };
            name(line, &word, depth, items);
        }
    }
}

/// The pipelines among the commands `range` of `parsed`, without the commands of a substitution among
/// their words.
fn pipelines(parsed: &Parsed, range: Range<usize>) -> Vec<Vec<usize>> {
    let depths = depths(parsed);
    let own = |at: &usize| parsed.streams_of(*at).is_some_and(|s| !s.carried);
    let level = |at: &usize| depths.get(*at).copied().unwrap_or(usize::MAX);
    let top = range.clone().filter(own).map(|at| level(&at)).min();
    let mut pipelines: Vec<Vec<usize>> = Vec::new();
    for at in range.filter(|at| own(at) && Some(level(at)) == top) {
        let piped = parsed.streams_of(at).is_some_and(|s| s.pipes_in);
        match pipelines.last_mut() {
            Some(last) if piped => last.push(at),
            _ => pipelines.push(vec![at]),
        }
    }
    pipelines
}

/// Adds what the commands `range` of `parsed` print: those of the line `line`, or of a script in it.
fn printed(
    line: &Parsed,
    parsed: &Parsed,
    range: Range<usize>,
    depth: usize,
    items: &mut Vec<Item>,
) {
    for pipeline in pipelines(parsed, range) {
        let commands = pipeline.iter().filter_map(|at| parsed.commands.get(*at));
        let commands: Vec<&SimpleCommand> = commands.collect();
        let Some((first, rest)) = commands.split_first() else {
            continue;
        };
        let words = first.words.get(1..).unwrap_or_default();
        let program = first.program();
        if matches!(program.as_str(), "echo" | "printf" | "print") {
            let codes = words.iter().filter_map(|word| substituted(&word.text));
            codes.for_each(|code| of_code(line, code, depth + 1, items));
            items.extend(first.printed_words().into_iter().map(Item::Name));
        } else if Finder::read(first).is_some() {
            if rest.iter().all(|cmd| finddelete::passes_on(cmd)) {
                items.push(Item::Finder((*first).clone(), !rest.is_empty()));
            }
        } else if matches!(program.as_str(), "ls" | "gls") {
            let spelled: Option<Vec<String>> = commands.iter().map(|cmd| cmd.spelled()).collect();
            items.extend(spelled.map(|spelled| Item::Listing(spelled.join(" | "))));
        } else if matches!(program.as_str(), "du" | "gdu") {
            // Its first line may be the folder the line is in, which no `rm` takes.
            let here = |item: &Item| matches!(item, Item::Name(name) if name.text == ".");
            let names = all_printed(first, rest).unwrap_or_default();
            items.extend(names.into_iter().filter(|item| !here(item)));
        } else if finddelete::passes_on(first) {
            let names: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
            written(line, &names.join(" "), depth, items);
            let streams = pipeline.first().and_then(|at| parsed.streams_of(*at));
            for read in streams.iter().flat_map(|s| &s.redirections) {
                match (read.op.as_str(), &read.target) {
                    ("<", Some(file)) => written(line, &file.text, depth, items),
                    ("<<" | "<<-", Some(end)) => document(parsed, end, depth, items),
                    ("<<<", Some(text)) => name(line, text, depth, items),
                    _ => {}
                }
            }
        }
    }
}

/// What the substitution that starts `word` prints, with what follows it there, where the line shows all of
/// it: the words of an `echo` or a `printf`, the folders a `du` sizes, what a `find` or an `fd` finds, past
/// commands that only pick lines. `None` for any other, and where `renames` says that the line gives one of
/// those names to something else. What an `ls` lists, or a `find` that stays where the line spells it out,
/// is [`crate::gates::targets::Scope::listing`]'s.
pub(crate) fn shown(word: &Word, renames: &dyn Fn(&str) -> bool) -> Option<Vec<Item>> {
    let quotes = ['"', '\''];
    let text = word.text.trim_start_matches(quotes);
    if !text.starts_with(['$', '`']) {
        return None;
    }
    let spelled = secretpath::expansion_at(text)?;
    let rest = text[spelled.len()..].replace(quotes, "");
    let parsed = shell::parse(substituted(spelled)?);
    let known = |cmd: &SimpleCommand| {
        let first = cmd.words.first();
        first.is_some_and(|w| !w.dynamic && !w.text.contains('/')) && !renames(&cmd.program())
    };
    let readable = !parsed.unparseable && parsed.opaque_shell_scripts.is_empty();
    if !readable || !parsed.commands.iter().all(known) {
        return None;
    }
    let pipelines = pipelines(&parsed, 0..parsed.commands.len());
    // One of a substitution among their words prints what the line does not show; a finder's reader knows
    // that of its starts. The parse has no command for some (`command -v foo`).
    let read = pipelines.iter().map(Vec::len).sum::<usize>();
    let finds = || match &pipelines[..] {
        [only] => only
            .first()
            .is_some_and(|at| finddelete::only_lists(&parsed.commands[*at])),
        _ => false,
    };
    if read == 0 || (read != parsed.commands.len() && !finds()) {
        return None;
    }
    let mut items = Vec::new();
    for pipeline in &pipelines {
        let (first, picks) = pipeline.split_first()?;
        items.extend(all_printed(
            &parsed.commands[*first],
            &picks
                .iter()
                .map(|at| &parsed.commands[*at])
                .collect::<Vec<_>>(),
        )?);
    }
    // Where nothing is printed, what follows is all there is (`"$(fd x)"/*` is the root's): that is sure not
    // to be so only for words that nothing picks among.
    let prints = |pipeline: &Vec<usize>| {
        let first = pipeline.first().and_then(|at| parsed.commands.get(*at));
        pipeline.len() == 1 && first.is_some_and(|cmd| cmd.program() != "du")
    };
    let names = items.iter().all(|item| matches!(item, Item::Name(_)));
    if items.is_empty() || !rest.is_empty() && !(names && pipelines.iter().all(prints)) {
        return None;
    }
    let with_rest = |item: Item| match item {
        Item::Name(name) => Item::Name(Word {
            text: format!("{}{rest}", name.text),
            dynamic: name.dynamic || rest.contains(['$', '`']),
            splits: true,
            quoted: name.quoted && rest.is_empty(),
        }),
        item => item,
    };
    Some(items.into_iter().map(with_rest).collect())
}

/// [`shown`] where that is only names.
pub(crate) fn names_shown(word: &Word, renames: &dyn Fn(&str) -> bool) -> Option<Vec<Word>> {
    let name = |item| match item {
        Item::Name(name) => Some(name),
        _ => None,
    };
    shown(word, renames)?.into_iter().map(name).collect()
}

/// All that `first` prints past the commands `picks`: `None` where the line does not show it.
fn all_printed(first: &SimpleCommand, picks: &[&SimpleCommand]) -> Option<Vec<Item>> {
    let args = first.words.get(1..).unwrap_or_default();
    let options = |w: &&Word| w.text.starts_with('-') && w.text.len() > 1;
    let program = first.program();
    match program.as_str() {
        "echo" | "printf" | "print" if picks.iter().all(|cmd| picks_lines(cmd)) => {
            let mut words = args.iter().skip_while(options);
            if program == "printf" {
                let format = &words.next()?.text;
                let rest = format.replace("%s", "").replace("\\n", "");
                let rest = rest.replace("\\0", "").replace('\n', "");
                if !format.contains("%s") || !rest.trim().is_empty() {
                    return None;
                }
            }
            words.map(plain_name).collect()
        }
        "du" | "gdu" => {
            // It prints a size before each.
            let last = |cmd: &&SimpleCommand| picks_lines(cmd) || takes_last_field(cmd);
            if !picks.iter().all(last) {
                return None;
            }
            let mut folders = Vec::new();
            let mut words = args.iter();
            while let Some(word) = words.next() {
                match word.text.as_str() {
                    "-d" | "-I" | "-t" | "-B" | "-X" | "--max-depth" | "--exclude" => {
                        words.next()?;
                    }
                    text if text.starts_with('-') => {}
                    _ => folders.push(word),
                }
            }
            folders.into_iter().map(plain_name).collect()
        }
        name if finddelete::FDS.contains(&name) || finddelete::FINDS.contains(&name) => {
            let listed = finddelete::only_lists(first) && picks.iter().all(|cmd| picks_lines(cmd));
            listed.then(|| vec![Item::Finder(first.clone(), !picks.is_empty())])
        }
        _ => None,
    }
}

/// `word` as a name a command prints, with no variable but the home's in it.
fn plain_name(word: &Word) -> Option<Item> {
    let text = word.text.replace("${HOME}", "").replace("$HOME", "");
    let plain = !text.contains(|c: char| c.is_whitespace() || "$`\\".contains(c));
    plain.then(|| Item::Name(word.clone()))
}

/// Whether `cmd` passes on some lines of its input as they are, or all, and reads no file.
fn picks_lines(cmd: &SimpleCommand) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let option = |w: &Word| w.text.starts_with('-') || w.text.parse::<u32>().is_ok();
    match cmd.program().as_str() {
        "head" | "ghead" | "tail" | "gtail" | "sort" | "gsort" | "uniq" | "cat" | "tac"
        | "shuf" => args.iter().all(option),
        "grep" | "ggrep" | "egrep" | "fgrep" => {
            let plain = |w: &&Word| w.text.chars().skip(1).all(|c| "viEFGPwx".contains(c));
            let (options, given): (Vec<&Word>, Vec<&Word>) =
                args.iter().partition(|w| w.text.starts_with('-'));
            options.iter().all(plain) && given.len() == 1
        }
        "tee" => true,
        _ => false,
    }
}

/// Whether `cmd` leaves the name of each line that a `du` prints: `cut -f2`, `awk '{print $2}'`.
fn takes_last_field(cmd: &SimpleCommand) -> bool {
    let args: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    match cmd.program().as_str() {
        "cut" => matches!(args[..], ["-f2" | "-f2-"] | ["-f", "2" | "2-"]),
        "awk" | "gawk" | "mawk" => {
            args.len() == 1 && {
                let script: String = args[0].split_whitespace().collect();
                matches!(script.as_str(), "{print$2}" | "{print$NF}")
            }
        }
        _ => false,
    }
}

/// How many scripts inside the line each command of `parsed` is in, by its number.
fn depths(parsed: &Parsed) -> Vec<usize> {
    let mut found = vec![usize::MAX; parsed.commands.len()];
    let mut depth = 0usize;
    for step in &parsed.steps {
        match step {
            Step::Enter { .. } => depth += 1,
            Step::Leave => depth = depth.saturating_sub(1),
            Step::Run(at) => {
                if let Some(level) = found.get_mut(*at) {
                    *level = depth;
                }
            }
            _ => {}
        }
    }
    found
}

/// The script of the substitution that all of `text` is.
fn substituted(text: &str) -> Option<&str> {
    let text = text.trim_matches('"');
    if !text.starts_with(['$', '`']) || secretpath::expansion_at(text)? != text {
        return None;
    }
    let code = text.strip_prefix("$(").and_then(|c| c.strip_suffix(')'));
    let code = code.or_else(|| text.strip_prefix('`').and_then(|c| c.strip_suffix('`')));
    code.filter(|code| !code.starts_with('('))
}

/// What follows the variable `name` in `text`, a word that starts with it: as it is, with a slash cut
/// off its end, or with a word for when it is empty; after [`PARENT`] where its last part is cut off.
fn after(text: &str, name: &str) -> Option<String> {
    let quotes = ['"', '\''];
    let text = text.trim_start_matches(quotes);
    if !text.starts_with('$') {
        return None;
    }
    let spelled = secretpath::expansion_at(text)?;
    let braced = spelled
        .strip_prefix("${")
        .and_then(|inner| inner.strip_suffix('}'));
    let folder = substituted(spelled).is_some_and(|code| {
        let mut words = code.split_whitespace().filter(|word| *word != "--");
        let of = |word: &str| after(word, name).is_some_and(|rest| rest.is_empty());
        words.next() == Some("dirname") && words.next().is_some_and(of) && words.next().is_none()
    });
    let cut = match braced {
        _ if folder => PARENT,
        Some(inner) => match inner.strip_prefix(name)? {
            "%/*" => PARENT,
            "" | "%/" | "%%/" => "",
            op if op.trim_start_matches(':').starts_with(['?', '-']) => "",
            _ => return None,
        },
        None if &spelled[1..] == name => "",
        None => return None,
    };
    Some(format!(
        "{cut}{}",
        text[spelled.len()..].replace(quotes, "")
    ))
}

/// Whether `text` has the variable `name` anywhere.
fn names(text: &str, name: &str) -> bool {
    text.contains(&format!("${name}")) || text.contains(&format!("${{{name}"))
}

/// Whether the line gives the variable `name` a value of its own between the commands `from` and `to`; not
/// what it holds already (`f=${f%/}`).
fn set_between(parsed: &Parsed, [from, to]: [usize; 2], name: &str) -> bool {
    let steps = parsed.steps.iter().skip_while(|s| **s != Step::Run(from));
    let mut steps = steps.take_while(|s| **s != Step::Run(to));
    steps.any(|step| match step {
        Step::Assign(word) => word.text.split_once('=').is_some_and(|(set, value)| {
            set.trim_end_matches('+') == name && after(value, name).is_none_or(|a| !a.is_empty())
        }),
        _ => false,
    })
}

/// Whether the command `cmd` of a loop over `name` says nothing about which of its names the next ones run
/// on: one of [`PASSES`], or a test that there is such a file.
fn decides_nothing(cmd: &SimpleCommand, name: &str) -> bool {
    let program = cmd.program();
    let there = |word: &Word| {
        let text = word.text.as_str();
        matches!(
            text,
            "-e" | "-f" | "-d" | "-n" | "-L" | "-h" | "-r" | "-w" | "]" | "]]"
        ) || after(text, name).is_some_and(|rest| rest.is_empty())
    };
    match program.as_str() {
        "[" | "[[" | "test" => cmd.words.iter().skip(1).all(there),
        program => PASSES.contains(&program),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_substitution_prints_is_shown_only_where_all_of_it_is() {
        for (word, want) in [
            ("$(echo a b)", Some("a b")),
            ("$(echo a)/x", Some("a/x")),
            ("$(printf '%s\\n' ~/D*)", Some("~/D*")),
            ("$(echo \"$HOME/a\" | head -1)", Some("$HOME/a")),
            ("$(du -sh a b | sort -h | cut -f2)", Some("a b")),
            ("$(fd -d 1 x a)", Some("fd")),
            ("$(find -L a -name x | head -1)", Some("find")),
            ("$(find \"$(cat l)\" -name x)", Some("find")),
            ("$(find a -printf '%p\\n')", Some("find")),
            // It may print nothing.
            ("$(echo)", None),
            ("$(printf '%s\\n')/*", None),
            ("$(echo a | grep x)/*", None),
            ("$(du -s a | cut -f2)/*", None),
            ("$(fd x a)/*", None),
            ("$(command -v a)/*", None),
            // Or what the line does not show.
            ("$(echo \"$X\")", None),
            ("$(echo $(cat l))", None),
            ("$(echo a | sed s/a/b/)", None),
            ("$(echo a | cat - l)", None),
            ("$(echo a; cat l)", None),
            ("$(echo 'a b')", None),
            ("$(printf 'a%s' b)", None),
            ("$(./fd x a)", None),
            ("$(fd x a -x cat)", None),
            ("$(find a -exec cat {} +)", None),
            ("$(find a -printf x)", None),
            ("$(find a | xargs cat)", None),
            ("$X", None),
            ("a", None),
        ] {
            let items = shown(&Word::spelled(word), &|_| false);
            let texts = items.map(|items| {
                let text = |item: &Item| match item {
                    Item::Name(name) => name.text.clone(),
                    Item::Listing(code) => code.clone(),
                    Item::Finder(finder, _) => finder.program(),
                };
                items.iter().map(text).collect::<Vec<_>>().join(" ")
            });
            assert_eq!(texts.as_deref(), want, "{word}");
        }
        let echo = Word::spelled("$(echo a)");
        assert!(shown(&echo, &|name| name == "echo").is_none());
    }
}

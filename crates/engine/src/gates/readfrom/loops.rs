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

/// What a loop goes over.
#[derive(Debug, Clone)]
enum Item {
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

/// Adds what the commands `range` of `parsed` print: those of the line `line`, or of a script in it.
fn printed(
    line: &Parsed,
    parsed: &Parsed,
    range: Range<usize>,
    depth: usize,
    items: &mut Vec<Item>,
) {
    // Not the commands of a substitution among their words.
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
    for pipeline in pipelines {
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

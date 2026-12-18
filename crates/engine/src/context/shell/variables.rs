//! Variables a command line gives a value, and what it starts through them: programs (`S=solana; $S
//! balance`, `for c in solana anchor; do $c --version; done`), subcommands of a Solana CLI (`for c in
//! balance epoch; do solana $c; done`) and scripts (`C='npm test'; eval "$C"`).

use std::borrow::Cow;
use std::collections::HashSet;

use crate::context::{Argv, GROUPS};

use super::carriers::joined;
use super::{
    assignment_name, base_name, literal_words, mentions_family, same_line_assignments, settled,
    Output, Parsed, SimpleCommand, Word, FAMILY,
};

/// Most texts one word may stand for.
const MAX_VALUES: usize = 64;

/// Longest text a script's variables are put into.
const MAX_SCRIPT: usize = 64 * 1024;

/// Most words the line's lists are given, each value of each counted (`L+=(…)` gives `L` its words
/// again): past it they are not read, and the parse counts as nested too deep, which the Bash gate
/// asks about ([`Parsed::too_deep`]).
const MAX_LIST_WORDS: usize = 64 * 1024;

/// A variable of the line and what it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    name: String,
    /// A literal, or a path whose last part is one (`$HOME/bin/solana`); `None` otherwise.
    value: Option<String>,
    /// The value is an unquoted pattern in a list: it stands for the files it matches.
    pattern: bool,
    /// What a shell runs when it gets the value as its script; `None` for a value from elsewhere.
    scripts: Option<Vec<Code>>,
    /// The words of a list (`NAME=(…)`), when the line spells them out.
    elements: Option<Vec<Word>>,
    /// The script always gives it this value, so that none from before is left.
    always: bool,
    /// The value names a solana-family program.
    cli: bool,
    /// The value is a line of what the command around `read` has on its standard input.
    line: bool,
}

/// Shell code made of a word: the line's variables and what its substitutions print in place, other
/// expansions as written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Code {
    pub(super) text: String,
    /// It holds such an expansion, so that the shell runs other text.
    pub(super) open: bool,
}

impl Variable {
    fn new(name: &str, value: Option<&Word>) -> Variable {
        let shown = |w: &&Word| {
            let last = w.text.rsplit('/').next().unwrap_or(&w.text);
            !w.dynamic || (w.text.contains('/') && !last.contains(['$', '`', ')', '}']))
        };
        Variable {
            name: name.to_string(),
            value: value.filter(shown).map(|w| w.text.clone()),
            pattern: false,
            scripts: None,
            elements: None,
            always: true,
            cli: value.is_some_and(|w| mentions_family(&w.text)),
            line: false,
        }
    }
}

/// Record the assignment `word` (`NAME=value`, `NAME+=value`), whose command substitutions print
/// `subs`; `always` when the line runs it whatever happens before.
pub(super) fn assigned(out: &mut Parsed, word: &Word, subs: &[(String, Output)], always: bool) {
    let Some(name) = assignment_name(word) else {
        return;
    };
    let rest = &word.text[name.len()..];
    let (added, value) = match rest.strip_prefix("+=") {
        Some(value) => (true, value),
        None => (false, rest.strip_prefix('=').unwrap_or_default()),
    };
    let list = value.strip_prefix('(').and_then(|v| v.strip_suffix(')'));
    if let Some(list) = list.filter(|_| !word.quoted) {
        let mut all = None;
        if out.list_words <= MAX_LIST_WORDS {
            let before = match added {
                true => spelled_lists(out, name).map(|lists| merged(&lists)),
                false => Some(Vec::new()),
            };
            let added = literal_words(list).map(|words| with_lists(out, &words));
            all = before.zip(added).map(|(a, b)| [a, b].concat());
        }
        let all = all.filter(|words| lists_read(out, words.len()));
        out.variables.push(Variable {
            // One that the line does not spell out is left as it is.
            elements: all.filter(|words| !words.iter().any(|w| list_name(&w.text).is_some())),
            always,
            cli: mentions_family(list),
            ..Variable::new(name, None)
        });
        return;
    }
    let before = match added {
        true => current(out, name).unwrap_or_default(),
        false => vec![Code::default()],
    };
    let value = Word {
        text: value.to_string(),
        ..word.clone()
    };
    let scripts = scripts(out, &value, subs);
    let scripts = before
        .iter()
        .flat_map(|b| scripts.iter().map(|s| b.then(s)))
        .take(MAX_VALUES)
        .collect();
    let mut variable = Variable::new(name, Some(&value));
    variable.value = variable.value.filter(|_| !added);
    variable.scripts = Some(scripts);
    variable.always = always;
    out.variables.push(variable);
}

/// The name of the list whose elements `text` stands for, each as a word (`${NAME[@]}`).
fn list_name(text: &str) -> Option<&str> {
    let name = text.strip_prefix("${")?.strip_suffix("]}")?;
    let name = name.strip_suffix(['@', '*'])?.strip_suffix('[')?;
    is_name(name).then_some(name)
}

/// What the variable `name` was given by now: the last value it gets for sure and those after it, the
/// latest first.
fn recent<'p>(parsed: &'p Parsed, name: &str) -> impl Iterator<Item = &'p Variable> {
    let mut older = false;
    let given: Vec<&Variable> = parsed
        .variables
        .iter()
        .rev()
        .filter(|v| v.name == name)
        .collect();
    given
        .into_iter()
        .take_while(move |v| !std::mem::replace(&mut older, v.always))
}

/// The words the list `name` may hold at this point of the line, as whole lists; `None` when the line
/// spells out none.
fn spelled_lists<'p>(parsed: &'p Parsed, name: &str) -> Option<Vec<&'p [Word]>> {
    let found: Vec<&[Word]> = recent(parsed, name)
        .filter_map(|v| v.elements.as_deref())
        .collect();
    (!found.is_empty()).then_some(found)
}

/// The words that the lists a name may hold at a point of the line hold together ([`spelled_lists`],
/// the latest first): the latest as it is, then each word of an earlier one that it does not hold.
/// A list grown under conditions (`if …; then L+=(x); fi`, again and again) holds the words of the
/// earlier ones already, so this stays as long as the words the line spells, where joining every list
/// with all of its words doubled them with each such append.
fn merged(lists: &[&[Word]]) -> Vec<Word> {
    let Some((latest, earlier)) = lists.split_first() else {
        return Vec::new();
    };
    let mut words = latest.to_vec();
    if earlier.is_empty() {
        return words;
    }
    let mut held: HashSet<&Word> = latest.iter().collect();
    for word in earlier.iter().flat_map(|list| list.iter()) {
        if held.insert(word) {
            words.push(word.clone());
        }
    }
    words
}

/// Count `more` words given to the line's lists; `false` once they come to more than
/// [`MAX_LIST_WORDS`], which marks the parse too deep to read.
fn lists_read(out: &mut Parsed, more: usize) -> bool {
    out.list_words = out.list_words.saturating_add(more);
    let read = out.list_words <= MAX_LIST_WORDS;
    if !read {
        out.unparseable = true;
        out.too_deep = true;
    }
    read
}

/// `words` with the elements of the line's lists in place (`for c in "${LIST[@]}"`, [`merged`]); a
/// list stays as written once the lists are not read ([`MAX_LIST_WORDS`]).
fn with_lists(out: &mut Parsed, words: &[Word]) -> Vec<Word> {
    let mut found = Vec::with_capacity(words.len());
    for word in words {
        let elements = list_name(&word.text)
            .filter(|_| out.list_words <= MAX_LIST_WORDS)
            .and_then(|name| spelled_lists(out, name))
            .map(|lists| merged(&lists));
        match elements {
            Some(elements) if lists_read(out, elements.len()) => found.extend(elements),
            _ => found.push(word.clone()),
        }
    }
    found
}

/// At the end of a nested script: whether it ran, and whether its variables are the line's, is open.
pub(super) fn leave(out: &mut Parsed, before: usize) {
    for variable in out.variables.iter_mut().skip(before) {
        variable.always = false;
    }
}

/// Whether `program`, an expansion, may stand for a solana-family program through a variable whose
/// value names one.
pub(super) fn may_name_cli(parsed: &Parsed, program: &str) -> bool {
    let in_name = |c: char| c.is_alphanumeric() || c == '_';
    let holds = |name: &str| program.split(|c| !in_name(c)).any(|word| word == name);
    // `${!X}` is the variable whose name is the value of `X`.
    parsed.assigns_family
        && (program.contains("${!") || parsed.variables.iter().any(|v| v.cli && holds(&v.name)))
}

/// Whether `text` is one variable alone that holds a line the command around `read` has on its standard
/// input (`while read -r c; do eval "$c"; done`).
pub(super) fn is_line(parsed: &Parsed, text: &str) -> bool {
    let Some(name) = text.trim().strip_prefix('$') else {
        return false;
    };
    let name = name
        .strip_prefix('{')
        .and_then(|n| n.strip_suffix('}'))
        .unwrap_or(name);
    recent(parsed, name).next().is_some_and(|v| v.line)
}

/// Where `read` finds its line.
pub(super) enum Line<'w> {
    /// In its here-string.
    Here(&'w Word),
    /// On the standard input of the command around it.
    Around,
    /// In a file or a here-document.
    Elsewhere,
}

/// Record what a command other than an assignment gives variables: the words of a `for` or
/// `select` list, the `line` that `read` takes, what the like take from elsewhere. `always` as in
/// [`assigned`].
pub(super) fn given(
    out: &mut Parsed,
    program: &str,
    args: &[Word],
    line: Line,
    subs: &[(String, Output)],
    always: bool,
) {
    let from_elsewhere = |word: &Word| Variable {
        always,
        ..Variable::new(&word.text, None)
    };
    match program {
        "for" | "select" => {
            let Some((name, rest)) = args.split_first() else {
                return;
            };
            let words = match rest {
                [word, values @ ..] if word.text == "in" => with_lists(out, values),
                _ => Vec::new(),
            };
            let values: Vec<Option<&Word>> = match &words[..] {
                [] => vec![None],
                words => words.iter().map(Some).collect(),
            };
            for (i, value) in values.into_iter().enumerate() {
                let pattern = value.is_some_and(|w| !w.quoted && w.text.contains(['*', '?', '[']));
                let scripts = value.filter(|_| !pattern).map(|w| scripts(out, w, subs));
                out.variables.push(Variable {
                    pattern,
                    scripts,
                    always: always && i == 0,
                    ..Variable::new(&name.text, value)
                });
            }
        }
        "printf" => {
            if let [option, name, ..] = args {
                if option.text == "-v" {
                    out.variables.push(from_elsewhere(name));
                }
            }
        }
        "read" => {
            let names: Vec<&Word> = args.iter().filter(|w| is_name(&w.text)).collect();
            match (&names[..], line) {
                ([name], Line::Here(text)) => {
                    let scripts = scripts(out, text, subs);
                    out.variables.push(Variable {
                        scripts: Some(scripts),
                        always,
                        ..Variable::new(&name.text, Some(text))
                    });
                }
                (names, line) => out.variables.extend(names.iter().map(|name| Variable {
                    line: matches!(line, Line::Around),
                    ..from_elsewhere(name)
                })),
            }
        }
        "mapfile" | "readarray" | "getopts" | "vared" => {
            let names = args.iter().filter(|w| is_name(&w.text));
            out.variables.extend(names.map(from_elsewhere));
        }
        _ => {}
    }
}

impl Code {
    fn then(&self, next: &Code) -> Code {
        Code {
            text: format!("{}{}", self.text, next.text),
            open: self.open || next.open,
        }
    }
}

/// What the variable `name` may hold at this point of the line; `None` when the line does not say.
fn current(parsed: &Parsed, name: &str) -> Option<Vec<Code>> {
    let mut found: Vec<Code> = Vec::new();
    let mut elsewhere = false;
    for variable in recent(parsed, name) {
        elsewhere |= variable.scripts.is_none();
        for script in variable.scripts.iter().flatten() {
            if !found.contains(script) {
                found.push(script.clone());
            }
        }
        if found.len() > MAX_VALUES {
            return None;
        }
    }
    if elsewhere && !found.is_empty() {
        found.push(Code {
            text: format!("${{{name}}}"),
            open: true,
        });
    }
    (!found.is_empty()).then_some(found)
}

/// The code that `word`, whose command substitutions print `subs`, is to a shell: one for each value
/// the line gave its variables by now.
pub(super) fn scripts(parsed: &Parsed, word: &Word, subs: &[(String, Output)]) -> Vec<Code> {
    match word.dynamic {
        true => filled(parsed, &settled(&word.text, subs)),
        false => vec![Code {
            text: word.text.clone(),
            open: false,
        }],
    }
}

/// The one text `text` is to the shell when each variable in it has one literal value the line always
/// gives it by now, without a `~`: not one a command was given for itself alone (`D=a true; …`), one set on a path
/// that may not run, one a substitution prints, one after a command that may set variables the line
/// does not show (`source .env`) or code the parser cannot read (`eval "$(cat f)"`), on a line that
/// runs something in the background or a subshell, defines a function or declares a variable with
/// `declare`, `local` and the like, or an empty one (which the gates that read an empty variable
/// judge themselves). `None` otherwise.
pub(super) fn definite(parsed: &Parsed, text: &str) -> Option<String> {
    // Where an assignment may not reach the rest of the line, or a name may stand for another
    // (`declare -n`), what the line gives a variable is not what every word gets.
    let scoped = parsed.commands.iter().any(|cmd| {
        matches!(
            cmd.program().as_str(),
            "declare" | "local" | "typeset" | "readonly" | "nameref"
        )
    });
    let unsure = parsed.sets_unseen || parsed.opaque || parsed.unparseable || parsed.forks;
    if unsure || scoped || !parsed.functions.is_empty() {
        return None;
    }
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        let (name, after) = variable_at(&rest[at..]);
        // An array element, a trap, arithmetic: a value the line does not spell out.
        if crate::context::sets_unfollowed(name?, parsed) {
            return None;
        }
        let chain: Vec<&Variable> = recent(parsed, name?).collect();
        // A `~` in it was the home when the line gave it (`for d in ~`), which a quoted word does not
        // expand.
        let literal = |v: &Variable| {
            v.value
                .as_deref()
                .is_some_and(|t| !t.contains(['$', '`', '~']))
        };
        let given = |v: &&Variable| {
            v.always && literal(v) && v.scripts.as_ref().is_some_and(|s| !s.is_empty())
        };
        if !chain.last().is_some_and(given) {
            return None;
        }
        rest = after;
    }
    let values = filled(parsed, text);
    let [value] = values.as_slice() else {
        return None;
    };
    let empty = |code: &Code| code.text.is_empty();
    let blank = text.find(['$', '`']).is_some() && {
        let mut names = Vec::new();
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let (name, after) = variable_at(&rest[at..]);
            names.extend(name);
            rest = after;
        }
        names
            .iter()
            .any(|name| current(parsed, name).is_some_and(|v| v.iter().any(empty)))
    };
    (!value.open && !blank).then(|| value.text.clone())
}

/// `text` with the variables the line gave a value by now in place, once for each value.
pub(super) fn filled(parsed: &Parsed, text: &str) -> Vec<Code> {
    let mut found = vec![Code::default()];
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        let (before, expansion) = rest.split_at(at);
        let (name, after) = variable_at(expansion);
        let spelled = &expansion[..expansion.len() - after.len()];
        let as_written = || Code {
            text: spelled.to_string(),
            open: true,
        };
        let as_line = |words: &&[Word]| Code {
            text: joined(words).text,
            open: words.iter().any(|w| w.dynamic),
        };
        let list = || {
            let lists = spelled_lists(parsed, list_name(spelled)?)?;
            Some(lists.iter().map(as_line).collect())
        };
        let values = name.and_then(|name| current(parsed, name)).or_else(list);
        let values = values.unwrap_or_else(|| vec![as_written()]);
        let before = Code {
            text: before.to_string(),
            open: false,
        };
        found = found
            .iter()
            .map(|start| start.then(&before))
            .flat_map(|start| values.iter().map(move |v| start.then(v)))
            .collect();
        let bytes: usize = found.iter().map(|code| code.text.len()).sum();
        if found.len() > MAX_VALUES || bytes > MAX_SCRIPT {
            return vec![Code {
                text: text.to_string(),
                open: true,
            }];
        }
        rest = after;
    }
    for code in &mut found {
        code.text.push_str(rest);
    }
    found
}

/// [`filled`] as one text.
pub(super) fn in_place(parsed: &Parsed, text: &str) -> String {
    let texts: Vec<String> = filled(parsed, text).into_iter().map(|c| c.text).collect();
    texts.join("\n")
}

/// The variable of the `$NAME` or `${NAME}` that `text` starts with, if it does, and what follows it
/// or the `${NAME[@]}` there (else what follows the first character).
fn variable_at(text: &str) -> (Option<&str>, &str) {
    let after = &text[1..];
    if text.starts_with('`') {
        return (None, after);
    }
    if let Some((name, rest)) = after.strip_prefix('{').and_then(|b| b.split_once('}')) {
        if is_name(name) {
            return (Some(name), rest);
        }
        if list_name(&text[..text.len() - rest.len()]).is_some() {
            return (None, rest);
        }
    }
    let end = after
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(after.len());
    match is_name(&after[..end]) {
        true => (Some(&after[..end]), &after[end..]),
        false => (None, after),
    }
}

/// The words of each command that `words` stand for when their program is made of variables the line
/// gave a value by now. `None` for a program it does not spell out, one at a path (`$BIN test`, the
/// project's own), and a Solana CLI, which [`spelled_commands`] reads with every value the line gives.
pub(super) fn programs(parsed: &Parsed, words: &[Word]) -> Option<Vec<Vec<Word>>> {
    let (first, rest) = words.split_first().filter(|(first, _)| first.dynamic)?;
    let parts = |code: &Code| -> Vec<Word> {
        let words: Vec<&str> = match first.quoted {
            true => vec![code.text.as_str()],
            false => code.text.split_whitespace().collect(),
        };
        let words = words.into_iter().map(|text| Word {
            text: text.to_string(),
            ..Word::default()
        });
        words.chain(rest.iter().cloned()).collect()
    };
    let list = list_name(&first.text).and_then(|name| spelled_lists(parsed, name));
    let commands: Vec<Vec<Word>> = match &list {
        Some(lists) => lists.iter().map(|list| [list, rest].concat()).collect(),
        None => filled(parsed, &first.text).iter().map(parts).collect(),
    };
    let left = |words: &Vec<Word>| {
        words.first().is_some_and(|program| {
            let text = program.text.as_str();
            let cli = FAMILY.contains(&base_name(text).as_str());
            text.contains(['$', '`']) || (cli && list.is_none()) || (!cli && text.contains('/'))
        })
    };
    (!commands.iter().any(left)).then_some(commands)
}

fn is_name(text: &str) -> bool {
    !text.starts_with(|c: char| c.is_ascii_digit())
        && !text.is_empty()
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The commands `cmd` stands for when its program, or the subcommand of a Solana CLI, is made of
/// variables the line gives, one for each value. `None` when neither is, or a value is not spelled out.
pub fn spelled_commands(cmd: &SimpleCommand, parsed: &Parsed) -> Option<Vec<SimpleCommand>> {
    let open = match cmd.words.first()?.dynamic {
        true => 0,
        false => open_subcommand(&cmd.words, parsed)?,
    };
    let mut commands = with_values(&cmd.words, open, parsed)?;
    let mut at = 0;
    while let Some(words) = commands.get(at) {
        // One that the line does not spell out stays open.
        let open = open_subcommand(words, parsed);
        let spelled = open.and_then(|open| with_values(words, open, parsed));
        match spelled {
            Some(spelled) => commands.splice(at..=at, spelled).for_each(drop),
            None => at += 1,
        }
        if commands.len() > MAX_VALUES {
            return None;
        }
    }
    let command = |words| SimpleCommand {
        words,
        canonical: false,
        indirect: true,
        ..cmd.clone()
    };
    Some(commands.into_iter().map(command).collect())
}

/// `words` with each value the line gives the variables of the word at `open`. A value of several words
/// is that many (`S="solana -ud"; $S balance`).
fn with_values(words: &[Word], open: usize, parsed: &Parsed) -> Option<Vec<Vec<Word>>> {
    let word = words.get(open)?;
    let values = expand_names(&word.text, &|name| values(name, parsed, false))?;
    let command = |value: &String| {
        let parts: Vec<&str> = match word.quoted {
            true => vec![value.as_str()],
            false => value.split_whitespace().collect(),
        };
        let parts = parts.into_iter().map(|text| Word {
            text: text.to_string(),
            ..Word::default()
        });
        let (before, after) = (&words[..open], &words[open + 1..]);
        let before = before.iter().cloned().chain(parts);
        before.chain(after.iter().cloned()).collect()
    };
    Some(values.iter().map(command).collect())
}

/// Where a Solana CLI's command has an expansion for its subcommand, or for the second word of one
/// (`solana program $x`). `None` on a line that may set variables it does not name.
fn open_subcommand(words: &[Word], parsed: &Parsed) -> Option<usize> {
    let program = base_name(&words.first()?.text);
    if !FAMILY.contains(&program.as_str()) || parsed.opaque || parsed.sets_unseen {
        return None;
    }
    let argv = Argv::from_shell(words);
    let grouped = argv.positionals.first().is_some_and(|w| GROUPS.contains(w));
    let verbs = argv.positionals.iter().take(1 + usize::from(grouped));
    let at = |verb: &&str| {
        words
            .iter()
            .position(|w| std::ptr::eq(w.text.as_str(), *verb))
    };
    verbs.filter_map(at).find(|&i| words[i].dynamic)
}

/// The variables the line gives more than one value, or the words of a list, with those values
/// (patterns as written). One with a value that is not spelled out is left out.
pub fn lists(parsed: &Parsed) -> Vec<(String, Vec<String>)> {
    let mut names: Vec<&str> = Vec::new();
    for variable in &parsed.variables {
        if !names.contains(&variable.name.as_str()) {
            names.push(&variable.name);
        }
    }
    names
        .into_iter()
        .filter_map(|name| Some((name.to_string(), values(name, parsed, true)?)))
        .collect()
}

/// Every value the line gives the variable `name`; `None` when one is not spelled out.
fn values(name: &str, parsed: &Parsed, patterns: bool) -> Option<Vec<String>> {
    let values: Vec<String> = parsed
        .variables
        .iter()
        .filter(|v| v.name == name)
        .map(|v| v.value.clone().filter(|_| patterns || !v.pattern))
        .collect::<Option<_>>()?;
    (!values.is_empty()).then_some(values)
}

/// `text` with each `$NAME` and `${NAME}` replaced by every value `lookup` has for it; `None` when it
/// has none, or `text` expands in another way.
pub fn expand_names(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Option<Vec<String>> {
    let mut found = vec![String::new()];
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        let (before, expansion) = rest.split_at(at);
        let after = expansion.strip_prefix('$')?;
        let (name, after) = match after.strip_prefix('{') {
            Some(braced) => braced.split_once('}')?,
            None => {
                let end = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after.len());
                after.split_at(end)
            }
        };
        let values = lookup(name).filter(|_| is_name(name))?;
        if values.is_empty() || found.len().saturating_mul(values.len()) > MAX_VALUES {
            return None;
        }
        found = found
            .iter()
            .flat_map(|start| values.iter().map(move |v| format!("{start}{before}{v}")))
            .collect();
        rest = after;
    }
    for text in &mut found {
        text.push_str(rest);
    }
    Some(found)
}

/// Stands for a fresh path in a temporary folder.
const TEMP: &str = "/tmp/safe-ai-skill-temp";

/// The variables that name the temporary folder.
pub const TEMP_VARS: [&str; 3] = ["TMPDIR", "TMP", "TEMP"];

/// The value [`TEMP_VARS`] stand for, unless the line sets one, or may ([`names_bare`]).
pub const TEMP_DIR: &str = "/tmp";

/// Whether the line has the variable `name` as a word of its own, as what gives it a value does: `for
/// TMPDIR in …`, `read -r TMPDIR`, `printf -v TMPDIR …`.
pub fn names_bare(command: &str, name: &str) -> bool {
    let mut words = command.split(|c: char| c.is_whitespace() || ";|&()<>".contains(c));
    words.any(|word| word == name)
}

/// `text` with `${TMPDIR:-…}` and what `mktemp` prints replaced by a path in a temporary folder:
/// neither is ever a file that exists elsewhere.
pub fn with_temp_paths(text: &str) -> Cow<'_, str> {
    let mut text = Cow::Borrowed(text);
    for name in TEMP_VARS {
        for default in [":-", "-"] {
            let open = format!("${{{name}{default}");
            while let Some(at) = text.find(&open) {
                let Some(len) = text[at..].find('}') else {
                    break;
                };
                text = Cow::Owned(format!(
                    "{}{TEMP_DIR}{}",
                    &text[..at],
                    &text[at + len + 1..]
                ));
            }
        }
    }
    for (open, close) in [("$(mktemp", ')'), ("`mktemp", '`')] {
        let mut from = 0;
        while let Some(at) = text[from..].find(open).map(|i| from + i) {
            let rest = &text[at + open.len()..];
            let end = rest.find(close).filter(|&e| {
                (e == 0 || rest.starts_with(char::is_whitespace))
                    && !rest[..e].contains(['$', '`', '(', ';', '|', '&', '>'])
            });
            match end {
                Some(end) => {
                    let after = at + open.len() + end + close.len_utf8();
                    text = Cow::Owned(format!("{}{TEMP}{}", &text[..at], &text[after..]));
                    from = at + TEMP.len();
                }
                None => from = at + open.len(),
            }
        }
    }
    text
}

/// The end of a path after its last expansion (`$REPO/.claude`, `$(…)/.claude`, `*/.claude` →
/// `.claude`).
pub fn literal_tail(path: &str) -> Option<&str> {
    let last = path.rfind(['$', '`', ')', '}', '*', '?', ']'])?;
    let (_, tail) = path[last..].split_once('/')?;
    (!tail.is_empty()).then_some(tail)
}

/// What a line's words name once its own variables, a few from the environment and temporary
/// folders are replaced.
#[derive(Debug, Clone, Default)]
pub struct LinePaths {
    vars: Vec<(String, String)>,
    /// Variables the line gives several values.
    lists: Vec<(String, Vec<String>)>,
}

impl LinePaths {
    /// `known`: variables the environment gives (`HOME`), which the line may set again.
    pub fn new(command: &str, parsed: &Parsed, known: &[(&str, String)]) -> LinePaths {
        let mut vars: Vec<(String, String)> = TEMP_VARS
            .iter()
            .filter(|name| !names_bare(command, name))
            .map(|name| (name.to_string(), TEMP_DIR.to_string()))
            .chain(known.iter().map(|(n, v)| (n.to_string(), v.clone())))
            .collect();
        // The line's own values may use these (`D=$HOME/x`).
        let mut line = String::new();
        for (name, value) in &vars {
            line.push_str(&format!("{name}='{}'\n", value.replace('\'', "'\\''")));
        }
        line.push_str(command);
        vars.extend(same_line_assignments(&with_temp_paths(&line)));
        LinePaths {
            vars,
            lists: lists(parsed),
        }
    }

    /// Every text `raw` stands for; none when a part of it is not spelled out.
    pub fn expand(&self, raw: &str) -> Vec<String> {
        const MAX_ROUNDS: usize = 4;
        let mut texts = vec![with_temp_paths(raw).into_owned()];
        // A value may name another variable.
        for _ in 0..MAX_ROUNDS {
            if !texts.iter().any(|t| t.contains(['$', '`'])) {
                return texts;
            }
            let expanded: Option<Vec<Vec<String>>> = texts
                .iter()
                .map(|t| expand_names(t, &|name| self.values(name)))
                .collect();
            match expanded {
                Some(next) => texts = next.concat(),
                None => return Vec::new(),
            }
        }
        Vec::new()
    }

    fn values(&self, name: &str) -> Option<Vec<String>> {
        let list = self.lists.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        let one = self.vars.iter().rev().find(|(n, _)| n == name);
        match (list, one) {
            (Some(values), one) if values.len() > 1 || one.is_none() => Some(values.clone()),
            (_, one) => one.map(|(_, value)| vec![value.clone()]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse;
    use super::MAX_LIST_WORDS;

    /// The box of the kit's `install.sh`: a list given lines under conditions, then printed in a
    /// loop.
    fn box_script(appends: usize) -> String {
        let mut script = String::from("BOX_LINES=(\n  \"first line\"\n  \"second line\"\n)\n");
        for i in 0..appends {
            script.push_str(&format!(
                "if [ \"$X{i}\" = 1 ]; then\n  BOX_LINES+=(\"line {i}\")\nfi\n"
            ));
        }
        script.push_str(
            "for line in \"${BOX_LINES[@]}\"; do\n  printf '| %s |\\n' \"$line\"\ndone\n",
        );
        script
    }

    #[test]
    fn a_list_grown_under_conditions_holds_each_word_once() {
        for appends in [12, 64] {
            let parsed = parse(&box_script(appends));
            let lines = parsed.variables.iter().filter(|v| v.name == "line");
            assert_eq!(lines.count(), appends + 2, "{appends} appends");
            let variables = parsed.variables.len();
            assert!(
                variables <= 2 * appends + 8,
                "{appends} appends: {variables} variables"
            );
            let words = parsed.list_words;
            assert!(
                words <= appends * appends,
                "{appends} appends: {words} list words"
            );
            assert!(!parsed.too_deep, "{appends} appends");
        }
    }

    #[test]
    fn the_words_lists_are_given_are_bounded() {
        // Each append gives the list its words again: past the bound the parse is too deep to read.
        let appends: String = (0..3000).map(|i| format!("A+=(w{i})\n")).collect();
        let parsed = parse(&format!(
            "A=()\n{appends}for x in \"${{A[@]}}\"; do echo \"$x\"; done"
        ));
        assert!(parsed.too_deep && parsed.unparseable);
        assert!(
            parsed.list_words <= 2 * MAX_LIST_WORDS,
            "{}",
            parsed.list_words
        );
        // Below it a long list is read in full.
        let appends: String = (0..300).map(|i| format!("A+=(w{i})\n")).collect();
        let parsed = parse(&format!(
            "A=()\n{appends}for x in \"${{A[@]}}\"; do echo \"$x\"; done"
        ));
        assert!(!parsed.too_deep);
        assert_eq!(
            parsed.variables.iter().filter(|v| v.name == "x").count(),
            300
        );
    }

    #[test]
    fn a_command_a_list_holds_is_read_from_each_value_it_may_have() {
        // The program and its arguments come from appends under conditions.
        let parsed =
            parse("A=()\nif a; then A+=(pkill); fi\nif b; then A+=(-f claude); fi\n\"${A[@]}\"");
        let commands: Vec<String> = parsed
            .commands
            .iter()
            .map(|c| {
                c.words
                    .iter()
                    .map(|w| w.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        assert!(
            commands.iter().any(|c| c == "pkill -f claude"),
            "{commands:?}"
        );
    }
}

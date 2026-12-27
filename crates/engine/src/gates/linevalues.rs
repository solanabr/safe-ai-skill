//! The values a Bash line gives its own variables (`D=$HOME/.ssh; cat "$D"/id_ed25519`), and the
//! line read with them in place: what a gate that matches path text sees of the line spelled out.

use std::collections::HashSet;
use std::path::Path;

use crate::context::shell;
use crate::gates::{credpaths, readfrom, secretpath, targets, wipe};

/// Commands whose `NAME=value` arguments are statements of the line, as `NAME=value;` is.
const STATEMENTS: &[&str] = &[
    "export", "declare", "typeset", "local", "readonly", "integer", "float",
];

/// Most values of variables with more than one that [`readings`] reads one at a time whatever they
/// name: a folder, a dot name, or what the guards' classification of paths flags ([`flagged`]).
/// Each reading is judged by every gate, as the line is.
pub(crate) const MAX_READINGS: usize = 4;

/// Past [`MAX_READINGS`], most values [`readings`] reads one at a time: only those the secret-read
/// guards' own classification of paths flags ([`flagged`]).
pub(crate) const MAX_FLAGGED: usize = 16;

/// Most values of variables with more than one that [`readings`] runs through that classification:
/// each costs up to a few milliseconds.
pub(crate) const MAX_CHECKED: usize = 64;

/// The line gives its own variables more values than [`readings`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooMany;

/// Each variable the line itself gives a value before a word reads it, with that value, both as the
/// line spells them (once per assignment, so a value may repeat): a statement's value as written
/// (`D=x;`, also after `export`, `declare` and the like, `$(…)` and all), what [`shell::lists`]
/// reads for the rest (a `for` loop's words, a loop's word that holds a temporary folder's default
/// read with the default in place), what a `read` with a file or a here-string of its own takes from
/// it ([`from_input`]), and the word of a `${D:=word}`, other than the hook's own
/// `TMPDIR`'s where `held` ([`tmpdir_held`]). A prefix of a command (`D=x cmd`) is seen only by
/// that command and the scripts it starts (`D=x sh -c '… "$D" …'`): the shell reads the command's
/// own words before it, so its value counts only where it starts a script. A value the shell takes
/// as written, `$` and all (`B='a $X b'`), counts as none: put where the variable is, its `$` would
/// name a variable.
pub(crate) fn assigned(command: &str, held: bool) -> Vec<(String, String)> {
    let parsed = shell::parse(command);
    let mut values: Vec<(String, String)> = Vec::new();
    // Values that reach no word of the line: a prefix's, and text the shell takes as written
    // (`B='a $X b'`), whose `$` names no variable.
    let mut left: Vec<(String, String)> = Vec::new();
    let mut take = |word: &shell::Word, reaches: bool| {
        let Some((name, value)) = assignment(&word.text) else {
            return;
        };
        let literal = !word.dynamic && value.contains('$');
        // `D+=x` adds to the value D holds: `${D}x`, which [`in_effect`] reads with that value.
        let appends = word.text.starts_with(&format!("{name}+=")) && !value.starts_with('(');
        let value = match appends {
            true => format!("${{{name}}}{value}"),
            false => value.to_string(),
        };
        let pair = (name.to_string(), value);
        match reaches && !literal {
            true => values.push(pair),
            false => left.push(pair),
        }
    };
    for (at, step) in parsed.steps.iter().enumerate() {
        match step {
            shell::Step::Assign(word) => take(word, true),
            shell::Step::Prefix(words) => {
                let script = matches!(parsed.steps.get(at + 1), Some(shell::Step::Enter { .. }));
                words.iter().for_each(|word| take(word, script));
            }
            _ => {}
        }
    }
    let is_name = |text: &str| {
        text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut stands_for: Vec<(String, String)> = Vec::new();
    for cmd in &parsed.commands {
        let program = cmd.program();
        if !STATEMENTS.contains(&program.as_str()) {
            continue;
        }
        let args = cmd.words.iter().skip(1);
        // `declare -n R=HOME`: `$R` is `$HOME`.
        if args
            .clone()
            .any(|w| shell::makes_nameref(&program, &w.text))
        {
            let given = args.filter_map(|word| assignment(&word.text));
            let named = given.filter(|(_, other)| is_name(other));
            stands_for.extend(named.map(|(name, other)| (name.into(), format!("${other}"))));
            continue;
        }
        args.for_each(|word| take(word, true));
    }
    values.append(&mut stands_for);
    let mut read = |parsed: &shell::Parsed| {
        for (name, list) in shell::lists(parsed) {
            for value in list {
                let pair = (name.clone(), value);
                if !left.contains(&pair) {
                    values.push(pair);
                }
            }
        }
    };
    read(&parsed);
    // A loop's word that holds a default is read in a reading of its own.
    if loops_over_temp_defaults(command) {
        for reading in shell::with_temp_readings(command) {
            read(&shell::parse(&reading));
        }
    }
    // `read -r D < f`.
    if takes_input(command) {
        for (name, _, value) in from_input(&parsed).into_iter().filter(|(_, list, _)| !list) {
            values.push((name, value));
        }
    }
    // `${D:=word}` gives `D` its word where it is unset (`: ${D:=…}`).
    for expansion in expansions(command)
        .iter()
        .filter(|e| e.assigns && !e.held(held))
    {
        values.push((expansion.name.to_string(), expansion.word.to_string()));
    }
    values
}

/// [`assigned`], but where the line runs its statements one after another and nothing else
/// (`D=x; D=build; rm -rf "$D"/*`), each variable with only the values in effect where a command
/// reads it: the latest statement's before it, with the values in effect then put in its own
/// (`D=~/x; D=$D/y`). Across a branch, a loop, a pipe, a group, a function, `&&` or `||`, every
/// value the line gives, as [`assigned`] has them. `held` as for [`assigned`].
pub(crate) fn in_effect(command: &str, held: bool) -> Vec<(String, String)> {
    let Some(statements) = straight_statements(command) else {
        return appended(assigned(command, held));
    };
    let mut current: Vec<(String, String)> = Vec::new();
    let mut read: Vec<(String, String)> = Vec::new();
    for statement in statements {
        let parsed = shell::parse(statement);
        // The statement's own command, not one in a substitution of it: the parse holds the line
        // in a script of its own.
        let line = matches!(
            parsed.steps.first(),
            Some(shell::Step::Enter { process: true, .. })
        );
        let mut depth = 0usize;
        let mut program = None;
        for step in &parsed.steps {
            match step {
                shell::Step::Enter { .. } => depth += 1,
                shell::Step::Leave => depth = depth.saturating_sub(1),
                shell::Step::Run(at) if depth == usize::from(line) => {
                    program = parsed.commands.get(*at).map(|cmd| cmd.program());
                    break;
                }
                _ => {}
            }
        }
        let sets = program
            .as_deref()
            .is_none_or(|program| STATEMENTS.contains(&program));
        let given: Vec<(String, String)> = assigned(statement, held)
            .into_iter()
            .flat_map(|(name, value)| {
                let values = valued(&value, &current);
                values.into_iter().map(move |value| (name.clone(), value))
            })
            .collect();
        // A prefix is read by the scripts its command starts, and is gone after it.
        let own = given.iter().filter(|_| !sets);
        if program.is_some() && statement.contains('$') {
            for pair in current.iter().chain(own) {
                if uses_variable(statement, &pair.0) && !read.contains(pair) {
                    read.push(pair.clone());
                }
            }
        }
        if sets {
            current.retain(|(n, _)| !given.iter().any(|(name, _)| name == n));
            current.extend(given);
        }
    }
    read
}

/// `value`, one the line gives a variable, with the values `given` in it: one, or for zsh's modifiers
/// (`D=${D:h}`) what each shell reads ([`cut_readings`]).
fn valued(value: &str, given: &[(String, String)]) -> Vec<String> {
    if !value.contains('$') {
        return vec![value.to_string()];
    }
    let put = given.iter().fold(value.to_string(), |value, (n, v)| {
        put_variable(&value, n, v)
    });
    let mut read = cut_readings(&put, given, None).unwrap_or_default();
    if read.is_empty() || read.len() > 2 {
        read = vec![put];
    }
    read
}

/// `given`, each variable with its values, where a value that holds the variable's own (`D+=x`,
/// [`assigned`]'s `${D}x`; `D=${D:h}`) is read with each other value the line gives it in that place
/// ([`valued`]); where it gives none, as it is.
fn appended(given: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(given.len());
    for (name, value) in &given {
        if !uses_variable(value, name) {
            out.push((name.clone(), value.clone()));
            continue;
        }
        let bases = given
            .iter()
            .filter(|(n, v)| n == name && !uses_variable(v, name));
        let mut put: Vec<(String, String)> = bases
            .flat_map(|base| valued(value, std::slice::from_ref(base)))
            .map(|value| (name.clone(), value))
            .collect();
        if put.is_empty() {
            put.push((name.clone(), value.clone()));
        }
        for pair in put {
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
    }
    out
}

/// The statements of `command`, where it runs them one after another and nothing else: separated
/// by `;` and new lines only, none a group, a subshell, a function, a branch, a loop, a `read` or
/// the like, and no `&&`, `||`, pipe or `&` between commands, nor an expansion that gives its
/// variable a value (`${D:=…}`). `None` otherwise.
fn straight_statements(command: &str) -> Option<Vec<&str>> {
    if command.contains("${") && expansions(command).iter().any(|e| e.assigns) {
        return None;
    }
    let bytes = command.as_bytes();
    let (mut single, mut double, mut tick, mut depth) = (false, false, false, 0usize);
    let mut statements = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < bytes.len() {
        let inside = single || double || tick || depth > 0;
        match bytes[at] {
            b'\\' if !single => at += 1,
            b'\'' if !double && !tick && depth == 0 => single = !single,
            _ if single => {}
            b'"' => double = !double,
            b'`' => tick = !tick,
            b'$' if bytes.get(at + 1) == Some(&b'(') => {
                depth += 1;
                at += 1;
            }
            b'$' if bytes.get(at + 1) == Some(&b'{') => {
                at += secretpath::expansion_at(&command[at..])?.len() - 1;
            }
            b'(' if depth > 0 => depth += 1,
            b')' if depth > 0 => depth -= 1,
            _ if inside => {}
            b';' | b'\n' => {
                statements.push(&command[start..at]);
                start = at + 1;
            }
            b'&' if at > 0 && matches!(bytes[at - 1], b'>' | b'<') => {}
            b'&' if bytes.get(at + 1) == Some(&b'>') => {}
            b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'#' => return None,
            _ => {}
        }
        at += 1;
    }
    if single || double || tick || depth > 0 {
        return None;
    }
    statements.push(&command[start..]);
    const OTHER: &[&str] = &[
        "if",
        "then",
        "else",
        "elif",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "select",
        "function",
        "!",
        "[[",
        "]]",
        "time",
        "coproc",
        "read",
        "mapfile",
        "readarray",
        "printf",
        "getopts",
        "eval",
        "source",
        ".",
        "unset",
        "set",
        "shift",
    ];
    // The first word after the assignments before a command (`IFS=: read -r a b`), or one whose
    // value goes on past it (`D="a b"`).
    let open = |word: &str| {
        ['"', '\'']
            .iter()
            .any(|q| word.matches(*q).count() % 2 == 1)
    };
    let other = |statement: &&str| {
        let mut words = statement.split_whitespace();
        let first = words.find(|word| assignment(word).is_none() || open(word));
        first.is_some_and(|first| OTHER.contains(&first))
    };
    (!statements.iter().any(other)).then_some(statements)
}

/// Whether `command` may give a variable a value that a word of it then reads, by its text alone:
/// it expands a variable (`$`), and a word of it starts with an assignment (`NAME=`, `NAME+=`,
/// also after `export` and the like or as a prefix) or is a `for`, `select` or `read`. A line that
/// does not is read as it is, at no further cost.
pub(crate) fn may_set(command: &str) -> bool {
    if !command.contains('$') {
        return false;
    }
    let ends = |c: char| c.is_whitespace() || ";&|(){}`!<>".contains(c);
    command.split(ends).any(|word| {
        let word = word.trim_start_matches(['"', '\'', '\\']);
        let name = word
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(word.len());
        let (name, rest) = word.split_at(name);
        let assigns = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && (rest.starts_with('=') || rest.starts_with("+=") || rest.starts_with('['));
        assigns || matches!(word, "for" | "select" | "read")
    }) || (command.contains("${") && expansions(command).iter().any(|e| e.assigns))
}

/// The operators of a parameter expansion that give its word: where the variable is unset (or
/// empty, with `:`), a default (`:-`, `-`) and one the variable is also given (`:=`, `=`); where it
/// is set (and not empty, with `:`), an alternate (`:+`, `+`).
const WORD_OPS: [&str; 6] = [":-", ":=", ":+", "-", "=", "+"];

/// One `${NAME<op>word}` of a text ([`WORD_OPS`]).
struct Expansion<'t> {
    /// Where it starts in the text, and where it ends.
    at: usize,
    end: usize,
    name: &'t str,
    /// It assigns the variable its word where it is unset (`:=`, `=`).
    assigns: bool,
    /// Its word is given where the variable is set (`:+`, `+`), and not empty with `:`.
    alternate: Option<bool>,
    word: &'t str,
}

impl Expansion<'_> {
    /// Whether it is a default of the hook's own `TMPDIR`, which the line expands as the hook has
    /// it where `held` ([`tmpdir_held`]), so its word never counts. Any case: a reading may
    /// lowercase the line, and [`tmpdir_held`] holds only where every spelling is `TMPDIR`.
    fn held(&self, held: bool) -> bool {
        held && self.alternate.is_none() && self.name.eq_ignore_ascii_case("TMPDIR")
    }

    /// Its word as `text` reads it where it is given. In a `:+` word the variable is set and not
    /// empty, so where the hook cannot tell its value (not `HOME`, and not one the line gives it,
    /// [`shell::names_bare`] or `NAME=`), the variable itself reads as `${NAME:?}`: a part the
    /// gates do not know, not an empty one (`${D:+$D/}usr` is no `/usr`). In a `+` word, as
    /// written.
    fn word_in(&self, text: &str) -> String {
        let name = self.name;
        if self.alternate != Some(true) || !uses_variable(self.word, name) {
            return self.word.to_string();
        }
        let starts = |at: usize| {
            let before = text[..at].chars().next_back();
            before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
        };
        let given = text.match_indices(name).any(|(at, _)| {
            let rest = &text[at + name.len()..];
            starts(at) && (rest.starts_with('=') || rest.starts_with("+="))
        });
        let known = name.eq_ignore_ascii_case("HOME") || given || shell::names_bare(text, name);
        match known {
            true => self.word.to_string(),
            false => put_variable(self.word, name, &format!("${{{name}:?}}")),
        }
    }
}

/// The openings of a `TMPDIR` default ([`WORD_OPS`]), lowercased.
const TMPDIR_DEFAULTS: [&str; 4] = ["${tmpdir:-", "${tmpdir:=", "${tmpdir-", "${tmpdir="];

/// Whether `command` expands the hook's own `TMPDIR` where it reads `${TMPDIR:-word}` and its kind
/// at its top level, so the word never counts there: the hook has one, which Claude Code gives the
/// commands it runs, and the line keeps it ([`keeps_tmpdir`]).
pub(crate) fn tmpdir_held(command: &str) -> bool {
    let hook = std::env::var_os("TMPDIR").is_some_and(|value| !value.is_empty());
    hook && keeps_tmpdir(command)
}

/// Whether `command` names `TMPDIR` in any case.
fn names_tmpdir(command: &str) -> bool {
    command
        .as_bytes()
        .windows("tmpdir".len())
        .any(|part| part.eq_ignore_ascii_case(b"tmpdir"))
}

/// Whether `command` leaves `TMPDIR` as it is given where it reads its default: it neither clears
/// it ([`clears_tmpdir`]) nor hands a shell a script that reads its default
/// ([`c_and_eval_scripts`]), which is read with the word at worst. So is a line that spells the
/// name in another case anywhere.
fn keeps_tmpdir(command: &str) -> bool {
    if !names_tmpdir(command) {
        return true;
    }
    let lower = command.to_lowercase();
    if lower.matches("${tmpdir").count() != command.matches("${TMPDIR").count()
        || clears_tmpdir(command)
    {
        return false;
    }
    !c_and_eval_scripts(&shell::parse(command))
        .iter()
        .any(|script| {
            let script = script.to_lowercase();
            TMPDIR_DEFAULTS.iter().any(|open| script.contains(open))
        })
}

/// The scripts a line hands a shell to run as code of its own: a shell's `-c` script
/// ([`shell::c_script`]), `eval`'s words, and those a shell reads from a pipe or a here-string
/// ([`shell::Parsed::opaque_shell_scripts`]), at every depth. These are the calls
/// `bash::dynamic_script` makes, for static scripts too; the two could share one discovery.
fn c_and_eval_scripts(parsed: &shell::Parsed) -> Vec<String> {
    let mut scripts: Vec<String> = parsed.opaque_shell_scripts.clone();
    for cmd in &parsed.commands {
        let args = cmd.words.get(1..).unwrap_or_default();
        let program = cmd.program();
        if program == "eval" {
            let words: Vec<&str> = args.iter().map(|word| word.text.as_str()).collect();
            scripts.push(words.join(" "));
        } else if let Some(script) = shell::c_script(&program, args) {
            scripts.push(script.text.clone());
        }
    }
    scripts.retain(|script| !script.is_empty());
    scripts
}

/// Whether `command` takes `TMPDIR` away from the commands after it, or may: `unset TMPDIR`, `env -u
/// TMPDIR` and the like ([`shell::names_bare`]), `TMPDIR` given no value or one the hook cannot
/// tell (`TMPDIR=`, `TMPDIR=""`, `TMPDIR=$X`, [`assigned`]), or an `env` whose options do
/// ([`env_clears`]).
fn clears_tmpdir(command: &str) -> bool {
    let unknown = |value: &str| value.is_empty() || value.contains(['$', '`']);
    shell::names_bare(command, "TMPDIR")
        || shell::parse(command)
            .env_options
            .iter()
            .any(|option| env_clears(option))
        || assigned(command, true)
            .iter()
            .any(|(name, value)| name == "TMPDIR" && unknown(value))
}

/// Whether `option`, one the parser took off an `env` ([`shell::Parsed::env_options`]), may take
/// `TMPDIR` away: the environment cleared (`-i`, `-`, `--ignore-environment`), `TMPDIR` unset in the
/// option's own word (`-uTMPDIR`, `--unset=TMPDIR`; as the next word it is the line's own), or a
/// string split into more options (`-S`).
fn env_clears(option: &str) -> bool {
    if let Some(long) = option.strip_prefix("--") {
        let (name, value) = long.split_once('=').unwrap_or((long, ""));
        let short_for = |full: &str, least: &str| full.starts_with(name) && name.starts_with(least);
        return short_for("ignore-environment", "ignore-e")
            || short_for("split-string", "s")
            || (short_for("unset", "u") && value == "TMPDIR");
    }
    let letters = option.strip_prefix('-').unwrap_or(option);
    // The letters before one that takes the rest of the word for its value.
    let valued = letters.find(['u', 'C', 'S', 'P', 'L', 'U']);
    let (flags, valued) = letters.split_at(valued.unwrap_or(letters.len()));
    letters.is_empty() || flags.contains('i') || valued.starts_with('S') || valued == "uTMPDIR"
}

/// Each `${NAME<op>word}` of `text` ([`WORD_OPS`]) outside single quotes, outermost first.
fn expansions(text: &str) -> Vec<Expansion<'_>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let (mut single, mut double) = (false, false);
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if !single => at += 1,
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            b'$' if !single && bytes.get(at + 1) == Some(&b'{') => {
                let spelled = secretpath::expansion_at(&text[at..]).unwrap_or("");
                let inner = spelled
                    .strip_prefix("${")
                    .and_then(|inner| inner.strip_suffix('}'))
                    .unwrap_or("");
                let name = inner
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(inner.len());
                let (name, rest) = inner.split_at(name);
                let op = WORD_OPS.iter().find(|op| rest.starts_with(**op));
                if let Some(op) = op.filter(|_| !name.is_empty()) {
                    out.push(Expansion {
                        at,
                        end: at + spelled.len(),
                        name,
                        assigns: op.ends_with('='),
                        alternate: op.ends_with('+').then(|| op.starts_with(':')),
                        word: &rest[op.len()..],
                    });
                    at += spelled.len();
                    continue;
                }
            }
            _ => {}
        }
        at += 1;
    }
    out
}

/// `text` with each `${NAME<op>word}` ([`WORD_OPS`]) read as its word ([`Expansion::word_in`]),
/// twice over for one inside another: what the shell gives it where the variable is unset or empty,
/// or for an alternate where it is set, whatever the hook takes the variable to hold, `TMP` and
/// `TEMP` included. The hook's own `TMPDIR`'s defaults are left as written where `held`
/// ([`tmpdir_held`]). A variable an expansion gives its word (`${D:=word}`) is that word where the
/// line reads it too. `None` where it has none.
pub(crate) fn with_words(text: &str, held: bool) -> Option<String> {
    if !text.contains("${") {
        return None;
    }
    let mut out = text.to_string();
    for _ in 0..2 {
        let mut found = expansions(&out);
        found.retain(|expansion| !expansion.held(held));
        if found.is_empty() {
            break;
        }
        let mut next = String::with_capacity(out.len());
        let mut last = 0;
        for expansion in &found {
            next.push_str(&out[last..expansion.at]);
            next.push_str(&expansion.word_in(&out));
            last = expansion.end;
        }
        next.push_str(&out[last..]);
        for expansion in found.iter().filter(|e| e.assigns) {
            next = put_variable(&next, expansion.name, expansion.word);
        }
        out = next;
    }
    (out != text).then_some(out)
}

/// `text` with each expansion that only changes the case of what it holds read as the plain one, so
/// the value itself counts there: the Mac's file system takes a name in any case by default, and so
/// does the guards' classification of paths. bash's `${D^x}`, `${D^^x}`, `${D,x}`, `${D,,x}`,
/// `${D~x}` and `${D~~x}` (the pattern `x` may be left out), `${D@U}`, `${D@u}` and `${D@L}`; zsh's
/// `${(U)D}`, `${(L)D}` and `${(C)D}`, `${D:u}`, `${D:l}` and `$D:u`; also of a list's words
/// (`${A[@]^^}`), and of a variable the line does not set (`${HOME:l}/.ssh`). Twice over, for one
/// inside another. `None` where it has none. `declare -u D=x` and its kind need nothing here:
/// [`assigned`] has the value as the line gives it. zsh's other modifiers on a bare name (`$D:h`)
/// read as in braces (`${D:h}`, [`modified`]).
pub(crate) fn uncased(text: &str) -> Option<String> {
    let mut out: Option<String> = None;
    for _ in 0..2 {
        let from = out.as_deref().unwrap_or(text);
        let mut next = String::new();
        let (mut copied, mut at) = (0, 0);
        while let Some(found) = from[at..].find('$') {
            let start = at + found;
            at = start + 1;
            if let Some((plain, len)) = case_only(&from[start..]) {
                next.push_str(&from[copied..start]);
                next.push_str(&plain);
                at = start + len;
                copied = at;
            }
        }
        if copied == 0 {
            break;
        }
        next.push_str(&from[copied..]);
        out = Some(next);
    }
    out
}

/// The expansion `text` starts with, where it only changes the case of what it holds, without that
/// change ([`uncased`]), and its length as written.
fn case_only(text: &str) -> Option<(String, usize)> {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let Some(after) = text.strip_prefix("${") else {
        // zsh's `$D:u`, and `$D:h` as `${D:h}`; in `$D:up` the letter is one of a longer word, as
        // bash reads it.
        let name = text[1..].starts_with(named).then_some(text)?;
        let plain = secretpath::expansion_at(name)?;
        let (mut kept, mut rest) = (String::new(), &text[plain.len()..]);
        while let Some(after) = rest.strip_prefix(':') {
            let letter = after.chars().next().filter(|c| MODIFIERS.contains(*c));
            let Some(letter) = letter.filter(|_| !after[1..].starts_with(named)) else {
                break;
            };
            if !matches!(letter, 'u' | 'l') {
                kept.extend([':', letter]);
            }
            rest = &after[1..];
        }
        let len = text.len() - rest.len();
        let read = match kept.is_empty() {
            true => plain.to_string(),
            false => format!("${{{}{kept}}}", &plain[1..]),
        };
        return (len > plain.len()).then_some((read, len));
    };
    let len = secretpath::expansion_at(text)?.len();
    let inner = &after[..len - "${}".len()];
    // zsh's flags: those of case, alone or with ones that keep the text (`(Uq)`, `(@L)`), in either
    // case for a reading that lowercases the line.
    let flags = inner
        .strip_prefix('(')
        .and_then(|rest| rest.split_once(')'));
    let flags = flags.filter(|(flags, _)| {
        flags.contains(['U', 'L', 'C', 'u', 'l', 'c'])
            && flags.chars().all(|c| "ULCulcqQ@f".contains(c))
    });
    let (flagged, inner) = match flags {
        Some((_, inner)) => (true, inner),
        None => (false, inner),
    };
    // One of another expansion: `${(U)$(cat f)}`, `${(U)"$(cat f)"}`, `${${D}:u}`, `${${D%x}}`.
    let quoted = inner
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let whole = quoted.unwrap_or(inner);
    if whole.starts_with(['$', '`']) {
        let held = secretpath::expansion_at(whole)?;
        let rest = &whole[held.len()..];
        let plain = rest.is_empty() || without_case(rest).as_deref() == Some("");
        return plain.then(|| (held.to_string(), len));
    }
    let name = match inner.find(|c| !named(c)).unwrap_or(inner.len()) {
        0 if inner.starts_with(['@', '*']) => 1,
        0 => return None,
        name => name,
    };
    let subscript = match inner[name..].starts_with('[') {
        true => inner[name..].find(']')? + 1,
        false => 0,
    };
    let (name, op) = inner.split_at(name + subscript);
    let op = match without_case(op) {
        Some(op) => op,
        None if flagged => op.to_string(),
        None => return None,
    };
    Some((format!("${{{name}{op}}}"), len))
}

/// `op`, what follows the name in a `${NAME…}`, without the change of case it makes: nothing left
/// of bash's (`^^x`, `@U`), and zsh's `:u` and `:l` taken out of its modifiers (`:h:u` is `:h`).
/// `None` where it makes none.
fn without_case(op: &str) -> Option<String> {
    if op.starts_with(['^', ',', '~']) || matches!(op, "@U" | "@u" | "@L" | "@l") {
        return Some(String::new());
    }
    let modifiers: Vec<&str> = op.strip_prefix(':')?.split(':').collect();
    let letter = |m: &&str| m.len() == 1 && m.starts_with(|c: char| c.is_ascii_alphabetic());
    let case = |m: &&str| matches!(*m, "u" | "l");
    if !modifiers.iter().all(letter) || !modifiers.iter().any(case) {
        return None;
    }
    let kept = modifiers.iter().filter(|m| !case(m));
    Some(kept.map(|m| format!(":{m}")).collect())
}

/// The values `value`, a variable's, may stand for: each reading of the temporary folder's
/// variables in it ([`shell::with_temp_readings`]), and each of it as the shell spells it out
/// ([`spelled`]: `${TMP:-~/x}`, `$(echo ~/x)`). `held` as for [`with_words`], for the line that
/// gives the value.
pub(crate) fn value_readings(value: &str, held: bool) -> Vec<String> {
    let mut out = shell::with_temp_readings(value);
    if let Some(words) = spelled(value, held) {
        for reading in shell::with_temp_readings(&words) {
            if !out.contains(&reading) {
                out.push(reading);
            }
        }
    }
    out
}

/// `text` as the shell spells out what the hook can tell of it: a list's words where it is
/// expanded ([`with_lists`]: `A=(x y); rm -rf "${A[@]}"`, as bash numbers them), what an `echo` of
/// words prints in place of its substitution ([`with_echoes`]: `$(echo ~/x)`), and the words of
/// its expansions in place ([`with_words`]: `${X:-~/x}`, `held` as there), twice over for one
/// inside another. `None` where none applies.
pub(crate) fn spelled(text: &str, held: bool) -> Option<String> {
    spelled_as(text, held, Indexing::Bash)
}

/// Each way [`spelled`] spells `text` out: as bash numbers a list's words, and as zsh does where
/// that differs ([`Indexing`]). Empty where none applies.
pub(crate) fn spellings(text: &str, held: bool) -> Vec<String> {
    let mut out: Vec<String> = spelled(text, held).into_iter().collect();
    if !line_lists(text).is_empty() {
        if let Some(zsh) = spelled_as(text, held, Indexing::Zsh) {
            if !out.contains(&zsh) {
                out.push(zsh);
            }
        }
    }
    out
}

/// How a shell numbers a list's words: bash from 0, where `$A` is the first; zsh from 1, where
/// `${A[0]}` is empty and `$A` is every word (its default options). Claude Code's Bash tool runs
/// the user's shell, zsh on a Mac by default, so a line is read both ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Indexing {
    Bash,
    Zsh,
}

/// [`spelled`], with a list's words numbered as `indexing` says.
fn spelled_as(text: &str, held: bool, indexing: Indexing) -> Option<String> {
    let mut out = text.to_string();
    for _ in 0..2 {
        if let Some(next) = with_lists(&out, indexing) {
            out = next;
        }
        if let Some(next) = with_echoes(&out) {
            out = next;
        }
        if let Some(next) = with_words(&out, held) {
            out = next;
        }
    }
    (out != text).then_some(out)
}

/// `text` with each `$(echo …)` of words, with no other substitution, command or redirection in
/// it, read as what it prints: those words. Options it takes (`-n`, `-e`, `-E`) are left out.
fn with_echoes(text: &str) -> Option<String> {
    if !text.contains("$(echo ") {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("$(echo ") {
        let Some(spelled) = secretpath::expansion_at(&rest[at..]) else {
            break;
        };
        let mut words = spelled["$(echo ".len()..spelled.len() - 1].trim();
        while let Some((option, after)) = words.split_once(' ') {
            let only = option.len() > 1 && option[1..].chars().all(|c| "neE".contains(c));
            match option.starts_with('-') && only {
                true => words = after.trim_start(),
                false => break,
            }
        }
        let plain = !words.contains("$(")
            && !words.contains(['`', ';', '|', '&', '<', '>', '\n', '(', ')']);
        out.push_str(&rest[..at]);
        match plain {
            true => out.push_str(words),
            false => out.push_str(spelled),
        }
        rest = &rest[at + spelled.len()..];
    }
    out.push_str(rest);
    (out != text).then_some(out)
}

/// A list the line gives ([`line_lists`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct List {
    name: String,
    /// Its words that read where they are put as they do in the list.
    words: Vec<ListWord>,
    /// Whether those are all of its words.
    whole: bool,
    /// Whether each has the number of its place among them: the line spells the list out once, gives
    /// none of its words by a subscript, and each is one word there (no pattern, no substitution).
    numbered: bool,
}

impl List {
    /// As the tamper scan reads a line: lowercased, with no quotes.
    pub(crate) fn lowered(&self) -> List {
        List {
            name: self.name.to_lowercase(),
            words: self.words.iter().map(ListWord::lowered).collect(),
            ..self.clone()
        }
    }

    /// Whether the line spells one of its words as a pattern.
    fn has_pattern(&self) -> bool {
        self.words.iter().any(|word| word.pattern)
    }
}

/// A word of a list ([`List`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListWord {
    /// As it reads in the list; a pattern as it is spelled outside quotes ([`bare`]).
    text: String,
    /// The shell puts the names it matches in the list, however many there are (`A=(src/*.ts)`).
    pattern: bool,
}

impl ListWord {
    /// `word`, with a `~` it starts with as [`home_spelled`] reads it: text that reads as it holds
    /// ([`known_text`], also with a pattern character in quotes, `"app/[id]/page.tsx"`), a
    /// substitution, alone or among text, or a pattern. `None` for another.
    fn of(word: &shell::Word, is_home: bool, before: Option<&str>) -> Option<ListWord> {
        let text = home_spelled(word.text.clone(), is_home, before);
        let held = known_text(&text) || one_substitution(&text) || is_mixed(&text);
        let pattern = !held && word.splits && targets::is_pattern(&text);
        match pattern {
            true => Some(ListWord {
                text: bare(&text, word.plain_parens),
                pattern,
            }),
            false => (held || is_plain(&text)).then_some(ListWord { text, pattern }),
        }
    }

    fn lowered(&self) -> ListWord {
        ListWord {
            text: self.text.to_lowercase(),
            ..self.clone()
        }
    }

    /// Whether it is one word of the list.
    fn is_one(&self) -> bool {
        !self.pattern && !one_substitution(&self.text) && !is_mixed(&self.text)
    }

    /// As it is put in a line: a pattern outside the double quotes it is put in (`quoted`).
    fn put(&self, quoted: bool) -> String {
        match self.pattern && quoted {
            true => format!("\"{}\"", self.text),
            false => self.text.clone(),
        }
    }
}

/// `text`, a word without its quotes, spelled as that one word outside quotes: a backslash before
/// what would end it or read otherwise there, its expansions as they are. Its parentheses and a
/// `|` in them too where they are text (`plain_parens`), not a pattern's (`*(N)`, `(a|b)*`).
fn bare(text: &str, plain_parens: bool) -> String {
    let groups = !plain_parens && text.contains('(');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let expansion = match c {
            '$' | '`' => secretpath::expansion_at(rest),
            _ => None,
        };
        let special = c.is_whitespace()
            || ";&<>'\"\\`".contains(c)
            || (!groups && matches!(c, '(' | ')' | '|'));
        if special && expansion.is_none() {
            out.push('\\');
        }
        let (read, after) = rest.split_at(expansion.map_or(c.len_utf8(), str::len));
        out.push_str(read);
        rest = after;
    }
    out
}

/// The lists `text` gives, each with the words it may hold: those the parser reads at the end of the
/// line ([`shell::list_words`]: `A=(x); A+=("$HOME/y")` holds `x` and `$HOME/y`; a pattern stands
/// for the names it matches, [`ListWord`]), what a subscript gives (`A[1]=y`, `A=([1]=y)`), and
/// what `read -a` and `mapfile` take ([`from_input`]). A `~` that starts a word is the home, unless
/// the line quotes one.
pub(crate) fn line_lists(text: &str) -> Vec<List> {
    // One word as `text` spells it, whatever it holds.
    let text_word = |text: &str| shell::Word {
        text: text.to_string(),
        ..shell::Word::default()
    };
    let gives = ["=(", "]=", "]+="].iter().any(|gives| text.contains(gives));
    if !gives && !takes_input(text) {
        return Vec::new();
    }
    let parsed = shell::parse(text);
    let mut lists: Vec<List> = Vec::new();
    let quoted = ["\"~", "'~", "\\~"]
        .iter()
        .any(|tilde| text.contains(tilde));
    let mut give = |name: &str, words: Vec<shell::Word>, numbered: bool| {
        let count = words.len();
        let before = home_before(text, name);
        let mut words: Vec<ListWord> = words
            .iter()
            .filter_map(|word| ListWord::of(word, !quoted, before.as_deref()))
            .collect();
        let numbered = numbered && words.len() == count && words.iter().all(ListWord::is_one);
        match lists.iter_mut().find(|list| list.name == name) {
            Some(list) => {
                list.whole &= words.len() == count;
                list.numbered = false;
                list.words.append(&mut words);
            }
            None => lists.push(List {
                name: name.to_string(),
                whole: words.len() == count,
                words,
                numbered,
            }),
        }
    };
    let keyed = |name: &str| {
        parsed.commands.iter().any(|cmd| {
            let words = cmd.words.iter().skip(1).map(|word| word.text.as_str());
            let of_name = |word: &str| word.split('=').next() == Some(name);
            STATEMENTS.contains(&cmd.program().as_str())
                && words.clone().any(|w| w.starts_with('-') && w.contains('A'))
                && words.clone().any(of_name)
        })
    };
    for name in list_names(text) {
        let Some((words, one)) = shell::list_words(&parsed, name) else {
            // `A=($(cat f))`: its words are what the command prints; and `A=("$HOME/x/$(cat f)" b)`.
            let given = parsed.steps.iter().filter_map(|step| match step {
                shell::Step::Assign(word) => assignment(&word.text),
                _ => None,
            });
            for (_, value) in given.filter(|(given, _)| *given == name) {
                let inner = value.strip_prefix('(').and_then(|v| v.strip_suffix(')'));
                let inner = inner.map(str::trim).unwrap_or_default();
                let words = match one_substitution(inner) {
                    true => vec![text_word(inner)],
                    false => {
                        let parsed = shell::parse(&format!("A {inner}"));
                        let words = parsed.commands.iter().find(|cmd| cmd.program() == "a");
                        let words = words.iter().flat_map(|cmd| cmd.words.iter().skip(1));
                        words.cloned().collect()
                    }
                };
                give(name, words, false);
            }
            continue;
        };
        let value = |word: &shell::Word| match word.text.starts_with('[') {
            true => element(&format!("{name}{}", word.text)).map(|(_, value)| text_word(value)),
            false => None,
        };
        let by_key = keyed(name) || words.iter().any(|word| value(word).is_some());
        let words = words.iter().map(|word| value(word).unwrap_or(word.clone()));
        give(name, words.collect(), one && !by_key);
    }
    for cmd in &parsed.commands {
        let leading = cmd.words.iter().map_while(|word| element(&word.text));
        let statement = STATEMENTS.contains(&cmd.program().as_str());
        let declared = cmd.words.iter().skip(1).filter(|_| statement);
        let declared = declared.filter_map(|word| element(&word.text));
        for (name, value) in leading.chain(declared) {
            give(name, vec![text_word(value)], false);
        }
    }
    for (name, list, value) in from_input(&parsed) {
        if list {
            give(&name, vec![text_word(&value)], false);
        }
    }
    lists
}

/// `NAME[subscript]=value` or `NAME[subscript]+=value`: the name and the value.
fn element(text: &str) -> Option<(&str, &str)> {
    let (name, rest) = text.split_at(text.find('[')?);
    let rest = &rest[subscript_end(rest)?..];
    let value = rest.strip_prefix("+=").or_else(|| rest.strip_prefix('='))?;
    let first = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    let named = first && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    named.then_some((name, value))
}

/// Where the `[…]` that `text` starts with ends, one inside it included (`[${#A[@]}-1]`).
fn subscript_end(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' if depth <= 1 => return (depth == 1).then_some(at + 1),
            ']' => depth -= 1,
            _ if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// `value`, with a `~` or `~/` it starts with as `$HOME` where that is the home there (`is_home`):
/// the shell reads it so where the line gives the value, but not in the quotes a word may hold the
/// variable in. As the home's own path `before` where the line gives `HOME` another value later
/// ([`home_before`]).
fn home_spelled(value: String, is_home: bool, before: Option<&str>) -> String {
    let value = match value.strip_prefix('~') {
        Some(rest) if is_home && (rest.is_empty() || rest.starts_with('/')) => {
            format!("$HOME{rest}")
        }
        _ => value,
    };
    match before {
        Some(home) => put_variable(&value, "HOME", home),
        None => value,
    }
}

/// Whether `text` may hold a `read`, `mapfile` or `readarray` with an input of its own.
fn takes_input(text: &str) -> bool {
    text.contains('<') && ["read", "mapfile"].iter().any(|word| text.contains(word))
}

/// What a `read`, `mapfile` or `readarray` with a file or a here-string of its own gives variables
/// (`read -r D < f`): each name, whether it is a list (`read -a`, `mapfile`), and a value it may
/// have. A file's is what a command that prints the file gives (`$(cat f)`, as for `D=$(cat f)`),
/// and a process substitution's (`< <(cat f)`) its command; a here-string's is any word of it, or
/// all of it. One that takes its input from around it (`while read -r f; do …; done < f`) gives none
/// here, and neither does one whose names lie below the folder the line is in ([`readfrom`]), but on
/// a line that deletes, moves or locks something.
fn from_input(parsed: &shell::Parsed) -> Vec<(String, bool, String)> {
    const LOCKS: [&str; 5] = ["chmod", "chown", "chgrp", "chflags", "setfacl"];
    let mut out = Vec::new();
    let locks = |cmd: &shell::SimpleCommand| LOCKS.contains(&cmd.program().as_str());
    let kept = wipe::takes_away(parsed) || parsed.commands.iter().any(locks);
    let names = match kept {
        true => Vec::new(),
        false => readfrom::taken(parsed, &targets::Retooled::of(parsed)),
    };
    let below = |at: usize| names.iter().any(|(read, taken)| *read == at && taken.below);
    for (at, cmd) in parsed
        .commands
        .iter()
        .enumerate()
        .filter(|(at, _)| !below(*at))
    {
        let program = cmd.program();
        let all = matches!(program.as_str(), "mapfile" | "readarray");
        if !all && program != "read" {
            continue;
        }
        let streams = parsed.streams_of(at);
        let redirections = streams
            .into_iter()
            .flat_map(|s| s.redirections.iter().rev());
        let input = redirections.into_iter().find(|r| {
            matches!(r.op.as_str(), "<" | "<<<") && r.fd.as_deref().is_none_or(|fd| fd == "0")
        });
        let input = input.and_then(|r| Some((r.op.as_str(), r.target.as_ref()?.text.as_str())));
        let values: Vec<String> = match input {
            Some(("<", text)) if text.contains(char::is_whitespace) => {
                vec![format!("$(cat \"{text}\")")]
            }
            Some(("<", text)) => vec![format!("$(cat {text})")],
            Some((_, text)) => {
                let given = streams.into_iter().flat_map(|s| &s.assignments);
                let splits = given.into_iter().find_map(|w| w.text.strip_prefix("IFS="));
                let split = |c: char| c.is_whitespace() || splits.is_some_and(|s| s.contains(c));
                let words = text.split(split).filter(|word| !word.is_empty());
                std::iter::once(text)
                    .chain(words)
                    .map(String::from)
                    .collect()
            }
            // The parser keeps what a command prints into it (`< <(cat f)`) as its last word.
            None => {
                let last = cmd.words.last().and_then(|w| w.text.strip_prefix("<("));
                let code = last.and_then(|code| code.strip_suffix(')'));
                code.map(|code| format!("$({code})")).into_iter().collect()
            }
        };
        if values.is_empty() {
            continue;
        }
        let mut names: Vec<(&str, bool)> = Vec::new();
        let mut args = cmd.words.iter().skip(1).map(|word| word.text.as_str());
        while let Some(arg) = args.next() {
            let Some(letters) = arg.strip_prefix('-') else {
                names.push((arg, all));
                continue;
            };
            // The last letter of an option may take the next word: the list's name for `-a`, or a
            // prompt, an end, a number and the like.
            let takes = match all {
                true => "dnOsuCc",
                false => "pdnNtui",
            };
            let last = letters.chars().last().unwrap_or(' ');
            if !all && matches!(last, 'a' | 'A') {
                names.extend(args.next().map(|name| (name, true)));
            } else if takes.contains(last) {
                args.next();
            }
        }
        let named = |name: &str| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        for (name, list) in names.into_iter().filter(|(name, _)| named(name)) {
            out.extend(values.iter().map(|v| (name.to_string(), list, v.clone())));
        }
    }
    out
}

/// `text` with each expansion of a list of `lists` whose word [`with_lists`] cannot tell put as that
/// of a variable that may hold any of them, and those values: a subscript that is no number
/// (`${A[-1]}`, `${A[i]}`, `${N[key]}`, zsh's `$A[-1]`), a part of the list (`${A[@]:1}`), a cut of
/// its words (`${A[@]%x}`, which stays as a cut of that variable), and any of a list whose words
/// have no number of their own ([`List::numbered`]). The words of a list with a pattern are spelled
/// for outside quotes ([`bare`]), so the variable stands outside those. A number past the last word
/// is left as written: it is empty. So is a list with no word the hook can read. `None` where there
/// is none.
pub(crate) fn any_words(text: &str, lists: &[List]) -> Option<(String, Vec<(String, String)>)> {
    let mut out = text.to_string();
    let mut given = Vec::new();
    for list in lists.iter().filter(|list| !list.words.is_empty()) {
        let any = format!("{}__any", list.name);
        let patterns = list.has_pattern();
        let mut next = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(at) = rest.find('$') {
            next.push_str(&rest[..at]);
            rest = &rest[at..];
            match any_word(rest, list) {
                Some((cut, len)) => {
                    let quoted = patterns && in_double_quotes(&out, out.len() - rest.len());
                    let quote = if quoted { "\"" } else { "" };
                    next.push_str(&format!("{quote}${{{any}{cut}}}{quote}"));
                    rest = &rest[len..];
                }
                None => {
                    next.push('$');
                    rest = &rest[1..];
                }
            }
        }
        next.push_str(rest);
        if next != out {
            out = next;
            given.extend(list.words.iter().map(|word| {
                let text = match patterns && !word.pattern {
                    true => bare(&word.text, true),
                    false => word.text.clone(),
                };
                (any.clone(), text)
            }));
        }
    }
    (!given.is_empty()).then_some((out, given))
}

/// The cut that the expansion of `list` which `text` starts with makes of any of its words, and the
/// expansion's length, where [`any_words`] reads it so.
fn any_word<'t>(text: &'t str, list: &List) -> Option<(&'t str, usize)> {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let braced = text.starts_with("${");
    let start = 1 + usize::from(braced);
    let after = text.get(start..)?.strip_prefix(list.name.as_str())?;
    let start = start + list.name.len();
    if after.starts_with(named) {
        return None;
    }
    let (inner, len) = match braced {
        true => {
            let len = secretpath::expansion_at(text)?.len();
            (&text[start..len - 1], len)
        }
        // zsh's `$A[2]`; bash reads `$A` and then text.
        false => {
            let end = subscript_end(after).unwrap_or(0);
            (&after[..end], start + end)
        }
    };
    let end = subscript_end(inner).unwrap_or(0);
    let (subscript, op) = (inner.get(1..end.saturating_sub(1)), &inner[end..]);
    let every = matches!(subscript, Some("@" | "*"));
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let cut = Cut::of(op);
    let slice = matches!(cut, Some(Cut::Slice { .. }));
    let plain = op.is_empty() || matches!(cut, Some(Cut::Swap { .. }));
    let told = match subscript {
        Some(_) if every => list.whole && plain,
        Some(subscript) => list.numbered && plain && number(subscript),
        None => list.numbered && !slice,
    };
    if told {
        return None;
    }
    match cut {
        // A part of the list, not of a word.
        Some(Cut::Slice { .. }) if every || subscript.is_none() => Some(("", len)),
        Some(_) => Some((op, len)),
        None if op.starts_with([':', '+']) && op.contains('+') => None,
        // As it is, or a default for a list that has none of its words.
        None => Some(("", len)),
    }
}

/// `text` with each `$NAME[…]` of the list `name` in braces, as zsh reads it.
fn braced_subscripts(text: &str, name: &str) -> String {
    let open = format!("${name}[");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(&open) {
        let subscript = &rest[at + open.len() - 1..];
        let Some(end) = subscript_end(subscript) else {
            break;
        };
        out.push_str(&format!("{}${{{name}{}}}", &rest[..at], &subscript[..end]));
        rest = &subscript[end..];
    }
    out.push_str(rest);
    out
}

/// `text` with each list the line gives ([`line_lists`]) read where it is expanded, numbered as
/// `indexing` says ([`put_list`]), and `$A` and `${A}` as bash's first word or zsh's every word. A
/// list with a word that does not read as it is where it is put stays as written, and so does one
/// word of a list whose words have no number ([`any_words`] reads those).
fn with_lists(text: &str, indexing: Indexing) -> Option<String> {
    let mut out = text.to_string();
    for list in line_lists(text) {
        if list.words.is_empty() || !list.whole {
            continue;
        }
        let name = &list.name;
        if indexing == Indexing::Zsh {
            out = braced_subscripts(&out, name);
        }
        out = put_list(&out, &list, indexing);
        if !list.numbered {
            continue;
        }
        let all = match indexing {
            Indexing::Bash => list.words[0].text.clone(),
            Indexing::Zsh => joined(&list.words, false),
        };
        out = put_variable(&out, name, &all);
    }
    (out != text).then_some(out)
}

/// `text` with each `${NAME[…]}` of `list` read where [`picked`] can tell what it stands for:
/// `"${A[@]}"` as its words, each quoted; `${A[@]}`, `${A[*]}` and `"${A[*]}"` as its words, a space
/// between them; `${A[N]}` as its word `N`, and each with a substitution of its words applied
/// (`${A[@]/#x/y}`); a pattern outside the quotes ([`ListWord::put`]). Others as written.
fn put_list(text: &str, list: &List, indexing: Indexing) -> String {
    let open = format!("${{{}[", list.name);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(&open) {
        let here = &rest[at..];
        let spelled = secretpath::expansion_at(here).unwrap_or(&here[..open.len()]);
        let after = &here[spelled.len()..];
        let inner = spelled[open.len()..].strip_suffix('}');
        let quoted = in_double_quotes(text, text.len() - rest.len() + at);
        let picked = inner.and_then(|inner| picked(inner, list, indexing, quoted));
        let Some((read, each)) = picked else {
            out.push_str(&rest[..at]);
            out.push_str(spelled);
            rest = after;
            continue;
        };
        let before = &rest[..at];
        match (before.strip_suffix('"'), after.strip_prefix('"')) {
            (Some(before), Some(after)) if each => {
                out.push_str(before);
                let quoted = read.iter().map(|word| match word.pattern {
                    true => word.text.clone(),
                    false => format!("\"{}\"", word.text),
                });
                out.push_str(&quoted.collect::<Vec<String>>().join(" "));
                rest = after;
            }
            _ => {
                out.push_str(before);
                out.push_str(&joined(&read, quoted));
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `words` with a space between them, each as it is put in double quotes or not ([`ListWord::put`]).
fn joined(words: &[ListWord], quoted: bool) -> String {
    let words: Vec<String> = words.iter().map(|word| word.put(quoted)).collect();
    words.join(" ")
}

/// The words of `list` that `inner` (what follows `${NAME[` up to its `}`) stands for,
/// and whether each is a word of its own (`@`): all of them (`@]`, `*]`), or the one numbered `N]`
/// as `indexing` numbers them, zsh's empty `0` included; each with the substitution after the `]`
/// applied ([`substituted`], `quoted` where the list is in double quotes). `None` for another
/// subscript or operator, a number past the last, or one of a list whose words have none.
fn picked(
    inner: &str,
    list: &List,
    indexing: Indexing,
    quoted: bool,
) -> Option<(Vec<ListWord>, bool)> {
    let (subscript, op) = inner.split_once(']')?;
    let words = &list.words;
    let (picked, each) = match subscript {
        "@" => (words.to_vec(), true),
        "*" => (words.to_vec(), false),
        _ if list.numbered && subscript.bytes().all(|b| b.is_ascii_digit()) => {
            let at: usize = subscript.parse().ok()?;
            let at = match indexing {
                Indexing::Bash => Some(at),
                Indexing::Zsh => at.checked_sub(1),
            };
            let word = match at {
                Some(at) => words.get(at)?.clone(),
                None => ListWord {
                    text: String::new(),
                    pattern: false,
                },
            };
            (vec![word], false)
        }
        _ => return None,
    };
    let picked = match op {
        "" => picked,
        op => picked
            .iter()
            .map(|word| {
                let text = substituted(&word.text, op, quoted)?;
                Some(ListWord {
                    text,
                    ..word.clone()
                })
            })
            .collect::<Option<Vec<ListWord>>>()?,
    };
    Some((picked, each))
}

/// `word` with the substitution `op` applied (`/x/y` the first `x`, `//x/y` every one, `/#x/y` at
/// its start, `/%x/y` at its end; `y` may be left out), where the hook reads it as one text
/// ([`read_cut`]; a `~` the replacement starts with as the home where the list is not `quoted` in
/// double quotes). `None` otherwise, or for another operator.
fn substituted(word: &str, op: &str, quoted: bool) -> Option<String> {
    let cut = Cut::of(op).filter(|cut| matches!(cut, Cut::Swap { .. }))?;
    let none = |_: &str| -> Option<String> { None };
    let place = Place {
        home: shell_home(),
        tilde: true,
        quoted,
        vars: &none,
        worst: false,
        cwd: None,
    };
    let reads = read_cut(cut, word, &place).filter(|reads| reads.exact)?;
    match reads.texts.as_slice() {
        [text] => Some(text.clone()),
        _ => None,
    }
}

/// The names `text` may give a list (`NAME=(`, `NAME+=(`), each once; the parser tells which it
/// gives one ([`shell::list_words`]).
fn list_names(text: &str) -> Vec<&str> {
    let mut names: Vec<&str> = Vec::new();
    for (at, _) in text.match_indices("=(") {
        let before = &text[..at];
        let before = before.strip_suffix('+').unwrap_or(before);
        let start = before
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map_or(0, |i| i + 1);
        let name = &before[start..];
        let named = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        if named && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// `command` with the values its own variables take ([`assigned`], each as [`value_readings`]
/// reads it: `D=${TMPDIR:-$HOME/x}`) put in place of `$NAME` and `${NAME}`, where they read as the
/// value they hold ([`known_text`], or one command substitution, [`one_substitution`]; another
/// stays as written, a part the gates do not know): one reading with every variable of a single
/// value put in, and one for each value of a variable
/// with more than one (a `for` loop's) that names a folder or a dot name or that the secret-read
/// guards' own classification of paths flags in the words it stands in ([`flagged`], from `cwd`),
/// the line's other such variables as written. Past [`MAX_READINGS`] of those, only the flagged
/// ones, and a list's words that [`may_be_guarded`] on a line that deletes or moves; `Err` past
/// [`MAX_FLAGGED`] of them, or past [`MAX_CHECKED`] values to classify, of which only those that
/// [`may_be_guarded`] count where there are more. None of
/// those where the line sets none of the variables it uses ([`may_set`]). Then, where the line's
/// own words hold what the shell spells out otherwise ([`spelled`]: `rm -rf "${X:-$HOME/x}"`, `:
/// ${D:=…}`, `rm -rf "$(echo ~/x)"`, `A=(x ~/y); rm -rf "${A[@]}"`), the line spelled so, with
/// each variable of a single value put in. A list's word that the hook cannot tell is a variable
/// with any of its words for a value ([`any_words`]). The hook's own `TMPDIR` holds as
/// [`tmpdir_held`] says.
/// Each with a cut of a value ([`Cut`]: `${D#x}`, `${D/x}`, `${D:1}`) that [`put_variable`] cannot
/// read as one text read in turn as the shell may read it ([`cut_readings`]); `Err` past
/// [`MAX_WORST`] of those. And the line with each script it hands a shell spelled out
/// ([`handed_readings`]). A line that changes the case of a value (`${D^^}`) reads with that value
/// itself in place too ([`uncased`]), with every reading of that text. A value that a subshell, a
/// substitution or a script gives stays in it ([`shell::apart`]).
pub(crate) fn readings(command: &str, cwd: &Path) -> Result<Vec<String>, TooMany> {
    let apart = shell::apart(command);
    let command = apart.as_deref().unwrap_or(command);
    let mut texts = line_readings(command, cwd)?;
    for plain in uncased(command).into_iter().chain(through_names(command)) {
        let read = line_readings(&plain, cwd)?;
        for text in std::iter::once(plain).chain(read) {
            if text != command && !texts.contains(&text) {
                texts.push(text);
            }
        }
    }
    Ok(texts)
}

/// `command` with what another variable names in place, one text for each name the line gives it: `${D}`
/// for `${!N}` and zsh's `${(P)N}` with `N=D`. None past [`MAX_READINGS`] names, but the first ones.
fn through_names(command: &str) -> Vec<String> {
    const FORMS: [&str; 2] = ["${!", "${(P)"];
    if !FORMS.iter().any(|form| command.contains(form)) {
        return Vec::new();
    }
    let is_name = |text: &str| {
        text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut texts: Vec<String> = Vec::new();
    for (name, other) in assigned(command, false) {
        if !is_name(&other) || texts.len() == MAX_READINGS {
            continue;
        }
        let mut text = command.to_string();
        for spelled in FORMS.map(|form| format!("{form}{name}")) {
            // `${!N*}` and `${!A[@]}` list names and keys.
            let ends = |c: char| matches!(c, '}' | ':' | '%' | '#' | '/' | '-' | '+' | '^' | ',');
            let parts: Vec<&str> = text.split(spelled.as_str()).collect();
            let mut put = parts[0].to_string();
            for part in &parts[1..] {
                match part.starts_with(ends) {
                    true => put.push_str(&format!("${{{other}")),
                    false => put.push_str(&spelled),
                }
                put.push_str(part);
            }
            text = put;
        }
        if text != command && !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts
}

/// [`readings`] of `command` as it is written.
fn line_readings(command: &str, cwd: &Path) -> Result<Vec<String>, TooMany> {
    let held = tmpdir_held(command);
    let mut texts = match may_set(command) {
        true => values_put(command, cwd, held, &[])?,
        false => Vec::new(),
    };
    let outside = |e: &Expansion| (e.assigns || !in_assignment(command, e.at)) && !e.held(held);
    let words = command.contains("${") && expansions(command).iter().any(outside);
    let echoes = command
        .match_indices("$(echo ")
        .any(|(at, _)| !in_assignment(command, at));
    let given_lists = line_lists(command);
    let shells = [Indexing::Bash, Indexing::Zsh];
    let lists = !given_lists.is_empty()
        && shells
            .into_iter()
            .any(|shell| with_lists(command, shell).is_some());
    if words || echoes || lists {
        for line in spellings(command, held) {
            for put in singles_put(&line, cwd, held)? {
                if put != command && !texts.contains(&put) {
                    texts.push(put);
                }
            }
        }
    }
    if let Some((text, given)) = any_words(command, &given_lists) {
        let spelled = spellings(&text, held);
        for line in std::iter::once(text).chain(spelled) {
            for put in values_put(&line, cwd, held, &given)? {
                if !texts.contains(&put) {
                    texts.push(put);
                }
            }
        }
    }
    // A line with no shell or `eval` in it hands none a script.
    if command.contains('$') && (command.contains("sh") || command.contains("eval")) {
        for text in handed_readings(command) {
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
    }
    Ok(texts)
}

/// `command` with each script it hands a shell ([`c_and_eval_scripts`]) spelled out where the line
/// spells it (in single quotes), as [`spelled`] spells it with every word at worst, the hook's own
/// `TMPDIR`'s included, and with `TMPDIR` given no value where the line takes it away
/// ([`clears_tmpdir`]: `env -i sh -c 'rm -rf "$TMPDIR"/*'` runs `rm -rf /*`). A script the line
/// does not spell as it is (in double quotes, with backslashes) is read on its own.
fn handed_readings(command: &str) -> Vec<String> {
    let cleared = names_tmpdir(command) && clears_tmpdir(command);
    let mut texts: Vec<String> = Vec::new();
    for script in c_and_eval_scripts(&shell::parse(command)) {
        let mut reads = spellings(&script, false);
        if reads.is_empty() {
            reads.push(script.clone());
        }
        for mut read in reads {
            if cleared {
                read = put_variable(&read, "TMPDIR", "");
            }
            if read == script {
                continue;
            }
            let text = match command.contains(&format!("'{script}'")) {
                true => command.replacen(&format!("'{script}'"), &format!("'{read}'"), 1),
                false => read,
            };
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
    }
    texts
}

/// Whether the word of `text` that holds the place `at` is an assignment (`D=a${X:-b}`,
/// `D="${X:-b c}"`), whose value [`values_put`] reads with its words in place.
fn in_assignment(text: &str, at: usize) -> bool {
    let start = text[..at]
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace() || ";&|()".contains(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let word = text[start..at].trim_start_matches(['"', '\'']);
    assignment(word).is_some()
}

/// `text` with each variable it gives a single value, which reads as it holds ([`known_text`],
/// [`one_substitution`]), put in where it is read, twice over; then that text with each cut
/// [`put_variable`] left as written read in turn ([`cut_readings`]). `held` as for [`assigned`].
fn singles_put(text: &str, cwd: &Path, held: bool) -> Result<Vec<String>, TooMany> {
    let effect = in_effect(text, held);
    let mut given: Vec<(String, Vec<String>)> = Vec::new();
    for (name, value) in &effect {
        if !(known_text(value) || one_substitution(value)) || !uses_variable(text, name) {
            continue;
        }
        let before = home_before(text, name);
        let value = home_spelled(value.clone(), tilde_home(text, name), before.as_deref());
        match given.iter_mut().find(|(n, _)| n == name) {
            Some((_, values)) if !values.contains(&value) => values.push(value),
            Some(_) => {}
            None => given.push((name.clone(), vec![value])),
        }
    }
    let single: Vec<(String, String)> = given
        .iter()
        .filter(|(_, values)| values.len() == 1)
        .map(|(name, values)| (name.clone(), values.concat()))
        .collect();
    let once = |text: String| {
        single
            .iter()
            .fold(text, |text, (name, value)| put_variable(&text, name, value))
    };
    let moved = single.iter().fold(text.to_string(), |text, (name, value)| {
        moved(&text, name, value)
    });
    let put = once(once(moved));
    let pairs: Vec<(String, String)> = single.into_iter().chain(pattern_values(&effect)).collect();
    let mut cuts = cut_readings(&put, &pairs, Some(cwd))?;
    cuts.extend(cuts_to_text(&put, &pairs, &mixed_values(&effect), cwd));
    Ok(std::iter::once(put).chain(cuts).collect())
}

/// [`readings`] of `command` with the line's own values put in, each with its cuts read in turn
/// ([`cut_readings`]). `held` as for [`assigned`]; `more` are values of variables that `command`
/// reads and does not give itself ([`any_words`]).
fn values_put(
    command: &str,
    cwd: &Path,
    held: bool,
    more: &[(String, String)],
) -> Result<Vec<String>, TooMany> {
    let mut given: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    let mut effect = in_effect(command, held);
    effect.extend_from_slice(more);
    for (name, value) in effect.iter().cloned() {
        // A list's word is spelled to be put as it is, but for a substitution in it.
        let listed = more.iter().any(|(n, v)| *n == name && *v == value)
            && !one_substitution(&value)
            && !is_mixed(&value);
        let readings = value_readings(&value, held)
            .into_iter()
            .filter(|r| listed || known_text(r));
        let mut readings: Vec<String> = readings.collect();
        if readings.is_empty() && one_substitution(&value) {
            readings.push(value);
        }
        if readings.is_empty() || !uses_variable(command, &name) {
            continue;
        }
        let at = match given.iter().position(|(n, _)| *n == name) {
            Some(at) => at,
            None => {
                given.push((name, Vec::new()));
                given.len() - 1
            }
        };
        let tilde = readings.iter().any(|reading| reading.starts_with('~'));
        let is_home = tilde && tilde_home(command, &given[at].0);
        let before = home_before(command, &given[at].0);
        for reading in readings {
            let reading = home_spelled(reading, is_home, before.as_deref());
            if seen.insert((at, reading.clone())) {
                given[at].1.push(reading);
            }
        }
    }
    // Each reading as the value each variable takes in it: `None` to leave it as written.
    let single: Vec<Option<usize>> = given
        .iter()
        .map(|(_, values)| (values.len() == 1).then_some(0))
        .collect();
    // Twice over, for a value that names another of them.
    let put = |pick: &[Option<usize>]| {
        let once = |text: String| {
            given
                .iter()
                .zip(pick)
                .fold(text, |text, ((name, values), at)| match at {
                    Some(at) => put_variable(&text, name, &values[*at]),
                    None => text,
                })
        };
        let picked = given.iter().zip(pick);
        let moved = picked.fold(command.to_string(), |text, ((name, values), at)| match at {
            Some(at) => moved(&text, name, &values[*at]),
            None => text,
        });
        once(once(moved))
    };
    let mut several: Vec<(usize, usize)> = given
        .iter()
        .enumerate()
        .filter(|(_, (_, values))| values.len() > 1)
        .flat_map(|(at, (_, values))| (0..values.len()).map(move |value| (at, value)))
        .collect();
    // More than are classified: those that could name something guarded by their own spelling.
    if several.len() > MAX_CHECKED {
        several.retain(|&(at, value)| may_be_guarded(&given[at].1[value]));
    }
    if several.len() > MAX_CHECKED {
        return Err(TooMany);
    }
    // The words each value stands in, with every variable of a single value in place.
    let spelled = put(&single);
    let words: Vec<Vec<String>> = given
        .iter()
        .map(|(name, values)| match values.len() > 1 {
            true => words_of(&spelled, name),
            false => Vec::new(),
        })
        .collect();
    let homes = secretpath::homes_resolved();
    let flag = |&(at, value): &(usize, usize)| {
        let (name, values) = &given[at];
        flagged(&words[at], name, &values[value], cwd, &homes)
    };
    let (folders, names): (Vec<_>, Vec<_>) = several
        .into_iter()
        .partition(|&(at, value)| !one_name(&given[at].1[value]));
    let names: Vec<(usize, usize)> = names.into_iter().filter(|v| flag(v)).collect();
    let each: Vec<(usize, usize)> = match folders.len() + names.len() <= MAX_READINGS {
        true => folders.into_iter().chain(names).collect(),
        false => {
            // The delete guard reads a loop's values where the loop is, a list's words only here.
            let deletes = !more.is_empty() && wipe::takes_away(&shell::parse(command));
            let deleted = |&(at, value): &(usize, usize)| {
                let (name, values) = &given[at];
                deletes && more.iter().any(|(n, _)| n == name) && may_be_guarded(&values[value])
            };
            folders
                .into_iter()
                .filter(|v| deleted(v) || flag(v))
                .chain(names)
                .collect()
        }
    };
    if each.len() > MAX_FLAGGED {
        return Err(TooMany);
    }
    let mut picks: Vec<Vec<Option<usize>>> = Vec::new();
    if single.iter().any(Option::is_some) {
        picks.push(single.clone());
    }
    picks.extend(each.into_iter().map(|(at, value)| {
        let mut pick = single.clone();
        pick[at] = Some(value);
        pick
    }));
    // A value with a pattern character (`D="Z*x"`) reads only in a cut: the line as written.
    let patterned = pattern_values(&effect);
    let mixed = mixed_values(&effect);
    if picks.is_empty() && !(patterned.is_empty() && mixed.is_empty()) {
        picks.push(vec![None; given.len()]);
    }
    let mut texts: Vec<String> = Vec::new();
    let mut cuts = 0usize;
    for pick in picks {
        let text = put(&pick);
        let pairs: Vec<(String, String)> = given
            .iter()
            .zip(&pick)
            .filter_map(|((name, values), at)| at.map(|at| (name.clone(), values[at].clone())))
            .chain(patterned.iter().cloned())
            .collect();
        let mut read = cut_readings(&text, &pairs, Some(cwd))?;
        read.extend(cuts_to_text(&text, &pairs, &mixed, cwd));
        cuts += read.len();
        if cuts > MAX_WORST {
            return Err(TooMany);
        }
        for text in std::iter::once(text).chain(read) {
            if text != command && !texts.contains(&text) {
                texts.push(text);
            }
        }
    }
    Ok(texts)
}

/// `NAME=value` or `NAME+=value`: the name and the value as written.
pub(crate) fn assignment(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let first = name.chars().next()?;
    let valid = (first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some((name, value))
}

/// Whether a `for` or `select` loop of `command` takes a temporary folder's variable's default
/// among its words (`for d in ${TMP:-x}`), which [`shell::lists`] reads only in a reading of the
/// line with the default in place.
fn loops_over_temp_defaults(command: &str) -> bool {
    let mut loops = command
        .match_indices("for ")
        .chain(command.match_indices("select "));
    loops.any(|(at, keyword)| {
        let starts = command[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let header = &command[at + keyword.len()..];
        let header = &header[..header.find([';', '\n']).unwrap_or(header.len())];
        starts
            && shell::TEMP_VARS
                .iter()
                .any(|v| header.contains(&format!("${{{v}")))
    })
}

/// Whether `value`, put where the variable is, reads as the value it holds: text the line spells
/// out (`$HOME/.ssh`, `.env`), with no command or process substitution, which the gates read for
/// what it may print; no quote, backslash or backtick, which mean one thing in the value and
/// another where it is put (`B='a `b` c'; echo "$B"`); and no pattern or list, which a loop's
/// variable takes the matches of, one at a time (`for f in dist/*.zip`).
fn known_text(value: &str) -> bool {
    is_plain(value) && !targets::is_pattern(value)
}

/// Whether `value` holds no quote, backslash, backtick or parenthesis.
fn is_plain(value: &str) -> bool {
    !value.contains(['\'', '"', '\\', '`', '(', ')'])
}

/// `text` with the assignment that gives `name` the command substitution `value`
/// ([`one_substitution`]) giving it nothing (`D=$(cat f)` as `D=`): where a reading puts the
/// substitution where the variable is read, its command runs there instead, and a gate that follows
/// the assignment's output to where the variable goes (a secret printed into one that only a
/// request header reads) finds it there. Other text as it is.
fn moved(text: &str, name: &str, value: &str) -> String {
    if !one_substitution(value) {
        return text.to_string();
    }
    for spelled in [format!("{name}={value}"), format!("{name}=\"{value}\"")] {
        let found = text.match_indices(&spelled).find(|(at, _)| {
            let before = text[..*at].chars().next_back();
            before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
        });
        if let Some((at, _)) = found {
            let end = at + spelled.len();
            return format!("{}{name}={}", &text[..at], &text[end..]);
        }
    }
    text.to_string()
}

/// Whether `value` is one command substitution and nothing else (`$(cat d.txt)`, backquotes), as an
/// assignment gives it (a loop's word of one has no value, [`shell::lists`]): put where the
/// variable is, quoted or not, it is the command the shell runs for it, split as the variable is,
/// which the gates read for what it may print.
fn one_substitution(value: &str) -> bool {
    let command = value.starts_with("$(") && !value.starts_with("$((");
    (command || value.starts_with('`')) && secretpath::expansion_at(value) == Some(value)
}

/// Whether `value`, put for the variable `name`, names what the secret-read guards keep, or a
/// folder a recursive read or an archive of reaches it, by their own classification of paths and
/// with no gate run: the value, and each of `words` (those that hold the variable,
/// [`words_of`]) with the value in its place (`"$d"/id_ed25519`, `@"$f"`), as a path from `cwd`
/// that [`secretpath::classify_with_homes`] keeps (a credential store, Claude Code's transcripts,
/// shell history, a key file, an env file) or that [`credpaths::reach`] leads into one.
fn flagged(words: &[String], name: &str, value: &str, cwd: &Path, homes: &[String]) -> bool {
    let mut paths: Vec<String> = Vec::new();
    let texts = words.iter().map(|word| put_variable(word, name, value));
    for text in std::iter::once(value.to_string()).chain(texts) {
        let text = text.trim_start_matches('@');
        let home = text
            .strip_prefix("${HOME}")
            .or_else(|| text.strip_prefix("$HOME"));
        let text = match home {
            Some(rest) => format!("~{rest}"),
            None => text.to_string(),
        };
        let path = match text.starts_with(['/', '~', '$']) {
            true => text,
            false => cwd.join(&text).to_string_lossy().into_owned(),
        };
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    let class = |path: &String| secretpath::classify_with_homes(path, homes);
    // A path with a part another variable holds names no folder that is there.
    let folders = paths.iter().filter(|path| !path.contains('$'));
    paths
        .iter()
        .any(|path| class(path) != secretpath::Class::Plain)
        || folders
            .into_iter()
            .any(|path| credpaths::reach(Path::new(path)).is_some())
}

/// Whether `value` could name something guarded by its own spelling: a path from the root or the home,
/// one with a part a variable holds or a substitution prints, or with a part that starts with a dot
/// (`..`, `.ssh`). A plain name of the project (`src/a.ts`) could not, but in a folder the line went
/// into, which past [`MAX_CHECKED`] values is not read.
fn may_be_guarded(value: &str) -> bool {
    value.starts_with(['/', '~']) || value.contains(['$', '`']) || {
        let mut parts = value.split('/');
        parts.any(|part| part.starts_with('.') && part != ".")
    }
}

/// The words of `command` that hold the variable `name` (`$name`, `${name}`), quotes removed, an
/// option's value without the option (`--file=$f`).
fn words_of(command: &str, name: &str) -> Vec<String> {
    let braced = format!("${{{name}}}");
    let plain = format!("${name}");
    let ends = |c: char| c.is_whitespace() || ";|&<>()".contains(c);
    let mut words: Vec<String> = Vec::new();
    for (at, _) in command.match_indices('$') {
        let rest = &command[at..];
        let len = match rest {
            _ if rest.starts_with(&braced) => braced.len(),
            _ if rest.starts_with(&plain)
                && !rest[plain.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') =>
            {
                plain.len()
            }
            _ => continue,
        };
        let start = command[..at].rfind(ends).map_or(0, |i| i + 1);
        let end = command[at + len..]
            .find(ends)
            .map_or(command.len(), |i| at + len + i);
        let word = command[start..end].replace(['\'', '"'], "");
        let word = match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value.to_string(),
            _ => word,
        };
        if !words.contains(&word) {
            words.push(word);
        }
    }
    words
}

/// Whether `value` is a single name, which a pattern of one part stands for: no folder, leading
/// dot, space or expansion.
pub(crate) fn one_name(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.contains(['/', '$', '~', '{', '`', '(', '\\', ' ', '\t', '\n'])
}

/// Whether `text` expands the variable `name`: `$name`, not followed by a letter of a longer
/// name, `${name}`, or `${name}` with a cut ([`Cut`]: `${name#x}`, `${name/x/y}`, `${name:1}`).
pub(crate) fn uses_variable(text: &str, name: &str) -> bool {
    let cut = |rest: &str| Cut::of(rest.split('}').next().unwrap_or_default()).is_some();
    named_in(text, name).any(|(braced, rest)| match braced {
        true => rest.starts_with('}') || cut(rest),
        false => !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'),
    })
}

/// What follows each `$name` and `${name` in `text`, and whether that one has the brace: also those that
/// begin a longer name.
fn named_in<'t>(text: &'t str, name: &'t str) -> impl Iterator<Item = (bool, &'t str)> {
    text.match_indices('$').filter_map(move |(at, _)| {
        let after = &text[at + 1..];
        let inner = after.strip_prefix('{');
        let rest = inner.unwrap_or(after).strip_prefix(name)?;
        Some((inner.is_some(), rest))
    })
}

/// The trims of a parameter expansion: a prefix (`#`) or a suffix (`%`) that matches a pattern
/// removed, the shortest, or doubled the longest.
const TRIMS: [&str; 4] = ["##", "#", "%%", "%"];

/// Most texts [`cut_readings`] reads a line's cuts in ([`read_cut`]), each judged by every gate as
/// the line is; past them the line asks, above tier Off.
pub(crate) const MAX_WORST: usize = 32;

/// A `${NAME…}` that cuts its variable's value, as written after the name ([`Cut::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut<'t> {
    /// `#x` and `##x` (`prefix`), `%x` and `%%x`: the shortest match of `x` at the value's start
    /// or end removed, or doubled the longest.
    Trim {
        prefix: bool,
        longest: bool,
        pattern: &'t str,
    },
    /// `/x/y`: the first match of `x`, its longest, replaced by `y`; `//x/y` every one; `/#x/y`
    /// one at the start (`at` true) and `/%x/y` one at the end (`at` false), the longest. `y` may
    /// be left out.
    Swap {
        every: bool,
        at: Option<bool>,
        pattern: &'t str,
        put: &'t str,
    },
    /// `:N` and `:N:M`: the characters from the `N`th on, `M` of them.
    Slice {
        from: &'t str,
        count: Option<&'t str>,
    },
}

impl<'t> Cut<'t> {
    /// The cut that `inner`, what follows a name up to the closing `}`, spells. `None` for another
    /// operator (`:-` and the like, [`WORD_OPS`]).
    fn of(inner: &'t str) -> Option<Cut<'t>> {
        if let Some(op) = TRIMS.iter().find(|op| inner.starts_with(**op)) {
            return Some(Cut::Trim {
                prefix: op.starts_with('#'),
                longest: op.len() == 2,
                pattern: &inner[op.len()..],
            });
        }
        if let Some(spec) = inner.strip_prefix('/') {
            let (every, at, spec) = match spec.as_bytes().first() {
                Some(b'/') => (true, None, &spec[1..]),
                Some(b'#') => (false, Some(true), &spec[1..]),
                Some(b'%') => (false, Some(false), &spec[1..]),
                _ => (false, None, spec),
            };
            let (pattern, put) = match pattern_end(spec) {
                Some(end) => (&spec[..end], &spec[end + 1..]),
                None => (spec, ""),
            };
            return Some(Cut::Swap {
                every,
                at,
                pattern,
                put,
            });
        }
        let spec = inner.strip_prefix(':')?;
        if spec.is_empty() || spec.starts_with(['-', '=', '+', '?']) {
            return None;
        }
        let mut depth = 0usize;
        let split = spec.char_indices().find(|&(_, c)| {
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            c == ':' && depth == 0
        });
        Some(match split {
            Some((at, _)) => Cut::Slice {
                from: &spec[..at],
                count: Some(&spec[at + 1..]),
            },
            None => Cut::Slice {
                from: spec,
                count: None,
            },
        })
    }
}

/// Where the pattern of a substitution ends: at its first `/` that no backslash or quote keeps.
fn pattern_end(spec: &str) -> Option<usize> {
    let bytes = spec.as_bytes();
    let (mut single, mut double) = (false, false);
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if !single => at += 1,
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            b'/' if !single && !double => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}

/// One element of a shell pattern ([`patterns`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pat {
    Char(char),
    /// `?`.
    One,
    /// `*`.
    Any,
    /// `[…]`: the characters its items take, or with `!` or `^` first the others.
    Set {
        not: bool,
        items: Vec<SetItem>,
    },
}

/// One item of a `[…]` ([`Pat::Set`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum SetItem {
    Char(char),
    Range(char, char),
    /// `[:alpha:]` and the like ([`class_takes`]).
    Class(String),
}

impl Pat {
    /// Whether it takes the one character `c` (`*` takes any run of them).
    fn takes(&self, c: char) -> bool {
        match self {
            Pat::Char(x) => *x == c,
            Pat::One | Pat::Any => true,
            Pat::Set { not, items } => {
                let hit = items.iter().any(|item| match item {
                    SetItem::Char(x) => *x == c,
                    SetItem::Range(from, to) => (*from..=*to).contains(&c),
                    SetItem::Class(name) => class_takes(name, c) == Some(true),
                });
                hit != *not
            }
        }
    }
}

/// Whether the class `name` of a `[…]` (`alpha` of `[:alpha:]`) takes `c`. `None` for a name that
/// names none.
fn class_takes(name: &str, c: char) -> Option<bool> {
    Some(match name {
        "alpha" => c.is_alphabetic(),
        "alnum" => c.is_alphanumeric(),
        "digit" => c.is_ascii_digit(),
        "lower" => c.is_lowercase(),
        "upper" => c.is_uppercase(),
        "space" => c.is_whitespace(),
        "blank" => c == ' ' || c == '\t',
        "punct" => c.is_ascii_punctuation(),
        "xdigit" => c.is_ascii_hexdigit(),
        "cntrl" => c.is_control(),
        "print" => !c.is_control(),
        "graph" => !c.is_control() && !c.is_whitespace(),
        "word" => c.is_alphanumeric() || c == '_',
        _ => return None,
    })
}

/// The `[…]` that opens at `chars[open]`, and where it ends: `Ok(None)` where no `]` closes it,
/// so the `[` is the character itself; `Err` for one the hook cannot read (a quote or an
/// expansion in it, a class it does not know).
fn set_at(chars: &[char], open: usize) -> Result<Option<(Pat, usize)>, ()> {
    let mut at = open + 1;
    let not = matches!(chars.get(at), Some('!' | '^'));
    if not {
        at += 1;
    }
    let mut items = Vec::new();
    let mut first = true;
    loop {
        let Some(&c) = chars.get(at) else {
            return Ok(None);
        };
        if c == ']' && !first {
            return Ok(Some((Pat::Set { not, items }, at + 1)));
        }
        first = false;
        if c == '[' && chars.get(at + 1) == Some(&':') {
            let rest: String = chars[at + 2..].iter().collect();
            let name = rest.find(":]").map(|end| &rest[..end]).ok_or(())?;
            class_takes(name, 'a').ok_or(())?;
            items.push(SetItem::Class(name.to_string()));
            at += name.chars().count() + 4;
            continue;
        }
        if matches!(c, '\'' | '"' | '$' | '`') {
            return Err(());
        }
        let (c, len) = match c {
            '\\' => (*chars.get(at + 1).ok_or(())?, 2),
            c => (c, 1),
        };
        let dash = at + len;
        match (chars.get(dash), chars.get(dash + 1)) {
            (Some('-'), Some(&to)) if to != ']' => {
                if matches!(to, '\\' | '[' | '\'' | '"' | '$' | '`') {
                    return Err(());
                }
                items.push(SetItem::Range(c, to));
                at = dash + 2;
            }
            _ => {
                items.push(SetItem::Char(c));
                at += len;
            }
        }
    }
}

/// The name of the `$NAME` or `${NAME}` that `chars` starts with, and how many characters it
/// takes. `None` for another expansion (`${X:-y}`, `$(…)`).
fn variable_at(chars: &[char]) -> Option<(String, usize)> {
    let named = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    if chars.get(1) == Some(&'{') {
        let name: String = chars[2..].iter().take_while(|c| named(c)).collect();
        let close = 2 + name.chars().count();
        return (!name.is_empty() && chars.get(close) == Some(&'}')).then(|| (name, close + 1));
    }
    let name: String = chars[1..].iter().take_while(|c| named(c)).collect();
    let len = name.chars().count();
    (len > 0).then_some((name, len + 1))
}

/// The value `vars` holds for `name`, where it is plain text, which a pattern reads character by
/// character: no quote, backslash, backtick, expansion or parenthesis.
fn plain_value(vars: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    vars(name).filter(|value| !value.contains(['\'', '"', '\\', '`', '$', '(', ')']))
}

/// The patterns `text`, a cut's pattern, stands for, as the shell reads it: a `~` or `~/` it starts
/// with as the home `home` (in double quotes too), quoted and backslashed text as its characters,
/// `*`, `?` and `[…]` as patterns, and a `$P` that `vars` holds as its value: in quotes its text;
/// unquoted a pattern in bash and its text in zsh, two patterns where those differ. `None` where
/// the hook cannot read it: an expansion `vars` does not hold, a command, a group or an extended
/// pattern (`(a|b)`, `@(x)`, zsh's `<1-9>`), a `~` before a name.
fn patterns(
    text: &str,
    home: Option<&str>,
    vars: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<Vec<Pat>>> {
    let chars: Vec<char> = text.chars().collect();
    let mut outs: Vec<Vec<Pat>> = vec![Vec::new()];
    let add = |outs: &mut Vec<Vec<Pat>>, pat: Pat| {
        outs.iter_mut().for_each(|out| out.push(pat.clone()));
    };
    let mut at = 0;
    if chars.first() == Some(&'~') {
        if chars.get(1).is_some_and(|&c| c != '/') {
            return None;
        }
        home?.chars().for_each(|c| add(&mut outs, Pat::Char(c)));
        at = 1;
    }
    while let Some(&c) = chars.get(at) {
        match c {
            '\\' => {
                add(
                    &mut outs,
                    Pat::Char(chars.get(at + 1).copied().unwrap_or('\\')),
                );
                at += 2;
            }
            '\'' => {
                let len = chars[at + 1..].iter().position(|&c| c == '\'')?;
                for &c in &chars[at + 1..at + 1 + len] {
                    add(&mut outs, Pat::Char(c));
                }
                at += len + 2;
            }
            '"' => {
                at += 1;
                loop {
                    match *chars.get(at)? {
                        '"' => break,
                        '\\' if chars.get(at + 1).is_some_and(|c| "$`\"\\".contains(*c)) => {
                            add(&mut outs, Pat::Char(chars[at + 1]));
                            at += 2;
                        }
                        '$' => {
                            let (name, len) = variable_at(&chars[at..])?;
                            plain_value(vars, &name)?
                                .chars()
                                .for_each(|c| add(&mut outs, Pat::Char(c)));
                            at += len;
                        }
                        '`' => return None,
                        c => {
                            add(&mut outs, Pat::Char(c));
                            at += 1;
                        }
                    }
                }
                at += 1;
            }
            '$' if chars
                .get(at + 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || "_{(".contains(*c)) =>
            {
                let (name, len) = variable_at(&chars[at..])?;
                let value = plain_value(vars, &name)?;
                let text: Vec<Pat> = value.chars().map(Pat::Char).collect();
                let mut pattern: Vec<Pat> = Vec::new();
                let value: Vec<char> = value.chars().collect();
                let mut i = 0;
                while let Some(&c) = value.get(i) {
                    let (pat, next) = match c {
                        '*' => (Pat::Any, i + 1),
                        '?' => (Pat::One, i + 1),
                        '[' => match set_at(&value, i).ok()? {
                            Some(found) => found,
                            None => (Pat::Char('['), i + 1),
                        },
                        c => (Pat::Char(c), i + 1),
                    };
                    pattern.push(pat);
                    i = next;
                }
                if pattern == text {
                    outs.iter_mut()
                        .for_each(|out| out.extend(text.iter().cloned()));
                } else {
                    if outs.len() > 2 {
                        return None;
                    }
                    let mut both = Vec::with_capacity(outs.len() * 2);
                    for out in outs {
                        both.push([out.as_slice(), pattern.as_slice()].concat());
                        both.push([out.as_slice(), text.as_slice()].concat());
                    }
                    outs = both;
                }
                at += len;
            }
            '`' | '(' | ')' | '|' | '<' => return None,
            '*' => {
                add(&mut outs, Pat::Any);
                at += 1;
            }
            '?' => {
                add(&mut outs, Pat::One);
                at += 1;
            }
            '[' => match set_at(&chars, at).ok()? {
                Some((pat, next)) => {
                    add(&mut outs, pat);
                    at = next;
                }
                None => {
                    add(&mut outs, Pat::Char('['));
                    at += 1;
                }
            },
            c => {
                add(&mut outs, Pat::Char(c));
                at += 1;
            }
        }
    }
    Some(outs)
}

/// A value as a cut reads it: the parts it spells, each with its spelling and, where the hook
/// knows it, its text (a character, the home of `$HOME`, `${HOME}` or a starting `~` that is the
/// home); and the cells a pattern is matched against, a character of a known text each, one for
/// each other part (`None`), which may hold any text.
struct Cells<'v> {
    parts: Vec<(&'v str, Option<String>)>,
    /// Each part's first cell, and after them the number of cells.
    starts: Vec<usize>,
    cells: Vec<Option<char>>,
}

impl<'v> Cells<'v> {
    /// `value` in its parts; `tilde` says whether a `~` it starts with is the home `home`.
    fn of(value: &'v str, home: Option<&str>, tilde: bool) -> Cells<'v> {
        let mut parts: Vec<(&'v str, Option<String>)> = Vec::new();
        let mut at = 0;
        let starts_home =
            value.starts_with('~') && matches!(value.as_bytes().get(1), None | Some(b'/'));
        if let (true, true, Some(home)) = (tilde, starts_home, home) {
            parts.push((&value[..1], Some(home.to_string())));
            at = 1;
        }
        while let Some(c) = value[at..].chars().next() {
            let rest = &value[at..];
            let expanded = match c {
                '$' | '`' => secretpath::expansion_at(rest).filter(|spelled| *spelled != "$"),
                _ => None,
            };
            let part = match expanded {
                Some(spelled) => {
                    let name = spelled
                        .strip_prefix("${")
                        .and_then(|name| name.strip_suffix('}'))
                        .or_else(|| spelled.strip_prefix('$'));
                    let homes = name.is_some_and(|name| name.eq_ignore_ascii_case("HOME"));
                    (spelled, home.filter(|_| homes).map(str::to_string))
                }
                None if c == '`' => (rest, None),
                None => (&rest[..c.len_utf8()], Some(c.to_string())),
            };
            at += part.0.len();
            parts.push(part);
        }
        let mut starts = Vec::with_capacity(parts.len() + 1);
        let mut cells = Vec::new();
        for (_, text) in &parts {
            starts.push(cells.len());
            match text {
                Some(text) => cells.extend(text.chars().map(Some)),
                None => cells.push(None),
            }
        }
        starts.push(cells.len());
        Cells {
            parts,
            starts,
            cells,
        }
    }

    /// The text of the cells from `from` to `to`: each part they hold all of as spelled, the
    /// characters of one they hold some of.
    fn range(&self, from: usize, to: usize) -> String {
        let mut out = String::new();
        for (at, (spelling, text)) in self.parts.iter().enumerate() {
            let (start, end) = (self.starts[at], self.starts[at + 1]);
            let (a, b) = (from.max(start), to.min(end));
            if a >= b {
                continue;
            }
            match (a == start && b == end, text) {
                (true, _) => out.push_str(spelling),
                (false, Some(text)) => out.extend(text.chars().skip(a - start).take(b - a)),
                (false, None) => {}
            }
        }
        out
    }
}

/// How a pattern fits a run of cells ([`Cells`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    No,
    /// Only with some text of a part the hook does not know.
    Maybe,
    Yes,
}

/// How `pats` fits `cells[..cut]`, for each `cut` from none of them to all: a cell the hook does
/// not know (`None`) may hold any text, so a fit across one is [`Fit::Maybe`], but where a `*` takes
/// it, whatever it holds.
fn fits(pats: &[Pat], cells: &[Option<char>]) -> Vec<Fit> {
    let close = |reach: &mut [bool]| {
        for at in 0..pats.len() {
            if reach[at] && pats[at] == Pat::Any {
                reach[at + 1] = true;
            }
        }
    };
    let step = |reach: &[bool], c: char| {
        let mut next = vec![false; pats.len() + 1];
        for at in (0..pats.len()).filter(|&at| reach[at]) {
            match &pats[at] {
                Pat::Any => next[at] = true,
                pat if pat.takes(c) => next[at + 1] = true,
                _ => {}
            }
        }
        next
    };
    // How far the pattern gets with some text of the parts the hook does not know, and with any.
    let mut may = vec![false; pats.len() + 1];
    may[0] = true;
    close(&mut may);
    let mut must = may.clone();
    let fit = |may: &[bool], must: &[bool]| match (may[pats.len()], must[pats.len()]) {
        (_, true) => Fit::Yes,
        (true, false) => Fit::Maybe,
        (false, false) => Fit::No,
    };
    let mut out = Vec::with_capacity(cells.len() + 1);
    out.push(fit(&may, &must));
    for cell in cells {
        match cell {
            None => {
                if let Some(first) = may.iter().position(|&r| r) {
                    may[first..].iter_mut().for_each(|r| *r = true);
                }
                for (at, reached) in must.iter_mut().enumerate() {
                    *reached &= pats.get(at) == Some(&Pat::Any);
                }
            }
            Some(c) => {
                may = step(&may, *c);
                must = step(&must, *c);
            }
        }
        close(&mut may);
        close(&mut must);
        out.push(fit(&may, &must));
    }
    out
}

/// [`fits`] from the end: how `pats` fits `cells[cut..]`, for each `cut` from 0 to all of them.
fn fits_from_end(pats: &[Pat], cells: &[Option<char>]) -> Vec<Fit> {
    let pats: Vec<Pat> = pats.iter().rev().cloned().collect();
    let cells: Vec<Option<char>> = cells.iter().rev().copied().collect();
    let mut out = fits(&pats, &cells);
    out.reverse();
    out
}

/// What a cut of a value may give ([`read_cut`]): each text, and whether the hook reads it
/// exactly (one, or bash's and zsh's where those differ) or at worst.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reads {
    texts: Vec<String>,
    exact: bool,
}

impl Reads {
    fn add(&mut self, text: String) {
        if !self.texts.contains(&text) {
            self.texts.push(text);
        }
    }

    /// `None` past [`MAX_WORST`] texts.
    fn within(self) -> Option<Reads> {
        (self.texts.len() <= MAX_WORST).then_some(self)
    }
}

/// Where a cut reads its value ([`cut_place`]).
struct Place<'a> {
    /// The home, as `$HOME` and `~` stand for it.
    home: Option<String>,
    /// Whether a `~` the value starts with is the home ([`tilde_home`]).
    tilde: bool,
    /// Whether the cut is in double quotes, where a `~` its replacement starts with is itself.
    quoted: bool,
    /// The line's values, for a `$P` in a pattern or a number.
    vars: &'a dyn Fn(&str) -> Option<String>,
    /// Whether to read the cut at worst where the hook cannot read it exactly, or not at all.
    worst: bool,
    /// The folder the line runs in, for a relative path whose links zsh follows (`:A`).
    cwd: Option<&'a Path>,
}

/// Where the cut of `name` at `at` in `text` reads its value, with `vars` the line's values. The
/// home is lowercased where `text` is (a reading the tamper scan lowercases).
fn cut_place<'a>(
    text: &str,
    name: &str,
    at: usize,
    vars: &'a dyn Fn(&str) -> Option<String>,
    worst: bool,
    cwd: Option<&'a Path>,
) -> Place<'a> {
    let folded = !text.bytes().any(|b| b.is_ascii_uppercase());
    let home = shell_home().map(|home| match folded {
        true => home.to_lowercase(),
        false => home,
    });
    Place {
        home,
        tilde: tilde_home(text, name),
        quoted: in_double_quotes(text, at),
        vars,
        worst,
        cwd,
    }
}

/// Each place where `text` may give the variable `name` a value, with the plain number it gives
/// there: `h=1`, `(( h = 1 ))`, `${h:=1}`, `printf -v h 1`. `None` for another value, or one the hook
/// cannot tell (`h=1+2`, `((h++))`, `h+=1`, `for h in`, `read h`, `declare -i h`).
fn givings<'t>(text: &'t str, name: &str) -> Vec<(usize, Option<&'t str>)> {
    const GIVERS: [&str; 11] = [
        "read",
        "mapfile",
        "readarray",
        "getopts",
        "let",
        "local",
        "declare",
        "typeset",
        "integer",
        "export",
        "printf",
    ];
    const CHANGES: [&str; 7] = ["+=", "-=", "*=", "/=", "%=", "++", "--"];
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // A number and nothing more: what follows it ends the word, or the expression.
    let number = |value: &'t str, arithmetic: bool| {
        let value = value.trim_start_matches(['"', '\'']);
        let value = if arithmetic {
            value.trim_start()
        } else {
            value
        };
        let digits = value
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(value.len());
        let (number, rest) = value.split_at(digits);
        let rest = rest.trim_start_matches(['"', '\'']);
        let rest = if arithmetic { rest.trim_start() } else { rest };
        let ends = |c: char| c.is_whitespace() || ";&|)},".contains(c);
        (!number.is_empty() && (rest.is_empty() || rest.starts_with(ends))).then_some(number)
    };
    let mut out = Vec::new();
    for (at, _) in text.match_indices(name).filter(|_| !name.is_empty()) {
        let (before, rest) = (&text[..at], &text[at + name.len()..]);
        // A part of a longer name, a modifier (`${D:h}`), an option (`-h=1`), a part of a path.
        let other = |c: char| named(c) || matches!(c, ':' | '-' | '.' | '/' | '$');
        if rest.starts_with(named) || before.ends_with(other) && !before.ends_with("--") {
            continue;
        }
        let command = before.rsplit([';', '&', '|', '\n', '(', '{']).next();
        let words: Vec<&str> = command.unwrap_or_default().split_whitespace().collect();
        let arithmetic = before.rfind("((") > before.rfind("))");
        let after = if arithmetic { rest.trim_start() } else { rest };
        let given = after.strip_prefix('=').filter(|v| !v.starts_with('='));
        let given = given.or_else(|| after.strip_prefix(":=").filter(|_| before.ends_with("${")));
        let printed = words.first() == Some(&"printf") && words.last() == Some(&"-v");
        let given = given.or_else(|| printed.then(|| rest.trim_start()));
        let changed = CHANGES.iter().any(|op| after.starts_with(op))
            || (arithmetic && before.trim_end().ends_with(['+', '-']) && !before.ends_with(' '))
            || matches!(words.last(), Some(&("for" | "select")))
            || words.iter().any(|word| GIVERS.contains(word));
        match given {
            Some(value) if !before.ends_with('-') => out.push((at, number(value, arithmetic))),
            None if changed => out.push((at, None)),
            _ => {}
        }
    }
    out
}

/// The home's own path, where `text` gives `HOME` another value after it gives `name` one: a `~` or a
/// `$HOME` in that value is the home from before (`D=~/x; HOME=/tmp/h; ls "$D"`).
fn home_before(text: &str, name: &str) -> Option<String> {
    if !text.contains("HOME") {
        return None;
    }
    let given = text
        .find(&format!("{name}="))
        .or_else(|| text.find(&format!("{name}+=")));
    let given = given
        .or_else(|| text.find(&format!("{name}[")))
        .unwrap_or(0);
    let later = givings(text, "HOME").iter().any(|(at, _)| *at > given);
    later.then(shell_home).flatten()
}

/// The home as `$HOME` has it in the shell, its parts apart by `/` on Windows too: `${HOME%/*}` is the
/// folder above it there.
fn shell_home() -> Option<String> {
    let home = secretpath::homes().into_iter().next()?;
    Some(targets::spelled(Path::new(&home)))
}

/// zsh's modifiers that [`modified`] reads: the folder a path is in (`h`; or its first parts,
/// `h2`), its last part (`t`; or its last ones, `t2`), it without its extension (`r`), that
/// extension (`e`), its full path (`a`, `A`, `P`, and `p` for a reading that lowercases the line),
/// quoted or not (`q`, `Q`), and in another case (`u`, `l`).
const MODIFIERS: &str = "htreaAPpqQul";

/// What a cut of `value` by zsh's modifiers (`${D:h}`, `${D:t:r}`, `${D:h2}`) gives, as zsh reads
/// it and as bash does: one modifier after another ([`modify`]); and bash's slice from a variable
/// `h`, which counts as 0 where nothing gives it a value: all of the value, none of it with a second
/// one for its count, and no text with a third. `None` for another cut, or where the hook cannot
/// tell what a modifier gives: it is read as a slice only.
fn modified(cut: Cut, value: &str, place: &Place) -> Option<(String, Option<String>)> {
    let Cut::Slice { from, count } = cut else {
        return None;
    };
    let read = |modifier: &str| {
        let letter = modifier.chars().next().filter(|c| MODIFIERS.contains(*c))?;
        let parts = match &modifier[1..] {
            "" => 0,
            digits if matches!(letter, 'h' | 't') => digits.parse::<usize>().ok()?,
            _ => return None,
        };
        Some((letter, parts))
    };
    let modifiers = std::iter::once(from).chain(count.into_iter().flat_map(|c| c.split(':')));
    let modifiers: Vec<(char, usize)> = modifiers.map(read).collect::<Option<_>>()?;
    let home = place.home.as_deref();
    let zsh = modifiers
        .iter()
        .try_fold(value.to_string(), |value, (letter, parts)| {
            modify(&value, *letter, *parts, home, place.tilde, place.cwd)
        })?;
    let bash = match modifiers.len() {
        1 => Some(value.to_string()),
        2 => Some(String::new()),
        _ => None,
    };
    Some((zsh, bash))
}

/// Most parts of a path [`real_path`] looks up.
const MAX_REAL_PARTS: usize = 64;

/// Where the links on the way lead `value`, a path the hook can place: as the whole path is spelled,
/// or from the folder the line runs in (`cwd`). `None` where none does, or the hook cannot tell.
fn real_path(value: &str, home: Option<&str>, tilde: bool, cwd: Option<&Path>) -> Option<String> {
    let cells = Cells::of(value, home, tilde).cells;
    let text = cells.into_iter().collect::<Option<String>>()?;
    let path = match text.starts_with('/') {
        true => Path::new(&text).to_path_buf(),
        false => cwd?.join(&text),
    };
    if path.components().count() > MAX_REAL_PARTS {
        return None;
    }
    let real = crate::localfs::resolved_prefix(&path);
    (real != path).then(|| real.to_string_lossy().into_owned())
}

/// `value` with zsh's modifier `letter` ([`MODIFIERS`]) applied, with its number of `parts` for `h`
/// and `t` (0 for none; the `/` a path starts with is a part of its own, the first). `home` and
/// `tilde` as for [`Cells::of`], `cwd` as for [`real_path`]. `None` where a part the hook does not
/// know decides it.
fn modify(
    value: &str,
    letter: char,
    parts: usize,
    home: Option<&str>,
    tilde: bool,
    cwd: Option<&Path>,
) -> Option<String> {
    if matches!(letter, 'q' | 'Q' | 'u' | 'l') {
        return Some(value.to_string());
    }
    if matches!(letter, 'a' | 'A' | 'P' | 'p') {
        // The full path names the same place, but `.` and `..` in it are worked out.
        let mut names = value.trim_matches('/').split('/');
        if names.any(|name| matches!(name, "" | "." | "..")) {
            return None;
        }
        let real = || real_path(value, home, tilde, cwd);
        let real = (letter != 'a').then(real).flatten();
        return Some(real.unwrap_or_else(|| value.to_string()));
    }
    let cells = Cells::of(value, home, tilde);
    let is = |at: usize, c: char| cells.cells[at] == Some(c);
    let known = |from: usize, to: usize| cells.cells[from..to].iter().all(Option::is_some);
    let mut end = cells.cells.len();
    // A `/` at the end starts no part, but for an extension.
    while matches!(letter, 'h' | 't') && end > 1 && is(end - 1, '/') {
        end -= 1;
    }
    if parts > 0 {
        // Where each part starts: the value, and after each run of `/`.
        let starts = |at: &usize| *at == 0 || (!is(*at, '/') && is(*at - 1, '/'));
        let starts: Vec<usize> = (0..end).filter(starts).collect();
        if letter == 't' {
            let from = starts.len().checked_sub(parts).map_or(0, |at| starts[at]);
            return known(from, end).then(|| cells.range(from, end));
        }
        let Some(&next) = starts.get(parts) else {
            return known(0, end).then(|| value.to_string());
        };
        let slash = (1..next).rev().take_while(|&at| is(at, '/')).last();
        let to = slash.unwrap_or(next);
        return known(0, next).then(|| cells.range(0, to));
    }
    let slash = (0..end).rev().find(|&at| is(at, '/'));
    let last = slash.map_or(0, |at| at + 1);
    if !known(last, end) {
        return None;
    }
    let dot = (last..end).rev().find(|&at| is(at, '.'));
    Some(match (letter, slash) {
        ('h', None) => ".".to_string(),
        ('h', Some(slash)) => {
            let folder = (0..slash).rev().find(|&at| !is(at, '/'));
            folder.map_or("/".to_string(), |at| cells.range(0, at + 1))
        }
        ('t', _) => cells.range(last, end),
        ('r', _) => cells.range(0, dot.unwrap_or(end)),
        _ => dot.map_or(String::new(), |dot| cells.range(dot + 1, end)),
    })
}

/// Whether a `~` that the value the line gives `name` starts with is the home: where the line
/// gives it with the `~` unquoted (`D=~/x`) or the hook cannot tell, but not where it gives it
/// quoted only (`D="~/x"`, a folder named `~`).
fn tilde_home(text: &str, name: &str) -> bool {
    let gives = |rest: &str| {
        ["=", "+="].iter().any(|op| {
            let spelled = format!("{name}{op}{rest}");
            text.match_indices(&spelled).any(|(at, _)| {
                let before = text[..at].chars().next_back();
                before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            })
        })
    };
    gives("~") || !(gives("\"~") || gives("'~") || gives("\\~"))
}

/// Whether the place `at` of `text` is inside double quotes.
fn in_double_quotes(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < at.min(bytes.len()) {
        match bytes[i] {
            b'\\' if !single => i += 1,
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            _ => {}
        }
        i += 1;
    }
    double
}

/// `cut` of `value` ([`Reads`]): exactly where the hook knows the text it cuts. At worst where it
/// cannot read the pattern or a number, or where a part it does not know may hold a match (with
/// `place.worst`; `None` without it): the value cut at each character it knows and at each edge
/// of a part it does not know, where the pattern may fit what goes, at either end for a
/// substitution anywhere or a slice that may cut both. `None` past [`MAX_WORST`] texts.
fn read_cut(cut: Cut, value: &str, place: &Place) -> Option<Reads> {
    let home = place.home.as_deref();
    let cells = Cells::of(value, home, place.tilde);
    let reads = match cut {
        Cut::Trim {
            prefix,
            longest,
            pattern,
        } => {
            let pats = patterns(pattern, home, place.vars);
            ends(&cells, prefix, longest, pats.as_deref(), &[String::new()])
        }
        Cut::Swap {
            every,
            at,
            pattern,
            put,
        } => {
            let pats = patterns(pattern, home, place.vars);
            let (puts, readable) = match puts(put, place) {
                Some(puts) => (puts, true),
                None => (vec![put.to_string()], false),
            };
            let mut reads = match at {
                Some(start) => ends(&cells, start, true, pats.as_deref(), &puts),
                None => anywhere(&cells, every, pats.as_deref(), &puts)?,
            };
            reads.exact &= readable;
            reads
        }
        Cut::Slice { from, count } => slice(&cells, from, count, place.vars),
    };
    match reads.exact || place.worst {
        true => reads.within(),
        false => None,
    }
}

/// The texts a substitution's replacement `put` may give: a `~` or `~/` it starts with as the
/// home where the cut is not in double quotes; outside them its quotes removed, inside them its
/// double quotes removed (zsh) or kept (bash 3.2). `None` for one with a backslash, a backtick, a
/// command or a `&` (bash 5.2 puts the match there).
fn puts(put: &str, place: &Place) -> Option<Vec<String>> {
    if put.contains(['\\', '`', '&']) || put.contains("$(") {
        return None;
    }
    let tilde = !place.quoted && (put == "~" || put.starts_with("~/"));
    let put = match (tilde, place.home.as_deref()) {
        (true, Some(home)) => format!("{home}{}", &put[1..]),
        _ => put.to_string(),
    };
    let mut out = match place.quoted {
        true => vec![put.replace('"', ""), put],
        false => vec![put.replace(['"', '\''], "")],
    };
    out.dedup();
    Some(out)
}

/// A trim, or a substitution at the start (`prefix`) or the end, of `cells` ([`read_cut`]), with
/// each of `puts` in place of what goes; the longest match where `longest`. `pats` `None`: a
/// pattern the hook cannot read.
fn ends(
    cells: &Cells,
    prefix: bool,
    longest: bool,
    pats: Option<&[Vec<Pat>]>,
    puts: &[String],
) -> Reads {
    let n = cells.cells.len();
    let result = |cut: usize, put: &str| match prefix {
        true => format!("{put}{}", cells.range(cut, n)),
        false => format!("{}{put}", cells.range(0, cut)),
    };
    let mut reads = Reads {
        texts: Vec::new(),
        exact: true,
    };
    let Some(alternatives) = pats else {
        reads.exact = false;
        for cut in 0..=n {
            puts.iter().for_each(|put| reads.add(result(cut, put)));
        }
        reads.add(cells.range(0, n));
        return reads;
    };
    for pats in alternatives {
        let fit = match prefix {
            true => fits(pats, &cells.cells),
            false => fits_from_end(pats, &cells.cells),
        };
        // What goes grows as a prefix's cut moves right and a suffix's moves left.
        let order: Vec<usize> = match prefix != longest {
            true => (0..=n).collect(),
            false => (0..=n).rev().collect(),
        };
        let mut hit = None;
        for cut in order {
            match fit[cut] {
                Fit::Yes => {
                    hit = Some(cut);
                    break;
                }
                Fit::Maybe => {
                    reads.exact = false;
                    puts.iter().for_each(|put| reads.add(result(cut, put)));
                }
                Fit::No => {}
            }
        }
        match hit {
            Some(cut) => puts.iter().for_each(|put| reads.add(result(cut, put))),
            None => reads.add(cells.range(0, n)),
        }
    }
    reads
}

/// A substitution anywhere in `cells`, the first match or `every` one ([`read_cut`]). At worst, a
/// part cut away at either end. `None` past [`MAX_WORST`] texts.
///
/// Known limit: a part that a pattern the hook cannot read cuts out of the middle
/// (`D=.Zssh; rm -rf ~/"${D/$X}"`) is not read. That is a short value: one that spells the home out
/// has more cuts than [`MAX_WORST`], and the line asks. Which middle cuts matter depends on the
/// places each guard protects, and each guard keeps its own list of them.
fn anywhere(
    cells: &Cells,
    every: bool,
    pats: Option<&[Vec<Pat>]>,
    puts: &[String],
) -> Option<Reads> {
    let n = cells.cells.len();
    let unchanged = cells.range(0, n);
    let one = |from: usize, to: usize, put: &str| {
        format!("{}{put}{}", cells.range(0, from), cells.range(to, n))
    };
    let mut reads = Reads {
        texts: Vec::new(),
        exact: true,
    };
    let Some(alternatives) = pats else {
        reads.exact = false;
        for cut in 0..=n {
            for put in puts {
                reads.add(one(0, cut, put));
                reads.add(one(cut, n, put));
            }
        }
        reads.add(unchanged);
        return reads.within();
    };
    for pats in alternatives {
        if pats.is_empty() {
            reads.add(unchanged.clone());
            continue;
        }
        // The leftmost match, its longest; one that may fit before it reads at worst.
        let found = first_match(pats, &cells.cells, 0);
        for &(from, to) in &found.maybe {
            reads.exact = false;
            puts.iter().for_each(|put| reads.add(one(from, to, put)));
            if reads.texts.len() > MAX_WORST {
                return None;
            }
        }
        match (found.sure, every) {
            (None, _) => reads.add(unchanged.clone()),
            (Some((from, to)), false) => puts.iter().for_each(|put| reads.add(one(from, to, put))),
            (Some(_), true) => {
                for put in puts {
                    let mut out = String::new();
                    let mut at = 0;
                    while let Some((from, to)) = first_match(pats, &cells.cells, at).sure {
                        out.push_str(&cells.range(at, from));
                        out.push_str(put);
                        at = to;
                    }
                    out.push_str(&cells.range(at, n));
                    reads.add(out);
                }
            }
        }
    }
    Some(reads)
}

/// Where a pattern matches in cells ([`first_match`]): the first run it surely fits, and the runs
/// before it that it may fit ([`Fit::Maybe`]), each from one cell to another.
struct Runs {
    sure: Option<(usize, usize)>,
    maybe: Vec<(usize, usize)>,
}

/// The leftmost and then longest run of `cells` from `start` on, of one cell or more, that `pats`
/// surely fits, and the runs before it that it may fit ([`Runs`]).
fn first_match(pats: &[Pat], cells: &[Option<char>], start: usize) -> Runs {
    let mut maybe = Vec::new();
    for from in start..cells.len() {
        let fit = fits(pats, &cells[from..]);
        for len in (1..fit.len()).rev() {
            match fit[len] {
                Fit::Yes => {
                    return Runs {
                        sure: Some((from, from + len)),
                        maybe,
                    }
                }
                Fit::Maybe => maybe.push((from, from + len)),
                Fit::No => {}
            }
        }
    }
    Runs { sure: None, maybe }
}

/// A slice of `cells` from the number `from` on, `count` of them ([`read_cut`]): bash's and zsh's
/// where those differ. At worst where a number is not one the hook reads (zsh's `${D:h}` and the
/// like too), or a part it does not know comes before where the slice ends: the cells cut at each
/// end.
fn slice(
    cells: &Cells,
    from: &str,
    count: Option<&str>,
    vars: &dyn Fn(&str) -> Option<String>,
) -> Reads {
    let n = cells.cells.len();
    let known = cells.cells.iter().position(Option::is_none).unwrap_or(n);
    let from = number(from, vars);
    let count = match count {
        Some(count) => number(count, vars).map(Some),
        None => Some(None),
    };
    let ranges = from
        .zip(count)
        .and_then(|(from, count)| slice_ranges(n, known, from, count));
    let mut reads = Reads {
        texts: Vec::new(),
        exact: ranges.is_some(),
    };
    match ranges {
        Some(ranges) => {
            for (start, end) in ranges {
                reads.add(cells.range(start, end));
            }
        }
        None => {
            for cut in 0..=n {
                reads.add(cells.range(cut, n));
                reads.add(cells.range(0, cut));
            }
        }
    }
    reads
}

/// The cells a slice from `from`, `count` of them, takes of `n` cells, the first `known` of which
/// are characters the hook knows: bash's and zsh's where those differ (from before the start,
/// bash gives none and zsh all). `None` where a part the hook does not know decides it.
fn slice_ranges(
    n: usize,
    known: usize,
    from: i64,
    count: Option<i64>,
) -> Option<Vec<(usize, usize)>> {
    let full = known == n;
    let size = i64::try_from(n).ok()?;
    let starts: Vec<i64> = match from {
        from if from < 0 && !full => return None,
        from if from < 0 && size + from < 0 => vec![size, 0],
        from if from < 0 => vec![size + from],
        from => vec![from],
    };
    let mut out = Vec::new();
    for start in starts {
        let end = match count {
            None => size,
            Some(count) if count < 0 && !full => return None,
            Some(count) if count < 0 => size + count,
            Some(count) => start.checked_add(count)?,
        };
        let start = start.clamp(0, size);
        let end = end.clamp(start, size);
        let (start, end) = (usize::try_from(start).ok()?, usize::try_from(end).ok()?);
        if !full && (start > known || (count.is_some() && end > known)) {
            return None;
        }
        out.push((start, end));
    }
    Some(out)
}

/// The number a slice's `text` spells: digits with a sign, in parentheses or after spaces, or a
/// `$N` or a name (bash's arithmetic) that `vars` holds a number for. `None` for others.
fn number(text: &str, vars: &dyn Fn(&str) -> Option<String>) -> Option<i64> {
    let text = text.trim();
    let text = text
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
        .map_or(text, str::trim);
    if let Ok(number) = text.parse::<i64>() {
        return Some(number);
    }
    let name = text.strip_prefix('$').unwrap_or(text);
    let name = name
        .strip_prefix('{')
        .and_then(|name| name.strip_suffix('}'))
        .unwrap_or(name);
    let named = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    // zsh takes a bare name for a modifier (`${D:h}`): read only through the line's own value.
    let value = vars(name).filter(|_| named)?;
    value.trim().parse::<i64>().ok()
}

/// `text` with each `$name` and `${name}` of [`uses_variable`] replaced by `value`, and each cut
/// of it ([`Cut`]: `${name#x}`, `${name/x/y}`, `${name:1}`) by `value` so cut, where the hook
/// reads it as one text ([`read_cut`]); others as written, for [`cut_readings`].
pub(crate) fn put_variable(text: &str, name: &str, value: &str) -> String {
    if named_in(text, name).next().is_none() {
        return text.to_string();
    }
    let braced = format!("${{{name}}}");
    let plain = format!("${name}");
    let text = text.replace(&braced, value);
    let text = put_cuts(&text, name, value);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find(&plain) {
        let after = &rest[at + plain.len()..];
        out.push_str(&rest[..at]);
        match after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            true => out.push_str(&plain),
            false => out.push_str(value),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// `text` with each cut of `name` ([`Cut`]) replaced by `value` so cut, where [`read_cut`] reads it
/// as one text; others as written.
fn put_cuts(text: &str, name: &str, value: &str) -> String {
    let open = format!("${{{name}");
    if !text.contains(&open) {
        return text.to_string();
    }
    let none = |_: &str| -> Option<String> { None };
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(found) = text[at..].find(&open) {
        let start = at + found;
        let here = &text[start..];
        let spelled = secretpath::expansion_at(here).unwrap_or(&here[..open.len()]);
        let inner = spelled[open.len()..].strip_suffix('}').unwrap_or_default();
        out.push_str(&text[at..start]);
        let place = cut_place(text, name, start, &none, false, None);
        let reads = Cut::of(inner).and_then(|cut| read_cut(cut, value, &place));
        match reads.filter(|reads| reads.exact && reads.texts.len() == 1) {
            Some(reads) => out.push_str(&reads.texts.concat()),
            None => out.push_str(spelled),
        }
        at = start + spelled.len();
    }
    out.push_str(&text[at..]);
    out
}

/// Each reading of `text` with one cut it holds ([`Cut`]: a trim, a substitution, a slice) of a
/// variable that `given` gives one value, which [`put_variable`] left as written, read as the
/// shell may read it ([`read_cut`]: bash's and zsh's where they differ, or at worst), the other
/// cuts as written; the value with `given`'s other values in it, and a `$P` in a pattern or a
/// number from `given` too, or a number the line gives a name that is only read there
/// ([`number_given`]). `Err` past [`MAX_WORST`] readings. Cuts by zsh's modifiers ([`modified`])
/// are all read together, as zsh reads them and as bash does: two readings for any number of them.
/// Where the line gives a variable of a modifier's name a value ([`givings`]), bash's slice from
/// it is read too, but for one that takes more readings than those: nothing is asked for a number
/// out of the hook's sight in a form that zsh reads otherwise. `cwd` is the folder the line runs in.
pub(crate) fn cut_readings(
    text: &str,
    given: &[(String, String)],
    cwd: Option<&Path>,
) -> Result<Vec<String>, TooMany> {
    let mut out: Vec<String> = Vec::new();
    if !text.contains("${") {
        return Ok(out);
    }
    let vars = |name: &str| {
        let mut values = given.iter().filter(|(n, _)| n == name).map(|(_, v)| v);
        let value = values.next()?;
        values.all(|v| v == value).then(|| value.clone())
    };
    // A number is the one the line gives, where it does not change it (`((N++))`).
    let numbers = |name: &str| {
        let value = vars(name).or_else(|| number_given(text, name))?;
        let number = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
        let told = || givings(text, name).iter().all(|(_, given)| given.is_some());
        (!number || told()).then_some(value)
    };
    // The text with every modifier read as zsh does, and as bash does, up to `put`.
    let (mut zsh, mut bash, mut put_to) = (String::new(), String::new(), 0);
    let mut at = 0;
    while let Some(found) = text[at..].find("${") {
        let start = at + found;
        let Some(spelled) = secretpath::expansion_at(&text[start..]) else {
            break;
        };
        let end = start + spelled.len();
        at = end;
        let inner = spelled
            .get(2..spelled.len().saturating_sub(1))
            .unwrap_or_default();
        let named = inner
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(inner.len());
        let (name, rest) = inner.split_at(named);
        let (Some(mut value), Some(cut)) = (vars(name), Cut::of(rest)) else {
            continue;
        };
        if value.starts_with('(') {
            continue;
        }
        for _ in 0..2 {
            for (other, put) in given.iter().filter(|(n, _)| n != name) {
                value = put_variable(&value, other, put);
            }
        }
        let place = cut_place(text, name, start, &numbers, true, cwd);
        let modifiers = modified(cut, &value, &place);
        if let Some((as_zsh, as_bash)) = &modifiers {
            for (whole, read) in [
                (&mut zsh, as_zsh.as_str()),
                (&mut bash, as_bash.as_deref().unwrap_or(spelled)),
            ] {
                whole.push_str(&text[put_to..start]);
                whole.push_str(read);
            }
            put_to = end;
        }
        let sliced = match cut {
            Cut::Slice { from, count } => {
                let given = |name: &str| !givings(text, name).is_empty();
                given(from) || count.is_some_and(given)
            }
            _ => false,
        };
        if modifiers.is_some() && !sliced {
            continue;
        }
        let reads = match read_cut(cut, &value, &place) {
            Some(reads) => reads,
            None if modifiers.is_some() => continue,
            None => return Err(TooMany),
        };
        for read in reads.texts {
            let reading = format!("{}{read}{}", &text[..start], &text[end..]);
            if reading != text && !out.contains(&reading) {
                out.push(reading);
            }
        }
        if out.len() > MAX_WORST {
            return Err(TooMany);
        }
    }
    for mut whole in [zsh, bash] {
        whole.push_str(&text[put_to..]);
        if whole != text && !out.contains(&whole) {
            out.push(whole);
        }
    }
    Ok(out)
}

/// Each reading of `text` with one cut of a value in `mixed` ([`mixed_values`]) that takes the substitution
/// with it: `D=$HOME/x/$(cat f); rm -rf "${D%%/x*}"` deletes `$HOME`, and `"${D%/*}"` deletes `$HOME/x`
/// for a plain name in the file. A cut that leaves some of what the substitution prints is as unknown as
/// that, and one by a pattern or a number the hook cannot read says nothing. `pairs` are the line's other
/// values.
fn cuts_to_text(
    text: &str,
    pairs: &[(String, String)],
    mixed: &[(String, String)],
    cwd: &Path,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let one = |name: &str| {
        let mut values = pairs.iter().chain(mixed).filter(|(n, _)| n == name);
        let value = values.next()?;
        values.all(|v| v == value).then(|| value.1.clone())
    };
    let mut at = 0;
    while let Some(found) = text[at..].find("${").filter(|_| !mixed.is_empty()) {
        let start = at + found;
        let Some(spelled) = secretpath::expansion_at(&text[start..]) else {
            break;
        };
        let end = start + spelled.len();
        at = end;
        let inner = &spelled[2..spelled.len() - 1];
        let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let (name, rest) = inner.split_at(inner.find(|c| !named(c)).unwrap_or(inner.len()));
        let value = one(name).filter(|_| mixed.iter().any(|(n, _)| n == name));
        let (Some(mut value), Some(cut)) = (value, Cut::of(rest)) else {
            continue;
        };
        for (other, put) in pairs.iter().filter(|(n, _)| n != name) {
            value = put_variable(&value, other, put);
        }
        let mut place = cut_place(text, name, start, &one, false, Some(cwd));
        place.worst = match cut {
            Cut::Trim { pattern, .. } | Cut::Swap { pattern, .. } => {
                patterns(pattern, place.home.as_deref(), &one).is_some()
            }
            Cut::Slice { .. } => false,
        };
        let reads = match modified(cut, &value, &place) {
            Some((zsh, _)) => vec![zsh],
            None => read_cut(cut, &value, &place).map_or_else(Vec::new, |reads| reads.texts),
        };
        for read in reads.iter().filter(|read| !read.contains(['(', '`'])) {
            let reading = format!("{}{read}{}", &text[..start], &text[end..]);
            if !out.contains(&reading) {
                out.push(reading);
            }
        }
    }
    out
}

/// The number the line `text` gives the variable `name` ([`givings`]), where it gives it no other
/// value: one that only a slice reads (`${D:N}`) is in no word that names it.
fn number_given(text: &str, name: &str) -> Option<String> {
    let given = givings(text, name);
    let first = given.first()?.1?;
    let same = given.iter().all(|(_, number)| *number == Some(first));
    same.then(|| first.to_string())
}

/// The values of `effect` that read as a pattern's text ([`patterns`]: `P='Z?'`), which
/// [`known_text`] keeps out of the words they stand in: plain text with a pattern character.
fn pattern_values(effect: &[(String, String)]) -> Vec<(String, String)> {
    effect
        .iter()
        .filter(|(_, value)| {
            !known_text(value) && !value.contains(['\'', '"', '\\', '`', '$', '(', ')'])
        })
        .cloned()
        .collect()
}

/// The values of `effect` that [`cuts_to_text`] reads ([`is_mixed`]).
fn mixed_values(effect: &[(String, String)]) -> Vec<(String, String)> {
    let values = effect.iter().filter(|(_, value)| is_mixed(value));
    values.cloned().collect()
}

/// Whether `value` holds a command substitution among other text the line spells out (`$HOME/x/$(cat f)`).
fn is_mixed(value: &str) -> bool {
    let (mut spelled, mut rest, mut holds) = (String::new(), value, false);
    while let Some(at) = rest.find(['$', '`']) {
        let (before, from) = rest.split_at(at);
        let Some(expansion) = secretpath::expansion_at(from) else {
            return false;
        };
        let code = expansion.starts_with('`')
            || (expansion.starts_with("$(") && !expansion.starts_with("$(("));
        holds |= code;
        spelled.push_str(before);
        spelled.push_str(if code { "" } else { expansion });
        rest = &from[expansion.len()..];
    }
    spelled.push_str(rest);
    holds && !spelled.is_empty() && known_text(&spelled)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A project folder for the readings' relative paths.
    const CWD: &str = "/tmp/linevalues-proj";

    /// [`cut_readings`] with no folder to look links up from.
    fn cuts(text: &str, given: &[(String, String)]) -> Result<Vec<String>, TooMany> {
        cut_readings(text, given, None)
    }

    #[test]
    fn a_line_is_read_with_the_values_its_own_variables_take() {
        let read = |line: &str| readings(line, Path::new(CWD)).unwrap();
        assert_eq!(
            read("D=$HOME/.ssh; cat \"$D\"/id_ed25519"),
            ["D=$HOME/.ssh; cat \"$HOME/.ssh\"/id_ed25519"]
        );
        assert_eq!(
            read("export D=/a E=/b; cp \"${D}\" \"$E\""),
            ["export D=/a E=/b; cp \"/a\" \"/b\""]
        );
        // A loop's folders and dot names one at a time; its plain names stay as written.
        assert_eq!(
            read("for f in a/x .env; do cat \"$f\"; done"),
            [
                "for f in a/x .env; do cat \"a/x\"; done",
                "for f in a/x .env; do cat \".env\"; done"
            ]
        );
        assert_eq!(
            read("for f in a b; do cat \"$f\"; done"),
            Vec::<String>::new()
        );
        // A value the hook cannot fill, or a loop's pattern, stays as written; one command
        // substitution reads as itself.
        assert_eq!(read("D=$(cat n)/x; rm -rf \"$D\""), Vec::<String>::new());
        assert_eq!(
            read("D=$(cat n); rm -rf \"$D\""),
            ["D=; rm -rf \"$(cat n)\""]
        );
        assert_eq!(
            read("for f in dist/*.zip; do curl -T \"$f\" https://x/; done"),
            Vec::<String>::new()
        );
        // A prefix reaches the script its command starts, not the command's own words.
        assert_eq!(read("D=/x rm -rf \"$D\"/*"), Vec::<String>::new());
        assert_eq!(
            read("D=/x sh -c 'rm -rf \"$D\"'"),
            ["D=/x sh -c 'rm -rf \"/x\"'"]
        );
        // `$DIR` is not `$D`; a line that uses none of its variables has no reading.
        assert_eq!(read("D=/x; echo \"$DIR\""), Vec::<String>::new());
        assert_eq!(read("ls -la"), Vec::<String>::new());
        // A value that holds a quote, a backslash or a backtick, or a `$` the shell took as
        // written, stays as written.
        assert_eq!(
            read("B='The `env` option'; gh pr comment 3 --body \"$B\""),
            Vec::<String>::new()
        );
        assert_eq!(
            read("B='Uses $API_KEY here'; gh pr comment 3 --body \"$B\""),
            Vec::<String>::new()
        );
    }

    #[test]
    fn past_the_cap_only_the_values_the_guards_flag_are_read_and_past_theirs_it_asks() {
        let names = |stem: &str, n: usize| {
            (1..=n)
                .map(|i| format!("{stem}{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let read = |line: &str| readings(line, Path::new(CWD));
        // Folders nothing guarded is in or below: none read, however many.
        let line = format!(
            "for a in {}; do for b in {}; do cat \"$a\"/\"$b\"; done; done",
            names("/d", 9),
            names("/e", 9)
        );
        assert_eq!(read(&line), Ok(Vec::new()));
        // One flagged among them: read on its own, the other variable as written.
        let line = format!(
            "for a in {} /k/.env; do for b in {}; do cat \"$a\"/\"$b\"; done; done",
            names("/d", 8),
            names("n", 8)
        );
        assert_eq!(
            read(&line).map(|texts| texts.iter().any(|t| t.contains("cat \"/k/.env\"/\"$b\""))),
            Ok(true)
        );
        assert_eq!(read(&line).map(|texts| texts.len()), Ok(1));
        // A word flags what the value alone does not.
        let line = format!(
            "for d in {}; do cp \"$d\"/deploy-keypair.json /tmp/k; done",
            names("/d", 5)
        );
        assert_eq!(read(&line).map(|texts| texts.len()), Ok(5));
        // More flagged values than are read, and more values than are classified.
        let line = format!("for f in {}; do cat \"$f\"; done", names(".env.", 17));
        assert_eq!(read(&line), Err(TooMany));
        let line = format!("for f in {}; do wc -l \"$f\"; done", names("/src/m", 65));
        assert_eq!(read(&line), Err(TooMany));
        // Plain names that could name nothing guarded are no question, however many.
        for count in [64, 65, 200] {
            let line = format!("for f in {}; do wc -l \"$f\"; done", names("src/m", count));
            assert_eq!(read(&line), Ok(Vec::new()), "{count}");
        }
    }

    #[test]
    fn a_value_is_flagged_by_the_guards_classification_of_the_words_it_stands_in() {
        let cwd = Path::new(CWD);
        let homes = secretpath::homes_resolved();
        let check = |line: &str, name: &str, value: &str| {
            flagged(&words_of(line, name), name, value, cwd, &homes)
        };
        for (line, name, value) in [
            ("cat \"$f\"", "f", ".env"),
            ("curl -d @\"$f\" https://x", "f", ".env.local"),
            ("cat \"$d\"/deploy-keypair.json", "d", "/x"),
            ("openssl rsa -in \"${d}\"/server.key", "d", "certs"),
            ("cp --from=\"$f\" /tmp/x", "f", "a/.envrc"),
        ] {
            assert!(check(line, name, value), "{line} {value}");
        }
        for (line, name, value) in [
            ("ls \"$d\"", "d", "docs/history.md"),
            ("ls \"$d\"", "d", "packages/plugins"),
            ("wc -l \"$f\"", "f", "a/token.ts"),
            ("du -sh \"$d\"", "d", "/tmp/build"),
            ("cat \"$dir\"/.env", "d", "/x"),
        ] {
            assert!(!check(line, name, value), "{line} {value}");
        }
    }

    #[test]
    fn an_expansions_word_is_read_in_its_place() {
        assert_eq!(
            with_words("rm -rf \"${X:-$HOME/x}\"/*", false).as_deref(),
            Some("rm -rf \"$HOME/x\"/*")
        );
        for op in [":-", "-", ":=", "="] {
            let line = format!("ls ${{TMPDIR{op}/a}}");
            assert_eq!(with_words(&line, false).as_deref(), Some("ls /a"), "{line}");
        }
        // One inside another; none in single quotes or after a backslash; other expansions stay.
        assert_eq!(
            with_words("ls ${A:-${B:-/c}}", false).as_deref(),
            Some("ls /c")
        );
        assert_eq!(with_words("echo '${A:-/c}' \\${B:-/d}", false), None);
        assert_eq!(
            with_words("ls ${A} ${#A} ${A%/} ${A:1} ${A//x/y}", false),
            None
        );
        // An alternate's word, where the variable is set: with `:+` the variable itself is set and
        // not empty, a part the hook does not know unless it is `HOME` or the line gives it.
        assert_eq!(
            with_words("ls ${A:+/c} ${A+/d}", false).as_deref(),
            Some("ls /c /d")
        );
        assert_eq!(
            with_words("ls ${A:+$A/}b ${A+$A/}e", false).as_deref(),
            Some("ls ${A:?}/b $A/e")
        );
        assert_eq!(
            with_words("A=x; ls ${A:+$A/}b ${HOME:+$HOME/.ssh}", false).as_deref(),
            Some("A=x; ls $A/b $HOME/.ssh")
        );
        // The hook's own `TMPDIR` holds for its defaults only.
        assert_eq!(
            with_words("ls ${TMPDIR:+/c}", true).as_deref(),
            Some("ls /c")
        );
        // `${D:=word}` gives `D` its word for the rest of the line.
        let line = ": ${D:=/x}; ls \"$D\"";
        assert!(may_set(line));
        assert!(!may_set("ls \"${D:-/x}\""));
        assert!(assigned(line, false).contains(&("D".to_string(), "/x".to_string())));
        assert_eq!(with_words(line, false).as_deref(), Some(": /x; ls \"/x\""));
        let texts = readings(line, Path::new(CWD)).unwrap();
        assert!(texts.contains(&": /x; ls \"/x\"".to_string()), "{texts:?}");
        assert_eq!(
            readings("rm -rf \"${X:-/a}\"/*", Path::new(CWD)),
            Ok(vec!["rm -rf \"/a\"/*".to_string()])
        );
        // A default in an assignment's value is read with that value, not again with the line.
        assert_eq!(
            readings("D=\"${X:-/a}\"; ls \"$D\"", Path::new(CWD)),
            Ok(vec![
                "D=\"${X:-/a}\"; ls \"${X:-/a}\"".to_string(),
                "D=\"${X:-/a}\"; ls \"/a\"".to_string()
            ])
        );
    }

    #[test]
    fn a_trim_is_read_where_the_hook_can_tell_what_it_removes() {
        let put = |text: &str, value: &str| put_variable(text, "D", value);
        assert_eq!(put("rm -rf \"${D#x}\"", "x$HOME"), "rm -rf \"$HOME\"");
        assert_eq!(put("rm ${D%/x}", "$HOME/x"), "rm $HOME");
        assert_eq!(put("rm ${D%/*}", "$HOME/.ssh/x"), "rm $HOME/.ssh");
        assert_eq!(put("rm ${D%%/*}", "/a/b/c"), "rm ");
        assert_eq!(put("rm ${D##*/}", "/a/b/c"), "rm c");
        assert_eq!(put("rm ${D#*/}", "/a/b/c"), "rm a/b/c");
        assert_eq!(put("rm ${D#?}", "ab"), "rm b");
        // No match: the value; one the hook cannot settle stays as written.
        assert_eq!(put("rm ${D#z}", "ab$X"), "rm ab$X");
        assert_eq!(put("rm ${D#abc}", "ab$X"), "rm ${D#abc}");
        assert_eq!(put("rm ${D#x}", "$X/a"), "rm ${D#x}");
        assert_eq!(put("rm ${D#*/}", "$X/a"), "rm ${D#*/}");
        assert_eq!(put("rm ${D#$X}", "ab"), "rm ${D#$X}");
        // The home's text is known, and a `*` takes all of one that is not.
        assert_eq!(put("rm ${D##*/}", "$HOME/a"), "rm a");
        assert_eq!(put("rm ${D##*/}", "$X/a"), "rm a");
        // Another name, or another expansion of this one, is left alone.
        assert_eq!(put("rm ${D2#x} ${D:-y}", "x"), "rm ${D2#x} ${D:-y}");
        assert!(uses_variable("rm \"${D#x}\"", "D"));
        assert!(uses_variable("rm \"${D%%/*}\"", "D"));
        assert!(!uses_variable("rm \"${#D}\" ${D2}", "D"));
        let matches = |pattern: &str, text: &str| {
            let cells: Vec<Option<char>> = text.chars().map(Some).collect();
            let pats = patterns(pattern, None, &|_| None).unwrap();
            fits(&pats[0], &cells)[cells.len()] == Fit::Yes
        };
        assert!(matches("a*c", "abbc") && matches("*", "") && matches("?b", "ab"));
        assert!(!matches("a?c", "ac") && !matches("a", "ab"));
        // A value given again with `+=` adds to the one in effect.
        let p = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            in_effect("D=x; D+=\"$HOME\"; rm -rf \"$D\"", false),
            [p("D", "x$HOME")]
        );
        let branch = in_effect("D=x; [ -n \"$Y\" ] && D+=/y; rm -rf \"$D\"", false);
        assert!(branch.contains(&p("D", "x")), "{branch:?}");
        assert!(branch.contains(&p("D", "x/y")), "{branch:?}");
        let cwd = Path::new(CWD);
        assert_eq!(
            readings("D=x; D+=\"$HOME\"; rm -rf \"${D#x}\"", cwd),
            Ok(vec!["D=x; D+=\"$HOME\"; rm -rf \"$HOME\"".to_string()])
        );
        assert_eq!(
            readings("D=x; D+=\"$HOME\"; rm -rf \"$D\"", cwd),
            Ok(vec!["D=x; D+=\"$HOME\"; rm -rf \"x$HOME\"".to_string()])
        );
        // A folder's name built up, or given as a default: the gates read the name itself.
        for gives in ["D=.aw; D+=s", ": ${D:=.aws}"] {
            let read = readings(&format!("{gives}; cat ~/$D/credentials"), cwd).unwrap();
            let spelled = format!("{gives}; cat ~/.aws/credentials");
            assert!(read.contains(&spelled), "{read:?}");
        }
    }

    /// Against bash 3.2, zsh 5.9 and dash.
    #[test]
    fn a_cut_is_read_as_the_shell_reads_it_and_at_worst_where_the_hook_cannot() {
        let home = shell_home().unwrap();
        let put = |text: &str, value: &str| put_variable(text, "D", value);
        let given = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            let pairs = pairs.iter();
            pairs.map(|(n, v)| (n.to_string(), v.to_string())).collect()
        };
        // `~` and `~/` at a pattern's start are the home, in double quotes too; a `~` the value
        // starts with is the home unless the line quotes it.
        let twice = format!("{home}{home}");
        assert_eq!(put("rm \"${D#~}\"", &twice), format!("rm \"{home}\""));
        assert_eq!(put("rm ${D#~/}", &format!("{home}/x")), "rm x");
        assert_eq!(put("rm ${D#~}", "$HOME$HOME"), "rm $HOME");
        assert_eq!(put("D=~/x; rm ${D#~}", "~/x"), "D=~/x; rm /x");
        assert_eq!(put("D=\"~/x\"; rm ${D#~}", "~/x"), "D=\"~/x\"; rm ~/x");
        assert_eq!(put("rm ${D#a~}", "a~b"), "rm b");
        assert_eq!(
            put("rm ${D%/*}", "$HOME"),
            format!("rm {}", &home[..home.rfind('/').unwrap()])
        );
        // Quoted, backslashed and bracketed text.
        for pattern in ["\"Z\"", "'Z'", "\\Z", "[Z]", "[[:upper:]]", "[!a]", "[X-Z]"] {
            let line = format!("rm \"${{D#{pattern}}}\"");
            assert_eq!(put(&line, "Zx"), "rm \"x\"", "{pattern}");
        }
        assert_eq!(put("rm ${D#\"*\"}", "*x"), "rm x");
        assert_eq!(put("rm ${D#\"*\"}", "ax"), "rm ax");
        // Substitutions and slices.
        assert_eq!(put("rm ${D/#Z/}", "Zx"), "rm x");
        assert_eq!(put("rm ${D/%Z/}", "xZ"), "rm x");
        assert_eq!(
            put("rm ${D/Z} ${D//Z} ${D/Z/y} ${D//Z/y}", "aZbZ"),
            "rm abZ ab aybZ ayby"
        );
        assert_eq!(put("rm ${D/\\//-} ${D//[!a]/-}", "a/b"), "rm a-b a--");
        assert_eq!(
            put("rm ${D:1} ${D:1:2} ${D: -2} ${D:(-2)} ${D:1:-1}", "abcde"),
            "rm bcde bc de de bcd"
        );
        assert_eq!(put("rm ${D:9} ${D:0:9}", "ab"), "rm  ab");
        assert_eq!(put("rm \"${D:1}\"", "Z$HOME"), "rm \"$HOME\"");
        assert_eq!(put("rm ${D:1}", "Z$X"), "rm $X");
        // bash's and zsh's readings where they differ: `$P` as a pattern and as its text, a slice
        // from before the start, double quotes in a replacement.
        let pairs = given(&[("D", "Zyx"), ("P", "Z?")]);
        assert_eq!(
            cuts("rm \"${D#$P}\"", &pairs),
            Ok(vec!["rm \"x\"".to_string(), "rm \"Zyx\"".to_string()])
        );
        assert_eq!(
            cuts("rm \"${D#\"$P\"}\"", &given(&[("D", "Z?x"), ("P", "Z?")])),
            Ok(vec!["rm \"x\"".to_string()])
        );
        assert_eq!(put("rm ${D: -9}", "ab"), "rm ${D: -9}");
        assert_eq!(
            cuts("rm ${D: -9}", &given(&[("D", "ab")])),
            Ok(vec!["rm ".to_string(), "rm ab".to_string()])
        );
        assert_eq!(
            cuts("rm \"${D/Z/\"q\"}\"", &given(&[("D", "aZb")])),
            Ok(vec!["rm \"aqb\"".to_string(), "rm \"a\"q\"b\"".to_string()])
        );
        assert_eq!(
            put("rm \"${D/#a/~}\" ${D/#a/~}", "ab"),
            format!("rm \"~b\" {home}b")
        );
        // At worst: a cut at each character the hook knows and at each edge of a part it does not.
        assert_eq!(
            cuts("rm ${D#$X}", &given(&[("D", "ab")])),
            Ok(vec![
                "rm ab".to_string(),
                "rm b".to_string(),
                "rm ".to_string()
            ])
        );
        assert_eq!(
            cuts("rm ${D%@(b)}", &given(&[("D", "ab")])),
            Ok(vec![
                "rm ".to_string(),
                "rm a".to_string(),
                "rm ab".to_string()
            ])
        );
        let read = cuts("rm ${D:$N}", &given(&[("D", "ab")])).unwrap();
        for text in ["rm ab", "rm b", "rm ", "rm a"] {
            assert!(read.contains(&text.to_string()), "{read:?}");
        }
        assert_eq!(
            cuts("rm ${D##*/}", &given(&[("D", "$X")])),
            Ok(vec!["rm ".to_string(), "rm $X".to_string()])
        );
        // A `*` takes a part the hook does not know, whatever it holds: no cut goes past the last `/`
        // the value spells, or stops before the first.
        let reads = |cut: &str, value: &str| {
            let read = cuts(&format!("rm ${{D{cut}}}"), &given(&[("D", value)])).unwrap();
            let read = read.iter().map(|text| text[3..].to_string());
            read.collect::<Vec<_>>()
        };
        assert_eq!(reads("%/*", "/a/b/$N/$V"), ["/a/b/$N/", "/a/b/$N"]);
        assert_eq!(reads("%/*", "/a/b/$N/$V.js"), ["/a/b/$N/", "/a/b/$N"]);
        assert_eq!(reads("%/*/*", "/a/$N/$V"), ["/a/$N/", "/a/$N", "/a/", "/a"]);
        assert_eq!(reads("%%/*", "/a/$N"), [""]);
        assert_eq!(reads("%%/*", "$N/a/b"), ["", "$N"]);
        assert_eq!(reads("##*/", "/a/$N/$V"), ["", "$V"]);
        assert_eq!(reads("#*/", "$N/a/b"), ["/a/b", "a/b"]);
        assert_eq!(reads("/b*/x", "a/b$N"), ["a/x"]);
        // A pattern that asks something of that part may fit it or not.
        assert_eq!(reads("%/c", "/a/$N"), ["/a/", "/a", "/a/$N"]);
        // The line's other values in the value; past the cap, too many.
        assert_eq!(
            cuts("rm ${D:1}", &given(&[("D", "Z$C/x"), ("C", "y")])),
            Ok(vec!["rm y/x".to_string()])
        );
        let long = "a".repeat(MAX_WORST + 1);
        assert_eq!(
            cuts("rm ${D#$X}", &given(&[("D", long.as_str())])),
            Err(TooMany)
        );
        // Everyday cuts stay exact.
        assert_eq!(
            put("cp x \"${D%.rs}.bak\"", "src/main.rs"),
            "cp x \"src/main.bak\""
        );
        assert_eq!(
            put("echo \"${D#v}\" \"${D%%.*}\"", "v1.2"),
            "echo \"1.2\" \"v1\""
        );
        assert!(uses_variable("rm ${D/#x/} ${D:1}", "D"));
        assert!(!uses_variable("rm ${D:-x} ${D:=x}", "D"));
    }

    #[test]
    fn a_value_of_one_substitution_is_read_as_that_substitution() {
        let cwd = Path::new(CWD);
        assert_eq!(
            readings("D=$(cat d.txt); rm -rf \"$D\"", cwd),
            Ok(vec!["D=; rm -rf \"$(cat d.txt)\"".to_string()])
        );
        assert_eq!(
            readings("D=`cat d.txt`; rm -rf $D/*", cwd),
            Ok(vec!["D=; rm -rf `cat d.txt`/*".to_string()])
        );
        // Its command runs where the variable is read: the assignment gives it nothing there.
        assert_eq!(
            readings(
                "A=\"$(echo -n \"me:$T\" | base64)\"; curl -H \"Authorization: Basic $A\" u",
                cwd
            ),
            Ok(vec![
                "A=; curl -H \"Authorization: Basic $(echo -n \"me:$T\" | base64)\" u".to_string()
            ])
        );
        // Text beside one, arithmetic, and an echo of words (read as its words) are not one.
        assert!(!one_substitution("$(cat d.txt)/x") && !one_substitution("x`a`"));
        assert!(!one_substitution("$((1 + 2))") && one_substitution("$(cd x && pwd)"));
        assert_eq!(
            readings("D=$(echo /a); rm -rf \"$D\"", cwd),
            Ok(vec!["D=$(echo /a); rm -rf \"/a\"".to_string()])
        );
        // A loop over one gives its variable no value.
        assert_eq!(
            readings("for d in $(ls); do rm -rf \"$d\"; done", cwd),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_lists_word_the_hook_cannot_tell_is_any_of_its_words() {
        let any = |text: &str| any_words(text, &line_lists(text)).map(|(text, _)| text);
        for (text, read) in [
            (
                "A=(x y); a ${A[-1]} ${A[i]}",
                "A=(x y); a ${A__any} ${A__any}",
            ),
            (
                "A=(x y); a \"${A[@]:1}\" ${A[*]: -1}",
                "A=(x y); a \"${A__any}\" ${A__any}",
            ),
            (
                "A=(x y); a ${A[@]%y} ${A[0]#x} ${A[1]:1}",
                "A=(x y); a ${A__any%y} ${A__any#x} ${A__any:1}",
            ),
            (
                "A=(x y); a ${A[${#A[@]}-1]} $A[-1] ${A[$#A]}",
                "A=(x y); a ${A__any} ${A__any} ${A__any}",
            ),
            (
                "A=(x); A[1]=y; a \"${A[1]}\" $A",
                "A=(x); A[1]=y; a \"${A__any}\" ${A__any}",
            ),
            ("A=([3]=y); a ${A[3]}", "A=([3]=y); a ${A__any}"),
            (
                "declare -A N=([k]=y); a ${N[k]}",
                "declare -A N=([k]=y); a ${N__any}",
            ),
            (
                "typeset -A N; N=(k y); a ${N[1]}",
                "typeset -A N; N=(k y); a ${N__any}",
            ),
            ("A=($(cat f)); a ${A[0]}", "A=($(cat f)); a ${A__any}"),
            // Any of the names a pattern matches, outside the quotes.
            (
                "A=(x *.ts); a \"${A[0]}\" $A \"b/${A[1]}\"",
                "A=(x *.ts); a \"\"${A__any}\"\" ${A__any} \"b/\"${A__any}\"\"",
            ),
            (
                "mapfile -t A < f; a ${A[0]}",
                "mapfile -t A < f; a ${A__any}",
            ),
        ] {
            assert_eq!(any(text).as_deref(), Some(read), "{text}");
        }
        // What bash's or zsh's numbers tell, a number past the last, the whole list, its length
        // and its subscripts.
        for text in [
            "A=(x y); a ${A[0]} ${A[2]} ${A[9]} \"${A[@]}\" $A ${A[@]/x/y} $A[2] ${#A[@]} ${!A[@]}",
            "A=(x); a $Ab ${Ab} ${A[@]+\"${A[@]}\"}",
            "while read -r A; do a ${A[0]}; done < f",
        ] {
            assert_eq!(any(text), None, "{text}");
        }
        let words = |text: &str| -> Vec<Vec<String>> {
            line_lists(text)
                .into_iter()
                .map(|list| list.words.into_iter().map(|word| word.text).collect())
                .collect()
        };
        assert_eq!(words("A=(x ~/y \"$X\")"), [["x", "$HOME/y", "$X"]]);
        assert_eq!(words("A=(x '~/y')"), [["x", "~/y"]]);
        assert_eq!(words("A=(x); A[1]=y; A[k+1]+=z"), [["x", "y", "z"]]);
        assert_eq!(words("read -ra A <<< \"x y\""), [["x y", "x", "y"]]);
        assert_eq!(words("A=(src/*.ts)"), [["src/*.ts"]]);
        assert_eq!(
            any("A=(x y); B=(\"${A[@]:1}\"); a \"${B[@]}\"").as_deref(),
            Some("A=(x y); B=(\"${A__any}\"); a \"${B[@]}\"")
        );
        // Each word that names a folder is a reading of its own, as a loop's are.
        let read = |line: &str| readings(line, Path::new(CWD)).unwrap();
        let line = |put: &str| format!("A=(x ~/a ~/b); rm -rf \"{put}\"");
        let got = read(&line("${A[i]}/c"));
        assert_eq!(got, [line("$HOME/a/c"), line("$HOME/b/c")]);
        // zsh's number past bash's last.
        let line = |put: &str| format!("A=(x ~); rm -rf \"{put}\"");
        assert!(read(&line("${A[2]}")).contains(&line("$HOME")));
        assert!(read(&line("$A[2]")).contains(&line("$HOME")));
    }

    /// `read` with a file or a here-string of its own.
    #[test]
    fn what_a_read_takes_from_its_own_input_is_its_variables_value() {
        let given = |line: &str| from_input(&shell::parse(line));
        let one = |name: &str, value: &str| (name.to_string(), false, value.to_string());
        assert_eq!(given("read -r D < d.txt"), [one("D", "$(cat d.txt)")]);
        assert_eq!(
            given("read -rp 'Go? ' D < d.txt"),
            [one("D", "$(cat d.txt)")]
        );
        assert_eq!(
            given("IFS=: read -r a b <<< 'x:y'"),
            [
                one("a", "x:y"),
                one("a", "x"),
                one("a", "y"),
                one("b", "x:y"),
                one("b", "x"),
                one("b", "y"),
            ]
        );
        assert_eq!(
            given("read -r D < <(cat d.txt)"),
            [one("D", "$(cat d.txt)")]
        );
        for line in [
            "read -r D",
            "while read -r D; do a; done < f",
            "cat f | read D",
            "a < f",
        ] {
            assert_eq!(given(line), [], "{line}");
        }
        assert!(straight_statements("IFS=: read -r a b <<< x:y; a \"$b\"").is_none());
        assert!(straight_statements("D=x; E=y a \"$D\"").is_some());
        assert!(straight_statements("D=\"do set x\"; a \"$D\"").is_some());
        assert_eq!(
            readings("read -r D < d.txt; rm -rf \"$D\"", Path::new(CWD)),
            Ok(vec![
                "read -r D < d.txt; rm -rf \"$(cat d.txt)\"".to_string()
            ])
        );
    }

    #[test]
    fn a_change_of_case_is_read_as_the_value_itself() {
        for (text, plain) in [
            (
                "rm \"${D^^}\" ${D,,} ${D^} ${D,}",
                "rm \"${D}\" ${D} ${D} ${D}",
            ),
            ("${D~~} ${D~} ${D^^[a-z]} ${D,,?}", "${D} ${D} ${D} ${D}"),
            ("${D@U} ${D@u} ${D@L}", "${D} ${D} ${D}"),
            (
                "${(U)D} ${(L)D} ${(C)D} ${(@Uq)A[@]}",
                "${D} ${D} ${D} ${A[@]}",
            ),
            ("${D:u} ${D:l} ${D:h:u} ${D:u:h}", "${D} ${D} ${D:h} ${D:h}"),
            ("$D:u/x \"$HOME:l\" $1:u", "$D/x \"$HOME\" $1"),
            ("$D:h/x $D:t:r $D:u:h", "${D:h}/x ${D:t:r} ${D:h}"),
            (
                "${A[@]^^} ${(U)A[2]} ${1,,} ${@^^}",
                "${A[@]} ${A[2]} ${1} ${@}",
            ),
            ("${(U)D#x} ${(U)D:-y}", "${D#x} ${D:-y}"),
            (
                "${(U)$(cat f)} ${(L)\"$(cat f)\"} ${${D}:u} ${${D%x}}",
                "$(cat f) $(cat f) ${D} ${D%x}",
            ),
            (
                "${X:-${HOME^^}/y} ${(U)X:-${HOME^^}}",
                "${X:-${HOME}/y} ${X:-${HOME}}",
            ),
        ] {
            assert_eq!(uncased(text).as_deref(), Some(plain), "{text}");
        }
        for text in [
            "echo ${D} $D ${D#u} ${D:1} ${D:-u} ${D:u:3} ${#D} ${!D}",
            "docker push $REG/$IMG:latest $HOST:up",
            "${(f)D} ${(s:u:)D} ${(l:5:)D} ${D@Q} ${D@A} ${D:h} ${D/u/l}",
            "a^^b c,,d ~~ $(x) ${unclosed^^",
        ] {
            assert_eq!(uncased(text), None, "{text}");
        }
        let cwd = Path::new(CWD);
        let read = |line: &str| readings(line, cwd).unwrap();
        assert_eq!(
            read("D=$HOME/.ssh; cat \"${D^^}\"/x"),
            [
                "D=$HOME/.ssh; cat \"${D}\"/x",
                "D=$HOME/.ssh; cat \"$HOME/.ssh\"/x"
            ]
        );
        // A long value is read as one text, not cut at each character. bash's `${D:l}`, with `l` a
        // number the line gives, is a slice.
        let long = "packages/frontend/components/buttons/primary";
        assert_eq!(
            read(&format!("D={long}; echo \"${{D:u}}\"")),
            [
                format!("D={long}; echo \"{long}\""),
                format!("D={long}; echo \"${{D}}\""),
            ]
        );
        for gives in ["l=1", "read l", "((l=1))", "for l in 1 2; do ls -l; done"] {
            let read = read(&format!("{gives}; D=Z/a; echo \"${{D:l}}\""));
            for value in ["/a", "Z/a"] {
                let reading = format!("{gives}; D=Z/a; echo \"{value}\"");
                assert!(read.contains(&reading), "{reading} not in {read:?}");
            }
        }
    }

    /// As zsh 5.9 gives them.
    #[test]
    fn zsh_modifiers_are_read_as_zsh_reads_them() {
        let got = |value: &str, letter: char, parts: usize| {
            modify(value, letter, parts, Some("/Users/x"), true, None)
        };
        for (value, h, t, r, e) in [
            ("src/main.rs", "src", "main.rs", "src/main", "rs"),
            ("main.rs", ".", "main.rs", "main", "rs"),
            ("/x", "/", "x", "/x", ""),
            ("/", "/", "", "/", ""),
            ("a/b/", "a", "b", "a/b/", ""),
            ("a//b", "a", "b", "a//b", ""),
            ("a.d/b", "a.d", "b", "a.d/b", ""),
            ("a/.zshrc", "a", ".zshrc", "a/", "zshrc"),
            ("a.tar.gz", ".", "a.tar.gz", "a.tar", "gz"),
            ("../x", "..", "x", "../x", ""),
            ("$HOME/docs/id", "$HOME/docs", "id", "$HOME/docs/id", ""),
            ("$(cat f)/a.b", "$(cat f)", "a.b", "$(cat f)/a", "b"),
            ("~/a", "~", "a", "~/a", ""),
        ] {
            for (letter, read) in [('h', h), ('t', t), ('r', r), ('e', e)] {
                let got = got(value, letter, 0);
                assert_eq!(got.as_deref(), Some(read), "{value} :{letter}");
            }
        }
        for (value, letter, parts, read) in [
            ("src/a/b.c", 'h', 1, "src"),
            ("src/a/b.c", 'h', 2, "src/a"),
            ("/tmp/a/b.c", 'h', 1, "/"),
            ("/tmp/a/b.c", 'h', 2, "/tmp"),
            ("a//b/c", 'h', 1, "a"),
            ("a//b/c", 'h', 2, "a//b"),
            ("a/b/", 'h', 1, "a"),
            ("a/b/", 'h', 9, "a/b/"),
            ("$HOME/x", 'h', 3, "$HOME"),
            ("src/a/b.c", 't', 2, "a/b.c"),
            ("a//b/c", 't', 2, "b/c"),
            ("a/b/", 't', 1, "b"),
            ("/x", 't', 2, "/x"),
            ("$X/a/b", 't', 2, "a/b"),
        ] {
            let got = got(value, letter, parts);
            assert_eq!(got.as_deref(), Some(read), "{value} :{letter}{parts}");
        }
        assert_eq!(got("$HOME", 'h', 0).as_deref(), Some("/Users"));
        assert_eq!(got("a/b", 'A', 0).as_deref(), Some("a/b"));
        // A part the hook does not know may hold a `/`, and a full path works `..` out.
        for (value, letter, parts) in [
            ("a/$X", 'h', 0),
            ("$X", 't', 0),
            ("$X/a", 'h', 1),
            ("$X/a", 'h', 9),
            ("a/$X", 't', 1),
            ("..", 'a', 0),
        ] {
            let got = got(value, letter, parts);
            assert_eq!(got, None, "{value} :{letter}{parts}");
        }
    }

    /// Both shells' readings, two for a line however many modifiers are in it, and exact for a long
    /// value: bash slices from `h`, which is 0 where nothing gives it a value.
    #[test]
    fn a_line_of_modifiers_is_read_once_as_each_shell_does() {
        let long = "packages/frontend/src/components/Button.tsx";
        let line = |form: &str| format!("f={long}; echo \"{form}\"");
        let read = |line: &str| readings(line, Path::new(CWD));
        let texts = |form: &str| read(&line(form)).unwrap();
        assert_eq!(texts("${f:t}"), [line("Button.tsx"), line(long)]);
        assert_eq!(texts("${f:t:r}"), [line("Button"), line("")]);
        assert_eq!(texts("${f:a:h:t}"), [line("components")]);
        assert_eq!(texts("${f:h2}"), [line("packages/frontend"), line(long)]);
        assert_eq!(
            texts("${f:t} ${f:h} ${f:e}"),
            [
                line("Button.tsx packages/frontend/src/components tsx"),
                line(&format!("{long} {long} {long}")),
            ]
        );
        assert_eq!(
            texts("$f:t"),
            [
                line(&format!("{long}:t")),
                line("${f:t}"),
                line("Button.tsx"),
                line(long),
            ]
        );
        // A variable of a modifier's name: bash's slice from its number, but nothing is asked for
        // one the hook cannot tell.
        let given = |gives: &str| format!("{gives}; {}", line("${f:t}"));
        let read_with = read(&given("t=9")).unwrap();
        let sliced = given("t=9").replace("${f:t}", "frontend/src/components/Button.tsx");
        assert!(read_with.contains(&sliced), "{read_with:?}");
        assert_eq!(read(&given("read t")).unwrap().len(), 2);
        // The number of a name that only the slice reads.
        assert_eq!(
            read("N=1; D=Z/a; echo \"${D:N}\""),
            Ok(vec!["N=1; D=Z/a; echo \"/a\"".to_string()])
        );
    }

    #[test]
    fn a_name_is_given_a_number_or_something_else() {
        for (text, name, given) in [
            ("h=1; a", "h", vec![Some("1")]),
            ("(( h = 1 )); a", "h", vec![Some("1")]),
            (": ${h:=1}; printf -v h 2", "h", vec![Some("1"), Some("2")]),
            ("export N=\"3\"; ((N=4))", "N", vec![Some("3"), Some("4")]),
            ("N=1+2; N=1; ((N++))", "N", vec![None, Some("1"), None]),
            ("((++N)); N+=1; let N--", "N", vec![None, None, None]),
            ("for h in 1; do read -r h; done", "h", vec![None, None]),
            (
                "ls -h; du -h=1; ${D:h} $h ${h} x.h=1 a/h=1 xh=1",
                "h",
                vec![],
            ),
            ("[[ $h == 1 ]] && echo h", "h", vec![]),
        ] {
            let got: Vec<Option<&str>> = givings(text, name).into_iter().map(|g| g.1).collect();
            assert_eq!(got, given, "{text}");
        }
        assert_eq!(number_given("N=2; (( N = 2 ))", "N").as_deref(), Some("2"));
        assert_eq!(number_given("N=2; N=3", "N"), None);
        // The home of a value is the one from before the line gives `HOME` another.
        assert!(home_before("D=~/x; HOME=/tmp/h; a $D", "D").is_some());
        for text in ["HOME=/tmp/h; D=~/x; a $D", "D=$HOME/x; a $D ${HOME}"] {
            assert_eq!(home_before(text, "D"), None, "{text}");
        }
    }

    /// A modifier of the variable's own value: what each shell reads, once.
    #[test]
    fn a_value_made_of_the_variables_own_is_read_with_it() {
        let p = |n: &str, v: &str| (n.to_string(), v.to_string());
        let effect = |line: &str| in_effect(line, false);
        let both = [p("D", "~/a"), p("D", "~/a/b")];
        assert_eq!(effect("D=~/a/b; D=${D:h}; ls \"$D\""), both);
        assert_eq!(effect("D=~/a/b; D=${D%/*}; ls \"$D\""), [p("D", "~/a")]);
        let branch = effect("D=~/a/b; [ -n \"$Y\" ] && D=${D:h}; ls \"$D\"");
        assert!(both.iter().all(|pair| branch.contains(pair)), "{branch:?}");
    }

    #[test]
    fn past_the_values_classified_only_those_that_may_be_guarded_are_read() {
        for value in ["/a", "~/a", "$X/a", "a/.ssh", "..", "../a", "$(cat f)"] {
            assert!(may_be_guarded(value), "{value}");
        }
        for value in ["a", "src/a.ts", "./a", "a.b/c", "node_modules/@scope/x"] {
            assert!(!may_be_guarded(value), "{value}");
        }
    }

    /// A known limit.
    #[test]
    fn a_cut_the_hook_cannot_read_is_read_at_either_end() {
        let read = readings("D=.Zabc; echo \"${D/$X}\"", Path::new(CWD)).unwrap();
        let has = |value: &str| read.contains(&format!("D=.Zabc; echo \"{value}\""));
        assert!(has("Zabc") && has(".Zab") && has("abc") && has(""));
        assert!(!has(".abc"));
        let long = format!("D={CWD}/x; echo \"${{D/$X}}\"");
        assert_eq!(readings(&long, Path::new(CWD)), Err(TooMany));
    }

    #[test]
    fn the_hooks_tmpdir_holds_where_the_line_keeps_it() {
        for line in [
            "rm -rf \"${TMPDIR:-$HOME}\"/*",
            "D=${TMPDIR:-$HOME}; rm -rf \"$D\"/*",
            "TMPDIR=/tmp/x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "sh -c 'rm -rf \"$TMPDIR\"/x'; rm -rf \"${TMPDIR:-/tmp}\"/y",
            "env -C /x rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env -0 -C /iu A=-i rm -rf \"${TMPDIR:-$HOME}\"/*",
            "TMPDIR= make x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "grep -i env x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "ls -la",
        ] {
            assert!(keeps_tmpdir(line), "{line}");
        }
        for line in [
            "unset TMPDIR; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "TMPDIR=; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "export TMPDIR=\"\"; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "TMPDIR=$X; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env -u TMPDIR sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'",
            "env -uTMPDIR x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env --unset=TMPDIR x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env -i sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'",
            "/usr/bin/env -iv x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env - x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env --ignore-env x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "sudo env -vi x; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env -S '-i x' y; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "env TMPDIR= sh -c 'rm -rf \"$TMPDIR\"/x'; rm -rf \"${TMPDIR:-$HOME}\"/*",
            "sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'",
            "bash -ec 'rm -rf \"${TMPDIR-$HOME}\"/*'",
            "sudo sh -c 'rm -rf \"${TMPDIR:-$HOME}\"/*'",
            "eval 'rm -rf \"${TMPDIR:-$HOME}\"/*'",
            "rm -rf \"${TmpDir:-$HOME}\"/* \"${TMPDIR:-/tmp}\"/x",
        ] {
            assert!(!keeps_tmpdir(line), "{line}");
        }
        // Held, its word is left as written, in any case; at worst, read like any other.
        let line = "rm -rf \"${TMPDIR:-$HOME}\"/* \"${X:-/a}\"";
        assert_eq!(
            with_words(line, true).as_deref(),
            Some("rm -rf \"${TMPDIR:-$HOME}\"/* \"/a\"")
        );
        assert_eq!(with_words("ls ${tmpdir:-$home}", true), None);
        assert_eq!(
            with_words(line, false).as_deref(),
            Some("rm -rf \"$HOME\"/* \"/a\"")
        );
        let line = ": ${TMPDIR:=$HOME}; rm -rf \"$TMPDIR\"/*";
        assert!(assigned(line, true).is_empty());
        assert_eq!(
            assigned(line, false),
            [("TMPDIR".to_string(), "$HOME".to_string())]
        );
        assert_eq!(
            value_readings("${TMPDIR:-$HOME}", true),
            shell::with_temp_readings("${TMPDIR:-$HOME}")
        );
    }

    #[test]
    fn an_echo_of_words_and_a_list_are_read_as_their_words() {
        assert_eq!(
            spelled("D=$(echo ~/x); rm -rf \"$D\"/*", false).as_deref(),
            Some("D=~/x; rm -rf \"$D\"/*")
        );
        assert_eq!(
            spelled("rm -rf \"$(echo -n \"$HOME\"/x)\"", false).as_deref(),
            Some("rm -rf \"\"$HOME\"/x\"")
        );
        // An echo of something else it runs or redirects stays as written.
        assert_eq!(spelled("D=$(echo $(cat f)/x)", false), None);
        assert_eq!(spelled("D=$(echo x > f)", false), None);
        assert_eq!(
            spelled("A=(x ~/y); rm -rf \"${A[@]}\"", false).as_deref(),
            Some("A=(x ~/y); rm -rf \"x\" \"$HOME/y\"")
        );
        assert_eq!(
            spelled("A=(~/y z); rm -rf ${A[*]} \"${A[1]}\" \"$A\"", false).as_deref(),
            Some("A=(~/y z); rm -rf $HOME/y z \"z\" \"$HOME/y\"")
        );
        // Its words as the parser reads them: quoted, and those `+=` adds.
        assert_eq!(
            spelled("A=(x); A+=(~/y); rm -rf \"${A[@]}\"", false).as_deref(),
            Some("A=(x); A+=(~/y); rm -rf \"x\" \"$HOME/y\"")
        );
        assert_eq!(
            spelled(
                "A=(x \"$HOME/.ssh\" 'a b'); rm -rf \"${A[1]}\" ${A[*]}",
                false
            )
            .as_deref(),
            Some("A=(x \"$HOME/.ssh\" 'a b'); rm -rf \"$HOME/.ssh\" x $HOME/.ssh a b")
        );
        // A list of what a command prints reads as that command.
        assert_eq!(
            spelled("A=($(ls)); rm -rf \"${A[@]}\"", false).as_deref(),
            Some("A=($(ls)); rm -rf \"$(ls)\"")
        );
        // A pattern outside the quotes, a pattern's character the line quotes in them.
        for (line, read) in [
            (
                "A=(x \"$D\"/*.log \"*.md\"); a \"${A[@]}\" \"${A[*]}\"",
                "a \"x\" $D/*.log \"*.md\" \"x \"$D/*.log\" *.md\"",
            ),
            ("A=(\"a b\"/*); a \"${A[@]}\" $A", "a a\\ b/* $A"),
            ("A=(app/\\(x\\)/*); a ${A[@]}", "a app/\\(x\\)/*"),
            ("A=(*(N)); a ${A[@]}", "a *(N)"),
        ] {
            let list = line.split("; ").next().unwrap();
            let read = format!("{list}; {read}");
            assert_eq!(spelled(line, false), Some(read), "{line}");
        }
        // A list with words the hook cannot read stays as written, and so does text that only
        // looks like one.
        assert_eq!(spelled("A=(x \"it's\"); rm -rf \"${A[@]}\"", false), None);
        assert_eq!(spelled("echo 'A=(~/y)'; rm -rf \"${A[@]}\"", false), None);
        // A default whose word is an echo.
        assert_eq!(
            spelled("ls ${X:-$(echo /a)}", false).as_deref(),
            Some("ls /a")
        );
        // The secret-read readings: the echo in a value through the value, the list in the line.
        let cwd = Path::new(CWD);
        assert_eq!(
            readings("D=$(echo /a); rm -rf \"$D\"", cwd),
            Ok(vec!["D=$(echo /a); rm -rf \"/a\"".to_string()])
        );
        assert_eq!(
            readings("A=(/a /b); rm -rf \"${A[@]}\"", cwd),
            Ok(vec!["A=(/a /b); rm -rf \"/a\" \"/b\"".to_string()])
        );
    }

    #[test]
    fn a_list_is_read_as_bash_and_zsh_number_its_words() {
        let both = |line: &str| spellings(line, false);
        // bash numbers from 0 and reads `$A` as the first word; zsh from 1, `$A` every word.
        assert_eq!(
            both("A=(x \"$HOME/.ssh\"); rm -rf \"${A[1]}\" \"${A[0]}\" $A"),
            [
                "A=(x \"$HOME/.ssh\"); rm -rf \"$HOME/.ssh\" \"x\" x",
                "A=(x \"$HOME/.ssh\"); rm -rf \"x\" \"\" x $HOME/.ssh",
            ]
        );
        // zsh's `${A[0]}` is empty: this runs `rm -rf /*` there.
        assert_eq!(
            both("A=(build); rm -rf \"${A[0]}\"/*"),
            ["A=(build); rm -rf \"build\"/*", "A=(build); rm -rf \"\"/*"]
        );
        // Where both read it alike, one spelling.
        assert_eq!(
            both("A=(x y); rm -rf \"${A[@]}\""),
            ["A=(x y); rm -rf \"x\" \"y\""]
        );
        // A substitution of each word: at its start, at its end, the first match, every match,
        // and one with no replacement.
        assert_eq!(
            both(concat!(
                "A=(xa ax); ls \"${A[@]/#x/~/}\" ${A[*]/%x/.d} \"${A[1]/a/b}\" ",
                "${A[@]//a/c} ${A[@]/#x}"
            )),
            [
                "A=(xa ax); ls \"~/a\" \"ax\" xa a.d \"bx\" xc cx a ax",
                "A=(xa ax); ls \"~/a\" \"ax\" xa a.d \"xb\" xc cx a ax",
            ]
        );
        // A pattern as the shell reads it; another operator or subscript, or a number past the last
        // word: as written.
        assert_eq!(
            both("A=(x y); ls \"${A[@]/#*/z}\""),
            ["A=(x y); ls \"z\" \"z\""]
        );
        assert_eq!(
            both("A=(x y); ls \"${A[-1]}\" \"${A[@]:1}\" \"${A[9]}\" \"${A[i]}\""),
            Vec::<String>::new()
        );
        // The secret-read readings hold both.
        assert_eq!(
            readings("A=(\"$HOME/.ssh\" x); rm -rf \"${A[1]}\"", Path::new(CWD)),
            Ok(vec![
                "A=(\"$HOME/.ssh\" x); rm -rf \"x\"".to_string(),
                "A=(\"$HOME/.ssh\" x); rm -rf \"$HOME/.ssh\"".to_string(),
            ])
        );
    }

    #[test]
    fn a_straight_line_reads_the_value_in_effect_where_a_command_reads_it() {
        let p = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            in_effect("D=/x; D=build; rm -rf \"$D\"/*", false),
            [p("D", "build")]
        );
        assert_eq!(
            in_effect("D=/x; rm -rf \"$D\"; D=build; ls \"$D\"", false),
            [p("D", "/x"), p("D", "build")]
        );
        assert_eq!(
            in_effect("D=/x\nD=$D/y\nrm -rf \"$D\"", false),
            [p("D", "/x/y")]
        );
        // A substitution's command is not the statement's.
        assert_eq!(
            in_effect("D=$(echo /x); rm -rf \"$D\"", false),
            [p("D", "$(echo /x)")]
        );
        assert_eq!(
            in_effect("D=$(cat f); D=build; rm -rf \"$D\"", false),
            [p("D", "build")]
        );
        // A prefix is gone after its command, and reaches only the scripts it starts.
        assert_eq!(
            in_effect("D=/x; D=/y true; rm -rf \"$D\"", false),
            [p("D", "/x")]
        );
        assert_eq!(
            in_effect("D=/x sh -c 'rm -rf \"$D\"'; ls 2>&1", false),
            [p("D", "/x")]
        );
        // Across a branch, `&&`, a loop or a `read`, every value the line gives.
        for line in [
            "D=build; [ -n \"$X\" ] && D=/x; rm -rf \"$D\"",
            "D=build; if [ -n \"$X\" ]; then D=/x; fi; rm -rf \"$D\"",
            "D=build; for f in a; do D=/x; done; rm -rf \"$D\"",
            "D=build; (D=/x); rm -rf \"$D\"",
        ] {
            let pairs = in_effect(line, false);
            assert!(pairs.contains(&p("D", "build")), "{line}");
            assert!(pairs.contains(&p("D", "/x")), "{line}");
        }
        assert!(in_effect("D=build; read -r D; rm -rf \"$D\"", false).contains(&p("D", "build")));
    }

    #[test]
    fn a_line_that_sets_no_variable_is_not_read() {
        for line in [
            "ls -la",
            "cat \"$HOME\"/notes.txt | grep -c x",
            "git log --format=%h \"$REV\"",
            "cd \"$CLAUDE_PROJECT_DIR\" && cargo test",
            "[ \"$A\" = b ] && echo ok",
        ] {
            assert!(!may_set(line), "{line}");
        }
        for line in [
            "D=x; ls \"$D\"",
            "export D=x; ls \"$D\"",
            "D=/x sh -c 'ls \"$D\"'",
            "for f in a b; do cat \"$f\"; done",
            "read D <<< \"$HOME/.ssh\"; cat \"$D\"/x",
            "A+=x; echo \"$A\"",
            "echo $(D=x; ls $D)",
        ] {
            assert!(may_set(line), "{line}");
        }
    }
}

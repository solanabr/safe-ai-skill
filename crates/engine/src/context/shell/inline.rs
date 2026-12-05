//! Code in another language that a command line holds: whether it runs a value-moving
//! solana-family command. The parser can't follow Python or JavaScript, so it looks for two things:
//! that the code starts programs at all, and a place where it spells such a command out or leaves
//! its subcommand open. Code that only names a CLI (a README it edits, a word it counts) has
//! neither.

use std::ops::Range;

use super::{
    base_name, is_gated_word, is_stdin_path, is_value_verb, moves_value, names, names_test_cluster,
    parse_into, Parsed, Text, Word, FAMILY,
};
use crate::gates::bash::{is_solana_readonly, is_spl_readonly};

/// How an interpreter's code can start a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Language {
    /// Through a function ([`STARTERS`]).
    Calls,
    /// Also through backquotes, which are strings in JavaScript.
    Backquotes,
    /// Also by typing into a terminal ([`TERMINAL_STARTERS`]).
    AppleScript,
    /// Every line of it is a command.
    Commands,
}

impl Language {
    /// The language of `program`'s code (a base name, [`base_name`]).
    pub(super) fn of(program: &str) -> Language {
        match Family::of(program) {
            Family::Perl | Family::Ruby | Family::Php => Language::Backquotes,
            Family::PowerShell => Language::Commands,
            Family::Other if program == "tclsh" => Language::Backquotes,
            Family::Other if program == "osascript" => Language::AppleScript,
            Family::Python | Family::Node | Family::Other => Language::Calls,
        }
    }
}

/// Interpreters that share their command-line options.
enum Family {
    Python,
    Node,
    Perl,
    Ruby,
    Php,
    PowerShell,
    Other,
}

impl Family {
    fn of(program: &str) -> Family {
        let is = |names: &[&str]| names.iter().any(|n| program.starts_with(n));
        if is(&["python", "pypy"]) {
            Family::Python
        } else if is(&["node", "tsx", "ts-node", "bun", "deno", "zx"]) {
            Family::Node
        } else if is(&["perl"]) {
            Family::Perl
        } else if is(&["ruby"]) {
            Family::Ruby
        } else if is(&["php"]) {
            Family::Php
        } else if is(&["pwsh", "powershell"]) {
            Family::PowerShell
        } else {
            Family::Other
        }
    }

    /// Letters of its short options: those followed by code, by a value (attached or the next
    /// argument), and by a value that is always attached.
    fn letters(&self) -> (&str, &str, &str) {
        match self {
            Family::Python => ("c", "WXQ", ""),
            Family::Node => ("ep", "rCP", ""),
            Family::Perl => ("eE", "I", "MmiFCdDxV"),
            Family::Ruby => ("e", "rICEF", "iKTWx"),
            Family::Php => ("rBRE", "dcfFStz", ""),
            Family::PowerShell => ("", "", ""),
            Family::Other => ("eE", "lL", ""),
        }
    }
}

/// What an interpreter runs.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Runs<'w> {
    /// The code its options hold (`python3 -c`, `node -pe`, `perl -ne`, `php -r`).
    Code(String),
    /// A file, or a subcommand.
    File(&'w str),
    /// `python3 -m name`
    Module(&'w str),
    /// Its standard input.
    Stdin,
}

/// What `program`, an interpreter's base name, runs with these arguments.
pub(super) fn runs<'w>(program: &str, args: &'w [Word]) -> Runs<'w> {
    let family = Family::of(program);
    let mut args = args.iter().map(|w| w.text.as_str());
    if matches!(family, Family::PowerShell) {
        // `-Command` and its short forms take the rest of the line; `-` is the standard input.
        let command = |a: &str| a.len() > 1 && "-command".starts_with(&a.to_ascii_lowercase());
        let code: Vec<&str> = args.clone().skip_while(|a| !command(a)).skip(1).collect();
        return match code.as_slice() {
            ["-"] => Runs::Stdin,
            [_, ..] => Runs::Code(code.join(" ")),
            [] => args
                .find(|a| !a.starts_with('-'))
                .map_or(Runs::Stdin, Runs::File),
        };
    }
    let (code, values, attached) = family.letters();
    let mut found: Vec<&str> = Vec::new();
    let mut operand = None;
    while let Some(arg) = args.next() {
        let Some(option) = arg.strip_prefix('-').filter(|o| !o.is_empty()) else {
            operand = Some(arg);
            break;
        };
        if let Some(long) = option.strip_prefix('-') {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            match name {
                "" => {
                    operand = args.next();
                    break;
                }
                "eval" | "print" => found.extend(value.or_else(|| args.next())),
                "require"
                | "import"
                | "loader"
                | "experimental-loader"
                | "project"
                | "tsconfig"
                | "conditions"
                    if value.is_none() =>
                {
                    args.next();
                }
                _ => {}
            }
            continue;
        }
        for (i, letter) in option.char_indices() {
            let rest = &option[i + letter.len_utf8()..];
            if code.contains(letter) {
                // `-pe code`: both letters are code's.
                let rest = rest.trim_start_matches(|c| code.contains(c));
                found.extend(match rest.is_empty() {
                    true => args.next(),
                    false => Some(rest),
                });
                break;
            }
            if values.contains(letter) {
                if rest.is_empty() {
                    args.next();
                }
                break;
            }
            if letter == 'm' && matches!(family, Family::Python) {
                let module = match rest.is_empty() {
                    true => args.next().unwrap_or_default(),
                    false => rest,
                };
                return Runs::Module(module);
            }
            if attached.contains(letter) {
                break;
            }
        }
    }
    if !found.is_empty() {
        return Runs::Code(found.join("\n"));
    }
    if matches!(family, Family::Node) && matches!(operand, Some("run" | "watch")) {
        // `bun run x.ts`, `tsx watch x.ts`
        operand = args.find(|a| !a.starts_with('-'));
    }
    match operand {
        Some(file) if !is_stdin_path(file) => Runs::File(file),
        _ => Runs::Stdin,
    }
}

/// What code starts a program with, or makes code from text with, in lowercase.
const STARTERS: &[&str] = &[
    "subprocess",
    "popen",
    "open3",
    "spawn",
    "child_process",
    "shell_exec",
    "execa",
    "execsync",
    "execfile",
    "execv",
    "execl",
    "exec(",
    "os.execute",
    "eval(",
    "new function(",
    "__import__",
    "importlib",
    "getattr(",
    "runpy",
    "passthru",
    "proc_open",
    "pexpect",
    "ptyprocess",
    "plumbum",
    "fabric",
    "shelljs",
    "getoutput",
    "import sh",
    "from sh import",
    "import invoke",
    "from invoke",
    "deno.command",
    "deno.run",
    "bun.$",
    "$`",
    "do shell script",
    "fork(",
    "syscall",
    "ctypes",
    "dlopen",
];

/// The same in Rust, Go, Java and Elixir.
const COMPILED_STARTERS: &[&str] = &[
    "command::new",
    "exec.command",
    "processbuilder",
    "system.cmd",
];

/// The same in Perl, Ruby, PHP and awk: backquotes, their quoted forms, and a pipe to or from a
/// command.
const BACKQUOTE_STARTERS: &[&str] = &[
    "`", "qx", "%x", "-|", "|-", "\"|", "|\"", "'|", "|'", "\" |", "| \"",
    // Calls without parentheses.
    "exec ", "eval ",
];

/// The same in AppleScript: Terminal's and iTerm's commands, and their names in JavaScript.
const TERMINAL_STARTERS: &[&str] = &[
    "do script",
    "doscript",
    "doshellscript",
    "write text",
    "keystroke",
];

/// Longest text read around a place that names a CLI.
const MAX_SEGMENT: usize = 4096;

/// Most such places read: code with more counts as running one.
const MAX_MENTIONS: usize = 400;

/// Options of the solana CLIs whose value is the next argument.
const VALUE_OPTIONS: &[&str] = &[
    "-u",
    "--url",
    "-k",
    "--keypair",
    "-C",
    "--config",
    "--ws",
    "--commitment",
    "--output",
    "--fee-payer",
    "--owner",
    "--provider.cluster",
    "--provider.wallet",
];

/// Whether `code` may run a value-moving solana-family command (see the module docs).
pub(super) fn runs_family(language: Language, code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    starts_programs(language, &lower) && runs_family_at(code, &lower)
}

/// Whether a string in `code` is a script with a value-moving solana-family command, or the code puts one
/// together (`" ".join(["solana", "transfer", …])`): one that it may write to a file, or print for a shell.
pub(super) fn spells_family(language: Language, code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    let strings = strings(language, code);
    let names_cli = |at: &Range<usize>| FAMILY.iter().any(|name| lower[at.clone()].contains(name));
    if strings
        .iter()
        .any(|(at, raw)| names_cli(at) && is_script(&string(code, at, *raw)))
    {
        return true;
    }
    let is_text = |at: &Mention| {
        let next = strings.partition_point(|(string, _)| string.end <= at.start);
        let string = strings.get(next).filter(|(s, _)| s.start <= at.start);
        string.is_some_and(|(string, _)| string.len() > at.end - at.start)
    };
    let mut others = mentions(&lower);
    others.retain(|at| !is_text(at));
    others.len() > MAX_MENTIONS || others.iter().any(|at| runs_at(code, at))
}

/// Whether a string is a script, or a part of one, that runs a value-moving solana-family command. Its
/// first line says so for all of it; another text may be a document, where backquotes are Markdown.
fn is_script(text: &str) -> bool {
    if text.trim_start().starts_with("#!") {
        return super::runs_family(text, Text::Script, 1);
    }
    let text = text.replace('`', "\"");
    let mut parsed = Parsed {
        prose: true,
        ..Parsed::default()
    };
    parse_into(&text, 2, true, &mut parsed);
    if !parsed.unparseable {
        return super::runs_family(&text, Text::String, 1);
    }
    let begins = |line: &str| {
        let line = line.trim_start();
        FAMILY.iter().any(|name| line.starts_with(name))
            && super::runs_family(line, Text::String, 1)
    };
    text.lines().any(begins)
}

/// What the strings of `code` hold, one after the other, with a `\x01` between them.
pub(super) fn joined_strings(language: Language, code: &str) -> String {
    let strings = strings(language, code);
    let texts: Vec<String> = strings
        .iter()
        .map(|(at, raw)| string(code, at, *raw))
        .collect();
    texts.join("\x01")
}

/// What the string at `at` holds: with the line ends, tabs and quotes that it spells, unless it is `raw`.
fn string(code: &str, at: &Range<usize>, raw: bool) -> String {
    match raw {
        true => code[at.clone()].to_string(),
        false => unescaped(&code[at.clone()]),
    }
}

/// Whether code may write a file.
pub(super) fn may_write(code: &str) -> bool {
    const WRITES: &[&str] = &[
        "write",
        "append",
        "put_contents",
        "fputs",
        "file=",
        "'w",
        "\"w",
        "'a",
        "\"a",
        "'>",
        "\">",
        ">>",
    ];
    let code = code.to_ascii_lowercase();
    WRITES.iter().any(|w| code.contains(w))
}

/// Where the strings of `code` are, without their quotes, in source order, and whether each is raw
/// (`r'\\n'`).
fn strings(language: Language, code: &str) -> Vec<(Range<usize>, bool)> {
    let bytes = code.as_bytes();
    let line_end = |from: usize| code[from..].find('\n').map_or(code.len(), |at| from + at);
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let blank_before = at == 0 || bytes[at - 1].is_ascii_whitespace();
        match byte {
            b'#' if blank_before => at = line_end(at),
            b'/' if blank_before && bytes[at..].starts_with(b"//") => at = line_end(at),
            b'"' | b'\'' | b'`' => {
                let triple = code[at..].get(..3).filter(|t| t.bytes().all(|b| b == byte));
                let body =
                    triple.and_then(|triple| Some(at + 3..at + 3 + code[at + 3..].find(triple)?));
                let raw = at > 0 && matches!(bytes[at - 1], b'r' | b'R');
                if let Some(body) = body {
                    at = body.end + 3;
                    found.push((body, raw));
                    continue;
                }
                // In Python and JavaScript a string in `"` or `'` ends on its line.
                let ends = language == Language::Calls && byte != b'`';
                let mut end = at + 1;
                while bytes
                    .get(end)
                    .is_some_and(|&b| b != byte && !(ends && b == b'\n'))
                {
                    end += if bytes[end] == b'\\' { 2 } else { 1 };
                }
                if bytes.get(end) == Some(&byte) {
                    found.push((at + 1..end, raw));
                    at = end;
                }
                at += 1;
            }
            _ => at += 1,
        }
    }
    found
}

fn unescaped(string: &str) -> String {
    let mut text = String::with_capacity(string.len());
    let mut chars = string.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => text.push('\n'),
                Some('t') => text.push('\t'),
                Some('r') => {}
                Some(c @ ('"' | '\'' | '`' | '\\')) => text.push(c),
                Some(other) => text.extend(['\\', other]),
                None => text.push('\\'),
            },
            c => text.push(c),
        }
    }
    text
}

/// The files that strings in `code` name, lowercased and without their folders: a path that is a string,
/// or the end of one (`open("pay.sh", "w")`, `Path("scripts") / "run.sh"`, `f"{folder}/pay.sh"`).
pub(super) fn file_names(code: &str) -> Vec<String> {
    /// Longest path looked at.
    const MAX_PATH: usize = 256;
    let in_path = |c: char| c.is_alphanumeric() || "._-/~{}$+@".contains(c);
    let mut names: Vec<String> = Vec::new();
    for (end, quote) in code.match_indices(['"', '\'', '`']) {
        let before = &code[floor(code, end.saturating_sub(MAX_PATH))..end];
        let start = before.trim_end_matches(in_path);
        let path = &before[start.len()..];
        // `open(F, ">pay.sh")`
        let opens = start.trim_end_matches(['>', ' ']).ends_with(quote);
        let name = path.rsplit('/').next().unwrap_or_default();
        let name = name.to_ascii_lowercase();
        if opens && !name.is_empty() && !names.contains(&name) && names.len() < MAX_MENTIONS {
            names.push(name);
        }
    }
    names
}

/// [`runs_family`] for code that starts programs.
fn runs_family_at(code: &str, lower: &str) -> bool {
    let mentions = mentions(lower);
    mentions.len() > MAX_MENTIONS || mentions.iter().any(|at| runs_at(code, at))
}

fn starts_programs(language: Language, lower: &str) -> bool {
    let holds = |words: &[&str]| words.iter().any(|w| lower.contains(w));
    language == Language::Commands
        || holds(STARTERS)
        || calls_system(lower)
        || (language == Language::Backquotes && holds(BACKQUOTE_STARTERS))
        || (language == Language::AppleScript && holds(TERMINAL_STARTERS))
}

/// `system(…)`, `system "…"`, `os.system`, not `SystemProgram` or "the file system".
fn calls_system(lower: &str) -> bool {
    lower.match_indices("system").any(|(at, name)| {
        let before = lower[..at].chars().next_back();
        let after = lower[at + name.len()..].trim_start_matches(['2', ' ']);
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && after.starts_with(['(', '"', '\'', '[', '{', '%', 'q'])
    })
}

/// A place that names a solana-family program, with its path (`~/bin/solana`).
struct Mention {
    name: &'static str,
    start: usize,
    end: usize,
}

fn mentions(lower: &str) -> Vec<Mention> {
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@');
    let in_path = |c: char| word(c) || matches!(c, '/' | '\\' | '~' | '$' | '{' | '}');
    let mut found = Vec::new();
    for &name in FAMILY {
        for (at, _) in lower.match_indices(name) {
            let mut end = at + name.len();
            if lower[end..].starts_with(".exe") {
                end += 4;
            }
            let before = &lower[..at];
            let start = match before.ends_with(['/', '\\']) {
                true => before.trim_end_matches(in_path).len(),
                false if before.ends_with(word) => continue,
                false => at,
            };
            if lower[end..].starts_with(|c: char| word(c) || matches!(c, '/' | '\\'))
                || lower[..start].ends_with(':')
                || lower[start..].starts_with('@')
            {
                // `solana-keygen`, `solana.rpc`, `solana/web3`, `https://…/solana`, `@coral-xyz/anchor`
                continue;
            }
            found.push(Mention { name, start, end });
        }
    }
    found
}

pub(super) fn is_quote(c: char) -> bool {
    matches!(c, '"' | '\'' | '`')
}

/// Whether the command at a mention moves value: read as shell in its string or line, or through
/// what follows a string that is the program alone.
fn runs_at(code: &str, at: &Mention) -> bool {
    let after = &code[at.end..];
    let capitalized = is_capitalized(&code[at.start..at.end]);
    let window = floor(code, at.start.saturating_sub(MAX_SEGMENT));
    if let Some(quote) = code[..at.start]
        .chars()
        .next_back()
        .filter(|c| is_quote(*c))
    {
        if let Some(rest) = after.strip_prefix(quote) {
            let before = &code[window..at.start - quote.len_utf8()];
            let marked = quote == '`' && (in_string(before) || in_prose(before, rest));
            return !capitalized
                && !marked
                && program_moves_value(code, at, rest.trim_start_matches(quote));
        }
    }
    if let Some(close) = quoting_bracket(&code[..at.start]) {
        let end = after.find(close).unwrap_or(after.len());
        return super::runs_family(&code[at.start..at.end + end], Text::String, 1)
            || (subcommand(&after[..end]).is_none()
                && !names_test_cluster(&spelled(at.name, &after[..end]))
                && names_gated_word(code));
    }
    // From the nearest quote or line start to the same quote, or to the line's end.
    let (from, opener) = code[window..at.start]
        .char_indices()
        .rev()
        .find(|&(_, c)| is_quote(c) || c == '\n')
        .map_or((window, '\n'), |(i, c)| (window + i + c.len_utf8(), c));
    if opener == '\n' && is_own_name(after) {
        return false;
    }
    let limit = floor(after, MAX_SEGMENT);
    let close = after[..limit]
        .char_indices()
        .find(|&(i, c)| c == opener && !after[..i].ends_with('\\'))
        .map_or(limit, |(i, _)| i);
    let text = filled(code, &code[from..at.end + close]);
    if super::runs_family(&text, Text::String, 1) {
        return true;
    }
    let rest = after[close..].trim_start_matches(opener);
    let open = match subcommand(&after[..close]) {
        Some(word) => word.starts_with(['{', '%', '$', '#']),
        None => joins(rest) || names_gated_word(code),
    };
    open && !capitalized
        && !names_test_cluster(&spelled(at.name, &filled(code, &after[..close])))
        && is_command(&code[from..at.end])
}

/// Whether a name in backquotes between `before` and `after` is Markdown (``the `solana` CLI``). A string
/// of the code has an operator, a bracket or `return` before it, and no word after it.
fn in_prose(before: &str, after: &str) -> bool {
    const BEFORE_STRING: &[&str] = &["(", "[", ",", "=", ":", "?", "+", ">", "&", "||", "return"];
    let before = before.trim_end();
    let is_string = before.is_empty() || BEFORE_STRING.iter().any(|b| before.ends_with(b));
    let after = after.trim_start_matches([' ', '\t']);
    !is_string || after.starts_with(char::is_alphanumeric)
}

/// Whether a string in `"` or `'` is open where `before` ends, on that line. An apostrophe in a word opens
/// none.
fn in_string(before: &str) -> bool {
    let line = before.rsplit('\n').next().unwrap_or_default();
    let mut open = None;
    let mut last = ' ';
    for c in line.chars() {
        let quote = matches!(c, '"' | '\'') && last != '\\';
        match open {
            Some(q) if quote && c == q => open = None,
            None if quote && !(c == '\'' && last.is_alphanumeric()) => open = Some(c),
            _ => {}
        }
        last = c;
    }
    open.is_some()
}

/// `text` of a string in `code` with the names that it is filled with in place, when the code sets them once
/// ([`names`]), and a `%x` for other simple parts.
fn filled(code: &str, text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((name, after)) = after.split_once('}') else {
            break;
        };
        let simple = |c: char| c.is_ascii_alphanumeric() || "_.[]'!:()$ ".contains(c);
        let is_name =
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        match name.chars().all(simple) {
            true => {
                out.push_str(before.trim_end_matches(['$', '#']));
                let value = is_name.then(|| names::text(code, name)).flatten();
                out.push_str(value.unwrap_or("%x"));
            }
            false => {
                out.push_str(before);
                out.push('{');
                out.push_str(name);
                out.push('}');
            }
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The command that `program` and the text after it spell.
fn spelled(program: &str, after: &str) -> Vec<Word> {
    let words = after.split_whitespace().map(|text| Word {
        text: text.to_string(),
        dynamic: text.contains(['{', '%', '$', '#']),
        ..Word::default()
    });
    std::iter::once(word(program)).chain(words).collect()
}

fn word(text: &str) -> Word {
    Word {
        text: text.to_string(),
        ..Word::default()
    }
}

/// Whether a program's name is written the way prose and data write it: `Solana`, `Anchor`.
pub(super) fn is_capitalized(program: &str) -> bool {
    let name = program.rsplit('/').next().unwrap_or(program);
    name.starts_with(|c: char| c.is_ascii_uppercase())
}

/// The bracket that closes a Perl or Ruby quoting operator `before` ends with (`qx{`, `%w[`).
fn quoting_bracket(before: &str) -> Option<char> {
    let open = before.chars().next_back()?;
    let close = match open {
        '{' => '}',
        '(' => ')',
        '[' => ']',
        '<' => '>',
        '|' | '/' | '!' => open,
        _ => return None,
    };
    let operator = before[..before.len() - open.len_utf8()].trim_end();
    ["qx", "qw", "qq", "%x", "%w", "%W", "%q", "%Q"]
        .iter()
        .any(|o| operator.ends_with(o))
        .then_some(close)
}

/// The largest char boundary of `text` at or below `at`.
fn floor(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Whether what follows a name outside any string makes it a name of the code's own: `solana =
/// Client()`, `solana.rpc(…)`.
fn is_own_name(after: &str) -> bool {
    let after = after.trim_start_matches([' ', '\t']);
    after.is_empty()
        || after.starts_with([
            '\n', '=', '.', '(', ')', ',', ':', ']', '[', ';', '}', '+', '?', '!',
        ])
}

/// Whether the last command of `text`, which ends with a program's name, runs that program.
fn is_command(text: &str) -> bool {
    let mut parsed = Parsed::default();
    parse_into(text, 2, true, &mut parsed);
    parsed.commands.last().is_some_and(|c| c.is_family())
}

/// The subcommand in the text after a program in its string: its first word that is no option.
fn subcommand(after: &str) -> Option<&str> {
    let mut words = after.split_whitespace();
    loop {
        let word = words.next()?;
        if !word.starts_with('-') {
            return Some(word);
        }
        if VALUE_OPTIONS.contains(&word) {
            words.next();
        }
    }
}

/// Whether `rest`, the code after a string, joins more to it: `+ x`, `% x`, `. $x`.
fn joins(rest: &str) -> bool {
    let rest = rest.trim_start();
    rest.starts_with(['+', '%'])
        || [". ", ".$", ".concat(", ".format("]
            .iter()
            .any(|j| rest.starts_with(j))
}

/// What a command that code makes does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Does {
    /// Moves value, or may: its subcommand or what is joined to it is open.
    Moves,
    Harmless,
    /// It has no subcommand.
    Nothing,
}

/// Whether the program at a mention, a string of its own that `rest` follows, gets a value-moving
/// command: from what stands beside it, or from what the code does with the name that holds it.
fn program_moves_value(code: &str, at: &Mention, rest: &str) -> bool {
    let beside = given(code, at.name, rest);
    let before = code[..at.start].trim_end_matches(is_quote);
    let in_list = before.trim_end().ends_with(['[', '(']) && !rest.trim_start().starts_with(')');
    let told = match names::holder(code, at.start) {
        Some(held) if in_list => with_more(code, &held, &beside.0),
        Some(held) => with_program(code, &held, at.name),
        None => vec![judge(&beside.0, beside.1)],
    };
    match told.iter().all(|does| *does == Does::Harmless) && !told.is_empty() {
        true => false,
        // `which("solana")`: what it is told stands elsewhere.
        false if !told.contains(&Does::Moves) => {
            !is_compared(before, rest) && names_gated_word(code)
        }
        false => true,
    }
}

/// What the commands do that code makes of a list, which starts with the words `base`: `run(cmd)`, `BASE +
/// ["transfer", …]`, `[*BASE, "transfer", …]`, with and without what only some runs add to it.
fn with_more(code: &str, held: &names::Held, base: &[Word]) -> Vec<Does> {
    if held.rewritten && names_gated_word(code) {
        return vec![Does::Moves];
    }
    let mut told = Vec::new();
    let mut tell = |words: Vec<Word>| {
        told.push(match held.kept {
            true => judge(&words, false),
            // The cluster may be another by then.
            false => judge(&without_cluster(&words), false),
        });
    };
    for (at, before, after) in &held.uses {
        let after = after.trim_start_matches([' ', '\t']);
        let more = after
            .strip_prefix('+')
            .or_else(|| after.strip_prefix(".concat("));
        let spread = before.ends_with('*') || before.ends_with("...");
        let more = match (more, spread) {
            (Some(more), _) => match more.trim_start().strip_prefix(['[', '(']) {
                Some(list) => arguments(code, list, 0).0,
                None => vec![open_list()],
            },
            (None, true) => match after.strip_prefix(',') {
                Some(list) => arguments(code, list, 0).0,
                None => Vec::new(),
            },
            (None, false) => Vec::new(),
        };
        for added in held.added_before(*at) {
            tell([base, &added, &more].concat());
        }
    }
    if held.uses.is_empty() {
        tell(base.to_vec());
    }
    told
}

/// `command` without the options that name a cluster.
fn without_cluster(command: &[Word]) -> Vec<Word> {
    const OPTIONS: &[&str] = &["-u", "--url", "--provider.cluster"];
    let mut out = Vec::new();
    let mut words = command.iter();
    while let Some(w) = words.next() {
        let text = w.text.as_str();
        if OPTIONS.contains(&text) {
            words.next();
        } else if !OPTIONS.iter().any(|o| text.starts_with(o)) {
            out.push(w.clone());
        }
    }
    out
}

/// What the commands do that code makes with a program in a name: `[SOLANA, "transfer", …]`,
/// `spawn(cli, ['transfer', …])`, `f"{SOLANA} transfer {to}"`.
fn with_program(code: &str, held: &names::Held, program: &str) -> Vec<Does> {
    /// Parts of the names of functions that start a program.
    /// Those that only look at it.
    const LOOKS: &[&str] = &[
        "exists", "info", "len", "log", "print", "str", "warn", "which",
    ];
    const STARTS: &[&str] = &[
        "call", "command", "exec", "output", "popen", "run", "spawn", "start",
    ];
    // The name of the function that gets it.
    let call = |before: &str| {
        let call = before.trim_end().strip_suffix('(')?;
        let name = call
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next();
        Some(name.unwrap_or_default().to_ascii_lowercase())
    };
    let starts = |before: &str| match call(before) {
        Some(name) => STARTS.iter().any(|s| name.contains(s)),
        None => before.trim_end().ends_with('['),
    };
    let looks = |before: &str| {
        let line = before.rsplit('\n').next().unwrap_or_default();
        line.trim_start().starts_with("assert ")
            || call(before).is_some_and(|name| LOOKS.contains(&name.as_str()))
    };
    let mut told = Vec::new();
    for (_, before, after) in &held.uses {
        if before.ends_with('{') && after.starts_with('}') {
            let opener = before.trim_end_matches(['{', '$', '#']).chars().next_back();
            let Some(quote) = opener.filter(|c| is_quote(*c)) else {
                told.push(Does::Nothing);
                continue;
            };
            let text = after[1..].split(quote).next().unwrap_or_default();
            told.push(judge(&spelled(program, &filled(code, text)), false));
        } else if looks(before) {
            told.push(Does::Harmless);
        } else if after.trim_start().starts_with(',') && starts(before) {
            let (command, open) = given(code, program, after);
            told.push(judge(&command, open));
        } else {
            told.push(Does::Nothing);
        }
    }
    told
}

/// The command that a program gets from the code after the string that names it, and whether more is
/// joined to it.
fn given(code: &str, program: &str, rest: &str) -> (Vec<Word>, bool) {
    let rest = rest.trim_start();
    // `["solana"] + args`, `("solana", "-um") + args`
    let joined = |rest: &str| joins(rest.trim_start_matches([',', ' ', ')', ']']));
    let Some(list) = rest.strip_prefix(',') else {
        return (vec![word(program)], joined(rest));
    };
    let (given, rest) = match list.trim_start().chars().next() {
        // `spawn('solana', ['transfer', …])`
        Some('[') => arguments(code, &list.trim_start()[1..], 0),
        // `new Deno.Command('solana', { args: ['transfer', …] })`
        Some('{') => match list.split_once("args") {
            Some((_, value)) => {
                match value.trim_start_matches([' ', '\n', ':']).strip_prefix('[') {
                    Some(inner) => arguments(code, inner, 0),
                    None => (vec![open_list()], ""),
                }
            }
            None => (Vec::new(), ""),
        },
        _ => arguments(code, list, 0),
    };
    let command = std::iter::once(word(program)).chain(given).collect();
    (command, joined(rest))
}

/// What `command` does, to which the code joins more when it is `open`.
fn judge(command: &[Word], open: bool) -> Does {
    // A test cluster named after arguments that are not spelled out is still the one.
    let certain = |w: &Word| Word {
        splits: false,
        ..w.clone()
    };
    if names_test_cluster(&command.iter().map(certain).collect::<Vec<_>>()) {
        return Does::Harmless;
    }
    let mut operands = command.iter().skip(1);
    let mut texts: Vec<&str> = Vec::new();
    while let Some(w) = operands.next() {
        if VALUE_OPTIONS.contains(&w.text.as_str()) {
            operands.next();
        } else if !w.text.starts_with('-') {
            texts.push(&w.text);
        }
    }
    let Some(subcommand) = texts.first() else {
        return match open {
            true => Does::Moves,
            false => Does::Nothing,
        };
    };
    // `moves_value` judges those of a group (`program show`).
    let listed = is_value_verb(subcommand)
        || match command[0].text.as_str() {
            "solana" => {
                ["config", "program"].contains(subcommand) || is_solana_readonly(subcommand)
            }
            "spl-token" => is_spl_readonly(subcommand),
            _ => true,
        };
    // A list of programs (`["solana", "node"]`) is no command: an unknown subcommand counts with
    // an amount or an address.
    let unknown = !listed && texts.iter().skip(1).any(|t| is_amount_or_address(t));
    match moves_value(command) || unknown {
        true => Does::Moves,
        false => Does::Harmless,
    }
}

pub(super) fn is_amount_or_address(text: &str) -> bool {
    text.parse::<f64>().is_ok() || is_address(text)
}

pub(super) fn is_address(text: &str) -> bool {
    (32..=44).contains(&text.len()) && text.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Whether the string between `before` and `after` is only looked for or compared: `"solana" in line`,
/// `x == "solana"`, `text.includes("solana")`.
fn is_compared(before: &str, after: &str) -> bool {
    const CALLS: &[&str] = &[
        "includes(",
        "count(",
        "startswith(",
        "endswith(",
        "indexof(",
        "find(",
        "index(",
        "match(",
    ];
    let before = before.trim_end_matches(is_quote).trim_end();
    let after = after.trim_start_matches([' ', ')']);
    let call = floor(before, before.len().saturating_sub(16));
    let call = before[call..].to_ascii_lowercase();
    ["==", "!=", "case"].iter().any(|op| before.ends_with(op))
        || CALLS.iter().any(|c| call.ends_with(c))
        || ["in ", "not in ", "==", "!="]
            .iter()
            .any(|op| after.starts_with(op))
}

/// Whether a string in the code is a value-moving subcommand: alone (`[cli, "transfer", to]`), after a
/// placeholder for the program (`f"{cli} transfer {to}"`), or joined to it (`cli + " transfer " + to`).
fn names_gated_word(code: &str) -> bool {
    code.split(is_quote).any(|text| {
        let mut words = text.split_whitespace();
        let Some(first) = words.next() else {
            return false;
        };
        match first.starts_with(['{', '%', '$', '#']) {
            true => words.any(|w| !w.starts_with('-') && is_gated_word(w)),
            false => {
                let joined = text.starts_with(' ') || words.next().is_none();
                joined && !first.starts_with('-') && is_gated_word(first)
            }
        }
    })
}

/// A list of arguments that code does not spell out (`*args`).
fn open_list() -> Word {
    Word {
        dynamic: true,
        splits: true,
        ..word("$args")
    }
}

/// The arguments of a list as the words of a command, up to its closing bracket and at most 64, and the
/// code from that bracket. A name that the code sets once stands for its value ([`names`]), any other name
/// or call is a variable.
pub(super) fn arguments<'c>(code: &'c str, list: &'c str, depth: usize) -> (Vec<Word>, &'c str) {
    let open = || Word {
        dynamic: true,
        ..word("$x")
    };
    let mut found = Vec::new();
    let mut rest = list;
    while found.len() < 64 {
        rest = rest.trim_start_matches([' ', '\t', '\n', '\r', ',']);
        if rest.is_empty() || rest.starts_with([']', ')', '}', ';']) {
            break;
        }
        let after = after_element(rest);
        let element = rest[..rest.len() - after.len()].trim();
        rest = after;
        // `f"…"`, `r'…'`, `b"…"`
        let body = element.trim_start_matches(['f', 'r', 'b', 'u', 'F', 'R', 'B']);
        if let Some(quote) = body.chars().next().filter(|c| is_quote(*c)) {
            let text = &body[1..];
            let end = text
                .char_indices()
                .find(|&(i, c)| c == quote && !text[..i].ends_with('\\'))
                .map_or(text.len(), |(i, _)| i);
            // `"devnet" if test else url` is more than its string.
            let whole = text
                .get(end + 1..)
                .is_none_or(|more| more.trim().is_empty());
            found.push(
                match whole && !text[..end].starts_with(['{', '%', '$', '#']) {
                    true => word(&text[..end]),
                    false => open(),
                },
            );
            continue;
        }
        let spread = element.trim_start_matches(['*', '.']);
        let name = spread
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
        let follow = name && !spread.is_empty() && depth < 4;
        match spread.len() < element.len() {
            true => match follow.then(|| names::list(code, spread, depth)).flatten() {
                Some(words) => found.extend(words),
                None => found.push(open_list()),
            },
            false => match follow.then(|| names::text(code, spread)).flatten() {
                Some(text) => found.push(word(text)),
                None => found.push(open()),
            },
        }
    }
    (found, rest)
}

/// `rest` from the comma or bracket that ends the element it starts in.
fn after_element(rest: &str) -> &str {
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' | ',' | ';' if depth == 0 => return &rest[i..],
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    ""
}

/// The language of a script whose name says that no shell runs it.
pub(super) fn language_of_file(name: &str) -> Option<Language> {
    let name = base_name(name);
    match name.rsplit_once('.')?.1 {
        "py" | "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "tsx" | "jsx" => Some(Language::Calls),
        "rb" | "pl" | "php" => Some(Language::Backquotes),
        "applescript" | "scpt" => Some(Language::AppleScript),
        _ => None,
    }
}

/// Whether `code` of `program` (an interpreter, or awk) starts programs.
pub fn starts_program_in(program: &str, code: &str) -> bool {
    let language = match program {
        "awk" => Language::Backquotes,
        program => Language::of(program),
    };
    starts_programs(language, &code.to_ascii_lowercase())
}

/// Whether `code` in a file of this name starts programs; `None` when the name shows no language but a
/// shell's.
pub fn starts_program_in_file(name: &str, code: &str) -> Option<bool> {
    let language = language_of_file(name)?;
    Some(starts_programs(language, &code.to_ascii_lowercase()))
}

/// Whether `code` in `language`, as a tool names it (`python`, `javascript`), may run a value-moving
/// solana-family command.
pub fn code_moves_value(language: &str, code: &str) -> bool {
    starts_program_as(language, code) && runs_family_at(code, &code.to_ascii_lowercase())
}

/// Whether `code` in `language`, as a tool names it, starts programs.
pub fn starts_program_as(language: &str, code: &str) -> bool {
    const CALLS: &[&str] = &[
        "python",
        "javascript",
        "typescript",
        "node",
        "js",
        "ts",
        "rust",
        "go",
        "java",
        "r",
    ];
    let name = language.trim().to_ascii_lowercase();
    let language = match CALLS.contains(&name.as_str()) {
        true => Language::Calls,
        false => Language::Backquotes,
    };
    let lower = code.to_ascii_lowercase();
    starts_programs(language, &lower) || COMPILED_STARTERS.iter().any(|s| lower.contains(s))
}

/// [`starts_program_in`] for code in a language nobody knows.
pub fn starts_any_program(code: &str) -> bool {
    starts_programs(Language::Backquotes, &code.to_ascii_lowercase())
}

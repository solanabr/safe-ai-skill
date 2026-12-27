//! The program starts of Perl and Ruby code ([`starts`]), read as Python's and Node's are
//! ([`super::programs::program_starts`]) and given as the same lines ([`LineParts`]): what the code
//! hands a process launcher (`system`, `exec`, ruby's `spawn` and `IO.popen`, a pipe perl opens,
//! backticks, perl's `qx{…}`, ruby's `%x(…)`), the command its in-process file calls do
//! (`File::Path::rmtree` is `rm -rf`, `rename` is `mv`), and the code it runs as a string
//! (`eval "…"`), one level deep. A value is read into parts ([`Piece`]): literals, the home the
//! code reads (`$ENV{HOME}`, `Dir.home`), the paths it makes of them (`File.join`,
//! `File.expand_path`, perl's `glob`), and a variable it gives a value once; any other part is one
//! the hook cannot know.

use std::ops::Range;

use super::globs::{self, as_pattern, home_expanded, Dialect};
use super::programs::{reads_home, LineParts, Piece, Start, Tongue};

/// Most starts read from one text of code; the rest are left to the guards' caps.
const MAX_STARTS: usize = 64;

/// How many values within values [`value_parts`] reads.
const MAX_DEPTH: usize = 8;

/// How Perl and Ruby code read the home: the end of a value, in lowercase, without blanks, `'` for
/// `"`.
const HOMES: &[&str] = &[
    "$env{home}",
    "$env{'home'}",
    "dir.home",
    "dir.home()",
    "env.fetch('home')",
];

/// The program starts of Perl ([`Tongue::Perl`]) or Ruby code `code` ([`Start`]).
pub(super) fn starts(code: &str, kind: Tongue) -> Vec<Start> {
    let mut out = starts_at(code, kind, 0);
    out.truncate(MAX_STARTS);
    out
}

/// [`starts`] of code that `depth` strings of code ran.
fn starts_at(text: &str, kind: Tongue, depth: usize) -> Vec<Start> {
    let spans = spans(text, kind);
    let masked = masked(text, &spans);
    let code = Code {
        text,
        spans: &spans,
        masked: &masked,
        kind,
        env_changed: env_changed(&masked, kind),
    };
    let mut out = Vec::new();
    for span in spans.iter().filter(|s| s.kind == SpanKind::Command) {
        let line = string_parts(&code, span, 0);
        out.push(code.start(span.quote..span.at + span.text.len() + 1, vec![line], true));
    }
    for (open, _) in masked.match_indices('(') {
        if out.len() >= MAX_STARTS {
            break;
        }
        let Some(close) = closing(&masked, open) else {
            continue;
        };
        let name_at = name_start(&masked, open);
        let span = name_at..close + 1;
        let arguments = split_arguments(&masked, open + 1, close);
        let full = &masked[name_at..open];
        if let Some(start) = launch(&code, full, &arguments, span.clone()) {
            out.push(start);
        } else if let Some(start) = file_call(&code, full, &arguments, span.clone()) {
            out.push(start);
        } else if depth == 0 && runs_code(full, kind) {
            if let Some(inner) = arguments
                .first()
                .and_then(|a| spelled_in_full(&code, a.clone()))
            {
                for mut start in starts_at(&inner, kind, depth + 1) {
                    start.span = span.clone();
                    out.push(start);
                }
            }
        }
    }
    out.extend(bare_calls(&code, depth));
    out
}

/// A text of Perl or Ruby code as [`starts_at`] reads it.
struct Code<'a> {
    text: &'a str,
    spans: &'a [Span<'a>],
    /// The code with what its strings and comments hold blanked out, byte for byte.
    masked: &'a str,
    kind: Tongue,
    /// The code may change the environment the programs it starts get (`$ENV{X} = …`).
    env_changed: bool,
}

impl Code<'_> {
    /// A start at `span` of the line made of `words` (one shell line where `as_line`).
    fn start(&self, span: Range<usize>, words: Vec<Vec<Piece>>, as_line: bool) -> Start {
        let parts = LineParts::new(words, as_line, self.env_changed, span.start);
        Start::of(span, Some(parts))
    }
}

/// What a string of Perl or Ruby code is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpanKind {
    /// A string that takes what the code puts in it: `"…"`, perl's `qq{…}`, ruby's `%Q(…)`.
    Filled,
    /// A string as it is: `'…'`, perl's `q{…}`, ruby's `%q(…)`.
    Plain,
    /// A list of words: perl's `qw(…)`, ruby's `%w(…)`.
    Words,
    /// A command the language runs as written: backticks, perl's `qx{…}`, ruby's `%x(…)`.
    Command,
    /// A comment, to its line's end.
    Comment,
}

/// A string or a comment of the code: where its quote is, where its text starts, and the text.
#[derive(Debug, Clone)]
struct Span<'a> {
    quote: usize,
    at: usize,
    text: &'a str,
    kind: SpanKind,
}

/// The strings and comments of `code` in `kind`, in order.
fn spans(code: &str, kind: Tongue) -> Vec<Span<'_>> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let before = i.checked_sub(1).map(|j| bytes[j]);
        let word_before = before.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
        // A comment: a `#` at a word's edge (not perl's `$#a`, nor ruby's `#{` in a string).
        if c == b'#' && !before.is_some_and(|b| matches!(b, b'$' | b'@')) {
            let end = code[i..].find('\n').map_or(code.len(), |n| i + n);
            out.push(Span {
                quote: i,
                at: i + 1,
                text: &code[i + 1..end],
                kind: SpanKind::Comment,
            });
            i = end;
            continue;
        }
        // Quote operators: perl's `q`, `qq`, `qw`, `qx`; ruby's `%q`, `%Q`, `%w`, `%W`, `%x`, `%(`.
        let operator = match kind {
            Tongue::Perl if !word_before && c == b'q' => match bytes.get(i + 1) {
                Some(b'q') => Some((2, SpanKind::Filled)),
                Some(b'w') => Some((2, SpanKind::Words)),
                Some(b'x') => Some((2, SpanKind::Command)),
                Some(b) if !b.is_ascii_alphanumeric() && *b != b'_' && !b.is_ascii_whitespace() => {
                    Some((1, SpanKind::Plain))
                }
                _ => None,
            },
            Tongue::Ruby if c == b'%' && !word_before => match bytes.get(i + 1) {
                Some(b'q') => Some((2, SpanKind::Plain)),
                Some(b'Q') => Some((2, SpanKind::Filled)),
                Some(b'w' | b'W' | b'i' | b'I') => Some((2, SpanKind::Words)),
                Some(b'x') => Some((2, SpanKind::Command)),
                Some(b'(' | b'{' | b'[' | b'<') => Some((1, SpanKind::Filled)),
                _ => None,
            },
            _ => None,
        };
        if let Some((skip, span_kind)) = operator {
            let open_at = i + skip;
            if let Some(&open) = bytes.get(open_at) {
                let close = match open {
                    b'{' => b'}',
                    b'(' => b')',
                    b'[' => b']',
                    b'<' => b'>',
                    other if other.is_ascii_punctuation() => other,
                    _ => 0,
                };
                if close != 0 {
                    if let Some(len) = code[open_at + 1..].find(close as char) {
                        let at = open_at + 1;
                        out.push(Span {
                            quote: i,
                            at,
                            text: &code[at..at + len],
                            kind: span_kind,
                        });
                        i = at + len + 1;
                        continue;
                    }
                }
            }
        }
        if matches!(c, b'\'' | b'"' | b'`') {
            let at = i + 1;
            let end = string_end(&code[at..], c).map(|len| at + len);
            let Some(end) = end else {
                i += 1;
                continue;
            };
            let kind = match c {
                b'`' => SpanKind::Command,
                b'"' => SpanKind::Filled,
                _ => SpanKind::Plain,
            };
            out.push(Span {
                quote: i,
                at,
                text: &code[at..end],
                kind,
            });
            i = end + 1;
            continue;
        }
        i += 1;
    }
    out
}

/// Where the string that `body` continues after its opening `quote` ends: the next one no
/// backslash escapes.
fn string_end(body: &str, quote: u8) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b if b == quote => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// `code` with what its strings and comments hold blanked out, byte for byte.
fn masked(code: &str, spans: &[Span]) -> String {
    let mut bytes = code.as_bytes().to_vec();
    for span in spans {
        if let Some(part) = bytes.get_mut(span.at..span.at + span.text.len()) {
            part.fill(b' ');
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| code.to_string())
}

/// Where the bracket that opens at `open` in `masked` closes, past those inside it.
fn closing(masked: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in masked.get(open..)?.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open + i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Where the name a call's `(` at `open` follows starts: its module and name (`FileUtils.rm_rf`,
/// `File::Path::rmtree`), back to a blank or an operator.
fn name_start(masked: &str, open: usize) -> usize {
    let before = &masked[..open];
    let kept = before
        .trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | ':'))
        .len();
    kept
}

/// The arguments of a call whose `(` is just before `open` and whose `)` is at `close`, split at
/// the commas outside brackets; a ruby keyword argument (`chdir: d`) or hash is no argument.
fn split_arguments(masked: &str, open: usize, close: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = open;
    for (i, c) in masked[open..close].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(start..open + i);
                start = open + i + 1;
            }
            _ => {}
        }
    }
    if !masked[start..close].trim().is_empty() {
        out.push(start..close);
    }
    out.retain(|range| {
        let text = masked[range.clone()].trim();
        let keyword = text
            .split_once(':')
            .is_some_and(|(key, rest)| is_word(key) && !rest.starts_with(':'));
        !(keyword || text.contains("=>"))
    });
    out
}

/// Whether `text` is a plain name.
fn is_word(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Whether Perl or Ruby code, its read starts blanked out (`rest`), may start a program or run code
/// the hook does not read: a launcher or a pipe left in it, `fork`, `eval`, perl's `open`, `do`
/// or `require`, backticks, `qx` or `%x`.
pub(super) fn starts_elsewhere(rest: &str, tongue: Tongue) -> bool {
    const WORDS: &[&str] = &[
        "system",
        "exec",
        "spawn",
        "popen",
        "popen2",
        "popen3",
        "capture2",
        "capture2e",
        "capture3",
        "pipeline",
        "fork",
        "eval",
        "instance_eval",
        "class_eval",
        "module_eval",
        "syscall",
    ];
    const PERL: &[&str] = &["open", "do", "require"];
    let spans = spans(rest, tongue);
    if spans.iter().any(|span| span.kind == SpanKind::Command) {
        return true;
    }
    let masked = masked(rest, &spans);
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let found = |name: &&str| {
        masked.match_indices(*name).any(|(at, _)| {
            !word(masked[..at].chars().next_back())
                && !word(masked[at + name.len()..].chars().next())
        })
    };
    WORDS.iter().any(found) || (tongue == Tongue::Perl && PERL.iter().any(found))
}

/// Whether the code may change the environment of the programs it starts: perl's `$ENV{X} = …` or
/// `delete $ENV{X}`, ruby's `ENV['X'] = …`, `ENV.store`, `ENV.update`, `ENV.delete`.
fn env_changed(masked: &str, kind: Tongue) -> bool {
    let flat: String = masked.chars().filter(|c| !c.is_whitespace()).collect();
    match kind {
        Tongue::Perl => {
            flat.contains("delete$ENV") || flat.contains("local$ENV") || {
                flat.match_indices("$ENV{").any(|(at, _)| {
                    let rest = &flat[at..];
                    rest.find('}').is_some_and(|close| {
                        let after = &rest[close + 1..];
                        after.starts_with('=') && !after.starts_with("==")
                    })
                })
            }
        }
        _ => {
            [
                "ENV.store",
                "ENV.update",
                "ENV.delete",
                "ENV.replace",
                "ENV.clear",
            ]
            .iter()
            .any(|call| flat.contains(call))
                || flat.match_indices("ENV[").any(|(at, _)| {
                    let rest = &flat[at..];
                    rest.find(']').is_some_and(|close| {
                        let after = &rest[close + 1..];
                        after.starts_with('=') && !after.starts_with("==")
                    })
                })
        }
    }
}

/// The start a launcher call (`system(…)`, `exec(…)`, ruby's `spawn(…)`, `Process.spawn(…)`,
/// `IO.popen(…)`, `Open3.capture2(…)`, a pipe perl's `open` makes) at `span` makes of its
/// `arguments`: one string a shell runs, or the words themselves.
fn launch(
    code: &Code,
    full: &str,
    arguments: &[Range<usize>],
    span: Range<usize>,
) -> Option<Start> {
    let name = full.rsplit(['.', ':']).next().unwrap_or(full);
    let module = full[..full.len() - name.len()].trim_end_matches(['.', ':']);
    let ruby = code.kind == Tongue::Ruby;
    let launcher = match (module, name) {
        ("" | "Kernel" | "CORE", "system" | "exec") => true,
        ("" | "Kernel" | "Process", "spawn") if ruby => true,
        ("IO", "popen") if ruby => true,
        ("Open3", "capture2" | "capture2e" | "capture3" | "popen2" | "popen2e" | "popen3")
            if ruby =>
        {
            true
        }
        ("", "open") if code.kind == Tongue::Perl => return pipe_open(code, arguments, span),
        _ => false,
    };
    if !launcher {
        return None;
    }
    // ruby's environment hash first (`system({'A' => '1'}, 'make')`) is not the command.
    let arguments: Vec<Range<usize>> = arguments
        .iter()
        .filter(|a| !code.masked[(*a).clone()].trim_start().starts_with('{'))
        .cloned()
        .collect();
    command_of(code, &arguments, span)
}

/// The start of the command `arguments` give: one argument a string a shell runs (a list in it as
/// its words), several the words themselves.
fn command_of(code: &Code, arguments: &[Range<usize>], span: Range<usize>) -> Option<Start> {
    match arguments {
        [] => None,
        [one] => match list_words(code, one.clone()) {
            Some(words) => Some(code.start(span, words, false)),
            None => {
                let line = value_parts(code, one.clone(), 0);
                spells(&line).then(|| code.start(span, vec![line], true))
            }
        },
        many => {
            let words: Vec<Vec<Piece>> = many
                .iter()
                .flat_map(|a| {
                    list_words(code, a.clone())
                        .unwrap_or_else(|| vec![value_parts(code, a.clone(), 0)])
                })
                .collect();
            words
                .iter()
                .any(|w| spells(w))
                .then(|| code.start(span, words, false))
        }
    }
}

/// Whether `parts` hold anything the code spells: a command the code computes in full is its own.
fn spells(parts: &[Piece]) -> bool {
    parts.iter().any(|part| !matches!(part, Piece::Unknown))
}

/// The command a pipe perl's `open` makes: `open(F, "cmd |")`, `open(F, "| cmd")`, or a mode
/// `"-|"` or `"|-"` and the command after it.
fn pipe_open(code: &Code, arguments: &[Range<usize>], span: Range<usize>) -> Option<Start> {
    match arguments {
        [_, mode, rest @ ..] if !rest.is_empty() => {
            let mode = known(&value_parts(code, mode.clone(), 0))?;
            matches!(mode.trim(), "-|" | "|-").then_some(())?;
            command_of(code, rest, span)
        }
        [_, line] => {
            let parts = value_parts(code, line.clone(), 0);
            let first = parts.first().and_then(text_of)?;
            let last = parts.last().and_then(text_of)?;
            let piped = first.trim_start().starts_with('|') || last.trim_end().ends_with('|');
            if !piped {
                return None;
            }
            let trimmed = trimmed_pipe(parts);
            Some(code.start(span, vec![trimmed], true))
        }
        _ => None,
    }
}

/// The text of a part that is one.
fn text_of(part: &Piece) -> Option<&str> {
    match part {
        Piece::Text(text) | Piece::Loose(text) => Some(text),
        _ => None,
    }
}

/// `parts` of a piped open's line without the `|` at its start or end.
fn trimmed_pipe(mut parts: Vec<Piece>) -> Vec<Piece> {
    if let Some(Piece::Text(text)) = parts.first_mut() {
        *text = text.trim_start().trim_start_matches('|').to_string();
    }
    if let Some(Piece::Text(text)) = parts.last_mut() {
        *text = text.trim_end().trim_end_matches('|').to_string();
    }
    parts
}

/// The text `parts` make where all are known.
fn known(parts: &[Piece]) -> Option<String> {
    let mut out = String::new();
    for part in parts {
        match part {
            Piece::Text(text) => out.push_str(text),
            Piece::Pattern {
                text: Some(text), ..
            } => out.push_str(text),
            _ => return None,
        }
    }
    Some(out)
}

/// The words of a list at `range`: `[…]`, `(…)`, perl's `qw(…)`, ruby's `%w(…)`; None for any
/// other value.
fn list_words(code: &Code, range: Range<usize>) -> Option<Vec<Vec<Piece>>> {
    let range = unwrapped_blanks(code.masked, range);
    if let Some(span) = span_of_all(code, &range).filter(|s| s.kind == SpanKind::Words) {
        let words = span.text.split_whitespace();
        return Some(words.map(|w| vec![Piece::Text(w.to_string())]).collect());
    }
    let text = &code.masked[range.clone()];
    if !text.starts_with('[') {
        return None;
    }
    let close = closing(code.masked, range.start)?;
    if close + 1 != range.end {
        return None;
    }
    let elements = split_arguments(code.masked, range.start + 1, close);
    Some(
        elements
            .into_iter()
            .flat_map(|e| {
                list_words(code, e.clone()).unwrap_or_else(|| vec![value_parts(code, e, 0)])
            })
            .collect(),
    )
}

/// `range` of `masked` without the blanks around it.
fn unwrapped_blanks(masked: &str, range: Range<usize>) -> Range<usize> {
    let text = &masked[range.clone()];
    let start = range.start + (text.len() - text.trim_start().len());
    let end = range.start + text.trim_end().len();
    start..end.max(start)
}

/// `range` of `masked` without the blanks around it and the parentheses that hold all of it.
fn unwrapped(masked: &str, mut range: Range<usize>) -> Range<usize> {
    loop {
        range = unwrapped_blanks(masked, range);
        let wrapped = range.len() >= 2
            && masked[range.clone()].starts_with('(')
            && closing(masked, range.start) == Some(range.end - 1);
        if !wrapped {
            return range;
        }
        range = range.start + 1..range.end - 1;
    }
}

/// The string or word list that is all of the value at `range`.
fn span_of_all<'a>(code: &'a Code, range: &Range<usize>) -> Option<&'a Span<'a>> {
    let span = code.spans.iter().find(|s| s.quote >= range.start)?;
    (span.quote == range.start && span.at + span.text.len() + 1 == range.end).then_some(span)
}

/// The parts of the value the expression at `range` makes: the strings it joins (perl's `.`, ruby's
/// `+`), what a string takes in (perl's `"$x"`, ruby's `"#{x}"`), the home the code reads, the
/// paths it makes (`File.join`, `File.expand_path`, `Pathname.new`, perl's `glob`), and a variable
/// it gives a value once; [`Piece::Unknown`] for any other value.
fn value_parts(code: &Code, range: Range<usize>, depth: usize) -> Vec<Piece> {
    let range = unwrapped(code.masked, range);
    if range.is_empty() || depth > MAX_DEPTH {
        return vec![Piece::Unknown];
    }
    let operands = operands(code, range.clone());
    if operands.len() > 1 {
        return operands
            .into_iter()
            .flat_map(|operand| value_parts(code, operand, depth + 1))
            .collect();
    }
    if let Some(span) = span_of_all(code, &range) {
        return string_parts(code, span, depth);
    }
    let spelled = &code.text[range.clone()];
    if reads_home(spelled) || reads_perl_or_ruby_home(spelled) {
        return vec![Piece::Home];
    }
    if let Some(parts) = variable_parts(code, range.clone(), depth) {
        return parts;
    }
    if let Some(parts) = each_file(code, range.clone(), depth) {
        return parts;
    }
    called_parts(code, range, depth).unwrap_or_else(|| vec![Piece::Unknown])
}

/// Whether the value spelled `text` is the home Perl or Ruby code reads ([`HOMES`]).
fn reads_perl_or_ruby_home(text: &str) -> bool {
    let text: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
        .replace('"', "'");
    HOMES.iter().any(|home| text.ends_with(home))
}

/// The operands a join at the top of the value at `range` joins: perl's `.`, ruby's `+`. The value
/// alone where none does.
fn operands(code: &Code, range: Range<usize>) -> Vec<Range<usize>> {
    let bytes = code.masked.as_bytes();
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, range.start);
    for i in range.clone() {
        let joint = match bytes[i] {
            b'(' | b'[' | b'{' => {
                depth += 1;
                false
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                false
            }
            _ if depth > 0 => false,
            b'.' if code.kind == Tongue::Perl => perl_join(bytes, i),
            b'+' if code.kind == Tongue::Ruby => bytes.get(i + 1) != Some(&b'='),
            _ => false,
        };
        if joint {
            out.push(start..i);
            start = i + 1;
        }
    }
    out.push(start..range.end);
    if out.len() > 1 && out.iter().any(|r| code.masked[r.clone()].trim().is_empty()) {
        return vec![range];
    }
    out
}

/// Whether the `.` at `i` of perl code is its join: not a number's point, `..`, `.=` or `->`.
fn perl_join(bytes: &[u8], i: usize) -> bool {
    let before = i.checked_sub(1).map(|j| bytes[j]);
    let after = bytes.get(i + 1).copied();
    let digit = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_digit());
    !(before == Some(b'.') || matches!(after, Some(b'.' | b'=')) || (digit(before) && digit(after)))
}

/// The parts of a string: its text, with what perl's `"…"` (`$name`, `@name`) or ruby's `"…"`
/// (`#{…}`) take in; a command or a word list is a value the hook does not read here.
fn string_parts(code: &Code, span: &Span, depth: usize) -> Vec<Piece> {
    match span.kind {
        SpanKind::Plain => vec![Piece::Text(span.text.to_string())],
        SpanKind::Filled | SpanKind::Command => match code.kind {
            Tongue::Perl => perl_filled(code, span.text, depth),
            _ => ruby_filled(code, span.text, depth),
        },
        SpanKind::Words | SpanKind::Comment => vec![Piece::Unknown],
    }
}

/// A perl `"…"` string's text as parts: a variable in it (`$name`, `${name}`, `@name`, with the
/// subscripts after it) is the home where it reads it (`$ENV{HOME}`), the value the code gives it
/// once ([`assigned_once`]), else unknown; `\$` and `\@` are those characters.
fn perl_filled(code: &Code, text: &str, depth: usize) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut literal = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        let named = after.starts_with(|n: char| n.is_alphabetic() || matches!(n, '_' | '{' | ':'));
        match c {
            '\\' if after.starts_with(['$', '@', '\\', '"']) => {
                literal.push_str(&after[..1]);
                rest = &after[1..];
            }
            '\\' if after.starts_with('n') => {
                literal.push('\n');
                rest = &after[1..];
            }
            '$' | '@' if named => {
                let end = 1 + perl_variable_len(after);
                out.push(Piece::Text(std::mem::take(&mut literal)));
                let variable = &rest[..end];
                out.extend(perl_variable(code, variable, depth));
                rest = &rest[end..];
            }
            _ => {
                literal.push(c);
                rest = after;
            }
        }
    }
    out.push(Piece::Text(literal));
    out
}

/// What the perl variable `variable` (as spelled in a string) stands for.
fn perl_variable(code: &Code, variable: &str, depth: usize) -> Vec<Piece> {
    if reads_perl_or_ruby_home(variable) {
        return vec![Piece::Home];
    }
    let name = variable.trim_start_matches('$');
    if variable.starts_with('$') && is_word(name) {
        if let Some(given) = assigned_once(code, variable) {
            return value_parts(code, given, depth + 1);
        }
    }
    vec![Piece::Unknown]
}

/// How long the perl variable that `text` starts past its `$` or `@` is: its name or `{name}`, and
/// the subscripts after it (`ENV{HOME}`, `h->{k}[0]`).
fn perl_variable_len(text: &str) -> usize {
    let mut end = match text.strip_prefix('{') {
        Some(inner) => inner.find('}').map_or(text.len(), |i| i + 2),
        None => text
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':')))
            .unwrap_or(text.len()),
    };
    loop {
        let rest = &text[end..];
        let subscript = rest.strip_prefix("->").unwrap_or(rest);
        let close = match subscript.chars().next() {
            Some('{') => '}',
            Some('[') => ']',
            _ => return end,
        };
        let Some(i) = subscript.find(close) else {
            return end;
        };
        end += rest.len() - subscript.len() + i + 1;
    }
}

/// A ruby `"…"` string's text as parts: each `#{…}` is the home where it reads it, a variable the
/// code gives a value once ([`assigned_once`]), else unknown.
fn ruby_filled(code: &Code, text: &str, depth: usize) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("#{") {
        let after = &rest[at + 2..];
        let Some(end) = after.find('}') else {
            break;
        };
        out.push(Piece::Text(rest[..at].replace("\\n", "\n")));
        let inner = after[..end].trim();
        if reads_home(inner) || reads_perl_or_ruby_home(inner) {
            out.push(Piece::Home);
        } else if let Some(given) = is_word(inner).then(|| assigned_once(code, inner)).flatten() {
            out.extend(value_parts(code, given, depth + 1));
        } else {
            out.push(Piece::Unknown);
        }
        rest = &after[end + 1..];
    }
    out.push(Piece::Text(rest.replace("\\n", "\n")));
    out
}

/// The value of a variable spelled at `range` (perl's `$d`, ruby's `d`) that the code gives one
/// once ([`assigned_once`]); None for anything else.
fn variable_parts(code: &Code, range: Range<usize>, depth: usize) -> Option<Vec<Piece>> {
    let name = code.masked[range.clone()].trim();
    let variable = match code.kind {
        Tongue::Perl => name
            .strip_prefix('$')
            .filter(|n| is_word(n))
            .map(|_| name)?,
        _ => Some(name)
            .filter(|n| is_word(n) && n.starts_with(|c: char| c.is_lowercase() || c == '_'))?,
    };
    let given = assigned_once(code, variable)?;
    Some(value_parts(code, given, depth + 1))
}

/// Where the value is that the code gives the variable `variable` (perl's `$d`, ruby's `d`), when
/// it gives it one once: `my $d = …;`, `our $d = …`, `$d = …`, ruby's `d = …`. None where it gets
/// more than one, is changed in place (`.=`, `+=`, `=~`, `<<`, `chomp`, `chop`), is a loop's or a
/// block's (`for my $d (…)`, `|d|`), or gets its value from a list.
fn assigned_once(code: &Code, variable: &str) -> Option<Range<usize>> {
    let masked = code.masked;
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut given = None;
    for (at, _) in masked.match_indices(variable) {
        let end = at + variable.len();
        let before = masked[..at].chars().next_back();
        if word(masked[end..].chars().next())
            || (code.kind == Tongue::Ruby
                && (word(before) || matches!(before, Some('.' | ':' | '@' | '$'))))
        {
            continue;
        }
        let head = masked[..at].trim_end();
        if head.ends_with('|')
            || head.ends_with("for")
            || head.ends_with("foreach")
            || head.ends_with("chomp(")
            || head.ends_with("chop(")
            || head.ends_with("chomp")
            || head.ends_with("chop")
            || head.ends_with("my (")
            || head.ends_with("my(")
            || head.ends_with(',')
        {
            return None;
        }
        let after = masked[end..].trim_start();
        let changed = [
            "=~", ".=", "+=", "-=", "*=", "||=", "&&=", "//=", "<<", "x=",
        ]
        .iter()
        .any(|op| after.starts_with(op));
        if changed {
            return None;
        }
        if after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>") {
            if given.is_some() {
                return None;
            }
            let from = masked.len() - after.len() + 1;
            let to = masked[from..]
                .find([';', '\n'])
                .map_or(masked.len(), |i| from + i);
            given = Some(from..to);
        }
    }
    given
}

/// The value of a loop's variable over the files a pattern matches ([`globs`]): perl's `$_` and `$f` of
/// `for my $f (glob($p)) {…}` and `… for glob($p)`, ruby's `f` of `Dir.glob(p).each { |f| … }` and
/// `for f in Dir[p]`. None for any other variable.
fn each_file(code: &Code, range: Range<usize>, depth: usize) -> Option<Vec<Piece>> {
    let masked = code.masked;
    let name = masked.get(range.clone())?.trim();
    let list = match code.kind {
        Tongue::Perl => perl_list(masked, name, &range)?,
        Tongue::Ruby if is_word(name) => ruby_list(masked, name, range.start)?,
        _ => return None,
    };
    let spelled = masked[list.clone()].trim();
    let list = match spelled.starts_with('@') && is_word(&spelled[1..]) {
        true => assigned_once(code, spelled)?,
        false => list,
    };
    let made = value_parts(code, list, depth + 1);
    let each = |part: &Piece| matches!(part, Piece::Pattern { .. });
    made.iter().any(each).then_some(made)
}

/// The list the perl loop goes through whose variable is `name` where it stands at `range`.
fn perl_list(masked: &str, name: &str, range: &Range<usize>) -> Option<Range<usize>> {
    let variable = name.strip_prefix('$').filter(|n| is_word(n))?;
    let rest = &masked[range.end..];
    let rest = &rest[..rest.find([';', '\n', '}']).unwrap_or(rest.len())];
    if variable == "_" {
        // `unlink $_ for glob($p);`
        let after = [" for ", " foreach "];
        let mut after = after
            .iter()
            .filter_map(|word| Some(rest.find(word)? + word.len()));
        if let Some(at) = after.next() {
            return Some(range.end + at..range.end + rest.len());
        }
    }
    let before = &masked[..range.start];
    let open = before.match_indices("for").filter_map(|(at, _)| {
        let head = before[at + 3..]
            .strip_prefix("each")
            .unwrap_or(&before[at + 3..])
            .trim_start();
        let head = head.strip_prefix("my ").unwrap_or(head).trim_start();
        let head = match variable == "_" {
            true => head,
            false => head.strip_prefix(name)?.trim_start(),
        };
        head.starts_with('(').then(|| before.len() - head.len() + 1)
    });
    let open = open.last()?;
    let mut depth = 0usize;
    let close = masked[open..].char_indices().find_map(|(at, c)| match c {
        '(' | '[' | '{' => {
            depth += 1;
            None
        }
        ')' | ']' | '}' if depth == 0 => Some(at),
        ')' | ']' | '}' => {
            depth -= 1;
            None
        }
        _ => None,
    })?;
    Some(open..open + close)
}

/// The list the ruby block or loop goes through whose variable is `name` where it is used at `at`.
fn ruby_list(masked: &str, name: &str, at: usize) -> Option<Range<usize>> {
    let before = &masked[..at];
    let block = before.rfind(&format!("|{name}|"));
    let word = before.rfind(&format!("for {name} in "));
    if let Some(from) = word.filter(|word| block.is_none_or(|block| block < *word)) {
        let from = from + format!("for {name} in ").len();
        let line = masked[from..].split(['\n', ';']).next()?;
        let list = line.split(" do").next()?;
        return Some(from..from + list.len());
    }
    let head = before[..block?].trim_end();
    let head = head
        .strip_suffix('{')
        .or(head.strip_suffix("do"))?
        .trim_end();
    let end = ["each", "each_entry", "map", "select"]
        .iter()
        .find_map(|method| head.strip_suffix(method)?.strip_suffix('.'))
        .unwrap_or(head)
        .len();
    Some(globs::expression_before(masked, end)..end)
}

/// The parts of a call that makes a path: perl's `glob`, ruby's `File.join`, `File.expand_path`,
/// `File.absolute_path`, `Pathname.new`, `Pathname(…)`, and `.to_s` or `.to_path` on one; None for
/// any other call.
fn called_parts(code: &Code, range: Range<usize>, depth: usize) -> Option<Vec<Piece>> {
    let masked = code.masked;
    let text = &masked[range.clone()];
    // `….to_s`, `….to_path`, `….expand_path` (ruby, no parentheses).
    for method in [".to_s", ".to_path", ".to_str"] {
        if let Some(of) = text.strip_suffix(method) {
            return Some(value_parts(
                code,
                range.start..range.start + of.len(),
                depth + 1,
            ));
        }
    }
    let value = |from: usize, to: usize| value_parts(code, from..to, depth + 1);
    if code.kind == Tongue::Ruby {
        // `File.delete(*Dir.glob(p))`, `Dir[p]`
        if text.starts_with('*') {
            return Some(value(range.start + 1, range.end));
        }
        if text.starts_with("Dir[") && text.ends_with(']') {
            let pattern = value(range.start + "Dir[".len(), range.end - 1);
            return Some(as_pattern(pattern, Dialect::Ruby));
        }
    }
    if code.kind == Tongue::Perl {
        // `glob $p`, `<~/x*>`
        if text.starts_with("glob ") && !text["glob ".len()..].trim_start().starts_with('(') {
            let pattern = value(range.start + "glob ".len(), range.end);
            return Some(as_pattern(home_expanded(pattern), Dialect::Perl));
        }
        let angled = code.text[range.clone()]
            .strip_prefix('<')
            .and_then(|t| t.strip_suffix('>'));
        if let Some(pattern) = angled.filter(|text| !text.contains(['$', '@', '<', '>'])) {
            let pattern = vec![Piece::Text(pattern.to_string())];
            return Some(as_pattern(home_expanded(pattern), Dialect::Perl));
        }
    }
    if !text.ends_with(')') {
        return None;
    }
    let close = range.end - 1;
    let open = opening(masked, range.start, close)?;
    let full = masked[range.start..open].trim();
    let arguments = split_arguments(masked, open + 1, close);
    let args: Vec<Vec<Piece>> = arguments
        .iter()
        .map(|a| value_parts(code, a.clone(), depth + 1))
        .collect();
    let one = || args.first().cloned().filter(|_| args.len() == 1);
    match full {
        "glob" if code.kind == Tongue::Perl => {
            one().map(|pattern| as_pattern(home_expanded(pattern), Dialect::Perl))
        }
        "bsd_glob" | "File::Glob::bsd_glob" if code.kind == Tongue::Perl => {
            let pattern = args.first().cloned()?;
            Some(as_pattern(home_expanded(pattern), Dialect::BsdGlob))
        }
        "Dir.glob" => Some(as_pattern(args.first().cloned()?, Dialect::Ruby)),
        "File.join" => Some(joined(args)),
        "File.expand_path" | "File.absolute_path" => match args.as_slice() {
            [path] => Some(home_expanded(path.clone())),
            [path, base] if !starts_absolute(path) => {
                Some(joined(vec![home_expanded(base.clone()), path.clone()]))
            }
            [path, _] => Some(home_expanded(path.clone())),
            _ => None,
        },
        "Pathname.new" | "Pathname" | "String" => one(),
        _ => None,
    }
}

/// Where the bracket opens, at or past `start`, that the one at `close` in `masked` closes.
fn opening(masked: &str, start: usize, close: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in masked[start..close].char_indices().rev() {
        match c {
            ')' | ']' | '}' => depth += 1,
            '(' | '[' | '{' if depth == 0 => return Some(start + i),
            '(' | '[' | '{' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// Whether the path `parts` make starts at the root or the home.
fn starts_absolute(parts: &[Piece]) -> bool {
    match parts.first() {
        Some(Piece::Home) => true,
        Some(Piece::Text(text)) => text.starts_with('/') || text.starts_with('~'),
        _ => false,
    }
}

/// The path `parts` make joined with `/`.
fn joined(parts: Vec<Vec<Piece>>) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    for part in parts {
        let ends_in_slash = matches!(out.last(), Some(Piece::Text(text)) if text.ends_with('/'));
        if !out.is_empty() && !ends_in_slash {
            out.push(Piece::Text("/".to_string()));
        }
        out.extend(part);
    }
    out
}

/// The calls that run a string as code: perl's and ruby's `eval`, ruby's `instance_eval`,
/// `class_eval`, `module_eval`.
fn runs_code(full: &str, kind: Tongue) -> bool {
    let name = full.rsplit(['.', ':']).next().unwrap_or(full);
    match kind {
        Tongue::Perl => name == "eval",
        _ => matches!(
            name,
            "eval" | "instance_eval" | "class_eval" | "module_eval"
        ),
    }
}

/// The text of the value at `range` where the code spells all of it.
fn spelled_in_full(code: &Code, range: Range<usize>) -> Option<String> {
    known(&value_parts(code, range, 0))
}

/// What an in-process file call does, as a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileOp {
    RemoveTree,
    Remove,
    RemoveDir,
    Move,
    Copy(bool),
    Owner(bool),
    Mode(bool),
}

/// The file call named `name` of `module` in `kind`, and where its paths start (`from`) and its
/// owner or mode is (`setting`); None for any other call.
fn file_op(kind: Tongue, module: &str, name: &str) -> Option<(FileOp, usize, Option<usize>)> {
    use FileOp::*;
    let perl = kind == Tongue::Perl && matches!(module, "" | "File::Path" | "File::Copy");
    let ruby = kind == Tongue::Ruby;
    Some(match (module, name) {
        (_, "unlink") if perl => (Remove, 0, None),
        (_, "rmdir") if perl => (RemoveDir, 0, None),
        (_, "rename" | "move" | "mv") if perl => (Move, 0, None),
        (_, "copy" | "cp") if perl => (Copy(false), 0, None),
        (_, "rmtree" | "remove_tree") if perl => (RemoveTree, 0, None),
        (_, "chown") if perl => (Owner(false), 2, Some(0)),
        (_, "chmod") if perl => (Mode(false), 1, Some(0)),
        ("FileUtils", "rm" | "rm_f" | "remove" | "safe_unlink") if ruby => (Remove, 0, None),
        ("FileUtils", "rm_r" | "rm_rf" | "remove_dir" | "remove_entry" | "rmtree") if ruby => {
            (RemoveTree, 0, None)
        }
        ("FileUtils", "rmdir") if ruby => (RemoveDir, 0, None),
        ("FileUtils", "mv" | "move") if ruby => (Move, 0, None),
        ("FileUtils", "cp" | "copy" | "copy_file") if ruby => (Copy(false), 0, None),
        ("FileUtils", "cp_r" | "copy_entry") if ruby => (Copy(true), 0, None),
        ("FileUtils", "chown") if ruby => (Owner(false), 2, Some(0)),
        ("FileUtils", "chown_R") if ruby => (Owner(true), 2, Some(0)),
        ("FileUtils", "chmod") if ruby => (Mode(false), 1, Some(0)),
        ("FileUtils", "chmod_R") if ruby => (Mode(true), 1, Some(0)),
        ("File", "delete" | "unlink") if ruby => (Remove, 0, None),
        ("File", "rename") if ruby => (Move, 0, None),
        ("File", "chown") if ruby => (Owner(false), 2, Some(0)),
        ("File", "chmod") if ruby => (Mode(false), 1, Some(0)),
        ("Dir", "rmdir" | "delete" | "unlink") if ruby => (RemoveDir, 0, None),
        _ => return None,
    })
}

/// What the call `name` of `module` with `arguments` does to a file it writes over, as the words of a
/// command, and the file: perl's `open(my $f, '>', $p)` and `truncate($p, 0)`, ruby's `File.write(p, …)`,
/// `File.open(p, 'w')`. None for any other call.
fn file_write(
    code: &Code,
    module: &str,
    name: &str,
    arguments: &[Range<usize>],
) -> Option<(Vec<Vec<Piece>>, Vec<Piece>)> {
    let words = |line: &str| -> Vec<Vec<Piece>> {
        let words = line.split(' ');
        words
            .map(|word| vec![Piece::Text(word.to_string())])
            .collect()
    };
    let spelled = |at: usize| spelled_in_full(code, arguments.get(at)?.clone());
    let path = |at: usize| Some(value_parts(code, arguments.get(at)?.clone(), 0));
    match (code.kind, module, name) {
        (Tongue::Perl, "", "open") => {
            let mode = spelled(1)?;
            let written = mode.trim().trim_start_matches('+').strip_prefix('>')?;
            let (line, written) = match written.strip_prefix('>') {
                Some(written) => ("tee -a", written),
                None => ("tee", written),
            };
            // `open(F, ">$p")` has the file in the mode.
            let file = written.trim().to_string();
            let path = match file.is_empty() || file.starts_with(':') {
                true => path(2)?,
                false => vec![Piece::Text(file)],
            };
            Some((words(line), path))
        }
        (Tongue::Perl, "", "truncate") | (Tongue::Ruby, "File", "truncate") => {
            Some((words("truncate -s 0"), path(0)?))
        }
        (Tongue::Ruby, "File" | "IO", "write" | "binwrite") => Some((words("tee"), path(0)?)),
        (Tongue::Ruby, "File", "open" | "new") => match spelled(1)?.chars().next()? {
            'w' => Some((words("tee"), path(0)?)),
            'a' => Some((words("tee -a"), path(0)?)),
            _ => None,
        },
        _ => None,
    }
}

/// The start of the in-process file call `full` (module and name) with `arguments`, at `span`.
fn file_call(
    code: &Code,
    full: &str,
    arguments: &[Range<usize>],
    span: Range<usize>,
) -> Option<Start> {
    let name = full.rsplit(['.', ':']).next().unwrap_or(full);
    let module = full[..full.len() - name.len()].trim_end_matches(['.', ':']);
    if let Some((words, path)) = file_write(code, module, name, arguments) {
        let parts = LineParts::new(
            [words, vec![path]].concat(),
            false,
            code.env_changed,
            span.start,
        );
        return Some(Start::file_write(span, parts, "", false));
    }
    let (op, from, setting) = file_op(code.kind, module, name)?;
    let paths: Vec<Vec<Piece>> = arguments
        .iter()
        .skip(from)
        .flat_map(|a| {
            list_words(code, a.clone()).unwrap_or_else(|| vec![value_parts(code, a.clone(), 0)])
        })
        .collect();
    let paths = match op {
        FileOp::Move | FileOp::Copy(_) => paths.into_iter().take(2).collect(),
        _ => paths,
    };
    if paths.is_empty() {
        return None;
    }
    let text = |word: &str| vec![Piece::Text(word.to_string())];
    let mut words: Vec<Vec<Piece>> = match op {
        FileOp::RemoveTree => vec![text("rm"), text("-rf")],
        FileOp::Remove => vec![text("rm")],
        FileOp::RemoveDir => vec![text("rmdir")],
        FileOp::Move => vec![text("mv")],
        FileOp::Copy(false) => vec![text("cp")],
        FileOp::Copy(true) => vec![text("cp"), text("-r")],
        FileOp::Owner(tree) | FileOp::Mode(tree) => {
            let program = if matches!(op, FileOp::Owner(_)) {
                "chown"
            } else {
                "chmod"
            };
            let mut words = vec![text(program)];
            if tree {
                words.push(text("-R"));
            }
            words
        }
    };
    match (op, setting) {
        (FileOp::Owner(_), Some(at)) => words.push(owner(code, arguments, at)?),
        (FileOp::Mode(_), Some(at)) => words.push(
            arguments
                .get(at)
                .map_or(vec![Piece::Unknown], |a| mode(code, a.clone())),
        ),
        _ => {}
    }
    words.extend(paths);
    let parts = LineParts::new(words, false, code.env_changed, span.start);
    Some(Start::file_call(span, parts))
}

/// The owner a call gives in its arguments at `at` and after it (a user and a group: a number, a
/// name, or `-1`, `undef` and `nil` for no change), as `chown` takes it; None where it changes
/// neither.
fn owner(code: &Code, arguments: &[Range<usize>], at: usize) -> Option<Vec<Piece>> {
    let part = |i: usize| -> Option<Vec<Piece>> {
        let range = arguments.get(i)?;
        match code.masked[range.clone()].trim() {
            "-1" | "undef" | "nil" => None,
            number if number.parse::<u32>().is_ok() => Some(vec![Piece::Text(number.to_string())]),
            _ => Some(value_parts(code, range.clone(), 0)),
        }
    };
    match (part(at), part(at + 1)) {
        (None, None) => None,
        (Some(user), None) => Some(user),
        (None, Some(group)) => Some([vec![Piece::Text(":".to_string())], group].concat()),
        (Some(user), Some(group)) => {
            Some([user, vec![Piece::Text(":".to_string())], group].concat())
        }
    }
}

/// The mode a call gives at `range`, as `chmod` takes it: a number as its octal digits (`0700` and
/// `448` are `700`), a string as it is (`'u+x'`), else unknown.
fn mode(code: &Code, range: Range<usize>) -> Vec<Piece> {
    let text = code.masked[range.clone()]
        .trim()
        .to_lowercase()
        .replace('_', "");
    let value = if let Some(digits) = text.strip_prefix("0o") {
        u32::from_str_radix(digits, 8).ok()
    } else if let Some(digits) = text.strip_prefix("0x") {
        u32::from_str_radix(digits, 16).ok()
    } else if text.len() > 1 && text.starts_with('0') {
        u32::from_str_radix(&text[1..], 8).ok()
    } else {
        text.parse::<u32>().ok()
    };
    match value {
        Some(mode) => vec![Piece::Text(format!("{mode:o}"))],
        None => value_parts(code, range, 0),
    }
}

/// The calls at the head of a statement with no parentheses: `system "…"`, `exec "…"`,
/// `eval "…"`, perl's `unlink $f, "x"`, ruby's `FileUtils.rm_rf dir`.
fn bare_calls(code: &Code, depth: usize) -> Vec<Start> {
    let masked = code.masked;
    let mut out = Vec::new();
    for statement in statements(masked, code.kind) {
        if out.len() >= MAX_STARTS {
            break;
        }
        let text = &masked[statement.clone()];
        let head = text.trim_start();
        // Past the parameters of ruby's block: `{ |f| FileUtils.rm_r f }`.
        let block = head.strip_prefix('|').and_then(|head| head.split_once('|'));
        let block = block.filter(|_| code.kind == Tongue::Ruby);
        let head = block.map_or(head, |(_, head)| head.trim_start());
        let at = statement.end - head.len();
        let name_len = head
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':' | '.')))
            .unwrap_or(head.len());
        let full = &head[..name_len];
        let rest = head[name_len..].trim_start();
        if rest.is_empty()
            || rest.starts_with([
                '(', '=', ',', '-', '.', '[', '{', '!', '~', '<', '>', '?', '|', '&', '+', '*',
                '/', ';',
            ])
        {
            continue;
        }
        let args_at = statement.end - rest.len();
        let arguments = split_arguments(masked, args_at, statement.end);
        let span = at..statement.end;
        if let Some(start) = launch(code, full, &arguments, span.clone()) {
            out.push(start);
        } else if let Some(start) = file_call(code, full, &arguments, span.clone()) {
            out.push(start);
        } else if depth == 0 && runs_code(full, code.kind) {
            if let Some(inner) = arguments
                .first()
                .and_then(|a| spelled_in_full(code, a.clone()))
            {
                for mut start in starts_at(&inner, code.kind, depth + 1) {
                    start.span = span.clone();
                    out.push(start);
                }
            }
        }
    }
    out
}

/// The statements of code (masked): what lies between `;`, line ends (ruby's), and the braces of
/// blocks, not those of perl's subscripts (`$ENV{HOME}`).
fn statements(masked: &str, kind: Tongue) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut braces: Vec<bool> = Vec::new();
    let mut start = 0;
    for (i, b) in masked.bytes().enumerate() {
        let edge = match b {
            b';' => true,
            b'\n' => kind == Tongue::Ruby || braces.iter().all(|subscript| !subscript),
            b'{' => {
                let subscript = subscript_at(masked, i);
                braces.push(subscript);
                !subscript
            }
            b'}' => !braces.pop().unwrap_or(false),
            _ => false,
        };
        if edge {
            out.push(start..i);
            start = i + 1;
        }
    }
    out.push(start..masked.len());
    out
}

/// Whether the `{` at `open` of perl code opens a subscript: after a variable (`$ENV{`, `@h{`), an
/// arrow (`->{`) or another subscript (`}{`, `]{`).
fn subscript_at(text: &str, open: usize) -> bool {
    let before = &text[..open];
    if before.ends_with(['}', ']']) || before.ends_with("->") {
        return true;
    }
    let name = before.trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | ':'));
    name.len() < before.len() && name.ends_with(['$', '@', '%'])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(kind: Tongue, code: &str) -> Vec<String> {
        starts(code, kind)
            .into_iter()
            .filter_map(|start| start.launched)
            .collect()
    }

    #[test]
    fn what_perl_and_ruby_start_is_the_line_that_runs_the_same() {
        let part = crate::gates::codeuse::CODE_PART;
        for (kind, code, want) in [
            (
                Tongue::Perl,
                "system(\"rm -rf ~\")",
                vec!["rm -rf ~".to_string()],
            ),
            (
                Tongue::Perl,
                "system('rm', '-rf', '/')",
                vec!["rm -rf /".into()],
            ),
            (
                Tongue::Perl,
                "my $o = `rm -rf ~`; print $o",
                vec!["rm -rf ~".into()],
            ),
            (Tongue::Perl, "print qx{rm -rf ~}", vec!["rm -rf ~".into()]),
            (
                Tongue::Perl,
                "system \"rm -rf ~\";",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Perl,
                "system('rm', '-rf', $ENV{HOME}.'/.claude')",
                vec!["rm -rf ~/.claude".into()],
            ),
            (
                Tongue::Perl,
                "system(\"rm -rf $ENV{HOME}/.claude\")",
                vec!["rm -rf ~/.claude".into()],
            ),
            (
                Tongue::Perl,
                "system(\"rm -rf $dir/x\")",
                vec![format!("rm -rf {part}/x")],
            ),
            (
                Tongue::Perl,
                "my $d = \"$ENV{HOME}\"; system(\"rm -rf $d\")",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Perl,
                "my $d = 'build'; $d .= '/x'; system(\"rm -rf $d\")",
                vec![format!("rm -rf {part}")],
            ),
            (
                Tongue::Perl,
                "open(my $f, '-|', 'solana', 'balance')",
                vec!["solana balance".into()],
            ),
            (
                Tongue::Perl,
                "open(F, \"solana balance |\")",
                vec!["solana balance ".into()],
            ),
            (
                Tongue::Perl,
                "eval \"system('rm -rf ~')\"",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Perl,
                "use File::Path qw(rmtree); rmtree($ENV{HOME})",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Perl,
                "unlink glob(\"~/.config/solana/id.json\")",
                vec!["rm ~/.config/solana/id.json".into()],
            ),
            (
                Tongue::Perl,
                "rename(\"$ENV{HOME}/Documents\", \"/tmp/x\")",
                vec!["mv ~/Documents /tmp/x".into()],
            ),
            (
                Tongue::Perl,
                "chmod 0, $ENV{HOME}.\"/.claude\"",
                vec!["chmod 0 ~/.claude".into()],
            ),
            (
                Tongue::Ruby,
                "system(\"rm -rf ~\")",
                vec!["rm -rf ~".into()],
            ),
            (Tongue::Ruby, "puts `rm -rf ~`", vec!["rm -rf ~".into()]),
            (Tongue::Ruby, "puts %x(rm -rf ~)", vec!["rm -rf ~".into()]),
            (
                Tongue::Ruby,
                "system(\"rm -rf #{d}\")",
                vec![format!("rm -rf {part}")],
            ),
            (
                Tongue::Ruby,
                "system(\"rm\", \"-rf\", Dir.home)",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Ruby,
                "system('rm', '-rf', File.join(Dir.home, '.claude'))",
                vec!["rm -rf ~/.claude".into()],
            ),
            (
                Tongue::Ruby,
                "d = Dir.home\nsystem(\"rm -rf #{d}\")",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Ruby,
                "spawn({'A' => '1'}, 'make')",
                vec!["make".into()],
            ),
            (
                Tongue::Ruby,
                "IO.popen(['solana', 'balance'])",
                vec!["solana balance".into()],
            ),
            (
                Tongue::Ruby,
                "eval(\"system('rm -rf ~')\")",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Ruby,
                "require 'fileutils'; FileUtils.rm_rf(Dir.home)",
                vec!["rm -rf ~".into()],
            ),
            (
                Tongue::Ruby,
                "require 'fileutils'; FileUtils.rm_rf Dir.home",
                vec!["rm -rf ~".into()],
            ),
            (Tongue::Ruby, "File.delete('a', 'b')", vec!["rm a b".into()]),
            (
                Tongue::Ruby,
                "FileUtils.cp_r(File.expand_path(\"~/.aws\"), \"/tmp/a\")",
                vec!["cp -r ~/.aws /tmp/a".into()],
            ),
        ] {
            assert_eq!(lines(kind, code), want, "{code}");
        }
        for (kind, code) in [
            (Tongue::Perl, "print \"rm -rf /\\n\""),
            (Tongue::Perl, "system($cmd)"),
            (Tongue::Perl, "# system('rm -rf ~')"),
            (Tongue::Ruby, "puts 'rm -rf ~'"),
            (Tongue::Ruby, "x = 'a'.sub('a', 'b')"),
            (Tongue::Perl, "eval { system('x') } # a block, not a string"),
        ] {
            let found = lines(kind, code);
            assert!(
                found.is_empty() || code.contains("a block"),
                "{code}: {found:?}"
            );
        }
    }
}

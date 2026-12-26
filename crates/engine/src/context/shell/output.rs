use crate::gates::encoded;

use super::family::TRANSPARENT;
use super::lexer::after_reserved;
use super::{
    assignment_name, base_name, could_spell_family, functions, is_reserved, variables, Output,
    Parsed, Pending, SimpleCommand, Word, FAMILY,
};

/// Programs whose arguments (or here-string) are the text they write: `echo 'solana …' > x.sh`.
pub(super) const EMITTERS: &[&str] = &["echo", "printf", "print"];

/// The text that `cmd`, an `echo`, `printf` or `print`, writes ([`emitted_text`]), where the line
/// spells all of it out; `None` for another command, or one with an expansion.
pub fn emitted_by(cmd: &SimpleCommand) -> Option<String> {
    let args = cmd.words.get(1..).unwrap_or_default();
    if args.iter().any(|w| w.dynamic) {
        return None;
    }
    emitted_text(&cmd.program(), args, &[])
}

/// The text an emitter writes (`echo`/`printf` arguments, a here-string), with `\n` read as a
/// newline. `None` for any other program: what it writes is its output, not its words.
fn emitted_text(program: &str, args: &[Word], herestrings: &[Word]) -> Option<String> {
    if program == "printf" {
        let args: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
        return Some(printf_text(&args).replace("\\n", "\n"));
    }
    if EMITTERS.contains(&program) {
        let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
        let flags = texts
            .iter()
            .take_while(|t| {
                t.len() > 1
                    && t.starts_with('-')
                    && t[1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E' | 'r'))
            })
            .count();
        let options = texts[..flags].concat();
        let words = texts[flags..].join(" ");
        // `echo -e` (the last of `-e`/`-E` wins) and zsh's `print` (unless `-r`) decode
        // backslash escapes.
        let decodes = match program {
            "echo" => options.chars().rfind(|c| matches!(c, 'e' | 'E')) == Some('e'),
            _ => !options.contains('r'),
        };
        return Some(if decodes {
            decode_escapes(&words)
        } else {
            words.replace("\\n", "\n")
        });
    }
    if !herestrings.is_empty() && matches!(program, "cat" | "tee") {
        let words: Vec<&str> = herestrings.iter().map(|w| w.text.as_str()).collect();
        return Some(words.join(" ").replace("\\n", "\n"));
    }
    if program == "ls" {
        return listed_names(args);
    }
    None
}

/// The names `ls -d` writes, one to a line: its operands as the shell finds them, or `.` with none
/// (`ls -d ~/D* | xargs chmod 000`). `None` for another `ls`: without `-d` it writes what a folder
/// holds, and `-l` and the like write more than names.
fn listed_names(args: &[Word]) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    let (mut names_only, mut ended) = (false, false);
    for word in args {
        let text = word.text.as_str();
        if !ended && text == "--" {
            ended = true;
            continue;
        }
        if !ended && text.starts_with("--") {
            return None;
        }
        if !ended && text.len() > 1 && text.starts_with('-') {
            if !text[1..].chars().all(|c| "d1aAFpGHL".contains(c)) {
                return None;
            }
            names_only |= text.contains('d');
            continue;
        }
        names.push(text);
    }
    if !names_only {
        return None;
    }
    Some(match names.is_empty() {
        true => ".".to_string(),
        false => names.join("\n"),
    })
}

/// What `printf FORMAT ARGS…` writes, best effort: each conversion (`%s`, `%b`, `%5d`, …)
/// takes the next argument verbatim, and the format repeats while arguments remain (as printf
/// does). A format it cannot follow (`%*d`, a trailing `%`): the format, then all its
/// arguments, on separate lines.
pub(super) fn printf_text(args: &[&str]) -> String {
    let mut args = args;
    if args.first() == Some(&"-v") {
        args = args.get(2..).unwrap_or_default();
    }
    if args.first() == Some(&"--") {
        args = args.get(1..).unwrap_or_default();
    }
    let Some((format, rest)) = args.split_first() else {
        return String::new();
    };
    let format: Vec<char> = format.chars().collect();
    let mut values = rest.iter();
    let mut out = String::new();
    loop {
        let mut conversions = 0;
        let mut i = 0;
        while let Some(&c) = format.get(i) {
            i += 1;
            if c != '%' {
                out.push(c);
                continue;
            }
            if format.get(i) == Some(&'%') {
                i += 1;
                out.push('%');
                continue;
            }
            while let Some(&f) = format.get(i) {
                match f {
                    '-' | '+' | ' ' | '#' | '0'..='9' | '.' => {}
                    // A width or precision taken from the next argument.
                    '*' => {
                        values.next();
                    }
                    _ => break,
                }
                i += 1;
            }
            if !format.get(i).is_some_and(|c| c.is_ascii_alphabetic()) {
                let format: String = format.iter().collect();
                return format!("{format}\n{}", rest.join(" "));
            }
            i += 1;
            conversions += 1;
            out.push_str(values.next().copied().unwrap_or_default());
        }
        if conversions == 0 || values.len() == 0 {
            break;
        }
    }
    decode_escapes(&out)
}

/// The backslash escapes `printf` (format and `%b`) and `echo -e` decode: `\n`, `\t`, `\\`,
/// `\xHH` and octal `\NNN` / `\0NNN`, so `\x73olana` reads as `solana`. Others stay as written.
fn decode_escapes(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c != '\\' || i >= chars.len() {
            out.push(c);
            continue;
        }
        let next = chars[i];
        let digits = |from: usize, max: usize, radix: u32| -> (u32, usize) {
            let mut value = 0u32;
            let mut n = 0;
            while n < max {
                match chars.get(from + n).and_then(|d| d.to_digit(radix)) {
                    Some(d) => value = value * radix + d,
                    None => break,
                }
                n += 1;
            }
            (value, n)
        };
        match next {
            'n' => {
                out.push('\n');
                i += 1;
            }
            't' => {
                out.push('\t');
                i += 1;
            }
            '\\' => {
                out.push('\\');
                i += 1;
            }
            'x' => {
                let (value, n) = digits(i + 1, 2, 16);
                match char::from_u32(value).filter(|_| n > 0) {
                    Some(ch) => {
                        out.push(ch);
                        i += 1 + n;
                    }
                    None => out.push('\\'),
                }
            }
            '0'..='7' => {
                // `\0NNN` (echo -e, %b) or `\NNN` (printf format).
                let start = if next == '0' { i + 1 } else { i };
                let (value, n) = digits(start, 3, 8);
                match char::from_u32(value) {
                    Some(ch) if n > 0 || next == '0' => {
                        out.push(ch);
                        i = start + n;
                    }
                    _ => out.push('\\'),
                }
            }
            _ => out.push('\\'),
        }
    }
    out
}

/// Programs and reserved words that write nothing to standard output.
pub(super) const SILENT: &[&str] = &[
    "true", ":", "false", "cd", "export", "unset", "sleep", "wait", "shift", "for", "read", "test",
    "[", "[[", "set", "local", "readonly", "let", "break", "continue", "return",
];

/// What a finished command writes to its standard output: an emitter's literal text (its
/// command substitutions `subs` resolved, [`resolve`]), what a pass-through `cat`/`tee`
/// received (`upstream`, when it reads a pipe, or its here-documents), what a decoder makes of that,
/// what a function of the line writes, nothing for a program that prints nothing, else output the
/// parser cannot resolve.
pub(super) fn command_output(
    cmd: &SimpleCommand,
    herestrings: &[Word],
    documents: &[Word],
    subs: &[(String, Output)],
    upstream: Option<Output>,
    out: &Parsed,
) -> Output {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    if let Some(output) = emitted(&program, args, herestrings, subs, out) {
        return output;
    }
    let document = documents.last().map(|document| match document.dynamic {
        true if document.text.contains(['`', '(']) => Output::Unknown,
        true => Output::Text(variables::in_place(out, &document.text)),
        false => Output::Text(document.text.clone()),
    });
    let copies = program == "cat" && args.iter().all(|w| w.text.starts_with('-'));
    if let Some(document) = document.clone().filter(|_| copies) {
        return document;
    }
    let given = document.or_else(|| given_text(herestrings, out));
    if let Some(output) = decoder_output(&cmd.words, given.or_else(|| upstream.clone())) {
        return output;
    }
    let first = cmd.words.first().map(|w| w.text.as_str());
    if let Some(function) = first.and_then(|name| functions::called(out, name)) {
        return function.output.clone();
    }
    match (program.as_str(), upstream) {
        ("cat" | "tee", Some(upstream)) if upstream.text().is_some() => upstream,
        (p, _) if SILENT.contains(&p) => Output::Nothing,
        // What another program makes of it is not known.
        (_, Some(Output::Decoded(_))) => Output::Decoded(None),
        _ => Output::Unknown,
    }
}

/// What a command's here-string gives it, with the line's variables in place.
fn given_text(herestrings: &[Word], out: &Parsed) -> Option<Output> {
    let here = herestrings.last()?;
    Some(Output::Text(variables::in_place(out, &here.text)))
}

/// What `words` print when they decode their standard input, which holds what `given` prints. `None`
/// for another command, and for one that reads a file.
fn decoder_output(words: &[Word], given: Option<Output>) -> Option<Output> {
    let decoder = encoded::decoder(words)?;
    let given = given?;
    Some(Output::Decoded(
        given.exact().and_then(|text| decoder.decode(text)),
    ))
}

/// What an emitter writes ([`emitted_text`]), with what its command substitutions print and the
/// line's variables in place.
pub(super) fn emitted(
    program: &str,
    args: &[Word],
    herestrings: &[Word],
    subs: &[(String, Output)],
    out: &Parsed,
) -> Option<Output> {
    let text = emitted_text(program, args, herestrings)?;
    let coded = args.iter().any(|w| holds_codes(&w.text)) && !holds_codes(&text);
    let resolved = match args.iter().chain(herestrings).any(|w| w.dynamic) {
        true => match resolve(&text, subs) {
            Output::Text(text) => Output::Text(variables::in_place(out, &text)),
            Output::Substituted(text) => Output::Substituted(variables::in_place(out, &text)),
            other => other,
        },
        false => Output::Text(text),
    };
    Some(match resolved {
        Output::Text(text) if coded => Output::Decoded(Some(text)),
        resolved => resolved,
    })
}

/// Whether `text` spells characters by their codes (`\x73`, `\163`), as `printf` and `echo -e` read
/// them: the line doesn't show what it stands for.
pub(crate) fn holds_codes(text: &str) -> bool {
    text.split('\\').skip(1).any(|escape| {
        let mut chars = escape.chars();
        match chars.next() {
            Some('x' | 'u' | 'U') => chars.next().is_some_and(|c| c.is_ascii_hexdigit()),
            Some('0'..='7') => chars.next().is_some_and(|c| c.is_digit(8)),
            _ => false,
        }
    })
}

/// `text` with each command substitution of `subs` whose output the parser resolved put in its
/// place (trailing newlines removed, as the shell does). [`Output::Substituted`] while one it
/// cannot resolve is left.
pub(super) fn resolve(text: &str, subs: &[(String, Output)]) -> Output {
    let mut resolved = text.to_string();
    let mut open = false;
    for (spelling, output) in subs {
        if !resolved.contains(spelling.as_str()) {
            continue;
        }
        match output {
            Output::Text(value) | Output::Decoded(Some(value)) => {
                resolved = resolved.replace(spelling.as_str(), value.trim_end_matches('\n'));
            }
            Output::Nothing => resolved = resolved.replace(spelling.as_str(), ""),
            Output::Substituted(_) | Output::Decoded(None) | Output::Unknown => open = true,
        }
    }
    if open {
        Output::Substituted(resolved)
    } else {
        Output::Text(resolved)
    }
}

/// `text` with each command substitution of `subs` replaced by the literal it prints, or by a
/// variable nobody sets when the parser cannot resolve it.
pub(super) fn settled(text: &str, subs: &[(String, Output)]) -> String {
    let open = |output: &Output| *output != Output::Nothing && output.exact().is_none();
    let (Output::Substituted(mut text) | Output::Text(mut text)) = resolve(text, subs) else {
        return String::new();
    };
    for (spelling, _) in subs.iter().filter(|(_, output)| open(output)) {
        text = text.replace(spelling.as_str(), "$_");
    }
    text
}

/// `words` with what command substitutions print in place of their program (`$(echo npm) test`). `None`
/// when the line does not spell it out, for decoded text, and for a Solana CLI that they spell
/// (`$(echo sol)ana`): it asks.
pub(super) fn printed_program(words: &[Word], subs: &[(String, Output)]) -> Option<Vec<Word>> {
    let (first, rest) = words.split_first()?;
    let printed = |(spelling, _): &(String, Output)| first.text.contains(spelling.as_str());
    if !subs.iter().any(printed) || holds_decoded(first, subs) {
        return None;
    }
    let resolved = resolve(&first.text, subs);
    let text = resolved.exact().filter(|text| !text.contains(['$', '`']))?;
    let parts: Vec<&str> = match first.quoted {
        true => vec![text],
        false => text.split_whitespace().collect(),
    };
    let program = base_name(parts.first()?);
    let words = parts.into_iter().map(|text| Word {
        text: text.to_string(),
        ..Word::default()
    });
    let spells_cli = FAMILY.contains(&program.as_str()) && could_spell_family(&first.text);
    (!spells_cli).then(|| words.chain(rest.iter().cloned()).collect())
}

/// Whether a command substitution in `word` prints decoded text.
pub(super) fn holds_decoded(word: &Word, subs: &[(String, Output)]) -> bool {
    subs.iter()
        .any(|(spelling, output)| output.decoded() && word.text.contains(spelling))
}

/// List `code`, with what its command substitutions print in place ([`Parsed::decoded`]).
pub(super) fn decoded_script(out: &mut Parsed, code: &Word, subs: &[(String, Output)]) {
    let code = resolve(&code.text, subs);
    out.decoded.push(code.exact().map(str::to_string));
}

/// What a pipeline stage hands the next one: an emitter's words or here-string (command
/// substitutions resolved where the parser can, [`resolve`]), what a function of the line writes, what
/// a pass-through `tee`/`cat` received from its own upstream, or what a decoder makes of that.
/// Output it cannot read where a stage with no words but reserved ones has its own input
/// (`< file | sh`, `! < file | sh`), which zsh prints through `more` (its READNULLCMD);
/// [`Output::Nothing`] for anything else.
pub(super) fn pipe_output(pending: &Pending, out: &Parsed) -> Output {
    if after_reserved(&pending.words).is_empty() && pending.has_input() {
        return Output::Unknown;
    }
    // `time -p command echo …`
    let before = |w: &&Word| {
        let text = w.text.as_str();
        let passes = matches!(text, "time" | "-p") || TRANSPARENT.contains(&text);
        is_reserved(w) || assignment_name(w).is_some() || (passes && !w.quoted)
    };
    let words: Vec<&Word> = pending.words.iter().skip_while(before).collect();
    let Some(first) = words.first() else {
        return Output::Nothing;
    };
    let program = base_name(&first.text);
    let args: Vec<Word> = words.iter().skip(1).map(|w| (*w).clone()).collect();
    if let Some(output) = emitted(&program, &args, &pending.herestrings, &pending.subs, out) {
        return output;
    }
    if let Some(function) = functions::called(out, &first.text) {
        return function.output.clone();
    }
    let stdin = pending.stdin.as_deref().map(|stdin| &stdin.text);
    if let Some(stdin) = stdin.filter(|_| matches!(program.as_str(), "tee" | "cat")) {
        return stdin.clone();
    }
    let words: Vec<Word> = words.into_iter().cloned().collect();
    let given = given_text(&pending.herestrings, out);
    let document = given.is_none() && pending.heredocs_before + pending.heredocs > 0;
    if document && encoded::decoder(&words).is_some() {
        // The text follows the line ([`Heredoc::decoded`]).
        return Output::Decoded(Some(String::new()));
    }
    match decoder_output(&words, given.or_else(|| stdin.cloned())) {
        Some(output) => output,
        // What another program makes of it is not known.
        None if stdin.is_some_and(Output::decoded) => Output::Decoded(None),
        None => Output::Nothing,
    }
}

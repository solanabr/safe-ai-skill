use std::ops::Range;

use super::checks::ends_in_call;
use super::discovery::Kind;
use super::program_imports::MOST_STATEMENT_BYTES;
use crate::gates::envread::calls;
use crate::gates::{creddump, secrets};

/// Code as its program starts and keys are read: [`creddump::code_as_read`], with a split on runs
/// of whitespace (`.split(/\s+/)`) kept a split on spaces, whose `\s` decoded would be the letter.
pub(super) fn read_code(code: &str) -> String {
    creddump::code_as_read(&code.replace(".split(/\\s+/)", ".split(/ +/)"))
}

/// What stands, in code read for its starts ([`read_starts`]), for a character that a string
/// literal holds escaped or over several lines and that, decoded, would end the literal or its
/// line: a backslash, `"`, `'`, `` ` ``, a line feed and a carriage return.
const KEPT: [(char, char); 7] = [
    ('\\', '\u{E000}'),
    ('"', '\u{E001}'),
    ('\'', '\u{E002}'),
    ('`', '\u{E003}'),
    ('\n', '\u{E004}'),
    ('\r', '\u{E005}'),
    ('\n', LINE_END),
];

/// What stands for a line end of the code itself inside a string literal that goes on over lines
/// ([`flattened`]), as against an escaped one (`\n`): where a start stands is told by its line.
pub(super) const LINE_END: char = '\u{E006}';

/// Code as its program starts are read ([`read_code`]), with each string literal on one line of
/// text: what would end it early decoded (`\"`, `\n`, a quote or a line inside `"""…"""` or a
/// template literal) is kept as a placeholder ([`KEPT`]). Else a doc that quotes a command
/// (`"… os.system(\"anchor deploy\") …"`) would read as code that runs it. A literal read as a
/// value has its characters back ([`restored`]).
pub(super) fn read_starts(code: &str, kind: Kind) -> String {
    read_code(&kept_escapes(&flattened(code, kind)))
}

/// `text` with the placeholders of [`KEPT`] back as their characters.
pub(super) fn restored(text: &str) -> String {
    text.chars()
        .map(|c| {
            KEPT.iter()
                .find(|(_, kept)| *kept == c)
                .map_or(c, |(real, _)| *real)
        })
        .collect()
}

/// The placeholder of [`KEPT`] for the character an escape stands for, if it is one.
fn kept_for(value: u32) -> Option<char> {
    KEPT.iter()
        .find(|(real, _)| *real as u32 == value)
        .map(|(_, kept)| *kept)
}

/// `code` with each escape of a character of [`KEPT`] (`\"`, `\\`, `\n`, `\x22`, `\u0027`,
/// `\u{60}`, `\042`) as its placeholder; other escapes are left to be decoded.
pub(super) fn kept_escapes(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let escape = &rest[at..];
        let (value, len) = escape_value(escape);
        match value.and_then(kept_for) {
            Some(kept) => {
                out.push(kept);
                rest = &escape[len..];
            }
            None => {
                let len = escape.chars().take(2).map(char::len_utf8).sum();
                out.push_str(&escape[..len]);
                rest = &escape[len..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The character an escape at the start of `text` stands for, and its length: `\x22`, `\u0022`,
/// `\u{22}`, an octal `\042`, or the character after the backslash (`\"`, but `n` for `\n`).
fn escape_value(text: &str) -> (Option<u32>, usize) {
    let body = &text[1..];
    let hex = |digits: &str| u32::from_str_radix(digits, 16).ok();
    match body.chars().next() {
        Some('x') => match body.get(1..3).and_then(hex) {
            Some(value) => (Some(value), 4),
            None => (None, 2),
        },
        Some('u') if body[1..].starts_with('{') => match body.find('}') {
            Some(end) => (hex(&body[2..end]), end + 2),
            None => (None, 2),
        },
        Some('u') => match body.get(1..5).and_then(hex) {
            Some(value) => (Some(value), 6),
            None => (None, 2),
        },
        Some('0'..='7') => {
            let digits = body.chars().take_while(|d| ('0'..='7').contains(d)).take(3);
            let digits: String = digits.collect();
            (u32::from_str_radix(&digits, 8).ok(), 1 + digits.len())
        }
        Some('n') => (Some('\n' as u32), 2),
        Some('r') => (Some('\r' as u32), 2),
        Some(c) => (Some(c as u32), 1 + c.len_utf8()),
        None => (None, 1),
    }
}

/// `code` with each string literal that goes on over lines on one: in Python a `"""…"""` or
/// `\'\'\'…\'\'\'` one, with its line ends ([`LINE_END`]) and quotes as placeholders ([`KEPT`]); in
/// Node a template literal, with the line ends of its text (not of the code in its `${…}`).
pub(super) fn flattened(code: &str, kind: Kind) -> String {
    let kept = |c: char| kept_for(c as u32).unwrap_or(c);
    let mut out = String::with_capacity(code.len());
    let mut chars = code.char_indices().peekable();
    // What is open: a comment, a string and its quote, a long string, or Node's `${` depths.
    let (mut comment, mut string, mut long): (bool, Option<char>, Option<char>) =
        (false, None, None);
    let mut templates: Vec<usize> = Vec::new();
    while let Some((at, c)) = chars.next() {
        let rest = &code[at..];
        if comment {
            out.push(c);
            comment = c != '\n';
            continue;
        }
        if c == '\\' && (string.is_some() || long.is_some() || templates.last() == Some(&0)) {
            out.push(c);
            if let Some((_, next)) = chars.next() {
                out.push(next);
            }
            continue;
        }
        if let Some(quote) = long {
            if rest.starts_with(&quote.to_string().repeat(3)) {
                out.push_str(&rest[..3]);
                chars.nth(1);
                long = None;
            } else {
                out.push(match c {
                    '\n' => LINE_END,
                    '"' | '\'' => kept(c),
                    _ => c,
                });
            }
            continue;
        }
        if let Some(quote) = string {
            out.push(c);
            if c == quote || c == '\n' {
                string = None;
            }
            continue;
        }
        // In the text of a template literal.
        if templates.last() == Some(&0) {
            match c {
                '`' => _ = templates.pop(),
                '$' if rest.starts_with("${") => {
                    out.push(c);
                    chars.next();
                    out.push('{');
                    if let Some(depth) = templates.last_mut() {
                        *depth = 1;
                    }
                    continue;
                }
                '\n' => {
                    out.push(LINE_END);
                    continue;
                }
                _ => {}
            }
            out.push(c);
            continue;
        }
        match (kind, c) {
            (Kind::Python, '#') => comment = true,
            (Kind::Node, '/') if rest.starts_with("//") => comment = true,
            (Kind::Python, '"' | '\'') if rest.starts_with(&c.to_string().repeat(3)) => {
                out.push_str(&rest[..3]);
                chars.nth(1);
                long = Some(c);
                continue;
            }
            (Kind::Node, '`') => templates.push(0),
            (Kind::Node, '{') => {
                if let Some(depth) = templates.last_mut() {
                    *depth += 1;
                }
            }
            (Kind::Node, '}') => {
                if let Some(depth) = templates.last_mut() {
                    *depth -= 1;
                }
            }
            (_, '"' | '\'') => string = Some(c),
            _ => {}
        }
        out.push(c);
    }
    out
}

/// Whether `code` runs strings as code: Python's `exec(…)`, `eval(…)` or `compile(…)`, Node's
/// `eval(…)` or `Function(…)` (`new Function(…)` too), or Node's `vm` module required or imported.
/// A call of the name itself counts, outside strings and comments, not a method of the same name
/// (`re.compile(…)`, `x.exec(…)`), and a variable named `vm` is no module.
pub(super) fn runs_strings(code: &str, kind: Kind) -> bool {
    let (_, texts) = text_spans(code, kind);
    let called = |name: &&str| {
        code_words(code, name, &texts).any(|(at, end)| {
            let before = code[..at].trim_end();
            // A method declaration (`def exec(self, s):`) is no call to a builtin.
            !before.ends_with('.')
                && !(kind == Kind::Python
                    && (ends_in_call(before, "def") || ends_in_call(before, "class")))
                && code[end..].trim_start().starts_with('(')
        })
    };
    const VM: &[&str] = &[
        "require('vm')",
        "require(\"vm\")",
        "require('node:vm')",
        "require(\"node:vm\")",
        "from 'vm'",
        "from \"vm\"",
        "from 'node:vm'",
        "from \"node:vm\"",
    ];
    match kind {
        Kind::Python => ["exec", "eval", "compile"].iter().any(called),
        Kind::Node => {
            ["eval", "Function"].iter().any(called) || VM.iter().any(|vm| code.contains(vm))
        }
        _ => false,
    }
}

/// Where code is text for `kind` ([`calls::texts`]): its comments, and its comments and strings.
/// A `#` starts no comment in Node, nor `//` in Python.
pub(super) fn text_spans(code: &str, kind: Kind) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
    let mut comments = Vec::new();
    let mut texts = Vec::new();
    for span in calls::texts(code) {
        let first = code[span.start..].chars().next();
        let before = code[..span.start].chars().next_back();
        let hash = first == Some('#') && before.is_none_or(char::is_whitespace);
        let slashes = first == Some('/') && before == Some('/');
        let comment = match kind {
            Kind::Python if slashes => continue,
            Kind::Python => hash,
            _ if hash => continue,
            _ => slashes,
        };
        if comment {
            comments.push(span.clone());
        }
        texts.push(span);
    }
    (comments, texts)
}

/// The whole-word uses of `name` in `code` outside its comments and strings (`texts`): where each
/// starts and ends.
pub(super) fn code_words<'a>(
    code: &'a str,
    name: &'a str,
    texts: &'a [Range<usize>],
) -> impl Iterator<Item = (usize, usize)> + 'a {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    code.match_indices(name).filter_map(move |(at, _)| {
        let end = at + name.len();
        let whole = !code[..at].ends_with(part) && !code[end..].starts_with(part);
        (whole && !secrets::in_spans(texts, at)).then_some((at, end))
    })
}

/// The texts of the string literals among `texts` ([`calls::texts`]): the spans between two equal
/// quotes.
pub(super) fn string_literals<'a>(
    code: &'a str,
    texts: &'a [Range<usize>],
) -> impl Iterator<Item = &'a str> + 'a {
    texts.iter().filter_map(move |span| {
        let quote = code[..span.start]
            .chars()
            .next_back()
            .filter(|c| matches!(c, '"' | '\'' | '`'))?;
        code[span.end..]
            .starts_with(quote)
            .then(|| &code[span.clone()])
    })
}

/// The statement of `code` at `at`: its line, or the part of it between `;`.
pub(super) fn statement_at(code: &str, at: usize) -> &str {
    let start = code[..at].rfind(['\n', ';']).map_or(0, |i| i + 1);
    let end = code[at..].find(['\n', ';']).map_or(code.len(), |i| at + i);
    code[start..end].trim()
}

/// Whether an argument or a key is a literal: a string in one pair of quotes, with no value put
/// into it, or a number.
pub(super) fn is_literal(text: &str) -> bool {
    let text = text.trim();
    let quoted = ['\'', '"', '`'].iter().any(|quote| {
        text.len() >= 2
            && text.starts_with(*quote)
            && text.ends_with(*quote)
            && !text[1..text.len() - 1].contains(*quote)
            && !text.contains("${")
    });
    quoted || (!text.is_empty() && text.chars().all(|c| c.is_ascii_digit()))
}

/// The arguments of the call whose `(` is at `open`, split at its own commas.
pub(super) fn arguments(code: &str, open: usize) -> Vec<&str> {
    let mut found = Vec::new();
    let (mut depth, mut start, mut quote) = (0usize, open + 1, None);
    for (i, c) in code[open + 1..].char_indices() {
        let at = open + 1 + i;
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')') if depth == 0 => {
                found.push(&code[start..at]);
                return found;
            }
            (None, ')' | ']' | '}') => depth = depth.saturating_sub(1),
            (None, ',') if depth == 0 => {
                found.push(&code[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        if i > MOST_STATEMENT_BYTES {
            break;
        }
    }
    found
}

/// Whether code after a name gives it a value: `= …`, but not `==` or `=>`.
pub(super) fn is_assignment(after: &str) -> bool {
    let after = after.trim_start_matches([' ', '\t']);
    after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
}

/// Whether the word at `at` is in what its statement gives a value to, outside brackets
/// (`nacl = …`, `const { Keypair } = …`), and no type it is given (`kp: Keypair = …`).
pub(super) fn assigned_at(code: &str, at: usize) -> bool {
    let start = code[..at].rfind(['\n', ';']).map_or(0, |i| i + 1);
    let end = code[at..].find(['\n', ';']).map_or(code.len(), |i| at + i);
    let target = code[start..at].trim_start();
    let declared = ["const ", "let ", "var "]
        .iter()
        .find_map(|word| target.strip_prefix(word))
        .unwrap_or(target);
    if declared.contains(':') && !declared.contains("::") && !declared.starts_with(['{', '[']) {
        return false;
    }
    let mut depth = 0i32;
    let mut previous = ' ';
    for (i, c) in code[start..end].char_indices() {
        let next = code[start + i + c.len_utf8()..].chars().next();
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if start + i > at
                && depth <= 0
                && !matches!(previous, '=' | '!' | '<' | '>')
                && !matches!(next, Some('=' | '>')) =>
            {
                return true
            }
            _ => {}
        }
        previous = c;
    }
    false
}

/// Where the statement that holds `at` starts, past the lines of a chain of calls before it
/// (`createUmi(rpc)⏎  .use(…)`).
pub(super) fn statement_start(code: &str, at: usize) -> usize {
    let mut start = code[..at].rfind(['\n', ';']).map_or(0, |i| i + 1);
    while start > 0
        && code.as_bytes()[start - 1] == b'\n'
        && code[start..].trim_start().starts_with('.')
    {
        start = code[..start - 1].rfind(['\n', ';']).map_or(0, |i| i + 1);
    }
    start
}

/// Where the first `=` of `statement` that gives a variable its value stands (not `==`, `=>`,
/// `<=`, `>=` or `!=`).
pub(super) fn assignment_in(statement: &str) -> Option<usize> {
    statement.match_indices('=').map(|(at, _)| at).find(|&at| {
        let before = statement[..at].chars().next_back();
        let after = statement[at + 1..].chars().next();
        !matches!(before, Some('=' | '!' | '<' | '>')) && !matches!(after, Some('=' | '>'))
    })
}

/// Whether the value of `name` at `at` may be another than the one statement that gives it: the
/// name is a parameter of a function of the code (`deploy(url) {`, `(url) =>`, `def f(url="x")`),
/// the code gives it a value more than once before `at`, in a statement or within one
/// (`(url = argv[2])`, `url, so = …`, `[, , url = 'devnet'] = argv`), or a statement anywhere after
/// gives it one or changes it in place (`url = 'mainnet'`, `url += …`): a function defined later, or
/// a loop, may run that one first.
pub(super) fn reassigned(code: &str, name: &str, at: usize) -> bool {
    const CHANGES: &[&str] = &[
        "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "||=", "&&=", "??=", "<<=", ">>=", "**=",
        "//=",
    ];
    // Where a statement starts: `url = …` on a line of its own, after `;` or `{`, or declared.
    let statement = |before: &str| {
        let before = before.trim_end_matches([' ', '\t']);
        before.is_empty()
            || before.ends_with(['\n', ';', '{', '}', ':'])
            || ["let", "var", "const", "global", "nonlocal"]
                .iter()
                .any(|word| before.ends_with(word))
    };
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let plain = |rest: &str| {
        let rest = rest.trim_start_matches([' ', '\t']);
        rest.starts_with('=') && !rest.starts_with("==") && !rest.starts_with("=>")
    };
    // `url, so = …`, `[a, url] = …`: up to a plain `=`, only names, commas and brackets.
    let pattern = |rest: &str| {
        let end = rest
            .char_indices()
            .find(|&(i, c)| {
                c == '=' && plain(&rest[i..]) && !rest[..i].ends_with(['!', '<', '>', '='])
            })
            .map(|(i, _)| i);
        end.is_some_and(|end| {
            rest[..end]
                .chars()
                .all(|c| part(c) || " \t,[](){}*".contains(c))
        })
    };
    let mut given = 0;
    for (found, _) in code.match_indices(name) {
        let (before, after) = (&code[..found], &code[found + name.len()..]);
        let word = !before.ends_with(part) && !before.ends_with('.') && !after.starts_with(part);
        if !word {
            continue;
        }
        if calls::is_parameter(before, after) {
            return true;
        }
        let later = found >= at && statement(before);
        let changed = after.trim_start_matches([' ', '\t']);
        if later && CHANGES.iter().any(|op| changed.starts_with(op)) {
            return true;
        }
        if (found < at || later) && (plain(after) || pattern(after)) {
            given += 1;
            if given > 1 {
                return true;
            }
        }
    }
    false
}

/// Whether the code may change the value of `name` between where it is given (`given`) and its
/// use at `used`: an assignment that adds to it (`cmd += […]`, `w += '…'`), and for a list or an
/// object, a method that changes it (`args.push(…)`, `cmd.append(…)`, `cmd.extend(…)`,
/// `args.splice(…)`), an assignment to a member or an item of it (`args[i] = …`, `opts.cwd = …`),
/// `del`, another name given it (`a = cmd`), or a function given it other than a built-in one that
/// only reads it ([`reads_only`]). A string given to a function stays as it is.
pub(super) fn changed_after(code: &str, name: &str, given: usize, used: usize) -> bool {
    let Some(between) = code.get(given..used) else {
        return true;
    };
    let mutable = between.trim_start().starts_with(['[', '{']);
    let mut uses = between.match_indices(name);
    uses.any(|(at, _)| changed_at(code, name, given + at, mutable))
}

/// What code adds to a list: words, or the words of another list, each with where it stands in the code.
pub(super) enum Added<'c> {
    Words(usize, &'c str),
    List(usize, &'c str),
}

/// What `code` adds to the list `name` between where it is given (`given`) and its use at `used`, whether or
/// not under a condition: `cmd.append(x)`, `args.push(a, b)`, `cmd.extend(more)`, `cmd += more`. None where it
/// may change it in another way ([`changed_after`]).
pub(super) fn added_after<'c>(
    code: &'c str,
    name: &str,
    given: usize,
    used: usize,
) -> Option<Vec<Added<'c>>> {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
    let mut out = Vec::new();
    for (at, _) in code.get(given..used)?.match_indices(name) {
        let end = given + at + name.len();
        let after = &code[end..];
        let own = !code[..given + at].ends_with(part);
        let call = [".append(", ".push(", ".extend("];
        if let Some(call) = call.iter().find(|call| own && after.starts_with(**call)) {
            let words = inside(code, end + call.len())?;
            let start = end + call.len();
            out.push(match *call {
                ".extend(" => Added::List(start, words),
                _ => Added::Words(start, words),
            });
        } else if let Some(more) = after.trim_start().strip_prefix("+=").filter(|_| own) {
            let more = statement_of(more.trim_start());
            out.push(Added::List(offset_of(code, more)?, more));
        } else if changed_at(code, name, given + at, true) {
            return None;
        }
    }
    Some(out)
}

/// Whether the code may change the value of `name` where that stands at `at` ([`changed_after`]), a list or an
/// object where `mutable`.
fn changed_at(code: &str, name: &str, at: usize, mutable: bool) -> bool {
    const CHANGES: &[&str] = &[
        ".push(",
        ".append(",
        ".extend(",
        ".splice(",
        ".insert(",
        ".unshift(",
        ".pop(",
        ".shift(",
        ".remove(",
        ".clear(",
        ".sort(",
        ".reverse(",
        ".fill(",
        ".copyWithin(",
        ".__",
    ];
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let sets = |rest: &str| {
        let rest = rest.trim_start();
        rest.starts_with('=') && !rest.starts_with("==")
    };
    let (between, after) = (&code[..at], &code[at + name.len()..]);
    let before = between.chars().next_back();
    if before.is_some_and(|c| part(c) || c == '.') || after.starts_with(part) {
        return false;
    }
    let after = after.trim_start_matches([' ', '\t']);
    let compound =
        after.chars().next().is_some_and(|c| "+-*/%|&^".contains(c)) && after[1..].starts_with('=');
    if compound {
        return true;
    }
    if !mutable {
        return false;
    }
    if CHANGES.iter().any(|change| after.starts_with(change)) {
        return true;
    }
    let lead = between.trim_end_matches([' ', '\t']);
    // `del cmd[5:7]`, `delete args[2]`.
    let removed = ["del", "delete"].iter().any(|word| {
        lead.strip_suffix(word)
            .is_some_and(|rest| rest.chars().next_back().is_none_or(|c| !part(c)))
    });
    if removed {
        return true;
    }
    if let Some(index) = after.strip_prefix('[') {
        return index
            .find(']')
            .is_some_and(|close| sets(&index[close + 1..]));
    }
    if let Some(member) = after.strip_prefix('.') {
        let end = member.find(|c: char| !part(c)).unwrap_or(member.len());
        return sets(&member[end..]);
    }
    // `a = cmd`: another name for it.
    if lead.ends_with('=') && !["==", "!=", "<=", ">="].iter().any(|op| lead.ends_with(op)) {
        return true;
    }
    // `f(cmd)`: a function given it.
    let argument = (lead.ends_with('(') || lead.ends_with(','))
        && (after.starts_with(')') || after.starts_with(','));
    argument && {
        let brackets = calls::around(code, at);
        !brackets
            .first()
            .is_some_and(|bracket| reads_only(code, bracket))
    }
}

/// Whether the call `bracket` of `code` only reads what it is given: a built-in printer or joiner
/// (`print`, `len`, `console.log`, `JSON.stringify`, `shlex.join`, `' '.join`) the code gives no
/// meaning of its own.
fn reads_only(code: &str, bracket: &calls::Bracket) -> bool {
    const READS: &[&str] = &[
        "print",
        "len",
        "str",
        "repr",
        "console.log",
        "console.error",
        "console.info",
        "console.debug",
        "console.warn",
        "JSON.stringify",
        "shlex.join",
        "shlex.quote",
    ];
    let function = bracket.function;
    // `' '.join(cmd)`: a string's own (a blank one the code is read without, [`creddump::code_as_read`]).
    if function == ".join" {
        let object = code[..bracket.start].trim_end();
        return !object.ends_with([')', ']', '}']);
    }
    if !READS.contains(&function) {
        return false;
    }
    let own = function.split('.').next().unwrap_or(function);
    let defined = [
        format!("def {own}("),
        format!("function {own}("),
        format!("function {own} ("),
        format!("class {own}"),
        format!("const {own} "),
        format!("let {own} "),
        format!("var {own} "),
        format!(" as {own}"),
    ];
    let imported = !function.contains('.') && code.contains(&format!("import {own}"));
    let assigned = code.match_indices(own).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let rest = code[at + own.len()..].trim_start();
        before.is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '.'))
            && rest.starts_with('=')
            && !rest.starts_with("==")
    });
    !imported && !assigned && !defined.iter().any(|text| code.contains(text.as_str()))
}

/// Where `part`, a slice of `code`, starts in it.
pub(super) fn offset_of(code: &str, part: &str) -> Option<usize> {
    let at = (part.as_ptr() as usize).checked_sub(code.as_ptr() as usize)?;
    (at <= code.len()).then_some(at)
}

/// The parts of `text` between its top-level `separator`s (outside brackets and quotes), each with
/// where it starts in `text`.
pub(super) fn split_top(text: &str, separator: char) -> Vec<(usize, &str)> {
    let mut parts = Vec::new();
    let (mut depth, mut quote, mut start) = (0usize, None::<char>, 0usize);
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some(_) if c == '\\' => _ = chars.next(),
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ if c == separator && depth == 0 => {
                    parts.push((start, &text[start..i]));
                    start = i + c.len_utf8();
                }
                _ => {}
            },
        }
    }
    parts.push((start, &text[start..]));
    parts
}

/// The text inside the bracket opened just before `open` of `code`, up to the one that closes it.
pub(super) fn inside(code: &str, open: usize) -> Option<&str> {
    let rest = code.get(open..)?;
    let (mut depth, mut quote) = (0usize, None::<char>);
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some(_) if c == '\\' => _ = chars.next(),
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' if depth == 0 => return Some(&rest[..i]),
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ => {}
            },
        }
    }
    None
}

/// The text of the statement that starts `text`: up to its first `;` or line end outside brackets
/// and quotes, past a line end that an operator carries over (`'a' +⏎w`, `⏎.concat(x)`).
pub(super) fn statement_of(text: &str) -> &str {
    const CARRIES: &[char] = &[
        '+', '-', '*', '/', '%', '.', '?', ':', '&', '|', ',', '=', '\\',
    ];
    let (mut depth, mut quote) = (0usize, None::<char>);
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some(_) if c == '\\' => _ = chars.next(),
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                ';' if depth == 0 => return &text[..i],
                '\n' if depth == 0 => {
                    let before = text[..i].trim_end();
                    let after = text[i + 1..].trim_start();
                    let carried = before.ends_with(CARRIES) || after.starts_with(CARRIES);
                    if !carried {
                        return &text[..i];
                    }
                }
                _ => {}
            },
        }
    }
    text
}

/// The value code last gives the variable `name` before `at`: what follows `name =` up to there.
pub(super) fn value_of<'a>(code: &'a str, name: &str, at: usize) -> Option<&'a str> {
    let before = &code[..at];
    let (found, _) = before.rmatch_indices(name).find(|(found, _)| {
        let after = before[found + name.len()..].trim_start_matches([' ', '\t']);
        let start = before[..*found].trim_end_matches([' ', '\t']);
        let declared = ["const", "let", "var"]
            .iter()
            .any(|word| start.ends_with(word));
        let alone = start.is_empty() || start.ends_with(['\n', ';']) || declared;
        alone && after.starts_with('=') && !after.starts_with("==")
    })?;
    let value = &before[found + name.len()..];
    value.trim_start().strip_prefix('=')
}

/// Whether `text` has one of `words` as a word of its own.
pub(super) fn has_word(text: &str, words: &[&str]) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.split(|c: char| !part(c))
        .any(|word| words.contains(&word))
}

/// Whether `text` names a shell variable.
pub(super) fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

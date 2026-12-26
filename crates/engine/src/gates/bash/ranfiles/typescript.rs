//! A TypeScript file as the JavaScript it runs, for the reader of what code starts and reads: what only
//! says a type goes, each byte of it a blank, so that every other part stands where it stood. Without
//! it `const p: string = path.join(…)`, `(f: string): string =>`, `p!` and `p as string` hide what a name
//! holds. No parser: the forms everyday scripts use, each only where JavaScript has no such code. A
//! type over several lines goes too; an interface or a `type` of its own stays, which holds no value.
//! And, in any script, the default beside a variable of the environment stands alone where it is a path
//! ([`defaults_alone`]).

use std::collections::HashMap;
use std::ops::Range;

use super::source::split_top;
use crate::gates::envread::calls;
use crate::gates::secrets::in_spans;

/// The longest type read.
const MOST_TYPE_BYTES: usize = 512;
/// The longest list of parameters read, and how far back an `import` is looked for.
const MOST_LIST_BYTES: usize = 4 * 1024;

/// The words TypeScript puts before a parameter or a field.
const MODIFIERS: &[&str] = &[
    "private",
    "public",
    "protected",
    "readonly",
    "override",
    "declare",
    "abstract",
];

fn part(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

/// Where each bracket of `code` outside its comments and strings (`texts`) closes, read once.
struct Brackets(HashMap<usize, usize>);

impl Brackets {
    fn of(code: &str, texts: &[Range<usize>]) -> Brackets {
        let (mut open, mut pairs) = (Vec::new(), HashMap::new());
        for (at, c) in code.char_indices() {
            match c {
                '(' | '[' | '{' if !in_spans(texts, at) => open.push(at),
                ')' | ']' | '}' if !in_spans(texts, at) => {
                    pairs.extend(open.pop().map(|start| (start, at)));
                }
                _ => {}
            }
        }
        Brackets(pairs)
    }

    fn closing(&self, open: usize) -> Option<usize> {
        self.0.get(&open).copied()
    }
}

/// The last `most` bytes of `text`.
fn last_bytes(text: &str, most: usize) -> &str {
    let mut from = text.len().saturating_sub(most);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    &text[from..]
}

/// Whether the file named `name` holds TypeScript.
pub(super) fn is_typescript(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".ts", ".tsx", ".mts", ".cts"]
        .iter()
        .any(|ending| lower.ends_with(ending))
}

/// `code` with its types blank.
pub(super) fn untyped(code: &str) -> String {
    let texts = calls::texts(code);
    let brackets = Brackets::of(code, &texts);
    let mut blank: Vec<Range<usize>> = Vec::new();
    declared(code, &texts, &brackets, &mut blank);
    parameters(code, &texts, &brackets, &mut blank);
    fields(code, &texts, &brackets, &mut blank);
    asserted(code, &texts, &mut blank);
    given(code, &texts, &mut blank);
    blanked(code, blank)
}

/// `code` with each of `ranges` blank, its line ends kept.
fn blanked(code: &str, ranges: Vec<Range<usize>>) -> String {
    let mut bytes = code.as_bytes().to_vec();
    for byte in ranges.into_iter().filter_map(|range| {
        let whole = code.is_char_boundary(range.start) && code.is_char_boundary(range.end);
        whole.then_some(range)
    }) {
        for at in byte {
            if !matches!(bytes.get(at), None | Some(b'\n' | b'\r')) {
                bytes[at] = b' ';
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| code.to_string())
}

/// Where the type that starts at `from` ends: the first of `stops` outside its brackets, `=>` read as
/// one sign (`None` as a stop is the `=>` itself). None where another sign shows that it is no type.
fn type_end(code: &str, from: usize, stops: &[&str]) -> Option<usize> {
    let mut end = from.saturating_add(MOST_TYPE_BYTES).min(code.len());
    while !code.is_char_boundary(end) {
        end -= 1;
    }
    let text = code.get(from..end)?;
    let mut depth = 0usize;
    let mut quote = None::<char>;
    let mut skip = 0usize;
    for (i, c) in text.char_indices() {
        if i < skip {
            continue;
        }
        if let Some(q) = quote {
            quote = (c != q).then_some(q);
            continue;
        }
        if depth == 0 && stops.iter().any(|stop| text[i..].starts_with(stop)) {
            return Some(from + i);
        }
        match c {
            _ if text[i..].starts_with("=>") => skip = i + 2,
            '\'' | '"' | '`' => quote = Some(c),
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth = depth.checked_sub(1)?,
            c if c.is_alphanumeric() || c.is_whitespace() => {}
            '_' | '$' | '.' | ',' | '|' | '&' | '?' | ':' | ';' | '-' if depth > 0 => {}
            '_' | '$' | '.' | '|' | '&' => {}
            // The types a call is given: `Map<string, string[]>`.
            ',' if stops == [">"] => {}
            _ => return None,
        }
    }
    (depth == 0 && end == code.len()).then_some(end)
}

/// The types of variables: `const p: string = …`, `let payer: Keypair;`, `const { a }: Cfg = …`.
fn declared(
    code: &str,
    texts: &[Range<usize>],
    brackets: &Brackets,
    blank: &mut Vec<Range<usize>>,
) {
    for keyword in ["const ", "let ", "var "] {
        for (at, _) in code.match_indices(keyword) {
            if in_spans(texts, at) || code[..at].ends_with(part) {
                continue;
            }
            let from = at + keyword.len();
            let lead = code[from..].len() - code[from..].trim_start().len();
            let from = from + lead;
            let named = match code[from..].starts_with(['{', '[']) {
                true => brackets.closing(from).map(|close| close + 1),
                false => Some(from + code[from..].find(|c| !part(c)).unwrap_or(0)),
            };
            let Some(named) = named else { continue };
            let rest = code[named..].trim_start_matches(['!', ' ']);
            let colon = code.len() - rest.len();
            if !rest.starts_with(':') {
                continue;
            }
            // `==` and `=>` are no assignment; `for (const k: string of …)` is none either.
            let end = type_end(
                code,
                colon + 1,
                &["= ", "=\n", "=[", "={", ";", ",", " of ", " in ", "\n\n"],
            );
            blank.extend(end.map(|end| colon..end));
        }
    }
}

/// The types of parameters and of what a function gives back: `(f: string, n?: number): string =>`,
/// `function show(f: string): Promise<string> {`, `constructor(private readonly file: string) {`.
fn parameters(
    code: &str,
    texts: &[Range<usize>],
    brackets: &Brackets,
    blank: &mut Vec<Range<usize>>,
) {
    for (open, _) in code.match_indices('(') {
        if in_spans(texts, open) {
            continue;
        }
        let close = brackets.closing(open);
        let Some(close) = close.filter(|close| close - open <= MOST_LIST_BYTES) else {
            continue;
        };
        let rest = code[close + 1..].trim_start();
        let after = code.len() - rest.len();
        let mut returns = None;
        if rest.starts_with(':') {
            let Some(end) = type_end(code, after + 1, &["=>", "{", ";"]) else {
                continue;
            };
            if !code[end..].starts_with(['=', '{']) {
                continue;
            }
            // `a ? (b) : c => d` is no function's type.
            let before = code[..open].trim_end();
            if before.ends_with('?') {
                continue;
            }
            returns = Some(after..end);
        } else if !(rest.starts_with("=>") || rest.starts_with('{')) {
            continue;
        }
        blank.extend(returns);
        for (offset, item) in split_top(&code[open + 1..close], ',') {
            let start = open + 1 + offset;
            blank.extend(parameter(code, brackets, start, item));
        }
    }
}

/// What the parameter `item` at `at` of `code` says of its type, and its modifiers.
fn parameter(code: &str, brackets: &Brackets, at: usize, item: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let end = at + item.len();
    let mut from = at + (item.len() - item.trim_start().len());
    while let Some(word) = MODIFIERS.iter().find(|word| {
        let rest = code[from..end].strip_prefix(**word);
        rest.is_some_and(|rest| rest.starts_with(char::is_whitespace))
    }) {
        found.push(from..from + word.len());
        from += word.len();
        from += code[from..end].len() - code[from..end].trim_start().len();
    }
    let named = match code[from..end].starts_with(['{', '[']) {
        true => brackets.closing(from).map(|close| close + 1),
        false => {
            let name = code[from..end].trim_start_matches("...");
            let start = end - name.len();
            let len = name.find(|c| !part(c)).unwrap_or(name.len());
            (len > 0).then_some(start + len)
        }
    };
    let Some(named) = named.filter(|named| *named < end) else {
        return Vec::new();
    };
    let rest = &code[named..end];
    let optional = usize::from(rest.starts_with('?'));
    let colon = rest[optional..].trim_start();
    if !colon.starts_with(':') {
        return Vec::new();
    }
    let colon = end - colon.len();
    let ends = type_end(&code[..end], colon + 1, &["= ", "=[", "={", "='", "=\""]).unwrap_or(end);
    found.push(named..ends);
    found
}

/// The types of a class's fields: `private file: string;`, `readonly url: string = 'x';`.
fn fields(code: &str, texts: &[Range<usize>], brackets: &Brackets, blank: &mut Vec<Range<usize>>) {
    let mut at = 0;
    for line in code.split_inclusive('\n') {
        let start = at + (line.len() - line.trim_start().len());
        at += line.len();
        let modified = MODIFIERS.iter().any(|word| {
            let rest = code[start..].strip_prefix(word);
            rest.is_some_and(|rest| rest.starts_with(' '))
        });
        let text = code[start..at].trim_end();
        let name = text.split(['(', '=', ':']).next().unwrap_or_default();
        if modified && !in_spans(texts, start) && !text[name.len()..].starts_with('(') {
            let item = text.split(';').next().unwrap_or(text);
            blank.extend(parameter(code, brackets, start, item));
        }
    }
}

/// What a name or a value is said to be: `p!`, `p as string`, `x satisfies T`. Not the `as` of an import.
fn asserted(code: &str, texts: &[Range<usize>], blank: &mut Vec<Range<usize>>) {
    for (at, _) in code.match_indices('!') {
        let value = code[..at].ends_with(|c| part(c) || matches!(c, ')' | ']'));
        let next = code[at + 1..].chars().next();
        let ends = next.is_none_or(|c| c.is_whitespace() || "),;].}+?:[`|&".contains(c));
        if value && ends && !in_spans(texts, at) {
            blank.push(at..at + 1);
        }
    }
    for word in [" as ", " satisfies "] {
        for (at, _) in code.match_indices(word) {
            if in_spans(texts, at) || in_an_import(code, at) {
                continue;
            }
            blank.push(at..assertion_end(code, at + word.len()));
        }
    }
}

/// Where the type of an assertion that starts at `from` ends: `string`, `unknown`, `Uint8Array<X>[]`,
/// `string | undefined`.
fn assertion_end(code: &str, from: usize) -> usize {
    let mut depth = 0usize;
    let mut end = from;
    for (i, c) in code[from..].char_indices().take(MOST_TYPE_BYTES) {
        let at = from + i;
        let rest = &code[at..];
        match c {
            '<' | '[' | '{' => depth += 1,
            '>' | ']' | '}' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            c if part(c) || c == '.' => {}
            ' ' if rest.trim_start().starts_with(['|', '&']) => {}
            '|' | '&' if !rest.starts_with("||") && !rest.starts_with("&&") => {}
            ' ' if code[..at].ends_with(['|', '&']) => {}
            _ => return at,
        }
        end = at + c.len_utf8();
    }
    end
}

/// Whether the `as` at `at` renames in an `import` or an `export`.
fn in_an_import(code: &str, at: usize) -> bool {
    let before = last_bytes(&code[..at], MOST_LIST_BYTES);
    let line = before[before.rfind(['\n', ';']).map_or(0, |i| i + 1)..].trim_start();
    let renames = |text: &str| {
        let text = text.trim_start();
        text.starts_with("import ") || text.starts_with("export {") || text.starts_with("export *")
    };
    if renames(line) {
        return true;
    }
    // `import {⏎  a as b,⏎} from 'x'`
    before.rfind('{').is_some_and(|open| {
        let head = &before[before[..open].rfind(['\n', ';']).map_or(0, |i| i + 1)..=open];
        !before[open..].contains('}') && renames(head)
    })
}

/// The types a call or a function is given (`new Map<string, string>()`, `useState<string>(p)`), and a cast
/// (`<number[]>JSON.parse(t)`).
fn given(code: &str, texts: &[Range<usize>], blank: &mut Vec<Range<usize>>) {
    for (at, _) in code.match_indices('<') {
        if in_spans(texts, at) {
            continue;
        }
        let Some(end) = type_end(code, at + 1, &[">"]) else {
            continue;
        };
        let after = &code[end + 1..];
        let before = code[..at].trim_end();
        let called = code[..at].ends_with(part) && after.starts_with('(');
        let casts = before.ends_with(['=', '(', ',', '?', ':', '[']) || before.ends_with("return");
        let cast = casts && after.starts_with(|c: char| part(c) || matches!(c, '(' | '[' | '{'));
        if end > at + 1 && (called || cast) {
            blank.push(at..end + 1);
        }
    }
}

/// How code spells the home folder from the environment, which a default may stand beside.
const HOMES: &[&str] = &[
    "process.env.HOME",
    "process.env['HOME']",
    "process.env[\"HOME\"]",
    "Bun.env.HOME",
    "Deno.env.get('HOME')",
    "Deno.env.get(\"HOME\")",
];

/// Node `code` where the home folder stands without a default beside it (`process.env.HOME ?? ''`), and
/// the default of another variable of the environment without that variable, where it is a path the code
/// makes (`process.env.ANCHOR_WALLET ?? path.join(os.homedir(), …)`): what the code opens where the
/// variable is not set.
pub(super) fn defaults_alone(code: &str) -> String {
    let texts = calls::texts(code);
    let mut blank = Vec::new();
    for home in HOMES {
        for (at, _) in code.match_indices(home) {
            let end = at + home.len();
            if in_spans(&texts, at) || code[end..].starts_with(part) {
                continue;
            }
            let rest = code[end..].trim_start();
            let given = rest.strip_prefix("??").or(rest.strip_prefix("||"));
            let Some(given) = given.map(str::trim_start) else {
                continue;
            };
            let quote = given.chars().next().filter(|c| matches!(c, '\'' | '"'));
            let close = quote.and_then(|q| given[1..].find(q));
            blank.extend(close.map(|close| end..code.len() - given.len() + close + 2));
        }
    }
    for (at, _) in code.match_indices("process.env.") {
        let name = &code[at + "process.env.".len()..];
        let name = &name[..name.find(|c| !part(c)).unwrap_or(name.len())];
        let end = at + "process.env.".len() + name.len();
        let rest = code[end..].trim_start();
        let given = rest.strip_prefix("??").or(rest.strip_prefix("||"));
        let Some(given) = given.map(str::trim_start) else {
            continue;
        };
        const PATHS: &[&str] = &[
            "path.join(",
            "path.resolve(",
            "join(",
            "resolve(",
            "os.homedir()",
            "homedir()",
            "`${os.homedir()}",
            "`${homedir()}",
            "`${process.env.HOME",
            "process.env.HOME",
            "'~/",
            "\"~/",
        ];
        let makes = PATHS.iter().any(|path| given.starts_with(path));
        if makes && name != "HOME" && !in_spans(&texts, at) {
            blank.push(at..code.len() - given.len());
        }
    }
    match blank.is_empty() {
        true => code.to_string(),
        false => blanked(code, blank),
    }
}

#[cfg(test)]
mod tests {
    use super::{defaults_alone, untyped};

    /// `code` without its types, blanks as one.
    fn plain(code: &str) -> String {
        let read = untyped(code);
        assert_eq!(read.len(), code.len(), "{code}");
        squeezed(&read)
    }

    fn squeezed(code: &str) -> String {
        let words: Vec<&str> = code.split_whitespace().collect();
        words
            .join(" ")
            .replace(" )", ")")
            .replace("( ", "(")
            .replace(" ,", ",")
    }

    #[test]
    fn types_go_and_the_code_stays() {
        for (typed, want) in [
            ("const p: string = join(a, 'b');", "const p = join(a, 'b');"),
            ("let payer: Keypair;", "let payer ;"),
            ("const f: (a: string) => void = g;", "const f = g;"),
            (
                "const m: Record<string, { a: number }> = {};",
                "const m = {};",
            ),
            (
                "const show = (f: string): string => read(f);",
                "const show = (f) => read(f);",
            ),
            (
                "const a = async (f: string, n?: number): Promise<string> => f;",
                "const a = async (f, n) => f;",
            ),
            (
                "function show(f: string = p): string {\n}",
                "function show(f = p) { }",
            ),
            (
                "function show({ file }: { file: string }) {\n}",
                "function show({ file }) { }",
            ),
            (
                "class A {\n  constructor(private readonly file: string, public n = 1) {}\n}",
                "class A { constructor(file, public n = 1) {} }",
            ),
            (
                "class A {\n  private file: string;\n  readonly n: number = 1;\n}",
                "class A { file ; n = 1; }",
            ),
            (
                "read(p!, 'utf8'); a.b!.c; x! + 'y';",
                "read(p, 'utf8'); a.b .c; x + 'y';",
            ),
            ("read(p as string, 'utf8');", "read(p, 'utf8');"),
            (
                "const k = JSON.parse(t) as unknown as number[];",
                "const k = JSON.parse(t) ;",
            ),
            ("const k = x as string | undefined;", "const k = x ;"),
            (
                "const k = <number[]>JSON.parse(t);",
                "const k = JSON.parse(t);",
            ),
            (
                "const m = new Map<string, string[]>();",
                "const m = new Map ();",
            ),
            (
                "const text = read(p) satisfies string;",
                "const text = read(p) ;",
            ),
        ] {
            assert_eq!(plain(typed), want, "{typed}");
        }
    }

    #[test]
    fn what_is_no_type_stays() {
        for code in [
            "const o = { wallet: p, n: 1 };",
            "const v = a ? b : c;",
            "const v = a ? (b) : c;",
            "if (a !== b && !c) { d(); }",
            "if (a < b && c > (d)) { e(); }",
            "for (let i = 0; i < n; i++) { f(i); }",
            "import { readFileSync as read } from 'fs';",
            "import * as fs from 'fs';",
            "import {\n  a as b,\n} from 'x';",
            "export { a as b };",
            "const s = 'const p: string = x as y';",
            "const t = `p: ${a} as b`;",
            "switch (x) { case 1: f(); break; default: g(); }",
            "const f = (a) => ({ b: a });",
            "run('a', { cwd: d }, (e) => { g(e); });",
        ] {
            assert_eq!(untyped(code), code, "{code}");
        }
    }

    #[test]
    fn a_default_that_is_a_path_stands_alone() {
        for (code, want) in [
            (
                "join(process.env.HOME ?? '', 'x')",
                "join(process.env.HOME, 'x')",
            ),
            (
                "const p = process.env.HOME || \"/root\";",
                "const p = process.env.HOME ;",
            ),
            (
                "const p = process.env.WALLET ?? path.join(h, 'x');",
                "const p = path.join(h, 'x');",
            ),
            (
                "const p = process.env.WALLET || `${os.homedir()}/x`;",
                "const p = `${os.homedir()}/x`;",
            ),
            (
                "const k = process.env.API_KEY ?? 'none';",
                "const k = process.env.API_KEY ?? 'none';",
            ),
            (
                "const p = process.env.HOMEDRIVE ?? 'C:';",
                "const p = process.env.HOMEDRIVE ?? 'C:';",
            ),
        ] {
            let read = defaults_alone(code);
            assert_eq!(read.len(), code.len(), "{code}");
            assert_eq!(squeezed(&read), want, "{code}");
        }
    }
}

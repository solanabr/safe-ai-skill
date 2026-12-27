use std::cell::RefCell;
use std::collections::HashSet;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::checks::REQUIRED_FS;
use super::cuts::{part_of, searched};
use super::discovery::Kind;
use super::globs;
use super::key_use::{last_name, MAKES_A_PATH};
use super::lists::{all_inside, on_one_line, one_of, taken_from};
use super::program_imports::{imported_system, imports, statements, Starts, STARTS};
#[cfg(doc)]
use super::source::read_code;
use super::source::{
    added_after, changed_after, inside, is_name, offset_of, read_starts, reassigned, restored,
    runs_strings, split_top, statement_of, text_spans, value_of, Added, LINE_END,
};
#[cfg(doc)]
use super::CliLines;
use crate::gates::codeuse::CODE_PART;
use crate::gates::envread::calls;
use crate::gates::{envread, secrets, targets};

/// A part of a value code makes ([`value_parts`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Piece {
    /// Text the code spells.
    Text(String),
    /// Text the code spells with escapes, read loosely (`\n` as a line end): known to the line a
    /// launched program runs ([`LineParts::launched`]), not to one the Solana rules judge.
    Loose(String),
    /// A pattern whose every match the code takes ([`globs`]): as the code has it, where its reading was
    /// always known, and as a shell spells it.
    Pattern { text: Option<String>, shell: String },
    /// The home the code reads from the system (`os.homedir()`, `os.environ['HOME']`).
    Home,
    /// What the code computes and the hook cannot know.
    Unknown,
}

/// Whether `part` stands for each file a pattern matches.
fn is_pattern(part: &Piece) -> bool {
    matches!(part, Piece::Pattern { .. })
}

/// The text `parts` make where every one is known, the home as `~`; None where one is not.
pub(super) fn known_text(parts: &[Piece]) -> Option<String> {
    let mut text = String::new();
    for part in parts {
        match part {
            Piece::Text(known) => text.push_str(known),
            Piece::Home => text.push('~'),
            Piece::Pattern {
                text: Some(known), ..
            } => text.push_str(known),
            Piece::Pattern { .. } | Piece::Loose(_) | Piece::Unknown => return None,
        }
    }
    Some(text)
}

/// How code reads the home from its environment: the end of a value, in lowercase, without blanks,
/// `'` for `"` (`os.homedir()`, `os.environ['HOME']`, `process.env.HOME`, `Path.home()`).
const HOMES: &[&str] = &[
    "homedir()",
    "path.home()",
    "environ['home']",
    "environ.get('home')",
    "getenv('home')",
    "env.home",
    "env['home']",
    "env.get('home')",
    "expanduser('~')",
];

/// Whether the value code spells as `text` is the home it reads ([`HOMES`]).
pub(super) fn reads_home(text: &str) -> bool {
    let text: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
        .replace('"', "'");
    HOMES.iter().any(|home| text.ends_with(home))
}

/// `text` with a string's common escapes read: `\n`, `\t`, and an escaped `\`, quote or `$`.
fn loosely(text: &str) -> String {
    let text = restored(text);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(escaped @ ('\\' | '\'' | '"' | '`' | '$')) => out.push(escaped),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// `parts` with the texts next to each other as one, a doubled `/` in them as one.
fn slashes_once(parts: Vec<Piece>) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    for part in parts {
        match (out.last_mut(), part) {
            (Some(Piece::Text(last)), Piece::Text(text)) => last.push_str(&text),
            (_, part) => out.push(part),
        }
    }
    for part in &mut out {
        if let Piece::Text(text) = part {
            *text = text.replace("//", "/");
        }
    }
    out
}

/// `parts`, each a value, joined with `/`.
fn joined(parts: Vec<Vec<Piece>>) -> Vec<Piece> {
    let mut out = Vec::new();
    for (i, part) in parts.into_iter().enumerate() {
        if i > 0 {
            out.push(Piece::Text("/".to_string()));
        }
        out.extend(part);
    }
    slashes_once(out)
}

/// The text the expression `expr`, at `from` in `code`, makes, as far as it is known
/// ([`value_parts`], [`known_text`]).
fn rebuilt_text(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<String> {
    known_text(&value_parts(code, from, expr, value, path, depth)?)
}

/// The parts of the value the expression `expr`, at `from` in `code`, makes: a string literal,
/// the key's `path` where the value followed (at `value`) stands, a template or an f-string and
/// what it fills, a sum of them, a path made of one ([`MAKES_A_PATH`], `path.join`), the home the
/// code reads ([`HOMES`]), or a variable the code gave one; [`Piece::Unknown`] for anything else.
/// None when `expr` is no value at all (empty, or past the depth followed).
fn value_parts(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<Vec<Piece>> {
    let from = from + (expr.len() - expr.trim_start().len());
    let expr = expr.trim();
    if expr.is_empty() || depth > 6 {
        return None;
    }
    if from == value.0 && from + expr.len() == value.1 {
        return Some(vec![Piece::Text(path.to_string())]);
    }
    let unknown = || Some(vec![Piece::Unknown]);
    let part = |at: usize, text: &str| {
        value_parts(code, at, text, value, path, depth + 1).unwrap_or_else(|| vec![Piece::Unknown])
    };
    // A value in brackets: `(Path.home() / 'x')`.
    if let Some(inner) = expr.strip_prefix('(').and_then(|_| inside(expr, 1)) {
        if inner.len() + 2 == expr.len() {
            return Some(part(from + 1, inner));
        }
    }
    let sum = split_top(expr, '+');
    if sum.len() > 1 {
        return Some(
            sum.iter()
                .flat_map(|(at, text)| part(from + at, text))
                .collect(),
        );
    }
    if let Some(parts) = words_put_in(code, from, expr, value, path, depth + 1) {
        return Some(parts);
    }
    if let Some(part) = cut_out(code, from, expr, value, path, depth + 1) {
        return Some(vec![Piece::Text(part)]);
    }
    // A variable of the environment that may not be set, and the keypair's path that stands for it then.
    // A program's name that does is not known: the variable may name another.
    for or in ["??", "||", " or "] {
        let Some((first, rest)) = expr.split_once(or) else {
            continue;
        };
        const ENV: &[&str] = &[
            "process.env",
            "Bun.env",
            "Deno.env",
            "os.environ",
            "os.getenv",
        ];
        if ENV.iter().any(|env| first.trim_start().starts_with(env)) && !reads_home(first) {
            let made = part(from + first.len() + or.len(), rest);
            if names_json(&made) {
                return Some(made);
            }
        }
    }
    // Python's `'…%s…' % …` and `'…{}…'.format(…)`: what the code puts in the string.
    if let Some(parts) = formatted_parts(code, from, expr, value, path, depth) {
        return Some(parts);
    }
    // The script's own path and folder, for [`CliLines`] to put in place.
    match expr {
        "__filename" | "__file__" | "import.meta.url" | "import.meta.filename" => {
            return Some(vec![Piece::Text(SCRIPT.to_string())])
        }
        "__dirname" | "import.meta.dirname" => {
            return Some(vec![Piece::Text(format!("{SCRIPT}/.."))])
        }
        "process.cwd()" | "Deno.cwd()" | "os.getcwd()" | "Path.cwd()" | "pathlib.Path.cwd()"
            if folder_changes(code).is_empty() =>
        {
            return Some(vec![Piece::Text(".".to_string())])
        }
        _ => {}
    }
    // pathlib's `Path(__file__).parent / 'app'`, `.resolve()`, `.absolute()`.
    let parts = split_top(expr, '/');
    if parts.len() > 1 {
        let parts = parts.iter().map(|(at, text)| part(from + at, text));
        let mut out = Vec::new();
        for (i, made) in parts.enumerate() {
            if i > 0 {
                out.push(Piece::Text("/".to_string()));
            }
            out.extend(made);
        }
        return Some(out);
    }
    let same = [
        ".resolve()",
        ".absolute()",
        ".expanduser()",
        ".as_posix()",
        ".toString()",
        ".trim()",
        ".strip()",
    ];
    let same = same.map(|suffix| (suffix, ""));
    // `Path(__file__).parents[1]`
    let above = expr
        .strip_suffix(']')
        .and_then(|e| e.rsplit_once(".parents["));
    let above = above.and_then(|(of, at)| Some((of, at.trim().parse::<usize>().ok()?)));
    if let Some((of, up)) = above.filter(|(_, up)| *up < 8) {
        let mut made = part(from, of);
        made.push(Piece::Text("/..".repeat(up + 1)));
        return Some(made);
    }
    for (suffix, up) in [(".parent", "/..")].into_iter().chain(same) {
        if let Some(of) = expr.strip_suffix(suffix) {
            let mut made = part(from, of);
            made.push(Piece::Text(up.to_string()));
            return Some(made);
        }
    }
    // `Path('~/x').joinpath('a', 'b')`: the path, and each part after it.
    if let Some(open) = expr.rfind(".joinpath(").map(|at| at + ".joinpath".len()) {
        let inner = inside(expr, open + 1).filter(|inner| open + inner.len() + 2 == expr.len());
        if let Some(inner) = inner {
            let base = &expr[..open - ".joinpath".len()];
            let given = split_top(inner, ',').into_iter();
            let given = given.map(|(at, text)| part(from + open + 1 + at, text));
            return Some(joined(
                std::iter::once(part(from, base)).chain(given).collect(),
            ));
        }
    }
    if let Some(parts) = replaced_parts(expr, &part, from) {
        return Some(parts);
    }
    let quoted = expr.find(['\'', '"', '`']);
    let prefix = quoted.map_or(expr, |at| &expr[..at]);
    if let Some(at) = quoted.filter(|_| prefix.chars().all(|c| "fFrRuUbB".contains(c))) {
        let body = &expr[at..];
        let quote = body.chars().next()?;
        if body.len() < 2 || !body.ends_with(quote) {
            return unknown();
        }
        let inner = &body[1..body.len() - 1];
        let filled = quote == '`' || prefix.contains(['f', 'F']);
        let start = from + at + 1;
        return filled_parts(code, start, inner, quote == '`', filled, value, path, depth);
    }
    if reads_home(expr) {
        return Some(vec![Piece::Home]);
    }
    if is_name(expr) {
        let Some(given) = value_of(code, expr, from) else {
            // A loop over a glob gives each file it matches: the pattern.
            return match globs::looped(code, expr, from) {
                Some(listed) => Some(files_listed(&listed, &part)),
                None => looped(code, expr, from)
                    .into_iter()
                    .map(|(at, item)| part(at, item))
                    .find(|made| names_json(made))
                    .or_else(unknown),
            };
        };
        let Some(given_at) = offset_of(code, given) else {
            return unknown();
        };
        if reassigned(code, expr, from) || changed_after(code, expr, given_at, from) {
            return unknown();
        }
        let given = statement_of(given.trim_start());
        let Some(given_at) = offset_of(code, given) else {
            return unknown();
        };
        return Some(part(given_at, given));
    }
    if let Some((at, given)) = member_value(code, expr, from) {
        return Some(part(at, given));
    }
    let Some(open) = expr.find('(') else {
        return unknown();
    };
    let Some(inner) = expr.strip_suffix(')').and_then(|e| e.get(open + 1..)) else {
        return unknown();
    };
    let at = from + open + 1;
    let args = split_top(inner, ',');
    let arg = |(start, text): &(usize, &str)| part(at + start, text);
    match last_name(expr[..open].trim()) {
        "homedir" | "home" if inner.trim().is_empty() => Some(vec![Piece::Home]),
        // The list may end in a comma.
        "join" => {
            let given = args.iter().filter(|(_, text)| !text.trim().is_empty());
            Some(joined(given.map(arg).collect()))
        }
        // `os.environ.get('WALLET', path)`: what stands for a variable that is not set.
        "get" | "getenv" if args.len() == 2 && expr.starts_with("os.") => {
            let made = arg(&args[1]);
            names_json(&made).then_some(made).or_else(unknown)
        }
        // Node's `path.resolve(__dirname, '..')`: a part from the root starts over.
        "resolve" if args.len() > 1 => {
            let parts: Vec<Vec<Piece>> = args.iter().map(arg).collect();
            let rooted = |part: &Vec<Piece>| match part.first() {
                Some(Piece::Home) => true,
                Some(Piece::Text(text)) => text.starts_with(['/', '~']) || text.contains(SCRIPT),
                _ => false,
            };
            let from_root = parts.iter().rposition(rooted).unwrap_or(0);
            Some(joined(parts[from_root..].to_vec()))
        }
        "dirname" => {
            let mut made = arg(args.first()?);
            made.push(Piece::Text("/..".to_string()));
            Some(made)
        }
        "fileURLToPath" => Some(arg(args.first()?)),
        // `new URL('./a.json', import.meta.url)`
        "new URL" | "URL" if args.len() == 2 && args[1].1.trim() == "import.meta.url" => {
            let beside = vec![Piece::Text(format!("{SCRIPT}/.."))];
            Some(joined(vec![beside, arg(&args[0])]))
        }
        name if MAKES_A_PATH.contains(&name) => Some(arg(args.first()?)),
        _ => unknown(),
    }
}

/// The value of the member `expr` names (`cfg.wallet`, `cfg['wallet']`) of an object the code spells
/// out before `at` and sets no member of, with where it stands in `code`.
fn member_value<'c>(code: &'c str, expr: &str, at: usize) -> Option<(usize, &'c str)> {
    let end = expr.find(['.', '['])?;
    let (object, member) = expr.split_at(end);
    let member = match member.strip_prefix('.') {
        Some(name) => name,
        None => {
            let quoted = member.strip_prefix('[')?.strip_suffix(']')?.trim();
            let quote = quoted.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
            quoted.strip_prefix(quote)?.strip_suffix(quote)?
        }
    };
    if !is_name(object) || !is_name(member) {
        return None;
    }
    let given = value_of(code, object, at)?;
    let spelled = statement_of(given.trim_start());
    let start = offset_of(code, spelled)?;
    if reassigned(code, object, at) || changed_after(code, object, start, at) {
        return None;
    }
    let set = [
        format!("{object}.{member}"),
        format!("{object}['{member}']"),
        format!("{object}[\"{member}\"]"),
    ];
    let sets = |name: &String| {
        code.match_indices(name.as_str()).any(|(found, _)| {
            let after = code[found + name.len()..].trim_start();
            after.starts_with('=') && !after.starts_with("==")
        })
    };
    if set.iter().any(sets) {
        return None;
    }
    let (offset, value) = member_of(spelled, member)?;
    Some((start + offset, value))
}

/// Whether the text in brackets `text` (`("~/x")`) is a string literal alone.
fn quoted_inner(text: &str) -> bool {
    let inner = text.trim_start_matches('(').trim_end_matches(')').trim();
    let quote = inner.chars().next().filter(|c| matches!(c, '\'' | '"'));
    quote.is_some_and(|q| {
        inner.len() >= 2 && inner.ends_with(q) && !inner[1..inner.len() - 1].contains(q)
    })
}

/// The value of a loop's variable over the files `listed`: the pattern they match, below their folder. What
/// is not known of it is not known of a file either, but for Python's `glob.glob`, which gives its parts.
fn files_listed(listed: &globs::Listed, part: &dyn Fn(usize, &str) -> Vec<Piece>) -> Vec<Piece> {
    let pattern = match listed.pattern {
        Some((at, text)) => part(at, text),
        None => vec![Piece::Text("*".to_string())],
    };
    // The reader of code writes the home as `~` (`os.homedir() + '/x*'`), so one that the code spells itself,
    // a name to `glob.glob` and `fs.globSync`, counts as the home too.
    let pattern = globs::as_pattern(globs::home_expanded(pattern), listed.dialect);
    let mut parts: Vec<Vec<Piece>> = Vec::new();
    parts.extend(listed.below.map(|(at, folder)| part(at, folder)));
    if listed.deep {
        parts.extend([globs::as_pattern(
            vec![Piece::Text("**".to_string())],
            listed.dialect,
        )]);
    }
    parts.push(pattern);
    let made = joined(parts);
    let known = !made.contains(&Piece::Unknown);
    match known || listed.dialect == globs::Dialect::Python {
        true => made,
        false => vec![Piece::Unknown],
    }
}

/// Most values of code that [`paths_spelled`] works out.
const MOST_PATHS: usize = 128;
/// The longest one of them.
const MOST_VALUE_BYTES: usize = 1024;

/// The argument of code that starts at `from`, up to its comma or the bracket that ends it, where it is no
/// longer than a value that is read.
fn argument_from(code: &str, from: usize) -> Option<Range<usize>> {
    let (mut depth, mut quote) = (0usize, None::<char>);
    for (at, c) in code[from..].char_indices() {
        match (quote, c) {
            _ if at >= MOST_VALUE_BYTES => return None,
            (Some(q), _) => quote = (c != q).then_some(q),
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ',' | ')' | ']' | '}') if depth == 0 => return Some(from..from + at),
            (None, ')' | ']' | '}') => depth -= 1,
            _ => {}
        }
    }
    None
}

/// `code` as the reader has it, with each keypair's path it makes of parts in place of what makes it:
/// `const w = path.join(home, 'x', 'id.json')` after `const home = "~"` is `const w = "~/x/id.json"`. So a
/// follow of the path starts where the code makes it, as where it spells it. `keypair` tells of a path the
/// code makes, with [`SCRIPT`] for its own file, whether it is one, and as what it is written.
pub(super) fn paths_spelled(
    code: &str,
    kind: Kind,
    keypair: impl Fn(&str) -> Option<String>,
) -> String {
    if !matches!(kind, Kind::Python | Kind::Node) {
        return code.to_string();
    }
    let (_, texts) = text_spans(code, kind);
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    // What a statement gives a name, and what a call that joins paths makes.
    let mut makers: Vec<Range<usize>> = Vec::new();
    for (at, _) in code.match_indices('=') {
        let after = &code[at + 1..];
        let given = !after.starts_with(['=', '>', '~'])
            && code[..at].ends_with(|c| part(c) || matches!(c, ' ' | ')' | ']'))
            && !secrets::in_spans(&texts, at);
        if given {
            let value = after.trim_start_matches([' ', '\t', '\n']);
            let start = code.len() - value.len();
            let mut end = value.len().min(MOST_VALUE_BYTES);
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            let value = statement_of(&value[..end]);
            makers.push(start..start + value.trim_end().len());
        }
    }
    for join in ["join(", "resolve("] {
        for (at, _) in code.match_indices(join) {
            let start = code[..at].trim_end_matches(|c| part(c) || c == '.').len();
            let brackets = match secrets::in_spans(&texts, at) {
                true => Vec::new(),
                false => calls::around(code, at + join.len()),
            };
            let call = brackets.first().filter(|call| call.start == start);
            makers.extend(call.map(|call| start..start + call.text.len()));
        }
    }
    // What a call is given first: `open(Path('keys') / 'a.json')`, `readFileSync(`${__dirname}/a.json`)`.
    for (at, _) in code.match_indices('(') {
        let given = match secrets::in_spans(&texts, at) {
            true => None,
            false => argument_from(code, at + 1),
        };
        makers.extend(given.map(|given| {
            let expr = &code[given.clone()];
            let start = given.end - expr.trim_start().len();
            start..start + expr.trim().len()
        }));
    }
    makers.sort_by_key(|range| (range.start, std::cmp::Reverse(range.end)));
    let none = (usize::MAX, usize::MAX);
    let (mut out, mut at, mut looked) = (String::with_capacity(code.len()), 0, 0);
    for range in makers {
        let expr = &code[range.clone()];
        let made = expr.contains(['(', '+', '`', '/', '?', '|']) && expr.contains(['\'', '"', '`']);
        if range.start < at || !made || expr.len() >= MOST_VALUE_BYTES || looked >= MOST_PATHS {
            continue;
        }
        looked += 1;
        let parts = value_parts(code, range.start, expr, none, "", 0);
        let parts = merged(&parts.unwrap_or_default());
        let known = !parts.is_empty()
            && parts
                .iter()
                .all(|part| matches!(part, Piece::Text(_) | Piece::Home));
        let path: String = parts
            .iter()
            .map(|part| match part {
                Piece::Text(text) => text.as_str(),
                _ => "~",
            })
            .collect();
        let plain = !path.contains(['"', '\\', '\n']) && path.contains('/');
        let path = (known && plain).then(|| keypair(&path)).flatten();
        if let Some(path) = path {
            out.push_str(&code[at..range.start]);
            out.push_str(&format!("\"{path}\""));
            at = range.end;
        }
    }
    out.push_str(&code[at..]);
    out
}

/// The value of `text.replace(old, new)` where the three are known, `part` telling each at its place from
/// `from` on: `'~/x'.replace('~', os.homedir())`, `"X".replace("X", p)`.
fn replaced_parts(
    expr: &str,
    part: &impl Fn(usize, &str) -> Vec<Piece>,
    from: usize,
) -> Option<Vec<Piece>> {
    let method = [".replace(", ".replaceAll("].iter().find_map(|method| {
        let at = expr.rfind(method)?;
        Some((at, at + method.len()))
    });
    let (dot, open) = method?;
    let inner = expr.get(open..)?.strip_suffix(')')?;
    let given = split_top(inner, ',');
    let [(old_at, old), (new_at, new)] = given.as_slice() else {
        return None;
    };
    let old = merged(&part(from + open + old_at, old));
    let new = part(from + open + new_at, new);
    let mut out = Vec::new();
    for piece in merged(&part(from, &expr[..dot])) {
        match (piece, old.as_slice()) {
            (Piece::Home, [Piece::Home]) => out.extend(new.iter().cloned()),
            (Piece::Text(text), [Piece::Text(old)]) if !old.is_empty() => {
                for (i, piece) in text.split(old.as_str()).enumerate() {
                    if i > 0 {
                        out.extend(new.iter().cloned());
                    }
                    out.push(Piece::Text(piece.to_string()));
                }
            }
            (piece @ (Piece::Text(_) | Piece::Home), [Piece::Text(_) | Piece::Home]) => {
                out.push(piece)
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Whether `parts` are known and name a JSON file, as a keypair's is.
fn names_json(parts: &[Piece]) -> bool {
    let known = parts
        .iter()
        .all(|part| matches!(part, Piece::Text(_) | Piece::Home));
    known && matches!(parts.last(), Some(Piece::Text(text)) if text.ends_with(".json"))
}

/// The items of the list a loop of the code gives `name` its values from, each with where it stands:
/// `for f in [p]:`, `for (const f of files)`, `[p].map((f) => …)`, `files.forEach(function (f) {`.
fn looped<'c>(code: &'c str, name: &str, at: usize) -> Vec<(usize, &'c str)> {
    let head = |heads: &[String]| {
        let line = code
            .get(at..)
            .and_then(|rest| rest.split('\n').next())
            .unwrap_or_default();
        heads.iter().find_map(|head| {
            let before = code.get(..at)?.rfind(head.as_str());
            // After it in a comprehension: `[open(f).read() for f in [p]]`.
            let after = || line.find(head.as_str()).map(|found| at + found);
            before
                .or_else(after)
                .map(|start| (start, start + head.len()))
        })
    };
    let goes = [
        format!("for {name} in "),
        format!("const {name} of "),
        format!("let {name} of "),
    ];
    let list = match head(&goes) {
        Some((_, from)) => {
            let rest = &code[from..];
            let ends = |c: char| matches!(c, ':' | '\n' | ';');
            match rest.starts_with('[') {
                true => rest,
                false => {
                    rest[..rest.find(ends).unwrap_or(rest.len())].trim_end_matches([')', ' ', ']'])
                }
            }
        }
        None => {
            let each = [".map(", ".forEach(", ".flatMap("]
                .iter()
                .flat_map(|method| {
                    [
                        format!("(({name}) =>"),
                        format!("({name} =>"),
                        format!("(function ({name})"),
                    ]
                    .map(|given| format!("{}{given}", method.trim_end_matches('(')))
                });
            let Some((start, _)) = head(&each.collect::<Vec<_>>()) else {
                return Vec::new();
            };
            let before = &code[..start];
            match before.ends_with(']') {
                true => {
                    let made = calls::around(code, start - 1);
                    let list = made.iter().find(|b| b.start + b.text.len() == start);
                    list.map_or("", |list| list.text)
                }
                false => {
                    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
                    &before[before.trim_end_matches(part).len()..]
                }
            }
        }
    };
    let list = match is_name(list) {
        true => value_of(code, list, at).map_or("", |given| statement_of(given.trim_start())),
        false => statement_of(list),
    };
    let Some(open) = list
        .strip_prefix('[')
        .and_then(|inner| offset_of(code, inner))
    else {
        return Vec::new();
    };
    let mut depth = 0usize;
    let end = list[1..].char_indices().find(|(_, c)| {
        match c {
            '[' | '(' | '{' => depth += 1,
            ']' if depth == 0 => return true,
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        false
    });
    let inner = end.map_or("", |(end, _)| &list[1..end + 1]);
    let items = split_top(inner, ',').into_iter();
    items.map(|(offset, item)| (open + offset, item)).collect()
}

/// The file code typed on a line counts as read from: Node's `[eval]` in the folder the line runs
/// in, whose `__dirname` is that folder. Python's `-c` code has no `__file__`.
pub(super) fn typed_file(python: bool, dir: &Path) -> Vec<(Range<usize>, PathBuf)> {
    match python {
        true => Vec::new(),
        false => vec![(0..usize::MAX, dir.join("[eval]"))],
    }
}

/// What stands for the path of the file the code is read from, in a rebuilt line or folder
/// ([`rebuilt_text`]): `__filename`, `__file__`, `import.meta.url`; its folder is that path's
/// parent (`__dirname`, `os.path.dirname(__file__)`). [`CliLines`] puts the file's path in place.
pub(super) const SCRIPT: &str = "\u{0}script\u{0}";

/// The `rebuilt` line and the folders it runs in, the session's `dir` and the one the code names,
/// with the path of the file of `files` the start is in for [`SCRIPT`]; None when that is not known.
pub(super) fn placed_in(
    rebuilt: &Rebuilt,
    dir: &Path,
    files: &[(Range<usize>, PathBuf)],
) -> Option<(String, Vec<PathBuf>)> {
    let file = files
        .iter()
        .find(|(range, _)| range.contains(&rebuilt.at))
        .map(|(_, file)| file.as_path());
    let line = with_script(&rebuilt.line, file)?;
    let mut folders = vec![dir.to_path_buf()];
    if let Some(folder) = &rebuilt.folder {
        let folder = script_folder(folder, file)?;
        folders.push(crate::adapt::lexical(&dir.join(folder)));
    }
    Some((line, folders))
}

/// The language of a text of code the reader of starts reads ([`started`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tongue {
    Python,
    Node,
    Perl,
    Ruby,
    Awk,
}

impl Tongue {
    /// Python's (`python`) or Node's.
    pub(crate) fn of_python(python: bool) -> Tongue {
        match python {
            true => Tongue::Python,
            false => Tongue::Node,
        }
    }

    /// The tongue of a script file of `kind`, Python's or Node's.
    pub(super) fn of_kind(kind: Kind) -> Tongue {
        Tongue::of_python(kind == Kind::Python)
    }

    /// The kind of code Python's and Node's reader reads it as ([`program_starts`]); None for Perl
    /// and Ruby, which [`super::perl_ruby`] reads, and awk ([`super::awk`]).
    pub(super) fn kind(self) -> Option<Kind> {
        match self {
            Tongue::Python => Some(Kind::Python),
            Tongue::Node => Some(Kind::Node),
            Tongue::Perl | Tongue::Ruby | Tongue::Awk => None,
        }
    }

    /// The line that runs `code` given inline: `python3 -c`, `node -e`, `perl -e`, `ruby -e`.
    pub(super) fn inline(self, code: &str) -> String {
        let program = match self {
            Tongue::Python => "python3 -c",
            Tongue::Node => "node -e",
            Tongue::Perl => "perl -e",
            Tongue::Ruby => "ruby -e",
            Tongue::Awk => "awk",
        };
        format!("{program} '{}'", code.replace('\'', r"'\''"))
    }
}

/// What a text of code starts, read once ([`started`]).
pub(super) struct Started {
    /// The code as the reader reads it ([`read_starts`]).
    pub(super) read: String,
    /// Each program start of the read code ([`program_starts`]).
    pub(super) starts: Vec<Start>,
    /// The known lines of every start, the strings the code runs as code included.
    pub(super) lines: Vec<Rebuilt>,
    /// The line a shell would be given to run each start, known or not, the strings the code runs
    /// as code included ([`LineParts::launched`]).
    pub(super) launched: Vec<String>,
    /// Each start whose line is known, a file call's too, with the line of the code it stands on
    /// from 1 (a string run as code, or a call of a function of the code's own: where that stands):
    /// what a script file's lines are judged by (`super::code_findings`).
    pub(super) numbered: Vec<(usize, Rebuilt)>,
    /// The launched line of each start whose line is not known, for the part of it that is, with
    /// the line of the code it stands on.
    pub(super) partly: Vec<(usize, String)>,
}

/// Most texts [`started`] keeps; past it the one read first is read again when asked for.
const MAX_STARTED: usize = 16;

thread_local! {
    /// The texts read in this hook call, with their language ([`started`]).
    static STARTED: RefCell<Vec<(Tongue, String, Rc<Started>)>> = const { RefCell::new(Vec::new()) };
}

/// What `code`, in `tongue`, starts ([`Started`]): Python's and Node's by [`program_starts`],
/// Perl's and Ruby's by [`super::perl_ruby::starts`]. It is read once: the gates of one hook call
/// ask for the same text, and what it starts depends on its text alone. Where each line runs, and
/// what is made of it, is the caller's.
pub(super) fn started(code: &str, tongue: Tongue) -> Rc<Started> {
    let kept = STARTED.with(|memo| {
        memo.borrow()
            .iter()
            .find(|(of, text, _)| *of == tongue && text == code)
            .map(|(_, _, read)| Rc::clone(read))
    });
    if let Some(read) = kept {
        return read;
    }
    let made = Rc::new(match tongue.kind() {
        Some(kind) => {
            let read = read_starts(code, kind);
            let starts = program_starts(&read, kind);
            let (lines, launched, numbered, partly) = lines_of(&read, kind, &starts);
            Started {
                read,
                starts,
                lines,
                launched,
                numbered,
                partly,
            }
        }
        None => {
            let starts = match tongue {
                Tongue::Awk => super::awk::starts(code),
                _ => super::perl_ruby::starts(code, tongue),
            };
            let ends = line_starts(code);
            Started {
                partly: starts
                    .iter()
                    .filter_map(|s| Some((line_of(&ends, s.span.start), s.partly()?)))
                    .collect(),
                numbered: starts
                    .iter()
                    .filter_map(|s| Some((line_of(&ends, s.span.start), s.known.clone()?)))
                    .collect(),
                read: code.to_string(),
                lines: starts
                    .iter()
                    .filter(|s| !s.file)
                    .filter_map(|s| s.known.clone())
                    .collect(),
                launched: starts.iter().filter_map(|s| s.launched.clone()).collect(),
                starts,
            }
        }
    });
    STARTED.with(|memo| {
        let mut memo = memo.borrow_mut();
        if memo.len() >= MAX_STARTED {
            memo.remove(0);
        }
        memo.push((tongue, code.to_string(), Rc::clone(&made)));
    });
    made
}

/// The lines that the programs `code` starts run, as far as they are known, whatever they are
/// given ([`program_starts`]).
#[cfg(test)]
pub(super) fn started_lines(code: &str, kind: Kind) -> Vec<Rebuilt> {
    lines_of(code, kind, &program_starts(code, kind)).0
}

/// Where each line of `read` after its first begins: past its line ends, those a long string holds
/// too ([`LINE_END`]).
fn line_starts(read: &str) -> Vec<usize> {
    read.char_indices()
        .filter(|&(_, c)| matches!(c, '\n' | LINE_END))
        .map(|(at, c)| at + c.len_utf8())
        .collect()
}

/// The line, from 1, that the byte `at` stands on in a text whose lines begin at `starts`
/// ([`line_starts`]).
fn line_of(starts: &[usize], at: usize) -> usize {
    starts.partition_point(|&start| start <= at) + 1
}

/// Each with the line of the code it stands on, from 1.
type Numbered<T> = Vec<(usize, T)>;

/// The known lines, the launched ones ([`Started::launched`]), the known ones with their lines
/// ([`Started::numbered`]) and the others with theirs ([`Started::partly`]) of `code`, whose program
/// starts are `starts`.
fn lines_of(
    code: &str,
    kind: Kind,
    starts: &[Start],
) -> (
    Vec<Rebuilt>,
    Vec<String>,
    Numbered<Rebuilt>,
    Numbered<String>,
) {
    let ends = line_starts(code);
    let mut numbered: Vec<(usize, Rebuilt)> = starts
        .iter()
        .filter_map(|start| Some((line_of(&ends, start.span.start), start.known.clone()?)))
        .collect();
    let mut partly: Vec<(usize, String)> = starts
        .iter()
        .filter_map(|start| Some((line_of(&ends, start.span.start), start.partly()?)))
        .collect();
    let mut lines: Vec<Rebuilt> = starts
        .iter()
        .filter(|start| !start.file)
        .filter_map(|start| start.known.clone())
        .collect();
    let mut launched: Vec<String> = starts
        .iter()
        .filter_map(|start| start.launched.clone())
        .collect();
    // What the code runs that its text does not spell where it runs it, read once after the text
    // with its imports, each with where it stands in the code: the strings it runs as code
    // ([`runs_strings`]), and each call of a function of its own that starts a program, as that
    // function's body given the call's arguments ([`super::wrappers::calls_of`]).
    let (comments, texts) = text_spans(code, kind);
    let mut after: Vec<(usize, String)> = Vec::new();
    if runs_strings(code, kind) {
        let strings = texts.iter().filter(|span| !comments.contains(span));
        after.extend(strings.map(|span| (span.start, restored(&code[span.clone()]))));
    }
    let spans: Vec<Range<usize>> = comments.iter().chain(&texts).cloned().collect();
    // One that only reads a file is judged for a script's findings alone ([`Start::file_read`]):
    // `function log(f) { console.log(fs.readFileSync(f)); }`, then `log(wallet)`.
    after.extend(super::wrappers::calls_of(code, kind, starts, &spans));
    if !after.is_empty() {
        let texts: Vec<&str> = after.iter().map(|(_, text)| text.as_str()).collect();
        let all = format!("{code}\n{}", texts.join("\n"));
        // Where each piece begins in `all`, and the place in the code it stands for.
        let mut next = code.len() + 1;
        let begins: Vec<(usize, usize)> = after
            .iter()
            .map(|(at, text)| {
                let begin = (next, *at);
                next += text.len() + 1;
                begin
            })
            .collect();
        for mut start in program_starts_from(&all, kind, code.len() + 1) {
            let place = begins
                .iter()
                .rev()
                .find(|(begin, _)| *begin <= start.span.start)
                .map_or(0, |(_, at)| *at);
            let line = line_of(&ends, place);
            // `if (!fs.existsSync(p)) save(p, key)`
            if let Some(wrote) = start.known.as_mut().and_then(|known| known.wrote.as_mut()) {
                wrote.arg = super::wrappers::as_spelled(&wrote.arg);
                if super::overwrites::only_where_missing(code, kind, &wrote.arg, place) {
                    continue;
                }
                wrote.unread |= super::overwrites::only_where_unread(code, kind, &wrote.arg, place);
            }
            partly.extend(start.partly().map(|launched| (line, launched)));
            numbered.extend(start.known.clone().map(|known| (line, known)));
            if !start.file {
                lines.extend(start.known);
            }
            launched.extend(start.launched);
        }
    }
    (lines, launched, numbered, partly)
}

/// A program start of code: where it stands, its line as typed where every part of it is known
/// ([`LineParts::known`]), and the line a shell would be given to run the same
/// ([`LineParts::launched`]). Neither line where the start's line is not read at all. A file call
/// the code makes in its own process (`shutil.rmtree`) is one too, as the command that does the
/// same; only the commands launched are judged by it ([`Started::launched`]).
#[derive(Clone)]
pub(super) struct Start {
    pub(super) span: Range<usize>,
    pub(super) known: Option<Rebuilt>,
    pub(super) launched: Option<String>,
    /// A file call the code makes in its own process, not a program it starts.
    pub(super) file: bool,
    /// One that writes a file ([`Start::file_write`]).
    pub(super) write: bool,
}

impl Start {
    /// Its launched line where that is not known as a whole.
    fn partly(&self) -> Option<String> {
        self.launched.clone().filter(|_| self.known.is_none())
    }

    /// The start at `span` of the line `parts` make, where it is read.
    pub(super) fn of(span: Range<usize>, parts: Option<LineParts>) -> Start {
        Start {
            span,
            known: parts.as_ref().and_then(LineParts::known),
            launched: parts.as_ref().map(LineParts::launched),
            file: false,
            write: false,
        }
    }

    /// The file call at `span` that does what the command `parts` make does.
    pub(super) fn file_call(span: Range<usize>, parts: LineParts) -> Start {
        Start {
            file: true,
            ..Start::of(span, Some(parts))
        }
    }

    /// The read of a file at `span`, as the `cat` that `parts` make: for a script's findings only,
    /// so it launches no line for the other gates, which read the paths typed code names
    /// themselves.
    pub(super) fn file_read(span: Range<usize>, parts: LineParts) -> Start {
        let mut start = Start {
            launched: None,
            ..Start::file_call(span, parts)
        };
        if let Some(known) = start.known.as_mut() {
            known.read = true;
        }
        start
    }

    /// The write over a file at `span`, as the `tee` or `truncate` that `parts` make, its path spelled `arg`
    /// in the code; `loosely` where only the name of the call says that it writes. It is judged for what
    /// it writes over ([`super::overwrites`]), and launches nothing.
    pub(super) fn file_write(
        span: Range<usize>,
        parts: LineParts,
        arg: &str,
        loosely: bool,
    ) -> Start {
        let mut start = Start {
            launched: None,
            write: true,
            ..Start::file_call(span, parts)
        };
        if let Some(known) = start.known.as_mut() {
            let words = crate::context::shell::parse(&known.line);
            let path = words.commands.first().and_then(|cmd| cmd.words.last());
            known.wrote = Some(Wrote {
                path: path.map_or(String::new(), |word| word.text.clone()),
                arg: arg.trim().to_string(),
                loosely,
                unread: false,
            });
        }
        start
    }
}

/// Every program start of `code` ([`Start`]), its line rebuilt whatever it is given
/// ([`line_parts`], [`template_parts`]): every call that starts one ([`Starts`]), every command
/// of zx's or Bun's `$`, and every file call the code makes in its own process ([`file_starts`]).
pub(super) fn program_starts(code: &str, kind: Kind) -> Vec<Start> {
    program_starts_from(code, kind, 0)
}

/// [`program_starts`] of the starts at `from` or after: what [`lines_of`] reads after a text.
pub(super) fn program_starts_from(code: &str, kind: Kind, from: usize) -> Vec<Start> {
    // What each start asks of all of the text is read once ([`Facts`]).
    let _held = Facts::hold(code);
    let (comments, texts) = text_spans(code, kind);
    let statements = statements(code);
    let imported = imports(code, &statements);
    let starts = Starts::of(&imported).with_templates(code, &texts, kind, &imported, &statements);
    let none = usize::MAX;
    let mut found: Vec<Start> = starts
        .templates
        .iter()
        .filter(|(range, _)| range.start >= from)
        .map(|(range, command)| {
            let parts = template_parts(code, command, none, none, "");
            Start::of(range.start.saturating_sub(1)..range.end + 1, parts)
        })
        .collect();
    let named: HashSet<&str> = STARTS
        .iter()
        .flat_map(|(_, functions)| functions.iter().copied())
        .chain(starts.functions.iter().map(|(local, ..)| *local))
        .collect();
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    for (open, _) in code.match_indices('(') {
        let before = &code[..open];
        let name = &before[before.trim_end_matches(part).len()..];
        if open < from
            || !named.contains(name)
            || secrets::in_spans(&texts, open)
            || secrets::in_spans(&comments, open)
        {
            continue;
        }
        let brackets = calls::around(code, open + 1);
        let Some(call) = brackets
            .first()
            .filter(|call| call.start + call.function.len() == open)
        else {
            continue;
        };
        if starts.runs(code, call, kind) {
            let span = call.start..call.start + call.text.len();
            found.push(Start::of(span, line_parts(code, call, none, none, "")));
        }
    }
    found.extend(file_starts(code, kind, from));
    found
}

/// Most file calls read from one text of code, and most writes beside them; the rest are left to the
/// guards' caps.
const MAX_FILE_STARTS: usize = 64;

/// The names of the file calls Python and Node code makes in its own process ([`file_op`]).
const FILE_NAMES: &[&str] = &[
    "add",
    "appendFile",
    "appendFileSync",
    "chmod",
    "chmodSync",
    "chown",
    "chownSync",
    "copy",
    "copy2",
    "copyFile",
    "copyFileSync",
    "copyfile",
    "createReadStream",
    "createWriteStream",
    "copytree",
    "cp",
    "cpSync",
    "import",
    "lchmod",
    "lchmodSync",
    "lchown",
    "lchownSync",
    "link",
    "linkSync",
    "move",
    "open",
    "openSync",
    "outputFile",
    "outputFileSync",
    "outputJson",
    "outputJsonSync",
    "readFile",
    "readFileSync",
    "read_bytes",
    "read_text",
    "remove",
    "removedirs",
    "rename",
    "renameSync",
    "renames",
    "replace",
    "require",
    "rm",
    "rmSync",
    "rmdir",
    "rmdirSync",
    "rmtree",
    "symlink",
    "symlinkSync",
    "truncate",
    "truncateSync",
    "unlink",
    "unlinkSync",
    "write",
    "writeFile",
    "writeFileSync",
    "writeJson",
    "writeJsonSync",
    "writeTextFile",
    "writeTextFileSync",
    "write_bytes",
    "write_text",
];

/// Whether the name of a call says that it writes the file it is given, one that is none of
/// [`FILE_NAMES`]: `save(p)`, `np.savez(p)`, `writeKeypair(p, k)`. A bare `write` tells what it is given.
fn says_it_writes(name: &str) -> bool {
    let words = calls::name_words(name);
    let verb = |word: &String| {
        ["save", "truncate", "overwrite"]
            .iter()
            .any(|verb| word.starts_with(verb))
            || (words.len() > 1 && matches!(word.as_str(), "write" | "append" | "store" | "dump"))
    };
    words.iter().any(verb)
}

/// What a file call does, as a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileOp {
    RemoveTree,
    Remove,
    RemoveDir,
    Move,
    Copy(bool),
    /// A link to a file, a symbolic one or not.
    Link(bool),
    Owner,
    Mode,
    /// A read of a file, for a script's findings only ([`Start::file_read`]).
    Read,
    /// A write over a file or at its end ([`Start::file_write`]).
    Write,
    Append,
    /// A file cut to a length.
    Truncate,
}

/// The file call `name` of `module` (`.` for a method of a path) in Python or Node (`kind`), with
/// `recursive` where its options say so (node's `{ recursive: true }`): what it does, and where
/// its owner or mode is among its arguments. None for any other call.
fn file_op(
    kind: Kind,
    module: &str,
    name: &str,
    recursive: bool,
) -> Option<(FileOp, Option<usize>)> {
    use FileOp::*;
    let python = kind == Kind::Python;
    let node =
        kind == Kind::Node && matches!(module, "fs" | "promises" | "fsp" | "fsPromises" | "fse");
    let tree = |op: FileOp| if recursive { RemoveTree } else { op };
    Some(match (module, name) {
        ("shutil", "rmtree") if python => (RemoveTree, None),
        ("shutil", "move") if python => (Move, None),
        ("shutil", "copy" | "copy2" | "copyfile") if python => (Copy(false), None),
        ("shutil", "copytree") if python => (Copy(true), None),
        ("shutil", "chown") if python => (Owner, Some(1)),
        ("os", "remove" | "unlink") if python => (Remove, None),
        ("os", "rmdir" | "removedirs") if python => (RemoveDir, None),
        ("os", "rename" | "replace" | "renames") if python => (Move, None),
        ("os", "chown" | "lchown") if python => (Owner, Some(1)),
        ("os", "chmod" | "lchmod") if python => (Mode, Some(1)),
        (".", "unlink") if python => (Remove, None),
        (".", "rmdir") if python => (RemoveDir, None),
        (".", "rename" | "replace") if python => (Move, None),
        (".", "chmod" | "lchmod") if python => (Mode, Some(1)),
        ("" | "io" | "builtins" | "codecs" | "os", "open") if python => (Read, Some(1)),
        (".", "open") if python => (Read, Some(1)),
        (".", "read_text" | "read_bytes") if python => (Read, None),
        (".", "write_text" | "write_bytes") if python => (Write, None),
        ("os", "truncate") if python => (Truncate, None),
        ("archive", "write" | "add") => (Read, None),
        (_, "rmSync" | "rm") if node => (tree(Remove), None),
        (_, "unlinkSync" | "unlink") if node => (Remove, None),
        (_, "rmdirSync" | "rmdir") if node => (tree(RemoveDir), None),
        (_, "renameSync" | "rename") if node => (Move, None),
        (_, "copyFileSync" | "copyFile") if node => (Copy(false), None),
        (_, "cpSync" | "cp") if node => (Copy(recursive), None),
        (_, "chownSync" | "chown" | "lchownSync" | "lchown") if node => (Owner, Some(1)),
        (_, "chmodSync" | "chmod" | "lchmodSync" | "lchmod") if node => (Mode, Some(1)),
        (_, "readFileSync" | "readFile" | "createReadStream") if node => (Read, None),
        (_, "open" | "openSync") if node => (Write, Some(1)),
        (_, "writeFileSync" | "writeFile" | "createWriteStream") if node => (Write, None),
        (_, "outputFile" | "outputFileSync" | "outputJson" | "outputJsonSync") if node => {
            (Write, None)
        }
        (_, "writeJson" | "writeJsonSync") if node => (Write, None),
        (_, "appendFileSync" | "appendFile") if node => (Append, None),
        (_, "truncateSync" | "truncate") if node => (Truncate, None),
        ("Deno", "writeFile" | "writeFileSync" | "writeTextFile" | "writeTextFileSync") => {
            (Write, None)
        }
        ("Bun", "write") if kind == Kind::Node => (Write, None),
        ("require", "require" | "import") => (Read, None),
        ("os", "link") if python => (Link(false), None),
        ("os", "symlink") if python => (Link(true), None),
        (_, "linkSync" | "link") if node => (Link(false), None),
        (_, "symlinkSync" | "symlink") if node => (Link(true), None),
        _ => return None,
    })
}

/// The file calls Python or Node code makes in its own process, each as the command that does the
/// same ([`Start::file_call`]): `shutil.rmtree` is `rm -rf`, `os.remove` `rm`, `os.rename` and
/// `shutil.move` `mv`, `shutil.copy` `cp`, `os.chown` `chown`, `os.chmod` `chmod`,
/// `Path(…).unlink()` `rm`, and node's `fs` calls the same. Each path is the value the code makes
/// ([`value_parts`]), through a variable it gives one too. Python's reads (`open` with a mode that
/// only reads, a path's `read_text` and `read_bytes`) and node's (`readFileSync`, `readFile`,
/// `createReadStream`) are `cat`, for a script's findings only ([`Start::file_read`]). Their writes
/// (`open(p, 'w')`, `write_text`, `writeFileSync`, `truncate`) are `tee` and `truncate`, judged for
/// what they write over ([`Start::file_write`]).
fn file_starts(code: &str, kind: Kind, from: usize) -> Vec<Start> {
    let (comments, texts) = text_spans(code, kind);
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut out = Vec::new();
    let aliases = match kind {
        Kind::Node => reader_aliases(code),
        _ => Vec::new(),
    };
    for (open, _) in code.match_indices('(') {
        if open < from {
            continue;
        }
        let writes = out.iter().filter(|start: &&Start| start.write).count();
        if out.len() - writes >= MAX_FILE_STARTS {
            break;
        }
        let before = &code[..open];
        let name = &before[before.trim_end_matches(part).len()..];
        let reader = aliases.iter().find(|(alias, _)| *alias == name);
        let reader = reader.map(|(_, reader)| *reader);
        if !(FILE_NAMES.contains(&name) || reader.is_some() || says_it_writes(name))
            || secrets::in_spans(&texts, open)
            || secrets::in_spans(&comments, open)
        {
            continue;
        }
        let brackets = calls::around(code, open + 1);
        let Some(call) = brackets
            .first()
            .filter(|call| call.start + call.function.len() == open)
        else {
            continue;
        };
        let reader = reader.filter(|_| call.function == name);
        let start = file_start(code, kind, call, name, reader);
        out.extend(start.filter(|start| !start.write || writes < MAX_FILE_STARTS));
    }
    out
}

/// The names Node code gives a reader of files, each with the reader: `const read = fs.readFileSync`,
/// `const { readFileSync: read } = fs`, `import { readFileSync as read } from 'fs'`.
fn reader_aliases(code: &str) -> Vec<(&str, &'static str)> {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut out = Vec::new();
    for reader in ["readFileSync", "readFile", "createReadStream"] {
        for (at, _) in code.match_indices(reader) {
            let after = &code[at + reader.len()..];
            let renamed = after
                .trim_start()
                .strip_prefix(':')
                .or(after.strip_prefix(" as "));
            let alias = match renamed {
                Some(name) => {
                    let name = name.trim_start();
                    &name[..name.find(|c: char| !part(c)).unwrap_or(name.len())]
                }
                None if after.is_empty() || after.starts_with([';', '\n', ',', ' ']) => {
                    let object = code[..at]
                        .strip_suffix('.')
                        .map(|b| b.trim_end_matches(part));
                    let given = object.map(str::trim_end).and_then(|b| b.strip_suffix('='));
                    let named = given.map_or("", str::trim_end);
                    &named[named.trim_end_matches(part).len()..]
                }
                None => "",
            };
            if !alias.is_empty() && !out.iter().any(|(name, _)| *name == alias) {
                out.push((alias, reader));
            }
        }
    }
    out
}

/// The module the file call `function` (as the code spells it before its `(`, ending in `name`)
/// is of: `os`, `shutil`, node's `fs` (`require('fs')`, `fs.promises` too), `.` for a method of a
/// path (`Path('x').unlink()`), or the module the code imports it from by its name.
fn module_of<'c>(code: &str, kind: Kind, function: &'c str, name: &str) -> &'c str {
    let receiver = function[..function.len() - name.len()].trim_end_matches('.');
    if receiver.is_empty() {
        let from = |module: &str| {
            code.contains(&format!("from {module} import"))
                || code.contains(&format!("require('{module}')"))
                || code.contains(&format!("require(\"{module}\")"))
                || code.contains(&format!("from '{module}'"))
                || code.contains(&format!("from \"{module}\""))
        };
        let node_fs = ["fs", "node:fs", "fs/promises", "node:fs/promises"];
        let shutil = matches!(
            name,
            "rmtree" | "move" | "copy" | "copy2" | "copyfile" | "copytree" | "chown"
        );
        return match kind {
            Kind::Python if shutil && from("shutil") => "shutil",
            Kind::Python if from("os") => "os",
            Kind::Node if node_fs.into_iter().any(from) => "fs",
            _ => "",
        };
    }
    let flat: String = receiver.chars().filter(|c| !c.is_whitespace()).collect();
    if REQUIRED_FS.iter().any(|fs| flat.starts_with(fs)) {
        return "fs";
    }
    if receiver.ends_with(')') {
        return ".";
    }
    receiver.rsplit('.').next().unwrap_or(receiver)
}

/// The path a method of it at `dot` of `code` is called on, with where it starts, past the methods
/// before it that give a path (`Path('~/x').expanduser()`, `"~/x"` where the code joins the home to
/// it): what ends in a `Path(…)` call or a string literal. None for anything else.
fn path_before(code: &str, dot: usize) -> Option<(usize, &str)> {
    let mut end = dot;
    loop {
        let before = &code[..end];
        if let Some(quote) = before
            .chars()
            .next_back()
            .filter(|c| matches!(c, '"' | '\''))
        {
            let start = before[..end - 1].rfind(quote)?;
            return Some((start, &code[start..dot]));
        }
        if !before.ends_with(')') {
            return None;
        }
        let made = calls::around(code, end - 1);
        let made = made.iter().find(|b| b.start + b.text.len() == end)?;
        match last_name(made.function) {
            name if name.ends_with("Path") => return Some((made.start, &code[made.start..dot])),
            "expanduser" | "resolve" | "absolute" | "joinpath"
                if made.function.starts_with('.') =>
            {
                end = made.start;
            }
            _ => return None,
        }
    }
}

/// The start of the file call `call`, named `name`, of `code`, which may be a name the code gives the
/// `reader` ([`reader_aliases`]); None for no file call.
fn file_start(
    code: &str,
    kind: Kind,
    call: &calls::Bracket,
    name: &str,
    reader: Option<&str>,
) -> Option<Start> {
    // A method of the path a `Path(…)` call just before it makes (`Path('x').unlink()`), or a
    // path in brackets (`(Path.home() / 'x').read_text()`): the brackets around it start at its
    // `.`, so its receiver is that call or those brackets.
    let made_path = match call.function.starts_with('.') && kind == Kind::Python {
        true => calls::around(code, call.start.saturating_sub(1))
            .into_iter()
            .find(|made| made.start + made.text.len() == call.start)
            .filter(|made| match made.function {
                // The code as read has a path it joins from the home as a string: `("~/x")`.
                "" => {
                    made.text.contains("Path")
                        || (name.starts_with("read_") && quoted_inner(made.text))
                        || (name.starts_with("write_") && quoted_inner(made.text))
                }
                function => function
                    .rsplit('.')
                    .next()
                    .is_some_and(|f| f.ends_with("Path")),
            }),
        false => None,
    };
    // `p.read_text()`: only a path has these, so `p` is one.
    let receiver = call.function[..call.function.len() - name.len()].strip_suffix('.');
    // One the code makes with `Path(…)` or `Path.home() / …` has the others too; the code as read has
    // a path it joins from the home as a string, which has none of them.
    let made_a_path = |name: &str| {
        let made = value_of(code, name, call.start).unwrap_or_default();
        let made = made.trim_start_matches([' ', '('].as_slice());
        ["Path(", "Path.", "pathlib.Path", "\"", "'"]
            .iter()
            .any(|path| made.starts_with(path))
    };
    let moves = matches!(name, "open" | "rename" | "replace");
    let of_a_path = kind == Kind::Python
        && receiver.is_some_and(is_name)
        && (matches!(
            name,
            "read_text" | "read_bytes" | "write_text" | "write_bytes"
        ) || (moves && receiver.is_some_and(made_a_path)));
    let chained = match &made_path {
        None if kind == Kind::Python && call.function.starts_with('.') => {
            let texts = matches!(
                name,
                "read_text" | "read_bytes" | "write_text" | "write_bytes" | "open"
            );
            path_before(code, call.start).filter(|_| texts)
        }
        _ => None,
    };
    // `require('./wallet.json')` reads the file: a path of its own, not a module.
    let required = kind == Kind::Node && matches!(call.function, "require" | "import");
    let module = match made_path {
        Some(_) => ".",
        None if of_a_path || chained.is_some() => ".",
        None if required => "require",
        None if reader.is_some() => "fs",
        // `zipfile.ZipFile('k.zip', 'w').write(p)`, `t.add(p)` of a `tarfile.open('k.tar', 'w')`.
        None if name == "write" && call.function == "Bun.write" => "Bun",
        None if matches!(name, "add" | "write") => {
            let made = |name| value_of(code, name, call.start).map(str::trim_start);
            let opened = |name| super::key_use::opened_as(code, name, call.start);
            let line = code[..call.start].rfind(['\n', ';']).map_or(0, |i| i + 1);
            let maker = match receiver {
                Some("") => Some(&code[line..call.start]),
                Some(name) => made(name).or_else(|| opened(name)),
                None => None,
            };
            let packs = [
                "zipfile.ZipFile(",
                "ZipFile(",
                "tarfile.open(",
                "tarfile.TarFile(",
            ];
            let packs = kind == Kind::Python
                && maker
                    .is_some_and(|maker| packs.iter().any(|p| maker.trim_start().starts_with(p)));
            match packs {
                true => "archive",
                false => return None,
            }
        }
        None => module_of(code, kind, call.function, name),
    };
    let open = call.start + call.function.len();
    let inner = code
        .get(open..call.start + call.text.len())?
        .strip_prefix('(')?
        .strip_suffix(')')?;
    let from = open + 1;
    let args = split_top(inner, ',');
    let options: String = args
        .iter()
        .filter(|(_, arg)| arg.trim_start().starts_with('{'))
        .flat_map(|(_, arg)| arg.chars().filter(|c| !c.is_whitespace()))
        .collect();
    let recursive = options.contains("recursive") && !options.contains("recursive:false");
    // Python's `text.replace(old, new)` is no move.
    if module == "." && name == "replace" && args.len() != 1 {
        return None;
    }
    let none = (usize::MAX, usize::MAX);
    let value = |at: usize, text: &str| {
        value_parts(code, at, text, none, "", 0).unwrap_or_else(|| vec![Piece::Unknown])
    };
    let Some((op, setting)) = file_op(kind, module, reader.unwrap_or(name), recursive) else {
        // Another call whose name says that it writes, given a keypair's path. A function of the code's
        // own is read by its body.
        if !says_it_writes(name) {
            return None;
        }
        let (arg, path) = args.iter().find_map(|&(at, arg)| {
            let path = value(from + at, arg);
            let known = known_text(&path)?;
            (super::is_keypair(&known) && !known.contains(char::is_whitespace))
                .then_some((arg, path))
        })?;
        let own = calls::Modules::default().runs(&calls::definitions(code), call);
        if own.is_some() {
            return None;
        }
        let words = vec![vec![Piece::Text("tee".to_string())], path];
        let parts = LineParts::new(words, false, env_changed(code), call.start);
        let span = call.start..call.start + call.text.len();
        return Some(Start::file_write(span, parts, arg, true));
    };
    // The arguments: a method of a path has the path first. Python's keyword arguments
    // (`ignore_errors=True`), node's options and callbacks are none.
    let mut given: Vec<(usize, &str)> = Vec::new();
    if let Some(path) = chained {
        given.push(path);
    } else if let Some(made) = &made_path {
        given.push((made.start, made.text));
    } else if module == "." {
        let receiver = call.function[..call.function.len() - name.len()].trim_end_matches('.');
        given.push((call.start, receiver));
    }
    given.extend(
        args.iter()
            .filter(|(_, arg)| {
                let arg = arg.trim();
                !arg.is_empty()
                    && !arg.starts_with('{')
                    && keyword_value(arg, "").is_none()
                    && !is_function(arg)
            })
            .map(|&(at, arg)| (from + at, arg)),
    );
    let text = |word: &str| vec![Piece::Text(word.to_string())];
    let path = |i: usize| {
        let parts = given.get(i).map(|&(at, arg)| value(at, arg))?;
        // Node takes a required file from the folder of the script.
        match parts.first() {
            Some(Piece::Text(text)) if required && text.starts_with('.') => {
                let beside = Piece::Text(format!("{SCRIPT}/../"));
                Some(std::iter::once(beside).chain(parts).collect())
            }
            _ => Some(parts),
        }
    };
    let mut words: Vec<Vec<Piece>> = match op {
        FileOp::RemoveTree => vec![text("rm"), text("-rf")],
        FileOp::Remove => vec![text("rm")],
        FileOp::RemoveDir => vec![text("rmdir")],
        FileOp::Move => vec![text("mv")],
        FileOp::Copy(false) => vec![text("cp")],
        FileOp::Copy(true) => vec![text("cp"), text("-r")],
        FileOp::Link(false) => vec![text("ln")],
        FileOp::Link(true) => vec![text("ln"), text("-s")],
        FileOp::Owner => vec![text("chown")],
        FileOp::Mode => vec![text("chmod")],
        FileOp::Read => vec![text("cat")],
        FileOp::Write => vec![text("tee")],
        FileOp::Append => vec![text("tee"), text("-a")],
        FileOp::Truncate => vec![text("truncate"), text("-s"), text("0")],
    };
    let mut op = op;
    match (op, setting) {
        (FileOp::Owner, Some(at)) => {
            let part = |i: usize| -> Option<Vec<Piece>> {
                let &(offset, arg) = given.get(i)?;
                match arg.trim() {
                    "-1" | "None" | "null" | "undefined" => None,
                    number if number.parse::<u32>().is_ok() => Some(text(number)),
                    _ => Some(value(offset, arg)),
                }
            };
            words.push(match (part(at), part(at + 1)) {
                (None, None) => return None,
                (Some(user), None) => user,
                (None, Some(group)) => [text(":"), group].concat(),
                (Some(user), Some(group)) => [user, text(":"), group].concat(),
            });
        }
        (FileOp::Mode, Some(at)) => {
            let spelled = given
                .get(at)
                .map(|(_, arg)| arg.trim().to_lowercase().replace('_', ""));
            let spelled = spelled.unwrap_or_default();
            let mode = if let Some(digits) = spelled.strip_prefix("0o") {
                u32::from_str_radix(digits, 8).ok()
            } else if let Some(digits) = spelled.strip_prefix("0x") {
                u32::from_str_radix(digits, 16).ok()
            } else if spelled.len() > 1 && spelled.starts_with('0') {
                u32::from_str_radix(&spelled[1..], 8).ok()
            } else {
                spelled.parse::<u32>().ok()
            };
            words.push(match mode {
                Some(mode) => text(&format!("{mode:o}")),
                None => path(at).unwrap_or_else(|| vec![Piece::Unknown]),
            });
        }
        // A read only: a mode the code spells that writes or appends is a write, one that only makes
        // the file is neither, nor is one it does not spell.
        (FileOp::Read | FileOp::Write, Some(at)) => {
            let mode = given.get(at).map(|(_, arg)| arg.trim()).or_else(|| {
                args.iter()
                    .find_map(|(_, arg)| keyword_value(arg, "mode"))
                    .map(|(_, mode)| mode.trim())
            });
            let quoted =
                mode.is_none_or(|mode| mode.len() >= 2 && mode.starts_with(['\'', '"', '`']));
            let mode = mode.unwrap_or_default();
            // `os.open(p, os.O_WRONLY | os.O_TRUNC)`
            let flags = ["O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND"];
            let flags = flags.iter().any(|flag| mode.contains(flag)) && !mode.contains("O_EXCL");
            if !(quoted || flags) || mode.contains('x') {
                return None;
            }
            let writes = match (flags || mode.contains('w'), mode.contains('a')) {
                (true, _) => Some((FileOp::Write, vec![text("tee")])),
                (_, true) => Some((FileOp::Append, vec![text("tee"), text("-a")])),
                _ => None,
            };
            match writes {
                Some((written, line)) => {
                    op = written;
                    words = line;
                }
                // Node's reads by `open` are left to the uses of the file.
                None if op == FileOp::Write => return None,
                None => {}
            }
        }
        _ => {}
    }
    let paths = match op {
        FileOp::Move | FileOp::Copy(_) | FileOp::Link(_) => 2,
        _ => 1,
    };
    let first = words.len();
    words.extend((0..paths).filter_map(path));
    if words.len() == first {
        return None;
    }
    // A module is no file the code shows; a JSON file it requires is one.
    let json = |parts: &Vec<Piece>| {
        let last = parts.last();
        matches!(last, Some(Piece::Text(text)) if text.ends_with(".json"))
    };
    if required && !words.last().is_some_and(json) {
        return None;
    }
    let parts = LineParts::new(words, false, env_changed(code), call.start);
    let span = call.start..call.start + call.text.len();
    Some(match op {
        FileOp::Read => Start::file_read(span, parts),
        FileOp::Write | FileOp::Append | FileOp::Truncate => {
            let arg = given.first().map_or("", |(_, arg)| *arg);
            // `{ flag: 'wx' }` writes no file that is there.
            let anew = ["'wx'", "\"wx\"", "'ax'", "\"ax\""];
            let anew = anew.iter().any(|flag| inner.contains(flag));
            if anew || super::overwrites::only_where_missing(code, kind, arg, call.start) {
                return None;
            }
            let mut start = Start::file_write(span, parts, arg, false);
            if let Some(wrote) = start.known.as_mut().and_then(|known| known.wrote.as_mut()) {
                wrote.unread = super::overwrites::only_where_unread(code, kind, arg, call.start);
            }
            start
        }
        _ => Start::file_call(span, parts),
    })
}

/// Whether code other than its known program starts calls something that may start one: a name
/// of [`STARTS`] on something else, or another library's (`shell.exec(…)`, `fork(…)`, `sh(…)`).
pub(super) fn starts_elsewhere(code: &str) -> bool {
    const OTHERS: &[&str] = &[
        "fork",
        "exec",
        "execSync",
        "spawn",
        "spawnSync",
        "system",
        "popen",
        "Popen",
        "run",
        "call",
        "sh",
        "shell",
        "command",
        "Command",
        "execCommand",
        "runCommand",
        "Worker",
        "startfile",
    ];
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    code.match_indices('(').any(|(open, _)| {
        let before = code[..open].trim_end_matches([' ', '\t']);
        let name = &before[before.trim_end_matches(part).len()..];
        OTHERS.contains(&name)
            || STARTS
                .iter()
                .any(|(_, functions)| functions.contains(&name))
    })
}

/// Whether code other than its program starts may change a file one reads (`Anchor.toml`, the
/// CLI's config): a write ([`crate::gates::envwrite::code_writes`]), a copy, a move, a link or a
/// removal.
pub(super) fn changes_files(code: &str) -> bool {
    const CHANGES: &[&str] = &[
        "copyfile",
        "copy2",
        "copytree",
        "cpsync",
        "fs.cp(",
        "symlink",
        "hardlink",
        "link(",
        "linksync",
        "rename",
        "unlink",
        "rmsync",
        "rmdir",
        "touch(",
        "truncate",
        ".replace(",
        "move(",
        "chmod",
    ];
    let lower = code.to_ascii_lowercase();
    crate::gates::envwrite::code_writes(code) || CHANGES.iter().any(|change| lower.contains(change))
}

/// `text` with the path `file` of the code's file in place of [`SCRIPT`]; None when it holds
/// [`SCRIPT`] and no file is known (`python3 -c`, which has no `__file__`).
pub(super) fn with_script(text: &str, file: Option<&Path>) -> Option<String> {
    if !text.contains(SCRIPT) {
        return Some(text.to_string());
    }
    let file = file?;
    // Its folder, as it is: `x/s.js/../keys` is `x/keys`.
    let folder = file.parent().map(targets::spelled);
    let text = match folder {
        Some(folder) => text.replace(&format!("{SCRIPT}/.."), &folder),
        None => text.to_string(),
    };
    Some(text.replace(SCRIPT, &targets::spelled(file)))
}

/// The folder `folder` names with the code's file `file` in place of [`SCRIPT`] ([`with_script`]),
/// what stands before it dropped: that path starts at the root.
fn script_folder(folder: &Path, file: Option<&Path>) -> Option<PathBuf> {
    let text = folder.to_string_lossy();
    match text.find(SCRIPT) {
        None => Some(folder.to_path_buf()),
        Some(at) => with_script(&text[at..], file).map(PathBuf::from),
    }
}

/// Python's `'…%s…' % values` and `'…{}…'.format(values)`, at `from` of `code`: the string with
/// each value put in its place ([`value_parts`]), by its name too (`'{at}'.format(at='x')`,
/// `'%(at)s' % {'at': 'x'}`), a part past them or one no value names unknown ([`percent_filled`],
/// [`format_filled`]). None for any other value.
fn formatted_parts(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<Vec<Piece>> {
    let literal = |text: &str| -> Option<String> {
        let text = text.trim();
        let quote = text.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let inner = text.strip_prefix(quote)?.strip_suffix(quote)?;
        let plain = !inner.contains(['\\', '\u{E000}', quote]);
        plain.then(|| restored(inner))
    };
    let arg = |at: usize, text: &str| {
        value_parts(code, from + at, text, value, path, depth + 1)
            .unwrap_or_else(|| vec![Piece::Unknown])
    };
    if let [(_, format), (values_at, values)] = split_top(expr, '%').as_slice() {
        let format = literal(format)?;
        let lead = values.len() - values.trim_start().len();
        let trimmed = values.trim();
        // A dict gives each value by its key: a string, `:` and the value.
        let dict = trimmed.strip_prefix('{').and_then(|d| d.strip_suffix('}'));
        if let Some(inner) = dict {
            let named: Named = split_top(inner, ',')
                .into_iter()
                .filter_map(|(at, pair)| {
                    let (key, given) = pair.split_once(':')?;
                    let given_at = values_at + lead + 1 + at + key.len() + 1;
                    Some((literal(key)?, arg(given_at, given)))
                })
                .collect();
            return Some(percent_filled(&format, &[], &named));
        }
        let args: Vec<Vec<Piece>> = match trimmed
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
        {
            Some(inner) => split_top(inner, ',')
                .into_iter()
                .filter(|(_, text)| !text.trim().is_empty())
                .map(|(at, text)| arg(values_at + lead + 1 + at, text))
                .collect(),
            None => vec![arg(*values_at, values)],
        };
        return Some(percent_filled(&format, &args, &[]));
    }
    if let [(_, format), (call_at, call)] = split_top(expr, '.').as_slice() {
        let format = literal(format)?;
        let inner = call.strip_prefix("format(")?.strip_suffix(')')?;
        let (mut args, mut named): (Vec<Vec<Piece>>, Named) = (Vec::new(), Vec::new());
        let given = split_top(inner, ',').into_iter();
        for (at, text) in given.filter(|(_, text)| !text.trim().is_empty()) {
            let at = call_at + "format(".len() + at;
            match keyword_value(text, "") {
                Some((from, value)) => {
                    let name = text[..from].trim_end_matches('=').trim();
                    named.push((name.to_string(), arg(at + from, value)));
                }
                None => args.push(arg(at, text)),
            }
        }
        return Some(format_filled(&format, &args, &named));
    }
    None
}

/// The values a string is filled with by name.
type Named = Vec<(String, Vec<Piece>)>;

/// The value `named` gives `name`; the last one, as Python takes it.
fn by_name<'v>(named: &'v [(String, Vec<Piece>)], name: &str) -> Option<&'v Vec<Piece>> {
    let mut given = named.iter().rev();
    given.find(|(key, _)| key == name).map(|(_, value)| value)
}

/// `text` with each `%s`-like part Python's `%` fills as the value `args` gives in its place, or
/// `named` by its `(name)` key; a part past them, or one no value names, unknown; `%%` is `%`.
fn percent_filled(text: &str, args: &[Vec<Piece>], named: &[(String, Vec<Piece>)]) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut literal = String::new();
    let mut place = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            literal.push(c);
            continue;
        }
        match chars.peek() {
            Some('%') => {
                chars.next();
                literal.push('%');
            }
            Some(_) => {
                // A `(name)` key, flags and width, then the conversion letter.
                let key: Option<String> = (chars.peek() == Some(&'(')).then(|| {
                    let inner = chars.by_ref().skip(1);
                    inner.take_while(|c| *c != ')').collect()
                });
                while chars.peek().is_some_and(|c| !c.is_ascii_alphabetic()) {
                    chars.next();
                }
                chars.next();
                out.push(Piece::Text(std::mem::take(&mut literal)));
                let given = match &key {
                    Some(key) => by_name(named, key),
                    None => args.get(place),
                };
                match given {
                    Some(arg) => out.extend(arg.iter().cloned()),
                    None => out.push(Piece::Unknown),
                }
                place += 1;
            }
            None => literal.push('%'),
        }
    }
    out.push(Piece::Text(literal));
    out
}

/// `text` with each `{}` or `{n}` part `format` fills as the argument of `args` in that place, and
/// each `{name}` as the one `named` gives; any other part unknown; `{{` and `}}` are braces.
fn format_filled(text: &str, args: &[Vec<Piece>], named: &[(String, Vec<Piece>)]) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut literal = String::new();
    let mut count = 0;
    let mut rest = text;
    while let Some(i) = rest.find(['{', '}']) {
        literal.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") || tail.starts_with('}') {
            let skip = if tail[1..].starts_with(&tail[..1]) {
                2
            } else {
                1
            };
            literal.push_str(&tail[..1]);
            rest = &tail[skip..];
            continue;
        }
        let Some(end) = tail.find('}') else {
            rest = tail;
            break;
        };
        out.push(Piece::Text(std::mem::take(&mut literal)));
        let key = tail[1..end]
            .split([':', '!'])
            .next()
            .unwrap_or_default()
            .trim();
        let place = match key {
            "" => Some(count),
            key => key.parse::<usize>().ok(),
        };
        let filled = match place {
            Some(place) => args.get(place),
            None => by_name(named, key),
        };
        let filled = filled.cloned();
        out.extend(filled.unwrap_or_else(|| vec![Piece::Unknown]));
        count += 1;
        rest = &tail[end + 1..];
    }
    literal.push_str(rest);
    out.push(Piece::Text(literal));
    out
}

/// The parts of a string's `inner` text, which starts at `start` of `code`: as it is, or with
/// what each value put into it makes (`filled`: `${…}` of a template, `js`, or `{…}` of an
/// f-string). Its text is [`Piece::Loose`] where it holds an escape; a brace an f-string spells,
/// and all after it, [`Piece::Unknown`].
#[allow(clippy::too_many_arguments)]
fn filled_parts(
    code: &str,
    start: usize,
    inner: &str,
    js: bool,
    filled: bool,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<Vec<Piece>> {
    let loose = inner.contains(['\\', '\u{E000}']);
    let literal = |text: &str| match loose {
        true => Piece::Loose(loosely(text)),
        false => Piece::Text(restored(text)),
    };
    if !filled {
        return Some(vec![literal(inner)]);
    }
    let open = if js { "${" } else { "{" };
    let (mut out, mut rest, mut at) = (Vec::new(), inner, start);
    while let Some(i) = rest.find(open) {
        if !js && rest[i..].starts_with("{{") {
            out.push(literal(&rest[..i]));
            out.push(Piece::Unknown);
            return Some(out);
        }
        out.push(literal(&rest[..i]));
        let from = i + open.len();
        let Some(close) = rest[from..].find('}').map(|c| from + c) else {
            out.push(Piece::Unknown);
            return Some(out);
        };
        let made = value_parts(code, at + from, &rest[from..close], value, path, depth + 1);
        out.extend(made.unwrap_or_else(|| vec![Piece::Unknown]));
        at += close + 1;
        rest = &rest[close + 1..];
    }
    if !js && rest.contains('}') {
        out.push(Piece::Unknown);
        return Some(out);
    }
    out.push(literal(rest));
    Some(out)
}

/// The value of the member `key` of the object literal `object` (`{ key: [...] }`, `{'key': …}`, or `{ key }`,
/// which a variable of that name gives), with where it starts in `object`.
fn member_of<'t>(object: &'t str, key: &str) -> Option<(usize, &'t str)> {
    let lead = object.len() - object.trim_start().len();
    let inner = object.trim().strip_prefix('{')?.strip_suffix('}')?;
    split_top(inner, ',').into_iter().find_map(|(at, member)| {
        let start = lead + 1 + at + (member.len() - member.trim_start().len());
        let member = member.trim();
        if member == key {
            return Some((start, member));
        }
        let quoted = ['\'', '"'].iter().find_map(|quote| {
            let named = member.strip_prefix(*quote)?.strip_prefix(key)?;
            named.strip_prefix(*quote)
        });
        let given = quoted.or_else(|| member.strip_prefix(key))?;
        let given = given.trim_start().strip_prefix(':')?;
        Some((start + member.len() - given.len(), given))
    })
}

/// How many variables deep a list is followed, and how many other lists one may take words from.
const MOST_LISTS: u8 = 3;
const MOST_SPREADS: usize = 8;

/// Whether `text` at `at` of `code` is a list: a literal, a string split into its words, a variable
/// given one (`cmd = ['solana', …]; run(cmd)`), what is made of the words of one ([`taken_from`]),
/// or lists joined with `+`, each of them one of these (`RM + [path]`).
fn is_list_at(code: &str, text: &str, at: usize) -> bool {
    is_list(code, text, at, 0)
}

fn is_list(code: &str, text: &str, at: usize, depth: u8) -> bool {
    let at = at + (text.len() - text.trim_start().len());
    let trimmed = text.trim();
    let literal = trimmed.starts_with('[')
        && super::wrappers::matching(trimmed, 0) == Some(trimmed.len() - 1);
    if literal || is_split(trimmed) {
        return true;
    }
    if depth > MOST_LISTS {
        return false;
    }
    if is_name(trimmed) {
        return value_of(code, trimmed, at).is_some_and(|given| {
            let given = statement_of(given.trim_start());
            offset_of(code, given).is_some_and(|at| is_list(code, given, at, depth + 1))
        });
    }
    if let Some((list_at, list, _)) = taken_from(trimmed) {
        return is_list(code, list, at + list_at, depth);
    }
    let joined = split_top(trimmed, '+');
    match joined.len() {
        1 => tuple_inside(trimmed).is_some(),
        _ => joined
            .iter()
            .all(|&(part_at, part)| is_list(code, part, at + part_at, depth)),
    }
}

/// What the tuple `text` holds: `('rm', '-rf')`.
fn tuple_inside(text: &str) -> Option<&str> {
    let inner = text.strip_prefix('(').and_then(|_| all_inside(text, 1))?;
    (split_top(inner, ',').len() > 1).then_some(inner)
}

/// The parts of each word of the list `list` at `from` of `code` ([`is_list_at`]), or of the one a
/// variable of that name was given and what the code adds to it ([`added_after`]), each as
/// [`value_parts`] makes it. None when it is no list the code shows.
fn list_parts(
    code: &str,
    from: usize,
    list: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<Vec<Vec<Piece>>> {
    let from = from + (list.len() - list.trim_start().len());
    let list = list.trim();
    if let Some(words) = split_words(code, from, list, value, path) {
        return Some(
            words
                .into_iter()
                .map(|word| vec![Piece::Text(word)])
                .collect(),
        );
    }
    if depth > MOST_LISTS {
        return None;
    }
    // Lists joined with `+` are one list (`RM + [path]`).
    let joined = split_top(list, '+');
    if joined.len() > 1 {
        let mut words = Vec::new();
        for (at, part) in joined {
            words.extend(list_parts(code, from + at, part, value, path, depth)?);
        }
        return Some(words);
    }
    if let Some((at, taken, skip)) = taken_from(list) {
        let words = list_parts(code, from + at, taken, value, path, depth)?;
        // Which words are left is not known past a list that is not.
        let known = !words
            .iter()
            .take(skip)
            .any(|word| *word == [Piece::Unknown]);
        return known.then(|| words.into_iter().skip(skip).collect());
    }
    // The words between commas at `at`, those of a list it takes in too: `['nice', *args]`.
    let mut spreads = 0;
    let mut words_at = |at: usize, inner: &str| {
        let mut words = Vec::new();
        for (item_at, item) in split_top(inner, ',') {
            let bare = item.trim();
            if bare.is_empty() {
                continue;
            }
            let start = at + item_at + (item.len() - item.trim_start().len());
            let spread = bare.strip_prefix("...").or_else(|| bare.strip_prefix('*'));
            let Some(spread) = spread else {
                let made = value_parts(code, start, bare, value, path, depth);
                words.push(made.unwrap_or_else(|| vec![Piece::Unknown]));
                continue;
            };
            spreads += 1;
            let start = start + bare.len() - spread.len();
            let made = (spreads <= MOST_SPREADS && is_list_at(code, spread, start))
                .then(|| list_parts(code, start, spread, value, path, depth));
            words.extend(made.flatten().unwrap_or_else(|| vec![vec![Piece::Unknown]]));
        }
        words
    };
    if is_name(list) {
        let given = value_of(code, list, from)?;
        if reassigned(code, list, from) {
            return None;
        }
        let given = statement_of(given.trim_start());
        let at = offset_of(code, given)?;
        let added = added_after(code, list, at, from)?;
        let mut words = list_parts(code, at, given, value, path, depth + 1)?;
        for more in added {
            match more {
                Added::Words(at, inner) => words.extend(words_at(at, inner)),
                Added::List(at, more) => {
                    words.extend(list_parts(code, at, more, value, path, depth + 1)?);
                }
            }
        }
        return Some(words);
    }
    let inner = list.strip_prefix('[').and_then(|l| l.strip_suffix(']'));
    let inner = inner.or_else(|| tuple_inside(list))?;
    Some(words_at(from + 1, inner))
}

/// The part that the expression `expr` at `from` of `code` takes out of a text of the code ([`part_of`]), also
/// through a variable that holds what a pattern found in it (`m = re.search(…)`, then `m.group()`).
fn cut_out(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<String> {
    let part = part_of(expr)?;
    let (at, text) = match part.found {
        true => {
            let given = statement_of(value_of(code, part.text, from)?.trim_start());
            let (_, text) = searched(given)?;
            (offset_of(code, text)?, text)
        }
        false => (from + part.at, part.text),
    };
    part.of(&rebuilt_text(code, at, text, value, path, depth)?)
}

/// The parts of the line that the code makes of the words of a list ([`on_one_line`]), and of the one word it
/// takes of one ([`one_of`]); None for another expression `expr` at `from` of `code`.
fn words_put_in(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<Vec<Piece>> {
    if let Some(line) = on_one_line(expr) {
        let at = from + line.at;
        if !is_list_at(code, line.list, at) {
            return None;
        }
        let words = list_parts(code, at, line.list, value, path, depth)?;
        let mut out = Vec::new();
        for (i, word) in words.into_iter().enumerate() {
            if i > 0 {
                out.push(Piece::Text(line.between.to_string()));
            }
            match known_text(&word).filter(|_| line.quoted) {
                Some(text) => out.push(Piece::Text(quoted_word(&text))),
                None => out.extend(word),
            }
        }
        return Some(out);
    }
    let (list, at) = one_of(expr)?;
    if !is_list_at(code, list, from) {
        return None;
    }
    let words = list_parts(code, from, list, value, path, depth)?;
    let known = !words.iter().take(at).any(|word| *word == [Piece::Unknown]);
    words.into_iter().nth(at).filter(|_| known)
}

/// Whether `text` makes a list of the words of a literal ([`split_words`]).
fn is_split(text: &str) -> bool {
    let text = text.trim();
    text.starts_with("shlex.split(") || SPLITS.iter().any(|split| text.ends_with(split))
}

/// The calls on a string that make a list of its words: on whitespace, on a space, and on runs of
/// either (`.split(/ +/)`, `.split(/\s+/)`, which [`read_code`] keeps as a split on spaces).
const SPLITS: &[&str] = &[
    ".split()",
    ".split(' ')",
    ".split(\" \")",
    ".split(/ +/)",
    ".split(/\\s+/)",
];

/// The words of a list that a literal makes, as far as it is known ([`rebuilt_text`]):
/// `'a b'.split()`, `'a b'.split(' ')` and `shlex.split('a b')`, at `from` of `code`. None for any
/// other list.
fn split_words(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Vec<String>> {
    let lead = expr.len() - expr.trim_start().len();
    let text = expr.trim();
    if let Some(inner) = text
        .strip_prefix("shlex.split(")
        .and_then(|inner| inner.strip_suffix(')'))
    {
        let line = rebuilt_text(
            code,
            from + lead + "shlex.split(".len(),
            inner,
            value,
            path,
            0,
        )?;
        return shlex_words(&line);
    }
    let literal = SPLITS.iter().find_map(|split| text.strip_suffix(split))?;
    let line = rebuilt_text(code, from + lead, literal, value, path, 0)?;
    Some(line.split_whitespace().map(str::to_string).collect())
}

/// The words of `line` as Python's `shlex.split` makes them: quotes kept together and removed, a
/// backslash taking the next character. None for a quote left open.
fn shlex_words(line: &str) -> Option<Vec<String>> {
    let (mut words, mut word, mut quote, mut any) = (Vec::new(), String::new(), None, false);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => word.extend(chars.next()),
            Some(_) => word.push(c),
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    any = true;
                }
                '\\' => {
                    word.extend(chars.next());
                    any = true;
                }
                c if c.is_whitespace() => {
                    if any || !word.is_empty() {
                        words.push(std::mem::take(&mut word));
                    }
                    any = false;
                }
                c => word.push(c),
            },
        }
    }
    if quote.is_some() {
        return None;
    }
    if any || !word.is_empty() {
        words.push(word);
    }
    Some(words)
}

/// Words of a command line, quoted where they hold more than plain characters.
fn shell_words(words: &[String]) -> String {
    let quoted: Vec<String> = words.iter().map(|word| quoted_word(word)).collect();
    quoted.join(" ")
}

/// `word` as a shell word: as it is where it holds only plain characters, else in single quotes.
fn quoted_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_alphanumeric() || "-_./~=:@%+,".contains(c));
    match plain {
        true => word.to_string(),
        false => format!("'{}'", word.replace('\'', r"'\''")),
    }
}

/// `parts` with the texts next to each other as one (loose text as text), the empty ones left out.
fn merged(parts: &[Piece]) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    for part in parts {
        let part = match part {
            Piece::Loose(text) => Piece::Text(text.clone()),
            other => other.clone(),
        };
        match (out.last_mut(), part) {
            (_, Piece::Text(text)) if text.is_empty() => {}
            (Some(Piece::Text(last)), Piece::Text(text)) => last.push_str(&text),
            (_, part) => out.push(part),
        }
    }
    out
}

/// `parts` as one shell word that holds the same: the text quoted where a shell would read it
/// ([`quoted_word`]), the home as `~` where the word starts with it before a `/` or its end and as
/// `"$HOME"` elsewhere, what the code computes as [`CODE_PART`].
pub(super) fn shell_word(parts: &[Piece]) -> String {
    let parts = merged(parts);
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        match part {
            Piece::Text(text) => {
                // The `/` after a `~` that starts the word ends its prefix: it stays bare.
                let text = match (i, out.as_str()) {
                    (1, "~") => {
                        out.push('/');
                        &text[1..]
                    }
                    _ => text.as_str(),
                };
                if !text.is_empty() {
                    out.push_str(&quoted_word(text));
                }
            }
            Piece::Home => {
                let tilde = i == 0
                    && match parts.get(1) {
                        None => true,
                        Some(Piece::Text(text) | Piece::Pattern { shell: text, .. }) => {
                            text.starts_with('/')
                        }
                        _ => false,
                    };
                out.push_str(if tilde { "~" } else { "\"$HOME\"" });
            }
            Piece::Pattern { shell, .. } => out.push_str(shell),
            Piece::Unknown | Piece::Loose(_) => out.push_str(CODE_PART),
        }
    }
    if out.is_empty() {
        out.push_str("''");
    }
    out
}

/// `parts` of a command line, as the shell reads it: the text as it is; the home as `~` where it
/// starts a word before a `/` or the word's end, and as `$HOME` elsewhere; what the code computes
/// as [`CODE_PART`]; each spelled for the quotes the text before it leaves open.
pub(super) fn shell_line(parts: &[Piece]) -> String {
    let parts = merged(parts);
    let mut out = String::new();
    let word_edge = |c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')');
    for (i, part) in parts.iter().enumerate() {
        let name = match part {
            Piece::Text(text) | Piece::Pattern { shell: text, .. } => {
                out.push_str(text);
                continue;
            }
            Piece::Unknown | Piece::Loose(_) => "__CODE_PART",
            Piece::Home => {
                let starts = out.is_empty() || out.ends_with(word_edge);
                let ends = match parts.get(i + 1) {
                    None => true,
                    Some(Piece::Text(text)) => text.starts_with(|c: char| c == '/' || word_edge(c)),
                    _ => false,
                };
                if starts && ends && open_quote(&out).is_none() {
                    out.push('~');
                    continue;
                }
                "HOME"
            }
        };
        match open_quote(&out) {
            Some('\'') => out.push_str(&format!("'\"${name}\"'")),
            Some(_) => out.push_str(&format!("${name}")),
            None => out.push_str(&format!("\"${name}\"")),
        }
    }
    out
}

/// The quote (`'` or `"`) the shell text `text` leaves open, if any.
fn open_quote(text: &str) -> Option<char> {
    let mut open: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (open, c) {
            (None | Some('"'), '\\') => {
                chars.next();
            }
            (None, '\'' | '"') => open = Some(c),
            (Some(quote), c) if c == quote => open = None,
            _ => {}
        }
    }
    open
}

/// A program's command line rebuilt as typed ([`rebuilt_line`], [`rebuilt_template`]), and the
/// folder it runs in where the code names one (`cwd='../app'`, `os.chdir('../app')`).
#[derive(Clone)]
pub(super) struct Rebuilt {
    pub(super) line: String,
    folder: Option<PathBuf>,
    /// Where the start is in the code, for the file it is in ([`CliLines`]).
    pub(super) at: usize,
    /// The environment the program gets is known: the code changes none ([`env_changed`]), and what
    /// the start gives it is known ([`environment_of`]), on the line as its assignments.
    pub(super) known_env: bool,
    /// The read of a file the code makes in its own process ([`Start::file_read`]).
    pub(super) read: bool,
    /// The write of a file the code makes in its own process ([`Start::file_write`]).
    pub(super) wrote: Option<Wrote>,
}

/// A write of a file that code makes ([`Start::file_write`]).
#[derive(Clone)]
pub(super) struct Wrote {
    /// The path, as the line has it.
    pub(super) path: String,
    /// The path as the code spells it.
    pub(super) arg: String,
    /// Only the name of the call says that it writes.
    pub(super) loosely: bool,
    /// It is made only where the code could not load the file ([`super::overwrites::only_where_unread`]).
    pub(super) unread: bool,
}

/// How the arguments of a program start give the line it runs, by the function it calls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// The line, or a list of its words, first (`execSync(line)`, `subprocess.run([...])`).
    First,
    /// The program, then a list of its arguments or options that hold one
    /// (`spawn('solana', [...])`, `new Deno.Command('solana', { args })`).
    ProgramThenList,
    /// The program, then each argument (`asyncio.create_subprocess_exec('solana', 'balance')`).
    ProgramThenEach,
    /// A module Node runs, then a list of its arguments (`fork('up.js', [...])`): `node up.js …`.
    NodeModule,
    /// Not rebuilt: `os.execv`, `os.spawnl` and the like, whose words start with the program's
    /// own name or a mode.
    Other,
}

/// The [`Form`] of a program start that calls `function`.
fn form_of(function: &str) -> Form {
    let name = function.rsplit('.').next().unwrap_or(function);
    match name {
        "spawn" | "spawnSync" | "execFile" | "execFileSync" | "execa" | "execaSync" | "Command" => {
            Form::ProgramThenList
        }
        "create_subprocess_exec" => Form::ProgramThenEach,
        "fork" => Form::NodeModule,
        "exec" | "execSync" | "execaCommand" | "execaCommandSync" => Form::First,
        _ if ["exec", "spawn", "posix_spawn"]
            .iter()
            .any(|start| name.starts_with(start)) =>
        {
            Form::Other
        }
        _ => Form::First,
    }
}

/// The command line that the program start `call` of `code` runs, rebuilt as it would be typed,
/// with the key's `path` where the value followed (at `at..end`) stands: a list of words
/// (`subprocess.run(['solana', 'balance', '--keypair', p])`, `spawn('npx', ['solana', …])`,
/// `new Deno.Command('solana', { args: [...] })`, `Deno.run({ cmd: [...] })`) or all of a line
/// given at once (`execSync('solana balance --keypair ' + p)`, `shell=True`), in the folder its
/// options or a change of folder before it name ([`folder_of`]). None when a part of it is not
/// known, a list the code changes before the start included ([`changed_after`]).
pub(super) fn rebuilt_line(
    code: &str,
    call: &calls::Bracket,
    at: usize,
    end: usize,
    path: &str,
) -> Option<Rebuilt> {
    line_parts(code, call, at, end, path)?.known()
}

/// The command line a program start runs, in parts ([`line_parts`], [`rebuilt_template`]): its
/// words, how they make a line, the folder it runs in and the variables it gets.
pub(super) struct LineParts {
    /// Each word, in parts.
    words: Vec<Vec<Piece>>,
    /// The words are a shell's line as they stand: the line given at once, the program alone, or
    /// words a shell joins (`shell=True`); else each is one word of its own.
    as_line: bool,
    /// The folder it runs in where the code names one; None when that is not known.
    folder: Option<Option<PathBuf>>,
    /// The variables the start gives it, as the line's assignments; None when not known.
    env: Option<Vec<String>>,
    /// The code may change its own environment ([`env_changed`]).
    env_changed: bool,
    at: usize,
}

impl LineParts {
    /// The line `words` make (one shell line where `as_line`), which a start at `at` runs in the
    /// hook's folder with the code's own environment, which the code may change (`env_changed`):
    /// Perl's and Ruby's starts ([`super::perl_ruby`]).
    pub(super) fn new(
        words: Vec<Vec<Piece>>,
        as_line: bool,
        env_changed: bool,
        at: usize,
    ) -> LineParts {
        LineParts {
            words,
            as_line,
            folder: Some(None),
            env: Some(Vec::new()),
            env_changed,
            at,
        }
    }

    /// The line as typed, where every part of it is known ([`Rebuilt`]).
    pub(super) fn known(&self) -> Option<Rebuilt> {
        let lost = |part: &Piece| matches!(part, Piece::Loose(_) | Piece::Unknown);
        let has_pattern = |word: &Vec<Piece>| word.iter().any(is_pattern);
        let patterns = self.words.iter().any(has_pattern);
        let words: Vec<String> = match patterns {
            false => self
                .words
                .iter()
                .map(|word| known_text(word))
                .collect::<Option<_>>()?,
            true if self.words.iter().flatten().any(lost) => return None,
            true => Vec::new(),
        };
        let line = match (words.len(), self.as_line) {
            // The shell expands it to the files the code goes through.
            _ if patterns => self.spelled(),
            (1, _) => words[0].clone(),
            (_, true) => words.join(" "),
            _ => shell_words(&words),
        };
        let folder = self.folder.clone()?;
        let line = match self.env.clone().unwrap_or_default() {
            set if set.is_empty() => line,
            set => format!("{} {line}", set.join(" ")),
        };
        Some(Rebuilt {
            line,
            folder,
            at: self.at,
            known_env: self.env.is_some() && !self.env_changed,
            read: false,
            wrote: None,
        })
    }

    /// The words as a shell's line, without the variables they get ([`LineParts::launched`]).
    fn spelled(&self) -> String {
        let one_line = self.words.len() == 1 || self.as_line;
        let words = self.words.iter().map(|word| match one_line {
            true => shell_line(word),
            false => shell_word(word),
        });
        words.collect::<Vec<String>>().join(" ")
    }

    /// The line a shell would be given to run the same, each part the hook cannot know as a name
    /// nothing sets, the home as `~` or `$HOME`.
    pub(super) fn launched(&self) -> String {
        let line = self.spelled();
        match self.env.clone().unwrap_or_default() {
            set if set.is_empty() => line,
            set => format!("{} {line}", set.join(" ")),
        }
    }
}

/// The command line that the program start `call` of `code` runs, in parts ([`LineParts`]): see
/// [`rebuilt_line`]. None for a start whose line is not read at all (`os.execv`).
pub(super) fn line_parts(
    code: &str,
    call: &calls::Bracket,
    at: usize,
    end: usize,
    path: &str,
) -> Option<LineParts> {
    let value = (at, end);
    let form = form_of(call.function);
    if form == Form::Other {
        return None;
    }
    let open = call.start + call.function.len();
    let close = call.start + call.text.len();
    let inner = code
        .get(open..close)?
        .strip_prefix('(')?
        .strip_suffix(')')?;
    let from = open + 1;
    let args = split_top(inner, ',');
    let (first_at, first) = *args.first()?;
    let rest = &args[1..];
    let unknown = || vec![vec![Piece::Unknown]];
    let (words, options) = if is_list_at(code, first, from + first_at) {
        let words = list_parts(code, from + first_at, first, value, path, 0);
        (words.unwrap_or_else(unknown), rest)
    } else if first.trim_start().starts_with('{') {
        let (at, cmd) = member_of(first, "cmd")?;
        let words = list_parts(code, from + first_at + at, cmd, value, path, 0);
        (words.unwrap_or_else(unknown), &args[..])
    } else {
        let program = value_parts(code, from + first_at, first, value, path, 0);
        let mut words = vec![program.unwrap_or_else(|| vec![Piece::Unknown])];
        match (form, rest.first()) {
            (Form::ProgramThenEach, _) => {
                for &(at, arg) in rest {
                    let arg_text = arg.trim();
                    if arg_text.starts_with("**") || keyword_value(arg, "").is_some() {
                        break;
                    }
                    let made = value_parts(code, from + at, arg, value, path, 0);
                    words.push(made.unwrap_or_else(|| vec![Piece::Unknown]));
                }
            }
            (Form::ProgramThenList | Form::NodeModule, Some(&(at, second))) => {
                let made = arguments_of(code, from + at, second, value, path);
                words.extend(made.unwrap_or_else(unknown));
            }
            _ => {}
        }
        if form == Form::NodeModule {
            words.insert(0, vec![Piece::Text("node".to_string())]);
        }
        (words, rest)
    };
    Some(LineParts {
        as_line: words.len() == 1 || says_shell(code, from, options),
        folder: folder_of(code, call.start, from, options, value, path),
        // The variables the start gives it, as the line's assignments (`HOME=/x solana …`).
        env: environment_of(code, from, options, value, path),
        env_changed: env_changed(code),
        words,
        at: call.start,
    })
}

/// The variables a program start's `options` give it (`env={**os.environ, 'HOME': h}`,
/// `{ env: { ...process.env, RUST_LOG: 'info' } }`), as assignments before its line
/// (`HOME=/x`). Empty for none or the code's own environment; None when one is not known.
fn environment_of(
    code: &str,
    from: usize,
    options: &[(usize, &str)],
    value: (usize, usize),
    path: &str,
) -> Option<Vec<String>> {
    for &(at, option) in options {
        let given = match keyword_value(option, "env") {
            Some((offset, env)) => Some((from + at + offset, env)),
            None => match given_as(code, from + at, option)? {
                Given::Object(object_at, object) => match member_of(object, "env") {
                    Some((member, env)) => Some((object_at + member, env)),
                    None if spreads(object) => return None,
                    None => None,
                },
                _ => None,
            },
        };
        let Some((at, env)) = given else {
            continue;
        };
        let lead = env.len() - env.trim_start().len();
        let env = env.trim();
        if OWN_ENVIRONMENT.contains(&env) {
            return Some(Vec::new());
        }
        let object = match given_as(code, at + lead, env)? {
            Given::Object(_, object) => object,
            _ => return None,
        };
        let start = offset_of(code, object)? + 1;
        let inner = object.strip_prefix('{')?.strip_suffix('}')?;
        let mut set = Vec::new();
        for (member_at, member) in split_top(inner, ',') {
            let text = member.trim();
            if text.is_empty() {
                continue;
            }
            let spread = text.strip_prefix("...").or_else(|| text.strip_prefix("**"));
            if let Some(spread) = spread {
                if !OWN_ENVIRONMENT.contains(&spread.trim()) {
                    return None;
                }
                continue;
            }
            let (key, given) =
                split_top(text, ':')
                    .into_iter()
                    .fold((None, None), |found, part| match found {
                        (None, _) => (Some(part), None),
                        (key, None) => (key, Some(part)),
                        found => found,
                    });
            let (_, key) = key?;
            let (given_at, given) = given?;
            let key = key.trim().trim_matches(['\'', '"', '`']);
            if !is_name(key) {
                return None;
            }
            let lead = member.len() - member.trim_start().len();
            let made = rebuilt_text(
                code,
                start + member_at + lead + given_at,
                given,
                value,
                path,
                0,
            )?;
            set.push(format!("{key}={}", shell_words(&[made])));
        }
        return Some(set);
    }
    Some(Vec::new())
}

/// The code's own environment, which a program it starts gets anyway.
const OWN_ENVIRONMENT: &[&str] = &["process.env", "os.environ", "Deno.env.toObject()"];

/// Whether the code may change its own environment, which the programs it starts get: it loads an
/// env file (`dotenv`, `process.loadEnvFile(…)`) or calls `putenv`, or it does more with an
/// environment (`process.env`, `os.environ`, `Deno.env`, or a name `env` or `environ`) than read
/// its members or give all of it to a program: a value given to it or to a member of it
/// (`process.env.URL ??= …`, `environ['URL'] = …`), a method that changes it (`.update(…)`,
/// `.set(…)`), a call of it (`` $`…`.env(…) ``), `delete` or `del`, or all of it given to a name or
/// a function (`e = process.env`, `Object.assign(process.env, …)`).
fn env_changed(code: &str) -> bool {
    match Facts::held(code) {
        Some(facts) => facts.env_changed,
        None => changes_env(code),
    }
}

/// [`env_changed`], read from all of `code`.
fn changes_env(code: &str) -> bool {
    const LOADS: &[&str] = &["dotenv", "loadEnvFile", "putenv", "unsetenv", "setenv"];
    const CHANGES: &[&str] = &[
        "update",
        "setdefault",
        "pop",
        "popitem",
        "clear",
        "set",
        "delete",
        "__setitem__",
        "__delitem__",
    ];
    const ASSIGNS: &[&str] = &[
        "=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "||=", "&&=", "??=", "<<=", ">>=",
        "**=", "//=",
    ];
    if LOADS.iter().any(|load| code.contains(load)) {
        return true;
    }
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    ["env", "environ", "environb"].iter().any(|name| {
        code.match_indices(name).any(|(found, _)| {
            let (before, after) = (&code[..found], &code[found + name.len()..]);
            if before.ends_with(part) || after.starts_with(part) {
                return false;
            }
            // The members it reads (`.URL`, `['URL']`, `?.URL`), the last one's name.
            let (mut rest, mut members, mut last) = (after, 0, "");
            loop {
                if let Some(next) = rest.strip_prefix("?.").or_else(|| rest.strip_prefix('.')) {
                    let end = next.find(|c: char| !part(c)).unwrap_or(next.len());
                    if end == 0 {
                        break;
                    }
                    (last, rest, members) = (&next[..end], &next[end..], members + 1);
                } else if rest.starts_with('[') {
                    let Some(close) = rest.find(']') else {
                        return true;
                    };
                    (last, rest, members) = ("", &rest[close + 1..], members + 1);
                } else {
                    break;
                }
            }
            let rest = rest.trim_start_matches([' ', '\t']);
            let assigned = ASSIGNS.iter().any(|op| rest.starts_with(op))
                && !rest.starts_with("==")
                && !rest.starts_with("=>");
            // What it is a member of (`process.`, `os.`), and what stands before all of it.
            let member = before.ends_with('.');
            let head = before
                .trim_end_matches(|c: char| part(c) || c == '.')
                .trim_end();
            if head.ends_with("delete") || head.ends_with("del") {
                return true;
            }
            if members > 0 {
                return assigned || (CHANGES.contains(&last) && rest.starts_with('('));
            }
            if assigned || rest.starts_with('(') {
                return member;
            }
            // All of it: spread, or given to a program (`env=os.environ`, `env: process.env`), it
            // is read; given to a name or a function it may change there.
            let all_of = member || *name != "env";
            let given =
                head.ends_with(['(', ',']) || (head.ends_with('=') && !head.ends_with("=="));
            let option = head
                .strip_suffix('=')
                .map(str::trim_end)
                .is_some_and(|key| {
                    key.strip_suffix("env")
                        .is_some_and(|before| before.trim_end().ends_with(['(', ',']))
                });
            all_of && given && !option
        })
    })
}

/// The arguments the second argument of a program start that takes the program first gives
/// (`spawn('solana', args)`): a list, also through a variable given one, or options holding one
/// (`{ args: [...] }`); none for options without one or a callback. None when it is not known.
fn arguments_of(
    code: &str,
    at: usize,
    second: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Vec<Vec<Piece>>> {
    if is_split(second) {
        return list_parts(code, at, second, value, path, 0);
    }
    match given_as(code, at, second)? {
        Given::List => list_parts(code, at, second, value, path, 0),
        Given::Object(object_at, object) => match member_of(object, "args") {
            Some((member, list)) => list_parts(code, object_at + member, list, value, path, 0),
            None if spreads(object) => None,
            None => Some(Vec::new()),
        },
        Given::Function => Some(Vec::new()),
        Given::Plain => None,
    }
}

/// What an argument of a program start after its first is, as far as the code tells
/// ([`given_as`]).
enum Given<'c> {
    /// An object literal, written there or given to a variable of that name, and where it starts.
    Object(usize, &'c str),
    /// A list, written there or given to a variable of that name.
    List,
    /// A function: a callback.
    Function,
    /// A keyword argument, or a literal string, number or boolean.
    Plain,
}

/// What the argument `option` at `at` of `code` is ([`Given`]). None when it is not known: a call,
/// a member of something, a spread (`...opts`, `**kwargs`), or a variable whose value the code does
/// not show or changes before the start ([`changed_after`]).
fn given_as<'c>(code: &'c str, at: usize, option: &'c str) -> Option<Given<'c>> {
    const PLAIN: &[&str] = &[
        "True",
        "False",
        "None",
        "true",
        "false",
        "null",
        "undefined",
    ];
    let lead = option.len() - option.trim_start().len();
    let text = option.trim();
    if text.starts_with('{') {
        return Some(Given::Object(at + lead, text));
    }
    if is_list_at(code, text, at + lead) {
        return Some(Given::List);
    }
    if is_function(text) {
        return Some(Given::Function);
    }
    if text.starts_with("**") || text.starts_with("...") {
        return None;
    }
    let literal =
        text.starts_with(['\'', '"', '`']) || text.parse::<f64>().is_ok() || PLAIN.contains(&text);
    if literal || keyword_value(option, "").is_some() {
        return Some(Given::Plain);
    }
    if !is_name(text) {
        return None;
    }
    let Some(given) = value_of(code, text, at + lead) else {
        // A function of the code's own (`exec(line, done)`) is a callback.
        let declared = [format!("function {text}("), format!("def {text}(")];
        return declared
            .iter()
            .any(|declared| code.contains(declared.as_str()))
            .then_some(Given::Function);
    };
    let given = statement_of(given.trim_start()).trim_end();
    let start = offset_of(code, given)?;
    if reassigned(code, text, at + lead) || changed_after(code, text, start, at + lead) {
        return None;
    }
    if given.starts_with('{') {
        Some(Given::Object(start, given))
    } else if given.starts_with('[') || is_split(given) {
        Some(Given::List)
    } else {
        is_function(given).then_some(Given::Function)
    }
}

/// Whether the expression `text` is a function: `function …`, `async …`, `lambda …`, an arrow.
fn is_function(text: &str) -> bool {
    let arrow = text.find("=>").is_some_and(|at| {
        let head = text[..at].trim();
        is_name(head) || (head.starts_with('(') && head.ends_with(')'))
    });
    arrow
        || ["function", "async", "lambda"]
            .iter()
            .any(|word| text.starts_with(word))
}

/// Whether the object literal `object` spreads another into itself (`{ ...opts }`).
fn spreads(object: &str) -> bool {
    let inner = object.trim().trim_start_matches('{').trim_end_matches('}');
    split_top(inner, ',')
        .iter()
        .any(|(_, member)| member.trim_start().starts_with("..."))
}

/// The value of the keyword argument `key` (`cwd='../app'`; any keyword for an empty `key`) that
/// `option` is, with where the value starts in it.
fn keyword_value<'o>(option: &'o str, key: &str) -> Option<(usize, &'o str)> {
    let text = option.trim_start();
    let name_end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let name = &text[..name_end];
    if name.is_empty() || !(key.is_empty() || name == key) {
        return None;
    }
    let after = text[name_end..].trim_start();
    let given = after
        .strip_prefix('=')
        .filter(|given| !given.starts_with('='))?;
    Some((option.len() - given.len(), given))
}

/// Whether a program start's `options` run its words through a shell (`shell=True`,
/// `{ shell: true }`); options not known count.
fn says_shell(code: &str, from: usize, options: &[(usize, &str)]) -> bool {
    let truthy = |value: &str| {
        !matches!(
            value.trim(),
            "False" | "false" | "None" | "null" | "undefined" | "0" | "''" | "\"\""
        )
    };
    options.iter().any(|&(at, option)| {
        if let Some((_, given)) = keyword_value(option, "shell") {
            return truthy(given);
        }
        match given_as(code, from + at, option) {
            Some(Given::Object(_, object)) => {
                member_of(object, "shell").is_some_and(|(_, given)| truthy(given))
            }
            Some(_) => false,
            None => true,
        }
    })
}

/// The folder a program the code starts at `start` runs in, where the code names one: the last
/// changes of folder before it ([`changed_folder`]), and a `cwd` among its `options` (`cwd='../app'`,
/// `{ cwd: '../app' }`, at `from` in `code`) from there. `Some(None)` for the session's own; None
/// when it is not known (a `cwd` not known, options not known or spreading others).
fn folder_of(
    code: &str,
    start: usize,
    from: usize,
    options: &[(usize, &str)],
    value: (usize, usize),
    path: &str,
) -> Option<Option<PathBuf>> {
    let base = changed_folder(code, start, value, path)?;
    for &(at, option) in options {
        let named = match keyword_value(option, "cwd") {
            Some((given, folder)) => Some((from + at + given, folder)),
            None => match given_as(code, from + at, option)? {
                Given::Object(object_at, object) => match member_of(object, "cwd") {
                    Some((member, folder)) => Some((object_at + member, folder)),
                    None if spreads(object) => return None,
                    None => None,
                },
                _ => None,
            },
        };
        if let Some((at, folder)) = named {
            let folder = folder_text(code, at, folder, value, path)?;
            return Some(match (base, folder) {
                (Some(base), Some(folder)) => Some(base.join(folder)),
                (base, folder) => folder.or(base),
            });
        }
    }
    Some(base)
}

/// The folder that the changes of folder before `start` in `code` leave (`os.chdir('../app')`,
/// `process.chdir(…)`, `Deno.chdir(…)`, zx's `cd(…)` and `$.cwd = …`), each from the one
/// before, wherever they stand (in a branch, or a comment, too: the session's folder is judged
/// beside it). `Some(None)` for none; None when one is not known.
fn changed_folder(
    code: &str,
    start: usize,
    value: (usize, usize),
    path: &str,
) -> Option<Option<PathBuf>> {
    let before = code.get(..start)?;
    // Where the changes before `start` stand: from the text's facts while it is read.
    let found: Vec<(usize, &str)> = match Facts::held(code) {
        Some(facts) => {
            let before_start = facts.folders.partition_point(|(at, _)| *at < start);
            facts.folders[..before_start]
                .iter()
                .filter(|(at, change)| at + change.len() <= start)
                .copied()
                .collect()
        }
        None => folder_changes(before),
    };
    let mut changes: Vec<(usize, &str)> = Vec::new();
    for (found, change) in found {
        if change == "$.cwd" {
            let after = &before[found + change.len()..];
            let given = after.trim_start().strip_prefix('=');
            if let Some(given) = given.filter(|given| !given.starts_with('=')) {
                let given = statement_of(given);
                changes.push((offset_of(code, given)?, given));
            }
            continue;
        }
        let open = found + before[found..].find('(')? + 1;
        // `os.chdir(`, `process.chdir(`, `chdir(` imported by name, zx's `cd(`; not `abcd(`.
        let named = before[..found]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if named {
            changes.push((open, inside(code, open)?));
        }
    }
    changes.sort_by_key(|(at, _)| *at);
    let mut folder: Option<PathBuf> = None;
    for (at, given) in changes {
        if let Some(named) = folder_text(code, at, given, value, path)? {
            folder = Some(match folder {
                Some(folder) => folder.join(named),
                None => named,
            });
        }
    }
    Some(folder)
}

/// How code changes folder ([`changed_folder`]).
const FOLDER_CHANGES: &[&str] = &["chdir(", "cd(", "$.cwd"];

/// Where each change of folder of [`FOLDER_CHANGES`] stands in `text`, with which it is, in the
/// order they stand.
fn folder_changes(text: &str) -> Vec<(usize, &'static str)> {
    let mut changes: Vec<(usize, &'static str)> = FOLDER_CHANGES
        .iter()
        .flat_map(|change| text.match_indices(change).map(move |(at, _)| (at, *change)))
        .collect();
    changes.sort_unstable();
    changes
}

/// What every start read in a text of code asks of all of it ([`program_starts`]): whether the
/// code may change its environment ([`env_changed`]) and where it changes folder
/// ([`changed_folder`]). Read once while the text is read, not again for each start: each was a
/// scan of all of the text, and a long script starts thousands of programs.
struct Facts {
    /// The text, by where it starts and its length: it is borrowed, so unchanged, while held.
    at: usize,
    len: usize,
    env_changed: bool,
    /// Where it changes folder, in order ([`folder_changes`]).
    folders: Vec<(usize, &'static str)>,
}

thread_local! {
    /// The facts of the texts being read ([`Facts::hold`]), the innermost last.
    static FACTS: RefCell<Vec<Rc<Facts>>> = const { RefCell::new(Vec::new()) };
}

/// The facts of a text, held while it is read ([`Facts::hold`]); let go when dropped.
struct HeldFacts;

impl Drop for HeldFacts {
    fn drop(&mut self) {
        FACTS.with(|held| held.borrow_mut().pop());
    }
}

impl Facts {
    /// Read the facts of `code`, held until what this returns is dropped.
    fn hold(code: &str) -> HeldFacts {
        let facts = Facts {
            at: code.as_ptr() as usize,
            len: code.len(),
            env_changed: changes_env(code),
            folders: folder_changes(code),
        };
        FACTS.with(|held| held.borrow_mut().push(Rc::new(facts)));
        HeldFacts
    }

    /// The facts held for `code`, while it is being read.
    fn held(code: &str) -> Option<Rc<Facts>> {
        FACTS.with(|held| {
            held.borrow()
                .iter()
                .rev()
                .find(|facts| facts.at == code.as_ptr() as usize && facts.len == code.len())
                .cloned()
        })
    }
}

/// The folder the expression `folder` at `at` of `code` names ([`rebuilt_text`]), `~` for the home
/// folder. `Some(None)` for the current one (`None`, `process.cwd()`); None when it is not known.
fn folder_text(
    code: &str,
    at: usize,
    folder: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Option<PathBuf>> {
    const CURRENT: &[&str] = &[
        "None",
        "null",
        "undefined",
        "process.cwd()",
        "os.getcwd()",
        "Deno.cwd()",
        "os.curdir",
    ];
    if CURRENT.contains(&folder.trim()) {
        return Some(None);
    }
    let text = rebuilt_text(code, at, folder, value, path, 0)?;
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let named = match text.strip_prefix('~') {
        Some("") => home()?,
        Some(rest) if rest.starts_with('/') => home()?.join(rest.trim_start_matches('/')),
        _ => PathBuf::from(text),
    };
    Some(Some(named))
}

/// The command line a template of zx's or Bun's `$` runs (`command`, a part of `code`), rebuilt
/// with the key's `path` where the value followed (at `at..end`) stands, each value put into it
/// known. None otherwise.
pub(super) fn rebuilt_template(
    code: &str,
    command: &str,
    at: usize,
    end: usize,
    path: &str,
) -> Option<Rebuilt> {
    template_parts(code, command, at, end, path)?.known()
}

/// The command line a template of zx's or Bun's `$` runs, in parts ([`rebuilt_template`]).
pub(super) fn template_parts(
    code: &str,
    command: &str,
    at: usize,
    end: usize,
    path: &str,
) -> Option<LineParts> {
    let start = offset_of(code, command)?;
    let line = filled_parts(code, start, command, true, true, (at, end), path, 0)?;
    let folder = || {
        let mut folder = changed_folder(code, start, (at, end), path)?;
        // Bun's `` $`…`.cwd('../app') ``.
        let after = code.get(start + command.len() + 1..).unwrap_or_default();
        if let Some(rest) = after.strip_prefix(".cwd(") {
            let open = offset_of(code, rest)?;
            let named = folder_text(code, open, inside(code, open)?, (at, end), path)?;
            folder = match (folder, named) {
                (Some(base), Some(named)) => Some(base.join(named)),
                (base, named) => named.or(base),
            };
        }
        Some(folder)
    };
    Some(LineParts {
        words: vec![line],
        as_line: true,
        folder: folder(),
        env: Some(Vec::new()),
        env_changed: env_changed(code),
        at: start,
    })
}

/// Whether code may send something away: a network client ([`envread::code_reaches_network`]),
/// one imported by name, or a program it runs (zx's or Bun's `$`, Deno's `Deno.Command` and
/// `Deno.run` too).
pub(super) fn may_send(text: &str) -> bool {
    const MORE: &[&str] = &[
        "requests",
        "subprocess",
        "os.system",
        "popen",
        "child_process",
        "execsync",
        "spawn",
        "undici",
        "$`",
        "'zx",
        "\"zx",
        "'bun'",
        "\"bun\"",
        "bun.$",
        "deno.command",
        "deno.run",
    ];
    let lower = text.to_ascii_lowercase();
    envread::code_reaches_network(text)
        || MORE.iter().any(|m| lower.contains(m))
        || imported_system(text)
}

//! Names in code of another language that stand for a string or a list of them: `CLUSTER = "devnet"`,
//! `cmd = ["solana", "transfer", to]` and then `cmd += ["--url", "devnet"]`. A name is followed when the
//! code sets it once and nothing else binds it: no loop, no parameter, no second value. What the code adds
//! to a list in a branch may be missing, and a list that it takes apart may become another one.

use super::inline::{arguments, is_quote};
use super::Word;

/// Most places of one name that are looked at. A name with more is not followed.
const MAX_PLACES: usize = 200;

/// What code does with a name at one place.
enum Stand<'c> {
    /// Sets it, to the code after the `=`.
    Set(&'c str),
    /// Adds the elements after this point to the list it holds, in every run or only in some.
    Adds { elements: &'c str, always: bool },
    /// Binds it otherwise, or changes what it holds.
    Binds,
    /// Takes it as it is: as an argument, an element or an operand.
    Uses,
    /// Takes a part of it, or goes through its items.
    Reads,
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Where `name` stands in `code` as a name of its own, not in another one nor as an attribute.
fn places<'c>(code: &'c str, name: &'c str) -> impl Iterator<Item = usize> + 'c {
    let found = code.match_indices(name).map(|(at, _)| at);
    found.filter(move |&at| {
        let before = &code[..at];
        let after = &code[at + name.len()..];
        let attribute = before.ends_with('.') && !before.ends_with("...");
        let quoted = before.ends_with(is_quote) && after.starts_with(is_quote);
        !attribute && !quoted && !before.ends_with(in_name) && !after.starts_with(in_name)
    })
}

/// Where the line or the statement that `at` is in starts.
fn line_start(code: &str, at: usize) -> usize {
    code[..at].rfind(['\n', ';']).map_or(0, |i| i + 1)
}

fn without_declaration(line: &str) -> &str {
    let mut line = line.trim();
    for word in ["export", "const", "let", "var", "my", "our", "final"] {
        if let Some(rest) = line.strip_prefix(word) {
            if rest.is_empty() || rest.starts_with(' ') {
                line = rest.trim_start();
            }
        }
    }
    line
}

/// `line` without the head of a block that it starts with (`for so in found:`, `def f(x):`, `if (x) {`).
fn in_block(line: &str) -> &str {
    let mut depth = 0usize;
    let mut from = 0;
    for (i, c) in line.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '{' if depth == 0 => from = i + 1,
            ':' if depth == 0 && line[i + 1..].starts_with(' ') => from = i + 1,
            _ => {}
        }
    }
    &line[from..]
}

/// The code before the bracket that is open at the end of `before`.
fn before_bracket(before: &str) -> Option<&str> {
    let mut depth = 0usize;
    for (i, c) in before.char_indices().rev().take(2000) {
        match c {
            ')' | ']' => depth += 1,
            '(' | '[' if depth == 0 => return Some(&before[..i]),
            '(' | '[' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The code after the `=` at the start of `after`.
fn set(after: &str) -> Option<&str> {
    let value = after
        .strip_prefix('=')
        .filter(|v| !v.starts_with(['=', '>']));
    value.map(|v| v.trim_start_matches([' ', '\t']))
}

fn stand<'c>(code: &'c str, name: &str, at: usize) -> Stand<'c> {
    /// What binds the name that follows, or the names after it.
    const BINDERS: &[&str] = &[
        "as", "async", "catch", "def", "except", "fn", "for", "from", "function", "global",
        "import", "lambda", "nonlocal", "with",
    ];
    /// What changes a list otherwise than at its end.
    const CHANGES: &[&str] = &[
        ".clear(",
        ".insert(",
        ".pop(",
        ".remove(",
        ".reverse(",
        ".shift(",
        ".sort(",
        ".splice(",
        ".unshift(",
        ".fill(",
        "++",
        "-=",
        "||=",
        "??=",
        "*=",
        ":=",
    ];
    let line = &code[line_start(code, at)..at];
    let before = in_block(line);
    let after = code[at + name.len()..].trim_start_matches([' ', '\t']);
    let start = without_declaration(before).is_empty();
    // `x: str = "…"`
    let typed = || {
        let rest = after.strip_prefix(':').filter(|r| !r.starts_with('='))?;
        let (kind, _) = rest.split_once('=')?;
        (!kind.contains(['\n', ',', ')', '{'])).then(|| set(&rest[kind.len()..]))?
    };
    if let Some(value) = set(after).or_else(typed).filter(|_| start) {
        return match without_declaration(line).is_empty() {
            true => Stand::Set(value),
            // In a branch or a loop of its own line.
            false => Stand::Binds,
        };
    }
    let add = ["+=", ".extend(", ".append(", ".push("];
    if let Some(added) = add.iter().find_map(|a| after.strip_prefix(a)) {
        let elements = added.trim_start().trim_start_matches(['[', '(']);
        let always = line.trim().is_empty();
        return Stand::Adds { elements, always };
    }
    let bracket = before_bracket(before);
    // A keyword argument (`run(args=cmd)`), but `(url = x)` sets it.
    let argument = bracket.is_some_and(|b| b.ends_with(|c| in_name(c) || c == ']' || c == ')'));
    let sets = set(after).is_some() && !argument;
    // `url, so = …`, `[a, url] = …`, `const { url } = …`
    let target = |c: char| in_name(c) || " ,[]{}()*:\t".contains(c);
    let unpacks = || {
        let end = after.find(|c| !target(c)).unwrap_or(after.len());
        let calls = |(i, _): (usize, &str)| before[..i].ends_with(in_name);
        let names = without_declaration(before).chars().all(target)
            && !before.match_indices(['(', '[']).any(calls);
        names && !after[..end].contains(": ") && set(&after[end..]).is_some()
    };
    let word_before = || before.split(|c| !in_name(c)).any(|w| BINDERS.contains(&w));
    let goes_through = line.trim_end().ends_with(" in") || line.trim_end().ends_with(" of");
    // `x => …`, `(a, x) => …`, `deploy(x) {`
    let parameter = || {
        let rest = after
            .split_once(')')
            .map(|(_, r)| r.trim_start())
            .unwrap_or_default();
        let callee = bracket.unwrap_or_default();
        let callee = callee.rsplit(|c| !in_name(c)).next().unwrap_or_default();
        after.starts_with("=>")
            || bracket.is_some() && rest.starts_with("=>")
            || argument && rest.starts_with('{') && !["if", "while", "switch"].contains(&callee)
    };
    let changed = after.starts_with('[')
        && after.split_once(']').is_some_and(|(_, a)| {
            let a = a.trim_start();
            set(a).is_some() || a.starts_with("+=")
        });
    if CHANGES.iter().any(|c| after.starts_with(c))
        || sets
        || changed
        || parameter()
        || unpacks()
        || (!goes_through && word_before())
    {
        return Stand::Binds;
    }
    // `for c in cmd`, but not to print it.
    let whole = &code[line_start(code, at)..];
    let whole = whole.split(['\n', ';']).next().unwrap_or_default();
    let shows = whole.contains("join(")
        && !["replace", "sub(", " if ", "?"]
            .iter()
            .any(|w| whole.contains(w));
    if goes_through {
        return match shows {
            true => Stand::Uses,
            false => Stand::Reads,
        };
    }
    // `execFileSync(cmd[0], cmd.slice(1))`, `[cmd[0], *cmd[1:]]`
    let rest_of = [format!("[0], {name}.slice(1)"), format!("[0], *{name}[1:]")];
    let split = rest_of.iter().any(|r| after.starts_with(r.as_str()))
        || rest_of.iter().any(|r| {
            let (head, tail) = r.split_once(name).unwrap_or_default();
            line.ends_with(&format!("{name}{head}")) && after.starts_with(tail)
        });
    let attribute =
        after.starts_with('.') && ![".join(", ".concat("].iter().any(|m| after.starts_with(m));
    match !split && (after.starts_with('[') || attribute) {
        true => Stand::Reads,
        false => Stand::Uses,
    }
}

/// What the code does with `name` at each place, in source order; `None` when it has too many.
fn story<'c>(code: &'c str, name: &'c str) -> Option<Vec<(usize, Stand<'c>)>> {
    let found: Vec<usize> = places(code, name).take(MAX_PLACES + 1).collect();
    if found.len() > MAX_PLACES {
        return None;
    }
    let stands = found.iter().map(|&at| (at, stand(code, name, at)));
    let mut stands: Vec<(usize, Stand)> = stands.collect();
    let set = stands.iter().find(|(_, s)| matches!(s, Stand::Set(_)));
    let set = set.map_or(0, |(at, _)| *at);
    for (at, stand) in &mut stands {
        if let Stand::Adds { always, .. } = stand {
            *always &= is_in_block_of(code, set, *at);
        }
    }
    Some(stands)
}

/// Whether the statement at `at` is in the same block as the one at `set` before it: indented like it, with
/// nothing further out between them.
fn is_in_block_of(code: &str, set: usize, at: usize) -> bool {
    let indent = |line: &str| line.len() - line.trim_start().len();
    let from = code[..set].rfind('\n').map_or(0, |i| i + 1);
    let to = code[..at].rfind('\n').map_or(0, |i| i + 1);
    if from >= to {
        return from == to;
    }
    let block = indent(&code[from..set]);
    let mut between = code[from..to]
        .lines()
        .filter(|line| !line.trim().is_empty());
    let closes = |line: &str| line.trim_start().starts_with([']', ')', '}']);
    between.all(|line| indent(line) >= block || closes(line)) && indent(&code[to..at]) == block
}

/// The code after the `=` that sets `name`, when the code sets it once.
fn set_once<'c>(stands: &[(usize, Stand<'c>)]) -> Option<(usize, &'c str)> {
    let mut value = None;
    for (at, stand) in stands {
        match stand {
            Stand::Set(v) if value.is_none() => value = Some((*at, *v)),
            Stand::Set(_) | Stand::Binds => return None,
            _ => {}
        }
    }
    value
}

/// Whether the statement ends at the start of `rest`.
fn ends(rest: &str) -> bool {
    let rest = rest.trim_start_matches([' ', '\t', '\r']);
    rest.is_empty() || rest.starts_with(['\n', ';', '#', ',']) || rest.starts_with("//")
}

/// The string that `name` always is.
pub(super) fn text<'c>(code: &'c str, name: &'c str) -> Option<&'c str> {
    let stands = story(code, name)?;
    let (_, value) = set_once(&stands)?;
    let adds = stands.iter().any(|(_, s)| matches!(s, Stand::Adds { .. }));
    let quote = value.chars().next().filter(|c| is_quote(*c))?;
    let (text, rest) = value[1..].split_once(quote)?;
    let plain = !text.is_empty() && !text.contains(['{', '\\', '\n']);
    (!adds && plain && ends(rest)).then_some(text)
}

/// The list of strings that `name` always is, with what the code adds to it in every run.
pub(super) fn list(code: &str, name: &str, depth: usize) -> Option<Vec<Word>> {
    let stands = story(code, name)?;
    let (_, value) = set_once(&stands)?;
    let (mut words, rest) = arguments(code, value.strip_prefix(['[', '('])?, depth + 1);
    if !rest.get(1..).is_some_and(ends) {
        return None;
    }
    for (_, stand) in &stands {
        match stand {
            Stand::Adds {
                elements,
                always: true,
            } => words.extend(arguments(code, elements, depth + 1).0),
            Stand::Adds { .. } | Stand::Reads => return None,
            _ => {}
        }
    }
    Some(words)
}

/// A name that holds a command or a part of one.
pub(super) struct Held<'c> {
    /// Whether nothing but the code's own list is in it: set once, not taken apart.
    pub(super) kept: bool,
    /// The code gives it another value, or changes its elements.
    pub(super) rewritten: bool,
    /// What is added to it in every run before a place, and what may be.
    adds: Vec<(usize, Vec<Word>, bool)>,
    /// The code before and after each use of it, and where that is.
    pub(super) uses: Vec<(usize, &'c str, &'c str)>,
}

impl Held<'_> {
    /// The elements added before `at`: those of every run, and with them those of some.
    pub(super) fn added_before(&self, at: usize) -> [Vec<Word>; 2] {
        let before = || self.adds.iter().filter(move |(place, ..)| *place < at);
        let words = |all: bool| {
            let of = before().filter(move |(_, _, always)| all || *always);
            of.flat_map(|(_, words, _)| words.iter().cloned()).collect()
        };
        [words(false), words(true)]
    }
}

/// The name that the statement around `at` sets, or the variable of the loop over the list that `at` is in.
pub(super) fn holder(code: &str, at: usize) -> Option<Held<'_>> {
    // `cmd = [`, with the elements on the lines below.
    let mut statement = at;
    while let Some(before) = before_bracket(&code[..statement]) {
        if line_start(code, before.len()) == line_start(code, statement) {
            break;
        }
        statement = before.len();
    }
    let start = line_start(code, statement);
    let start = statement - in_block(&code[start..statement]).len();
    let line = without_declaration(&code[start..statement]);
    let item = line
        .trim_start_matches("for ")
        .trim_start_matches(['(', ' ']);
    let name = without_declaration(item).split(|c| !in_name(c)).next();
    let name = name.filter(|n| !n.is_empty())?;
    let here = start + code[start..statement].find(name)?;
    let after = code[here + name.len()..].trim_start_matches([' ', '\t']);
    let typed = || {
        after
            .strip_prefix(':')?
            .split_once('=')
            .map(|(_, value)| value)
    };
    let looped = line.starts_with("for") && (after.starts_with("in ") || after.starts_with("of "));
    if !looped {
        set(after).or_else(typed)?;
    }
    let stands = story(code, name)?;
    let taken_apart = stands.iter().any(|(_, s)| matches!(s, Stand::Reads));
    let kept = set_once(&stands).is_some() && !taken_apart;
    let rewritten = stands.iter().any(|(_, s)| matches!(s, Stand::Binds)) && !looped;
    let mut held = Held {
        kept,
        rewritten,
        adds: Vec::new(),
        uses: Vec::new(),
    };
    for (at, stand) in stands {
        match stand {
            Stand::Adds { elements, always } => {
                held.adds.push((at, arguments(code, elements, 1).0, always));
            }
            Stand::Uses | Stand::Reads => {
                let (before, after) = (&code[..at], &code[at + name.len()..]);
                // Another name for it, which may be changed.
                held.kept &= !without_declaration(&code[line_start(code, at)..at])
                    .trim_end()
                    .ends_with('=')
                    || before_bracket(&code[line_start(code, at)..at]).is_some();
                held.uses.push((at, before, after));
            }
            _ => {}
        }
    }
    Some(held)
}

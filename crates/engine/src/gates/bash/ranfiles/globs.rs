//! The files a pattern matches, as code goes through them: `for p in glob.glob(…)`, `Path(d).glob(…)`,
//! `fs.globSync(…).forEach(p => …)`, ruby's `Dir.glob(…)`, perl's `glob`. What the code does with each (`fs.rmSync(p)`)
//! it does with every match, so the value is the pattern ([`Piece::Pattern`]), spelled for a shell that expands it
//! to the same files. The languages read a pattern each in its own way ([`Dialect`]).

use super::programs::Piece;
use super::source::{inside, is_name, offset_of, split_top, statement_of, value_of};

/// How a language reads a pattern, tried in Python 3, Node 24, Ruby and Perl 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dialect {
    /// `glob.glob`: braces are text.
    Python,
    /// `Path.glob`: as [`Dialect::Python`], but a leading `*` matches a dot name too.
    Pathlib,
    /// `fs.globSync` and the packages like it: braces are alternatives.
    Node,
    /// `Dir.glob`, `Dir[…]`: braces are alternatives.
    Ruby,
    /// `glob`: braces are alternatives, a leading `~` is the home, and a blank parts two patterns.
    Perl,
    /// `bsd_glob`: as [`Dialect::Perl`], a blank being one.
    BsdGlob,
}

impl Dialect {
    fn has_braces(self) -> bool {
        !matches!(self, Dialect::Python | Dialect::Pathlib)
    }
}

/// `parts`, the value a call takes for its pattern, as that pattern. Without a wildcard they name one
/// file and stay; with a part the hook cannot know there is none.
pub(super) fn as_pattern(parts: Vec<Piece>, dialect: Dialect) -> Vec<Piece> {
    let is_known = |part: &Piece| matches!(part, Piece::Text(_) | Piece::Home);
    let is_wild = |part: &Piece| match part {
        Piece::Text(text) => {
            text.contains(['*', '?', '[']) || (dialect.has_braces() && text.contains('{'))
        }
        _ => false,
    };
    if !parts.iter().all(is_known) || !parts.iter().any(is_wild) {
        return parts;
    }
    let mut starts = true;
    let parts = parts.into_iter().map(|part| match part {
        Piece::Text(text) => {
            let shell = spelled(&text, dialect, starts);
            starts = text.ends_with('/');
            // The text of the other forms was never known: only what is done with the files counts.
            let text = matches!(dialect, Dialect::Python | Dialect::Perl).then_some(text);
            Piece::Pattern { text, shell }
        }
        part => part,
    });
    parts.collect()
}

/// `parts` with the `~` they start with as the home.
pub(super) fn home_expanded(mut parts: Vec<Piece>) -> Vec<Piece> {
    if let Some(Piece::Text(text)) = parts.first() {
        if text == "~" || text.starts_with("~/") {
            let rest = Piece::Text(text[1..].to_string());
            parts.splice(0..1, [Piece::Home, rest]);
        }
    }
    parts
}

/// `text` as the word of a shell that matches the same files: its wildcards bare, and all else that a
/// shell would read quoted. `starts`: it starts a part of the path.
fn spelled(text: &str, dialect: Dialect, starts: bool) -> String {
    let mut out = String::new();
    let mut set = false;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let first = match at {
            0 => starts,
            _ => text[..at].ends_with('/'),
        };
        let braces = dialect.has_braces() && text.contains('{') && text.contains('}');
        match c {
            '*' if first && dialect == Dialect::Pathlib && !text[at..].starts_with("**") => {
                out.push_str("{*,.[!.]*}");
            }
            '*' | '?' => out.push(c),
            '[' if text[at..].contains(']') => {
                set = true;
                out.push(c);
            }
            ']' if set => {
                set = false;
                out.push(c);
            }
            '!' | '^' if set => out.push(c),
            '{' | '}' if braces => out.push(c),
            ' ' if dialect == Dialect::Perl => out.push(c),
            // A name that starts with one: the home is no text by now ([`home_expanded`]).
            '~' if at == 0 => out.push_str("./~"),
            '~' => out.push(c),
            // An escape in the pattern: the character after it is itself.
            '\\' if dialect.has_braces() && chars.peek().is_some() => {
                let next = chars.next().map_or(' ', |(_, next)| next);
                out.extend(['\\', next]);
            }
            '\n' => out.push_str("'\n'"),
            c if c.is_alphanumeric() || "-_./=:@%+,".contains(c) => out.push(c),
            c => out.extend(['\\', c]),
        }
    }
    out
}

/// The files a call lists: those its pattern matches, below a folder where it is a method of one.
pub(super) struct Listed<'c> {
    pub(super) dialect: Dialect,
    /// The folder (`Path.home()` of `Path.home().glob('*')`), and where it stands in the code.
    pub(super) below: Option<(usize, &'c str)>,
    /// The pattern, and where it stands; none for all that is in the folder (`iterdir()`).
    pub(super) pattern: Option<(usize, &'c str)>,
    /// It goes through the folders below too (`rglob`).
    pub(super) deep: bool,
}

/// The files that a loop of Python or Node code gives the variable `name` its values from, as `name` is
/// used at `at`: `for p in glob.glob(…):`, `[f(p) for p in …]`, `for (const p of files)`,
/// `fs.globSync(…).forEach(p => …)`.
pub(super) fn looped<'c>(code: &'c str, name: &str, at: usize) -> Option<Listed<'c>> {
    let (from, list) = loop_list(code, name, at)?;
    listed_by(code, from, list, at)
}

/// The list a loop goes through whose variable is `name`, and where it stands.
fn loop_list<'c>(code: &'c str, name: &str, at: usize) -> Option<(usize, &'c str)> {
    let before = code.get(..at)?;
    let heads = [
        format!("for {name} in "),
        format!("const {name} of "),
        format!("let {name} of "),
        format!("var {name} of "),
    ];
    let head = heads
        .iter()
        .filter_map(|head| Some(before.rfind(head.as_str())? + head.len()));
    if let Some(from) = head.max() {
        return Some((from, expression_from(code, from)));
    }
    // After it in a comprehension: `[os.remove(p) for p in glob.glob(…)]`.
    let line = code.get(at..)?.split('\n').next()?;
    if let Some(found) = line.find(heads[0].as_str()) {
        let from = at + found + heads[0].len();
        return Some((from, expression_from(code, from)));
    }
    let given = [
        format!("({name} =>"),
        format!("({name}=>"),
        format!("(({name})"),
        format!("(({name},"),
        format!("(async {name} =>"),
        format!("(async ({name})"),
        format!("(function ({name}"),
        format!("(function({name}"),
    ];
    let calls = [".forEach", ".map", ".flatMap"].iter().flat_map(|method| {
        given
            .iter()
            .filter_map(move |given| before.rfind(format!("{method}{given}").as_str()))
    });
    let end = code[..calls.max()?].trim_end().len();
    let from = expression_before(code, end);
    Some((from, &code[from..end]))
}

/// Most steps from a loop's list to the call that made it.
const MAX_STEPS: usize = 6;

/// The files the list `list`, at `from` in `code`, is of: a call, what sorts or filters one, or a variable
/// that the code gave one before `at`.
fn listed_by<'c>(
    code: &'c str,
    mut from: usize,
    mut list: &'c str,
    at: usize,
) -> Option<Listed<'c>> {
    const WRAPS: &[&str] = &[
        "sorted(",
        "list(",
        "set(",
        "reversed(",
        "tuple(",
        "Array.from(",
    ];
    for _ in 0..MAX_STEPS {
        from += list.len() - list.trim_start().len();
        list = list.trim();
        let wrap = WRAPS.iter().find(|wrap| list.starts_with(**wrap));
        // `Path.home().glob('*')`, which the reader of code writes as one path.
        if list.starts_with("\"~/") || list.starts_with("'~/") {
            return Some(Listed {
                dialect: Dialect::Pathlib,
                below: None,
                pattern: Some((from, list)),
                deep: false,
            });
        }
        if let Some(rest) = list.strip_prefix("await ") {
            (from, list) = (from + "await ".len(), rest);
        } else if let Some(wrap) = wrap {
            let (offset, first) = split_top(inside(list, wrap.len())?, ',')
                .into_iter()
                .next()?;
            (from, list) = (from + wrap.len() + offset, first);
        } else if let Some(rest) = list.strip_prefix("[...") {
            (from, list) = (from + "[...".len(), rest.strip_suffix(']')?);
        } else if is_name(list) {
            list = statement_of(value_of(code, list, at)?.trim_start());
            from = offset_of(code, list)?;
        } else {
            let open = opening(list, list.len().checked_sub(1)?)?;
            let callee = list[..open].trim_end();
            let (base, method) = callee.rsplit_once('.').unwrap_or(("", callee));
            if matches!(method, "filter" | "sort" | "reverse" | "toSorted" | "slice") {
                list = base;
                continue;
            }
            return called(code, from, list, open, base, method);
        }
    }
    None
}

/// The files the call `list` of `method` on `base` lists, its arguments after `open`.
fn called<'c>(
    code: &str,
    from: usize,
    list: &'c str,
    open: usize,
    base: &'c str,
    method: &str,
) -> Option<Listed<'c>> {
    let node = || {
        let packages = ["require(", "from 'glob'", "from \"glob\"", "await "];
        packages.iter().any(|package| code.contains(package))
    };
    let owner = base.rsplit('.').next().unwrap_or(base).trim();
    let dialect = match (owner, method) {
        (_, "globSync" | "globbySync") | ("glob" | "globby" | "fg", "sync") => Dialect::Node,
        ("promises" | "fsp", "glob") => Dialect::Node,
        ("", "glob") if node() => Dialect::Node,
        ("" | "glob", "glob" | "iglob") => Dialect::Python,
        (_, "glob" | "rglob" | "iterdir") if !base.is_empty() => Dialect::Pathlib,
        _ => return None,
    };
    let given = split_top(inside(list, open + 1)?, ',').into_iter().next();
    let given = given.filter(|(_, first)| !first.trim().is_empty());
    if given.is_none() && method != "iterdir" {
        return None;
    }
    Some(Listed {
        dialect,
        below: (dialect == Dialect::Pathlib).then_some((from, base)),
        pattern: given.map(|(offset, first)| (from + open + 1 + offset, first)),
        deep: method == "rglob",
    })
}

/// The expression that starts at `from` of `code`: up to the bracket that ends what it stands in, a `:`,
/// a `;`, a line end or an ` if ` outside brackets and quotes.
fn expression_from(code: &str, from: usize) -> &str {
    let rest = &code[from..];
    let (mut depth, mut quote) = (0usize, None::<char>);
    let mut escaped = false;
    for (at, c) in rest.char_indices() {
        match (quote, c) {
            _ if escaped => escaped = false,
            (_, '\\') => escaped = true,
            (Some(q), _) => quote = (c != q).then_some(q),
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}' | ':' | ';' | '\n') if depth == 0 => return &rest[..at],
            (None, ' ') if depth == 0 && rest[at..].starts_with(" if ") => return &rest[..at],
            (None, ')' | ']' | '}') => depth -= 1,
            _ => {}
        }
    }
    rest
}

/// Where the expression starts that ends at `end` of `code`: names, members and calls (`fs.globSync('x')`).
pub(super) fn expression_before(code: &str, end: usize) -> usize {
    let mut at = end;
    while let Some(c) = code[..at].chars().next_back() {
        at = match c {
            ')' | ']' => match opening(code, at - 1) {
                Some(open) => open,
                None => return at,
            },
            c if c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '@' | ':') => {
                at - c.len_utf8()
            }
            _ => return at,
        };
    }
    at
}

/// Where the bracket stands that the one at `close` of `code` closes.
fn opening(code: &str, close: usize) -> Option<usize> {
    let (mut depth, mut quote) = (0usize, None::<char>);
    for (at, c) in code.get(..=close)?.char_indices().rev() {
        match (quote, c) {
            (Some(q), _) => quote = (c != q).then_some(q),
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, ')' | ']' | '}') => depth += 1,
            (None, '(' | '[' | '{') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_spelled_as_its_language_reads_it() {
        use Dialect::*;
        for (text, dialect, shell) in [
            ("/h/D*", Python, "/h/D*"),
            ("a b*", Python, "a\\ b*"),
            ("a b*", Perl, "a b*"),
            ("a b*", BsdGlob, "a\\ b*"),
            ("~*", Python, "./~*"),
            ("x~*", Node, "x~*"),
            ("{a,b}*", Python, "\\{a,b\\}*"),
            ("{a,b}*", Node, "{a,b}*"),
            ("[!a b]*.$x", Ruby, "[!a\\ b]*.\\$x"),
            ("[*", Python, "\\[*"),
            ("a!*", Python, "a\\!*"),
            ("\\*?", Ruby, "\\*?"),
            ("*", Pathlib, "{*,.[!.]*}"),
            ("a/*.o", Pathlib, "a/{*,.[!.]*}.o"),
            ("**/a*", Pathlib, "**/a*"),
        ] {
            assert_eq!(spelled(text, dialect, true), shell, "{text} {dialect:?}");
        }
        assert_eq!(spelled("*", Pathlib, false), "*");
    }

    #[test]
    fn a_loop_leads_to_the_call_that_lists() {
        let found = |code: &str, at: &str| {
            let at = code.rfind(at).unwrap();
            let listed = looped(code, "p", at)?;
            let text = |part: Option<(usize, &str)>| {
                let (from, text) = part?;
                assert!(code[from..].starts_with(text), "{code}");
                Some(text.to_string())
            };
            Some((listed.dialect, text(listed.below), text(listed.pattern)))
        };
        let all = |pattern: &str| Some(pattern.to_string());
        for (code, at, want) in [
            (
                "for p in glob.glob('a*'):\n  rm(p)",
                "p)",
                (Dialect::Python, None, all("'a*'")),
            ),
            (
                "[rm(p) for p in sorted(glob.glob('a*')) if p]",
                "p) for",
                (Dialect::Python, None, all("'a*'")),
            ),
            (
                "fs = glob.glob('a*')\nfor p in fs:\n  rm(p)",
                "p)",
                (Dialect::Python, None, all("'a*'")),
            ),
            (
                "for p in Path.home().glob('*'):\n rm(p)",
                "p)",
                (Dialect::Pathlib, all("Path.home()"), all("'*'")),
            ),
            (
                "for p in d.iterdir():\n rm(p)",
                "p)",
                (Dialect::Pathlib, all("d"), None),
            ),
            (
                "for (const p of fs.globSync('a*')) rm(p)",
                "p)",
                (Dialect::Node, None, all("'a*'")),
            ),
            (
                "fs.globSync('(a*').forEach(p => rm(p))",
                "p))",
                (Dialect::Node, None, all("'(a*'")),
            ),
            (
                "const l = await glob('a*', {dot: true}); l.filter(x => x).forEach((p) => rm(p))",
                "p))",
                (Dialect::Node, None, all("'a*'")),
            ),
        ] {
            assert_eq!(found(code, at), Some(want), "{code}");
        }
        for code in [
            "for p in [1, 2]:\n rm(p)",
            "for p in os.listdir('a'):\n rm(p)",
            "rm(p)",
            ")).forEach(p => rm(p))",
        ] {
            assert_eq!(found(code, "p)"), None, "{code}");
        }
    }
}

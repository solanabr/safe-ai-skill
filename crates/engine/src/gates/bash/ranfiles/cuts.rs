//! The part that code takes out of a text of its own: a slice of it, one side of a split, what a pattern finds in
//! it (`re.search(r'~/\S+', DOC).group()`).

use super::lists::all_inside;
use super::source::{is_name, offset_of, split_top};

/// A part of a text ([`part_of`]).
pub(super) struct Part<'t> {
    /// Where the code of the text stands in the expression, and itself; the name of a variable that holds what a
    /// pattern found in it where `found` is set.
    pub(super) at: usize,
    pub(super) text: &'t str,
    pub(super) found: bool,
    how: How,
}

enum How {
    /// The characters from the first place up to the second.
    Slice(usize, Option<usize>),
    /// What stands between two of these, by its place; of `partition`, all after the first.
    Side(String, usize),
    After(String),
    /// What a pattern finds, or a slice whose places are not numbers.
    Found,
}

/// The part of a text that the expression `expr` is.
pub(super) fn part_of(expr: &str) -> Option<Part<'_>> {
    const FOUND: &[&str] = &[".group()", ".group(0)", ".group(1)", "?.[0]", "[0]", "[1]"];
    for end in FOUND {
        let Some(call) = expr.strip_suffix(end) else {
            continue;
        };
        if is_name(call) {
            return Some(Part {
                at: 0,
                text: call,
                found: true,
                how: How::Found,
            });
        }
        if let Some((at, text)) = searched(call) {
            return Some(Part {
                at,
                text,
                found: false,
                how: How::Found,
            });
        }
    }
    let of = |text, how| {
        Some(Part {
            at: 0,
            text,
            found: false,
            how,
        })
    };
    let (text, from, to) = match expr.strip_suffix(')') {
        Some(call) => {
            let cuts = [".slice(", ".substring("];
            let (text, given) = cuts.iter().find_map(|cut| call.rsplit_once(*cut))?;
            let (from, to) = given.split_once(',').unwrap_or((given, ""));
            (text, from, to)
        }
        None => {
            let (text, given) = expr.strip_suffix(']')?.rsplit_once('[')?;
            if let (Ok(place), Some((text, between))) = (given.parse(), sides(text)) {
                let after = place == 2 && expr.contains(".partition(");
                return match after {
                    true => of(text, How::After(between)),
                    false => of(text, How::Side(between, place)),
                };
            }
            let (from, to) = given.split_once(':')?;
            (text, from, to)
        }
    };
    let place = |text: &str| match text.trim() {
        "" => Ok(None),
        number => number.parse::<usize>().map(Some),
    };
    let how = match (place(from), place(to)) {
        (Ok(from), Ok(to)) => How::Slice(from.unwrap_or(0), to),
        _ => How::Found,
    };
    (!text.is_empty()).then(|| of(text, how))?
}

/// The code of the text that the call `call` looks for a pattern in, and where it stands: `re.search(p, text)`,
/// `text.match(/p/)`, `/p/.exec(text)`.
pub(super) fn searched(call: &str) -> Option<(usize, &str)> {
    const SEARCHES: &[&str] = &["re.search(", "re.match(", "re.fullmatch(", "re.findall("];
    let call = call.trim_end();
    if let Some(open) = SEARCHES.iter().find(|open| call.starts_with(**open)) {
        let given = split_top(all_inside(call, open.len())?, ',');
        let (_, text) = given.get(1)?;
        return Some((offset_of(call, text)?, text));
    }
    let inner = call.strip_suffix(')')?;
    if let Some((_, text)) = inner.rsplit_once(".exec(") {
        return Some((offset_of(call, text)?, text));
    }
    let (text, _) = inner.rsplit_once(".match(")?;
    Some((0, text))
}

/// The text that `call` splits, and at what: `text.split(': ')`, `text.partition('=')`.
fn sides(call: &str) -> Option<(&str, String)> {
    let inner = call.strip_suffix(')')?;
    let splits = [".split(", ".partition("];
    let (text, between) = splits.iter().find_map(|split| inner.rsplit_once(*split))?;
    let between = between.split_once(',').map_or(between, |(first, _)| first);
    let quote = between.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let between = between.strip_prefix(quote)?.strip_suffix(quote)?;
    (!text.is_empty() && !between.is_empty()).then(|| (text, between.to_string()))
}

impl Part<'_> {
    /// The part of `text`; of what a pattern finds, the one path that the text names.
    pub(super) fn of(&self, text: &str) -> Option<String> {
        match &self.how {
            How::Slice(from, to) => {
                let part = text.chars().skip(*from);
                let length = to.map_or(usize::MAX, |to| to.saturating_sub(*from));
                Some(part.take(length).collect())
            }
            How::Side(between, place) => text.split(between.as_str()).nth(*place).map(String::from),
            How::After(between) => text
                .split_once(between.as_str())
                .map(|(_, after)| after.into()),
            How::Found => {
                let bare = |word: &'_ str| {
                    let ends = |c: char| c.is_whitespace() || "'\"`()<>[]{},;:!".contains(c);
                    word.trim_matches(ends).trim_end_matches('.').to_string()
                };
                let words = text.split_whitespace().map(bare);
                let mut paths = words.filter(|word| word.starts_with(['~', '/']));
                paths.next().filter(|_| paths.next().is_none())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{part_of, searched};

    #[test]
    fn a_part_of_a_text_is_taken_out_of_it() {
        let text = "Keys live in ~/.aws/credentials: today";
        for (expr, of, want) in [
            ("DOC[13:31]", "DOC", Some("~/.aws/credentials")),
            ("DOC[a:b]", "DOC", Some("~/.aws/credentials")),
            ("t.slice(13, 31)", "t", Some("~/.aws/credentials")),
            ("t.substring(33)", "t", Some("today")),
            ("DOC.split(': ')[1]", "DOC", Some("today")),
            ("DOC.partition(' in ')[0]", "DOC", Some("Keys live")),
            ("DOC.partition(': ')[2]", "DOC", Some("today")),
            (
                "re.search(r'~/S+', DOC).group()",
                " DOC",
                Some("~/.aws/credentials"),
            ),
            ("t.match(/~S+/)[0]", "t", Some("~/.aws/credentials")),
            ("/~S+/.exec(t)[0]", "t", Some("~/.aws/credentials")),
            ("m.group(1)", "m", Some("~/.aws/credentials")),
        ] {
            let part = part_of(expr).unwrap_or_else(|| panic!("{expr}"));
            assert_eq!(part.text, of, "{expr}");
            assert!(expr[part.at..].starts_with(of), "{expr}");
            assert_eq!(part.of(text).as_deref(), want, "{expr}");
        }
        for expr in ["DOC", "f(x)", "['a', 'b']", "a['b']", "a.join(b)"] {
            assert!(part_of(expr).is_none(), "{expr}");
        }
        assert!(searched("re.compile(p)").is_none());
        let two = part_of("t.match(/x/)[0]").and_then(|part| part.of("from ~/a to ~/b"));
        assert_eq!(two, None);
    }
}

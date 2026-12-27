//! What code makes of a list of words: another list of the same ones, one line, or one of them.

use super::source::{inside, is_name, offset_of};

/// The list that `text` makes a list of the same words of, with where it stands in `text` and how many of its
/// first words are left out: `list(a)`, `map(str, a)`, `[str(x) for x in a]`, `a[1:]`, `a.slice(1)`.
pub(super) fn taken_from(text: &str) -> Option<(usize, &str, usize)> {
    const MAKERS: &[&str] = &["list(", "tuple(", "map(str,", "Array.from("];
    if let Some(maker) = MAKERS.iter().find(|maker| text.starts_with(**maker)) {
        return Some((maker.len(), all_inside(text, maker.len())?, 0));
    }
    if let Some(inner) = text.strip_suffix(')') {
        for same in [".map(String", ".filter(Boolean"] {
            if let Some(list) = inner.strip_suffix(same) {
                return Some((0, list, 0));
            }
        }
        let (list, from) = inner.rsplit_once(".slice(")?;
        return Some((0, list, count(from)?));
    }
    let inner = text.strip_suffix(']')?;
    if let Some((list, from)) = inner.rsplit_once('[') {
        let from = from.strip_suffix(':').and_then(count);
        if let Some(from) = from.filter(|_| !list.is_empty()) {
            return Some((0, list, from));
        }
    }
    let (item, rest) = inner.strip_prefix('[')?.split_once(" for ")?;
    let (name, rest) = rest.split_once(" in ")?;
    let (name, item) = (name.trim(), item.trim());
    let list = rest.split(" if ").next()?;
    let same =
        item == name || item == format!("str({name})") || item == format!("os.fspath({name})");
    (is_name(name) && same).then_some(())?;
    Some((offset_of(text, list)?, list, 0))
}

/// The number that `text` is, 0 for none.
fn count(text: &str) -> Option<usize> {
    match text.trim() {
        "" => Some(0),
        number => number.parse().ok(),
    }
}

/// What the bracket opened just before `open` of `text` holds, where it closes at the end of `text`.
pub(super) fn all_inside(text: &str, open: usize) -> Option<&str> {
    inside(text, open).filter(|inner| open + inner.len() + 1 == text.len())
}

/// The list that `text` takes one word of, and which: `a[0]`.
pub(super) fn one_of(text: &str) -> Option<(&str, usize)> {
    let (list, at) = text.strip_suffix(']')?.rsplit_once('[')?;
    let at = at.trim().parse().ok()?;
    (!list.is_empty()).then_some((list, at))
}

/// A list whose words code puts on one line.
pub(super) struct OnOneLine<'t> {
    /// Where the list stands in the text, and itself.
    pub(super) at: usize,
    pub(super) list: &'t str,
    /// What stands between the words.
    pub(super) between: &'t str,
    /// Whether each is quoted as a shell needs it.
    pub(super) quoted: bool,
}

/// The list whose words `text` puts on one line: `' '.join(a)`, `shlex.join(a)`, `a.join(' ')`. Code is read
/// without its blank strings ([`super::source::read_code`]): `.join(a)`, `a.join()`.
pub(super) fn on_one_line(text: &str) -> Option<OnOneLine<'_>> {
    for (call, quoted) in [("shlex.join(", true), (".join(", false)] {
        if text.starts_with(call) {
            return Some(OnOneLine {
                at: call.len(),
                list: all_inside(text, call.len())?,
                between: " ",
                quoted,
            });
        }
    }
    let literal = |text: &'_ str| -> Option<usize> {
        let quote = text.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        text[1..].find(quote).map(|end| end + 2)
    };
    if let Some(end) = literal(text) {
        let open = end + text[end..].strip_prefix(".join(").map(|_| ".join(".len())?;
        return Some(OnOneLine {
            at: open,
            list: all_inside(text, open)?,
            between: &text[1..end - 1],
            quoted: false,
        });
    }
    let (list, between) = text.strip_suffix(')')?.rsplit_once(".join(")?;
    let between = match between.trim() {
        "" => " ",
        text => (literal(text)? == text.len()).then(|| &text[1..text.len() - 1])?,
    };
    (!list.is_empty()).then_some(OnOneLine {
        at: 0,
        list,
        between,
        quoted: false,
    })
}

#[cfg(test)]
mod tests {
    use super::{on_one_line, one_of, taken_from};

    #[test]
    fn a_list_made_of_another_is_that_one() {
        for (text, want) in [
            ("list(a)", Some(("a", 0))),
            ("list(map(str, a))", Some(("map(str, a)", 0))),
            ("map(str, a)", Some((" a", 0))),
            ("[str(x) for x in a]", Some(("a", 0))),
            ("[x for x in a + b if x]", Some(("a + b", 0))),
            ("['x', 'y'][1:]", Some(("['x', 'y']", 1))),
            ("a[1:]", Some(("a", 1))),
            ("a.slice(2)", Some(("a", 2))),
            ("a.map(String)", Some(("a", 0))),
            ("list(a) + b(c)", None),
            ("[x + 1 for x in a]", None),
            ("a[0]", None),
            ("['x', 'y']", None),
            ("a.slice(1, 2)", None),
        ] {
            let got = taken_from(text);
            assert_eq!(got.map(|(_, list, skip)| (list, skip)), want, "{text}");
            assert!(got.is_none_or(|(at, list, _)| text[at..].starts_with(list)));
        }
        assert_eq!(one_of("a[0]"), Some(("a", 0)));
        assert_eq!(one_of("['x']"), None);
        assert_eq!(one_of("a['x']"), None);
    }

    #[test]
    fn a_line_made_of_a_list_is_its_words() {
        for (text, want) in [
            (".join(a)", Some(("a", " ", false))),
            ("shlex.join(a)", Some(("a", " ", true))),
            ("'/'.join([a, b])", Some(("[a, b]", "/", false))),
            ("a.join()", Some(("a", " ", false))),
            ("[a, b].join(', ')", Some(("[a, b]", ", ", false))),
            ("path.join(a, b)", None),
            ("'a' in x.join(b)", None),
        ] {
            let got = on_one_line(text);
            let got = got.map(|line| (line.list, line.between, line.quoted));
            assert_eq!(got, want, "{text}");
        }
    }
}

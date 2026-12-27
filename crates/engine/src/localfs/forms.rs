//! Pattern forms bash and zsh read that the `glob` crate reads otherwise, rewritten into patterns
//! it reads as the shells do, or more widely:
//!
//! - a POSIX class in a set (`[[:alpha:]]`) is its ASCII members, and every character past ASCII
//!   where the class can hold one; an equivalence class or collating symbol of one character
//!   (`[[=s=]]`, `[[.s.]]`) is that character; a set with a class or symbol the reader does not
//!   know is any character (`?`); a `^` that opens a set negates it, as `!` does;
//! - a zsh group (`.(ssh|aws)`) stands for each of its alternatives, as braces do; with zsh's
//!   qualifiers behind a pattern or a name (`*(D)`, `Documents(N)`), for what they stand behind, and the
//!   dot names of a pattern with `D`;
//! - zsh's flags (`(#i)`) are left out; what follows `(#i)` and `(#l)` matches in either case;
//! - a brace sequence of letters (`{a..c}`) is the set of them;
//! - bash's extglob groups are read always, whatever the line set before: `@(a|b)` is `a` or `b`,
//!   `?(a|b)` is nothing, `a` or `b`, `+(a|b)` is `a*` or `b*`, and `*(…)` and `!(…)` are `*`. Each
//!   is also read as zsh reads it, the mark before a group of its own (`@a`).
//!
//! An expansion (`$X`, `${…}`, `$(…)`, backticks, `<(…)`) is left as it is spelled. Past
//! [`MAX_FORMS`] patterns, a group is read as `*`.
//!
//! Parentheses in quotes, and those of a folder's own name (`App (v2)`, Next.js's `app/(auth)`), are
//! text: [`glob_readings`] keeps them.

use std::borrow::Cow;

/// Most patterns the forms of one text stand for; past them each further group is read as `*`.
pub(crate) const MAX_FORMS: usize = 64;

/// Every character past ASCII: a class that can hold one takes all of them.
const PAST_ASCII: (char, char) = ('\u{80}', char::MAX);

/// A named class of characters in a set (`[:alpha:]`), as bash, zsh and `fnmatch(3)` read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Alpha,
    Digit,
    Alnum,
    Upper,
    Lower,
    Space,
    Punct,
    Xdigit,
    Print,
    Graph,
    Cntrl,
    Blank,
    Word,
}

impl Class {
    /// The class `name` names (`alpha` of `[:alpha:]`); `None` for one the reader does not know.
    pub(crate) fn named(name: &str) -> Option<Class> {
        Some(match name {
            "alpha" => Class::Alpha,
            "digit" => Class::Digit,
            "alnum" => Class::Alnum,
            "upper" => Class::Upper,
            "lower" => Class::Lower,
            "space" => Class::Space,
            "punct" => Class::Punct,
            "xdigit" => Class::Xdigit,
            "print" => Class::Print,
            "graph" => Class::Graph,
            "cntrl" => Class::Cntrl,
            "blank" => Class::Blank,
            "word" => Class::Word,
            _ => return None,
        })
    }

    /// Whether `c` is of the class. finddelete's `fnmatch` reads its sets with it from integration
    /// on; until then only the table's test does.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn has(self, c: char) -> bool {
        match self {
            Class::Alpha => c.is_alphabetic(),
            Class::Digit => c.is_ascii_digit(),
            Class::Alnum => c.is_alphanumeric(),
            Class::Upper => c.is_uppercase(),
            Class::Lower => c.is_lowercase(),
            Class::Space => c.is_whitespace(),
            Class::Punct => c.is_ascii_punctuation(),
            Class::Xdigit => c.is_ascii_hexdigit(),
            Class::Print => !c.is_control(),
            Class::Graph => !c.is_control() && !c.is_whitespace(),
            Class::Cntrl => c.is_control(),
            Class::Blank => c == ' ' || c == '\t',
            Class::Word => c.is_alphanumeric() || c == '_',
        }
    }

    /// The class as ranges of characters: its ASCII members exactly ([`Class::has`]), and every
    /// character past ASCII where it can hold one.
    fn ranges(self) -> &'static [(char, char)] {
        match self {
            Class::Alpha => &[('A', 'Z'), ('a', 'z'), PAST_ASCII],
            Class::Digit => &[('0', '9')],
            Class::Alnum => &[('0', '9'), ('A', 'Z'), ('a', 'z'), PAST_ASCII],
            Class::Upper => &[('A', 'Z'), PAST_ASCII],
            Class::Lower => &[('a', 'z'), PAST_ASCII],
            Class::Space => &[('\t', '\r'), (' ', ' '), PAST_ASCII],
            Class::Punct => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
            Class::Xdigit => &[('0', '9'), ('A', 'F'), ('a', 'f')],
            Class::Print => &[(' ', '~'), PAST_ASCII],
            Class::Graph => &[('!', '~'), PAST_ASCII],
            Class::Cntrl => &[('\0', '\u{1f}'), ('\u{7f}', '\u{7f}'), PAST_ASCII],
            Class::Blank => &[('\t', '\t'), (' ', ' ')],
            Class::Word => &[('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z'), PAST_ASCII],
        }
    }
}

/// The patterns, as the `glob` crate reads them, that `text` stands for as bash and zsh read it
/// (see the module docs): `text` itself when it holds no form the crate reads otherwise.
pub fn glob_forms(text: &str) -> Vec<String> {
    read(text, false)
}

/// [`glob_forms`] of a text whose parentheses are plain ([`crate::context::shell::Word::plain_parens`]):
/// they stay as they are. Where that is not known, each group also stands for itself as spelled, for it
/// may be in a folder's name.
pub fn glob_readings(text: &str, plain_parens: bool) -> Vec<String> {
    match plain_parens {
        true => {
            let chars: Vec<char> = with_letter_sets(text).chars().collect();
            vec![with_sets(&chars)]
        }
        false => read(text, true),
    }
}

/// `text` with each brace sequence of letters (`{a..c}`, `{c..a}`, `{a..z..2}`) as the set of them.
fn with_letter_sets(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(dots) = rest.find("..") {
        let (before, after) = (&rest[..dots], &rest[dots + 2..]);
        let from = before.strip_suffix(|c: char| c.is_ascii_alphabetic());
        let from = from.and_then(|start| Some((start.strip_suffix('{')?, start.len())));
        let letter = after.starts_with(|c: char| c.is_ascii_alphabetic());
        let end = after.find('}').filter(|end| {
            let step = after.get(1..*end).filter(|_| letter);
            step.is_some_and(|step| {
                let number = step
                    .strip_prefix("..")
                    .map(|n| n.strip_prefix('-').unwrap_or(n));
                let digits = |n: &str| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit());
                step.is_empty() || number.is_some_and(digits)
            })
        });
        match from.zip(end) {
            Some(((head, first), end)) => {
                let (a, b) = (&before[first..], &after[..1]);
                let (a, b) = if a <= b { (a, b) } else { (b, a) };
                out.extend([head, "[", a, "-", b, "]"]);
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[..dots + 1]);
                rest = &rest[dots + 1..];
            }
        }
    }
    match out.is_empty() {
        true => text.into(),
        false => (out + rest).into(),
    }
}

fn read(text: &str, or_itself: bool) -> Vec<String> {
    let text = &*with_letter_sets(text);
    if !text.contains(['(', '[']) {
        return vec![text.to_string()];
    }
    let mut budget = MAX_GROUPS_READ;
    let mut out = forms(text, or_itself, &mut budget);
    if or_itself && out.len() > 1 {
        for form in &mut out {
            *form = form.replace(PLAIN, "(");
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|form| seen.insert(form.clone()));
    out
}

/// An opening parenthesis that opens no group, as a set of its own ([`first_group`]).
const PLAIN: &str = "[(]";

/// Most groups one text's forms expand one by one; past them each group is read as `*`.
const MAX_GROUPS_READ: usize = 256;

/// The forms of `text`: its first group expanded, and the rest of each in turn. A group whose
/// forms would be more than [`MAX_FORMS`], and every group once `budget` is spent, is read as `*`.
/// With `or_itself`, a group stands for itself too, its parentheses as text.
fn forms(text: &str, or_itself: bool, budget: &mut usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let Some(group) = first_group(&chars) else {
        return vec![with_sets(&chars)];
    };
    if *budget == 0 {
        return vec![with_sets(&starred(chars))];
    }
    *budget -= 1;
    let at = |from: usize, to: usize| chars[from..to].iter().collect::<String>();
    let head = at(0, group.open);
    let before = at(0, group.start);
    let after = at(group.close + 1, chars.len());
    if let Some(flags) = flags_of(&group) {
        let after = match flags.contains(['i', 'l']) {
            true => in_either_case(&chars[group.close + 1..]),
            false => after,
        };
        return forms(&format!("{head}{after}"), or_itself, budget);
    }
    let mut alternatives: Vec<String> = Vec::new();
    let bare = group.alternatives.clone();
    match group.mark {
        None => alternatives.extend(bare),
        Some('@') => alternatives.extend(bare),
        Some('?') => {
            alternatives.push(String::new());
            alternatives.extend(bare);
        }
        Some('+') => alternatives.extend(bare.into_iter().map(|alt| format!("{alt}*"))),
        _ => alternatives.push("*".to_string()),
    }
    let mut texts: Vec<String> = alternatives
        .iter()
        .map(|alt| format!("{before}{alt}{after}"))
        .collect();
    // zsh: the mark is a character of its own before the group.
    if matches!(group.mark, Some('@' | '?' | '+')) {
        texts.extend(
            group
                .alternatives
                .iter()
                .map(|alt| format!("{head}{alt}{after}")),
        );
    }
    // zsh's qualifiers behind a pattern (`*(N)`, `*(D)`).
    if let Some(qualified) = qualifier_reading(&head, &group, after.is_empty()) {
        texts.extend(qualified);
    }
    if or_itself {
        let inside = at(group.open + 1, chars.len());
        texts.push(format!("{head}{PLAIN}{inside}"));
    }
    let mut out = Vec::new();
    for text in texts {
        out.extend(forms(&text, or_itself, budget));
        if out.len() > MAX_FORMS {
            return forms(&format!("{before}*{after}"), or_itself, budget);
        }
    }
    out
}

/// `chars` with each group read as `*`.
fn starred(mut chars: Vec<char>) -> Vec<char> {
    while let Some(group) = first_group(&chars) {
        chars.splice(group.start..=group.close, ['*']);
    }
    chars
}

/// The letters of zsh's flags where `group` is them (`(#i)`, not the qualifiers `(#q…)`).
fn flags_of(group: &Group) -> Option<&str> {
    let [only] = group.alternatives.as_slice() else {
        return None;
    };
    let flags = only.strip_prefix('#').filter(|_| group.mark.is_none())?;
    (!flags.starts_with('q')).then_some(flags)
}

/// `chars` with each letter outside a set as the set of its two cases.
fn in_either_case(chars: &[char]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let set = (c == '[').then(|| bracket(chars, i + 1)).flatten();
        if let Some((_, end)) = set {
            out.extend(&chars[i..end]);
            i = end;
            continue;
        }
        match c.is_ascii_alphabetic() {
            true => out.extend(['[', c.to_ascii_lowercase(), c.to_ascii_uppercase(), ']']),
            false => out.push(c),
        }
        i += 1;
    }
    out
}

/// Whether zsh reads `(qualifiers)` at the end of `head(qualifiers)` as its qualifiers: they are
/// qualifier characters, behind a pattern or a name. A folder's name before them ends in a `/`
/// (`app/(N)`), where only letters that take no more count: `app/(auth)` is a folder.
pub(crate) fn takes_qualifiers(head: &str, qualifiers: &str) -> bool {
    let flags = qualifiers.strip_prefix("#q").unwrap_or(qualifiers);
    let all = |others: &str, letters: bool| {
        let fits = |c: char| others.contains(c) || (letters && c.is_ascii_alphanumeric());
        !flags.is_empty() && flags.chars().all(fits)
    };
    let name = !head.is_empty() && !head.ends_with(['@', '+', '!', '$', '<', '>', '=']);
    match head.contains(['*', '?', '[']) || (name && !head.ends_with('/')) {
        true => all("./@^#%+-=,:", true),
        false => name && all("./@=*%NDFrwxAIERWXstST^-,", false),
    }
}

/// The texts zsh reads `head(…)` as when the group is its qualifiers ([`takes_qualifiers`]), at the end of
/// the text and with no `|`: what stands before it, and with `D` the dot names of a pattern too.
fn qualifier_reading(head: &str, group: &Group, last: bool) -> Option<Vec<String>> {
    let [qualifiers] = group.alternatives.as_slice() else {
        return None;
    };
    if !(last && takes_qualifiers(head, qualifiers)) {
        return None;
    }
    let mut found = vec![head.to_string()];
    if qualifiers.contains('D') && head.contains(['*', '?', '[']) {
        let (dir, name) = head.split_at(head.rfind('/').map_or(0, |i| i + 1));
        found.push(format!("{dir}.{name}"));
    }
    Some(found)
}

/// A group in a pattern: `(a|b)`, or one of bash's extglob groups.
#[derive(Debug, Clone)]
struct Group {
    /// Where it starts: its mark (`@`, `?`, `+`, `*`, `!`), else its `(`.
    start: usize,
    open: usize,
    close: usize,
    mark: Option<char>,
    /// Its alternatives, split at the `|`s of its own level.
    alternatives: Vec<String>,
}

/// The first group in `chars` outside sets and expansions; `None` when it holds none.
fn first_group(chars: &[char]) -> Option<Group> {
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '[' => i = bracket(chars, i + 1).map_or(i + 1, |(_, end)| end),
            '$' => i = past_expansion(chars, i),
            '`' => i = past_backticks(chars, i),
            '(' => {
                let close = matching_paren(chars, i)?;
                let before = i.checked_sub(1).map(|j| chars[j]);
                // `<(…)`, `>(…)`, `=(…)`: commands, left as they are.
                if matches!(before, Some('<' | '>' | '=')) {
                    i = close + 1;
                    continue;
                }
                let mark = before.filter(|c| "@?+*!".contains(*c));
                let body: String = chars[i + 1..close].iter().collect();
                return Some(Group {
                    start: i - usize::from(mark.is_some()),
                    open: i,
                    close,
                    mark,
                    alternatives: split_alternatives(&body),
                });
            }
            _ => i += 1,
        }
    }
    None
}

/// Where the expansion at `chars[at]` (a `$`) ends: past `$(…)`, `$((…))`, `${…}` or a name.
fn past_expansion(chars: &[char], at: usize) -> usize {
    match chars.get(at + 1) {
        Some('(') => matching_paren(chars, at + 1).map_or(chars.len(), |close| close + 1),
        Some('{') => {
            let mut depth = 0usize;
            for (j, &c) in chars.iter().enumerate().skip(at + 1) {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            return j + 1;
                        }
                    }
                    _ => {}
                }
            }
            chars.len()
        }
        Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
            let name = chars[at + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '_');
            at + 1 + name.count()
        }
        Some(_) => at + 2,
        None => at + 1,
    }
}

/// Where the command substitution whose first backtick is `chars[at]` ends.
fn past_backticks(chars: &[char], at: usize) -> usize {
    (at + 1..chars.len())
        .find(|&j| chars[j] == '`')
        .map_or(chars.len(), |j| j + 1)
}

/// The `)` that closes the `(` at `chars[open]`, past nested ones and sets.
fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < chars.len() {
        match chars[i] {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            '[' if depth > 0 => {
                if let Some((_, end)) = bracket(chars, i + 1) {
                    i = end;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `body` split at its `|`s outside nested groups and sets.
fn split_alternatives(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    let mut out = Vec::new();
    let mut from = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '[' => {
                if let Some((_, end)) = bracket(&chars, i + 1) {
                    i = end;
                    continue;
                }
            }
            '|' if depth == 0 => {
                out.push(chars[from..i].iter().collect());
                from = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(chars[from..].iter().collect());
    out
}

/// A set, `[…]`, as the shells read it.
#[derive(Debug, Default)]
struct Set {
    negated: bool,
    ranges: Vec<(char, char)>,
    /// It holds a class or symbol the reader does not know: any character, at its worst.
    unknown: bool,
    /// It holds a form the `glob` crate reads otherwise (a class, a symbol, a `^` that opens it).
    rewritten: bool,
}

/// The set whose `[` is just before `chars[at]`, and where the text goes on after its `]`;
/// `None` when no `]` closes it, so the `[` is itself.
fn bracket(chars: &[char], mut at: usize) -> Option<(Set, usize)> {
    let mut set = Set::default();
    if let Some(&c @ ('!' | '^')) = chars.get(at) {
        set.negated = true;
        set.rewritten |= c == '^';
        at += 1;
    }
    let first = at;
    loop {
        let c = *chars.get(at)?;
        if c == ']' && at > first {
            return Some((set, at + 1));
        }
        if c == '[' && matches!(chars.get(at + 1), Some(':' | '=' | '.')) {
            let kind = chars[at + 1];
            let close = (at + 2..chars.len().saturating_sub(1))
                .find(|&i| chars[i] == kind && chars[i + 1] == ']');
            if let Some(end) = close {
                let name: String = chars[at + 2..end].iter().collect();
                let mut one = name.chars();
                match (kind, Class::named(&name), one.next(), one.next()) {
                    (':', Some(class), ..) => set.ranges.extend_from_slice(class.ranges()),
                    ('=' | '.', _, Some(c), None) => set.ranges.push((c, c)),
                    _ => set.unknown = true,
                }
                set.rewritten = true;
                at = end + 2;
                continue;
            }
        }
        // A range, unless the `-` is the set's last character.
        if chars.get(at + 1) == Some(&'-') && chars.get(at + 2).is_some_and(|&h| h != ']') {
            set.ranges.push((c, chars[at + 2]));
            at += 3;
            continue;
        }
        set.ranges.push((c, c));
        at += 1;
    }
}

/// `chars`, which hold no group, with each set the `glob` crate reads otherwise rewritten.
fn with_sets(chars: &[char]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '[' => match bracket(chars, i + 1) {
                Some((set, end)) if set.rewritten => {
                    out.push_str(&written(&set));
                    i = end;
                }
                Some((_, end)) => {
                    out.extend(&chars[i..end]);
                    i = end;
                }
                None => {
                    out.push('[');
                    i += 1;
                }
            },
            '$' => {
                let end = past_expansion(chars, i);
                out.extend(&chars[i..end]);
                i = end;
            }
            '`' => {
                let end = past_backticks(chars, i);
                out.extend(&chars[i..end]);
                i = end;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// `set` as the `glob` crate reads it: `]` first, `[`, `!` and `-` last, a range whose end is one
/// of them split around it, so that it reads back the same here too.
fn written(set: &Set) -> String {
    if set.unknown || set.ranges.is_empty() {
        return "?".to_string();
    }
    const AWKWARD: [char; 4] = [']', '[', '!', '-'];
    let mut singles: Vec<char> = Vec::new();
    let mut body = String::new();
    for &(low, high) in &set.ranges {
        if low > high {
            continue;
        }
        let (mut low, mut high) = (low, high);
        if AWKWARD.contains(&low) {
            singles.push(low);
            low = next_char(low);
        }
        if low <= high && AWKWARD.contains(&high) {
            singles.push(high);
            high = previous_char(high);
        }
        match low.cmp(&high) {
            std::cmp::Ordering::Less => {
                body.push(low);
                body.push('-');
                body.push(high);
            }
            std::cmp::Ordering::Equal => body.push(low),
            std::cmp::Ordering::Greater => {}
        }
    }
    let has = |c: char| singles.contains(&c);
    let mut out = String::from("[");
    if set.negated {
        out.push('!');
    }
    if has(']') {
        out.push(']');
    }
    out.push_str(&body);
    if has('[') {
        out.push('[');
    }
    let bare = out.len() == 1;
    match (has('!'), has('-'), bare) {
        // `[!` would negate: a set of `!` alone is the character itself.
        (true, false, true) => return "!".to_string(),
        (true, true, true) => out.push_str("-!"),
        (bang, dash, _) => {
            if bang {
                out.push('!');
            }
            if dash {
                out.push('-');
            }
        }
    }
    out.push(']');
    out
}

fn next_char(c: char) -> char {
    char::from_u32(u32::from(c) + 1).unwrap_or(c)
}

fn previous_char(c: char) -> char {
    u32::from(c)
        .checked_sub(1)
        .and_then(char::from_u32)
        .unwrap_or(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, name: &str) -> bool {
        glob_forms(pattern).iter().any(|form| {
            glob::Pattern::new(form)
                .unwrap_or_else(|e| panic!("{pattern} → {form}: {e}"))
                .matches(name)
        })
    }

    #[test]
    fn classes_are_their_members() {
        for (pattern, name, want) in [
            (".[[:alpha:]]sh", ".ssh", true),
            (".[[:alpha:]]sh", ".1sh", false),
            (".[[:lower:]]ube", ".kube", true),
            (".[[:upper:]]ube", ".kube", false),
            (".[[:alnum:]]*", ".config", true),
            (".[![:digit:]]sh", ".ssh", true),
            (".[^[:digit:]]sh", ".ssh", true),
            (".[^[:digit:]]sh", ".5sh", false),
            ("g[[:alpha:]]", "gh", true),
            ("id_[[:alpha:][:digit:]]*", "id_ed25519", true),
            ("[[:punct:]]x", "-x", true),
            ("[[:punct:]]x", "]x", true),
            ("[[:punct:]]x", "!x", true),
            ("[[:punct:]]x", "ax", false),
            ("[[:space:]]x", " x", true),
            ("[[:xdigit:]]", "f", true),
            ("[[:xdigit:]]", "g", false),
            ("[[:alpha:]]sh", "ésh", true),
        ] {
            assert_eq!(matches(pattern, name), want, "{pattern} {name}");
        }
    }

    #[test]
    fn symbols_are_their_character_and_unknown_ones_any() {
        assert_eq!(glob_forms(".[[=s=]]sh"), [".[s]sh"]);
        assert_eq!(glob_forms(".[[.s.]]sh"), [".[s]sh"]);
        assert_eq!(glob_forms(".[[:nope:]]sh"), [".?sh"]);
        assert_eq!(glob_forms(".[[.space.]]sh"), [".?sh"]);
        assert!(matches("[[=]=]]x", "]x"));
        assert!(matches("[[=!=]]x", "!x"));
        assert!(matches("[[=-=]a]x", "-x"));
    }

    #[test]
    fn the_class_table_matches_its_sets() {
        let all = [
            "alpha", "digit", "alnum", "upper", "lower", "space", "punct", "xdigit", "print",
            "graph", "cntrl", "blank", "word",
        ];
        for name in all {
            let class = Class::named(name).unwrap();
            let pattern = format!("[[:{name}:]]");
            let [form] = <[String; 1]>::try_from(glob_forms(&pattern)).unwrap();
            let compiled = glob::Pattern::new(&form).unwrap();
            for c in (0u8..128).map(char::from).filter(|&c| c != '/') {
                let set = compiled.matches(&c.to_string());
                assert_eq!(set, class.has(c), "{name} {c:?} ({form})");
            }
            for c in ['é', 'Ω', '\u{a0}', '٣', '\u{85}'] {
                if class.has(c) {
                    assert!(compiled.matches(&c.to_string()), "{name} {c:?}");
                }
            }
        }
    }

    #[test]
    fn groups_are_their_alternatives() {
        assert_eq!(glob_forms("/h/.(ssh|aws)"), ["/h/.ssh", "/h/.aws"]);
        assert_eq!(glob_forms(".c(argo|onfig)"), [".cargo", ".config"]);
        assert_eq!(glob_forms("(a|(b|c))x"), ["ax", "bx", "cx"]);
        assert!(glob_forms(".@(ssh|aws)").contains(&".ssh".to_string()));
        assert!(glob_forms(".@(ssh|aws)").contains(&".@aws".to_string()));
        assert!(glob_forms(".?(s)sh").contains(&".sh".to_string()));
        assert!(glob_forms(".?(s)sh").contains(&".ssh".to_string()));
        assert!(matches(".+(s)h", ".ssh"));
        assert!(matches(".+(s)h", ".sssh"));
        assert!(matches(".*(s)h", ".ssh"));
        assert!(matches(".!(zshrc)", ".ssh"));
        assert!(matches("src/*.@(ts|js)", "src/a.ts"));
        assert!(!matches("src/*.@(ts|js)", "src/a.rs"));
        assert_eq!(glob_forms("[(]a|b)"), ["[(]a|b)"]);
    }

    #[test]
    fn parentheses_that_are_text_stay() {
        for text in ["/w/App (v2)/*", "app/(auth)/[slug]/*", ".(ssh|aws)/x"] {
            assert_eq!(glob_readings(text, true), [text]);
            // Where that is not known, the text stands beside what the groups stand for.
            let forms = glob_readings(text, false);
            assert!(forms.contains(&text.to_string()), "{forms:?}");
            for form in glob_forms(text) {
                assert!(forms.contains(&form), "{form}: {forms:?}");
            }
        }
        let both = glob_readings("/w/App (v2)/.(ssh|aws)/x", false);
        assert!(both.contains(&"/w/App (v2)/.ssh/x".to_string()), "{both:?}");
        assert_eq!(glob_readings("(v2)/[[=s=]]", true), ["(v2)/[s]"]);
        let wide = glob_readings(&"(a|b|c|d)".repeat(6), false);
        assert!(wide.len() <= MAX_FORMS, "{}", wide.len());
    }

    #[test]
    fn zsh_qualifiers_behind_a_pattern_are_read() {
        let forms = glob_forms("/h/*(D)");
        assert!(forms.contains(&"/h/*".to_string()), "{forms:?}");
        assert!(forms.contains(&"/h/.*".to_string()), "{forms:?}");
        assert_eq!(glob_forms("/h/*(N)"), ["/h/*"]);
    }

    #[test]
    fn zsh_qualifiers_behind_a_name_leave_the_name() {
        for (text, name) in [
            ("/h/Documents(N)", "/h/Documents"),
            ("/h/f.txt(.)", "/h/f.txt"),
            ("/h/Documents(#q/N)", "/h/Documents"),
            ("app/(N)", "app/"),
        ] {
            assert!(glob_forms(text).contains(&name.to_string()), "{text}");
        }
        // A folder's name in parentheses, and bash's groups.
        assert_eq!(glob_forms("app/(auth)"), ["app/auth"]);
        assert!(!glob_forms("a@(N)").contains(&"a@".to_string()));
    }

    #[test]
    fn flags_and_sequences_of_letters_are_sets() {
        assert_eq!(
            glob_forms("/h/.(#i)SSH/id_*"),
            ["/h/.[sS][sS][hH]/[iI][dD]_*"]
        );
        assert_eq!(glob_forms("(#b)x"), ["x"]);
        for (text, form) in [
            ("/h/.ss{h..h}/x", "/h/.ss[h-h]/x"),
            ("{c..a}{x..z..2}", "[a-c][x-z]"),
            ("../{a..b}/../x..y}", "../[a-b]/../x..y}"),
        ] {
            assert_eq!(glob_forms(text), [form]);
            assert_eq!(glob_readings(text, true), [form]);
        }
        for text in [
            "a{1..3}", "{a..é}", "{a..bc}", "{a..b..}", "{..}", "a..b", "é..b}",
        ] {
            assert_eq!(glob_forms(text), [text], "{text}");
        }
    }

    #[test]
    fn expansions_and_plain_patterns_are_left_as_they_are() {
        for text in [
            "$(cat d.txt)",
            "$HOME/.ssh",
            "${X:-a}/b",
            "<(ls)",
            "a=(b)",
            "`ls (x)`",
            "src/*.rs",
            "[abc]x",
            "[!a-z]x",
            "plain",
            "a(b",
        ] {
            assert_eq!(glob_forms(text), [text], "{text}");
        }
        assert_eq!(glob_forms("$HOME/.(ssh|aws)"), ["$HOME/.ssh", "$HOME/.aws"]);
        assert_eq!(glob_forms("$(ls)/.[[:alpha:]]sh").len(), 1);
    }

    #[test]
    fn forms_read_back_as_they_are() {
        for text in [
            ".[[:alpha:]]sh",
            "[[:punct:]]",
            "[![:punct:]]",
            "[[:alpha:]:[]",
            ".(ssh|aws)",
            ".+(s)h",
            "[[=!=]]",
            "[[=-=][=!=]]",
        ] {
            for form in glob_forms(text) {
                let again = glob_forms(&form);
                assert_eq!(again, std::slice::from_ref(&form), "{text} → {form}");
                glob::Pattern::new(&form).unwrap_or_else(|e| panic!("{text} → {form}: {e}"));
            }
        }
    }

    #[test]
    fn many_groups_are_bounded() {
        let wide = "(a|b|c|d)".repeat(6);
        let forms = glob_forms(&wide);
        assert!(forms.len() <= MAX_FORMS, "{}", forms.len());
        assert!(forms.iter().any(|f| f.contains('*')), "{forms:?}");
        assert!(matches(&wide, "dddddd"));
    }
}

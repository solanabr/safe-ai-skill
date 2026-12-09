//! Whether a Codex hook matcher fires for a tool name, as Codex decides it
//! (`hooks/src/engine/matcher.rs`, the same at `rust-v0.164.0` and `rust-v0.175.0`): no matcher,
//! `""` or `"*"` fires for everything; a matcher of only ASCII letters, digits, `_` and `|` is a
//! `|`-separated list of exact names; anything else is a regex, matched anywhere in the name.
//!
//! The regex side covers literals, `.`, classes (`[a-z_]`, `[^…]`, `\d`, `\w`, `\s`), escaped
//! punctuation, groups (`(…)`, `(?:…)`), `|`, `*`, `+`, `?` (lazy forms too) and the anchors `^`
//! and `$`. Anything else (counted repeats, flags, look-around, word boundaries) is not judged.

/// Whether `matcher` fires for any of `names`; `None` when the regex uses syntax this module
/// does not judge.
pub fn fires(matcher: Option<&str>, names: &[&str]) -> Option<bool> {
    let pattern = match matcher {
        None => return Some(true),
        Some(p) if p.is_empty() || p == "*" => return Some(true),
        Some(p) => p,
    };
    if pattern
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '|')
    {
        return Some(names.iter().any(|n| pattern.split('|').any(|p| p == *n)));
    }
    let regex = parse(pattern)?;
    Some(names.iter().any(|n| is_match(&regex, n)))
}

#[derive(Debug)]
enum Node {
    Char(char),
    Any,
    Class(Vec<(char, char)>, bool),
    Group(Vec<Vec<Node>>),
    Start,
    End,
    Repeat(Box<Node>, usize, Option<usize>),
}

fn parse(pattern: &str) -> Option<Vec<Vec<Node>>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pos = 0;
    let alts = alternatives(&chars, &mut pos)?;
    (pos == chars.len()).then_some(alts)
}

fn alternatives(chars: &[char], pos: &mut usize) -> Option<Vec<Vec<Node>>> {
    let mut alts = vec![Vec::new()];
    while let Some(&c) = chars.get(*pos) {
        let atom = match c {
            ')' => break,
            '|' => {
                *pos += 1;
                alts.push(Vec::new());
                continue;
            }
            '(' => {
                *pos += 1;
                if chars.get(*pos) == Some(&'?') {
                    if chars.get(*pos + 1) != Some(&':') {
                        return None;
                    }
                    *pos += 2;
                }
                let inner = alternatives(chars, pos)?;
                if chars.get(*pos) != Some(&')') {
                    return None;
                }
                *pos += 1;
                Node::Group(inner)
            }
            '[' => {
                *pos += 1;
                class(chars, pos)?
            }
            '\\' => {
                let e = *chars.get(*pos + 1)?;
                *pos += 2;
                escape(e)?
            }
            '.' => {
                *pos += 1;
                Node::Any
            }
            '^' => {
                *pos += 1;
                Node::Start
            }
            '$' => {
                *pos += 1;
                Node::End
            }
            '*' | '+' | '?' | '{' | '}' | ']' => return None,
            c => {
                *pos += 1;
                Node::Char(c)
            }
        };
        let atom = match chars.get(*pos) {
            Some(q @ ('*' | '+' | '?')) => {
                let (min, max) = match q {
                    '*' => (0, None),
                    '+' => (1, None),
                    _ => (0, Some(1)),
                };
                *pos += 1;
                if chars.get(*pos) == Some(&'?') {
                    *pos += 1;
                }
                if matches!(chars.get(*pos), Some('*' | '+' | '?' | '{')) {
                    return None;
                }
                Node::Repeat(Box::new(atom), min, max)
            }
            Some('{') => return None,
            _ => atom,
        };
        alts.last_mut()?.push(atom);
    }
    Some(alts)
}

fn escape(e: char) -> Option<Node> {
    let ranges = |r: &[(char, char)], negated| Some(Node::Class(r.to_vec(), negated));
    const DIGIT: &[(char, char)] = &[('0', '9')];
    const WORD: &[(char, char)] = &[('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')];
    const SPACE: &[(char, char)] = &[(' ', ' '), ('\t', '\r')];
    match e {
        'd' => ranges(DIGIT, false),
        'D' => ranges(DIGIT, true),
        'w' => ranges(WORD, false),
        'W' => ranges(WORD, true),
        's' => ranges(SPACE, false),
        'S' => ranges(SPACE, true),
        'n' => Some(Node::Char('\n')),
        't' => Some(Node::Char('\t')),
        e if e.is_ascii_punctuation() => Some(Node::Char(e)),
        _ => None,
    }
}

fn class(chars: &[char], pos: &mut usize) -> Option<Node> {
    let negated = chars.get(*pos) == Some(&'^');
    if negated {
        *pos += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let c = *chars.get(*pos)?;
        if c == ']' && !first {
            *pos += 1;
            return Some(Node::Class(ranges, negated));
        }
        first = false;
        let lo = match c {
            '\\' => {
                let e = *chars.get(*pos + 1)?;
                *pos += 2;
                match escape(e)? {
                    Node::Char(ch) => ch,
                    Node::Class(r, false) => {
                        ranges.extend(r);
                        continue;
                    }
                    _ => return None,
                }
            }
            '[' => return None,
            c => {
                *pos += 1;
                c
            }
        };
        if chars.get(*pos) == Some(&'-') && chars.get(*pos + 1).is_some_and(|c| *c != ']') {
            let hi = *chars.get(*pos + 1)?;
            if hi == '\\' || hi == '[' {
                return None;
            }
            *pos += 2;
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }
}

/// Whether the regex matches anywhere in `name`.
fn is_match(regex: &[Vec<Node>], name: &str) -> bool {
    let text: Vec<char> = name.chars().collect();
    (0..=text.len()).any(|start| !alt_ends(regex, &text, start).is_empty())
}

/// Every position a match of one of `alts` starting at `start` can end at.
fn alt_ends(alts: &[Vec<Node>], text: &[char], start: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for seq in alts {
        let mut at = vec![start];
        for node in seq {
            let mut next = Vec::new();
            for p in at {
                for e in node_ends(node, text, p) {
                    if !next.contains(&e) {
                        next.push(e);
                    }
                }
            }
            at = next;
            if at.is_empty() {
                break;
            }
        }
        for p in at {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn node_ends(node: &Node, text: &[char], p: usize) -> Vec<usize> {
    let one = |ok: bool| if ok { vec![p + 1] } else { Vec::new() };
    match node {
        Node::Char(c) => one(text.get(p) == Some(c)),
        Node::Any => one(text.get(p).is_some_and(|c| *c != '\n')),
        Node::Class(ranges, negated) => one(text
            .get(p)
            .is_some_and(|c| ranges.iter().any(|(lo, hi)| (lo..=hi).contains(&c)) != *negated)),
        Node::Start => {
            if p == 0 {
                vec![p]
            } else {
                Vec::new()
            }
        }
        Node::End => {
            if p == text.len() {
                vec![p]
            } else {
                Vec::new()
            }
        }
        Node::Group(alts) => alt_ends(alts, text, p),
        Node::Repeat(inner, min, max) => {
            let mut out = if *min == 0 { vec![p] } else { Vec::new() };
            let mut frontier = vec![p];
            let mut seen = vec![p];
            let mut count = 0;
            while !frontier.is_empty() && max.is_none_or(|m| count < m) {
                count += 1;
                let mut next = Vec::new();
                for q in frontier {
                    for e in node_ends(inner, text, q) {
                        if count >= *min && !out.contains(&e) {
                            out.push(e);
                        }
                        if !seen.contains(&e) || count < *min {
                            seen.push(e);
                            next.push(e);
                        }
                    }
                }
                frontier = next;
                if count > text.len() + *min {
                    break;
                }
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_matcher_forms() {
        let bash = ["Bash"];
        let patch = ["apply_patch", "Write", "Edit"];
        let mcp = ["mcp__helius__getBalance"];
        assert_eq!(fires(None, &bash), Some(true));
        assert_eq!(fires(Some(""), &bash), Some(true));
        assert_eq!(fires(Some("*"), &bash), Some(true));
        assert_eq!(fires(Some("Bash"), &bash), Some(true));
        assert_eq!(fires(Some("Bash|Shell"), &bash), Some(true));
        assert_eq!(fires(Some("bash"), &bash), Some(false));
        assert_eq!(fires(Some("Write|Edit"), &patch), Some(true));
        assert_eq!(fires(Some("^Bash$"), &bash), Some(true));
        assert_eq!(fires(Some("^shell$"), &bash), Some(false));
        assert_eq!(fires(Some("^Bash"), &["Bashful"]), Some(true));
        assert_eq!(fires(Some("^Bash$"), &["Bashful"]), Some(false));
        assert_eq!(
            fires(Some("as"), &bash),
            Some(false),
            "exact list, not a search"
        );
        assert_eq!(fires(Some("a.h"), &bash), Some(true), "a regex searches");
        assert_eq!(fires(Some("^mcp__.*"), &mcp), Some(true));
        assert_eq!(fires(Some("^mcp_tool$"), &mcp), Some(false));
        assert_eq!(fires(Some("^(Bash|mcp__.*)$"), &bash), Some(true));
        assert_eq!(fires(Some("^(Bash|mcp__.*)$"), &mcp), Some(true));
        assert_eq!(fires(Some("^(?:apply_patch|Write)$"), &patch), Some(true));
        assert_eq!(fires(Some("^[Bb]ash$"), &bash), Some(true));
        assert_eq!(fires(Some("^[^B]ash$"), &bash), Some(false));
        assert_eq!(fires(Some("^\\w+$"), &bash), Some(true));
        assert_eq!(fires(Some("^mcp__\\w+__\\w+$"), &mcp), Some(true));
        assert_eq!(fires(Some("^Ba+sh?$"), &bash), Some(true));
        assert_eq!(fires(Some("^apply\\.patch$"), &patch), Some(false));
        assert_eq!(fires(Some("^(a*)*$"), &["aaaa"]), Some(true));
        for unjudged in ["(?i)bash", "^B{1}ash$", "\\bBash", "^(?=B)", "**"] {
            assert_eq!(fires(Some(unjudged), &bash), None, "{unjudged}");
        }
    }
}

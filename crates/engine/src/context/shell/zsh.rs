//! zsh's own expansion forms that run code: the `(e)` flag of `${(e)x}` and the `e` and `+` glob
//! qualifiers (`*(e:'…':)`, `*(+f)`). The parser reads neither; the line counts as running code no
//! gate can read ([`super::Parsed::unread_code`]).

/// What the flags of a `${(…)…}` body do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Flags {
    /// The value's substitutions run (`e`, or `%%`, a full prompt expansion).
    pub(super) evaluates: bool,
}

/// The flags of a parameter expansion's `body` (the text inside `${…}`), when it starts with zsh's
/// `(…)`. A flag list that does not close counts as one that evaluates.
pub(super) fn flags(body: &str) -> Option<Flags> {
    let chars: Vec<char> = body.strip_prefix('(')?.chars().collect();
    let mut at = 0;
    let mut prompts = 0usize;
    let mut evaluates = false;
    while let Some(&c) = chars.get(at) {
        at += 1;
        match c {
            ')' => {
                return Some(Flags {
                    evaluates: evaluates || prompts > 1,
                })
            }
            'e' => evaluates = true,
            '%' => prompts += 1,
            // Flags whose argument stands between delimiters (`j:,:`, `s/x/`, `l:9::0:`).
            'j' | 's' | 'l' | 'r' | 'Z' | '_' | 'I' | 'g' => {
                let Some(open) = chars.get(at).copied().filter(|d| is_delimiter(*d)) else {
                    continue;
                };
                while chars.get(at) == Some(&open) {
                    match closing(&chars, at) {
                        Some(end) => at = end + 1,
                        None => return Some(Flags { evaluates: true }),
                    }
                }
            }
            _ => {}
        }
    }
    Some(Flags { evaluates: true })
}

/// Whether a glob qualifier list (the text between the parentheses that end a pattern, `*(…)`)
/// runs code: `e` with a delimited string, `+` with a function's name. The arguments of the
/// qualifiers that take a delimited name or string (`u:name:`, `g`, `f`, `P`) and subscripts are
/// skipped.
pub(super) fn qualifier_runs_code(body: &str) -> bool {
    let body = body.strip_prefix("#q").unwrap_or(body);
    let chars: Vec<char> = body.chars().collect();
    let mut at = 0;
    while let Some(&c) = chars.get(at) {
        at += 1;
        let next = chars.get(at).copied();
        match c {
            'e' if next.is_some_and(is_delimiter) => return true,
            '+' if next.is_some_and(|n| n.is_ascii_alphabetic() || n == '_') => return true,
            'u' | 'g' | 'f' | 'P' if next.is_some_and(is_delimiter) => match closing(&chars, at) {
                Some(end) => at = end + 1,
                None => return false,
            },
            '[' => match chars.iter().skip(at).position(|&c| c == ']') {
                Some(len) => at += len + 1,
                None => return false,
            },
            _ => {}
        }
    }
    false
}

/// The characters taken to delimit a flag's or a qualifier's argument.
fn is_delimiter(c: char) -> bool {
    ":'\"/|%!@{[<(#=~;?".contains(c)
}

/// The index of the delimiter that closes the argument opened at `open`: the matching bracket for
/// `(`, `[`, `{` and `<`, else the same character again.
fn closing(chars: &[char], open: usize) -> Option<usize> {
    let close = match chars.get(open)? {
        '(' => ')',
        '[' => ']',
        '{' => '}',
        '<' => '>',
        &c => c,
    };
    chars
        .iter()
        .skip(open + 1)
        .position(|&c| c == close)
        .map(|len| open + 1 + len)
}

/// Whether `text` starts with a shell variable's name.
pub(super) fn starts_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_e_flag_is_told_from_an_argument_that_holds_an_e() {
        let evaluates = |body: &str| flags(body).map(|f| f.evaluates);
        for body in ["(e)x", "(Pe)x", "(%e)x", "(%%)x", "(e", "(s:x", "(j:,:e)x"] {
            assert_eq!(evaluates(body), Some(true), "{body}");
        }
        for body in [
            "(s:e:)x",
            "(j/e/)x",
            "(l:9::e:)x",
            "(s{e})x",
            "(U)x",
            "(z)x",
            "(@)x",
            "(%)x",
        ] {
            assert_eq!(evaluates(body), Some(false), "{body}");
        }
        assert_eq!(evaluates("x:-e"), None);
    }

    #[test]
    fn qualifiers_that_run_code_are_found() {
        for body in [
            "e:'cmd':",
            ".e{'cmd'}",
            "#qe:cmd:",
            "+f",
            "^e:x:",
            "u:steve:e:x:",
        ] {
            assert!(qualifier_runs_code(body), "{body}");
        }
        for body in [
            ".",
            "/",
            ".om[1]",
            ".L0",
            "u:steve:",
            "g:wheel:",
            "f:gu+w:",
            "Lk+3",
            "node_modules",
            "*.txt",
            "",
        ] {
            assert!(!qualifier_runs_code(body), "{body}");
        }
    }
}

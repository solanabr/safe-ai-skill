//! A line in which a variable has a name of its own in each shell that sets it for itself: `(d=x; ls "$d");
//! rm "$d"` as `(d__sub1=x; ls "$d__sub1"); rm "$d"`. What a subshell, a substitution or `sh -c '…'` gives a
//! variable ends with it, and a reader of the line's text that knows one set of values for a name
//! (`linevalues`) then takes them apart as the shell does.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::calls::{closes, tokens, word_end, Kind};
use super::TEMP_VARS;

/// What stands behind the name of a variable that [`apart`] told apart, with a number.
const SUFFIX: &str = "__sub";

/// Variables that say something else than their value to the guards, the shell or a program.
const KEPT: &[&str] = &["HOME", "PWD", "OLDPWD", "IFS", "PATH", "CDPATH"];

/// Most shells of their own on a line, and how deep one may stand in others.
const MAX_SHELLS: usize = 64;
const MAX_DEPTH: usize = 8;

/// How a line names a variable at one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// `d=x`; `true` for `d+=x`.
    Set(bool),
    /// `for d in …`.
    Loop,
    /// `$d`, `${d…}`.
    Read,
    /// As a word (`read d`, `unset d`) or in arithmetic: not read here.
    Other,
}

/// `source` with the variables that a shell of its own sets named apart, where the line reads them outside
/// it too. `None` where there is none, or where the line does not show enough to tell them apart. What the
/// variable may hold when that shell starts, it holds there too.
pub fn apart(source: &str) -> Option<String> {
    let starts = source.contains(['(', '`']) || source.contains("c '");
    if !starts || !source.contains('$') || !source.contains('=') {
        return None;
    }
    let mut shells = Vec::new();
    inside(source, 0, MAX_DEPTH, &mut shells)?;
    // Where each name stands that is renamed, with the number of the shell; and what a shell starts with.
    let mut renamed: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut given: BTreeMap<usize, String> = BTreeMap::new();
    for (number, shell) in shells.iter().enumerate() {
        let number = number + 1;
        for name in names_set(&source[shell.clone()]) {
            let places = places(source, name);
            let (within, outside): (Vec<_>, Vec<_>) =
                places.into_iter().partition(|(at, _)| shell.contains(at));
            let within: Vec<_> = within
                .into_iter()
                .filter(|(at, _)| !renamed.contains_key(at))
                .collect();
            let sets = |(_, used): &(usize, Use)| matches!(used, Use::Set(_) | Use::Loop);
            let read = outside.iter().any(|(_, used)| *used == Use::Read);
            let other = |(_, used): &(usize, Use)| *used == Use::Other;
            if !read || !within.iter().any(sets) || within.iter().any(other) {
                continue;
            }
            if !starts_with_it(source, shell, name, &within) {
                let Some(before) = values_outside(source, shell, name, &outside) else {
                    continue;
                };
                for value in before {
                    let set = format!("{name}{SUFFIX}{number}{value}; ");
                    given.entry(shell.start).or_default().push_str(&set);
                }
            }
            for (at, _) in within {
                renamed.insert(at, (name.len(), number));
            }
        }
    }
    if renamed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(source.len() + 64);
    let mut from = 0;
    let places: BTreeSet<usize> = renamed.keys().chain(given.keys()).copied().collect();
    for at in places {
        out.push_str(&source[from..at]);
        from = at;
        if let Some(sets) = given.get(&at) {
            out.push_str(sets);
        }
        if let Some((len, number)) = renamed.get(&at) {
            from = at + len;
            out.push_str(&format!("{}{SUFFIX}{number}", &source[at..from]));
        }
    }
    out.push_str(&source[from..]);
    Some(out)
}

/// `text`, which a guard says of a line that [`apart`] made, with the names the line has.
pub fn as_typed(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut parts = text.split(SUFFIX);
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        let after = part.trim_start_matches(|c: char| c.is_ascii_digit());
        if after.len() == part.len() {
            out.push_str(SUFFIX);
        }
        out.push_str(after);
    }
    out
}

/// Adds what stands between the brackets of each shell of its own in `text` to `out`, the inner ones first:
/// `(…)`, `$(…)`, backticks, `<(…)`, and the script of a `-c '…'`. `text` starts at `base` in the line. `None`
/// where a quote or a bracket does not close, a `case` may close one for the shell, or there are too many.
fn inside(text: &str, base: usize, depth: usize, out: &mut Vec<Range<usize>>) -> Option<()> {
    let depth = depth.checked_sub(1)?;
    let mut open: Vec<usize> = Vec::new();
    let mut before = "";
    let tokens = tokens(text)?;
    if tokens.iter().any(|t| &text[t.at.clone()] == "case") {
        return None;
    }
    for token in tokens {
        let spelled = &text[token.at.clone()];
        let start = base + token.at.start;
        match token.kind {
            Kind::Op if spelled == "(" => open.push(start + 1),
            Kind::Op if spelled == ")" => out.push(open.pop()?..start),
            Kind::Word if spelled.starts_with("((") => {}
            Kind::Word | Kind::Document => {
                let script = before.starts_with('-') && before.ends_with('c');
                let quoted = spelled
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''));
                match quoted.filter(|script| !script.contains('\'')) {
                    Some(inner) if script => {
                        inside(inner, start + 1, depth, out)?;
                        out.push(start + 1..start + 1 + inner.len());
                    }
                    _ => substitutions(spelled, start, depth, out)?,
                }
            }
            _ => {}
        }
        if token.kind == Kind::Word {
            before = spelled;
        }
        if out.len() > MAX_SHELLS {
            return None;
        }
    }
    open.is_empty().then_some(())
}

/// [`inside`] for the substitutions of one word, or of a here-document's text.
fn substitutions(word: &str, base: usize, depth: usize, out: &mut Vec<Range<usize>>) -> Option<()> {
    let bytes = word.as_bytes();
    let (mut i, mut double) = (0, false);
    while let Some(&byte) = bytes.get(i) {
        let next = bytes.get(i + 1).copied();
        let script = match byte {
            b'\\' => {
                i += 2;
                continue;
            }
            b'"' => {
                double = !double;
                None
            }
            b'\'' if !double => {
                i += 2 + word[i + 1..].find('\'')?;
                continue;
            }
            b'$' if word[i..].starts_with("$((") => {
                i = closes(word, i + 1)?;
                continue;
            }
            b'$' if next == Some(b'(') => Some((i + 2, closes(word, i + 1)?)),
            b'<' | b'>' if !double && next == Some(b'(') => Some((i + 2, closes(word, i + 1)?)),
            b'`' => Some((i + 1, i + 2 + word[i + 1..].find('`')?)),
            _ => None,
        };
        match script {
            Some((start, end)) => {
                inside(&word[start..end - 1], base + start, depth, out)?;
                out.push(base + start..base + end - 1);
                i = end;
            }
            None => i += 1,
        }
    }
    Some(())
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The names that `text` gives a value (`d=x`, `for d in`), each once.
fn names_set(text: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    let mut from = 0;
    while let Some(found) = text[from..].find(|c: char| c.is_ascii_alphabetic() || c == '_') {
        let start = from + found;
        let rest = &text[start..];
        let name = &rest[..rest.find(|c| !in_name(c)).unwrap_or(rest.len())];
        from = start + name.len();
        let begins = !text[..start].ends_with(in_name);
        let kept = KEPT.contains(&name) || TEMP_VARS.contains(&name);
        let set = || matches!(used_as(text, start, name), Use::Set(_) | Use::Loop);
        if begins && !kept && set() {
            names.insert(name);
        }
    }
    names
}

/// Each place where `text` names the variable `name`, and how.
fn places(text: &str, name: &str) -> Vec<(usize, Use)> {
    let whole = |at: &usize| {
        !text[..*at].ends_with(in_name) && !text[at + name.len()..].starts_with(in_name)
    };
    let found = text.match_indices(name).map(|(at, _)| at).filter(whole);
    let used = found.map(|at| (at, used_as(text, at, name)));
    // A part of another word (`-d`, `d/x`, `./d`) names a file or an option.
    let part = |at: usize| {
        text[..at].ends_with(['-', '/', '.', '\\', '%', '~'])
            || text[at + name.len()..].starts_with(['-', '/', '.', '%', ':'])
    };
    used.filter(|(at, used)| *used != Use::Other || !part(*at))
        .collect()
}

/// How `text` uses the variable `name` where it stands at `at`.
fn used_as(text: &str, at: usize, name: &str) -> Use {
    let (before, after) = (&text[..at], &text[at + name.len()..]);
    let braced = ["${", "${#", "${!"]
        .iter()
        .any(|open| before.ends_with(open));
    if braced || before.ends_with('$') {
        return Use::Read;
    }
    let starts = |c: char| c.is_whitespace() || ";&|({`'".contains(c);
    if !(before.is_empty() || before.ends_with(starts)) {
        return Use::Other;
    }
    if after.starts_with("+=") || after.starts_with('=') && !after.starts_with("==") {
        return Use::Set(after.starts_with('+'));
    }
    let word = before.trim_end().rsplit(|c| !in_name(c)).next();
    match matches!(word, Some("for" | "select")) && before.ends_with([' ', '\t']) {
        true => Use::Loop,
        false => Use::Other,
    }
}

/// Whether the shell between the brackets `shell` gives `name` a value before all else it does with it: a
/// statement `d=x` after others that always run. No other value of the line's counts there then.
fn starts_with_it(source: &str, shell: &Range<usize>, name: &str, within: &[(usize, Use)]) -> bool {
    let Some(&(at, Use::Set(false))) = within.first() else {
        return false;
    };
    let before = &source[shell.start..at];
    let branch = |word: &str| {
        [
            "if", "then", "else", "elif", "while", "until", "for", "do", "select", "function",
        ]
        .contains(&word)
    };
    let functions = source.contains("()") || source.contains("function ");
    if functions
        || before.contains(['&', '|', '{', '(', '`'])
        || before.split_whitespace().any(branch)
    {
        return false;
    }
    let Some(end) = word_end(source, at) else {
        return false;
    };
    let statement = source[end..shell.end].trim_start_matches([' ', '\t']);
    let ends =
        statement.is_empty() || statement.starts_with([';', '\n']) || statement.starts_with("&&");
    let itself = within.iter().any(|(place, _)| *place > at && *place < end);
    ends && !itself && source[at + name.len()..].starts_with('=')
}

/// What the line gives `name` outside the brackets `shell`, each as it is spelled behind the name (`=x`).
/// `None` where it gives it one in another way, or in a word that holds that shell.
fn values_outside(
    source: &str,
    shell: &Range<usize>,
    name: &str,
    outside: &[(usize, Use)],
) -> Option<Vec<String>> {
    let mut values: Vec<String> = Vec::new();
    for &(at, used) in outside {
        match used {
            Use::Read => continue,
            Use::Set(_) => {}
            Use::Loop | Use::Other => return None,
        }
        let end = word_end(source, at)?;
        if at < shell.start && end > shell.start {
            return None;
        }
        let value = source[at + name.len()..end].to_string();
        if !values.contains(&value) {
            values.push(value);
        }
    }
    Some(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shells_own_values_get_names_of_their_own() {
        for (line, read) in [
            (
                "d=a; (d=b; ls \"$d\"); rm $d",
                "d=a; (d__sub1=b; ls \"$d__sub1\"); rm $d",
            ),
            (
                "x=$(d=b; ls ${d%b}); rm $d",
                "x=$(d__sub1=b; ls ${d__sub1%b}); rm $d",
            ),
            (
                "x=\"`d=b; ls $d`\"; rm $d",
                "x=\"`d__sub1=b; ls $d__sub1`\"; rm $d",
            ),
            (
                "sh -c 'd=b; ls $d'; rm $d",
                "sh -c 'd__sub1=b; ls $d__sub1'; rm $d",
            ),
            (
                "cat <(d=b; ls $d); rm $d",
                "cat <(d__sub1=b; ls $d__sub1); rm $d",
            ),
            // One in another: each its own.
            (
                "(d=b; (d=c; ls $d); ls $d); rm $d",
                "(d__sub2=b; (d__sub1=c; ls $d__sub1); ls $d__sub2); rm $d",
            ),
            // What it may hold when the shell starts, where that may still be read.
            (
                "d=a; (cd x && d=b; ls $d); rm $d",
                "d=a; (d__sub1=a; cd x && d__sub1=b; ls $d__sub1); rm $d",
            ),
            (
                "d=a; (for d in b c; do ls $d; done); rm $d",
                "d=a; (d__sub1=a; for d__sub1 in b c; do ls $d__sub1; done); rm $d",
            ),
            (
                "d=a; (d=$d/b; ls $d); rm $d",
                "d=a; (d__sub1=a; d__sub1=$d__sub1/b; ls $d__sub1); rm $d",
            ),
            (
                "d=a; (d=b ls $d); rm $d",
                "d=a; (d__sub1=a; d__sub1=b ls $d__sub1); rm $d",
            ),
        ] {
            assert_eq!(apart(line).as_deref(), Some(read), "{line}");
            assert_eq!(as_typed("rm $d__sub1/x a__sub"), "rm $d/x a__sub");
        }
        for line in [
            // Nothing outside reads it, or no shell of its own sets it.
            "(d=b; ls $d); rm x",
            "d=a; (ls $d); rm $d",
            "{ d=b; }; rm $d",
            "echo \"$((d=1))\"; rm $d",
            // Not told: another word for it, a value the shell hides, a bracket of a `case`.
            "(read d; d=b; ls $d); rm $d",
            "for d in a b; do (ls $d; d=c); done",
            "(case x in x) d=b;; esac; ls $d); rm $d",
            "(HOME=b; ls $HOME); rm $HOME",
            "(d=b; ls $d; rm $d",
        ] {
            assert_eq!(apart(line), None, "{line}");
        }
    }
}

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
    /// A statement `d=x` (`export d=x` too); `true` for `d+=x`.
    Set(bool),
    /// `for d in …`.
    Loop,
    /// `$d`, `${d…}`.
    Read,
    /// As a word (`read d`, `unset d`), in arithmetic, or in a text that only looks like a statement
    /// (`echo d=x`, a here-document's, a prefix `d=x cmd`): not read here.
    Other,
}

/// What [`Found::inside`] finds in a line.
#[derive(Debug, Default)]
struct Found {
    /// What stands between the brackets of each shell of its own, the inner ones first.
    shells: Vec<Range<usize>>,
    /// Where a statement or a loop gives a variable its value: the place of the name.
    sets: BTreeMap<usize, Use>,
}

/// `source` with the variables that a shell of its own sets named apart, where the line reads them outside
/// it too. `None` where there is none, or where the line does not show enough to tell them apart. What the
/// variable may hold when that shell starts, it holds there too.
pub fn apart(source: &str) -> Option<String> {
    let starts = source.contains(['(', '`']) || source.contains("c '");
    if !starts || !source.contains('$') || !source.contains('=') {
        return None;
    }
    let mut found = Found::default();
    found.inside(source, 0, MAX_DEPTH)?;
    // Where each name stands that is renamed, with the number of the shell; and what a shell starts with.
    let mut renamed: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut given: BTreeMap<usize, String> = BTreeMap::new();
    for (number, shell) in found.shells.iter().enumerate() {
        let number = number + 1;
        let names: BTreeSet<&str> = (found.sets.range(shell.clone()))
            .map(|(at, _)| name_at(&source[*at..]))
            .filter(|name| !KEPT.contains(name) && !TEMP_VARS.contains(name))
            .collect();
        for name in names {
            let places = places(source, name, &found.sets);
            let (within, outside): (Vec<_>, Vec<_>) =
                places.into_iter().partition(|(at, _)| shell.contains(at));
            let within: Vec<_> = within
                .into_iter()
                .filter(|(at, _)| !renamed.contains_key(at))
                .collect();
            let sets = |(_, used): &(usize, Use)| matches!(used, Use::Set(_) | Use::Loop);
            let read = outside.iter().any(|(_, used)| *used == Use::Read);
            let other = |(_, used): &(usize, Use)| *used == Use::Other;
            // `d=$(d=x; echo "$d")`: what it is given in there comes out.
            let comes_out = outside.iter().any(|&(at, used)| {
                let end = || word_end(source, at).is_none_or(|end| end > shell.start);
                at < shell.start && used != Use::Read && end()
            });
            if !read || !within.iter().any(sets) || within.iter().any(other) || comes_out {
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

/// The words after which a command starts.
const OPENS: &[&str] = &[
    "{", "!", "if", "then", "elif", "else", "while", "until", "do", "time",
];

/// Commands whose arguments `d=x` are statements of the shell they run in.
const STATEMENTS: &[&str] = &[
    "export", "declare", "typeset", "local", "readonly", "integer", "float",
];

/// Where the reader of a script is in a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Where one starts, or after assignments before it.
    Start,
    /// Among the arguments of one of [`STATEMENTS`].
    Statement,
    /// Where a loop names its variable.
    Loop,
    Words,
}

impl Found {
    /// Adds the shells of their own in `text`, which starts at `base` in the line (`(…)`, `$(…)`, backticks,
    /// `<(…)`, and the script of a `-c '…'`), and the statements of it and of those. `None` where a quote or a
    /// bracket does not close, a `case` may close one for the shell, or there are too many.
    fn inside(&mut self, text: &str, base: usize, depth: usize) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        let mut open: Vec<usize> = Vec::new();
        let (mut at, mut before, mut target) = (At::Start, "", false);
        // The assignments that start a command: its own, where a name follows them, or statements.
        let mut started: Vec<(usize, Use)> = Vec::new();
        let tokens = tokens(text)?;
        if tokens.iter().any(|t| &text[t.at.clone()] == "case") {
            return None;
        }
        for token in tokens {
            let spelled = &text[token.at.clone()];
            let start = base + token.at.start;
            match token.kind {
                Kind::Op => {
                    self.sets.extend(started.drain(..));
                    (at, target) = (At::Start, false);
                    match spelled {
                        "(" => open.push(start + 1),
                        ")" => self.shells.push(open.pop()?..start),
                        _ => {}
                    }
                }
                Kind::Redirect => target = true,
                Kind::Word if spelled.starts_with("((") => {}
                Kind::Word => {
                    let set = assignment(spelled).map(|used| (start, used));
                    at = match (at, set) {
                        _ if std::mem::take(&mut target) => at,
                        (At::Start, Some(set)) => {
                            started.push(set);
                            at
                        }
                        (At::Start, None) => {
                            started.clear();
                            match spelled {
                                "for" | "select" => At::Loop,
                                _ if OPENS.contains(&spelled) => At::Start,
                                _ if STATEMENTS.contains(&spelled) => At::Statement,
                                _ => At::Words,
                            }
                        }
                        (At::Statement, set) => {
                            self.sets.extend(set);
                            at
                        }
                        (At::Loop, _) => {
                            self.sets.insert(start, Use::Loop);
                            At::Words
                        }
                        (At::Words, _) => at,
                    };
                    let script = before.starts_with('-') && before.ends_with('c');
                    let quoted = spelled
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''));
                    match quoted.filter(|script| !script.contains('\'')) {
                        Some(inner) if script => {
                            self.inside(inner, start + 1, depth)?;
                            self.shells.push(start + 1..start + 1 + inner.len());
                        }
                        _ => self.substitutions(spelled, start, depth)?,
                    }
                    before = spelled;
                }
                Kind::Document => self.substitutions(spelled, start, depth)?,
                Kind::Space | Kind::Comment | Kind::Literal => {}
            }
            if self.shells.len() > MAX_SHELLS {
                return None;
            }
        }
        self.sets.extend(started);
        open.is_empty().then_some(())
    }

    /// [`Found::inside`] for the substitutions of one word, or of a here-document's text.
    fn substitutions(&mut self, word: &str, base: usize, depth: usize) -> Option<()> {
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
                    self.inside(&word[start..end - 1], base + start, depth)?;
                    self.shells.push(base + start..base + end - 1);
                    i = end;
                }
                None => i += 1,
            }
        }
        Some(())
    }
}

/// The name that `text` starts with.
fn name_at(text: &str) -> &str {
    &text[..text.find(|c| !in_name(c)).unwrap_or(text.len())]
}

/// How the word `word` sets a variable (`d=x`, `d+=x`), as far as it is one that does.
fn assignment(word: &str) -> Option<Use> {
    let name = name_at(word);
    let first = name.chars().next()?;
    let value = &word[name.len()..];
    let sets = value.starts_with('=') || value.starts_with("+=");
    (sets && !first.is_ascii_digit()).then_some(Use::Set(value.starts_with('+')))
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Each place where `text` names the variable `name`, and how; `sets` as [`Found`] has them.
fn places(text: &str, name: &str, sets: &BTreeMap<usize, Use>) -> Vec<(usize, Use)> {
    let whole = |at: &usize| {
        !text[..*at].ends_with(in_name) && !text[at + name.len()..].starts_with(in_name)
    };
    let used = |at: usize| {
        let read = ["$", "${", "${#", "${!"]
            .iter()
            .any(|open| text[..at].ends_with(open));
        match read {
            true => Use::Read,
            false => sets.get(&at).copied().unwrap_or(Use::Other),
        }
    };
    // A part of another word (`-d`, `d/x`, `./d`) names a file or an option.
    let part = |at: usize| {
        text[..at].ends_with(['-', '/', '.', '\\', '%', '~'])
            || text[at + name.len()..].starts_with(['-', '/', '.', '%', ':'])
    };
    let found = text.match_indices(name).map(|(at, _)| at).filter(whole);
    let found = found.map(|at| (at, used(at)));
    found
        .filter(|(at, used)| *used != Use::Other || !part(*at))
        .collect()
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
                "d=a; (export -x d=b; if ls; then d=c; fi; ls $d); rm $d",
                "d=a; (export -x d__sub1=b; if ls; then d__sub1=c; fi; ls $d__sub1); rm $d",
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
            // What it is given in there comes out.
            "d=$(d=b; echo $d); rm $d",
            "d=`d=b; echo $d`; rm $d",
            // A text that only looks like a statement, and a prefix.
            "export $(echo d=b); rm $d",
            "(echo d=b > e.sh); . ./e.sh; rm $d",
            "(d=b sh c.sh; ls $d); rm $d",
            "(cat <<E\nd=b\nE\nls $d\n); rm $d",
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

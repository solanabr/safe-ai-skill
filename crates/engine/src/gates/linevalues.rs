//! The values a Bash line gives its own variables (`D=$HOME/.ssh; cat "$D"/id_ed25519`), and the
//! line read with them in place: what a gate that matches path text sees of the line spelled out.

use std::collections::HashSet;

use crate::context::shell;

/// Commands whose `NAME=value` arguments are statements of the line, as `NAME=value;` is.
const STATEMENTS: &[&str] = &[
    "export", "declare", "typeset", "local", "readonly", "integer", "float",
];

/// Most readings [`readings`] makes of single values of a variable with more than one, besides
/// the one with every variable of a single value put in. Each is judged by every gate, as the line
/// is.
pub(crate) const MAX_READINGS: usize = 4;

/// Names a value may hold that the secret-read guards keep, or that lead to what they keep.
const GUARDED: &[&str] = &[
    "projects",
    "plugins",
    "Library",
    "Keychains",
    "credentials",
    "history",
    "keypair",
    "wallet",
    "secret",
    "token",
];

/// The line gives its own variables more values than [`readings`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooMany;

/// Each variable the line itself gives a value before a word reads it, with that value, both as the
/// line spells them (once per assignment, so a value may repeat): a statement's value as written
/// (`D=x;`, also after `export`, `declare` and the like, `$(…)` and all), and what
/// [`shell::lists`] reads for the rest (a `for` loop's words, a loop's word that holds a temporary
/// folder's default read with the default in place). A prefix of a command (`D=x cmd`) is seen
/// only by that command and the scripts it starts (`D=x sh -c '… "$D" …'`): the shell reads the
/// command's own words before it, so its value counts only where it starts a script. A value the
/// shell takes as written, `$` and all (`B='a $X b'`), counts as none: put where the variable is,
/// its `$` would name a variable.
pub(crate) fn assigned(command: &str) -> Vec<(String, String)> {
    let parsed = shell::parse(command);
    let mut values: Vec<(String, String)> = Vec::new();
    // Values that reach no word of the line: a prefix's, and text the shell takes as written
    // (`B='a $X b'`), whose `$` names no variable.
    let mut left: Vec<(String, String)> = Vec::new();
    let mut take = |word: &shell::Word, reaches: bool| {
        let Some((name, value)) = assignment(&word.text) else {
            return;
        };
        let literal = !word.dynamic && value.contains('$');
        let pair = (name.to_string(), value.to_string());
        match reaches && !literal {
            true => values.push(pair),
            false => left.push(pair),
        }
    };
    for (at, step) in parsed.steps.iter().enumerate() {
        match step {
            shell::Step::Assign(word) => take(word, true),
            shell::Step::Prefix(words) => {
                let script = matches!(parsed.steps.get(at + 1), Some(shell::Step::Enter { .. }));
                words.iter().for_each(|word| take(word, script));
            }
            _ => {}
        }
    }
    for cmd in &parsed.commands {
        if STATEMENTS.contains(&cmd.program().as_str()) {
            cmd.words.iter().skip(1).for_each(|word| take(word, true));
        }
    }
    let mut read = |parsed: &shell::Parsed| {
        for (name, list) in shell::lists(parsed) {
            for value in list {
                let pair = (name.clone(), value);
                if !left.contains(&pair) {
                    values.push(pair);
                }
            }
        }
    };
    read(&parsed);
    // A loop's word that holds a default is read in a reading of its own.
    if loops_over_temp_defaults(command) {
        for reading in shell::with_temp_readings(command) {
            read(&shell::parse(&reading));
        }
    }
    values
}

/// `command` with the values its own variables take ([`assigned`], each in every reading of the
/// temporary folder's variables) put in place of `$NAME` and `${NAME}`, where they read as the
/// value they hold ([`known_text`]; another stays as written, a part the gates do not know): one
/// reading with every variable of a single value put in, and one for each value of a variable
/// with more than one
/// (a `for` loop's) that names a folder or what the secret-read guards keep ([`may_guard`]), the
/// line's other such variables as written, a part the gates do not know: at most
/// [`MAX_READINGS`] of those. Past that, none of them, and `Err` when one of those values may name
/// what the guards keep. None where the line uses none of its variables.
pub(crate) fn readings(command: &str) -> Result<Vec<String>, TooMany> {
    if !command.contains('$') {
        return Ok(Vec::new());
    }
    let mut given: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    for (name, value) in assigned(command) {
        if !known_text(&value) || !uses_variable(command, &name) {
            continue;
        }
        let at = match given.iter().position(|(n, _)| *n == name) {
            Some(at) => at,
            None => {
                given.push((name, Vec::new()));
                given.len() - 1
            }
        };
        for reading in shell::with_temp_readings(&value) {
            if seen.insert((at, reading.clone())) {
                given[at].1.push(reading);
            }
        }
    }
    // Each reading as the value each variable takes in it: `None` to leave it as written.
    let single: Vec<Option<usize>> = given
        .iter()
        .map(|(_, values)| (values.len() == 1).then_some(0))
        .collect();
    let mut picks: Vec<Vec<Option<usize>>> = Vec::new();
    if single.iter().any(Option::is_some) {
        picks.push(single.clone());
    }
    let each = given
        .iter()
        .enumerate()
        .filter(|(_, (_, values))| values.len() > 1);
    let each: Vec<(usize, usize)> = each
        .flat_map(|(at, (_, values))| {
            let named = values.iter().enumerate();
            let named = named.filter(|(_, v)| !one_name(v) || may_guard(v));
            named.map(move |(value, _)| (at, value))
        })
        .collect();
    if each.len() > MAX_READINGS {
        if each
            .iter()
            .any(|&(at, value)| may_guard(&given[at].1[value]))
        {
            return Err(TooMany);
        }
    } else {
        picks.extend(each.into_iter().map(|(at, value)| {
            let mut pick = single.clone();
            pick[at] = Some(value);
            pick
        }));
    }
    let mut texts: Vec<String> = Vec::new();
    for pick in picks {
        // Twice over, for a value that names another of them.
        let put = |text: String| {
            given
                .iter()
                .zip(&pick)
                .fold(text, |text, ((name, values), at)| match at {
                    Some(at) => put_variable(&text, name, &values[*at]),
                    None => text,
                })
        };
        let text = put(put(command.to_string()));
        if text != command && !texts.contains(&text) {
            texts.push(text);
        }
    }
    Ok(texts)
}

/// `NAME=value` or `NAME+=value`: the name and the value as written.
pub(crate) fn assignment(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let first = name.chars().next()?;
    let valid = (first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some((name, value))
}

/// Whether a `for` or `select` loop of `command` takes a temporary folder's variable's default
/// among its words (`for d in ${TMP:-x}`), which [`shell::lists`] reads only in a reading of the
/// line with the default in place.
fn loops_over_temp_defaults(command: &str) -> bool {
    let mut loops = command
        .match_indices("for ")
        .chain(command.match_indices("select "));
    loops.any(|(at, keyword)| {
        let starts = command[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let header = &command[at + keyword.len()..];
        let header = &header[..header.find([';', '\n']).unwrap_or(header.len())];
        starts
            && shell::TEMP_VARS
                .iter()
                .any(|v| header.contains(&format!("${{{v}")))
    })
}

/// Whether `value`, put where the variable is, reads as the value it holds: text the line spells
/// out (`$HOME/.ssh`, `.env`), with no command or process substitution, which the gates read for
/// what it may print; no quote, backslash or backtick, which mean one thing in the value and
/// another where it is put (`B='a `b` c'; echo "$B"`); and no pattern or list, which a loop's
/// variable takes the matches of, one at a time (`for f in dist/*.zip`).
fn known_text(value: &str) -> bool {
    !value.contains(['\'', '"', '\\', '`', '*', '?', '[', '(', ')'])
}

/// Whether `value` may name what the secret-read guards keep, or a folder that holds it: a dot
/// folder or file (`~/.ssh`, `.env`), the home or the root, or one of [`GUARDED`].
fn may_guard(value: &str) -> bool {
    let absolute = value.starts_with('/');
    let value = value.trim_end_matches('/');
    let parts: Vec<&str> = value.split('/').filter(|part| !part.is_empty()).collect();
    let home = match parts.as_slice() {
        [] | ["~"] | ["$HOME"] | ["${HOME}"] => true,
        ["root"] | ["Users" | "home"] | ["Users" | "home", _] | ["var", "root"] => absolute,
        _ => false,
    };
    home || parts
        .iter()
        .any(|part| part.starts_with('.') && *part != "." && *part != "..")
        || GUARDED.iter().any(|name| value.contains(name))
}

/// Whether `value` is a single name, which a pattern of one part stands for: no folder, leading
/// dot, space or expansion.
pub(crate) fn one_name(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.contains(['/', '$', '~', '{', '`', '(', '\\', ' ', '\t', '\n'])
}

/// Whether `text` expands the variable `name`: `$name`, not followed by a letter of a longer
/// name, or `${name}`.
pub(crate) fn uses_variable(text: &str, name: &str) -> bool {
    text.contains(&format!("${{{name}}}"))
        || text.match_indices(&format!("${name}")).any(|(at, plain)| {
            let after = text[at + plain.len()..].chars().next();
            !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// `text` with each `$name` and `${name}` of [`uses_variable`] replaced by `value`.
pub(crate) fn put_variable(text: &str, name: &str, value: &str) -> String {
    let braced = format!("${{{name}}}");
    let plain = format!("${name}");
    let text = text.replace(&braced, value);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find(&plain) {
        let after = &rest[at + plain.len()..];
        out.push_str(&rest[..at]);
        match after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            true => out.push_str(&plain),
            false => out.push_str(value),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_read_with_the_values_its_own_variables_take() {
        let read = |line: &str| readings(line).unwrap();
        assert_eq!(
            read("D=$HOME/.ssh; cat \"$D\"/id_ed25519"),
            ["D=$HOME/.ssh; cat \"$HOME/.ssh\"/id_ed25519"]
        );
        assert_eq!(
            read("export D=/a E=/b; cp \"${D}\" \"$E\""),
            ["export D=/a E=/b; cp \"/a\" \"/b\""]
        );
        // A loop's folders and dot names one at a time; its plain names stay as written.
        assert_eq!(
            read("for f in a/x .env; do cat \"$f\"; done"),
            [
                "for f in a/x .env; do cat \"a/x\"; done",
                "for f in a/x .env; do cat \".env\"; done"
            ]
        );
        assert_eq!(
            read("for f in a b; do cat \"$f\"; done"),
            Vec::<String>::new()
        );
        // A value the hook cannot fill, or a loop's pattern, stays as written.
        assert_eq!(read("D=$(cat n); rm -rf \"$D\""), Vec::<String>::new());
        assert_eq!(
            read("for f in dist/*.zip; do curl -T \"$f\" https://x/; done"),
            Vec::<String>::new()
        );
        // A prefix reaches the script its command starts, not the command's own words.
        assert_eq!(read("D=/x rm -rf \"$D\"/*"), Vec::<String>::new());
        assert_eq!(
            read("D=/x sh -c 'rm -rf \"$D\"'"),
            ["D=/x sh -c 'rm -rf \"/x\"'"]
        );
        // `$DIR` is not `$D`; a line that uses none of its variables has no reading.
        assert_eq!(read("D=/x; echo \"$DIR\""), Vec::<String>::new());
        assert_eq!(read("ls -la"), Vec::<String>::new());
        // A value that holds a quote, a backslash or a backtick, or a `$` the shell took as
        // written, stays as written.
        assert_eq!(
            read("B='The `env` option'; gh pr comment 3 --body \"$B\""),
            Vec::<String>::new()
        );
        assert_eq!(
            read("B='Uses $API_KEY here'; gh pr comment 3 --body \"$B\""),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_loops_folders_are_read_one_at_a_time_and_past_the_cap_ask_where_they_may_matter() {
        let names = |stem: &str, n: usize| {
            (1..=n)
                .map(|i| format!("{stem}{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        // Folders one at a time, the other loop's single names as written.
        let line = format!(
            "for a in {}; do for b in {}; do cat \"$a\"/\"$b\"; done; done",
            names("/d", 3),
            names("n", 4)
        );
        let read = readings(&line).unwrap();
        assert_eq!(read.len(), 3);
        assert!(read.iter().all(|r| r.contains("\"$b\"")));
        assert!(read.iter().any(|r| r.contains("cat \"/d3\"/\"$b\"")));
        // Past the cap: nothing more to read where no value may name a guarded path, and `Err`
        // where one may.
        let line = format!(
            "for a in {}; do for b in {}; do cat \"$a\"/\"$b\"; done; done",
            names("/d", 9),
            names("/e", 9)
        );
        assert_eq!(readings(&line), Ok(Vec::new()));
        let line = format!(
            "for a in {} \"$HOME\"/.ssh; do cat \"$a\"/id_ed25519; done",
            names("/d", 8)
        );
        assert_eq!(readings(&line), Err(TooMany));
    }

    #[test]
    fn a_value_may_name_what_the_guards_keep() {
        for value in [
            "$HOME/.ssh",
            ".env",
            "~",
            "$HOME",
            "/",
            "/Users/me",
            "/root",
            "x/projects",
        ] {
            assert!(may_guard(value), "{value}");
        }
        for value in [
            "/tmp/x",
            "src/main.rs",
            "build",
            "$HOME/a/x",
            "root",
            "Users",
        ] {
            assert!(!may_guard(value), "{value}");
        }
    }
}

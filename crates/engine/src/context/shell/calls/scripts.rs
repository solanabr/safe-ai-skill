//! The scripts in quotes that a line hands a shell, with the calls in them read as the line's own are
//! ([`read`]): `export -f del; find ~ -exec bash -c 'del "$1"' _ {} \;` as `… bash -c '{ rm -rf "$1"; }' _ {} \;`,
//! so that what the shell gives the script (`{}`, `$1`, a name from `xargs`) reaches the function's body. The
//! functions are those the script defines, and those the line exports. A script the line computes in part
//! (`bash -c "del $(x)"`) stays as it is.

use super::super::{base_name, launchers, Word};
use super::{nests_deep, quote_end, read, structure, tokens, Kind, Read, Structure, Token};
use super::{Command, MAX_TEXT};

/// Stands for a `$` that the line itself expands, in the text of a script in double quotes.
const OUTER: char = '\u{e000}';

/// A line whose scripts are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub text: String,
    /// Each script as it was typed, and what was read of it.
    scripts: Vec<(String, Read)>,
}

impl Opened {
    /// `reason`, which a guard gives for the text, as it reads for the line `source` that was typed.
    pub fn as_written(&self, reason: &str, source: &str) -> String {
        let reason = reason.replace(self.text.trim(), source.trim());
        let scripts = self.scripts.iter();
        scripts.fold(reason, |reason, (script, read)| {
            read.as_written(&reason, script)
        })
    }
}

/// `source` with the scripts in quotes read; `None` where none of them calls a function.
pub fn opened(source: &str) -> Option<Opened> {
    let defines = source.contains("()") || source.contains("function ");
    if !defines || !source.contains("sh") || source.len() > MAX_TEXT || nests_deep(source) {
        return None;
    }
    let tokens = tokens(source)?;
    let found = structure(source, &tokens)?;
    let exported = exported(source, &tokens, &found);
    let mut scripts = Vec::new();
    let mut places = Vec::new();
    for command in &found.commands {
        let Some(token) = script_of(source, &tokens, command) else {
            continue;
        };
        let spelled = &source[token.at.clone()];
        let Some((script, double)) = unquoted(spelled) else {
            continue;
        };
        let named = exported.iter().any(|(name, _)| names(&script, name));
        let given = exported.iter().filter(|_| named);
        let given: String = given.map(|(_, all)| format!("{all}\n")).collect();
        let Some(read) = read(&format!("{given}{script}")) else {
            continue;
        };
        places.push((token.at.clone(), quoted(&read.text, double)));
        scripts.push((script.replace(OUTER, "$"), read));
    }
    let mut text = source.to_string();
    for (at, made) in places.into_iter().rev() {
        text.replace_range(at, &made);
    }
    (!scripts.is_empty() && text.len() <= MAX_TEXT).then_some(Opened { text, scripts })
}

/// The functions that the shells `source` starts have too, by name, with their definitions: all it defines, where it
/// exports any (`export -f`, `declare -fx`, `set -a`).
fn exported<'a>(
    source: &'a str,
    tokens: &[Token],
    found: &'a Structure,
) -> Vec<(&'a str, &'a str)> {
    let exports = |command: &Command| {
        let words = words(source, tokens, command);
        let option = |letters: &[char]| {
            let mut options = words.iter().map(|(_, word)| word.text.as_str()).skip(1);
            options.any(|w| w.starts_with('-') && letters.iter().all(|l| w.contains(*l)))
        };
        match words.first().map(|(_, word)| word.text.as_str()) {
            Some("export") => option(&['f']),
            Some("declare" | "typeset") => option(&['f', 'x']),
            Some("set") => option(&['a']) || words.iter().any(|(_, w)| w.text == "allexport"),
            _ => false,
        }
    };
    if !found.commands.iter().any(exports) {
        return Vec::new();
    }
    let functions = found.functions.iter().map(|function| {
        let range = &function.tokens;
        let all = tokens[range.start].at.start..tokens[range.end - 1].at.end;
        (function.name.as_str(), &source[all])
    });
    functions.collect()
}

/// The words of `command`, without the files of its redirections, each with the number of its token.
fn words(source: &str, tokens: &[Token], command: &Command) -> Vec<(usize, Word)> {
    let mut target = false;
    let mut words = Vec::new();
    for at in command.name..command.end {
        match tokens[at].kind {
            Kind::Redirect => target = true,
            Kind::Word if target => target = false,
            Kind::Word => {
                let text = super::bare(&source[tokens[at].at.clone()]);
                words.push((at, Word::spelled(text)));
            }
            _ => {}
        }
    }
    words
}

/// The script that `command`, or a shell it starts (`find … -exec bash -c`, `xargs`, `timeout`), runs with `-c`.
fn script_of<'t>(source: &str, tokens: &'t [Token], command: &Command) -> Option<&'t Token> {
    let words = words(source, tokens, command);
    let texts: Vec<Word> = words.iter().map(|(_, word)| word.clone()).collect();
    (0..texts.len()).find_map(|at| {
        let args = &texts[at + 1..];
        let script = launchers::c_script(&base_name(&texts[at].text), args)?;
        let place = args.iter().position(|word| std::ptr::eq(word, script))?;
        tokens.get(words.get(at + 1 + place)?.0)
    })
}

/// Whether `name` stands in `script` as a word.
fn names(script: &str, name: &str) -> bool {
    let letters = |c: char| c.is_ascii_alphanumeric() || "_-.:".contains(c);
    script.split(|c| !letters(c)).any(|word| word == name)
}

/// The text of the script that `word` spells, and whether in double quotes; there a `$` of the line's own is
/// [`OUTER`]. `None` where the line runs code for it, or it is in more than one part.
fn unquoted(word: &str) -> Option<(String, bool)> {
    if let Some(inner) = word
        .strip_prefix('\'')
        .and_then(|inner| inner.strip_suffix('\''))
    {
        return (!inner.contains('\'')).then(|| (inner.to_string(), false));
    }
    if !word.starts_with('"') {
        let plain = |c: char| c.is_ascii_alphanumeric() || "_-.:/".contains(c);
        return word.chars().all(plain).then(|| (word.to_string(), false));
    }
    if quote_end(word, 0) != Some(word.len()) {
        return None;
    }
    let mut script = String::with_capacity(word.len());
    let mut rest = word[1..word.len() - 1].chars().peekable();
    while let Some(c) = rest.next() {
        match c {
            '\\' => match rest.next()? {
                '\n' => {}
                next @ ('$' | '`' | '"' | '\\') => script.push(next),
                next => script.extend(['\\', next]),
            },
            '`' => return None,
            '$' if rest.peek() == Some(&'(') => return None,
            '$' => script.push(OUTER),
            _ => script.push(c),
        }
    }
    Some((script, true))
}

/// `script` in quotes, double ones where the line expands something in it.
fn quoted(script: &str, double: bool) -> String {
    if !double {
        return format!("'{}'", script.replace('\'', "'\\''"));
    }
    let mut out = String::from("\"");
    for c in script.chars() {
        match c {
            OUTER => out.push('$'),
            '$' | '`' | '"' | '\\' => out.extend(['\\', c]),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_in_quotes_has_the_bodies_of_what_it_calls() {
        let del = "del() { rm -rf \"$1\"; }";
        for (line, script) in [
            // What the line exports.
            (
                format!("{del}; export -f del; bash -c 'del \"$1\"' _ x"),
                "{ rm -rf \"$1\"; }",
            ),
            (
                format!("{del}; export -f del; find . -exec bash -c 'del \"$1\"' _ {{}} \\;"),
                "{ rm -rf \"$1\"; }",
            ),
            (
                format!("{del}; export -f del; ls | xargs -I{{}} bash -c 'del {{}}'"),
                "{ rm -rf {}; }",
            ),
            (
                format!("{del}; export -f del; timeout 9 bash -c 'del ~/x'"),
                "{ rm -rf ~/x; }",
            ),
            (
                format!("{del}; declare -fx del; env A=1 /bin/bash -ec 'del ~/x'"),
                "{ rm -rf ~/x; }",
            ),
            (
                format!("{del}; set -a; bash -c \"del $D\""),
                "{ rm -rf $D; }",
            ),
            // What it defines itself.
            (format!("bash -c '{del}; del ~/x'"), "{ rm -rf ~/x; }"),
            (
                "zsh -lc \"del() { rm -rf \\\"\\$1\\\"; }; del ~/x\"".to_string(),
                "{ rm -rf ~/x; }",
            ),
        ] {
            let opened = opened(&line).unwrap_or_else(|| panic!("{line}"));
            let parsed = super::super::super::parse(&opened.text);
            assert!(!parsed.commands.is_empty(), "{}", opened.text);
            let plain = opened.text.replace("\\\"", "\"").replace("\\$", "$");
            assert!(plain.contains(script), "{line}\n{}", opened.text);
            // A reason names what was typed.
            assert_eq!(opened.as_written(&opened.text, &line), line);
        }
    }

    #[test]
    fn a_script_without_a_call_stays_as_it_is() {
        for line in [
            // Not exported, so the shell has no such function.
            "rm() { :; }; bash -c 'rm -rf ~/x'",
            "f() { ls; }; export -f f; bash -c 'g'",
            "f() { ls; }; export -f f; bash x.sh",
            "f() { ls; }; export -f f; bash -c \"$(cat f)\"",
            "f() { ls; }; export -f f; echo 'bash -c f'",
            "bash -c 'ls'",
            "f() { ls; }; export -f f; bash -c 'it",
        ] {
            assert_eq!(opened(line), None, "{line}");
        }
    }
}

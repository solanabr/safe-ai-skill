//! Values a line gives a variable that it does not spell out, or where `shell::lists` does not show them: what
//! `read` and the like take in, an element of the variable as an array
//! (`C[0]=mainnet-beta`, which is `$C` too), the code of a trap (`trap 'C=mainnet-beta' DEBUG`, run before each
//! command), arithmetic (`let C=1`, `$((C=1))`), zsh's `print -v C`, a reading by another name (`declare -n`) and
//! a name the line puts together (`read "$N"`, `printf -v "$N"`). What such a variable names cannot be told.

use super::shell::{Parsed, SimpleCommand, Word};

/// Commands that declare variables, and can set an element of one (`declare C[0]=x`).
const DECLARES: &[&str] = &[
    "declare", "typeset", "local", "readonly", "export", "nameref",
];

/// Options of `read`, `mapfile` and `readarray` that take the next word as their value.
const READ_VALUES: &[&str] = &[
    "-p", "-d", "-t", "-u", "-n", "-N", "-i", "-C", "-c", "-O", "-s",
];

/// Whether the line may give the variable `name` a value in a way `shell::lists` does not show.
pub(crate) fn sets_unfollowed(name: &str, parsed: &Parsed) -> bool {
    let sets = |cmd: &SimpleCommand| sets_in(cmd, name, true);
    !name.is_empty() && (names_any(parsed) || parsed.commands.iter().any(sets))
}

/// [`sets_unfollowed`] but for what `read` and the like take in: a word of a command that such a variable
/// stands for stays words and no flags, so that `while read -r f; do solana program deploy $f; done` reads as
/// it did.
pub(crate) fn sets_out_of_sight(name: &str, parsed: &Parsed) -> bool {
    let sets = |cmd: &SimpleCommand| sets_in(cmd, name, false);
    !name.is_empty() && (names_any(parsed) || parsed.commands.iter().any(sets))
}

/// Whether a command of the line may set any variable at all: it reads one by another name (`declare -n`), or
/// sets one whose name the line puts together (`read "$N"`, `printf -v "$N" …`).
fn names_any(parsed: &Parsed) -> bool {
    parsed.commands.iter().any(|cmd| {
        let program = cmd.program();
        let args = cmd.words.get(1..).unwrap_or_default();
        let option = |w: &Word| w.text.starts_with('-') && !w.text.starts_with("--");
        match program.as_str() {
            p if DECLARES.contains(&p) && p != "export" => {
                args.iter().any(|w| option(w) && w.text.contains('n'))
            }
            "read" | "mapfile" | "readarray" => {
                let mut value = false;
                args.iter().any(|w| {
                    let put = w.dynamic && !value;
                    value = READ_VALUES.contains(&w.text.as_str());
                    put
                })
            }
            "getopts" => args.get(1).is_some_and(|w| w.dynamic),
            "vared" => args.iter().any(|w| w.dynamic && !option(w)),
            "printf" | "print" => args
                .windows(2)
                .any(|pair| pair[0].text == "-v" && pair[1].dynamic),
            _ => false,
        }
    })
}

/// Whether `cmd` may set `name` in a way `shell::lists` does not show; with `reads`, also by taking it in.
fn sets_in(cmd: &SimpleCommand, name: &str, reads: bool) -> bool {
    let element = |w: &Word| {
        w.text.strip_prefix(name).is_some_and(|rest| {
            rest.starts_with('[') && (rest.contains("]=") || rest.contains("]+="))
        })
    };
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    if cmd.words.first().is_some_and(element)
        || (DECLARES.contains(&program.as_str()) && args.iter().any(element))
    {
        return true;
    }
    let mentioned = |w: &Word| mentions(&w.text, name);
    let named = |w: &Word| w.text == name;
    match program.as_str() {
        "trap" | "let" => args.iter().any(mentioned),
        // What they read, and a name the parser filled in (`read "$N"`), is no value the line spells out.
        "read" | "mapfile" | "readarray" | "getopts" | "vared" => reads && args.iter().any(named),
        "print" | "printf" => args
            .windows(2)
            .any(|pair| pair[0].text == "-v" && named(&pair[1])),
        _ => cmd.words.iter().any(|w| in_arithmetic(&w.text, name)),
    }
}

/// Whether `name` stands in `text` as a whole name, not part of a longer one.
fn mentions(text: &str, name: &str) -> bool {
    let in_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(in_name) && !after.is_some_and(in_name)
    })
}

/// Whether `name` stands in arithmetic in `text` (`$((C=1))`, `$[C=1]`), which may set it. A `((…))` command
/// of its own is not among the words; it, too, gives only a number, which names no cluster.
fn in_arithmetic(text: &str, name: &str) -> bool {
    let regions = text.match_indices("((").map(|(at, _)| {
        let rest = &text[at + 2..];
        &rest[..rest.find("))").unwrap_or(rest.len())]
    });
    let old = text.match_indices("$[").map(|(at, _)| {
        let rest = &text[at + 2..];
        &rest[..rest.find(']').unwrap_or(rest.len())]
    });
    regions.chain(old).any(|region| mentions(region, name))
}

/// The names of the variables `text` expands (`$NAME`, `${NAME}`, `${NAME:-x}`).
pub(crate) fn expanded_names(text: &str) -> Vec<&str> {
    let in_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices('$')
        .filter_map(|(at, _)| {
            let rest = &text[at + 1..];
            let rest = rest.strip_prefix('{').unwrap_or(rest);
            let end = rest.find(|c: char| !in_name(c)).unwrap_or(rest.len());
            let name = &rest[..end];
            name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                .then_some(name)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;

    #[test]
    fn what_the_parser_does_not_follow_is_found() {
        for (line, set) in [
            ("C=devnet; C[0]=mainnet-beta", true),
            ("C=devnet; declare C[1]+=x", true),
            ("eval 'C[0]=mainnet-beta'", true),
            ("trap 'C=mainnet-beta' DEBUG", true),
            ("trap 'echo hi' EXIT", false),
            ("let C=1", true),
            ("let D=1", false),
            (": $((C=1))", true),
            ("echo $((D+1))", false),
            ("print -v C mainnet-beta", true),
            ("declare -n R=X", true),
            ("local -rn R=X", true),
            ("export -n C", false),
            ("read \"$N\" < f", true),
            ("read -p \"$PROMPT\" ANSWER", false),
            ("printf -v \"$N\" %s x", true),
            ("echo ${C[0]}", false),
            ("C=devnet", false),
            ("read C", true),
            ("read -r D", false),
            ("printf -v C %s x", true),
        ] {
            let parsed = shell::parse(line);
            assert_eq!(sets_unfollowed("C", &parsed), set, "{line}");
        }
    }

    #[test]
    fn expanded_names_are_read() {
        assert_eq!(expanded_names("--url=$C"), ["C"]);
        assert_eq!(expanded_names("${A:-x}$B/$1"), ["A", "B"]);
        assert!(expanded_names("$@ $(cat f) plain").is_empty());
    }
}

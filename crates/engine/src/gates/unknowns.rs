//! What a part of a word that the hook cannot know stands for, to the guards of credential reads. A
//! variable that neither the line nor the hook's environment sets names nothing by itself, and
//! neither does a command that prints a known kind of thing ([`targets::known_source`]): in
//! `cat "$HOME/$DIR/$F"` only what is spelled out counts. Such a part reads as [`UNSET`]. Any other
//! source may name anything (`$(cat d.txt)`): the session may have written it a step earlier.

use std::rc::Rc;

use crate::context::shell::{Parsed, SimpleCommand, Step, Word};
use crate::gates::readfrom::{self, Taken};
use crate::gates::{secretpath, targets};

/// Stands in a word for a part that names nothing by itself. No file name has this character.
pub(crate) const UNSET: char = '\u{E000}';

/// The store file of a home that a project keeps one of its own of: below a folder that names nothing
/// it is the project's.
pub(crate) const PROJECT_STORE: &str = ".npmrc";

/// Most spellings one word is read as, for the values of its known expansions.
const MAX_SPELLINGS: usize = 16;

/// Variables the shell fills from what a line reads or matches, with no name in the line for it.
const FILLED_BY_SHELL: &[&str] = &[
    "REPLY",
    "MAPFILE",
    "BASH_REMATCH",
    "COPROC",
    "OPTARG",
    "MATCH",
    "match",
    "_",
];

/// The variables a line sets, each with whether its value names nothing guarded by itself.
#[derive(Debug, Clone, Default)]
pub(crate) struct LineNames {
    names: Vec<(String, bool)>,
    /// The line may set names it does not show (`source vars.sh`).
    unseen: bool,
    /// It may give positional parameters a value: it defines a function, or runs `set`.
    arguments: bool,
    /// What it changes about the programs its substitutions run.
    retooled: Option<Rc<targets::Retooled>>,
    /// What each of its `read`s takes, by the command's index ([`readfrom`]).
    taken: Option<Rc<Vec<(usize, Taken)>>>,
    /// The variables that something else than those gives a value.
    given: Vec<String>,
}

/// Whether `text` is one expansion of the arguments: `$1`, `$@`, `${@:2}`.
fn is_arguments(text: &str) -> bool {
    let inner = text.strip_prefix('$').unwrap_or_default();
    let inner = inner
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(inner);
    let slice = |c: char| c.is_ascii_digit() || c == ':';
    match inner.strip_prefix(['@', '*']) {
        Some(rest) => rest.chars().all(slice),
        None => !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()),
    }
}

impl LineNames {
    /// Those of no line.
    pub(crate) const NEW: LineNames = LineNames {
        names: Vec::new(),
        unseen: false,
        arguments: false,
        retooled: None,
        taken: None,
        given: Vec::new(),
    };

    pub(crate) fn of(parsed: &Parsed) -> LineNames {
        let tools = Rc::new(targets::Retooled::of(parsed));
        let none = LineNames {
            unseen: parsed.sets_unseen,
            taken: Some(Rc::new(readfrom::taken(parsed, &tools))),
            retooled: Some(tools),
            ..LineNames::NEW
        };
        let line = none.clone().read(parsed, !parsed.functions.is_empty());
        // `step() { cat "$1"/x; }; step app`: its arguments are what the line gives it.
        match !parsed.functions.is_empty() && line.calls_name_nothing(parsed) {
            true => none.read(parsed, false),
            false => line,
        }
    }

    /// Whether each call of a function of the line gives it only words that name nothing guarded, and
    /// nothing else on the line takes a function by its name or runs one the hook cannot name.
    fn calls_name_nothing(&self, parsed: &Parsed) -> bool {
        let is_function = |name: &str| parsed.functions.iter().any(|f| f.name() == name);
        let no_function = |words: &[Word]| !words.iter().any(|word| is_function(&word.text));
        // `"$@"` in a function runs what a call gives it, another function too.
        let runs = |cmd: &SimpleCommand| {
            let program = cmd.words.first();
            program.is_some_and(|w| w.dynamic && is_arguments(&w.text))
        };
        let runs_arguments = parsed.commands.iter().any(runs);
        !self.unseen
            && parsed
                .commands
                .iter()
                .all(|cmd| match cmd.words.split_first() {
                    Some((program, _)) if program.dynamic && !is_arguments(&program.text) => false,
                    Some((program, args)) if is_function(&program.text) => {
                        (!runs_arguments || no_function(args))
                            && args.iter().all(|word| self.quiet(&word.text))
                    }
                    _ => no_function(&cmd.words),
                })
    }

    /// These with the line's variables, `arguments` saying whether a positional parameter may hold
    /// anything.
    fn read(self, parsed: &Parsed, arguments: bool) -> LineNames {
        let mut line = LineNames { arguments, ..self };
        let taken = line.taken.clone();
        // `$_` is the last word of the command before; a loop's first command follows its last.
        let loops = !parsed.loops().is_empty();
        let mut before: Option<&str> = None;
        for step in &parsed.steps {
            match step {
                Step::Assign(word) => line.assign(&word.text),
                Step::Prefix(words) => words.iter().for_each(|word| line.assign(&word.text)),
                Step::Run(at) => {
                    if let Some(cmd) = parsed.commands.get(*at) {
                        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
                        if words.iter().any(|word| takes_last_word(word)) {
                            let quiet = before.is_some_and(|word| line.quiet(word)) && !loops;
                            line.set("_", quiet);
                        }
                        before = words.last().copied();
                        match taken
                            .iter()
                            .flat_map(|t| t.iter())
                            .find(|(read, _)| read == at)
                        {
                            Some((_, taken)) => line.fill(taken),
                            None => line.command(&words),
                        }
                        words.iter().for_each(|word| line.defaults(word));
                    }
                }
                _ => {}
            }
        }
        line
    }

    /// What the command `words` sets.
    fn command(&mut self, words: &[&str]) {
        let Some((program, args)) = words.split_first() else {
            return;
        };
        match *program {
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                // With `-n` a name stands for another variable, whose value it gives.
                let refers = |word: &&str| word.starts_with('-') && word.contains('n');
                let refers = *program != "export" && args.iter().any(refers);
                for word in args {
                    match word.split_once('=').filter(|_| refers) {
                        Some((name, _)) => self.set(name, false),
                        None => self.assign(word),
                    }
                }
            }
            // Each word in turn: `for d in app site`.
            "for" | "select" | "foreach" => {
                if let Some((name, list)) = args.split_first() {
                    let quiet = list.iter().all(|word| self.quiet(word));
                    self.set(name, quiet && !list.is_empty());
                }
            }
            "read" | "mapfile" | "readarray" | "getopts" | "printf" | "eval" => {
                // zsh's `read "f?Which one? "` and an element's `f[0]` name `f` too.
                let name = |word: &str| {
                    word.split(['?', '['])
                        .next()
                        .unwrap_or_default()
                        .to_string()
                };
                args.iter().for_each(|word| self.set(&name(word), false));
            }
            "set" => self.arguments |= gives_arguments(args),
            _ => {}
        }
    }

    /// The variables that the expansions of `word` set where they are empty (`${D:=x}`).
    fn defaults(&mut self, word: &str) {
        for part in word.split("${").skip(1) {
            let end = part.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            let (name, rest) = part.split_at(end.unwrap_or(part.len()));
            if let Some(value) = rest.strip_prefix(":=").or_else(|| rest.strip_prefix('=')) {
                let quiet = self.quiet(value.split('}').next().unwrap_or_default());
                self.set(name, quiet);
            }
        }
    }

    fn assign(&mut self, word: &str) {
        if let Some((name, value)) = word.split_once('=') {
            let quiet = self.quiet(value);
            self.set(name.trim_end_matches('+'), quiet);
        }
    }

    /// What a `read` sets, whose file or list the hook has seen.
    fn fill(&mut self, taken: &Taken) {
        for name in &taken.names {
            self.hold(name, taken.below);
        }
    }

    /// The `read` that alone gives the variable `name` its value.
    pub(crate) fn read_into(&self, name: &str) -> Option<&Taken> {
        let fills = |(_, taken): &&(usize, Taken)| taken.names.iter().any(|known| known == name);
        let mut reads = self.taken.iter().flat_map(|t| t.iter()).filter(fills);
        let (_, only) = reads.next()?;
        let alone = reads.next().is_none() && !self.unseen;
        (alone && !self.given.iter().any(|given| given == name)).then_some(only)
    }

    fn set(&mut self, name: &str, quiet: bool) {
        if !is_name(name) {
            return;
        }
        self.given.push(name.to_string());
        self.hold(name, quiet);
    }

    /// `name` set to a value that names nothing (`quiet`) or may name anything; once it may, it does.
    fn hold(&mut self, name: &str, quiet: bool) {
        match self.names.iter_mut().find(|(known, _)| known == name) {
            Some((_, was)) => *was &= quiet,
            None => self.names.push((name.to_string(), quiet)),
        }
    }

    /// Whether the text `value` names nothing guarded: it holds no `~`, no path from the root and no
    /// dot name but `.` and `..`, and each expansion in it names nothing either.
    fn quiet(&self, value: &str) -> bool {
        let mut spelled = String::new();
        let mut rest = value;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, from) = rest.split_at(at);
            spelled.push_str(before);
            let Some(expansion) = secretpath::expansion_at(from) else {
                return false;
            };
            if expansion != "$" && !self.names_nothing(expansion) {
                return false;
            }
            spelled.push('_');
            rest = &from[expansion.len().max(1)..];
        }
        spelled.push_str(rest);
        let spelled = spelled.trim_matches(['"', '\'']);
        let dot_name = |part: &str| part.starts_with('.') && !matches!(part, "." | "..");
        !spelled.starts_with('/')
            && !spelled.contains('~')
            && !spelled
                .split(['/', '{', ',', ' ', '(', '"', '\''])
                .any(dot_name)
    }

    /// Whether the expansion `spelled` (`$F`, `${F:-x}`, `$(date)`), which the hook cannot fill in,
    /// names nothing by itself.
    pub(crate) fn names_nothing(&self, spelled: &str) -> bool {
        if spelled.starts_with("$((") {
            return true;
        }
        let code = spelled
            .strip_prefix("$(")
            .and_then(|code| code.strip_suffix(')'))
            .or_else(|| {
                spelled
                    .strip_prefix('`')
                    .and_then(|code| code.strip_suffix('`'))
            });
        if let Some(code) = code {
            let source = match &self.retooled {
                Some(line) => line.known_source(code),
                None => targets::known_source(code),
            };
            return source.is_some();
        }
        let inner = spelled.trim_start_matches('$');
        let inner = inner
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .unwrap_or(inner);
        // A length (`${#F}`); a name held in another (`${!F}`) may be any.
        if inner.starts_with('#') && inner.len() > 1 {
            return true;
        }
        let end = inner.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let (name, operator) = inner.split_at(end.unwrap_or(inner.len()));
        if name.is_empty() {
            return matches!(inner, "?" | "$" | "#" | "!" | "-") || {
                matches!(inner, "@" | "*") && !self.arguments
            };
        }
        let set = match name.chars().all(|c| c.is_ascii_digit()) {
            true => !self.arguments,
            false => match self.names.iter().find(|(known, _)| known == name) {
                Some((_, quiet)) => *quiet,
                None => !self.unseen && !FILLED_BY_SHELL.contains(&name),
            },
        };
        // `${F:-value}` may be that value, `${F/x/y}` holds what it puts there.
        set && (operator.is_empty()
            || operator.starts_with('[')
            || self.quiet(operator.trim_start_matches([':', '-', '=', '+', '?', '#', '%'])))
    }

    /// Whether the folder the line is in after the `cd` or `pushd` `cmd`, which sees `scope`, is one that
    /// names nothing by itself: its target has a part the hook cannot know that names nothing, or is
    /// relative from such a folder (`unset`).
    pub(crate) fn unset_folder(
        &self,
        cmd: &SimpleCommand,
        scope: &targets::Scope,
        unset: bool,
    ) -> bool {
        let args = cmd.words.iter().skip(1);
        let mut targets = args.filter(|w| !w.text.starts_with('-'));
        let Some(target) = targets.next().map(|w| w.text.as_str()) else {
            return false;
        };
        match target.contains(['$', '`']) {
            true => {
                let known = |spelled: &str| secretpath::known_in(scope, spelled);
                self.unset_parts(target, &known).is_some()
            }
            false => unset && !target.starts_with(['/', '~']),
        }
    }

    /// `text`, a word as the parser keeps it, with what `known` gives for an expansion in its place and
    /// [`UNSET`] for each part that names nothing by itself: each way it may read. `None` for a word
    /// with no such part, and for one with a part that may name anything.
    pub(crate) fn unset_parts(
        &self,
        text: &str,
        known: &dyn Fn(&str) -> Option<Vec<String>>,
    ) -> Option<Vec<String>> {
        let mut found = false;
        let mut out = vec![String::new()];
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, from) = rest.split_at(at);
            out.iter_mut().for_each(|done| done.push_str(before));
            let expansion = secretpath::expansion_at(from)?;
            rest = &from[expansion.len().max(1)..];
            if expansion == "$" {
                out.iter_mut().for_each(|done| done.push('$'));
                continue;
            }
            let values = known(expansion).filter(|values| !values.is_empty());
            let values = match values {
                Some(values) => values,
                None if self.names_nothing(expansion) => {
                    found = true;
                    vec![UNSET.to_string()]
                }
                None => return None,
            };
            let next = out
                .iter()
                .flat_map(|done| values.iter().map(move |value| format!("{done}{value}")));
            out = next.take(MAX_SPELLINGS).collect();
        }
        out.iter_mut().for_each(|done| done.push_str(rest));
        found.then_some(out)
    }
}

/// The variables the line `command`, read as `parsed` and starting as `start` has it, sets, with those
/// that a file it sources gives a value that may name a guarded place ([`sshdir::with_sourced`]). What
/// else such a file sets names nothing by itself.
pub(crate) fn names_of(command: &str, parsed: &Parsed, start: &targets::Scope) -> LineNames {
    let loud = |value: &str| !LineNames::NEW.quiet(value) || value.contains("HOME");
    let sourced = crate::gates::sshdir::with_sourced(command, parsed.clone(), start, &loud);
    LineNames::of(&sourced)
}

/// The kinds of key `ssh-keygen` names a file by (`id_ed25519`).
const SSH_KEY_KINDS: &[&str] = &["rsa", "dsa", "ecdsa", "ecdsa_sk", "ed25519", "ed25519_sk"];

/// Whether `path` ends in the name of an ssh key as `ssh-keygen` gives it (`id_ed25519`).
pub(crate) fn names_ssh_key(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.strip_prefix("id_")
        .is_some_and(|kind| SSH_KEY_KINDS.contains(&kind))
}

/// Whether the name pattern `part` spells the name of an ssh key: `id_ed25519`, or `id_*` and the like,
/// which could match one.
pub(crate) fn spells_ssh_key(part: &str) -> bool {
    part.starts_with("id_")
        && glob::Pattern::new(part).is_ok_and(|pattern| {
            let mut kinds = SSH_KEY_KINDS.iter();
            kinds.any(|kind| pattern.matches(&format!("id_{kind}")))
        })
}

/// Whether `word` expands `$_`, the last word of the command before.
fn takes_last_word(word: &str) -> bool {
    word.match_indices("$_").any(|(at, _)| {
        let next = word[at + 2..].chars().next();
        !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    }) || word.contains("${_}")
}

/// Whether `set`, given `args`, sets positional parameters: a word past its options, or a `--`.
fn gives_arguments(args: &[&str]) -> bool {
    let mut named = false;
    args.iter().any(|arg| {
        let option = arg.starts_with(['-', '+']) && *arg != "--";
        let value = std::mem::replace(&mut named, option && arg.ends_with('o'));
        !option && !value
    })
}

fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;

    #[test]
    fn a_part_names_nothing_unless_its_source_may_name_anything() {
        let reads = |line: &str, word: &str| {
            let names = LineNames::of(&shell::parse(line));
            let known = |spelled: &str| match spelled {
                "$HOME" => Some(vec!["/h".to_string()]),
                _ => None,
            };
            let read = names.unset_parts(word, &known);
            read.map(|read| read.join(" ").replace(UNSET, "_"))
        };
        for (line, word, want) in [
            ("cat \"$HOME/$F\"", "$HOME/$F", Some("/h/_")),
            ("cat ~/$D/x", "~/$D/x", Some("~/_/x")),
            ("cat ~/.s$D/x", "~/.s$D/x", Some("~/.s_/x")),
            ("cat x", "x-$(date +%F)", Some("x-_")),
            ("cat x", "${D:-app}/x", Some("_/x")),
            ("for d in app site; do cat ~/$d; done", "~/$d", Some("~/_")),
            ("D=$(basename \"$X\"); cat ~/$D", "~/$D", Some("~/_")),
            // Nothing unknown, or a part that may be anything.
            ("cat \"$HOME/x\"", "$HOME/x", None),
            ("cat x", "$(cat d.txt)/x", None),
            ("cat x", "${D:-.ssh}/x", None),
            ("cat x", "${!D}/x", None),
            ("D=$(cat d.txt); cat ~/$D", "~/$D", None),
            ("read -r d < f; cat ~/$d", "~/$d", None),
            ("for d in $(cat l); do cat ~/$d; done", "~/$d", None),
            ("for d in .ssh app; do cat ~/$d; done", "~/$d", None),
            ("source v.sh; cat ~/$D", "~/$D", None),
            ("f() { cat ~/$1; }; f x", "~/$1", Some("~/_")),
            (
                "f() { local d=\"$1\"; cat ~/$d; }; f x y",
                "~/$d",
                Some("~/_"),
            ),
            (
                "set -euo pipefail; f() { cat ~/$1; }; f x",
                "~/$1",
                Some("~/_"),
            ),
            ("f() { cat ~/$1; }; f .ssh", "~/$1", None),
            ("f() { cat ~/$1; }; f x; f \"$(cat d.txt)\"", "~/$1", None),
            ("f() { cat ~/$1; }; echo .ssh | xargs f", "~/$1", None),
            ("f() { cat ~/$1; }; \"$g\" .ssh", "~/$1", None),
            // `"$@"` runs what a call gives, another function of the line too.
            ("f() { cat ~/$1; \"$@\"; }; f x ls", "~/$1", Some("~/_")),
            ("f() { \"${@:2}\"; cat ~/$1; }; f x ls", "~/$1", Some("~/_")),
            ("f() { cat ~/$1; }; g() { \"$1\" .ssh; }; g f", "~/$1", None),
            ("f() { cat ~/$1; \"$@\"; }; f .ssh ls", "~/$1", None),
            ("set -- .ssh; cat ~/$1", "~/$1", None),
            ("set .ssh; cat ~/$1", "~/$1", None),
            ("mkdir -p \"$D\" && cat \"$_\"/x", "$_/x", Some("_/x")),
            ("echo \"$(cat d.txt)\"; cat \"$_\"/x", "$_/x", None),
            ("echo .ssh; cat ~/$_", "~/$_", None),
            ("cat \"$_\"/x", "$_/x", None),
            ("declare -n D=X; X=.aws; cat ~/$D", "~/$D", None),
            ("read < f; cat ~/$REPLY", "~/$REPLY", None),
            ("read \"d?Which? \" < f; cat ~/$d", "~/$d", None),
            (": ${D:=.aws}; cat ~/$D", "~/$D", None),
            ("for d in {.aws,x}; do cat ~/$d; done", "~/$d", None),
        ] {
            assert_eq!(reads(line, word).as_deref(), want, "{line}: {word}");
        }
    }
}

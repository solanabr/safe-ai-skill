//! What a part of a word that the hook cannot know stands for, to the guards of credential reads. A
//! variable that neither the line nor the hook's environment sets names nothing by itself, and
//! neither does a command that prints a known kind of thing ([`targets::known_source`]): in
//! `cat "$HOME/$DIR/$F"` only what is spelled out counts. Such a part reads as [`UNSET`]. Any other
//! source may name anything (`$(cat d.txt)`): the session may have written it a step earlier.

use std::rc::Rc;

use crate::context::shell::{Parsed, SimpleCommand, Step, Word};
use crate::gates::printed::{self, Asked, Printed};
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

/// What a value says of the place a path with it leads to.
#[derive(Debug, Clone, PartialEq)]
enum Says {
    /// It names nothing guarded by itself.
    Nothing,
    /// A command prints it: one name below a folder that is spelled out, by what these files hold
    /// ([`crate::gates::printed`]), and anything elsewhere.
    Name(Vec<Printed>),
    Anything,
}

impl Says {
    fn nothing(quiet: bool) -> Says {
        match quiet {
            true => Says::Nothing,
            false => Says::Anything,
        }
    }

    /// What a text of this and `other` says, or a variable that may hold either.
    fn and(self, other: Says) -> Says {
        match (self, other) {
            (Says::Anything, _) | (_, Says::Anything) => Says::Anything,
            (Says::Nothing, says) | (says, Says::Nothing) => says,
            (Says::Name(mut files), Says::Name(more)) => {
                files.extend(more);
                Says::Name(files)
            }
        }
    }
}

/// The variables a line sets, each with what its value says.
#[derive(Debug, Clone, Default)]
pub(crate) struct LineNames {
    names: Vec<(String, Says)>,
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
    /// The line, for what its commands print. `None` where that may be anything.
    asked: Option<Rc<Asked>>,
}

/// Commands that run a function of the line by its name, with words that the line may not show as those of a call:
/// a list (`parallel f`), the lines of a file (`mapfile -C f`), what is typed (`complete -F f`), or their own.
const GIVES_WORDS: &[&str] = &[
    "parallel",
    "env_parallel",
    "sem",
    "mapfile",
    "readarray",
    "complete",
    "compgen",
    "coproc",
    "builtin",
    "noglob",
    "nocorrect",
];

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
        asked: None,
    };

    pub(crate) fn of(parsed: &Parsed) -> LineNames {
        let tools = Rc::new(targets::Retooled::of(parsed));
        let substitutes = parsed.source.contains("$(") || parsed.source.contains(['`', '|']);
        let none = LineNames {
            unseen: parsed.sets_unseen,
            asked: substitutes.then(|| Rc::new(Asked::of(parsed))),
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

    /// These for a guard to which what a command prints may be anything, also below a folder that is
    /// spelled out.
    pub(crate) fn without_printed(mut self) -> LineNames {
        self.asked = None;
        for (_, says) in &mut self.names {
            *says = Says::nothing(*says == Says::Nothing);
        }
        self
    }

    /// Whether each call of a function of the line gives it only words that name nothing guarded, and
    /// nothing else on the line runs a function with words of its own ([`GIVES_WORDS`]) or runs one the hook
    /// cannot name. The name of a function in any other command is a word like any other (`npm run build`
    /// beside `build() { … }`); a script in quotes has its calls among the line's commands, and a trap calls
    /// a function without words.
    fn calls_name_nothing(&self, parsed: &Parsed) -> bool {
        let is_function = |name: &str| parsed.functions.iter().any(|f| f.name() == name);
        let no_function = |words: &[Word]| !words.iter().any(|word| is_function(&word.text));
        let quiet = |words: &[Word]| words.iter().all(|word| self.quiet(&word.text));
        // `"$@"` in a function runs what a call gives it, another function too, with what stands behind it.
        let adds = |cmd: &SimpleCommand| {
            let words = cmd.words.split_first();
            words.is_some_and(|(program, behind)| {
                program.dynamic && is_arguments(&program.text) && !quiet(behind)
            })
        };
        let adds_words = parsed.commands.iter().any(adds);
        !self.unseen
            && parsed
                .commands
                .iter()
                .all(|cmd| match cmd.words.split_first() {
                    Some((program, _)) if program.dynamic && !is_arguments(&program.text) => false,
                    Some((program, args)) if is_function(&program.text) => {
                        (!adds_words || no_function(args)) && quiet(args)
                    }
                    Some((program, args)) if GIVES_WORDS.contains(&program.text.as_str()) => {
                        no_function(args)
                    }
                    _ => true,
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
                            line.set("_", Says::nothing(quiet));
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
                        Some((name, _)) => self.set(name, Says::Anything),
                        None => self.assign(word),
                    }
                }
            }
            // Each word in turn: `for d in app site`.
            "for" | "select" | "foreach" => {
                if let Some((name, list)) = args.split_first() {
                    let says = list.iter().map(|word| self.says(word));
                    let says = says.fold(Says::nothing(!list.is_empty()), Says::and);
                    self.set(name, says);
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
                args.iter()
                    .for_each(|word| self.set(&name(word), Says::Anything));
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
                let says = self.says(value.split('}').next().unwrap_or_default());
                self.set(name, says);
            }
        }
    }

    fn assign(&mut self, word: &str) {
        if let Some((name, value)) = word.split_once('=') {
            let says = self.says(value);
            self.set(name.trim_end_matches('+'), says);
        }
    }

    /// What a `read` sets, whose file or list the hook has seen.
    fn fill(&mut self, taken: &Taken) {
        let says = match &taken.printed {
            Some(files) if self.asked.is_some() => Says::Name(files.clone()),
            _ => Says::nothing(taken.below),
        };
        for name in &taken.names {
            self.hold(name, says.clone());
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

    fn set(&mut self, name: &str, says: Says) {
        if !is_name(name) {
            return;
        }
        self.given.push(name.to_string());
        self.hold(name, says);
    }

    /// `name` set to a value that says `says`; once it may name anything, it does.
    fn hold(&mut self, name: &str, says: Says) {
        match self.names.iter_mut().find(|(known, _)| known == name) {
            Some((_, was)) => *was = std::mem::replace(was, Says::Nothing).and(says),
            None => self.names.push((name.to_string(), says)),
        }
    }

    /// Whether the text `value` names nothing guarded: it holds no `~`, no path from the root and no
    /// dot name but `.` and `..`, and each expansion in it names nothing either.
    fn quiet(&self, value: &str) -> bool {
        self.says(value) == Says::Nothing
    }

    /// What the text `value` says: [`LineNames::quiet`], or that a command prints a part of it.
    fn says(&self, value: &str) -> Says {
        let mut spelled = String::new();
        // The same with the values the hook's own environment gives, as the folder before a part.
        let mut folder = String::new();
        let mut says = Says::Nothing;
        let mut rest = value;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, from) = rest.split_at(at);
            spelled.push_str(before);
            folder.push_str(before);
            let Some(expansion) = secretpath::expansion_at(from) else {
                return Says::Anything;
            };
            if expansion != "$" {
                let part = self.part(expansion);
                match self.is_a_name_there(&part, &folder) {
                    // What comes before it is a folder with nothing guarded in it.
                    true => spelled.clear(),
                    false => says = says.and(part),
                }
                if says == Says::Anything {
                    return says;
                }
            }
            spelled.push('_');
            folder.push_str(&self.in_the_environment(expansion));
            rest = &from[expansion.len().max(1)..];
        }
        spelled.push_str(rest);
        let spelled = spelled.trim_matches(['"', '\'']);
        let dot_name = |part: &str| part.starts_with('.') && !matches!(part, "." | "..");
        let plain = !spelled.starts_with('/')
            && !spelled.contains('~')
            && !spelled
                .split(['/', '{', ',', ' ', '(', '"', '\''])
                .any(dot_name);
        says.and(Says::nothing(plain))
    }

    /// Whether `part`, which a word has after `folder`, is there one name that a command prints below a
    /// folder the line spells out.
    fn is_a_name_there(&self, part: &Says, folder: &str) -> bool {
        let (Says::Name(files), Some(asked)) = (part, &self.asked) else {
            return false;
        };
        asked.below_a_folder(folder) && asked.holds_names(files)
    }

    /// What the hook's environment has for the variable `expansion`, where the line gives it nothing; else
    /// [`UNSET`].
    fn in_the_environment(&self, expansion: &str) -> String {
        let name = expansion.trim_start_matches('$').trim_start_matches('{');
        let name = name.trim_end_matches('}');
        let set = self.names.iter().any(|(known, _)| known == name) || self.unseen;
        let value = std::env::var(name).ok().filter(|_| !set && is_name(name));
        value
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| UNSET.to_string())
    }

    /// Whether an expansion in `text` may give anything: what a `read` takes, a variable that a file the
    /// line sources may set, a command the hook does not know.
    pub(crate) fn may_give_anything(&self, text: &str) -> bool {
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let from = &rest[at..];
            let Some(expansion) = secretpath::expansion_at(from) else {
                return true;
            };
            let name = expansion.trim_start_matches(['$', '{']);
            let name = name.trim_end_matches('}');
            let mut reads = self.taken.iter().flat_map(|taken| taken.iter());
            if reads.any(|(_, taken)| taken.names.iter().any(|read| read == name)) {
                return true;
            }
            if expansion != "$" && self.part(expansion) == Says::Anything {
                return true;
            }
            rest = &from[expansion.len().max(1)..];
        }
        false
    }

    /// Whether the expansion `spelled` (`$F`, `${F:-x}`, `$(date)`), which the hook cannot fill in,
    /// names nothing by itself.
    #[cfg(test)]
    pub(crate) fn names_nothing(&self, spelled: &str) -> bool {
        self.part(spelled) == Says::Nothing
    }

    /// What the expansion `spelled` (`$F`, `${F:-x}`, `$(date)`), which the hook cannot fill in, says.
    fn part(&self, spelled: &str) -> Says {
        if spelled.starts_with("$((") {
            return Says::Nothing;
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
            return match (source, &self.retooled, &self.asked) {
                (Some(_), ..) => Says::Nothing,
                (None, Some(line), Some(_)) => {
                    printed::printed(code, line).map_or(Says::Anything, Says::Name)
                }
                _ => Says::Anything,
            };
        }
        let inner = spelled.trim_start_matches('$');
        let inner = inner
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .unwrap_or(inner);
        // A length (`${#F}`); a name held in another (`${!F}`) may be any.
        if inner.starts_with('#') && inner.len() > 1 {
            return Says::Nothing;
        }
        let end = inner.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let (name, operator) = inner.split_at(end.unwrap_or(inner.len()));
        if name.is_empty() {
            return Says::nothing(
                matches!(inner, "?" | "$" | "#" | "!" | "-") || {
                    matches!(inner, "@" | "*") && !self.arguments
                },
            );
        }
        let says = match name.chars().all(|c| c.is_ascii_digit()) {
            true => Says::nothing(!self.arguments),
            false => match self.names.iter().find(|(known, _)| known == name) {
                Some((_, says)) => says.clone(),
                None => Says::nothing(!self.unseen && !FILLED_BY_SHELL.contains(&name)),
            },
        };
        // `${F:-value}` may be that value, `${F/x/y}` holds what it puts there; `${F%.*}` only cuts.
        match operator.is_empty() || operator.starts_with(['[', '%', '#']) {
            true => says,
            false => {
                let value = operator.trim_start_matches([':', '-', '=', '+', '?']);
                says.and(Says::nothing(self.quiet(value)))
            }
        }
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
        // What the word spells before the part, with the values the hook's own environment gives.
        let mut folder = String::new();
        let mut rest = text;
        while let Some(at) = rest.find(['$', '`']) {
            let (before, from) = rest.split_at(at);
            out.iter_mut().for_each(|done| done.push_str(before));
            folder.push_str(before);
            let expansion = secretpath::expansion_at(from)?;
            rest = &from[expansion.len().max(1)..];
            if expansion == "$" {
                out.iter_mut().for_each(|done| done.push('$'));
                continue;
            }
            let values = known(expansion).filter(|values| !values.is_empty());
            let values = match values {
                Some(values) => {
                    folder.push_str(&values[0]);
                    values
                }
                None => {
                    let part = self.part(expansion);
                    let in_each = || {
                        let mut before = out.iter().filter(|done| !done.contains(UNSET));
                        self.is_a_name_there(&part, &folder)
                            && before.all(|done| self.is_a_name_there(&part, done))
                    };
                    if part != Says::Nothing && !in_each() {
                        return None;
                    }
                    found = true;
                    folder.push_str(&self.in_the_environment(expansion));
                    vec![UNSET.to_string()]
                }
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
            // What a command prints, below what is spelled out.
            (
                "cat \"$X/out/$(node -p 1)/y\"",
                "$X/out/$(node -p 1)/y",
                Some("_/out/_/y"),
            ),
            ("V=v$(node -p 1); cat x", "$X/out/${V%.*}", Some("_/out/_")),
            ("V=$(node -p 1); cat x", "$X/.config/$V", None),
            ("V=$(node -p 1); cat x", "$V/out", None),
            ("V=$(node -p 1); V=~/x; cat x", "$X/out/$V", None),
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

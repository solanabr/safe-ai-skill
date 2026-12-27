//! What `xargs` hands the command it runs: the words it reads where the line shows them (a pipe from
//! `echo`, a here-string, a here-document), and a substitution of its input where it does not
//! (`cat list | xargs rm -rf` is read as `rm -rf $(cat list)`), put where its own `-I` or `-J` says.
//! What a finder prints is left to the finder's own reader.

use super::launchers::{WRAPPERS, XARGS_VALUES};
use super::{
    assignment_name, base_name, is_interpreter, is_reserved, skip, Pending, SimpleCommand, Word,
    SHELLS,
};

/// How many runs of one `-I` command are recorded each on its own; the rest share one.
const MAX_RUNS: usize = 16;

/// Programs whose `-I` place the secrets gate reads itself, in the parts of a request it stands in.
const REQUESTS: &[&str] = &["curl", "wget"];

/// Programs whose output the finder's reader follows into `xargs`.
const FINDERS: &[&str] = &["find", "gfind", "bfs", "fd", "fdfind"];

/// How an `xargs` hands on what it reads, from its own words.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Handing {
    /// `-I R`, `-i[R]`, `--replace[=R]`: a line goes wherever `R` stands, one run a line.
    place: Option<String>,
    /// BSD's `-J R`: all of it goes where the argument `R` stands.
    spot: Option<String>,
    /// `-0`, `-d X`: what ends an item, whose quotes and blanks are then its own.
    ends: Option<char>,
}

impl Handing {
    /// From `words`, `xargs` and its options.
    pub(super) fn of(words: &[Word]) -> Handing {
        let mut found = Handing::default();
        let mut rest = words.iter().skip(1).map(|w| w.text.as_str());
        while let Some(text) = rest.next() {
            if let Some(long) = text.strip_prefix("--") {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (long, None),
                };
                let is = |option: &str| name.len() > 1 && option.starts_with(name);
                if is("replace") {
                    found.place = Some(value.unwrap_or("{}").to_string());
                } else if is("null") {
                    found.ends = Some('\0');
                } else if is("delimiter") {
                    found.ends = value.or_else(|| rest.next()).and_then(delimiter);
                }
                continue;
            }
            let mut cluster = text.strip_prefix('-').unwrap_or_default().chars();
            while let Some(option) = cluster.next() {
                let attached = cluster.as_str();
                match option {
                    '0' => found.ends = Some('\0'),
                    'i' => {
                        let place = if attached.is_empty() { "{}" } else { attached };
                        found.place = Some(place.to_string());
                        break;
                    }
                    option if XARGS_VALUES.contains(option) => {
                        let value = match attached {
                            "" => rest.next().unwrap_or_default(),
                            attached => attached,
                        };
                        match option {
                            'I' => found.place = Some(value.to_string()),
                            'J' => found.spot = Some(value.to_string()),
                            'd' => found.ends = delimiter(value),
                            _ => {}
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        found.place = found.place.filter(|place| !place.is_empty());
        found
    }

    /// The items `xargs` takes from `text`: its words, or with `-I` its lines, without the quotes
    /// and backslashes `xargs` reads itself; with `-0` or `-d` what that character ends. A
    /// substitution or a variable left in `text` stays in one piece.
    pub(super) fn items(&self, text: &str) -> Vec<Word> {
        let chars: Vec<char> = text.chars().collect();
        let quotes = self.ends.is_none();
        let ends = |c: char| match self.ends {
            _ if c == '\0' => true,
            Some(end) => c == end,
            None if self.place.is_some() => c == '\n',
            None => c.is_whitespace(),
        };
        let mut items: Vec<String> = Vec::new();
        let mut item: Option<String> = None;
        let mut at = 0;
        while let Some(&c) = chars.get(at) {
            at += 1;
            if ends(c) {
                items.extend(item.take());
                continue;
            }
            if item.is_none() && quotes && c.is_whitespace() {
                // `-I` drops the blanks before a line.
                continue;
            }
            let item = item.get_or_insert_with(String::new);
            match c {
                '$' | '`' => {
                    let end = expansion_end(&chars, at - 1);
                    item.extend(chars.get(at - 1..end).unwrap_or_default());
                    at = end;
                }
                '\\' if quotes && at < chars.len() => {
                    item.extend(chars.get(at));
                    at += 1;
                }
                '\'' | '"' if quotes => {
                    let rest = chars.get(at..).unwrap_or_default();
                    let line = rest.iter().take_while(|&&next| next != '\n');
                    match line.clone().position(|&next| next == c) {
                        Some(length) => {
                            item.extend(rest.iter().take(length));
                            at += length + 1;
                        }
                        None => item.push(c),
                    }
                }
                c => item.push(c),
            }
        }
        items.extend(item);
        items.into_iter().map(|text| handed(&text)).collect()
    }

    /// The commands `xargs` runs: `words` with `items` after them, at `-J`'s spot, or with `-I` one
    /// run an item. `words` alone without items, or where `-I`'s place is in none of them.
    pub(super) fn runs(&self, words: &[Word], items: &[Word]) -> Vec<Vec<Word>> {
        let placed = |place: &String| words.iter().any(|w| w.text.contains(place.as_str()));
        let place = self.place.as_ref().filter(|_| !requests(words));
        let Some(place) = place.filter(|place| placed(place)) else {
            return vec![self.merged(words, items)];
        };
        if items.is_empty() {
            return vec![words.to_vec()];
        }
        let (own, shared) = items.split_at(items.len().min(MAX_RUNS));
        let mut runs: Vec<Vec<Word>> = own
            .iter()
            .map(|item| {
                let each = words.iter().enumerate();
                each.map(|(at, w)| put(words, at, w, place, item)).collect()
            })
            .collect();
        if !shared.is_empty() {
            runs.push(self.merged(words, shared));
        }
        runs
    }

    /// The command `words`, whose items the line does not show, with `{}` where its own `-I` or `-J` puts
    /// one, as every guard reads it (`xargs -I% mv % old/` as `xargs -I{} mv {} old/`). A request keeps its
    /// own place ([`REQUESTS`]).
    pub(super) fn marked(&self, words: Vec<Word>) -> Vec<Word> {
        if requests(&words) {
            return words;
        }
        let mark = |(at, word): (usize, Word)| {
            let placed = self.place.as_ref().filter(|_| at > 0);
            let spot = self
                .spot
                .as_ref()
                .filter(|spot| at > 0 && word.text == **spot);
            match placed
                .filter(|place| word.text.contains(place.as_str()))
                .or(spot)
            {
                Some(place) => Word {
                    text: word.text.replace(place.as_str(), "{}"),
                    ..word
                },
                None => word,
            }
        };
        words.into_iter().enumerate().map(mark).collect()
    }

    /// `words` with all of `items` in one command: with `-I`, each word that holds its place once for
    /// each item. A request keeps the place, with the items the line shows after it.
    pub(super) fn merged(&self, words: &[Word], items: &[Word]) -> Vec<Word> {
        if self.place.is_some() && requests(words) {
            let shown = items.iter().filter(|item| !item.dynamic);
            return words.iter().chain(shown).cloned().collect();
        }
        if let Some(place) = &self.place {
            let placed = |w: &Word| w.text.contains(place.as_str()) && !items.is_empty();
            let each = |(at, w): (usize, &Word)| match placed(w) {
                true => {
                    let put = |item| put(words, at, w, place, item);
                    items.iter().map(put).collect()
                }
                false => vec![w.clone()],
            };
            return words.iter().enumerate().flat_map(each).collect();
        }
        let spot = self.spot.as_ref();
        let at = spot.and_then(|spot| words.iter().skip(1).position(|w| w.text == *spot));
        let mut words = words.to_vec();
        match at {
            Some(at) => drop(words.splice(at + 1..at + 2, items.iter().cloned())),
            None => words.extend(items.iter().cloned()),
        }
        words
    }
}

/// Whether the command `words` is a request ([`REQUESTS`]).
fn requests(words: &[Word]) -> bool {
    let program = words.first().map(|w| base_name(&w.text));
    program.is_some_and(|p| REQUESTS.contains(&p.as_str()))
}

/// Where the program of `words` stands: past wrappers, their options and assignments.
fn program_at(words: &[Word]) -> usize {
    let before = |w: &&Word| {
        let name = base_name(&w.text);
        w.text.starts_with('-')
            || assignment_name(w).is_some()
            || WRAPPERS.iter().any(|(wrapper, ..)| *wrapper == name)
    };
    words.iter().take_while(before).count()
}

/// The word `w`, at `at` in the command `words`, with `item` where `place` stands in it. In code
/// (`sh -c 'rm {}'`) what is put there is read with the code. A program that the line does not show
/// keeps its place, which the on-chain gate reads as whatever the input holds.
fn put(words: &[Word], at: usize, w: &Word, place: &str, item: &Word) -> Word {
    if !w.text.contains(place) || (item.dynamic && at == program_at(words)) {
        return w.clone();
    }
    let program = words.first().map(|w| base_name(&w.text));
    let code = program.is_some_and(|p| SHELLS.contains(&p.as_str()) || is_interpreter(&p));
    Word {
        text: w.text.replace(place, &item.text),
        dynamic: w.dynamic || (item.dynamic && !code),
        splits: w.splits || (item.splits && !code),
        quoted: w.quoted,
        plain_parens: Word::plain_parens_in(&[w, item]),
    }
}

/// `text`, an item `xargs` read, as an argument; one with an expansion is one the hook cannot know.
fn handed(text: &str) -> Word {
    let dynamic = text.contains(['$', '`']);
    Word {
        text: text.to_string(),
        dynamic,
        splits: dynamic,
        ..Word::default()
    }
}

/// `item` as the text a program printed: a variable left in it (`echo '$D'`) is not expanded again,
/// while a substitution there stands for what the shell put in its place, and a pattern for what it
/// found before the program ran (`ls -d ~/D* | xargs chmod 000`). So does the home's variable where one
/// of the program's own words has it (`homes`, [`super::Stdin`]).
pub(super) fn as_printed(item: Word, homes: &[String]) -> Word {
    let substitutes = item.text.contains('`') || item.text.contains("$(");
    let home = has_home(&item) && homes.iter().any(|word| word.contains(&item.text));
    Word {
        dynamic: item.dynamic && (substitutes || home),
        splits: true,
        ..item
    }
}

/// What stands for all that `source` prints, which the line does not show: a substitution of it.
pub(super) fn printed_by(source: &str) -> Word {
    handed(&format!("$({source})"))
}

/// [`printed_by`] for a list the line does not show, which is noted in `lists`
/// ([`super::Parsed::lists`]).
pub(super) fn listed_by(source: &str, lists: &mut Vec<String>) -> Word {
    let list = printed_by(source);
    lists.push(list.text.clone());
    list
}

/// What a command writes to a file that an `xargs` may read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    /// The file's base name, lowercased.
    name: String,
    /// The words the line spells that it writes: `~/a` of `echo ~/a > l`.
    words: Vec<Word>,
    /// The command as a line spells it, where it lists what is on disk (`ls -d ~/D* > l`).
    lists: Option<String>,
}

impl Written {
    /// What `pending` writes to the files `targets` ([`super::written::targets`]), with `group` the
    /// commands of a compound command it ends.
    pub(super) fn of(
        targets: &[Option<String>],
        pending: &Pending,
        group: &[SimpleCommand],
    ) -> Vec<Written> {
        let given = pending.stdin.as_deref().filter(|_| pending.piped_in);
        let program = pending.words.first().map(|w| base_name(&w.text));
        let tee = program.as_deref() == Some("tee");
        let mut words = given.map_or_else(Vec::new, |stdin| stdin.prints.clone());
        words.extend(emitted(&pending.words));
        words.extend(group.iter().flat_map(|cmd| emitted(&cmd.words)));
        if copies(&pending.words) {
            let texts = pending.ahead.iter().chain(&pending.herestrings);
            let items = texts.flat_map(|text| Handing::default().items(&text.text));
            words.extend(items.take(MAX_RUNS));
        }
        let own = spelled(&pending.words).filter(|_| group.is_empty() && !tee);
        let line = match (given.map(|stdin| stdin.line.clone()), own) {
            (Some(before), Some(own)) => before.map(|before| format!("{before} | {own}")),
            (Some(before), None) => before.filter(|_| tee),
            (None, own) => own,
        };
        let lists = line.filter(|line| {
            let first = base_name(line.split_whitespace().next().unwrap_or_default());
            FINDERS.contains(&first.as_str()) || matches!(first.as_str(), "ls" | "gls")
        });
        if words.is_empty() && lists.is_none() {
            return Vec::new();
        }
        let names = targets.iter().flatten().cloned();
        let written = |name| Written {
            name,
            words: words.clone(),
            lists: lists.clone(),
        };
        names.map(written).collect()
    }
}

/// What the line wrote to the files that `source` names (`cat l`), as `xargs` reads it back from them:
/// the words it spelled, and a substitution of a command that lists the rest, noted in `lists`.
pub(super) fn read_back(files: &[Written], source: &str, lists: &mut Vec<String>) -> Vec<Word> {
    let ends = |c: char| c.is_whitespace() || "'\"/()<|".contains(c);
    let named: Vec<String> = source.split(ends).map(str::to_lowercase).collect();
    let mut items = Vec::new();
    for file in files.iter().filter(|file| named.contains(&file.name)) {
        items.extend(file.words.iter().cloned());
        items.extend(file.lists.as_ref().map(|line| listed_by(line, lists)));
    }
    items
}

/// The words the command `words` prints that the line spells, for one that prints its words (`echo
/// ~/a`, `printf '%s\n' a`): not its options or format, nor one with a variable but the home's.
pub(super) fn emitted(words: &[Word]) -> Vec<Word> {
    let program = words.first().map(|w| base_name(&w.text));
    if !program.is_some_and(|p| super::output::EMITTERS.contains(&p.as_str())) {
        return Vec::new();
    }
    let home = |text: &str| {
        let rest = text.strip_prefix("$HOME").or(text.strip_prefix("${HOME}"));
        rest.is_some_and(|rest| !rest.contains(['$', '`']))
    };
    let spelled = words.iter().skip(1).filter(|w| {
        !w.text.starts_with('-') && !w.text.contains('%') && (!w.dynamic || home(&w.text))
    });
    spelled.take(MAX_RUNS).cloned().collect()
}

/// Whether `word` starts with the home, or has it later, by its variable.
pub(super) fn has_home(word: &Word) -> bool {
    word.dynamic && (word.text.contains("$HOME") || word.text.contains("${HOME}"))
}

/// `-d`'s value as the character it is.
fn delimiter(value: &str) -> Option<char> {
    match value {
        "\\0" => Some('\0'),
        "\\t" => Some('\t'),
        value if value.starts_with('\\') => Some('\n'),
        value => value.chars().next(),
    }
}

/// The end of the substitution, the `${…}` or the lone character at `at`, a `$` or a backquote.
fn expansion_end(chars: &[char], at: usize) -> usize {
    let closing = |close: char, from: usize| {
        let rest = chars.get(from..).unwrap_or_default();
        rest.iter().position(|&c| c == close).map(|p| from + p + 1)
    };
    let end = match (chars.get(at), chars.get(at + 1)) {
        (Some('`'), _) => closing('`', at + 1),
        (_, Some('(')) => skip::code_end(chars, at + 2).map(|end| end + 1),
        (_, Some('{')) => closing('}', at + 2),
        _ => None,
    };
    end.unwrap_or(at + 1).min(chars.len())
}

/// Whether the commands `from` that write a pipe start with a finder.
pub(super) fn found(from: &str) -> bool {
    let first = from.split_whitespace().next().unwrap_or_default();
    FINDERS.contains(&base_name(first).as_str())
}

/// The simple command of `words` as a line spells it, for a substitution of what it prints; `None`
/// for one that is part of a compound command, or that holds an expansion and a quote.
pub(super) fn spelled(words: &[Word]) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./,:@%+=~*?[]{}".contains(c);
    let mut out: Vec<String> = Vec::new();
    for word in words {
        if is_reserved(word) || assignment_name(word).is_some() {
            return None;
        }
        out.push(match word.text.as_str() {
            text if !word.quoted && !word.dynamic && text.chars().all(plain) => text.to_string(),
            text if word.dynamic && text.contains(['"', '\\']) => return None,
            text if word.dynamic => format!("\"{text}\""),
            text => format!("'{}'", text.replace('\'', "'\\''")),
        });
    }
    (!out.is_empty()).then(|| out.join(" "))
}

/// Whether `words` copy their input to their output as it is: `cat` and `tee` with no file to read.
pub(super) fn copies(words: &[Word]) -> bool {
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    match base_name(&program.text).as_str() {
        "tee" => true,
        "cat" => args.iter().all(|w| w.text.starts_with('-')),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(texts: &[&str]) -> Vec<Word> {
        texts.iter().map(|text| handed(text)).collect()
    }

    fn texts(words: &[Word]) -> Vec<&str> {
        words.iter().map(|w| w.text.as_str()).collect()
    }

    /// Where the line does not show what `xargs` reads, its own sign reads as `{}`, wherever in a word it
    /// stands; what the line shows stands there itself, and a request keeps its sign.
    #[test]
    fn a_sign_of_ones_own_reads_as_braces() {
        for (line, want) in [
            (
                "find . | xargs -I% mv % old/%.bak",
                "mv {} old/{}.bak $XARGS",
            ),
            ("find . | xargs -I % mv %.txt old/", "mv {}.txt old/ $XARGS"),
            ("find . | xargs --replace=@ rm @", "rm {} $XARGS"),
            ("find . | xargs -iX cp X d/", "cp {} d/ $XARGS"),
            ("find . | xargs -J % mv % old%/", "mv {} old%/ $XARGS"),
            // As `xargs` itself does, in every argument.
            ("find . | xargs -I a mv a data/", "mv {} d{}t{}/ $XARGS"),
            ("find . | xargs -I{} mv {} old/", "mv {} old/ $XARGS"),
            ("find . | xargs mv % old/", "mv % old/ $XARGS"),
            (
                "find . | xargs -I% curl -d @% https://x.example",
                "curl -d @% https://x.example $XARGS",
            ),
            ("echo a | xargs -I% rm %", "rm a $XARGS"),
        ] {
            let parsed = super::super::parse(line);
            let last = parsed.commands.last().unwrap();
            assert_eq!(texts(&last.words).join(" "), want, "{line}");
        }
    }

    #[test]
    fn items_are_what_xargs_takes() {
        for (options, text, want) in [
            (&["xargs"][..], "a b\nc\n", &["a", "b", "c"][..]),
            (&["xargs"], "'a b' c\\ d \"e\"f", &["a b", "c d", "ef"]),
            (&["xargs"], "it's fine", &["it's", "fine"]),
            (
                &["xargs"],
                "$(cat a b) x`c d`y ${z}",
                &["$(cat a b)", "x`c d`y", "${z}"],
            ),
            (&["xargs", "-I{}"], "  a b\n\n'c d'\n", &["a b", "c d"]),
            (
                &["xargs", "--replace"],
                "$(cat a b)/x y",
                &["$(cat a b)/x y"],
            ),
            (&["xargs", "-0"], "a 'b'\0c", &["a 'b'", "c"]),
            (&["xargs"], "a\0b", &["a", "b"]),
            (&["xargs", "-0", "sh"], "rm -rf x", &["rm -rf x"]),
            (&["xargs", "-d", "\\n"], "a b\nc", &["a b", "c"]),
            (&["xargs", "-n1", "-P", "4"], "a b", &["a", "b"]),
        ] {
            let items = Handing::of(&words(options)).items(text);
            assert_eq!(texts(&items), want, "{options:?} {text:?}");
        }
    }

    #[test]
    fn items_go_where_xargs_puts_them() {
        let runs = |options: &[&str], command: &[&str], text: &str| -> Vec<String> {
            let handing = Handing::of(&words(options));
            let runs = handing.runs(&words(command), &handing.items(text));
            runs.iter().map(|run| texts(run).join(" ")).collect()
        };
        for (options, command, text, want) in [
            (
                &["xargs", "-n1"][..],
                &["rm", "-f"][..],
                "a b",
                &["rm -f a b"][..],
            ),
            (
                &["xargs", "-I{}"],
                &["cp", "{}", "o/{}"],
                "a\nb",
                &["cp a o/a", "cp b o/b"],
            ),
            (&["xargs", "-I", "%"], &["rm", "%/x"], "a b", &["rm a b/x"]),
            (&["xargs", "-I{}"], &["echo", "hi"], "a", &["echo hi"]),
            (&["xargs", "-i"], &["rm", "{}"], "a", &["rm a"]),
            (
                &["xargs", "-J", "%"],
                &["mv", "%", "o"],
                "a b",
                &["mv a b o"],
            ),
            (&["xargs", "-0I", "R"], &["rm", "R"], "a b", &["rm a b"]),
            (&["xargs"], &["rm"], "", &["rm"]),
            (&["xargs", "-I@"], &["@", "x"], "a", &["a x"]),
            (
                &["xargs", "-I@"],
                &["sudo", "@", "@/x"],
                "$(cat f)",
                &["sudo @ $(cat f)/x"],
            ),
            (
                &["xargs", "-I{}"],
                &["curl", "-d", "{}", "u"],
                "a\n$(cat b)",
                &["curl -d {} u a"],
            ),
        ] {
            assert_eq!(
                runs(options, command, text),
                want,
                "{options:?} {command:?}"
            );
        }
        let many: Vec<String> = (0..20).map(|i| format!("f{i}")).collect();
        let run = runs(&["xargs", "-I{}"], &["rm", "{}"], &many.join("\n"));
        assert_eq!(run.len(), MAX_RUNS + 1);
        assert_eq!(run.last().unwrap(), "rm f16 f17 f18 f19");
    }

    #[test]
    fn a_pipes_writer_is_spelled_for_a_substitution() {
        let quoted = |text: &str| Word {
            quoted: true,
            ..Word::spelled(text)
        };
        let list = [Word::spelled("git"), quoted("ls-files"), quoted("*.o a'b")];
        assert_eq!(
            spelled(&list).as_deref(),
            Some("git 'ls-files' '*.o a'\\''b'")
        );
        let read = [Word::spelled("cat"), quoted("$F")];
        assert_eq!(spelled(&read).as_deref(), Some("cat \"$F\""));
        assert_eq!(spelled(&words(&["done"])), None);
        assert_eq!(spelled(&[]), None);
        assert!(found(" find . -name x") && !found(" cat find"));
    }
}

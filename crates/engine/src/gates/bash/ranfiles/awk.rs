//! What an awk program starts, and the files it writes: `system("…")`, a command it reads (`"…" | getline`), one
//! it prints to (`print … | "…"`), the lines it prints to a shell, and `print … > "file"`. Its patterns are
//! told from its strings by the reader the path scan has ([`creddump::blank_patterns`]).

use std::collections::BTreeMap;
use std::ops::Range;

use super::programs::{LineParts, Piece, Start};
use crate::context::shell::{base_name, SimpleCommand};
use crate::gates::creddump;

/// The awk dialects.
pub(super) const AWKS: &[&str] = &["awk", "gawk", "mawk", "nawk"];

/// Most starts read from one program.
const MOST_STARTS: usize = 64;

/// How deep a variable's value is followed through others.
const MOST_DEPTH: usize = 4;

/// Longest value that is put together.
const MOST_VALUE_PIECES: usize = 64;

/// Where an awk command has its program.
pub(super) enum Program {
    /// In the word at this place, with what the line gives its variables (`-v d="$HOME/x"`) as a line of awk.
    Word(usize, String),
    /// In the file that the word at this place names.
    File(usize),
}

/// The program that `cmd` runs, where it is an awk.
pub(super) fn program_of(cmd: &SimpleCommand) -> Option<Program> {
    if !AWKS.contains(&cmd.program().as_str()) {
        return None;
    }
    let mut given = String::new();
    let mut give = |text: &str| {
        let Some((name, value)) = text.split_once('=').filter(|(name, _)| is_name(name)) else {
            return;
        };
        // A variable of the shell is one on the line that is started, too; what a command prints is not known.
        if !(value.contains(['`', '\n']) || value.contains("$(")) {
            let value = value.replace('\\', "\\\\").replace('"', "\\\"");
            given.push_str(&format!("BEGIN {{ {name} = \"{value}\" }}\n"));
        }
    };
    let text = |at: usize| cmd.words.get(at).map(|word| word.text.as_str());
    let mut at = 1;
    let program = loop {
        match text(at)? {
            "-v" | "--assign" => {
                give(text(at + 1)?);
                at += 2;
            }
            "-f" | "--file" | "-E" | "--exec" => return Some(Program::File(at + 1)),
            "-e" | "--source" => break at + 1,
            "-F" | "--field-separator" | "-i" | "--include" | "-l" | "--load" | "-W" => at += 2,
            "--" => break at + 1,
            option if option.starts_with("-v") => {
                give(&option[2..]);
                at += 1;
            }
            option if option.starts_with('-') && option.len() > 1 => at += 1,
            _ => break at,
        }
    };
    let operands = cmd.words.iter().skip(program + 1);
    operands.for_each(|word| give(&word.text));
    text(program).map(|_| Program::Word(program, given))
}

fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    /// A string, and whether an escape in it is more than the character after it.
    Text(String, bool),
    Name(&'a str),
    Number(&'a str),
    Op(&'a str),
    /// A `;`, a brace or the end of a line that does not go on.
    End,
}

/// The program starts of awk code `code` ([`Start`]).
pub(super) fn starts(code: &str) -> Vec<Start> {
    let read = creddump::blank_patterns(code, "awk", false);
    let tokens = tokens(&read);
    let values = values(&tokens);
    let awk = Awk { tokens, values };
    let mut out = Vec::new();
    for index in 0..awk.tokens.len() {
        if out.len() >= MOST_STARTS {
            break;
        }
        awk.start_at(index, &mut out);
    }
    out
}

struct Awk<'a> {
    /// The tokens, with where each starts in the code.
    tokens: Vec<(usize, Token<'a>)>,
    /// Where the value of each variable stands that the code gives one once.
    values: BTreeMap<&'a str, Range<usize>>,
}

impl Awk<'_> {
    fn is(&self, index: usize, op: &str) -> bool {
        matches!(self.tokens.get(index), Some((_, Token::Op(other))) if *other == op)
    }

    fn name(&self, index: usize) -> Option<&str> {
        match self.tokens.get(index) {
            Some((_, Token::Name(name))) => Some(name),
            _ => None,
        }
    }

    /// Adds what the token at `index` starts, or writes, to `out`.
    fn start_at(&self, index: usize, out: &mut Vec<Start>) {
        let at = self.tokens[index].0;
        let line = |parts: Vec<Piece>| {
            let parts = LineParts::new(vec![parts], true, false, at);
            Start::of(at..at + 1, Some(parts))
        };
        if self.name(index) == Some("system") && self.is(index + 1, "(") {
            let end = self.closed(index + 1);
            out.extend(self.value(index + 2..end, 0).map(line));
            return;
        }
        if self.is(index, "|") || self.is(index, "|&") {
            // `"date" | getline now`
            if self.name(index + 1) == Some("getline") {
                let command = self.value(self.operand_before(index)..index, 0);
                out.extend(command.map(line));
                return;
            }
            let Some(command) = self.value(index + 1..self.operand_end(index + 1), 0) else {
                return;
            };
            // What a shell is given to read are the lines it runs: `print "rm " $1 | "sh"`.
            let printed = self.printed_before(index).filter(|_| reads_lines(&command));
            out.push(line(printed.unwrap_or(command)));
            return;
        }
        if (self.is(index, ">") || self.is(index, ">>")) && self.printed_before(index).is_some() {
            let Some(file) = self.value(index + 1..self.operand_end(index + 1), 0) else {
                return;
            };
            let mut words = vec![vec![Piece::Text("tee".to_string())]];
            if self.is(index, ">>") {
                words.push(vec![Piece::Text("-a".to_string())]);
            }
            words.push(file);
            let parts = LineParts::new(words, false, false, at);
            out.push(Start::file_write(at..at + 1, parts, "", false));
        }
    }

    /// The token that closes the bracket at `open`, or the end.
    fn closed(&self, open: usize) -> usize {
        let mut depth = 0usize;
        for (index, (_, token)) in self.tokens.iter().enumerate().skip(open) {
            match token {
                Token::Op("(" | "[") => depth += 1,
                Token::Op(")" | "]") => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return index;
                    }
                }
                _ => {}
            }
        }
        self.tokens.len()
    }

    /// Where the operand that starts at `from` ends: at the end of its statement, the bracket around it, or
    /// another pipe.
    fn operand_end(&self, from: usize) -> usize {
        let mut index = from;
        while let Some((_, token)) = self.tokens.get(index) {
            match token {
                Token::Op("(" | "[") => index = self.closed(index),
                Token::End | Token::Op(")" | "]" | "|" | "|&" | "&&" | "||" | ",") => break,
                _ => {}
            }
            index += 1;
        }
        index.min(self.tokens.len())
    }

    /// Where the operand that ends before `end` starts: after an operator that binds less than the strings next
    /// to each other in it, a keyword or the bracket around it.
    fn operand_before(&self, end: usize) -> usize {
        const WORDS: &[&str] = &["do", "else", "exit", "if", "in", "return", "while"];
        let mut depth = 0usize;
        for index in (0..end).rev() {
            match &self.tokens[index].1 {
                Token::Op(")" | "]") => depth += 1,
                Token::Op("(" | "[") if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                Token::Name(name) if !WORDS.contains(name) => {}
                Token::Text(..) | Token::Number(_) | Token::Op("$") => {}
                _ => return index + 1,
            }
        }
        0
    }

    /// What the `print` or `printf` prints that the token at `end` sends on; None where none is.
    fn printed_before(&self, end: usize) -> Option<Vec<Piece>> {
        let mut depth = 0usize;
        for index in (0..end).rev() {
            match &self.tokens[index].1 {
                Token::Op(")" | "]") => depth += 1,
                Token::Op("(" | "[") => depth = depth.checked_sub(1)?,
                Token::End => return None,
                Token::Name("print") if depth == 0 => {
                    let mut out = Vec::new();
                    for part in self.arguments(index + 1..end) {
                        if !out.is_empty() {
                            out.push(Piece::Text(" ".to_string()));
                        }
                        out.extend(self.value(part, 0).unwrap_or_else(|| vec![Piece::Unknown]));
                    }
                    return Some(out);
                }
                Token::Name("printf") if depth == 0 => {
                    let made = self.formatted(self.arguments(index + 1..end), 0);
                    return Some(made.unwrap_or_else(|| vec![Piece::Unknown]));
                }
                _ => {}
            }
        }
        None
    }

    /// The arguments in `range`, split at its own commas, without the brackets around all of them.
    fn arguments(&self, range: Range<usize>) -> Vec<Range<usize>> {
        let all = self.is(range.start, "(") && self.closed(range.start) + 1 == range.end;
        let range = if all {
            range.start + 1..range.end - 1
        } else {
            range
        };
        let mut out = Vec::new();
        let (mut from, mut index) = (range.start, range.start);
        while index < range.end {
            if self.is(index, "(") || self.is(index, "[") {
                index = self.closed(index);
            } else if self.is(index, ",") {
                out.push(from..index);
                from = index + 1;
            }
            index += 1;
        }
        if from < range.end {
            out.push(from..range.end);
        }
        out
    }

    /// The value the tokens in `range` make: strings next to each other, variables the code gives one, the
    /// home of the environment. None for no tokens.
    fn value(&self, range: Range<usize>, depth: usize) -> Option<Vec<Piece>> {
        if range.is_empty() || depth > MOST_DEPTH {
            return None;
        }
        let end = range.end.min(self.tokens.len());
        let mut out: Vec<Piece> = Vec::new();
        let mut index = range.start;
        while index < end {
            if out.len() >= MOST_VALUE_PIECES {
                return Some(vec![Piece::Unknown]);
            }
            match &self.tokens[index].1 {
                Token::Text(text, false) => out.push(Piece::Text(text.clone())),
                Token::Text(text, true) => out.push(Piece::Loose(text.clone())),
                Token::Number(text) => out.push(Piece::Text(text.to_string())),
                Token::Name("ENVIRON") if self.is(index + 1, "[") => {
                    let close = self.closed(index + 1);
                    let home = matches!(self.tokens.get(index + 2), Some((_, Token::Text(name, _))) if name == "HOME");
                    out.push(if home { Piece::Home } else { Piece::Unknown });
                    index = close;
                }
                Token::Name(name) if self.is(index + 1, "(") => {
                    let close = self.closed(index + 1);
                    let made = (*name == "sprintf")
                        .then(|| self.formatted(self.arguments(index + 2..close), depth + 1));
                    out.extend(made.flatten().unwrap_or_else(|| vec![Piece::Unknown]));
                    index = close;
                }
                Token::Name(name) => {
                    let given = self.values.get(name);
                    let given = given.and_then(|given| self.value(given.clone(), depth + 1));
                    out.extend(given.unwrap_or_else(|| vec![Piece::Unknown]));
                    if self.is(index + 1, "[") {
                        index = self.closed(index + 1);
                    }
                }
                Token::Op("(") => {
                    let close = self.closed(index);
                    out.extend(self.value(index + 1..close, depth + 1)?);
                    index = close;
                }
                Token::Op("$") => {
                    out.push(Piece::Unknown);
                    index += 1;
                    if self.is(index, "(") {
                        index = self.closed(index);
                    }
                }
                _ => return Some(vec![Piece::Unknown]),
            }
            index += 1;
        }
        Some(out)
    }

    /// What `printf` makes of `arguments`: each `%s` or `%d` of the text is the next one.
    fn formatted(&self, arguments: Vec<Range<usize>>, depth: usize) -> Option<Vec<Piece>> {
        let mut arguments = arguments.into_iter();
        let format = self.value(arguments.next()?, depth)?;
        let text = match format.as_slice() {
            [Piece::Text(text) | Piece::Loose(text)] => text,
            _ => return None,
        };
        let mut out = Vec::new();
        let mut rest = text.as_str();
        while let Some((before, after)) = rest.split_once('%') {
            out.push(Piece::Text(before.to_string()));
            if let Some(after) = after.strip_prefix('%') {
                out.push(Piece::Text("%".to_string()));
                rest = after;
                continue;
            }
            let end = after.find(|c: char| c.is_ascii_alphabetic())?;
            let given = arguments
                .next()
                .and_then(|range| self.value(range, depth + 1));
            out.extend(given.unwrap_or_else(|| vec![Piece::Unknown]));
            rest = &after[end + 1..];
        }
        out.push(Piece::Text(rest.trim_end_matches('\n').to_string()));
        Some(out)
    }
}

/// Whether a command is a shell that reads what it runs from its input: `sh`, `/bin/bash`, `bash -s`.
fn reads_lines(command: &[Piece]) -> bool {
    let [Piece::Text(text)] = command else {
        return false;
    };
    let mut words = text.split_whitespace();
    let shell = words.next().map(base_name);
    shell.is_some_and(|shell| ["sh", "bash", "zsh", "dash", "ksh", "ash"].contains(&shell.as_str()))
        && words.all(|word| word.starts_with('-') && !word.contains('c'))
}

/// The variables the code gives a value once, and in no other way, each with where the value stands.
fn values<'a>(tokens: &[(usize, Token<'a>)]) -> BTreeMap<&'a str, Range<usize>> {
    let mut found: BTreeMap<&str, Option<Range<usize>>> = BTreeMap::new();
    let op = |index: usize| match tokens.get(index) {
        Some((_, Token::Op(op))) => *op,
        _ => "",
    };
    for (index, (_, token)) in tokens.iter().enumerate() {
        let Token::Name(name) = token else {
            continue;
        };
        let last = index.checked_sub(1).map(|last| &tokens[last].1);
        // `getline line`, `for (k in seen)`, `split($0, parts)`, `i++`, `n += 1`
        let read = matches!(last, Some(Token::Name("getline")))
            || matches!(tokens.get(index + 1), Some((_, Token::Name("in"))));
        let changed = matches!(
            op(index + 1),
            "++" | "--" | "+=" | "-=" | "*=" | "/=" | "%=" | "^="
        ) || matches!(last, Some(Token::Op("++" | "--")));
        // `split($0, parts)`, `gsub(/a/, "b", text)`
        let taken = matches!(last, Some(Token::Op(","))) && matches!(op(index + 1), ")" | ",") && {
            let mut depth = 0usize;
            let open = (0..index).rev().find(|&at| match op(at) {
                ")" => {
                    depth += 1;
                    false
                }
                "(" if depth == 0 => true,
                "(" => {
                    depth -= 1;
                    false
                }
                _ => false,
            });
            let called = open
                .and_then(|open| tokens.get(open.checked_sub(1)?))
                .map(|(_, token)| token);
            matches!(
                called,
                Some(Token::Name("split" | "sub" | "gsub" | "match" | "patsplit"))
            )
        };
        if op(index + 1) == "=" {
            let mut depth = 0usize;
            let ends = tokens.iter().skip(index + 2).position(|(_, token)| {
                match token {
                    Token::Op("(" | "[") => depth += 1,
                    Token::Op(")" | "]") if depth > 0 => depth -= 1,
                    Token::Op(")" | "]" | ",") => return depth == 0,
                    Token::End => return true,
                    _ => {}
                }
                false
            });
            let end = ends.map_or(tokens.len(), |end| index + 2 + end);
            let once = !found.contains_key(name);
            found.insert(name, once.then_some(index + 2..end));
        } else if read || changed || taken {
            found.insert(name, None);
        }
    }
    let known = found.into_iter();
    known
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
}

/// The tokens of awk code whose patterns are blanked, each with where it starts.
fn tokens(code: &str) -> Vec<(usize, Token<'_>)> {
    const OPS: &[&str] = &[
        "|&", "||", "&&", ">>", "==", "<=", ">=", "!=", "!~", "++", "--", "+=", "-=", "*=", "/=",
        "%=", "^=",
    ];
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out: Vec<(usize, Token)> = Vec::new();
    let mut at = 0;
    while let Some(c) = code[at..].chars().next() {
        let rest = &code[at..];
        let mut end = at + c.len_utf8();
        match c {
            '#' => end = at + rest.find('\n').unwrap_or(rest.len()),
            '"' => {
                let (text, escaped, len) = string(rest);
                out.push((at, Token::Text(text, escaped)));
                end = at + len;
            }
            '\\' if rest.starts_with("\\\n") => end = at + 2,
            '\n' => {
                let on = matches!(out.last(), Some((_, Token::Op("," | "&&" | "||"))));
                if !on {
                    out.push((at, Token::End));
                }
            }
            ';' | '{' | '}' => out.push((at, Token::End)),
            _ if c.is_whitespace() => {}
            _ if part(c) => {
                end = at + rest.find(|c| !part(c)).unwrap_or(rest.len());
                let word = &code[at..end];
                out.push(match c.is_ascii_digit() {
                    true => (at, Token::Number(word)),
                    false => (at, Token::Name(word)),
                });
            }
            _ => {
                let op = OPS.iter().find(|op| rest.starts_with(**op));
                end = op.map_or(end, |op| at + op.len());
                out.push((at, Token::Op(&code[at..end])));
            }
        }
        at = end;
    }
    out
}

/// The string that starts `text`, whether an escape in it stands for another character than its own, and its
/// length with the quotes.
fn string(text: &str) -> (String, bool, usize) {
    let (mut out, mut escaped) = (String::new(), false);
    let mut chars = text.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return (out, escaped, at + 1),
            '\n' => return (out, escaped, at),
            '\\' => match chars.next() {
                Some((_, 'n')) => {
                    out.push('\n');
                    escaped = true;
                }
                Some((_, 't')) => {
                    out.push('\t');
                    escaped = true;
                }
                Some((_, '\n')) | None => {}
                Some((_, c)) => out.push(c),
            },
            c => out.push(c),
        }
    }
    (out, escaped, text.len())
}

#[cfg(test)]
mod tests {
    use super::{program_of, starts, Program};
    use crate::context::shell;

    fn lines(code: &str) -> Vec<String> {
        starts(code)
            .into_iter()
            .filter_map(|start| {
                let known = start.known.map(|known| known.line);
                known.or(start.launched)
            })
            .collect()
    }

    #[test]
    fn what_a_program_starts() {
        for (code, want) in [
            ("BEGIN { system(\"rm -rf ~/x\") }", vec!["rm -rf ~/x"]),
            (
                "BEGIN { \"date +%s\" | getline now; print now }",
                vec!["date +%s"],
            ),
            (
                "{ while ((\"ls \" \"-l\") | getline line) print line }",
                vec!["ls -l"],
            ),
            (
                "{ cmd = \"cat a b\"; while (cmd | getline l > 0) n++; close(cmd) }",
                vec!["cat a b"],
            ),
            (
                "{ print $2 | \"sort -n\" }\nEND { print \"x\" |& \"cat\" }",
                vec!["sort -n", "cat"],
            ),
            ("{ print \"rm -rf\", \"~/x\" | \"sh\" }", vec!["rm -rf ~/x"]),
            (
                "{ printf \"rm %s\\n\", \"~/x\" | \"/bin/bash -s\" }",
                vec!["rm ~/x"],
            ),
            (
                "{ printf(\"rm %d %s\", 5, \"a\") | \"sh\" }",
                vec!["rm 5 a"],
            ),
            (
                "BEGIN { system(\"rm -rf \" ENVIRON[\"HOME\"] \"/x\") }",
                vec!["rm -rf ~/x"],
            ),
            (
                "BEGIN { d = \"~/x\"\n c = sprintf(\"rm %s\", d); system(c) }",
                vec!["rm ~/x"],
            ),
            (
                "{ print > \"out.txt\"; print \"a\" >> \"b.txt\" }",
                vec!["tee out.txt", "tee -a b.txt"],
            ),
            // A quote in a pattern or a comment opens no string.
            (
                "/\"/ { system(\"ls\") } # it's \"x\n$1 ~ /a\"b/ { system(\"id\") }",
                vec!["ls", "id"],
            ),
        ] {
            assert_eq!(lines(code), want, "{code}");
        }
        for code in [
            "{ print $1, \"rm -rf ~\" }",
            "/system(\"ls\")/ { print }",
            "{ print \"system(\\\"ls\\\")\" }",
            "# system(\"rm -rf ~\")\n{ print }",
            "$1 > 5 { n++ } END { print n || 0, (a > b) }",
        ] {
            assert!(lines(code).is_empty(), "{code}: {:?}", lines(code));
        }
    }

    #[test]
    fn a_part_that_is_computed_is_not_known() {
        for code in [
            "{ system(\"rm \" $1) }",
            "{ system(\"rm \" $(NF - 1)) }",
            "{ x = \"a\"; x = $2; system(\"rm \" x) }",
            "{ getline x; system(\"rm \" x) }",
            "{ system(\"rm \" tolower(\"A\")) }",
            "{ system($1 ? \"rm a\" : \"rm b\") }",
        ] {
            let found = starts(code);
            assert_eq!(found.len(), 1, "{code}");
            assert!(found[0].known.is_none(), "{code}");
        }
    }

    #[test]
    fn where_the_line_has_the_program() {
        let of = |line: &str| {
            let parsed = shell::parse(line);
            let found = parsed
                .commands
                .iter()
                .find_map(|cmd| Some((cmd, program_of(cmd)?)));
            match found {
                Some((cmd, Program::Word(at, given))) => format!("{given}{}", cmd.words[at].text),
                Some((cmd, Program::File(at))) => format!("file {}", cmd.words[at].text),
                None => "none".to_string(),
            }
        };
        for (line, want) in [
            ("awk '{ print }' a.txt", "{ print }"),
            (
                "gawk -F: -v OFS=, '{ print }'",
                "BEGIN { OFS = \",\" }\n{ print }",
            ),
            (
                "awk -F ':' -vd=~/x -- 'P' n=1 a",
                "BEGIN { d = \"~/x\" }\nBEGIN { n = \"1\" }\nP",
            ),
            (
                "awk -v d=\"$HOME/x\" -v e=\"$(date)\" 'P'",
                "BEGIN { d = \"$HOME/x\" }\nP",
            ),
            ("awk -f a.awk b", "file a.awk"),
            ("sed p", "none"),
        ] {
            assert_eq!(of(line), want, "{line}");
        }
    }
}

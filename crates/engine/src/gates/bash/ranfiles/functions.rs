//! The functions of a shell script's own: each call is read as the lines it runs, with the call's words in
//! place of `$1`, `$@` and the like, past each `shift`.

use super::source::is_name;
use super::{starts_a_command, words_of};

/// Most functions of a shell script's own that are read, and most lines of one.
const MOST_FUNCTIONS: usize = 64;

/// Most lines that the calls on one line are read as.
const MOST_LINES: usize = 512;

/// How deep a function that calls another is followed.
const MOST_DEPTH: usize = 3;

/// Most readings of a line whose `shift`s may or may not have run.
const MOST_READINGS: usize = 8;

/// A function of a script: its name and the lines of its body, each with its place in the script.
pub(super) struct Function {
    name: String,
    pub(super) body: Vec<(usize, String)>,
}

/// The functions the logical `lines` of a shell script define: `run() { …; }`, `function run {`, `run() ( … )`,
/// on one line or on more; and the lines without them.
pub(super) fn own_functions(lines: &[(usize, String)]) -> (Vec<Function>, Vec<(usize, String)>) {
    let (mut out, mut others) = (Vec::new(), Vec::new());
    let mut lines = lines
        .iter()
        .map(|(at, line)| (*at, line.as_str()))
        .peekable();
    while let Some((number, line)) = lines.next() {
        // Several may stand on a line, and other commands: `D=x; inner() { …; }; outer() { …; }; outer x`.
        let mut rest = line;
        let mut left = String::new();
        while !rest.is_empty() {
            let after = defined(rest).filter(|_| out.len() < MOST_FUNCTIONS);
            let open = after.and_then(|(name, after)| {
                let next = |line: &str| line.starts_with(['{', '(']);
                let open = match after.is_empty() {
                    true => lines.next_if(|(_, line)| next(line)).map(|(_, line)| line),
                    false => Some(after).filter(|after| next(after)),
                };
                Some((name, open?))
            });
            let Some((name, open)) = open else {
                let end = statement_end(rest);
                left.push_str(&rest[..end]);
                rest = &rest[end..];
                continue;
            };
            let mut body = Vec::new();
            let end = closing(open);
            let inner = end.map_or(&open[1..], |end| &open[1..end]).trim();
            if !inner.trim_end_matches(';').is_empty() {
                let inner = inner.trim_end_matches(';').trim_end();
                body.push((number, inner.to_string()));
            }
            if end.is_none() {
                let close = if open.starts_with('{') { '}' } else { ')' };
                while let Some((at, line)) = lines.next_if(|(_, line)| !line.starts_with(close)) {
                    if body.len() < MOST_FUNCTIONS {
                        body.push((at, line.to_string()));
                    }
                }
                lines.next();
            }
            out.push(Function {
                name: name.to_string(),
                body,
            });
            rest = end.map_or("", |end| &open[end + 1..]);
            rest = rest.trim_start_matches([' ', ';', '&']);
        }
        if !left.trim().is_empty() {
            others.push((number, left));
        }
    }
    (out, others)
}

/// Where the first statement of `line` ends, with the `;` and the blanks after it.
fn statement_end(line: &str) -> usize {
    let mut quote = None::<char>;
    let end = line.char_indices().find(|(_, c)| match quote {
        Some(q) => {
            quote = (*c != q).then_some(q);
            false
        }
        None => {
            quote = matches!(c, '"' | '\'').then_some(*c);
            *c == ';'
        }
    });
    end.map_or(line.len(), |(at, _)| {
        line.len() - line[at..].trim_start_matches([';', ' ']).len()
    })
}

/// The name of the function that `line` defines, and what follows it.
fn defined(line: &str) -> Option<(&str, &str)> {
    let named = line.strip_prefix("function ").map(str::trim_start);
    let head = named.unwrap_or(line);
    let end = head.find(|c: char| !(c.is_ascii_alphanumeric() || "_-".contains(c)));
    let (name, rest) = head.split_at(end.unwrap_or(head.len()));
    let rest = rest.trim_start();
    let after = rest
        .strip_prefix('(')
        .and_then(|r| r.trim_start().strip_prefix(')'));
    let after = after.or(named.map(|_| rest)).map(str::trim_start)?;
    (!name.is_empty()).then_some((name, after))
}

/// Where the bracket that starts `text` closes, on the same line: outside quotes, past others of its kind.
pub(super) fn closing(text: &str) -> Option<usize> {
    let (open, close) = match text.chars().next()? {
        '{' => ('{', '}'),
        _ => ('(', ')'),
    };
    let (mut depth, mut quote) = (0usize, None::<char>);
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match (quote, c) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => _ = chars.next(),
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            // `"${1}"` has its own in quotes.
            (_, c) if c == open => depth += 1,
            (_, c) if c == close => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// Shell `line` with each call of one of the `functions` as `true`, after the lines the call runs: those of
/// the function, with the call's words for `$1`, `$@` and the like ([`called`]), and of the functions it calls
/// ([`MOST_DEPTH`]). In a loop on the line, a function of one line stands where it is called. The line alone
/// where it calls none.
pub(super) fn with_functions(line: &str, functions: &[Function]) -> std::vec::IntoIter<String> {
    let mut out = Vec::new();
    expanded(line, functions, &mut Vec::new(), &mut out);
    out.into_iter()
}

/// [`with_functions`] into `out`, within the calls of the functions `inside`.
fn expanded<'f>(
    line: &str,
    functions: &'f [Function],
    inside: &mut Vec<&'f str>,
    out: &mut Vec<String>,
) {
    let mut line = line.to_string();
    for function in functions {
        let name = function.name.as_str();
        if inside.contains(&name) || inside.len() >= MOST_DEPTH {
            continue;
        }
        let mut from = 0;
        while let Some(found) = line[from..].find(name) {
            let at = from + found;
            from = at + name.len();
            let mut given = &line[from..];
            // An exported one: `bash -c 'run x'`.
            let quote = ['\'', '"']
                .into_iter()
                .find(|quote| line[..at].ends_with(&format!("-c {quote}")));
            if let Some(end) = quote.and_then(|quote| given.find(quote)) {
                given = &given[..end];
            }
            let ends = given.is_empty() || given.starts_with([';', '&', '|', ')']);
            let starts = quote.is_some() || starts_a_command(&line, at);
            if !starts || !(ends || given.starts_with(char::is_whitespace)) {
                continue;
            }
            let places = if ends { Vec::new() } else { words_of(given) };
            let end = places.last().map_or(0, |word| word.end);
            let words: Vec<&str> = places.into_iter().map(|word| &given[word]).collect();
            // Without words, only what stands for one that is not given is told.
            if words.is_empty() && !function.works_without_words() {
                continue;
            }
            let lines = called(&function.body, &words);
            if out.len() + lines.len() > MOST_LINES {
                break;
            }
            let looped = lines.len() == 1 && in_a_loop(&line[..at]);
            let stands = match looped {
                true => format!("{{ {}; }}", lines[0]),
                false => {
                    inside.push(name);
                    for line in lines {
                        expanded(&line, functions, inside, out);
                    }
                    inside.pop();
                    "true".to_string()
                }
            };
            line.replace_range(at..from + end, &stands);
            from = at + stands.len();
        }
    }
    if out.len() < MOST_LINES || inside.is_empty() {
        out.push(line);
    }
}

/// Whether a loop that starts `before` a place on a line has not ended there.
fn in_a_loop(before: &str) -> bool {
    let words = keywords(before);
    let count = |list: &[&str]| words.iter().filter(|(_, word)| list.contains(word)).count();
    count(&["for", "while", "until"]) > count(&["done"])
}

impl Function {
    /// Whether a call without words is read: the body takes none, or names one and does not look whether it is
    /// given.
    fn works_without_words(&self) -> bool {
        let names = |text: &str| self.body.iter().any(|(_, line)| line.contains(text));
        let looks = [
            "$#",
            "-z \"$1",
            "-z \"${1",
            "-n \"$1",
            "-n \"${1",
            "[ \"$1\" ]",
        ];
        let takes = ["$1", "${1", "$@", "${@", "$*", "shift"];
        !takes.iter().any(|word| names(word)) || !looks.iter().any(|look| names(look))
    }
}

/// The lines of a function's `body` with the `words` of a call for its parameters. After a `shift` they are the
/// words left; where it may not run (`[ "$1" = -f ] && shift`), the line is read both ways, and a loop that
/// shifts with each word in turn.
fn called(body: &[(usize, String)], words: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // How many words are gone, in each reading.
    let mut gone = vec![0usize];
    let mut depth = 0usize;
    for (index, (_, line)) in body.iter().enumerate() {
        let line = every_word(line);
        let mut read: Vec<(String, usize)> =
            gone.iter().map(|gone| (String::new(), *gone)).collect();
        let mut from = 0;
        let put = |read: &mut Vec<(String, usize)>, text: &str| {
            for (made, gone) in read.iter_mut() {
                made.push_str(&with_words(text, &words[(*gone).min(words.len())..]));
            }
        };
        for (at, word) in keywords(&line) {
            match word {
                "if" | "case" | "for" | "select" => depth += 1,
                "fi" | "esac" | "done" => depth = depth.saturating_sub(1),
                "while" | "until" => {
                    depth += 1;
                    let below = body[index + 1..].iter().map(|(_, line)| line.as_str());
                    let mut below = std::iter::once(&line[at..]).chain(below);
                    let shifts =
                        below.any(|line| keywords(line).iter().any(|(_, w)| *w == "shift"));
                    if shifts {
                        put(&mut read, &line[from..at]);
                        from = at;
                        let ways = read.clone();
                        for (made, gone) in ways {
                            let left = gone + 1..=words.len();
                            read.extend(left.map(|gone| (made.clone(), gone)));
                        }
                    }
                }
                _ => {
                    put(&mut read, &line[from..at]);
                    let after = &line[at + word.len()..];
                    let count = after.trim_start();
                    let digits =
                        count.len() - count.trim_start_matches(|c: char| c.is_ascii_digit()).len();
                    let by = count[..digits].parse::<usize>().unwrap_or(1);
                    let before = line[..at].trim_end();
                    let sure = depth == 0 && (before.is_empty() || before.ends_with(';'));
                    let used = if digits > 0 {
                        after.len() - count.len() + digits
                    } else {
                        0
                    };
                    from = at + word.len() + used;
                    let kept = if sure { Vec::new() } else { read.clone() };
                    for (_, gone) in read.iter_mut() {
                        *gone = (*gone + by).min(words.len());
                    }
                    read.extend(kept);
                    read.iter_mut().for_each(|(made, _)| made.push_str("true"));
                }
            }
            read.sort();
            read.dedup();
            read.truncate(MOST_READINGS);
        }
        put(&mut read, &line[from..]);
        gone = read.iter().map(|(_, gone)| *gone).collect();
        gone.sort_unstable();
        gone.dedup();
        let mut made: Vec<String> = read.into_iter().map(|(made, _)| made).collect();
        made.dedup();
        out.extend(made);
    }
    out
}

/// The words of `line` that open or close what may not run, and each `shift`, with where they stand.
fn keywords(line: &str) -> Vec<(usize, &'static str)> {
    const WORDS: &[&str] = &[
        "case", "done", "esac", "fi", "for", "if", "select", "shift", "until", "while",
    ];
    let part = |c: char| c.is_ascii_alphanumeric() || "_-=.".contains(c);
    let mut found: Vec<(usize, &'static str)> = Vec::new();
    for word in WORDS {
        found.extend(line.match_indices(word).filter_map(|(at, _)| {
            let ends = !line[at + word.len()..].starts_with(part);
            (ends && starts_a_command(line, at)).then_some((at, *word))
        }));
    }
    found.sort_unstable();
    found
}

/// Shell `line` with the words that a loop without a list goes through: `for f; do` is `for f in "$@"; do`.
fn every_word(line: &str) -> String {
    let Some((at, _)) = line
        .match_indices("for ")
        .find(|(at, _)| starts_a_command(line, *at))
    else {
        return line.to_string();
    };
    let given = &line[at + "for ".len()..];
    let name = given.split([';', ' ', '\n']).next().unwrap_or_default();
    let after = given[name.len()..].trim_start();
    let none = after.is_empty() || after.starts_with(';') || after.starts_with("do ");
    match is_name(name) && none {
        true => format!(
            "{}for {name} in \"$@\"{}",
            &line[..at],
            &given[name.len()..]
        ),
        false => line.to_string(),
    }
}

/// Shell `line` of a function with the `words` of a call for its parameters: `$1`, `${1}`, `${1:-x}`, `${1:?}`,
/// `$@`, `$*` and `${@:2}`, each as the call writes it.
fn with_words(line: &str, words: &[&str]) -> String {
    let all = words.join(" ");
    let line = line.replace("\"$@\"", &all).replace("\"${@}\"", &all);
    let mut out = String::with_capacity(line.len());
    let mut rest = line.as_str();
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let braced = after
            .strip_prefix('{')
            .and_then(|inner| inner.split_once('}'));
        let (name, used) = match braced {
            Some((name, _)) => (name, name.len() + 2),
            None => (after.get(..1).unwrap_or_default(), 1),
        };
        let digits = name.len() - name.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let more = &name[digits..];
        let default = more.strip_prefix(":-").or(more.strip_prefix('-'));
        let plain = more.is_empty() || more.starts_with(":?") || more.starts_with('?');
        let given = match name.get(..digits).and_then(|n| n.parse::<usize>().ok()) {
            Some(0) => None,
            Some(n) if plain || default.is_some() => Some(
                words
                    .get(n - 1)
                    .copied()
                    .or(default)
                    .unwrap_or_default()
                    .to_string(),
            ),
            _ if matches!(name, "@" | "*") => Some(all.clone()),
            // `${@:2}`
            _ => name
                .strip_prefix("@:")
                .or(name.strip_prefix("*:"))
                .and_then(|from| from.trim().parse::<usize>().ok())
                .map(|from| words.get(from.max(1) - 1..).unwrap_or_default().join(" ")),
        };
        match given {
            Some(given) => {
                let quoted = out.matches('"').count() % 2 == 1;
                let list = name.starts_with(['@', '*']);
                // `"${@:2}"` is each word on its own.
                match quoted && list && out.ends_with('"') && after[used..].starts_with('"') {
                    true => {
                        out.pop();
                        out.push_str(&given);
                        rest = after.get(used + 1..).unwrap_or_default();
                        continue;
                    }
                    false if quoted => out.push_str(&in_quotes(&given)),
                    false => out.push_str(&given),
                }
                rest = after.get(used..).unwrap_or_default();
            }
            None => {
                out.push('$');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The `word` of a call where it stands in double quotes: without its own, and a `~` that starts it as the
/// home the shell made of it.
fn in_quotes(word: &str) -> String {
    let bare = |quote: char| {
        let inner = word.strip_prefix(quote)?.strip_suffix(quote)?;
        (!inner.contains(quote)).then_some(inner)
    };
    if let Some(inner) = bare('"').or_else(|| bare('\'')) {
        return inner.to_string();
    }
    match word.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("$HOME{rest}"),
        _ => word.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{own_functions, with_functions};

    fn read(script: &str) -> Vec<String> {
        let lines: Vec<(usize, String)> = script
            .lines()
            .enumerate()
            .map(|(at, line)| (at + 1, line.trim().to_string()))
            .collect();
        let (functions, _) = own_functions(&lines);
        let last = lines.last().unwrap();
        with_functions(&last.1, &functions).collect()
    }

    #[test]
    fn a_call_runs_the_functions_lines_with_its_words() {
        for (script, lines) in [
            (
                "del() { rm -rf \"$1\"; }\ndel ~/a",
                &["rm -rf \"$HOME/a\"", "true"][..],
            ),
            (
                "swap() {\nls \"$1\"\nshift\nrm -rf \"$@\"\n}\nswap ~/a dist build",
                &["ls \"$HOME/a\"", "true", "rm -rf dist build", "true"],
            ),
            (
                "f() { local n=$1; shift 2; run ${1:?} \"${@:2}\"; }\nf 3 x b c d",
                &["local n=3; true; run b c d", "true"],
            ),
            (
                "f() { [ \"$1\" = -f ] && shift; rm \"$1\"; }\nf a b",
                &[
                    "[ \"a\" = -f ] && true; rm \"a\"",
                    "[ \"a\" = -f ] && true; rm \"b\"",
                    "true",
                ],
            ),
            (
                "f() { while [ $# -gt 0 ]; do rm \"$1\"; shift; done; }\nf a b",
                &[
                    "while [ $# -gt 0 ]; do rm \"\"; true; done",
                    "while [ $# -gt 0 ]; do rm \"a\"; true; done",
                    "while [ $# -gt 0 ]; do rm \"b\"; true; done",
                    "true",
                ],
            ),
            (
                "a() ( rm \"$1\" )\nb() { a \"$1\"; echo; }\nb x",
                &["rm \"x\"", "true; echo", "true"],
            ),
            (
                "f() { for d; do rm \"$d\"; done; }\nf a b",
                &["for d in a b; do rm \"$d\"; done", "true"],
            ),
            (
                "f() { rm \"$1\"; }\nfor d in a b; do f \"$d\"; done",
                &["for d in a b; do { rm \"$d\"; }; done"],
            ),
            (
                "f() { rm \"${1:-a}\"; }\nf; g f",
                &["rm \"a\"", "true; g f"],
            ),
            ("f() { [ -n \"$1\" ] || return; rm \"$1\"/*; }\nf", &["f"]),
            (
                "run() { sh -c \"$1\"; }\nrun 'rm a'",
                &["sh -c \"rm a\"", "true"],
            ),
        ] {
            assert_eq!(read(script), lines, "{script}");
        }
    }

    #[test]
    fn the_lines_without_the_functions() {
        let lines = [
            "D=x; a() { b; }; c() { d; }; a $D",
            "function e {",
            "f; }",
            "g",
            "}",
            "h; i",
        ];
        let lines: Vec<(usize, String)> = (1..).zip(lines.map(str::to_string)).collect();
        let (functions, others) = own_functions(&lines);
        let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["a", "c", "e"]);
        let others: Vec<&str> = others.iter().map(|(_, line)| line.as_str()).collect();
        assert_eq!(others, ["D=x; a $D", "h; i"]);
    }

    #[test]
    fn a_line_that_defines_and_calls() {
        let script = "ck() { [ -f \"$1\" ] && echo \"$1\"; }; ck .x; ck ~/y";
        let lines = read(script);
        assert_eq!(lines[0], "[ -f \".x\" ] && echo \".x\"");
        assert_eq!(lines[1], "[ -f \"$HOME/y\" ] && echo \"$HOME/y\"");
        assert!(lines[2].ends_with("}; true; true"), "{lines:?}");
    }
}

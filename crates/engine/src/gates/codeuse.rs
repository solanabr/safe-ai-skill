//! What interpreter code does with the paths in it, for the gates that read `python3 -c`, `node -e`
//! and the like ([`crate::gates::sshdir`], [`crate::gates::history`]): which call takes a string,
//! itself or through a variable that holds it. A path that only stands in a text (a script that edits
//! a document) is taken by none.
//!
//! This reads the code's shape, not its language: quotes, parentheses and names. A path the code
//! builds in another way, or hands to a function it defines, is not followed.

/// Longest way back from a string to the call that takes it.
const MAX_BACK: usize = 4096;

/// Calls that only make a path of their argument (lowercase).
const PATH_CALLS: &[&str] = &[
    "path",
    "purepath",
    "posixpath",
    "expanduser",
    "join",
    "joinpath",
    "resolve",
    "normpath",
    "realpath",
    "abspath",
    "expand_path",
    "absolute",
    "str",
    "string",
    "fspath",
];

/// A call that takes a path (names in lowercase).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    /// What the call is made on (`os` in `os.remove(p)`); empty for a plain call, `)` for the result
    /// of another one.
    pub(crate) receiver: String,
    pub(crate) name: String,
    /// Which argument the path is; 0 as well when the call is made on it (`p.read_text()`).
    pub(crate) argument: usize,
    /// All the arguments, as written.
    pub(crate) arguments: String,
}

/// Every string of `code` that `wanted` picks with each call that takes it.
pub(crate) fn taken(code: &str, wanted: &dyn Fn(&str) -> bool) -> Vec<(String, Call)> {
    let code = &with_whole_paths(&without_texts(code));
    let mut found = Vec::new();
    for (at, quoted) in strings(code) {
        if !wanted(quoted) {
            continue;
        }
        if let Some(call) = taker(code, at, at + quoted.len()) {
            found.push((quoted.to_string(), call));
            continue;
        }
        let Some(name) = holder(code, at) else {
            continue;
        };
        let after = at + quoted.len();
        let calls = uses(&code[after..], name).filter_map(|i| {
            let start = after + i;
            taker(code, start, start + name.len())
        });
        found.extend(calls.map(|call| (quoted.to_string(), call)));
    }
    found
}

/// Interpreter code with its block texts emptied: what a triple-quoted string, or a backquoted one
/// over several lines, holds is text the code handles (the file it writes or edits), not a path.
fn without_texts(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find(['\'', '"', '`']) {
        let quote = &rest[at..=at];
        let triple = quote.repeat(3);
        let mark = match rest[at..].starts_with(&triple) {
            true => triple.as_str(),
            false => quote,
        };
        let (before, body) = rest.split_at(at + mark.len());
        out.push_str(before);
        let Some(close) = string_end(body, mark) else {
            rest = body;
            continue;
        };
        if mark == quote && !body[..close].contains('\n') {
            out.push_str(&body[..close]);
        }
        out.push_str(mark);
        rest = &body[close + mark.len()..];
    }
    out.push_str(rest);
    out
}

/// `code` with the parts of a path as one string: `'.ssh' / 'rc'`, `join(home, '.ssh', 'rc')`.
fn with_whole_paths(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut from = 0;
    let strings = strings(code);
    for pair in strings.windows(2) {
        let [(a, first), (b, _)] = pair else { continue };
        let end = a + first.len();
        let between = &code[end + 1..b - 1];
        let join = match between.trim() {
            "/" => true,
            "," => {
                let open = opening(&code[..*a]).unwrap_or(0);
                let name = trailing_name(&code[..open]).to_lowercase();
                name.ends_with("join")
            }
            _ => false,
        };
        let quotes_alike = code[a - 1..*a] == code[b - 1..*b];
        if join && quotes_alike && !first.is_empty() {
            out.push_str(&code[from..end]);
            out.push('/');
            from = *b;
        }
    }
    out.push_str(&code[from..]);
    out
}

/// Where the string that `body` continues after its opening `mark` ends. An apostrophe in a comment
/// opens none: only a triple mark and a backquote reach over a line.
fn string_end(body: &str, mark: &str) -> Option<usize> {
    let end = body.match_indices(mark).map(|(i, _)| i).find(|i| {
        let slashes = body[..*i].chars().rev().take_while(|c| *c == '\\');
        slashes.count() % 2 == 0
    })?;
    (mark.len() > 1 || mark == "`" || !body[..end].contains('\n')).then_some(end)
}

/// The strings of `code` and where each starts.
fn strings(code: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(open) = code[from..].find(['\'', '"', '`']).map(|i| from + i + 1) {
        match string_end(&code[open..], &code[open - 1..open]) {
            Some(len) => {
                found.push((open, &code[open..open + len]));
                from = open + len + 1;
            }
            None => from = open,
        }
    }
    found
}

/// The call that takes what is at `start..end`, a string or a variable; `None` when no call does.
fn taker(code: &str, start: usize, end: usize) -> Option<Call> {
    if let Some(call) = method(&code[end..]) {
        return Some(call);
    }
    let from = code[..start].len().saturating_sub(MAX_BACK);
    let from = (from..=start).find(|i| code.is_char_boundary(*i))?;
    let before = &code[from..start];
    let mut depth = 0usize;
    let mut argument = 0usize;
    for (i, c) in before.char_indices().rev() {
        match c {
            ')' | ']' => depth += 1,
            '[' => depth = depth.saturating_sub(1),
            // A block or a table begins, or a statement ends.
            '{' | '}' | ';' if depth == 0 => return None,
            ',' if depth == 0 => argument += 1,
            '(' if depth > 0 => depth -= 1,
            '(' => {
                let full = trailing_name(&before[..i]);
                let (receiver, name) = full.rsplit_once('.').unwrap_or(("", full));
                let name = name.to_lowercase();
                if !name.is_empty() && !PATH_CALLS.contains(&name.as_str()) {
                    let open = from + i + 1;
                    let close = closing(&code[open..]).unwrap_or(code.len() - open);
                    let receiver = match (receiver, full.starts_with('.')) {
                        ("", true) => ")".to_string(),
                        (receiver, _) => receiver.rsplit('.').next()?.to_lowercase(),
                    };
                    return Some(Call {
                        receiver,
                        name,
                        argument,
                        arguments: code[open..open + close].to_string(),
                    });
                }
                // The path this makes, or only groups, may be what a method is called on.
                let close = from + i + 1 + closing(&code[from + i + 1..])? + 1;
                if let Some(call) = method(code.get(close..).unwrap_or_default()) {
                    return Some(call);
                }
                argument = 0;
            }
            _ => {}
        }
    }
    None
}

/// The method called on the path that `after` follows (`'…').read_text()`), past those that only make
/// a path of it.
fn method(after: &str) -> Option<Call> {
    let after = after.trim_start_matches(['\'', '"', '`']);
    let rest = after.strip_prefix('.')?;
    let name_end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    let (name, rest) = rest.split_at(name_end);
    let arguments = rest.strip_prefix('(')?;
    let close = closing(arguments)?;
    let name = name.to_lowercase();
    if PATH_CALLS.contains(&name.as_str()) {
        return method(&arguments[close + 1..]);
    }
    Some(Call {
        receiver: "path".to_string(),
        name,
        argument: 0,
        arguments: arguments[..close].to_string(),
    })
}

/// The dotted name `text` ends in (`os.path.join`); it starts with a dot when it is called on the
/// result of something.
fn trailing_name(text: &str) -> &str {
    let start = text
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '$'))
        .last()
        .map_or(text.len(), |(i, _)| i);
    &text[start..]
}

/// Where the parenthesis is that `text` leaves open last, when it is near.
fn opening(text: &str) -> Option<usize> {
    let from = (text.len().saturating_sub(MAX_BACK)..).find(|i| text.is_char_boundary(*i))?;
    let text = &text[from..];
    let mut depth = 0usize;
    let mut back = text.char_indices().rev();
    let open = back.find(|(_, c)| match c {
        ')' => {
            depth += 1;
            false
        }
        '(' if depth > 0 => {
            depth -= 1;
            false
        }
        c => *c == '(',
    });
    open.map(|(i, _)| from + i)
}

/// Where the `)` is that closes the parenthesis `text` continues; parentheses in strings do not count.
fn closing(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut skip_to = 0;
    for (i, c) in text.char_indices() {
        if i < skip_to {
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                let quote = &text[i..=i];
                skip_to = string_end(&text[i + 1..], quote).map_or(0, |len| i + len + 2);
            }
            '(' => depth += 1,
            ')' if depth == 0 => return Some(i),
            ')' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The variable that the code gives what starts at `at`: `p = …`, `const p = …`, `for p in […]`.
fn holder(code: &str, at: usize) -> Option<&str> {
    let line = &code[code[..at].rfind(['\n', ';', '{']).map_or(0, |i| i + 1)..at];
    let is_name = |n: &&str| {
        !n.is_empty()
            && n.chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
    };
    if let Some((left, _)) = line.split_once(" in ").or_else(|| line.split_once(" of ")) {
        let mut words = left.split(|c: char| c.is_whitespace() || c == '(');
        if words.any(|w| w == "for") {
            return left.split_whitespace().next_back().filter(is_name);
        }
    }
    let (left, right) = line.split_once('=')?;
    let left = left.split(':').next()?.trim_end_matches(['+', ' ']);
    let name = left.split_whitespace().next_back().filter(is_name)?;
    (!right.starts_with(['=', '>'])).then_some(name)
}

/// Where `text` uses the variable `name`.
fn uses<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(name).map(|(i, _)| i).filter(move |i| {
        !word(text[..*i].chars().next_back()) && !word(text[i + name.len()..].chars().next())
    })
}

/// Whether interpreter code reads the home directory from the system.
pub(crate) fn names_home(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    [
        "homedir",
        "expanduser",
        ".home()",
        "dir.home",
        "userprofile",
        "env.home",
        "\"home\"",
        "'home'",
        "{home}",
    ]
    .iter()
    .any(|n| lower.contains(n))
}

/// The word a part of a launched command that the code computes stands as: a variable nothing sets,
/// so each guard takes it at its worst as it takes such a word typed.
pub(crate) const CODE_PART: &str = "\"$__CODE_PART\"";

/// Whether the variable `name` is the one [`CODE_PART`] spells.
pub(crate) fn is_code_part(name: &str) -> bool {
    CODE_PART.trim_matches(['"', '$']) == name
}

/// `text`, which the user reads, with each [`CODE_PART`] in it as `…`.
pub(crate) fn shown_parts(text: &str) -> String {
    let unquoted = CODE_PART.trim_matches('"');
    text.replace(CODE_PART, "…").replace(unquoted, "…")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `receiver.name#argument` of each call that takes the string `P` in `code`.
    fn calls(code: &str) -> Vec<String> {
        let found = taken(code, &|s| s == "P");
        let shown = |c: &Call| format!("{}.{}#{}", c.receiver, c.name, c.argument);
        found.iter().map(|(_, call)| shown(call)).collect()
    }

    #[test]
    fn the_call_that_takes_a_string() {
        for (code, want) in [
            ("open('P').read()", ".open#0"),
            ("open(os.path.expanduser('P'), 'a').write(k)", ".open#0"),
            (
                "fs.appendFileSync(path.join(os.homedir(), 'P'), 'k')",
                "fs.appendfilesync#0",
            ),
            (
                "fs.appendFileSync(\n  path.join(os.homedir(), 'P'),\n  'k',\n)",
                "fs.appendfilesync#0",
            ),
            (
                "Path('P').expanduser().write_text('x')",
                "path.write_text#0",
            ),
            ("(Path.home() / 'P').read_text()", "path.read_text#0"),
            ("shutil.copy('k.pub', 'P')", "shutil.copy#1"),
            ("os.remove('P')", "os.remove#0"),
            ("subprocess.run(['cat', 'P'])", "subprocess.run#1"),
            ("s = open(p).read().replace('P', 'q')", ").replace#0"),
            ("rows.append('P')", "rows.append#0"),
            (
                "p = 'P'\nwith open(p, 'a') as f:\n    f.write(k)",
                ".open#0",
            ),
            ("const p = 'P'; fs.readFileSync(p)", "fs.readfilesync#0"),
            ("for p in ['x', 'P']:\n    print(open(p).read())", ".open#0"),
            (
                "for (const f of ['P']) { fs.readFileSync(f) }",
                "fs.readfilesync#0",
            ),
            ("fs.promises.unlink('P')", "promises.unlink#0"),
            ("f(`P`)", ".f#0"),
        ] {
            let found = calls(code).join(" ");
            assert_eq!(found, want, "{code}");
        }
    }

    #[test]
    fn paths_in_parts() {
        for (code, want) in [
            (
                "(Path.home() / '.ssh' / 'rc').open('a')",
                "(Path.home() / '.ssh/rc').open('a')",
            ),
            ("join(h, '.ssh', 'rc')", "join(h, '.ssh/rc')"),
            (
                "path.join(os.homedir(), '.ssh', 'rc')",
                "path.join(os.homedir(), '.ssh/rc')",
            ),
            ("f('a', 'b')", "f('a', 'b')"),
            ("path.join('a', 'b', 'c')", "path.join('a/b/c')"),
            ("'a' + 'b'", "'a' + 'b'"),
        ] {
            assert_eq!(with_whole_paths(code), want, "{code}");
        }
    }

    #[test]
    fn long_code_is_read_in_time() {
        let list = "'a', ".repeat(40_000);
        assert_eq!(calls(&format!("x = [{list}]\nopen('P')")), [".open#0"]);
        let apostrophes = "# it's\n".repeat(20_000);
        assert_eq!(calls(&format!("{apostrophes}open('P')")), [".open#0"]);
    }

    #[test]
    fn strings_no_call_takes() {
        for code in [
            "",
            "'P'",
            "x = {'P': 1}",
            "skip = {'a', 'P'}",
            "s = '''\nopen('P')\n'''",
            "w(`a\nopen('P')\n`)",
            "pub = open('k').read()\nt = 'P' in pub",
            "p = 'P'\nq = p",
        ] {
            assert_eq!(calls(code), [""; 0], "{code}");
        }
    }

    #[test]
    fn block_texts_are_not_code() {
        for (code, want) in [
            ("open('a')", "open('a')"),
            ("s = '''it's\n'/x'\n'''\nopen('a')", "s = ''''''\nopen('a')"),
            ("f(\"\"\"a\"\"\", 'b')", "f(\"\"\"\"\"\", 'b')"),
            ("w(`a\n'b'`); r(`c`)", "w(``); r(`c`)"),
            ("# don't\nopen('a')", "# don't\nopen('a')"),
            ("f('a\\'b', \"c\")", "f('a\\'b', \"c\")"),
            ("f('a", "f('a"),
            ("s = '''a", "s = '''a"),
            ("", ""),
        ] {
            assert_eq!(without_texts(code), want, "{code}");
        }
    }
}

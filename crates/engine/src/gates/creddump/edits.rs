//! The files that Python code opens, when that can be told for certain: each call in the code is known and
//! opens nothing by a name it is given, but for [`OPENERS`], and what these get is a string of the code. Then
//! a path in a text that the code writes is only text, whatever the code does with the text. Edits of a
//! project's files are like that:
//!
//! ```text
//! p = "README.md"; s = open(p).read()
//! open(p, "w").write(s.replace("KEYPAIR", "`~/.config/solana/id.json`"))
//! ```
//!
//! A program that the code starts is known too when its words are strings of the code
//! (`subprocess.run(["git", "diff"])`): the caller reads its line for paths.
//!
//! A file that the line names and hands to a script (`open(sys.argv[1])`) is known by its place there
//! ([`Opened::given`]): the line's own words are judged with the line.
//!
//! The code is read as tokens. Whatever is not understood (a class, another module, a function that is
//! handed on) says nothing, and the caller looks for paths anywhere in the code.

/// Functions and methods that open a file. A method is one of a path.
const OPENERS: &[&str] = &[
    "open",
    "read_bytes",
    "read_text",
    "write_bytes",
    "write_text",
];

/// Functions that open nothing.
const FUNCTIONS: &[&str] = &[
    "AssertionError",
    "Exception",
    "KeyError",
    "RuntimeError",
    "SystemExit",
    "ValueError",
    "abs",
    "all",
    "any",
    "bool",
    "chr",
    "dedent",
    "dict",
    "enumerate",
    "exit",
    "int",
    "isinstance",
    "iter",
    "len",
    "list",
    "max",
    "min",
    "next",
    "ord",
    "print",
    "quit",
    "range",
    "repr",
    "reversed",
    "set",
    "sorted",
    "str",
    "sum",
    "tuple",
    "zip",
];

/// Methods of texts, lists, files and matches. One of the same name on a path or a module opens nothing
/// either, see [`Code::call`].
const METHODS: &[&str] = &[
    "add",
    "append",
    "basename",
    "center",
    "close",
    "compile",
    "count",
    "decode",
    "dedent",
    "dirname",
    "dump",
    "dumps",
    "encode",
    "end",
    "endswith",
    "escape",
    "exists",
    "exit",
    "extend",
    "find",
    "findall",
    "finditer",
    "flush",
    "format",
    "fullmatch",
    "get",
    "group",
    "groups",
    "indent",
    "index",
    "insert",
    "isalnum",
    "isalpha",
    "isdigit",
    "isfile",
    "isspace",
    "items",
    "join",
    "keys",
    "ljust",
    "load",
    "loads",
    "lower",
    "lstrip",
    "match",
    "partition",
    "pop",
    "read",
    "readline",
    "readlines",
    "remove",
    "removeprefix",
    "removesuffix",
    "replace",
    "rfind",
    "rindex",
    "rjust",
    "rpartition",
    "rsplit",
    "rstrip",
    "search",
    "seek",
    "setdefault",
    "sort",
    "span",
    "split",
    "splitext",
    "splitlines",
    "start",
    "startswith",
    "strip",
    "sub",
    "subn",
    "title",
    "truncate",
    "update",
    "upper",
    "values",
    "write",
    "writelines",
    "zfill",
];

/// The modules that code may use, with what it may take from them.
const MODULES: &[(&str, &[&str])] = &[
    ("io", &["open"]),
    ("json", &["dump", "dumps", "load", "loads"]),
    ("os", &["environ", "linesep", "path", "sep"]),
    ("pathlib", &["Path"]),
    (
        "re",
        &[
            "DOTALL",
            "I",
            "IGNORECASE",
            "M",
            "MULTILINE",
            "S",
            "VERBOSE",
            "X",
            "compile",
            "escape",
            "findall",
            "finditer",
            "fullmatch",
            "match",
            "search",
            "split",
            "sub",
            "subn",
        ],
    ),
    (
        "subprocess",
        &[
            "CalledProcessError",
            "DEVNULL",
            "PIPE",
            "STDOUT",
            "call",
            "check_call",
            "check_output",
            "run",
        ],
    ),
    (
        "sys",
        &[
            "argv", "exit", "maxsize", "platform", "stderr", "stdin", "stdout",
        ],
    ),
    ("textwrap", &["dedent", "indent"]),
];

/// The functions of `subprocess` that start a program, and what they may be told beside its words.
const LAUNCHERS: &[&str] = &["call", "check_call", "check_output", "run"];
const LAUNCH_SETTINGS: &[&str] = &[
    "capture_output",
    "check",
    "cwd",
    "encoding",
    "shell",
    "stderr",
    "stdout",
    "text",
    "timeout",
    "universal_newlines",
];

/// What may be taken out of a module by `from`.
const TAKEN: &[(&str, &str)] = &[
    ("__future__", "annotations"),
    ("pathlib", "Path"),
    ("textwrap", "dedent"),
];

/// Names of functions and statements that can run or reach anything.
const REFUSED: &[&str] = &[
    "async",
    "await",
    "breakpoint",
    "class",
    "delattr",
    "eval",
    "exec",
    "getattr",
    "globals",
    "input",
    "locals",
    "modules",
    "setattr",
    "vars",
    "yield",
];

/// Words of the language that a bracket can follow.
const KEYWORDS: &[&str] = &[
    "and", "as", "assert", "del", "elif", "else", "except", "for", "from", "if", "in", "is",
    "lambda", "not", "or", "raise", "return", "while", "with",
];

/// Signs of two or three characters.
const SIGNS: &[&str] = &[
    "**=", "//=", ">>=", "<<=", "...", "!=", "==", "<=", ">=", ":=", "->", "+=", "-=", "*=", "/=",
    "%=", "&=", "|=", "^=", "**", "//", "<<", ">>",
];

/// Most code that is read, most strings with values in them, and most files a name can stand for.
const MAX_CODE: usize = 256 * 1024;
/// Marks a file name that is a word of the line ([`Opened::given`]): no name has it.
const GIVEN: char = '\0';
const MAX_FILLED: usize = 1024;
const MAX_FILES: usize = 64;
/// How many names, one set to the other, are followed.
const MAX_DEPTH: usize = 6;
/// How many tokens are looked at to follow them.
const MAX_WORK: usize = 4_000_000;

#[derive(Debug, Clone, PartialEq)]
enum Token<'a> {
    Name(&'a str),
    /// A string, with its text unless something is put into it or written as an escape.
    Text(Option<&'a str>),
    Number(&'a str),
    Sign(&'a str),
    /// The end of a statement.
    End,
}

/// What Python code opens, and the lines of the programs it starts.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Opened {
    pub(super) files: Vec<String>,
    pub(super) runs: Vec<String>,
    /// The files it opens that the line hands it: the place of each after the script's name, from 1, and
    /// whether each word after that one is meant too (`sys.argv[1]`, `for p in sys.argv[1:]:`).
    pub(super) given: Vec<(usize, bool)>,
}

/// The files that Python `code` opens and the programs it starts, if that can be told.
pub(super) fn opened(code: &str) -> Option<Opened> {
    // A declared encoding can give the code another meaning.
    if code.len() > MAX_CODE || code.lines().take(2).any(|line| line.contains("coding")) {
        return None;
    }
    let mut filled = Vec::new();
    let mut parts = vec![tokens(code, &mut filled, false)?];
    // The values in `f"{…}"` are code of their own.
    while let Some(text) = filled.pop() {
        parts.push(tokens(text, &mut filled, true)?);
        if parts.len() > MAX_FILLED {
            return None;
        }
    }
    let code = Code {
        parts,
        work: std::cell::Cell::new(0),
        runs: std::cell::RefCell::default(),
    };
    let (given, files): (Vec<String>, Vec<String>) = code
        .opened()?
        .into_iter()
        .partition(|file| file.starts_with(GIVEN));
    let place = |file: &String| {
        let place = file.trim_start_matches(GIVEN);
        let from = place.strip_suffix('+');
        Some((from.unwrap_or(place).parse().ok()?, from.is_some()))
    };
    Some(Opened {
        files,
        runs: code.runs.into_inner(),
        given: given.iter().map(place).collect::<Option<_>>()?,
    })
}

/// `code` as tokens. What is put into its strings is added to `filled`; a part of that is `put_in`.
fn tokens<'a>(code: &'a str, filled: &mut Vec<&'a str>, put_in: bool) -> Option<Vec<Token<'a>>> {
    let mut found = Vec::new();
    let mut depth = 0usize;
    let mut rest = code;
    while let Some(c) = rest.chars().next() {
        let name = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let name = rest.get(..name.unwrap_or(rest.len())).unwrap_or_default();
        let after = rest.get(name.len()..).unwrap_or_default();
        let length = match c {
            ' ' | '\t' | '\r' | '\u{c}' => 1,
            '\\' if rest.starts_with("\\\n") => 2,
            '\n' => {
                if depth == 0 {
                    found.push(Token::End);
                }
                1
            }
            ';' if depth == 0 => {
                found.push(Token::End);
                1
            }
            '#' if !put_in => rest.find('\n').unwrap_or(rest.len()),
            '"' | '\'' => string(rest, "", &mut found, filled)?,
            '0'..='9' => {
                let end =
                    rest.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.')));
                let end = end.unwrap_or(rest.len());
                found.push(Token::Number(rest.get(..end)?));
                end
            }
            _ if !name.is_empty() && after.starts_with(['"', '\'']) => {
                name.len() + string(after, name, &mut found, filled)?
            }
            _ if !name.is_empty() => {
                found.push(Token::Name(name));
                name.len()
            }
            _ => {
                let long = SIGNS.iter().find(|sign| rest.starts_with(**sign));
                let single = "()[]{}+-*/%&|^~<>=.,:".contains(c) || (c == '!' && put_in);
                let sign = long.copied().or_else(|| rest.get(..1).filter(|_| single))?;
                match sign {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth = depth.checked_sub(1)?,
                    _ => {}
                }
                found.push(Token::Sign(sign));
                sign.len()
            }
        };
        rest = rest.get(length..)?;
    }
    found.push(Token::End);
    (depth == 0).then_some(found)
}

/// Add the string that `rest` starts with to `found`, and say how long it is.
fn string<'a>(
    rest: &'a str,
    prefix: &str,
    found: &mut Vec<Token<'a>>,
    filled: &mut Vec<&'a str>,
) -> Option<usize> {
    let prefix = prefix.to_ascii_lowercase();
    if !["", "b", "br", "f", "fr", "r", "rb", "rf", "u"].contains(&prefix.as_str()) {
        return None;
    }
    let quote = rest.get(..1)?;
    let long = rest.get(..3).filter(|start| *start == quote.repeat(3));
    let mark = long.unwrap_or(quote);
    let from = mark.len();
    let mut at = from;
    let text = loop {
        let left = rest.get(at..)?;
        if left.starts_with(mark) {
            break rest.get(from..at)?;
        }
        match left.chars().next()? {
            '\\' => at += 1 + left.chars().nth(1)?.len_utf8(),
            '\n' if long.is_none() => return None,
            c => at += c.len_utf8(),
        }
    };
    let values = match prefix.contains('f') {
        true => put_into(text)?,
        false => Vec::new(),
    };
    let plain = values.is_empty() && !(prefix.contains('f') && text.contains(['{', '}']));
    let plain = plain && (prefix.contains('r') || !text.contains('\\'));
    found.push(Token::Text(plain.then_some(text)));
    filled.extend(values);
    Some(at + mark.len())
}

/// The code in the braces of an f-string's `text`.
fn put_into(text: &str) -> Option<Vec<&str>> {
    let mut values = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}']) {
        let (brace, after) = (rest.get(at..at + 1)?, rest.get(at + 1..)?);
        if after.starts_with(brace) {
            rest = after.get(1..)?;
            continue;
        }
        if brace == "}" {
            return None;
        }
        let mut open = 1usize;
        let end = after.find(|c: char| {
            match c {
                '{' => open += 1,
                '}' => open -= 1,
                _ => {}
            }
            open == 0
        })?;
        values.push(after.get(..end)?);
        rest = after.get(end + 1..)?;
    }
    Some(values)
}

/// Code as tokens: the code itself, then what is put into its strings.
struct Code<'a> {
    parts: Vec<Vec<Token<'a>>>,
    work: std::cell::Cell<usize>,
    /// The lines of the programs it starts ([`Code::launch`]).
    runs: std::cell::RefCell<Vec<String>>,
}

/// Some tokens of one part.
#[derive(Clone, Copy)]
struct Span {
    part: usize,
    from: usize,
    to: usize,
}

impl<'a> Code<'a> {
    fn token(&self, part: usize, at: usize) -> &Token<'a> {
        let token = self.parts.get(part).and_then(|tokens| tokens.get(at));
        token.unwrap_or(&Token::End)
    }

    fn before(&self, part: usize, at: usize, back: usize) -> &Token<'a> {
        at.checked_sub(back)
            .map_or(&Token::End, |at| self.token(part, at))
    }

    fn is_sign(&self, part: usize, at: usize, sign: &str) -> bool {
        *self.token(part, at) == Token::Sign(sign)
    }

    /// Whether `tokens` more may be looked at.
    fn may_read(&self, tokens: usize) -> bool {
        self.work.set(self.work.get().saturating_add(tokens));
        self.work.get() <= MAX_WORK
    }

    fn may_read_all(&self) -> bool {
        self.may_read(self.parts.iter().map(Vec::len).sum())
    }

    fn places(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        let parts = self.parts.iter().enumerate();
        parts.flat_map(|(part, tokens)| (0..tokens.len()).map(move |at| (part, at)))
    }

    fn opened(&self) -> Option<Vec<String>> {
        let mut files = Vec::new();
        for (part, at) in self.places() {
            match self.token(part, at) {
                Token::Name(name) => self.check_name(part, at, name)?,
                Token::Sign("(") => files.extend(self.call(part, at)?),
                _ => {}
            }
        }
        files.sort_unstable();
        files.dedup();
        Some(files)
    }

    /// Nothing when the name at a place can reach what the code must not have.
    fn check_name(&self, part: usize, at: usize, name: &str) -> Option<()> {
        let (last, next) = (self.before(part, at, 1), self.token(part, at + 1));
        let starts = *last == Token::End;
        let member = *last == Token::Sign(".");
        let hidden =
            name.starts_with("__") && !["__file__", "__name__", "__future__"].contains(&name);
        // `match x: case p: …` sets `p`.
        let case = starts && name == "case" && *next != Token::Sign("=");
        if hidden || case || REFUSED.contains(&name) || (name == "compile" && !member) {
            return None;
        }
        if starts && name == "from" {
            let taken = TAKEN.iter().any(|(module, what)| {
                let words = [
                    Token::Name(module),
                    Token::Name("import"),
                    Token::Name(what),
                    Token::End,
                ];
                (1..)
                    .zip(words)
                    .all(|(i, word)| *self.token(part, at + i) == word)
            });
            return taken.then_some(());
        }
        if name == "import" && *self.before(part, at, 2) != Token::Name("from") {
            let mut at = at + 1;
            loop {
                let known = |name: &str| MODULES.iter().any(|(module, _)| *module == name);
                match (self.token(part, at), self.token(part, at + 1)) {
                    (Token::Name(module), Token::Sign(",")) if known(module) => at += 2,
                    (Token::Name(module), Token::End) if known(module) => return Some(()),
                    _ => return None,
                }
            }
        }
        let imported = matches!(last, Token::Name("import")) || {
            // `import re, sys`
            let mut names = (0..at).rev().take(32).map(|at| self.token(part, at));
            *last == Token::Sign(",")
                && names.find(|token| {
                    !matches!(token, Token::Sign(",")) && {
                        let Token::Name(name) = token else {
                            return true;
                        };
                        !MODULES.iter().any(|(module, _)| module == name)
                    }
                }) == Some(&Token::Name("import"))
        };
        let from = *last == Token::Name("from");
        if let Some((_, parts)) = MODULES.iter().find(|(module, _)| *module == name) {
            let part_of = match self.token(part, at + 2) {
                // What starts a program is called, and not handed on.
                Token::Name(what) if name == "subprocess" && LAUNCHERS.contains(what) => {
                    *next == Token::Sign(".") && self.is_sign(part, at + 3, "(")
                }
                Token::Name(what) if *next == Token::Sign(".") => parts.contains(what),
                _ => false,
            };
            return (imported || from || part_of).then_some(());
        }
        // What opens a file is called, and not handed on.
        let opens = OPENERS.contains(&name) || name == "Path";
        let known = opens || FUNCTIONS.contains(&name);
        if known && !member && !imported && self.gets_value(part, at) {
            return None;
        }
        (!opens || *next == Token::Sign("(") || imported).then_some(())
    }

    /// The files that the call with the bracket at a place opens; none when it is no known call.
    fn call(&self, part: usize, at: usize) -> Option<Vec<String>> {
        let name = match self.before(part, at, 1) {
            Token::Name(name) => *name,
            Token::Sign(")" | "]" | "}") | Token::Text(_) | Token::Number(_) => return None,
            _ => return Some(Vec::new()),
        };
        let nothing = Some(Vec::new());
        if *self.before(part, at, 2) != Token::Sign(".") {
            return match name {
                "open" => self.files(self.arguments(part, at)?.into_iter().next()?, 0),
                _ if KEYWORDS.contains(&name) || FUNCTIONS.contains(&name) || name == "Path" => {
                    nothing
                }
                _ if self.defines(name) => nothing,
                _ => None,
            };
        }
        let of = self.before(part, at, 3);
        if *of == Token::Name("subprocess") {
            self.runs.borrow_mut().push(self.launch(part, at)?);
            return nothing;
        }
        match name {
            "open" if *of == Token::Name("io") => {
                self.files(self.arguments(part, at)?.into_iter().next()?, 0)
            }
            _ if OPENERS.contains(&name) => self.files(self.receiver(part, at.checked_sub(3)?)?, 0),
            "Path" => nothing,
            // `os.remove`, `os.replace`
            _ if *of == Token::Name("os") => None,
            // `Path(a).replace(b)` moves a file, and has one argument.
            "replace" if self.arguments(part, at)?.len() < 2 => None,
            // `numpy.load` and `py_compile.compile` take the name of a file.
            "load" | "dump" if *of != Token::Name("json") => None,
            "compile" if *of != Token::Name("re") => None,
            _ => METHODS.contains(&name).then(Vec::new),
        }
    }

    /// The line of the program that the call with the bracket at a place starts, when its words are strings
    /// of the code, and what else it is told says nothing of what runs.
    fn launch(&self, part: usize, at: usize) -> Option<String> {
        let arguments = self.arguments(part, at)?;
        let (words, settings) = arguments.split_first()?;
        let text = |span: &Span| match self.token(span.part, span.from) {
            Token::Text(Some(text)) if span.to == span.from + 1 => Some(*text),
            _ => None,
        };
        let plain = |setting: &Span| {
            let value = setting.from + 2;
            let known = match self.token(part, value) {
                Token::Name("True" | "False" | "None")
                | Token::Number(_)
                | Token::Text(Some(_)) => 1,
                Token::Name("subprocess") => 3,
                _ => return false,
            };
            matches!(self.token(part, setting.from), Token::Name(name) if LAUNCH_SETTINGS.contains(name))
                && self.is_sign(part, setting.from + 1, "=")
                && setting.to == value + known
        };
        if !settings.iter().all(plain) {
            return None;
        }
        if let Some(line) = text(words) {
            return Some(line.to_string());
        }
        let list = self.is_sign(part, words.from, "[")
            && self.closing(part, words.from) == Some(words.to - 1);
        let words = self.arguments(part, words.from).filter(|_| list)?;
        let words: Option<Vec<String>> = words
            .iter()
            .map(|word| Some(format!("'{}'", text(word)?.replace('\'', r"'\''"))))
            .collect();
        words.map(|words| words.join(" "))
    }

    /// Whether the code defines the function `name`.
    fn defines(&self, name: &str) -> bool {
        self.may_read_all()
            && self.places().any(|(part, at)| {
                let set = *self.token(part, at + 1) == Token::Sign("=")
                    && *self.token(part, at + 2) == Token::Name("lambda");
                *self.token(part, at) == Token::Name(name)
                    && (*self.before(part, at, 1) == Token::Name("def")
                        || (set && *self.before(part, at, 1) == Token::End))
            })
    }

    /// The path that a method is called on, which ends at a place: a name, or `Path(…)`.
    fn receiver(&self, part: usize, end: usize) -> Option<Span> {
        let from = match self.token(part, end) {
            Token::Name(_) => end,
            Token::Sign(")") => {
                let name = self.opening(part, end)?.checked_sub(1)?;
                match (self.token(part, name), self.before(part, name, 1)) {
                    (Token::Name("Path"), Token::Sign(".")) => name.checked_sub(2)?,
                    (Token::Name("Path"), _) => name,
                    _ => return None,
                }
            }
            _ => return None,
        };
        // `x.p.read_text()`
        let alone = *self.before(part, from, 1) != Token::Sign(".");
        alone.then_some(Span {
            part,
            from,
            to: end + 1,
        })
    }

    /// The bracket that the one at `end` closes.
    fn opening(&self, part: usize, end: usize) -> Option<usize> {
        let mut depth = 0usize;
        (0..=end).rev().find(|at| {
            match self.token(part, *at) {
                Token::Sign(")" | "]" | "}") => depth += 1,
                Token::Sign("(" | "[" | "{") => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth == 0
        })
    }

    /// The arguments of the call with the bracket at `at`.
    fn arguments(&self, part: usize, at: usize) -> Option<Vec<Span>> {
        let mut found = Vec::new();
        let mut depth = 0usize;
        let mut from = at + 1;
        for to in at..self.parts.get(part)?.len() {
            match self.token(part, to) {
                Token::Sign("(" | "[" | "{") => depth += 1,
                Token::Sign(")" | "]" | "}") => depth = depth.checked_sub(1)?,
                _ => {}
            }
            if depth == 0 || (depth == 1 && self.is_sign(part, to, ",")) {
                if from < to {
                    found.push(Span { part, from, to });
                }
                from = to + 1;
            }
            if depth == 0 {
                return Some(found);
            }
        }
        None
    }

    /// The file names that an expression can have: a string, a name that is only set to such, `Path(…)` of
    /// one, and what `+` makes of them.
    fn files(&self, of: Span, depth: usize) -> Option<Vec<String>> {
        let Span { part, from, to } = of;
        if depth > MAX_DEPTH || from >= to {
            return None;
        }
        let mut level = 0usize;
        for at in (from..to).rev() {
            match self.token(part, at) {
                Token::Sign(")" | "]" | "}") => level += 1,
                Token::Sign("(" | "[" | "{") => level = level.checked_sub(1)?,
                Token::Sign(sign @ ("+" | "/")) if level == 0 => {
                    let left = self.files(Span { to: at, ..of }, depth + 1)?;
                    let right = self.files(Span { from: at + 1, ..of }, depth + 1)?;
                    // What stands beside a word of the line makes another path.
                    if left.iter().chain(&right).any(|file| file.contains(GIVEN)) {
                        return None;
                    }
                    // `Path('docs') / 'a.md'`; a part from the root starts over.
                    let join = |a: &String, b: &String| match *sign {
                        "/" if b.starts_with('/') => b.clone(),
                        "/" => format!("{a}/{b}"),
                        _ => format!("{a}{b}"),
                    };
                    let both = left
                        .iter()
                        .flat_map(|a| right.iter().map(move |b| join(a, b)));
                    return Some(both.collect())
                        .filter(|files: &Vec<String>| files.len() <= MAX_FILES);
                }
                _ => {}
            }
        }
        let path = match (self.token(part, from), self.token(part, from + 1)) {
            (Token::Name("Path"), _) => Some(from + 1),
            (Token::Name("pathlib"), Token::Sign(".")) => Some(from + 3),
            _ => None,
        };
        if let Some(at) = path.filter(|at| self.is_sign(part, *at, "(")) {
            let given = self.arguments(part, at)?;
            let whole = self.opening(part, to - 1) == Some(at);
            return match given.as_slice() {
                [file] if whole => self.files(*file, depth + 1),
                _ => None,
            };
        }
        if let Some((place, end)) = self.word_of_the_line(part, from) {
            let one =
                end == to && self.is_sign(part, end - 1, "]") && !self.is_sign(part, end - 2, ":");
            return one.then(|| vec![format!("{GIVEN}{place}")]);
        }
        match self.token(part, from) {
            Token::Text(Some(text)) if to == from + 1 => Some(vec![text.to_string()]),
            Token::Name(name) if to == from + 1 => self.values(name, depth + 1),
            _ => None,
        }
    }

    /// The place on the line that `sys.argv[1]` or `sys.argv[1:]` at `at` takes a word from, or all from,
    /// and where that ends. None for other code, for the script's own name (`sys.argv[0]`), and where the
    /// code may change what the line gave it.
    fn word_of_the_line(&self, part: usize, at: usize) -> Option<(usize, usize)> {
        let starts = [Token::Name("sys"), Token::Sign("."), Token::Name("argv")];
        let taken = (at..)
            .zip(&starts)
            .all(|(at, token)| self.token(part, at) == token)
            && self.is_sign(part, at + 3, "[");
        let Token::Number(place) = self.token(part, at + 4) else {
            return None;
        };
        let end = at + 5 + usize::from(self.is_sign(part, at + 5, ":"));
        let place = place.parse().ok().filter(|place| *place > 0)?;
        (taken && self.is_sign(part, end, "]") && self.line_is_kept()).then_some((place, end + 1))
    }

    /// Whether the code only takes words out of `sys.argv` and counts them (`len(sys.argv)`): it sets none
    /// of them, and hands the list to nothing.
    fn line_is_kept(&self) -> bool {
        let kept = |(part, at): (usize, usize)| {
            if *self.token(part, at) != Token::Name("argv") {
                return true;
            }
            let of_sys = *self.before(part, at, 1) == Token::Sign(".")
                && *self.before(part, at, 2) == Token::Name("sys");
            let Some(sys) = at.checked_sub(2).filter(|_| of_sys) else {
                return false;
            };
            let counted = *self.before(part, sys, 2) == Token::Name("len")
                && self.is_sign(part, sys - 1, "(")
                && self.is_sign(part, at + 1, ")");
            let Some(end) = self
                .closing(part, at + 1)
                .filter(|_| self.is_sign(part, at + 1, "["))
            else {
                return counted;
            };
            let set = matches!(self.token(part, end + 1), Token::Sign(sign)
                if sign.ends_with('=') && !["==", "!=", "<=", ">="].contains(sign));
            !(set || self.sets(part, sys) || self.sets(part, at))
        };
        self.may_read_all() && self.places().all(kept)
    }

    /// The file names that the variable `name` can hold. None when the code sets it in a way that is not
    /// followed.
    fn values(&self, name: &str, depth: usize) -> Option<Vec<String>> {
        let mut files = Vec::new();
        let mut set = false;
        if !self.may_read_all() || self.lambdas().contains(&name) {
            return None;
        }
        for (part, at) in self.places() {
            let here = *self.token(part, at) == Token::Name(name);
            if !here || *self.before(part, at, 1) == Token::Sign(".") {
                continue;
            }
            let starts = *self.before(part, at, 1) == Token::End;
            let found = if starts && self.is_sign(part, at + 1, "=") {
                let value = Span {
                    part,
                    from: at + 2,
                    to: self.end(part, at),
                };
                self.files(value, depth + 1)?
            } else if let Some((function, index)) = self.parameter(part, at) {
                self.given(function, index, depth + 1)?
            } else if self.sets(part, at) {
                self.looped(part, at, depth + 1)?
            } else {
                continue;
            };
            set = true;
            files.extend(found);
            if files.len() > MAX_FILES {
                return None;
            }
        }
        set.then_some(files)
    }

    /// The file names that a `for` gives the name at a place, from a list or tuple of the code whose items
    /// are spelled out: `for name in ['a.md', 'b.md']:`, `for name, old, new in EDITS:`.
    fn looped(&self, part: usize, at: usize, depth: usize) -> Option<Vec<String>> {
        let named = |token: &Token<'_>| {
            matches!(token, Token::Name(name) if !KEYWORDS.contains(name))
                || *token == Token::Sign(",")
        };
        let start = (0..at).rev().find(|at| !named(self.token(part, *at)))?;
        let looks = *self.token(part, start) == Token::Name("for")
            && *self.before(part, start, 1) == Token::End;
        let over = (at..).find(|at| !named(self.token(part, *at)))?;
        if !looks || *self.token(part, over) != Token::Name("in") {
            return None;
        }
        let commas = |to: usize| {
            let signs = (start + 1..to).filter(|at| self.is_sign(part, *at, ","));
            signs.count()
        };
        let (index, targets) = (commas(at), commas(over) + 1);
        // `for p in sys.argv[1:]:`
        if let Some((place, end)) = self.word_of_the_line(part, over + 1) {
            let all =
                targets == 1 && self.is_sign(part, end - 2, ":") && self.is_sign(part, end, ":");
            return all.then(|| vec![format!("{GIVEN}{place}+")]);
        }
        // The list, where it is spelled: here, or where the one name it has is set.
        let (list, ends) = match self.token(part, over + 1) {
            Token::Name(list) if self.is_sign(part, over + 2, ":") => {
                (self.only_set(list)?, Token::End)
            }
            _ => ((part, over + 1), Token::Sign(":")),
        };
        if !(self.is_sign(list.0, list.1, "[") || self.is_sign(list.0, list.1, "(")) {
            return None;
        }
        let items = self.arguments(list.0, list.1)?;
        let closes = |open: usize| {
            let close = self.closing(list.0, open)?;
            Some(close + 1)
        };
        if *self.token(list.0, closes(list.1)?) != ends {
            return None;
        }
        let mut files = Vec::new();
        for item in items {
            let given = match targets {
                1 => item,
                _ => {
                    let grouped = self.is_sign(item.part, item.from, "(")
                        || self.is_sign(item.part, item.from, "[");
                    let values = self.arguments(item.part, item.from).filter(|_| grouped)?;
                    let alone = closes(item.from)? == item.to && values.len() == targets;
                    *values.get(index).filter(|_| alone)?
                }
            };
            files.extend(self.files(given, depth)?);
            if files.len() > MAX_FILES {
                return None;
            }
        }
        Some(files)
    }

    /// Where the value starts that the name `list` is given by the one plain assignment to it, when the
    /// code only goes over the list or counts it otherwise (`for … in LIST:`, `len(LIST)`).
    fn only_set(&self, list: &str) -> Option<(usize, usize)> {
        let mut value = None;
        if !self.may_read_all() || self.lambdas().contains(&list) {
            return None;
        }
        for (part, at) in self.places() {
            if *self.token(part, at) != Token::Name(list) {
                continue;
            }
            let last = self.before(part, at, 1);
            if *last == Token::End && self.is_sign(part, at + 1, "=") && value.is_none() {
                value = Some((part, at + 2));
                continue;
            }
            let gone_over = *last == Token::Name("in") && self.is_sign(part, at + 1, ":");
            let counted = *self.before(part, at, 2) == Token::Name("len")
                && *last == Token::Sign("(")
                && self.is_sign(part, at + 1, ")");
            if !gone_over && !counted {
                return None;
            }
        }
        value
    }

    /// The bracket that closes the one at `open`.
    fn closing(&self, part: usize, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        (open..self.parts.get(part)?.len()).find(|at| {
            match self.token(part, *at) {
                Token::Sign("(" | "[" | "{") => depth += 1,
                Token::Sign(")" | "]" | "}") => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth == 0
        })
    }

    /// Whether the name at a place gets another value or function there.
    fn gets_value(&self, part: usize, at: usize) -> bool {
        let last = self.before(part, at, 1);
        if self.is_sign(part, at + 1, "(") {
            return *last == Token::Name("def");
        }
        let plain = *last == Token::End && self.is_sign(part, at + 1, "=");
        plain || self.parameter(part, at).is_some() || self.sets(part, at)
    }

    /// The end of the statement that a place is in.
    fn end(&self, part: usize, at: usize) -> usize {
        (at..)
            .find(|at| *self.token(part, *at) == Token::End)
            .unwrap_or(at)
    }

    /// The parameters of the lambdas, and the names in their defaults.
    fn lambdas(&self) -> Vec<&'a str> {
        let mut names = Vec::new();
        for (part, lambda) in self.places() {
            if *self.token(part, lambda) != Token::Name("lambda") {
                continue;
            }
            let mut depth = 0usize;
            for at in lambda + 1..self.end(part, lambda) {
                match self.token(part, at) {
                    Token::Sign("(" | "[" | "{") => depth += 1,
                    Token::Sign(")" | "]" | "}") => depth = depth.saturating_sub(1),
                    Token::Sign(":") if depth == 0 => break,
                    Token::Name(name) => names.push(*name),
                    _ => {}
                }
            }
        }
        names
    }

    /// The function and the index, when the name at a place is a plain parameter in its definition.
    fn parameter(&self, part: usize, at: usize) -> Option<(&'a str, usize)> {
        let plain = |token: &Token<'_>| matches!(token, Token::Name(_) | Token::Sign(","));
        let open = (0..at).rev().find(|at| !plain(self.token(part, *at)))?;
        let Token::Name(function) = self.before(part, open, 1) else {
            return None;
        };
        let defined =
            *self.before(part, open, 2) == Token::Name("def") && self.is_sign(part, open, "(");
        let alone = matches!(self.token(part, at + 1), Token::Sign("," | ")"));
        let index = (open..at).filter(|at| self.is_sign(part, *at, ",")).count();
        (defined && alone).then_some((function, index))
    }

    /// The file names that every call of `function` gives for its parameter `index`.
    fn given(&self, function: &str, index: usize, depth: usize) -> Option<Vec<String>> {
        let mut files = Vec::new();
        let mut definitions = 0;
        if !self.may_read_all() {
            return None;
        }
        for (part, at) in self.places() {
            if *self.token(part, at) != Token::Name(function) {
                continue;
            }
            match self.before(part, at, 1) {
                Token::Name("def") => definitions += 1,
                Token::Sign(".") => return None,
                _ => {
                    if !self.is_sign(part, at + 1, "(") {
                        return None;
                    }
                    let arguments = self.arguments(part, at + 1)?;
                    let by_place = arguments.iter().all(|argument| {
                        let spread =
                            matches!(self.token(part, argument.from), Token::Sign("*" | "**"));
                        !spread && !self.is_sign(part, argument.from + 1, "=")
                    });
                    files.extend(self.files(*arguments.get(index).filter(|_| by_place)?, depth)?);
                }
            }
        }
        (definitions == 1 && files.len() <= MAX_FILES).then_some(files)
    }

    /// Whether the name at a place may be set there, other than by a plain assignment or as a parameter that
    /// is followed.
    fn sets(&self, part: usize, at: usize) -> bool {
        let next = self.token(part, at + 1);
        let last = self.before(part, at, 1);
        let before = matches!(
            last,
            Token::Name("as" | "for" | "import" | "del" | "def" | "lambda")
        );
        let after = match next {
            Token::Sign(":=") => true,
            Token::Sign(sign) if sign.len() > 1 && sign.ends_with('=') => {
                !["==", "!=", "<=", ">="].contains(sign)
            }
            // `p: str = …`
            Token::Sign(":") => *last == Token::End,
            _ => false,
        };
        if before || after {
            return true;
        }
        // `for a, (b, p) in`, `as (a, p)`
        let listed = |token: &Token<'_>| {
            matches!(token, Token::Name(n) if !KEYWORDS.contains(n))
                || matches!(token, Token::Sign("," | "(" | ")" | "[" | "]" | "*"))
        };
        let mut earlier = (0..at).rev().map(|at| self.token(part, at));
        if matches!(
            earlier.find(|token| !listed(token)),
            Some(Token::Name("for" | "as"))
        ) {
            return true;
        }
        // Where the statement is, and how deep the name stands in it.
        let start = (0..at)
            .rev()
            .find(|at| *self.token(part, *at) == Token::End);
        let start = start.map_or(0, |end| end + 1);
        if !self.may_read(self.end(part, at) - start) {
            return true;
        }
        let mut open: Vec<usize> = Vec::new();
        let mut around = Vec::new();
        let mut assigned = false;
        for place in start..self.end(part, at) {
            if place == at {
                around.clone_from(&open);
            }
            match self.token(part, place) {
                Token::Sign("(" | "[" | "{") => open.push(place),
                Token::Sign(")" | "]" | "}") => _ = open.pop(),
                Token::Sign("=") => assigned |= place > at && open.is_empty(),
                _ => {}
            }
        }
        // Of a call or an index: `x[p] = …`, `f(p=1)`.
        let of = |open: &usize| match self.before(part, *open, 1) {
            Token::Name(name) => !KEYWORDS.contains(name),
            Token::Sign(")" | "]") => true,
            _ => false,
        };
        let defined = |open: &usize| *self.before(part, *open, 2) == Token::Name("def");
        let used = around.first().is_some_and(of);
        (assigned && !used) || around.iter().any(defined)
    }
}

#[cfg(test)]
mod tests {
    use super::opened;

    #[test]
    fn what_an_edit_opens() {
        for (code, files) in [
            (
                "p = 'a.md'; s = open(p).read()\nopen(p, 'w').write(s.replace('x', 'y'))",
                vec!["a.md"],
            ),
            (
                "from pathlib import Path\nPath('a').write_text(Path('b').read_text())",
                vec!["a", "b"],
            ),
            (
                "import io, pathlib\nio.open('a')\npathlib.Path('b').open()",
                vec!["a", "b"],
            ),
            (
                "r = 'x/'\ndef edit(p, n=1):\n    open(r + p)\nedit('a')\nedit('b', 2)",
                vec!["x/a", "x/b"],
            ),
            ("p = 'a'\nif 1:\n    p = 'b'\nopen(p)", vec!["a", "b"]),
            (
                "p = 'a'\ndef f():\n    global p\n    print(p, f'{p}', len(p))\nf(); open(p)",
                vec!["a"],
            ),
            // A loop over a list or tuple the code spells out, each name by its place; a path joined
            // of its parts.
            (
                "for p in ['a', 'b']:\n    open(p)",
                vec!["a", "b"],
            ),
            (
                "E = [\n    ('a', 'x', 'y'),\n    ('b', 'z', 'see c'),\n]\nfor p, old, new in E:\n    s = open(p).read().replace(old, new)\nprint(len(E))",
                vec!["a", "b"],
            ),
            (
                "from pathlib import Path\nR = Path('d')\nfor n, t in (('a', 'x'),):\n    f = R / n\n    f.write_text(t)",
                vec!["d/a"],
            ),
            (
                "from pathlib import Path\np = Path('d') / '/a'\np.read_text()",
                vec!["/a"],
            ),
            (
                "# open(x)\ns = \"\"\"open(x)\"\"\"; print(r'\\d', s)",
                vec![],
            ),
            (
                "print(f'{{open(x)}} {1:>{2}}', sorted([1], key=lambda a: -a))",
                vec![],
            ),
        ] {
            let read = opened(code).map(|read| read.files);
            assert_eq!(read, Some(files.map_to()), "{code}");
        }
    }

    /// A file the line hands the script is known by its place there, while the code only takes words out of
    /// `sys.argv`.
    #[test]
    fn a_file_the_line_names_is_known_by_its_place() {
        for (code, files, given) in [
            ("open(sys.argv[1])", vec![], vec![(1, false)]),
            (
                "from pathlib import Path\np = Path(sys.argv[2])\np.write_text(p.read_text())\nopen('a')",
                vec!["a"],
                vec![(2, false)],
            ),
            (
                "if len(sys.argv) < 2 or sys.argv[1] == '-h':\n    sys.exit('usage')\nfor p in sys.argv[1:]:\n    open(p)",
                vec![],
                vec![(1, true)],
            ),
            ("def f(p): open(p)\nf(sys.argv[1])\nf('a')", vec!["a"], vec![(1, false)]),
        ] {
            let read = opened(&format!("import sys\n{code}")).unwrap();
            assert_eq!((read.files, read.given), (files.map_to(), given), "{code}");
        }
        for code in [
            "open(sys.argv[0])",
            "open(sys.argv[-1])",
            "open(sys.argv[1:])",
            "open(sys.argv[1] + '/x')",
            "open('a/' + sys.argv[1])",
            "from pathlib import Path\n(Path('a') / sys.argv[1]).read_text()\nopen(Path(sys.argv[1]) / 'x')",
            "for p, q in sys.argv[1:]: open(p)",
            "for p in sys.argv: open(p)",
            // The code changes what the line gave it.
            "sys.argv[1] = 'a'\nopen(sys.argv[1])",
            "sys.argv[1] += 'a'\nopen(sys.argv[1])",
            "sys.argv[1:] = ['a']\nopen(sys.argv[1])",
            "sys.argv[1], x = 'a', 'b'\nopen(sys.argv[1])",
            "sys.argv = ['x', 'a']\nopen(sys.argv[1])",
            "for sys.argv[1] in ['a']: open(sys.argv[1])",
            "with open('a') as sys.argv[1]: open(sys.argv[1])",
            "sys.argv.insert(1, 'a')\nopen(sys.argv[1])",
            "v = sys.argv\nv[1] = 'a'\nopen(sys.argv[1])",
            "del sys.argv[1]\nopen(sys.argv[1])",
        ] {
            assert_eq!(opened(&format!("import sys\n{code}")), None, "{code}");
        }
    }

    /// A program whose words are strings of the code is known by its line.
    #[test]
    fn what_an_edit_starts() {
        for (code, runs) in [
            (
                "import subprocess\nsubprocess.run(['git', 'diff', \"it's\"], check=True, stdout=subprocess.PIPE)",
                vec![r"'git' 'diff' 'it'\''s'"],
            ),
            (
                "import subprocess\nsubprocess.check_output('git status | cat', shell=True, cwd='a', timeout=5)",
                vec!["git status | cat"],
            ),
            ("import subprocess\nprint('x')", vec![]),
        ] {
            let read = opened(code).map(|read| read.runs);
            assert_eq!(read, Some(runs.map_to()), "{code}");
        }
    }

    trait ToStrings {
        fn map_to(self) -> Vec<String>;
    }

    impl ToStrings for Vec<&str> {
        fn map_to(self) -> Vec<String> {
            self.into_iter().map(str::to_string).collect()
        }
    }

    #[test]
    fn code_that_may_open_more_is_not_understood() {
        for code in [
            // A file that is no string of the code.
            "open(x)",
            "open('a'.split()[0])",
            "open('a' if x else 'b')",
            "open('\\x61')",
            "open(f'{x}')",
            "open(file='a')",
            "open(*['a'])",
            "open(('a'))",
            "from pathlib import Path\nprint((Path('a') / x).read_text())",
            "x.p.read_text()",
            // A name that gets another value.
            "p = 'a'\np += x\nopen(p)",
            "p = 'a'\np: str = x\nopen(p)",
            "p = 'a'\nif x: p = y\nopen(p)",
            "p, q = 'a', x\nopen(p)",
            "p = q = 'a'\nopen(p)",
            "p = 'a'\nfor p in x: open(p)",
            "p = 'a'\nfor i, (j, p) in x: open(p)",
            "p = 'a'\n[p] = x\nopen(p)",
            "p = 'a'\n[0 for p in x if open(p)]",
            // A loop over what is not spelled out, or a list that changes.
            "for p in ['a', x]: open(p)",
            "for p, q in [('a', 'b'), x]: open(p)",
            "for p, q in [('a', 'b', 'c')]: open(p)",
            "for p in ['a'] + x: open(p)",
            "for p in ['a'][0]: open(p)",
            "for p in 'a': open(p)",
            "E = ['a']\nE.append(x)\nfor p in E: open(p)",
            "E = ['a']\nE += x\nfor p in E: open(p)",
            "E = ['a']\nE = x\nfor p in E: open(p)",
            "E = ['a'] + x\nfor p in E: open(p)",
            "E = ['a']\nF = E\nF.append(x)\nfor p in E: open(p)",
            "E = ['a']\nfor p in E[1:]: open(p)",
            "def f(E):\n    for p in E: open(p)\nf(x)",
            "from pathlib import Path\np = Path('a') / x\np.read_text()",
            "p = 'a'\nwith x as p: open(p)",
            "p = 'a'\nwith x as (q, p): open(p)",
            "p = 'a'\ntry: x\nexcept E as p: open(p)",
            "p = 'a'\nif (p := x): open(p)",
            "p = 'a'\nprint(f'{(p := x)}', open(p))",
            "p = 'a'\nf = lambda q, p: open(p)",
            "p = 'a'\nf = lambda q={1: 2}, p=x: open(p)",
            "p = 'a'\ndef f(*p): open(p)",
            "p = 'a'\ndef f(p=x): open(p)",
            "p = 'a'\nmatch x:\n  case p: open(p)",
            "def f(p): open(p)\nf('a')\nf(x)",
            "def f(p): open(p)\nf(p=x)",
            "def f(p): open(p)\nf(*x)",
            "def f(p): open(p)\nlist(map(f, x))",
            "def f(p): open(p)\ndef f(q, p): open(p)\nf('a')",
            // A function that is handed on, or not known.
            "o = open\no(x)",
            "list(map(open, x))",
            "sorted(x, key=open)",
            "from pathlib import Path\nr = Path(x).read_text\nr()",
            "from pathlib import Path as P\nP(x).read_text()",
            "import io\nsorted(x, key=io.FileIO)",
            "f(x)",
            "x['f'](y)",
            "(open)(x)",
            "x.load('a')",
            // A known name with another value.
            "str = x\nstr('a')",
            "def len(a): open(a)\nlen('a')",
            "def f(print): print('a')",
            "for str in x: str('a')",
            "open = x\nopen('a')",
            "[str('a') for str in x]",
            "f = lambda str: str('a')",
            "sorted(['a'], key=type(x))",
            // Modules, and what reaches everything.
            "import subprocess\nsubprocess.run(x)",
            "import subprocess\nsubprocess.run(['cat', x])",
            "import subprocess\nsubprocess.run(['sh'] + x)",
            "import subprocess\nsubprocess.run(['sh'], input='x')",
            "import subprocess\nsubprocess.run(['x'], executable='sh')",
            "import subprocess\nsubprocess.run(args=['sh'])",
            "import subprocess\nsubprocess.run(f'cat {x}', shell=True)",
            "import subprocess\nsubprocess.Popen(['sh'])",
            "import subprocess\nr = subprocess.run\nr(['sh'])",
            "import subprocess\nlist(map(subprocess.run, x))",
            "from subprocess import run\nrun(['sh'])",
            "import os\nos.system('x')",
            "import os\nos.replace('a', 'b')",
            "import os\nx = os.system",
            "import os as replace",
            "import sys\nsys.modules['os'].system('x')",
            "import re\nre.enum.sys",
            "from os import system as print",
            "from pathlib import Path\nPath('a').replace('b')",
            "exec('x')",
            "getattr(x, 'y')",
            "x.__class__",
            "class A: pass",
            "@x\ndef f(): pass",
            // Text that Python reads in another way, or not at all.
            "# coding: utf-7\nprint(1)",
            "x = `y`",
            "x = $y",
            "!cat x",
            "x = 'a",
            "x = (1",
            "\u{ff4f}pen(x)",
            "f'{x'",
        ] {
            assert_eq!(opened(code), None, "{code}");
        }
        // It stays quick when there is much to follow, in CPU time, which waiting for a core does
        // not add to: a busy machine once took 9.6 s of the time that passes.
        let cpu = crate::gate::thread_time();
        let many = format!(
            "p = 'a'\nx = [{}]\n{}",
            "p, ".repeat(20_000),
            "open(p)\n".repeat(5_000)
        );
        opened(&many);
        let cpu = crate::gate::thread_time().saturating_sub(cpu);
        assert!(cpu.as_secs() < 5, "{cpu:?} of CPU time");
    }
}

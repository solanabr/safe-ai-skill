//! How the readers of an env file read it: the shells that source it (sh, bash, dash, zsh,
//! ksh), Node's built-in parser (`node --env-file`, `process.loadEnvFile`, `util.parseEnv`) and
//! python-dotenv (`load_dotenv`, `dotenv_values`, interpolation on). Each model turns a file into
//! the statements its reader reads ([`Read`]): what it sets, and anything else it does with the
//! bytes (a command a shell runs, a line a loader cannot parse). Only parsing is modelled: a value
//! that depends on the environment at load time (a shell expansion, python-dotenv's `${…}`) is
//! [`Value::Computed`].
//!
//! The loader models follow Node 24's `src/node_dotenv.cc` and python-dotenv 1.1's `parser.py`
//! and `variables.py`; `tests/env_quoting.rs` checks them against the installed readers. The
//! shell model lexes POSIX quoting, escapes, substitutions, comments and here-documents and
//! parses compound commands, once for each shell where they differ (dash, bash, zsh, ksh). It
//! stops where a shell meets a syntax error ([`What::Stop`]): bash and zsh stop reading there,
//! dash exits, ksh, which parses a sourced file whole, runs none of it. A command that may end
//! the file as the shell runs it, or change variables other than by a plain assignment, is
//! [`What::Risky`]; so is an assignment that runs only on a condition. The model takes every
//! command to succeed and every file a `.` or `source` reads to exist, and evaluates no
//! condition.

use std::ops::Range;

/// A reader `env set` writes for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reader {
    /// dash, and sh where it is dash: POSIX quoting only.
    Dash,
    /// bash, and sh where it is bash.
    Bash,
    Zsh,
    Ksh,
    /// Node's built-in parser.
    Node,
    /// python-dotenv.
    PythonDotenv,
}

/// Every shell, for messages about them together.
pub const SHELLS: &str = "sh, bash, dash, zsh and ksh";

impl Reader {
    pub const ALL: [Reader; 6] = [
        Reader::Dash,
        Reader::Bash,
        Reader::Zsh,
        Reader::Ksh,
        Reader::Node,
        Reader::PythonDotenv,
    ];

    pub fn is_shell(self) -> bool {
        matches!(
            self,
            Reader::Dash | Reader::Bash | Reader::Zsh | Reader::Ksh
        )
    }

    /// How messages name it.
    pub fn name(self) -> &'static str {
        match self {
            Reader::Dash => "dash",
            Reader::Bash => "bash",
            Reader::Zsh => "zsh",
            Reader::Ksh => "ksh",
            Reader::Node => "Node's --env-file parser",
            Reader::PythonDotenv => "python-dotenv",
        }
    }

    /// The statements of `bytes` as this reader reads them; `None` when it cannot read the file
    /// at all (python-dotenv on a file that is not UTF-8).
    pub fn read(self, bytes: &[u8]) -> Option<Vec<Read>> {
        match self {
            Reader::Dash => Some(Shell::read(bytes, Dialect::Dash)),
            Reader::Bash => Some(Shell::read(bytes, Dialect::Bash)),
            Reader::Zsh => Some(Shell::read(bytes, Dialect::Zsh)),
            Reader::Ksh => Some(Shell::read(bytes, Dialect::Ksh)),
            Reader::Node => Some(node(bytes)),
            Reader::PythonDotenv => python_dotenv(bytes),
        }
    }
}

/// How messages name `readers` together: the shells first, sh among them when dash and bash both
/// are (sh is one or the other), then the loaders. "sh, bash and dash"; "zsh and ksh".
pub fn names(readers: &[Reader]) -> String {
    let order = [
        Reader::Bash,
        Reader::Dash,
        Reader::Zsh,
        Reader::Ksh,
        Reader::Node,
        Reader::PythonDotenv,
    ];
    let mut out: Vec<&str> = Vec::new();
    if readers.contains(&Reader::Dash) && readers.contains(&Reader::Bash) {
        out.push("sh");
    }
    out.extend(
        order
            .into_iter()
            .filter(|r| readers.contains(r))
            .map(Reader::name),
    );
    match out.split_last() {
        Some((last, [])) => last.to_string(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// One statement as a reader reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The bytes it covers, its line break included.
    pub span: Range<usize>,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// It sets `key`; `raw` is the value as the reader takes it before any load-time step.
    Set {
        key: Vec<u8>,
        value: Value,
        raw: Vec<u8>,
    },
    /// Anything else: a command a shell runs, a line a loader cannot parse.
    Other(Vec<u8>),
    /// A command a shell runs that may end the file there (`stops`: `exit`, a file it sources,
    /// an assignment to a read-only variable), or change variables other than by a plain
    /// assignment: those in `names` (`unset`, `read`, an assignment that runs only on a
    /// condition), with `loads` any (a file it sources). `why` says what it is, for messages: "it
    /// runs exit, return or exec".
    Risky {
        raw: Vec<u8>,
        why: &'static str,
        stops: bool,
        names: Vec<Vec<u8>>,
        loads: bool,
    },
    /// The reader reads nothing from here to the end of the file: a shell at a syntax error,
    /// or in a compound command the file never finishes. Why, for messages.
    Stop(&'static str),
}

/// Why a shell stops reading a file ([`What::Stop`]). bash, dash and zsh stop at a syntax
/// error, having run the lines before it; ksh parses a sourced file whole and runs none of it
/// ([`parses_whole`]).
pub const SYNTAX_ERROR: &str = "a syntax error";
pub const UNFINISHED: &str = "a compound command the file never finishes";
/// An operator (`|`, `&&`, `||`) the file ends before its command: what is written after it is
/// read as that command.
pub const PENDING: &str = "an operator the file ends before its command";
/// A function's `name()` (zsh's `()` too) the file ends before its body: what is written after it
/// is read as the body.
pub const PENDING_BODY: &str = "a function the file ends before its body";
/// A quote, substitution or here-document word the file never closes.
pub const OPEN: &str = "a quote or substitution the file never closes";
/// An operator in an array's words: bash reads the array at its assignment and goes on after the
/// error, at the next line.
pub const ARRAY_ERROR: &str = "an operator in an array's words";
/// A `;` with no command before it: bash and dash stop there, zsh and ksh read on. (Spelled out:
/// messages join their clauses with "; ".)
pub const EMPTY_COMMAND: &str = "a semicolon with no command before it";
/// A `&` with no command before it: ksh reads on.
pub const EMPTY_BACKGROUND: &str = "an ampersand with no command before it";

/// A function name ksh does not take: it says so when it runs the definition, or takes it for a
/// syntax error when it parses the file, by the name.
pub const BAD_FUNCTION_NAME: &str = "a function name it does not take";
/// A syntax error inside `$(…)` or backquotes: ksh meets it when it runs that line, bash 5 when
/// it parses the file, bash 3.2 when it runs the line, going on after it.
pub const SUBSTITUTION_ERROR: &str = "a syntax error inside a command substitution";
/// bash 3.2 (macOS's) stops at these; bash 5 reads past them.
pub const BASH_BANG: &str = "a ! with no command, which bash 3.2 stops at";
pub const BASH_PIPE_AMP: &str = "a |&, which bash 3.2 stops at";
/// bash 5 takes it for a pipe into the next command, on a line after it.
pub const BASH_PIPE_AMP_END: &str =
    "a |& that ends its line, which bash 5 takes for a pipe into the next command and bash 3.2 \
     stops at";
pub const BASH_FALLTHROUGH: &str = "a ;& or ;;& ending a case arm, which bash 3.2 stops at";
/// bash 3.2 takes `NAME=value(…)` for an array; bash 5 for a syntax error.
pub const BASH_ARRAY_VALUE: &str = "a value before an array's (, which bash 5 stops at";
/// ksh reads on past these, where the others stop, and what it makes of them this check does
/// not read: it may stop there, or take them for a syntax error as it parses the file.
pub const KSH_UNSURE: &str = "an operator with no command before it, which ksh may read past";
/// ksh takes some function names for a syntax error as it parses the file, and rejects others
/// as it runs the definition.
pub const KSH_NAME_UNSURE: &str =
    "a function name ksh may take for a syntax error, or reject as it runs the line";
/// An error in a `$(…)` whose `)` ksh may find elsewhere (after a `case` or a here-document in
/// it): one it may meet as it parses the file.
pub const KSH_SUBSTITUTION_UNSURE: &str =
    "a syntax error inside a command substitution, which ksh may meet as it parses the file";

/// Whether ksh may take what it stops at for `why` for a syntax error as it parses the file, or
/// may not: then it reads none of the file, or does not stop there.
pub fn ksh_unsure(why: &str) -> bool {
    [KSH_UNSURE, KSH_NAME_UNSURE, KSH_SUBSTITUTION_UNSURE].contains(&why)
}

/// Whether a shell that stops for `why` may not: one version stops and another reads past it, or
/// it meets the error only when it runs the line, if at all.
pub fn may_stop(why: &str) -> bool {
    [
        BAD_FUNCTION_NAME,
        SUBSTITUTION_ERROR,
        BASH_BANG,
        BASH_PIPE_AMP,
        BASH_PIPE_AMP_END,
        BASH_FALLTHROUGH,
        BASH_ARRAY_VALUE,
    ]
    .contains(&why)
        || ksh_unsure(why)
}

/// zsh, at a `(` glued to a word: where the command ends, after the `&` that sends it to the
/// background, when it does on its line; past the pattern's groups (with blanks and `|` in
/// them, and line continuations) and the pipeline's other commands. None where a line break, a
/// `;`, `&&` or `||` ends it first, or a quote, `$(` or a backquote in it may make zsh read it
/// otherwise.
fn zsh_backgrounded(s: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = from;
    while let Some(&c) = s.get(i) {
        match c {
            b'\\' => i += 1,
            b'\'' | b'"' | b'`' => return None,
            b'$' if s.get(i + 1) == Some(&b'(') => return None,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'\n' | b';' => return None,
            b'&' if s.get(i + 1) == Some(&b'&') => return None,
            b'|' if depth == 0 && s.get(i + 1) == Some(&b'|') => return None,
            b'&' => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// What ksh makes of a function name it does not take: a syntax error as it parses the file (an
/// expansion, a leading `[` or `~`, an assignment), or an error as it runs the definition (a
/// name of plain or quoted characters); after a pattern character, which may open a pattern of
/// its own, or with another `=` or a `$'…'` in it, either.
enum KshName {
    Parses,
    Runs,
    Unsure,
}

fn ksh_name(s: &[u8], words: &[Word]) -> KshName {
    let mut unsure = false;
    for word in words {
        let plain = |k: usize, set: &[u8]| {
            word.text
                .get(k)
                .is_some_and(|&(b, m)| m == Mark::Plain && set.contains(&b))
        };
        let equals = word
            .text
            .iter()
            .position(|&(b, m)| m == Mark::Plain && b == b'=');
        let assigns = equals
            .is_some_and(|k| is_name(&word.text[..k].iter().map(|&(b, _)| b).collect::<Vec<u8>>()));
        let ansi = s
            .get(word.span.clone())
            .is_some_and(|raw| raw.windows(2).any(|w| w == b"$'"));
        let last = word.text.len().saturating_sub(1);
        // A `{` with more after it, which may open a brace expansion.
        let brace = word
            .text
            .iter()
            .enumerate()
            .any(|(k, &(b, m))| m == Mark::Plain && b == b'{' && k < last);
        // A `[` or `~` that starts it, with more after it (`[` alone it takes as it runs).
        if word.text.iter().any(|&(_, m)| m == Mark::Expansion) && !ansi
            || assigns
            || (plain(0, b"[~") && word.text.len() > 1)
            || brace
        {
            return KshName::Parses;
        }
        // The plain characters ksh is known to reject only as it runs the definition; any
        // other is a "may".
        let alone = word.text.len() == 1;
        let known = word.text.iter().enumerate().all(|(k, &(b, m))| {
            m != Mark::Plain
                || b.is_ascii_alphanumeric()
                || (b"_-.^,!~".contains(&b) && !(alone && b == b'~'))
                || (b == b'{' && k == last)
                || (matches!(b, b'=' | b'[') && alone)
        });
        unsure |= !known || ansi;
    }
    match unsure {
        true => KshName::Unsure,
        false => KshName::Runs,
    }
}

/// Whether ksh may find the `)` of a `$(…)` elsewhere than this check: after a `case`, which
/// takes a `)` for a pattern's, or a here-document, which takes the lines after it.
fn scans_apart(inside: &[u8]) -> bool {
    let word = |w: &[u8]| {
        inside.windows(w.len()).enumerate().any(|(k, x)| {
            x == w
                && (k == 0 || !inside[k - 1].is_ascii_alphanumeric())
                && inside
                    .get(k + w.len())
                    .is_none_or(|b| !b.is_ascii_alphanumeric())
        })
    };
    word(b"case") || inside.windows(2).any(|w| w == b"<<")
}

/// A ksh pattern group after its `(`, from `from` on.
enum Group {
    /// Closed by the `)` here.
    Closed(usize),
    /// A `}` or `]` with nothing in it to close, or a `[` it never closes before a `)`: a
    /// syntax error.
    Broken,
    /// The file ends in it.
    Open,
}

fn ksh_group(s: &[u8], from: usize) -> Group {
    let (mut depth, mut braces) = (0usize, 0usize);
    let mut i = from;
    while let Some(&c) = s.get(i) {
        match c {
            b'\\' => i += 1,
            b'\'' => match s
                .get(i + 1..)
                .and_then(|r| r.iter().position(|&b| b == b'\''))
            {
                Some(k) => i += k + 1,
                None => return Group::Open,
            },
            b'"' => {
                i += 1;
                loop {
                    match s.get(i) {
                        None => return Group::Open,
                        Some(b'"') => break,
                        Some(b'\\') => i += 2,
                        Some(_) => i += 1,
                    }
                }
            }
            // A bracket expression, up to its `]` (a `)` in it too). With none, ksh takes a
            // `)` after it for a syntax error; with neither, it reads to the end of the file.
            b'[' => match s
                .get(i + 1..)
                .and_then(|r| r.iter().position(|&b| b == b']'))
            {
                Some(k) => i += k + 1,
                None if s[i + 1..].contains(&b')') => return Group::Broken,
                None => return Group::Open,
            },
            b'{' => braces += 1,
            b'}' if braces == 0 => return Group::Broken,
            b'}' => braces -= 1,
            b']' => return Group::Broken,
            b'(' => depth += 1,
            b')' if depth == 0 => return Group::Closed(i),
            b')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    Group::Open
}

/// The `)` that closes a `$(` from `from` on, past quotes, comments and parentheses opened after
/// it: where ksh goes on after a syntax error in the commands of one.
fn closing_paren(s: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = from;
    while let Some(&c) = s.get(i) {
        match c {
            b'\\' => i += 1,
            b'\'' => i += s.get(i + 1..)?.iter().position(|&b| b == b'\'')? + 1,
            b'"' => {
                i += 1;
                while *s.get(i)? != b'"' {
                    i += if s[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'#' if i == from || matches!(s[i - 1], b' ' | b'\t' | b'\n' | b';' | b'(') => {
                i += s[i..].iter().position(|&b| b == b'\n')?;
            }
            b'(' => depth += 1,
            b')' if depth == 0 => return Some(i),
            b')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether ksh, which parses a sourced file whole before it runs any of it, reads none of a file
/// it reads as `whats`: one with a syntax error it meets as it parses the file.
pub fn parses_whole<'a>(whats: impl IntoIterator<Item = &'a What>) -> bool {
    whats
        .into_iter()
        .any(|what| matches!(what, What::Stop(why) if !may_stop(why)))
}

/// Whether a shell that stops for `why` has read the lines after where it stopped into what it
/// left open (a quote, a compound command), rather than stopping at one point.
pub fn runs_on(why: &str) -> bool {
    why == OPEN || why == UNFINISHED || why == PENDING || why == PENDING_BODY
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// What the reader stores.
    Exact(Vec<u8>),
    /// Worked out at load time from something else.
    Computed,
    /// No value at all (python-dotenv's `KEY` alone).
    Absent,
}

// ---- The shells ---------------------------------------------------------------------------------

/// The shell a [`Shell`] reads as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Dash,
    Bash,
    Zsh,
    Ksh,
}

impl Dialect {
    /// `$'…'` quotes, `NAME=(…)` arrays, `NAME+=value` and `((…))`: every shell but dash.
    fn extended(self) -> bool {
        self != Dialect::Dash
    }

    /// The last part of a pipeline runs in the shell itself, not in a subshell.
    fn keeps_last_part(self) -> bool {
        matches!(self, Dialect::Zsh | Dialect::Ksh)
    }
}

/// What a byte of a word is after quote removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Plain,
    Quoted,
    /// Stands for an expansion (`$x`, `${…}`, `$(…)`, a backquote, `$'…'`).
    Expansion,
}

/// A compound command the file has opened, and which of its parts the shell is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `if`: its condition (`Head`), then the commands after `then`, then after `else`.
    If(Part),
    /// `case`: a pattern is due (`Head`), or an arm's commands.
    Case(Part),
    /// `while`, `until`, `for`, `select`: its condition or header, then the commands after `do`.
    Loop(Part),
    /// `{ … }`, and zsh's `() { … }`, which runs at once.
    Brace,
    /// `( … )`: a subshell, whose variables do not outlive it.
    Paren,
    /// A function's body in `{ … }`, which sourcing the file does not run.
    Function,
    /// A function's body in `( … )`: closed by a `)`, where a `{ … }` body is by a `}`.
    FunctionParen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Head,
    Body,
    Else,
}

/// An open compound command.
struct Open {
    kind: Kind,
    /// Where it starts: a syntax error inside it costs all of it.
    at: usize,
    /// The current part has a command; none may be empty.
    filled: bool,
    /// The first read inside it.
    first: usize,
    /// The list it is part of, restored when it closes: its first read, and whether it runs on
    /// a condition.
    outer_first: usize,
    outer_conditional: bool,
    /// It is a pipeline's next part.
    piped: bool,
    /// It is a function's body (`f() if …; fi`), which sourcing the file does not run.
    body: bool,
}

/// One word of a command.
struct Word {
    span: Range<usize>,
    text: Vec<(u8, Mark)>,
    /// A quote or substitution the file never closes.
    open: bool,
    /// A substitution in it is a syntax error, or it nests deeper than [`MAX_DEPTH`].
    broken: bool,
    /// What breaks it is a syntax error inside a substitution.
    broken_inside: bool,
    /// A redirection, its target included, rather than a word.
    redirect: bool,
    /// The `()` of a function definition.
    function: bool,
    /// What in it may stop the shell as it expands it.
    stops: Option<&'static str>,
    /// A quote in it, even an empty one (`}''`): no reserved word, then.
    quoted: bool,
}

impl Word {
    fn at(span: Range<usize>) -> Word {
        Word {
            span,
            text: Vec::new(),
            open: false,
            broken: false,
            broken_inside: false,
            redirect: false,
            function: false,
            stops: None,
            quoted: false,
        }
    }

    /// The word when it is all plain bytes (a reserved word can only be that).
    fn plain(&self) -> Option<Vec<u8>> {
        let plain = !self.redirect
            && !self.function
            && !self.open
            && !self.quoted
            && self.text.iter().all(|&(_, m)| m == Mark::Plain);
        plain.then(|| self.text.iter().map(|&(b, _)| b).collect())
    }
}

// Why a command is [`What::Risky`], as a clause about it.
const ENDS: &str = "it runs exit, return or exec";
const LEAVES_LOOP: &str = "it runs break or continue outside a loop";
const SHIFTS: &str = "it runs shift, which fails when there is nothing to shift";
const OPTIONS: &str = "it sets a shell option or alias, which changes how the lines after it read";
const UNSET_STOPS: &str = "it expands ${…?}, which ends the file when that variable is unset";
const BAD_SUBSTITUTION: &str = "it holds a ${…} the shell cannot read";
const ZSH_SUBSCRIPT: &str =
    "it holds a $name[ or $=[, which zsh reads as a subscript and stops at when it cannot";
const BAD_NAME: &str = "it exports or declares a name that is no variable name";
const EXPORT_OPTION: &str = "it gives export an option";
const READ_ONLY: &str = "it assigns a variable made read-only before it";
const ARRAY_DECLARED: &str =
    "it declares a plain value for a variable made an array before it, which zsh stops at";
const LOCAL: &str = "it runs local outside a function";
const SOURCES: &str = "it sources a file, which may set any variable";
const EVALS: &str = "it evaluates a string, which may do anything";
const EXPANDED: &str =
    "it exports or declares what an expansion names, which may be no variable name, or any";
const KSH_ASSIGNMENT: &str =
    "it assigns a dotted or $ name, which ksh stops at when it cannot make the assignment";
const LOADS: &str = "it runs a direnv function that loads variables";
const PATHS: &str = "it runs a direnv function that changes a path variable";
const CALLS: &str = "it calls a function the file defines";
const ZSH_EXPANDS: &str =
    "it starts a word with ~name or =command, which ends the file when zsh cannot resolve it";
const PATTERN: &str =
    "it holds a pattern (*, ? or [), which ends the file in zsh when no file matches";
const EXPORT_FUNCTION: &str = "it defines a function named export";
const CONDITIONAL: &str = "it runs only on a condition (in an if, case, loop or && or || list)";
const UNSETS: &str = "it runs unset";
const READS: &str = "it reads input into variables";
const DECLARES: &str = "it gives variables attributes that change their values";
const ARITHMETIC: &str = "it evaluates an arithmetic command, which can assign variables";

/// Special builtins: assignments before one stay set.
const SPECIAL: &[&[u8]] = &[
    b":",
    b".",
    b"break",
    b"continue",
    b"eval",
    b"exec",
    b"exit",
    b"export",
    b"readonly",
    b"return",
    b"set",
    b"shift",
    b"times",
    b"trap",
    b"unset",
];

/// direnv functions that load variables from elsewhere.
const LOADERS: &[&[u8]] = &[
    b"dotenv",
    b"dotenv_if_exists",
    b"source_env",
    b"source_env_if_exists",
    b"source_up",
    b"source_up_if_exists",
    b"source_url",
    b"use",
    b"layout",
    b"load_prefix",
];

/// How deep quotes and substitutions may nest before the model takes the word for a syntax
/// error.
const MAX_DEPTH: usize = 64;

fn risky(raw: Vec<u8>, why: &'static str, stops: bool, names: Vec<Vec<u8>>, loads: bool) -> What {
    What::Risky {
        raw,
        why,
        stops,
        names,
        loads,
    }
}

struct Shell<'a> {
    s: &'a [u8],
    i: usize,
    dialect: Dialect,
    /// Here-documents whose bodies start on the next line: delimiter, leading tabs stripped,
    /// the body expanded (an unquoted delimiter).
    heredocs: Vec<(Vec<u8>, bool, bool)>,
    blocks: Vec<Open>,
    reads: Vec<Read>,
    /// A command may start here: an operator here is a syntax error.
    expect: bool,
    /// An operator (`|`, `&&`, `||`) waits for its command, across line breaks: where the list
    /// it is in starts.
    pending: Option<usize>,
    /// ksh has read past a `;` after the `&&` or `||` that waits.
    semi_skipped: bool,
    /// Where the current list starts, and its first read, which a `&` sends to the background.
    list_at: usize,
    list_first: usize,
    /// The rest of the current list runs on a condition (after `&&` or `||`).
    conditional: bool,
    /// The next command is a pipeline's next part.
    piped: bool,
    /// The reads of the last command, simple or compound, and whether it was assignments only.
    last: Range<usize>,
    last_assignments: bool,
    /// After a function's `name()`: its body is due.
    function: bool,
    /// After zsh's `()`: a `{ … }` that runs at once is due.
    anonymous: bool,
    /// Where the function whose body is due starts.
    due_at: usize,
    /// Variables made read-only; variables whose attributes change the values they are given;
    /// functions the file defines.
    readonly: Vec<Vec<u8>>,
    attributes: Vec<Vec<u8>>,
    functions: Vec<Vec<u8>>,
    /// zsh: variables made arrays, which a declaration (`export NAME=value`) stops at.
    arrays: Vec<Vec<u8>>,
    /// Reading a `$(…)`: the `)` that closes it ends the reading, there.
    nested: bool,
    /// dash, reading backquotes: a word that ends a list (`fi`, `)`, `;;`…) where a list may
    /// end ends the reading, there; dash ignores what follows it.
    backquoted: bool,
    /// The command being read follows `&&`, `||` or `|`.
    operand: bool,
    /// The compound command opened next is a function's body.
    body_next: bool,
    closed_at: Option<usize>,
    /// What in the word being lexed may stop the shell; a substitution in it is a syntax error.
    word_stops: Option<&'static str>,
    word_broken: bool,
    word_broken_inside: bool,
    /// ksh: the first error it meets only as it runs a line, where it stops unless it finds a
    /// syntax error as it parses the rest of the file (then it runs none of it).
    deferred: Option<(usize, &'static str)>,
    /// ksh: the word being lexed is broken by an error it may meet as it parses the file.
    broken_unsure: bool,
    /// The word being lexed is a command's first.
    first_word: bool,
    depth: usize,
    stopped: bool,
}

impl<'a> Shell<'a> {
    fn new(s: &'a [u8], dialect: Dialect, depth: usize) -> Shell<'a> {
        Shell {
            s,
            i: 0,
            dialect,
            heredocs: Vec::new(),
            blocks: Vec::new(),
            reads: Vec::new(),
            expect: true,
            pending: None,
            semi_skipped: false,
            list_at: 0,
            list_first: 0,
            conditional: false,
            piped: false,
            last: 0..0,
            last_assignments: false,
            function: false,
            anonymous: false,
            due_at: 0,
            readonly: Vec::new(),
            attributes: Vec::new(),
            functions: Vec::new(),
            arrays: Vec::new(),
            nested: false,
            backquoted: false,
            operand: false,
            body_next: false,
            closed_at: None,
            word_stops: None,
            word_broken: false,
            word_broken_inside: false,
            deferred: None,
            broken_unsure: false,
            first_word: false,
            depth,
            stopped: false,
        }
    }

    fn read(s: &'a [u8], dialect: Dialect) -> Vec<Read> {
        let mut sh = Shell::new(s, dialect, 0);
        sh.run();
        sh.finish();
        sh.reads
    }

    /// The end of the file: an operator still waiting for its command, or a function for its
    /// body, is a syntax error; a compound command the file never finishes runs none of it.
    fn finish(&mut self) {
        if self.stopped {
            return;
        }
        // zsh runs a list the file ends in after `&&` or `||` (not after `|`).
        if let Some(at) = self.pending {
            if self.dialect != Dialect::Zsh || self.piped {
                return self.stop(at, PENDING);
            }
            self.pending = None;
        }
        if self.function || self.anonymous {
            return self.stop(self.due_at, PENDING_BODY);
        }
        if let Some(at) = self.blocks.first().map(|open| open.at) {
            return self.stop(at, UNFINISHED);
        }
        if let Some((at, why)) = self.deferred.take() {
            self.stop_here(at, why);
        }
    }

    /// A syntax error at `at`: the shells stop reading the file (ksh may not, at a word an
    /// error broke that it may meet only as it runs the line).
    fn syntax_error(&mut self, at: usize) {
        match std::mem::take(&mut self.broken_unsure) {
            true => self.stop(at, KSH_SUBSTITUTION_UNSURE),
            false => self.stop(at, SYNTAX_ERROR),
        }
    }

    /// The shell stops reading at `at`, for `why`. Nothing on that line runs, nor any of a
    /// compound command open around it.
    fn stop(&mut self, at: usize, why: &'static str) {
        // ksh: one a version may read past, after an error ksh meets as it runs a line before
        // it, is that error; a syntax error it meets as it parses the file, or may, is where
        // it stops.
        match self.deferred.take() {
            Some((first, early)) if may_stop(why) && !ksh_unsure(why) => {
                self.stop_here(first, early)
            }
            _ => {
                let at = self.stopping_at(at);
                self.stop_here(at, why)
            }
        }
    }

    /// Where a stop at `at` stops the shell: at the compound command open around it, and at
    /// the start of a list the error is in (`a &&` on one line, the error on the next): the
    /// shells parse it whole before they run any of it.
    fn stopping_at(&self, at: usize) -> usize {
        let at = self.blocks.first().map_or(at, |open| open.at.min(at));
        match self.pending.is_some() || self.operand {
            true => self.list_at.min(at),
            false => at,
        }
    }

    /// ksh, at an error it meets only as it runs the line: it parses the whole file before it runs
    /// any of it, so this check reads on for a syntax error after it.
    fn defer(&mut self, at: usize, why: &'static str) {
        if self.deferred.is_none() {
            self.deferred = Some((self.stopping_at(at), why));
        }
    }

    fn stop_here(&mut self, at: usize, why: &'static str) {
        let line = self.s[..at.min(self.s.len())]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |k| k + 1);
        let mut first = self.reads.len();
        while first > 0 && self.reads[first - 1].span.end > line {
            first -= 1;
        }
        let start = self
            .reads
            .get(first)
            .map_or(line, |r| r.span.start.min(line));
        self.reads.truncate(first);
        self.reads.push(Read {
            span: start..self.s.len(),
            what: What::Stop(why),
        });
        self.blocks.clear();
        self.heredocs.clear();
        self.i = self.s.len();
        self.stopped = true;
    }

    fn peek(&self, k: usize) -> Option<u8> {
        self.s.get(self.i + k).copied()
    }

    fn advance(&mut self, n: usize) {
        self.i = (self.i + n).min(self.s.len());
    }

    fn find(&self, byte: u8) -> Option<usize> {
        self.s[self.i..]
            .iter()
            .position(|&b| b == byte)
            .map(|k| self.i + k)
    }

    fn push(&mut self, span: &Range<usize>, what: What) {
        self.reads.push(Read {
            span: span.clone(),
            what,
        });
    }

    fn top(&self) -> Option<Kind> {
        self.blocks.last().map(|open| open.kind)
    }

    fn filled(&self) -> bool {
        self.blocks.last().is_some_and(|open| open.filled)
    }

    /// The current part of the innermost compound command now has a command.
    fn fill(&mut self) {
        if let Some(open) = self.blocks.last_mut() {
            open.filled = true;
        }
    }

    /// The innermost compound command goes on to its part `kind`, which needs a command too.
    fn next_part(&mut self, kind: Kind) {
        if let Some(open) = self.blocks.last_mut() {
            open.kind = kind;
            open.filled = false;
        }
    }

    fn open(&mut self, kind: Kind, at: usize, piped: bool) {
        self.blocks.push(Open {
            kind,
            at,
            filled: false,
            first: self.reads.len(),
            outer_first: self.list_first,
            outer_conditional: self.conditional,
            piped,
            body: std::mem::take(&mut self.body_next),
        });
        self.list_first = self.reads.len();
        self.conditional = false;
    }

    /// The innermost compound command ends: a subshell's variables, a function body's, and
    /// those of a pipeline part bash and dash run in a subshell, do not stay.
    fn close(&mut self) {
        let Some(open) = self.blocks.pop() else {
            return;
        };
        let range = open.first..self.reads.len();
        let apart = open.body
            || matches!(
                open.kind,
                Kind::Paren | Kind::Function | Kind::FunctionParen
            )
            || (open.piped && !self.dialect.keeps_last_part());
        if apart {
            self.drop_effects(range.clone());
        }
        self.list_first = open.outer_first;
        self.conditional = open.outer_conditional;
        self.last = range;
        self.last_assignments = false;
        self.fill();
        self.expect = false;
    }

    /// The reads in `range` change nothing in the shell: a subshell's, a function body's, a
    /// background command's.
    fn drop_effects(&mut self, range: Range<usize>) {
        for read in &mut self.reads[range] {
            if matches!(read.what, What::Set { .. } | What::Risky { .. }) {
                let text = &self.s[read.span.clone()];
                read.what = What::Other(text.strip_suffix(b"\n").unwrap_or(text).to_vec());
            }
        }
    }

    /// The assignments in `range` run only on a condition.
    fn make_conditional(&mut self, range: Range<usize>) {
        for read in &mut self.reads[range] {
            if let What::Set { key, .. } = &read.what {
                let text = &self.s[read.span.clone()];
                let raw = text.strip_suffix(b"\n").unwrap_or(text).to_vec();
                read.what = risky(raw, CONDITIONAL, false, vec![key.clone()], false);
            }
        }
    }

    /// Commands here run only on a condition: in an `if`, `case` or loop, or after `&&` or `||`.
    fn on_condition(&self) -> bool {
        self.conditional
            || self.blocks.iter().any(|open| {
                open.outer_conditional
                    || matches!(open.kind, Kind::If(_) | Kind::Case(_) | Kind::Loop(_))
            })
    }

    /// Commands here change the shell itself: not in a subshell or a function body.
    fn here(&self) -> bool {
        !self.blocks.iter().any(|open| {
            open.body
                || matches!(
                    open.kind,
                    Kind::Paren | Kind::Function | Kind::FunctionParen
                )
        })
    }

    fn end_list(&mut self) {
        self.list_first = self.reads.len();
        self.conditional = false;
        self.piped = false;
        self.operand = false;
    }

    fn run(&mut self) {
        while !self.stopped {
            self.blanks();
            let Some(c) = self.peek(0) else { break };
            let at = self.i;
            if self.top() == Some(Kind::Case(Part::Head)) && !matches!(c, b'\n' | b'#') {
                self.pattern();
                continue;
            }
            match c {
                b'\n' => {
                    self.i += 1;
                    if !self.bodies() {
                        return self.syntax_error(at);
                    }
                    if self.pending.is_none() {
                        self.end_list();
                    }
                    self.expect = true;
                }
                b'#' => self.comment(),
                // `;;`, `;&` and `;;&` end an arm of a `case`; a pattern is due.
                b';' if self.top() == Some(Kind::Case(Part::Body))
                    && matches!(self.peek(1), Some(b';' | b'&')) =>
                {
                    if self.pending.is_some() {
                        return self.syntax_error(at);
                    }
                    // `;&` falls through to the next arm: dash takes none, bash 3.2 neither;
                    // `;;&` tests the next: bash 5 only.
                    let fall = match (self.peek(1), self.peek(2)) {
                        (Some(b'&'), _) => Some(false),
                        (Some(b';'), Some(b'&')) => Some(true),
                        _ => None,
                    };
                    if let Some(tests) = fall {
                        match self.dialect {
                            Dialect::Bash => return self.stop(at, BASH_FALLTHROUGH),
                            Dialect::Dash => return self.syntax_error(at),
                            Dialect::Zsh | Dialect::Ksh if tests => return self.syntax_error(at),
                            _ => {}
                        }
                    }
                    self.i += 2;
                    if self.peek(0) == Some(b'&') {
                        self.i += 1;
                    }
                    self.next_part(Kind::Case(Part::Head));
                    self.end_list();
                    self.expect = true;
                }
                // dash, reading backquotes: a `;;` where a list may end ends the reading.
                b';' if self.backquoted
                    && self.top().is_none()
                    && self.pending.is_none()
                    && self.peek(1) == Some(b';') =>
                {
                    self.i = self.s.len();
                }
                // A `;` or `&` with no command before it: zsh and ksh read on past a `;`, ksh
                // past a `&`.
                b';' | b'&'
                    if self.expect
                        && self.pending.is_none()
                        && self.peek(1) != Some(c)
                        && !(c == b';' && self.peek(1) == Some(b'&')) =>
                {
                    self.i += 1;
                    match (c, self.dialect) {
                        // zsh and ksh take it for the command a block's part needs (`then ; fi`).
                        (b';', Dialect::Zsh) => self.fill(),
                        // ksh reads on past it to a word, not to a redirection or another `;`,
                        // nor inside `$(…)`; past it to a `|` or `&` too, making of that what
                        // this check does not read.
                        (b';', Dialect::Ksh) if self.nested => return self.stop(at, EMPTY_COMMAND),
                        // Not in an `if`'s or a loop's condition, nor to a compound command
                        // (`if`, a loop, `case`, `{`, `(`…).
                        (b';', Dialect::Ksh)
                            if matches!(
                                self.top(),
                                Some(Kind::If(Part::Head) | Kind::Loop(Part::Head))
                            ) =>
                        {
                            return self.syntax_error(at)
                        }
                        (b';', Dialect::Ksh) => {
                            self.blanks();
                            let word_end = self.s[self.i..]
                                .iter()
                                .position(|b| b" \t\n;&|()<>".contains(b))
                                .map_or(self.s.len(), |k| self.i + k);
                            let opens = matches!(
                                &self.s[self.i..word_end],
                                b"if"
                                    | b"while"
                                    | b"until"
                                    | b"for"
                                    | b"case"
                                    | b"select"
                                    | b"function"
                            );
                            if matches!(self.peek(0), Some(b'{' | b'(')) || opens {
                                return self.syntax_error(self.i);
                            }
                            if matches!(self.peek(0), Some(b'&' | b'|')) {
                                return self.stop(self.i, KSH_UNSURE);
                            }
                            if matches!(self.peek(0), Some(b'<' | b'>' | b';'))
                                || self.fd_redirect()
                            {
                                return self.syntax_error(self.i);
                            }
                            self.fill();
                        }
                        // ksh reads on past a `&` alone on its line, but not one that ends the
                        // file: only comments after it, and no line break at its end.
                        (b'&', Dialect::Ksh)
                            if matches!(
                                self.s[self.i..].iter().find(|&&b| b != b' ' && b != b'\t'),
                                Some(b'\n' | b'#')
                            ) && (self.s.last() == Some(&b'\n')
                                || commands_follow(&self.s[self.i..])) => {}
                        // ksh reads on past one before a word too; not before a `;` or `|`.
                        (b'&', Dialect::Ksh)
                            if !matches!(
                                self.s[self.i..].iter().find(|&&b| b != b' ' && b != b'\t'),
                                Some(b'\n' | b'#' | b';' | b'|') | None
                            ) =>
                        {
                            return self.stop(at, KSH_UNSURE)
                        }
                        (b';', _) => return self.stop(at, EMPTY_COMMAND),
                        _ => return self.stop(at, EMPTY_BACKGROUND),
                    }
                }
                b';' | b'&' | b'|' => {
                    // After a function's `name()`, before its body: zsh takes a `;`, its body
                    // after it; any other operator is a syntax error (ksh reads on past a `|`
                    // or `&`, with a meaning of its own: taken for one too).
                    if self.function {
                        if c == b';' && self.dialect == Dialect::Zsh && self.peek(1) != Some(b';') {
                            self.i += 1;
                            continue;
                        }
                        if c != b';' && self.dialect == Dialect::Ksh {
                            return self.stop(at, KSH_UNSURE);
                        }
                        return self.syntax_error(at);
                    }
                    // After `&&` or `||` (zsh: or `|`), zsh reads past a `;` as past a line
                    // break, ksh past one. ksh reads a `&` after any of them as the end of the
                    // list, in the background, and runs the command after it on that line to
                    // no effect (`x | & y`, `a && & b`).
                    if self.expect && self.pending.is_some() {
                        let token = matches!(self.peek(1), Some(b';' | b'&' | b'|'));
                        match (c, self.dialect) {
                            (b';', Dialect::Zsh) if !token => {
                                self.i += 1;
                                continue;
                            }
                            (b';', Dialect::Ksh) if !token && !self.piped && !self.semi_skipped => {
                                self.i += 1;
                                self.semi_skipped = true;
                                continue;
                            }
                            (b'&', Dialect::Ksh) if !matches!(self.peek(1), Some(b';' | b'&')) => {
                                self.i += 1;
                                self.pending = None;
                                self.piped = false;
                                self.end_list();
                                self.blanks();
                                if !matches!(self.peek(0), None | Some(b'\n' | b'#' | b';')) {
                                    let first = self.reads.len();
                                    self.command();
                                    if self.stopped {
                                        return;
                                    }
                                    self.drop_effects(first..self.reads.len());
                                }
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if self.expect {
                        return self.syntax_error(at);
                    }
                    self.i += 1;
                    match (c, self.peek(0)) {
                        (b'&', Some(b'&')) | (b'|', Some(b'|')) => {
                            self.i += 1;
                            self.pending = Some(self.list_at);
                            self.conditional = true;
                            self.semi_skipped = false;
                        }
                        // `&|`: ksh takes it for a pipe.
                        (b'&', Some(b'|')) if self.dialect == Dialect::Ksh => {
                            self.i += 1;
                            self.drop_effects(self.last.clone());
                            self.pending = Some(self.list_at);
                            self.piped = true;
                        }
                        // `|&`: dash (and bash before 4) takes it for a syntax error, ksh for a
                        // co-process in the background, zsh for a pipe.
                        (b'|', Some(b'&')) if self.dialect != Dialect::Zsh => {
                            match self.dialect {
                                Dialect::Bash => {
                                    let rest = &self.s[self.i + 1..];
                                    let end = rest.iter().position(|&b| b == b'\n');
                                    let line = &rest[..end.unwrap_or(rest.len())];
                                    let word = line
                                        .iter()
                                        .position(|&b| b != b' ' && b != b'\t')
                                        .map(|k| line[k]);
                                    return match word {
                                        Some(b'#') | None if end.is_some() => {
                                            self.stop(at, BASH_PIPE_AMP_END)
                                        }
                                        _ => self.stop(at, BASH_PIPE_AMP),
                                    };
                                }
                                Dialect::Dash => return self.syntax_error(at),
                                _ => {}
                            }
                            self.i += 1;
                            self.drop_effects(self.last.clone());
                            self.end_list();
                        }
                        (b'|', next) => {
                            if next == Some(b'&') {
                                self.i += 1;
                            }
                            // Every part of a pipeline but the last runs in a subshell.
                            self.drop_effects(self.last.clone());
                            self.pending = Some(self.list_at);
                            self.piped = true;
                        }
                        (b';', Some(b';' | b'&')) => return self.syntax_error(at),
                        (b'&', next) => {
                            // zsh runs only the list's last pipeline in the background (after
                            // `&|` and `&!` too), and will not parse an assignment alone there;
                            // the others run the whole list in a subshell.
                            if self.dialect == Dialect::Zsh && matches!(next, Some(b'|' | b'!')) {
                                self.i += 1;
                            }
                            if self.dialect == Dialect::Zsh {
                                if self.last_assignments {
                                    return self.syntax_error(at);
                                }
                                self.drop_effects(self.last.clone());
                            } else {
                                self.drop_effects(self.list_first..self.reads.len());
                            }
                            self.end_list();
                        }
                        _ => self.end_list(),
                    }
                    self.expect = true;
                }
                b'(' => {
                    if !self.expect && !self.function {
                        return self.syntax_error(at);
                    }
                    if self.pending.is_none() {
                        self.list_at = at;
                    }
                    self.i += 1;
                    // `((…))`: an arithmetic command, which can assign anything.
                    if self.peek(0) == Some(b'(') && self.dialect.extended() && !self.function {
                        self.pending = None;
                        if !self.parens() || std::mem::take(&mut self.word_broken) {
                            return self.syntax_error(at);
                        }
                        let raw = self.s[at..self.i].to_vec();
                        self.fill();
                        let first = self.reads.len();
                        let what = risky(raw, ARITHMETIC, false, Vec::new(), true);
                        self.push(&(at..self.i), what);
                        self.last = first..self.reads.len();
                        self.last_assignments = false;
                        self.piped = false;
                        self.expect = false;
                        continue;
                    }
                    // `()`, nothing in it: zsh's anonymous function, whose `{ … }` runs at once.
                    if !self.function {
                        self.blanks();
                        if self.peek(0) == Some(b')') {
                            self.i += 1;
                            if self.dialect != Dialect::Zsh {
                                return self.syntax_error(at);
                            }
                            self.anonymous = true;
                            self.due_at = at;
                            self.expect = true;
                            continue;
                        }
                    }
                    let kind = match std::mem::take(&mut self.function) {
                        true => Kind::FunctionParen,
                        false => Kind::Paren,
                    };
                    let piped = std::mem::take(&mut self.piped);
                    self.pending = None;
                    self.open(kind, at, piped);
                    self.expect = true;
                }
                b')' => {
                    if self.pending.is_some() {
                        return self.syntax_error(at);
                    }
                    self.i += 1;
                    match self.top() {
                        Some(Kind::Paren | Kind::FunctionParen) if self.filled() => {
                            self.close();
                            // Only an operator, a redirection or the line's end may follow.
                            self.blanks();
                            let next = self.peek(0);
                            let follows = next.is_none()
                                || matches!(
                                    next,
                                    Some(b'\n' | b';' | b'&' | b'|' | b')' | b'#' | b'<' | b'>')
                                )
                                || self.fd_redirect();
                            if !follows {
                                return self.syntax_error(self.i);
                            }
                        }
                        None if self.nested => {
                            self.closed_at = Some(at);
                            self.stopped = true;
                        }
                        None if self.backquoted => self.i = self.s.len(),
                        _ => return self.syntax_error(at),
                    }
                }
                _ => self.command(),
            }
        }
    }

    /// Blanks and backslash-newline continuations between words.
    fn blanks(&mut self) {
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(b' ' | b'\t'), _) => self.i += 1,
                (Some(b'\\'), Some(b'\n')) => self.i += 2,
                _ => break,
            }
        }
    }

    fn comment(&mut self) {
        self.i = self.find(b'\n').unwrap_or(self.s.len());
    }

    /// The bodies of the here-documents of the line just ended. False when zsh or dash, which
    /// parse the substitutions in an expanded body with the file, find one it never closes.
    fn bodies(&mut self) -> bool {
        let mut fine = true;
        for (delimiter, strip, expanded) in std::mem::take(&mut self.heredocs) {
            let start = self.i;
            let mut end_of_body = self.s.len();
            while self.i < self.s.len() {
                let end = self.find(b'\n').unwrap_or(self.s.len());
                let mut line = &self.s[self.i..end];
                if strip {
                    while let [b'\t', rest @ ..] = line {
                        line = rest;
                    }
                }
                let line_start = self.i;
                self.i = (end + 1).min(self.s.len());
                if line == delimiter.as_slice() {
                    end_of_body = line_start;
                    break;
                }
            }
            if expanded && matches!(self.dialect, Dialect::Zsh | Dialect::Dash) {
                fine &= self.body_closes(start, end_of_body);
            }
        }
        fine
    }

    /// Whether the substitutions in a here-document body, `s[from..to]`, all close.
    fn body_closes(&mut self, from: usize, to: usize) -> bool {
        if self.depth >= MAX_DEPTH {
            return false;
        }
        let mut inner = Shell::new(&self.s[from..to], self.dialect, self.depth + 1);
        let mut text = Vec::new();
        while let Some(c) = inner.peek(0) {
            let closed = match c {
                b'\\' => {
                    inner.advance(2);
                    true
                }
                b'`' => {
                    inner.i += 1;
                    inner.backquote()
                }
                b'$' => inner.dollar(&mut text, true),
                _ => {
                    inner.i += 1;
                    true
                }
            };
            if !closed || inner.word_broken {
                return false;
            }
        }
        true
    }

    /// A `case` arm's patterns, up to their `)`, or the `esac` that ends the `case`.
    fn pattern(&mut self) {
        let at = self.i;
        let word = self.word();
        self.word_stops = None;
        self.word_broken = false;
        if word.plain().as_deref() == Some(b"esac") {
            return self.close();
        }
        self.i = at;
        if self.peek(0) == Some(b'(') {
            self.i += 1;
        }
        let mut words = 0;
        loop {
            self.blanks();
            match self.peek(0) {
                Some(b')') if words > 0 => {
                    self.i += 1;
                    break;
                }
                Some(b'|') if words > 0 => {
                    self.i += 1;
                    words = 0;
                }
                _ => {
                    let word = self.word();
                    if word.open && !word.broken {
                        return self.stop(at, OPEN);
                    }
                    if word.span.is_empty() || word.broken {
                        return self.syntax_error(at);
                    }
                    words += 1;
                }
            }
        }
        self.next_part(Kind::Case(Part::Body));
        self.expect = true;
    }

    /// Whether `words` end in a `case` header, `case WORD in`: the patterns come next. Before
    /// it, words that open blocks, or a function's `name()`.
    fn case_header(words: &[Word]) -> bool {
        let n = words.len();
        n >= 3
            && words[n - 3].plain().as_deref() == Some(b"case")
            && words[n - 1].plain().as_deref() == Some(b"in")
            && !words[n - 2].redirect
            && (words[..n - 3].last().is_some_and(|w| w.function)
                || words[..n - 3].iter().all(|w| {
                    w.plain().is_some_and(|p| {
                        matches!(
                            p.as_slice(),
                            b"if"
                                | b"then"
                                | b"elif"
                                | b"else"
                                | b"while"
                                | b"until"
                                | b"do"
                                | b"{"
                                | b"!"
                        )
                    })
                }))
    }

    /// A redirection follows: a file descriptor's digits, then `<` or `>`.
    fn fd_redirect(&self) -> bool {
        let mut k = self.i;
        while self.s.get(k).is_some_and(u8::is_ascii_digit) {
            k += 1;
        }
        matches!(self.s.get(k), Some(b'<' | b'>'))
    }

    /// `NAME[` follows: in bash and ksh, where an assignment may stand, the start of an array
    /// element's subscript.
    fn subscript_ahead(&self) -> bool {
        let rest = &self.s[self.i..];
        let name = rest
            .iter()
            .position(|&b| !(b == b'_' || b.is_ascii_alphanumeric()))
            .unwrap_or(rest.len());
        name > 0 && !rest[0].is_ascii_digit() && rest.get(name) == Some(&b'[')
    }

    /// `NAME[subscript]…`: bash and ksh read the subscript up to its `]`, across lines; a file
    /// that never closes it is a syntax error.
    fn subscripted(&mut self) -> Word {
        let start = self.i;
        let mut text = Vec::new();
        while let Some(b) = self
            .peek(0)
            .filter(|&b| b == b'_' || b.is_ascii_alphanumeric())
        {
            text.push((b, Mark::Plain));
            self.i += 1;
        }
        self.i += 1;
        text.push((b'[', Mark::Expansion));
        let closed = self.brackets();
        text.push((b']', Mark::Expansion));
        let rest = match closed {
            true => self.word(),
            false => Word::at(self.i..self.i),
        };
        text.extend(rest.text);
        let mut word = Word::at(start..self.i);
        word.text = text;
        word.open = !closed || rest.open;
        word.broken = rest.broken || std::mem::take(&mut self.word_broken);
        word.broken_inside = rest.broken_inside || std::mem::take(&mut self.word_broken_inside);
        word.stops = rest.stops.or(self.word_stops.take());
        word
    }

    /// One command, up to its separator; a line break ending it, and the here-document bodies
    /// after that, belong to it.
    fn command(&mut self) {
        let start = self.i;
        self.operand = self.pending.is_some();
        if self.pending.is_none() {
            self.list_at = start;
        }
        let span_start = self.pending.unwrap_or(start);
        let mut words: Vec<Word> = Vec::new();
        loop {
            self.blanks();
            let Some(c) = self.peek(0) else { break };
            let word = match c {
                b'\n' | b';' | b'|' | b')' => break,
                b'&' if self.peek(1) == Some(b'>')
                    && matches!(self.dialect, Dialect::Bash | Dialect::Zsh) =>
                {
                    self.redirect()
                }
                b'&' => break,
                // `NAME=(…)` right after the `=`: an array, in bash, zsh and ksh (`NAME=()` too).
                b'(' if self.dialect.extended()
                    && words.last().is_some_and(|w| {
                        w.span.end == self.i
                            && w.text.last() == Some(&(b'=', Mark::Plain))
                            && matches!(
                                self.assignment(w),
                                Some(What::Set { raw, .. })
                                    if raw.is_empty() || self.dialect != Dialect::Zsh
                            )
                    }) =>
                {
                    // bash and ksh take one only before the command's word, or after a command
                    // that declares (`export`, `typeset`…): after any other, a syntax error.
                    let command = words[..words.len() - 1]
                        .iter()
                        .find(|w| !w.redirect && self.assignment(w).is_none());
                    let declares = |w: &Word| {
                        w.plain().is_some_and(|n| {
                            matches!(
                                n.as_slice(),
                                b"export" | b"readonly" | b"typeset" | b"declare" | b"local"
                            ) || (self.dialect == Dialect::Ksh
                                && matches!(n.as_slice(), b"integer" | b"float" | b"nameref"))
                        })
                    };
                    if matches!(self.dialect, Dialect::Bash | Dialect::Ksh)
                        && command.is_some_and(|w| !declares(w))
                    {
                        return self.syntax_error(self.i);
                    }
                    // bash 3.2 takes one after a value (`NAME==(…)`) for an array too, bash 5
                    // for a syntax error.
                    let valued = words.last().is_some_and(|w| {
                        matches!(self.assignment(w), Some(What::Set { raw, .. }) if !raw.is_empty())
                    });
                    if valued && self.dialect == Dialect::Bash {
                        return self.stop(start, BASH_ARRAY_VALUE);
                    }
                    let open = self.i;
                    self.i += 1;
                    let closed = self.parens();
                    if let Some(last) = words.last_mut() {
                        last.text.push((b'(', Mark::Expansion));
                        last.span.end = self.i;
                    }
                    // bash reads the array's words at the assignment, up to the first operator
                    // among them, which ends the line for it even before the array closes.
                    let bash_breaks = match self.dialect {
                        Dialect::Bash => {
                            let end = if closed { self.i - 1 } else { self.s.len() };
                            array_breaks(&self.s[open + 1..end], false)
                        }
                        _ => None,
                    };
                    if std::mem::take(&mut self.word_broken) && bash_breaks.is_none() {
                        return self.syntax_error(start);
                    }
                    if !closed && bash_breaks.is_none() {
                        return self.stop(start, OPEN);
                    }
                    let found = match self.dialect {
                        Dialect::Bash => bash_breaks,
                        _ => array_breaks(
                            &self.s[open + 1..self.i - 1],
                            self.dialect == Dialect::Zsh,
                        ),
                    };
                    if let Some(at) = found {
                        if self.dialect != Dialect::Bash {
                            return self.syntax_error(start);
                        }
                        // bash drops the line the error is on and goes on at the next one: a
                        // whole line, when the array is on it alone at the top of the file;
                        // anywhere else, what it reads after is as far as this check reads.
                        let at = open + 1 + at;
                        let one_line = !self.s[self.list_at..at].contains(&b'\n');
                        if !one_line || !self.blocks.is_empty() || self.operand {
                            return self.stop(at, ARRAY_ERROR);
                        }
                        self.i = at;
                        let line = self.s[..self.list_at]
                            .iter()
                            .rposition(|&b| b == b'\n')
                            .map_or(0, |k| k + 1);
                        let kept = self
                            .reads
                            .iter()
                            .position(|r| r.span.end > line)
                            .unwrap_or(self.reads.len());
                        self.reads.truncate(kept);
                        self.i = self.find(b'\n').unwrap_or(self.s.len());
                        self.pending = None;
                        self.heredocs.clear();
                        return;
                    }
                    continue;
                }
                b'(' if !words.is_empty() && self.peek(1) == Some(b')') => {
                    // `name()`: a function definition
                    let mut word = Word::at(self.i..self.i + 2);
                    self.i += 2;
                    word.function = true;
                    word
                }
                // zsh's `=(…)`: a process substitution, its command read like `$(…)`'s.
                b'(' if self.dialect == Dialect::Zsh
                    && words.last().is_some_and(|w| {
                        w.span.end == self.i && w.text == [(b'=', Mark::Plain)]
                    }) =>
                {
                    self.i += 1;
                    let closed = self.substitution();
                    if let Some(last) = words.last_mut() {
                        last.text = vec![(b'=', Mark::Expansion)];
                        last.span.end = self.i;
                    }
                    if std::mem::take(&mut self.word_broken) {
                        return self.syntax_error(start);
                    }
                    if !closed {
                        return self.stop(start, OPEN);
                    }
                    continue;
                }
                // Before a function's body, a `(` opens it; anywhere else in a command it is a
                // syntax error. zsh reads one glued to a word as a pattern's group, and stops at
                // the pattern as it runs the command, unless the command runs in the background
                // (the job stops, not zsh): the command, to its `&`, is then one to no effect.
                b'(' if words.last().is_some_and(|w| w.function) => break,
                b'(' if self.dialect == Dialect::Zsh
                    && words.last().is_some_and(|w| w.span.end == self.i) =>
                {
                    // Not after an assignment's value, a `$` (`$$(`) or a function's `()`: zsh
                    // finds a syntax error there.
                    let plain_word = words.last().is_some_and(|w| {
                        self.assignment(w).is_none() && self.s[self.i - 1] != b'$'
                    }) && !words.iter().any(|w| w.function);
                    let Some(after) = zsh_backgrounded(self.s, self.i).filter(|_| plain_word)
                    else {
                        return self.syntax_error(self.i);
                    };
                    self.i = after;
                    self.fill();
                    let raw = self.s[span_start..after - 1].to_vec();
                    self.push(&(span_start..after), What::Other(raw));
                    self.pending = None;
                    self.piped = false;
                    self.end_list();
                    self.expect = true;
                    return;
                }
                b'(' => return self.syntax_error(self.i),
                b'#' => {
                    self.comment();
                    break;
                }
                b'<' | b'>' => self.redirect(),
                c if c.is_ascii_digit() && self.fd_redirect() => self.redirect(),
                // Where an assignment may stand: before the command, and in ksh among the
                // arguments of a declaration.
                _ if matches!(self.dialect, Dialect::Bash | Dialect::Ksh)
                    && self.subscript_ahead()
                    && (words.iter().all(|w| {
                        w.redirect || self.assignment(w).is_some() || opens_command(w)
                    }) || (self.dialect == Dialect::Ksh
                        && words.first().and_then(Word::plain).is_some_and(|w| {
                            matches!(w.as_slice(), b"export" | b"readonly" | b"typeset")
                        }))) =>
                {
                    self.subscripted()
                }
                _ => {
                    self.first_word = words.is_empty();
                    self.word()
                }
            };
            // A syntax error in a substitution, or a quote or substitution the file never
            // closes: the shells stop.
            if word.broken {
                // bash 5 stops at a syntax error inside a substitution as it parses the file,
                // bash 3.2 as it runs the line: one that may stop.
                if word.broken_inside && self.dialect == Dialect::Bash {
                    return self.stop(start, SUBSTITUTION_ERROR);
                }
                return self.syntax_error(start);
            }
            if word.open {
                return self.stop(start, OPEN);
            }
            // zsh reads a `}` among a command's words as the end of a brace group: of the one
            // open, or a syntax error.
            if self.dialect == Dialect::Zsh
                && !words.is_empty()
                && word.plain().as_deref() == Some(b"}")
            {
                let opened = words.iter().any(|w| w.plain().as_deref() == Some(b"{"));
                if !opened && !matches!(self.top(), Some(Kind::Brace | Kind::Function)) {
                    return self.syntax_error(word.span.start);
                }
                self.i = word.span.start;
                break;
            }
            words.push(word);
            if Shell::case_header(&words) {
                break;
            }
        }
        if words.is_empty() {
            return;
        }
        let end = self.i;
        let line_ends = self.peek(0) == Some(b'\n');
        if line_ends {
            self.i += 1;
            if !self.bodies() {
                return self.syntax_error(start);
            }
        }
        let piped = std::mem::take(&mut self.piped);
        self.pending = None;
        self.classify(span_start..self.i, start..end, &words, piped);
        if self.stopped {
            return;
        }
        if line_ends {
            self.end_list();
            self.expect = true;
        }
    }

    fn classify(&mut self, span: Range<usize>, own: Range<usize>, words: &[Word], piped: bool) {
        // A word that opens a block or a part of one (`{`, `if`, `then`…), then a function
        // definition: the definition is a command of its own, after that word.
        let opens = |w: &Word| {
            w.plain().is_some_and(|p| {
                matches!(
                    p.as_slice(),
                    b"{" | b"if" | b"then" | b"elif" | b"else" | b"while" | b"until" | b"do"
                )
            })
        };
        if words.len() > 2 && opens(&words[0]) && words[2..].iter().any(|w| w.function) {
            let first = words[0].span.clone();
            self.classify(span.clone(), first, &words[..1], piped);
            if self.stopped {
                return;
            }
            return self.classify(span, words[1].span.start..own.end, &words[1..], false);
        }
        let (start, end) = (own.start, own.end);
        let raw = self.s[own].to_vec();
        self.expect = false;
        let mut piped = piped;
        let mut body_due = std::mem::take(&mut self.function);
        // zsh runs an anonymous function's body, `{ … }` or a simple command, at once.
        let anonymous_body = std::mem::take(&mut self.anonymous);
        let made = self.reads.len();
        let mut k = 0;
        // A function definition: `name()`, `function name`, `function name()` (zsh: several
        // names), then its body.
        let keyword =
            self.dialect != Dialect::Dash && words[0].plain().as_deref() == Some(b"function");
        let marker = words.iter().position(|w| w.function);
        if keyword || marker.is_some() {
            if body_due {
                return self.syntax_error(start);
            }
            let zsh = self.dialect == Dialect::Zsh;
            let names = match (keyword, marker) {
                (true, Some(m)) if self.dialect != Dialect::Ksh && (m == 2 || (zsh && m > 2)) => {
                    1..m
                }
                (true, None) if words.len() >= 2 => 1..2,
                (false, Some(m)) if m == 1 || (zsh && m > 1) => 0..m,
                _ => return self.syntax_error(start),
            };
            // dash takes only plain variable names, ksh variable names with the quotes off; bash
            // and zsh any word, in quotes or with an expansion too, but one with a plain `=` (an
            // assignment word is none) or a reserved word; zsh reads a brace glued to a name as
            // one of a brace group.
            let name_words = &words[names];
            let text_of = |w: &Word| -> Vec<u8> { w.text.iter().map(|&(b, _)| b).collect() };
            let fits = |w: &Word| match self.dialect {
                Dialect::Dash => w.plain().is_some_and(|n| is_name(&n)),
                Dialect::Ksh => {
                    !w.text.iter().any(|&(_, m)| m == Mark::Expansion) && is_name(&text_of(w))
                }
                Dialect::Bash => {
                    !w.text.is_empty()
                        && !w.text.iter().any(|&(b, m)| b == b'=' && m == Mark::Plain)
                }
                // zsh takes a `=` in one that makes no assignment (`$x=`, `1a=`).
                Dialect::Zsh => !w.text.is_empty() && self.assignment(w).is_none(),
            };
            let reserved = name_words
                .iter()
                .any(|w| w.plain().is_some_and(|n| self.reserved_name(&n)));
            if !name_words.iter().all(fits) || reserved {
                // ksh takes a reserved word for a syntax error as it parses the file; a special
                // builtin's name (`export`, `typeset`), only as it runs the definition.
                let keyword = name_words.iter().any(|w| {
                    w.plain().is_some_and(|n| {
                        is_reserved(&n)
                            || matches!(
                                n.as_slice(),
                                b"function" | b"select" | b"time" | b"[[" | b"]]"
                            )
                    })
                });
                match self.dialect {
                    Dialect::Ksh if !keyword => match ksh_name(self.s, name_words) {
                        KshName::Runs => self.defer(start, BAD_FUNCTION_NAME),
                        KshName::Unsure => return self.stop(start, KSH_NAME_UNSURE),
                        KshName::Parses => return self.syntax_error(start),
                    },
                    _ => return self.syntax_error(start),
                }
            }
            let names: Vec<Vec<u8>> = name_words.iter().map(text_of).collect();
            if zsh
                && name_words
                    .iter()
                    .any(|w| zsh_brace_word(w) || zsh_closes(self.s, w))
            {
                return self.syntax_error(start);
            }
            self.fill();
            // zsh expands the names: a pattern no file matches, or a `~name` or `=command` it
            // cannot resolve, ends the file.
            if zsh {
                let why = match (
                    name_words.iter().any(zsh_pattern),
                    name_words.iter().any(zsh_word_stops),
                ) {
                    (true, _) => Some(PATTERN),
                    (false, true) => Some(ZSH_EXPANDS),
                    (false, false) => None,
                };
                if let Some(why) = why {
                    self.push(&span, risky(raw.clone(), why, true, Vec::new(), false));
                }
            }
            let what = match (names.iter().any(|n| n == b"export"), self.dialect) {
                (false, _) | (true, Dialect::Zsh) => What::Other(raw.clone()),
                (true, Dialect::Dash) => return self.syntax_error(start),
                (true, _) => risky(raw.clone(), EXPORT_FUNCTION, true, Vec::new(), false),
            };
            self.push(&span, what);
            if self.here() {
                self.functions.extend(names);
            }
            k = marker.map_or(2, |m| m + 1);
            if k >= words.len() {
                self.function = true;
                self.due_at = start;
                return;
            }
            body_due = true;
        }
        let mut bang = false;
        let mut closed = false;
        let mut opened = false;
        while let Some(word) = words.get(k) {
            // zsh takes `{x` and `!}` for a brace glued to a word.
            let glued = self.dialect == Dialect::Zsh && zsh_brace_word(word);
            if glued {
                return self.syntax_error(word.span.start);
            }
            let Some(w) = word.plain() else { break };
            let at = word.span.start;
            if closed {
                return self.syntax_error(at);
            }
            // A `!` after a `|` (ksh aside) or for an anonymous function's body is a syntax
            // error: it starts a pipeline only.
            if w == b"!" && ((piped && self.dialect != Dialect::Ksh) || anonymous_body) {
                return self.syntax_error(at);
            }
            let top = self.top();
            let opener = matches!(
                w.as_slice(),
                b"if" | b"case" | b"while" | b"until" | b"for" | b"select" | b"{" | b"!"
            );
            if bang && !opener && is_reserved(&w) {
                return self.syntax_error(at);
            }
            if body_due && w != b"{" {
                // A function's body: a compound command, or a simple one (not in bash); a word
                // that ends or goes on with a block is a syntax error.
                let compound =
                    matches!(w.as_slice(), b"if" | b"case" | b"while" | b"until" | b"for");
                if !compound {
                    if is_reserved(&w) {
                        return self.syntax_error(at);
                    }
                    break;
                }
                // A compound command: opened below, a function's body (ksh takes no `case`).
                if w == b"case" && self.dialect == Dialect::Ksh {
                    return self.syntax_error(at);
                }
                body_due = false;
                self.body_next = true;
            }
            match (w.as_slice(), top) {
                (b"if", _) => self.open(Kind::If(Part::Head), at, std::mem::take(&mut piped)),
                (b"then", Some(Kind::If(Part::Head))) if self.filled() => {
                    self.next_part(Kind::If(Part::Body))
                }
                (b"elif", Some(Kind::If(Part::Body))) if self.filled() => {
                    self.next_part(Kind::If(Part::Head))
                }
                (b"else", Some(Kind::If(Part::Body))) if self.filled() => {
                    self.next_part(Kind::If(Part::Else))
                }
                (b"fi", Some(Kind::If(Part::Body | Part::Else))) if self.filled() => {
                    self.close();
                    closed = true;
                }
                (b"case", _) => {
                    // `case WORD in`, its patterns next.
                    if words.len() != k + 3 {
                        return self.syntax_error(at);
                    }
                    self.open(Kind::Case(Part::Head), at, std::mem::take(&mut piped));
                    k = words.len();
                    opened = false;
                    break;
                }
                (b"esac", Some(Kind::Case(_))) => {
                    self.close();
                    closed = true;
                }
                (b"while" | b"until", _) => {
                    self.open(Kind::Loop(Part::Head), at, std::mem::take(&mut piped))
                }
                (b"for", _) | (b"select", _) if w == b"for" || self.dialect != Dialect::Dash => {
                    let name = words.get(k + 1).and_then(Word::plain);
                    let header = name.as_deref().is_some_and(is_name)
                        && words
                            .get(k + 2)
                            .is_none_or(|w| w.plain().as_deref() == Some(b"in"));
                    if !header {
                        return self.syntax_error(at);
                    }
                    self.open(Kind::Loop(Part::Head), at, std::mem::take(&mut piped));
                    self.fill();
                    k = words.len();
                    opened = false;
                    break;
                }
                (b"do", Some(Kind::Loop(Part::Head))) if self.filled() => {
                    self.next_part(Kind::Loop(Part::Body))
                }
                (b"done", Some(Kind::Loop(Part::Body))) if self.filled() => {
                    self.close();
                    closed = true;
                }
                (b"{", _) => {
                    let kind = match std::mem::take(&mut body_due) {
                        true => Kind::Function,
                        false => Kind::Brace,
                    };
                    self.open(kind, at, std::mem::take(&mut piped));
                }
                (b"}", Some(Kind::Brace | Kind::Function)) if self.filled() => {
                    self.close();
                    closed = true;
                }
                (b"!", _) => bang = true,
                // bash reads `]]` as the end of a `[[ … ]]`, out of place alone.
                (b"]]", _) if self.dialect == Dialect::Bash => return self.syntax_error(at),
                (b"in", _) if self.dialect == Dialect::Zsh => break,
                (b"fi" | b"then" | b"elif" | b"else" | b"do" | b"done" | b"esac" | b"}", None)
                    if self.backquoted && k == 0 && !self.operand =>
                {
                    self.i = self.s.len();
                    return;
                }
                _ if is_reserved(&w) => return self.syntax_error(at),
                _ => break,
            }
            opened = !closed;
            if w != b"!" {
                bang = false;
            }
            k += 1;
        }
        if body_due {
            // A function body that is no compound command: dash, zsh and ksh take a simple
            // command, bash none. A function's definition for one takes the next command for
            // its own body in turn.
            if self.dialect == Dialect::Bash {
                return self.syntax_error(start);
            }
            // ksh takes no redirection in one; zsh reads a `}` that ends a word in it as the
            // end of a brace group.
            let body = &words[k..];
            if self.dialect == Dialect::Ksh && body.iter().any(|w| w.redirect) {
                return self.syntax_error(start);
            }
            if self.dialect == Dialect::Zsh
                && body.iter().any(|w| zsh_closes(self.s, w))
                && !matches!(self.top(), Some(Kind::Brace | Kind::Function))
            {
                return self.syntax_error(start);
            }
            if body.iter().any(|w| w.function) {
                return self.classify(span, words[k].span.start..end, body, false);
            }
            self.push(&span, What::Other(raw));
            self.last = made..self.reads.len();
            // zsh will not put a body of assignments alone in the background either.
            let args: Vec<&Word> = body.iter().filter(|w| !w.redirect).collect();
            self.last_assignments =
                !args.is_empty() && args.iter().all(|w| self.assignment(w).is_some());
            return;
        }
        let rest = &words[k..];
        if closed {
            if let Some(word) = rest.iter().find(|w| !w.redirect) {
                return self.syntax_error(word.span.start);
            }
            return self.push(&span, What::Other(raw));
        }
        if k > 0 && rest.is_empty() {
            // A `!` with no command: zsh and ksh read on past one alone, not before a `|` (zsh
            // not after one, nor before a `&` either).
            let alone = k == 1 && matches!(self.dialect, Dialect::Zsh | Dialect::Ksh);
            let before = |c: u8| self.peek(0) == Some(c) && self.peek(1) != Some(c);
            let zsh = self.dialect == Dialect::Zsh;
            // ksh reads on past one before `|&`, its co-process operator.
            let coprocess = self.dialect == Dialect::Ksh && self.peek(1) == Some(b'&');
            let piped_on = (before(b'|') && !coprocess) || (zsh && (piped || before(b'&')));
            // bash 5 reads on past one alone before a line break, `;` or `&`; bash 3.2 stops.
            let and_or = matches!(
                (self.peek(0), self.peek(1)),
                (Some(b'|'), _) | (Some(b'&'), Some(b'&'))
            );
            if bang && self.dialect == Dialect::Bash && k == 1 && !piped && !and_or {
                return self.stop(start, BASH_BANG);
            }
            if bang && (!alone || piped_on) {
                return self.syntax_error(start);
            }
            self.push(&span, What::Other(raw));
            // After `then`, `do`, `{` and the like a command is due; after a `!` that zsh and
            // ksh read on past alone, none (`! || x`), but before a `&`, which ksh reads as with
            // no command before it (`!&x`).
            let amp = self.peek(0) == Some(b'&') && self.peek(1) != Some(b'&');
            self.expect = opened && !(alone && bang && !amp);
            return;
        }
        self.simple(&span, raw, rest, piped);
    }

    /// A simple command: assignments, then maybe a command and its arguments.
    fn simple(&mut self, span: &Range<usize>, raw: Vec<u8>, words: &[Word], piped: bool) {
        self.fill();
        let first = self.reads.len();
        if let Some(why) = words.iter().find_map(|w| w.stops) {
            self.push(span, risky(raw.clone(), why, true, Vec::new(), false));
        }
        let args: Vec<&Word> = words.iter().filter(|w| !w.redirect).collect();
        let n = args
            .iter()
            .take_while(|w| self.assignment(w).is_some())
            .count();
        if n == args.len() {
            // Assignments alone (or redirections alone) set their names.
            for word in &args {
                self.set(span, &raw, word, false);
            }
            if args.is_empty() {
                self.push(span, What::Other(raw));
            }
        } else {
            if self.dialect == Dialect::Zsh {
                // After assignments, zsh still takes a reserved word for one, out of place there.
                let command = args[n];
                let reserved = n > 0
                    && command
                        .plain()
                        .is_some_and(|w| (is_reserved(&w) && w != b"in") || w == b"[[");
                if reserved || zsh_brace_word(command) {
                    return self.syntax_error(command.span.start);
                }
                // zsh expands the assignments before a command too.
                if args[n..].iter().any(|w| zsh_word_stops(w))
                    || args[..n].iter().any(|w| zsh_expands(w))
                {
                    self.push(
                        span,
                        risky(raw.clone(), ZSH_EXPANDS, true, Vec::new(), false),
                    );
                }
                // A pattern no file matches ends the file; not in what a declaration assigns.
                let declaration = command.plain().is_some_and(|w| {
                    matches!(
                        w.as_slice(),
                        b"export" | b"readonly" | b"declare" | b"typeset" | b"local"
                    )
                });
                let words: Vec<&Word> = words
                    .iter()
                    .filter(|w| {
                        let leading = !w.redirect && w.span.start < command.span.start;
                        let assigned = declaration && self.assignment(w).is_some();
                        !leading && !assigned
                    })
                    .collect();
                // A `}` ending a word ends a brace group: of the one open, or a syntax error.
                if let Some(word) = words.iter().find(|w| zsh_closes(self.s, w)) {
                    if !matches!(self.top(), Some(Kind::Brace | Kind::Function)) {
                        return self.syntax_error(word.span.start);
                    }
                }
                let condition = command.plain().as_deref() == Some(b"[[".as_slice());
                let pattern = |w: &&Word| {
                    zsh_pattern(w)
                        || (!w.redirect && w.plain().as_deref() == Some(b"[[".as_slice()))
                };
                if words
                    .iter()
                    .filter(|w| !(condition && w.span == command.span))
                    .any(pattern)
                {
                    self.push(span, risky(raw.clone(), PATTERN, true, Vec::new(), false));
                }
            }
            // ksh reads `a.b=1` as an assignment to a compound variable's member, which stops
            // it when there is no such variable, and `a$=1` as one to an invalid name.
            if self.dialect == Dialect::Ksh && ksh_bad_assignment(args[n]) {
                self.push(
                    span,
                    risky(raw.clone(), KSH_ASSIGNMENT, true, Vec::new(), false),
                );
            }
            // ksh takes a reserved word after an array's assignment for one, out of place there.
            if self.dialect == Dialect::Ksh
                && args[..n].iter().any(|w| {
                    w.text
                        .iter()
                        .any(|&(b, m)| b == b'(' && m == Mark::Expansion)
                })
                && args[n].plain().is_some_and(|w| is_reserved(&w))
            {
                return self.syntax_error(args[n].span.start);
            }
            // The command's name; one that starts with an expansion may be what follows it, when
            // that expands to nothing (`${E}export`). Quotes keep a word from being a reserved
            // word, not from naming a builtin (`\export`, `'unset'`).
            let name = args[n].plain().or_else(|| {
                let rest: Vec<(u8, Mark)> = args[n]
                    .text
                    .iter()
                    .copied()
                    .skip_while(|&(_, m)| m == Mark::Expansion)
                    .collect();
                let plain = !rest.is_empty() && rest.iter().all(|&(_, m)| m != Mark::Expansion);
                plain.then(|| rest.iter().map(|&(b, _)| b).collect())
            });
            // bash, zsh and ksh read a condition from `[[` up to its `]]`: one with none before the
            // line ends, nor later in the file after a `&&` or `||`, is a syntax error.
            if self.dialect != Dialect::Dash && name.as_deref() == Some(b"[[".as_slice()) {
                let closed = args[n + 1..]
                    .iter()
                    .any(|w| w.plain().as_deref() == Some(b"]]".as_slice()));
                let mut at = words.last().map_or(span.end, |w| w.span.end);
                while matches!(self.s.get(at), Some(b' ' | b'\t')) {
                    at += 1;
                }
                let goes_on = matches!(self.s.get(at..at + 2), Some(b"&&" | b"||"))
                    && closes_later(&self.s[at..]);
                if !closed && !goes_on {
                    return self.syntax_error(args[n].span.start);
                }
            }
            // Assignments before a special builtin stay set (in POSIX shells); one before any
            // command to a read-only variable stops the shell.
            if name.as_deref().is_some_and(|w| SPECIAL.contains(&w)) {
                for word in &args[..n] {
                    self.set(span, &raw, word, false);
                }
            } else {
                let read_only = args[..n].iter().find_map(|w| match self.assignment(w) {
                    Some(What::Set { key, .. }) if self.readonly.contains(&key) => Some(key),
                    _ => None,
                });
                if let Some(key) = read_only {
                    self.push(span, risky(raw.clone(), READ_ONLY, true, vec![key], false));
                }
            }
            self.builtin(span, raw, name.as_deref(), &args[n + 1..]);
        }
        let made = first..self.reads.len();
        self.last_assignments = n == args.len() && !args.is_empty();
        if piped && !self.dialect.keeps_last_part() {
            self.drop_effects(made.clone());
        } else if self.on_condition() {
            self.make_conditional(made.clone());
        }
        self.last = made;
    }

    /// An assignment word: it sets its name, unless the name is read-only (then the shell
    /// stops), with a value its attributes may change. `declared`: an argument of `export`,
    /// `readonly`, `declare`, `typeset` or `local`.
    fn set(&mut self, span: &Range<usize>, raw: &[u8], word: &Word, declared: bool) {
        let Some(What::Set {
            key,
            value,
            raw: value_raw,
        }) = self.assignment(word)
        else {
            return;
        };
        if self.dialect == Dialect::Zsh && zsh_expands(word) {
            self.push(
                span,
                risky(raw.to_vec(), ZSH_EXPANDS, true, Vec::new(), false),
            );
        }
        if self.readonly.contains(&key) {
            return self.push(span, risky(raw.to_vec(), READ_ONLY, true, vec![key], false));
        }
        if declared && self.arrays.contains(&key) {
            return self.push(
                span,
                risky(raw.to_vec(), ARRAY_DECLARED, true, vec![key], false),
            );
        }
        let value = match self.attributes.contains(&key) {
            true => Value::Computed,
            false => value,
        };
        // `NAME=(…)`, `NAME+=(…)` and `NAME[…]=…` make an array. bash exports none, and keeps it
        // one: a later value goes into its first element and stays out of the environment. zsh
        // makes it a plain variable again at a plain assignment, but stops at a declaration's
        // (kept an array here either way). ksh exports the first element.
        let array = word
            .text
            .iter()
            .any(|&(b, m)| matches!(b, b'(' | b'[') && m == Mark::Expansion);
        if array && self.here() {
            match self.dialect {
                Dialect::Bash => self.attributes.push(key.clone()),
                Dialect::Zsh => self.arrays.push(key.clone()),
                _ => {}
            }
        }
        self.push(
            span,
            What::Set {
                key,
                value,
                raw: value_raw,
            },
        );
    }

    /// A command `name` with `args`: the builtins that can end the file or change variables.
    fn builtin(&mut self, span: &Range<usize>, raw: Vec<u8>, name: Option<&[u8]>, args: &[&Word]) {
        let d = self.dialect;
        let none = Vec::new;
        let in_loop = self.blocks.iter().any(|o| matches!(o.kind, Kind::Loop(_)));
        let in_function = self
            .blocks
            .iter()
            .any(|o| o.body || matches!(o.kind, Kind::Function | Kind::FunctionParen));
        let what = match name {
            Some(b"exit" | b"return") => risky(raw, ENDS, true, none(), false),
            Some(b"exec") if !args.is_empty() => risky(raw, ENDS, true, none(), false),
            Some(b"break" | b"continue") if d == Dialect::Zsh && !in_loop => {
                risky(raw, LEAVES_LOOP, true, none(), false)
            }
            Some(b"shift") if matches!(d, Dialect::Dash | Dialect::Ksh) => {
                risky(raw, SHIFTS, true, none(), false)
            }
            Some(b"set") if !benign_set(args, d) => risky(raw, OPTIONS, true, none(), false),
            Some(b"alias")
                if d != Dialect::Ksh
                    && args.iter().any(|w| w.text.iter().any(|&(b, _)| b == b'=')) =>
            {
                risky(raw, OPTIONS, true, none(), false)
            }
            Some(b"enable" | b"shopt") if d == Dialect::Bash => {
                risky(raw, OPTIONS, true, none(), false)
            }
            Some(b"emulate" | b"setopt" | b"unsetopt" | b"disable") if d == Dialect::Zsh => {
                risky(raw, OPTIONS, true, none(), false)
            }
            // A file it sources is taken to exist, as a command to succeed.
            Some(b".") => risky(raw, SOURCES, false, none(), true),
            Some(b"source") if d != Dialect::Dash => risky(raw, SOURCES, false, none(), true),
            Some(b"eval") => risky(raw, EVALS, true, none(), true),
            Some(b"export") => return self.export(span, raw, args),
            Some(b"readonly") => return self.declare(span, raw, args, true),
            Some(b"declare") if matches!(d, Dialect::Bash | Dialect::Zsh) => {
                return self.declare(span, raw, args, false)
            }
            Some(b"typeset") if d != Dialect::Dash => return self.declare(span, raw, args, false),
            Some(b"local") if d == Dialect::Zsh => return self.declare(span, raw, args, false),
            Some(b"local") if d == Dialect::Dash && !in_function => {
                risky(raw, LOCAL, true, none(), false)
            }
            Some(b"unset") => {
                let functions = args.iter().any(|w| {
                    w.plain()
                        .is_some_and(|p| p.starts_with(b"-") && p.contains(&b'f'))
                });
                let (names, unknown) = names_of(args);
                match functions {
                    true => What::Other(raw),
                    false => risky(raw, UNSETS, false, names, unknown),
                }
            }
            Some(b"read" | b"getopts" | b"let" | b"mapfile" | b"readarray") => {
                let (names, unknown) = names_of(args);
                risky(raw, READS, false, names, unknown)
            }
            Some(b"PATH_add" | b"PATH_rm") => {
                risky(raw, PATHS, false, vec![b"PATH".to_vec()], false)
            }
            Some(b"MANPATH_add") => risky(raw, PATHS, false, vec![b"MANPATH".to_vec()], false),
            Some(b"path_add" | b"path_rm") => match args.first().and_then(|w| w.plain()) {
                Some(var) => risky(raw, PATHS, false, vec![var], false),
                None => risky(raw, PATHS, false, none(), true),
            },
            Some(n)
                if LOADERS.contains(&n) || n.starts_with(b"use_") || n.starts_with(b"layout_") =>
            {
                risky(raw, LOADS, false, none(), true)
            }
            Some(n) if self.functions.iter().any(|f| f == n) => {
                risky(raw, CALLS, true, none(), true)
            }
            _ => What::Other(raw),
        };
        self.push(span, what);
    }

    /// `export` and its arguments: each `NAME=value` sets NAME, a `NAME` alone changes nothing,
    /// a name that is no variable name stops dash, zsh and ksh.
    fn export(&mut self, span: &Range<usize>, raw: Vec<u8>, args: &[&Word]) {
        let mut any = false;
        for arg in args {
            let plain = arg.plain();
            if let Some(flag) = plain.as_deref().filter(|w| w.len() > 1 && w[0] == b'-') {
                if flag != b"-p" {
                    let (names, unknown) = names_of(args);
                    return self.push(span, risky(raw, EXPORT_OPTION, true, names, unknown));
                }
                continue;
            }
            if self.assignment(arg).is_some() {
                self.set(span, &raw, arg, true);
                any = true;
            } else if !plain.as_deref().is_some_and(is_name) {
                any |= self.declared_word(span, &raw, arg);
            }
        }
        if !any {
            self.push(span, What::Other(raw));
        }
    }

    /// An argument of `export` or a declaration that is neither an assignment nor a name: one
    /// an expansion makes may name any variable; quotes around `NAME=value` make an assignment;
    /// anything else is no variable name, which dash, zsh and ksh stop at. Whether it read one.
    fn declared_word(&mut self, span: &Range<usize>, raw: &[u8], arg: &Word) -> bool {
        if arg.text.iter().any(|&(_, m)| m == Mark::Expansion) {
            let stops = self.dialect != Dialect::Bash;
            self.push(span, risky(raw.to_vec(), EXPANDED, stops, Vec::new(), true));
            return true;
        }
        let text: Vec<u8> = arg.text.iter().map(|&(b, _)| b).collect();
        let what = match text.iter().position(|&b| b == b'=') {
            Some(eq) if is_name(&text[..eq]) => {
                let key = text[..eq].to_vec();
                match self.readonly.contains(&key) {
                    true => risky(raw.to_vec(), READ_ONLY, true, vec![key], false),
                    false => What::Set {
                        key,
                        value: Value::Computed,
                        raw: text[eq + 1..].to_vec(),
                    },
                }
            }
            None if is_name(&text) => return false,
            _ if self.dialect != Dialect::Bash => {
                risky(raw.to_vec(), BAD_NAME, true, Vec::new(), false)
            }
            _ => return false,
        };
        self.push(span, what);
        true
    }

    /// `readonly`, `declare`, `typeset` (and zsh's `local`): assignments set their names; `-r`
    /// makes names read-only; other attributes (`-i`, `-u`, `-n`…) change the values they get.
    fn declare(&mut self, span: &Range<usize>, raw: Vec<u8>, args: &[&Word], readonly: bool) {
        let mut flags: Vec<u8> = Vec::new();
        let mut assigned: Vec<&Word> = Vec::new();
        let mut bare: Vec<Vec<u8>> = Vec::new();
        let mut any = false;
        for arg in args {
            match arg.plain() {
                Some(w) if w.len() > 1 && matches!(w[0], b'-' | b'+') => {
                    flags.extend_from_slice(&w[1..])
                }
                _ if self.assignment(arg).is_some() => assigned.push(arg),
                Some(w) if is_name(&w) => bare.push(w),
                _ => any |= self.declared_word(span, &raw, arg),
            }
        }
        // Printing, or functions rather than variables.
        if flags.iter().any(|f| b"pfF".contains(f)) {
            return self.push(span, What::Other(raw));
        }
        let readonly = readonly || flags.contains(&b'r');
        let transforms = flags.iter().any(|f| !b"xgr".contains(f));
        let mut names = bare.clone();
        for word in &assigned {
            if let Some(What::Set { key, .. }) = self.assignment(word) {
                names.push(key);
            }
        }
        let here = self.here();
        if transforms && here {
            self.attributes.extend(names.iter().cloned());
        }
        for word in &assigned {
            self.set(span, &raw, word, true);
            any = true;
        }
        if transforms && !bare.is_empty() {
            self.push(span, risky(raw.clone(), DECLARES, false, bare, false));
            any = true;
        }
        if readonly && here {
            self.readonly.extend(names);
        }
        if !any {
            self.push(span, What::Other(raw));
        }
    }

    /// `NAME=value` when `word` is an assignment: the name all plain, a plain `=` after it; in
    /// bash, zsh and ksh also `NAME+=value`, which appends.
    fn assignment(&self, word: &Word) -> Option<What> {
        if word.redirect || word.function || word.open {
            return None;
        }
        let text = &word.text;
        let name_char = |k: usize, first: bool| match text.get(k) {
            Some(&(b, Mark::Plain)) => {
                b == b'_' || b.is_ascii_alphabetic() || (!first && b.is_ascii_digit())
            }
            _ => false,
        };
        if !name_char(0, true) {
            return None;
        }
        let mut n = 1;
        while name_char(n, false) {
            n += 1;
        }
        let key = text[..n].iter().map(|&(b, _)| b).collect();
        // `NAME[subscript]=value` (bash, ksh): an array element.
        let element = text.get(n) == Some(&(b'[', Mark::Expansion));
        if element {
            n += text[n..]
                .iter()
                .position(|&(b, m)| b == b']' && m == Mark::Expansion)?
                + 1;
        }
        let append = self.dialect.extended()
            && text.get(n) == Some(&(b'+', Mark::Plain))
            && text.get(n + 1) == Some(&(b'=', Mark::Plain));
        let value_at = match (append, text.get(n)) {
            (true, _) => n + 2,
            (false, Some(&(b'=', Mark::Plain))) => n + 1,
            _ => return None,
        };
        let value = &text[value_at..];
        // Tilde expansion, and zsh's `=command`, at the start of the value and after a `:`.
        let expands_at = |k: usize| matches!(value.get(k), Some(&(b'~' | b'=', Mark::Plain)));
        let computed = append
            || element
            || value.iter().any(|&(_, m)| m == Mark::Expansion)
            || expands_at(0)
            || value
                .iter()
                .enumerate()
                .any(|(k, &(b, m))| b == b':' && m == Mark::Plain && expands_at(k + 1));
        let word_raw = &self.s[word.span.clone()];
        let eq = word_raw.iter().position(|&b| b == b'=').unwrap_or(0);
        Some(What::Set {
            key,
            value: match computed {
                true => Value::Computed,
                false => Value::Exact(value.iter().map(|&(b, _)| b).collect()),
            },
            raw: word_raw[eq + 1..].to_vec(),
        })
    }

    /// A redirection, its file descriptor and target included; a here-document's body comes
    /// after the line.
    fn redirect(&mut self) -> Word {
        let start = self.i;
        while self.peek(0).is_some_and(|b| b.is_ascii_digit()) {
            self.i += 1;
        }
        let op = self.s[self.i];
        self.i += 1;
        let mut heredoc = None;
        match op {
            b'<' => match self.peek(0) {
                Some(b'<') => {
                    self.i += 1;
                    match self.peek(0) {
                        Some(b'<') => self.i += 1,
                        Some(b'-') => {
                            self.i += 1;
                            heredoc = Some(true);
                        }
                        _ => heredoc = Some(false),
                    }
                }
                Some(b'&' | b'>') => self.i += 1,
                _ => {}
            },
            b'>' => {
                if matches!(self.peek(0), Some(b'>' | b'&' | b'|')) {
                    self.i += 1;
                }
            }
            // `&>` and `&>>`
            _ => {
                self.i += 1;
                if self.peek(0) == Some(b'>') {
                    self.i += 1;
                }
            }
        }
        self.blanks();
        let target = self.word();
        if let Some(strip) = heredoc {
            let expanded = target.text.iter().all(|&(_, m)| m == Mark::Plain);
            self.heredocs.push((
                target.text.iter().map(|&(b, _)| b).collect(),
                strip,
                expanded,
            ));
        }
        let mut word = Word::at(start..self.i);
        word.redirect = true;
        word.open = target.open;
        word.broken = target.broken || target.span.is_empty();
        word.stops = target.stops;
        // The target, which zsh may match against files; not a here-document's delimiter.
        if heredoc.is_none() {
            word.text = target.text;
        }
        word
    }

    fn word(&mut self) -> Word {
        let start = self.i;
        let mut text = Vec::new();
        let mut closed = true;
        let mut quoted = false;
        self.broken_unsure = false;
        while let Some(c) = self.peek(0) {
            match c {
                // ksh's pattern operators, `!(…)`, `@(…)`, `*(…)`, `+(…)`, `?(…)` and the like
                // (`~(…)`, `{…}(…)`, `%(…)`, `-(…)`), are a part of the word, as is a group right
                // after one (`x@(a)(b)`); a `}` that starts a command is a reserved word before a
                // `(` instead.
                b'(' if self.dialect == Dialect::Ksh
                    && match text.as_slice() {
                        [(b'}', Mark::Plain)] => !self.first_word,
                        [.., (c, Mark::Plain)] => b"!@*+?~}%-".contains(c),
                        [.., (b')', Mark::Expansion)] => true,
                        // The `}` that ends a `${…}`, too.
                        _ => self.i > start + 1 && self.s[self.i - 1] == b'}',
                    } =>
                {
                    match ksh_group(self.s, self.i + 1) {
                        Group::Closed(end) => {
                            text.extend(self.s[self.i..=end].iter().map(|&b| (b, Mark::Expansion)));
                            self.i = end + 1;
                        }
                        // ksh takes it for a syntax error where it is, not for a group left open.
                        Group::Broken => {
                            self.word_broken = true;
                            self.i = self.s.len();
                        }
                        Group::Open => {
                            self.i = self.s.len();
                            closed = false;
                        }
                    }
                }
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' => break,
                b'\\' => match self.peek(1) {
                    Some(b'\n') => self.i += 2,
                    Some(n) => {
                        text.push((n, Mark::Quoted));
                        self.i += 2;
                    }
                    None => {
                        text.push((b'\\', Mark::Plain));
                        self.i += 1;
                    }
                },
                b'\'' => {
                    self.i += 1;
                    quoted = true;
                    match self.find(b'\'') {
                        Some(end) => {
                            text.extend(self.s[self.i..end].iter().map(|&b| (b, Mark::Quoted)));
                            self.i = end + 1;
                        }
                        None => {
                            self.i = self.s.len();
                            closed = false;
                        }
                    }
                }
                b'"' => {
                    self.i += 1;
                    quoted = true;
                    closed = self.double(&mut text);
                }
                b'`' => {
                    self.i += 1;
                    text.push((b'`', Mark::Expansion));
                    closed = self.backquote();
                }
                b'$' => closed = self.dollar(&mut text, false),
                _ => {
                    text.push((c, Mark::Plain));
                    self.i += 1;
                }
            }
            if !closed {
                break;
            }
        }
        let mut word = Word::at(start..self.i);
        word.text = text;
        word.open = !closed;
        word.quoted = quoted;
        word.stops = self.word_stops.take();
        word.broken = std::mem::take(&mut self.word_broken);
        word.broken_inside = std::mem::take(&mut self.word_broken_inside);
        word
    }

    /// One level deeper into quotes and substitutions; past [`MAX_DEPTH`], the word is broken.
    fn deeper(&mut self) -> bool {
        if self.depth >= MAX_DEPTH {
            self.word_broken = true;
            return false;
        }
        self.depth += 1;
        true
    }

    /// Inside double quotes, after the opening one. False when the file ends first.
    fn double(&mut self, text: &mut Vec<(u8, Mark)>) -> bool {
        if !self.deeper() {
            return false;
        }
        let closed = self.double_inner(text);
        self.depth -= 1;
        closed
    }

    fn double_inner(&mut self, text: &mut Vec<(u8, Mark)>) -> bool {
        while let Some(c) = self.peek(0) {
            match c {
                b'"' => {
                    self.i += 1;
                    return true;
                }
                b'\\' => match self.peek(1) {
                    Some(b'\n') => self.i += 2,
                    Some(n @ (b'$' | b'`' | b'"' | b'\\')) => {
                        text.push((n, Mark::Quoted));
                        self.i += 2;
                    }
                    _ => {
                        text.push((b'\\', Mark::Quoted));
                        self.i += 1;
                    }
                },
                b'`' => {
                    self.i += 1;
                    text.push((b'`', Mark::Expansion));
                    if !self.backquote() {
                        return false;
                    }
                }
                b'$' => {
                    if !self.dollar(text, true) {
                        return false;
                    }
                }
                _ => {
                    text.push((c, Mark::Quoted));
                    self.i += 1;
                }
            }
        }
        // ksh takes a double quote the file ends in right after a `$` or `\` (and a line break)
        // for closed there.
        self.dialect == Dialect::Ksh
            && (matches!(self.s.last(), Some(b'$' | b'\\')) || self.s.ends_with(b"\\\n"))
    }

    /// At a `$`: an expansion, or a plain `$`. False when the file ends inside it.
    fn dollar(&mut self, text: &mut Vec<(u8, Mark)>, quoted: bool) -> bool {
        let expansion = (b'$', Mark::Expansion);
        match self.peek(1) {
            Some(b'\'') if self.dialect.extended() && !quoted => {
                self.i += 2;
                text.push(expansion);
                self.ansi()
            }
            // bash's and zsh's `$[…]`: arithmetic, up to its `]`.
            Some(b'[') if matches!(self.dialect, Dialect::Bash | Dialect::Zsh) => {
                self.i += 2;
                text.push(expansion);
                self.brackets()
            }
            // `$((…))`
            Some(b'(') if self.peek(2) == Some(b'(') => {
                self.i += 2;
                text.push(expansion);
                self.parens()
            }
            Some(b'(') => {
                self.i += 2;
                text.push(expansion);
                self.substitution()
            }
            Some(b'{') => {
                self.i += 2;
                text.push(expansion);
                self.braces()
            }
            Some(n) if n == b'_' || n.is_ascii_alphabetic() => {
                self.i += 2;
                self.name_rest();
                text.push(expansion);
                self.zsh_subscript();
                true
            }
            // zsh reads `$${` as a `$` before a `${`.
            Some(b'$') if self.dialect == Dialect::Zsh && self.peek(2) == Some(b'{') => {
                self.i += 1;
                text.push(expansion);
                true
            }
            Some(n) if n.is_ascii_digit() || b"@*#?-$!".contains(&n) => {
                self.i += 2;
                text.push(expansion);
                // zsh: `$#name`, the length of name.
                if n == b'#' && self.dialect == Dialect::Zsh {
                    self.name_rest();
                }
                if !n.is_ascii_digit() {
                    self.zsh_subscript();
                }
                true
            }
            // zsh: `$=name`, `$~name`, `$^name` and `$+name`, flags before a name (or none): an
            // expansion, a `[` after which is a subscript.
            Some(b'=' | b'~' | b'^' | b'+') if self.dialect == Dialect::Zsh => {
                self.i += 1;
                while matches!(self.peek(0), Some(b'=' | b'~' | b'^' | b'+' | b'#')) {
                    self.i += 1;
                }
                self.name_rest();
                text.push(expansion);
                self.zsh_subscript();
                true
            }
            _ => {
                let mark = if quoted { Mark::Quoted } else { Mark::Plain };
                text.push((b'$', mark));
                self.i += 1;
                true
            }
        }
    }

    /// A word no function may be named: a reserved word (zsh takes `in`, `!` and `until`), and in
    /// dash and ksh a special builtin.
    fn reserved_name(&self, name: &[u8]) -> bool {
        let zsh_takes = self.dialect == Dialect::Zsh && matches!(name, b"in" | b"!" | b"until");
        (is_reserved(name) && !zsh_takes)
            || match self.dialect {
                Dialect::Bash => {
                    matches!(name, b"function" | b"select" | b"time" | b"[[" | b"]]")
                }
                Dialect::Zsh => matches!(
                    name,
                    b"select" | b"foreach" | b"repeat" | b"end" | b"[[" | b"]]"
                ),
                Dialect::Ksh => {
                    matches!(
                        name,
                        b"function" | b"select" | b"time" | b"[[" | b"]]" | b"typeset"
                    ) || SPECIAL.contains(&name)
                }
                Dialect::Dash => name == b"local" || SPECIAL.contains(&name),
            }
    }

    /// The rest of a name, after its first character.
    fn name_rest(&mut self) {
        while self
            .peek(0)
            .is_some_and(|b| b == b'_' || b.is_ascii_alphanumeric())
        {
            self.i += 1;
        }
    }

    /// zsh, after a parameter: a `[` reads as its subscript, which stops zsh when it is no
    /// valid one (`$x[`, `$x[]`, `$@[`); taken for one that may.
    fn zsh_subscript(&mut self) {
        if self.dialect == Dialect::Zsh && self.peek(0) == Some(b'[') {
            self.word_stops = Some(ZSH_SUBSCRIPT);
        }
    }

    /// Inside `$(…)`, after the `(`: its commands, read as the shell reads them, up to the `)`
    /// that closes it. False when the file ends first; a syntax error in it breaks the word.
    fn substitution(&mut self) -> bool {
        if self.depth >= MAX_DEPTH {
            self.word_broken = true;
            return false;
        }
        let mut inner = Shell::new(self.s, self.dialect, self.depth + 1);
        inner.i = self.i;
        inner.nested = true;
        inner.run();
        let broken = inner.reads.iter().any(|r| matches!(r.what, What::Stop(_)));
        // ksh meets an error in it only as it runs the line: this check reads on past the `)`
        // that closes it. After a `case` or a here-document in it ksh may find another `)` for
        // that, or none.
        if self.dialect == Dialect::Ksh && (broken || inner.deferred.is_some()) {
            match (inner.closed_at, closing_paren(self.s, self.i)) {
                (Some(at), _) => {
                    self.defer(self.i, SUBSTITUTION_ERROR);
                    self.i = at + 1;
                    return true;
                }
                (None, Some(at)) if !scans_apart(&self.s[self.i..at]) => {
                    self.defer(self.i, SUBSTITUTION_ERROR);
                    self.i = at + 1;
                    return true;
                }
                (None, Some(_)) => {
                    self.word_broken = true;
                    self.broken_unsure = true;
                }
                (None, None) => self.word_broken = true,
            }
        } else if broken {
            self.word_broken = true;
            self.word_broken_inside = true;
        }
        match inner.closed_at {
            Some(at) => {
                self.i = at + 1;
                true
            }
            None => {
                self.i = self.s.len();
                false
            }
        }
    }

    /// Inside backquotes, after the opening one. dash, zsh and ksh parse the command in them
    /// with the file, so a syntax error there is one of the file; bash parses it when it runs.
    fn backquote(&mut self) -> bool {
        let start = self.i;
        while let Some(c) = self.peek(0) {
            match c {
                b'\\' => self.advance(2),
                b'`' => {
                    self.i += 1;
                    if self.dialect != Dialect::Bash {
                        self.check_backquoted(start, self.i - 1);
                    }
                    return true;
                }
                _ => self.i += 1,
            }
        }
        // ksh takes backquotes the file ends in right after a `\` (and a line break) for closed
        // there.
        self.dialect == Dialect::Ksh && (self.s.last() == Some(&b'\\') || self.s.ends_with(b"\\\n"))
    }

    fn check_backquoted(&mut self, from: usize, to: usize) {
        if self.depth >= MAX_DEPTH {
            self.word_broken = true;
            return;
        }
        let mut inner = Shell::new(&self.s[from..to], self.dialect, self.depth + 1);
        inner.backquoted = self.dialect == Dialect::Dash;
        inner.run();
        inner.finish();
        if inner.reads.iter().any(|r| matches!(r.what, What::Stop(_))) {
            // ksh meets it only as it runs the line.
            match self.dialect {
                Dialect::Ksh => self.defer(from, SUBSTITUTION_ERROR),
                _ => {
                    self.word_broken = true;
                    self.word_broken_inside = true;
                }
            }
        }
    }

    /// Inside `$'…'`, after the opening quote.
    fn ansi(&mut self) -> bool {
        while let Some(c) = self.peek(0) {
            match c {
                b'\\' => self.advance(2),
                b'\'' => {
                    self.i += 1;
                    return true;
                }
                _ => self.i += 1,
            }
        }
        false
    }

    /// A quote, substitution or escape inside `$((…))`, an array or `${…}`: skipped whole. False
    /// when the file ends inside it; `None` when the byte is none of those.
    fn nested(&mut self, c: u8) -> Option<bool> {
        Some(match c {
            b'\\' => {
                self.advance(2);
                true
            }
            b'\'' => {
                self.i += 1;
                match self.find(b'\'') {
                    Some(end) => {
                        self.i = end + 1;
                        true
                    }
                    None => {
                        self.i = self.s.len();
                        false
                    }
                }
            }
            b'"' => {
                self.i += 1;
                self.double(&mut Vec::new())
            }
            b'`' => {
                self.i += 1;
                self.backquote()
            }
            b'$' => self.dollar(&mut Vec::new(), false),
            _ => return None,
        })
    }

    /// Inside a subscript or bash's and zsh's `$[…]`, after the `[`: up to the `]` that closes
    /// it, across lines. False when the file ends first.
    fn brackets(&mut self) -> bool {
        if !self.deeper() {
            return false;
        }
        let mut depth = 1usize;
        let mut closed = false;
        while let Some(c) = self.peek(0) {
            match c {
                b'[' => {
                    depth += 1;
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    depth -= 1;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                }
                _ => match self.nested(c) {
                    Some(true) => {}
                    Some(false) => break,
                    None => self.i += 1,
                },
            }
        }
        self.depth -= 1;
        closed
    }

    /// Inside `$((…))` or an array's `(…)`, after the opening parenthesis.
    fn parens(&mut self) -> bool {
        if !self.deeper() {
            return false;
        }
        let mut depth = 1usize;
        let mut word_start = true;
        let mut closed = false;
        while let Some(c) = self.peek(0) {
            match c {
                b'(' => {
                    depth += 1;
                    self.i += 1;
                }
                b')' => {
                    self.i += 1;
                    depth -= 1;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                }
                b'#' if word_start => self.comment(),
                _ => match self.nested(c) {
                    Some(true) => {}
                    Some(false) => break,
                    None => self.i += 1,
                },
            }
            word_start = matches!(
                self.s.get(self.i.wrapping_sub(1)),
                Some(b' ' | b'\t' | b'\n' | b';' | b'(' | b'|' | b'&')
            );
        }
        self.depth -= 1;
        closed
    }

    /// Inside `${…}`, after the opening brace. A `?` right after the name (`${X?…}`,
    /// `${X:?…}`) ends the file when X is unset.
    fn braces(&mut self) -> bool {
        if !self.deeper() {
            return false;
        }
        let start = self.i;
        let mut closed = false;
        while let Some(c) = self.peek(0) {
            if c == b'}' {
                self.i += 1;
                closed = true;
                break;
            }
            match self.nested(c) {
                Some(true) => {}
                Some(false) => break,
                None => self.i += 1,
            }
        }
        let end = if closed { self.i - 1 } else { self.i };
        let inner = &self.s[start..end.max(start)];
        let name = inner
            .iter()
            .position(|&b| !(b == b'_' || b.is_ascii_alphanumeric()))
            .unwrap_or(inner.len());
        if name > 0 && matches!(&inner[name..], [b'?', ..] | [b':', b'?', ..]) {
            self.word_stops = Some(UNSET_STOPS);
        }
        // A substitution the shell cannot read (`${;}`, `${a.b}`): dash and zsh stop there, ksh
        // takes it for a syntax error, bash reads on.
        if closed && !parameter_ok(inner, self.dialect) {
            match self.dialect {
                Dialect::Ksh => self.word_broken = true,
                Dialect::Dash | Dialect::Zsh => self.word_stops = Some(BAD_SUBSTITUTION),
                Dialect::Bash => {}
            }
        }
        self.depth -= 1;
        closed
    }
}

/// Whether `dialect` reads `${inner}` as a parameter expansion: an optional `#` (a length; in
/// bash and ksh `!`, indirection; in zsh `(…)` flags), a name, digits or a special parameter,
/// then the end or an operator.
fn parameter_ok(inner: &[u8], dialect: Dialect) -> bool {
    let mut s = inner;
    if s.len() > 1
        && (s[0] == b'#' || (s[0] == b'!' && matches!(dialect, Dialect::Bash | Dialect::Ksh)))
    {
        s = &s[1..];
    }
    if dialect == Dialect::Zsh && s.first() == Some(&b'(') {
        return true;
    }
    let name = s
        .iter()
        .position(|&b| !(b == b'_' || b.is_ascii_alphanumeric()))
        .unwrap_or(s.len());
    let rest = match s.first() {
        Some(b)
            if name > 0 && (!b.is_ascii_digit() || s[..name].iter().all(u8::is_ascii_digit)) =>
        {
            &s[name..]
        }
        Some(b) if b"@*#?$!-".contains(b) => &s[1..],
        Some(b':' | b'=' | b'~' | b'^' | b'+') if dialect == Dialect::Zsh => return true,
        _ => return dialect == Dialect::Bash,
    };
    match (rest.first(), dialect) {
        (None, _) | (_, Dialect::Bash) => true,
        (Some(c), Dialect::Dash) => b":-=?+%#".contains(c),
        (Some(c), Dialect::Zsh) => b":-=?+%#/[^,".contains(c),
        (Some(c), Dialect::Ksh) => b":-=?+%#/[^,.@*".contains(c),
    }
}

/// A reserved word: a command cannot start with one where it is out of place.
fn is_reserved(word: &[u8]) -> bool {
    matches!(
        word,
        b"if"
            | b"then"
            | b"elif"
            | b"else"
            | b"fi"
            | b"case"
            | b"esac"
            | b"while"
            | b"until"
            | b"for"
            | b"do"
            | b"done"
            | b"{"
            | b"}"
            | b"in"
            | b"!"
    )
}

/// Whether `set` with `args` only turns on or off what changes no later line's reading (`-e`,
/// `-u`, `-x`, `-a`…), or sets the positional parameters.
fn benign_set(args: &[&Word], dialect: Dialect) -> bool {
    let option = |name: Option<Vec<u8>>| {
        matches!(
            name.as_deref(),
            Some(
                b"errexit"
                    | b"nounset"
                    | b"xtrace"
                    | b"allexport"
                    | b"verbose"
                    | b"noclobber"
                    | b"noglob"
            )
        ) || (dialect != Dialect::Dash && name.as_deref() == Some(b"pipefail"))
    };
    let mut words = args.iter().map(|w| w.plain());
    while let Some(word) = words.next() {
        let Some(word) = word else { return false };
        match word.as_slice() {
            b"--" | b"-" => return true,
            [b'-' | b'+', flags @ ..] if !flags.is_empty() => {
                for (n, f) in flags.iter().enumerate() {
                    match f {
                        b'o' if n + 1 == flags.len() => {
                            if !option(words.next().flatten()) {
                                return false;
                            }
                        }
                        f if b"aCefuvx".contains(f) => {}
                        _ => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    true
}

/// The names `args` give (`NAME` or `NAME=…`, options left out), and whether some argument
/// could name anything (a quoted or expanded one).
fn names_of(args: &[&Word]) -> (Vec<Vec<u8>>, bool) {
    let mut names = Vec::new();
    let mut unknown = false;
    for arg in args {
        match arg.plain() {
            Some(w) if w.starts_with(b"-") || w.starts_with(b"+") => {}
            Some(w) => names.push(match w.iter().position(|&b| b == b'=') {
                Some(eq) => w[..eq].to_vec(),
                None => w,
            }),
            None => unknown = true,
        }
    }
    (names, unknown)
}

/// `[A-Za-z_][A-Za-z0-9_]*`
fn is_name(word: &[u8]) -> bool {
    word.first()
        .is_some_and(|&b| b == b'_' || b.is_ascii_alphabetic())
        && word.iter().all(|&b| b == b'_' || b.is_ascii_alphanumeric())
}

/// Whether zsh may stop at a command word: an unquoted `~name` at its start, or `=command`
/// once what expands before it is empty.
fn zsh_word_stops(word: &Word) -> bool {
    if word.text.first() == Some(&(b'~', Mark::Plain)) {
        return zsh_tilde_stops(&word.text[1..], false);
    }
    let mut rest = word.text.iter().skip_while(|&&(_, m)| m == Mark::Expansion);
    matches!(
        (rest.next(), rest.next()),
        (Some(&(b'=', Mark::Plain)), Some(_))
    )
}

/// zsh, after a `~` that starts a word (in an assignment's value, or follows a `:` there): it
/// expands `~name` up to a `/` (a `:` too in a value) or the word's end, and stops when no user
/// or named directory has that name, or no directory stack entry that number. `~`, `~+` and
/// `~-` resolve; a name with a character other than a letter, digit, `_`, `.` or `-` in it is
/// no `~name` at all, and one with an expansion in it is whatever that expands to.
fn zsh_tilde_stops(rest: &[(u8, Mark)], value: bool) -> bool {
    let end = rest
        .iter()
        .position(|&(b, m)| m == Mark::Plain && (b == b'/' || (value && b == b':')))
        .unwrap_or(rest.len());
    // A name with an expansion in it is whatever that expands to.
    if rest[..end].iter().any(|&(_, m)| m == Mark::Expansion) {
        return true;
    }
    let name: Vec<u8> = rest[..end].iter().map(|&(b, _)| b).collect();
    match name.as_slice() {
        [] | [b'+'] | [b'-'] => false,
        [b'+' | b'-', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
    }
}

/// Whether a word is a pattern zsh matches against files: an unquoted `*`, `?` or `[` (a `[` or
/// `[[` alone is a command).
fn zsh_pattern(word: &Word) -> bool {
    let has = |c: u8| word.text.iter().any(|&(b, m)| b == c && m == Mark::Plain);
    let alone = matches!(
        word.text.as_slice(),
        [(b'[', Mark::Plain)] | [(b'[', Mark::Plain), (b'[', Mark::Plain)]
    );
    has(b'*') || has(b'?') || (has(b'[') && !alone)
}

/// In an array's `(…)`: an operator (`&`, `|`, `<`, `>`, and but in zsh `;`) or a `(` outside
/// quotes and substitutions, which the shells take for a syntax error (bash goes on after one
/// on the array's first line, not after one further in: taken for one that stops it); for zsh
/// a pattern (`*`, `?`, `[`) too, which it stops at when no file matches.
fn array_breaks(s: &[u8], zsh: bool) -> Option<usize> {
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        let word_start = i == 0 || matches!(s[i - 1], b' ' | b'\t' | b'\n');
        match c {
            b'\\' => i += 1,
            b'\'' | b'"' | b'`' => {
                i += 1;
                while s.get(i).is_some_and(|&b| b != c) {
                    if c != b'\'' && s[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'$' if matches!(s.get(i + 1), Some(b'(' | b'{')) => {
                let (open, close) = match s[i + 1] {
                    b'(' => (b'(', b')'),
                    _ => (b'{', b'}'),
                };
                let mut depth = 0usize;
                i += 1;
                while let Some(&b) = s.get(i) {
                    if b == open {
                        depth = depth.saturating_add(1);
                    } else if b == close {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
            }
            b'#' if word_start => {
                while s.get(i).is_some_and(|&b| b != b'\n') {
                    i += 1;
                }
            }
            b'&' | b'|' | b'<' | b'>' | b'(' => return Some(i),
            b';' if !zsh => return Some(i),
            b'*' | b'?' | b'[' if zsh => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// A word after which a command starts, where an assignment may stand: `!`, `{`, `if`, `then`,
/// `elif`, `else`, `do`, `while`, `until`, `time`.
fn opens_command(word: &Word) -> bool {
    word.plain().is_some_and(|w| {
        matches!(
            w.as_slice(),
            b"!" | b"{"
                | b"if"
                | b"then"
                | b"elif"
                | b"else"
                | b"do"
                | b"while"
                | b"until"
                | b"time"
        )
    })
}

/// Whether a command follows in `rest`: a line that is neither blank nor a comment.
fn commands_follow(rest: &[u8]) -> bool {
    let mut lines = rest.split(|&b| b == b'\n');
    lines.next();
    lines.any(|line| {
        line.iter()
            .find(|&&b| b != b' ' && b != b'\t')
            .is_some_and(|&b| b != b'#')
    })
}

/// Whether a `]]` stands as a word in `rest`.
fn closes_later(rest: &[u8]) -> bool {
    let apart = |b: Option<&u8>| b.is_none_or(|b| b" \t\n;&|".contains(b));
    rest.windows(2).enumerate().any(|(k, w)| {
        w == b"]]" && apart(k.checked_sub(1).and_then(|j| rest.get(j))) && apart(rest.get(k + 2))
    })
}

/// Whether ksh reads a command word as an assignment it cannot make: a name, then a `.` or `$`
/// before the first `=` (`a.b=1`, `y$=`).
fn ksh_bad_assignment(word: &Word) -> bool {
    let text: Vec<u8> = word.text.iter().map(|&(b, _)| b).collect();
    let Some(eq) = text.iter().position(|&b| b == b'=') else {
        return false;
    };
    let head = &text[..eq];
    head.first()
        .is_some_and(|&b| b == b'_' || b.is_ascii_alphabetic())
        && head.iter().any(|&b| b == b'.' || b == b'$')
}

/// Whether zsh reads the `}` that ends a command word (`a}`, `'a'}`, not `{a}`) as the end of a
/// brace group.
fn zsh_closes(s: &[u8], word: &Word) -> bool {
    // The `}` ends the word as written, line continuations after it aside: not one a quote
    // follows (`}''`).
    let mut end = word.span.end;
    while end >= 2 && s.get(end - 2..end) == Some(b"\\\n") {
        end -= 2;
    }
    if end == 0 || s.get(end - 1) != Some(&b'}') {
        return false;
    }
    match word.text.split_last() {
        Some((&(b'}', Mark::Plain), before)) => {
            !before.iter().any(|&(b, m)| b == b'{' && m == Mark::Plain)
        }
        _ => false,
    }
}

/// Whether zsh reads a command word as a brace or `!` glued to what follows (`{x`, `!}`): a
/// syntax error.
fn zsh_brace_word(word: &Word) -> bool {
    !word.redirect
        && matches!(
            word.text.as_slice(),
            [(b'{', Mark::Plain), _, ..] | [(b'!', Mark::Plain), (b'}', Mark::Plain), ..]
        )
}

/// Whether zsh may stop at the value of the assignment `word`: an unquoted `~name` or
/// `=command` at its start or after a `:`.
fn zsh_expands(word: &Word) -> bool {
    let Some(eq) = word
        .text
        .iter()
        .position(|&(b, m)| b == b'=' && m == Mark::Plain)
    else {
        return false;
    };
    let value = &word.text[eq + 1..];
    let risky_at = |k: usize| {
        if value.get(k) == Some(&(b'~', Mark::Plain)) {
            return zsh_tilde_stops(&value[k + 1..], true);
        }
        // `=command`, also after what expands to nothing (`${E}=cmd`).
        let mut rest = value[k.min(value.len())..]
            .iter()
            .skip_while(|&&(_, m)| m == Mark::Expansion);
        matches!(
            (rest.next(), rest.next()),
            (Some(&(b'=', Mark::Plain)), Some(_))
        )
    };
    risky_at(0)
        || value
            .iter()
            .enumerate()
            .any(|(k, &(b, m))| b == b':' && m == Mark::Plain && risky_at(k + 1))
}

// ---- Node ---------------------------------------------------------------------------------------

/// Node's reading (`Dotenv::ParseContent`): every `\r` is dropped first. A statement is
/// `KEY=VALUE` with the key trimmed and an `export ` prefix dropped. A value in `"`, `'` or
/// `` ` `` runs to the next such quote, with no escapes (`\n` in double quotes is a line break),
/// and the rest of that line is ignored; a quote that never closes leaves the line's text as it
/// is. A bare value runs to the end of its line, cut at the first `#` and trimmed. Blanks after
/// `=` are skipped, line breaks included, so a value of blanks reads the next line; after an `=`
/// with no key before it, the rest is read as the next statement.
fn node(bytes: &[u8]) -> Vec<Read> {
    let mut c = Vec::with_capacity(bytes.len());
    let mut at = Vec::with_capacity(bytes.len() + 1);
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'\r' {
            c.push(b);
            at.push(i);
        }
    }
    at.push(bytes.len());
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n');
    let mut n = c.len();
    while n > 0 && space(c[n - 1]) {
        n -= 1;
    }
    let skip = |mut p: usize| {
        while p < n && space(c[p]) {
            p += 1;
        }
        p
    };
    let find = |from: usize, byte: u8| {
        c[from.min(n)..n]
            .iter()
            .position(|&b| b == byte)
            .map(|k| from + k)
    };
    let trim = |s: &[u8]| -> Vec<u8> {
        let mut s = s;
        while let [first, rest @ ..] = s {
            if space(*first) {
                s = rest;
            } else {
                break;
            }
        }
        while let [rest @ .., last] = s {
            if space(*last) {
                s = rest;
            } else {
                break;
            }
        }
        s.to_vec()
    };
    let mut reads = Vec::new();
    let set = |reads: &mut Vec<Read>, key: &[u8], value: Vec<u8>, from: usize, to: usize| {
        let value = String::from_utf8_lossy(&value).into_owned().into_bytes();
        reads.push(Read {
            span: at[from]..at[to.min(c.len())],
            what: What::Set {
                key: key.to_vec(),
                value: Value::Exact(value.clone()),
                raw: value,
            },
        });
    };
    let mut p = skip(0);
    while p < n {
        if c[p] == b'\n' || c[p] == b'#' {
            p = find(p, b'\n').map_or(n, |nl| nl + 1);
            continue;
        }
        let Some(eq) = c[p..n]
            .iter()
            .position(|&b| b == b'=' || b == b'\n')
            .map(|k| p + k)
        else {
            break;
        };
        if c[eq] == b'\n' {
            p = skip(eq + 1);
            continue;
        }
        let start = p;
        let mut key = trim(&c[p..eq]);
        let mut q = eq + 1;
        if q >= n || c[q] == b'\n' {
            set(&mut reads, &key, Vec::new(), start, q);
            p = q;
            continue;
        }
        q = skip(q);
        // No key: what follows the `=` is read as the next statement.
        if key.is_empty() {
            p = q;
            continue;
        }
        if let Some(rest) = key.strip_prefix(b"export ") {
            key = trim(rest);
        }
        if q >= n {
            set(&mut reads, &key, Vec::new(), start, q);
            break;
        }
        let quote = c[q];
        if quote == b'"' {
            if let Some(close) = find(q + 1, b'"') {
                let mut value = Vec::new();
                let raw = &c[q + 1..close];
                let mut k = 0;
                while k < raw.len() {
                    if raw[k] == b'\\' && raw.get(k + 1) == Some(&b'n') {
                        value.push(b'\n');
                        k += 2;
                    } else {
                        value.push(raw[k]);
                        k += 1;
                    }
                }
                let next = find(close + 1, b'\n').map_or(n, |nl| nl + 1);
                set(&mut reads, &key, value, start, next);
                p = next;
                continue;
            }
        }
        if matches!(quote, b'\'' | b'"' | b'`') {
            match find(q + 1, quote) {
                Some(close) => {
                    let next = find(close + 1, b'\n').map_or(n, |nl| nl + 1);
                    set(&mut reads, &key, c[q + 1..close].to_vec(), start, next);
                    p = next;
                }
                None => match find(q, b'\n') {
                    Some(nl) => {
                        set(&mut reads, &key, c[q..nl].to_vec(), start, nl);
                        p = nl;
                    }
                    None => {
                        set(&mut reads, &key, c[q..n].to_vec(), start, n);
                        break;
                    }
                },
            }
        } else {
            let line_end = find(q, b'\n').unwrap_or(n);
            let line = &c[q..line_end];
            let line = &line[..line.iter().position(|&b| b == b'#').unwrap_or(line.len())];
            let next = if line_end < n { line_end + 1 } else { n };
            set(&mut reads, &key, trim(line), start, next);
            p = next;
        }
        p = skip(p);
    }
    reads
}

// ---- python-dotenv ------------------------------------------------------------------------------

/// python-dotenv's reading (`parse_stream`, then `resolve_variables`): the file as UTF-8 text with
/// universal newlines (`\r\n` and `\r` read as `\n`); `None` when it is not UTF-8, as
/// python-dotenv then reads none of it. A binding is `[export ]KEY[=VALUE]` with an optional
/// comment; `'…'` takes `\\` and `\'` as escapes, `"…"` takes `\\ \' \" \a \b \f \n \r \t \v`,
/// and either runs to the first quote not after a backslash, or, with none before the end of the
/// file, to the last one that is. A binding that does not parse costs the rest of the line where
/// it failed. Interpolation then replaces every `${NAME}` and `${NAME:-default}`, in any quotes.
fn python_dotenv(bytes: &[u8]) -> Option<Vec<Read>> {
    let s = std::str::from_utf8(bytes).ok()?;
    let mut py = Py { s, i: 0 };
    let mut reads = Vec::new();
    while let Some(read) = py.binding() {
        reads.extend(read);
    }
    Some(reads)
}

/// Python's `str.isspace`, which `\s` follows.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

struct Py<'a> {
    s: &'a str,
    i: usize,
}

impl Py<'_> {
    /// The next character, `\r\n` and `\r` read as `\n`, and its length in bytes.
    fn peek(&self) -> Option<(char, usize)> {
        let c = self.s[self.i..].chars().next()?;
        Some(match c {
            '\r' if self.s[self.i + 1..].starts_with('\n') => ('\n', 2),
            '\r' => ('\n', 1),
            c => (c, c.len_utf8()),
        })
    }

    /// Blanks other than line breaks (`[^\S\r\n]*`).
    fn blanks(&mut self) {
        while let Some((c, n)) = self.peek() {
            if c == '\n' || !py_space(c) {
                break;
            }
            self.i += n;
        }
    }

    fn rest_of_line(&mut self) {
        while let Some((c, n)) = self.peek() {
            self.i += n;
            if c == '\n' {
                break;
            }
        }
    }

    /// The next binding (`Some(None)`: a blank or comment line), `None` at the end of the file.
    fn binding(&mut self) -> Option<Option<Read>> {
        while let Some((c, n)) = self.peek() {
            if !py_space(c) {
                break;
            }
            self.i += n;
        }
        if self.i >= self.s.len() {
            return None;
        }
        let start = self.i;
        let what = match self.parse() {
            Ok(None) => return Some(None),
            Ok(Some((key, value))) => {
                let raw = value.clone().unwrap_or_default();
                let value = match value {
                    None => Value::Absent,
                    Some(v) if substitutes(&v) => Value::Computed,
                    Some(v) => Value::Exact(v.into_bytes()),
                };
                What::Set {
                    key: key.into_bytes(),
                    value,
                    raw: raw.into_bytes(),
                }
            }
            Err(()) => {
                self.rest_of_line();
                let raw = self.s[start..self.i].trim_end_matches(['\r', '\n']);
                What::Other(raw.as_bytes().to_vec())
            }
        };
        Some(Some(Read {
            span: start..self.i,
            what,
        }))
    }

    fn parse(&mut self) -> Result<Option<(String, Option<String>)>, ()> {
        if let Some(rest) = self.s[self.i..].strip_prefix("export") {
            if rest
                .chars()
                .next()
                .is_some_and(|c| py_space(c) && c != '\n' && c != '\r')
            {
                self.i += "export".len();
                self.blanks();
            }
        }
        let key = match self.peek() {
            Some(('#', _)) => None,
            Some(('\'', _)) => {
                let end = self.s[self.i + 1..].find('\'').ok_or(())?;
                if end == 0 {
                    return Err(());
                }
                let key = &self.s[self.i + 1..self.i + 1 + end];
                self.i += end + 2;
                Some(key.replace("\r\n", "\n").replace('\r', "\n"))
            }
            _ => {
                let start = self.i;
                while let Some((c, n)) = self.peek() {
                    if c == '=' || c == '#' || py_space(c) {
                        break;
                    }
                    self.i += n;
                }
                if self.i == start {
                    return Err(());
                }
                Some(self.s[start..self.i].to_string())
            }
        };
        self.blanks();
        let value = match self.peek() {
            Some(('=', _)) => {
                self.i += 1;
                self.blanks();
                Some(self.value()?)
            }
            _ => None,
        };
        let before_comment = self.i;
        self.blanks();
        if let Some(('#', _)) = self.peek() {
            while let Some((c, n)) = self.peek() {
                if c == '\n' {
                    break;
                }
                self.i += n;
            }
        } else {
            self.i = before_comment;
        }
        self.blanks();
        match self.peek() {
            None => {}
            Some(('\n', n)) => self.i += n,
            Some(_) => return Err(()),
        }
        Ok(key.map(|k| (k, value)))
    }

    fn value(&mut self) -> Result<String, ()> {
        match self.peek() {
            Some(('\'', _)) => self.quoted('\'').map(|raw| unescape(&raw, false)),
            Some(('"', _)) => self.quoted('"').map(|raw| unescape(&raw, true)),
            None | Some(('\n', _)) => Ok(String::new()),
            Some(_) => {
                let mut part = String::new();
                while let Some((c, n)) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    part.push(c);
                    self.i += n;
                }
                // re.sub(r"\s+#.*", "", part).rstrip()
                part.truncate(comment_start(&part));
                Ok(part.trim_end_matches(py_space).to_string())
            }
        }
    }

    /// A value in `quote`s, the cursor on the opening one: the raw text between them.
    fn quoted(&mut self, quote: char) -> Result<String, ()> {
        let open = self.i;
        self.i += 1;
        let mut raw = String::new();
        let mut escaped: Option<(usize, usize)> = None;
        while let Some((c, n)) = self.peek() {
            if c == '\\' && self.s[self.i + 1..].starts_with(quote) {
                raw.push('\\');
                escaped = Some((self.i + 2, raw.len()));
                raw.push(quote);
                self.i += 2;
                continue;
            }
            self.i += n;
            if c == quote {
                return Ok(raw);
            }
            raw.push(c);
        }
        match escaped {
            Some((after, len)) => {
                raw.truncate(len);
                self.i = after;
                Ok(raw)
            }
            None => {
                self.i = open;
                Err(())
            }
        }
    }
}

/// Where `re.sub(r"\s+#.*", "", part)` cuts `part`: at the first run of blanks followed by `#`.
fn comment_start(part: &str) -> usize {
    let chars: Vec<(usize, char)> = part.char_indices().collect();
    let mut k = 0;
    while k < chars.len() {
        if !py_space(chars[k].1) {
            k += 1;
            continue;
        }
        let mut j = k;
        while j < chars.len() && py_space(chars[j].1) {
            j += 1;
        }
        if chars.get(j).is_some_and(|&(_, c)| c == '#') {
            return chars[k].0;
        }
        k = j;
    }
    part.len()
}

/// python-dotenv's escapes: `\\` and `\'` in single quotes; in double quotes also `\"` and
/// `\a \b \f \n \r \t \v`.
fn unescape(raw: &str, double: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let decoded = match (double, chars.peek()) {
                (_, Some('\\')) => Some('\\'),
                (_, Some('\'')) => Some('\''),
                (true, Some('"')) => Some('"'),
                (true, Some('a')) => Some('\u{7}'),
                (true, Some('b')) => Some('\u{8}'),
                (true, Some('f')) => Some('\u{c}'),
                (true, Some('n')) => Some('\n'),
                (true, Some('r')) => Some('\r'),
                (true, Some('t')) => Some('\t'),
                (true, Some('v')) => Some('\u{b}'),
                _ => None,
            };
            if let Some(d) = decoded {
                out.push(d);
                chars.next();
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Whether python-dotenv's interpolation replaces something in `value`:
/// `\$\{[^}:]*(?::-[^}]*)?\}`.
pub fn substitutes(value: &str) -> bool {
    let b = value.as_bytes();
    let mut p = 0;
    while let Some(k) = b[p..].windows(2).position(|w| w == b"${") {
        let mut j = p + k + 2;
        while j < b.len() && b[j] != b'}' && b[j] != b':' {
            j += 1;
        }
        if b.get(j) == Some(&b'}') {
            return true;
        }
        if b[j..].starts_with(b":-") && b[j + 2..].contains(&b'}') {
            return true;
        }
        p += k + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL_READERS: [Reader; 4] = [Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh];

    fn sets(reader: Reader, bytes: &[u8]) -> Vec<(String, Option<String>)> {
        reader
            .read(bytes)
            .unwrap()
            .into_iter()
            .filter_map(|r| match r.what {
                What::Set { key, value, .. } => Some((
                    String::from_utf8(key).unwrap(),
                    match value {
                        Value::Exact(v) => Some(String::from_utf8(v).unwrap()),
                        _ => None,
                    },
                )),
                What::Other(_) | What::Risky { .. } | What::Stop(_) => None,
            })
            .collect()
    }

    fn one(reader: Reader, bytes: &[u8]) -> Vec<(String, Option<String>)> {
        sets(reader, bytes)
    }

    fn kv(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(str::to_string)))
            .collect()
    }

    /// Whether `reader` reads past the end of `text` (a quote, a substitution or a compound
    /// command it never closes), into a line written after it.
    fn runs_on_to_the_end(reader: Reader, text: &[u8]) -> bool {
        reader
            .read(text)
            .unwrap()
            .last()
            .is_some_and(|r| matches!(r.what, What::Stop(why) if runs_on(why)))
    }

    fn stops(reader: Reader, text: &[u8]) -> bool {
        let reads = reader.read(text).unwrap();
        matches!(reads.last().map(|r| &r.what), Some(What::Stop(_)))
    }

    /// The risky statements of `text`: whether each may stop the shell, the names it may
    /// change, and whether it may change any.
    fn risky(reader: Reader, text: &[u8]) -> Vec<(bool, Vec<String>, bool)> {
        reader
            .read(text)
            .unwrap()
            .into_iter()
            .filter_map(|r| match r.what {
                What::Risky {
                    stops,
                    names,
                    loads,
                    ..
                } => Some((
                    stops,
                    names
                        .into_iter()
                        .map(|n| String::from_utf8(n).unwrap())
                        .collect(),
                    loads,
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn names_put_sh_with_dash_and_bash() {
        assert_eq!(names(&SHELL_READERS), SHELLS);
        assert_eq!(names(&[Reader::Bash, Reader::Dash]), "sh, bash and dash");
        assert_eq!(names(&[Reader::Zsh, Reader::Ksh]), "zsh and ksh");
        assert_eq!(names(&[Reader::Dash]), "dash");
        assert_eq!(
            names(&[Reader::PythonDotenv, Reader::Node]),
            "Node's --env-file parser and python-dotenv"
        );
    }

    #[test]
    fn shells_read_assignments_quotes_and_expansions() {
        for reader in SHELL_READERS {
            assert_eq!(
                one(reader, b"A=1\nexport B='x y' C=\"q\\\"r\"\n"),
                kv(&[("A", Some("1")), ("B", Some("x y")), ("C", Some("q\"r"))])
            );
            assert_eq!(
                one(reader, b"A=$HOME\nB=~/x\nC=a:=ls\nD==ls\nE='~'\n"),
                kv(&[
                    ("A", None),
                    ("B", None),
                    ("C", None),
                    ("D", None),
                    ("E", Some("~"))
                ])
            );
            // A blank after `=` makes the value a command; a dotted name is no assignment (ksh
            // takes it for one to a compound variable's member, and may stop there).
            let reads = reader.read(b"K= v\na.b=1\nK = v\n").unwrap();
            assert!(reads.iter().all(|r| match r.what {
                What::Other(_) => true,
                What::Risky { stops: true, .. } => reader == Reader::Ksh,
                _ => false,
            }));
            // Two assignments on one line both set; one before a redirection too.
            assert_eq!(
                one(reader, b"A=1 K=2\nB=3 >/dev/null\nC=4 2>/dev/null\n"),
                kv(&[
                    ("A", Some("1")),
                    ("K", Some("2")),
                    ("B", Some("3")),
                    ("C", Some("4"))
                ])
            );
        }
    }

    #[test]
    fn shells_carry_quotes_heredocs_and_blocks_across_lines() {
        // A quote left open closes in a later line, whose rest then runs.
        let reads = Reader::Bash.read(b"X=\"abc\nK='a\"; pwn; #'\n").unwrap();
        assert!(reads.iter().any(|r| r.what == What::Other(b"pwn".to_vec())));
        // One the file never closes stops the shells, which read the lines after it into it:
        // nothing on its lines runs.
        let reads = Reader::Bash
            .read(b"A=1\nX=\"abc\nK='a\"; pwn; \"b'\n")
            .unwrap();
        assert_eq!(reads.last().map(|r| &r.what), Some(&What::Stop(OPEN)));
        assert!(runs_on(OPEN) && runs_on(UNFINISHED) && !runs_on(SYNTAX_ERROR));
        assert!(!reads.iter().any(|r| r.what == What::Other(b"pwn".to_vec())));
        let reads = Reader::Dash.read(b"cat <<EOF\nK=1\nEOF\nA=2\n").unwrap();
        assert_eq!(reads.len(), 2);
        assert_eq!(
            one(Reader::Dash, b"cat <<EOF\nK=1\nEOF\nA=2\n"),
            kv(&[("A", Some("2"))])
        );
        // A block never closed: nothing in it runs.
        assert_eq!(
            one(Reader::Dash, b"A=1\nif true; then\nK=2\n"),
            kv(&[("A", Some("1"))])
        );
        // A function body is not run when the file is sourced; an `if` body runs on a
        // condition.
        assert_eq!(
            one(Reader::Dash, b"if true; then\nK=2\nfi\nf() { B=3; }\nC=4\n"),
            kv(&[("C", Some("4"))])
        );
        // `$'…'` is a quote in bash, not in dash.
        assert_eq!(
            one(Reader::Bash, b"A=$'it\\'s'\nB=1\n"),
            kv(&[("A", None), ("B", Some("1"))])
        );
        assert_ne!(
            one(Reader::Dash, b"A=$'it\\'s'\nB=1\n"),
            kv(&[("A", None), ("B", Some("1"))])
        );
    }

    /// What ksh, and every shell for a quoted reserved word, reads otherwise than a quote or a
    /// group left open across the next line: a syntax error on its own line, or nothing.
    #[test]
    fn ksh_reads_pattern_groups_and_lone_semicolons_as_it_does() {
        // A pattern group with a stray `}` or `]`, or a `[` it never closes: a syntax error.
        for text in [
            &b"A=1\nx@(a}b)\nB=2\n"[..],
            b"A=1\nx@(a]b)\nB=2\n",
            b"A=1\nx@(a[b)\nB=2\n",
            b"A=1\n!(K}#\nB=2\n",
            b"A=1\n*( '#'${#X}]",
        ] {
            let reads = Reader::Ksh.read(text).unwrap();
            assert_eq!(
                reads.last().map(|r| &r.what),
                Some(&What::Stop(SYNTAX_ERROR)),
                "{text:?}"
            );
        }
        // One the file ends in is left open; `!(…)` starts a word as a pattern too, and a line
        // break or a `{` in a group is a part of it.
        assert!(runs_on_to_the_end(Reader::Ksh, b"A=1\nx@(a\nB=2\n"));
        assert!(runs_on_to_the_end(Reader::Ksh, b"A=1\nx@([\nB=2\n"));
        for text in [
            &b"A=1\n!(a)\nB=2\n"[..],
            b"A=1\nx@(a\nb)\nB=2\n",
            b"A=1\nx@(a{b)\nB=2\n",
        ] {
            assert!(!stops(Reader::Ksh, text), "{text:?}");
        }
        // `NAME=(` after a command that declares nothing: bash and ksh take it for a syntax
        // error, where it is.
        for reader in [Reader::Bash, Reader::Ksh] {
            let reads = reader.read(b"A=1\nx y=($(\nB=2)\n").unwrap();
            assert_eq!(
                reads.last().map(|r| &r.what),
                Some(&What::Stop(SYNTAX_ERROR)),
                "{reader:?}"
            );
            assert!(!stops(reader, b"A=1\nexport y=(a b)\nB=2\n"), "{reader:?}");
        }
        // ksh: a lone `;` in an `if` or a loop's condition, or before a reserved word, `{` or
        // `(`, is a syntax error; one in a body is none.
        for text in [
            &b"A=1\nif ;\nthen :; fi\nB=2\n"[..],
            b"A=1\nif true\n;\nthen :; fi\nB=2\n",
            b"A=1\nwhile ; do :; done\nB=2\n",
            b"A=1\n;{\nB=2\n}\n",
            b"A=1\n; if true; then :; fi\nB=2\n",
            b"A=1\n;(:)\nB=2\n",
            b"A=1\n(x\nif ;\n",
        ] {
            let reads = Reader::Ksh.read(text).unwrap();
            assert_eq!(
                reads.last().map(|r| &r.what),
                Some(&What::Stop(SYNTAX_ERROR)),
                "{text:?}"
            );
        }
        for text in [
            &b"A=1\nif true; then ; fi\nB=2\n"[..],
            b"A=1\nif true; then :\n;\nfi\nB=2\n",
            b"A=1\n( :\n;\n)\nB=2\n",
        ] {
            assert!(!stops(Reader::Ksh, text), "{text:?}");
        }
        // A `}` that is no command's first word is none either: ksh reads a group after it.
        assert!(!stops(Reader::Ksh, b"A=1\n= }(){ |\nB=2\n"));
        // zsh reads a `}` that ends a word, line continuations after it aside, as the end of a
        // brace group.
        assert!(stops(Reader::Zsh, b"A=1\n$((1))}\\\n | \nB=2\n"));
        // A reserved word glued to a quote, even an empty one, is none.
        for reader in SHELL_READERS {
            assert!(!stops(reader, b"A=1\n}''\nB=2\n"), "{reader:?}");
            assert!(!stops(reader, b"A=1\ndone\"\" &\nB=2\n"), "{reader:?}");
        }
        // ksh reads on past a `!` before `|&`, and past a `&` on the line after a `|` (what it
        // makes of that, this check does not read). A `&` after a `!` alone it reads as one with
        // no command before it.
        assert!(!stops(Reader::Ksh, b"A=1\n!|&;\nB=2\n"));
        assert!(!stops(Reader::Ksh, b"A=1\n! &\nB=2\n"));
        assert_eq!(
            Reader::Ksh
                .read(b"A=1\n!&${#A_1}export \nB=2\n")
                .unwrap()
                .last()
                .map(|r| r.what.clone()),
            Some(What::Stop(KSH_UNSURE))
        );
        for text in [
            &b"A=1\nx |\n &\nB=2\n"[..],
            b"A=1\nC=3 | & D=4\nB=2\n",
            b"A=1\ntrue && & D=4\nB=2\n",
        ] {
            assert_eq!(
                one(Reader::Ksh, text),
                kv(&[("A", Some("1")), ("B", Some("2"))]),
                "{text:?}"
            );
        }
    }

    /// A `!` starts a pipeline: after a `|` (ksh aside) or for a function's body it is a syntax
    /// error (rows found against the installed shells).
    #[test]
    fn a_bang_starts_a_pipeline_only() {
        for text in [&b"A=1\nx | ! y\nB=2\n"[..], b"A=1\nx |\n! y\nB=2\n"] {
            for reader in [Reader::Dash, Reader::Bash, Reader::Zsh] {
                assert!(stops(reader, text), "{reader:?} {text:?}");
            }
            assert!(!stops(Reader::Ksh, text), "{text:?}");
        }
        for reader in SHELL_READERS {
            assert!(!stops(reader, b"A=1\nx | !y\nB=2\n"), "{reader:?}");
            assert!(stops(reader, b"A=1\nf() ! x\nB=2\n"), "{reader:?}");
        }
        for text in [&b"A=1\n()!\nB=2\n"[..], b"A=1\n() ! x\nB=2\n"] {
            assert!(stops(Reader::Zsh, text), "{text:?}");
        }
    }

    /// Where zsh reads on and this check had it stop (rows found against /bin/zsh -f).
    #[test]
    fn zsh_reads_on_where_it_does() {
        // A list the file ends in after `&&` or `||`: zsh runs it; after `|`, it stops.
        for (text, read) in [
            (
                &b"A=1\nB=v&&\n"[..],
                &[("A", Some("1")), ("B", Some("v"))][..],
            ),
            (b"A=1\nB=||\n", &[("A", Some("1")), ("B", Some(""))]),
        ] {
            assert!(!stops(Reader::Zsh, text), "{text:?}");
            assert_eq!(one(Reader::Zsh, text), kv(read), "{text:?}");
        }
        assert!(stops(Reader::Zsh, b"A=1\nB=v |\n"));
        // A pattern's group glued to a word, up to its `)` or a `;` or `&`: in the background
        // the job stops, not zsh; in the foreground zsh stops at it.
        for text in [
            &b"A=1\n }B_1!~(\\\nx y }||&export\nC=2\n"[..],
            b"A=1\nx(a b &\nC=2\n",
            b"A=1\nx(a b) &\nC=2\n",
        ] {
            assert_eq!(
                one(Reader::Zsh, text),
                kv(&[("A", Some("1")), ("C", Some("2"))]),
                "{text:?}"
            );
        }
        // After an assignment's value, a `$`, a function's `()`, or with a line break, a quote
        // or a `$(` in it, zsh finds a syntax error (rows from /bin/zsh -f).
        for text in [
            &b"A=1\nx(a b) ; C=2\n"[..],
            b"A=1\nx(a|b) y\nC=2\n",
            b"A=1\nK=$((1))${N:-d}([\\'export &${A_1}A_1=\nC=2\n",
            b"A=1\n\\'{ $((1))f()Kv=v\\=(\"$A_1\"\t]do v] &\nC=2\n",
            b"A=1\n$((1));!$$(\ndo \nexport  &\nC=2\n",
            b"A=1\n==(]\nK=#\\)f() thenvexport \"$A_1\"$( =v &\nC=2\n",
        ] {
            assert!(stops(Reader::Zsh, text), "{text:?}");
        }
        // A function name with a `=` in it is none only when it is an assignment.
        for text in [
            &b"A=1\n$x=() { :; }\nC=2\n"[..],
            b"A=1\n1a=() { :; }\nC=2\n",
        ] {
            assert!(!stops(Reader::Zsh, text), "{text:?}");
        }
        assert!(stops(Reader::Zsh, b"A=1\na=b() { :; }\nC=2\n"));
        assert!(!stops(Reader::Zsh, b"A=1\nB='#'do ;$((1))=():=\nC=2\n"));
    }

    #[test]
    fn shells_stop_at_a_syntax_error() {
        // A `;` alone stops bash and dash; zsh and ksh read on.
        let reads = Reader::Bash.read(b"A=1\n;\nB=2\n").unwrap();
        assert_eq!(
            reads.last().map(|r| &r.what),
            Some(&What::Stop(EMPTY_COMMAND))
        );
        for reader in [Reader::Zsh, Reader::Ksh] {
            assert_eq!(
                one(reader, b"A=1\n;\nB=2\n"),
                kv(&[("A", Some("1")), ("B", Some("2"))])
            );
        }
        // ksh, which parses the file whole, reads none of one with a syntax error.
        let reads = Reader::Ksh.read(b"A=1\nfi\nB=2\n").unwrap();
        assert!(parses_whole(reads.iter().map(|r| &r.what)));
        let everywhere: &[&[u8]] = &[
            b"A=1\n| x\nB=2\n",
            b"A=1\n&& x\nB=2\n",
            b"A=1\n)\nB=2\n",
            b"A=1\nfi\nB=2\n",
            b"A=1\nesac\nB=2\n",
            b"A=1\ndone\nB=2\n",
            b"A=1\n}\nB=2\n",
            b"A=1\nthen\nB=2\n",
            b"A=1\nelse\nB=2\n",
            b"A=1\ndo\nB=2\n",
            b"A=1\nx (\nB=2\n",
            b"A=1\nB=2;;\n",
            b"A=1\n;&\nB=2\n",
            b"A=1\nB=\"open\n",
            b"A=1\nB=$(fi)\n",
            b"A=1\nB=\"$(echo $(fi))\"\n",
            b"A=1\nif true\nfi\nB=2\n",
            b"A=1\nif true; then fi\nB=2\n",
            b"A=1\n{ }\nB=2\n",
            b"A=1\ncase x in\nB=2\nesac\n",
            b"A=1\nfi x\nB=2\n",
            b"A=1\necho x |\n",
            b"A=1\nf()\n",
        ];
        // A list the file ends in after `&&`: zsh runs it (`zsh_reads_on_where_it_does`).
        for reader in [Reader::Dash, Reader::Bash, Reader::Ksh] {
            assert!(stops(reader, b"A=1\ntrue &&\n"), "{reader:?}");
        }
        for reader in SHELL_READERS {
            for text in everywhere {
                assert!(
                    stops(reader, text),
                    "{reader:?} {:?}",
                    String::from_utf8_lossy(text)
                );
                assert_eq!(
                    one(reader, text),
                    kv(&[("A", Some("1"))]),
                    "{reader:?} {text:?}"
                );
            }
            // Valid forms are no error.
            for text in [
                &b"A=1;\nB=2 cmd &\nC=3 && D=4 || E=5 | cat\n(F=6)\n"[..],
                b"case x in a) G=7;; (b) ;; *) ;; esac\nH=8\n",
                b"case x in\n  a|b)\n    G=7\n    ;;\nesac\n",
                b"f() { I=9; }\ng() (J=10)\nK=11\n",
                b"if true; then L=12; elif false; then :; else :; fi\n",
                b"while false; do :; done\nM=13\n",
                b"for i in 1 2\ndo :; done\nN=14\n",
                b"{ O=15; }\nx=$(case y in y) echo;; esac)\n",
                b"echo x | # c\nP=16\ntrue &&\nQ=17\n",
                b"! R=18\nexec 3>/dev/null\n",
            ] {
                assert!(
                    !stops(reader, text),
                    "{reader:?} {:?}",
                    String::from_utf8_lossy(text)
                );
            }
        }
        for (text, readers) in [
            (&b"A=1\n;\nB=2\n"[..], &[Reader::Dash, Reader::Bash][..]),
            (b"A=1\n&\nB=2\n", &[Reader::Dash, Reader::Bash, Reader::Zsh]),
            (
                b"A=1\nin\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (
                b"A=1\nx y() { :; }\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (
                b"A=1\n() { :; }\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            // dash parses backquotes with the file, up to a word that ends a list where one may
            // end, and ignores the rest; zsh and ksh parse them whole.
            (
                b"A=1\nB=`&& x`\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\nB=`fi`\nC=2\n", &[Reader::Zsh, Reader::Ksh]),
            (b"A=1\nB=`x;; 'y`\nC=2\n", &[Reader::Zsh, Reader::Ksh]),
            (b"A=1\nB=`x) (`\nC=2\n", &[Reader::Zsh, Reader::Ksh]),
            (
                b"A=1\nB=`x && fi`\nC=2\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nB=`(fi)`\nC=2\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\nX=1 &\nB=2\n", &[Reader::Zsh]),
            (
                b"A=1\nfunction f() { :; }\nB=2\n",
                &[Reader::Dash, Reader::Ksh],
            ),
            (b"A=1\nfunction f { :; }\nB=2\n", &[Reader::Dash]),
            (b"A=1\nB=(1 2)\n", &[Reader::Dash]),
            // zsh: a `}` among a command's words, a reserved word after assignments, a brace
            // glued to a command word.
            (b"A=1\necho a }\nB=2\n", &[Reader::Zsh]),
            (b"A=1\necho 'a'}\nB=2\n", &[Reader::Zsh]),
            (b"A=1\nB=a} C='x'}\necho {a} a}b\n", &[]),
            (b"A=1\nB=1 then\nC=2\n", &[Reader::Zsh]),
            (b"A=1\n{x\nB=2\n", &[Reader::Zsh]),
            (b"A=1\n!}\nB=2\n", &[Reader::Zsh]),
            // bash and ksh read `NAME[` where an assignment may stand up to its `]`.
            (b"A=1\nB=x y[;\nC=2\n", &[Reader::Bash, Reader::Ksh]),
            (b"A=1\nexport B=x y[$\nC=2\n", &[Reader::Ksh]),
            // zsh and dash parse the substitutions of an expanded here-document with the file.
            (b"A=1\ncat <<E\n`=v\nE\nB=2\n", &[Reader::Dash, Reader::Zsh]),
            (b"A=1\ncat <<'E'\n`=v\nE\nB=2\n", &[]),
            (b"A=1\nB=$${\nC=2\n", &[Reader::Zsh]),
            (
                b"A=1\n=(\nx)\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (b"A=1\n}x\nB=2\n", &[]),
            (
                b"A=1\n()[\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (b"A=1\n]]\nB=2\n", &[Reader::Bash]),
            (b"A=1\nB=$[\nC=2\n", &[Reader::Bash, Reader::Zsh]),
            (b"A=1\nB=1|&\nC=2\n", &[Reader::Dash, Reader::Bash]),
            (
                b"A=1\nB=\\\nf() { :; }\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            // zsh and ksh take no operator or `(` in an array's words, zsh no pattern either.
            (
                b"A=1\nB=(a\nb | c\nd)\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\nB=([x]=1)\nC=2\n", &[Reader::Dash, Reader::Zsh]),
            (b"A=1\nB=(a $(echo x) 'c;d' #c\n e)\nC=2\n", &[Reader::Dash]),
            // bash, zsh and ksh read a condition from `[[` up to its `]]`, on its line or after
            // `&&` and `||`; zsh takes no `[[` after an assignment.
            (
                b"A=1\n[[ x\nB=2\n",
                &[Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\n[[ x ; ]]\nB=2\n",
                &[Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\n[[ -n x && -n y ]]\nB=2\n", &[]),
            (b"A=1\n[[ x ]] && C=1\nB=2\n", &[]),
            (
                b"A=1\n[[ x &&\nB=2\n",
                &[Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\nB=1 [[ x ]]\nC=2\n", &[Reader::Zsh]),
            // bash and ksh read `NAME[` after `!`, `{`, `if` and the like too.
            (b"A=1\n! in[~\nB=2\n", &[Reader::Bash, Reader::Ksh]),
            // A function's name in quotes: bash, zsh and ksh take it (ksh with the quotes off, a
            // variable name only), dash none; one with an expansion in it bash and zsh only.
            (b"A=1\n'f'() { :; }\nB=2\n", &[Reader::Dash]),
            (b"A=1\nf$N() { :; }\nB=2\n", &[Reader::Dash, Reader::Ksh]),
            (
                b"A=1\nB=\\'f() { :; }\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            // No function is named by a reserved word, nor in dash and ksh a special builtin.
            (
                b"A=1\ncase() { :; }\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nselect() { :; }\nB=2\n",
                &[Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\nlocal() { :; }\nB=2\n", &[Reader::Dash]),
            (b"A=1\ntypeset() { :; }\nB=2\n", &[Reader::Ksh]),
            // dash and ksh take only variable names for functions; zsh takes a brace glued to
            // one for a brace group's.
            (b"A=1\nmy-f() { :; }\nB=2\n", &[Reader::Dash, Reader::Ksh]),
            // ksh reads on past a `;` alone to a word, not to a redirection or another `;`.
            (b"A=1\n; x\nB=2\n", &[Reader::Dash, Reader::Bash]),
            (
                b"A=1\n;<<E\nx\nE\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (
                b"A=1\n; ;\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (
                b"A=1\nB=$(x\n;\n)\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            // zsh and bash 5 take an array's `(` only right after the assignment's own `=` (bash
            // 3.2 after a value too: bash may stop); zsh and ksh no reserved word after an
            // array's assignment.
            (
                b"A=1\nB=x=()\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh],
            ),
            (
                b"A=1\nB=(x) if\nC=2\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nB=() {\nC=2\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\n; 2>/dev/null\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            // A compound command for a function's body, which does not run; ksh takes no
            // `case`.
            (b"A=1\nf() if true; then B=1; fi\nC=2\n", &[]),
            (b"A=1\nf() for i in 1; do :; done\nC=2\n", &[]),
            (b"A=1\nf() case x in esac\nC=2\n", &[Reader::Ksh]),
            (
                b"A=1\nf()case x\n\nB=1\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            // A simple command for a function's body: ksh takes no redirection in one, zsh no
            // assignment alone in the background.
            (
                b"A=1\nf() x >/dev/null\nB=2\n",
                &[Reader::Bash, Reader::Ksh],
            ),
            (b"A=1\nf() B=1 &\nC=2\n", &[Reader::Bash, Reader::Zsh]),
            (b"A=1\nf()#c\nB=1 &\nC=2\n", &[Reader::Bash, Reader::Zsh]),
            // A case arm ended with `;&` (falls through): dash and bash 3.2 take none; with
            // `;;&` (tests the next): bash 5 only.
            (
                b"A=1\ncase x in x) B=1 ;& y) ;; esac\nC=2\n",
                &[Reader::Dash, Reader::Bash],
            ),
            (
                b"A=1\ncase x in x) B=1 ;;& y) ;; esac\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            // A simple command for a function's body: bash takes none; a word that ends a block
            // is none.
            (b"A=1\nf() x\nB=2\n", &[Reader::Bash]),
            (
                b"A=1\nf()}\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nx || f() fi\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\n{ f() x; }\nB=2\n", &[Reader::Bash]),
            (b"A=1\n{ f() { :; }; }\nB=2\n", &[]),
            // An operator after a function's `name()`, before its body: zsh takes a `;`.
            (
                b"A=1\nf() | x\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nf() ; x\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            // A `)` does not close a `{` body, nor a `}` a `(` one.
            (
                b"A=1\nf() { x\nB=1)\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nf() ( x\nB=1 }\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\n{f() { :; }\nB=2\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nf}() { :; }\nB=2\n",
                &[Reader::Dash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\n(B=1):=x\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\n& x\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\n&",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (b"A=1\n&\n", &[Reader::Dash, Reader::Bash, Reader::Zsh]),
            (
                b"A=1\n&\n# c",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            // A `!` with no command: zsh and ksh read on past one alone, zsh not to a `&`.
            (b"A=1\n!\nB=2\n", &[Reader::Dash, Reader::Bash]),
            (
                b"A=1\n! &\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh],
            ),
            (
                b"A=1\n! | x\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
            (
                b"A=1\nB=x | !\nC=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh],
            ),
            // zsh reads a `}` that ends a word of a function's body as the end of a brace group.
            (b"A=1\nf() x y}\nB=2\n", &[Reader::Bash, Reader::Zsh]),
            (b"A=1\nB=${;}\nC=2\n", &[Reader::Ksh]),
            // After `&&` or `||`, zsh reads past `;`s, ksh past one; after a `|`, zsh only.
            (b"A=1\ntrue && ; B=2\nC=3\n", &[Reader::Dash, Reader::Bash]),
            (b"A=1\nfalse ||\n;\nB=2\n", &[Reader::Dash, Reader::Bash]),
            (
                b"A=1\ntrue && ; ; B=2\nC=3\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            (
                b"A=1\ntrue | ; B=2\nC=3\n",
                &[Reader::Dash, Reader::Bash, Reader::Ksh],
            ),
            // `&|`: zsh runs what is before it in the background, ksh pipes it on.
            (b"A=1\nx &| y\nB=2\n", &[Reader::Dash, Reader::Bash]),
            (b"A=1\nx &! y\nB=2\n", &[]),
            (
                b"A=1\n&|\nB=2\n",
                &[Reader::Dash, Reader::Bash, Reader::Zsh, Reader::Ksh],
            ),
        ] {
            for reader in SHELL_READERS {
                assert_eq!(
                    stops(reader, text),
                    readers.contains(&reader),
                    "{reader:?} {:?}",
                    String::from_utf8_lossy(text)
                );
            }
        }
        // What ksh reads past where the others stop, and what it makes of it this check does not
        // read: it may stop there.
        for text in [
            &b"A=1\n&x\nB=2\n"[..],
            b"A=1\n;|\nB=2\n",
            b"A=1\n; &\nB=2\n",
            b"A=1\nf() & x\nB=2\n",
            b"A=1\nf() | x\nB=2\n",
        ] {
            let reads = Reader::Ksh.read(text).unwrap();
            assert_eq!(
                reads.last().map(|r| &r.what),
                Some(&What::Stop(KSH_UNSURE)),
                "{:?}",
                String::from_utf8_lossy(text)
            );
            assert!(!parses_whole(reads.iter().map(|r| &r.what)));
        }
        // A function name ksh does not take, it says so as it runs the definition; a reserved
        // word or an expansion in one, it finds as it parses the file.
        let ksh_stop = |text: &[u8]| {
            Reader::Ksh
                .read(text)
                .unwrap()
                .last()
                .map(|r| r.what.clone())
        };
        for text in [&b"A=1\nmy-f() { :; }\n"[..], b"A=1\n1f() { :; }\n"] {
            assert_eq!(ksh_stop(text), Some(What::Stop(BAD_FUNCTION_NAME)));
        }
        for text in [
            &b"A=1\nfi() { :; }\n"[..],
            b"A=1\n$x() { :; }\n",
            b"A=1\n[f() { :; }\n",
            b"A=1\n~f() { :; }\n",
            b"A=1\nf=x() { :; }\n",
            b"A=1\nv~{f() { :; }\n",
        ] {
            assert_eq!(ksh_stop(text), Some(What::Stop(SYNTAX_ERROR)), "{text:?}");
        }
        for text in [
            &b"A=1\n\"[f\"() { :; }\n"[..],
            b"A=1\nf{() { :; }\n",
            b"A=1\n'a b'() { :; }\n",
            b"A=1\n-f() { :; }\n",
            b"A=1\n=() { :; }\n",
            b"A=1\nv~f() { :; }\n",
            b"A=1\n[() { :; }\n",
            b"A=1\nexport () { :; }\n",
            b"A=1\ntypeset() { :; }\n",
        ] {
            assert_eq!(
                ksh_stop(text),
                Some(What::Stop(BAD_FUNCTION_NAME)),
                "{text:?}"
            );
        }
        for text in [
            &b"A=1\nf:() { :; }\n"[..],
            b"A=1\nf/x() { :; }\n",
            b"A=1\n$'a'() { :; }\n",
        ] {
            assert_eq!(
                ksh_stop(text),
                Some(What::Stop(KSH_NAME_UNSURE)),
                "{text:?}"
            );
        }
        // An error in a `$(…)` with a `case` or a here-document in it: ksh may find its `)`
        // elsewhere, and meet the error as it parses the file.
        assert_eq!(
            ksh_stop(b"A=1\nB=$(case then\n# c\n)\nC=2\n"),
            Some(What::Stop(KSH_SUBSTITUTION_UNSURE))
        );
        assert_eq!(
            ksh_stop(b"A=1\nB=$(fi\n# c\n)\nC=2\n"),
            Some(What::Stop(SUBSTITUTION_ERROR))
        );
        // ksh reads `!(…)` and its other pattern operators as a part of a word.
        assert_eq!(
            one(
                Reader::Ksh,
                b"A=1\n in!()\nB=x@(y)\nx~()\nx-()\n?(a)\n?()()|x\nC=2\n"
            )
            .last(),
            Some(&("C".to_string(), Some("2".to_string())))
        );
        for text in [&b"A=1\n!(x}\nB=2\n"[..], b"A=1\n }(\nB=2\n"] {
            assert!(!runs_on_to_the_end(Reader::Ksh, text), "{text:?}");
        }
        // A `!` alone before `||`: zsh and ksh read on; bash stops, 3.2 and 5.
        for reader in [Reader::Zsh, Reader::Ksh] {
            assert!(!stops(reader, b"A=1\n! ||\nB=2\n"), "{reader:?}");
        }
        assert_eq!(
            Reader::Bash
                .read(b"A=1\n!||\nB=2\n")
                .unwrap()
                .last()
                .map(|r| r.what.clone()),
            Some(What::Stop(SYNTAX_ERROR))
        );
        // ksh takes backquotes the file ends in right after a `\` for closed there.
        assert!(!stops(Reader::Ksh, b"A=1\nB=`x\\"));
        assert!(!stops(Reader::Ksh, b"A=1\nB=`x\\\n"));
        assert!(stops(Reader::Ksh, b"A=1\nB=`x\\\n\n"));
        // A `(` after the `}` of a `${…}` is a part of the word too.
        assert!(!stops(Reader::Ksh, b"A=1\n${N:-d}()\nB=2\n"));
        // ksh takes a double quote the file ends in right after a `$` or `\` for closed there.
        assert_eq!(
            one(Reader::Ksh, b"A=1\nB=\"x\ny$"),
            kv(&[("A", Some("1")), ("B", Some("x\ny$"))])
        );
        assert!(stops(Reader::Ksh, b"A=1\nB=\"x\ny$\n"));
        // ksh parses the file whole first: a syntax error after such a line, or after an error
        // in a substitution, stops it before it runs any of it.
        for text in [
            &b"A=1\nmy-f() {\n  x\n}\nB=2\n"[..],
            b"A=1\nB=$(fi)\nC=$(echo \")\" (x))\n",
            b"A=1\nB=`fi`\nC=2\n",
        ] {
            let reads = Reader::Ksh.read(text).unwrap();
            assert!(!parses_whole(reads.iter().map(|r| &r.what)), "{text:?}");
            assert_eq!(one(Reader::Ksh, text), kv(&[("A", Some("1"))]), "{text:?}");
        }
        for text in [
            &b"A=1\nmy-f() { :; }\nB=2\nfi\n"[..],
            b"A=1\nB=$(fi)\nC=2\nfi\n",
            b"A=1\nB=`fi`\nC=2\n)\n",
        ] {
            let reads = Reader::Ksh.read(text).unwrap();
            assert!(parses_whole(reads.iter().map(|r| &r.what)), "{text:?}");
        }
        // An error in `$(…)`: bash 5 meets it as it parses the file, bash 3.2 and ksh as they run
        // the line; in backquotes bash meets it only as it runs the line, and goes on.
        for reader in [Reader::Bash, Reader::Ksh] {
            let reads = reader.read(b"A=1\nB=$(fi)\nC=2\n").unwrap();
            assert_eq!(
                reads.last().map(|r| &r.what),
                Some(&What::Stop(SUBSTITUTION_ERROR))
            );
        }
        assert!(!stops(Reader::Bash, b"A=1\nB=`fi`\nC=2\n"));
        // The bash 3.2 and 5 differences: one stops, the other reads on.
        for (text, why) in [
            (&b"A=1\n!\nB=2\n"[..], BASH_BANG),
            (b"A=1\nx |& y\nB=2\n", BASH_PIPE_AMP),
            (b"A=1\nx |& # c\nB=2\n", BASH_PIPE_AMP_END),
            (b"A=1\ncase x in x) ;& esac\nB=2\n", BASH_FALLTHROUGH),
            (b"A=1\nC==(x)\nB=2\n", BASH_ARRAY_VALUE),
        ] {
            let reads = Reader::Bash.read(text).unwrap();
            assert_eq!(reads.last().map(|r| &r.what), Some(&What::Stop(why)));
            assert!(may_stop(why));
        }
        // The commands on the line with the error do not run either.
        for reader in [Reader::Dash, Reader::Bash] {
            assert_eq!(
                (
                    stops(reader, b"A=1; ;\nB=2\n"),
                    one(reader, b"A=1; ;\nB=2\n")
                ),
                (true, kv(&[]))
            );
        }
    }

    #[test]
    fn shells_keep_what_runs_in_the_shell_itself() {
        // zsh and ksh run the last part of a pipeline in the shell; bash and dash, in a
        // subshell. A line ending in `|` goes on in the next.
        for text in [&b"X=1 | K=2\n"[..], b"echo x |\nK=2\n"] {
            for reader in [Reader::Zsh, Reader::Ksh] {
                assert_eq!(one(reader, text), kv(&[("K", Some("2"))]), "{reader:?}");
            }
            for reader in [Reader::Dash, Reader::Bash] {
                assert_eq!(one(reader, text), kv(&[]), "{reader:?}");
            }
        }
        for reader in SHELL_READERS {
            // The other parts, a background list and a subshell change nothing.
            assert_eq!(one(reader, b"K=2 | cat\n(B=1)\n"), kv(&[]), "{reader:?}");
            assert_eq!(one(reader, b"A=1 cmd &\nB=2\n"), kv(&[("B", Some("2"))]));
            // An assignment after `&&` or in a compound command runs on a condition.
            assert_eq!(
                risky(reader, b"A=1 && K=2\nif x; then B=1; fi\n"),
                [
                    (false, vec!["K".to_string()], false),
                    (false, vec!["B".to_string()], false)
                ],
                "{reader:?}"
            );
            // A brace group runs in the shell.
            assert_eq!(one(reader, b"{ K=2; }\n"), kv(&[("K", Some("2"))]));
        }
        // zsh's anonymous function runs at once; a `}` closes a brace group mid-command.
        assert_eq!(one(Reader::Zsh, b"() { K=2; }\n"), kv(&[("K", Some("2"))]));
        assert_eq!(
            one(Reader::Zsh, b"{ K=2 }\nA=1\n"),
            kv(&[("K", Some("2")), ("A", Some("1"))])
        );
        // Quotes on a builtin's name still run the builtin.
        for (quoted, plain) in [
            (&b"\\export done~\nA=1\n"[..], &b"export done~\nA=1\n"[..]),
            (b"'unset' K\n", b"unset K\n"),
            (b"\"read\" K\n", b"read K\n"),
        ] {
            for reader in SHELL_READERS {
                assert_eq!(
                    risky(reader, quoted),
                    risky(reader, plain),
                    "{reader:?} {quoted:?}"
                );
                assert!(!risky(reader, plain).is_empty() || reader == Reader::Bash);
            }
        }
        // zsh expands `$=name`, `$~name`, `$^name` and `$+name`; the others read a `$` there.
        for text in [&b"A=$=x\n"[..], b"A=$~x\n", b"A=$^\n", b"A=a$+x\n"] {
            assert_eq!(one(Reader::Zsh, text), kv(&[("A", None)]), "{text:?}");
            assert!(
                matches!(&one(Reader::Bash, text)[..], [(_, Some(v))] if v.contains('$')),
                "{text:?}"
            );
        }
        // A list over lines goes with an error in it, all of it: the shells parse it whole.
        for reader in [Reader::Dash, Reader::Bash, Reader::Zsh] {
            assert_eq!(
                one(reader, b"A=1\nK=x &&\nfi\nB=1\n"),
                kv(&[("A", Some("1"))])
            );
        }
        // bash ends an array's line at its first operator, closed or not, and reads on after.
        assert_eq!(one(Reader::Bash, b"B=(|x\nA=1\n"), kv(&[("A", Some("1"))]));
        // zsh: a function definition with a simple command for its body is a pipeline's first
        // part too; its last part runs in the shell.
        assert_eq!(
            one(Reader::Zsh, b"K=1\n$'a\\tb'f()\nX=1 | K=2\n"),
            kv(&[("K", Some("1")), ("K", Some("2"))])
        );
        // A function's body does not run, a compound command or a definition (zsh) as well.
        for reader in SHELL_READERS {
            assert_eq!(
                one(reader, b"K=1\nf() if true; then K=2; fi\nA=1\n"),
                kv(&[("K", Some("1")), ("A", Some("1"))]),
                "{reader:?}"
            );
        }
        assert_eq!(
            one(Reader::Zsh, b"A=1\nf() g()\nK=2\nB=1\n"),
            kv(&[("A", Some("1")), ("B", Some("1"))])
        );
        // An array stays one in bash, which exports none: a later value is not the variable's.
        // zsh makes it a plain variable again, ksh exports its first element.
        for text in [
            &b"K=(1 2)\nK=v\n"[..],
            b"K=()\nK=v\n",
            b"K[0]=x\nK=v\n",
            b"K+=(x)\nK=v\n",
        ] {
            assert_eq!(
                one(Reader::Bash, text),
                kv(&[("K", None), ("K", None)]),
                "{text:?}"
            );
        }
        for reader in [Reader::Zsh, Reader::Ksh] {
            assert_eq!(
                one(reader, b"K=(1 2)\nK=v\n"),
                kv(&[("K", None), ("K", Some("v"))])
            );
        }
        // zsh stops at a declaration's plain value for an array.
        for text in [
            &b"K=(1 2)\nexport K=v\nA=1\n"[..],
            b"K=()\ntypeset K=v\nA=1\n",
        ] {
            let reads = Reader::Zsh.read(text).unwrap_or_default();
            assert!(
                reads.iter().any(|r| matches!(
                    &r.what,
                    What::Risky { why, stops: true, .. } if *why == ARRAY_DECLARED
                )),
                "{reads:?}"
            );
        }
        assert_eq!(
            one(Reader::Ksh, b"K=(1 2)\nexport K=v\n"),
            kv(&[("K", None), ("K", Some("v"))])
        );
        // An array element: bash and ksh set the array, whose first element the name reads.
        for reader in [Reader::Bash, Reader::Ksh] {
            assert_eq!(
                one(reader, b"K[0]=v\nA=1\n"),
                kv(&[("K", None), ("A", Some("1"))])
            );
        }
        // `+=` appends in bash, zsh and ksh; dash runs it as a command.
        assert_eq!(one(Reader::Bash, b"K+=x\n"), kv(&[("K", None)]));
        assert_eq!(one(Reader::Dash, b"K+=x\n"), kv(&[]));
        // An attribute changes the value an assignment stores.
        assert_eq!(
            one(Reader::Bash, b"declare -i K\nK=abc\n"),
            kv(&[("K", None)])
        );
    }

    #[test]
    fn shells_mark_commands_that_may_stop_or_change_variables() {
        let stop = || (true, Vec::new(), false);
        for reader in SHELL_READERS {
            for text in [
                &b"exit\n"[..],
                b"return 1\n",
                b"exec cmd\n",
                b"X=${NOPE:?missing}\n",
                b"set -o posix\n",
                b"f() { :; }\nf\n",
            ] {
                let got = risky(reader, text);
                assert!(
                    matches!(got.as_slice(), [(true, _, _)]),
                    "{reader:?} {:?}: {got:?}",
                    String::from_utf8_lossy(text)
                );
            }
            assert_eq!(risky(reader, b". ./other\n"), [(false, vec![], true)]);
            assert_eq!(risky(reader, b"eval x\n"), [(true, vec![], true)]);
            // What an expansion names may be no variable name: dash, zsh and ksh stop there.
            let stops = reader != Reader::Bash;
            assert_eq!(risky(reader, b"export $(cat f)\n"), [(stops, vec![], true)]);
            assert_eq!(one(reader, b"export \"A=1\"\n"), kv(&[("A", None)]));
            assert_eq!(
                risky(reader, b"readonly A=1\nA=2\n"),
                [(true, vec!["A".to_string()], false)]
            );
            assert_eq!(
                risky(reader, b"readonly A=1\nA=2 cmd\n"),
                [(true, vec!["A".to_string()], false)]
            );
            // A name that starts with an expansion may be the builtin after it.
            assert_eq!(risky(reader, b"${E}exit\n"), [(true, vec![], false)]);
            assert_eq!(
                risky(reader, b"unset K\n"),
                [(false, vec!["K".to_string()], false)]
            );
            assert_eq!(
                risky(reader, b"read -r K\n"),
                [(false, vec!["K".to_string()], false)]
            );
            assert_eq!(risky(reader, b"dotenv\n"), [(false, vec![], true)]);
            assert_eq!(
                risky(reader, b"PATH_add bin\n"),
                [(false, vec!["PATH".to_string()], false)]
            );
            for text in [
                &b"export K\n"[..],
                b"set -eu\n",
                b"set -- a b\n",
                b"exec 3>/dev/null\n",
                b"readonly -p\n",
                b"f() { exit; }\n",
                b"(exit)\n",
                b"exit &\n",
            ] {
                assert_eq!(
                    risky(reader, text),
                    [],
                    "{reader:?} {:?}",
                    String::from_utf8_lossy(text)
                );
            }
        }
        // zsh stops at a `~name` or `=command` it cannot resolve, at a pattern no file matches,
        // and at `break` outside a loop.
        for text in [
            &b"X=~nouser\n"[..],
            b"X=~1\n",
            b"X=a:~nouser/x\n",
            b"~no.user\n",
            b"~\"nouser\"\n",
            b"X=a:=cmd\n",
            b"echo =cmd\n",
            b"\"$E\"=cmd\n",
            b"X=${E}=cmd\n",
            b"export X=~nouser\n",
            b"echo ?\n",
            b"cat >*.log\n",
            b"y[0]=v\n",
            b"break\n",
            // zsh expands a function's names.
            b"*f() { :; }\n",
            b"f?() x\n",
            b"function [f] { :; }\n",
            b"~nouser() { :; }\n",
            // A pipe after a function with a simple command for its body leaves what came
            // before it be.
            b"B==?\nf() x | y\n",
            // zsh takes a `[[` among the arguments for a pattern it cannot read.
            b"echo [[\n",
            // A `~name` with an expansion in it names whoever that expands to.
            b"~${N:-d}fi\n",
            // zsh reads a `[` after a parameter as its subscript.
            b"A=$x[\n",
            b"A=$=[\n",
            b"A=\"$@[\"\n",
            b"A=$#x[1\n",
        ] {
            assert_eq!(risky(Reader::Zsh, text), [stop()], "{text:?}");
            assert_eq!(risky(Reader::Bash, text), [], "{text:?}");
        }
        for text in [&b"X=*\n"[..], b"export X=*\n", b"[ -n x ]\n", b"echo '*'\n"] {
            assert_eq!(risky(Reader::Zsh, text), [], "{text:?}");
        }
        // A word that only starts like `~name` is none: zsh reads it as it stands.
        for text in [
            &b"~nouser=\n"[..],
            b"~nouser:x\n",
            b"~no,user\n",
            b"X=~nouser=\n",
            b"X=~+\n",
            b"~\n",
        ] {
            assert_eq!(risky(Reader::Zsh, text), [], "{text:?}");
        }
        // ksh stops at a dotted or `$` name it reads as an assignment; zsh at a `=command` in an
        // assignment before a command.
        for text in [&b"spring.datasource.url=jdbc\n"[..], b"y$=1\n"] {
            assert_eq!(risky(Reader::Ksh, text), [stop()], "{text:?}");
            assert_eq!(risky(Reader::Bash, text), [], "{text:?}");
        }
        assert_eq!(risky(Reader::Zsh, b"K==cmd x\n"), [stop()]);
        // A `${…}` the shell cannot read: dash and zsh stop there, bash reads on.
        for text in [&b"A=${;}\n"[..], b"A=${a.b}\n", b"A=\"${ x}\"\n"] {
            assert_eq!(risky(Reader::Dash, text), [stop()], "{text:?}");
            assert_eq!(risky(Reader::Zsh, text), [stop()], "{text:?}");
            assert_eq!(risky(Reader::Bash, text), [], "{text:?}");
        }
        for text in [&b"A=${#x}${N:-d}${1}${@}${x%%a}\n"[..], b"A=${#}\n"] {
            for reader in SHELL_READERS {
                assert_eq!(risky(reader, text), [], "{reader:?} {text:?}");
            }
        }
        // zsh runs only the last pipeline of a list in the background.
        assert_eq!(risky(Reader::Zsh, b"exit || x &\n"), [stop()]);
        assert_eq!(risky(Reader::Bash, b"exit || x &\n"), []);
        // A name that is no variable name: dash, zsh and ksh stop; bash says so and reads on.
        for reader in [Reader::Dash, Reader::Zsh, Reader::Ksh] {
            assert_eq!(risky(reader, b"export MY-KEY=1\n"), [stop()]);
        }
        assert_eq!(risky(Reader::Bash, b"export MY-KEY=1\n"), []);
        // dash stops at `local` outside a function, dash and ksh at a `shift` with nothing to
        // shift, dash at `set -o pipefail` (older dash has no such option).
        assert_eq!(risky(Reader::Dash, b"local K=1\n"), [stop()]);
        assert_eq!(risky(Reader::Bash, b"local K=1\n"), []);
        assert_eq!(risky(Reader::Ksh, b"shift\n"), [stop()]);
        assert_eq!(risky(Reader::Dash, b"set -euo pipefail\n"), [stop()]);
        assert_eq!(risky(Reader::Bash, b"set -euo pipefail\n"), []);
        // An alias can change what the lines after it run, but not in ksh, which parses the
        // file before it runs any of it.
        assert_eq!(risky(Reader::Dash, b"alias export=:\n"), [stop()]);
        assert_eq!(risky(Reader::Ksh, b"alias export=:\n"), []);
        // A function named export takes the place of the builtin, in bash and ksh.
        assert_eq!(risky(Reader::Bash, b"export() { :; }\n"), [stop()]);
        assert!(stops(Reader::Dash, b"export() { :; }\n"));
        assert_eq!(risky(Reader::Zsh, b"export() { :; }\n"), []);
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let mut text = b"A=".to_vec();
        for _ in 0..10_000 {
            text.extend_from_slice(b"$(");
        }
        text.push(b'\n');
        for reader in SHELL_READERS {
            assert!(stops(reader, &text), "{reader:?}");
        }
        let mut text = b"A=".to_vec();
        for _ in 0..10_000 {
            text.extend_from_slice(b"\"${");
        }
        assert!(stops(Reader::Bash, &text));
    }

    #[test]
    fn node_reads_quotes_without_escapes() {
        let r = Reader::Node;
        assert_eq!(
            one(r, b"K=\"a\\\"b\"\nX=1"),
            kv(&[("K", Some("a\\")), ("X", Some("1"))])
        );
        assert_eq!(
            one(r, b"K=\"l1\\\"\nX=2\n\"\nY=3"),
            kv(&[("K", Some("l1\\")), ("X", Some("2")), ("Y", Some("3"))])
        );
        assert_eq!(one(r, b"K=   \nX=1"), kv(&[("K", Some("X=1"))]));
        assert_eq!(one(r, b"K=\"a\\nb\""), kv(&[("K", Some("a\nb"))]));
        assert_eq!(one(r, b"K='a\\nb'"), kv(&[("K", Some("a\\nb"))]));
        assert_eq!(
            one(r, b"K=v#c\r\nexport L=2"),
            kv(&[("K", Some("v")), ("L", Some("2"))])
        );
        assert_eq!(
            one(r, b"#c\n #K=1\nX=2"),
            kv(&[("#K", Some("1")), ("X", Some("2"))])
        );
        assert_eq!(
            one(r, b"K=\"unterminated\nX=1"),
            kv(&[("K", Some("\"unterminated")), ("X", Some("1"))])
        );
    }

    #[test]
    fn python_dotenv_runs_on_past_an_escaped_closing_quote() {
        let r = Reader::PythonDotenv;
        assert_eq!(one(r, b"K=\"a\\\\\"\n"), kv(&[("K", Some("a\\"))]));
        assert_eq!(one(r, b"K=\"a\\\\\"\nX=\"y\"\n"), kv(&[]));
        assert_eq!(
            one(r, b"K=\"a\\\\\" #\"\nY=\"z\"\n"),
            kv(&[("K", Some("a\\\" #")), ("Y", Some("z"))])
        );
        assert_eq!(
            one(r, b"K='${HOME}'\nL=\"$x\"\n"),
            kv(&[("K", None), ("L", Some("$x"))])
        );
        assert_eq!(
            one(r, b"K= a #c\nL=a#c\r\nM\n"),
            kv(&[("K", Some("a")), ("L", Some("a#c")), ("M", None)])
        );
        assert!(r.read(b"K=\xff\n").is_none());
        assert!(substitutes("${X:-d}") && substitutes("a${}b") && !substitutes("${a:b}"));
    }
}

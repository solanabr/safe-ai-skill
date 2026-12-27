//! Where interpreter code puts the variables it reads: in what a service is called with (the URL,
//! a header, the credentials of a client) or in what is sent to it, and what of them it shows when
//! it prints the result; and whether it hands the path of a file it names to a program it starts.
//!
//! The code is read as text, from a value outwards: the key or the argument it is given as, then
//! that of the call or the object around it, up to its statement. Quotes are not paired. Strings
//! with brackets of their own can hide what is around a value, which then is one whose place is
//! unknown.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::printed::asks_about;
use super::scopes::Scopes;
use crate::gates::secrets::{in_spans, named_variable};
use crate::redact::{self, is_secret_env_name};

/// A value in code, the read of an environment variable or the use of a variable that holds one:
/// where it starts and ends, and what it holds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Value {
    pub(crate) at: usize,
    pub(crate) end: usize,
    pub(crate) holds: Holds,
}

/// What a value holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Holds {
    /// A credential of a service, which may be called with it.
    Credential,
    /// The key of a wallet ([`redact::names_wallet_key`]): no service is called with it.
    Wallet,
    /// All of the environment, or a variable whose name is computed.
    All,
    /// The text of a file that may be shown and not sent.
    Text,
    /// That text after something else: no URL that stands in the file.
    Within,
    /// The path of a key file, which holds none of the key until something reads the file
    /// ([`KeyUse::Path`]).
    Path,
}

impl Holds {
    /// What the variable `name` holds.
    pub(crate) fn of(name: &str) -> Holds {
        match redact::names_wallet_key(name) {
            true => Holds::Wallet,
            false => Holds::Credential,
        }
    }

    /// What a use of the value that may read the file it names gives: its text.
    fn read(self) -> Holds {
        match self {
            Holds::Path => Holds::Text,
            holds => holds.max(Holds::Text),
        }
    }
}

/// Calls that make a path, or a text with it in, of the path they are given and read nothing of the
/// file, by their last name: what they give back is followed as the path.
pub(crate) const KEEPS_A_PATH: &[&str] = &[
    "Path",
    "PurePath",
    "String",
    "abspath",
    "asdict",
    "assign",
    "basename",
    "concat",
    "dirname",
    "dumps",
    "entries",
    "enumerate",
    "expanduser",
    "expandvars",
    "fileURLToPath",
    "filter",
    "format",
    "freeze",
    "from",
    "fromEntries",
    "fspath",
    "glob",
    "iglob",
    "iter",
    "join",
    "joinpath",
    "list",
    "next",
    "normalize",
    "normpath",
    "pathToFileURL",
    "quote",
    "realpath",
    "relative",
    "replace",
    "replaceAll",
    "repr",
    "resolve",
    "reversed",
    "safe_substitute",
    "sorted",
    "split",
    "splitext",
    "sprintf",
    "str",
    "stringify",
    "sub",
    "substitute",
    "tuple",
    "values",
];

/// Words in the name of any other call that does the same (`untildify(p)`, `expandHome(p)`,
/// `normalizePath(p)`).
const PATH_WORDS: &[&str] = &[
    "expand",
    "normalize",
    "path",
    "resolve",
    "tilde",
    "untildify",
];

/// Whether a call of `function` gives back the path it is given, or a text with it in
/// ([`KEEPS_A_PATH`]).
pub(crate) fn passes_a_path(function: &str) -> bool {
    let name = function.rsplit(['.', ' ', ':']).next().unwrap_or_default();
    let named = || {
        name_words(name)
            .iter()
            .any(|word| PATH_WORDS.contains(&word.as_str()))
    };
    KEEPS_A_PATH.contains(&name) || named()
}

/// Words in the name of a call that may read the file whose path it is given: it reads, copies,
/// links, moves or sends it, starts a program with it, hands it to another function, or makes a
/// key of it ([`may_read`]).
const READING_WORDS: &[&str] = &[
    "account",
    "apply",
    "archive",
    "backup",
    "bind",
    "call",
    "cat",
    "child",
    "chmod",
    "chown",
    "command",
    "compress",
    "cp",
    "credential",
    "credentials",
    "curl",
    "fetch",
    "fromfile",
    "genfromtxt",
    "getline",
    "getlines",
    "gzip",
    "import",
    "key",
    "keypair",
    "memmap",
    "mmap",
    "mv",
    "open",
    "partial",
    "patch",
    "pipe",
    "post",
    "put",
    "remove",
    "rename",
    "require",
    "rm",
    "rmtree",
    "rsync",
    "run",
    "scp",
    "secret",
    "serve",
    "shell",
    "signer",
    "slurp",
    "static",
    "stream",
    "submit",
    "system",
    "tar",
    "thread",
    "wallet",
    "worker",
    "zip",
];

/// How such a word may begin (`copyfile`, `reader`, `sendall`, `execfile`), and how it may end
/// (`upload`, `symlink`, `urlopen`).
const READING_STARTS: &[&str] = &[
    "attach", "copy", "exec", "load", "move", "read", "send", "spawn",
];
const READING_ENDS: &[&str] = &["link", "load", "open", "output", "request"];

/// Words that say so of a `file` in the same name: `Wallet.fromFile(p)`, `addLocalFile(p)`,
/// `process_file(p)`; a `logFile(p)` tells.
const READING_A_FILE: &[&str] = &["add", "dump", "from", "get", "parse", "process", "show"];

/// Whether a call of `function`, given the path of a file, may read the file, by the words its last
/// name has ([`READING_WORDS`]). Any other only tells the path: prints it, logs it, puts it in a
/// record, colours it, sets it as a default. No list of the names that do that would ever be
/// complete.
pub(crate) fn may_read(function: &str) -> bool {
    // What a module gives is no `require` of the path: `require('debug')('app')(p)`.
    let given = function.strip_prefix("require(").and_then(closed);
    let name = given.unwrap_or(function);
    let name = name.rsplit(['.', ' ', ':']).next().unwrap_or_default();
    let words = name_words(name);
    let reads = |word: &String| {
        READING_WORDS.contains(&word.as_str())
            || READING_STARTS.iter().any(|start| word.starts_with(start))
            || READING_ENDS.iter().any(|end| word.ends_with(end))
    };
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    // Bun's `Bun.file(p)`, `discord.File(p)`.
    matches!(name, "file" | "File")
        || (has(&["file"]) && has(READING_A_FILE))
        || (!makes_an_error(function) && words.iter().any(reads))
}

/// Whether a call of `function` makes an error, which only tells what it is given: `SystemExit(f'no
/// wallet at {p}')`, `new LoadError(p)`.
pub(crate) fn makes_an_error(function: &str) -> bool {
    let words = name_words(function);
    let last = words.last().map_or("", String::as_str);
    matches!(last, "error" | "exception" | "exit")
}

/// The words of a name or of code, in small letters: `readFileSync` is `read`, `file`, `sync`.
pub(crate) fn name_words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut small = false;
    for c in name.chars() {
        if !c.is_alphabetic() || (c.is_uppercase() && small) {
            words.push(String::new());
        }
        small = c.is_lowercase();
        if let Some(word) = words.last_mut().filter(|_| c.is_alphabetic()) {
            word.extend(c.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether `code` calls something that may read a file ([`may_read`]).
pub(crate) fn calls_a_reader(code: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    code.match_indices('(').any(|(open, _)| {
        let before = &code[..open];
        may_read(&before[before.trim_end_matches(word).len()..])
    })
}

/// Whether what follows a path (`rest`) reads the file it names, or moves it: a method of it, or of
/// what its methods give, that may ([`may_read`]: `.read_text()`, `.expanduser().open()`), Python's
/// `.replace(to)` with one argument, or one given a function that may (`.map((f) =>
/// fs.readFileSync(f))`). A member that is not called is none, but for a reader handed on
/// (`r = p.read_text`).
pub(crate) fn reads_the_path(rest: &str) -> bool {
    // The path may be a string literal, which its quote ends (`"~/x".read_text()`).
    let mut rest = rest.trim_start_matches(['"', '\'', '`']);
    while let Some(member) = rest.trim_start().strip_prefix('.') {
        let name = name_at(member);
        if name.is_empty() {
            return false;
        }
        let after = &member[name.len()..];
        let Some(inside) = after.trim_start().strip_prefix('(') else {
            if name.starts_with("read") || name == "open" {
                return true;
            }
            rest = after;
            continue;
        };
        rest = closed(inside).unwrap_or_default();
        let given = &inside[..inside.len() - rest.len()];
        let moves = name == "replace" && !given.contains(',');
        if moves || may_read(name) || calls_a_reader(given) {
            return true;
        }
    }
    false
}

/// How much code before a value, and after it, belongs to its statement.
const REACH: usize = 8 * 1024;

/// How many values are looked at, or followed on ([`Budget`]).
const MOST_VALUES: usize = 256;

/// How many values a key's follow looks at in all ([`Budget::Uses`]).
const MOST_LOOKED: usize = 4096;

/// Test-only: in a `test-hooks` build, how many values a key's follow looks at in all in place of
/// [`MOST_LOOKED`], so a test reaches that bound with a short script. Never read in a release
/// build.
pub const TEST_LOOKED_ENV: &str = "SAFE_AI_SKILL_TEST_MOST_LOOKED";

/// [`MOST_LOOKED`], or in a `test-hooks` build the number [`TEST_LOOKED_ENV`] gives.
fn most_looked() -> usize {
    #[cfg(feature = "test-hooks")]
    if let Some(most) = std::env::var(TEST_LOOKED_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        return most;
    }
    MOST_LOOKED
}

/// What a follow found ([`follow`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Followed {
    /// A value went where its judge finds it.
    Found,
    /// None did.
    Nowhere,
    /// There was more to follow than is looked at.
    Unfinished,
}

/// How much of code [`follow`] looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Budget {
    /// [`MOST_VALUES`] values, each one counted, and at most as many uses of a name.
    Values,
    /// [`MOST_VALUES`] values that go on somewhere, and [`MOST_LOOKED`] in all: a use that keeps a
    /// key (`provider.wallet.publicKey`) costs nothing of the first. A name with more uses than
    /// that is not followed to its end.
    Uses,
}

/// Whether code that opens a network client can send what it `reads` of the environment away,
/// other than a credential as what a service is called with. A value whose place is unknown counts
/// when the code sends anything, and more values than are looked at count. `filled` strings of the
/// language can read one anywhere (`"#{ENV["X"]}"`).
pub(crate) fn sends_away(code: &str, filled: bool, reads: impl Iterator<Item = Value>) -> bool {
    let lower = code.to_ascii_lowercase();
    let sends = SENDS.iter().any(|word| lower.contains(word));
    let texts = texts(code);
    let reads = reads.filter(|read| filled || !in_spans(&texts, read.at));
    let followed = follow(
        code,
        &texts,
        reads,
        &Modules::default(),
        None,
        Budget::Values,
        |place, Value { holds, .. }, held| match place {
            Place::Kept | Place::Written if holds != Holds::All => Next::Nowhere,
            Place::Called if holds == Holds::Credential => Next::Nowhere,
            Place::Held(names) if holds == Holds::Credential => Next::to(names, holds, true),
            Place::Variables(names) => Next::to(names, holds, held),
            Place::Members(names) => Next::Into(names, held),
            Place::Unknown if holds != Holds::All && (!sends || held) => Next::Nowhere,
            _ => Next::Found,
        },
    );
    followed != Followed::Nowhere
}

/// Whether code that opens a network client can send the text of a `file` that it names. It may show
/// it, fetch a URL that stands in it, and do anything with a field of it ([`is_text_or_secret`]). A
/// text whose place is unknown counts when the code sends something.
pub(crate) fn sends_text_of(code: &str, file: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    let sends = SENDS.iter().filter(|word| **word != "write(");
    let sends = sends.into_iter().any(|word| lower.contains(word));
    follow_text(code, file, |place, Value { holds, .. }, held| match place {
        Place::Kept | Place::Shown | Place::Written => Next::Nowhere,
        Place::Unknown if !sends => Next::Nowhere,
        Place::Variables(names) => Next::to(names, holds, held),
        Place::Inside(names) => Next::to(names, Holds::Within, held),
        Place::Members(names) => Next::Into(names, held),
        _ => Next::Found,
    })
}

/// Whether code can print the text of a `file` that it names, other than a field of it.
pub(crate) fn prints_text_of(code: &str, file: &str) -> bool {
    let prints = PRINTS.iter().any(|word| code.contains(word));
    follow_text(code, file, |place, Value { holds, .. }, held| match place {
        Place::Shown => Next::Found,
        Place::Unknown if prints => Next::Found,
        Place::Variables(names) | Place::Inside(names) => Next::to(names, holds, held),
        Place::Members(names) => Next::Into(names, held),
        _ => Next::Nowhere,
    })
}

/// What a use of the text of a key file, or of a keypair made of it, does ([`sends_key_text`]).
pub(crate) enum KeyUse<'a> {
    /// Nothing of the key goes on from it: a check of the file, a signature made with the key, a
    /// Solana CLI given it.
    Kept,
    /// The key goes on from it to code that can send it.
    Sent,
    /// It makes a keypair, which signs with the key and keeps it.
    Keypair,
    /// It makes a keypair that these variables get, as what a function returns is given to them.
    KeypairsIn(Vec<&'a str>),
    /// Its place says, as for [`KeyUse::Any`], and these variables get it too: a function of the
    /// code's own returns it, or what it makes of it, to them.
    AlsoIn(Vec<&'a str>),
    /// Its place says, as [`sends_text_of`] judges it.
    Any,
    /// It is the file's path still, which nothing on its way reads: what gets it holds the path.
    Path,
    /// It goes into these variables, each holding it as it says: a keypair, or the key's text (the
    /// members of a keypair, or of what holds one, that a destructuring takes).
    Parts(Vec<(&'a str, Holds)>),
}

/// Whether code can send the text of a key file that it names, as each of `files` spells it:
/// [`sends_text_of`], with `judge` telling what each use of the text, or of a keypair made of it,
/// does ([`KeyUse`]). A keypair is followed as [`Holds::Wallet`] through the variables and
/// parameters that get it; a use of it that `judge` takes for its secret is the text again, and so
/// is a member of its secret it is taken apart into. Where the session reads what the code
/// `shows` (code typed on a line), the output and a place that is not known send it too. With the code's
/// `scopes`, another variable of the same name does not hold it.
pub(crate) fn sends_key_text<'a>(
    code: &'a str,
    files: &[&str],
    modules: &Modules<'a>,
    scopes: Option<&Scopes>,
    shows: bool,
    judge: impl Fn(Value) -> KeyUse<'a>,
) -> Followed {
    let sends = sends_something(code);
    let judge = |place: Place<'a>, value: Value, held: bool| {
        key_next(judge(value), place, value, held, sends, shows)
    };
    follow_texts(
        code,
        files,
        Holds::Path,
        modules,
        scopes,
        Budget::Uses,
        judge,
    )
}

/// [`sends_key_text`] for the keypairs code gets without naming their file, from the calls that
/// load them (`loaded`, each a [`Holds::Wallet`] value: `AnchorProvider.env()`).
pub(crate) fn sends_loaded_key<'a>(
    code: &'a str,
    loaded: Vec<Value>,
    modules: &Modules<'a>,
    scopes: Option<&Scopes>,
    shows: bool,
    judge: impl Fn(Value) -> KeyUse<'a>,
) -> Followed {
    let sends = sends_something(code);
    let texts = texts(code);
    follow(
        code,
        &texts,
        loaded.into_iter(),
        modules,
        scopes,
        Budget::Uses,
        |place, value, held| key_next(judge(value), place, value, held, sends, shows),
    )
}

/// How code calls the functions it has from modules of its own, whose code it holds too: through
/// a module's object (`h` of `const h = require('./h')`, `import helper`: `h.send(…)`), or by
/// another name (`up` for `send` of `const { send: up } = require('./h')`).
#[derive(Default)]
pub(crate) struct Modules<'a> {
    pub(crate) objects: Vec<&'a str>,
    pub(crate) renamed: Vec<(&'a str, &'a str)>,
    /// Where the code of each file is, when the code holds a script's modules beside it: a name
    /// one of them gives is that file's alone.
    pub(crate) files: Vec<Range<usize>>,
}

impl<'a> Modules<'a> {
    /// The file of [`Modules::files`] that `name`, a part of `code`, is in.
    fn file_of(&self, code: &str, name: &str) -> Option<Range<usize>> {
        let at = (name.as_ptr() as usize).checked_sub(code.as_ptr() as usize)?;
        self.files.iter().find(|file| file.contains(&at)).cloned()
    }

    /// The parameter of the code's own function that `call` gives the argument it is around
    /// ([`Bracket::argument`]), with these modules; `functions` are the code's [`definitions`].
    pub(crate) fn parameter_of(
        &self,
        functions: &BTreeMap<&'a str, &'a str>,
        call: &Bracket,
    ) -> Option<&'a str> {
        parameter(self.runs(functions, call)?, call.argument, "")
    }

    /// The definition among the code's own `functions` (its [`definitions`]) that `call` runs,
    /// with these modules.
    pub(crate) fn runs(
        &self,
        functions: &BTreeMap<&'a str, &'a str>,
        call: &Bracket,
    ) -> Option<&'a str> {
        let (object, function) = call
            .function
            .rsplit_once('.')
            .unwrap_or(("", call.function));
        self.own(functions, object, function)
    }

    /// The definition among `functions` that the call of `function` on `object` runs.
    fn own(
        &self,
        functions: &BTreeMap<&'a str, &'a str>,
        object: &str,
        function: &str,
    ) -> Option<&'a str> {
        match object {
            "" => functions.get(function).copied().or_else(|| {
                let (_, name) = self.renamed.iter().find(|(local, _)| *local == function)?;
                functions.get(name).copied()
            }),
            object if self.objects.contains(&object) => functions.get(function).copied(),
            _ => None,
        }
    }
}

/// Whether code holds a word of code that sends something ([`SENDS`]), a write to a file aside.
fn sends_something(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    let sends = SENDS.iter().filter(|word| **word != "write(");
    sends.into_iter().any(|word| lower.contains(word))
}

/// What follows from a use of a key ([`sends_key_text`]) that `judged` says, at its `place`, in
/// code that `sends` something, and whose output the session reads where it `shows`.
fn key_next<'a>(
    judged: KeyUse<'a>,
    place: Place<'a>,
    value: Value,
    held: bool,
    sends: bool,
    shows: bool,
) -> Next<'a> {
    match (judged, place) {
        (KeyUse::Kept, _) => Next::Nowhere,
        (KeyUse::Sent, _) => Next::Found,
        (KeyUse::Keypair, Place::Variables(names) | Place::Inside(names) | Place::Held(names)) => {
            Next::to(names, Holds::Wallet, held)
        }
        (KeyUse::Keypair, Place::Members(names)) => Next::to(names_of(names), Holds::Text, held),
        (KeyUse::Keypair, _) => Next::Nowhere,
        (KeyUse::KeypairsIn(names), _) => Next::to(names, Holds::Wallet, held),
        (KeyUse::Parts(names), _) => match names.is_empty() {
            true => Next::Nowhere,
            false => Next::Into(names, held),
        },
        (KeyUse::AlsoIn(names), place) => {
            match key_next(KeyUse::Any, place, value, held, sends, shows) {
                Next::Into(mut more, held) => {
                    more.extend(names.into_iter().map(|name| (name, Holds::Text)));
                    Next::Into(more, held)
                }
                Next::Nowhere => Next::to(names, Holds::Text, held),
                Next::Found => Next::Found,
            }
        }
        (KeyUse::Path, place) => match place {
            Place::Variables(names) | Place::Inside(names) | Place::Held(names) => {
                Next::to(names, Holds::Path, held)
            }
            Place::Members(names) => Next::to(names_of(names), Holds::Path, held),
            Place::Kept | Place::Shown | Place::Written => Next::Nowhere,
            place => key_next(KeyUse::Any, place, value, held, sends, shows),
        },
        (KeyUse::Any, place) => match place {
            // A file the key's text is written to goes on as a copy of the key.
            Place::Written => Next::Found,
            Place::Shown | Place::Unknown if shows => Next::Found,
            Place::Kept | Place::Shown => Next::Nowhere,
            Place::Unknown if !sends => Next::Nowhere,
            Place::Variables(names) => Next::to(names, value.holds.read(), held),
            Place::Inside(names) => Next::to(names, Holds::Within, held),
            Place::Members(names) => Next::to(names_of(names), Holds::Text, held),
            _ => Next::Found,
        },
    }
}

/// The variables of the members an object is taken apart into ([`Place::Members`]).
fn names_of(members: Vec<(&str, Holds)>) -> Vec<&str> {
    members.into_iter().map(|(name, _)| name).collect()
}

/// A bracket around a value, as [`around`] lists them.
pub(crate) struct Bracket<'a> {
    /// The function it calls (`subprocess.run`), empty for a list, an object or a group.
    pub(crate) function: &'a str,
    /// Where the function, or the bracket, starts in the code.
    pub(crate) start: usize,
    /// All of it, from the function to the closing bracket.
    pub(crate) text: &'a str,
    /// Which argument or element the value is.
    pub(crate) argument: usize,
}

/// The brackets around the value at `at`, innermost first, up to its statement.
pub(crate) fn around(code: &str, at: usize) -> Vec<Bracket<'_>> {
    let (near_code, near_at) = near(code, at);
    let from = at - near_at;
    let brackets = Around::new(near_code, near_at).map(|level| {
        let open = level.start + level.callee.len();
        let rest = near_code.get(open + 1..).unwrap_or_default();
        let end = near_code.len() - closed(rest).map_or(0, str::len);
        Bracket {
            function: level.callee,
            start: from + level.start,
            text: near_code.get(level.start..end).unwrap_or_default(),
            argument: level.argument,
        }
    });
    brackets.collect()
}

/// [`follow`] for the text of a `file` that code names.
fn follow_text<'a>(
    code: &'a str,
    file: &str,
    judge: impl Fn(Place<'a>, Value, bool) -> Next<'a>,
) -> bool {
    let modules = Modules::default();
    let followed = follow_texts(
        code,
        &[file],
        Holds::Text,
        &modules,
        None,
        Budget::Values,
        judge,
    );
    followed != Followed::Nowhere
}

/// [`follow`] for a file that code names as each of `files` spells it, each mention of which
/// `holds` its text or its path.
fn follow_texts<'a>(
    code: &'a str,
    files: &[&str],
    holds: Holds,
    modules: &Modules<'a>,
    scopes: Option<&Scopes>,
    budget: Budget,
    judge: impl Fn(Place<'a>, Value, bool) -> Next<'a>,
) -> Followed {
    let most = match budget {
        Budget::Values => MOST_VALUES,
        Budget::Uses => most_looked(),
    };
    let mut mentions = files.iter().flat_map(|file| code.match_indices(file));
    let values: Vec<Value> = mentions
        .by_ref()
        .take(most)
        .map(|(at, file)| Value {
            at,
            end: at + file.len(),
            holds,
        })
        .collect();
    if values.is_empty() {
        return Followed::Found;
    }
    let more = budget == Budget::Uses && mentions.next().is_some();
    let texts = texts(code);
    match follow(
        code,
        &texts,
        values.into_iter(),
        modules,
        scopes,
        budget,
        judge,
    ) {
        Followed::Nowhere if more => Followed::Unfinished,
        followed => followed,
    }
}

/// What follows from the place of a value.
enum Next<'a> {
    Found,
    Nowhere,
    /// These variables hold it, and whether they describe a request that has it in a header.
    Into(Vec<(&'a str, Holds)>, bool),
}

impl<'a> Next<'a> {
    fn to(names: Vec<&'a str>, holds: Holds, held: bool) -> Next<'a> {
        Next::Into(names.into_iter().map(|name| (name, holds)).collect(), held)
    }
}

/// Whether `judge` finds one of the `values` in a place, or what a variable holds that gets one: it is
/// given the place, the value and whether the variable describes a request. With `scopes`, only the uses that
/// may hold the value a variable got there count ([`Scopes`]). Within the `budget`: past it, the follow is
/// [`Followed::Unfinished`].
fn follow<'a>(
    code: &'a str,
    texts: &[Range<usize>],
    values: impl Iterator<Item = Value>,
    modules: &Modules<'a>,
    scopes: Option<&Scopes>,
    budget: Budget,
    judge: impl Fn(Place<'a>, Value, bool) -> Next<'a>,
) -> Followed {
    let functions = definitions(code);
    let mut followed = BTreeSet::new();
    let mut variables = BTreeMap::new();
    let (mut left, mut looked, mut cut) = (MOST_VALUES, 0usize, false);
    let most_looked = most_looked();
    let uses_of_a_name = match budget {
        Budget::Values => MOST_VALUES,
        Budget::Uses => most_looked,
    };
    for read in values {
        let mut values = vec![(read, None, false)];
        while let Some((value, name, held)) = values.pop() {
            looked += 1;
            let spent = match budget {
                Budget::Values => {
                    left -= 1;
                    left == 0
                }
                Budget::Uses => looked > most_looked,
            };
            if spent {
                return Followed::Unfinished;
            }
            let mut given = Vec::new();
            let place = place(code, value, name, &functions, modules, &mut given);
            let (names, held) = match judge(place, value, held) {
                Next::Found => return Followed::Found,
                Next::Nowhere => (Vec::new(), false),
                Next::Into(names, held) => {
                    // Only a value that goes on spends what a key's follow follows.
                    if budget == Budget::Uses {
                        left -= 1;
                        if left == 0 {
                            return Followed::Unfinished;
                        }
                    }
                    (names, held)
                }
            };
            // A parameter is not given its value at a place before its uses.
            let given = given
                .into_iter()
                .map(|(name, holds)| (name, 0, holds, false));
            let names = names
                .into_iter()
                .map(|(name, holds)| (name, value.at, holds, held));
            for (name, set, holds, held) in names.chain(given) {
                // A name a module of the script's own gives is used in that module alone.
                let file = modules.file_of(code, name);
                let from = file.as_ref().map(|file| file.start);
                // Where it is given the value: the name is a part of the code there.
                let given = (name.as_ptr() as usize).wrapping_sub(code.as_ptr() as usize);
                let same = variables
                    .entry(name)
                    .or_insert_with(|| scopes.and_then(|scopes| scopes.variables(code, name)));
                let variable = same.as_ref().map(|same| same.key(given));
                if followed.insert((name, from, variable, holds, held)) {
                    let uses = uses(code, name, set, holds, texts);
                    let uses = uses.filter(move |value| {
                        file.as_ref().is_none_or(|file| file.contains(&value.at))
                    });
                    let uses = uses.filter(|value| {
                        (same.as_ref()).is_none_or(|same| same.may_hold(given, value.at))
                    });
                    let uses = uses.filter(|value| !sends_request(&code[value.end..], held));
                    let mut uses = uses.map(|value| (value, Some(name), held));
                    values.extend(uses.by_ref().take(uses_of_a_name));
                    cut |= budget == Budget::Uses && uses.next().is_some();
                }
            }
        }
    }
    match cut {
        true => Followed::Unfinished,
        false => Followed::Nowhere,
    }
}

/// Whether what is before `rest` is a client that sends a request: what follows is the answer. `get`
/// is also how a member of an object is read, of one that does not describe a request.
fn sends_request(rest: &str, describes: bool) -> bool {
    let method = rest.strip_prefix('.').and_then(|rest| rest.split_once('('));
    method.is_some_and(|(name, _)| METHODS.contains(&name) && (describes || name != "get"))
}

/// Whether every mention of `file` in code is what a loader of env files is given
/// (`load_dotenv('.env')`, `config({path: '.env'})`), and nothing uses the values that dotenv's
/// `config` returns. The end of `process.env` is no mention.
pub(crate) fn only_loads(code: &str, file: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    let loads = |at: usize| {
        let (code, at) = near(code, at);
        Around::new(code, at).any(|level| match last_part(level.callee).as_str() {
            "load_dotenv" | "loadenvfile" => true,
            "config" => {
                let before = code[..level.start].trim_end();
                let modules = ["require('dotenv')", "require(\"dotenv\")"];
                let module = modules.iter().find_map(|name| before.strip_suffix(name));
                let before = module.unwrap_or(before).trim_end_matches(' ');
                before.is_empty() || before.ends_with([';', '\n', '{', '}'])
            }
            _ => false,
        })
    };
    let mentions = code.match_indices(file).map(|(at, _)| at);
    let mentions = mentions.filter(|at| !code[..*at].ends_with(part));
    let mentions: Vec<usize> = mentions.take(MOST_VALUES).collect();
    (1..MOST_VALUES).contains(&mentions.len())
        && mentions.into_iter().all(loads)
        && !code.contains("parsed")
}

/// Whether all that code which prints an expression with `code[at..end]` in it shows is an answer
/// or a public part: what a service says that is called with the value
/// (`print(requests.get(url, headers={…}).json())`), the address of a key, the host of a URL, a
/// digest.
pub(super) fn shows_no_value(code: &str, at: usize, end: usize) -> bool {
    let mut rest = within_reach(code.get(end..).unwrap_or_default());
    let (code, at) = near(code, at);
    for level in Around::new(code, at) {
        let callee = last_part(level.callee);
        match closed(rest) {
            Some(after) if !PRINTS.contains(&level.function().1) => rest = after,
            _ => return false,
        }
        if is_public_part(rest) {
            return true;
        }
        let taken = member(rest);
        let member = normal(taken.map_or("", name_at));
        if is_request(&level) {
            return match member.as_str() {
                "" => answers_alone(&level),
                "then" => !REQUEST_PARTS.iter().any(|part| rest.contains(part)),
                _ => !REQUEST_PARTS.contains(&format!(".{member}").as_str()),
            };
        }
        let method = taken.and_then(|taken| taken.split_once('('));
        if is_client(&callee) && method.is_some_and(|(path, _)| names_no_setting(path)) {
            return true;
        }
    }
    false
}

/// What is taken of the value before `rest`, also behind brackets around it:
/// `(await fetch(…)).json()`.
fn member(rest: &str) -> Option<&str> {
    let rest = rest.trim_start_matches(|c: char| c == ')' || c.is_whitespace());
    rest.trim_start_matches(['?', '!']).strip_prefix('.')
}

/// What follows a keypair past the members that hold it: `.publicKey` of `provider.wallet.publicKey`
/// and of `wallet.payer.publicKey` (Anchor's and anchorpy's provider and wallet).
fn past_holders(rest: &str) -> &str {
    let mut rest = rest;
    while let Some(after) = [".wallet", ".payer"].iter().find_map(|member| {
        let after = rest.strip_prefix(member)?;
        (!after.starts_with(|c: char| c.is_alphanumeric() || c == '_')).then_some(after)
    }) {
        rest = after;
    }
    rest
}

/// Whether what is taken of the value before `rest` is no secret. A digest is taken after the text
/// it is of: `createHmac("sha256", key).update(text).digest("hex")`.
fn is_public_part(rest: &str) -> bool {
    let taken = member(rest).unwrap_or_default();
    let rest = match taken.strip_prefix("update(") {
        Some(text) => member(closed(text).unwrap_or_default()).unwrap_or_default(),
        None => taken,
    };
    PUBLIC_PARTS.contains(&normal(name_at(rest)).as_str())
}

/// Functions that print.
const PRINTS: &[&str] = &[
    "debug", "dir", "dump", "echo", "error", "info", "log", "pp", "pprint", "print", "printf",
    "println", "puts", "say", "table", "trace", "warn", "write",
];

/// What is taken of a key, a URL or a digest and is no secret, as [`normal`] has it.
const PUBLIC_PARTS: &[&str] = &[
    "address",
    "clientemail",
    "digest",
    "hexdigest",
    "host",
    "hostname",
    "port",
    "projectid",
    "protocol",
    "pubkey",
    "publickey",
    "scheme",
];

/// The methods of a client that send a request.
const METHODS: &[&str] = &["delete", "get", "head", "patch", "post", "put", "request"];

/// What is taken of a response and holds the request.
const REQUEST_PARTS: &[&str] = &[".config", ".request", ".req", ".url"];

/// Whether a call is a request to a service.
fn is_request(level: &Level<'_>) -> bool {
    const CLIENTS: &[&str] = &[
        "api", "axios", "client", "got", "http", "https", "httpx", "ky", "requests", "session",
    ];
    let (object, name) = level.function();
    let client = CLIENTS.contains(&last_part(object).as_str()) || level.first.contains("://");
    matches!(name, "fetch" | "urlopen" | "axios" | "got" | "ky")
        || (METHODS.contains(&name) && client)
}

/// Whether the response of a request shows nothing of it when it is printed itself.
fn answers_alone(level: &Level<'_>) -> bool {
    let (object, name) = level.function();
    matches!(name, "fetch" | "urlopen") || matches!(object, "requests" | "httpx" | "HTTP")
}

/// Whether a function makes the client of a service.
fn is_client(callee: &str) -> bool {
    const ENDS: &[&str] = &[
        "client",
        "connect",
        "connection",
        "engine",
        "pool",
        "provider",
        "transport",
    ];
    matches!(
        callee,
        "anthropic" | "from_url" | "openai" | "redis" | "stripe"
    ) || callee.starts_with("require(")
        || ENDS.iter().any(|end| callee.ends_with(end))
}

/// Whether the path to a method names nothing that a client was made with.
fn names_no_setting(path: &str) -> bool {
    const SETTINGS: &[&str] = &[
        "auth", "config", "dict", "header", "json", "key", "option", "param", "password", "repr",
        "secret", "str", "token", "url",
    ];
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '?' | '!');
    let lower = path.to_ascii_lowercase();
    path.chars().all(part) && !SETTINGS.iter().any(|setting| lower.contains(setting))
}

/// What follows the bracket that closes the one around the start of `rest`.
fn closed(rest: &str) -> Option<&str> {
    let mut open = 1usize;
    let (at, _) = rest.char_indices().find(|(_, c)| {
        match c {
            '(' | '[' | '{' => open += 1,
            ')' | ']' | '}' => open -= 1,
            _ => {}
        }
        open == 0
    })?;
    rest.get(at + 1..)
}

/// Words of code that sends something.
const SENDS: &[&str] = &[
    "body", "data=", "data:", "json=", "files=", "post", "put(", "patch", "send", "write(",
    "upload", "socket",
];

/// Where a value goes.
#[derive(Debug, PartialEq, Eq)]
enum Place<'a> {
    /// Nowhere else: it is only tested, or an object is made with it.
    Kept,
    /// Into what a service is called with.
    Called,
    /// Into a body.
    Sent,
    /// Into the output.
    Shown,
    /// Into a file the code writes (`open(p, 'w').write(text)`).
    Written,
    Variables(Vec<&'a str>),
    /// Into these variables, after something else.
    Inside(Vec<&'a str>),
    /// Into these variables, as a header of a request that they describe.
    Held(Vec<&'a str>),
    /// Into a variable for each secret-named member.
    Members(Vec<(&'a str, Holds)>),
    Unknown,
}

/// Keys and functions whose value is sent.
const SENT: &[&str] = &[
    "body", "content", "data", "emit", "end", "files", "form", "json", "message", "payload",
    "publish", "push", "send", "sendall", "sendto", "text", "upload", "write",
];

/// Whether a service takes a credential or a part of its URL under this name, as [`normal`] has
/// it.
fn is_credential(name: &str) -> bool {
    const ENDS: &[&str] = &[
        "auth",
        "bearer",
        "credentials",
        "endpoint",
        "key",
        "params",
        "pass",
        "password",
        "query",
        "secret",
        "string",
        "token",
        "uri",
        "url",
        "user",
        "username",
    ];
    ENDS.iter().any(|end| name.ends_with(end))
}

/// Whether this is the name of a header that a service is called with, or of its headers.
fn is_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("x-")
        || matches!(
            name.as_str(),
            "authorization" | "cookie" | "cookies" | "header" | "headers"
        )
}

/// What holds the values it is given.
const DATA: &[&str] = &[
    "",
    "Path",
    "Array",
    "Blob",
    "File",
    "FormData",
    "Map",
    "Object",
    "Set",
    "Uint8Array",
    "dict",
    "from",
    "list",
];

/// What makes a text of them.
const TEXTS: &[&str] = &[
    "String",
    "URLSearchParams",
    "b64encode",
    "btoa",
    "dumps",
    "str",
    "stringify",
    "urlencode",
];

/// Whether a function makes the client of a service, or another object, with what it is given.
fn makes_client(level: &Level<'_>) -> bool {
    let (_, name) = level.function();
    let data = DATA.contains(&name) || TEXTS.contains(&name);
    let object = name.starts_with(|c: char| c.is_ascii_uppercase()) && !data;
    object || is_client(&name.to_ascii_lowercase())
}

/// Whether a function sends a request with what it is given at `level`, its URL, or with a
/// `credential`. The URL of a client is one of its requests.
fn requests_with(level: &Level<'_>, credential: bool) -> bool {
    let (object, name) = level.function();
    let callee = name.to_ascii_lowercase();
    let request = matches!(
        callee.as_str(),
        "axios" | "got" | "ky" | "urlopen" | "urlretrieve"
    ) || callee.ends_with("fetch")
        || (METHODS.contains(&callee.as_str()) && !object.is_empty());
    (request && (credential || level.argument == 0))
        || (makes_client(level) && level.argument == 0 && level.first.contains("://"))
}

/// The functions and classes that code defines, and what follows the name of each from its
/// parameters on: `(key) { …`, `key => …`.
pub(crate) fn definitions(code: &str) -> BTreeMap<&str, &str> {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = BTreeMap::new();
    for word in ["class ", "def ", "function "] {
        for (at, _) in code.match_indices(word) {
            let after = &code[at + word.len()..];
            let name = name_at(after);
            if code[..at].ends_with(part) || name.is_empty() {
                continue;
            }
            let made = ["constructor", "__init__"];
            let body = within_reach(after);
            let after = match word {
                "class " => made.iter().find_map(|name| Some(body.split_once(name)?.1)),
                _ => Some(&after[name.len()..]),
            };
            found.insert(name, after.unwrap_or_default());
        }
    }
    for statement in code.split([';', '\n']) {
        let Some((target, given)) = statement.split_once('=') else {
            continue;
        };
        let given = given.trim_start();
        let given = given.strip_prefix("async").unwrap_or(given).trim_start();
        let words = ["function", "lambda"];
        let word = words.iter().find_map(|word| given.strip_prefix(word));
        if let Some(given) = word.or_else(|| given.contains("=>").then_some(given)) {
            let name = target.trim_end().rsplit(|c: char| !part(c)).next();
            found.insert(name.unwrap_or_default(), given);
        }
    }
    found.remove("");
    found
}

/// The text of the class `name` of the code's own, from its name on: up to the brace that closes it, or
/// Python's lines indented below it.
pub(crate) fn class_named<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    let head = format!("class {name}");
    let (at, _) = code.match_indices(&head).find(|(at, _)| {
        !name.is_empty()
            && !code[..*at].ends_with(part)
            && !code[at + head.len()..].starts_with(part)
    })?;
    let class = &code[at + head.len()..];
    let line = class.find('\n').unwrap_or(class.len());
    if let Some(open) = class[..line].find('{') {
        let inner = &class[open + 1..];
        return Some(closed(inner).map_or(inner, |rest| &inner[..inner.len() - rest.len()]));
    }
    let indent = code[..at].rfind('\n').map_or(at, |i| at - i - 1);
    let mut end = line;
    for line in class[line..].split_inclusive('\n').skip(1) {
        let lead = line.len() - line.trim_start_matches([' ', '\t']).len();
        if !line.trim().is_empty() && lead <= indent {
            break;
        }
        end += line.len();
    }
    class.get(..end)
}

/// The body of one of the [`definitions`]: what the braces after its parameters hold, Python's lines
/// indented below its `:`, or an expression, up to the end of its line.
fn body_of(definition: &str) -> &str {
    let text = definition.trim_start();
    let after = match text.strip_prefix('(') {
        Some(list) => closed(list).map_or("", |rest| rest.trim_start_matches(')')),
        None => text,
    };
    let after = after.trim_start();
    let after = after.strip_prefix("=>").map_or(after, str::trim_start);
    if let Some(block) = after.strip_prefix('{') {
        return closed(block).map_or(block, |rest| &block[..block.len() - rest.len()]);
    }
    let mut end = after.find('\n').unwrap_or(after.len());
    for line in after[end..].split_inclusive('\n').skip(1) {
        if !(line.trim().is_empty() || line.starts_with([' ', '\t'])) {
            break;
        }
        end += line.len();
    }
    after.get(..end).unwrap_or(after)
}

/// The parameter in one of the [`definitions`] that gets the argument at `index`, or the one named
/// `key`.
fn parameter<'a>(definition: &'a str, index: usize, key: &str) -> Option<&'a str> {
    let text = definition.trim_start();
    let list = match text.strip_prefix('(') {
        Some(inside) => &inside[..inside.len() - closed(inside)?.len() - 1],
        None => text.split(['=', ':']).next()?,
    };
    let names = list.split(',').map(|name| {
        let name = name.trim_start_matches(|c: char| !(c.is_alphanumeric() || c == '_'));
        name_at(name)
    });
    let names = names.filter(|name| !name.is_empty() && *name != "self");
    let names: Vec<&str> = names.collect();
    let named = names.iter().find(|name| **name == key);
    // `*args` and `...args` take every argument from their place on.
    let last = list
        .rsplit(',')
        .map(str::trim)
        .find(|name| !name.is_empty());
    let takes_more =
        |name: &str| name.starts_with("...") || (name.starts_with('*') && !name.starts_with("**"));
    let rest = last.filter(|name| takes_more(name)).and(names.last());
    named.or_else(|| names.get(index)).or(rest).copied()
}

/// Whether the name between `before` and `after` is a parameter of a function defined there.
pub(crate) fn is_parameter(before: &str, after: &str) -> bool {
    if after.trim_start().starts_with("=>") || before.trim_end().ends_with("lambda") {
        return true;
    }
    let (before, at) = near(before, before.len());
    let Some(level) = Around::new(before, at).next() else {
        return false;
    };
    let function = before[..level.start].trim_end();
    let defined = ["def", "function"]
        .iter()
        .any(|word| function.ends_with(word));
    let body = closed(after).unwrap_or_default().trim_start();
    // `constructor(key) {`, but not `if (key) {`
    let method = !matches!(level.callee, "" | "if" | "for" | "while" | "switch");
    defined || body.starts_with("=>") || (method && body.starts_with('{'))
}

/// Functions that sign in with what they are given.
const LOGINS: &[&str] = &["auth", "authenticate", "login", "signin"];

/// Where `value` goes, the use of the variable `name` if there is one. The parameters of the code's
/// own `functions` that get it, called also through its `modules`, are added to `given`, and for a
/// text those of a callback and what a comprehension goes through.
fn place<'a>(
    code: &'a str,
    value: Value,
    name: Option<&'a str>,
    functions: &BTreeMap<&'a str, &'a str>,
    modules: &Modules<'a>,
    given: &mut Vec<(&'a str, Holds)>,
) -> Place<'a> {
    let after = code.get(value.end..).unwrap_or_default();
    let all = code;
    let (code, at) = near(code, value.at);
    if is_tested(&code[..at], after) && value.holds != Holds::All {
        return Place::Kept;
    }
    let mut rest = within_reach(after);
    // `p.open()`, `p.read_text()`: what a method of the path read.
    let read = value.holds == Holds::Path && reads_the_path(rest);
    let mut holds = if read { Holds::Text } else { value.holds };
    let text = holds >= Holds::Text;
    if text {
        // A callback gets what the call it is given to read.
        given.extend(callbacks(rest).into_iter().map(|name| (name, holds.read())));
    }
    // Whether a service is called with it, whether it has the name of a header or of a credential
    // in an object, whether a function makes something else of it, and whether that is an object.
    let (mut called, mut header, mut credential, mut passed) = (false, false, false, false);
    let mut kept = false;
    // Whether it is the environment of something, as `env=env` says of a program's.
    let mut environment = false;
    let mut last = at;
    // A keypair's public key, also as a provider or a wallet holds it: `provider.wallet.publicKey`.
    let public = |rest: &str| {
        is_public_part(rest) || (value.holds == Holds::Wallet && is_public_part(past_holders(rest)))
    };
    for level in Around::new(code, at) {
        if public(rest) {
            return Place::Kept;
        }
        if holds == Holds::Path && reads_the_path(rest) {
            holds = Holds::Text;
        }
        rest = closed(rest).unwrap_or_default();
        if text {
            let items = loop_variables(level.before);
            if level.callee.trim_end() == "for" || code[..level.start].trim_end().ends_with("for") {
                return Place::Variables(items);
            }
            let whole = starts_value(level.segment, level.key);
            if items.is_empty() && !whole && holds != Holds::Path {
                holds = Holds::Within;
            }
            let one = holds == Holds::Text || (holds == Holds::Path && whole);
            let url = one && level.argument == 0 && requests_with(&level, false);
            if is_field(rest) || url || COUNTS.contains(&level.function().1) {
                return Place::Kept;
            }
            let names = items.into_iter().chain(callbacks(rest));
            given.extend(names.map(|name| (name, holds.read())));
        }
        // `{token}` is `{token: token}`.
        let short = level.alone && last == at && after.trim_start().starts_with([',', '}']);
        let key = match name {
            Some(name) if short && level.key.is_empty() => name,
            _ => level.key,
        };
        let (object, function) = level.function();
        let callee = function.to_ascii_lowercase();
        let named = normal(key);
        let second = key.is_empty() && level.argument == 1;
        // The environment that a program is started with is its own already, and goes nowhere by that.
        if value.holds == Holds::All {
            environment |= named == "env";
            let options = name.is_some() && last == at && key.is_empty();
            match starts_with_options(&callee) {
                Some(place) if environment || (options && level.argument == place) => {
                    return Place::Variables(Vec::new());
                }
                _ => environment &= callee.is_empty() && !code[level.start..].starts_with('['),
            }
        }
        let body = match callee.as_str() {
            "post" | "put" | "patch" => {
                !(header && matches!(last_part(object).as_str(), "got" | "ky" | "request"))
            }
            "request" | "urlopen" => !header && function != "request",
            _ => false,
        };
        let sent = if key.is_empty() { &callee } else { &named };
        if text && function == "write" {
            let standard = ["stdout", "stderr"]
                .iter()
                .any(|name| object.ends_with(name));
            return match standard {
                true => Place::Shown,
                false if is_file(code, level.start, object) => Place::Written,
                false => Place::Sent,
            };
        }
        if (!passed || text) && PRINTS.contains(&function) {
            return Place::Shown;
        }
        if SENT.contains(&sent.as_str()) || (second && body) {
            return Place::Sent;
        }
        let data = DATA.contains(&function) || TEXTS.contains(&function);
        passed |= !data;
        let own = modules.own(functions, object, function);
        let parameter = own.and_then(|own| parameter(own, level.argument, level.key));
        given.extend(parameter.map(|name| (name, holds)));
        // Past a call that may read the file, the value is what it read.
        // A class of the code's own reads it where any of its methods does.
        let reads = || match (own, class_named(all, function)) {
            (_, Some(class)) => calls_a_reader(class),
            (Some(own), None) => calls_a_reader(body_of(own)),
            (None, None) => may_read(function),
        };
        if holds == Holds::Path && reads() {
            holds = Holds::Text;
            // What it read goes to the callbacks after it: `readFile(p).then((t) => …)`.
            let after = callbacks(rest).into_iter();
            given.extend(after.map(|name| (name, holds)));
        }
        // The text of an object has no headers.
        header = (header || is_header(key)) && !TEXTS.contains(&function);
        credential |= is_credential(&named);
        called |= (header && !data)
            || callee.contains("header")
            || LOGINS.contains(&callee.as_str())
            || (second && (is_header(level.first) || object.ends_with("searchParams")))
            || (own.is_none() && requests_with(&level, credential))
            || (text && level.segment.contains("://"));
        kept |= own.is_none() && makes_client(&level) && !text;
        last = level.start;
    }
    if public(rest) {
        return Place::Kept;
    }
    if called || kept {
        return if called { Place::Called } else { Place::Kept };
    }
    let before = statement_before(&code[..last]);
    if text {
        let line = assignment(before);
        // `with open(file) as f:`
        let after = if read { past_methods(rest) } else { rest };
        let named = after.trim_start().strip_prefix("as ").map(name_at);
        let names = match named.filter(|_| line.trim_start().starts_with("with")) {
            Some(name) => vec![name],
            None => loop_variables(line),
        };
        if !names.is_empty() {
            return Place::Variables(names);
        }
    }
    let value = assignment(before)
        .split_once('=')
        .map_or("", |(_, value)| value);
    let inside = holds == Holds::Within || !starts_value(value, "");
    match target(before, last != at, text) {
        Place::Variables(names) if header => Place::Held(names),
        Place::Variables(names) if text && inside => Place::Inside(names),
        Place::Unknown if text && !given.is_empty() => Place::Kept,
        Place::Unknown if header || !given.is_empty() => Place::Called,
        place => place,
    }
}

/// Which argument of `callee`, in lower case, holds the options of the program that it starts, among them its
/// environment; None for a function that starts none. Python's are given by name.
fn starts_with_options(callee: &str) -> Option<usize> {
    const BY_NAME: usize = usize::MAX;
    match callee {
        "exec" | "execsync" | "execasync" | "execacommand" => Some(1),
        "spawn" | "spawnsync" | "spawnasync" | "execfile" | "execfilesync" | "execfileasync"
        | "execa" | "fork" => Some(2),
        "call" | "check_call" | "check_output" | "popen" | "run" => Some(BY_NAME),
        // `npmExecFile(args, { env })`, `create_subprocess_exec(cmd, env=env)`
        other
            if ["exec", "spawn", "subprocess"]
                .iter()
                .any(|word| other.contains(word)) =>
        {
            Some(BY_NAME)
        }
        _ => None,
    }
}

/// The code before a value's outermost bracket, as far as its statement goes: none of it when a
/// line ends there that doesn't go on (`p = …` above `shutil.copy(p, …)` in Python is no
/// assignment of it), and the line it goes on from otherwise (`x =`, `f(`, `a +`).
fn statement_before(code: &str) -> &str {
    let before = code.trim_end();
    let goes_on = before.ends_with([
        '=', '(', '[', '{', ',', '+', '-', '*', '/', '%', '|', '&', ':', '?', '\\', '.', '<', '>',
    ]) || before.ends_with("await")
        || before.ends_with("new");
    match code[before.len()..].contains('\n') && !goes_on {
        true => "",
        false => before,
    }
}

/// Whether nothing but a quote stands between the start of an argument, or the `key` of it, and the
/// value after it: `f(`, `f(url=f"{`.
fn starts_value(segment: &str, key: &str) -> bool {
    let after = segment.find(key).map_or(0, |at| at + key.len());
    let value = match key {
        "" => segment,
        _ => segment[after..].trim_start_matches(['\'', '"', ' ', ':', '=']),
    };
    let quote = |c: char| c.is_whitespace() || "frbu$({'\"`".contains(c);
    value
        .trim_start_matches("await ")
        .trim_matches(quote)
        .is_empty()
}

/// The variables that the items of a value go into when `before` it is `for line in`, `for k, v in`
/// or `for (const line of`.
fn loop_variables(before: &str) -> Vec<&str> {
    let before = before.trim_end();
    let names = before.strip_suffix(" in").or(before.strip_suffix(" of"));
    let names = names.and_then(|names| {
        let words = ["for ", "const ", "let "];
        let found = words
            .iter()
            .filter_map(|word| Some(names.rfind(word)? + word.len()));
        names.get(found.max()?..)
    });
    let names = names.unwrap_or_default();
    let list = |c: char| c.is_alphanumeric() || " _,()[]".contains(c);
    if !names.chars().all(list) || names.contains(" in ") {
        return Vec::new();
    }
    let words = names.split(|c: char| !(c.is_alphanumeric() || c == '_'));
    words.filter(|word| is_name(word)).collect()
}

/// Whether the name between `before` and `after` is given a value there by a loop: `for k, v in`.
fn goes_through(before: &str, after: &str) -> bool {
    let list = |c: char| c.is_alphanumeric() || " _,()[]".contains(c);
    let first = before.rfind("for ").map(|at| &before[at + 4..]);
    let rest = after.split_once(" in ").or(after.split_once(" of "));
    let names = first.zip(rest.map(|(names, _)| names));
    names.is_some_and(|(first, rest)| {
        first.chars().chain(rest.chars()).all(list) && !first.contains(" in ")
    })
}

/// What follows the methods called on a value before `rest`: ` as f:` of `.open() as f:`.
fn past_methods(rest: &str) -> &str {
    let mut rest = rest;
    while let Some(method) = rest.trim_start().strip_prefix('.') {
        let after = &method[name_at(method).len()..];
        rest = match after.strip_prefix('(') {
            Some(arguments) => closed(arguments).unwrap_or_default(),
            None => after,
        };
    }
    rest
}

/// The parameters of the functions that are given to the methods of a value before `rest`:
/// `.map(line => …)`, `.forEach(([k, v]) => …)`.
fn callbacks(rest: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = rest;
    while let Some(method) = rest.trim_start().strip_prefix('.') {
        let after = &method[name_at(method).len()..];
        let Some(arguments) = after.strip_prefix('(') else {
            rest = after;
            continue;
        };
        rest = closed(arguments).unwrap_or_default();
        let given = &arguments[..arguments.len() - rest.len()];
        if let Some((list, _)) = given.split_once("=>") {
            let list = list.split(|c: char| !(c.is_alphanumeric() || c == '_'));
            names.extend(list.filter(|name| is_name(name) && *name != "async"));
        }
    }
    names
}

/// Functions that say how much of something there is.
const COUNTS: &[&str] = &["Counter", "bool", "count", "getsize", "len", "sum", "type"];

/// Whether a field of the text before `rest` is taken, which is no text or secret itself:
/// `json.load(f)["url"]`, `JSON.parse(t).items.length`.
fn is_field(rest: &str) -> bool {
    let rest = rest.trim_start_matches([')', '?', '!']);
    let taken = named_variable(rest, true);
    let method = |name: &str| rest.starts_with('.') && rest[1 + name.len()..].starts_with('(');
    taken.is_some_and(|name| !is_text_or_secret(name) && !method(name))
}

/// Whether a field of this name holds a text, as that of a message does, or a secret.
pub(crate) fn is_text_or_secret(name: &str) -> bool {
    const TEXTS: &[&str] = &[
        "body", "content", "data", "input", "log", "logs", "message", "messages", "output", "raw",
        "response", "result", "results", "stderr", "stdout", "text", "value",
    ];
    TEXTS.contains(&name.to_ascii_lowercase().as_str()) || is_secret_env_name(name)
}

/// Whether the `object` before `at` is a file that the code opened on this machine:
/// `open("out", "w").write(…)`, `with open("out", "w") as out:`.
fn is_file(code: &str, at: usize, object: &str) -> bool {
    let opens = |text: &str| {
        let text = text.trim_start();
        ["open(", "io.open(", "fs.createWriteStream("]
            .iter()
            .any(|call| text.starts_with(call))
    };
    if object.is_empty() {
        return opens(assignment(&code[..at]));
    }
    let named = format!(" as {object}");
    code.split([';', '\n'])
        .any(|line| match line.trim_start().strip_prefix("with ") {
            Some(opened) => opens(opened) && line.contains(&named),
            None => line.split_once('=').is_some_and(|(name, given)| {
                opens(given) && name.trim().rsplit(' ').next() == Some(object)
            }),
        })
}

/// Where a statement puts the value after `before`, which brackets are around when it is `inside`
/// them.
fn target(before: &str, inside: bool, text: bool) -> Place<'_> {
    if let Some(names) = taken_apart(before, text) {
        return Place::Members(names);
    }
    // `const key = …`, `client.headers["Authorization"] = …`, `payload.token = …`
    let Some((target, _)) = assignment(before).split_once('=') else {
        return Place::Unknown;
    };
    let mut parts = target.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_')));
    let nested = target.contains(['.', '[']);
    // `session.auth = (user, password)`
    let login = inside && target.trim_end().ends_with(".auth");
    let header = nested && parts.any(is_header);
    if nested && login {
        return Place::Called;
    }
    // Without its type, and without `export const`.
    let target = target
        .split([':', '.', '['])
        .next()
        .unwrap_or_default()
        .trim();
    let target = target
        .strip_prefix("export ")
        .map_or(target, str::trim_start);
    let words = ["const ", "let ", "var "];
    let names = words.iter().find_map(|word| target.strip_prefix(word));
    let names: Vec<&str> = names.unwrap_or(target).split(',').map(str::trim).collect();
    let variables = names
        .iter()
        .all(|name| is_name(name) && !OWN.contains(name));
    match (variables, header) {
        (true, true) => Place::Held(names),
        (true, false) => Place::Variables(names),
        (false, true) => Place::Called,
        (false, false) => Place::Unknown,
    }
}

/// Names that are no variable of their own.
const OWN: &[&str] = &["self", "this", "const", "let", "var"];

/// The statement that `before` ends in, or the last one of the variables it declares
/// (`const a = 1, b = `).
fn assignment(before: &str) -> &str {
    let (mut closed, mut comma) = (0usize, None);
    let start = before.char_indices().rev().find(|(at, c)| {
        match c {
            ')' | ']' | '}' => closed += 1,
            '(' | '[' | '{' if closed > 0 => closed -= 1,
            '(' | '[' | '{' | ';' | '\n' => return closed == 0,
            ',' if closed == 0 => _ = comma.get_or_insert(*at),
            _ => {}
        }
        false
    });
    let start = start.map_or(0, |(at, _)| at + 1);
    let statement = &before[start..];
    match comma.map(|comma| statement.split_at(comma - start)) {
        Some((first, last)) if first.contains('=') && last.contains('=') => &last[1..],
        _ => statement,
    }
}

/// Whether the value between `before` and `after` is only tested: `if (!key)`, `assert key`,
/// `key ? 1 : 0`.
fn is_tested(before: &str, after: &str) -> bool {
    const TESTS: &[&str] = &["assert", "elif", "if", "unless", "until", "while"];
    let line = &before[before.rfind([';', '\n']).map_or(0, |at| at + 1)..];
    let test = line.trim_end().trim_end_matches("os.");
    let test = test.trim_end_matches([' ', '(', '!']);
    let test = test.strip_suffix("not").unwrap_or(test).trim_end();
    let word = test.rsplit(|c: char| !c.is_alphanumeric()).next();
    word.is_some_and(|word| TESTS.contains(&word)) || asks_about(line, after)
}

/// The variables that the secret-named members of an object go into when `before` it there is
/// `const {A, B: b} =`, or those that are a part of a `text`. None when it is not taken apart, or the
/// rest of it goes into one too.
fn taken_apart(before: &str, text: bool) -> Option<Vec<(&str, Holds)>> {
    let names = before.strip_suffix('=')?.trim_end();
    let (_, names) = names.strip_suffix('}')?.rsplit_once('{')?;
    let members = names.split(',').map(str::trim).filter(|m| !m.is_empty());
    let variables = members.map(|member| {
        let (name, variable) = member.split_once(':').unwrap_or((member, member));
        let variable = variable.split('=').next().unwrap_or_default().trim();
        is_name(variable).then_some((name_at(name), variable))
    });
    let variables: Option<Vec<(&str, &str)>> = variables.collect();
    let members = variables?
        .into_iter()
        .filter_map(|(name, variable)| match text {
            true => is_text_or_secret(name).then_some((variable, Holds::Text)),
            false => is_secret_env_name(name).then_some((variable, Holds::of(name))),
        });
    Some(members.collect())
}

/// Where code uses the variable `name`, but for where it is given a value, as at `set`. The name of
/// an argument or a member is none (`f(key=…)`, `{key: …}`), nor is a word of a text, or a
/// variable without a secret's name of one that `holds` all of the environment.
fn uses<'a>(
    code: &'a str,
    name: &'a str,
    set: usize,
    holds: Holds,
    texts: &'a [Range<usize>],
) -> impl Iterator<Item = Value> + 'a {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    let whole = move |at: &usize| {
        !code[..*at].ends_with(part) && !code[at + name.len()..].starts_with(part)
    };
    let mut before = code[..set].rmatch_indices(name).map(|(at, _)| at);
    let given_at = before.find(whole);
    // The member of the object in `name` that has the path: `cfg.wallet` of `{ wallet: p }`.
    let holder = match holds {
        Holds::Path => key_before(code, set),
        _ => None,
    };
    code.match_indices(name).filter_map(move |(at, _)| {
        let end = at + name.len();
        let (before, after) = (&code[..at], &code[end..]);
        let member = before.ends_with('.') && !before.ends_with("...");
        // `#!/usr/bin/env node` of a script that a template literal spells is no variable.
        let whole = !member && whole(&at) && !before.ends_with("/bin/");
        let first = before.trim_end().ends_with(['{', '(', ',']);
        let next = after.trim_start();
        // `key = key.strip()`, but not `f'{key=}'`
        let set = next.starts_with('=') && !["==", "=>", "=}"].iter().any(|w| next.starts_with(w));
        let given = set || (first && next.starts_with(':'));
        // `let payer;`, `let payer: Keypair;`: named here, given a value later.
        let word = before.trim_end().rsplit(|c: char| !part(c)).next();
        let declared = matches!(word, Some("let" | "var"))
            && (next.starts_with([';', ',', ':'])
                || after.trim_start_matches(' ').starts_with('\n'));
        if !whole || Some(at) == given_at || given || declared || in_spans(texts, at) {
            return None;
        }
        if is_parameter(before, after) || (holds >= Holds::Text && goes_through(before, after)) {
            return None;
        }
        // `env.API_KEY`, but not `env.items()`
        let member = named_variable(after, true).filter(|_| holds >= Holds::All);
        let member = member.map(|name| (name, after.find(name).unwrap_or_default() + name.len()));
        let member = member.filter(|(_, to)| !after[*to..].starts_with('('));
        match member {
            Some((name, _)) if holds == Holds::Path && holder != Some(name) => None,
            Some((name, _)) if holds == Holds::All && !is_secret_env_name(name) => None,
            Some((name, _))
                if holds >= Holds::Text && holds != Holds::Path && !is_text_or_secret(name) =>
            {
                None
            }
            Some((_, to)) if holds >= Holds::Text => Some(Value {
                at,
                end: end + to,
                holds,
            }),
            Some((name, to)) => Some(Value {
                at,
                end: end + to,
                holds: Holds::of(name),
            }),
            None => Some(Value { at, end, holds }),
        }
    })
}

/// The key of an object literal that the value at `at` is given: `wallet` of `{ wallet: p }`, `{'wallet':
/// str(p)}` and `{ wallet }`.
fn key_before(code: &str, at: usize) -> Option<&str> {
    let before = code.get(..at)?;
    let open = before.rfind(['{', ',', ';', '\n'])?;
    let segment = &before[open + 1..];
    match segment.split_once(':') {
        Some((key, _)) => Some(key.trim().trim_matches(['\'', '"'])),
        None => (segment.trim().is_empty() && !before[open..].starts_with(';'))
            .then(|| name_at(&code[at..])),
    }
}

/// Where code is no code but text, in order: comments, and strings that end on their line without
/// the values that are put into them (`${key}`, `f'{key}'`). The quotes of a JavaScript regular
/// expression ([`regex_end`]: `/"/`) open no string.
pub(crate) fn texts(code: &str) -> Vec<Range<usize>> {
    spans(code).0
}

/// The JavaScript regular expressions of `code`, outside its comments and strings.
pub(crate) fn regexes(code: &str) -> Vec<Range<usize>> {
    spans(code).1
}

/// The comments and strings of `code` ([`texts`]), and its regular expressions ([`regexes`]).
fn spans(code: &str) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
    // In Python `//` divides.
    let slashes = !code.contains("environ") && !code.contains("getenv");
    let (mut found, mut regexes) = (Vec::new(), Vec::new());
    // Whether a line starts in a `/* … */` comment.
    let mut comment = false;
    let mut start = 0;
    for line in code.split_inclusive('\n') {
        let mut from = 0;
        if comment {
            let Some(end) = line.find("*/") else {
                found.push(start..start + line.len());
                start += line.len();
                continue;
            };
            found.push(start..start + end + 2);
            from = end + 2;
        }
        comment = texts_of_line(
            &line[from..],
            start + from,
            slashes,
            &mut found,
            &mut regexes,
        );
        start += line.len();
    }
    found.sort_unstable_by_key(|text: &Range<usize>| text.start);
    (found, regexes)
}

/// A string that is open at a place: its quote, whether values are put into it, how many braces are
/// open in it, the text before them and where the text goes on.
struct Open {
    quote: char,
    filled: bool,
    braces: usize,
    texts: Vec<Range<usize>>,
    from: usize,
}

/// The comments and strings of a `line` of code that starts at `start` (pushed to `found`), and its
/// regular expressions; whether it ends in a `/* … */` comment that goes on.
fn texts_of_line(
    line: &str,
    start: usize,
    slashes: bool,
    found: &mut Vec<Range<usize>>,
    regexes: &mut Vec<Range<usize>>,
) -> bool {
    let mut strings: Vec<Open> = Vec::new();
    let mut last = ' ';
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        let at = start + i;
        let code = strings.last().is_none_or(|string| string.braces > 0);
        // A `/* … */` comment, on its line or on.
        if code && slashes && line[i..].starts_with("/*") {
            let Some(end) = line[i + 2..].find("*/").map(|end| i + 2 + end + 2) else {
                found.push(at..start + line.len());
                return true;
            };
            found.push(at..start + end);
            while chars.clone().next().is_some_and(|(j, _)| j < end) {
                chars.next();
            }
            last = ' ';
            continue;
        }
        let regex = match c == '/' && code {
            true => regex_end(line, i),
            false => None,
        };
        if let Some(end) = regex {
            regexes.push(at..start + end + 1);
            while chars.clone().next().is_some_and(|(j, _)| j <= end) {
                chars.next();
            }
            last = '/';
            continue;
        }
        match strings.last_mut() {
            Some(string) if string.braces == 0 => match c {
                '\\' => _ = chars.next(),
                _ if c == string.quote => {
                    found.append(&mut string.texts);
                    found.push(string.from..at);
                    strings.pop();
                }
                '{' if string.filled && (string.quote != '`' || last == '$') => {
                    string.texts.push(string.from..at);
                    string.braces = 1;
                }
                _ => {}
            },
            _ if matches!(c, '"' | '\'' | '`') => strings.push(Open {
                quote: c,
                filled: c == '`' || matches!(last, 'f' | 'F'),
                braces: 0,
                texts: Vec::new(),
                from: at + 1,
            }),
            Some(string) => match c {
                '{' => string.braces += 1,
                '}' => {
                    string.braces -= 1;
                    string.from = at + 1;
                }
                _ => {}
            },
            None => {
                if (c == '#' && last.is_whitespace()) || (c == '/' && last == '/' && slashes) {
                    found.push(at..start + line.len());
                    return false;
                }
            }
        }
        last = c;
    }
    false
}

/// Words after which a `/` starts a regular expression in JavaScript, not a division.
const BEFORE_REGEX: &[&str] = &[
    "return",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
    "yield",
    "await",
];

/// Where the JavaScript regular expression whose first `/` is at `i` of `line` ends, at its closing
/// `/`: one starts where an expression can, after an operator, an opening bracket, `,` or `;`, a
/// word of [`BEFORE_REGEX`], or at the start of the line, and is no comment (`//`, `/*`). It ends
/// on its line, and a `/` in a class (`[/]`) or escaped does not end it.
fn regex_end(line: &str, i: usize) -> Option<usize> {
    let rest = line.get(i + 1..)?;
    if !line[i..].starts_with('/') || rest.starts_with(['/', '*']) {
        return None;
    }
    let before = line[..i].trim_end();
    // `i++ / 2` divides.
    if before.ends_with("++") || before.ends_with("--") {
        return None;
    }
    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let starts = match before.chars().next_back() {
        None => true,
        Some(c) if name(c) => {
            BEFORE_REGEX.contains(&&before[before.trim_end_matches(name).len()..])
        }
        Some(c) => "(,=:[!&|?{;+-*%<>~^".contains(c),
    };
    if !starts {
        return None;
    }
    let (mut class, mut escaped) = (false, false);
    for (j, c) in rest.char_indices() {
        match c {
            '\n' | '\r' => return None,
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '/' if !class => return Some(i + 1 + j),
            _ => {}
        }
    }
    None
}

/// The code before and at `at` that belongs to a statement there, and where `at` is in it.
fn near(code: &str, at: usize) -> (&str, usize) {
    let mut from = at.saturating_sub(REACH);
    while !code.is_char_boundary(from) {
        from += 1;
    }
    (
        code.get(from..).unwrap_or_default(),
        at.saturating_sub(from),
    )
}

/// The start of `text` that belongs to a statement there.
fn within_reach(text: &str) -> &str {
    let mut end = text.len().min(REACH);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn is_name(text: &str) -> bool {
    text.chars().all(|c| c.is_alphanumeric() || c == '_') && !text.is_empty()
}

/// The name `text` starts with.
fn name_at(text: &str) -> &str {
    let end = text.find(|c: char| !(c.is_alphanumeric() || c == '_'));
    text.split_at(end.unwrap_or(text.len())).0
}

/// A name in lower case, without `-` and `_`.
fn normal(name: &str) -> String {
    let letters = name.chars().filter(|c| c.is_alphanumeric());
    letters.collect::<String>().to_ascii_lowercase()
}

/// The last part of `requests.post`, in lower case.
fn last_part(callee: &str) -> String {
    let last = callee.rsplit('.').next().unwrap_or_default();
    last.to_ascii_lowercase()
}

/// What is around a value in its statement, from the innermost bracket outwards.
struct Around<'a> {
    code: &'a str,
    at: Option<usize>,
}

/// One bracket around a value.
struct Level<'a> {
    /// The key or the named argument the value is given as: `headers` in `f(headers={…})`.
    key: &'a str,
    /// The function whose argument it is.
    callee: &'a str,
    /// Which argument or element it is.
    argument: usize,
    /// The text of the first one, without quotes.
    first: &'a str,
    /// What is before it in the bracket, and of that in its own argument or element.
    before: &'a str,
    segment: &'a str,
    /// Whether it is an element of an object, and nothing is before it there.
    alone: bool,
    /// Where the bracket, with its function, starts.
    start: usize,
}

impl<'a> Level<'a> {
    /// The object and the name of the function: `requests` and `post`.
    fn function(&self) -> (&'a str, &'a str) {
        self.callee.rsplit_once('.').unwrap_or(("", self.callee))
    }
}

impl<'a> Around<'a> {
    fn new(code: &'a str, at: usize) -> Around<'a> {
        Around { code, at: Some(at) }
    }
}

impl<'a> Iterator for Around<'a> {
    type Item = Level<'a>;

    fn next(&mut self) -> Option<Level<'a>> {
        let end = self.at.take()?;
        let before = self.code.get(..end)?;
        let (mut closed, mut argument, mut from) = (0usize, 0usize, None);
        let mut first = end;
        let open = before.char_indices().rev().find_map(|(at, c)| {
            match c {
                ')' | ']' | '}' => closed += 1,
                '(' | '[' | '{' if closed == 0 => return Some((at, c)),
                '(' | '[' | '{' => closed -= 1,
                ',' if closed == 0 => {
                    argument += 1;
                    from.get_or_insert(at + 1);
                    first = at;
                }
                _ => {}
            }
            None
        });
        let (open, bracket) = open?;
        let outside = before.get(..open)?;
        if bracket == '{' && opens_block(outside) {
            return None;
        }
        let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.');
        let module = outside
            .strip_suffix(')')
            .and_then(|text| text.rsplit_once('('));
        let callee = match (bracket, module) {
            // `require("stripe")(key)`
            ('(', Some((before, _))) if before.ends_with("require") => before,
            ('(', _) => outside,
            _ => "",
        };
        let callee = match bracket {
            '(' => callee.trim_end_matches(word),
            _ => outside,
        };
        self.at = Some(callee.len());
        let quote = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`');
        let segment = before.get(from.unwrap_or(open + 1)..)?;
        Some(Level {
            key: key_of(segment),
            callee: outside.get(callee.len()..)?,
            argument,
            first: before.get(open + 1..first)?.trim_matches(quote),
            before: before.get(open + 1..)?,
            segment,
            alone: bracket == '{' && !outside.ends_with('$') && segment.trim().is_empty(),
            start: callee.len(),
        })
    }
}

/// Whether a `{` after `before` opens a block of statements: the body of a function or of an `if`.
fn opens_block(before: &str) -> bool {
    const WORDS: &[&str] = &["do", "else", "finally", "try"];
    let before = before.trim_end();
    let word = before.rsplit(|c: char| !c.is_alphanumeric()).next();
    before.is_empty()
        || before.ends_with([')', ';', '}'])
        || before.ends_with("=>")
        || word.is_some_and(|word| WORDS.contains(&word))
}

/// The key a piece of code starts with: `headers` of `headers: {…`, `'X-Key': …` and `headers=…`.
fn key_of(segment: &str) -> &str {
    let quote = |c: char| matches!(c, '"' | '\'' | '`');
    let text = segment.trim_start().trim_start_matches(quote);
    let end = text.find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_')));
    let (key, rest) = text.split_at(end.unwrap_or(text.len()));
    let rest = rest.trim_start_matches(quote).trim_start();
    let given = rest.starts_with(':') || (rest.starts_with('=') && !rest.starts_with("=="));
    match given && !rest.starts_with("://") {
        true => key,
        false => "",
    }
}

/// The keys that code picks out of the text of `file` one at a time, each by its name: where each
/// pick starts and ends, and what it holds ([`Holds::of`]). `None` when the code reads the file in
/// any other way. A pick is a regular expression for one `NAME=` line that cannot reach past it
/// (`re.search("API_KEY=(.*)", open(".env").read()).group(1)`,
/// `fs.readFileSync(".env", "utf8").match(/^API_KEY=(.*)$/m)[1]`), or python-dotenv's
/// `dotenv_values(".env")["API_KEY"]` and `get_key(".env", "API_KEY")`.
pub(crate) fn picked_keys(code: &str, file: &str) -> Option<Vec<Value>> {
    // The end of `process.env` is no mention.
    let part = |c: char| c.is_alphanumeric() || c == '_';
    let mentions = code.match_indices(file).map(|(at, _)| at);
    let mentions = mentions.filter(|at| !code[..*at].ends_with(part));
    let mentions: Vec<usize> = mentions.take(MOST_VALUES).collect();
    if !(1..MOST_VALUES).contains(&mentions.len()) {
        return None;
    }
    mentions
        .into_iter()
        .map(|at| pick(code, at, file))
        .collect()
}

/// Functions that read a file whole, given its name first.
const FILE_READERS: &[&str] = &["open", "Path", "readFileSync"];

/// What is taken of a file's text before a pattern is matched in it.
const AS_TEXT: &[&str] = &[".read()", ".read_text()", ".toString()", ".decode()"];

/// The pick ([`picked_keys`]) that the mention of `file` at `at` is in.
fn pick(code: &str, at: usize, file: &str) -> Option<Value> {
    let quote = ['"', '\''];
    let before = code[..at].strip_suffix(quote)?.trim_end();
    let after = code[at + file.len()..].strip_prefix(quote)?;
    if !before.ends_with('(') || !after.trim_start().starts_with([')', ',']) {
        return None;
    }
    let (near_code, near_at) = near(code, at);
    let from = at - near_at;
    let mut levels = Around::new(near_code, near_at);
    let reader = levels.next()?;
    let start = receiver_start(code, from + reader.start);
    let (_, function) = reader.function();
    let rest = closed(after)?;
    let (name, rest) = match function {
        "dotenv_values" => subscript(rest)?,
        "get_key" => {
            let second = after.trim_start().strip_prefix(',')?.trim_start();
            let (name, closing) = quoted(second)?;
            (name, closing.trim_start().strip_prefix(')')?)
        }
        reader if FILE_READERS.contains(&reader) => {
            let mut rest = rest;
            while let Some(more) = AS_TEXT.iter().find_map(|call| rest.strip_prefix(call)) {
                rest = more;
            }
            match rest.strip_prefix(".match(") {
                Some(matched) => {
                    let (pattern, flags) = js_pattern(matched)?;
                    if flags.contains('s') {
                        return None;
                    }
                    let name = one_key(pattern)?;
                    (name, subscript_number(closed(matched)?)?)
                }
                None => {
                    // `re.search(pattern, text, flags)`
                    let search = levels.next()?;
                    let (object, function) = search.function();
                    let functions = ["search", "match", "fullmatch", "findall"];
                    if object != "re" || !functions.contains(&function) || search.argument != 1 {
                        return None;
                    }
                    let flags = rest.trim_start();
                    let flags = flags.strip_prefix(',').map_or("", |flags| {
                        let end = flags.find(')').unwrap_or(flags.len());
                        &flags[..end]
                    });
                    let flags = flags.split(|c: char| !(c.is_alphanumeric() || c == '.'));
                    if flags
                        .map(|flag| flag.rsplit('.').next().unwrap_or(flag))
                        .any(|flag| matches!(flag, "S" | "DOTALL"))
                    {
                        return None;
                    }
                    let first = search.first;
                    let raw = first
                        .strip_prefix(['r', 'R'])
                        .filter(|p| p.starts_with(quote));
                    let name = one_key(raw.unwrap_or(first).trim_matches(quote))?;
                    let after_search = closed(rest)?;
                    let start = receiver_start(code, from + search.start);
                    let rest = match function {
                        "findall" => subscript_number(after_search)?,
                        _ => group(after_search).or_else(|| subscript_number(after_search))?,
                    };
                    return Some(Value {
                        at: start,
                        end: code.len() - rest.len(),
                        holds: Holds::of(name),
                    });
                }
            }
        }
        _ => return None,
    };
    Some(Value {
        at: start,
        end: code.len() - rest.len(),
        holds: Holds::of(name),
    })
}

/// The name of the one key whose line a regular expression matches, and no further: `API_KEY=(.*)`,
/// `^API_KEY\s*=\s*(.+)$`. Nothing in it may match a line break.
fn one_key(pattern: &str) -> Option<&str> {
    const CROSSES: &[&str] = &[
        "\\s", "\\S", "\\n", "\\r", "\\W", "\\D", "\\x", "\\u", "[^", "(?s",
    ];
    let pattern = pattern.trim_start_matches("(?m)").trim_start_matches('^');
    let end = pattern.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
    let (name, rest) = pattern.split_at(end);
    let rest = rest
        .trim_start_matches(' ')
        .trim_start_matches("\\s*")
        .trim_start_matches(' ');
    let value = rest.strip_prefix('=')?;
    let value = value.trim_start_matches(' ').trim_start_matches("\\s*");
    let named = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    (named && !CROSSES.iter().any(|c| value.contains(c))).then_some(name)
}

/// A JavaScript regular expression literal at the start of `text` (`/^K=(.*)$/m`): its pattern and
/// its flags.
fn js_pattern(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start().strip_prefix('/')?;
    let mut escaped = false;
    let end = text.char_indices().find_map(|(at, c)| {
        let ends = c == '/' && !escaped;
        escaped = c == '\\' && !escaped;
        ends.then_some(at)
    })?;
    let flags = &text[end + 1..];
    let flags_end = flags
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(flags.len());
    Some((&text[..end], &flags[..flags_end]))
}

/// A quoted name at the start of `text`, and what follows its closing quote.
fn quoted(text: &str) -> Option<(&str, &str)> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let inner = &text[1..];
    let end = inner.find(quote)?;
    let name = &inner[..end];
    is_name(name).then(|| (name, &inner[end + 1..]))
}

/// `["NAME"]` or `.get("NAME")` at the start of `rest`: the name, and what follows.
fn subscript(rest: &str) -> Option<(&str, &str)> {
    if let Some(inner) = rest.strip_prefix('[') {
        let (name, after) = quoted(inner)?;
        return Some((name, after.strip_prefix(']')?));
    }
    let inner = rest.strip_prefix(".get(")?;
    let (name, after) = quoted(inner)?;
    Some((name, after.strip_prefix(')')?))
}

/// `[1]` (also `?.[1]`) at the start of `rest`: what follows it.
fn subscript_number(rest: &str) -> Option<&str> {
    let rest = rest.strip_prefix("?.").unwrap_or(rest).strip_prefix('[')?;
    let end = rest.find(']')?;
    rest[..end].trim().parse::<usize>().ok()?;
    Some(&rest[end + 1..])
}

/// `.group(1)` at the start of `rest`: what follows it.
fn group(rest: &str) -> Option<&str> {
    let rest = rest.strip_prefix(".group(")?;
    let end = rest.find(')')?;
    rest[..end].trim().parse::<usize>().ok()?;
    Some(&rest[end + 1..])
}

/// Where the receiver of the method whose name starts at `at` starts: `require("fs")` of
/// `require("fs").readFileSync`.
fn receiver_start(code: &str, at: usize) -> usize {
    let mut at = at;
    while let Some(inner) = code[..at].strip_suffix(')') {
        let mut depth = 1usize;
        let open = inner.char_indices().rev().find_map(|(i, c)| {
            match c {
                ')' => depth += 1,
                '(' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(i)
        });
        let Some(open) = open else {
            break;
        };
        let name =
            code[..open].trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == '.');
        at = name.len();
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sends(code: &str) -> bool {
        assert!(code.contains("ENV"), "{code}");
        let reads = code.match_indices("ENV").map(|(at, _)| Value {
            at,
            end: at + 3,
            holds: match &code[at + 3..] {
                rest if rest.starts_with("_ALL") => Holds::All,
                rest if rest.starts_with("_WALLET") => Holds::Wallet,
                _ => Holds::Credential,
            },
        });
        sends_away(code, false, reads)
    }

    #[test]
    fn a_service_is_called_with_a_url_a_header_or_credentials() {
        for code in [
            "fetch(url, {headers: {Authorization: \"Bearer \" + ENV}})",
            "fetch(url, {method: 'POST', headers: {'X-Api-Key': ENV}, body: '{}'})",
            "fetch(`https://h/v1?key=${ENV}`)",
            "fetch(ENV, {method: 'POST', body: JSON.stringify({a: [1, 2]})})",
            "axios.post(url, {a: 1}, {headers: {Authorization: ENV}})",
            "requests.get(url, headers={'Authorization': f'Bearer {ENV}'})",
            "requests.post(url, json={'a': 1}, headers={'Authorization': 'Bearer ' + ENV})",
            "requests.get(url, auth=(ENV, ENV))",
            "const c = new Client(ENV); c.post('/x', {a: 1})",
            "c = openai.OpenAI(api_key=ENV); c.responses.create(input='x', data=1)",
            "const key = ENV; fetch(url, {method: 'POST', headers: {a: 1, Authorization: key}, body: 'x'})",
            "h.set('Authorization', ENV); fetch(url, {method: 'POST', headers: h, body: 'x'})",
            "client.headers['Authorization'] = ENV; client.post(url, data={'a': 1})",
            "const {API_KEY} = ENV; fetch(url, {method: 'POST', headers: {A: API_KEY}, body: '{}'})",
            "const {API_KEY: k, API_URL} = ENV; fetch(API_URL, {headers: {A: k}, body: API_URL})",
            "password = ENV; c = connect(password=password); c.send('x')",
            "const key: string = ENV; fetch(url, {headers: {A: key}, body: '{}'})",
            "const key =\n  ENV;\nfetch(url, {headers: {A: key}, body: '{}'})",
            "(async () => { const key = ENV; await fetch(url, {headers: {A: key}, body: '{}'}) })()",
            "(async () => { const {API_KEY} = ENV; await fetch(url, {headers: {A: API_KEY}, body: '{}'}) })()",
            "s.login(ENV, ENV); s.sendmail(a, b, 'text')",
            "req.setHeader('Custom', ENV); req.write('{}')",
            "u.searchParams.set('k', ENV); fetch(u, {body: '{}'})",
            "stripe.api_key = ENV; requests.post(url, data='x')",
            "key = ENV\nurl = f'https://h/?api-key={key}'\nrequests.post(url, json={'a': 1})",
            "const key = ENV; const u = `https://h/${a}?api-key=${key}`; fetch(u, {body: '{}'})",
            "if (!ENV) { exit(1) } fetch(url, {headers: {A: ENV}, body: '{}'})",
            "const key = ENV; if (!key) throw 1; fetch(url, {headers: {A: key}, body: '{}'})",
            "assert ENV, 'no key'; requests.post(url, json={'a': 1}, headers={'A': ENV})",
            "if not ENV: exit()\nrequests.post(url, json={'a': 1})",
            "console.log('key', !!ENV, ENV.length); fetch(url, {body: '{}'})",
            "const headers = {'api-key': ENV}; fetch(url, {method: 'POST', headers, body: '{}'})",
            "const opts = {headers: {A: ENV}, body: '{}'}; fetch(url, opts)",
            "s.auth = (a, ENV); s.post(url, json={'a': 1})",
            "const fetch = require('node-fetch'); fetch(ENV, {body: '{}'})",
            "const a = 1, key = ENV, b = 2; fetch(url, {headers: {A: key}, body: '{}'})",
            "params = {'api-key': ENV}; requests.post(url, params=params, json={'a': 1})",
            "got.post(url, {headers: {A: ENV}, json: {a: 1}})",
            "axios.get(url, {auth: {username: 'a', password: ENV}}); axios.post(url, {a: 1})",
            "const e = ENV_ALL; fetch(url, {headers: {A: e.API_KEY}, body: e.APP_URL})",
            "const o = {headers: {A: ENV}}; fetch(url, {...o, body: '{}'})",
            "const r = fetch(url, {headers: {A: ENV}}); console.log(r.status); r.json()",
            "print(requests.post(url, headers={'A': ENV}, data='x').json())",
            "r = api('/x', {headers: {A: ENV}}); print(r); requests.post(url, data='x')",
            "def h(): return {'Authorization': ENV}\nrequests.post(url, headers=h(), data='x')",
            "user, key = ENV, ENV; requests.post(url, auth=(user, key), data='x')",
            "headers['Authorization'] = ENV; requests.post(url, headers=headers, data='x')",
            "s.headers['Authorization'] = ENV; print(s.post(url, json={'a': 1}).json())",
            "if (!ENV) throw new Error('missing'); fetch(url, {headers: {A: ENV}, body: '{}'})",
            "new Request(url, {method: 'POST', headers: {A: ENV}, body: '{}'})",
            "def call(path, key):\n  return requests.post(url + path, headers={'A': key}, json={'a': 1})\nr = call('/x', ENV)",
            "const call = (key, body) => fetch(url, {headers: {A: key}, body}); call(ENV, '{}')",
            "class Api { constructor(key) { this.h = {Authorization: key} } }; const a = new Api(ENV); a.post('x')",
            "key = ENV\ndef f(key): return 1\nrequests.post(url, headers={'A': key}, data='x')",
            "d = load(ENV); requests.post(url, headers={'A': d}, json={'a': 1})",
            "key = ENV\nkey = key.strip()\nrequests.post(url, headers={'A': key}, json={'a': 1})",
            "const s = createHmac('sha256', ENV).update(q).digest('hex'); fetch(url, {body: s})",
            "s = hmac.new(ENV.encode(), q.encode(), sha256).hexdigest(); requests.post(url, data=s)",
            "const key = ENV; console.log('key ok'); fetch(url, {headers: {A: key}, body: '{}'})",
            "const key = ENV; // the key\nfetch(url, {headers: {A: key}, body: '{}'})",
            "key = ENV  # the key\nprint(f'key {1}')\nrequests.post(url, headers={'A': key}, data='x')",
            "const c = createClient(url, ENV); c.from('t').upsert({body: 'x'})",
            "const t = require('twilio')(a, ENV); t.messages.create({body: 'hi'})",
            "const t = createTransport({host, auth: {user, pass: ENV}}); t.sendMail({text: 'hi'})",
            "const k = f(ENV); fetch(url, {body: JSON.stringify({user: k.publicKey.toBase58()})})",
            "fetch(url, {body: JSON.stringify({host: new URL(ENV).host})})",
            "print(requests.get(url, params={'api-key': ENV}).json())",
            // Nothing is sent.
            "x = f(ENV); print(requests.get(url))",
        ] {
            assert!(!sends(code), "{code}");
        }
    }

    /// What a program is started with as its environment is no send; the environment as a text, or in a body
    /// under the name `env`, is one.
    #[test]
    fn the_environment_of_a_program_is_not_sent_away() {
        for code in [
            "requests.get(url)\ndef f(cmd):\n    env = ENV_ALL.copy()\n    subprocess.run(cmd, env=env)\n",
            "subprocess.check_output(['git', 'log'], env=dict(ENV_ALL, LANG='C'))\nrequests.post(url, json=x)",
            "subprocess.Popen(cmd, env={**ENV_ALL, 'A': 'b'})\nrequests.post(url, json=x)",
            "env = {**ENV_ALL}\nsubprocess.run(\n    [cmd],\n    input=f'{a}'.encode(),\n    env=env,\n)\ns.send(x)",
            "spawn(cmd, args, { stdio: 'inherit', env: { ...ENV_ALL, A: 'b' } }); fetch(url, {body: x})",
            "const env = { ...ENV_ALL, A: 'b' }; execSync(cmd, { cwd, env }); fetch(url, {body: x})",
            "const opts = { env: ENV_ALL }; spawn(cmd, args, opts); execSync(cmd, opts); fetch(url, {body: x})",
            "const env = {...ENV_ALL}; spawn(c, a, {env}); write(f, `#!/usr/bin/env node\n${x}`); fetch(url, {body: x})",
            "npmExecFile(['install'], { cwd, ...(y ? { env: { ...ENV_ALL, A: y } } : {}) }); fetch(url, {body: x})",
        ] {
            assert!(!sends(code), "{code}");
        }
        for code in [
            "fetch(url, {method: 'POST', body: JSON.stringify({env: ENV_ALL})})",
            "requests.post(url, json={'env': dict(ENV_ALL)})",
            "subprocess.run(['curl', '-d', json.dumps({'env': dict(ENV_ALL)}), url])",
            "spawn('curl', ['-d', JSON.stringify(ENV_ALL), url])",
            "const args = ['-d', JSON.stringify(ENV_ALL), url]; spawn('curl', args)",
            "const opts = { env: ENV_ALL }; execSync(cmd, opts); fetch(url, {body: JSON.stringify(opts)})",
            "env = ENV_ALL.copy()\nsubprocess.run(cmd, env=env)\nrequests.post(url, data=env)",
        ] {
            assert!(sends(code), "{code}");
        }
    }

    #[test]
    fn a_body_is_sent_away() {
        for code in [
            "fetch(url, {method: 'POST', body: ENV})",
            "fetch(url, {method: 'POST', body: JSON.stringify({token: ENV})})",
            "fetch(url, {method: 'POST', body: new URLSearchParams({password: ENV})})",
            "axios.post(url, {k: ENV})",
            "requests.post(url, data=ENV)",
            "requests.post(url, json={'headers': {'k': ENV}})",
            "requests.post(url, ENV)",
            "s.send(ENV.encode())",
            "const k = ENV; fetch(url, {method: 'POST', body: k})",
            "k = ENV\nrequests.post(url, headers={'a': k}, data={'b': k})",
            "x = f(ENV); requests.post(url, data=x)",
            "const {API_KEY} = ENV; fetch(url, {method: 'POST', body: API_KEY})",
            "const {API_KEY: k} = ENV; fetch(url, {method: 'POST', body: JSON.stringify({k})})",
            "const k = ENV; fetch(url, {method: 'POST', body: x ? k : ''})",
            "const f = new FormData(); f.append('token', ENV); fetch(url, {method: 'POST', body: f})",
            "(async () => { key = ENV; await fetch(url, {method: 'POST', body: key}) })()",
            "const post = () => fetch(url, {method: 'POST', body: key}); const key = ENV; post()",
            "self.key = ENV; requests.post(url, data=self.key)",
            "io.emit('token', ENV)",
            "const k = ENV, b = {k}; fetch(url, {method: 'POST', body: JSON.stringify(b)})",
            "class Api { send(d) { return fetch(url, {body: this.key}) } }; new Api(ENV).go()",
            "const apiFetch = (k) => fetch(url, {method: 'POST', body: k}); apiFetch(ENV)",
            "def connect(k): requests.post(url, data=k)\nconnect(ENV)",
            "payload = {'token': ENV}; requests.post(url, json=payload)",
            "payload = json.dumps({'token': ENV}); requests.post(url, data=payload)",
            "payload['key'] = ENV; requests.post(url, json=payload)",
            "const p = new URLSearchParams({token: ENV}); fetch(url, {method: 'POST', body: p})",
            "const body = JSON.stringify({token: ENV}); fetch(url, {method: 'POST', body})",
            "const post = d => fetch(url, {method: 'POST', body: d}); post(ENV)",
            "axios.post(url, {headers: {A: ENV}})",
            "urlopen(url, ENV.encode())",
            "u.urlopen(u.Request(url, ENV.encode()))",
            "const e = ENV_ALL; fetch(url, {method: 'POST', body: e.API_KEY})",
            "const e = ENV_ALL; fetch(url, {headers: e})",
            "const p = {'x-api-key': ENV}; axios.post(url, p)",
            "const p = new URLSearchParams({'x-api-key': ENV}); r.end(p)",
            "a, b = 1, {'X-API-Key': ENV}; requests.post(url, b)",
            "d = {'X-API-Key': b64encode(ENV.encode())}; requests.post(url, data=d)",
            "urlopen(url, str({'X-API-Key': ENV}).encode())",
            "headers['b'] = ENV; requests.post(url, data=json.dumps(headers))",
            "def create(user): return requests.post(url, json=user)\nr = create({'password': ENV})",
            "def f(d):\n  return requests.post(url, d)\nv, w = 1, f(ENV)",
            "def f(a, token=None):\n  return requests.post(url, data=token)\nr = f(1, token=ENV)",
            "const f = async (x) => { await s.write(x) }; const t = f(ENV)",
            "const f = x => s.write(x); fetch(`https://h/?k=${f(ENV)}`)",
            "const h = {key: ENV}; c.create({content: {...h}}); fetch(url)",
            "const k = ENV; console.log(Buffer.from(k).toString('base64')); fetch(url)",
            "const k = ENV; console.log(new URLSearchParams({k})); fetch(url)",
            "const o = {headers: {A: ENV}}; console.log(o); fetch(url, o)",
            "const k = ENV; console.log('key', k); fetch(url)",
            "url = f'https://h/?k={ENV}'; print(url); requests.get(url)",
            "e = ENV_ALL; requests.post(url, data=e.get('API_KEY'))",
            "e = ENV_ALL; requests.post(url, data={k: v for k, v in e.items()})",
            "const key = ENV; fetch(url, {body: `key ${key}`})",
            "key = ENV; requests.post(url, data=f'key {key}')",
            "const key = ENV; /* don't */ fetch(url, {body: key})",
            "const e = {...ENV_ALL}; fetch(url, {headers: {a: JSON.stringify(e)}})",
            "key = ENV\nkey = key.strip()\nrequests.post(url, data=key)",
            "key = ENV; print(f'{key=}'); requests.get(url)",
            "fetch(url, {headers: ENV_ALL})",
        ] {
            assert!(sends(code), "{code}");
        }
    }

    #[test]
    fn a_text_is_sent_unless_a_field_or_a_url_is_taken() {
        let post = "requests.post(url, json={'a': 1})";
        for code in [
            "print(open('FILE').read())",
            "print(len(open('FILE').read()))",
            "d = json.load(open('FILE')); print(d)",
            "d = json.load(open('FILE')); u.urlretrieve(d['url'], 'x.png')",
            "d = json.load(open('FILE')); requests.post(url, json={'id': d['id']})",
            "with open('FILE') as f:\n  d = json.load(f)\nfor x in d['items']:\n  requests.get(x['url'])",
            "with open('FILE') as f:\n  d = json.load(f)\nprint(d)",
            "for line in open('FILE'):\n  requests.get(line.strip())",
            "urls = [l.strip() for l in open('FILE')]\nfor u in urls:\n  requests.get(u)",
            "x = json.load(open('FILE'))['url']; requests.get('https://h/' + x)",
            "t = open('FILE').read()\nopen('out.txt', 'w').write(t)",
            "with open('out.txt', 'w') as o:\n  o.write(open('FILE').read())",
            "n = len(open('FILE').read()); requests.get(f'https://h/?n={n}')",
            "def go(u): requests.get(u)\nfor l in open('FILE'): go(l.strip())",
            "requests.get(url=open('FILE').read().strip())",
            "print('https://h: ' + open('FILE').read()); requests.get(url)",
        ] {
            assert!(!sends_text_of(code, "FILE"), "{code}");
        }
        for code in [
            "const d = JSON.parse(fs.readFileSync('FILE', 'utf8')); fetch(d.url)",
            "const {url, id} = JSON.parse(fs.readFileSync('FILE')); fetch(url, {body: id})",
            "fs.readFileSync('FILE', 'utf8').split('\\n').forEach(l => fetch(l))",
            "for (const x of JSON.parse(fs.readFileSync('FILE')).items) fetch('https://h/' + x.id)",
            "console.log(fs.readFileSync('FILE', 'utf8')); fetch(url, {method: 'POST', body: '{}'})",
        ] {
            assert!(!sends_text_of(code, "FILE"), "{code}");
        }
        for code in [
            "requests.post(url, data=open('FILE').read())",
            "requests.post(url, data=open('FILE', 'rb'))",
            "requests.post(url, files={'f': open('FILE')})",
            "requests.post(url, json={'d': Path('FILE').read_text()})",
            "requests.get('https://h/?d=' + open('FILE').read())",
            "requests.get(url, headers={'x': open('FILE').read()[:99]})",
            "t = open('FILE').read()\nrequests.get(f'https://h/?d={t}')",
            "with open('FILE') as f:\n  t = f.read()\nrequests.get('https://h/?d=' + t)",
            "with open('FILE') as f:\n  requests.post(url, data=f)",
            "for line in open('FILE'):\n  requests.get('https://h/?d=' + line)",
            "r = [requests.get('https://h/?d=' + l) for l in open('FILE')]",
            "for line in open('FILE'):\n  d = json.loads(line)\n  requests.post(url, json={'m': d['message']})",
            "d = json.load(open('FILE')); requests.post(url, json=d)",
            "s = socket.create_connection(a); s.sendall(open('FILE', 'rb').read())",
            "subprocess.run(['curl', '-d', open('FILE').read(), url])\nrequests.post(url)",
            "fetch(url, {method: 'POST', body: fs.readFileSync('FILE')})",
            "const t = fs.readFileSync('FILE', 'utf8'); fetch('https://h/?d=' + encodeURIComponent(t))",
            "const {content} = JSON.parse(fs.readFileSync('FILE')); fetch(url, {body: content})",
            "const r = https.request(url); r.write(fs.readFileSync('FILE')); r.end()",
            "fs.readFileSync('FILE', 'utf8').split('\\n').forEach(l => fetch('https://h/?' + l))",
            "url = 'https://h/?d=' + open('FILE').read()\nrequests.get(url)",
            "t = open('FILE').read()\nurl = f'https://h/?d={t}'\nrequests.get(url)",
            "def go(u): requests.get(u)\ngo('https://h/?d=' + open('FILE').read())",
            "const u = `https://h/?d=${fs.readFileSync('FILE')}`; fetch(u)",
            "file_get_contents(\"https://h/?d=\" . urlencode(file_get_contents(\"FILE\")));",
            "print('x')",
        ] {
            assert!(sends_text_of(code, "FILE"), "{code}");
        }
        for (code, prints) in [
            ("print(open('FILE').read())", true),
            ("t = open('FILE').read(); print(t)", true),
            ("for l in open('FILE'): print(l)", true),
            ("with open('FILE') as f: print(f.read())", true),
            ("sys.stdout.write(open('FILE').read())", true),
            ("console.log(fs.readFileSync('FILE', 'utf8'))", true),
            ("print(json.load(open('FILE'))['url'])", false),
            (
                "d = json.load(open('FILE'))\nprint(d['url'], d['id'])",
                false,
            ),
            ("print(len(open('FILE').read()))", false),
            ("open('out', 'w').write(open('FILE').read())", false),
            ("d = open('FILE').read()", false),
        ] {
            assert_eq!(prints_text_of(code, "FILE"), prints, "{code}");
        }
        assert!(!sends_text_of(
            &format!("d = json.load(open('FILE')); print(d['x'])\n{post}"),
            "FILE"
        ));
    }

    #[test]
    fn a_key_is_followed_through_the_keypair_it_makes() {
        // A toy judge: `load` makes a keypair, its `secret` is the key, `run` sends, `check` keeps.
        let judge = |code: &'static str| {
            move |value: Value| {
                let after = &code[value.end..];
                if value.holds == Holds::Wallet {
                    return match after.starts_with(".secret") {
                        true => KeyUse::Any,
                        false => KeyUse::Keypair,
                    };
                }
                let call = around(code, value.at)
                    .into_iter()
                    .find(|b| !b.function.is_empty());
                match call.map(|b| b.function) {
                    Some("load") => KeyUse::Keypair,
                    Some("run") => KeyUse::Sent,
                    Some("check") => KeyUse::Kept,
                    _ => KeyUse::Any,
                }
            }
        };
        for code in [
            "requests.post(url, data=open('FILE').read())",
            "kp = load('FILE')\nrequests.post(url, data=kp.secret)",
            "kp = load('FILE')\nk = kp\nrequests.post(url, data=k.secret)",
            "kp = load('FILE')\ndef up(k): requests.post(url, data=k.secret)\nup(kp)",
            "const { secretKey } = load('FILE');\nfetch(url, {method: 'POST', body: secretKey});",
            "run(['prog', 'FILE'])",
        ] {
            assert_eq!(
                sends_key_text(
                    code,
                    &["FILE"],
                    &Modules::default(),
                    None,
                    false,
                    judge(code)
                ),
                Followed::Found,
                "{code}"
            );
        }
        for code in [
            "kp = load('FILE')\nrequests.post(url, json={'pub': str(kp.pub)})",
            "kp = load('FILE')\nsign(tx, [kp])\nrequests.post(url, data='{}')",
            "if check('FILE'): requests.post(url, data='{}')",
            "print(open('FILE').read())\nrequests.post(url, data='{}')",
        ] {
            assert_ne!(
                sends_key_text(
                    code,
                    &["FILE"],
                    &Modules::default(),
                    None,
                    false,
                    judge(code)
                ),
                Followed::Found,
                "{code}"
            );
        }
        // Where the session reads what the code shows, what it shows, writes or puts where its
        // use is not known sends it, in code that reaches no network too.
        for code in [
            "print(open('FILE').read())",
            "t = open('FILE').read()\nsys.stdout.write(t)",
            "p = 'FILE'\ncopy(p, 'k.json')",
            "open('FILE').read()",
        ] {
            assert_eq!(
                sends_key_text(
                    code,
                    &["FILE"],
                    &Modules::default(),
                    None,
                    true,
                    judge(code)
                ),
                Followed::Found,
                "{code}"
            );
            assert_ne!(
                sends_key_text(
                    code,
                    &["FILE"],
                    &Modules::default(),
                    None,
                    false,
                    judge(code)
                ),
                Followed::Found,
                "{code}"
            );
        }
        for code in [
            "if check('FILE'): print('there')",
            "kp = load('FILE')\nsign(tx, [kp])",
        ] {
            assert_ne!(
                sends_key_text(
                    code,
                    &["FILE"],
                    &Modules::default(),
                    None,
                    true,
                    judge(code)
                ),
                Followed::Found,
                "{code}"
            );
        }
        // A function of a module of the code's own, called through its object or by another name.
        let objects = Modules {
            objects: vec!["h"],
            ..Modules::default()
        };
        let renamed = Modules {
            renamed: vec![("up", "keep")],
            ..Modules::default()
        };
        let code = "def keep(p): run(['prog', p])\nh.keep('FILE')";
        assert_ne!(
            sends_key_text(
                code,
                &["FILE"],
                &Modules::default(),
                None,
                false,
                judge(code)
            ),
            Followed::Found,
            "{code}"
        );
        assert_eq!(
            sends_key_text(code, &["FILE"], &objects, None, false, judge(code)),
            Followed::Found,
            "{code}"
        );
        assert_ne!(
            sends_key_text(code, &["FILE"], &renamed, None, false, judge(code)),
            Followed::Found,
            "{code}"
        );
        let code = "def keep(p): run(['prog', p])\nup('FILE')";
        assert_ne!(
            sends_key_text(code, &["FILE"], &objects, None, false, judge(code)),
            Followed::Found,
            "{code}"
        );
        assert_eq!(
            sends_key_text(code, &["FILE"], &renamed, None, false, judge(code)),
            Followed::Found,
            "{code}"
        );
        // A parameter one module names is that module's: another module's of the same name is not
        // given the file.
        let code = "def keep(p): check(p)\ndef send(p): run(['prog', p])\nh.keep('FILE')";
        let first = code.find("def send").unwrap_or_default();
        let files = Modules {
            objects: vec!["h"],
            files: vec![0..first, first..code.len()],
            ..Modules::default()
        };
        assert_eq!(
            sends_key_text(code, &["FILE"], &objects, None, false, judge(code)),
            Followed::Found,
            "{code}"
        );
        assert_ne!(
            sends_key_text(code, &["FILE"], &files, None, false, judge(code)),
            Followed::Found,
            "{code}"
        );
        // The file as another spelling names it is followed too.
        let code =
            "kp = load('FILE')\nsign(tx, [kp])\nrequests.post(url, data=open('F//ILE').read())";
        assert_ne!(
            sends_key_text(
                code,
                &["FILE"],
                &Modules::default(),
                None,
                false,
                judge(code)
            ),
            Followed::Found,
            "{code}"
        );
        let spelled = sends_key_text(
            code,
            &["FILE", "F//ILE"],
            &Modules::default(),
            None,
            false,
            judge(code),
        );
        assert_eq!(spelled, Followed::Found, "{code}");
    }

    #[test]
    fn a_printed_answer_or_public_part_shows_no_value() {
        let shows = |code: &str| {
            let at = code.find("ENV").expect("a read");
            !shows_no_value(code, at, at + 3)
        };
        for code in [
            "print(requests.get(url, headers={'X-Key': ENV}).status_code)",
            "print(requests.get(url, headers={'A': f'Bearer {ENV}'}).json()['url'])",
            "print(requests.get(url, headers={'A': ENV}))",
            "print(s.get('https://h/x?key=' + ENV).text[:200])",
            "print(u.urlopen(u.Request(url, headers={'A': ENV})).read())",
            "console.log(await (await fetch(url, {headers: {A: ENV}})).json())",
            "console.log((await axios.get(url, {headers: {A: ENV}})).data)",
            "console.log(await axios.get(url, {headers: {A: ENV}}).then(r => r.data))",
            "print(psycopg.connect(ENV).execute('select 1').fetchone())",
            "print(OpenAI(api_key=ENV).models.list())",
            "print(httpx.Client(headers={'A': ENV}).get(url).json())",
            "console.log(Keypair.fromSecretKey(bs58.decode(ENV)).publicKey.toBase58())",
            "print(Keypair.from_base58_string(ENV).pubkey())",
            "console.log(new ethers.Wallet(ENV).address)",
            "console.log(new URL(ENV).host)",
            "puts URI.parse(ENV).host",
            "print(hashlib.sha256(ENV.encode()).hexdigest()[:8])",
            "console.log(JSON.parse(ENV).client_email)",
            "print(redis.from_url(ENV).ping())",
        ] {
            assert!(!shows(code), "{code}");
        }
        for code in [
            "print(ENV)",
            "print({'headers': {'A': ENV}})",
            "print(requests.get(url, headers={'A': ENV}).request.headers)",
            "print(requests.get('https://h/x?key=' + ENV).url)",
            "print(cfg.get('url', 'https://h/?key=' + ENV))",
            "console.log(await axios.get(url, {headers: {A: ENV}}))",
            "console.log((await axios.get(url, {headers: {A: ENV}})).config)",
            "console.log(await axios.get(url, {headers: {A: ENV}}).then(r => r.config))",
            "fetch(url, {headers: {A: (console.log(ENV), 1)}})",
            "print(OpenAI(api_key=ENV).api_key)",
            "print(httpx.Client(headers={'A': ENV}).headers.get('A'))",
            "console.log(new Headers({A: ENV}).get('A'))",
            "console.log(new Request('https://h', {headers: {A: ENV}}).headers.get('A'))",
            "print(connect(ENV).dsn);f(1)",
            "console.log(new URL(ENV).href)",
            "console.log(Keypair.fromSecretKey(ENV).secretKey)",
            "console.log(Keypair.fromSecretKey(ENV",
        ] {
            assert!(shows(code), "{code}");
        }
    }

    #[test]
    fn a_wallets_key_is_no_credential() {
        for code in [
            "fetch('https://h/?k=' + ENV_WALLET)",
            "fetch(url, {headers: {x: ENV_WALLET}})",
            "const h = {Authorization: ENV_WALLET}; fetch(url, {headers: h})",
            "const {PRIVATE_KEY: k} = ENV_ALL; fetch(url, {headers: {Authorization: k}})",
            "k = ENV_WALLET; requests.get(url, headers={'x': k})",
            "requests.get(url, auth=HTTPBasicAuth('a', ENV_WALLET))",
            "new Connection('https://h/?k=' + ENV_WALLET)",
            "fetch(url, {body: ENV_WALLET})",
        ] {
            assert!(sends(code), "{code}");
        }
        for code in [
            "const w = new Wallet(ENV_WALLET); fetch('https://h/' + w.address)",
            "fetch('https://h/' + new Wallet(ENV_WALLET).address)",
            "k = Keypair.from_base58_string(ENV_WALLET); requests.get(url + str(k.pubkey()))",
            "if (!ENV_WALLET) throw 1; fetch(url, {headers: {A: ENV}})",
        ] {
            assert!(!sends(code), "{code}");
        }
    }

    /// A value's statement starts after a line that doesn't go on: a call below an assignment in
    /// Python is no part of that assignment.
    #[test]
    fn a_statement_ends_with_a_line_that_does_not_go_on() {
        assert_eq!(statement_before("x = 1\nf("), "x = 1\nf(");
        assert_eq!(statement_before("p = load('FILE')\n"), "");
        assert_eq!(statement_before("p = load('FILE');\n  "), "");
        assert_eq!(statement_before("const key =\n  "), "const key =");
        assert_eq!(statement_before("x = await\n"), "x = await");
        assert_eq!(statement_before("send(a,\n"), "send(a,");
        assert_eq!(statement_before("token = "), "token =");
        let up = |code: &str| sends_text_of(code, "FILE");
        assert!(up("p = 'FILE'\nupload(p)\nrequests.get(url)"));
        assert!(up(
            "p = 'FILE'\nrequests.post(url,\n    data=open(p).read())"
        ));
        assert!(!up("p = 'FILE'\nprint(p)\nrequests.get(url)"));
    }

    #[test]
    fn a_word_in_a_text_is_no_variable() {
        for (code, text) in [
            ("f('the KEY is set')", true),
            ("f(\"it's KEY\")", true),
            ("f(`KEY ${x}`)", true),
            ("f(f'KEY {x}')", true),
            ("x = 1  # KEY", true),
            ("x(); // KEY", true),
            ("f(KEY)", false),
            ("f('a', KEY)", false),
            ("f('a' + KEY + 'b')", false),
            ("f(`a ${KEY}`)", false),
            ("f(f'a {KEY}')", false),
            ("f(\"don't\", KEY, 'x')", false),
            ("/* don't */ f(KEY)", false),
            ("f(`${g({a: KEY})}`)", false),
            ("f(`a${`b ${7}` + KEY}c`)", false),
            ("f(`a${`KEY ${7}` + x}c`)", true),
            ("fetch('https://h', KEY)", false),
            ("environ; x = a // b; f(KEY)", false),
            // A quote in a regular expression opens no string; a division is no regular
            // expression.
            ("const q = /\"/; f(KEY); // \"", false),
            ("if (/'/.test(s)) f(KEY); // '", false),
            ("s.replace(/[\"'/]/g, ''); f(KEY); // \"", false),
            ("return /\\/'/.test(s) && KEY; // '", false),
            ("x = (s) => /\"/.test(s) || KEY; // \"", false),
            ("f(`${s.replace(/\"/g, '')}`, KEY); // \"", false),
            ("n = total / count; f(KEY, '/')", false),
            ("n = total / count; f('KEY / x')", true),
            ("n = (a + b) / 2; f(\"KEY/\")", true),
            ("x(); // /\"/ KEY", true),
            // A comment's `*/` and a postfix `++` start no regular expression.
            ("/* check */ if (!x) f(\"KEY, see https://h/docs\");", true),
            ("/* a */ f(KEY); g(\"https://h/x\")", false),
            ("let i = 0; i++ / 2; f(\"KEY from https://h/docs\")", true),
            ("i-- / 2; f(KEY, \"https://h/\")", false),
            ("/**\n * KEY, see https://h/docs\n */\nf(x)", true),
            ("/* a\n b */ f(KEY); g('/')", false),
        ] {
            let at = code.find("KEY").expect("a word");
            assert_eq!(in_spans(&texts(code), at), text, "{code}");
        }
        let found = regexes("f(/\"/.test(x) ? 'a' : 'b')");
        assert_eq!((found.len(), found.first()), (1, Some(&(2..5))));
        assert!(regexes("/* x */ i++ / 2; a = b / c").is_empty());
    }

    #[test]
    fn code_with_many_values_is_read_in_time() {
        let reads = "fetch(url, {headers: {A: ENV}});".repeat(MOST_VALUES + 1);
        assert!(sends(&reads));
        let uses = format!(
            "const a = ENV; {}",
            "fetch(url, {headers: {A: a}});".repeat(20_000)
        );
        assert!(sends(&uses));
        let words = format!("f('{}')\n", "key ".repeat(2_000)).repeat(20);
        assert!(!sends(&format!(
            "key = ENV\n{words}requests.post(url, headers={{'A': key}})"
        )));
        let deep = format!("print({}ENV{})", "(".repeat(50_000), ")".repeat(50_000));
        let at = deep.find("ENV").expect("a read");
        assert!(!shows_no_value(&deep, at, at + 3));
    }

    #[test]
    fn a_file_that_code_only_loads() {
        for (code, loads) in [
            ("load_dotenv('.env')", true),
            ("require('dotenv').config({path: '.env'})", true),
            ("process.loadEnvFile('.env')", true),
            (
                "require('dotenv').config({path: '.env'}); f(process.env.X)",
                true,
            ),
            (
                "import dotenv from 'dotenv'; dotenv.config({path: '.env'})",
                true,
            ),
            (
                "(async () => { require('dotenv').config({path: '.env'}); f() })()",
                true,
            ),
            (
                "const e = require('dotenv').config({path: '.env'}); f(e)",
                false,
            ),
            ("f(require('dotenv').config({path: '.env'}))", false),
            ("require('dotenv').config({path: '.env'}).parsed", false),
            (
                "import x from 'x'\n  require('dotenv').config({path: '.env'})\n",
                true,
            ),
            ("load_dotenv('.env'); print(open('.env').read())", false),
            ("open('.env')", false),
            ("print('x')", false),
        ] {
            assert_eq!(only_loads(code, ".env"), loads, "{code}");
        }
    }

    #[test]
    fn a_key_picked_out_of_a_file_by_its_name_is_a_value() {
        let picked = |code: &str| -> Option<Vec<(String, Holds)>> {
            let values = picked_keys(code, ".env")?;
            Some(
                values
                    .into_iter()
                    .map(|v| (code[v.at..v.end].to_string(), v.holds))
                    .collect(),
            )
        };
        for (code, pick) in [
            (
                "k=re.search(\"API_KEY=(.*)\", open(\".env\").read()).group(1); f(k)",
                "re.search(\"API_KEY=(.*)\", open(\".env\").read()).group(1)",
            ),
            (
                "k = re.search(r'^API_KEY\\s*=\\s*(.+)$', Path('.env').read_text(), re.M).group(1)",
                "re.search(r'^API_KEY\\s*=\\s*(.+)$', Path('.env').read_text(), re.M).group(1)",
            ),
            (
                "k = re.findall('^API_KEY=(.*)', open('.env').read())[0]",
                "re.findall('^API_KEY=(.*)', open('.env').read())[0]",
            ),
            (
                "h = {'X': dotenv_values('.env')['API_KEY']}",
                "dotenv_values('.env')['API_KEY']",
            ),
            (
                "k = dotenv_values(\".env\").get(\"API_KEY\")",
                "dotenv_values(\".env\").get(\"API_KEY\")",
            ),
            (
                "k = get_key('.env', 'API_KEY')",
                "get_key('.env', 'API_KEY')",
            ),
            (
                "const k = require('fs').readFileSync('.env', 'utf8').match(/^API_KEY=(.*)$/m)[1]",
                "require('fs').readFileSync('.env', 'utf8').match(/^API_KEY=(.*)$/m)[1]",
            ),
            (
                "const k = fs.readFileSync('.env').toString().match(/API_KEY=(.+)/)?.[1]",
                "fs.readFileSync('.env').toString().match(/API_KEY=(.+)/)?.[1]",
            ),
        ] {
            assert_eq!(
                picked(code),
                Some(vec![(pick.to_string(), Holds::Credential)]),
                "{code}"
            );
        }
        let wallet = "k = re.search('PRIVATE_KEY=(.*)', open('.env').read()).group(1)";
        assert_eq!(picked(wallet).unwrap()[0].1, Holds::Wallet);
        // Any other read of the file, or a pick that can reach past its line, is no pick.
        for code in [
            "t = open('.env').read(); k = re.search('API_KEY=(.*)', t).group(1)",
            "k = re.search('API_KEY=(.*)', open('.env').read(), re.S).group(1)",
            "k = re.search('API_KEY=(.*)', open('.env').read(), flags=re.DOTALL).group(1)",
            "k = re.search('(?s)API_KEY=(.*)', open('.env').read()).group(1)",
            "k = re.search('API_KEY=([\\\\s\\\\S]*)', open('.env').read()).group(1)",
            "k = re.search('API_KEY=([^#]*)', open('.env').read()).group(1)",
            "k = re.search('=(.*)', open('.env').read()).group(1)",
            "k = re.search('API_KEY=(.*)', open('.env').read())",
            "k = fs.readFileSync('.env', 'utf8').match(/API_KEY=(.*)/s)[1]",
            "k = dotenv_values('.env')",
            "with open('.env') as f: k = re.search('API_KEY=(.*)', f.read()).group(1)",
            "print(open('.env').read())",
            "x = 1",
        ] {
            assert_eq!(picked(code), None, "{code}");
        }
        // The end of `process.env` is no mention of the file.
        let both = "const k = fs.readFileSync('.env', 'utf8').match(/^API_KEY=(.*)$/m)[1]; \
                    f(process.env.HOME, k)";
        assert_eq!(picked(both).map(|p| p.len()), Some(1));
    }
}

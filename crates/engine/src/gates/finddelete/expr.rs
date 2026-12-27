//! find's expression, read and evaluated. Its operators in find's order, tightest first: `( … )`,
//! `!`/`-not`, `-a`/`-and` or none, `-o`/`-or` and GNU's `,`. Each test, action and option takes
//! the words GNU, BSD, BusyBox and bfs find give it. An expression is evaluated for one file at a
//! time ([`Node::eval`]): which actions may run on it, each test true, false or either ([`Tri`]).

use crate::context::shell::{self, Word};

/// Programs that delete what a finder hands them.
pub(super) const DELETERS: &[&str] = &["rm", "grm", "unlink", "rmdir", "shred", "srm", "trash"];

/// Programs that change what they are handed other than by deleting it: move it away, copy onto
/// it ([`copies_onto`]), cut it short.
const CHANGERS: &[&str] = &["mv", "gmv", "cp", "gcp", "truncate"];

/// Interpreters running code that may change what they are handed; no reader of the hook's reads
/// that code.
const INTERPRETERS: &[&str] = &["perl", "python", "python3", "ruby", "node"];

/// Shells, whose `-c` code the hook reads as a script ([`shell_changes`]).
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// Most wrappers and shells a program is read behind; deeper counts at its worst.
const MAX_HOPS: usize = 4;

/// Programs that only show a file's name or how it is, not what it holds.
pub(super) const LISTERS: &[&str] = &[
    "ls", "stat", "du", "echo", "printf", "basename", "dirname", "realpath", "readlink", "test",
    "[", "true", ":",
];

/// Programs a finder runs as a test of its own (`-exec grep -q x {} \; -delete`), as the delete
/// guard reads them.
const TESTERS: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "test", "[", "sh", "bash", "zsh", "cmp", "diff", "git", "awk",
    "jq", "perl", "python", "python3",
];

/// Wrappers a finder may run a program through (`-exec sudo rm {} +`).
const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    "command",
    "builtin",
    "exec",
    "env",
    "nice",
    "nohup",
    "xargs",
    "busybox",
    "toybox",
    "time",
    "timeout",
    "ionice",
    "stdbuf",
    "chrt",
    "taskset",
    "setsid",
    "unbuffer",
    "caffeinate",
];

/// Deepest the reader goes into parentheses and negations; past it the expression is taken at its
/// worst.
const MAX_NESTING: usize = 64;

/// Most words of an expression the reader reads; past them it is taken at its worst.
const MAX_WORDS: usize = 4096;

/// Options and flags with no value, always true.
const OPTIONS: &[&str] = &[
    "-daystart",
    "-ignore_readdir_race",
    "-noignore_readdir_race",
    "-mount",
    "-xdev",
    "-noleaf",
    "-warn",
    "-nowarn",
    "-help",
    "--help",
    "-version",
    "--version",
    "-color",
    "-nocolor",
    "-unique",
    "-noerror",
    "-status",
    "-nohidden",
];

/// Tests with no value, of how a file is: true or false by what the hook does not look at.
const STATE_TESTS: &[&str] = &[
    "-executable",
    "-readable",
    "-writable",
    "-nogroup",
    "-nouser",
    "-sparse",
    "-acl",
    "-capable",
    "-hidden",
    "-xattr",
];

/// Tests with a value the hook does not judge: a file's times, owner or flags.
const VALUE_TESTS: &[&str] = &[
    "-amin",
    "-anewer",
    "-atime",
    "-cmin",
    "-cnewer",
    "-context",
    "-ctime",
    "-fstype",
    "-gid",
    "-group",
    "-mmin",
    "-mnewer",
    "-mtime",
    "-newer",
    "-uid",
    "-used",
    "-user",
    "-Bmin",
    "-Bnewer",
    "-Btime",
    "-Bsince",
    "-asince",
    "-csince",
    "-msince",
    "-since",
    "-flags",
    "-xattrname",
];

/// What a test says of one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tri {
    Yes,
    No,
    /// Either: what the hook cannot know.
    Maybe,
}

impl Tri {
    pub(super) fn of(value: bool) -> Tri {
        match value {
            true => Tri::Yes,
            false => Tri::No,
        }
    }

    pub(super) fn and(self, other: Tri) -> Tri {
        match (self, other) {
            (Tri::No, _) | (_, Tri::No) => Tri::No,
            (Tri::Yes, Tri::Yes) => Tri::Yes,
            _ => Tri::Maybe,
        }
    }

    pub(super) fn or(self, other: Tri) -> Tri {
        match (self, other) {
            (Tri::Yes, _) | (_, Tri::Yes) => Tri::Yes,
            (Tri::No, Tri::No) => Tri::No,
            _ => Tri::Maybe,
        }
    }
}

/// One test of an expression, with its value as written. `id` numbers the values of a command's
/// tests, which a guard reads in its own scope once.
#[derive(Debug, Clone)]
pub(super) struct Test {
    pub(super) kind: Kind,
    pub(super) value: Option<(usize, Word)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// `-name`, `-iname` (`fold`): the name, as `fnmatch(3)`.
    Name { fold: bool },
    /// `-path`, `-wholename` and their `-i` forms: the path as the finder prints it.
    Path { fold: bool },
    /// `-regex`, `-iregex`.
    Regex,
    /// `-lname`, `-ilname`: where a link points.
    Lname,
    /// `-type`, `-xtype` (`x`): the letters, a list with commas.
    Type { x: bool },
    /// `-empty`.
    Empty,
    /// `-size` ([`size_is`]). It, `-perm`, `-inum`, `-samefile` and `-links` can pick out one file
    /// as a name does, so they are judged on disk.
    Size,
    /// `-perm` ([`perm_is`]).
    Perm,
    /// `-inum` ([`count_is`]).
    Inum,
    /// `-samefile`: the file its value names.
    SameFile,
    /// `-links` ([`count_is`]).
    Links,
    /// Any other test: a file's times, owner or flags, or one the reader does not know.
    Other,
    /// What fd's pattern and options select ([`super::fd::Select`]).
    Fd(Box<super::fd::Select>),
}

/// An action, what it does to the file it runs on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Act {
    /// `-delete` (bfs's `-rm`): removes a file, or a folder once it is empty.
    Delete,
    /// A program run on what it finds (`-exec`, `-execdir`, `-ok`, `-okdir`; fd's `-x`, `-X`).
    Run(Run),
    /// Prints the name (`-print`, `-print0`, `-printf`, `-ls`, bfs's `-printx`).
    Print,
    /// `-prune`.
    Prune,
    /// Anything else (`-quit`, `-fprint…`, bfs's `-exit` and `-limit`).
    Other,
}

/// What a program a finder runs does with what it is handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Run {
    /// It deletes or changes it ([`changes`]): a deleter ([`DELETERS`]), `mv`, `truncate`, `cp`
    /// onto it, an interpreter ([`INTERPRETERS`]), a finder that deletes, or a shell whose code
    /// does one of these or writes through a redirect; behind a wrapper too. One the hook cannot
    /// name may.
    pub(super) deletes: bool,
    /// What it takes of a folder it is handed, when it deletes.
    pub(super) takes: Takes,
    /// It takes away what it is handed ([`takes_away`]): not a program that may only change it, as
    /// an interpreter or a `cp` may.
    pub(super) away: Away,
    /// It reads or changes it, not only shows it ([`LISTERS`]).
    pub(super) reads: bool,
    /// It tests it and changes nothing (`grep -q`, `test`): the delete guard's narrowing.
    pub(super) tests: bool,
    /// It is one of [`TESTERS`] and takes nothing away, whatever else it may change: what it returns
    /// narrows what the finder does next.
    pub(super) asks: bool,
    /// Runs once a file and returns the program's status (`;`); else true (`+`).
    pub(super) each: bool,
    /// The program and its words as written, `{}` where the finder puts what it finds.
    pub(super) words: Vec<Word>,
}

impl Run {
    /// The program `run` names and its arguments, up to the `;` or `+`.
    pub(super) fn of(run: &[Word], each: bool) -> Run {
        let words: Vec<&Word> = run.iter().skip_while(|w| assignment(w)).collect();
        let (deletes, takes) = changes(&words, 0);
        let away = takes_away(&words, 0);
        let tests = words
            .first()
            .is_some_and(|w| TESTERS.contains(&shell::base_name(&w.text).as_str()));
        Run {
            deletes,
            takes,
            away,
            reads: run
                .first()
                .is_some_and(|w| !LISTERS.contains(&shell::base_name(&w.text).as_str())),
            tests: tests && !deletes,
            asks: tests && away == Away::default(),
            each,
            words: run.to_vec(),
        }
    }

    /// What an `rm` deletes below each thing it is handed, each spelled out ([`super::Finder::deletes_below`]).
    pub(super) fn deletes_below(&self) -> Option<Vec<String>> {
        let mut words = self.words.iter().skip_while(|w| assignment(w));
        let program = shell::base_name(&words.next()?.text);
        if !matches!(program.as_str(), "rm" | "grm" | "srm") {
            return None;
        }
        let below = |word: &Word| {
            let rest = word.text.strip_prefix("{}/")?.trim_end_matches('/');
            let plain = |part: &str| {
                let open = part.contains(['{', '$', '`', '*', '?', '[']);
                !open && !matches!(part, "" | "." | "..")
            };
            rest.split('/').all(plain).then(|| rest.to_string())
        };
        let operands = words.filter(|word| !word.text.starts_with('-'));
        operands.map(below).collect()
    }

    /// Whether it reads or changes what it is handed, for a guard that takes a command of which
    /// `shows` is true to show a file's name or how it is, or to change that alone.
    pub(super) fn reads_beyond(&self, shows: &dyn Fn(&[Word]) -> bool) -> bool {
        let at = self.words.iter().position(|w| !assignment(w));
        self.reads && !at.is_some_and(|at| shows(&self.words[at..]))
    }
}

/// Whether `word` sets a variable (`A=1`), as before a program.
fn assignment(word: &Word) -> bool {
    word.text.contains('=') && !word.text.starts_with('-')
}

/// Whether the program `words` name, with its arguments, deletes or changes what it is handed
/// ([`Run::deletes`]), and what it then takes of a folder ([`Takes`]). `hops` counts the wrappers
/// and shells it is behind.
fn changes(words: &[&Word], hops: usize) -> (bool, Takes) {
    let Some(program) = words.first() else {
        return (false, Takes::Files);
    };
    if program.dynamic || hops > MAX_HOPS {
        return (true, Takes::Whole);
    }
    let args = words.get(1..).unwrap_or_default();
    let name = shell::base_name(&program.text);
    match name.as_str() {
        "rm" | "grm" | "srm" => (true, rm_takes(args)),
        "unlink" | "shred" | "truncate" => (true, Takes::Files),
        "rmdir" => (true, Takes::Empty),
        "trash" | "mv" | "gmv" => (true, Takes::Whole),
        "cp" | "gcp" => (copies_onto(args), Takes::Files),
        name if INTERPRETERS.contains(&name) => (true, Takes::Whole),
        name if super::FINDS.contains(&name) || super::FDS.contains(&name) => {
            (finder_deletes(name, args), Takes::Whole)
        }
        name if SHELLS.contains(&name) => (shell_changes(name, args, hops), Takes::Whole),
        name if WRAPPERS.contains(&name) => {
            // The program behind it and its options (`timeout 10 rm`, `sudo -u me mv`).
            let behind = args.iter().position(|w| names_changer(&w.text));
            match behind {
                Some(at) => changes(args.get(at..).unwrap_or_default(), hops + 1),
                None if args.iter().any(|w| w.dynamic && !assignment(w)) => (true, Takes::Whole),
                None => (false, Takes::Files),
            }
        }
        _ => (false, Takes::Files),
    }
}

/// How a program takes away what it is handed, for the delete guard: each on its own, as a shell's
/// code may do both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Away {
    /// It deletes it: `rm`, `unlink`, `shred`, or a finder that does.
    pub(super) deletes: bool,
    /// It moves it: `mv`, `trash`.
    pub(super) moves: bool,
}

impl Away {
    fn or(self, other: Away) -> Away {
        Away {
            deletes: self.deletes || other.deletes,
            moves: self.moves || other.moves,
        }
    }
}

/// How the program `words` name, with its arguments, takes away what it is handed: itself, behind a
/// wrapper, or as a shell whose code runs a program that does. One the hook cannot read does not.
/// `hops` as [`changes`] has it.
fn takes_away(words: &[&Word], hops: usize) -> Away {
    let none = Away::default();
    let Some(program) = words.first().filter(|w| !w.dynamic && hops <= MAX_HOPS) else {
        return none;
    };
    let args = words.get(1..).unwrap_or_default();
    let owned = || args.iter().map(|w| (*w).clone()).collect::<Vec<Word>>();
    match shell::base_name(&program.text).as_str() {
        "rm" | "grm" | "srm" | "unlink" | "shred" => Away {
            deletes: true,
            ..none
        },
        "mv" | "gmv" | "trash" => Away {
            moves: true,
            ..none
        },
        name if super::FINDS.contains(&name) || super::FDS.contains(&name) => {
            let expr = match super::FDS.contains(&name) {
                true => super::fd::parse_fd(&owned()).expr,
                false => parse_find(&owned()).expr,
            };
            expr.away()
        }
        name if SHELLS.contains(&name) => {
            let args = owned();
            let parsed = shell::c_script(name, &args).map(|code| shell::parse(&code.text));
            let commands = parsed.iter().flat_map(|parsed| &parsed.commands);
            commands.fold(none, |away, cmd| {
                let words: Vec<&Word> = cmd.words.iter().collect();
                away.or(takes_away(&words, hops + 1))
            })
        }
        name if WRAPPERS.contains(&name) => {
            let behind = args.iter().position(|w| names_changer(&w.text));
            let behind = behind.and_then(|at| args.get(at..));
            behind.map_or(none, |words| takes_away(words, hops + 1))
        }
        _ => none,
    }
}

/// Whether `text` names a program [`changes`] may count.
fn names_changer(text: &str) -> bool {
    let name = shell::base_name(text);
    let name = name.as_str();
    [
        DELETERS,
        CHANGERS,
        INTERPRETERS,
        SHELLS,
        super::FINDS,
        super::FDS,
    ]
    .iter()
    .any(|list| list.contains(&name))
}

/// Whether a `cp` given `args` copies onto what it is handed: its last operand, or the folder of
/// its `-t`, holds a finder's `{}` (fd's `{/}` and the like) or a value the hook cannot know.
fn copies_onto(args: &[&Word]) -> bool {
    fn handed(word: &Word) -> bool {
        word.dynamic || word.text.contains('{')
    }
    let mut last = None;
    let mut options = true;
    let mut at = 0;
    while let Some(word) = args.get(at) {
        at += 1;
        let text = word.text.as_str();
        if options && text == "--" {
            options = false;
        } else if options && matches!(text, "-t" | "--target-directory") {
            return args.get(at).is_some_and(|w| handed(w));
        } else if let Some(folder) = text.strip_prefix("--target-directory=").filter(|_| options) {
            return word.dynamic || folder.contains('{');
        } else if !(options && text.starts_with('-') && text.len() > 1) {
            last = Some(*word);
        }
    }
    last.is_some_and(handed)
}

/// Whether a finder `name` given `args` deletes what it finds (`-exec find {} -delete \;`).
fn finder_deletes(name: &str, args: &[&Word]) -> bool {
    let args: Vec<Word> = args.iter().map(|w| (*w).clone()).collect();
    let expr = match super::FDS.contains(&name) {
        true => super::fd::parse_fd(&args).expr,
        false => parse_find(&args).expr,
    };
    expr.has(&|act| match act {
        Act::Delete => true,
        Act::Run(run) => run.deletes,
        _ => false,
    })
}

/// Whether a shell `name` given `args` changes what it is handed: its `-c` code read as a script
/// by the shell parser, a command in it that [`changes`] it or a redirect into a file. A script
/// file, what it reads, or code the parser cannot read counts at its worst.
fn shell_changes(name: &str, args: &[&Word], hops: usize) -> bool {
    let args: Vec<Word> = args.iter().map(|w| (*w).clone()).collect();
    let Some(code) = shell::c_script(name, &args).filter(|w| !w.dynamic) else {
        return true;
    };
    let parsed = shell::parse(&code.text);
    let unread = parsed.unparseable || parsed.opaque || parsed.unread_code;
    if unread || !parsed.opaque_shell_scripts.is_empty() {
        return true;
    }
    let redirect = parsed
        .output_files
        .iter()
        .any(|file| !file.starts_with("/dev/"));
    redirect
        || parsed.commands.iter().any(|cmd| {
            let words: Vec<&Word> = cmd.words.iter().collect();
            changes(&words, hops + 1).0
        })
}

/// What a program that deletes takes of a folder it is handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Takes {
    /// Files only: `rm` and `unlink` without `-r`, `shred`; a folder they fail on.
    Files,
    /// Files and empty folders, as `-delete`: `rm -d`, `rmdir`.
    Empty,
    /// A folder with all in it: `rm -r`, and every other program, at its worst.
    Whole,
}

/// What `rm` given `args` takes of a folder: all of it with `-r`, `-R` or `--recursive`, an empty
/// one with `-d` or `--dir`, else none. An option the hook cannot read counts at its worst; the
/// names `xargs` adds (`$XARGS`) are a finder's paths, which begin with its start.
fn rm_takes(args: &[&Word]) -> Takes {
    let mut takes = Takes::Files;
    for word in args {
        let text = word.text.as_str();
        if text == "--" {
            break;
        }
        let found = match text.strip_prefix("--") {
            _ if word.dynamic && text != "$XARGS" => Takes::Whole,
            Some("recursive") => Takes::Whole,
            Some("dir") => Takes::Empty,
            Some(_) => Takes::Files,
            None if !text.starts_with('-') => Takes::Files,
            None if text.contains(['r', 'R']) => Takes::Whole,
            None if text.contains('d') => Takes::Empty,
            None => Takes::Files,
        };
        takes = takes.max(found);
    }
    takes
}

/// The sign of a numeric value (`+n` more than n, `-n` less, `n` exactly) and the rest of it.
fn signed(value: &str) -> (Option<char>, &str) {
    match value.strip_prefix(['+', '-']) {
        Some(rest) => (value.chars().next(), rest),
        None => (None, value),
    }
}

/// Whether `actual` holds against `n` with `sign` ([`signed`]).
fn compare(sign: Option<char>, actual: u64, n: u64) -> bool {
    match sign {
        Some('+') => actual > n,
        Some('-') => actual < n,
        _ => actual == n,
    }
}

/// What `-size value` says of a file of `bytes` bytes. GNU find and bfs round the size up to the
/// value's unit (512-byte blocks unless `c`, `w`, `k`, `M`, `G`, `T` or `P` says otherwise); BSD
/// find does too for blocks and `c`, and compares bytes with a scale (`k` to `P`). `None` when the
/// finders differ, or for a value none of them reads.
pub(super) fn size_is(value: &str, bytes: u64) -> Option<bool> {
    let (sign, rest) = signed(value);
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let n: u64 = rest.get(..digits)?.parse().ok()?;
    let suffix = rest.get(digits..)?;
    let unit: u64 = match suffix {
        "" | "b" => 512,
        "c" => 1,
        "w" => 2,
        "k" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        "P" => 1 << 50,
        _ => return None,
    };
    let rounded = compare(sign, bytes.div_ceil(unit), n);
    // BSD find fails on `b` and `w`, so only the others read those.
    let exact = match suffix {
        "k" | "M" | "G" | "T" | "P" => Some(compare(sign, bytes, n.checked_mul(unit)?)),
        _ => None,
    };
    match exact {
        Some(exact) if exact != rounded => None,
        _ => Some(rounded),
    }
}

/// What `-perm value` says of a file whose mode is `mode`: an octal mode exactly, `-mode` all of
/// its bits, `/mode` (GNU, bfs) or `+mode` (BSD) any of them. `None` for a symbolic mode, which
/// the reader does not work out, and for `/` or `+` with no bits, where the finders differ.
pub(super) fn perm_is(value: &str, mode: u32) -> Option<bool> {
    let (how, octal) = match value.strip_prefix(['-', '/', '+']) {
        Some(octal) => (value.chars().next(), octal),
        None => (None, value),
    };
    if octal.is_empty() || !octal.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let bits = u32::from_str_radix(octal, 8).ok()?;
    if bits > 0o7777 {
        return None;
    }
    let mode = mode & 0o7777;
    match how {
        Some('-') => Some(mode & bits == bits),
        Some(_) if bits == 0 => None,
        Some(_) => Some(mode & bits != 0),
        None => Some(mode == bits),
    }
}

/// What a numeric test (`-inum`, `-links`) with `value` says of a file's `count`.
pub(super) fn count_is(value: &str, count: u64) -> Option<bool> {
    let (sign, rest) = signed(value);
    let n: u64 = rest.parse().ok()?;
    Some(compare(sign, count, n))
}

/// A find expression.
#[derive(Debug, Clone, Default)]
pub(super) enum Node {
    Test(Test),
    Act(Act),
    #[default]
    True,
    False,
    Not(Box<Node>),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    /// GNU's `,`: both sides run, the right one's value is the list's.
    List(Box<Node>, Box<Node>),
}

/// What an expression may do for one file: be true, be false, run an action [`Oracle::wants`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Out {
    pub(super) yes: bool,
    pub(super) no: bool,
    pub(super) acts: bool,
    /// It surely runs `-prune`: the finder doesn't go into a folder it does that for.
    pub(super) prunes: bool,
}

/// What a guard asks of one file: each test's answer, what each action returns there, and which
/// actions it looks for.
pub(super) trait Oracle {
    fn test(&self, test: &Test) -> Tri;
    fn returns(&self, act: &Act) -> Tri;
    fn wants(&self, act: &Act) -> bool;
}

impl Node {
    /// What this expression may do for the file `oracle` answers for. An `-a` runs its right side
    /// only where its left one may be true, an `-o` only where it may be false, a `,` both; so an
    /// action counts where it stands (`-name x.bak -o -delete` deletes what is not named `x.bak`,
    /// `-delete -name x.bak` deletes before it tests).
    pub(super) fn eval(&self, oracle: &dyn Oracle) -> Out {
        let of = |value: Tri| Out {
            yes: value != Tri::No,
            no: value != Tri::Yes,
            acts: false,
            prunes: false,
        };
        match self {
            Node::Test(test) => of(oracle.test(test)),
            Node::Act(act) => Out {
                acts: oracle.wants(act),
                prunes: *act == Act::Prune,
                ..of(oracle.returns(act))
            },
            Node::True => of(Tri::Yes),
            Node::False => of(Tri::No),
            Node::Not(inner) => {
                let inner = inner.eval(oracle);
                Out {
                    yes: inner.no,
                    no: inner.yes,
                    ..inner
                }
            }
            Node::And(left, right) => {
                let left = left.eval(oracle);
                let right = match left.yes {
                    true => right.eval(oracle),
                    false => Out::default(),
                };
                Out {
                    yes: right.yes,
                    no: left.no || right.no,
                    acts: left.acts || right.acts,
                    prunes: left.prunes || (!left.no && right.prunes),
                }
            }
            Node::Or(left, right) => {
                let left = left.eval(oracle);
                let right = match left.no {
                    true => right.eval(oracle),
                    false => Out::default(),
                };
                Out {
                    yes: left.yes || right.yes,
                    no: right.no,
                    acts: left.acts || right.acts,
                    prunes: left.prunes || (!left.yes && right.prunes),
                }
            }
            Node::List(left, right) => {
                let left = left.eval(oracle);
                let right = right.eval(oracle);
                Out {
                    acts: left.acts || right.acts,
                    prunes: left.prunes || right.prunes,
                    ..right
                }
            }
        }
    }

    /// Whether an action `wants` takes is anywhere in it.
    pub(super) fn has(&self, wants: &dyn Fn(&Act) -> bool) -> bool {
        match self {
            Node::Act(act) => wants(act),
            Node::Test(_) | Node::True | Node::False => false,
            Node::Not(inner) => inner.has(wants),
            Node::And(a, b) | Node::Or(a, b) | Node::List(a, b) => a.has(wants) || b.has(wants),
        }
    }

    /// Each of its actions.
    pub(super) fn acts<'a>(&'a self, out: &mut Vec<&'a Act>) {
        match self {
            Node::Act(act) => out.push(act),
            Node::Test(_) | Node::True | Node::False => {}
            Node::Not(inner) => inner.acts(out),
            Node::And(a, b) | Node::Or(a, b) | Node::List(a, b) => {
                a.acts(out);
                b.acts(out);
            }
        }
    }

    /// How its actions take away what it finds, wherever they stand ([`takes_away`]).
    pub(super) fn away(&self) -> Away {
        Away {
            deletes: self.has(&|act| match act {
                Act::Delete => true,
                Act::Run(run) => run.away.deletes,
                _ => false,
            }),
            moves: self.has(&|act| matches!(act, Act::Run(run) if run.away.moves)),
        }
    }

    /// Each of its tests.
    pub(super) fn tests<'a>(&'a self, out: &mut Vec<&'a Test>) {
        match self {
            Node::Test(test) => out.push(test),
            Node::Act(_) | Node::True | Node::False => {}
            Node::Not(inner) => inner.tests(out),
            Node::And(a, b) | Node::Or(a, b) | Node::List(a, b) => {
                a.tests(out);
                b.tests(out);
            }
        }
    }
}

/// What a `find`'s arguments say.
#[derive(Debug, Default)]
pub(super) struct FindArgs {
    pub(super) starts: Vec<Word>,
    pub(super) expr: Node,
    /// `-H`, `-L` or `-follow`: a start that is a link is taken as where it leads.
    pub(super) follow_starts: bool,
    /// `-L` or `-follow`: the links inside a start are followed too.
    pub(super) follow_inner: bool,
    pub(super) max_depth: Option<usize>,
    pub(super) min_depth: Option<usize>,
    /// It has a test that can pick out one file: a name or path, or its size, mode, inode or link
    /// count.
    pub(super) named: bool,
    /// Read at its worst: nested or long past what the reader reads.
    pub(super) worst: bool,
    /// How many test values it numbered ([`Test::value`]).
    pub(super) values: usize,
}

/// [`FindArgs`] of the arguments `args` of a `find`, `gfind`, `bfs` or `busybox find`. A `-H`,
/// `-L` or `-P` among the expression (bfs takes flags anywhere) counts as one before the starts,
/// and a word there that is not a primary's value as a start (bfs takes paths anywhere; find fails
/// on one), each at its worst.
pub(super) fn parse_find(args: &[Word]) -> FindArgs {
    let mut reader = Reader {
        args,
        at: 0,
        nesting: 0,
        found: FindArgs::default(),
        max_depths: Vec::new(),
        min_depths: Vec::new(),
    };
    reader.flags();
    reader.starts();
    if args.len() - reader.at > MAX_WORDS {
        reader.found.worst = true;
    }
    let mut expr = reader.list();
    while reader.at < args.len() {
        // A `)` with no `(`: find fails on it; what follows is read as if it ran.
        reader.at += 1;
        let more = reader.list();
        expr = Node::List(Box::new(expr), Box::new(more));
    }
    reader.found.expr = expr;
    // The deepest a `-maxdepth` allows and the shallowest a `-mindepth` does; none when one cannot
    // be read.
    let depths = |values: &[Option<usize>], deepest: bool| -> Option<usize> {
        let mut known = values.iter().copied();
        let all: Option<Vec<usize>> = known.by_ref().collect();
        let all = all?;
        match deepest {
            true => all.into_iter().max(),
            false => all.into_iter().min(),
        }
    };
    reader.found.max_depth = depths(&reader.max_depths, true);
    reader.found.min_depth = depths(&reader.min_depths, false);
    reader.found
}

/// Whether `text` begins a find expression rather than naming a start.
fn begins_expression(text: &str) -> bool {
    (text.starts_with('-') && text.len() > 1)
        || matches!(text, "(" | ")" | "!" | "," | "\\(" | "\\)" | "\\!")
}

/// Whether `text` is a cluster of the one-letter flags a find takes before its starts (BSD's `-E`,
/// `-X`, `-d`, `-s`, `-x`; `-H`, `-L`, `-P`).
fn is_flags(text: &str) -> bool {
    text.strip_prefix('-').is_some_and(|letters| {
        !letters.is_empty() && letters.chars().all(|c| "HLPEXdsx".contains(c))
    })
}

/// Whether `text` is a count a primary may take (`-depth 2`, bfs's `-exit 1`).
fn is_count(text: &str) -> bool {
    let digits = text.trim_start_matches(['+', '-']);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

struct Reader<'a> {
    args: &'a [Word],
    at: usize,
    nesting: usize,
    found: FindArgs,
    max_depths: Vec<Option<usize>>,
    min_depths: Vec<Option<usize>>,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.args.get(self.at).map(|w| w.text.as_str())
    }

    fn take(&mut self) -> Option<&'a Word> {
        let word = self.args.get(self.at)?;
        self.at += 1;
        Some(word)
    }

    /// Options before the starts: `-H`, `-L`, `-P` and BSD's letters, `-D what`, `-Olevel`, bfs's
    /// `-S how` and `-jN`, `-f start`, `--`.
    fn flags(&mut self) {
        while let Some(text) = self.peek() {
            match text {
                "--" => {
                    self.at += 1;
                    return;
                }
                "-D" | "-S" => self.at += 2,
                "-f" => {
                    self.at += 1;
                    if let Some(word) = self.take() {
                        self.found.starts.push(word.clone());
                    }
                }
                _ if text.starts_with("-O") || (text.starts_with("-j") && text.len() > 2) => {
                    self.at += 1;
                }
                _ if is_flags(text) => {
                    self.follow(text);
                    self.at += 1;
                }
                _ => return,
            }
        }
    }

    /// The links a cluster of flags follows: `-H` the starts', `-L` all, `-P` none. The last of them
    /// counts, as every find has it.
    fn follow(&mut self, flags: &str) {
        for letter in flags.chars() {
            match letter {
                'H' => (self.found.follow_starts, self.found.follow_inner) = (true, false),
                'L' => (self.found.follow_starts, self.found.follow_inner) = (true, true),
                'P' => (self.found.follow_starts, self.found.follow_inner) = (false, false),
                _ => {}
            }
        }
    }

    fn starts(&mut self) {
        while let Some(text) = self.peek() {
            if begins_expression(text) {
                return;
            }
            self.at += 1;
            self.found.starts.push(self.args[self.at - 1].clone());
        }
    }

    fn list(&mut self) -> Node {
        let mut node = self.or();
        while self.peek() == Some(",") {
            self.at += 1;
            let right = self.or();
            node = Node::List(Box::new(node), Box::new(right));
        }
        node
    }

    fn or(&mut self) -> Node {
        let mut node = self.and();
        while matches!(self.peek(), Some("-o" | "-or")) {
            self.at += 1;
            let right = self.and();
            node = Node::Or(Box::new(node), Box::new(right));
        }
        node
    }

    fn and(&mut self) -> Node {
        let mut node = self.unary();
        loop {
            match self.peek() {
                None | Some(")" | "\\)" | "-o" | "-or" | ",") => return node,
                Some("-a" | "-and") => self.at += 1,
                Some(_) => {}
            }
            let right = self.unary();
            node = Node::And(Box::new(node), Box::new(right));
        }
    }

    fn unary(&mut self) -> Node {
        if self.nesting > MAX_NESTING || self.found.worst {
            self.found.worst = true;
            self.at = self.args.len();
            return Node::True;
        }
        match self.peek() {
            None | Some(")" | "\\)") => Node::True,
            Some("-o" | "-or" | "-a" | "-and" | ",") => {
                self.at += 1;
                Node::True
            }
            Some("!" | "\\!" | "-not") => {
                self.at += 1;
                self.nesting += 1;
                let inner = self.unary();
                self.nesting -= 1;
                Node::Not(Box::new(inner))
            }
            Some("(" | "\\(") => {
                self.at += 1;
                self.nesting += 1;
                let inner = self.list();
                self.nesting -= 1;
                if matches!(self.peek(), Some(")" | "\\)")) {
                    self.at += 1;
                }
                inner
            }
            Some(_) => self.primary(),
        }
    }

    /// A test of `kind` with the next word as its value.
    fn valued(&mut self, kind: Kind) -> Node {
        let value = self.take().map(|word| {
            self.found.values += 1;
            (self.found.values - 1, word.clone())
        });
        Node::Test(Test { kind, value })
    }

    fn primary(&mut self) -> Node {
        let Some(word) = self.take() else {
            return Node::True;
        };
        let text = word.text.as_str();
        if !text.starts_with('-') || text == "-" {
            // A path among the expression: bfs starts from it too.
            self.found.starts.push(word.clone());
            return Node::True;
        }
        let test = |kind: Kind| Node::Test(Test { kind, value: None });
        match text {
            "-name" | "-iname" | "-path" | "-wholename" | "-ipath" | "-iwholename" | "-regex"
            | "-iregex" | "-lname" | "-ilname" => {
                self.found.named = true;
                let fold = text.starts_with("-i");
                let kind = match text.trim_start_matches("-i").trim_start_matches('-') {
                    "name" => Kind::Name { fold },
                    "path" | "wholename" => Kind::Path { fold },
                    "regex" => Kind::Regex,
                    _ => Kind::Lname,
                };
                self.valued(kind)
            }
            "-type" | "-xtype" => self.valued(Kind::Type {
                x: text == "-xtype",
            }),
            "-size" | "-perm" | "-inum" | "-samefile" | "-links" => {
                // They can pick out one file as a name does.
                self.found.named = true;
                let kind = match text {
                    "-size" => Kind::Size,
                    "-perm" => Kind::Perm,
                    "-inum" => Kind::Inum,
                    "-samefile" => Kind::SameFile,
                    _ => Kind::Links,
                };
                self.valued(kind)
            }
            "-empty" => test(Kind::Empty),
            "-true" => Node::True,
            "-false" => Node::False,
            "-delete" | "-rm" => Node::Act(Act::Delete),
            "-print" | "-print0" | "-ls" | "-printx" => Node::Act(Act::Print),
            "-printf" => {
                self.at += 1;
                Node::Act(Act::Print)
            }
            "-fprint" | "-fprint0" | "-fls" | "-limit" => {
                self.at += 1;
                Node::Act(Act::Other)
            }
            "-fprintf" => {
                self.at += 2;
                Node::Act(Act::Other)
            }
            "-prune" => Node::Act(Act::Prune),
            "-quit" => Node::Act(Act::Other),
            "-exit" => {
                if self.peek().is_some_and(is_count) {
                    self.at += 1;
                }
                Node::Act(Act::Other)
            }
            "-exec" | "-execdir" | "-ok" | "-okdir" => self.exec(),
            "-maxdepth" | "-mindepth" => {
                let value = self.take();
                let count = value
                    .filter(|w| !w.dynamic)
                    .and_then(|w| w.text.parse().ok());
                match text {
                    "-maxdepth" => self.max_depths.push(count),
                    _ => self.min_depths.push(count),
                }
                Node::True
            }
            // BSD's `-depth n` is a test; GNU's `-depth`, and BSD's `-d`, an option.
            "-depth" | "-d"
                if self
                    .peek()
                    .is_some_and(|t| is_count(t) && !t.starts_with('-')) =>
            {
                self.at += 1;
                test(Kind::Other)
            }
            "-depth" | "-d" => Node::True,
            "-H" | "-L" | "-follow" => {
                self.follow(if text == "-H" { "H" } else { "L" });
                Node::True
            }
            "-f" => {
                if let Some(start) = self.take() {
                    self.found.starts.push(start.clone());
                }
                Node::True
            }
            "-D" | "-S" | "-regextype" | "-files0-from" => {
                self.at += 1;
                Node::True
            }
            // bfs: what the expression matches is left out of the search; at its worst, nothing.
            "-exclude" => {
                self.nesting += 1;
                let _ = self.unary();
                self.nesting -= 1;
                Node::True
            }
            _ if OPTIONS.contains(&text) || is_flags(text) => {
                self.follow(text);
                Node::True
            }
            _ if text.starts_with("-O") || text.starts_with("-j") => Node::True,
            _ if STATE_TESTS.contains(&text) => test(Kind::Other),
            _ if VALUE_TESTS.contains(&text) || (text.starts_with("-newer") && text.len() == 8) => {
                self.at += 1;
                test(Kind::Other)
            }
            _ => {
                // A primary the reader does not know: a test at its worst, the words after it up to
                // the next primary or operator its values, each a start too at its worst (bfs).
                while let Some(next) = self.peek() {
                    if begins_expression(next) {
                        break;
                    }
                    self.at += 1;
                    self.found.starts.push(self.args[self.at - 1].clone());
                }
                test(Kind::Other)
            }
        }
    }

    /// `-exec`, `-execdir`, `-ok` or `-okdir`: the program and its words, up to a `;` or to a `+`
    /// right after `{}`; with neither, the rest of the line, at its worst.
    fn exec(&mut self) -> Node {
        let rest = &self.args[self.at..];
        let mut end = rest.len();
        let mut each = true;
        for (i, word) in rest.iter().enumerate() {
            match word.text.as_str() {
                ";" | "\\;" => {
                    end = i;
                    break;
                }
                "+" if i > 0 && rest[i - 1].text == "{}" => {
                    end = i;
                    each = false;
                    break;
                }
                _ => {}
            }
        }
        self.at += (end + 1).min(rest.len());
        Node::Act(Act::Run(Run::of(&rest[..end], each)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<Word> {
        line.split_whitespace().map(Word::spelled).collect()
    }

    /// Answers a name test by whether its pattern is the name `x`, any other test as either, and
    /// looks for `-delete` and a deleting program.
    struct NamedX;

    impl Oracle for NamedX {
        fn test(&self, test: &Test) -> Tri {
            match (&test.kind, &test.value) {
                (Kind::Name { .. }, Some((_, value))) => Tri::of(value.text == "x"),
                _ => Tri::Maybe,
            }
        }

        fn returns(&self, _: &Act) -> Tri {
            Tri::Maybe
        }

        fn wants(&self, act: &Act) -> bool {
            match act {
                Act::Delete => true,
                Act::Run(run) => run.deletes,
                _ => false,
            }
        }
    }

    fn deletes_x(expression: &str) -> bool {
        parse_find(&words(&format!(". {expression}")))
            .expr
            .eval(&NamedX)
            .acts
    }

    /// An action counts where it stands in the expression, after `!`, `-a`, `-o`, `,` and
    /// parentheses.
    #[test]
    fn an_action_counts_where_it_stands() {
        for deletes in [
            "-name x -delete",
            "-name y -o -delete",
            "-delete -name y",
            "-name y , -delete",
            "( -name y , -delete )",
            "! -name y -delete",
            "-not -name y -delete",
            "-name x -a -delete",
            "( -name y -o -name x ) -delete",
            "-name y -o ( -name x -delete )",
            "-name y -prune -o -delete",
            "-name x -exec rm {} +",
            "-name x -exec sh -c 'rm \"$1\"' _ {} ;",
            "-name x -exec $CMD {} ;",
            "-name x -rm",
            "-name x -exec busybox rm {} +",
            "-name x -exec timeout 10 rm {} +",
            "-name x -exec sudo -u me rm -f {} +",
            "-name x -exec env -i sh -c 'rm -f \"$@\"' _ {} +",
            "-mtime +3 -delete",
            "-name y -o -name z -o -exec rm -rf {} +",
        ] {
            assert!(deletes_x(deletes), "{deletes}");
        }
        for keeps in [
            "-name y -delete",
            "! -name x -delete",
            "-name y -a -delete",
            "( -name y -o -name z ) -delete",
            "-name x -o -delete",
            "-name x -o -name y -delete",
            "-false -delete",
            "-name x -exec ls {} ;",
            "-name x -print",
            "-name y -exec rm {} +",
            "-name x -fprint -delete",
            "-name x -printf -delete",
        ] {
            assert!(!deletes_x(keeps), "{keeps}");
        }
    }

    #[test]
    fn starts_flags_and_depths_are_read_wherever_they_stand() {
        let args = parse_find(&words("-L -O3 a b -name x -maxdepth 2 -mindepth 1 -delete"));
        let starts: Vec<&str> = args.starts.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(starts, ["a", "b"]);
        assert!(args.follow_starts && args.follow_inner && args.named);
        assert_eq!((args.max_depth, args.min_depth), (Some(2), Some(1)));
        // bfs: paths and flags anywhere.
        let args = parse_find(&words("-name x c -H -delete -f -odd"));
        let starts: Vec<&str> = args.starts.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(starts, ["c", "-odd"]);
        assert!(args.follow_starts && !args.follow_inner);
        assert!(parse_find(&words("x -follow -delete")).follow_inner);
        assert!(!parse_find(&words("x -type f -delete")).named);
        // A depth the hook cannot read sets no bound.
        let unread = parse_find(&[
            Word::spelled("x"),
            Word::spelled("-maxdepth"),
            Word::spelled("$N"),
        ]);
        assert_eq!(unread.max_depth, None);
    }

    /// Too deep a nesting is read at its worst, with no stack spent on it.
    #[test]
    fn nesting_past_the_bound_is_read_at_its_worst() {
        let deep = format!(
            ". {} -name x -delete {}",
            "( ".repeat(5000),
            ") ".repeat(5000)
        );
        assert!(parse_find(&words(&deep)).worst);
        let not = format!(". {} -name x -delete", "! ".repeat(5000));
        assert!(parse_find(&words(&not)).worst);
        assert!(!parse_find(&words(". ( ( -name x ) ) -delete")).worst);
    }

    /// A `+` ends `-exec` only right after `{}`; a `;` always.
    #[test]
    fn an_exec_ends_where_find_ends_it() {
        let args = parse_find(&words(". -exec expr 1 + 2 ; -delete"));
        assert!(args.expr.has(&|act| *act == Act::Delete));
        let args = parse_find(&words(". -exec rm {} + -name x"));
        assert!(args.named);
        let args = parse_find(&words(". -exec rm {} -name x"));
        assert!(!args.named);
    }

    /// The G: a program that changes what a finder hands it deletes it; a shell's code is read as a
    /// script, an interpreter's is not. A program that changes nothing is no test of the delete
    /// guard's either way.
    #[test]
    fn programs_that_change_what_they_are_handed_delete_it() {
        let run = |program: &str| {
            let parsed = shell::parse(&format!("find . -exec {program} \\;"));
            // The parse records the program a find runs first, the find last.
            let find = parsed.commands.iter().rev().find(|c| c.program() == "find");
            let words = &find.unwrap().words;
            Run::of(&words[3..words.len() - 1], true)
        };
        for program in [
            "perl -e 'unlink @ARGV' {}",
            "python3 -c 'import os,sys; [os.remove(p) for p in sys.argv[1:]]' {}",
            "node -e 'require(\"fs\").rmSync(process.argv[1])' {}",
            "ruby -e 'File.delete(*ARGV)' {}",
            "python3 -m py_compile {}",
            "find {} -delete",
            "fd . {} -X rm",
            "mv {} /tmp/a",
            "cp /dev/null {}",
            "cp -t {} /tmp/x",
            "truncate -s 0 {}",
            "sh -c 'perl -e \"unlink @ARGV\" \"$@\"' sh {}",
            "sh -c ': > \"$1\"' sh {}",
            "bash -c 'mv \"$1\" \"$1.bak\"' sh {}",
            "sudo -u me mv {} /tmp/a",
            "timeout 10 perl -e 'unlink @ARGV' {}",
            "sh script.sh {}",
            "sh -c \"$CODE\" sh {}",
        ] {
            let run = run(program);
            assert!(run.deletes && !run.tests, "{program}");
        }
        for program in [
            "grep -l x {}",
            "sh -c 'echo \"$1\"' sh {}",
            "sh -c 'wc -l \"$1\" > /dev/null' sh {}",
            "cp {} /tmp/backup/",
            "ls -l {}",
            "cat {}",
            "find {} -name x -print",
            "sudo ls {}",
        ] {
            assert!(!run(program).deletes, "{program}");
        }
        assert!(run("grep -q x {}").tests);
        assert!(run("sh -c 'test -s \"$1\"' sh {}").tests);
        assert!(!run("perl -ne 'exit !/x/' {}").tests);
        // fd hands its program the file last when it names no placeholder.
        let fd = super::super::fd::parse_fd(&words(". -x cp /dev/null"));
        assert!(fd
            .expr
            .has(&|act| matches!(act, Act::Run(run) if run.deletes)));
    }

    /// `rm` and `unlink` without `-r` take files only, `rmdir` and `rm -d` empty folders too.
    #[test]
    fn what_a_deleter_takes_of_a_folder() {
        let takes = |run: &str| Run::of(&words(run), false).takes;
        for (run, want) in [
            ("rm {}", Takes::Files),
            ("rm -f {}", Takes::Files),
            ("rm -rf {}", Takes::Whole),
            ("rm -fR {}", Takes::Whole),
            ("rm -r -f {}", Takes::Whole),
            ("rm --recursive {}", Takes::Whole),
            ("rm -d {}", Takes::Empty),
            ("rm --dir {}", Takes::Empty),
            ("rm -- -r {}", Takes::Files),
            ("rm $FLAGS {}", Takes::Whole),
            ("rm -f $XARGS", Takes::Files),
            ("grm -v {}", Takes::Files),
            ("unlink {}", Takes::Files),
            ("shred -u {}", Takes::Files),
            ("rmdir {}", Takes::Empty),
            ("trash {}", Takes::Whole),
        ] {
            assert_eq!(takes(run), want, "{run}");
        }
    }

    /// Size, mode, inode and link count tests read as the finders read them; where they differ, or
    /// for a value none reads, either.
    #[test]
    fn size_mode_and_count_values_read_as_finders_read_them() {
        assert_eq!(size_is("32c", 32), Some(true));
        assert_eq!(size_is("+30c", 32), Some(true));
        assert_eq!(size_is("-30c", 32), Some(false));
        // 512-byte blocks, rounded up.
        assert_eq!(size_is("1", 32), Some(true));
        assert_eq!(size_is("0", 0), Some(true));
        assert_eq!(size_is("+100M", 32), Some(false));
        // GNU and bfs round 32 bytes up to 1k; BSD compares 32 with 1024.
        assert_eq!(size_is("-1k", 32), None);
        assert_eq!(size_is("1k", 32), None);
        assert_eq!(size_is("2w", 4), Some(true));
        assert_eq!(size_is("x", 32), None);
        assert_eq!(size_is("", 32), None);
        assert_eq!(perm_is("600", 0o100600), Some(true));
        assert_eq!(perm_is("644", 0o100600), Some(false));
        assert_eq!(perm_is("-400", 0o100600), Some(true));
        assert_eq!(perm_is("-044", 0o100600), Some(false));
        assert_eq!(perm_is("/044", 0o100640), Some(true));
        assert_eq!(perm_is("+044", 0o100600), Some(false));
        assert_eq!(perm_is("u=rw", 0o100600), None);
        assert_eq!(perm_is("/0", 0o100600), None);
        assert_eq!(count_is("1", 1), Some(true));
        assert_eq!(count_is("+1", 2), Some(true));
        assert_eq!(count_is("-1", 0), Some(true));
        assert_eq!(count_is("x", 1), None);
        for test in ["-size 1", "-perm 600", "-inum 5", "-samefile f", "-links 1"] {
            assert!(
                parse_find(&words(&format!(". {test} -delete"))).named,
                "{test}"
            );
        }
        assert!(!parse_find(&words(". -mtime +3 -delete")).named);
    }
}

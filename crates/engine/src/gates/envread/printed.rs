//! Which secret variables a command line prints ([`super::decide_bash`]).
//!
//! `echo "$API_KEY"` puts a secret in the transcript, and so does `echo "$RPC_URL"` when its value is
//! an endpoint with its key in it ([`is_secret_variable`]). A use of such a variable does not when
//!
//! - the line itself sets the variable, each time to something that is no secret ([`own_names`]):
//!   `for token in USDC SOL; do echo "$token"; done`;
//! - the value only reaches a program that shows none of it ([`is_swallowed`]):
//!   `echo "$GITHUB_TOKEN" | docker login ghcr.io -u me --password-stdin`;
//! - it only goes into a file that the line neither shows ([`goes_into_files`]) nor sends:
//!   `echo "$KEYPAIR_B64" | base64 -d > wallet.json`;
//! - it only makes a header or the credentials of a request ([`without_headers`]):
//!   `curl -H "Authorization: Basic $(echo -n "$ID:$SECRET" | base64)" …`;
//! - the command or the code only asks whether it is set, or how long it is:
//!   `echo "set: $([ -n "$API_KEY" ] && echo yes)"`, `console.log(!!process.env.API_KEY)`;
//! - `echo` or `printf` shows its first characters, four at most, from the start
//!   ([`is_short_prefix`]): `echo "${API_KEY:0:4}"` tells which key is set.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::context::shell::{self, Parsed, Redirection, SimpleCommand, Word};
use crate::gates::creddump::{
    assignment, cut_substitutions, group, joined_statements, package_command_at, raw_words, reader,
    redefines_commands, relocation_destinations, sets, split_statements, unquoted,
    variable_mentions, Head, Joint,
};
use crate::gates::envread::calls;
use crate::gates::secretpath::{self, Class};
use crate::gates::{credpaths, secrets};
use crate::redact::{self, is_secret_env_name};

/// Names of variables.
type Names = BTreeSet<String>;

thread_local! {
    /// The project of the line being judged ([`Project`]), and the keys of its env files that hold
    /// a keyed URL, read when first needed.
    static PROJECT: RefCell<Option<(PathBuf, Option<Rc<Names>>)>> = const { RefCell::new(None) };
}

/// While it lives, [`is_secret_variable`] also reads the env files of the project the hook's `cwd`
/// is in: those under the session's root ([`super::session_root`]) and under `cwd`. Entered again
/// for the same `cwd`, it keeps what was read.
pub(crate) struct Project(Option<Option<(PathBuf, Option<Rc<Names>>)>>);

impl Project {
    pub(crate) fn enter(cwd: &Path) -> Project {
        PROJECT.with(|p| {
            let same = p.borrow().as_ref().is_some_and(|(dir, _)| dir == cwd);
            match same {
                true => Project(None),
                false => Project(Some(p.replace(Some((cwd.to_path_buf(), None))))),
            }
        })
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        if let Some(before) = self.0.take() {
            PROJECT.with(|p| *p.borrow_mut() = before);
        }
    }
}

/// The folder the line being judged starts in, while a [`Project`] lives.
pub(crate) fn line_folder() -> Option<PathBuf> {
    PROJECT.with(|p| p.borrow().as_ref().map(|(cwd, _)| cwd.clone()))
}

/// The keys of the project's env files whose value holds a credential: under the session's root
/// and under `cwd`.
fn project_keyed_keys(cwd: &Path) -> Names {
    let mut keys = crate::env::values::keyed_url_keys(cwd);
    if let Some(root) = super::session_root(cwd).filter(|root| root != cwd) {
        keys.extend(crate::env::values::keyed_url_keys(&root));
    }
    keys
}

/// Whether the variable `name` holds a secret: by its name ([`is_secret_env_name`]), or by its
/// value, a URL or a connection string with a credential in it ([`redact::holds_credential`]: an
/// RPC endpoint with its key, `RPC_URL=https://…?api-key=…`), as the hook's own environment has
/// it or the env files of the [`Project`] set it ([`crate::env::values::keyed_url_keys`]). A value
/// the line or a script gives it at run time is not seen.
pub(crate) fn is_secret_variable(name: &str) -> bool {
    is_secret_env_name(name) || holds_keyed_value(name)
}

/// Whether the variable `name` holds a URL or a connection string with a credential in it, as the
/// hook's own environment has it or the env files of the [`Project`] set it: the value half of
/// [`is_secret_variable`], for a check whose names are its own (`names_no_account`).
pub(crate) fn holds_keyed_value(name: &str) -> bool {
    if std::env::var(name).is_ok_and(|value| redact::holds_credential(&value)) {
        return true;
    }
    PROJECT.with(|p| {
        let mut p = p.borrow_mut();
        let Some((cwd, keys)) = p.as_mut() else {
            return false;
        };
        let keys = keys.get_or_insert_with(|| Rc::new(project_keyed_keys(cwd)));
        keys.contains(name)
    })
}

/// Programs that print their arguments.
pub(super) const ECHOERS: &[&str] = &["echo", "printf", "print"];

/// What the rest of the gate says about a line.
pub(super) struct Around<'a> {
    /// Whether the command at an index prints only where another rule looks.
    pub(super) elsewhere: &'a dyn Fn(&str, &Parsed, usize) -> bool,
    /// Whether the line sends one of these files away.
    pub(super) sends: &'a dyn Fn(&str, &[String]) -> bool,
}

/// The secret-named variable the line prints, if any.
pub(super) fn printed_name(command: &str, parsed: &Parsed, around: &Around<'_>) -> Option<String> {
    let name = first_printed(command, parsed, &Names::new(), around)?;
    if parsed.unparseable || parsed.too_deep {
        return Some(name);
    }
    let own = own_names(command);
    let left = without_headers(command, parsed);
    if left == command {
        return first_printed(command, parsed, &own, around);
    }
    first_printed(&left, &shell::parse(&left), &own, around)
}

/// The secret-named variable whose value one of the `texts` of a line shows, unless the line sets it
/// itself to something that is none.
pub(crate) fn secret_in<'a>(
    command: &str,
    mut texts: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let found = texts.find_map(|text| Some((text, shown_in(text, &Names::new(), false)?)));
    let (first, _) = found?;
    let own = own_names(command);
    std::iter::once(first)
        .chain(texts)
        .find_map(|text| shown_in(text, &own, false))
}

/// [`printed_name`] of a line as it stands; the variables in `own` are no secrets.
fn first_printed(
    command: &str,
    parsed: &Parsed,
    own: &Names,
    around: &Around<'_>,
) -> Option<String> {
    let line = super::without_documents(command);
    let given = herestring_secret(&line, own);
    if given.is_some() && !herestrings_swallowed(&line, parsed, own) {
        return given;
    }
    parsed.commands.iter().enumerate().find_map(|(at, cmd)| {
        let name = printed_secret(cmd, own)?;
        let files = || goes_into_files(parsed, at).filter(|files| !(around.sends)(command, files));
        let kept = || is_swallowed(parsed, at) || files().is_some();
        let shown =
            !(around.elsewhere)(command, parsed, at) && !(kept() && runs_as_named(command, parsed));
        shown.then_some(name)
    })
}

/// The secret-named variable a simple command prints, if any.
fn printed_secret(cmd: &SimpleCommand, own: &Names) -> Option<String> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    match program.as_str() {
        p if ECHOERS.contains(&p) => {
            if p == "printf" && args.first().is_some_and(|w| w.text == "-v") {
                return None;
            }
            args.iter()
                .filter(|w| w.dynamic)
                .find_map(|w| shown_in(&w.text, own, true))
        }
        "printenv" => args
            .iter()
            .filter(|w| !w.text.starts_with('-'))
            .find(|w| is_secret_variable(&w.text) || w.dynamic)
            .and_then(|w| {
                if w.dynamic {
                    secret_reference(&w.text, own, false)
                } else {
                    Some(w.text.clone())
                }
            }),
        "declare" | "typeset"
            if args
                .iter()
                .any(|w| w.text.starts_with('-') && w.text.contains('p')) =>
        {
            args.iter()
                .filter(|w| !w.text.starts_with('-'))
                .find(|w| is_secret_variable(&w.text))
                .map(|w| w.text.clone())
        }
        _ => None,
    }
}

/// Programs that use a credential they are given as an argument and do not print it, and tests.
const KEEP_ARGUMENTS: &[&str] = &[
    "[",
    "[[",
    "test",
    "curl",
    "wget",
    "http",
    "https",
    "httpie",
    "xh",
    "gh",
    "glab",
    "git",
    "aws",
    "gcloud",
    "az",
    "kubectl",
    "helm",
    "docker",
    "psql",
    "mysql",
    "redis-cli",
    "mongosh",
    "solana",
    "spl-token",
    "anchor",
    "vercel",
    "wrangler",
    "fly",
    "flyctl",
    "supabase",
    "stripe",
];

/// The secret-named variable that a word of an `echo` shows: in its own text, or in what a
/// substitution prints. One that a substitution's commands only use is not shown
/// (`$([ -n "$KEY" ] && echo yes)`, `$(curl -H "Authorization: Bearer $KEY" …)`). With
/// `prefixes`, the text is printed for the transcript alone, and a short prefix shows nothing
/// ([`is_short_prefix`]).
fn shown_in(text: &str, own: &Names, prefixes: bool) -> Option<String> {
    let (text, scripts) = cut_substitutions(text, false);
    let inside = |script: &String| {
        let parsed = shell::parse(script);
        if parsed.unparseable || parsed.too_deep {
            return secret_reference(script, own, prefixes);
        }
        if script.contains("<<") {
            let expanded = shell::expanded(script);
            let mut nested = expanded.scripts.iter();
            let nested = || nested.find_map(|script| secret_reference(script, own, prefixes));
            return secret_reference(&expanded.text, own, prefixes).or_else(nested);
        }
        let assigned = parsed.assigned_values.iter();
        let words = parsed.commands.iter().enumerate().flat_map(|(at, cmd)| {
            let kept = KEEP_ARGUMENTS.contains(&cmd.program().as_str())
                || searches_quietly(cmd)
                || is_swallowed(&parsed, at);
            cmd.words.iter().skip(1).filter(move |w| w.dynamic && !kept)
        });
        assigned
            .chain(words.map(|w| &w.text))
            .find_map(|text| shown_in(text, own, prefixes))
    };
    secret_reference(&text, own, prefixes).or_else(|| scripts.iter().find_map(inside))
}

/// Most characters of a secret a prefix may show: enough to tell one key from another.
const PREFIX_CHARS: u8 = 4;

/// Whether `rest`, what follows a variable's name in `${…}`, takes its first characters only:
/// `:0:N` with `N` a single digit from 1 to [`PREFIX_CHARS`]. Only from the start, so more of them,
/// on the line or in a loop, show the same characters; an offset or a length the shell computes
/// (`${X:$i:4}`, `${X:0:$n}`), a negative one (`${X: -4}`) and a longer one stay a print.
fn is_short_prefix(rest: &str) -> bool {
    rest.strip_prefix(":0:").is_some_and(
        |len| matches!(len.as_bytes(), [d] if (b'1'..=b'0' + PREFIX_CHARS).contains(d)),
    )
}

/// The first secret-named variable `text` expands (`$X`, `${X}`, `${X:-d}`, `${X:4:4}`), or
/// `${!x}`/`${(P)x}` indirection (its target is unknown). `${#X}`, `${X:+…}`/`${X+…}`, and
/// `${!prefix*}`/`${!arr[@]}` (names, not values) print no value, nor do the variables in `own`;
/// with `prefixes`, neither does a short prefix ([`is_short_prefix`]).
fn secret_reference(text: &str, own: &Names, prefixes: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let is_secret = |name: &str| is_secret_variable(name) && !own.contains(name);
    let only_if_set = |rest: &str| rest.starts_with(":+") || rest.starts_with('+');
    let name_end = |text: &str| {
        text.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(text.len())
    };
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        i += 1;
        if bytes.get(i) == Some(&b'{') {
            let close = text[i..].find('}').map_or(text.len(), |c| i + c);
            let inner = &text[i + 1..close];
            i = close;
            if let Some(target) = inner.strip_prefix('!') {
                if !(target.ends_with('*')
                    || target.ends_with('@')
                    || target.ends_with("[@]")
                    || target.ends_with("[*]")
                    || only_if_set(&target[name_end(target)..]))
                {
                    return Some(format!("${{!{target}}} (indirection)"));
                }
                continue;
            }
            if inner.starts_with('(') && inner.split(')').next().is_some_and(|f| f.contains('P')) {
                return Some(format!("${{{inner}}} (indirection)"));
            }
            if inner.starts_with('#') {
                continue;
            }
            let (name, rest) = inner.split_at(name_end(inner));
            let prefix = prefixes && is_short_prefix(rest);
            if !only_if_set(rest) && !prefix && is_secret(name) {
                return Some(name.to_string());
            }
        } else {
            let end = i + name_end(&text[i..]);
            let name = &text[i..end];
            if name.bytes().next().is_some_and(|b| !b.is_ascii_digit()) && is_secret(name) {
                return Some(name.to_string());
            }
            i = end;
        }
    }
    None
}

/// A secret-named variable expanded in a here-string (`cat <<< "$X"`): the parser drops
/// here-string words fed to programs other than shells, so the raw text is read.
fn herestring_secret(command: &str, own: &Names) -> Option<String> {
    command.match_indices("<<<").find_map(|(at, _)| {
        let rest = command[at + 3..].trim_start();
        let end = rest
            .find(|c: char| c.is_whitespace() || ";|&)".contains(c))
            .unwrap_or(rest.len());
        let word = rest[..end].trim_matches(|c| c == '"');
        match rest.starts_with('\'') {
            true => None,
            false => secret_reference(word, own, false),
        }
    })
}

// ---------------------------------------------------------------------------------------
// Programs that show none of their standard input
// ---------------------------------------------------------------------------------------

/// Commands that read a password, a token or a key from standard input and print none of it: the
/// program, the words its command line has in this order, and the options of which it has one, if
/// it needs any.
const SILENT_READERS: &[(&str, &[&str], &[&str])] = &[
    // Logins
    ("buildah", &["login"], &["--password-stdin"]),
    ("cosign", &["login"], &["--password-stdin"]),
    ("crane", &["auth", "login"], &["--password-stdin"]),
    ("docker", &["login"], &["--password-stdin"]),
    ("gh", &["auth", "login"], &["--with-token"]),
    ("glab", &["auth", "login"], &["--stdin"]),
    ("gpg", &[], &["--import", "--passphrase-fd"]),
    ("helm", &["login"], &["--password-stdin"]),
    ("nerdctl", &["login"], &["--password-stdin"]),
    ("npm", &["login"], &[]),
    ("npm", &["adduser"], &[]),
    ("oras", &["login"], &["--password-stdin"]),
    ("podman", &["login"], &["--password-stdin"]),
    ("skopeo", &["login"], &["--password-stdin"]),
    ("ssh-add", &["-"], &[]),
    // Stores of secrets
    ("docker", &["secret", "create", "-"], &[]),
    ("fly", &["secrets", "import"], &[]),
    ("flyctl", &["secrets", "import"], &[]),
    ("gcloud", &["secrets"], &["--data-file=-"]),
    ("podman", &["secret", "create", "-"], &[]),
    ("vercel", &["env", "add"], &[]),
    ("wrangler", &["secret", "put"], &[]),
    // Counts and digests
    ("b2sum", &[], &[]),
    ("cksum", &[], &[]),
    ("md5sum", &[], &[]),
    ("openssl", &["dgst"], &[]),
    ("sha1sum", &[], &[]),
    ("sha256sum", &[], &[]),
    ("sha512sum", &[], &[]),
    ("shasum", &[], &[]),
    ("wc", &[], &[]),
];

/// Directories of installed programs.
const PROGRAM_DIRS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/opt/"];

/// Whether `cmd` runs its program by name or from a directory of installed ones.
fn is_installed(cmd: &SimpleCommand) -> bool {
    let first = cmd.words.first().filter(|w| !w.dynamic);
    first.is_some_and(|w| {
        !w.text.contains('/') || PROGRAM_DIRS.iter().any(|dir| w.text.starts_with(dir))
    })
}

/// Whether `cmd` is one of [`SILENT_READERS`], also through a package runner, or a quiet search.
fn is_silent_reader(cmd: &SimpleCommand) -> bool {
    let start = package_command_at(&cmd.words).unwrap_or_default();
    let words: Vec<&str> = cmd.words.iter().skip(start).map(|w| &*w.text).collect();
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    let program = shell::base_name(program);
    let listed = SILENT_READERS.iter().any(|(name, needed, options)| {
        let mut given = args.iter();
        *name == program
            && needed.iter().all(|word| given.any(|w| w == word))
            && (options.is_empty() || args.iter().any(|w| options.contains(w)))
    });
    is_installed(cmd) && (listed || searches_quietly(cmd))
}

/// Whether `cmd` is a `grep` that prints only counts, names of files or nothing.
fn searches_quietly(cmd: &SimpleCommand) -> bool {
    matches!(cmd.program().as_str(), "grep" | "egrep" | "fgrep" | "rg")
        && cmd.words.iter().skip(1).any(|w| {
            let cluster = w.text.strip_prefix('-').filter(|c| !c.starts_with('-'));
            cluster.is_some_and(|c| c.contains(['q', 'c', 'l', 'L']))
                || matches!(w.text.as_str(), "--quiet" | "--silent" | "--count")
        })
}

/// Whether nothing on the line makes a program's name run something else, or prints the commands
/// as they run: a function, an alias, `set -x`.
fn runs_as_named(command: &str, parsed: &Parsed) -> bool {
    !parsed.unparseable
        && !parsed.opaque
        && !super::turns_on_tracing(parsed)
        && !redefines_commands(command, parsed)
}

/// Whether what the command at `parsed.commands[at]` prints only goes to the standard input of a
/// program that shows none of it ([`is_silent_reader`]): its output is a pipe and nothing else, and
/// that program reads the pipe. A command in the program's own words may stand between them, if it
/// has no pipe.
fn is_swallowed(parsed: &Parsed, at: usize) -> bool {
    let Some(streams) = parsed.streams_of(at) else {
        return false;
    };
    let next = (at + 1..parsed.commands.len()).find(|&next| {
        let streams = parsed.streams_of(next);
        streams.is_none_or(|s| s.pipes_in || s.pipes_out)
    });
    let swallows = |next: usize| {
        let redirected = |r: &Redirection| r.op.starts_with('<');
        let streams = parsed.streams_of(next);
        streams.is_some_and(|s| s.pipes_in && !s.redirections.iter().any(redirected))
            && parsed.commands.get(next).is_some_and(is_silent_reader)
    };
    streams.pipes_out && streams.redirections.is_empty() && next.is_some_and(swallows)
}

/// Whether every here-string of the line that holds a secret-named variable is read by a program
/// that shows none of it ([`is_silent_reader`]).
fn herestrings_swallowed(command: &str, parsed: &Parsed, own: &Names) -> bool {
    let mut seen = 0;
    let swallowed = parsed.streams.iter().all(|streams| {
        let given = streams.redirections.iter().filter(|r| r.op == "<<<");
        let given: Vec<&Word> = given.filter_map(|r| r.target.as_ref()).collect();
        seen += given.len();
        let cmd = parsed.commands.get(streams.command);
        cmd.is_some_and(is_silent_reader)
            || given
                .iter()
                .all(|w| secret_reference(&w.text, own, false).is_none())
    });
    swallowed && seen == command.matches("<<<").count() && runs_as_named(command, parsed)
}

// ---------------------------------------------------------------------------------------
// Values that only go into a file
// ---------------------------------------------------------------------------------------

/// Programs that print what they read from a pipe, whole, decoded or in part, and nothing of it to
/// their standard error.
const PASS_ON: &[&str] = &[
    "base32", "base64", "cut", "fold", "gunzip", "gzip", "head", "jq", "openssl", "tail", "tee",
    "tr", "xxd",
];

/// Programs that show the files they are given, or their standard input.
const SHOW: &[&str] = &[
    "awk",
    "base32",
    "base64",
    "bat",
    "bc",
    "bzcat",
    "cat",
    "cmp",
    "column",
    "comm",
    "cpp",
    "cut",
    "dc",
    "dd",
    "diff",
    "ed",
    "egrep",
    "ex",
    "exec",
    "expand",
    "fgrep",
    "fmt",
    "fold",
    "gawk",
    "glow",
    "grep",
    "gron",
    "gunzip",
    "gzip",
    "head",
    "hexdump",
    "hexyl",
    "highlight",
    "iconv",
    "join",
    "jq",
    "less",
    "look",
    "m4",
    "mapfile",
    "mawk",
    "mdcat",
    "more",
    "nl",
    "nvim",
    "od",
    "openssl",
    "paste",
    "pr",
    "ptx",
    "pygmentize",
    "read",
    "readarray",
    "rev",
    "sed",
    "sort",
    "split",
    "strings",
    "tac",
    "tail",
    "tee",
    "textutil",
    "tr",
    "ul",
    "unexpand",
    "uniq",
    "uuencode",
    "vi",
    "view",
    "vim",
    "xmllint",
    "xxd",
    "xzcat",
    "yq",
    "zcat",
];

/// Programs that show what is in a folder they are not given.
const SHOW_FOLDERS: &[&str] = &["7z", "7za", "ack", "ag", "cpio", "pax", "rg", "tar", "zip"];

/// Programs that run another one, which can show a file.
const RUN_OTHERS: &[&str] = &[
    "busybox", "chroot", "docker", "flock", "nerdctl", "parallel", "podman", "script", "toybox",
    "watch",
];

/// Programs that run the code they are given and are no interpreter of the parser.
const RUN_CODE: &[&str] = &[
    "elixir", "erl", "escript", "expect", "ghc", "groovy", "guile", "racket", "sbcl", "scala",
    "swift",
];

/// Words of code that reads files which it does not name.
const LISTS_FILES: &[&str] = &["argv", "glob", "listdir", "readdir", "scandir", "walk"];

/// The files of a line that hold a secret, by the last part of their paths; none for a name that the
/// line does not spell out.
type Files = Vec<Option<String>>;

fn file_name(path: &str) -> Option<String> {
    let name = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    let spelled = !name.is_empty() && !name.contains(['$', '`', '*', '?', '[', '{', '~', '(']);
    spelled.then(|| name.to_string())
}

/// Whether `path` may name one of `files`, or a folder that has one in it.
fn may_be(path: &str, files: &Files) -> bool {
    let name = file_name(path);
    let folder = path.ends_with('/') || matches!(name.as_deref(), Some("." | ".."));
    let one = |file: &Option<String>| match (file, &name) {
        (Some(file), Some(name)) => file == name,
        _ => true,
    };
    folder || files.iter().any(one)
}

/// The files that what the command at `parsed.commands[at]` prints goes into, also through
/// [`PASS_ON`], when it goes nowhere else and nothing on the line can show one of them ([`shows`]). The
/// write rules judge an env file. A template of one is there to be shared.
fn goes_into_files(parsed: &Parsed, at: usize) -> Option<Vec<String>> {
    let printer = parsed.commands.get(at)?;
    if printer.program() == "printf" && !super::printf_format_is_plain(printer) {
        return None;
    }
    let (targets, last) = written_by(parsed, at)?;
    let template = |file: &String| {
        let name = file.rsplit('/').next().unwrap_or(file);
        name.starts_with(".env") && secretpath::classify(file) != Class::Env
    };
    // `ln -s /dev/stdout x`, `cp x /dev/stderr`
    let words = parsed.commands.iter().flat_map(|cmd| &cmd.words);
    let mut words = words.map(|word| &word.text).chain(&parsed.assigned_values);
    if targets.iter().any(template) || words.any(|word| is_terminal(word)) {
        return None;
    }
    let mut files: Files = targets.iter().map(|file| file_name(file)).collect();
    // Not once a filter has changed it, nor when the shell prints what it reads.
    let assigns = at == last && sets_variable(printer) && !echoes_input(parsed);
    // A file that gets the text of one is one, whatever the order in a loop.
    loop {
        let known = files.len();
        for other in (0..parsed.commands.len()).filter(|other| !(at..=last).contains(other)) {
            let copies = copied_to(parsed, other, &files);
            let shown = shows(parsed, other, &files, assigns);
            match written_by(parsed, other) {
                Some((targets, _)) if shown => {
                    let targets = targets.iter().map(|file| file_name(file));
                    files.extend(
                        targets
                            .filter(|file| !files.contains(file))
                            .collect::<Files>(),
                    );
                }
                _ if shown && !is_swallowed(parsed, other) => return None,
                _ => {}
            }
            files.extend(
                copies
                    .into_iter()
                    .filter(|file| !files.contains(file))
                    .collect::<Files>(),
            );
        }
        if files.len() == known {
            break;
        }
    }
    // The redirect of a compound command, of a substitution (`$(<file)`), and `xargs -a`.
    let redirects = parsed.streams.iter().flat_map(|s| &s.redirections);
    let own = redirects
        .filter(|r| matches!(r.op.as_str(), "<" | "<>"))
        .count();
    let others = parsed
        .input_files
        .iter()
        .filter(|_| parsed.input_files.len() > own);
    let read = others
        .chain(&parsed.arg_files)
        .any(|file| may_be(file, &files));
    (!read).then_some(targets)
}

/// Whether `path` is where a command prints to, or the terminal.
fn is_terminal(path: &str) -> bool {
    let devices = ["/dev/std", "/dev/fd", "/dev/tty", "/dev/pts"];
    devices.iter().any(|device| path.starts_with(device))
        || (path.starts_with("/proc/") && path.contains("/fd"))
}

/// Whether the shell prints the lines it reads: `set -v`, `bash -v`, `set -o verbose`.
fn echoes_input(parsed: &Parsed) -> bool {
    parsed.commands.iter().any(|cmd| {
        let shell = cmd.program() == "set" || secrets::is_shell_program(&cmd.program());
        shell
            && cmd.words.iter().skip(1).any(|w| {
                let letters = w.text.strip_prefix('-').filter(|c| !c.starts_with('-'));
                w.text == "verbose" || letters.is_some_and(|c| c.contains('v'))
            })
    })
}

/// Whether the text that `echo` or `printf` prints sets a variable, as a file for a shell to read does.
fn sets_variable(cmd: &SimpleCommand) -> bool {
    let mut words = cmd
        .words
        .iter()
        .skip(1)
        .map(|w| w.text.trim_start_matches("export "));
    words.any(|text| {
        let before = text.split(['$', '%']).next().unwrap_or_default();
        let name = before.split('=').next().unwrap_or_default();
        before.contains('=') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The names that the command at `parsed.commands[at]` gives what may be one of `files`.
fn copied_to(parsed: &Parsed, at: usize, files: &Files) -> Files {
    let cmd = parsed.commands.get(at);
    let copies = |cmd: &&SimpleCommand| {
        matches!(
            cmd.program().as_str(),
            "cp" | "install" | "ln" | "mv" | "rsync" | "scp"
        )
    };
    let Some(cmd) = cmd.filter(copies) else {
        return Files::new();
    };
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let to = relocation_destinations(&words);
    let (to, from): (Vec<_>, Vec<_>) = words
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, word)| !word.starts_with('-'))
        .partition(|(i, _)| to.contains(i));
    let names = |words: &[(usize, &&str)]| -> Files {
        words.iter().map(|(_, word)| file_name(word)).collect()
    };
    let one = |words: &[(usize, &&str)]| words.iter().any(|(_, word)| may_be(word, files));
    let mut found = Files::new();
    if one(&from) {
        found.extend(names(&to));
    }
    // What is written through a link is in the file it leads to.
    if cmd.program() == "ln" && one(&to) {
        found.extend(names(&from));
    }
    found
}

/// The files that the pipe after `parsed.commands[at]` writes what that prints to, and the last command
/// of it. None when some of it goes elsewhere.
fn written_by(parsed: &Parsed, at: usize) -> Option<(Vec<String>, usize)> {
    let mut files = Vec::new();
    let mut at = at;
    loop {
        let streams = parsed.streams_of(at)?;
        let cmd = parsed.commands.get(at)?;
        if cmd.program() == "tee" {
            let given = cmd
                .words
                .iter()
                .skip(1)
                .filter(|w| !w.text.starts_with('-'));
            files.extend(given.map(|word| word.text.clone()));
        }
        let onto = streams
            .redirections
            .iter()
            .filter(|r| super::redirects_stdout(r));
        let onto: Vec<&Redirection> = onto.collect();
        match onto.as_slice() {
            [] if streams.pipes_out => {
                at += 1;
                let piped = parsed.streams_of(at).is_some_and(|s| s.pipes_in);
                let program = parsed.commands.get(at)?.program();
                if !piped || !PASS_ON.contains(&program.as_str()) {
                    return None;
                }
            }
            [only] if !streams.pipes_out => {
                let target = only.target.as_ref().map(|word| word.text.as_str())?;
                let file = matches!(only.op.as_str(), ">" | ">>" | ">|" | "&>" | "&>>");
                let device = target.starts_with("/proc/")
                    || (target.starts_with("/dev/") && target != "/dev/null");
                if !file || device {
                    return None;
                }
                files.extend((target != "/dev/null").then(|| target.to_string()));
                return Some((files, at));
            }
            _ => return None,
        }
    }
}

/// Whether the command at `parsed.commands[at]` can show one of `files`: a program for that ([`SHOW`])
/// which the line gives another file than these shows none, nor does a program of another kind.
/// `assigns` says that a shell can read the file without saying what is in it.
fn shows(parsed: &Parsed, at: usize, files: &Files, assigns: bool) -> bool {
    let Some(cmd) = parsed.commands.get(at) else {
        return false;
    };
    let program = cmd.program();
    let program = program.as_str();
    let words = || cmd.words.iter().skip(1);
    let named = |text: &str| {
        files
            .iter()
            .flatten()
            .any(|file| text.contains(file.as_str()))
    };
    let option = |letters: &[char]| {
        words().any(|w| {
            w.text
                .strip_prefix('-')
                .is_some_and(|c| !c.starts_with('-') && c.contains(letters))
        })
    };
    let given = || {
        words().any(|w| match w.text.starts_with('-') {
            true => named(&w.text) || (w.dynamic && w.text.contains('=')),
            false => may_be(w.text.rsplit('=').next().unwrap_or(&w.text), files),
        })
    };
    let streams = parsed.streams_of(at);
    let mut inputs = streams.into_iter().flat_map(|s| &s.redirections);
    let mut reads = || {
        inputs.any(|r| {
            let target = r.target.as_ref().map_or("", |target| target.text.as_str());
            matches!(r.op.as_str(), "<" | "<>" | "<&") && may_be(target, files)
        })
    };
    // `cat k.txt` in the words of another program, also in one of them.
    let run_there = || {
        let mut parts = words().flat_map(|w| w.text.split_whitespace());
        let shown = parts.any(|part| SHOW.contains(&shell::base_name(part).as_str()));
        shown && parts.any(|part| may_be(part.trim_matches(['"', '\'', ';']), files))
    };
    // `wc --files0-from=k.txt` shows the lines that are no names.
    let lists = || {
        let short = matches!(program, "date" | "file") && option(&['f']);
        short
            || words().any(|w| {
                ["files0-from", "--files-from", "--file="]
                    .iter()
                    .any(|o| w.text.contains(o))
            })
    };
    // Run as a program, the shell that reads it shows the lines it does not know.
    let itself = cmd.words.first().is_some_and(|w| {
        let name = file_name(&w.text).filter(|_| w.text.contains('/'));
        name.is_some() && files.contains(&name)
    });
    match program {
        _ if itself => !assigns,
        "date" | "du" | "file" | "wc" => lists() && given(),
        "envsubst" => reads(),
        "find" if lists() => given(),
        "grep" | "egrep" | "fgrep" | "rg" if searches_quietly(cmd) => false,
        "grep" | "egrep" | "fgrep" | "diff" if option(&['r', 'R']) => true,
        "find" | "fd" | "fdfind" => words().any(|w| {
            let text = w.text.trim_start_matches('-');
            text.starts_with("exec")
                || text.starts_with("ok")
                || matches!(w.text.as_str(), "-x" | "-X")
        }),
        "git" => {
            let has = |list: &[&str]| words().any(|w| list.contains(&w.text.as_str()));
            let all = has(&["-A", "--all", "-u", "-a", "-am", "."]);
            has(&["diff", "show", "grep", "cat-file", "blame", "stash", "log"])
                || (has(&["add", "commit", "stage"]) && (all || given()))
        }
        "." | "source" => !assigns && given(),
        _ if SHOW_FOLDERS.contains(&program) => true,
        _ if SHOW.contains(&program) => given() || reads(),
        _ if RUN_OTHERS.contains(&program) => run_there(),
        _ if RUN_CODE.contains(&program) => words().any(|w| named(&w.text)),
        _ if shell::is_interpreter(program) || secrets::is_shell_program(program) => {
            let code = words().any(|w| {
                named(&w.text) || LISTS_FILES.iter().any(|word| w.text.contains(word)) || w.dynamic
            });
            !assigns && (code || reads())
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------------------

/// Options with a header or credentials.
const HEADER_OPTIONS: &[(&str, &[&str])] = &[
    (
        "curl",
        &[
            "-H",
            "--header",
            "-u",
            "--user",
            "--oauth2-bearer",
            "-b",
            "--cookie",
        ],
    ),
    (
        "wget",
        &[
            "--header",
            "--user",
            "--password",
            "--http-user",
            "--http-password",
        ],
    ),
    ("gh", &["-H", "--header"]),
    ("grpcurl", &["-H", "-rpc-header"]),
    ("websocat", &["-H", "--header"]),
    ("wscat", &["-H", "--header"]),
    ("xh", &["-a", "--auth"]),
];

/// Filters that encode, cut or sign the text they read.
const ENCODERS: &[&str] = &[
    "base64",
    "cut",
    "head",
    "jq",
    "openssl",
    "sha256sum",
    "shasum",
    "tail",
    "tr",
    "xxd",
];

/// `command` without the substitutions that only print a value for a header or credentials of a
/// request, directly or through a variable that is used nowhere else.
fn without_headers(command: &str, parsed: &Parsed) -> String {
    if !runs_as_named(command, parsed) {
        return command.to_string();
    }
    let mut headers = Vec::new();
    let mut assigned = Vec::new();
    read_headers(command, 0, &mut headers, &mut assigned);
    let used_in_headers = |name: &str| -> usize {
        let mentions = headers.iter().map(|text| variable_mentions(text, name));
        mentions.sum()
    };
    let only_there = |name: &str| variable_mentions(command, name) == 1 + used_in_headers(name);
    let values: Vec<&String> = headers
        .iter()
        .chain(assigned.iter().filter_map(|(name, value)| {
            let used = used_in_headers(name) > 0 && only_there(name);
            used.then_some(value)
        }))
        .collect();
    let made: Vec<String> = values
        .iter()
        .flat_map(|text| cut_substitutions(text, true).1)
        .filter(|script| makes_value(script))
        .collect();
    let mut left = command.to_string();
    for script in &made {
        let text = format!("$({script})");
        // Not when the same text is also somewhere else.
        let here = made.iter().filter(|other| *other == script).count();
        if left.matches(&text).count() == here {
            left = left.replace(&text, "made");
        }
    }
    left
}

/// Collect the header words of the requests in `script` ([`HEADER_OPTIONS`]), also in its
/// substitutions, and the variables its statements set, with their values, as written.
fn read_headers(
    script: &str,
    depth: usize,
    headers: &mut Vec<String>,
    assigned: &mut Vec<(String, String)>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    for stages in split_statements(script) {
        for stage in &stages {
            let words = raw_words(Head::of(stage).command);
            let start = words.iter().position(|w| assignment(w).is_none());
            let words = words.get(start.unwrap_or(words.len())..).unwrap_or(&words);
            headers.extend(header_words(words));
            if stages.len() == 1 && matches!(words.first().map(|w| &**w), None | Some("export")) {
                let values = sets(stage).into_iter();
                assigned.extend(values.filter_map(|(name, value)| Some((name, value?))));
            }
            for inner in cut_substitutions(stage, true).1 {
                read_headers(&inner, depth + 1, headers, assigned);
            }
        }
    }
}

/// The words of a command line, as written, that are a header or credentials of a request.
fn header_words(words: &[String]) -> Vec<String> {
    let Some(program) = words.first().map(|w| shell::base_name(unquoted(w))) else {
        return Vec::new();
    };
    if program == "git" {
        let extra = |w: &&String| {
            let name = unquoted(w).split('=').next().unwrap_or_default();
            let name = name.to_ascii_lowercase();
            name.starts_with("http.") && name.ends_with("extraheader")
        };
        let values = words.iter().skip_while(|w| *w != "-c").skip(1);
        return values.filter(extra).cloned().collect();
    }
    let Some((_, options)) = HEADER_OPTIONS.iter().find(|(name, _)| *name == program) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (at, word) in words.iter().enumerate().skip(1) {
        let is_option = |text: &str| options.contains(&text);
        // `-sH "…"`: the last letter of a cluster takes the next word.
        let cluster = word.strip_prefix('-').filter(|c| !c.starts_with('-'));
        let last = cluster.and_then(|c| c.chars().next_back());
        let letters = cluster.is_some_and(|c| c.chars().all(|c| c.is_ascii_alphabetic()));
        if is_option(word) || (letters && last.is_some_and(|l| is_option(&format!("-{l}")))) {
            found.extend(words.get(at + 1).cloned());
        } else if word
            .split_once('=')
            .is_some_and(|(name, _)| is_option(name))
        {
            found.push(word.clone());
        }
    }
    found
}

/// Whether a script only prints text, as it is or encoded ([`ENCODERS`]), also after loading the
/// variables it uses (`source .env && echo $KEY`).
fn makes_value(script: &str) -> bool {
    let parsed = shell::parse(script);
    let known = |cmd: &SimpleCommand| {
        let program = cmd.program();
        let prints = |w: &Word| w.text == "-v";
        match program.as_str() {
            "printf" => !cmd.words.get(1).is_some_and(prints),
            "echo" | "print" | "source" | "." | "true" => true,
            program => ENCODERS.contains(&program) || secrets::NAMERS.contains(&program),
        }
    };
    !parsed.unparseable
        && !parsed.too_deep
        && !parsed.opaque
        && !parsed.commands.is_empty()
        && parsed.output_files.iter().all(|file| file == "/dev/null")
        && parsed.input_files.is_empty()
        && !script.contains("<<")
        && parsed.commands.iter().all(|c| is_installed(c) && known(c))
}

// ---------------------------------------------------------------------------------------
// Variables the line sets itself
// ---------------------------------------------------------------------------------------

/// How deep into substitutions and groups a line is read.
const MAX_DEPTH: usize = 8;

/// The secret-named variables of the line that hold no secret: it sets them itself, each time to
/// something that is none, and before every use, on every way there.
fn own_names(command: &str) -> Names {
    let mut own = Own {
        functions: defined(command),
        ..Own::default()
    };
    own.read(command, &Names::new(), 0);
    // A use that was not read may be anywhere.
    let used = secrets::expanded_names(command);
    let count = |names: &[&str], name: &str| names.iter().filter(|used| **used == name).count();
    let read: Vec<&str> = own.uses.iter().map(String::as_str).collect();
    let named = own.set.iter().filter(|name| is_secret_variable(name));
    let missed = named.filter(|name| count(&used, name) != count(&read, name));
    let missed: Vec<String> = missed.cloned().collect();
    own.secret.extend(missed);
    own.names()
}

/// The names of the functions a line defines anywhere (`f()`, `function f`), in lower case like
/// [`SimpleCommand::program`].
fn defined(command: &str) -> Names {
    let name = |c: char| !(c.is_whitespace() || "(){};|&<>\"'`$".contains(c));
    let parens = command.match_indices('(').filter_map(|(at, _)| {
        let closed = command[at + 1..].trim_start().starts_with(')');
        let before = command[..at].trim_end();
        let start = before.trim_end_matches(name).len();
        closed.then(|| &before[start..])
    });
    let keyword = command.match_indices("function ").map(|(at, word)| {
        let rest = command[at + word.len()..].trim_start();
        &rest[..rest.len() - rest.trim_start_matches(name).len()]
    });
    let names = parens.chain(keyword).filter(|name| !name.is_empty());
    names.map(str::to_ascii_lowercase).collect()
}

/// What [`own_names`] has read of a line.
#[derive(Default)]
struct Own {
    /// The functions it defines.
    functions: Names,
    /// The variables it sets.
    set: Names,
    /// Those that are set to a secret, and the secret-named ones that are set to what may be one
    /// or used where they may not be set.
    secret: Names,
    /// The variables each one's values are made of.
    made_of: Vec<(String, String)>,
    /// The uses of a secret-named variable seen where it is set.
    uses: Vec<String>,
    /// A statement that can set any variable may run before one that is read before it.
    lost: bool,
}

/// The parameters a function or a script is given, among the names of variables.
const PARAMETERS: &str = "@";

/// The statements of a script or of a compound command.
struct Scope {
    /// Set whichever of its statements so far have run.
    always: Names,
    /// Set when the next statement runs: what the ones joined to it with `&&` have set too.
    now: Names,
    /// Set before the statements joined with `&&` and `||`, whichever of them failed.
    before: Names,
    /// Set where it starts, and so at the start of its other branches.
    start: Names,
    /// Set by each of its branches so far, and whether the last one is an `else`.
    branches: Option<Names>,
    otherwise: bool,
    /// What its last statement is followed by.
    joint: Joint,
    /// A `case`: its branches are read as one after the other.
    case: bool,
    /// A loop or the body of a function: it can run again, after what is read next.
    again: bool,
    /// It has a process of its own.
    apart: bool,
}

impl Scope {
    fn new(set: &Names) -> Scope {
        Scope {
            always: set.clone(),
            now: set.clone(),
            before: set.clone(),
            start: set.clone(),
            branches: None,
            otherwise: false,
            joint: Joint::Then,
            case: false,
            again: false,
            apart: false,
        }
    }

    /// The next statement starts, with the stage `text`.
    fn next(&mut self, text: &str) {
        match self.joint {
            Joint::And => {}
            Joint::Or => self.now = self.before.clone(),
            Joint::Then | Joint::Background => {
                self.now = self.always.clone();
                self.before = self.always.clone();
            }
        }
        let word = text.split_whitespace().next();
        if matches!(word, Some("else" | "elif")) {
            let set = std::mem::replace(&mut self.always, self.start.clone());
            self.branches = Some(match &self.branches {
                Some(others) => others & &set,
                None => set,
            });
            self.otherwise = word == Some("else");
            self.now = self.start.clone();
            self.before = self.start.clone();
        }
    }

    /// The statement that has started sets `name`.
    fn set(&mut self, name: &str) {
        if self.case || self.joint == Joint::Or {
            return;
        }
        self.now.insert(name.to_string());
        if self.joint != Joint::And {
            self.always.insert(name.to_string());
        }
    }

    /// What it sets whichever branch runs, for the one it is in.
    fn set_in_all(&self) -> Names {
        match &self.branches {
            Some(others) if self.otherwise && !self.apart => others & &self.always,
            _ => Names::new(),
        }
    }

    fn clear(&mut self) {
        self.always.clear();
        self.now.clear();
        self.before.clear();
        self.start.clear();
        self.branches = None;
    }
}

impl Own {
    /// Read `script`, in a process where the variables in `set` are set.
    fn read(&mut self, script: &str, set: &Names, depth: usize) {
        if depth > MAX_DEPTH {
            self.lost = true;
            return;
        }
        let statements = joined_statements(script);
        let mut scopes = vec![Scope::new(set)];
        for (number, (stages, joint)) in statements.iter().enumerate() {
            let apart = stages.len() > 1 || *joint == Joint::Background;
            for (at, stage) in stages.iter().enumerate() {
                let head = Head::of(stage);
                for closing in 1..=head.closes {
                    let closed = scopes.pop().filter(|_| !scopes.is_empty());
                    let (Some(closed), Some(scope)) = (closed, scopes.last_mut()) else {
                        self.lost = true;
                        return;
                    };
                    if !apart || closing < head.closes {
                        closed.set_in_all().iter().for_each(|name| scope.set(name));
                    }
                }
                let Some(scope) = scopes.last_mut() else {
                    return;
                };
                if at == 0 && head.closes == 0 {
                    scope.next(stage);
                }
                let now = scope.now.clone();
                scopes.extend((0..head.opens).map(|_| Scope {
                    case: head.case,
                    again: head.again,
                    apart: at > 0,
                    ..Scope::new(&now)
                }));
                if let Some(inner) = group(head.command) {
                    self.read(inner, &now, depth + 1);
                    continue;
                }
                self.read_stage(stage, &now, depth);
                let words = raw_words(head.command);
                if sets_any(&words) {
                    self.lost |= scopes.iter().any(|scope| scope.again);
                    scopes.iter_mut().for_each(Scope::clear);
                }
                // `TOKEN=x | a` sets it in a process of its own, also right after a `{`. The last
                // stage has one in bash, and none in zsh.
                let last = at + 1 == stages.len() && *joint != Joint::Background;
                if !sets_shell(&head) || !last {
                    continue;
                }
                let here = !apart || head.opens > 0;
                let builtin = words.iter().find(|w| assignment(w).is_none());
                let builtin = builtin.map(String::as_str).unwrap_or_default();
                let refers = words.iter().any(|w| w == "-n") && builtin != "read";
                for (name, value) in sets(stage) {
                    // Another name says nothing of what its value may be.
                    let named = is_secret_variable(&name);
                    let harmless = match &value {
                        Some(value) => {
                            let parts = cut_substitutions(value, true);
                            self.is_no_secret(&name, parts, head.list || !named)
                        }
                        None => match input_of(&statements, number, at) {
                            Some(script) => self.names_only(&name, &script),
                            None => !named,
                        },
                    };
                    // `declare -n TOKEN=API_KEY`
                    if !harmless || (refers && !head.list) {
                        self.secret.insert(name.clone());
                    }
                    // Bash 3 has no `mapfile`: the variable stays that of the environment.
                    let known = builtin != "mapfile" || name.contains(char::is_lowercase);
                    if let Some(scope) = scopes.last_mut().filter(|_| here && known) {
                        scope.set(&name);
                    }
                    self.set.insert(name);
                }
            }
            if let Some(scope) = scopes.last_mut() {
                scope.joint = *joint;
            }
        }
        self.lost |= scopes.len() > 1;
    }

    /// Read what a stage uses where the variables in `set` are set, and the scripts it runs in
    /// processes of their own: its substitutions, and that of a `sh -c '…'`.
    fn read_stage(&mut self, stage: &str, set: &Names, depth: usize) {
        let mut text = stage.to_string();
        let parsed = shell::parse(stage);
        for cmd in &parsed.commands {
            let args = cmd.words.get(1..).unwrap_or_default();
            let script = shell::c_script(&cmd.program(), args).filter(|script| !script.dynamic);
            if let Some(script) = script {
                text = text.replacen(&script.text, "", 1);
                self.read(&script.text, set, depth + 1);
            }
            if script.is_some() || self.functions.contains(&cmd.program()) {
                for word in args {
                    let parts = cut_substitutions(&word.text, false);
                    if !self.is_no_secret(PARAMETERS, parts, true) {
                        self.secret.insert(PARAMETERS.to_string());
                    }
                }
            }
        }
        let (text, scripts) = cut_substitutions(&text, true);
        let used = secrets::expanded_names(&text).into_iter();
        // `KEY+=x` keeps the value it has.
        let words = raw_words(&text);
        let added = words
            .iter()
            .filter_map(|w| w.split_once("+=").map(|(name, _)| name));
        for name in used.filter(|name| is_secret_variable(name)) {
            match set.contains(name) {
                true => self.uses.push(name.to_string()),
                false => self.secret.extend([name.to_string()]),
            }
        }
        let unset = added.filter(|name| !set.contains(*name));
        self.secret.extend(unset.map(str::to_string));
        for inner in &scripts {
            self.read(inner, set, depth + 1);
        }
    }

    /// Whether a value, its text and the scripts in it, is no secret when the variables it is made
    /// of are none. `list` says that it is the words of a loop.
    fn is_no_secret(&mut self, name: &str, value: (String, Vec<String>), list: bool) -> bool {
        let (text, scripts) = value;
        self.make(name, &text);
        !secrets::expands_indirectly(&text)
            && scripts.iter().all(|script| match arithmetic(script) {
                Some(words) => !words,
                None if list => self.names_only(name, script),
                // `TOKEN=$(./next-id)`: an account or a number as often as a secret.
                None if !redact::names_no_account(name) && !may_print_token(script) => {
                    self.names_only(name, script)
                }
                None => self.is_public(name, script),
            })
    }

    /// Note that a value of `name` is made of the variables and parameters `text` uses.
    fn make(&mut self, name: &str, text: &str) {
        let used = secrets::expanded_names(text).into_iter();
        let given = secrets::expands_parameters(text).then_some(PARAMETERS);
        self.made_of.extend(
            used.chain(given)
                .map(|used| (name.to_string(), used.to_string())),
        );
    }

    /// [`Own::make`] for what the commands of a script can print of their own words: not what a
    /// request is sent, or a test.
    fn make_of_words(&mut self, name: &str, parsed: &Parsed) {
        for cmd in &parsed.commands {
            if !KEEP_ARGUMENTS.contains(&cmd.program().as_str()) {
                cmd.words.iter().for_each(|w| self.make(name, &w.text));
            }
        }
        for value in &parsed.assigned_values {
            self.make(name, value);
        }
        let targets = parsed.streams.iter().flat_map(|s| &s.redirections);
        for target in targets.filter_map(|r| r.target.as_ref()) {
            self.make(name, &target.text);
        }
    }

    /// Whether all a script prints is known to be no secret: names, addresses, counts, digests,
    /// the text it is given, or the answer of this machine.
    fn is_public(&mut self, name: &str, script: &str) -> bool {
        let parsed = shell::parse(script);
        self.make_of_words(name, &parsed);
        let public = |(at, cmd): (usize, &SimpleCommand)| {
            let piped = parsed.streams_of(at).is_some_and(|s| s.pipes_in);
            let program = cmd.program();
            let filters = piped
                && FILTERS.contains(&program.as_str())
                && !secrets::code_reads_secrets(cmd, &[]);
            is_installed(cmd)
                && !self.functions.contains(&program)
                && (filters || prints_public(cmd))
        };
        !parsed.unparseable
            && !parsed.too_deep
            && !parsed.opaque
            && parsed.input_files.is_empty()
            && !script.contains("<<")
            && parsed.commands.iter().enumerate().all(public)
    }

    /// Whether nothing a script reads is known to hold secrets: what it prints are the names,
    /// paths and columns a loop goes through.
    fn names_only(&mut self, name: &str, script: &str) -> bool {
        let parsed = shell::parse(script);
        self.make_of_words(name, &parsed);
        // A here-document has text that no word holds.
        let document = script.replace("<<<", "").contains("<<");
        let plain = !document || !script.contains(['`', '(']);
        if document {
            self.make(name, script);
        }
        let secret = |cmd: &SimpleCommand| {
            self.functions.contains(&cmd.program())
                || reader(cmd).is_some()
                || secrets::prints_secrets(cmd).is_some()
                || secrets::code_reads_secrets(cmd, &parsed.stdin_code)
                || operands(cmd).any(names_secret_file)
        };
        let dumps = |stages: &Vec<String>| {
            let mut stages = stages.iter();
            stages.any(|stage| secrets::env_dump(stage).is_some())
        };
        !parsed.unparseable
            && !parsed.too_deep
            && plain
            && !parsed.commands.iter().any(secret)
            && !parsed
                .input_files
                .iter()
                .any(|file| names_secret_file(file))
            && !split_statements(script).iter().any(dumps)
    }

    /// The variables that are no secrets.
    fn names(mut self) -> Names {
        if self.lost {
            return Names::new();
        }
        let elsewhere = |name: &str| is_secret_variable(name) && !self.set.contains(name);
        let used = self.made_of.iter().map(|(_, used)| used);
        self.secret
            .extend(used.filter(|used| elsewhere(used)).cloned());
        loop {
            let secret = |name: &String| self.secret.contains(name);
            let made = self.made_of.iter();
            let made = made.filter(|(name, used)| secret(used) && !secret(name));
            let found: Vec<String> = made.map(|(name, _)| name.clone()).collect();
            if found.is_empty() {
                return &self.set - &self.secret;
            }
            self.secret.extend(found);
        }
    }
}

/// Whether a script speaks of a secret, signs in, or asks another machine, which may answer with one.
fn may_print_token(script: &str) -> bool {
    const SPEAKS: &[&str] = &[
        "auth", "cred", "jwt", "key", "login", "pass", "secret", "session", "sign", "token",
        "vault",
    ];
    let lower = script.to_ascii_lowercase();
    let asks = |cmd: &SimpleCommand| {
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        super::is_network_sink(&words, true)
            || words
                .iter()
                .skip(1)
                .any(|text| super::code_reaches_network(text))
    };
    SPEAKS.iter().any(|word| lower.contains(word)) || shell::parse(script).commands.iter().any(asks)
}

/// Filters that print what they read from a pipe, or a part of it.
const FILTERS: &[&str] = &[
    "awk", "cat", "cut", "egrep", "gawk", "grep", "head", "jq", "rev", "sed", "sort", "tail", "tr",
    "uniq", "xargs",
];

/// Programs that print addresses, names, counts or digests, or the text they are given.
const PUBLIC_PRINTERS: &[&str] = &[
    "[",
    "[[",
    "b2sum",
    "cd",
    "cksum",
    "echo",
    "find",
    "ls",
    "md5",
    "md5sum",
    "printf",
    "realpath",
    "seq",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "shasum",
    "spl-token",
    "test",
    "true",
    "wc",
    "which",
];

/// What `solana` prints of the chain and of the wallet's address. Not its config, whose URL can
/// hold a key.
const SOLANA_VIEWS: &[&str] = &[
    "address",
    "airdrop",
    "balance",
    "block-height",
    "cluster-version",
    "confirm",
    "epoch",
    "epoch-info",
    "genesis-hash",
    "program",
    "slot",
    "transfer",
];

/// Whether all `cmd` prints is known to be no secret.
fn prints_public(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    let mut words = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    let first = words.find(|w| !w.starts_with('-')).unwrap_or_default();
    match program.as_str() {
        // Their values can hold a credential.
        "git" if matches!(first, "config" | "remote") => false,
        "solana" => SOLANA_VIEWS.contains(&first),
        "solana-keygen" => matches!(first, "pubkey" | "verify" | "grind"),
        "anchor" => first == "keys",
        "curl" | "wget" => {
            let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
            secrets::stays_here(&words) == Some(true) && !secrets::signs_in(cmd)
        }
        program => PUBLIC_PRINTERS.contains(&program) || secrets::prints_names(cmd),
    }
}

/// The words of a command that can be files: not the text of a filter's program or pattern.
fn operands(cmd: &SimpleCommand) -> impl Iterator<Item = &str> {
    let program = cmd.program();
    let filters = matches!(
        program.as_str(),
        "awk" | "gawk" | "jq" | "sed" | "grep" | "egrep" | "fgrep" | "rg"
    );
    let words = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    let words = words.filter(|w| !w.starts_with('-'));
    words.skip(usize::from(filters))
}

/// Whether a word names an env file or key material.
fn names_secret_file(word: &str) -> bool {
    let homes = secretpath::homes_resolved();
    let path = secretpath::normalize(word, homes.first().map(String::as_str));
    !matches!(
        secretpath::classify_in_command(word, &homes),
        Class::Plain | Class::Template | Class::Schema
    ) || credpaths::is_credential(std::path::Path::new(&path))
}

/// For the text of an arithmetic expansion, `(i + 1)` in `$((i + 1))`, whether it names a
/// secret-named variable.
fn arithmetic(script: &str) -> Option<bool> {
    let inner = script.strip_prefix('(')?.strip_suffix(')')?;
    let mut words = inner.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    let only_math = inner
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_$ +-*/%()<>=!&|^~,?:#".contains(c));
    only_math.then(|| words.any(is_secret_variable))
}

/// Whether the variables a stage sets ([`sets`]) are the shell's from there on: it runs nothing
/// else, or a builtin that sets them.
fn sets_shell(head: &Head<'_>) -> bool {
    const SETTERS: &[&str] = &[
        "declare",
        "export",
        "local",
        "mapfile",
        "read",
        "readarray",
        "readonly",
        "typeset",
    ];
    let words = raw_words(head.command);
    let mut words = words.iter().skip_while(|w| assignment(w).is_some());
    head.list
        || match words.next().map(String::as_str) {
            None => true,
            Some("printf") => words.next().is_some_and(|w| w == "-v"),
            Some("set") => words.next().is_some_and(|w| w == "--"),
            Some(command) => SETTERS.contains(&command),
        }
}

/// Whether a command can set any variable: it runs code in the shell, or names the variable with
/// an expansion.
fn sets_any(words: &[String]) -> bool {
    let start = words.iter().position(|w| assignment(w).is_none());
    let mut words = words.iter().skip(start.unwrap_or(words.len()));
    let dynamic = |w: &String| w.contains(['$', '`']) && assignment(w).is_none();
    match words.next().map(|w| unquoted(w)) {
        Some("source" | "." | "eval") => true,
        Some("export" | "local" | "declare" | "typeset" | "readonly" | "mapfile" | "readarray") => {
            words.any(dynamic)
        }
        // Not its prompt.
        Some("read") => words
            .take_while(|w| *w != "<")
            .any(|w| dynamic(w) && !w.starts_with(['"', '\''])),
        _ => false,
    }
}

/// What the `read` at `statements[number]`, stage `at`, reads, as a script that prints it: the
/// stages before it, its own redirect, or that of the compound command it opens. `None` when that
/// is the standard input of the line.
fn input_of(statements: &[(Vec<String>, Joint)], number: usize, at: usize) -> Option<String> {
    let (stages, _) = statements.get(number)?;
    if at > 0 {
        return Some(stages.get(..at)?.join(" | "));
    }
    let redirect = |stage: &str| {
        let from = stage.find('<')?;
        stage.get(from..).map(|redirect| format!("cat {redirect}"))
    };
    let stage = stages.first()?;
    if stage.contains('<') {
        return redirect(stage);
    }
    let mut open = Head::of(stage).opens;
    for (stages, _) in statements.get(number + 1..)? {
        for stage in stages {
            let head = Head::of(stage);
            if head.closes > 0 {
                open = open.checked_sub(head.closes)?;
                if open == 0 {
                    return redirect(stage);
                }
            }
            open += head.opens;
        }
    }
    None
}

// ---------------------------------------------------------------------------------------
// Code
// ---------------------------------------------------------------------------------------

/// Interpreter print calls, for code that reads a secret-named variable inside one.
const CODE_PRINTERS: &[&str] = &[
    "print", "console.", "puts", "stdout", "stderr", "warn", "say", "echo", "dump(", "pp ",
];

/// Interpreter env reads followed by the variable name: `os.environ['K']`, `os.getenv("K")`,
/// `process.env.K`, `ENV["K"]`, `$ENV{K}`, `Deno.env.get("K")`, `env::var("K")`.
const CODE_ENV_READS: &[&str] = &[
    "environ[",
    "environ.get(",
    "getenv(",
    "process.env.",
    "process.env[",
    "ENV[",
    "ENV.fetch(",
    "$ENV{",
    "env.get(",
    "env::var(",
];

/// A secret-named variable that interpreter `code` reads ([`CODE_ENV_READS`]) inside a print
/// call ([`CODE_PRINTERS`]) in the same statement (back to the last `;` or newline), unless it
/// prints only something about it ([`asks_about`]), a public part or the answer of a service
/// ([`calls::shows_no_value`]).
pub(super) fn code_prints_secret(code: &str) -> Option<String> {
    env_reads(code).find_map(|read| {
        let before = &code[..read.start];
        let statement = &before[before.rfind([';', '\n']).map_or(0, |p| p + 1)..];
        let lower = statement.to_ascii_lowercase();
        // Ruby's `p ENV["K"]` prints too.
        let ruby_p = lower.trim_start().starts_with("p ");
        let prints = ruby_p || CODE_PRINTERS.iter().any(|p| lower.contains(p));
        let shown = prints
            && !asks_about(statement, &code[read.end..])
            && !calls::shows_no_value(code, read.start, read.end);
        shown.then(|| read.name.to_string())
    })
}

/// A secret-named variable whose value is the result of an expression that `node -p` prints:
/// its last statement is the read itself.
pub(super) fn expression_is_secret(code: &str) -> Option<String> {
    let code = code.trim_end_matches([';', '\n', ' ']);
    let last = code.rfind([';', '\n']).map_or(0, |p| p + 1);
    let last = code[last..].trim_start();
    let read = env_reads(last).find(|read| read.start == 0)?;
    (!asks_about("", &last[read.end..])).then(|| read.name.to_string())
}

/// A read of a secret-named variable in code: the whole expression, with its name.
struct EnvRead<'a> {
    start: usize,
    end: usize,
    name: &'a str,
}

fn env_reads(code: &str) -> impl Iterator<Item = EnvRead<'_>> {
    let texts = Rc::new(calls::texts(code));
    CODE_ENV_READS.iter().flat_map(move |read| {
        // `console.log("process.env.API_KEY is missing")` reads nothing. In Ruby and Perl a string
        // in double quotes can.
        let quoted = ["ENV[", "ENV.fetch(", "$ENV{"].contains(read);
        let texts = Rc::clone(&texts);
        let reads = code.match_indices(read);
        let reads = reads.filter(move |(at, _)| quoted || !secrets::in_spans(&texts, *at));
        reads.filter_map(move |(start, _)| {
            let from = start + read.len();
            let quoted = |c: char| matches!(c, '\'' | '"' | ' ' | '`');
            let name_at =
                from + (code[from..].len() - code[from..].trim_start_matches(quoted).len());
            let length = code[name_at..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(code.len() - name_at);
            let name = &code[name_at..name_at + length];
            if !is_secret_variable(name) {
                return None;
            }
            let close = match read.chars().next_back() {
                Some('[') => ']',
                Some('(') => ')',
                Some('{') => '}',
                _ => {
                    let end = name_at + length;
                    return Some(EnvRead { start, end, name });
                }
            };
            let closed = code[name_at..].find(close).map(|at| at + 1);
            let end = name_at + closed.unwrap_or(length);
            Some(EnvRead { start, end, name })
        })
    })
}

/// What stands before an expression that only its length, its type or whether it is set is taken
/// of.
const ASKS_BEFORE: &[&str] = &[
    "boolean(", "bool(", "len(", "length(", "length", "typeof", "defined", "defined(", "exists",
    "exists(", "isset(", "empty(", "strlen(", " if", " if not", " not", "(not", ".test(",
];

/// What follows one.
const ASKS_AFTER: &[&str] = &[
    ".length",
    "?.length",
    ".size",
    ".nil?",
    ".empty?",
    ".to_s.length",
    ".to_s.size",
    ".startswith(",
    "?.startswith(",
    ".start_with?(",
    ".endswith(",
    "?.endswith(",
    ".includes(",
    "?.includes(",
    "==",
    "!=",
    "is none",
    "is not none",
    "&&",
    "and ",
];

/// Whether only something about the value between `before` and `after` is used: whether it is set
/// or equal to something, its length, its type. `before` is the rest of its statement.
pub(super) fn asks_about(before: &str, after: &str) -> bool {
    let before = before.trim_end().to_ascii_lowercase();
    // The expression in a string it is put into: `${…}`, `#{…}`, `f"{…}"`.
    let open = before.rfind('{').filter(|at| !before[*at..].contains('}'));
    let expression = &before[open.map_or(0, |at| at + 1)..];
    // A quote in a regular expression (`/"/.test(…)`) opens no string.
    let regexes = calls::regexes(expression);
    let quotes = expression
        .match_indices('"')
        .filter(|(at, _)| !regexes.iter().any(|regex| regex.contains(at)));
    let in_text = quotes.count() % 2 == 1;
    let mut owner = expression;
    for part in ["os.", "deno.", "std::", "$_", "$", "_"] {
        owner = owner.strip_suffix(part).unwrap_or(owner);
    }
    let owner = owner.trim_end();
    let mut after = after.trim_start().to_ascii_lowercase();
    // `(process.env.K || '').length`
    if owner.ends_with('(') {
        let or_empty = ["||", "??", "or"].iter().find_map(|or| {
            let rest = after.strip_prefix(or)?.trim_start();
            let rest = rest
                .strip_prefix("''")
                .or_else(|| rest.strip_prefix("\"\""))?;
            rest.trim_start().strip_prefix(')').map(str::to_string)
        });
        after = or_empty.unwrap_or(after);
    }
    let after = after.trim_start();
    let ternary = after
        .strip_prefix('?')
        .is_some_and(|rest| !rest.starts_with(['.', '?']));
    let negated = owner.strip_suffix('!').is_some_and(|rest| {
        rest.is_empty() || rest.ends_with(|c: char| c.is_whitespace() || "(,!:=&|[{?".contains(c))
    });
    !in_text
        && (ternary
            || negated
            || ASKS_BEFORE.iter().any(|asks| owner.ends_with(asks))
            || ASKS_AFTER.iter().any(|asks| after.starts_with(asks)))
}

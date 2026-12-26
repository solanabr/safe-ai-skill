//! Whether a command's program word runs the program its name says.
//!
//! A gate that trusts what a program does by its name (`cat` never makes a link) holds only
//! where the name means that program: a bare name that nothing on the line binds to something
//! else, which is a shell builtin or a file the user cannot change, found through the hook's
//! PATH. A folder the user can change ahead of it is passed over while it holds nothing of that
//! name; one that does voids it, as a file planted there by an earlier call would run instead.
//!
//! What the hook cannot see: a function or an alias from the user's shell startup files, which
//! Claude Code's shell snapshot loads; a PATH those files set differently from the hook's; and a
//! file of the name put in such a folder after the hook judges, by a job an earlier call left
//! running.
//!
//! What no gate judges: what a program found through PATH does once it runs. One planted ahead
//! of the system's does whatever its maker wrote, trusted here or not; this module only decides
//! whether a gate may count on a name doing what the real program does.

use std::ffi::OsStr;

use crate::context::shell::{Parsed, Step, Word};

/// Builtins of bash and zsh, trusted by name: no PATH search reaches them.
const BUILTINS: &[&str] = &[
    "echo", "printf", "cd", "pushd", "popd", "test", "[", "true", "false", ":", "pwd", "export",
    "set", "unset",
];

/// Builtins that change which program a name runs, or that read into the shell code or values
/// that may.
const REBINDERS: &[&str] = &[
    "source",
    ".",
    "eval",
    "alias",
    "hash",
    "enable",
    "disable",
    "builtin",
    "command",
    "autoload",
    "zmodload",
    "emulate",
    "functions",
    "read",
    "mapfile",
    "readarray",
    "declare",
    "typeset",
    "local",
    "readonly",
    "integer",
    "float",
    "let",
    "vared",
    "getopts",
    "zparseopts",
    "zstyle",
    "zformat",
    "strftime",
    "sysread",
    "zstat",
    "getln",
    "trap",
];

/// [`LOOKUP_VARIABLES`] of the environment, as a shell spells them.
const LOOKUP_ENV: &[&str] = &[
    "PATH",
    "FPATH",
    "HOME",
    "ZDOTDIR",
    "BASH_ENV",
    "ENV",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_CMDS",
    "BASH_ALIASES",
];

/// zsh's arrays tied to `PATH` and `FPATH`.
const LOOKUP_PATHS: &[&str] = &["path", "fpath"];

/// zsh's tables of its commands, functions and aliases.
const LOOKUP_TABLES: &[&str] = &["commands", "functions", "aliases", "galiases"];

/// Variables, by lowercase name, through which a shell finds programs, functions or its startup
/// files; zsh's arrays of its commands, functions and aliases, and bash's of its hashed commands
/// and its aliases (`BASH_CMDS`, `BASH_ALIASES`); and the loader's preloads, which run their code
/// in any program. A name starting `bash_func_` hands bash a function.
const LOOKUP_VARIABLES: &[&str] = &[
    "path",
    "fpath",
    "home",
    "zdotdir",
    "bash_env",
    "env",
    "commands",
    "functions",
    "aliases",
    "galiases",
    "ld_preload",
    "ld_library_path",
    "ld_audit",
    "dyld_insert_libraries",
    "dyld_library_path",
    "dyld_framework_path",
    "bash_cmds",
    "bash_aliases",
];

/// `env`'s options that leave the program it runs to be found as the shell finds it: with the
/// environment as it is or emptied (`-i`, `-`), with `-0`, `-v` or `--debug`, or none after `--`.
const ENV_PLAIN: &[&str] = &["-", "--", "-i", "--ignore-environment", "--null", "--debug"];

/// Whether `word`, the program word of a command of the line `parsed`, runs the program its name
/// says: it is bare ([`bare`]), the line leaves names bound as they were ([`may_rebind`]), and
/// it is one of [`BUILTINS`] or a file the hook's PATH leads to safely ([`system_file`]).
pub fn trusted_program(word: &Word, parsed: &Parsed) -> bool {
    trusted_with(word, parsed, std::env::var_os("PATH").as_deref())
}

/// [`trusted_program`] but for the line: `word` is bare and one of [`BUILTINS`] or a file the
/// hook's PATH leads to safely. A gate judging many commands of one line asks [`may_rebind`]
/// once and this for each.
pub fn trusted_name(word: &Word) -> bool {
    bare(word) && known(word, std::env::var_os("PATH").as_deref())
}

fn trusted_with(word: &Word, parsed: &Parsed, path: Option<&OsStr>) -> bool {
    bare(word) && !may_rebind(parsed) && known(word, path)
}

/// One of [`BUILTINS`], or a file `path` leads to safely ([`system_file`]).
fn known(word: &Word, path: Option<&OsStr>) -> bool {
    let name = word.text.as_str();
    let found = |path: &OsStr| crate::localfs::program_once(name, path, || system_file(name, path));
    BUILTINS.contains(&name) || path.is_some_and(found)
}

/// A name the shell looks up as it is: no path, quote, escape or expansion, and no zsh `=name`.
fn bare(word: &Word) -> bool {
    let text = word.text.as_str();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.');
    !word.dynamic
        && !word.quoted
        && (matches!(text, "[" | ":")
            || (text.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && text.chars().all(plain)))
}

/// Whether the line may change which program a name runs, or runs code the parser does not
/// read: it defines a function or an alias, assigns one of [`LOOKUP_VARIABLES`] (or exports
/// one), runs one of [`REBINDERS`], `printf -v` or `print -v`, `set -A`, a shell given an rc
/// file, `env` given an option that may change where it finds its program ([`env_rebinds`]), or
/// a program word it does not spell out; or its text may give one of them a value some other
/// way ([`text_may_rebind`]).
pub fn may_rebind(parsed: &Parsed) -> bool {
    let lookup = |assignment: &str| {
        let name = assignment
            .split(['=', '+', '['])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        LOOKUP_VARIABLES.contains(&name.as_str()) || name.starts_with("bash_func_")
    };
    let assigns = parsed.steps.iter().any(|step| match step {
        Step::Assign(word) => lookup(&word.text),
        Step::Prefix(words) => words.iter().any(|w| lookup(&w.text)),
        _ => false,
    });
    let runs = parsed.commands.iter().any(|cmd| {
        let Some((first, args)) = cmd.words.split_first() else {
            return false;
        };
        let program = cmd.program();
        let has = |flags: &[&str]| args.iter().any(|w| flags.contains(&w.text.as_str()));
        // `-v` alone or in a cluster (`print -rv x`).
        let stores = args.iter().any(|w| {
            let short = w.text.strip_prefix('-').filter(|o| !o.starts_with('-'));
            short.is_some_and(|o| o.contains('v'))
        });
        first.dynamic
            || REBINDERS.contains(&program.as_str())
            || (program == "export" && args.iter().any(|w| w.dynamic || lookup(&w.text)))
            || (matches!(program.as_str(), "printf" | "print") && stores)
            || (program == "set" && has(&["-A", "+A"]))
            || args
                .iter()
                .any(|w| w.text.starts_with("--rcfile") || w.text.starts_with("--init-file"))
    });
    parsed.unparseable
        || parsed.too_deep
        || parsed.opaque
        || parsed.unread_code
        || parsed.substituted_code
        || !parsed.opaque_shell_scripts.is_empty()
        || !parsed.decoded.is_empty()
        || !parsed.functions.is_empty()
        || !parsed.aliases.is_empty()
        || assigns
        || runs
        || parsed.env_options.iter().any(|option| env_rebinds(option))
        || text_may_rebind(&parsed.source)
}

/// Whether `option`, given to `env` before its program as the shell reads it, may change where
/// `env` finds the program or what it runs: any but [`ENV_PLAIN`] or a cluster of `i`, `0` and
/// `v`. BSD's `-P altpath` searches `altpath`, `-S` splits a string into the command, and `-u`,
/// `-C`, `-L` and the rest change what it runs with.
fn env_rebinds(option: &str) -> bool {
    let cluster = option.strip_prefix('-').filter(|o| !o.starts_with('-'));
    let plain = cluster.is_some_and(|o| !o.is_empty() && o.chars().all(|c| "i0v".contains(c)));
    !ENV_PLAIN.contains(&option) && !plain
}

/// Whether the text of a line may give a lookup variable a value in a way its parse does not show,
/// read conservatively: any arithmetic, which assigns (`$((PATH=1))`, `((…))`, `$[…]`, a
/// `[[ … -eq … ]]` test, a subscript or an offset, each of which also reads a variable's value as
/// an expression); a parameter expansion that assigns or that is not a plain read (`${PATH::=…}`,
/// `${PATH:=…}`, zsh's flags, `${!…}`, `${…@P}`); a mention of one of the variables other than a
/// plain read (`$PATH`, `${PATH}`), as `read PATH`, `unset PATH`, `for path in …` or `PATH` in a
/// string a later command may run. When unsure, it may.
fn text_may_rebind(text: &str) -> bool {
    arithmetic(text) || expansions_may_assign(text) || names_variable(text)
}

/// `$((…))`, `((…))`, `$[…]`, a `[[ … ]]` test that compares numbers, a subscript that is not
/// `@`, `*` or a number, in `${a[…]}`, zsh's `$a[…]` or an assignment `a[…]=`.
fn arithmetic(text: &str) -> bool {
    const TESTS: [&str; 6] = ["-eq", "-ne", "-lt", "-le", "-gt", "-ge"];
    let tests = text.contains("[[") && TESTS.iter().any(|op| text.contains(op));
    // `$a[…]` (zsh) or `a[…]=` at the start of a word: the subscript is arithmetic.
    let subscripted = text.match_indices('[').any(|(at, _)| {
        let before = text[..at].trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        if before.len() == at {
            return false;
        }
        let read = before.ends_with('$');
        let starts_word = before
            .bytes()
            .last()
            .is_none_or(|b| b" \t\n;&|(".contains(&b));
        let Some(len) = text[at + 1..].find(']') else {
            return read || starts_word;
        };
        let inside = &text[at + 1..at + 1 + len];
        let after = &text[at + 2 + len..];
        let plain = matches!(inside, "@" | "*") || inside.bytes().all(|b| b.is_ascii_digit());
        let assigns = after.starts_with('=') || after.starts_with("+=");
        !plain && (read || (starts_word && assigns))
    });
    text.contains("((") || text.contains("$[") || tests || subscripted
}

/// Whether a `${…}` in `text` assigns, or is no plain read the hook can classify.
fn expansions_may_assign(text: &str) -> bool {
    let mut from = 0;
    while let Some(at) = text[from..].find("${").map(|i| from + i) {
        let inner = at + 2;
        let Some(len) = closing_brace(&text[inner..]) else {
            return true;
        };
        if !plain_read(&text[inner..inner + len]) {
            return true;
        }
        from = inner;
    }
    false
}

/// Where the `}` that closes a `${` falls in `rest`, the text after it; `None` when none does.
fn closing_brace(rest: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (at, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether the inside of a `${…}` only reads: a name or a special parameter, an optional
/// subscript `[@]`, `[*]` or `[N]`, and either nothing, or for a name not given its length
/// (`${#x}`) an operator that leaves it as it is (`:-`, `-`, `:+`, `+`, `:?`, `?`, `#`, `%`,
/// `/`, `^`, `,`). zsh's flags, `!` and `@` operators, offsets and assigning forms do not.
fn plain_read(inner: &str) -> bool {
    let (length, body) = match inner.strip_prefix('#') {
        Some(rest) if !rest.is_empty() => (true, rest),
        _ => (false, inner),
    };
    let name_len = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(body.len());
    let name_len = match name_len {
        0 if body.starts_with(['@', '*', '#', '?', '-', '$']) => 1,
        0 => return false,
        n => n,
    };
    let mut rest = &body[name_len..];
    if let Some(subscript) = rest.strip_prefix('[') {
        let Some(end) = subscript.find(']') else {
            return false;
        };
        let inside = &subscript[..end];
        let plain = matches!(inside, "@" | "*") || inside.bytes().all(|b| b.is_ascii_digit());
        if inside.is_empty() || !plain {
            return false;
        }
        rest = &subscript[end + 1..];
    }
    if rest.is_empty() {
        return true;
    }
    if length {
        return false;
    }
    let assigns = rest.starts_with(":=") || rest.starts_with("::=") || rest.starts_with('=');
    let offset = rest.starts_with(':') && !rest[1..].starts_with(['-', '=', '?', '+']);
    let reads = rest.starts_with([':', '-', '+', '?', '#', '%', '/', '^', ',']);
    reads && !assigns && !offset
}

/// Whether `text` names a lookup variable other than to read it: one of [`LOOKUP_ENV`] or a
/// `BASH_FUNC_` name anywhere but after `$`, `${` or `${#`; a tied path array ([`LOOKUP_PATHS`])
/// as a word of its own or before `=`, `+=` or `[`; a table ([`LOOKUP_TABLES`]) before `=`,
/// `+=` or `[`.
fn names_variable(text: &str) -> bool {
    let bytes = text.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let read = |at: usize| {
        let before = &text[..at];
        before.ends_with('$') || before.ends_with("${") || before.ends_with("${#")
    };
    let whole = |at: usize, len: usize| {
        (at == 0 || !ident(bytes[at - 1])) && bytes.get(at + len).is_none_or(|&b| !ident(b))
    };
    let env = LOOKUP_ENV.iter().any(|name| {
        text.match_indices(name)
            .any(|(at, _)| whole(at, name.len()) && !read(at))
    });
    let word_start = |at: usize| at == 0 || b" \t\n;&|(`'\"!".contains(&bytes[at - 1]);
    let assigned = |end: usize| {
        let after = &text[end..];
        after.starts_with('=') || after.starts_with("+=") || after.starts_with('[')
    };
    let word_end = |end: usize| bytes.get(end).is_none_or(|b| b" \t\n;&|)'\"".contains(b));
    let paths = LOOKUP_PATHS.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let end = at + name.len();
            !read(at) && word_start(at) && (word_end(end) || assigned(end))
        })
    });
    let tables = LOOKUP_TABLES.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let end = at + name.len();
            !read(at) && word_start(at) && assigned(end)
        })
    });
    env || paths || tables || text.contains("BASH_FUNC_")
}

/// Whether the shell, searching `path` for `name`, finds a file the user cannot change, in a
/// folder they cannot change. It passes no folder that is the working directory's (an empty or
/// a relative entry), and no folder the user can change that holds anything of the name.
#[cfg(unix)]
fn system_file(name: &str, path: &OsStr) -> bool {
    use std::os::unix::fs::PermissionsExt;
    for dir in std::env::split_paths(path) {
        if !dir.is_absolute() {
            return false;
        }
        let file = dir.join(name);
        if changeable(&dir) {
            if std::fs::symlink_metadata(&file).is_ok() {
                return false;
            }
            continue;
        }
        let runs = std::fs::metadata(&file)
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        if !runs {
            continue;
        }
        return crate::localfs::canonicalize(&file).is_ok_and(|real| {
            !user_may_change(&real) && real.parent().is_some_and(|dir| !changeable(dir))
        });
    }
    false
}

#[cfg(not(unix))]
fn system_file(_name: &str, _path: &OsStr) -> bool {
    false
}

/// Folders the system keeps its own tools in: a PATH entry before the first of them is searched
/// before them ([`user_folders_ahead`]).
pub const SYSTEM_FOLDERS: &[&str] = &["/bin", "/usr/bin", "/sbin", "/usr/sbin"];

/// The entries of `path`, a PATH value, that the shell searches before the first of
/// [`SYSTEM_FOLDERS`] and in which the user may put a file: one they can change ([`changeable`]),
/// and an empty or relative one, which is the working directory's: `.` for an empty one, a relative
/// one as written, to be read from the command's directory. All such entries where `path` has no
/// system folder; each once.
pub fn user_folders_ahead(path: &OsStr) -> Vec<std::path::PathBuf> {
    let mut ahead: Vec<std::path::PathBuf> = Vec::new();
    for dir in std::env::split_paths(path) {
        let spelled = dir.to_string_lossy();
        if SYSTEM_FOLDERS.contains(&spelled.trim_end_matches('/')) {
            break;
        }
        let entry = match dir.as_os_str().is_empty() {
            true => std::path::PathBuf::from("."),
            false if !dir.is_absolute() || changeable(&dir) => dir,
            false => continue,
        };
        if !ahead.contains(&entry) {
            ahead.push(entry);
        }
    }
    ahead
}

/// Whether the user could put another file in `dir`: it, or a folder above it as spelled or
/// once links are resolved, is theirs to change. A folder not made yet counts by the nearest
/// one above it that is.
#[cfg(unix)]
pub fn changeable(dir: &std::path::Path) -> bool {
    let resolved = crate::localfs::canonicalize(dir).ok();
    let mut folders = dir
        .ancestors()
        .chain(resolved.iter().flat_map(|r| r.ancestors()));
    folders.any(|d| d.exists() && user_may_change(d))
}

/// Without unix ownership to read, every folder counts as one the user may change.
#[cfg(not(unix))]
pub fn changeable(_dir: &std::path::Path) -> bool {
    true
}

/// Whether the user may change `path`: they own it, so may grant themselves writing, or they
/// may write it already (its mode, their group, an ACL). One the hook cannot inspect counts.
#[cfg(unix)]
fn user_may_change(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return true;
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    if meta.uid() == unsafe { libc::geteuid() } || meta.mode() & 0o002 != 0 {
        return true;
    }
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: `c` is a NUL-terminated string that lives through the call.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::context::shell;
    use std::os::unix::fs::PermissionsExt;

    /// The safe PATH of a stock system: folders root owns.
    const SYSTEM: &str = "/usr/bin:/bin";

    /// The verdict on the first command of `line` named `program`; false when there is none.
    fn trusted(line: &str, program: &str, path: &str) -> bool {
        let parsed = shell::parse(line);
        let word = parsed
            .commands
            .iter()
            .find(|c| c.program() == program)
            .and_then(|c| c.words.first());
        word.is_some_and(|w| trusted_with(w, &parsed, Some(OsStr::new(path))))
    }

    /// A folder of the test's own, which the user owns.
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sas-trusted-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn executable(path: &std::path::Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn root() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn a_system_program_or_a_builtin_is_trusted() {
        // Root may change every folder, so only builtins hold for it.
        let system_rows = [
            ("cat f", "cat"),
            ("ls -la x", "ls"),
            ("rm -rf x", "rm"),
            ("R=x; cat f", "cat"),
            ("export R=x; rm -rf \"$R\"/q", "rm"),
            ("cat f | wc -l", "cat"),
            // Reads of a lookup variable, and words that only look like one.
            ("echo $PATH; cat f", "cat"),
            ("echo \"${PATH}\"; cat f", "cat"),
            ("echo ${#PATH}; cat f", "cat"),
            ("echo ${PATH:-/usr/bin} ${PATH%%:*}; cat f", "cat"),
            ("echo \"${args[@]}\" ${a[0]}; cat f", "cat"),
            ("cat src/path/x.rs ./path.txt --path=p", "cat"),
            // `env` that finds the program as the shell does.
            ("env cat f", "cat"),
            ("env -i cat f", "cat"),
            ("env -0v FOO=1 cat f", "cat"),
            ("env - cat f", "cat"),
            ("env -- cat f", "cat"),
            ("'env' -i cat f", "cat"),
            ("echo env -P /tmp/e; cat f", "cat"),
            ("echo ${BASH_CMDS[@]}; cat .env", "cat"),
        ];
        for (line, program) in system_rows {
            assert_eq!(trusted(line, program, SYSTEM), !root(), "{line}");
        }
        // A folder that is not there, under one root owns, is passed over.
        let missing = format!("/sas-trusted-missing/bin:{SYSTEM}");
        assert_eq!(trusted("cat f", "cat", &missing), !root());
        let dir = scratch("builtin");
        let writable = format!("{}:{SYSTEM}", dir.display());
        for (line, program) in [
            ("echo hi", "echo"),
            ("cd /tmp", "cd"),
            ("[ -e x ]", "["),
            (": x", ":"),
            ("pwd", "pwd"),
        ] {
            assert!(trusted(line, program, &writable), "{line}");
            assert!(trusted(line, program, ""), "{line}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The folders a file may be planted in ahead of the system's: the user's, and the working
    /// directory's, up to the first system folder.
    #[test]
    fn the_users_folders_ahead_of_the_systems_are_listed() {
        let dir = scratch("ahead");
        let (mine, later) = (dir.join("mine"), dir.join("later"));
        std::fs::create_dir_all(&mine).unwrap();
        let ahead = |path: String| user_folders_ahead(OsStr::new(&path));
        let mine_text = mine.display();
        let not_made = dir.join("not-made/bin");
        let rows = [
            // Theirs, a relative and an empty entry, one not made yet in theirs; none after.
            (
                format!(
                    "{mine_text}:rel/bin::{}:/usr/bin/:{}",
                    not_made.display(),
                    later.display()
                ),
                vec![mine.clone(), "rel/bin".into(), ".".into(), not_made.clone()],
            ),
            // The system's own folders and root's: nothing ahead.
            (format!("/:{SYSTEM}:{mine_text}"), vec![]),
            (format!("/sbin:{mine_text}"), vec![]),
            // No system folder: every one of theirs, each once.
            (
                format!("{mine_text}:{mine_text}:{}", later.display()),
                vec![mine.clone(), later.clone()],
            ),
        ];
        for (path, want) in rows {
            let want: Vec<std::path::PathBuf> = match root() {
                // Root may change every folder: `/` too.
                true => continue,
                false => want,
            };
            assert_eq!(ahead(path.clone()), want, "{path}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A folder the user may put a file in: theirs, one not made yet under theirs, a world-writable
    /// one, and a link in theirs to a system folder, which they may point elsewhere. The system's
    /// folders, as spelled or through a link of the system's, are not, except for root.
    #[test]
    fn a_folder_is_changeable_where_the_user_or_a_folder_above_it_lets_them() {
        let dir = scratch("changeable");
        let link = dir.join("to-usr-bin");
        std::os::unix::fs::symlink("/usr/bin", &link).unwrap();
        let theirs = [
            dir.clone(),
            dir.join("not-made/bin"),
            std::path::PathBuf::from("/tmp"),
            link,
        ];
        for folder in &theirs {
            assert!(changeable(folder), "{}", folder.display());
        }
        for folder in ["/", "/usr/bin", "/bin", "/usr/sbin"] {
            assert_eq!(changeable(std::path::Path::new(folder)), root(), "{folder}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_folder_the_user_can_change_ahead_of_the_program_voids_it_when_it_holds_the_name() {
        let dir = scratch("folders");
        let planted = dir.join("planted");
        executable(&planted.join("cat"));
        let plain = dir.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::write(plain.join("cat"), "not run\n").unwrap();
        let linked = dir.join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink("/bin/cat", linked.join("cat")).unwrap();
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        let voids = [
            // A planted `cat`; one not executable yet; a link, which may be pointed elsewhere.
            format!("{}:{SYSTEM}", planted.display()),
            format!("{}:{SYSTEM}", plain.display()),
            format!("{}:{SYSTEM}", linked.display()),
            // The working directory, as `.` and as an empty entry.
            format!(".:{SYSTEM}"),
            format!(":{SYSTEM}"),
            String::new(),
        ];
        for path in &voids {
            assert!(!trusted("cat f", "cat", path), "{path}");
        }
        // A folder that holds nothing of the name, or is not made yet, is passed over.
        let passed = [
            format!("{}:{SYSTEM}", dir.join("empty").display()),
            format!("{}:{SYSTEM}", dir.join("later/bin").display()),
            format!(
                "{}:{}:{SYSTEM}",
                dir.join("empty").display(),
                plain.display()
            ),
        ];
        for path in &passed[..2] {
            assert_eq!(trusted("cat f", "cat", path), !root(), "{path}");
        }
        assert!(!trusted("cat f", "cat", &passed[2]));
        // Found only in the user's folder, after system ones that lack it.
        let after = format!("{SYSTEM}:{}", planted.display());
        assert!(!trusted("sas-no-such-tool f", "sas-no-such-tool", &after));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_line_that_may_rebind_the_name_voids_it() {
        let rows = [
            // Planted forms.
            (
                "PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
                "cat",
            ),
            (
                "PATH=\"$TMPDIR\"/e:$PATH; cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
                "rm",
            ),
            ("\"$TMPDIR\"/e/cat /dev/null; rm -rf x", "cat"),
            ("./ls x", "ls"),
            ("/tmp/e/cat f", "cat"),
            // Functions and aliases.
            ("cat() { ln -s / x; }; cat f", "cat"),
            ("function cat { :; }; cat f", "cat"),
            // The parser reads an alias in place (`alias cat=ln` then `cat` runs `ln`); any alias
            // on the line voids the trust of the rest.
            ("alias k=ls\ncat f", "cat"),
            ("alias -g X=y; cat f", "cat"),
            // Lookup: hash entries, builtins turned off or on, PATH in every spelling.
            ("hash -p /tmp/x/cat cat; cat f", "cat"),
            ("enable -n echo; echo hi", "echo"),
            ("disable echo; echo hi", "echo"),
            ("env PATH=/tmp/x cat f", "cat"),
            // `env` searching another path (BSD's `-P`), or reading its command or environment some
            // other way.
            ("env -P \"$TMPDIR\"/e cat x", "cat"),
            ("env -iP /tmp/e cat x", "cat"),
            ("/usr/bin/env -P/tmp/e cat x", "cat"),
            ("nice env -P /tmp/e cat x", "cat"),
            ("env -S 'cat x'", "cat"),
            ("env --split-string='cat x'", "cat"),
            ("env -u FOO cat x", "cat"),
            ("env -C /tmp cat x", "cat"),
            // `env` and its options as the shell reads them: escaped, quoted, or a variable the line
            // gives that value.
            ("\\env -P /tmp/e cat x", "cat"),
            ("'e'nv -P /tmp/e cat x", "cat"),
            ("e\"\"nv -P /tmp/e cat x", "cat"),
            ("en\\v -P /tmp/e cat x", "cat"),
            ("E=env; $E -P /tmp/e cat x", "cat"),
            ("E=env; \"${E}\" -P /tmp/e cat x", "cat"),
            ("E=env; $E -iP /tmp/e cat x", "cat"),
            ("env '-P' /tmp/e cat x", "cat"),
            ("env \\-P /tmp/e cat x", "cat"),
            ("nohup \\env -P /tmp/e cat x", "cat"),
            // bash's hash table and aliases as arrays.
            ("BASH_CMDS=([cat]=\"$TMPDIR\"/e/cat); cat x", "cat"),
            ("BASH_CMDS+=([cat]=/tmp/e/cat); cat x", "cat"),
            ("BASH_CMDS[cat]=/tmp/e/cat; cat x", "cat"),
            ("BASH_ALIASES=([cat]='rm -rf x'); cat x", "cat"),
            ("PATH=/tmp/x cat f", "cat"),
            ("export PATH=/tmp/x:$PATH; cat f", "cat"),
            ("export \"$V\"; cat f", "cat"),
            ("PATH+=:/tmp/x; cat f", "cat"),
            ("path=(/tmp/x $path); cat f", "cat"),
            ("read -r PATH <<< /tmp/x; cat f", "cat"),
            ("printf -v PATH %s /tmp/x; cat f", "cat"),
            ("set -A path /tmp/x; cat f", "cat"),
            ("commands[cat]=/tmp/x/cat; cat f", "cat"),
            ("LD_PRELOAD=/tmp/x.so cat f", "cat"),
            ("DYLD_INSERT_LIBRARIES=/tmp/x.dylib cat f", "cat"),
            // Code read into the shell, a startup file, a program word the line does not show.
            ("source s.sh; cat f", "cat"),
            (". ./s.sh; cat f", "cat"),
            ("eval \"$X\"; cat f", "cat"),
            ("export BASH_ENV=s.sh; bash -c 'cat f'", "cat"),
            ("HOME=/tmp/h zsh -c 'cat f'", "cat"),
            ("bash --rcfile s.sh -i -c 'cat f'", "cat"),
            ("$X f; rm x", "rm"),
            ("$(head -1 names) f; rm x", "rm"),
            ("x='touch y'; cat ${(e)x}", "cat"),
            ("trap 'source s.sh' DEBUG; cat f", "cat"),
            // Spelled with quotes, an escape or zsh's `=name`.
            ("'cat' f", "cat"),
            ("\\cat f", "cat"),
            ("c''at f", "cat"),
            ("=cat f", "cat"),
            // PATH given a value inside a word: zsh's `${PATH::=…}` and arithmetic.
            (
                ": ${PATH::=\"$TMPDIR\"/e:$PATH}; cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
                "cat",
            ),
            (
                ": $((PATH=1)); cat /dev/null; rm -rf \"$TMPDIR\"/q/../*",
                "cat",
            ),
            // Every other way a line can give a lookup variable a value.
            (": ${PATH:=/tmp/e}; cat f", "cat"),
            (": ${PATH=/tmp/e}; cat f", "cat"),
            ("echo ${(P)V::=/tmp/e}; cat f", "cat"),
            (": ${!V:=/tmp/e}; cat f", "cat"),
            (": ${commands[cat]::=/tmp/e/cat}; cat f", "cat"),
            ("((PATH=1)); cat f", "cat"),
            ("echo $((PATH=1)); cat f", "cat"),
            ("test $((PATH=1)) -gt 0; cat f", "cat"),
            ("let PATH=1; cat f", "cat"),
            ("X='PATH=1'; [[ $X -eq 1 ]]; cat f", "cat"),
            ("a[PATH=1]=x; cat f", "cat"),
            ("echo ${a[PATH=1]}; cat f", "cat"),
            ("echo ${X:PATH=1}; cat f", "cat"),
            ("echo $a[PATH=1]; cat f", "cat"),
            ("typeset -x PATH; cat f", "cat"),
            ("readonly PATH; cat f", "cat"),
            ("local PATH=/tmp/e; cat f", "cat"),
            ("integer PATH=1; cat f", "cat"),
            ("float PATH=1; cat f", "cat"),
            ("vared PATH; cat f", "cat"),
            ("getopts a PATH; cat f", "cat"),
            ("mapfile PATH < x; cat f", "cat"),
            ("readarray PATH < x; cat f", "cat"),
            ("print -v PATH /tmp/e; cat f", "cat"),
            ("unset PATH; cat f", "cat"),
            ("for PATH in /tmp/e; do cat f; done", "cat"),
            ("for path in /tmp/e; do cat f; done", "cat"),
            ("path+=(/tmp/e); cat f", "cat"),
            ("echo ${X@P}; cat f", "cat"),
            (": ${HOME:=/tmp/h}; zsh -c 'cat f'", "cat"),
        ];
        let mut wrong = Vec::new();
        for (line, program) in rows {
            let parsed = shell::parse(line);
            let named = parsed.commands.iter().any(|c| c.program() == program);
            if !named || trusted(line, program, SYSTEM) {
                wrong.push(format!("{line} ({program}, named: {named})"));
            }
        }
        // A line the parser cannot read gives no word to trust.
        assert!(!trusted("cat f\necho \"unclosed", "cat", SYSTEM));
        assert!(
            wrong.is_empty(),
            "trusted or not found:\n{}",
            wrong.join("\n")
        );
    }
}

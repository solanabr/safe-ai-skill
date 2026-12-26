use std::ops::Range;

use super::discovery::Kind;
#[cfg(doc)]
use super::key_use::check_at;
use super::source::{code_words, is_literal, is_name, statement_at, string_literals, text_spans};
use crate::gates::envread::calls;
use crate::gates::{creddump, secrets};

/// Calls that only ask whether a file is there, or what its metadata is, given it first: Node's
/// `fs` and Python's `os`.
pub(super) const CHECKS: &[&str] = &[
    "fs.existsSync(",
    "fs.statSync(",
    "fs.accessSync(",
    "fs.promises.access(",
    "fs.stat(",
    "os.path.exists(",
    "os.path.isfile(",
    "os.stat(",
    "os.access(",
];

/// The same asked of a path object: `Path(p).exists()`.
pub(super) const PATH_CHECKS: &[&str] = &[".exists()", ".is_file()"];

/// The checks that answer only whether a file is there, a yes or a no that shows none of it, by the
/// names [`check_at`] gives them; not `stat`, whose answer shows its metadata.
pub(super) const ANSWERS_ONLY: &[&str] =
    &["existsSync", "accessSync", "access", "exists", "isfile"];

/// Calls that make a path of the one they are given and read nothing: `os.path.expanduser(p)`,
/// `Path(p)`.
const PATH_MAKERS: &[&str] = &["os.path.expanduser(", "pathlib.Path(", "Path(", "str("];

/// A method that does the same: `Path(p).expanduser()`.
const PATH_METHODS: &[&str] = &[".expanduser()"];

/// The names the checks and the path makers are called by.
const CHECK_NAMES: &[&str] = &[
    "existsSync",
    "statSync",
    "accessSync",
    "promises",
    "access",
    "stat",
    "exists",
    "isfile",
    "is_file",
    "expanduser",
];

/// Whether code `read` as the path scan reads it ([`creddump::code_as_read`]) uses the key file
/// `path` only to ask whether it is there or what its metadata is ([`CHECKS`], [`PATH_CHECKS`]):
/// each mention of it outside comments is a whole string literal, maybe made a path
/// ([`PATH_MAKERS`]), that a check is asked of, or that a statement gives to a variable whose every
/// use is such a check. Not when the code spells the file another way too
/// (`~/.config//solana/id.json`), or may make a check read it ([`redefines_a_check`]).
pub(super) fn only_checked(read: &str, path: &str, kind: Kind) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    if kind == Kind::Shell || name.is_empty() {
        return false;
    }
    let (comments, texts) = text_spans(read, kind);
    let outside = |at: &usize| !secrets::in_spans(&comments, *at);
    let mentions: Vec<usize> = read
        .match_indices(path)
        .map(|(at, _)| at)
        .filter(outside)
        .collect();
    if mentions.is_empty()
        || spelled_otherwise(read, path, &comments)
        || redefines_a_check(read, &texts, kind)
    {
        return false;
    }
    mentions.into_iter().all(|at| {
        let Some((start, end)) = literal_around(read, at, at + path.len()) else {
            return false;
        };
        let (start, end) = made_path(read, start, end);
        if is_checked(&read[..start], &read[end..]) {
            return true;
        }
        assigned(&read[..start], &read[end..])
            .is_some_and(|(variable, set)| uses_only_checked(read, variable, set, &texts))
    })
}

/// Whether code outside its `comments` names the file of `path` more often than it spells `path`
/// (`~/.config//solana/id.json` beside `~/.config/solana/id.json`): it may read it another way.
pub(super) fn spelled_otherwise(code: &str, path: &str, comments: &[Range<usize>]) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let outside = |at: &usize| !secrets::in_spans(comments, *at);
    let count = |text: &str| {
        code.match_indices(text)
            .map(|(at, _)| at)
            .filter(outside)
            .count()
    };
    count(name) != count(path)
}

/// The other ways code outside its `comments` spells the file of `path`, as the path scan folds
/// them to it ([`creddump::fold_slashes`]): `~/.config//solana/id.json` and
/// `~/.config/./solana/id.json` beside `~/.config/solana/id.json`.
pub(super) fn other_spellings<'a>(
    code: &'a str,
    path: &str,
    comments: &[Range<usize>],
) -> Vec<&'a str> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let part = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '~' | '/' | '-' | '$');
    let mut found = Vec::new();
    if name.is_empty() {
        return found;
    }
    for (at, _) in code.match_indices(name) {
        if secrets::in_spans(comments, at) {
            continue;
        }
        let start = code[..at].trim_end_matches(part).len();
        let rest = &code[at + name.len()..];
        let end = code.len() - rest.trim_start_matches(part).len();
        let token = &code[start..end];
        if token != path && creddump::fold_slashes(token) == path && !found.contains(&token) {
            found.push(token);
        }
    }
    found
}

/// Whether `before` ends in the call `call` (`fs.existsSync(`), not part of a longer name.
pub(super) fn ends_in_call(before: &str, call: &str) -> bool {
    let ends = |call: &str| {
        before.strip_suffix(call).is_some_and(|rest| {
            !rest.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
        })
    };
    // `require('fs').existsSync(`
    let required = call
        .strip_prefix("fs.")
        .filter(|rest| before.ends_with(rest));
    ends(call)
        || required.is_some_and(|rest| REQUIRED_FS.iter().any(|fs| ends(&format!("{fs}.{rest}"))))
}

/// Node's `fs` module as code fetches it where it uses it.
pub(super) const REQUIRED_FS: &[&str] = &[
    "require('fs')",
    "require(\"fs\")",
    "require('node:fs')",
    "require(\"node:fs\")",
];

/// Where the string literal that is all of `code[at..end]` starts and ends, with its quotes and a
/// prefix (`f"…"`).
pub(super) fn literal_around(code: &str, at: usize, end: usize) -> Option<(usize, usize)> {
    let quote = code[..at]
        .chars()
        .next_back()
        .filter(|c| matches!(c, '"' | '\'' | '`'))?;
    if !code[end..].starts_with(quote) {
        return None;
    }
    let mut start = at - quote.len_utf8();
    let prefix = code[..start]
        .chars()
        .rev()
        .take_while(|c| "fFrRbBuU".contains(*c))
        .count();
    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
    if prefix <= 2 && !code[..start - prefix].ends_with(name) {
        start -= prefix;
    }
    Some((start, end + quote.len_utf8()))
}

/// Where the path made of `code[start..end]` without reading it starts and ends: in
/// `os.path.expanduser(…)`, `Path(…)` or `str(…)`, or followed by `.expanduser()`.
pub(super) fn made_path(code: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    loop {
        if let Some(method) = PATH_METHODS.iter().find(|m| code[end..].starts_with(**m)) {
            end += method.len();
            continue;
        }
        let before = code[..start].trim_end();
        let after = code[end..].trim_start();
        let maker = PATH_MAKERS.iter().find(|m| ends_in_call(before, m));
        match maker {
            Some(maker) if after.starts_with(')') => {
                start = before.len() - maker.len();
                end = code.len() - after.len() + 1;
            }
            // A path in brackets of its own: `(Path.home() / 'x').is_file()`.
            None if after.starts_with(')') && is_group(before) => {
                start = before.len() - 1;
                end = code.len() - after.len() + 1;
            }
            _ => return (start, end),
        }
    }
}

/// Whether `before` ends in a `(` that calls nothing.
fn is_group(before: &str) -> bool {
    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | ')' | ']');
    let callee = before.strip_suffix('(').map(str::trim_end);
    callee.is_some_and(|callee| {
        let word = callee.rsplit(|c: char| !c.is_alphanumeric()).next();
        !callee.ends_with(name) || matches!(word, Some("not" | "and" | "or" | "if" | "return"))
    })
}

/// Whether the value between `before` and `after` is what a check is asked of: the first argument
/// of one of [`CHECKS`], or a path one of [`PATH_CHECKS`] is called on.
fn is_checked(before: &str, after: &str) -> bool {
    let first = CHECKS.iter().any(|c| ends_in_call(before.trim_end(), c))
        && after.trim_start().starts_with([')', ',']);
    first || PATH_CHECKS.iter().any(|m| after.starts_with(m))
}

/// The variable a statement gives the value between `before` and `after` to when that value is all
/// it gives (`const wallet = …;`, `wallet = …`), and where its name stands.
pub(super) fn assigned<'a>(before: &'a str, after: &str) -> Option<(&'a str, usize)> {
    let blank: &[char] = &[' ', '\t', '\r'];
    let rest = after.trim_start_matches(blank);
    let ends = rest.is_empty() || rest.starts_with([';', '\n', '#']) || rest.starts_with("//");
    let target = before.trim_end_matches(blank).strip_suffix('=')?;
    let target = target.trim_end_matches(blank);
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let at = target.trim_end_matches(part).len();
    let name = &target[at..];
    if !ends || name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let mut head = target[..at].trim_end_matches(blank);
    for word in ["const", "let", "var"] {
        if let Some(rest) = head.strip_suffix(word) {
            if rest.is_empty() || rest.ends_with(|c: char| c.is_whitespace() || c == ';') {
                head = rest.trim_end_matches(blank);
                break;
            }
        }
    }
    (head.is_empty() || head.ends_with(['\n', ';'])).then_some((name, at))
}

/// Whether every use of the variable `name` but where it is given its value (at `set`) and in
/// comments and strings (`texts`) is what a check is asked of ([`is_checked`]). A member of
/// something else (`x.name`) is no use of it. A string that is the name is: code may reach the
/// variable by it (`vars()['wallet']`).
fn uses_only_checked(code: &str, name: &str, set: usize, texts: &[Range<usize>]) -> bool {
    if string_literals(code, texts).any(|text| text == name) {
        return false;
    }
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    code.match_indices(name).all(|(at, _)| {
        let end = at + name.len();
        let before = &code[..at];
        let member = before.ends_with('.') && !before.ends_with("...");
        let whole = !before.ends_with(part) && !code[end..].starts_with(part);
        if at == set || member || !whole || secrets::in_spans(texts, at) {
            return true;
        }
        let (start, end) = made_path(code, at, end);
        is_checked(&code[..start], &code[end..])
    })
}

/// Python builtins that set, get or run code by name: a call of one, not a method (`re.compile`).
/// So is `vars()` with no argument, which is `locals()`; `vars(args)` is not.
const PY_BUILTINS: &[&str] = &[
    "setattr", "getattr", "delattr", "globals", "locals", "exec", "eval", "compile",
];

/// Python modules that reach into other modules, frames or memory, and the parts of `os.path`.
const PY_MODULES: &[&str] = &[
    "importlib",
    "builtins",
    "inspect",
    "gc",
    "ctypes",
    "posix",
    "posixpath",
    "ntpath",
    "genericpath",
];

/// What reads a frame's variables, or an object's fields, by name, in code or in a string:
/// `sys._getframe().f_locals['p']`, `operator.attrgetter(name)`.
const PY_BY_NAME: &[&str] = &["f_locals", "f_globals", "attrgetter", "methodcaller"];

/// JavaScript that sets, wraps or runs code by name.
const JS_REFLECTION: &[&str] = &[
    "eval",
    "Function",
    "Reflect",
    "Proxy",
    "defineProperty",
    "defineProperties",
    "setPrototypeOf",
    "prototype",
    "globalThis",
    "binding",
];

/// The dunder names a script uses that change no code: `if __name__ == "__main__":`, whose
/// `"__main__"` is a string. `__main__` in code is not one: `import __main__` reaches the script's
/// own variables.
const DUNDERS: &[&str] = &[
    "__name__",
    "__file__",
    "__init__",
    "__doc__",
    "__version__",
    "__all__",
    "__future__",
];

/// The modules Node code may bind `fs` to.
const FS_MODULES: &[&str] = &["fs", "node:fs", "fs/promises", "node:fs/promises"];

/// Whether a statement of Node code is all a binding of `fs` to its module:
/// `const fs = require('fs')`, `import fs from "node:fs"`, `import * as fs from 'fs'`, or of names of it
/// ([`takes_names_of_fs`]).
fn binds_fs(statement: &str) -> bool {
    if takes_names_of_fs(statement) {
        return true;
    }
    // As it stands but for its blanks, alone or in a list of plain ones (`const fs = require('fs'),
    // os = require('os')`).
    let text: String = statement.chars().filter(|c| !c.is_whitespace()).collect();
    let required = |item: &str| {
        let module = item
            .split_once("=require(")
            .filter(|(name, _)| is_name(name));
        let module = module.and_then(|(_, module)| module.strip_suffix(')'));
        module.is_some_and(is_literal)
    };
    FS_MODULES.iter().any(|module| {
        ['\'', '"'].iter().any(|quote| {
            let module = format!("{quote}{module}{quote}");
            let list = ["const", "let", "var"].iter().find_map(|word| {
                let rest = text.strip_prefix(&format!("{word}fs=require({module})"))?;
                rest.is_empty()
                    .then_some("")
                    .or_else(|| rest.strip_prefix(','))
            });
            list.is_some_and(|rest| rest.is_empty() || rest.split(',').all(required))
                || text == format!("importfsfrom{module}")
                || text == format!("import*asfsfrom{module}")
        })
    })
}

/// Whether a statement of Node code takes names out of `fs`, none of them for one a check is called by
/// ([`CHECK_NAMES`]): `import { readFileSync, existsSync } from 'fs'`, `const { readFileSync: read } =
/// require('fs')`, but not `import { readFileSync as existsSync } from 'fs'`.
fn takes_names_of_fs(statement: &str) -> bool {
    let text = statement.trim().trim_end_matches(';').trim_end();
    let words = ["import ", "const ", "let ", "var "];
    let Some(rest) = words.iter().find_map(|word| text.strip_prefix(word)) else {
        return false;
    };
    let Some((before, rest)) = rest.split_once('{') else {
        return false;
    };
    let Some((names, from)) = rest.split_once('}') else {
        return false;
    };
    // `import fs, { readFileSync } from 'fs'`
    let own = before.trim().trim_end_matches(',').trim();
    let from: String = from.chars().filter(|c| !c.is_whitespace()).collect();
    let of_fs = FS_MODULES.iter().any(|module| {
        ['\'', '"'].iter().any(|quote| {
            let module = format!("{quote}{module}{quote}");
            from == format!("from{module}") || from == format!("=require({module})")
        })
    });
    let kept = names.split(',').all(|name| {
        let renamed = name.split_once(" as ").or(name.split_once(':'));
        let given = renamed.map_or("", |(_, given)| given.trim());
        !CHECK_NAMES.contains(&given) && !name.contains(['.', '=', '{'])
    });
    matches!(own, "" | "fs") && of_fs && kept
}

/// Whether code may make a check read the file, so that the file counts as read
/// ([`only_checked`]). Its comments and strings (`texts`) are no code. That is when it:
/// - defines or sets a name a check is called by ([`CHECK_NAMES`]: `function existsSync`,
///   `def exists`, `os.path.exists = …`, `{existsSync: …}`, `existsSync(p) {`), or names one in a
///   string (`setattr(os.path, "exists", …)`, `mock.patch("os.path.exists", …)`); a variable of a
///   check's name changes no check (`const promises = …`, `exists = False`);
/// - can change code or read a variable at run time: a Python builtin of [`PY_BUILTINS`] or
///   `vars()`, a module of [`PY_MODULES`], a name of [`PY_BY_NAME`] in code or a string,
///   `sys.modules` or `import *`, JavaScript of [`JS_REFLECTION`], a dunder other than [`DUNDERS`];
/// - holds what a check is called on other than to call it ([`module_held`]).
pub(super) fn redefines_a_check(code: &str, texts: &[Range<usize>], kind: Kind) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let words = |name: &'static str| code_words(code, name, texts);
    let defined = |at: usize, end: usize| {
        let before = code[..at].trim_end();
        let after = code[end..].trim_start_matches([' ', '\t']);
        let word = before.rsplit(|c: char| !part(c)).next().unwrap_or_default();
        let set = before.ends_with('.')
            && after.starts_with('=')
            && !after.starts_with("==")
            && !after.starts_with("=>");
        let kept = set
            && CHECKS
                .iter()
                .any(|c| after[1..].trim_start().starts_with(c));
        let keyed = after.starts_with(':') && !after.starts_with("::");
        let method = !before.ends_with('.')
            && after.starts_with('(')
            && after
                .find(')')
                .is_some_and(|close| after[close + 1..].trim_start().starts_with('{'));
        matches!(word, "def" | "function" | "class") || (set && !kept) || keyed || method
    };
    if CHECK_NAMES
        .iter()
        .any(|name| words(name).any(|(at, end)| defined(at, end)))
    {
        return true;
    }
    let named = |text: &str| {
        let check = CHECK_NAMES.iter().any(|name| {
            text.strip_suffix(name)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        });
        check || PY_BY_NAME.contains(&text)
    };
    if string_literals(code, texts).any(named) {
        return true;
    }
    // A dunder in code, as `os.path.exists.__code__`, `fs.__proto__`.
    let dunder = code.match_indices("__").any(|(at, _)| {
        let start = code[..at].trim_end_matches(part).len();
        let end = code.len() - code[at..].trim_start_matches(part).len();
        let word = &code[start..end];
        let dunder = word.len() > 4 && word.starts_with("__") && word.ends_with("__");
        dunder && !DUNDERS.contains(&word) && !secrets::in_spans(texts, start)
    });
    let run_time = match kind {
        Kind::Python => {
            let call = |name| words(name).any(|(at, _)| !code[..at].ends_with('.'));
            let own_vars = words("vars").any(|(at, end)| {
                let arguments = code[end..].trim_start().strip_prefix('(');
                !code[..at].ends_with('.')
                    && arguments.is_some_and(|rest| rest.trim_start().starts_with(')'))
            });
            PY_BUILTINS.iter().any(|name| call(name))
                || own_vars
                || PY_MODULES.iter().any(|name| words(name).next().is_some())
                || PY_BY_NAME.iter().any(|name| words(name).next().is_some())
                || code.contains("sys.modules")
                || code.contains("import *")
        }
        _ => JS_REFLECTION
            .iter()
            .any(|name| words(name).next().is_some()),
    };
    dunder || run_time || module_held(code, texts, kind)
}

/// Whether code holds what a check is called on other than to call it, or binds it to other than
/// its module: Node's `fs` and `fs.promises` but in `fs.x` and an exact `require` or `import` of
/// `fs` ([`binds_fs`]); Python's `os`, `os.path`, `pathlib` and `Path` but in `os.x`,
/// `os.path.x`, `pathlib.x`, `Path(…)`, `Path.x`, and an `import os` or `from pathlib import Path`
/// without `as`. `setattr(os.path, …)`, `vars(os.path)`, `fs[name] = …`, `const f2 = require('fs')`
/// and `from os import path` hold one.
fn module_held(code: &str, texts: &[Range<usize>], kind: Kind) -> bool {
    let after = |end: usize, member: &str| {
        let rest = &code[end..];
        let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
        rest.strip_prefix(member)
            .filter(|rest| !rest.starts_with(part))
    };
    match kind {
        Kind::Node => {
            let held = code_words(code, "fs", texts).any(|(at, end)| {
                let promises = after(end, ".promises");
                let member = match promises {
                    Some(rest) => rest.starts_with('.'),
                    None => code[end..].starts_with('.'),
                };
                !member && !binds_fs(statement_at(code, at))
            });
            let bound_elsewhere = FS_MODULES
                .iter()
                .flat_map(|module| ['\'', '"'].map(|quote| format!("{quote}{module}{quote}")))
                .any(|m| {
                    code.match_indices(&m).any(|(at, _)| {
                        // `require('fs').existsSync(…)` holds it only for that call.
                        let called = code[..at].ends_with("require(")
                            && code[at + m.len()..].starts_with(").");
                        !called && !binds_fs(statement_at(code, at))
                    })
                });
            held || bound_elsewhere
        }
        Kind::Python => {
            // On an import line, whether it is `import …`, or `from` the module `from` names,
            // without `as`.
            let imports = |at: usize, from: Option<&str>| {
                let text = statement_at(code, at);
                let line =
                    text.starts_with("import ") || from.is_some_and(|from| text.starts_with(from));
                line && !text.contains(" as ")
            };
            let on_import_line = |at: usize| {
                let text = statement_at(code, at);
                text.starts_with("import ") || text.starts_with("from ")
            };
            let pathlib = Some("from pathlib import ");
            let os = code_words(code, "os", texts).any(|(at, end)| {
                let member = match after(end, ".path") {
                    Some(rest) => rest.starts_with('.'),
                    None => code[end..].starts_with('.'),
                };
                match on_import_line(at) {
                    true => !imports(at, None),
                    false => !member,
                }
            });
            let module =
                code_words(code, "pathlib", texts).any(|(at, end)| match on_import_line(at) {
                    true => !imports(at, pathlib),
                    false => !code[end..].starts_with('.'),
                });
            let class = code_words(code, "Path", texts).any(|(at, end)| match on_import_line(at) {
                true => !imports(at, pathlib) || statement_at(code, at).starts_with("import "),
                false => !code[end..].starts_with(['.', '(']) && !names_a_type(code, at),
            });
            os || module || class
        }
        Kind::Shell => true,
    }
}

/// Whether the class named at `at` of Python code says only what type a value has: `path: Path`, `-> Path:`,
/// `wallet: Optional[Path] = None`, `isinstance(p, Path)`.
fn names_a_type(code: &str, at: usize) -> bool {
    let line = &code[code[..at].rfind('\n').map_or(0, |i| i + 1)..at];
    let of = |c: char| c.is_alphanumeric() || matches!(c, '_' | '[' | '|' | '.' | ' ' | ',');
    let before = line.trim_end_matches(of);
    if before.ends_with("->") || line.contains("isinstance(") {
        return true;
    }
    let Some(named) = before.strip_suffix(':') else {
        return false;
    };
    // A parameter, a variable or a field; not a dict's value.
    let start = named.trim_end_matches(|c: char| c.is_alphanumeric() || c == '_');
    let declares = ["def ", "async def "]
        .iter()
        .any(|def| line.trim_start().starts_with(def));
    start.len() < named.len() && (declares || start.trim().is_empty())
}

/// The checks code replaces with code of its own ([`CHECK_NAMES`]), which a call of them then runs.
pub(super) struct Replaced {
    /// The names it defines a function or a method by, or gives a variable (`def exists`,
    /// `exists = f`): a call by that name runs it, but for one on what a check is called on
    /// (`os.path.exists`, [`CHECK_MODULES`]).
    own: Vec<&'static str>,
    /// The checks it sets on what they are called on (`os.path.exists = f`, `fs.existsSync = f`), or
    /// names in a string it sets a field by (`setattr(os.path, "exists", f)`, `fs['existsSync'] = f`,
    /// `mock.patch("os.path.exists", f)`): any call of them runs it.
    set: Vec<&'static str>,
}

/// What the checks are called on ([`CHECKS`], [`PATH_CHECKS`]).
const CHECK_MODULES: &[&str] = &[
    "os",
    "os.path",
    "path",
    "fs",
    "fs.promises",
    "Path",
    "pathlib",
    "pathlib.Path",
];

/// Calls that set a field of an object by its name given in a string (`monkeypatch.setattr`,
/// `mock.patch.object`).
pub(super) const SETS_BY_NAME: &[&str] =
    &["setattr", "defineProperty", "Reflect.set", "patch.object"];

impl Replaced {
    /// The checks `code` replaces. Its comments and strings (`texts`) are no code.
    pub(super) fn of(code: &str, texts: &[Range<usize>]) -> Replaced {
        let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
        let given = |after: &str| {
            let after = after.trim_start_matches([' ', '\t']);
            after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
        };
        let mut replaced = Replaced {
            own: Vec::new(),
            set: Vec::new(),
        };
        for name in CHECK_NAMES {
            for (at, end) in code_words(code, name, texts) {
                let before = code[..at].trim_end();
                let after = code[end..].trim_start_matches([' ', '\t']);
                let word = before.rsplit(|c: char| !part(c)).next().unwrap_or_default();
                let method = after.starts_with('(')
                    && after
                        .find(')')
                        .is_some_and(|close| after[close + 1..].trim_start().starts_with('{'));
                let defined = matches!(word, "def" | "function" | "class") || method;
                // `self.exists = …` is a field of the code's own object.
                let object = before.strip_suffix('.');
                let receiver =
                    object.map(|o| o.rsplit(|c: char| !part(c)).next().unwrap_or_default());
                match receiver {
                    Some(r) if given(after) && !matches!(r, "self" | "this") => {
                        replaced.set.push(name)
                    }
                    None if defined || given(after) => replaced.own.push(name),
                    _ => {}
                }
            }
        }
        for span in texts {
            let quote = code[..span.start]
                .chars()
                .next_back()
                .filter(|c| matches!(c, '"' | '\'' | '`'));
            let Some(quote) = quote.filter(|q| code[span.end..].starts_with(*q)) else {
                continue;
            };
            let text = &code[span.clone()];
            let check = CHECK_NAMES.iter().find(|name| {
                text.strip_suffix(**name)
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            });
            let Some(check) = check else {
                continue;
            };
            let after = code[span.end + quote.len_utf8()..].trim_start();
            let subscript = after.strip_prefix(']').is_some_and(given);
            let statement = statement_at(code, span.start);
            if text.len() > check.len()
                || subscript
                || SETS_BY_NAME.iter().any(|call| statement.contains(call))
            {
                replaced.set.push(check);
            }
        }
        replaced
    }

    /// Whether a value given to `call`, or to the check `checked` ([`check_at`]), goes to code that
    /// replaced a check.
    pub(super) fn runs(&self, call: Option<&calls::Bracket>, checked: Option<&str>) -> bool {
        let set = |name: &str| self.set.contains(&name);
        let own = |name: &str| self.own.contains(&name);
        let called = call.is_some_and(|call| {
            let (object, name) = call
                .function
                .rsplit_once('.')
                .unwrap_or(("", call.function));
            set(name) || (own(name) && !CHECK_MODULES.contains(&object))
        });
        called || checked.is_some_and(set)
    }
}

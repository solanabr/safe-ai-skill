use std::ops::Range;

use super::checks::ends_in_call;
use super::discovery::Kind;
use super::signers::is_one_of;
use super::source::{code_words, is_assignment};
use crate::gates::envread::calls;
use crate::gates::secrets;

/// The functions that start a program, by the module that has them: Python's `subprocess`, `os`,
/// `asyncio` and `pty`, Node's `child_process` and `execa`, Bun's and Deno's.
pub(super) const STARTS: &[(&str, &[&str])] = &[
    (
        "subprocess",
        &[
            "run",
            "call",
            "check_call",
            "check_output",
            "Popen",
            "getoutput",
            "getstatusoutput",
        ],
    ),
    (
        "os",
        &[
            "system",
            "popen",
            "execl",
            "execle",
            "execlp",
            "execlpe",
            "execv",
            "execve",
            "execvp",
            "execvpe",
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
            "posix_spawn",
            "posix_spawnp",
        ],
    ),
    (
        "asyncio",
        &["create_subprocess_exec", "create_subprocess_shell"],
    ),
    ("pty", &["spawn"]),
    (
        "child_process",
        &[
            "exec",
            "execSync",
            "execFile",
            "execFileSync",
            "spawn",
            "spawnSync",
            "fork",
        ],
    ),
    (
        "execa",
        &["execa", "execaSync", "execaCommand", "execaCommandSync"],
    ),
    ("Bun", &["spawn", "spawnSync"]),
    ("Deno", &["Command", "run"]),
];

/// The module of [`STARTS`] that a name is, as code imports it: `child_process` of
/// `'node:child_process'`.
fn module_named(name: &str) -> Option<&'static str> {
    let name = name.trim().trim_matches(['\'', '"', '`']);
    let name = name.strip_prefix("node:").unwrap_or(name);
    STARTS
        .iter()
        .map(|(module, _)| *module)
        .find(|module| *module == name)
}

/// A single quoted module name from the ones the caller understands.
pub(super) fn literal_module<'a>(given: &str, known: &[&'a str]) -> Option<&'a str> {
    let given = given.trim();
    let quote = given.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let name = given.strip_prefix(quote)?.strip_suffix(quote)?;
    known.iter().copied().find(|module| *module == name)
}

/// The module an expression just before a method call returns. Read only the receiver
/// of a real call, so the same rule covers Python code in a file, inline or passed to
/// `exec` without rewriting strings that merely mention an import.
fn imported_by_name(before: &str, kind: Kind) -> Option<&'static str> {
    let before = before.trim_end().strip_suffix(')')?;
    if kind != Kind::Python {
        let (_, module) = before.rsplit_once("require(")?;
        return module_named(module);
    }
    let (function, module) = before.rsplit_once('(')?;
    let function = function.trim_end();
    if !ends_in_call(function, "__import__") && !ends_in_call(function, "importlib.import_module") {
        return None;
    }
    literal_module(module, &["os", "subprocess", "asyncio", "pty"])
}

/// The quick checks for key use already recognize `subprocess` and `popen` anywhere.
/// An import expression separates `os` from `.system`, so also check its receiver.
pub(super) fn imported_system(text: &str) -> bool {
    text.match_indices(".system(")
        .any(|(at, _)| imported_by_name(&text[..at], Kind::Python) == Some("os"))
}

/// A name code imports a module, or a member of one, by.
pub(super) struct Import<'a> {
    /// The name code calls it.
    pub(super) local: &'a str,
    /// The module, as code names it (`'node:child_process'`, `solders.keypair`).
    pub(super) module: &'a str,
    /// The member of the module it is, empty for the module itself.
    pub(super) member: &'a str,
    /// Where the statement that imports it is.
    pub(super) statement: Range<usize>,
}

/// The names code imports, statement by statement ([`statements`]): `sp` of
/// `import subprocess as sp`, `cp` of `const cp = require('child_process')`, `run` of
/// `from subprocess import run`, `Keypair` of `import { Keypair } from '@solana/web3.js'`, and
/// `solders` of `import solders.keypair`.
pub(super) fn imports<'a>(code: &'a str, statements: &[Range<usize>]) -> Vec<Import<'a>> {
    let mut found = Vec::new();
    for statement in statements {
        let text = &code[statement.clone()];
        let mut add = |local: &'a str, module, member| {
            let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$');
            // A JavaScript name may hold `$` (`import { $ } from 'zx'`).
            let named = !local.starts_with(|c: char| c.is_ascii_digit()) && local.chars().all(part);
            if !local.is_empty() && named {
                found.push(Import {
                    local,
                    module,
                    member,
                    statement: statement.clone(),
                });
            }
        };
        let declared = ["const ", "let ", "var "]
            .iter()
            .find_map(|word| text.strip_prefix(word));
        // `const cp = require('child_process')`, `const { execSync } = require(…)`
        let required = declared.and_then(|rest| {
            let (target, value) = rest.split_once('=')?;
            let value = value.trim().strip_prefix("require(")?;
            Some((target.trim(), value.split(')').next()?))
        });
        // `import cp from 'child_process'`, `import * as cp from …`, `import { exec } from …`
        let imported = text.strip_prefix("import ").and_then(|rest| {
            let (target, module) = rest.rsplit_once(" from ")?;
            Some((target.trim(), module.trim()))
        });
        // `from subprocess import run, Popen as P`
        let from = text.strip_prefix("from ").and_then(|rest| {
            let (module, names) = rest.split_once(" import ")?;
            Some((names.trim_matches(['(', ')', ' ']), module.trim()))
        });
        if let Some((names, module)) = from {
            for (name, local) in names.split(',').map(aliased) {
                add(local, module, name);
            }
        }
        if let Some((target, module)) = required.or(imported) {
            let (alias, names) = match target.split_once('{') {
                Some((alias, names)) => (alias, names.trim_end_matches(['}', ' '])),
                None => (target, ""),
            };
            let alias = alias.trim().trim_end_matches(',').trim();
            let alias = alias.strip_prefix("* as ").unwrap_or(alias);
            add(alias, module, &module[..0]);
            for (name, local) in names.split(',').map(aliased) {
                add(local, module, name);
            }
        }
        // `import os, subprocess as sp`, `import solders.keypair`
        let python = text.strip_prefix("import ").filter(|_| imported.is_none());
        for item in python.into_iter().flat_map(|names| names.split(',')) {
            let (name, local) = aliased(item);
            let local = match item.contains(" as ") {
                true => local,
                false => name.split('.').next().unwrap_or(name),
            };
            add(local, name, &name[..0]);
        }
    }
    found
}

/// `a`, `a as b`, `a: b`: the name, and what code calls it.
pub(super) fn aliased(item: &str) -> (&str, &str) {
    let item = item.trim();
    let (name, local) = item
        .split_once(" as ")
        .or_else(|| item.split_once(':'))
        .unwrap_or((item, item));
    (name.trim(), local.trim())
}

/// The most bytes a statement of [`statements`] runs on over.
pub(super) const MOST_STATEMENT_BYTES: usize = 2048;

/// The statements of code, as where each is, trimmed: each line or `;`-separated part, and for an
/// import or a declaration that takes an object apart (`const {`) that opens a bracket it does not
/// close there, on to where it closes within [`MOST_STATEMENT_BYTES`], so an import over several
/// lines is one (`import {` … `} from '@solana/web3.js'`).
pub(super) fn statements(code: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut start = 0;
    while start < code.len() {
        let line = code[start..]
            .find(['\n', ';'])
            .map_or(code.len(), |i| start + i);
        let text = &code[start..line];
        let from = start + (text.len() - text.trim_start().len());
        let opens = ["import ", "from ", "const {", "let {", "var {"]
            .iter()
            .any(|word| text.trim_start().starts_with(word));
        let mut end = line;
        if opens {
            let mut depth = 0i32;
            for (i, c) in code[from..].char_indices() {
                if i > MOST_STATEMENT_BYTES {
                    break;
                }
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    '\n' | ';' if depth <= 0 => {
                        end = from + i;
                        break;
                    }
                    _ => {}
                }
                if depth <= 0 && from + i + c.len_utf8() == code.len() {
                    end = code.len();
                }
            }
        }
        let trimmed = code[from..end].trim_end();
        if !trimmed.is_empty() {
            found.push(from..from + trimmed.len());
        }
        start = line + 1;
    }
    found
}

/// What code starts programs with ([`STARTS`]): each module under its own name and the names code
/// imports it by (`sp` of `import subprocess as sp`, `cp` of `const cp = require('child_process')`),
/// and the functions of one that code imports by name (`run` of `from subprocess import run`,
/// `execSync` of `const { execSync } = require('child_process')`). A function of the code's own
/// with the same name (`def run(path)`) starts nothing.
pub(super) struct Starts<'a> {
    /// A name, and the module it is.
    modules: Vec<(&'a str, &'static str)>,
    /// A name, and the module whose function it is, and that function's name.
    pub(super) functions: Vec<(&'a str, &'static str, &'a str)>,
    /// Where each command of zx's or Bun's `$` stands, from its `` ` `` to its last, and its text
    /// ([`Starts::with_templates`]).
    pub(super) templates: Vec<(Range<usize>, &'a str)>,
}

/// Whether code is a script that zx runs, by its shebang (`#!/usr/bin/env zx`): its global `$` is
/// zx's. A `#!` line opens a file of the code, which may follow the code of its modules.
pub(super) fn zx_shebang(code: &str) -> bool {
    code.lines().any(|line| {
        line.strip_prefix("#!").is_some_and(|line| {
            line.split([' ', '/'])
                .any(|word| word == "zx" || word.starts_with("zx@"))
        })
    })
}

/// The modules whose `$` runs the command of a template it tags (`` $`curl …` ``): zx's and Bun's.
const TEMPLATE_MODULES: &[&str] = &["zx", "bun"];

/// The most bytes a template of [`Starts::with_templates`] runs on over.
const MOST_TEMPLATE_BYTES: usize = 8 * 1024;

impl<'a> Starts<'a> {
    /// The modules and functions code imports ([`imports`]).
    pub(super) fn of(imported: &[Import<'a>]) -> Starts<'a> {
        let modules = STARTS.iter().map(|(module, _)| (*module, *module));
        let mut starts = Starts {
            modules: modules.collect(),
            functions: Vec::new(),
            templates: Vec::new(),
        };
        for import in imported {
            let Some(module) = module_named(import.module) else {
                continue;
            };
            match import.member {
                "" => starts.modules.push((import.local, module)),
                member => starts.functions.push((import.local, module, member)),
            }
        }
        starts
    }

    /// Whether `call` starts a program: a function of a module of [`STARTS`], called on the module
    /// under a name code gives it, on an import expression, or by the name code imports it as.
    pub(super) fn runs(&self, code: &str, call: &calls::Bracket, kind: Kind) -> bool {
        let (object, name) = call
            .function
            .rsplit_once('.')
            .unwrap_or(("", call.function));
        let has = |module: &str, function: &str| {
            STARTS
                .iter()
                .any(|(m, functions)| *m == module && functions.contains(&function))
        };
        let module = match object.rsplit('.').next().unwrap_or(object) {
            // `require('child_process').execSync(…)` or `__import__('os').system(…)`.
            "" if call.function.starts_with('.') => imported_by_name(&code[..call.start], kind),
            "" => {
                return self
                    .functions
                    .iter()
                    .any(|(local, module, function)| *local == name && has(module, function))
            }
            object => self
                .modules
                .iter()
                .find(|(local, _)| *local == object)
                .map(|(_, module)| *module),
        };
        module.is_some_and(|module| has(module, name))
    }

    /// `self` with the commands Node `code` tags with zx's or Bun's `$` ([`TEMPLATE_MODULES`]): a
    /// template after `$` or the name the code imports it by (`import { $ } from 'zx'`,
    /// `const { $: sh } = require('zx')`), after `$` once the code imports `zx/globals`, or after
    /// `Bun.$`. Not a name the code also declares, gives a value or takes as a parameter. Its
    /// comments and strings (`texts`) are no code.
    pub(super) fn with_templates(
        mut self,
        code: &'a str,
        texts: &[Range<usize>],
        kind: Kind,
        imported: &[Import<'a>],
        statements: &[Range<usize>],
    ) -> Starts<'a> {
        if kind != Kind::Node || !code.contains('`') {
            return self;
        }
        let mut tags: Vec<&str> = imported
            .iter()
            .filter(|import| import.member == "$" && is_one_of(TEMPLATE_MODULES, import.module))
            .map(|import| import.local)
            .collect();
        let globals = statements.iter().any(|statement| {
            let text = &code[statement.clone()];
            let module = ["'zx/globals'", "\"zx/globals\""];
            (text.starts_with("import ") || text.starts_with("require("))
                && module.iter().any(|m| text.contains(m))
        });
        // zx's globals: imported, or a script that zx runs ([`zx_shebang`]).
        if globals || zx_shebang(code) {
            tags.push("$");
        }
        let imports_it = |tag: &str, at: usize| {
            imported
                .iter()
                .any(|import| import.local == tag && import.statement.contains(&at))
        };
        let made = |tag: &str| {
            code_words(code, tag, texts).any(|(at, end)| {
                let before = code[..at].trim_end();
                let word = before.rsplit(|c: char| !(c.is_alphanumeric() || c == '_'));
                let declared = matches!(
                    word.into_iter().next().unwrap_or_default(),
                    "const" | "let" | "var" | "function" | "class"
                );
                let given =
                    is_assignment(&code[end..]) || calls::is_parameter(&code[..at], &code[end..]);
                !imports_it(tag, at) && (declared || given)
            })
        };
        tags.retain(|tag| !made(tag));
        tags.push("Bun.$");
        let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
        for tag in tags {
            let tagged = format!("{tag}`");
            for (at, _) in code.match_indices(&tagged) {
                if code[..at].ends_with(part) || secrets::in_spans(texts, at) {
                    continue;
                }
                let open = at + tag.len();
                if let Some(end) = template_end(code, open) {
                    self.templates.push((open..end, &code[open + 1..end]));
                }
            }
        }
        self
    }

    /// The command of a template of [`Starts::with_templates`] that `at` is in, the innermost.
    pub(super) fn template_at(&self, at: usize) -> Option<&'a str> {
        self.innermost_template(at).map(|(_, command)| *command)
    }

    /// Where the template of [`Starts::template_at`] starts.
    pub(super) fn template_start(&self, at: usize) -> Option<usize> {
        self.innermost_template(at).map(|(range, _)| range.start)
    }

    fn innermost_template(&self, at: usize) -> Option<&(Range<usize>, &'a str)> {
        let around = self
            .templates
            .iter()
            .filter(|(range, _)| range.contains(&at));
        around.min_by_key(|(range, _)| range.len())
    }
}

/// Where the template literal whose `` ` `` is at `open` ends, its closing `` ` ``, past the
/// values put into it (`${…}`), within [`MOST_TEMPLATE_BYTES`].
fn template_end(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut chars = code[open + 1..].char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if i > MOST_TEMPLATE_BYTES {
            return None;
        }
        match c {
            '\\' => _ = chars.next(),
            '`' if depth == 0 => return Some(open + 1 + i),
            '$' if depth == 0 && chars.peek().is_some_and(|&(_, next)| next == '{') => {
                chars.next();
                depth = 1;
            }
            '{' if depth > 0 => depth += 1,
            '}' if depth > 0 => depth -= 1,
            _ => {}
        }
    }
    None
}

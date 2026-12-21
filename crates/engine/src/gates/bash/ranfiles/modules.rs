use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::discovery::{language_of, Kind, Language};
use super::program_imports::{aliased, imports, statements};
use super::reader::{File, Reader, MAX_FILE_BYTES};
use super::MAX_NESTED;
use crate::gates::envread::calls;

/// A module of a script's own that it imports ([`local_modules`]): what the code that imports it
/// calls it (`./lib/send`, `helper`, `.helper` for `from . import helper`), and the file.
pub(super) struct Module {
    pub(super) named: String,
    pub(super) file: Rc<File>,
}

/// Most bytes of the modules read for one script ([`local_modules`]): as much as one script.
const MAX_MODULE_BYTES: usize = MAX_FILE_BYTES as usize;

/// Extensions a Node module's name may leave out, tried in order.
const NODE_EXTENSIONS: &[&str] = &[
    "", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx",
];

/// The modules of its own that the script `file` imports as `kind` code, and theirs in turn, that
/// are to be judged ([`Reader::read`]: new or changed, inside the project or a temporary folder):
/// Node's relative imports (`require('./lib/send')`, `import { x } from '../x.js'`), and Python's
/// modules next to the importing file (`import helper`, `from helper import send`,
/// `from .helper import send`, `from . import helper`). Within [`MAX_NESTED`] levels and
/// [`MAX_MODULE_BYTES`]; past them the rest are not read.
pub(super) fn local_modules(file: &File, kind: Kind, reader: &mut Reader) -> Vec<Module> {
    let mut found: Vec<Module> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::from([file.real.clone()]);
    let mut bytes = 0usize;
    let mut todo: Vec<(Option<Rc<File>>, usize)> = vec![(None, 0)];
    while let Some((from, depth)) = todo.pop() {
        let (text, real) = match &from {
            Some(module) => (module.text.as_str(), module.real.as_path()),
            None => (file.text.as_str(), file.real.as_path()),
        };
        let Some(dir) = real.parent() else {
            continue;
        };
        for named in module_names(text, kind) {
            let module = module_paths(dir, &named, kind)
                .into_iter()
                .find_map(|path| reader.read(&path));
            let Some(module) = module else {
                continue;
            };
            let same = language_of(&module.real).is_some_and(|language| match kind {
                Kind::Python => language == Language::Python,
                _ => language == Language::Node,
            });
            if !same || seen.contains(&module.real) || bytes + module.text.len() > MAX_MODULE_BYTES
            {
                continue;
            }
            seen.insert(module.real.clone());
            bytes += module.text.len();
            if depth + 1 < MAX_NESTED {
                todo.push((Some(module.clone()), depth + 1));
            }
            found.push(Module {
                named,
                file: module,
            });
        }
    }
    found
}

/// The modules of its own that `kind` code imports, as it names them ([`local_modules`]): Node's
/// that start `./` or `../`; Python's in an `import` (`helper`, `pkg.mod`) or a `from` (`helper`,
/// `.helper`, and `.name` for each name of `from . import name`).
fn module_names(code: &str, kind: Kind) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut add = |name: &str| {
        if !name.is_empty() && !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    };
    match kind {
        Kind::Python => {
            for statement in statements(code) {
                let text = &code[statement];
                if let Some(items) = text.strip_prefix("import ") {
                    for item in items.split(',') {
                        add(aliased(item).0);
                    }
                    continue;
                }
                let Some((module, items)) = text
                    .strip_prefix("from ")
                    .and_then(|rest| rest.split_once(" import "))
                else {
                    continue;
                };
                let module = module.trim();
                if module == "." {
                    for item in items.trim_matches(['(', ')', ' ']).split(',') {
                        add(&format!(".{}", aliased(item).0));
                    }
                } else {
                    add(module);
                }
            }
        }
        _ => {
            for word in ["require(", "import(", " from ", "import "] {
                for (at, _) in code.match_indices(word) {
                    let rest = code[at + word.len()..].trim_start();
                    let Some(quote) = rest
                        .chars()
                        .next()
                        .filter(|c| matches!(c, '\'' | '"' | '`'))
                    else {
                        continue;
                    };
                    let inner = &rest[1..];
                    let name = &inner[..inner.find(quote).unwrap_or(0)];
                    if name.starts_with("./") || name.starts_with("../") {
                        add(name);
                    }
                }
            }
        }
    }
    names
}

/// The files a module that code in `dir` imports by `named` may be, in the order they are tried:
/// Node's with the extensions it may leave out ([`NODE_EXTENSIONS`]), a TypeScript file for a
/// `.js` one, and a folder's `index`; Python's `name.py` (`pkg/mod.py` for `pkg.mod`) or a
/// package's `__init__.py`, next to the file. A Python module above the folder (`..x`) is none.
fn module_paths(dir: &Path, named: &str, kind: Kind) -> Vec<PathBuf> {
    match kind {
        Kind::Python => {
            let name = named.strip_prefix('.').unwrap_or(named);
            if name.is_empty() || name.starts_with('.') {
                return Vec::new();
            }
            let base = dir.join(name.replace('.', "/"));
            vec![base.with_extension("py"), base.join("__init__.py")]
        }
        _ => {
            let base = dir.join(named);
            let mut paths: Vec<PathBuf> = NODE_EXTENSIONS
                .iter()
                .map(|ext| {
                    let mut path = base.clone().into_os_string();
                    path.push(ext);
                    PathBuf::from(path)
                })
                .collect();
            for (js, ts) in [
                (".js", ".ts"),
                (".mjs", ".mts"),
                (".cjs", ".cts"),
                (".jsx", ".tsx"),
            ] {
                if let Some(stem) = named.strip_suffix(js) {
                    paths.push(dir.join(format!("{stem}{ts}")));
                }
            }
            paths.extend(["index.js", "index.ts", "index.mjs"].map(|index| base.join(index)));
            paths
        }
    }
}

/// How code calls the functions of the modules of its own it imports by `named`
/// ([`calls::Modules`]): through a module's object (`h` of `const h = require('./h')`,
/// `import * as h from './h'`, `import helper`, `from . import helper`), or by another name (`up`
/// of `const { send: up } = require('./h')`, `from helper import send as up`).
pub(super) fn module_calls<'a>(code: &'a str, named: &[&str]) -> calls::Modules<'a> {
    let mut modules = calls::Modules::default();
    if named.is_empty() {
        return modules;
    }
    for import in imports(code, &statements(code)) {
        let module = import.module.trim().trim_matches(['\'', '"', '`']);
        if module == "." && named.contains(&format!(".{}", import.member).as_str()) {
            modules.objects.push(import.local);
            continue;
        }
        if !named.contains(&module) {
            continue;
        }
        match import.member {
            "" => modules.objects.push(import.local),
            member if member != import.local => modules.renamed.push((import.local, member)),
            _ => {}
        }
    }
    modules
}

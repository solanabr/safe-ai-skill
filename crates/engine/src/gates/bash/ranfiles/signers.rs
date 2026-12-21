use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::checks::SETS_BY_NAME;
use super::discovery::Kind;
#[cfg(doc)]
use super::key_use::SIGNS_WITH;
use super::program_imports::{aliased, literal_module, Import};
#[cfg(doc)]
use super::program_imports::{imports, statements};
use super::source::{
    arguments, assigned_at, code_words, is_assignment, is_literal, is_name, statement_at,
};
#[cfg(doc)]
use super::wallet::{default_loaded, follows_key};
use crate::gates::envread::calls;

/// Calls that make a keypair or a signer of the key they are given, lowercase: a client's keypair or
/// signer from its bytes or file. One counts only on a name the code takes from a module
/// ([`Signers`]).
pub(super) const SIGNS: &[&str] = &[
    "keypair.from",
    "fromsecretkey",
    "createkeypairsignerfrom",
    "createkeypairfrom",
    "createsignerfrom",
    "loadkeypairsignerfromfile",
    "getkeypairfromfile",
    "read_keypair_file",
];

/// The libraries whose signing calls ([`SIGNS_WITH`]) sign: Solana's clients, and the ed25519
/// libraries they sign with.
pub(super) const SIGNING_LIBRARIES: &[&str] = &[
    "@solana/web3.js",
    "@solana/kit",
    "@coral-xyz/anchor",
    "solders",
    "solana",
    "tweetnacl",
    "@noble/ed25519",
    "@noble/curves",
];

/// The Python packages whose loaders ([`SIGNS`]) load: Python's import text does not tell a
/// package from a file beside the script, so only these.
const PYTHON_SDKS: &[&str] = &["solders", "solana", "anchorpy", "solathon"];

/// Whether a module, as code imports it, is one of `list`: `'@noble/curves/ed25519'` is
/// `@noble/curves`, `solders.keypair` is `solders`.
pub(super) fn is_one_of(list: &[&str], module: &str) -> bool {
    let module = module.trim().trim_matches(['\'', '"', '`']);
    list.iter().any(|library| {
        module
            .strip_prefix(library)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '.']))
    })
}

/// What a name code takes from a module is trusted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Trust {
    /// A loader of it ([`SIGNS`]) loads a keypair.
    Loads,
    /// A signing call of it ([`SIGNS_WITH`]) signs too.
    Signs,
}

/// What a module code imports is trusted for: in Node, a package (a module not named by a path,
/// `./`, `../` or `/`, or a URL) loads; in Python, a package of [`PYTHON_SDKS`] loads. One of
/// [`SIGNING_LIBRARIES`] signs as well.
fn trust_of(module: &str, kind: Kind) -> Option<Trust> {
    let name = module.trim().trim_matches(['\'', '"', '`']);
    let loads = match kind {
        Kind::Python => is_one_of(PYTHON_SDKS, name),
        _ => {
            let url =
                name.contains("://") || name.starts_with("data:") || name.starts_with("file:");
            !name.is_empty() && !name.starts_with(['.', '/']) && !url
        }
    };
    match (loads, is_one_of(SIGNING_LIBRARIES, name)) {
        (false, _) => None,
        (true, false) => Some(Trust::Loads),
        (true, true) => Some(Trust::Signs),
    }
}

/// What [`Signers`] found of a name.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Found {
    Made,
    Set,
    Defined,
}

/// What code loads and signs with ([`SIGNS`], [`SIGNS_WITH`]): the names it takes from a module
/// ([`trust_of`], [`imports`]), or takes a part of one into (`const { Keypair } = anchor.web3`), or
/// in Node gives what a call of one returns, for loaders (`const umi = createUmi(rpc)`); and none of
/// whose names it makes itself ([`Signers::made`], [`Signers::set`], [`Signers::defined`]).
pub(super) struct Signers<'a> {
    code: &'a str,
    /// Its comments and strings.
    texts: &'a [Range<usize>],
    kind: Kind,
    /// The names it has from a module, each with what it is trusted for and the statements that
    /// give it.
    names: HashMap<&'a str, (Trust, Vec<Range<usize>>)>,
    /// The names it imports from modules trusted for nothing.
    others: HashSet<&'a str>,
    /// Its imports and the statements that take an object apart (`const { a } = …`).
    patterns: Vec<Range<usize>>,
    /// What [`Signers::made`], [`Signers::set`] and [`Signers::defined`] found of a name.
    found: RefCell<HashMap<(&'a str, Found), bool>>,
}

/// Calls that set the fields of an object from another's, beside [`SETS_BY_NAME`].
const SETS_FIELDS: &[&str] = &["Object.assign", "defineProperties"];

/// The most times a name is given a part of one that has it, or what a call of one returns
/// (`anchor`, then `web3`, then `Keypair`).
const MOST_PARTS: usize = 3;

/// The most uses of a name [`Signers`] looks at; past them, the code makes it itself.
const MOST_USES: usize = 256;

impl<'a> Signers<'a> {
    /// What `code` of `kind` loads and signs with, given what it imports ([`imports`]) and its
    /// [`statements`]. Its comments and strings (`texts`) are no code.
    pub(super) fn of(
        code: &'a str,
        texts: &'a [Range<usize>],
        kind: Kind,
        imported: &[Import<'a>],
        statements: &[Range<usize>],
    ) -> Signers<'a> {
        let mut names: HashMap<&str, (Trust, Vec<Range<usize>>)> = HashMap::new();
        let mut others = HashSet::new();
        for import in imported {
            match trust_of(import.module, kind) {
                Some(trust) => {
                    let (held, given) = names.entry(import.local).or_insert((trust, Vec::new()));
                    *held = (*held).min(trust);
                    given.push(import.statement.clone());
                }
                None => {
                    others.insert(import.local);
                }
            }
        }
        // A part of one taken into a name keeps its trust (`const { Keypair } = anchor.web3`,
        // `web3 = anchor.web3`); in Node, what a call of one returns, maybe called on in turn,
        // loads (`const umi = createUmi(rpc).use(plugin())`).
        let parts: Vec<(&Range<usize>, &str, bool, Vec<&str>)> = statements
            .iter()
            .filter_map(|statement| {
                let text = &code[statement.clone()];
                let text = ["const ", "let ", "var "]
                    .iter()
                    .find_map(|word| text.strip_prefix(word))
                    .unwrap_or(text);
                let (target, value) = text.split_once('=')?;
                let value = value.trim();
                let value = value.strip_prefix("await ").map_or(value, str::trim_start);
                let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
                let (path, rest) = value.split_at(value.find(|c| !part(c)).unwrap_or(value.len()));
                let called = rest.starts_with('(');
                let taken = rest.is_empty() || called;
                if target.ends_with(['!', '<', '>', '=']) || !taken || !path.split('.').all(is_name)
                {
                    return None;
                }
                let target = target.trim();
                let locals = match target.strip_prefix('{') {
                    Some(list) => list
                        .trim_end_matches('}')
                        .split(',')
                        .map(|item| aliased(item).1)
                        .collect(),
                    // `const umi: Umi = …`
                    None => vec![target.split(':').next().unwrap_or(target).trim()],
                };
                Some((statement, path.split('.').next()?, called, locals))
            })
            .collect();
        for _ in 0..MOST_PARTS {
            let mut more = false;
            for (statement, root, called, locals) in &parts {
                let Some(&(trust, _)) = names.get(root) else {
                    continue;
                };
                let trust = match (called, kind) {
                    (false, _) => trust,
                    (true, Kind::Node) => Trust::Loads,
                    (true, _) => continue,
                };
                for local in locals.iter().filter(|local| is_name(local)) {
                    let (held, given) = names.entry(local).or_insert((trust, Vec::new()));
                    if !given.contains(*statement) {
                        *held = (*held).min(trust);
                        given.push((*statement).clone());
                        more = true;
                    }
                }
            }
            if !more {
                break;
            }
        }
        let patterns = statements.iter().filter(|statement| {
            let text = &code[(*statement).clone()];
            ["import ", "export ", "const {", "let {", "var {"]
                .iter()
                .any(|word| text.starts_with(word))
        });
        Signers {
            code,
            texts,
            kind,
            names,
            others,
            patterns: patterns.cloned().collect(),
            found: RefCell::new(HashMap::new()),
        }
    }

    /// Whether `call` is a function of a module trusted for `need`: the code has what it is called
    /// on from the module, maybe through a part of it or a call of it ([`Signers::of`]), and makes
    /// none of its names itself (`nacl.sign.detached(…)` after `const nacl = require('tweetnacl')`,
    /// `require('tweetnacl').sign.detached(…)`).
    pub(super) fn trusts(&self, call: &calls::Bracket<'a>, need: Trust) -> bool {
        self.bound(call, need, true)
    }

    /// Whether `call` is a function of a module trusted for `need` that the code may not have
    /// replaced: [`Signers::trusts`], but a member the code defines elsewhere
    /// ([`Signers::defined`]: `{ env: … }`) replaces none of the module's. For a call whose
    /// keypair is followed ([`default_loaded`]), not one that keeps a key.
    pub(super) fn binds(&self, call: &calls::Bracket<'a>, need: Trust) -> bool {
        self.bound(call, need, false)
    }

    /// [`Signers::trusts`], with the members the code defines anywhere counting as its own when
    /// `defined`.
    fn bound(&self, call: &calls::Bracket<'a>, need: Trust, defined: bool) -> bool {
        let members = match call.function.strip_prefix('.') {
            Some(members) => {
                let before = self.code[..call.start].trim_end().strip_suffix(')');
                let module = before.and_then(|before| before.rsplit_once("require("));
                let trust = module.and_then(|(_, module)| trust_of(module, self.kind));
                if !trust.is_some_and(|trust| trust >= need) {
                    return false;
                }
                members
            }
            None => {
                let (root, members) = call.function.split_once('.').unwrap_or((call.function, ""));
                let trusted = self
                    .names
                    .get(root)
                    .is_some_and(|&(trust, _)| trust >= need);
                if !trusted || self.made(root) {
                    return false;
                }
                members
            }
        };
        !members
            .split('.')
            .filter(|member| !member.is_empty())
            .any(|member| self.set(member) || (defined && self.defined(member)))
    }

    /// Whether the code makes the name `root` itself, beside having it from a module: imports it
    /// from one trusted for nothing, defines it (`function nacl`, `def Keypair`, `class Keypair`),
    /// takes it as a parameter or a loop's variable, gives it a value (`const nacl = { … }`,
    /// `nacl = …`, [`assigned_at`]), or sets it as a field ([`Signers::set`]).
    fn made(&self, root: &'a str) -> bool {
        if let Some(&found) = self.found.borrow().get(&(root, Found::Made)) {
            return found;
        }
        let code = self.code;
        let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
        let given = |at: usize| {
            self.names
                .get(root)
                .is_some_and(|(_, given)| given.iter().any(|statement| statement.contains(&at)))
        };
        let uses: Vec<(usize, usize)> = code_words(code, root, self.texts)
            .filter(|&(at, _)| !code[..at].trim_end().ends_with('.') && !given(at))
            .take(MOST_USES + 1)
            .collect();
        let defined = uses.iter().any(|&(at, end)| {
            let before = code[..at].trim_end();
            let word = before.rsplit(|c: char| !part(c)).next().unwrap_or_default();
            let bound = matches!(
                word,
                "def" | "function" | "class" | "for" | "const" | "let" | "var"
            ) || (word == "as"
                && ["with ", "except "]
                    .iter()
                    .any(|w| statement_at(code, at).starts_with(w)));
            bound || calls::is_parameter(&code[..at], &code[end..]) || assigned_at(code, at)
        });
        let made =
            self.others.contains(root) || uses.len() > MOST_USES || defined || self.set(root);
        self.found.borrow_mut().insert((root, Found::Made), made);
        made
    }

    /// Whether the code sets a field named `name` on something: as a member (`x.detached = …`), by
    /// a string in a subscript (`x['detached'] = …`), or names it, in a string or not, where a call
    /// sets fields by name or from another object ([`SETS_BY_NAME`], [`SETS_FIELDS`]:
    /// `setattr(Keypair, 'from_bytes', …)`, `Object.assign(nacl.sign, { detached })`).
    fn set(&self, name: &'a str) -> bool {
        if let Some(&found) = self.found.borrow().get(&(name, Found::Set)) {
            return found;
        }
        let code = self.code;
        let sets = |at: usize| {
            let statement = statement_at(code, at);
            SETS_BY_NAME
                .iter()
                .chain(SETS_FIELDS)
                .any(|call| statement.contains(call))
        };
        let uses: Vec<(usize, usize)> = code_words(code, name, self.texts)
            .take(MOST_USES + 1)
            .collect();
        let member = uses.iter().any(|&(at, end)| {
            (code[..at].trim_end().ends_with('.') && is_assignment(&code[end..])) || sets(at)
        });
        let named = self.texts.iter().any(|span| {
            let quote = code[..span.start]
                .chars()
                .next_back()
                .filter(|c| matches!(c, '"' | '\'' | '`'));
            let Some(quote) = quote.filter(|q| code[span.end..].starts_with(*q)) else {
                return false;
            };
            let after = code[span.end + quote.len_utf8()..].trim_start();
            code[span.clone()] == *name
                && (after.strip_prefix(']').is_some_and(is_assignment) || sets(span.start))
        });
        let set = uses.len() > MOST_USES || member || named;
        self.found.borrow_mut().insert((name, Found::Set), set);
        set
    }

    /// Whether Node code defines a member named `name` itself, anywhere: a function or a method of
    /// that name (`function detached`, `fromSecretKey(b) { … }`, `static fromSecretKey`), a key of
    /// an object (`{ fromSecretKey: … }`, `{ detached }`, but not an import or a pattern that takes
    /// it out of one) or a field of a class (`fromSecretKey = …`). In Python, [`Signers::set`] is
    /// all a member takes: a `def from_bytes` of the script's own class is its own.
    fn defined(&self, name: &'a str) -> bool {
        if self.kind == Kind::Python {
            return false;
        }
        if let Some(&found) = self.found.borrow().get(&(name, Found::Defined)) {
            return found;
        }
        let code = self.code;
        let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
        let pattern = |at: usize| {
            self.patterns
                .iter()
                .any(|statement| statement.contains(&at))
        };
        let uses: Vec<(usize, usize)> = code_words(code, name, self.texts)
            .take(MOST_USES + 1)
            .collect();
        let defines = uses.iter().any(|&(at, end)| {
            let before = code[..at].trim_end();
            let after = code[end..].trim_start_matches([' ', '\t']);
            if before.ends_with('.') {
                return false;
            }
            let word = before.trim_end_matches('*').trim_end();
            let word = word.rsplit(|c: char| !part(c)).next().unwrap_or_default();
            let keyword = matches!(
                word,
                "function" | "class" | "static" | "get" | "set" | "async"
            );
            let method = after.starts_with('(')
                && after
                    .find(')')
                    .is_some_and(|close| after[close + 1..].trim_start().starts_with('{'));
            let keyed = after.starts_with(':') && !after.starts_with("::");
            let short = before.ends_with(['{', ',']) && after.starts_with(['}', ',']);
            keyword || method || is_assignment(after) || ((keyed || short) && !pattern(at))
        });
        let defined = uses.len() > MOST_USES || defines;
        self.found
            .borrow_mut()
            .insert((name, Found::Defined), defined);
        defined
    }
}

/// Whether code of `kind` may make at run time the names a keypair loader or a signing call is
/// called by ([`Signers`]), so that neither can be told from what the code reads
/// ([`follows_key`]). Its comments and strings (`texts`) are no code. That is when it:
/// - runs a string as code: Python's `exec`, `eval`, `compile` or `__import__` of something other
///   than a literal module the caller resolves (`known_imports`); Node's `eval`,
///   `Function` (not `Function('return this')`, which gives the global object) and its `vm`
///   module;
/// - sets a field by a name that is no literal on a name it has from a module, or a part of one:
///   in Python with `setattr` or `delattr`, or a subscript of `vars(…)` or `__dict__` of it, or of
///   `vars()`, `globals()` or `locals()`; in Node with `Object.defineProperty`, `Reflect.set` or
///   `Reflect.defineProperty`, `Object.assign` of what is no object literal, or a subscript
///   (`nacl.sign[n] = …`). Its own data set by a computed key is none;
/// - swaps a module it imports: `sys.modules`, `require.cache`, `Module._cache`, `Module._load`.
pub(super) fn names_made_at_run_time(
    code: &str,
    texts: &[Range<usize>],
    kind: Kind,
    signers: &Signers,
    known_imports: &[&str],
) -> bool {
    // The calls of `name` on no object, each with its arguments.
    let calls_of = |name: &'static str| {
        code_words(code, name, texts).filter_map(|(at, end)| {
            let rest = code[end..].trim_start();
            let open = code.len() - rest.len();
            let member = code[..at].trim_end().ends_with('.') && !name.contains('.');
            (rest.starts_with('(') && !member).then(|| arguments(code, open))
        })
    };
    match kind {
        Kind::Python => {
            let runs = ["exec", "eval", "compile"]
                .iter()
                .any(|name| calls_of(name).next().is_some())
                || calls_of("__import__").any(|args| {
                    !matches!(args.as_slice(), [arg] if literal_module(arg, known_imports).is_some())
                });
            // A name the code has from a module, or the module's own names.
            let held = |object: &str| {
                let object = object.trim();
                let root = object
                    .split(['.', '[', '('])
                    .next()
                    .unwrap_or(object)
                    .trim();
                signers.names.contains_key(root) || object.starts_with("sys.modules")
            };
            let by_name = ["setattr", "delattr"].iter().any(|name| {
                calls_of(name).any(|arguments| {
                    let computed = arguments.get(1).is_some_and(|a| !is_literal(a));
                    computed && arguments.first().is_some_and(|object| held(object))
                })
            });
            let subscript = ["vars", "globals", "locals"].iter().any(|name| {
                code_words(code, name, texts).any(|(_, end)| {
                    let rest = &code[end..];
                    let called = rest.strip_prefix('(').and_then(|rest| rest.split_once(')'));
                    called.is_some_and(|(given, after)| {
                        (given.trim().is_empty() || held(given)) && computed_key_set(after)
                    })
                })
            }) || code_words(code, "__dict__", texts).any(|(at, end)| {
                let object = code[..at].trim_end().strip_suffix('.').unwrap_or_default();
                let start = object
                    .trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.'));
                held(&object[start.len()..]) && computed_key_set(&code[end..])
            });
            let swapped =
                code_words(code, "sys", texts).any(|(_, end)| code[end..].starts_with(".modules"));
            runs || by_name || subscript || swapped
        }
        _ => {
            // `Function('return this')` gives the global object and names nothing.
            let global = |arguments: &Vec<&str>| {
                let only = arguments
                    .first()
                    .map(|a| a.trim().trim_matches(['\'', '"', '`']));
                arguments.len() == 1 && only == Some("return this")
            };
            let runs = calls_of("eval").next().is_some()
                || calls_of("Function").any(|arguments| !global(&arguments))
                || ["'vm'", "\"vm\"", "'node:vm'", "\"node:vm\""]
                    .iter()
                    .any(|module| code.contains(module));
            // A name the code has from a module, or a part of one.
            let held = |object: &str| {
                let object = object.trim();
                let root = object
                    .split(['.', '[', '('])
                    .next()
                    .unwrap_or(object)
                    .trim();
                signers.names.contains_key(root)
            };
            let by_name = [
                "Object.defineProperty",
                "Reflect.set",
                "Reflect.defineProperty",
            ]
            .iter()
            .any(|name| {
                calls_of(name).any(|arguments| {
                    let computed = arguments.get(1).is_some_and(|a| !is_literal(a));
                    computed && arguments.first().is_some_and(|object| held(object))
                })
            }) || calls_of("Object.assign").any(|arguments| {
                let given = arguments.iter().skip(1);
                let computed = given.clone().any(|g| !g.trim_start().starts_with('{'));
                computed && arguments.first().is_some_and(|object| held(object))
            });
            let subscript = signers.names.keys().any(|root| {
                code_words(code, root, texts).any(|(_, end)| {
                    let rest = &code[end..];
                    let members = rest.trim_start_matches(|c: char| {
                        c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '?')
                    });
                    computed_key_set(members)
                })
            });
            let swapped = code_words(code, "require", texts)
                .any(|(_, end)| code[end..].starts_with(".cache"))
                || code_words(code, "Module", texts).any(|(_, end)| {
                    let rest = &code[end..];
                    rest.starts_with("._cache") || rest.starts_with("._load")
                });
            runs || by_name || subscript || swapped
        }
    }
}

/// Whether `rest` starts with a subscript given a key that is no literal, then set: `[n] = …`.
fn computed_key_set(rest: &str) -> bool {
    let Some(inside) = rest.strip_prefix('[') else {
        return false;
    };
    let mut depth = 0usize;
    let close = inside.char_indices().find(|&(_, c)| {
        match c {
            '[' => depth += 1,
            ']' if depth == 0 => return true,
            ']' => depth -= 1,
            _ => {}
        }
        false
    });
    let Some((close, _)) = close else {
        return false;
    };
    !is_literal(&inside[..close]) && is_assignment(&inside[close + 1..])
}

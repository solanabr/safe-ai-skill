//! The functions of a text of code's own that start a program, and the calls of them (decision
//! 269). A call of one is read as the function's body with the call's arguments in place of its
//! parameters, after the text ([`super::programs`]): `def run(cmd): subprocess.run(cmd,
//! shell=True)` then `run('rm -rf ~')` starts `rm -rf ~`. A rest parameter (`*a`, `...a`) is the
//! list of the arguments left, and so are its tail (`a[1:]`, `a.slice(1)`) and items (`a[0]`); a
//! parameter the call does not give is its default, or a value not known, and `**options` are the
//! keyword arguments left. A function that calls such a function is one too, [`MOST_DEPTH`] deep, and
//! a call within the function's own body is not read again. Python's `def` and Node's `function`,
//! `const f = (…) =>` and `const f = function (…)`; and the methods of a class of the code's own, called
//! on `self` or `this`, or on an object the code makes of the class.

use std::collections::HashSet;
use std::ops::Range;

use super::discovery::Kind;
use super::programs::Start;
use super::source::{is_name, split_top, value_of};
use crate::gates::envread::calls;
use crate::gates::secrets::in_spans;

/// Most functions of a text's own considered.
const MOST_LOCALS: usize = 64;
/// Most calls read, at every depth together.
const MOST_CALLS: usize = 256;
/// How deep a call of a function that calls such a function is followed.
const MOST_DEPTH: usize = 3;
/// Longest body read.
const MOST_BODY_BYTES: usize = 8 * 1024;
/// What stands for a parameter the call does not give and that has no default: a name no code
/// gives a value, so its value is not known.
const NOT_GIVEN: &str = "__sas_not_given__";

/// A function of the code's own.
struct Local<'a> {
    name: &'a str,
    /// Whether it is a method: called on an object, which is not among its parameters.
    method: bool,
    /// Its parameters in order; None where a parameter is not a plain name (`{ a, b }`).
    params: Vec<Option<Param<'a>>>,
    /// Its body in the code.
    body: Range<usize>,
}

/// A parameter: its name, whether it takes the arguments left (`*a`, `...a`) or the keyword arguments left
/// (`**a`), and its default.
struct Param<'a> {
    name: &'a str,
    rest: bool,
    keywords: bool,
    default: Option<&'a str>,
}

/// Each call of a function of `code`'s own that starts a program (one of `starts` stands in its
/// body) or calls such a function: where the call stands in `code`, and the function's body with
/// the call's arguments in place of its parameters ([`substituted`]). Comments and strings
/// (`spans`) hold none. At most [`MOST_CALLS`].
pub(super) fn calls_of(
    code: &str,
    kind: Kind,
    starts: &[Start],
    spans: &[Range<usize>],
) -> Vec<(usize, String)> {
    if !matches!(kind, Kind::Python | Kind::Node) {
        return Vec::new();
    }
    let locals = locals(code, kind, spans);
    if locals.is_empty() {
        return Vec::new();
    }
    // The functions that start a program, then those that call one, MOST_DEPTH deep.
    let mut wrappers: HashSet<&str> = locals
        .iter()
        .filter(|local| {
            starts
                .iter()
                .any(|start| local.body.contains(&start.span.start))
        })
        .map(|local| local.name)
        .collect();
    for _ in 1..MOST_DEPTH {
        let more: Vec<&str> = locals
            .iter()
            .filter(|local| !wrappers.contains(local.name))
            .filter(|local| {
                let body = &code[local.body.clone()];
                !calls_in(body, &wrappers, &[]).is_empty()
            })
            .map(|local| local.name)
            .collect();
        if more.is_empty() {
            break;
        }
        wrappers.extend(more);
    }
    if wrappers.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (at, name, method, args) in calls_in(code, &wrappers, spans) {
        let called = |local: &&Local| local.name == name && local.method == method;
        let Some(local) = locals.iter().find(called) else {
            continue;
        };
        // A call in the function's own body is the function calling itself.
        if local.body.contains(&at) {
            continue;
        }
        let mut visited = vec![name];
        expand(
            code,
            kind,
            &locals,
            &wrappers,
            local,
            &args,
            at,
            1,
            &mut visited,
            &mut out,
        );
        if out.len() >= MOST_CALLS {
            out.truncate(MOST_CALLS);
            break;
        }
    }
    out
}

/// The bodies that the calls of the function of `code`'s own around `at`, one that has a parameter
/// `name`, run: each with the call's arguments in place of its parameters, and where the call stands.
pub(super) fn bodies_given<'a>(
    code: &'a str,
    kind: Kind,
    spans: &[Range<usize>],
    at: usize,
    name: &str,
) -> Vec<(usize, String)> {
    let locals = locals(code, kind, spans);
    let has = |local: &&Local<'a>| {
        let mut params = local.params.iter().flatten();
        local.body.contains(&at) && params.any(|param| param.name == name)
    };
    let Some(local) = locals.iter().find(has) else {
        return Vec::new();
    };
    bodies_of(code, kind, spans, local)
}

/// The body that the call at `at` of the function `name` of `code`'s own runs ([`bodies_given`]).
pub(super) fn body_given(
    code: &str,
    kind: Kind,
    spans: &[Range<usize>],
    at: usize,
    name: &str,
) -> Vec<(usize, String)> {
    let locals = locals(code, kind, spans);
    let Some(local) = locals.iter().find(|local| local.name == name) else {
        return Vec::new();
    };
    let mut bodies = bodies_of(code, kind, spans, local);
    bodies.retain(|(call, _)| *call == at);
    bodies
}

fn bodies_of<'a>(
    code: &'a str,
    kind: Kind,
    spans: &[Range<usize>],
    local: &Local<'a>,
) -> Vec<(usize, String)> {
    let calls = calls_in(code, &HashSet::from([local.name]), spans).into_iter();
    let calls =
        calls.filter(|(at, _, method, _)| *method == local.method && !local.body.contains(at));
    let given = calls.map(|(at, _, _, args)| (at, substituted(code, kind, local, &args)));
    given.take(MOST_CALLS).collect()
}

/// Whether the function `function` of `code`'s own has a parameter `name`.
pub(super) fn takes(
    code: &str,
    kind: Kind,
    spans: &[Range<usize>],
    function: &str,
    name: &str,
) -> bool {
    let locals = locals(code, kind, spans);
    let local = locals.iter().find(|local| local.name == function);
    local.is_some_and(|local| {
        let mut params = local.params.iter().flatten();
        params.any(|param| param.name == name)
    })
}

/// Whether the function of `code`'s own that `call` runs reads no file by the argument the call is
/// around ([`calls::Bracket::argument`]): nothing in its body that is given that parameter may read it
/// ([`calls::may_read`]), nor may a method of it, and a body that puts it in another variable reads
/// nothing at all. False where the function, or the parameter, is not found. Comments and strings
/// (`spans`) hold none.
pub(super) fn keeps_its_argument(
    code: &str,
    kind: Kind,
    spans: &[Range<usize>],
    call: &calls::Bracket,
) -> bool {
    let locals = locals(code, kind, spans);
    let Some(local) = locals.iter().find(|local| local.name == call.function) else {
        // A class that calls nothing which may read keeps it: a record of settings.
        let class = calls::class_named(code, call.function);
        return class.is_some_and(|class| !calls::calls_a_reader(class));
    };
    let rest = || local.params.iter().flatten().find(|param| param.rest);
    let param = match local.params.get(call.argument) {
        Some(Some(param)) => Some(param),
        Some(None) => None,
        None => rest(),
    };
    let Some(param) = param else {
        return false;
    };
    let body = &code[local.body.clone()];
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut uses = body.match_indices(param.name).filter(|(at, _)| {
        !body[..*at].ends_with(word) && !body[at + param.name.len()..].starts_with(word)
    });
    !uses.any(|(at, _)| {
        let after = &body[at + param.name.len()..];
        let around = calls::around(body, at);
        let given = around.iter().any(|b| calls::may_read(b.function));
        let line = &body[body[..at].rfind(['\n', ';']).map_or(0, |i| i + 1)..at];
        let kept = line.contains('=') && around.iter().all(|b| b.function.is_empty());
        let looped = line.trim_start().starts_with("for ");
        given || calls::reads_the_path(after) || ((kept || looped) && calls::calls_a_reader(body))
    })
}

/// The body of `local` given `args`, for the call at `at`, and the bodies of the calls of the
/// code's own functions in it, `depth` deep, none that `visited` holds.
#[allow(clippy::too_many_arguments)]
fn expand<'a>(
    code: &'a str,
    kind: Kind,
    locals: &[Local<'a>],
    wrappers: &HashSet<&'a str>,
    local: &Local<'a>,
    args: &[&str],
    at: usize,
    depth: usize,
    visited: &mut Vec<&'a str>,
    out: &mut Vec<(usize, String)>,
) {
    if out.len() >= MOST_CALLS {
        return;
    }
    let body = taken_apart(&substituted(code, kind, local, args), kind);
    let body = with_own_names(&body, kind, &format!("{}_{depth}", out.len()));
    if depth < MOST_DEPTH {
        let inner = calls_in(&body, wrappers, &[]);
        for (_, name, method, inner_args) in inner {
            if visited.contains(&name) {
                continue;
            }
            let called = |local: &&Local| local.name == name && local.method == method;
            let Some(callee) = locals.iter().find(called) else {
                continue;
            };
            let owned: Vec<String> = inner_args.iter().map(|arg| arg.to_string()).collect();
            let owned: Vec<&str> = owned.iter().map(String::as_str).collect();
            visited.push(callee.name);
            expand(
                code,
                kind,
                locals,
                wrappers,
                callee,
                &owned,
                at,
                depth + 1,
                visited,
                out,
            );
            visited.pop();
        }
    }
    out.push((at, body));
}

/// What stands after the name of a variable that a body sets itself, before a mark of its own.
const OWN: &str = "__sas_own_";

/// `body` with each variable it sets under a name of its own, with `mark` in it: a value that the function in
/// the code, or the body of another call, gives one of that name is not this one's.
fn with_own_names(body: &str, kind: Kind, mark: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let code = code_parts(body, kind);
    let mut out = String::with_capacity(body.len());
    let mut own: Vec<&str> = Vec::new();
    let mut from = 0;
    for (at, _) in body.match_indices('=') {
        let plain = !body[at + 1..].starts_with(['=', '>']) && code.iter().any(|c| c.contains(&at));
        let before = body[..at].trim_end();
        let start = before.trim_end_matches(word).len();
        let lead = before[..start].trim_end_matches([' ', '\t']);
        let declared = ["const", "let", "var"]
            .iter()
            .any(|kind| lead.ends_with(kind));
        let sets = declared || lead.is_empty() || lead.ends_with(['\n', ';', '{', '}']);
        if !plain || !sets || start == before.len() || start < from {
            continue;
        }
        let name = &before[start..];
        if !own.contains(&name) {
            own.push(name);
        }
        out.push_str(&body[from..start]);
        out.push_str(&format!("{name}{OWN}{mark}"));
        from = before.len();
    }
    out.push_str(&body[from..]);
    let named = |name: &&'_ str| Value::Is(format!("{name}{OWN}{mark}"));
    let values: Vec<(&str, Value)> = own.iter().map(|name| (*name, named(name))).collect();
    replace_names(&out, kind, &values)
}

/// `text` of a body with the names the code gives its variables ([`with_own_names`]).
pub(super) fn as_spelled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(OWN) {
        out.push_str(before);
        rest = after.trim_start_matches(|c: char| c.is_ascii_digit() || c == '_');
    }
    out.push_str(rest);
    out
}

/// `body` with each list that it takes apart into variables given to them one by one: `const [program, ...rest]
/// = ['rm', '-rf']`, `program, *rest = ['rm', '-rf']`.
fn taken_apart(body: &str, kind: Kind) -> String {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some((start, end, given)) = first_taken_apart(rest, kind) {
        out.push_str(&rest[..start]);
        out.push_str(&given);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Where the first statement of `text` that takes a list apart starts and ends, and those in its place.
fn first_taken_apart(text: &str, kind: Kind) -> Option<(usize, usize, String)> {
    text.match_indices("= [").find_map(|(at, _)| {
        let before = text[..at].trim_end();
        let (start, names) = match kind {
            Kind::Python => {
                let line = before.rfind(['\n', ';']).map_or(0, |i| i + 1);
                let names = before[line..].trim_start();
                (before.len() - names.len(), names)
            }
            _ => {
                let open = before.strip_suffix(']')?.rfind('[')?;
                let lead = before[..open].trim_end();
                let kinds = ["const", "let", "var"];
                let word = kinds.iter().find(|word| lead.ends_with(**word))?;
                (lead.len() - word.len(), &before[open + 1..before.len() - 1])
            }
        };
        let close = matching(text, at + 2)?;
        let items: Vec<&str> = split_top(&text[at + 3..close], ',')
            .into_iter()
            .map(|(_, item)| item.trim())
            .filter(|item| !item.is_empty())
            .collect();
        let names: Vec<&str> = names.split(',').map(str::trim).collect();
        if names.len() < 2 {
            return None;
        }
        // One of a list that takes in another is read where it is used: `[*cmd, 'x'][0]`.
        let spread = items.iter().any(|item| item.starts_with(['*', '.']));
        let all = &text[at + 2..=close];
        let mut set = Vec::new();
        for (place, name) in names.iter().enumerate() {
            let left = name.strip_prefix("...").or_else(|| name.strip_prefix('*'));
            let bare = left.unwrap_or(name);
            if !is_name(bare) {
                return None;
            }
            let value = match left {
                Some(_) if spread => format!("{all}[{place}:]"),
                None if spread => format!("{all}[{place}]"),
                Some(_) => format!("[{}]", items.get(place..).unwrap_or(&[]).join(", ")),
                None => items.get(place).copied().unwrap_or(NOT_GIVEN).to_string(),
            };
            let word = if kind == Kind::Python { "" } else { "const " };
            set.push(format!("{word}{bare} = {value}"));
        }
        Some((start, close + 1, set.join("; ")))
    })
}

/// The functions of `code`'s own, at most [`MOST_LOCALS`], none in its comments and strings
/// (`spans`).
fn locals<'a>(code: &'a str, kind: Kind, spans: &[Range<usize>]) -> Vec<Local<'a>> {
    let mut out = Vec::new();
    match kind {
        Kind::Python => {
            for (at, _) in code.match_indices("def ") {
                if out.len() >= MOST_LOCALS {
                    break;
                }
                if in_spans(spans, at) {
                    continue;
                }
                out.extend(python_def(code, at));
            }
            for (at, _) in code.match_indices("= lambda ") {
                if out.len() < MOST_LOCALS && !in_spans(spans, at) {
                    out.extend(python_lambda(code, at));
                }
            }
        }
        _ => {
            for keyword in ["function", "const ", "let ", "var "] {
                for (at, _) in code.match_indices(keyword) {
                    if out.len() >= MOST_LOCALS {
                        break;
                    }
                    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
                    if in_spans(spans, at) || code[..at].ends_with(word) {
                        continue;
                    }
                    out.extend(node_function(code, at, keyword));
                }
            }
            for (at, _) in code.match_indices("class ") {
                if !in_spans(spans, at) {
                    let left = MOST_LOCALS.saturating_sub(out.len());
                    out.extend(node_methods(code, at).into_iter().take(left));
                }
            }
        }
    }
    out.retain(|local| local.body.len() <= MOST_BODY_BYTES);
    out
}

/// The Python function whose `def` stands at `at`, at the start of its line: its body is the rest
/// of that line after the `:`, or the lines below indented deeper.
fn python_def(code: &str, at: usize) -> Option<Local<'_>> {
    let line_start = code[..at].rfind('\n').map_or(0, |i| i + 1);
    let lead = &code[line_start..at];
    let bare = lead.trim_start_matches([' ', '\t']);
    if !(bare.is_empty() || bare == "async ") {
        return None;
    }
    let indent = lead.len() - bare.len();
    let rest = &code[at + 4..];
    let name_len = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    let name = &rest[..name_len];
    let open = at + 4 + name_len;
    if name.is_empty() || !code[open..].starts_with('(') {
        return None;
    }
    let close = matching(code, open)?;
    let mut params = params_of(&code[open + 1..close]);
    let first = code[open + 1..close].split(',').next().map(str::trim);
    let method = matches!(first, Some("self" | "cls"));
    if method {
        params.remove(0);
    }
    let colon = close + 1 + code[close + 1..].find(':')?;
    let line_end = code[colon..].find('\n').map_or(code.len(), |i| colon + i);
    let same_line = code[colon + 1..line_end].trim();
    let body = if !same_line.is_empty() && !same_line.starts_with('#') {
        colon + 1..line_end
    } else {
        let mut end = line_end;
        let mut next = line_end;
        while next < code.len() {
            let start = next + 1;
            let stop = code[start..].find('\n').map_or(code.len(), |i| start + i);
            let line = &code[start..stop];
            let text = line.trim_start_matches([' ', '\t']);
            if !text.is_empty() && !text.starts_with('#') && line.len() - text.len() <= indent {
                break;
            }
            end = stop;
            next = stop;
        }
        line_end..end
    };
    Some(Local {
        name,
        method,
        params,
        body,
    })
}

/// The methods of the Node class whose `class` stands at `at`.
fn node_methods(code: &str, at: usize) -> Vec<Local<'_>> {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut out = Vec::new();
    let block = code[at..].find('{').map(|open| at + open);
    let Some((open, end)) = block.and_then(|open| Some((open, matching(code, open)?))) else {
        return out;
    };
    let mut from = open + 1;
    // A quote in a comment may end the class too early: a method may then end after it.
    let next = |from: usize| Some(from + code.get(from..end)?.find('(')?);
    while let Some(open) = next(from) {
        let name = &code[code[..open].trim_end_matches(word).len()..open];
        let Some(close) = matching(code, open).filter(|close| *close < end) else {
            break;
        };
        let body = block_after(code, close + 1);
        from = body.as_ref().map_or(close + 1, |body| body.end + 1);
        out.extend(body.filter(|_| !name.is_empty()).map(|body| Local {
            name,
            method: true,
            params: params_of(&code[open + 1..close]),
            body,
        }));
    }
    out
}

/// The Python function that a statement gives a name at the `= lambda ` at `at`: `show = lambda f:
/// open(f).read()`.
fn python_lambda(code: &str, at: usize) -> Option<Local<'_>> {
    let line = code[..at].rfind('\n').map_or(0, |i| i + 1);
    let name = code[line..at].trim();
    let word = |c: char| c.is_alphanumeric() || c == '_';
    if name.is_empty() || !name.chars().all(word) {
        return None;
    }
    let from = at + "= lambda ".len();
    let end = code[from..].find('\n').map_or(code.len(), |i| from + i);
    let (_, params) = split_top(&code[from..end], ':').into_iter().next()?;
    let body = from + params.len() + 1;
    (body < end).then(|| Local {
        name,
        method: false,
        params: params_of(params),
        body: body..end,
    })
}

/// The Node function `keyword` at `at` opens: `function name(…) {…}`, or `const name =` followed
/// by `(…) =>`, `p =>` (a block or an expression), or `function (…) {…}`; `async` before any.
fn node_function<'a>(code: &'a str, at: usize, keyword: &str) -> Option<Local<'a>> {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let rest = code[at + keyword.len()..].trim_start();
    let from = code.len() - rest.len();
    let name_len = rest.find(|c: char| !word(c))?;
    let name = &rest[..name_len];
    if name.is_empty() {
        return None;
    }
    let after = from + name_len;
    if keyword == "function" {
        let open = after + code[after..].find(|c: char| !c.is_whitespace())?;
        if !code[open..].starts_with('(') {
            return None;
        }
        let close = matching(code, open)?;
        let body = block_after(code, close + 1)?;
        return Some(Local {
            name,
            method: false,
            params: params_of(&code[open + 1..close]),
            body,
        });
    }
    // `const name = …`
    let value = code[after..].trim_start().strip_prefix('=')?;
    if value.starts_with(['=', '>']) {
        return None;
    }
    let value = value.trim_start();
    let value = value.strip_prefix("async").map_or(value, str::trim_start);
    let value_at = code.len() - value.len();
    if let Some(function) = value.strip_prefix("function") {
        let open = code.len() - function.len() + function.find('(')?;
        let close = matching(code, open)?;
        let body = block_after(code, close + 1)?;
        return Some(Local {
            name,
            method: false,
            params: params_of(&code[open + 1..close]),
            body,
        });
    }
    let (params, arrow_from) = if value.starts_with('(') {
        let close = matching(code, value_at)?;
        (&code[value_at + 1..close], close + 1)
    } else {
        let len = value.find(|c: char| !word(c))?;
        (&value[..len], value_at + len)
    };
    let arrow = code[arrow_from..].trim_start().strip_prefix("=>")?;
    let body_at = code.len() - arrow.trim_start().len();
    let body = if code[body_at..].starts_with('{') {
        block_after(code, body_at)?
    } else {
        let end = expression_end(code, body_at);
        body_at..end
    };
    Some(Local {
        name,
        method: false,
        params: params_of(params),
        body,
    })
}

/// The inside of the block `{…}` that the code after `from` opens first.
fn block_after(code: &str, from: usize) -> Option<Range<usize>> {
    let open = from + code[from..].find('{')?;
    if !code[from..open].trim().is_empty() {
        return None;
    }
    let close = matching(code, open)?;
    Some(open + 1..close)
}

/// Where the expression that starts at `from` ends: a `;` or a line end outside brackets.
pub(super) fn expression_end(code: &str, from: usize) -> usize {
    let mut depth = 0usize;
    let mut chars = code[from..].char_indices();
    let mut quote: Option<char> = None;
    while let Some((i, c)) = chars.next() {
        match (quote, c) {
            (Some(_), '\\') => {
                chars.next();
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') if depth == 0 => return from + i,
            (None, ')' | ']' | '}') => depth -= 1,
            (None, ';' | '\n') if depth == 0 => return from + i,
            _ => {}
        }
    }
    code.len()
}

/// Where the bracket that opens at `open` closes, past strings and inner brackets.
pub(super) fn matching(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut chars = code[open..].char_indices();
    while let Some((i, c)) = chars.next() {
        match (quote, c) {
            (Some(_), '\\') => {
                chars.next();
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open + i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The parameters a function's parameter list `text` names, in order.
fn params_of(text: &str) -> Vec<Option<Param<'_>>> {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    split_top(text, ',')
        .into_iter()
        .filter(|(_, param)| !param.trim().is_empty())
        .map(|(_, param)| {
            let param = param.trim();
            let keywords = param.strip_prefix("**");
            let left = param
                .strip_prefix("...")
                .or_else(|| param.strip_prefix('*'));
            let rest = keywords.is_none() && left.is_some();
            let param = keywords.or(left).unwrap_or(param);
            let len = param.find(|c: char| !word(c)).unwrap_or(param.len());
            let name = &param[..len];
            let default = param[len..]
                .split_once('=')
                .map(|(_, value)| value.trim())
                .filter(|value| !value.is_empty());
            (!name.is_empty() && name != "self").then_some(Param {
                name,
                rest,
                keywords: keywords.is_some(),
                default,
            })
        })
        .collect()
}

/// The calls in `text` of a function `names` holds, not its own `def` or `function`: where each stands, its
/// name, whether it is called as a method of an object of the code's own (`self.run(…)`, [`is_own_object`]; not
/// `x.run(…)`), and its arguments. None in `spans`.
fn calls_in<'a, 'n>(
    text: &'a str,
    names: &HashSet<&'n str>,
    spans: &[Range<usize>],
) -> Vec<(usize, &'n str, bool, Vec<&'a str>)> {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut out = Vec::new();
    for (open, _) in text.match_indices('(') {
        let before = &text[..open];
        let name_at = before.trim_end_matches(word).len();
        let Some(&name) = names.get(&before[name_at..]) else {
            continue;
        };
        let lead = before[..name_at].trim_end();
        let defines = lead.ends_with("def") || lead.ends_with("function");
        let object = before[..name_at].strip_suffix('.');
        let method = object.is_some();
        let foreign = object.is_some_and(|object| !is_own_object(text, object));
        if foreign || defines || in_spans(spans, open) {
            continue;
        }
        let Some(close) = matching(text, open) else {
            continue;
        };
        let args: Vec<&str> = split_top(&text[open + 1..close], ',')
            .into_iter()
            .map(|(_, arg)| arg.trim())
            .filter(|arg| !arg.is_empty())
            .collect();
        out.push((name_at, name, method, args));
    }
    out
}

/// Whether the object that `before`, the start of `text`, ends with is one of a class of the code's own:
/// `self`, `this`, `Tool()`, `new Tool()`, or a variable given one.
fn is_own_object(text: &str, before: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let made = |value: &str| {
        let value = value.trim_start();
        let class = value.strip_prefix("new ").unwrap_or(value);
        let end = class.find(|c: char| !word(c)).unwrap_or(class.len());
        let known = |after: &str| text.contains(&format!("class {}{after}", &class[..end]));
        end > 0 && class[end..].starts_with('(') && [":", "(", " "].iter().any(|after| known(after))
    };
    if before.ends_with(')') {
        let open = before.rfind('(').unwrap_or(0);
        return made(&before[before[..open].trim_end_matches(word).len()..]);
    }
    let name = &before[before.trim_end_matches(word).len()..];
    let own = matches!(name, "self" | "this" | "cls");
    let given = || value_of(text, name, before.len() - name.len());
    own || (is_name(name) && !before[..before.len() - name.len()].ends_with('.'))
        && given().is_some_and(made)
}

/// The body of `local`, its lines' common indent taken off, with each parameter given the call's
/// argument for it (`args`): by place, or a keyword argument by its name (`check=True`); a rest
/// parameter the list of the arguments left, its items and tail resolved (`a[0]`, `a[1:]`,
/// `a.slice(1)`), and a `**` one the keyword arguments left. A parameter the call does not give is its
/// default, or [`NOT_GIVEN`]. Only in the body's code: not in its strings, but in an f-string's braces and
/// a template's `${…}`.
fn substituted(code: &str, kind: Kind, local: &Local, args: &[&str]) -> String {
    let body = dedented(&code[local.body.clone()]);
    fn keyword(arg: &str) -> Option<(&str, &str)> {
        let (name, value) = arg.split_once('=')?;
        let name = name.trim();
        let plain = !value.starts_with('=') && !name.ends_with(['!', '<', '>', '=']);
        (plain && !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_'))
            .then_some((name, value.trim()))
    }
    let positional: Vec<&str> = args
        .iter()
        .copied()
        .filter(|arg| kind != Kind::Python || !(keyword(arg).is_some() || arg.starts_with("**")))
        .collect();
    let named: Vec<(&str, &str)> = match kind {
        Kind::Python => args.iter().filter_map(|arg| keyword(arg)).collect(),
        _ => Vec::new(),
    };
    let mut values: Vec<(&str, Value)> = Vec::new();
    let taken = |name: &str| {
        local
            .params
            .iter()
            .flatten()
            .any(|param| param.name == name)
    };
    // After a rest parameter only a keyword gives one.
    let mut after_rest = false;
    for (place, param) in local.params.iter().enumerate() {
        let Some(param) = param else {
            continue;
        };
        if param.rest {
            let items: Vec<String> = positional
                .iter()
                .skip(place)
                .map(|a| a.to_string())
                .collect();
            after_rest = true;
            values.push((param.name, Value::List(items)));
            continue;
        }
        if param.keywords {
            let left = args.iter().filter(|arg| match keyword(arg) {
                Some((name, _)) => !taken(name),
                None => arg.starts_with("**"),
            });
            let left: Vec<&str> = left.copied().collect();
            values.push((param.name, Value::Keywords(left.join(", "))));
            continue;
        }
        let given = named
            .iter()
            .find(|(name, _)| *name == param.name)
            .map(|(_, value)| *value)
            .or_else(|| positional.get(place).copied().filter(|_| !after_rest))
            .or(param.default)
            .unwrap_or(NOT_GIVEN);
        values.push((param.name, Value::Is(given.to_string())));
    }
    replace_names(&body, kind, &values)
}

/// `text` with each line's common indent taken off.
fn dedented(text: &str) -> String {
    let indent = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start_matches([' ', '\t']).len())
        .min()
        .unwrap_or(0);
    text.lines()
        .map(|line| line.get(indent..).unwrap_or(line.trim_start()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What stands for a name in a body ([`replace_names`]).
enum Value {
    Is(String),
    /// A rest parameter's items.
    List(Vec<String>),
    /// The keyword arguments that stand for `**name`.
    Keywords(String),
}

/// `text`, code in `kind`, with each name of `values` in its code given its value: the value, a
/// rest parameter's item (`a[0]`) or tail (`a[1:]`, `a.slice(1)`), not a member's name (`x.a`).
fn replace_names(text: &str, kind: Kind, values: &[(&str, Value)]) -> String {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let code = code_parts(text, kind);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let in_code = code.iter().any(|range| range.contains(&at));
        let c = text[at..].chars().next().unwrap_or(' ');
        let starts_word = word(c) && !text[..at].ends_with(word);
        if !in_code || !starts_word {
            out.push(c);
            at += c.len_utf8();
            continue;
        }
        let len = text[at..]
            .find(|c: char| !word(c))
            .unwrap_or(text.len() - at);
        let name = &text[at..at + len];
        let after_name = text[at + len..].trim_start();
        let given = after_name.starts_with('=') && !after_name.starts_with("==");
        // `...a` is a list taken in.
        let before = text[..at].trim_end();
        let member = given || (before.ends_with('.') && !before.ends_with("..."));
        let Some((_, value)) = values.iter().find(|(n, _)| *n == name).filter(|_| !member) else {
            out.push_str(name);
            at += len;
            continue;
        };
        let after = &text[at + len..];
        // Which item is not known where one of them is a list taken in: `sh(*cmd)`.
        let plain = |items: &&Vec<String>| !items.iter().any(|item| item.starts_with(['*', '.']));
        let items = match value {
            Value::List(items) => Some(items).filter(plain),
            _ => None,
        };
        if let Some(items) = items {
            // `a[0]`, `a[1:]`, `a.slice(1)`.
            let index = |rest: &str| -> Option<(usize, bool, usize)> {
                let inner = rest.strip_prefix('[')?;
                let close = inner.find(']')?;
                let (number, tail) = match inner[..close].strip_suffix(':') {
                    Some(number) => (number, true),
                    None => (&inner[..close], false),
                };
                Some((number.trim().parse().ok()?, tail, close + 2))
            };
            let slice = |rest: &str| -> Option<(usize, usize)> {
                let inner = rest.strip_prefix(".slice(")?;
                let close = inner.find(')')?;
                Some((inner[..close].trim().parse().ok()?, close + 8))
            };
            if let Some((n, tail, used)) = index(after) {
                match tail {
                    true => {
                        out.push_str(&format!("[{}]", items.get(n..).unwrap_or(&[]).join(", ")))
                    }
                    false => out.push_str(items.get(n).map_or(NOT_GIVEN, String::as_str)),
                }
                at += len + used;
                continue;
            }
            if let Some((n, used)) = slice(after) {
                out.push_str(&format!("[{}]", items.get(n..).unwrap_or(&[]).join(", ")));
                at += len + used;
                continue;
            }
        }
        match value {
            Value::Is(value) => out.push_str(value),
            Value::List(items) => out.push_str(&format!("[{}]", items.join(", "))),
            Value::Keywords(given) if out.ends_with("**") => {
                out.truncate(out.len() - 2);
                if given.is_empty() {
                    out.truncate(out.trim_end().trim_end_matches(',').len());
                }
                out.push_str(given);
            }
            Value::Keywords(_) => out.push_str(name),
        }
        at += len;
    }
    out
}

/// Where `text`, code in `kind`, is code: not in its comments or strings, but in an f-string's
/// braces (Python) and a template literal's `${…}` (Node).
fn code_parts(text: &str, kind: Kind) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let comment = match kind {
            Kind::Python => c == '#',
            _ => c == '/' && matches!(chars.peek(), Some((_, '/' | '*'))),
        };
        if comment {
            out.push(start..i);
            let block = kind != Kind::Python && matches!(chars.peek(), Some((_, '*')));
            let end = match block {
                true => text[i + 2..]
                    .find("*/")
                    .map_or(text.len(), |e| i + 2 + e + 2),
                false => text[i..].find('\n').map_or(text.len(), |e| i + e),
            };
            while chars.peek().is_some_and(|(j, _)| *j < end) {
                chars.next();
            }
            start = end;
            continue;
        }
        if !matches!(c, '\'' | '"' | '`') {
            continue;
        }
        out.push(start..i);
        // An f-string's prefix stands right before its quote.
        let prefix = &text[..i];
        let prefix = &prefix[prefix
            .trim_end_matches(|c: char| c.is_ascii_alphabetic())
            .len()..];
        let formatted = match kind {
            Kind::Python => prefix.contains(['f', 'F']),
            _ => c == '`',
        };
        let triple = kind == Kind::Python && text[i..].starts_with(&c.to_string().repeat(3));
        let close = if triple {
            c.to_string().repeat(3)
        } else {
            c.to_string()
        };
        let mut j = i + close.len();
        while j < text.len() {
            if text[j..].starts_with('\\') {
                j += 1;
                j += text[j..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            if text[j..].starts_with(close.as_str()) {
                break;
            }
            let opens = match kind {
                Kind::Python => text[j..].starts_with('{') && !text[j..].starts_with("{{"),
                _ => text[j..].starts_with("${"),
            };
            if formatted && opens {
                let open = j + usize::from(kind != Kind::Python);
                let end = matching(text, open).unwrap_or(text.len());
                out.push(open + 1..end);
                j = end + 1;
                continue;
            }
            if formatted && kind == Kind::Python && text[j..].starts_with("{{") {
                j += 2;
                continue;
            }
            j += text[j..].chars().next().map_or(1, char::len_utf8);
        }
        let end = (j + close.len()).min(text.len());
        while chars.peek().is_some_and(|(k, _)| *k < end) {
            chars.next();
        }
        start = end;
    }
    out.push(start..text.len());
    out
}

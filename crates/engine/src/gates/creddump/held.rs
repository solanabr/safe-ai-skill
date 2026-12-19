//! Paths in a part of a projects tree that the agent may read (its memory, saved output, this project's
//! transcripts), when a variable or a name in code holds them. A line is judged as if it spelled them out,
//! with what it does to them: `P=<folder>; cat "$P"/../*/x`, `${P%/*}`, `$(dirname "$P")`, `for f in
//! "$P"/*.jsonl; do rm "$f"; done` ([`spelled_out`]), and in code `Path(p).parent` ([`climbs_in_code`]). A
//! path that is put together from other parts isn't seen here.

use super::ends_in_names;
use crate::context::shell::{self, Word};
use crate::gates::bash::glob_match;
use crate::gates::secretpath;

/// Most paths of one variable, and most variables, that are followed.
const MAX_PATHS: usize = 8;
const MAX_HOLDERS: usize = 64;

/// Most values one inside the other (`A=$(B=$(…))`).
const MAX_NESTED: usize = 8;

/// Longest word, list or use of a variable that is looked at.
const MAX_WORD: usize = 4096;

#[cfg(test)]
thread_local! {
    /// Bytes of text the line reader looks at on this thread: tests bound its work by them instead
    /// of timing it.
    static LOOKED_AT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count `bytes` more of text looked at (in test builds; nothing otherwise).
fn looked_at(bytes: usize) {
    #[cfg(test)]
    LOOKED_AT.with(|n| n.set(n.get().saturating_add(bytes)));
    #[cfg(not(test))]
    let _ = bytes;
}

/// Whether the agent may read `path`, as a part of a projects tree.
fn readable(path: &str) -> bool {
    secretpath::projects_place(path, &secretpath::homes_resolved()).is_readable_part()
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The start of `text` that is looked at.
fn near(text: &str) -> &str {
    let mut end = text.len().min(MAX_WORD);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A variable and the paths it holds; none once the line gives it something else.
#[derive(Clone)]
struct Holder {
    name: String,
    paths: Vec<String>,
}

/// A stretch of the line as each of its items spells it.
type Pieces = Vec<Vec<String>>;

/// The line with the paths in place of the variables that hold them, once for each item of a list. None
/// when it uses no such variable, and `Err` with what it does that can't be spelled out.
pub(super) fn spelled_out(command: &str) -> Result<Vec<String>, String> {
    if !command.contains("projects") || !command.contains('$') {
        return Ok(Vec::new());
    }
    let mut line = Line {
        readable: &readable,
        on_the_line: parts(command, &readable),
        uses: 0,
        unknown: None,
    };
    let pieces = line.read(command, &mut Vec::new(), 0);
    match (line.uses, line.unknown) {
        (0, _) => Ok(Vec::new()),
        (_, Some(unknown)) => Err(unknown),
        _ => Ok(variants(&pieces)),
    }
}

fn variants(pieces: &Pieces) -> Vec<String> {
    let most = pieces
        .iter()
        .map(Vec::len)
        .max()
        .unwrap_or(0)
        .min(MAX_PATHS);
    let pick = |i: usize| {
        pieces
            .iter()
            .map(move |p| p[i % p.len()].as_str())
            .collect()
    };
    let made: Vec<String> = (0..most).map(pick).collect();
    looked_at(made.iter().map(String::len).sum());
    made
}

/// The readable paths among the words of `text`.
fn parts(text: &str, readable: &dyn Fn(&str) -> bool) -> Vec<String> {
    looked_at(text.len());
    let ends = |c: char| c.is_whitespace() || "\"'`();|&<>=".contains(c);
    let found = text.split(ends).filter(|part| readable(part));
    found.take(MAX_PATHS).map(str::to_string).collect()
}

struct Line<'a> {
    readable: &'a dyn Fn(&str) -> bool,
    on_the_line: Vec<String>,
    /// How many uses of a holder it has.
    uses: usize,
    /// What it does with one that can't be spelled out.
    unknown: Option<String>,
}

impl Line<'_> {
    /// `text` in pieces; `holders` as the text before left them.
    fn read(&mut self, text: &str, holders: &mut Vec<Holder>, depth: usize) -> Pieces {
        let mut pieces: Pieces = Vec::new();
        let mut plain = 0;
        let mut at = 0;
        while let Some(c) = text[at..].chars().next() {
            looked_at(c.len_utf8());
            let rest = &text[at..];
            let used = match c {
                '$' | '`' => self.used(rest, holders, depth),
                _ => None,
            };
            if let Some((length, paths)) = used {
                pieces.push(vec![text[plain..at].to_string()]);
                pieces.push(paths);
                at += length;
                plain = at;
                continue;
            }
            let before = text[..at].chars().next_back();
            let starts = before.is_none_or(|b| b.is_whitespace() || "\"'`(){;|&".contains(b));
            if !starts || !in_name(c) {
                at += c.len_utf8();
                continue;
            }
            let name = &rest[..rest.find(|c| !in_name(c)).unwrap_or(rest.len())];
            let after = &rest[name.len()..];
            let given = if let Some(value) = after.strip_prefix('=') {
                Some((name, name.len() + 1, word(value)))
            } else {
                for_list(name, after).map(|(item, from, list)| (item, name.len() + from, list))
            };
            if let Some((name, from, value)) = given {
                pieces.push(vec![text[plain..at + from].to_string()]);
                let inner = match depth < MAX_NESTED {
                    true => self.read(value, &mut holders.clone(), depth + 1),
                    false => vec![vec![value.to_string()]],
                };
                let paths = variants(&inner).iter().flat_map(|v| self.held(v)).collect();
                set(holders, name, paths);
                pieces.extend(inner);
                at += from + value.len();
                plain = at;
                continue;
            }
            if ["read", "mapfile", "readarray"].contains(&name) {
                let names = after.split_whitespace().take(MAX_PATHS);
                let names = names.skip_while(|w| w.starts_with('-'));
                for name in names.take_while(|w| w.trim_end_matches(';').chars().all(in_name)) {
                    let name = name.trim_end_matches(';');
                    let known = holders.iter().flat_map(|h| h.paths.iter());
                    let listed = self.on_the_line.iter().chain(known).cloned();
                    let listed = listed.take(MAX_PATHS).collect();
                    set(holders, name, listed);
                }
            }
            at += name.len();
        }
        pieces.push(vec![text[plain..].to_string()]);
        pieces
    }

    /// The paths in a value that the line gives a variable: the value itself, the words of a list, or what a
    /// command in it lists.
    fn held(&self, value: &str) -> Vec<String> {
        let runs = value.contains("$(") || value.contains('`');
        let inner = value.trim_matches(['"', '\'']);
        let inner = inner.strip_prefix("$(").or_else(|| inner.strip_prefix('`'));
        let inner = inner.unwrap_or_default().trim_end_matches([')', '`']);
        match runs && !ends_in_names(inner) {
            true => Vec::new(),
            false => parts(value, self.readable),
        }
    }

    /// What stands for a use of a holder at the start of `rest` (`$P`, `${P%/*}`, `$(dirname "$P")`), and how
    /// long the use is.
    fn used(
        &mut self,
        rest: &str,
        holders: &[Holder],
        depth: usize,
    ) -> Option<(usize, Vec<String>)> {
        let nothing = self.on_the_line.is_empty() && holders.iter().all(|h| h.paths.is_empty());
        if nothing || depth >= MAX_NESTED {
            return None;
        }
        if let Some((length, folder_of)) = dirname(rest) {
            let uses = self.uses;
            let inner = self.read(folder_of, &mut holders.to_vec(), depth + 1);
            let paths = variants(&inner);
            let parents: Vec<String> = paths
                .iter()
                .filter_map(|path| parent(path.trim_matches(['"', '\''])))
                .collect();
            let held = paths.iter().any(|p| !parts(p, self.readable).is_empty());
            let known = held && parents.len() == paths.len();
            self.uses += usize::from(known && self.uses == uses);
            return known.then_some((length, parents));
        }
        let after = rest.strip_prefix('$')?;
        let (braces, after) = match after.strip_prefix('{') {
            Some(inner) => (1, inner),
            None => (0, after),
        };
        let name = &after[..after.find(|c| !in_name(c)).unwrap_or(after.len())];
        let holder = holders
            .iter()
            .find(|h| h.name == name && !h.paths.is_empty())?;
        let after = &after[name.len()..];
        self.uses += 1;
        if braces == 0 {
            return Some((1 + name.len(), holder.paths.clone()));
        }
        let operator = &near(after)[..near(after).find('}')?];
        let length = 2 + name.len() + operator.len() + 1;
        let changed: Option<Vec<String>> = holder
            .paths
            .iter()
            .map(|path| expand(path, operator))
            .collect();
        if changed.is_none() {
            self.unknown = Some(format!("${{{name}{operator}}}"));
        }
        Some((length, changed.unwrap_or_else(|| holder.paths.clone())))
    }
}

fn set(holders: &mut Vec<Holder>, name: &str, paths: Vec<String>) {
    let known = holders.iter().position(|h| h.name == name);
    if let Some(at) = known {
        holders[at].paths = paths;
    } else if !paths.is_empty() && holders.len() < MAX_HOLDERS {
        holders.push(Holder {
            name: name.to_string(),
            paths,
        });
    }
}

/// The variable of a `for` loop, where its list starts after the word `for`, and the list.
fn for_list<'t>(word: &str, after: &'t str) -> Option<(&'t str, usize, &'t str)> {
    let rest = after
        .trim_start_matches([' ', '\t'])
        .get(..)
        .filter(|_| word == "for")?;
    let name = &rest[..rest.find(|c| !in_name(c)).filter(|end| *end > 0)?];
    let spaced = rest[name.len()..].trim_start_matches([' ', '\t']);
    let list = spaced
        .strip_prefix("in")
        .filter(|l| l.starts_with([' ', '\t']))?;
    let list_at = after.len() - list.len();
    let list = near(list);
    looked_at(list.len());
    Some((
        name,
        list_at,
        &list[..list.find([';', '\n']).unwrap_or(list.len())],
    ))
}

/// The argument of a `$(dirname …)` at the start of `text`, and how long that is.
fn dirname(text: &str) -> Option<(usize, &str)> {
    let (open, close) = match text.starts_with('`') {
        true => ("`", '`'),
        false => ("$(", ')'),
    };
    let inner = text.strip_prefix(open)?.trim_start();
    let argument = inner.strip_prefix("dirname ")?.trim_start();
    let argument = argument
        .strip_prefix("-- ")
        .unwrap_or(argument)
        .trim_start();
    let path = word(argument);
    let path = path
        .strip_suffix('`')
        .filter(|_| close == '`')
        .unwrap_or(path);
    let end = argument[path.len()..].trim_start().strip_prefix(close)?;
    (!path.is_empty()).then_some((text.len() - end.len(), path))
}

/// The folder that `path` is in.
fn parent(path: &str) -> Option<String> {
    let (folder, last) = path.trim_end_matches('/').rsplit_once('/')?;
    (!last.is_empty() && !folder.is_empty()).then(|| folder.to_string())
}

/// What `${NAME<operator>}` makes of the value `path`; `None` when that can't be told.
fn expand(path: &str, operator: &str) -> Option<String> {
    let bounds = || (0..=path.len()).filter(|&i| path.is_char_boundary(i));
    let Some(kind) = operator.chars().next() else {
        return Some(path.to_string());
    };
    let rest = &operator[kind.len_utf8()..];
    let literal = |text: &str| !text.contains(['$', '`', '*', '?', '[', '\\']);
    if path.len() > 1024 {
        return None;
    }
    let cut = match (kind, rest.chars().next()) {
        ('%', Some('%')) => bounds().find(|&i| glob_match(&rest[1..], &path[i..])),
        ('%', _) => bounds().rev().find(|&i| glob_match(rest, &path[i..])),
        ('#', Some('#')) => bounds().rev().find(|&i| glob_match(&rest[1..], &path[..i])),
        ('#', _) => bounds().find(|&i| glob_match(rest, &path[..i])),
        // `${f/#$HOME/~}` is how a path is shown.
        ('/', _) if rest.trim_start_matches('#').starts_with("$HOME/") => None,
        ('/', _) => {
            let all = rest.starts_with('/');
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            let (old, new) = rest.split_once('/').unwrap_or((rest, ""));
            let spelled =
                literal(old) && literal(new) && !old.is_empty() && !old.starts_with(['#', '%']);
            return match all {
                true => spelled.then(|| path.replace(old, new)),
                false => spelled.then(|| path.replacen(old, new, 1)),
            };
        }
        // `${P:0:9}`, but `${P:-x}` is the value.
        (':', Some(c)) if c.is_ascii_digit() || c.is_whitespace() => return None,
        (':', Some('+')) | ('+', _) => return Some(rest.trim_start_matches('+').to_string()),
        (':' | '-' | '=' | '?' | '[' | '^' | ',' | '@', _) => None,
        _ => return None,
    };
    let spelled = !rest.contains(['$', '`']);
    Some(match (kind, cut) {
        ('%', Some(at)) if spelled => path[..at].to_string(),
        ('#', Some(at)) if spelled => path[at..].to_string(),
        _ => path.to_string(),
    })
}

/// The shell word at the start of `text`, with its quotes and substitutions.
fn word(text: &str) -> &str {
    let text = near(text);
    let scanned = |end: usize| {
        looked_at(end);
        end
    };
    let mut quote = None;
    let mut depth = 0usize;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (Some(q), c) if q == c => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (Some('\''), _) => {}
            (_, '(') => depth += 1,
            (_, ')') if depth > 0 => depth -= 1,
            (None, c) if depth == 0 && (c.is_whitespace() || ";|&()<>".contains(c)) => {
                return &text[..scanned(i)];
            }
            _ => {}
        }
    }
    &text[..scanned(text.len())]
}

/// A link that the line makes in such a part: it could lead anywhere, and no check sees it yet.
pub(super) fn links_into(parsed: &shell::Parsed) -> Option<String> {
    let mut links = parsed.commands.iter().filter(|cmd| cmd.program() == "ln");
    let place = links.find_map(|cmd| cmd.words.last().filter(|w| readable(&w.text)))?;
    Some(format!("ln {}", place.text))
}

/// What code on the line does that leads out of such a part: `p.parent` and `dirname(p)` from one that
/// `p` holds, more than once from a file in it. `paths` are those the code names.
pub(super) fn climbs_in_code(parsed: &shell::Parsed, paths: &[String]) -> Option<String> {
    let readable: &dyn Fn(&str) -> bool = &readable;
    let named: Vec<&String> = paths.iter().filter(|path| readable(path)).collect();
    let mut texts: Vec<&str> = parsed.stdin_code.iter().map(String::as_str).collect();
    let mut given: Vec<&str> = Vec::new();
    for cmd in &parsed.commands {
        let Some(at) = shell::interpreter_at(&cmd.words) else {
            continue;
        };
        let words = cmd.words[at + 1..].iter();
        let (code, others): (Vec<&Word>, _) = words.partition(|w| w.text.contains(['(', '\n']));
        texts.extend(code.iter().map(|w| w.text.as_str()));
        given.extend(
            others
                .iter()
                .map(|w| w.text.as_str())
                .filter(|w| readable(w)),
        );
    }
    let texts = texts.iter().filter(|text| goes_up(text));
    texts
        .filter_map(|text| climbs(near_code(text), &named, &given, readable))
        .next()
}

/// Longest code that is looked at.
fn near_code(text: &str) -> &str {
    let mut end = text.len().min(64 * 1024);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn goes_up(code: &str) -> bool {
    [".parent", "dirname(", ".."]
        .iter()
        .any(|up| code.contains(up))
}

fn climbs(
    code: &str,
    named: &[&String],
    given: &[&str],
    readable: &dyn Fn(&str) -> bool,
) -> Option<String> {
    // What holds a path, and the path: its own text, then names.
    let mut held: Vec<(String, String)> = Vec::new();
    for path in named {
        held.push((path.to_string(), path.to_string()));
    }
    for path in given {
        held.push(("argv".to_string(), path.to_string()));
    }
    let mut at = 0;
    while at < held.len().min(MAX_HOLDERS) {
        let (name, path) = held[at].clone();
        at += 1;
        for (i, _) in code.match_indices(&name) {
            let (before, after) = (&code[..i], &code[i + name.len()..]);
            // `argv[1]`
            let after = match after.strip_prefix('[').and_then(|a| a.split_once(']')) {
                Some((_, after)) if name == "argv" => after,
                _ => after,
            };
            let whole = !name.chars().all(in_name)
                || !before.ends_with(in_name) && !after.starts_with(in_name);
            if !whole {
                continue;
            }
            let up = (0..steps(before, after)).try_fold(path.clone(), |p, _| parent(&p));
            let Some(place) = up.filter(|place| readable(place)) else {
                return Some(name);
            };
            if let Some((name, item)) = binding(before, after) {
                let place = match item {
                    true => format!("{place}/*"),
                    false => place,
                };
                if !held.iter().any(|(n, p)| *n == name && *p == place) {
                    held.push((name, place));
                }
            }
        }
    }
    None
}

/// How many folders code goes up from a path between `before` and `after`: `dirname(dirname(` before it,
/// `.parent.parent`, `.parents[1]`, `/ ".."`, `+ "/../x"` and `, ".."` after it.
fn steps(before: &str, after: &str) -> usize {
    // `dirname('C:/x')`: the path is known without its drive.
    let drive = before.strip_suffix(':').and_then(|text| {
        let rest = text.strip_suffix(|c: char| c.is_ascii_alphabetic())?;
        (!rest.ends_with(in_name)).then_some(rest)
    });
    let before = drive.unwrap_or(before);
    let call = |c: char| !(in_name(c) || ".(\"'`".contains(c));
    let calls = before.rsplit(call).next().unwrap_or_default();
    let mut up = calls.matches("dirname(").count();
    let mut rest = after;
    loop {
        rest = rest.trim_start_matches(['"', '\'', '`', ')', ']', '}']);
        if let Some(index) = rest.strip_prefix(".parents[") {
            let digits = index.split(']').next().unwrap_or_default();
            up += 1 + digits.parse::<usize>().unwrap_or(8).min(8);
            rest = &index[digits.len()..];
        } else if let Some(more) = rest.strip_prefix(".parent") {
            up += 1;
            rest = more;
        } else if let Some(more) = [".resolve(", ".absolute(", ".expanduser("]
            .iter()
            .find_map(|same| rest.strip_prefix(same))
        {
            rest = more;
        } else {
            break;
        }
        if up > 16 {
            break;
        }
    }
    let quote = |c: char| "\"'`".contains(c);
    let dots = |text: &str| text.split('/').filter(|part| *part == "..").count();
    // `f"{p}/../x"`, `"<path>" "/../x"`
    let end = rest.find(|c: char| quote(c) || c.is_whitespace());
    up += dots(&rest[..end.unwrap_or(rest.len())]);
    // `p / ".." / "x"`, `join(p, "..", "x")`
    let mut joined = rest.trim_start();
    while let Some(more) = joined.strip_prefix(['/', '+', ',']) {
        let more = more.trim_start().trim_start_matches(['f', 'r']);
        let Some(q) = more.chars().next().filter(|c| quote(*c)) else {
            break;
        };
        let Some((text, after)) = more[1..].split_once(q) else {
            break;
        };
        up += dots(text);
        joined = after.trim_start();
    }
    up
}

/// The name that code gives the path between `before` and `after`, and whether that is one of what is in it:
/// `p = Path("…")`, `for f in glob(p + "/*")`.
fn binding(before: &str, after: &str) -> Option<(String, bool)> {
    let line = &before[before.rfind(['\n', ';']).map_or(0, |i| i + 1)..];
    let is_name = |name: &str| !name.is_empty() && name.chars().all(in_name);
    let last = |text: &str| {
        text.trim_end()
            .rsplit(|c| !in_name(c))
            .next()
            .map(str::to_string)
    };
    if let Some(at) = line.rfind(" in ") {
        let loops = line[..at].contains("for ") || line[..at].contains("for(");
        return last(&line[..at])
            .filter(|n| is_name(n) && loops)
            .map(|n| (n, true));
    }
    if let Some(at) = line.rfind(" of ") {
        return last(&line[..at]).filter(|n| is_name(n)).map(|n| (n, true));
    }
    let at = line.find('=')?;
    let compared = line[at..].starts_with("==") || line[..at].ends_with(['!', '<', '>', '=']);
    let name = last(line[..at].split(':').next()?)?;
    let lists = ["glob", "listdir", "iterdir", "scandir", "readdir", "walk("];
    let item = lists.iter().any(|call| line[at..].contains(call))
        || near(after)
            .split(['\n', ';'])
            .next()
            .is_some_and(|rest| lists.iter().any(|call| rest.contains(call)));
    (!compared && is_name(&name)).then_some((name, item))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(command: &str) -> Vec<String> {
        let readable = |path: &str| path.starts_with("/m/a");
        let mut line = Line {
            readable: &readable,
            on_the_line: parts(command, &readable),
            uses: 0,
            unknown: None,
        };
        let pieces = line.read(command, &mut Vec::new(), 0);
        match (line.uses, line.unknown) {
            (0, _) => Vec::new(),
            (_, Some(unknown)) => vec![unknown],
            _ => variants(&pieces),
        }
    }

    #[test]
    fn the_line_is_spelled_out() {
        for (command, want) in [
            ("P=/m/a; cat \"$P\"/../x", "P=/m/a; cat \"/m/a\"/../x"),
            ("P='/m/a'; cat ${P}/x $PP", "P='/m/a'; cat /m/a/x $PP"),
            ("P=/m/a/b; cat ${P%/*}/x", "P=/m/a/b; cat /m/a/x"),
            (
                "P=/m/a/b; cat \"$(dirname \"$P\")\"/x",
                "P=/m/a/b; cat \"/m/a\"/x",
            ),
            ("P=/m/a/b; ls `dirname $P`", "P=/m/a/b; ls /m/a"),
            (
                "P=/m/a/b; D=$(dirname \"$(dirname $P)\"); ls $D",
                "P=/m/a/b; D=/m; ls $D",
            ),
            ("P=/m/a; Q=$P/b; rm $Q", "P=/m/a; Q=/m/a/b; rm /m/a/b"),
            (
                "for f in /m/a/*.x; do echo ${f##*/} ${f%.x}.y; done",
                "for f in /m/a/*.x; do echo *.x /m/a/*.y; done",
            ),
            (
                "F=$(ls -t /m/a/*.x | head -1); tail $F",
                "F=$(ls -t /m/a/*.x | head -1); tail /m/a/*.x",
            ),
            (
                "ls /m/a | while read -r f; do cat \"$f\"; done",
                "ls /m/a | while read -r f; do cat \"/m/a\"; done",
            ),
            ("P=/m/app; cat ${P%app}other/x", "P=/m/app; cat /m/other/x"),
            (
                "P=/m/a/b; cat ${P/a/c} ${P:-x}",
                "P=/m/a/b; cat /m/c/b /m/a/b",
            ),
            ("F=(/m/a/*.x); tail ${F[0]}", "F=(/m/a/*.x); tail /m/a/*.x"),
            (
                "P=/m/a; echo \"${P/#$HOME/~}...\"",
                "P=/m/a; echo \"/m/a...\"",
            ),
            // Something else by then.
            (
                "P=/m/a; ls $P; P=/tmp; rm $P/x",
                "P=/m/a; ls /m/a; P=/tmp; rm $P/x",
            ),
        ] {
            assert_eq!(lines(command), [want], "{command}");
        }
        assert_eq!(
            lines("for f in /m/a/1 /m/a/2; do cat $f; done").len(),
            2,
            "one line for each"
        );
        for command in [
            "P=/x; cat $P/..",
            "cat /m/a/x; git log a..b",
            "n=$(wc -l < /m/a/x); echo $n",
            "b=$(basename /m/a/x); cat > /tmp/$b",
            "é=/m/a; ü",
        ] {
            assert!(lines(command).is_empty(), "{command}");
        }
        assert_eq!(lines("P=/m/a; cat ${P:0:3}/x"), ["${P:0:3}"]);
    }

    #[test]
    fn code_may_go_up_to_the_folder_a_file_is_in() {
        let readable = |path: &str| path.starts_with("/m/a");
        let climbs = |code: &str, path: &str| {
            let path = path.to_string();
            climbs(code, &[&path], &["/m/a"], &readable).is_some()
        };
        for (code, path) in [
            ("Path('/m/a').parent.glob('*')", "/m/a"),
            (
                "p = Path('/m/a')\nfor f in p.parent.rglob('*'): print(f)",
                "/m/a",
            ),
            (
                "p='/m/a/x'\nprint(os.listdir(os.path.dirname(os.path.dirname(p))))",
                "/m/a/x",
            ),
            ("p = '/m/a'\nglob(p + '/../*/x')", "/m/a"),
            ("os.path.join('/m/a', '..', 'b')", "/m/a"),
            ("q = Path('/m/a/x').parents[1]", "/m/a/x"),
            (
                "p: str = '/m/a'\nprint(open(f\"{p}/../b/x\").read())",
                "/m/a",
            ),
            (
                "for f in Path('/m/a').glob('*'): print(f.parent.parent)",
                "/m/a",
            ),
            ("const p = '/m/a'; fs.readdirSync(path.dirname(p))", "/m/a"),
            ("fs.readdirSync(path.dirname('C:/m/a'))", "/m/a"),
            (
                "os.listdir(os.path.dirname(os.path.dirname(r\"D:/m/a/x\")))",
                "/m/a/x",
            ),
            ("print(Path(sys.argv[1]).parent)", "/m/a"),
        ] {
            assert!(climbs(code, path), "{code}");
        }
        for (code, path) in [
            (
                "d = Path('/m/a'); out = Path('/tmp/r/m'); out.parent.mkdir()",
                "/m/a",
            ),
            (
                "open('/m/a/x'); os.makedirs(os.path.dirname(out), exist_ok=True)",
                "/m/a/x",
            ),
            ("print(Path('/m/a/x').parent)", "/m/a/x"),
            (
                "for f in glob('/m/a/*'): print(f, '...', os.path.dirname(f))",
                "/m/a",
            ),
            ("s = open('/m/a/x').read() + '- [a](../b)'", "/m/a/x"),
            (
                "root = Path(__file__).parent.parent; open('/m/a/x')",
                "/m/a/x",
            ),
        ] {
            assert!(!climbs(code, path), "{code}");
        }
    }

    #[test]
    fn long_lines_take_no_time() {
        // The text looked at, not the time: a busy machine once took 68 s of the time that passes,
        // and at background priority 62 s of CPU time, where a slow core does the work. CPU time
        // stays as a far bound, for work the count does not see.
        let cpu = crate::gate::thread_time();
        for part in [
            "a=",
            "a=$(",
            "a=$a ",
            "for ",
            "read ",
            "$a",
            "a=\"",
            "a=/m/a b=$a ",
            "`dirname ",
            "$(dirname ",
            "a=/m/a $(dirname ",
            "a=/m/a ${a%/*} ",
        ] {
            let line = part.repeat((1 << 18) / part.len());
            let before = LOOKED_AT.with(std::cell::Cell::get);
            lines(&line);
            let looked = LOOKED_AT.with(std::cell::Cell::get) - before;
            // A few times the line, whatever it repeats (28 times at most today), where a reader
            // that went back over the line would look at it thousands of times.
            let most = 64 * line.len();
            assert!(
                looked <= most,
                "{part:?}: {looked} bytes looked at, {most} at most"
            );
        }
        let cpu = crate::gate::thread_time().saturating_sub(cpu);
        assert!(cpu.as_secs() < 600, "{cpu:?} of CPU time");
    }
}

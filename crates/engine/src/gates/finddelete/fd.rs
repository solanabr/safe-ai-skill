//! fd's arguments. fd has a model of its own: its pattern and options select what it finds, and
//! each program it runs (`-x`/`--exec`, `-X`/`--exec-batch`, up to a `;` or the end) acts on every
//! match. The pattern comes first among the words that are not options, and the folders it searches
//! after it (or `--search-path`). It is a regular expression searched in the name, a glob with
//! `-g`, a fixed string with `-F`, the whole name with `--exact`, and with `-p` is matched against
//! the full path. Hidden names count only with `-H` or `-u`, and links are followed with `-L`.
//! Case: fd ignores it unless the pattern has a capital, and the reader ignores it unless `-s` says
//! otherwise, at its worst.

use super::expr::{Act, Kind, Node, Run, Test, Tri};
use super::pattern;
use crate::context::shell::Word;

/// Options that take a value: the next word, the rest of a cluster, or what follows `=`.
const VALUED: &[&str] = &[
    "type",
    "extension",
    "exclude",
    "max-depth",
    "maxdepth",
    "min-depth",
    "mindepth",
    "exact-depth",
    "size",
    "changed-within",
    "change-newer-than",
    "newer",
    "changed-after",
    "changed-before",
    "change-older-than",
    "older",
    "owner",
    "and",
    "format",
    "batch-size",
    "ignore-file",
    "color",
    "threads",
    "max-buffer-time",
    "max-results",
    "base-directory",
    "search-path",
    "path-separator",
    "ignore-contain",
];

/// Short options that take a value.
const VALUED_SHORT: &str = "teEdSocjC";

/// How fd reads its pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum How {
    #[default]
    Regex,
    Glob,
    Fixed,
    Exact,
}

/// What fd's pattern and options select, each value numbered as a test's is ([`Test::value`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Select {
    /// The pattern and each `--and` one: all must match.
    patterns: Vec<(usize, Word)>,
    how: How,
    /// `-p`: against the full path.
    full_path: bool,
    /// `-s`: case counts.
    sensitive: bool,
    /// `-e`: one of them ends the name.
    extensions: Vec<(usize, Word)>,
    /// `-t`: one of the kinds of file.
    types: Vec<(usize, Word)>,
}

/// What a file is, as a finder tests it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileKind {
    File,
    Dir,
    Link,
    /// A socket, a pipe or a device.
    Special,
    Unknown,
}

/// One file fd may match: its name and its full paths (as spelled and as resolved), when known.
pub(super) struct Seen<'a> {
    pub(super) name: Option<&'a str>,
    pub(super) paths: &'a dyn Fn() -> Vec<String>,
    pub(super) kind: FileKind,
}

impl Select {
    /// Whether it selects `seen`, each value as `values` reads it in the guard's scope (`None`: the
    /// hook cannot know it).
    pub(super) fn selects(&self, seen: &Seen, values: &[Option<Vec<String>>]) -> Tri {
        let read = |id: usize| values.get(id).and_then(Option::as_ref);
        let mut found = Tri::Yes;
        for (id, _) in &self.patterns {
            found = found.and(each(read(*id), |pattern| self.matches(pattern, seen)));
        }
        if !self.extensions.is_empty() {
            let mut any = Tri::No;
            for (id, _) in &self.extensions {
                any = any.or(each(read(*id), |ext| {
                    let ext = ext.trim_start_matches('.').to_lowercase();
                    let name = seen.name?.to_lowercase();
                    Some(!ext.is_empty() && name.ends_with(&format!(".{ext}")))
                }));
            }
            found = found.and(any);
        }
        if !self.types.is_empty() {
            found = found.and(self.of_type(seen, values));
        }
        found
    }

    /// Whether `pattern` matches `seen`'s name, or with `-p` its full path.
    fn matches(&self, pattern: &str, seen: &Seen) -> Option<bool> {
        let fold = !self.sensitive;
        let one = |text: &str| match self.how {
            How::Regex => pattern::regex_finds(pattern, text, fold),
            How::Glob => pattern::glob_finds(pattern, text, fold),
            How::Fixed => Some(match fold {
                true => text.to_lowercase().contains(&pattern.to_lowercase()),
                false => text.contains(pattern),
            }),
            How::Exact => Some(match fold {
                true => text.to_lowercase() == pattern.to_lowercase(),
                false => text == pattern,
            }),
        };
        match self.full_path {
            false => one(seen.name?),
            true => {
                let found: Option<Vec<bool>> =
                    (seen.paths)().iter().map(|path| one(path)).collect();
                let found = found?;
                match (found.iter().all(|f| *f), found.iter().any(|f| *f)) {
                    (true, _) if !found.is_empty() => Some(true),
                    (_, false) => Some(false),
                    _ => None,
                }
            }
        }
    }

    /// `-t`: one of the kinds it names (files, folders, links, the special ones); `x`
    /// (executable) and `e` (empty) narrow them further, which the hook does not look at.
    fn of_type(&self, seen: &Seen, values: &[Option<Vec<String>>]) -> Tri {
        let mut kinds = Vec::new();
        let mut narrowed = false;
        for (id, _) in &self.types {
            let Some(names) = values.get(*id).cloned().flatten() else {
                return Tri::Maybe;
            };
            for name in names {
                match name.as_str() {
                    "f" | "file" => kinds.push(FileKind::File),
                    "d" | "dir" | "directory" => kinds.push(FileKind::Dir),
                    "l" | "symlink" => kinds.push(FileKind::Link),
                    "s" | "socket" | "p" | "pipe" | "b" | "block-device" | "c" | "char-device" => {
                        kinds.push(FileKind::Special)
                    }
                    "x" | "executable" | "e" | "empty" => narrowed = true,
                    _ => return Tri::Maybe,
                }
            }
        }
        let kind = match (kinds.is_empty(), seen.kind) {
            (true, _) => Tri::Yes,
            (false, FileKind::Unknown) => Tri::Maybe,
            (false, kind) => Tri::of(kinds.contains(&kind)),
        };
        match narrowed {
            true => kind.and(Tri::Maybe),
            false => kind,
        }
    }

    /// Whether it selects by name at all: a pattern that is not one that matches every name, or an
    /// extension, as is asked of find's tests.
    pub(super) fn names(&self) -> bool {
        let mut patterns = self.patterns.iter();
        !self.extensions.is_empty() || patterns.any(|(_, word)| !self.takes_every_name(word))
    }

    /// Whether its pattern `word` matches every name.
    fn takes_every_name(&self, word: &Word) -> bool {
        match self.how {
            How::Glob => matches!(word.text.as_str(), "" | "*" | "**" | "**/*"),
            How::Regex => matches!(
                word.text.as_str(),
                "" | "." | ".*" | "^" | "$" | "^.*" | "^.*$" | ".*$" | "(?:)"
            ),
            How::Fixed => word.text.is_empty(),
            How::Exact => false,
        }
    }

    /// The names it can select at most, as shell patterns in lowercase, one of which each has: its
    /// extensions, or a pattern that is text or a glob. Empty where it may select any name, or the hook
    /// cannot tell.
    pub(super) fn only_names(&self) -> Vec<String> {
        let known =
            |words: &[(usize, Word)]| !words.is_empty() && words.iter().all(|w| !w.1.dynamic);
        if known(&self.extensions) {
            let ends = self
                .extensions
                .iter()
                .map(|(_, word)| word.text.to_lowercase());
            let ends = ends.map(|ext| format!("*.{}", ext.trim_start_matches('.')));
            return ends.collect();
        }
        if self.full_path || !self.extensions.is_empty() || !known(&self.patterns) {
            return Vec::new();
        }
        let text = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
        let names = self.patterns.iter().filter_map(|(_, word)| {
            let word = word.text.to_lowercase();
            match self.how {
                How::Exact => Some(word),
                How::Glob => {
                    (!word.contains(['/', '{', '[']) && !word.contains("**")).then_some(word)
                }
                How::Fixed | How::Regex => word.chars().all(text).then(|| format!("*{word}*")),
            }
        });
        // All of its patterns must match: one of them is enough.
        names.take(1).collect()
    }

    /// What its pattern and extensions pick, as shell patterns, each value as `values` reads it; none
    /// for a value the hook does not know. A regular expression is read for the text in it. A pattern
    /// that matches every name (`fd -e log .`) picks nothing beside an extension.
    pub(super) fn picks(&self, values: &[Option<Vec<String>>]) -> Vec<super::Pick> {
        let known = |id: &usize| values.get(*id).cloned().flatten().unwrap_or_default();
        let mut out = Vec::new();
        for (id, _) in &self.extensions {
            let ends = known(id).into_iter();
            out.extend(
                ends.map(|ext| super::Pick::Name(format!("*.{}", ext.trim_start_matches('.')))),
            );
        }
        let mut patterns = self.patterns.iter().collect::<Vec<_>>();
        if !self.extensions.is_empty() {
            patterns.retain(|(_, word)| !self.takes_every_name(word));
        }
        for (id, _) in patterns {
            for value in known(id) {
                let glob = match self.how {
                    How::Glob | How::Exact => value,
                    How::Fixed => format!("*{value}*"),
                    How::Regex => as_glob(&value, false),
                };
                out.push(match self.full_path {
                    true => super::Pick::Path(glob),
                    false => super::Pick::Name(glob),
                });
            }
        }
        out
    }

    /// Whether it selects every file there is.
    pub(super) fn takes_every(&self) -> bool {
        !self.names() && self.types.is_empty()
    }

    /// Whether it leaves out a plain file by its name or kind: [`Select::names`], or only links,
    /// sockets, pipes and devices, or only what is empty.
    pub(super) fn leaves_out_plain_files(&self) -> bool {
        let is = |word: &Word, names: &[&str]| names.contains(&word.text.as_str());
        let mut types = self.types.iter().map(|(_, word)| word);
        self.names()
            || types.clone().any(|w| is(w, &["e", "empty"]))
            || (!self.types.is_empty()
                && types.all(|w| {
                    is(w, &["l", "symlink", "s", "socket", "p", "pipe"])
                        || is(w, &["b", "block-device", "c", "char-device"])
                }))
    }

    /// Whether `-t` leaves it folders, and plain files: both where no kind is named, or the hook
    /// cannot tell. `x` takes files alone, `e` (empty) either.
    pub(super) fn folders_and_files(&self) -> (bool, bool) {
        let is = |word: &Word, names: &[&str]| names.contains(&word.text.as_str());
        let narrows = |word: &Word| is(word, &["x", "executable", "e", "empty"]);
        let types: Vec<&Word> = self.types.iter().map(|(_, word)| word).collect();
        let kinds: Vec<&&Word> = types.iter().filter(|word| !narrows(word)).collect();
        if types.iter().any(|word| word.dynamic) || kinds.is_empty() {
            let runs = types.iter().any(|word| is(word, &["x", "executable"]));
            return (!runs, true);
        }
        (
            kinds.iter().any(|w| is(w, &["d", "dir", "directory"])),
            kinds.iter().any(|w| is(w, &["f", "file"])),
        )
    }

    /// Each value it holds, numbered.
    pub(super) fn values(&self) -> impl Iterator<Item = &(usize, Word)> {
        self.patterns
            .iter()
            .chain(&self.extensions)
            .chain(&self.types)
    }
}

/// Whether one value of `values` matches by `test`: yes when each does, no when none does;
/// either when they differ, when one cannot be read, or when the hook cannot know them.
pub(super) fn each(values: Option<&Vec<String>>, test: impl Fn(&str) -> Option<bool>) -> Tri {
    let Some(values) = values.filter(|v| !v.is_empty()) else {
        return Tri::Maybe;
    };
    let (mut yes, mut no) = (false, false);
    for value in values {
        match test(value) {
            Some(true) => yes = true,
            Some(false) => no = true,
            None => return Tri::Maybe,
        }
    }
    match (yes, no) {
        (true, false) => Tri::Yes,
        (false, true) => Tri::No,
        _ => Tri::Maybe,
    }
}

/// The shell pattern with the text of the regular expression `regex`, basic or extended: it matches
/// all that the expression does, and may match more. `.*` and any other operator read as `*`, an
/// escaped character that is none as itself. `whole`: it must match all of the text, as `-regex`
/// does; else, as fd's, any part of it that no `^` or `$` ties to an end.
pub(super) fn as_glob(regex: &str, whole: bool) -> String {
    let mut out = String::new();
    let star = |out: &mut String| {
        if !out.ends_with('*') {
            out.push('*');
        }
    };
    let (from, body) = match regex.strip_prefix('^') {
        Some(rest) => (true, rest),
        None => (whole, regex),
    };
    let (to, body) = match body.strip_suffix('$').filter(|rest| !rest.ends_with('\\')) {
        Some(rest) => (true, rest),
        None => (whole, body),
    };
    if !from {
        star(&mut out);
    }
    let mut chars = body.chars();
    let mut depth = 0usize;
    while let Some(c) = chars.next() {
        match c {
            // An escaped letter is a class (`\d`) or an anchor, and an escaped operator one of a basic
            // expression's.
            '\\' => match chars.next() {
                Some('|') if depth == 0 => return "*".to_string(),
                Some(next) if depth == 0 && !next.is_alphanumeric() && !"(){}+?".contains(next) => {
                    out.push(next);
                }
                _ => star(&mut out),
            },
            // One alternative or the other.
            '|' if depth == 0 => return "*".to_string(),
            '[' | '(' | '{' => {
                depth += 1;
                star(&mut out);
            }
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            _ if depth > 0 => {}
            // The character before it may be left out or repeated.
            '*' | '?' | '+' => {
                if !out.ends_with('*') {
                    out.pop();
                }
                star(&mut out);
            }
            '.' => star(&mut out),
            c => out.push(c),
        }
    }
    if !to {
        star(&mut out);
    }
    out
}

/// What fd's arguments say.
#[derive(Debug, Default)]
pub(super) struct FdArgs {
    pub(super) starts: Vec<Word>,
    /// What it selects, then each program it runs (or prints).
    pub(super) expr: Node,
    pub(super) select: Select,
    /// `-H`, `-u`: hidden names count.
    pub(super) hidden: bool,
    /// `-L`, `--follow`.
    pub(super) follow: bool,
    pub(super) max_depth: Option<usize>,
    pub(super) min_depth: Option<usize>,
    /// `-C`, `--base-directory`: where relative starts are.
    pub(super) base: Option<Word>,
    /// How many values it numbered.
    pub(super) values: usize,
    /// The words of each program it runs, as it gives them.
    pub(super) programs: Vec<Vec<Word>>,
}

/// [`FdArgs`] of the arguments `args` of an `fd`.
pub(super) fn parse_fd(args: &[Word]) -> FdArgs {
    let mut found = FdArgs::default();
    let mut positional: Vec<Word> = Vec::new();
    let mut search_paths: Vec<Word> = Vec::new();
    let mut runs: Vec<Run> = Vec::new();
    let mut only_positional = false;
    let mut values = 0usize;
    let mut number = |word: Word| {
        values += 1;
        (values - 1, word)
    };
    let mut at = 0;
    while let Some(word) = args.get(at) {
        at += 1;
        let text = word.text.as_str();
        if only_positional || !text.starts_with('-') || text == "-" {
            positional.push(word.clone());
            continue;
        }
        if text == "--" {
            only_positional = true;
            continue;
        }
        let value_of = |inline: Option<&str>, at: &mut usize| -> Option<Word> {
            match inline {
                Some(text) => Some(Word {
                    text: text.to_string(),
                    ..word.clone()
                }),
                None => {
                    let next = args.get(*at).cloned();
                    *at += 1;
                    next
                }
            }
        };
        if let Some(long) = text.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            match name {
                "exec" | "exec-batch" => {
                    let first = inline.map(|text| Word {
                        text: text.to_string(),
                        ..word.clone()
                    });
                    let each = name == "exec";
                    runs.push(command(args, &mut at, first, each, &mut found.programs));
                    continue;
                }
                "hidden" | "unrestricted" => found.hidden = true,
                "no-hidden" => found.hidden = false,
                "follow" | "dereference" => found.follow = true,
                "no-follow" => found.follow = false,
                "full-path" => found.select.full_path = true,
                "glob" => found.select.how = How::Glob,
                "regex" => found.select.how = How::Regex,
                "fixed-strings" | "literal" => found.select.how = How::Fixed,
                "exact" => found.select.how = How::Exact,
                "case-sensitive" => found.select.sensitive = true,
                "ignore-case" => found.select.sensitive = false,
                _ if VALUED.contains(&name) => {
                    let Some(value) = value_of(inline, &mut at) else {
                        continue;
                    };
                    option(name, value, &mut found, &mut search_paths, &mut number);
                }
                _ => {}
            }
            continue;
        }
        // A cluster of short options: one that takes a value takes the rest of it, or the next
        // word; `-x` and `-X` take the rest as the program's first word.
        let letters: Vec<char> = text[1..].chars().collect();
        for (i, letter) in letters.iter().enumerate() {
            let rest: String = letters[i + 1..].iter().collect();
            let inline = (!rest.is_empty()).then_some(rest.as_str());
            match letter {
                'H' | 'u' => found.hidden = true,
                'L' => found.follow = true,
                'p' => found.select.full_path = true,
                'g' => found.select.how = How::Glob,
                'F' => found.select.how = How::Fixed,
                's' => found.select.sensitive = true,
                'i' => found.select.sensitive = false,
                'x' | 'X' => {
                    let first = inline.map(|text| Word {
                        text: text.to_string(),
                        ..word.clone()
                    });
                    let each = *letter == 'x';
                    runs.push(command(args, &mut at, first, each, &mut found.programs));
                    break;
                }
                c if VALUED_SHORT.contains(*c) => {
                    let name = match c {
                        't' => "type",
                        'e' => "extension",
                        'd' => "max-depth",
                        'C' => "base-directory",
                        _ => "",
                    };
                    if let Some(value) = value_of(inline, &mut at) {
                        option(name, value, &mut found, &mut search_paths, &mut number);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    // The pattern first, then the folders; with `--search-path`, the pattern alone.
    let mut positional = positional.into_iter();
    if let Some(pattern) = positional.next() {
        found.select.patterns.insert(0, number(pattern));
    }
    found.starts = search_paths;
    found.starts.extend(positional);
    found.values = values;
    let select = Node::Test(Test {
        kind: Kind::Fd(Box::new(found.select.clone())),
        value: None,
    });
    let acts = runs
        .into_iter()
        .map(|run| Node::Act(Act::Run(run)))
        .reduce(|a, b| Node::List(Box::new(a), Box::new(b)))
        .unwrap_or(Node::Act(Act::Print));
    found.expr = Node::And(Box::new(select), Box::new(acts));
    found
}

/// An option `name` with its `value`.
fn option(
    name: &str,
    value: Word,
    found: &mut FdArgs,
    search_paths: &mut Vec<Word>,
    number: &mut impl FnMut(Word) -> (usize, Word),
) {
    let depth = || {
        (!value.dynamic)
            .then(|| value.text.parse::<usize>().ok())
            .flatten()
    };
    match name {
        "type" => found.select.types.push(number(value)),
        "extension" => found.select.extensions.push(number(value)),
        "and" => found.select.patterns.push(number(value)),
        "max-depth" | "maxdepth" => found.max_depth = depth(),
        "min-depth" | "mindepth" => found.min_depth = depth(),
        "exact-depth" => {
            found.max_depth = depth();
            found.min_depth = depth();
        }
        "search-path" => search_paths.push(value),
        "base-directory" => found.base = Some(value),
        _ => {}
    }
}

/// The program `-x`/`-X` runs: `first` (the rest of its cluster or of `--exec=`), then the words up
/// to a `;` or the end, kept in `programs`. `each`: `-x`, once a file. With no placeholder among
/// them (`{}`, `{/}`, `{//}`, `{.}`, `{/.}`), fd hands it the file last.
fn command(
    args: &[Word],
    at: &mut usize,
    first: Option<Word>,
    each: bool,
    programs: &mut Vec<Vec<Word>>,
) -> Run {
    let mut words: Vec<Word> = first.into_iter().collect();
    while let Some(word) = args.get(*at) {
        *at += 1;
        if matches!(word.text.as_str(), ";" | "\\;") {
            break;
        }
        words.push(word.clone());
    }
    let placeholders = ["{}", "{/}", "{//}", "{.}", "{/.}"];
    let placed = words
        .iter()
        .any(|w| placeholders.iter().any(|p| w.text.contains(p)));
    let run = match placed || words.is_empty() {
        true => Run::of(&words, each),
        false => Run::of(&[words.clone(), vec![Word::spelled("{}")]].concat(), each),
    };
    programs.push(words);
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<Word> {
        line.split_whitespace().map(Word::spelled).collect()
    }

    fn texts(found: &[Word]) -> Vec<&str> {
        found.iter().map(|w| w.text.as_str()).collect()
    }

    #[test]
    fn the_pattern_comes_first_and_the_folders_after_it() {
        let args = parse_fd(&words("-HI -t f tier ~ /tmp --exec rm"));
        assert_eq!(texts(&args.starts), ["~", "/tmp"]);
        assert_eq!(texts(&[args.select.patterns[0].1.clone()]), ["tier"]);
        assert!(args.hidden && !args.follow);
        assert_eq!(args.select.types.len(), 1);
        let args = parse_fd(&words("-x rm ; -L id.json dir"));
        assert_eq!(texts(&args.starts), ["dir"]);
        assert!(args.follow);
        let args = parse_fd(&words("--search-path a --search-path=b key"));
        assert_eq!(texts(&args.starts), ["a", "b"]);
        let args = parse_fd(&words("-tf -e json -d2 . build -Xrm -rf"));
        assert_eq!(texts(&args.starts), ["build"]);
        assert_eq!(args.max_depth, Some(2));
        assert!(args
            .expr
            .has(&|act| matches!(act, Act::Run(run) if run.deletes)));
    }

    #[test]
    fn a_regular_expression_reads_as_the_pattern_of_its_text() {
        for (regex, whole, want) in [
            (r".*-keypair\.json", true, "*-keypair.json"),
            (r"keypair\.json$", false, "*keypair.json"),
            (r"^\.env", false, ".env*"),
            (r"\.pem$", false, "*.pem"),
            ("id_ed25519", false, "*id_ed25519*"),
            (r".*/(id_|x)\.pub", true, "*/*.pub"),
            (r"[a-z]+\.key", true, "*.key"),
            (r"colou?r", false, "*colo*r*"),
            (r".*\(\.env\)", true, "*.env*"),
            (r".*\.ts\|.*\.pem", true, "*"),
            (r"a|b", false, "*"),
        ] {
            assert_eq!(as_glob(regex, whole), want, "{regex}");
        }
    }

    #[test]
    fn a_program_runs_on_every_match() {
        let deletes = |line: &str| {
            parse_fd(&words(line))
                .expr
                .has(&|act| matches!(act, Act::Run(run) if run.deletes))
        };
        for line in [
            "-H . dir -X rm -rf",
            "-H . dir --exec-batch rm -rf",
            "-H . dir -x rm -rf",
            "-H . dir --exec rm -rf",
            "x dir -x unlink",
            "x dir -x shred -u",
            "x dir -x rmdir",
            "x dir -x sudo rm",
            "x dir --exec=rm",
        ] {
            assert!(deletes(line), "{line}");
        }
        for line in ["x dir", "x dir -x ls -l", "x dir -X wc -l", "-e pyc"] {
            assert!(!deletes(line), "{line}");
        }
    }

    #[test]
    fn what_selects_by_name() {
        let names = |line: &str| parse_fd(&words(line)).select.names();
        assert!(names("tier ~") && names("-e json . ~") && names("-g '*.json' ~"));
        assert!(!names(". ~") && !names("") && !names("-g * ~") && !names("^ ~"));
    }

    #[test]
    fn a_selection_matches_the_name_as_fd_does() {
        let select = |line: &str| parse_fd(&words(line)).select;
        let values = |select: &Select| -> Vec<Option<Vec<String>>> {
            let mut out = vec![None; 8];
            for (id, word) in select.values() {
                out[*id] = Some(vec![word.text.clone()]);
            }
            out
        };
        let file = |name: &'static str| Seen {
            name: Some(name),
            paths: &Vec::new,
            kind: FileKind::File,
        };
        let check = |line: &str, name: &'static str| {
            let s = select(line);
            s.selects(&file(name), &values(&s))
        };
        assert_eq!(check("tier", "tier.json"), Tri::Yes);
        assert_eq!(check("TIER", "tier.json"), Tri::Yes);
        assert_eq!(check("-s TIER", "tier.json"), Tri::No);
        assert_eq!(check("\\.pyc$", "tier.json"), Tri::No);
        assert_eq!(check("-e json .", "tier.json"), Tri::Yes);
        assert_eq!(check("-e .JSON .", "tier.json"), Tri::Yes);
        assert_eq!(check("-e pyc .", "tier.json"), Tri::No);
        assert_eq!(check("-t f .", "tier.json"), Tri::Yes);
        assert_eq!(check("-t d .", "tier.json"), Tri::No);
        assert_eq!(check("-t d -t f .", "tier.json"), Tri::Yes);
        assert_eq!(check("-t e .", "tier.json"), Tri::Maybe);
        assert_eq!(check("-g *.json", "tier.json"), Tri::Yes);
        assert_eq!(check("-g tier", "tier.json"), Tri::No);
        assert_eq!(check("-F r.j", "tier.json"), Tri::Yes);
        assert_eq!(check("--exact tier", "tier.json"), Tri::No);
        assert_eq!(check("tier --and key", "tier.json"), Tri::No);
        assert_eq!(check("\\bkey", "key"), Tri::Maybe);
    }
}

//! The names that a line's `read`, `mapfile` or `readarray` takes from a file the line names, or from what
//! `find`, `ls` or `git ls-files` lists: `while read -r d; do (cd "$d" && make); done < names.txt`. Such a
//! name is one below the folder the line is in, and says nothing guarded by itself. Where the hook can
//! read the file its lines say which names they are: with one that leads elsewhere they may be anything,
//! as before. So may those of a file the hook cannot read though it is there, and of one the line itself
//! may write.
//!
//! [`crate::gates::unknowns::LineNames`] asks here, and through it every guard.

use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, Parsed, Redirection, SimpleCommand, Step, Word};
use crate::gates::printed::{self, Printed};
use crate::gates::{envread, secretpath, targets};
use targets::{KnownSource, Retooled, Scope};

pub(crate) mod loops;

/// The most bytes read of a file whose lines are names, and the most names.
const MAX_BYTES: u64 = 256 << 10;
const MAX_NAMES: usize = 1024;

/// Most names kept as spelled ([`Taken::lines`]), for a guard that judges each folder by itself.
const MAX_LINES: usize = 32;

/// Commands that pass on lines of what they read as they are, with the letters of the options that keep
/// it so, and of those that take a value.
const PASS_LINES: &[(&str, &str, &str)] = &[
    ("cat", "su", ""),
    ("tac", "", ""),
    ("head", "q", "n"),
    ("tail", "q", "n"),
    ("sort", "bdfghinruVs", "ktS"),
    ("uniq", "diu", "fsw"),
    ("grep", "EFGPahiqsvwxy", "em"),
    ("egrep", "ahiqsvwxy", "em"),
    ("fgrep", "ahiqsvwxy", "em"),
];

/// Commands that only look at the files they name.
const LOOKS: &[&str] = &[
    "cat",
    "tac",
    "head",
    "tail",
    "uniq",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "wc",
    "ls",
    "test",
    "[",
    "[[",
    "stat",
    "file",
    "read",
    "mapfile",
    "readarray",
    "diff",
    "cmp",
    "less",
    "more",
    "nl",
    "echo",
    "printf",
];

/// Commands that make no file a loop may read, beside [`LOOKS`].
const MAKES_NONE: &[&str] = &[
    "cd", "pushd", "popd", "mkdir", "export", "set", "shopt", "setopt", "true", ":", "pwd", "date",
    "local", "declare", "typeset", "unset", "trap", "command", "type", "which", "for", "while",
    "until", "if", "sleep",
];

/// Commands that copy a tree, whose files the line does not name.
const COPIES: &[&str] = &[
    "cp", "gcp", "mv", "gmv", "rsync", "ditto", "install", "ln", "gln",
];

/// What one `read` takes.
#[derive(Debug, Clone, Default)]
pub(crate) struct Taken {
    /// The variables it fills.
    pub(crate) names: Vec<String>,
    /// Each name it may take is one below the folder the line is in, or a place of the user's own work.
    pub(crate) below: bool,
    /// The lines of its file, for a single variable that holds one of them, as few as [`MAX_LINES`].
    pub(crate) lines: Option<Vec<String>>,
    /// Where other commands print what it takes, the files whose lines are among it
    /// ([`crate::gates::printed`]).
    pub(crate) printed: Option<Vec<Printed>>,
}

/// What each `read`, `mapfile` and `readarray` of the line `parsed` takes, by the command's index. Nothing
/// where the folder the line starts in is not known.
pub(crate) fn taken(parsed: &Parsed, tools: &Retooled) -> Vec<(usize, Taken)> {
    let fills =
        |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "read" | "mapfile" | "readarray");
    if !parsed.commands.iter().any(fills) {
        return Vec::new();
    }
    let Some(cwd) = envread::line_folder() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut open: Vec<(usize, Form, Source)> = Vec::new();
    for (at, cmd) in parsed
        .commands
        .iter()
        .enumerate()
        .filter(|(_, cmd)| fills(cmd))
    {
        let Some(form) = Form::of(cmd) else {
            continue;
        };
        let input = input_of(parsed, at, &form.fd);
        match input.as_ref().and_then(|input| input.source(parsed, tools)) {
            Some(source) => open.push((at, form, source)),
            None => out.push((
                at,
                Taken {
                    names: form.names,
                    printed: input.and_then(|input| input.printed(parsed, tools)),
                    ..Taken::default()
                },
            )),
        }
    }
    if open.is_empty() {
        return out;
    }
    let seen = Seen::of(parsed, tools, &cwd, &open, &[]);
    for (at, form, source) in open {
        out.push((at, seen.take(parsed, tools, form, &source)));
    }
    out
}

/// How a `read` is written: what it fills, from which descriptor.
#[derive(Debug, Clone)]
struct Form {
    names: Vec<String>,
    fd: String,
    /// `-r`: a `\` stands for itself.
    raw: bool,
    /// `-d ''`: a name ends at a NUL.
    nul: bool,
    /// One variable takes all of a line.
    single: bool,
}

impl Form {
    /// `None` for one that takes something else than lines, or whose variables the line does not show.
    fn of(cmd: &SimpleCommand) -> Option<Form> {
        let read = cmd.program() == "read";
        let valued = if read { "dnNptuai" } else { "dnOsuc" };
        let mut form = Form {
            names: Vec::new(),
            fd: "0".to_string(),
            raw: !read,
            nul: false,
            single: !read,
        };
        let mut words = cmd.words.iter().skip(1).peekable();
        while let Some(word) = words.next_if(|w| w.text.starts_with('-') && w.text.len() > 1) {
            for (at, letter) in word.text[1..].char_indices() {
                if !valued.contains(letter) {
                    match letter {
                        'r' if read => form.raw = true,
                        's' | 'e' if read => {}
                        't' if !read => {}
                        _ => return None,
                    }
                    continue;
                }
                let rest = &word.text[1 + at + letter.len_utf8()..];
                let value = match rest.is_empty() {
                    true => words.next()?.text.clone(),
                    false => rest.to_string(),
                };
                match letter {
                    'u' => form.fd = value,
                    'd' if value.is_empty() || value == "\0" || value == "$'\\0'" => {
                        form.nul = true
                    }
                    'd' => return None,
                    // A part of a line, which may start anywhere in it.
                    'n' | 'N' | 'i' if read => return None,
                    'a' => form.names.push(value),
                    _ => {}
                }
                break;
            }
        }
        for word in words.filter(|w| !w.text.starts_with("<(")) {
            // zsh's `read "f?Which one? "`.
            let name = word.text.split('?').next().unwrap_or_default();
            let named = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if word.dynamic || !named {
                return None;
            }
            form.names.push(name.to_string());
        }
        if form.names.is_empty() {
            form.names
                .push(if read { "REPLY" } else { "MAPFILE" }.to_string());
        }
        form.single |= form.names.len() == 1;
        Some(form)
    }
}

/// What a command has on a descriptor.
enum Input<'p> {
    /// This file, opened before the command `usize` runs; a process substitution as it is spelled.
    File(&'p Word, usize),
    /// This here-string.
    Text(&'p Word),
    /// The here-document that this word ends.
    Document(&'p Word),
    /// What the commands from the first to the second write.
    Pipe([usize; 2]),
}

/// What `commands[at]` reads on the descriptor `fd`: its own redirection, else that of the loop or group
/// around it, or the pipe into that, whichever is nearest. `None` where the line gives it another input,
/// or none.
fn input_of<'p>(parsed: &'p Parsed, at: usize, fd: &str) -> Option<Input<'p>> {
    let mut fd = fd.to_string();
    let own = parsed
        .streams_of(at)
        .map_or(&[][..], |s| &s.redirections[..]);
    let on = |redirection: &Redirection, fd: &str| {
        redirection.op.starts_with('<') && redirection.fd.as_deref().unwrap_or("0") == fd
    };
    // The last one counts; `<&3` is what the descriptor 3 has around the command.
    if let Some(last) = own.iter().rfind(|r| on(r, &fd)) {
        match (last.op.as_str(), &last.target) {
            ("<" | "<>", Some(file)) => return Some(Input::File(file, at)),
            ("<<<", Some(text)) => return Some(Input::Text(text)),
            ("<<" | "<<-", Some(end)) => return Some(Input::Document(end)),
            ("<&", Some(from)) => fd = from.text.clone(),
            _ => return None,
        }
    }
    // The parser keeps what a command prints into it (`< <(ls)`) as its last word.
    let last = parsed.commands.get(at)?.words.last()?;
    if last.text.starts_with("<(") {
        return (fd == "0").then_some(Input::File(last, at));
    }
    let around = parsed
        .group_reads
        .iter()
        .filter(|group| {
            (group.commands[0]..group.commands[1]).contains(&at) && on(&group.input, &fd)
        })
        .max_by_key(|group| group.commands[0]);
    let pipe = parsed.piped_from(at).filter(|_| fd == "0");
    match (around, pipe) {
        (Some(group), pipe) if pipe.is_none_or(|[_, pipe]| pipe <= group.commands[0]) => {
            let target = group.input.target.as_ref()?;
            match group.input.op.as_str() {
                "<" | "<>" => Some(Input::File(target, group.commands[0])),
                "<<<" => Some(Input::Text(target)),
                "<<" | "<<-" => Some(Input::Document(target)),
                _ => None,
            }
        }
        (_, Some(pipe)) => Some(Input::Pipe(pipe)),
        _ => None,
    }
}

/// Where the names come from.
#[derive(Debug, Clone, Default)]
struct Source {
    /// Lines of these files, each opened before the command with its number runs.
    files: Vec<(Word, usize)>,
    /// What these commands list, each run where that command is.
    lists: Vec<(String, usize)>,
}

impl Input<'_> {
    /// The files whose lines the commands print that write it ([`printed::printed`]).
    fn printed(&self, parsed: &Parsed, tools: &Retooled) -> Option<Vec<Printed>> {
        match self {
            Input::File(file, _) => {
                let code = file.text.strip_prefix("<(")?.strip_suffix(')')?;
                printed::printed(code, tools)
            }
            Input::Text(_) | Input::Document(_) => None,
            Input::Pipe([from, pipe]) => printed::of_commands(parsed, *from..*pipe, tools),
        }
    }

    /// `None` where the names may be anything.
    fn source(&self, parsed: &Parsed, tools: &Retooled) -> Option<Source> {
        match self {
            Input::File(file, opens) => match file.text.strip_prefix("<(") {
                Some(code) => {
                    let code = shell::parse(code.strip_suffix(')')?);
                    let plain = !code.unparseable && code.opaque_shell_scripts.is_empty();
                    let mut source = Source::default();
                    source.add(&code, 0..code.commands.len(), Some(*opens), tools)?;
                    (plain && !source.is_empty()).then_some(source)
                }
                None => Some(Source {
                    files: vec![((*file).clone(), *opens)],
                    lists: Vec::new(),
                }),
            },
            Input::Text(_) | Input::Document(_) => None,
            Input::Pipe([from, pipe]) => {
                let mut source = Source::default();
                source.add(parsed, *from..*pipe, None, tools)?;
                (!source.is_empty()).then_some(source)
            }
        }
    }
}

impl Source {
    fn is_empty(&self) -> bool {
        self.files.is_empty() && self.lists.is_empty()
    }

    /// Adds what the commands `range` of `parsed` print, `runs` where they do not run in the order of the
    /// line's own. `None` when one prints something else than lines of a file or names it lists.
    fn add(
        &mut self,
        parsed: &Parsed,
        range: std::ops::Range<usize>,
        runs: Option<usize>,
        tools: &Retooled,
    ) -> Option<()> {
        for at in range {
            let cmd = parsed.commands.get(at)?;
            let opens = runs.unwrap_or(at);
            let streams = parsed.streams_of(at);
            let piped = streams.is_some_and(|s| s.pipes_in);
            if let Some(files) = passes(cmd).filter(|_| !tools.renames(&cmd.program())) {
                let given = streams.iter().flat_map(|s| s.read());
                let all: Vec<&Word> = files.into_iter().chain(given).collect();
                if all.is_empty() && !piped {
                    return None;
                }
                self.files
                    .extend(all.into_iter().map(|file| (file.clone(), opens)));
                continue;
            }
            let spelled = |word: &Word| match word.quoted {
                true => format!("\"{}\"", word.text),
                false => word.text.clone(),
            };
            let code = cmd.words.iter().map(spelled).collect::<Vec<_>>().join(" ");
            match tools.known_source(&code)? {
                KnownSource::Listed | KnownSource::Names if !piped => {
                    self.lists.push((code, opens))
                }
                _ => return None,
            }
        }
        Some(())
    }
}

/// The files whose lines the command `cmd` prints as they are ([`PASS_LINES`]), none for one that prints
/// those of its input; `None` for any other command.
pub(super) fn passes(cmd: &SimpleCommand) -> Option<Vec<&Word>> {
    let program = cmd.program();
    let (name, plain, valued) = PASS_LINES.iter().find(|(name, ..)| *name == program)?;
    let mut files: Vec<&Word> = Vec::new();
    let mut pattern = name.ends_with("grep");
    let mut words = cmd.words.iter().skip(1);
    while let Some(word) = words.next() {
        let Some(letters) = word.text.strip_prefix('-').filter(|l| !l.is_empty()) else {
            // grep's first word is its pattern.
            if !std::mem::take(&mut pattern) {
                files.push(word);
            }
            continue;
        };
        if letters.bytes().all(|b| b.is_ascii_digit()) && matches!(*name, "head" | "tail") {
            continue;
        }
        for (at, letter) in letters.char_indices() {
            if valued.contains(letter) {
                pattern &= letter != 'e';
                if at + letter.len_utf8() == letters.len() {
                    words.next()?;
                }
                break;
            }
            if !plain.contains(letter) {
                return None;
            }
        }
    }
    // The second file of `uniq` is the one it writes.
    (*name != "uniq" || files.len() < 2).then_some(files)
}

/// What the hook sees of the line for the files its `read`s open.
#[derive(Debug)]
pub(super) struct Seen {
    /// For each command that opens one: where its words lead there, and the folder the line is in.
    at: Vec<(usize, Place)>,
    /// The names of the files that commands which may write them name, as the line has them there.
    touched: Vec<String>,
    /// The folders it copies a tree into, whose files it does not name.
    trees: Vec<PathBuf>,
    /// It goes into a folder that a substitution names, which may be any.
    lost: bool,
    /// The names that commands which make, copy or move a link name; one of a list's may be one then.
    linked: Vec<String>,
    /// Code the line runs makes a link.
    pub(super) links: bool,
    /// The names of the links its `ln`s make.
    pub(super) link_names: Vec<String>,
    /// The folders the line is in, as far as the hook can place them.
    pub(super) dirs: Vec<PathBuf>,
    /// The files asked for, as spelled, each with the paths it is where the line runs a command.
    pub(super) named: Vec<(String, Vec<PathBuf>)>,
    /// The characters a line is split at beside blanks; `None` when the line does not show them.
    splits: Option<Vec<char>>,
    pub(super) homes: Vec<PathBuf>,
    pub(super) root: Option<PathBuf>,
    pub(super) kept: Vec<PathBuf>,
}

#[derive(Debug, Default)]
struct Place {
    /// The folder, `None` where the hook cannot place it.
    dir: Option<PathBuf>,
    /// Each file as spelled, with the paths it may be.
    files: Vec<(String, Vec<PathBuf>)>,
    /// A command lists a folder that may hold a guarded one.
    lists_guarded: bool,
}

impl Seen {
    /// What the line does, with its files `asked` placed ([`Seen::named`]).
    pub(super) fn placing(parsed: &Parsed, tools: &Retooled, cwd: &Path, asked: &[Word]) -> Seen {
        Seen::of(parsed, tools, cwd, &[], asked)
    }

    fn of(
        parsed: &Parsed,
        tools: &Retooled,
        cwd: &Path,
        open: &[(usize, Form, Source)],
        asked: &[Word],
    ) -> Seen {
        let env = |name: &str| std::env::var(name).ok();
        let homes = targets::session_homes();
        let root = envread::session_root(cwd);
        let home = homes.first().map(PathBuf::as_path);
        let start = Scope::new(&env, home, root.as_deref(), cwd, true);
        let mut at: Vec<(usize, Place)> = Vec::new();
        let mut touched: Vec<String> = Vec::new();
        let mut lost = false;
        let (mut trees, mut linked): (Vec<PathBuf>, Vec<String>) = (Vec::new(), Vec::new());
        let mut link_names: Vec<String> = Vec::new();
        let mut dirs: Vec<PathBuf> = vec![cwd.to_path_buf()];
        let mut named: Vec<(String, Vec<PathBuf>)> = Vec::new();
        named.extend(asked.iter().map(|file| (file.text.clone(), Vec::new())));
        // The files that only a text of names on the line is written into.
        let mut plain: Vec<String> = Vec::new();
        let files = open.iter().flat_map(|(.., source)| &source.files);
        let files: Vec<&(Word, usize)> = files.collect();
        let lists = open.iter().flat_map(|(.., source)| &source.lists);
        let lists: Vec<&(String, usize)> = lists.collect();
        let tree = |args: &[Word]| {
            args.iter().any(|w| {
                let letters = w.text.strip_prefix('-').filter(|l| !l.starts_with('-'));
                letters.is_some_and(|l| l.contains(['r', 'R', 'a']))
                    || (!w.quoted && targets::is_pattern(&w.text))
            })
        };
        targets::walk(parsed, start, &mut |cmd, streams, scope| {
            if let Some(number) = streams.map(|s| s.command) {
                let opens = files.iter().any(|(_, at)| *at == number)
                    || lists.iter().any(|(_, at)| *at == number);
                // The folder of a loop's first round.
                if opens && !at.iter().any(|(at, _)| *at == number) {
                    let files = files.iter().filter(|(_, at)| *at == number);
                    let files = files.map(|(file, _)| (file.text.clone(), scope.paths(file)));
                    let mut lists = lists.iter().filter(|(_, at)| *at == number);
                    let place = Place {
                        dir: scope.dir.clone().filter(|_| !scope.unplaced_dir()),
                        files: files.collect(),
                        lists_guarded: lists.any(|(code, _)| scope.lists_a_guarded_folder(code)),
                    };
                    at.push((number, place));
                }
            }
            if let Some(dir) = scope.dir.as_ref().filter(|_| !scope.unplaced_dir()) {
                if !dirs.contains(dir) {
                    dirs.push(dir.clone());
                }
            }
            for (file, (_, paths)) in asked.iter().zip(&mut named) {
                for path in scope.paths(file) {
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
            }
            let program = cmd.program();
            let args = cmd.words.get(1..).unwrap_or_default();
            if matches!(program.as_str(), "ln" | "gln") {
                let operands: Vec<&Word> =
                    args.iter().filter(|w| !w.text.starts_with('-')).collect();
                // `ln -s FROM LINK`: the first of two is where it leads.
                let links = operands.get(usize::from(operands.len() == 2)..);
                let links = links.into_iter().flatten();
                link_names
                    .extend(links.map(|w| file_name(w.text.trim_end_matches('/')).to_string()));
            }
            if matches!(program.as_str(), "cd" | "pushd") {
                lost |= args.iter().any(|w| may_be_any(&w.text, tools));
            }
            if COPIES.contains(&program.as_str()) {
                let to = args.iter().rfind(|w| !w.text.starts_with('-'));
                trees.extend(
                    to.filter(|_| tree(args))
                        .iter()
                        .flat_map(|to| scope.paths(to)),
                );
                for word in args {
                    linked.push(file_name(word.text.trim_end_matches('/')).to_string());
                    linked.extend(
                        scope
                            .texts(word)
                            .iter()
                            .map(|t| file_name(t.text.trim_end_matches('/')).to_string()),
                    );
                }
            }
            let written = streams.into_iter().flat_map(|s| s.written());
            if matches!(program.as_str(), "echo" | "printf") && args.iter().all(spells_names) {
                plain.extend(written.map(|file| file_name(&file.text).to_string()));
                return;
            }
            let looks = LOOKS.contains(&program.as_str())
                || MAKES_NONE.contains(&program.as_str())
                || passes(cmd).is_some();
            let named = args.iter().filter(|_| !looks);
            for word in named.chain(written) {
                touched.push(file_name(&word.text).to_string());
                touched.extend(
                    scope
                        .texts(word)
                        .iter()
                        .map(|t| file_name(&t.text).to_string()),
                );
            }
        });
        let groups = parsed.group_writes.iter().map(|(_, file)| file_name(file));
        let outputs = parsed.output_files.iter().map(|file| file_name(file));
        let outputs = outputs.filter(|file| !plain.iter().any(|plain| plain == file));
        touched.extend(outputs.chain(groups).map(str::to_string));
        let kept = [
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_PLUGIN_ROOT",
            "CLAUDE_PLUGIN_DATA",
        ];
        let kept = kept.iter().filter_map(std::env::var_os).map(PathBuf::from);
        Seen {
            at,
            touched,
            trees,
            lost,
            linked,
            link_names,
            dirs,
            named,
            links: ["symlink", "ln_s"]
                .iter()
                .any(|code| parsed.source.contains(code)),
            splits: splits(parsed),
            homes: resolved(homes.into_iter()),
            root: root.map(|root| crate::localfs::resolved_prefix(&root)),
            kept: resolved(kept.filter(|path| path.has_root())),
        }
    }

    /// What the `read` written as `form` takes from `source`.
    fn take(&self, parsed: &Parsed, tools: &Retooled, form: Form, source: &Source) -> Taken {
        let any = |names: Vec<String>| Taken {
            names,
            ..Taken::default()
        };
        let place = |at: usize| {
            self.at
                .iter()
                .find(|(known, _)| *known == at)
                .map(|(_, p)| p)
        };
        let listed = source
            .lists
            .iter()
            .all(|(_, at)| place(*at).is_some_and(|p| !p.lists_guarded));
        let own = ["cd", "read", "mapfile", "readarray"]
            .iter()
            .any(|name| tools.redefines(name));
        let glued = form.names.iter().any(|name| ends_a_dot_name(parsed, name));
        if self.lost || self.links || !listed || own || glued {
            return any(form.names);
        }
        let mut lines: Vec<String> = Vec::new();
        let mut dir: Option<PathBuf> = None;
        for (file, at) in &source.files {
            let Some(place) = place(*at) else {
                return any(form.names);
            };
            dir.clone_from(&place.dir);
            let paths = place.files.iter().find(|(text, _)| *text == file.text);
            let paths = paths.map_or(&[][..], |(_, paths)| &paths[..]);
            // One that only a substitution names may be any.
            if self.writes_to(file, paths) || (paths.is_empty() && file.text.contains(['`', '('])) {
                return any(form.names);
            }
            let mut there = false;
            for path in paths {
                match text_of(&in_any_case(path)) {
                    Text::There(text) => {
                        there = true;
                        let ends = |c: char| c == '\n' || (form.nul && c == '\0');
                        lines.extend(text.split(ends).map(|line| line.trim().to_string()));
                    }
                    Text::Absent => {}
                    Text::Unread => return any(form.names),
                }
            }
            // One that is not there: a command before may make it, else the loop has nothing to read.
            let before = parsed.commands.get(..*at).unwrap_or_default();
            let made = |cmd: &SimpleCommand| {
                let program = cmd.program();
                !LOOKS.contains(&program.as_str()) && !MAKES_NONE.contains(&program.as_str())
            };
            if !there && !paths.is_empty() && before.iter().any(made) {
                return any(form.names);
            }
        }
        lines.retain(|line| !line.is_empty());
        lines.sort_unstable();
        lines.dedup();
        let Some(splits) = self.splits.as_ref().filter(|_| lines.len() <= MAX_NAMES) else {
            return any(form.names);
        };
        let parted = !form.single || !splits.is_empty();
        let split = |c: char| c.is_whitespace() || ",:;|".contains(c) || splits.contains(&c);
        let stays = |line: &String| {
            let whole = !parted && !self.leads_away(line, dir.as_deref());
            let parts = || line.split(split).filter(|part| !part.is_empty());
            (whole || (parted && !parts().any(|part| self.leads_away(part, dir.as_deref()))))
                && (form.raw || !line.contains('\\'))
        };
        let below = lines.iter().all(stays);
        let few = !parted && source.lists.is_empty() && lines.len() <= MAX_LINES;
        Taken {
            names: form.names,
            below,
            lines: few.then_some(lines),
            printed: None,
        }
    }

    /// Whether the line may write the file it spells `file`, which may be any of `paths`.
    pub(super) fn writes_to(&self, file: &Word, paths: &[PathBuf]) -> bool {
        let names = paths
            .iter()
            .filter_map(|p| p.file_name())
            .map(|n| n.to_string_lossy());
        let written = std::iter::once(file_name(&file.text).into())
            .chain(names)
            .any(|name| self.touched.iter().any(|touched| *touched == name));
        let copied = paths
            .iter()
            .any(|path| self.trees.iter().any(|tree| path.starts_with(tree)));
        written || copied
    }

    /// Whether `name`, out of a file, is no plain name below `dir`, the folder the line is in, and no
    /// folder of the user's own work either.
    fn leads_away(&self, name: &str, dir: Option<&Path>) -> bool {
        if name.contains(['$', '`', '~', '*', '?', '[', '\\']) {
            return true;
        }
        let rooted = Path::new(name).has_root();
        let plain = |rest: &Path| {
            rest.components().all(|part| match part {
                Component::Normal(name) => !name.to_string_lossy().starts_with('.'),
                Component::CurDir => true,
                _ => false,
            })
        };
        // The folders of a home that are the system's, with no dot in their name.
        let system = |rest: &Path| {
            let first = rest
                .components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().to_lowercase());
            matches!(first.as_deref(), Some("library" | "appdata"))
        };
        if !rooted && !plain(Path::new(name)) {
            return true;
        }
        let mut parts = name.split('/').filter(|part| !part.is_empty());
        if parts.any(|part| self.linked.iter().any(|linked| linked == part)) {
            return true;
        }
        let Some(dir) = dir else {
            return rooted || system(Path::new(name));
        };
        // Where it is, through its links.
        let here = crate::localfs::resolved_prefix(dir);
        let path = crate::localfs::resolved_prefix(&targets::lexical(&dir.join(name)));
        let holds = |place: &PathBuf| place.starts_with(&path);
        let ours = |place: &PathBuf| place.starts_with(&path) || path.starts_with(place);
        let text = path.to_string_lossy();
        let names: Vec<String> = self
            .homes
            .iter()
            .map(|h| h.to_string_lossy().into_owned())
            .collect();
        if self.homes.iter().any(holds)
            || self.kept.iter().any(ours)
            || secretpath::data_dir_reach(&text, &names).is_some()
        {
            return true;
        }
        if let Some(rest) = self
            .root
            .as_ref()
            .and_then(|root| path.strip_prefix(root).ok())
        {
            return !plain(rest);
        }
        let below = |home: &PathBuf| path.strip_prefix(home).ok().map(Path::to_path_buf);
        match self.homes.iter().find_map(below) {
            Some(rest) => !plain(&rest) || system(&rest),
            None => {
                !path.starts_with(&here) || self.homes.iter().any(|home| home.starts_with(&here))
            }
        }
    }
}

/// Whether `text` holds a command substitution that may print any name.
fn may_be_any(text: &str, tools: &Retooled) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        let from = &rest[at..];
        let Some(spelled) = secretpath::expansion_at(from) else {
            return true;
        };
        let code = spelled
            .strip_prefix("$(")
            .and_then(|code| code.strip_suffix(')'));
        let code = code.or_else(|| {
            spelled
                .strip_prefix('`')
                .and_then(|code| code.strip_suffix('`'))
        });
        if code.is_some_and(|code| tools.known_source(code).is_none()) {
            return true;
        }
        rest = &from[spelled.len().max(1)..];
    }
    false
}

/// Whether a word of the line has the variable `name` in a part it starts with a dot (`~/."$d"`): there a
/// plain name of the list may be a guarded one's.
fn ends_a_dot_name(parsed: &Parsed, name: &str) -> bool {
    let after_a_dot = |text: &str| {
        [format!("${name}"), format!("${{{name}")]
            .iter()
            .any(|spelled| {
                text.match_indices(spelled.as_str()).any(|(at, _)| {
                    let part = text[..at].rsplit('/').next().unwrap_or_default();
                    part.trim_start_matches(['"', '\'']).starts_with('.')
                })
            })
    };
    let words = parsed.commands.iter().flat_map(|cmd| &cmd.words);
    let files = parsed.input_files.iter().chain(&parsed.output_files);
    words
        .map(|word| word.text.as_str())
        .chain(files.map(String::as_str))
        .any(after_a_dot)
}

/// Whether `word`, which `echo` or `printf` writes into a file, holds plain names only.
fn spells_names(word: &Word) -> bool {
    let plain = |name: &str| {
        !name.starts_with('.')
            && !name.contains("..")
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || "._-+%".contains(c))
    };
    !word.dynamic && word.text.replace("\\n", "\n").split_whitespace().all(plain)
}

/// What the file at `path` holds: nothing where it is not there. `None` where the hook cannot read it.
pub(super) fn text_at(path: &Path) -> Option<Option<String>> {
    match text_of(&in_any_case(path)) {
        Text::There(text) => Some(Some(text)),
        Text::Absent => Some(None),
        Text::Unread => None,
    }
}

/// What a file holds.
enum Text {
    There(String),
    Absent,
    /// It is there, but too large, no text or no file.
    Unread,
}

/// `path`, or the file of that name in other letters where it is not there: one guard reads the line in
/// lowercase, and not every system takes a name in any case.
fn in_any_case(path: &Path) -> PathBuf {
    if crate::localfs::symlink_metadata(path).is_ok() {
        return path.to_path_buf();
    }
    let mut found = PathBuf::new();
    for part in path.components() {
        let next = found.join(part);
        if crate::localfs::symlink_metadata(&next).is_ok() {
            found = next;
            continue;
        }
        let name = part.as_os_str().to_string_lossy();
        let same =
            |entry: &&std::ffi::OsString| entry.to_string_lossy().eq_ignore_ascii_case(&name);
        let listed = crate::localfs::listed(&found);
        match listed
            .as_ref()
            .and_then(|listed| listed.names.iter().find(same))
        {
            Some(entry) => found.push(entry),
            None => return path.to_path_buf(),
        }
    }
    found
}

fn text_of(path: &Path) -> Text {
    if path == Path::new("/dev/null") {
        return Text::There(String::new());
    }
    match crate::localfs::metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Text::Absent,
        Ok(meta) if meta.is_file() => match crate::localfs::text_once(path, MAX_BYTES) {
            Some(text) => Text::There(text.to_string()),
            None => Text::Unread,
        },
        _ => Text::Unread,
    }
}

/// The last part of the path a word spells, its option (`of=x`) and quotes left out.
fn file_name(text: &str) -> &str {
    let text = text.trim_matches(['"', '\'']);
    let text = text.rsplit(['/', '=']).next().unwrap_or(text);
    text.trim_matches(['"', '\''])
}

/// The characters the line gives `IFS`; `None` for a value the hook cannot tell.
fn splits(parsed: &Parsed) -> Option<Vec<char>> {
    let mut out: Vec<char> = Vec::new();
    let words = parsed.steps.iter().flat_map(|step| match step {
        Step::Assign(word) => std::slice::from_ref(word),
        Step::Prefix(words) => &words[..],
        _ => &[],
    });
    // One guard reads the line in lowercase.
    let given = |word: &Word| {
        let (name, value) = word.text.split_once('=')?;
        name.eq_ignore_ascii_case("IFS").then(|| value.to_string())
    };
    for value in words.filter_map(given) {
        let value = value.trim_start_matches('$').trim_matches(['"', '\'']);
        if value.contains(['$', '`']) {
            return None;
        }
        let value = value
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\0", "\0");
        out.extend(value.chars().filter(|c| !c.is_whitespace() && *c != '\0'));
    }
    Some(out)
}

fn resolved(paths: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    paths
        .map(|path| crate::localfs::resolved_prefix(&path))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the line's first `read` takes, in the project `dir`: `names` for ones below the folder the
    /// line is in, `any` for ones that may be anything.
    fn first(dir: &Path, line: &str) -> String {
        let _project = envread::Project::enter(dir);
        let parsed = shell::parse(line);
        let taken = taken(&parsed, &Retooled::of(&parsed));
        let Some((_, taken)) = taken.into_iter().next() else {
            return "nothing".to_string();
        };
        let kind = if taken.below { "names" } else { "any" };
        format!("{kind} {}", taken.names.join(","))
    }

    #[test]
    fn a_read_takes_names_from_the_file_nearest_to_it() {
        let dir = std::env::temp_dir().join(format!("sas-readfrom-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let files = [
            ("n", "app\nsite\n"),
            ("sub/m", "a b\n\nc\n"),
            ("ssh", "app\n/etc/x\n"),
            ("dot", ".ssh\n"),
            ("up", "../x\n"),
            ("csv", "app,/etc/x\n"),
            ("xs", "x/etc/y\n"),
            ("esc", "\\.ssh\n"),
        ];
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let mut wrong = Vec::new();
        for (line, want) in [
            ("while read -r d; do x \"$d\"; done < n", "names d"),
            ("read -r d < n; cd \"$d\"", "names d"),
            ("mapfile -t A < n; x \"${A[@]}\"", "names A"),
            ("readarray A < n", "names A"),
            ("while IFS= read -r d; do x; done < n", "names d"),
            ("while IFS= read -r -d '' d; do x; done < n", "names d"),
            ("while read -r d <&3; do x; done 3< n", "names d"),
            ("while read -r -u3 d; do x; done 3< n < ssh", "names d"),
            ("while read -r -u 3 d; do x; done 3< ssh < n", "any d"),
            ("while read -r d; do x; done < ssh 3< n", "any d"),
            ("while read -r d < ssh; do x; done < n", "any d"),
            ("while read -r a d; do x; done < sub/m", "names a,d"),
            ("while IFS=, read -r a d; do x; done < csv", "any a,d"),
            ("cat n | while read -r d; do x; done", "names d"),
            (
                "cat n | sort -u | grep -v '^#' | while read -r d; do x; done",
                "names d",
            ),
            ("grep -v '^#' n | while read -r d; do x; done", "names d"),
            ("grep -o 's.*' n | while read -r d; do x; done", "any d"),
            ("sort < n | while read -r d; do x; done", "names d"),
            ("cat n ssh | while read -r d; do x; done", "any d"),
            ("cat n | while read -r d; do x; done < ssh", "any d"),
            ("while read -r d; do x; done < <(cat n)", "names d"),
            ("while read -r d; do x; done < <(find . -type d)", "names d"),
            ("find . -type f | while read -r d; do x; done", "names d"),
            ("curl x.example | while read -r d; do x; done", "any d"),
            ("while read -r d; do x; done <<< /etc/x", "any d"),
            ("while read -r d; do x; done", "any d"),
            ("while read -r d; do x; done < dot", "any d"),
            ("while read -r d; do x; done < up", "any d"),
            ("while read d; do x; done < esc", "any d"),
            ("while read -r -n 3 d; do x; done < n", "nothing"),
            ("cd sub && while read -r d; do x; done < m", "names d"),
            ("cd \"$X\" && while read -r d; do x; done < m", "names d"),
            (
                "cd \"$(cat q)\" && while read -r d; do x; done < m",
                "any d",
            ),
            // One that is not there, and one the line may write.
            ("while read -r d; do x; done < gone", "names d"),
            ("while read -r d; do x; done < SSH", "any d"),
            ("while ifs=x read -r d; do x; done < xs", "any d"),
            ("while read -r -d  d; do x; done < ssh", "nothing"),
            ("make list && while read -r d; do x; done < gone", "any d"),
            ("cp ssh n && while read -r d; do x; done < n", "any d"),
            ("ls > n; while read -r d; do x; done < n", "any d"),
            ("sort -o n ssh; while read -r d; do x; done < n", "any d"),
            ("cp -r sub/. . && while read -r d; do x; done < n", "any d"),
            (
                "while read -r d; do cp -r \"$d\" /tmp/x; done < n",
                "names d",
            ),
            ("ln -s /etc app; while read -r d; do x; done < n", "any d"),
        ] {
            let got = first(&dir, line);
            if got != want {
                wrong.push(format!("{line}: {got}, not {want}"));
            }
        }
        // As the guards ask: a name that says nothing by itself, through a loop over a list too.
        let _project = envread::Project::enter(&dir);
        for (line, name, want) in [
            ("while read -r d; do x; done < n", "$d", true),
            ("while read -r d; do x; done < ssh", "$d", false),
            (
                "mapfile -t A < n; for d in \"${A[@]}\"; do x \"$d\"; done",
                "${A[@]}",
                true,
            ),
            (
                "mapfile -t A < n; for d in \"${A[@]}\"; do x \"$d\"; done",
                "$d",
                true,
            ),
            (
                "mapfile -t A < ssh; for d in \"${A[@]}\"; do x \"$d\"; done",
                "$d",
                false,
            ),
            ("while read -r d; do e=\"$d\"/x; done < n", "$e", true),
            ("while read -r d; do d=~/.ssh; done < n", "$d", false),
            (
                "while read -r d; do x; done < n; read -r d < ssh",
                "$d",
                false,
            ),
        ] {
            let parsed = shell::parse(line);
            let names = crate::gates::unknowns::LineNames::of(&parsed);
            if names.names_nothing(name) != want {
                wrong.push(format!("{line}: {name} is not {want}"));
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }
}

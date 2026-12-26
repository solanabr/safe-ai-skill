//! Scripts a line writes and then runs (`echo 'solana transfer …' > x.sh; bash x.sh`). What it
//! writes counts when the file that runs is the one written, told by its name; a name the line does
//! not show may be any. What a decoder writes to a file counts when that file is named where it runs
//! (`echo … | base64 -d > x.sh; bash x.sh`).

use std::sync::{Arc, OnceLock};

use super::inline::{self, Language};
use super::{
    base_name, is_harmless_target, parse_into, runs_family, variables, Parsed, Redirection, Text,
    Word, FAMILY,
};
use crate::context::{Argv, Network};
use crate::gates::bash::glob_match;
use crate::gates::encoded;

/// A file the line writes with text that runs a value-moving solana-family command, or what a
/// decoder prints, or with shell code the line spells out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// Its base name, lowercased; `None` when the line does not show it.
    name: Option<String>,
    /// A shell runs such a command from it.
    shell: bool,
    /// An interpreter does.
    code: bool,
    /// The scripts that decoders print when it runs, or wrote to it ([`Parsed::decoded`]).
    decoded: Vec<Option<String>>,
    /// The code that writes it, or the makefile that it is: read when it runs.
    source: Option<Arc<Source>>,
    /// The text written to a file the line names, for a shell: a shell that runs the file reads it
    /// ([`read_back`]).
    text: Option<Arc<str>>,
}

impl Script {
    /// Whether it runs a value-moving solana-family command or what a decoder prints: more than
    /// shell code that every gate reads where it runs.
    pub fn is_gated(&self) -> bool {
        self.shell || self.code || !self.decoded.is_empty() || self.source.is_some()
    }

    /// The file's base name, lowercased, where the line shows it.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The text the line writes to it, where it shows the file's name and the file is not code in
    /// another language.
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }
}

/// A text that names a solana-family program.
#[derive(Debug, PartialEq, Eq)]
struct Source {
    text: String,
    /// Of code; a makefile has none.
    language: Option<Language>,
    /// The code spells a value-moving command ([`inline::spells_family`]).
    spells: OnceLock<bool>,
}

/// A file the line runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    by: By,
    /// What holds its name ([`executed`]).
    what: Option<String>,
    /// The targets that `make` is given, the script that `npm run` is.
    targets: Vec<String>,
}

/// What runs a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum By {
    Shell,
    Interpreter,
    /// The file itself (`./x`): its first line or its extension decides.
    Itself,
    /// `make` or `just`, the recipes of its targets.
    Make,
    /// `npm run` and the like, the scripts of a package.
    Package,
}

/// The base names of the files a command writes: its output redirections, `tee`'s operands, `dd`'s
/// `of=` and macOS's `base64 -o`. `None` for a name the line does not show.
pub(super) fn targets(redirections: &[Redirection], words: &[Word]) -> Vec<Option<String>> {
    let mut found: Vec<Option<String>> = redirections
        .iter()
        .filter(|r| r.op.contains('>') && !r.op.ends_with('('))
        .filter_map(|r| r.target.as_ref())
        .filter(|w| !is_harmless_target(&w.text))
        .map(shown_name)
        .collect();
    let at = words
        .iter()
        .take_while(|w| {
            w.text.starts_with('-')
                || w.text.contains('=')
                || matches!(w.text.as_str(), "sudo" | "doas" | "command" | "env")
        })
        .count();
    let Some((program, args)) = words.get(at..).and_then(<[_]>::split_first) else {
        return found;
    };
    match base_name(&program.text).as_str() {
        "tee" => found.extend(
            args.iter()
                .filter(|w| !w.text.starts_with('-') && !is_harmless_target(&w.text))
                .map(shown_name),
        ),
        "dd" => found.extend(args.iter().filter_map(|w| {
            let target = w.text.strip_prefix("of=")?;
            Some(shown_name(&Word {
                text: target.to_string(),
                ..w.clone()
            }))
        })),
        "base64" => found.extend(
            args.iter()
                .zip(args.iter().skip(1))
                .filter(|(option, _)| matches!(option.text.as_str(), "-o" | "--output"))
                .map(|(_, file)| shown_name(file)),
        ),
        _ => {}
    }
    found
}

/// The last part of a path, when no expansion is in it.
fn shown_name(path: &Word) -> Option<String> {
    let name = path.text.rsplit('/').next().unwrap_or(&path.text);
    let hidden = (path.dynamic && name.contains(['$', '`', ')', '}'])) || name.is_empty();
    (!hidden).then(|| name.to_ascii_lowercase())
}

/// Record that the files `targets` get `text`: what it runs when it runs a value-moving
/// solana-family command, and the text itself for a shell that runs a file the line names.
pub(super) fn record(out: &mut Parsed, targets: &[Option<String>], text: &str, depth: usize) {
    if targets.is_empty() {
        return;
    }
    let is_makefile = |name: &&Option<String>| name.as_deref().is_some_and(is_makefile);
    may_hold(out, targets.iter().filter(is_makefile).cloned(), None, text);
    let mut languages = targets.iter().flatten();
    if let Some(language) = languages.find_map(|name| inline::language_of_file(name)) {
        // Code that the line writes names the scripts it writes, too, and may print one.
        named_by_code(out, language, text, &[]);
        may_hold(out, targets.iter().cloned(), Some(language), text);
    }
    let shell = runs_family(text, Text::Script, depth);
    let code = |language| inline::runs_family(language, text);
    let mut decoded = Vec::new();
    if encoded::may_decode(text) {
        let mut script = Parsed::default();
        parse_into(text, depth.saturating_add(1), true, &mut script);
        decoded = script.decoded;
    }
    let first_line = text.lines().next().unwrap_or_default();
    let other_shebang = first_line.starts_with("#!")
        && [
            "python", "node", "ruby", "perl", "php", "deno", "bun", "tsx",
        ]
        .iter()
        .any(|p| first_line.contains(p));
    let written: Option<Arc<str>> = (!text.trim().is_empty()).then(|| Arc::from(text));
    let gated = shell || !decoded.is_empty() || code(Language::Backquotes);
    for name in targets {
        let language = name.as_deref().and_then(inline::language_of_file);
        let for_shell = !other_shebang && language.is_none();
        let script = Script {
            name: name.clone(),
            shell: shell && for_shell,
            code: gated && code(language.unwrap_or(Language::Backquotes)),
            decoded: decoded.iter().filter(|_| for_shell).cloned().collect(),
            source: None,
            text: written.clone().filter(|_| for_shell && name.is_some()),
        };
        if script.is_gated() || script.text.is_some() {
            out.scripts.push(script);
        }
    }
}

/// Read what the line wrote to the file that `what` names, which a shell runs now: the commands in
/// it are the line's own, as if it handed the shell the text. `same_shell` for `source`, whose
/// variables last after it.
pub(super) fn read_back(out: &mut Parsed, what: &str, same_shell: bool, depth: usize) {
    let names: Vec<String> = names(&variables::in_place(out, what)).collect();
    let texts: Vec<Arc<str>> = out
        .scripts
        .iter()
        .filter(|script| script.name.as_ref().is_some_and(|n| names.contains(n)))
        .filter_map(|script| script.text.clone())
        .collect();
    for text in texts {
        out.subshell = same_shell;
        parse_into(&text, depth.saturating_add(1), true, out);
    }
}

/// Record that a decoder writes `text` to the files `targets`.
pub(super) fn decoded(
    out: &mut Parsed,
    targets: &[Option<String>],
    text: &Option<String>,
    depth: usize,
) {
    record(out, targets, text.as_deref().unwrap_or_default(), depth);
    out.scripts.extend(targets.iter().map(|name| Script {
        name: name.clone(),
        shell: false,
        code: false,
        decoded: vec![text.clone()],
        source: None,
        text: None,
    }));
}

/// Record that code which starts no program names files, in its strings or as its `args`: it may write
/// each of them.
pub(super) fn named_by_code(out: &mut Parsed, language: Language, code: &str, args: &[Word]) {
    if inline::may_write(code) {
        let names = inline::file_names(code).into_iter().map(Some);
        let args = args.iter().filter(|w| !w.text.starts_with('-'));
        let args = args.map(shown_name).filter(Option::is_some);
        may_hold(out, names.chain(args), Some(language), code);
    }
}

/// Record that the output of the code in `file` goes to the files `targets`.
pub(super) fn prints_to(out: &mut Parsed, file: &str, targets: &[Option<String>]) {
    let sources = out
        .scripts
        .iter()
        .filter(|script| script.is_spelled_in(file));
    let sources: Vec<_> = sources.filter_map(|script| script.source.clone()).collect();
    for source in sources.iter().filter(|_| !targets.is_empty()) {
        may_hold(out, targets.iter().cloned(), source.language, &source.text);
    }
}

/// Record that the files `names` may hold the makefile `text`, or what the strings of code in `language`
/// spell.
pub(super) fn may_hold(
    out: &mut Parsed,
    names: impl IntoIterator<Item = Option<String>>,
    language: Option<Language>,
    text: &str,
) {
    let mut names = names.into_iter().peekable();
    if names.peek().is_none() {
        return;
    }
    let lower = text.to_ascii_lowercase();
    if !FAMILY.iter().any(|name| lower.contains(name)) {
        return;
    }
    let source = Arc::new(Source {
        text: text.to_string(),
        language,
        spells: OnceLock::new(),
    });
    out.scripts.extend(names.map(|name| Script {
        name,
        shell: true,
        code: false,
        decoded: Vec::new(),
        source: Some(source.clone()),
        text: None,
    }));
}

/// Record that a command copies, moves or links files: a written script keeps what it runs under
/// its new name.
pub(super) fn renamed(out: &mut Parsed, args: &[Word]) {
    let mut operands = args.iter().filter(|w| !w.text.starts_with('-'));
    let Some(to) = operands.next_back() else {
        return;
    };
    let copies: Vec<Script> = operands
        .flat_map(|from| out.scripts.iter().filter(|s| s.is_named_in(&from.text)))
        .map(|script| Script {
            name: shown_name(to),
            ..script.clone()
        })
        .filter(|copy| !to.text.ends_with('/') && !out.scripts.contains(copy))
        .collect();
    out.scripts.extend(copies);
}

/// Record that a file runs: `what` holds its name (a word, or the commands whose output a shell
/// reads), or is `None` when the line does not say.
pub(super) fn executed(out: &mut Parsed, by: By, what: Option<&str>) {
    let what = what.map(|what| variables::in_place(out, what));
    out.runs.push(Run {
        by,
        what,
        targets: Vec::new(),
    });
    ran_since(out, out.runs.len().saturating_sub(1));
}

/// Record that `program` runs, when it is one that runs the recipes or the scripts of the project's own
/// files.
pub(super) fn made(out: &mut Parsed, program: &str, args: &[Word]) {
    let mut files: Vec<String> = match program {
        "make" | "gmake" => ["makefile", "gnumakefile"].map(String::from).to_vec(),
        "just" => ["justfile", ".justfile"].map(String::from).to_vec(),
        "npm" | "pnpm" | "yarn" | "bun" => {
            let mut args = args.iter().map(|w| w.text.as_str());
            let mut args = args.by_ref().filter(|a| !a.starts_with('-'));
            let name = args
                .next()
                .filter(|name| !matches!(*name, "run" | "run-script"));
            if let Some(name) = name.or_else(|| args.next()) {
                let targets = vec![name.to_string()];
                runs_project_file(out, By::Package, "package.json".to_string(), targets);
            }
            return;
        }
        _ => return,
    };
    let mut targets = Vec::new();
    let mut args = args.iter().map(|w| w.text.as_str());
    while let Some(arg) = args.next() {
        match arg {
            "-n" | "--just-print" | "--dry-run" | "--recon" | "-p" | "-q" | "-h" | "--help"
            | "-v" | "--version" => return,
            "-l" | "--list" | "--summary" | "--show" | "--dump" | "--evaluate" | "--fmt"
                if program == "just" =>
            {
                return
            }
            "-f" | "--file" | "--makefile" | "--justfile" => {
                files.extend(args.next().map(str::to_string));
            }
            "-C" | "--directory" | "-I" | "-o" | "-W" => {
                args.next();
            }
            _ if arg.starts_with('-') || arg.contains('=') => {}
            // `-j 4`
            _ if arg.chars().all(|c| c.is_ascii_digit()) => {}
            _ => targets.push(arg.to_string()),
        }
    }
    runs_project_file(out, By::Make, files.join(" "), targets);
}

fn runs_project_file(out: &mut Parsed, by: By, what: String, targets: Vec<String>) {
    out.runs.push(Run {
        by,
        what: Some(what),
        targets,
    });
    ran_since(out, out.runs.len().saturating_sub(1));
}

/// Whether programs run parts of a file with this name: a makefile, a justfile, the scripts of a package.
fn is_makefile(name: &str) -> bool {
    let names = [
        "makefile",
        "gnumakefile",
        "justfile",
        ".justfile",
        "package.json",
    ];
    names.contains(&name) || name.ends_with(".mk")
}

/// The commands of the recipes that `make` runs for `targets`, or for the first target of `text`, one
/// on each line. `text` may be the strings of code ([`inline::joined_strings`]).
fn recipes(text: &str, targets: &[String]) -> String {
    /// Most targets followed.
    const MAX_TARGETS: usize = 256;
    struct Rule<'t> {
        names: Vec<&'t str>,
        needs: Vec<&'t str>,
        commands: Vec<&'t str>,
    }
    let mut rules: Vec<Rule> = Vec::new();
    for line in text.lines() {
        let indented = line.strip_prefix('\t').or_else(|| line.strip_prefix("  "));
        if let Some(command) = indented {
            if let Some(rule) = rules.last_mut() {
                rule.commands.push(command);
            }
            continue;
        }
        let Some((names, rest)) = line.split_once(':').filter(|(_, r)| !r.starts_with('=')) else {
            continue;
        };
        let names = names.rsplit('\x01').next().unwrap_or_default();
        let (needs, command) = match rest.split_once(';') {
            Some((needs, command)) => (needs, vec![command]),
            None => (rest, Vec::new()),
        };
        rules.push(Rule {
            names: names.split_whitespace().collect(),
            needs: needs.split_whitespace().collect(),
            commands: command,
        });
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./%".contains(c);
    let is_first = |rule: &&Rule| {
        (!rule.needs.is_empty() || !rule.commands.is_empty())
            && rule
                .names
                .iter()
                .all(|name| !name.starts_with('.') && name.chars().all(plain))
    };
    let mut wanted: Vec<&str> = targets.iter().map(String::as_str).collect();
    if wanted.is_empty() {
        let first = rules.iter().find(is_first);
        wanted.extend(first.and_then(|rule| rule.names.first()));
    }
    let mut commands = String::new();
    let mut at = 0;
    while let Some(&target) = wanted.get(at).filter(|_| at < MAX_TARGETS) {
        at += 1;
        for rule in rules.iter().filter(|rule| rule.names.contains(&target)) {
            for need in &rule.needs {
                if !wanted.contains(need) {
                    wanted.push(need);
                }
            }
            for command in rule.commands.iter().flat_map(|c| c.split('\x01')) {
                commands.push_str(command.trim_start_matches(['@', '-', '+', ' ', '\t']));
                commands.push('\n');
            }
        }
    }
    commands
}

/// Whether the commands of a target run a value-moving command and name mainnet. Without a cluster they are the
/// project's own, as `make deploy` is by itself.
fn moves_on_mainnet(commands: &str) -> bool {
    let named = |words: &[Word]| Argv::from_shell(words).network() == Some(Network::Mainnet);
    let spelled = || {
        let parsed = super::parse(commands);
        parsed.commands.iter().any(|cmd| named(&cmd.words))
    };
    runs_family(commands, Text::Script, 1)
        && (commands.to_ascii_lowercase().contains("mainnet") || spelled())
}

impl Source {
    /// Whether a shell that runs the file runs a value-moving command.
    fn spells(&self) -> bool {
        let spells = |language| inline::spells_family(language, &self.text);
        *self
            .spells
            .get_or_init(|| self.language.is_some_and(spells))
    }

    /// Whether `make` does, for `targets`.
    fn makes(&self, targets: &[String]) -> bool {
        let commands = match self.language {
            Some(language) => recipes(&inline::joined_strings(language, &self.text), targets),
            None => recipes(&self.text, targets),
        };
        moves_on_mainnet(&commands)
    }

    /// Whether the script `name` of a package does: the string after that name (`"pay": "solana …"`,
    /// `scripts["pay"] = "…"`).
    fn runs_script(&self, name: &str) -> bool {
        let command = |quote: char| {
            let spelled = format!("{quote}{name}{quote}");
            let after = self.text.match_indices(&spelled);
            let mut after = after.map(|(at, _)| &self.text[at + spelled.len()..]);
            after.any(|rest| {
                let line = rest.split("\\n").next().unwrap_or_default();
                let line = line.lines().next().unwrap_or_default();
                let Some(open) = line.find(['"', '\'', '`']) else {
                    return false;
                };
                let quote = line[open..].chars().next().unwrap_or_default();
                let command = line[open + 1..].split(quote).next().unwrap_or_default();
                moves_on_mainnet(command)
            })
        };
        command('"') || command('\'')
    }
}

/// Look again at the files that ran since the line's first `before`: a here-document's body comes
/// after the line that writes it to a file and runs that (`cat > x.sh <<EOF && bash x.sh`).
pub(super) fn ran_since(out: &mut Parsed, before: usize) {
    for run in out.runs.get(before..).unwrap_or_default() {
        out.write_then_run = out.write_then_run || run.runs_one_of(&out.scripts);
        let what = run.what.as_deref().unwrap_or_default();
        let decoded = out.scripts.iter().filter(|s| !s.decoded.is_empty());
        for script in decoded.filter(|s| s.is_spelled_in(what)) {
            out.decoded.extend(script.decoded.iter().cloned());
        }
    }
}

/// Programs that get a file by name and don't run it.
const ONLY_READ: &[&str] = &[
    "[",
    "[[",
    "awk",
    "bat",
    "black",
    "cat",
    "chmod",
    "cmp",
    "diff",
    "docker",
    "du",
    "echo",
    "eslint",
    "file",
    "gh",
    "git",
    "grep",
    "head",
    "jq",
    "less",
    "ls",
    "markdownlint",
    "md5",
    "mkdir",
    "more",
    "podman",
    "prettier",
    "printf",
    "rg",
    "ruff",
    "rustfmt",
    "sed",
    "sha256sum",
    "shasum",
    "shellcheck",
    "shfmt",
    "stat",
    "tail",
    "tee",
    "test",
    "touch",
    "wc",
    "yq",
];

impl Parsed {
    /// Whether something on the line may run the file `path` that it writes: what runs a file, or any
    /// command but [`ONLY_READ`] that names this one, its folder or a pattern over it.
    pub fn may_run(&self, path: &str) -> bool {
        let Some(name) = shown_name(&Word {
            text: path.to_string(),
            dynamic: path.contains(['$', '`']),
            ..Word::default()
        }) else {
            return true;
        };
        let stem = name.split('.').next().unwrap_or_default().to_string();
        let folder = path
            .rsplit('/')
            .nth(1)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let script = Script {
            name: Some(name.clone()),
            shell: true,
            code: true,
            decoded: Vec::new(),
            source: None,
            text: None,
        };
        let names = |text: &str| {
            let text = text.to_ascii_lowercase();
            let parts = |c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-';
            script.is_named_in(&text)
                || text
                    .split(parts)
                    .any(|p| !p.is_empty() && (p == stem || p == folder))
        };
        let others = self
            .commands
            .iter()
            .filter(|cmd| !ONLY_READ.contains(&cmd.program().as_str()));
        self.runs.iter().any(|run| !run.by.is_project_file())
            || self
                .input_files
                .iter()
                .chain(&self.stdin_code)
                .any(|text| names(text))
            || others
                .flat_map(|cmd| cmd.words.iter())
                .any(|w| names(&w.text))
    }
}

impl Parsed {
    /// What each shell on the line runs, as [`executed`] records it: the name of the file it is
    /// given (`sh x.sh`, `bash < x.sh`), or the text of the commands that write the pipe it reads
    /// (`cat x.sh | sh`), blank for a pipe that only a redirect writes (`<x.sh | sh`).
    pub fn shell_runs(&self) -> impl Iterator<Item = &str> + '_ {
        self.runs
            .iter()
            .filter(|run| run.by == By::Shell)
            .filter_map(|run| run.what.as_deref())
    }

    /// Whether no shell runs a file on the line, and each that runs by itself is one of `files`.
    pub fn runs_only_code(&self, files: &[&str]) -> bool {
        let written = |name: String| files.iter().any(|file| base_name(file) == name);
        self.runs.iter().all(|run| match run.by {
            By::Shell => false,
            By::Interpreter | By::Make | By::Package => true,
            By::Itself => {
                let what = run.what.as_deref().unwrap_or_default();
                names(what).any(written)
            }
        })
    }
}

impl Run {
    fn runs_one_of(&self, scripts: &[Script]) -> bool {
        let words = self
            .what
            .as_ref()
            .map(|what| names(what).collect::<Vec<_>>());
        scripts.iter().any(|script| {
            let runs = match self.by {
                By::Shell => script.shell,
                By::Interpreter => script.code,
                // Code prints its script, when it runs by itself.
                By::Itself => (script.shell && !script.is_code()) || script.code,
                By::Make | By::Package => script.source.is_some(),
            };
            let named = match &words {
                Some(words) => script.is_one_of(words),
                None => script.may_be_any(),
            };
            let source = script.source.as_ref().filter(|_| runs && named);
            runs && named
                && source.is_none_or(|source| match self.by {
                    By::Make => source.makes(&self.targets),
                    By::Package => self.targets.iter().any(|name| source.runs_script(name)),
                    _ => source.spells(),
                })
        })
    }
}

/// The base names of the words of `text`, lowercased.
fn names(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ';' | '&'))
        .filter(|word| !word.is_empty())
        .map(|word| word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase())
}

impl By {
    /// Whether it runs parts of a file that belongs to the project.
    fn is_project_file(self) -> bool {
        matches!(self, By::Make | By::Package)
    }
}

impl Script {
    /// Whether its name says that an interpreter runs it.
    fn is_code(&self) -> bool {
        let name = self.name.as_deref();
        name.is_some_and(|name| inline::language_of_file(name).is_some())
    }

    /// Whether a word of `text` is this file's name.
    fn is_spelled_in(&self, text: &str) -> bool {
        self.name
            .as_ref()
            .is_some_and(|name| names(text).any(|word| word == *name))
    }

    /// Whether a file whose name the line does not show may be this one. Code names documents, too: for
    /// those that it may write, only a shell script's ending says so.
    fn may_be_any(&self) -> bool {
        let is_script = |name: &str| {
            [".sh", ".bash", ".zsh"]
                .iter()
                .any(|end| name.ends_with(end))
        };
        self.source.is_none() || self.name.as_deref().is_none_or(is_script)
    }

    /// Whether a word of `text` may be this file: its name, a pattern that matches it, or a last
    /// path part the line does not show.
    fn is_named_in(&self, text: &str) -> bool {
        self.name.is_none() || self.is_one_of(&names(text).collect::<Vec<_>>())
    }

    /// [`Script::is_named_in`] for the names in it.
    fn is_one_of(&self, words: &[String]) -> bool {
        let Some(name) = &self.name else {
            return true;
        };
        // `node x` runs `x.js`.
        let is_stem = |word: &str| {
            let ending = name.strip_prefix(word).and_then(|e| e.strip_prefix('.'));
            !word.is_empty()
                && ending.is_some_and(|ending| !ending.contains('.'))
                && inline::language_of_file(name).is_some()
        };
        words.iter().any(|word| {
            word == name
                || (word.contains(['$', '`', '{', '}']) && self.may_be_any())
                || (word.contains(['*', '?', '[']) && glob_match(word, name))
                || is_stem(word)
        })
    }
}

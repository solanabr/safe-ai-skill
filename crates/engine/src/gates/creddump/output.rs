//! What a line does with what its inline code prints, and with the files the code writes. Shown, read as text,
//! or said in a message, a path in it is only text. Where a command takes it as a name, a shell runs it, or a
//! file that has it is run or read for names, it is the name of a file or a command itself.

use super::{
    cut_substitutions, publishes, relocation_destinations, sets, split_statements, unopened, Check,
    Seen, Stop, Walk, ENV_RELOCATORS, NAME_FILTERS, RUN_ELSEWHERE, TEXT_READERS,
};
use crate::context::shell::{self, SimpleCommand};
use crate::gates::{envread, secrets, tamper};

/// Programs that take the names of files from their input.
const TAKE_NAMES: &[&str] = &["mapfile", "parallel", "read", "readarray", "xargs"];

/// Commands that print or compare the words they are given, or set variables of the shell to them.
const SAY: &[&str] = &[
    "[", "[[", "case", "declare", "echo", "for", "local", "printf", "readonly", "test", "typeset",
];

/// The variable that stands for what a substitution prints of the output.
const HELD: &str = "SAS_CODE_OUTPUT";

/// Most files and variables that are followed.
const MAX_FOLLOWED: usize = 64;

/// Whether the line does more than show and read what its code `text` prints, or what stands in one of the
/// `files` that the code writes. The code is a word of its command, or with `document` comes from the
/// standard input.
pub(super) fn is_used(command: &str, text: &str, document: bool, files: &[String]) -> bool {
    let check = Output::of(text, document, false, files);
    !matches!(Walk::new(check).find(command), Ok(None))
}

/// [`is_used`] for the script file that the line runs as the word `script`; `None` when no command of the
/// line is seen to run it. A stage may spell the word with a variable the line sets (`$D/x.py`): it is
/// told by the file's name.
pub(super) fn script_is_used(command: &str, script: &str, files: &[String]) -> Option<bool> {
    let mut walk = Walk::new(Output::of(script, false, true, files));
    match walk.find(command) {
        Ok(None) => walk.check.seen.then_some(false),
        _ => Some(true),
    }
}

/// The last part of a path.
fn last(path: &str) -> String {
    let name = path.trim_end_matches('/').rsplit('/').next();
    name.unwrap_or_default().to_string()
}

struct Output<'a> {
    text: &'a str,
    document: bool,
    /// The code is a script file, and `text` the word that names it.
    script: bool,
    /// The names of the files that have the output.
    files: Vec<String>,
    /// The variables that have it.
    variables: Vec<String>,
    /// The code has run.
    seen: bool,
}

impl Check for Output<'_> {
    type Pipe = Option<()>;
    type Found = ();

    fn stage(&mut self, seen: &Seen<'_>, given: &Option<()>) -> Result<Option<()>, Stop<()>> {
        let used = || Err(Stop::Found(()));
        let group = seen.body.is_some();
        let stage = self.with_variable(seen.stage.text);
        let code = !group && self.runs(&stage);
        // The text of a here-document is with the last command of its line.
        let line = match code {
            true => stage.as_str(),
            false => stage.split(self.text.trim()).next().unwrap_or_default(),
        };
        if !group && !code && line.len() < stage.len() && !self.seen {
            return used();
        }
        let (line, scripts) = cut_substitutions(line, true);
        let own = shell::parse(&line);
        self.seen |= code || seen.body.is_some_and(|body| self.carries(body));

        // `cat <(python3 -c …)`, `python3 -c … > >(xargs cat)`
        let into_script = |script: &String| stage.contains(&format!(">({script}"));
        let takes = |script: &String| self.prints(script);
        let first = line.split_whitespace().next().unwrap_or_default();
        if !group
            && (scripts.iter().any(takes)
                || ((code || given.is_some()) && scripts.iter().any(into_script))
                || (code && first == "coproc"))
        {
            return used();
        }

        // `sh <<< "$X"`
        let handed = line
            .split_once("<<<")
            .is_some_and(|(_, text)| self.holds(text));
        let given = given.or(handed.then_some(()));
        let mut inputs = own.input_files.iter().chain(&own.arg_files);
        let reads_file = inputs.any(|file| self.names(file));
        let named = reads_file || own.commands.iter().any(|cmd| self.named_by(cmd));
        let says = own
            .commands
            .iter()
            .any(|cmd| cmd.words.iter().any(|word| self.holds(&word.text)));
        let closes = ["}", ")", "done", "fi", "esac"].contains(&first.trim_end_matches([';', '&']));
        let prints = code || given.is_some() || named || says || ((group || closes) && self.seen);
        if prints || first == "exec" {
            self.write(&own);
        }
        if group {
            return Ok(None);
        }
        if code {
            return Ok(Some(()));
        }
        self.check_variables(&line, &own)?;
        if !self.files.is_empty() {
            self.check_files(&own, named, closes && reads_file)?;
        }
        if given.is_some() && !reads_text(&own) {
            return used();
        }
        Ok(given.or((named || says).then_some(())))
    }
}

impl<'a> Output<'a> {
    fn of(text: &'a str, document: bool, script: bool, files: &[String]) -> Output<'a> {
        let files = files.iter().take(MAX_FOLLOWED);
        Output {
            text,
            document,
            script,
            files: files.map(|file| last(file)).collect(),
            variables: vec![HELD.to_string()],
            seen: false,
        }
    }

    /// Whether `word` is the code, or names the script.
    fn is_code(&self, word: &str) -> bool {
        word == self.text || (self.script && word.contains('/') && last(word) == last(self.text))
    }

    /// `stage` with the variable [`HELD`] for each substitution that prints the output or one of the files.
    fn with_variable(&self, stage: &str) -> String {
        let mut text = stage.to_string();
        for script in cut_substitutions(stage, true).1 {
            if self.prints(&script) {
                for form in [format!("$({script})"), format!("`{script}`")] {
                    text = text.replace(&form, &format!("${HELD}"));
                }
            }
        }
        text
    }

    /// Whether the stage runs the code. A document that another command prints into an interpreter is with
    /// that.
    fn runs(&self, stage: &str) -> bool {
        let first = stage.lines().next().unwrap_or_default();
        let own =
            shell::parse(&cut_substitutions(if self.document { first } else { stage }, true).0);
        if !self.document {
            return own
                .commands
                .iter()
                .any(|cmd| cmd.words.iter().any(|word| self.is_code(&word.text)));
        }
        let interpreter = own
            .commands
            .first()
            .map(|cmd| shell::interpreter_at(&cmd.words));
        interpreter.flatten().is_some()
            && (first.contains("<<") || (!self.seen && stage.contains(self.text.trim())))
    }

    /// Whether a script may print the output, or the text of one of the files.
    fn prints(&self, script: &str) -> bool {
        (self.carries(script) || self.names(script)) && !prints_a_number(script)
    }

    /// Whether a script runs the code.
    fn carries(&self, script: &str) -> bool {
        let parsed = shell::parse(script);
        let mut words = parsed.commands.iter().flat_map(|cmd| &cmd.words);
        words.any(|word| self.is_code(&word.text))
            || parsed.stdin_code.iter().any(|code| code == self.text)
    }

    /// Whether `text` expands a variable that has the output.
    fn holds(&self, text: &str) -> bool {
        let names = secrets::expanded_names(text);
        names
            .iter()
            .any(|name| self.variables.iter().any(|variable| variable == name))
    }

    /// Note the variables a stage gives the output to. Found when a command does more with one than say it.
    fn check_variables(&mut self, line: &str, own: &shell::Parsed) -> Result<(), Stop<()>> {
        for (name, value) in sets(line) {
            if !value.is_some_and(|value| self.holds(&value)) {
                continue;
            }
            // `set -- $X`
            if name == "@" || self.variables.len() > MAX_FOLLOWED {
                return Err(Stop::Found(()));
            }
            self.variables.push(name);
        }
        // `export X`, `declare -n Y=X`, `set -a`
        let shares = |cmd: &SimpleCommand| {
            let words: Vec<&str> = cmd.words.iter().map(|word| word.text.as_str()).collect();
            let option = |letters: &[char]| {
                words.iter().any(|w| {
                    w.strip_prefix('-')
                        .is_some_and(|rest| rest.contains(letters))
                })
            };
            let name = |word: &&str| {
                let name = word.rsplit('=').next().unwrap_or_default();
                self.variables.iter().any(|variable| variable == name) || self.holds(word)
            };
            match cmd.program().as_str() {
                "export" => words.iter().any(name),
                "declare" | "local" | "typeset" => option(&['n', 'x']) && words.iter().any(name),
                "set" => option(&['a']) || words.contains(&"allexport"),
                _ => false,
            }
        };
        let says = |cmd: &SimpleCommand| {
            let words: Vec<&str> = cmd.words.iter().map(|word| word.text.as_str()).collect();
            // `${!Y}`, `${Y:=$X}`
            let moves =
                |word: &&str| word.contains("${!") || (self.holds(word) && word.contains(":="));
            if shares(cmd) || (self.variables.len() > 1 && words.iter().any(moves)) {
                return false;
            }
            let text = unopened(&words);
            let held = |(at, word): (usize, &&str)| self.holds(word) && text.get(at) != Some(&true);
            SAY.contains(&cmd.program().as_str()) || !words.iter().enumerate().any(held)
        };
        // `F=$X sh -c '…'`
        let passed = own.assigned_values.iter().any(|value| self.holds(value));
        let passed = passed
            && own
                .commands
                .iter()
                .any(|cmd| !SAY.contains(&cmd.program().as_str()));
        let mut files = own
            .input_files
            .iter()
            .chain(&own.output_files)
            .chain(&own.arg_files);
        match passed || files.any(|file| self.holds(file)) || !own.commands.iter().all(says) {
            true => Err(Stop::Found(())),
            false => Ok(()),
        }
    }

    /// Whether `text` names one of the files.
    fn names(&self, text: &str) -> bool {
        self.files
            .iter()
            .any(|file| !file.is_empty() && text.contains(file.as_str()))
    }

    fn named_by(&self, cmd: &SimpleCommand) -> bool {
        cmd.words.iter().any(|word| self.names(&word.text))
    }

    /// Note the files that a stage writes the output to.
    fn write(&mut self, own: &shell::Parsed) {
        let tees = own.commands.iter().filter(|cmd| cmd.program() == "tee");
        let given = tees
            .flat_map(|cmd| cmd.words.iter().skip(1))
            .map(|word| &word.text);
        let given = given.filter(|word| !word.starts_with('-'));
        let files = own.output_files.iter().chain(given);
        let files = files
            .filter(|file| !file.starts_with("/dev/"))
            .map(|file| last(file));
        self.files.extend(files.take(MAX_FOLLOWED));
        self.files.dedup();
    }

    /// Found when a stage runs one of the files or takes names from it. `ends` is the end of a compound command
    /// that reads one.
    fn check_files(
        &mut self,
        own: &shell::Parsed,
        named: bool,
        ends: bool,
    ) -> Result<(), Stop<()>> {
        let shell = |cmd: &SimpleCommand| {
            let program = cmd.program();
            secrets::is_shell_program(&program)
                || matches!(program.as_str(), "." | "eval" | "source")
        };
        // `sh "$F"`, `sh *.sh`
        let unknown = |cmd: &SimpleCommand| {
            let mut words = cmd.words.iter().skip(usize::from(shell(cmd)));
            let dynamic = |text: &str| last(text).contains(['$', '*', '?', '[', '`']);
            match shell(cmd) {
                true => words.any(|word| dynamic(&word.text)),
                false => words
                    .next()
                    .is_some_and(|word| word.text.contains('/') && dynamic(&word.text)),
            }
        };
        let runs =
            |cmd: &SimpleCommand| shell(cmd) || RUN_ELSEWHERE.contains(&cmd.program().as_str());
        let takes = |cmd: &SimpleCommand| takes_names(cmd) || lists_files(cmd);
        let used = own
            .commands
            .iter()
            .any(|cmd| unknown(cmd) || (named && (runs(cmd) || takes(cmd))));
        if used || ends || self.files.iter().any(|file| envread::runs_file(own, file)) {
            return Err(Stop::Found(()));
        }
        let renames = |cmd: &&SimpleCommand| {
            ENV_RELOCATORS.contains(&cmd.program().as_str()) && self.named_by(cmd)
        };
        let mut other = Vec::new();
        for cmd in own.commands.iter().filter(renames) {
            let words: Vec<&str> = cmd.words.iter().map(|word| word.text.as_str()).collect();
            let to = relocation_destinations(&words).into_iter();
            other.extend(to.filter_map(|at| words.get(at)).map(|word| last(word)));
        }
        self.files.extend(other);
        Ok(())
    }
}

/// Whether a command opens the files that a list names, or does what a file says: `tar -T list`.
fn lists_files(cmd: &SimpleCommand) -> bool {
    let options: &[&str] = match cmd.program().as_str() {
        "tar" | "bsdtar" | "gtar" => &["-T"],
        "curl" => &["-K", "--config"],
        "wget" => &["-i", "--input-file"],
        "zip" => &["-@"],
        _ => &[],
    };
    let mut words = cmd.words.iter().map(|word| word.text.as_str());
    words.any(|word| {
        word.contains("files-from") || word.contains("files0-from") || options.contains(&word)
    })
}

/// Whether a script is one pipeline that ends in a count or a digest.
fn prints_a_number(script: &str) -> bool {
    let statements = split_statements(script);
    let [stages] = statements.as_slice() else {
        return false;
    };
    let last = stages.last().map(|stage| shell::parse(stage).commands);
    let [cmd] = last.as_deref().unwrap_or_default() else {
        return false;
    };
    let counts = |word: &shell::Word| {
        let letters = word
            .text
            .strip_prefix('-')
            .filter(|rest| !rest.starts_with('-'));
        word.text == "--count" || letters.is_some_and(|letters| letters.contains('c'))
    };
    match cmd.program().as_str() {
        "wc" | "md5" | "md5sum" | "sha256sum" | "shasum" => true,
        "grep" | "egrep" | "fgrep" | "rg" => cmd.words.iter().skip(1).any(counts),
        _ => false,
    }
}

/// Whether a command gets names from its input; what `xargs` runs stands for it.
fn takes_names(cmd: &SimpleCommand) -> bool {
    TAKE_NAMES.contains(&cmd.program().as_str())
        || cmd.words.iter().any(|word| word.text == "$XARGS")
}

/// Whether a command publishes or commits the text it reads: `gh issue comment 3 --body-file -`.
fn takes_message(cmd: &SimpleCommand) -> bool {
    let words: Vec<&str> = cmd.words.iter().map(|word| word.text.as_str()).collect();
    let sub = super::subcommand("git", &words).unwrap_or_default();
    publishes(cmd) || (cmd.program() == "git" && matches!(sub, "commit" | "notes" | "tag"))
}

/// Whether each command of a stage only reads its input as text.
fn reads_text(own: &shell::Parsed) -> bool {
    let reads = |cmd: &SimpleCommand| {
        let program = cmd.program();
        let known = [TEXT_READERS, NAME_FILTERS]
            .iter()
            .any(|list| list.contains(&program.as_str()));
        let words = || cmd.words.iter().skip(1).map(|word| word.text.as_str());
        let from_file =
            matches!(program.as_str(), "awk" | "sed") && words().any(|word| word == "-f");
        let acts = |word: &str| !word.starts_with('-') && tamper::filter_acts(&program, word);
        let filter =
            known && !takes_names(cmd) && !lists_files(cmd) && !from_file && !words().any(acts);
        filter || takes_message(cmd)
    };
    !own.commands.is_empty() && own.commands.iter().all(reads)
}

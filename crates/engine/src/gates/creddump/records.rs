//! What Claude Code keeps of a project's sessions, on its way to the network: the transcripts, the tool
//! output it saves and the memory. The agent may read them ([`secretpath::Projects`]), and they hold
//! what it has seen, the output of failed commands and the values of an env file it opened with Read
//! among it. So they are sent nowhere: as a file a network program opens, through a pipe, a redirect, a
//! substitution, a variable or a copy, or by code. A URL that stands in one may be fetched, and a count
//! or a field of saved output (`jq -r .id`) may go anywhere.

use std::path::{Path, PathBuf};

use super::{
    alternatives, code_paths, code_text, cut_substitutions, expand_vars, fold_lexical, functions,
    is_sink, operands, pieces, publishes, reads_names, relocation_destinations, requote,
    resolve_all, sets, split_statements, substitutions, Check, Cwds, Pipe, Seen, Stop, TooComplex,
    Use, Walk, ENV_RELOCATORS, INLINE_FLAGS, METADATA, PATH_PRINTERS,
};
use crate::context::shell::{self, Expands, SimpleCommand};
use crate::gates::envread::{self, calls};
use crate::gates::secretpath::{self, Projects};
use crate::gates::secrets;

/// Programs that copy between this machine and another, with the place to copy to after the files.
const COPIERS: &[&str] = &["aws", "gcloud", "gsutil", "rclone", "rsync", "s3cmd", "scp"];

/// Programs that send files away and are no network program of the other checks.
const FILE_SENDERS: &[&str] = &[
    "arkb", "azcopy", "b2", "croc", "ipfs", "irys", "lftp", "s5cmd", "wormhole",
];

/// Programs that pack a folder.
const ARCHIVERS: &[&str] = &["7z", "7za", "bsdtar", "cpio", "pax", "tar", "zip"];

/// Programs that print nothing of what they give a variable.
const SETTERS: &[&str] = &[
    "declare",
    "export",
    "local",
    "mapfile",
    "read",
    "readarray",
    "readonly",
    "set",
    "typeset",
];

/// How code spells its standard input, its arguments and its variables.
const INPUTS: &[&str] = &[
    "sys.stdin",
    "process.stdin",
    "/dev/stdin",
    "input()",
    "fileinput",
    "STDIN",
    "$stdin",
    "readFileSync(0",
];
const ARGUMENTS: &[&str] = &["sys.argv", "process.argv", "ARGV"];
const VARIABLES: &[&str] = &["os.environ", "getenv", "process.env", "ENV["];

/// Most substitutions one inside the other that are read for what they print.
const MAX_NESTED: usize = 3;

/// Most words of a line that are looked up as links.
const MAX_LINKS: usize = 512;

/// Whether `path` is in a projects tree, where Claude Code keeps what it has of the sessions.
pub(crate) fn is_record(path: &str, cwd: &Path) -> bool {
    let cwds = [cwd.to_path_buf()];
    let paths = expand_vars(path).into_iter();
    let mut paths = paths.flat_map(|path| resolve_all(&path, &cwds));
    paths.any(|path| in_projects(&path))
}

/// `path` without links, also when only its folder is there, spelled as a command writes it: a copy
/// into a folder not made yet, spelled as written, is compared with it.
fn real(path: &Path) -> PathBuf {
    let folder = path.parent().zip(path.file_name());
    match crate::localfs::canonicalize(path) {
        Ok(real) => written(real),
        Err(_) => folder.map_or_else(
            || path.to_path_buf(),
            |(folder, name)| fold_lexical(folder).join(name),
        ),
    }
}

/// `path` without the verbatim prefix Windows puts on a path it resolves (`\\?\C:\a` is `C:\a`,
/// `\\?\UNC\h\s` is `\\h\s`), as the rest of the tree compares paths
/// ([`crate::localfs::without_verbatim`]).
fn written(path: PathBuf) -> PathBuf {
    let plain = path
        .to_str()
        .map(|text| crate::localfs::without_verbatim(text).into_owned());
    plain.map_or(path, PathBuf::from)
}

fn in_projects(path: &Path) -> bool {
    let homes = secretpath::homes_resolved();
    let kept = |path: &Path| {
        secretpath::projects_place(&path.to_string_lossy(), &homes) != Projects::Outside
    };
    kept(path) || kept(&fold_lexical(path))
}

/// The records that code in another language than the shell names.
pub(crate) fn named_by_code(code: &str, cwd: &Path) -> Vec<String> {
    let parsed = shell::Parsed {
        stdin_code: vec![code.to_string()],
        ..shell::Parsed::default()
    };
    let paths = code_paths(&parsed, cwd).unwrap_or_default().into_iter();
    paths.filter(|path| is_record(path, cwd)).collect()
}

/// The record whose text that code can send to another machine: one it names, or the `file` that a tool
/// gives it as `FILE_CONTENT`.
pub(crate) fn sent_by_code(code: &str, file: Option<&str>, cwd: &Path) -> Option<String> {
    if !reaches_network(code) {
        return None;
    }
    let mut named = named_by_code(code, cwd).into_iter();
    let given = file.filter(|file| code.contains(GIVEN_FILE) && is_record(file, cwd));
    let given = given.filter(|_| calls::sends_text_of(code, GIVEN_FILE));
    named
        .find(|file| calls::sends_text_of(code, file))
        .or_else(|| given.map(str::to_string))
}

/// What context-mode's `ctx_execute_file` calls the text of the file it gives to code.
const GIVEN_FILE: &str = "FILE_CONTENT";

/// The `file` that a tool gives to shell code as `FILE_CONTENT`, when that can send it.
pub(crate) fn sent_by_script(code: &str, file: &str, cwd: &Path) -> Option<String> {
    if !code.contains(GIVEN_FILE) || !is_record(file, cwd) {
        return None;
    }
    let mut check = Records::new(code, cwd);
    let text = Text {
        of: file.to_string(),
        within: false,
    };
    let flow = Flow {
        text: Some(text),
        name: None,
    };
    check.held.push((GIVEN_FILE.to_string(), flow));
    Walk::new(check).find(code).unwrap_or_default()
}

/// Whether code names a network client, or a URL of another machine that any function can open.
fn reaches_network(code: &str) -> bool {
    let url = code.contains("://") && !envread::only_local_urls(&code.to_ascii_lowercase());
    url || envread::code_reaches_network(code)
}

/// The file that the command line sends to another machine, if it can.
pub(super) fn sent(
    command: &str,
    parsed: &shell::Parsed,
    cwd: &Path,
) -> Result<Option<String>, TooComplex> {
    let on_names = |cmd: &SimpleCommand| run_on_names(cmd).iter().any(sends);
    let found = parsed
        .commands
        .iter()
        .any(|cmd| sends(cmd) || on_names(cmd));
    let mut sockets = parsed.output_files.iter();
    let sent = found || sockets.any(|file| envread::is_socket_path(file));
    if !sent && !reaches_network(&code_text(parsed)) || !can_name_record(command, parsed, cwd) {
        return Ok(None);
    }
    Walk::new(Records::new(command, cwd)).find(command)
}

/// Whether the line sends one of the `files` that it writes to another machine, other than in a curl or
/// wget request, which [`secrets::decide`] judges by what it sends.
pub(crate) fn sends_one_of(command: &str, files: &[String], cwd: &Path) -> bool {
    let mut check = Records::new(command, cwd);
    check.requests = false;
    check
        .copies
        .extend(files.iter().map(|file| (file.clone(), file.clone())));
    !matches!(Walk::new(check).find(command), Ok(None))
}

/// Whether a line can name a record: it spells the folder or stands in it, or a word is a link into it.
fn can_name_record(command: &str, parsed: &shell::Parsed, cwd: &Path) -> bool {
    let spelled = ["projects", "CLAUDE_CONFIG_DIR"]
        .iter()
        .any(|word| command.contains(word));
    let words = parsed
        .commands
        .iter()
        .flat_map(|cmd| cmd.words.iter().skip(1));
    let words = words.map(|word| &word.text).chain(&parsed.input_files);
    let mut files = words.filter(|word| !word.contains(char::is_whitespace));
    spelled
        || in_projects(cwd)
        || files.by_ref().take(MAX_LINKS).any(|file| {
            let pieces = pieces(file).into_iter();
            pieces
                .into_iter()
                .any(|piece| is_record(piece.trim_start_matches('@'), cwd))
        })
        || files.next().is_some()
}

/// A stage without the body of a here-document that the shell leaves as it is: `<<'EOF'`.
fn filled_in(stage: &str) -> &str {
    let document = stage
        .split_once("<<")
        .filter(|(_, word)| !word.starts_with('<'));
    let quoted = document.is_some_and(|(_, word)| {
        let word = word.trim_start_matches(['-', ' ']);
        word.starts_with(['\'', '"', '\\'])
    });
    match quoted {
        true => stage.lines().next().unwrap_or_default(),
        false => stage,
    }
}

/// Why a call that sends `file` is denied.
pub(crate) fn reason(file: &str) -> String {
    format!(
        "safe-ai-skill: `{file}` is what Claude Code keeps of this project's sessions (transcripts, saved \
         tool output, memory), and this can send it to another machine. It holds what the agent has seen, \
         secrets included, so sending it is denied at every tier. Write what the other side needs into a \
         file of its own, or ask the user to send it."
    )
}

/// Whether a command can send what it is given to another machine.
fn sends(cmd: &SimpleCommand) -> bool {
    is_sink(cmd) || publishes(cmd) || FILE_SENDERS.contains(&cmd.program().as_str())
}

/// The text of a record, or some of it.
#[derive(Debug, Clone)]
struct Text {
    of: String,
    /// Something else can stand before it (`sed 's|^|https://…?d=|'`), so it is no URL that stands in
    /// the record.
    within: bool,
}

/// What of a record goes through a pipe, or is in a variable.
#[derive(Debug, Clone, Default)]
struct Flow {
    text: Option<Text>,
    /// The record whose name it is.
    name: Option<String>,
}

impl Pipe for Flow {
    fn add(&mut self, other: &Flow) {
        match (&mut self.text, &other.text) {
            (Some(text), Some(other)) => text.within |= other.within,
            (text, other) => text.add(other),
        }
        self.name.add(&other.name);
    }
}

/// A network program in a function of the line: whether it can send the function's arguments and its
/// standard input.
#[derive(Clone)]
struct Sender {
    function: String,
    words: bool,
    input: bool,
}

/// Reads a line stage by stage.
#[derive(Clone)]
struct Records<'a> {
    hook_cwd: &'a Path,
    /// Where the line has been so far.
    cwds: Cwds,
    senders: Vec<Sender>,
    /// The line has opened a socket (`exec 3<>/dev/tcp/…`).
    socket: bool,
    /// What the variables hold of a record.
    held: Vec<(String, Flow)>,
    /// The files that a record was written to, with the record.
    copies: Vec<(String, String)>,
    /// How many substitutions it is in, when it reads what one prints.
    nested: usize,
    /// Whether curl and wget count.
    requests: bool,
}

impl Check for Records<'_> {
    type Pipe = Flow;
    type Found = String;

    fn stage(&mut self, seen: &Seen<'_>, given: &Flow) -> Result<Flow, Stop<String>> {
        let Seen { stage, parsed, .. } = *seen;
        // The commands in its substitutions are read on their own.
        let own = shell::parse(&cut_substitutions(stage.text, true).0);
        for cmd in &own.commands {
            self.cwds.track(cmd, &[]);
        }
        self.socket |= own
            .output_files
            .iter()
            .any(|to| envread::is_socket_path(to));
        let mut files = own.input_files.iter().chain(&own.arg_files);
        let redirected = files.find_map(|file| self.record(file));
        let redirected = redirected.map(|of| Text { of, within: false });
        let input = Flow {
            text: redirected.or_else(|| given.text.clone()),
            name: given.name.clone(),
        };
        let sent = match self.sent_by_code(parsed, &input)? {
            Some(file) => Some(file),
            None => self.sent_by_program(stage.text, parsed, &own, &input),
        };
        if let Some(file) = sent {
            return Err(Stop::Found(file));
        }
        let set = self.set_variables(stage.text, &input);
        let program = own.commands.first().map(SimpleCommand::program);
        if set && program.is_none_or(|p| p.is_empty() || SETTERS.contains(&p.as_str())) {
            return Ok(Flow::default());
        }
        // `done < file`
        let ends =
            ["done", "fi", "esac", "}"].map(|word| stage.text.trim_start().starts_with(word));
        if own.commands.is_empty() && ends.contains(&true) {
            return Ok(Flow::default());
        }
        let printed = self.printed(stage.text, parsed, &own, &input)?;
        if let Some(Text { of, .. }) = &printed.text {
            let to = outputs(&own);
            // `cat file >&3`
            let descriptor = stage.text.split(">&").skip(1).map(str::trim_start);
            let mut other = descriptor.filter(|to| to.starts_with(|c| ('3'..='9').contains(&c)));
            let socket = to.iter().any(|to| envread::is_socket_path(to));
            if socket || (self.socket && other.next().is_some()) {
                return Err(Stop::Found(of.clone()));
            }
            let files = to.into_iter().filter(|to| !to.starts_with("/dev/"));
            self.copies.extend(files.map(|to| (to, of.clone())));
        }
        Ok(printed)
    }
}

impl Records<'_> {
    fn new<'a>(command: &str, cwd: &'a Path) -> Records<'a> {
        let mut senders = Vec::new();
        for (name, body) in functions(&split_statements(command)).1 {
            for stage in body.iter().flatten() {
                let commands = shell::parse(stage).commands.into_iter();
                senders.extend(commands.filter(sends).map(|cmd| Sender {
                    function: name.clone(),
                    words: secrets::expands_parameters(stage),
                    input: secrets::sends_stdin(&cmd).unwrap_or(true),
                }));
            }
        }
        Records {
            hook_cwd: cwd,
            cwds: Cwds::new(cwd),
            senders,
            socket: false,
            held: Vec::new(),
            copies: Vec::new(),
            nested: 0,
            requests: true,
        }
    }

    /// The record a word names, or a copy of one.
    fn record(&self, text: &str) -> Option<String> {
        // `@file`, and httpie's `field@file`
        let files = pieces(text).into_iter().rev().flat_map(|piece| {
            let file = piece.split_once('@').map(|(_, file)| file);
            file.into_iter().chain([piece])
        });
        files.into_iter().find_map(|piece| {
            let expands = Expands {
                splits: true,
                plain_parens: false,
            };
            let paths = alternatives(piece, expands).into_iter();
            let paths: Vec<PathBuf> = paths.flat_map(|path| self.resolved(&path)).collect();
            // `${F}` is `$F`.
            let plain = |text: &str| text.replace("${", "$").replace('}', "");
            let copy = self.copies.iter().rev().find(|(to, _)| {
                let to = (to.as_str(), self.resolved(to));
                plain(to.0) == plain(piece)
                    || to
                        .1
                        .iter()
                        .any(|to| paths.iter().any(|p| p.starts_with(to)))
            });
            if let Some((_, file)) = copy {
                return Some(file.clone());
            }
            // A word is no file of the folder the line is in unless there is one.
            let spelled = piece.starts_with(['/', '~', '$']) || piece.contains(['*', '?']);
            let kept =
                |path: &PathBuf| (spelled || crate::localfs::exists(path)) && in_projects(path);
            paths.iter().any(kept).then(|| piece.to_string())
        })
    }

    /// What the variables in `text` hold of a record.
    fn in_variables(&self, text: &str) -> Flow {
        let names = secrets::expanded_names(text);
        let held = self.held.iter().rev();
        let mut flow = Flow::default();
        for (_, held) in held.filter(|(name, _)| names.contains(&name.as_str())) {
            flow.add(held);
        }
        flow
    }

    /// The record that `text` names, also through a variable.
    fn named(&self, text: &str) -> Option<String> {
        let text = cut_substitutions(text, false).0;
        self.record(&text).or_else(|| self.in_variables(&text).name)
    }

    /// The record that a word of `text` names.
    fn mentioned(&self, text: &str) -> Option<String> {
        let words = text.split(|c: char| c.is_whitespace() || "\"';".contains(c));
        let mut words = words.filter(|word| !word.is_empty());
        words.find_map(|word| self.named(word))
    }

    /// The text that `text` gets from its substitutions and variables.
    fn filled(&self, text: &str) -> Option<Text> {
        let (rest, scripts) = cut_substitutions(text, false);
        let mut scripts = scripts.iter();
        let held = self.in_variables(&rest).text;
        let filled = held.or_else(|| scripts.find_map(|script| self.prints(script).text))?;
        let starts = text.trim_start_matches(['"', ' ']).starts_with(['$', '`']);
        Some(Text {
            within: filled.within || !starts,
            ..filled
        })
    }

    /// What a script prints of a record.
    fn prints(&self, script: &str) -> Flow {
        if self.nested == MAX_NESTED {
            let of = script.split_whitespace().find_map(|word| self.record(word));
            return Flow {
                text: of.map(|of| Text { of, within: true }),
                name: None,
            };
        }
        let check = Records {
            nested: self.nested + 1,
            ..self.clone()
        };
        // What it sends itself is found where it is read on its own.
        let printed = Walk::new(check).script(script, &Flow::default());
        printed.unwrap_or_default()
    }

    /// The record a command opens.
    fn opened(&self, cmd: &SimpleCommand) -> Option<String> {
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        let program = cmd.program();
        // `scp host:file here`
        let there = words.iter().rposition(|word| is_elsewhere(word));
        let to = match COPIERS.contains(&program.as_str()) {
            true => there.map_or_else(Vec::new, |at| (at..words.len()).collect()),
            false if ENV_RELOCATORS.contains(&program.as_str()) => relocation_destinations(&words),
            false => Vec::new(),
        };
        let urls = secrets::request_urls(cmd);
        let files = operands(cmd).into_iter().enumerate().skip(1);
        let files = files.filter(|(at, _)| !to.contains(at) && !signs_in(&words, *at));
        let files = files.flat_map(|(_, files)| files);
        let mut read = files.filter(|f| f.used == Use::Read && !urls.contains(&f.text));
        let folders = [COPIERS, FILE_SENDERS, ARCHIVERS]
            .iter()
            .any(|list| list.contains(&program.as_str()));
        let patterns = program != "ssh";
        read.find_map(|file| {
            let reached = || self.reached(&file.text, folders).filter(|_| patterns);
            self.named(&file.text).or_else(reached)
        })
    }

    /// The copy that the pattern `text` matches, or that is in one of the `folders` it names.
    fn reached(&self, text: &str, folders: bool) -> Option<String> {
        let pattern = text.contains(['*', '?', '[']);
        if self.copies.is_empty() || !(pattern || folders) {
            return None;
        }
        let parts = |path: &Path| -> Vec<String> {
            let parts = path
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned());
            parts.collect()
        };
        let named: Vec<Vec<String>> = self.resolved(text).iter().map(|path| parts(path)).collect();
        let reaches = |to: &PathBuf| {
            let to = parts(to);
            named.iter().any(|named| {
                (named.len() == to.len() || (folders && named.len() < to.len()))
                    && named
                        .iter()
                        .zip(&to)
                        .all(|(named, to)| envread::glob_matches(named, to))
            })
        };
        let mut copies = self.copies.iter().rev();
        let copy = copies.find(|(to, _)| self.resolved(to).iter().any(reaches));
        copy.map(|(_, file)| file.clone())
    }

    /// Where `path` can lead, as it is spelled and without links.
    fn resolved(&self, path: &str) -> Vec<PathBuf> {
        let paths = expand_vars(path).into_iter();
        let paths = paths.flat_map(|path| resolve_all(&path, &self.cwds));
        paths.flat_map(|path| [real(&path), path]).collect()
    }

    /// The record that a program like `ls` names: one it is given, or the folder of it.
    fn listed(&self, cmd: &SimpleCommand) -> Option<String> {
        if !PATH_PRINTERS.contains(&cmd.program().as_str()) {
            return None;
        }
        let words = cmd.words.iter().skip(1).map(|word| word.text.as_str());
        let words: Vec<&str> = words.filter(|word| !word.starts_with('-')).collect();
        if words.is_empty() {
            let here = self.cwds.iter().find(|cwd| in_projects(cwd));
            return here.map(|cwd| cwd.display().to_string());
        }
        let prints = matches!(cmd.program().as_str(), "echo" | "printf");
        words.into_iter().find_map(|word| match prints {
            true => self.mentioned(word),
            false => self.named(word),
        })
    }

    /// Note what a stage gives its variables; whether it sets any.
    fn set_variables(&mut self, stage: &str, input: &Flow) -> bool {
        let set = sets(stage);
        for (name, text) in &set {
            let flow = match text {
                Some(text) => {
                    let (rest, scripts) = cut_substitutions(text, false);
                    let words = rest.split_whitespace();
                    let mut words = words.map(|word| word.trim_matches(['"', '\'']));
                    let listed = || scripts.iter().find_map(|script| self.prints(script).name);
                    Flow {
                        text: self.filled(text),
                        name: words.find_map(|word| self.named(word)).or_else(listed),
                    }
                }
                None => input.clone(),
            };
            self.held.retain(|(held, _)| held != name);
            if flow.text.is_some() || flow.name.is_some() {
                self.held.push((name.clone(), flow));
            }
        }
        !set.is_empty()
    }

    /// What a stage prints.
    fn printed(
        &self,
        text: &str,
        parsed: &shell::Parsed,
        own: &shell::Parsed,
        input: &Flow,
    ) -> Result<Flow, TooComplex> {
        let code = code_text(parsed);
        let inline = |cmd: &SimpleCommand| {
            let given = cmd
                .words
                .iter()
                .any(|word| INLINE_FLAGS.contains(&&*word.text));
            shell::interpreter_at(&cmd.words).is_some() && (given || !parsed.stdin_code.is_empty())
        };
        if own.commands.iter().any(inline) {
            let paths = code_paths(parsed, self.hook_cwd)?.into_iter();
            let mut paths = paths.filter(|path| self.record(path).is_some());
            let reads = |way: &&&str| code.contains(**way);
            let given = INPUTS.iter().filter(reads);
            let given = given
                .into_iter()
                .any(|way| calls::prints_text_of(&code, way));
            let text = paths.find(|path| calls::prints_text_of(&code, path));
            let text = text.map(|of| Text { of, within: false });
            let text = text.or_else(|| input.text.clone().filter(|_| given));
            return Ok(Flow {
                text: text.map(|text| Text {
                    within: text.within || code.contains("://"),
                    ..text
                }),
                name: None,
            });
        }
        let run: Vec<SimpleCommand> = own.commands.iter().flat_map(run_on_names).collect();
        let reads = |cmd: &SimpleCommand| !METADATA.contains(&cmd.program().as_str());
        let mut readers = own.commands.iter().filter(|cmd| reads(cmd));
        let listed = own.commands.iter().find_map(|cmd| self.listed(cmd));
        let name = listed.or_else(|| input.name.clone());
        let opens = reads_names(own) || run.iter().any(reads);
        let opened = readers.find_map(|cmd| self.opened(cmd).filter(|_| run.is_empty()));
        let whole = |of| Text { of, within: false };
        let shown = opened
            .map(whole)
            .or_else(|| input.text.clone())
            .or_else(|| name.clone().filter(|_| opens).map(whole))
            .or_else(|| self.filled(filled_in(text)));
        let name = name.filter(|_| !opens);
        let last = own.commands.last();
        let kept = last.map(|cmd| keeps(cmd, shown.as_ref().map(|text| text.of.as_str())));
        let searches = last.is_some_and(|cmd| cmd.program().ends_with("grep"));
        // `jq '.url + $t'`
        let joins = last.and_then(secrets::jq_program);
        let joins = joins.is_some_and(|program| program.contains(['+', '$', '\\']));
        Ok(match kept.unwrap_or(Kept::Text) {
            Kept::Text => Flow {
                text: shown.map(|shown| Text {
                    within: shown.within || joins || (!searches && text.contains("://")),
                    ..shown
                }),
                name,
            },
            Kept::Names => Flow {
                text: None,
                name: shown.map(|text| text.of).or(name),
            },
            Kept::Nothing => Flow::default(),
        })
    }

    /// The record that a network program of a stage sends.
    fn sent_by_program(
        &self,
        stage: &str,
        parsed: &shell::Parsed,
        own: &shell::Parsed,
        input: &Flow,
    ) -> Option<String> {
        let sends = |cmd: &SimpleCommand| {
            sends(cmd) && (self.requests || !matches!(cmd.program().as_str(), "curl" | "wget"))
        };
        let sinks = parsed.commands.iter().filter(|cmd| sends(cmd));
        let mut words = sinks.filter_map(|cmd| self.opened(cmd).or_else(|| self.expanded(cmd)));
        if let Some(file) = words.next() {
            return Some(file);
        }
        let text = input.text.as_ref().map(|text| &text.of);
        // `<<< "$T"`, `<<EOF`
        let here = filled_in(stage)
            .split_once("<<")
            .map_or("", |(_, text)| text);
        own.commands.iter().find_map(|cmd| {
            let run = run_on_names(cmd);
            if run.iter().any(|cmd| sends(cmd) && opens(cmd, "{}")) {
                return self.listed(cmd).or_else(|| input.name.clone());
            }
            let program = cmd.program();
            let called = self
                .senders
                .iter()
                .filter(|sender| sender.function == program);
            let called: Vec<&Sender> = called.collect();
            if called.iter().any(|sender| sender.input) && !own.input_files.is_empty() {
                return text.cloned();
            }
            if called.iter().any(|sender| sender.words) {
                let given = parsed.commands.iter().filter(|c| c.program() == program);
                let mut words = given.flat_map(|cmd| cmd.words.iter().skip(1));
                return words.find_map(|word| {
                    let filled = || self.filled(&word.text).map(|text| text.of);
                    self.named(&word.text).or_else(filled)
                });
            }
            if !sends(cmd) {
                return None;
            }
            if secrets::from_xargs(cmd) {
                let argument = secrets::xargs_argument(stage);
                let within = input.text.as_ref().is_some_and(|text| text.within);
                let text = text.filter(|_| within || fills(cmd, &argument));
                let name = input.name.as_ref().filter(|_| opens(cmd, &argument));
                return text.or(name).cloned();
            }
            // They are told what to send: `sftp host <<< "put file"`, `lftp -e "put file" host`.
            if matches!(program.as_str(), "ftp" | "lftp" | "sftp") {
                let words = cmd.words.iter().skip(1).map(|word| word.text.as_str());
                let told = words.chain([here]).find_map(|word| self.mentioned(word));
                return told.or_else(|| input.name.clone()).or(text.cloned());
            }
            let reads = secrets::sends_stdin(cmd).unwrap_or(true);
            let here = || self.filled(here).map(|text| text.of);
            text.cloned().or_else(here).filter(|_| reads)
        })
    }

    /// The record whose text a network program gets in its words, other than as the URL it fetches.
    fn expanded(&self, cmd: &SimpleCommand) -> Option<String> {
        let urls = secrets::request_urls(cmd);
        let mut words = cmd.words.iter().skip(1).filter(|word| word.dynamic);
        words.find_map(|word| {
            let text = self.filled(&word.text)?;
            let after = after_expansion(&word.text);
            let url = urls.contains(&word.text) && !text.within && self.filled(after).is_none();
            (!url).then_some(text.of)
        })
    }

    /// The record whose text inline code can send: one it names, or is given by name or as its input.
    fn sent_by_code(
        &self,
        parsed: &shell::Parsed,
        input: &Flow,
    ) -> Result<Option<String>, TooComplex> {
        let code = code_text(parsed);
        if !reaches_network(&code) {
            return Ok(None);
        }
        let named = code_paths(parsed, self.hook_cwd)?
            .into_iter()
            .find(|path| self.record(path).is_some() && calls::sends_text_of(&code, path));
        let through = |ways: &[&str]| {
            let ways = ways.iter().filter(|way| code.contains(**way));
            ways.into_iter().any(|way| calls::sends_text_of(&code, way))
        };
        let commands = parsed.commands.iter();
        let mut run = commands.filter(|cmd| shell::interpreter_at(&cmd.words).is_some());
        let mut variables = parsed.assigned_values.iter();
        Ok(named
            .or_else(|| {
                input
                    .text
                    .clone()
                    .filter(|_| through(INPUTS))
                    .map(|text| text.of)
            })
            .or_else(|| {
                run.find_map(|cmd| self.opened(cmd))
                    .filter(|_| through(ARGUMENTS))
            })
            .or_else(|| {
                variables
                    .find_map(|v| self.record(v))
                    .filter(|_| through(VARIABLES))
            }))
    }
}

/// Whether the word at `at` of a network program is the key or the configuration that it signs in with
/// (`ssh -i key`, `--key-file=key`), which it does not send.
fn signs_in(words: &[&str], at: usize) -> bool {
    const OPTIONS: &[&str] = &[
        "-cert",
        "-key",
        "--cert",
        "--certificate",
        "--identity",
        "--key",
        "--key-file",
        "--kubeconfig",
        "--private-key",
        "--token-file",
    ];
    let program = words
        .first()
        .map(|word| shell::base_name(word))
        .unwrap_or_default();
    let signs = |option: &str| match option {
        "-F" | "-i" => matches!(program.as_str(), "ssh" | "scp" | "sftp"),
        _ => OPTIONS.contains(&option) || secrets::takes_remote_shell(&program, option),
    };
    let own = words.get(at).and_then(|word| word.split_once('='));
    at.checked_sub(1).is_some_and(|before| signs(words[before]))
        || own.is_some_and(|(name, _)| signs(name))
}

/// Whether a word of a copier names a place on another machine: `s3://bucket/x`, `host:dir`.
fn is_elsewhere(word: &str) -> bool {
    let host = word.split_once(':').map(|(host, _)| host);
    !word.starts_with('-') && host.is_some_and(|host| host.len() > 1 && !host.contains('/'))
}

/// The commands that `find`, `fd` and `parallel` run on the names they have.
fn run_on_names(cmd: &SimpleCommand) -> Vec<SimpleCommand> {
    const RUNS: &[&str] = &[
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-x",
        "-X",
        "--exec",
        "--exec-batch",
    ];
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let at = match cmd.program().as_str() {
        "find" | "fd" | "fdfind" => words.iter().position(|word| RUNS.contains(word)),
        "parallel" => words.iter().skip(1).position(|word| !word.starts_with('-')),
        _ => None,
    };
    let run = at.and_then(|at| words.get(at + 1..));
    run.map_or_else(Vec::new, |run| shell::parse(&requote(run)).commands)
}

/// Whether a network program gets `argument` in its words, other than as the URL it fetches.
fn fills(cmd: &SimpleCommand, argument: &str) -> bool {
    let urls = secrets::request_urls(cmd);
    let mut words = cmd.words.iter().skip(1).map(|word| &word.text);
    words.any(|word| match word.strip_prefix(argument) {
        Some(rest) if urls.contains(word) => rest.contains(argument),
        _ => word.contains(argument),
    })
}

/// Whether a command opens the file that `argument` stands for.
fn opens(cmd: &SimpleCommand, argument: &str) -> bool {
    let urls = secrets::request_urls(cmd);
    let files = operands(cmd).into_iter().skip(1).flatten();
    let mut read = files.filter(|file| file.used == Use::Read && !urls.contains(&file.text));
    read.any(|file| file.text.contains(argument))
}

/// What follows the expansion that a URL starts with.
fn after_expansion(url: &str) -> &str {
    let name = |c: char| c.is_alphanumeric() || c == '_';
    let end = match url.strip_prefix(['$', '`']) {
        Some(rest) if url.starts_with('`') => rest.find('`').map(|at| at + 2),
        Some(rest) if rest.starts_with('(') => substitutions(url).first().map(|s| s.len() + 3),
        Some(rest) if rest.starts_with('{') => rest.find('}').map(|at| at + 2),
        Some(rest) => Some(url.len() - rest.trim_start_matches(name).len()),
        None => None,
    };
    url.get(end.unwrap_or(0)..).unwrap_or_default()
}

/// The files a stage writes what it reads to: its redirects, those of `tee`, and where a copy or an
/// archive goes.
fn outputs(parsed: &shell::Parsed) -> Vec<String> {
    let mut out = parsed.output_files.clone();
    for cmd in &parsed.commands {
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        let program = cmd.program();
        if program == "tee" {
            let files = words.iter().skip(1).filter(|w| !w.starts_with('-'));
            out.extend(files.map(|w| w.to_string()));
        } else if ENV_RELOCATORS.contains(&program.as_str()) {
            let to = relocation_destinations(&words).into_iter();
            out.extend(to.filter_map(|at| words.get(at)).map(|w| w.to_string()));
        } else {
            out.extend(secrets::packed_into(&words));
        }
    }
    out
}

/// What a command prints of the text it reads.
enum Kept {
    Text,
    /// The names of the files it is in.
    Names,
    /// A count, a digest, a URL or a field.
    Nothing,
}

/// What `cmd` prints of the text of `record`.
fn keeps(cmd: &SimpleCommand, record: Option<&str>) -> Kept {
    let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    // `-c`, also in `-rc`
    let has = |letters: &[char], names: &[&str]| {
        let mut words = words.iter();
        words.any(|word| match word.strip_prefix('-') {
            Some(long) if long.starts_with('-') => names.contains(&&long[1..]),
            Some(cluster) => cluster.contains(letters),
            None => false,
        })
    };
    // A transcript has what was said in its fields.
    let saved = record.is_none_or(|file| !file.contains(".jsonl"));
    match cmd.program().as_str() {
        "wc" | "md5" | "md5sum" | "shasum" | "sha1sum" | "sha256sum" | "cksum" | "b2sum" => {
            Kept::Nothing
        }
        "grep" | "egrep" | "fgrep" | "rg" => {
            // `grep -o 'https://[^"]*'`
            let url = |w: &&str| w.trim_start_matches(['(', '"']).starts_with("http");
            if has(&['c', 'q'], &["count", "quiet"]) {
                Kept::Nothing
            } else if has(&['l'], &["files-with-matches", "files-without-match"]) {
                Kept::Names
            } else if saved && has(&['o'], &["only-matching"]) && words.iter().any(url) {
                Kept::Nothing
            } else {
                Kept::Text
            }
        }
        "jq" if saved && secrets::jq_program(cmd).is_some_and(prints_fields) => Kept::Nothing,
        _ => Kept::Text,
    }
}

/// Whether a `jq` program prints only fields by their names, and none that is a text or a secret:
/// `.url`, `.items[] | "\(.id) \(.name)"`, or how many there are.
fn prints_fields(program: &str) -> bool {
    let stages: Vec<&str> = program.split('|').map(str::trim).collect();
    let last = stages.iter().rev().find(|stage| !stage.starts_with('@'));
    let last = last.copied().unwrap_or_default();
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '?');
    let words = last
        .split(|c: char| !part(c))
        .filter(|word| !word.is_empty());
    let fields: Vec<&str> = words
        .filter_map(|word| {
            let word = word.trim_end_matches(['[', ']', '?']);
            word.contains('.')
                .then(|| word.rsplit(['.', '[', ']']).next().unwrap_or_default())
        })
        .collect();
    last == "length"
        || !fields.is_empty()
            && !program.contains('$')
            && fields
                .iter()
                .all(|field| !field.is_empty() && !calls::is_text_or_secret(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy's place and a read's are compared as written: what Windows resolves loses its verbatim
    /// prefix, so it meets the same place written plainly, as a copy into a folder not made yet is.
    #[test]
    fn a_resolved_path_compares_with_the_one_written() {
        let same = |resolved: &str, plain: &str| {
            let resolved = written(PathBuf::from(resolved));
            resolved == Path::new(plain) && Path::new(plain).join("new").starts_with(&resolved)
        };
        assert!(same("/a/b", "/a/b"));
        #[cfg(windows)]
        {
            assert!(same(r"\\?\C:\a\b", r"C:\a\b"));
            assert!(same(r"\\?\UNC\h\s\b", r"\\h\s\b"));
            assert!(!same(r"\\?\C:\a\b", r"D:\a\b"));
        }
        #[cfg(not(windows))]
        assert!(same("//?/a", "//?/a"));
    }
}

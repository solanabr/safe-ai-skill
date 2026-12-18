//! What sftp, ftp and lftp are told to upload. They take their commands as text: on standard input
//! (`sftp host <<< 'put f'`, `echo 'put f' | sftp host`, `sftp -b - host`), from a batch file
//! (`sftp -b f host`), and lftp also in `-e` or `-c`. The text is followed as a [`Walk`] follows a
//! pipe: through groups and compound commands, `tee` and `cat`, a variable the line gives plain
//! text, and a file the line writes it to.

use std::path::{Path, PathBuf};

use super::{env_word_hit, shell, Check, Pipe, Seen, Spelled, Stop, TooComplex, Walk};
use crate::gates::secretpath;
use crate::policy::Policy;

/// Programs that take their commands as text.
const TOLD: &[&str] = &["sftp", "ftp", "lftp"];

/// The commands of sftp, ftp and lftp that upload a local file: `put`, `mput`, `reput`, and ftp's
/// `send` and `append`.
const UPLOADS: &[&str] = &["put", "mput", "reput", "send", "append"];

/// Programs that print their words.
const PRINTERS: &[&str] = &["echo", "printf", "print"];

/// The texts printed into a pipe or written to a file.
#[derive(Debug, Clone, Default)]
struct Texts(Vec<String>);

impl Pipe for Texts {
    fn add(&mut self, other: &Self) {
        self.0.extend(other.0.iter().cloned());
    }
}

/// The env file, key or credential store that an upload told to sftp, ftp or lftp ([`UPLOADS`])
/// sends, if one does: what `scp` of it is denied for (`~/.ssh/id_ed25519`, the Solana wallet). A
/// command may take sftp's batch prefix (`-put`, `@put`) and follow lftp's `&&` or `||`.
pub(super) fn told_upload(
    command: &str,
    cwd: &Path,
    policy: &Policy,
) -> Result<Option<String>, TooComplex> {
    if !shell::either_spelling(command, |text| {
        TOLD.iter().any(|program| text.contains(program))
    }) {
        return Ok(None);
    }
    let mut walk = Walk::new(Told {
        policy,
        cwds: [cwd.to_path_buf()],
        homes: secretpath::homes_resolved(),
        literals: shell::same_line_assignments(command),
        written: Vec::new(),
    });
    walk.find(command)
}

struct Told<'a> {
    policy: &'a Policy,
    cwds: [PathBuf; 1],
    homes: Vec<String>,
    /// The variables the line gives plain text ([`shell::same_line_assignments`]).
    literals: Vec<(String, String)>,
    /// The files the line writes, with what it writes to them.
    written: Vec<(String, Texts)>,
}

impl Check for Told<'_> {
    type Pipe = Texts;
    type Found = String;

    fn stage(&mut self, seen: &Seen<'_>, given: &Texts) -> Result<Texts, Stop<String>> {
        let Seen { stage, parsed, .. } = *seen;
        // What a group runs is read next, with what it is given.
        let Some(cmd) = parsed.commands.first().filter(|_| seen.body.is_none()) else {
            return Ok(Texts::default());
        };
        let program = cmd.program();
        let words: Vec<String> = cmd
            .words
            .iter()
            .skip(1)
            .map(|w| self.text(&w.text))
            .collect();
        let printed = match program.as_str() {
            p if PRINTERS.contains(&p) => {
                let words = words
                    .iter()
                    .skip_while(|w| matches!(w.as_str(), "-n" | "-e" | "-E"));
                let text = words.cloned().collect::<Vec<_>>().join(" ");
                Texts(vec![text.replace("\\n", "\n")])
            }
            "tee" => {
                for file in words.iter().filter(|w| !w.starts_with('-')) {
                    self.written.push((file.clone(), given.clone()));
                }
                given.clone()
            }
            "cat" => {
                let files: Vec<&String> = words.iter().filter(|w| !w.starts_with('-')).collect();
                let mut printed = self.read(files.iter().map(|f| f.as_str()));
                if files.is_empty() || words.iter().any(|w| w == "-") {
                    printed.add(given);
                }
                printed.add(&here_text(stage.text));
                printed
            }
            p if TOLD.contains(&p) => {
                let mut told = given.clone();
                told.add(&here_text(stage.text));
                told.add(&self.read(parsed.input_files.iter().map(String::as_str)));
                let options = words.windows(2);
                for pair in options {
                    match (p, pair[0].as_str()) {
                        ("lftp", "-e" | "-c") => told.0.push(pair[1].clone()),
                        ("sftp", "-b") if pair[1] != "-" => {
                            told.add(&self.read([pair[1].as_str()].into_iter()))
                        }
                        _ => {}
                    }
                }
                if let Some(file) = told.0.iter().find_map(|text| self.uploads(text)) {
                    return Err(Stop::Found(file));
                }
                Texts::default()
            }
            _ => Texts::default(),
        };
        if parsed.output_files.is_empty() {
            return Ok(printed);
        }
        for file in &parsed.output_files {
            self.written.push((file.clone(), printed.clone()));
        }
        Ok(Texts::default())
    }
}

impl Told<'_> {
    /// A word with the plain text the line gives its variables (`"$c"`).
    fn text(&self, word: &str) -> String {
        let mut text = word.to_string();
        for (name, value) in &self.literals {
            text = text
                .replace(&format!("${{{name}}}"), value)
                .replace(&format!("${name}"), value);
        }
        text
    }

    /// What the line wrote to these files.
    fn read<'f>(&self, files: impl Iterator<Item = &'f str>) -> Texts {
        let mut texts = Texts::default();
        for file in files {
            let name = file.trim_start_matches("./");
            let written = self
                .written
                .iter()
                .filter(|(w, _)| w.trim_start_matches("./") == name);
            for (_, text) in written {
                texts.add(text);
            }
        }
        texts
    }

    /// The env file, key or credential store that a command in `text` uploads ([`UPLOADS`]).
    fn uploads(&self, text: &str) -> Option<String> {
        let text = text.replace("&&", ";").replace("||", ";");
        let mut lines = text.split(['\n', ';']);
        lines.find_map(|line| {
            let mut words = line.split_whitespace().map(|w| w.trim_matches(['\'', '"']));
            let verb = words.next()?.trim_start_matches(['-', '@']);
            if !UPLOADS.contains(&verb.to_ascii_lowercase().as_str()) {
                return None;
            }
            let mut files = words.filter(|w| !w.starts_with('-'));
            files.find_map(|file| {
                env_word_hit(file, Spelled::Path, &self.cwds, &self.homes, self.policy)
                    .or_else(|| self.key(file))
            })
        })
    }

    /// `file`, when it is a key or a credential store ([`names_key`]).
    fn key(&self, file: &str) -> Option<String> {
        names_key(file).then(|| file.to_string())
    }
}

/// Whether `file`, an upload [`told_upload`] found, is a key or a credential store that no grant or
/// setting opens ([`secretpath::Class::HardDeny`]), and so no env file.
pub(super) fn names_key(file: &str) -> bool {
    let class = secretpath::classify_in_command(file, &secretpath::homes_resolved());
    matches!(class, secretpath::Class::HardDeny(_))
}

/// The deny for an upload of `file`, a key or a credential store, told to sftp, ftp or lftp.
pub(super) fn key_reason(file: &str) -> String {
    format!(
        "safe-ai-skill: this tells sftp, ftp or lftp to upload `{file}`, a key or credential store; \
         sending it off the machine is denied at every tier, as `scp` of it is. Upload a public key \
         or another file, or ask the user to run it."
    )
}

/// The text of a here-string or a here-document in `stage`.
fn here_text(stage: &str) -> Texts {
    match stage.split_once("<<") {
        Some((_, here)) => Texts(vec![here.trim_start_matches(['<', '-']).to_string()]),
        None => Texts::default(),
    }
}

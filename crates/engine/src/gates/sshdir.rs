//! Writes to `~/.ssh`: denied at every tier, Off included, except to `known_hosts`.
//!
//! | File | Why |
//! |---|---|
//! | `authorized_keys`, `authorized_keys2` | one appended line grants whoever holds the key a login |
//! | `rc`, `environment` | run code, or set the environment, at every SSH login |
//! | `config` | `ProxyCommand`, `LocalCommand`, `Match exec`, `KnownHostsCommand` and the key provider settings run programs at the next `ssh`, and every SSH `git push`/`pull` runs `ssh` |
//! | keys, `*.pub` and every other file | overwriting a key destroys an identity; a planted `.pub` is what `ssh-copy-id` installs on servers |
//!
//! `known_hosts` stays open: `ssh-keyscan host >> ~/.ssh/known_hosts` is a routine setup step.
//! Reads are not this module's: `config`, `known_hosts` and `*.pub` stay readable.
//!
//! A path is in `~/.ssh` when it sits in the `.ssh` directory of a home: `$HOME` (as given and
//! resolved) or, by convention, `/home/<u>`, `/Users/<u>`, `/root` or `/var/root`; a `.ssh`
//! directory anywhere else (a project's deploy templates) is not. Names are compared without case.
//!
//! [`decide_file`] judges Write, Edit, MultiEdit and NotebookEdit (and so Codex `apply_patch`
//! and opencode's write tools), on the path as given and its symlink-resolved form.
//! [`decide_bash`] judges where a Bash command writes, by position from the shell parser: a
//! redirect or here-document onto the file, `tee`, the destination of `cp`, `mv`, `install`,
//! `ln`, `rsync`, `ditto` and `scp` (a directory destination takes the source's name), `mv`'s
//! source, `dd of=`, `truncate`, `rm`, `unlink`, `shred`, an in-place `sed -i`, `perl -i` or
//! `ruby -i`, an editor, `curl -o`, `wget -O`/`-P`, `aria2c -o`/`-d`, `ssh-keygen -f` (the key
//! and its `.pub`), and interpreter code that names a file there and writes. Variables the line
//! assigns and `cd` targets are followed.
//!
//! Call lines: `main::file_write_decision` and `main::strictest_verdict_of` (the file tools and
//! `apply_patch`), `permreq::classify` (the file tools), and the `shellcmd` list (Bash).
//!
//! Residuals: a write through a path the command builds at run time, a script file that writes
//! it, a program that edits it on its own (`ssh-copy-id` to this machine, an installer), and a
//! hard link made before the session.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::envwrite;
use crate::gates::targets::{self, Expanded, Scope};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Files in `~/.ssh` that grant a login or run code (lowercase).
pub const LOGIN_FILES: &[&str] = &[
    "authorized_keys",
    "authorized_keys2",
    "rc",
    "environment",
    "config",
];

/// The one file in `~/.ssh` an agent may write.
pub const OPEN_FILE: &str = "known_hosts";

/// What a write in `~/.ssh` would change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A file in [`LOGIN_FILES`].
    Login,
    /// A key or any other file there.
    Other,
}

/// The verdict on a file-tool write (`file_path`, or a notebook's `notebook_path`): a deny when
/// it lands in `~/.ssh` and is not `known_hosts`. The same at every tier; `policy` and `tier`
/// keep the gate signature.
pub fn decide_file(
    tool_input: Option<&Value>,
    cwd: &Path,
    _policy: &Policy,
    _tier: Tier,
) -> Option<Verdict> {
    let input = tool_input?;
    let path = input
        .get("file_path")
        .or_else(|| input.get("notebook_path"))
        .and_then(Value::as_str)?;
    if path.trim().is_empty() {
        return None;
    }
    let homes = targets::session_homes();
    let raw = file_path(path, cwd, homes.first().map(PathBuf::as_path))?;
    for candidate in std::iter::once(raw.clone()).chain(resolved(&raw)) {
        if let Some(kind) = classify(&candidate, &homes) {
            return Some(deny(path, kind));
        }
    }
    None
}

/// The verdict on where a Bash command writes (see the module docs): a deny when it writes a
/// file in `~/.ssh` other than `known_hosts`, at every tier.
pub fn decide_bash(command: &str, cwd: &Path, _policy: &Policy, _tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !command.to_ascii_lowercase().contains(".ssh") {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let scope = Scope::new(command, &env, homes.first().cloned(), None);
    let parsed = shell::parse(command);
    let mut dir: Option<PathBuf> = Some(cwd.to_path_buf());
    let mut dirs: Vec<PathBuf> = vec![cwd.to_path_buf()];
    let hit = |text: &str, dynamic: bool, dir: Option<&Path>| -> Option<Kind> {
        match scope.expand_text(text, dynamic || text.contains('$'), dir) {
            Expanded::Known { text, .. } => {
                targets::absolute(&text, dir).and_then(|p| classify(&p, &homes))
            }
            Expanded::Unknown => None,
        }
    };
    for cmd in &parsed.commands {
        if let Some(next) = scope.after_cd(cmd, dir.as_deref()) {
            dir = next;
            if let Some(d) = &dir {
                dirs.push(d.clone());
            }
            continue;
        }
        for target in written(cmd) {
            let found = match &target {
                Target::Path(text, dynamic) => hit(text, *dynamic, dir.as_deref()),
                Target::Into(word, names) => {
                    let Some((base, _)) = scope.path(word, dir.as_deref()) else {
                        continue;
                    };
                    names.iter().find_map(|n| classify(&base.join(n), &homes))
                }
            };
            if let Some(kind) = found {
                return Some(deny(&target.shown(), kind));
            }
        }
        if let Some((shown, kind)) = code_write(cmd, &homes) {
            return Some(deny(&shown, kind));
        }
    }
    for file in &parsed.output_files {
        for d in &dirs {
            if let Some(kind) = hit(file, false, Some(d)) {
                return Some(deny(file, kind));
            }
        }
    }
    for code in &parsed.stdin_code {
        if let Some((shown, kind)) = code_kind(code, &homes) {
            return Some(deny(&shown, kind));
        }
    }
    None
}

fn deny(shown: &str, kind: Kind) -> Verdict {
    let what = match kind {
        Kind::Login => {
            "grants a login or runs code at the next ssh, git or login (authorized_keys, rc, \
             environment, config)"
        }
        Kind::Other => "is in `~/.ssh`, where keys and identity files live",
    };
    Verdict::Deny(format!(
        "safe-ai-skill ssh guard: this writes `{shown}`, which {what}, so an agent may not \
         write it; ask the user to make the change."
    ))
}

/// What a write to `path` (absolute) changes in `~/.ssh`; `None` outside it and for
/// `known_hosts`.
fn classify(path: &Path, homes: &[PathBuf]) -> Option<Kind> {
    let (_, rest) = targets::split_home(path, homes)?;
    let rest = targets::folded(&rest);
    let inner = rest.strip_prefix(".ssh/")?;
    let inner = inner.trim_end_matches('/');
    if inner.is_empty() || inner == OPEN_FILE {
        return None;
    }
    Some(if LOGIN_FILES.contains(&inner) {
        Kind::Login
    } else {
        Kind::Other
    })
}

/// A file tool's path made absolute: a leading `~` or `$HOME` expanded, a relative path joined
/// to `cwd`, `.` and `..` folded.
fn file_path(path: &str, cwd: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let expanded = match (path.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.to_string_lossy())
        }
        _ => match (
            ["$HOME", "${HOME}"]
                .iter()
                .find_map(|p| path.strip_prefix(p)),
            home,
        ) {
            (Some(rest), Some(home)) => format!("{}{rest}", home.to_string_lossy()),
            _ => path.to_string(),
        },
    };
    targets::absolute(&expanded, Some(cwd))
}

/// `path` with symlinks resolved: the file itself when it exists, else its nearest existing
/// directory with the rest joined.
fn resolved(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = crate::localfs::canonicalize(path) {
        return (real != path).then_some(real);
    }
    let name = path.file_name()?;
    let parent = crate::localfs::canonicalize(path.parent()?).ok()?;
    let real = parent.join(name);
    (real != path).then_some(real)
}

/// A place a command writes.
enum Target<'a> {
    /// A file path, as the word spells it (and whether it holds expansions).
    Path(String, bool),
    /// Files named `names` written into the directory `word` names.
    Into(&'a Word, Vec<String>),
}

impl Target<'_> {
    fn shown(&self) -> String {
        match self {
            Target::Path(text, _) => text.clone(),
            Target::Into(word, names) => match names.first() {
                Some(n) => format!("{}/{n}", word.text.trim_end_matches('/')),
                None => word.text.clone(),
            },
        }
    }
}

/// Flags that take the next word as their value, by program.
fn value_flags(program: &str) -> &'static [&'static str] {
    match program {
        "cp" | "mv" | "ln" | "install" => &[
            "-t",
            "--target-directory",
            "-S",
            "--suffix",
            "-m",
            "--mode",
            "-o",
            "--owner",
            "-g",
            "--group",
        ],
        "rsync" => &[
            "-e",
            "--rsh",
            "-f",
            "--filter",
            "--exclude",
            "--include",
            "--exclude-from",
            "--include-from",
            "--files-from",
            "-T",
            "--temp-dir",
            "--partial-dir",
            "--backup-dir",
            "--suffix",
            "--log-file",
            "--port",
            "--chmod",
            "--chown",
            "--rsync-path",
            "-B",
            "--block-size",
            "--timeout",
            "--bwlimit",
            "--compare-dest",
            "--copy-dest",
            "--link-dest",
            "--password-file",
        ],
        "scp" => &["-i", "-F", "-o", "-P", "-c", "-l", "-S", "-J"],
        "truncate" => &["-s", "--size", "-r", "--reference"],
        "shred" => &["-n", "--iterations", "-s", "--size", "--random-source"],
        "sed" => &["-e", "--expression", "-f", "--file", "-l", "--line-length"],
        "perl" | "ruby" => &["-e", "-E", "-I", "-M", "-m", "-r"],
        "curl" => &[
            "-o",
            "--output",
            "--output-dir",
            "-d",
            "--data",
            "-H",
            "--header",
            "-u",
            "-X",
        ],
        "wget" => &[
            "-O",
            "--output-document",
            "-P",
            "--directory-prefix",
            "-o",
            "-a",
        ],
        "aria2c" => &["-o", "--out", "-d", "--dir"],
        "tee" => &["--output-error"],
        "ssh-keygen" => &[
            "-f", "-t", "-b", "-C", "-N", "-P", "-a", "-Z", "-O", "-n", "-I", "-V", "-z", "-s",
            "-m",
        ],
        _ => &[],
    }
}

/// The program `cmd` runs, with a GNU `g` prefix (`gsed`, `gcp`) dropped for the programs here.
fn program_of(cmd: &SimpleCommand) -> String {
    let program = cmd.program();
    match program.strip_prefix('g') {
        Some(rest)
            if matches!(
                rest,
                "cp" | "mv"
                    | "ln"
                    | "install"
                    | "rm"
                    | "dd"
                    | "tee"
                    | "truncate"
                    | "shred"
                    | "sed"
                    | "unlink"
            ) =>
        {
            rest.to_string()
        }
        _ => program,
    }
}

/// The non-flag words of `cmd` after the program, skipping the values of `program`'s value
/// flags; and the flag words.
fn operands<'a>(cmd: &'a SimpleCommand, program: &str) -> (Vec<&'a Word>, Vec<&'a Word>) {
    let takes_value = value_flags(program);
    let mut ops = Vec::new();
    let mut flags = Vec::new();
    let mut words = cmd.words.iter().skip(1);
    let mut after_dd = false;
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if word.dynamic && text == "$XARGS" {
            continue;
        }
        if after_dd || !text.starts_with('-') || text == "-" {
            ops.push(word);
            continue;
        }
        if text == "--" {
            after_dd = true;
            continue;
        }
        flags.push(word);
        if takes_value.contains(&text) {
            if let Some(value) = words.next() {
                flags.push(value);
            }
        }
    }
    (ops, flags)
}

/// The value of flag `name` (`-o X`, `--output X`, `--output=X`, `-oX`) in `cmd`.
fn flag_value(cmd: &SimpleCommand, names: &[&str]) -> Option<String> {
    let words: Vec<&Word> = cmd.words.iter().collect();
    for (i, word) in words.iter().enumerate() {
        let text = word.text.as_str();
        for name in names {
            if text == *name {
                return words.get(i + 1).map(|w| w.text.clone());
            }
            if let Some(v) = text.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
            if name.len() == 2 && !name.starts_with("--") {
                if let Some(v) = text.strip_prefix(name).filter(|v| !v.is_empty()) {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Where `cmd` writes (see the module docs).
fn written(cmd: &SimpleCommand) -> Vec<Target<'_>> {
    let program = program_of(cmd);
    let (ops, flags) = operands(cmd, &program);
    let has_flag = |pred: &dyn Fn(&str) -> bool| flags.iter().any(|w| pred(&w.text));
    let path = |w: &Word| Target::Path(w.text.clone(), w.dynamic);
    let mut out: Vec<Target> = Vec::new();
    match program.as_str() {
        "tee" | "sponge" | "truncate" | "rm" | "unlink" | "shred" | "srm" => {
            out.extend(ops.iter().map(|w| path(w)));
        }
        "vi" | "vim" | "nvim" | "nano" | "pico" | "emacs" | "ed" | "ex" | "micro" | "kak"
        | "hx" | "joe" | "mcedit" => {
            out.extend(ops.iter().map(|w| path(w)));
        }
        "sed" => {
            if has_flag(&|t| {
                t.starts_with("--in-place")
                    || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i'))
            }) {
                out.extend(ops.iter().map(|w| path(w)));
            }
        }
        "perl" | "ruby" => {
            if has_flag(&|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i')) {
                out.extend(ops.iter().map(|w| path(w)));
            }
        }
        "dd" => {
            for w in &ops {
                if let Some(v) = w.text.strip_prefix("of=") {
                    out.push(Target::Path(v.to_string(), w.dynamic));
                }
            }
        }
        "cp" | "mv" | "install" | "ln" | "rsync" | "ditto" | "scp" => {
            if program == "install" && has_flag(&|t| t == "-d" || t == "--directory") {
                return out;
            }
            let local: Vec<&Word> = ops
                .iter()
                .copied()
                .filter(|w| !matches!(program.as_str(), "scp" | "rsync") || !remote(&w.text))
                .collect();
            let names = |words: &[&Word]| -> Vec<String> {
                words
                    .iter()
                    .filter_map(|w| {
                        Path::new(w.text.trim_end_matches('/'))
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                    })
                    .collect()
            };
            if let Some(dir) = cmd.words.iter().enumerate().find_map(|(i, w)| {
                if w.text == "-t" || w.text == "--target-directory" {
                    cmd.words.get(i + 1)
                } else {
                    None
                }
            }) {
                out.push(Target::Into(dir, names(&local)));
            } else if let Some((dest, sources)) = local.split_last() {
                if !sources.is_empty() || program == "ln" {
                    out.push(path(dest));
                    out.push(Target::Into(dest, names(sources)));
                }
                if program == "mv" {
                    out.extend(sources.iter().map(|w| path(w)));
                }
            }
        }
        "curl" => {
            if let Some(v) = flag_value(cmd, &["-o", "--output"]) {
                out.push(Target::Path(v, false));
            }
            if let Some(dir) = dir_flag(cmd, &["--output-dir"]) {
                out.push(Target::Into(dir, vec!["download".into()]));
            }
        }
        "wget" => {
            if let Some(v) = flag_value(cmd, &["-O", "--output-document"]) {
                out.push(Target::Path(v, false));
            }
            if let Some(dir) = dir_flag(cmd, &["-P", "--directory-prefix"]) {
                out.push(Target::Into(dir, vec!["download".into()]));
            }
        }
        "aria2c" => {
            if let Some(v) = flag_value(cmd, &["-o", "--out"]) {
                out.push(Target::Path(v, false));
            }
            if let Some(dir) = dir_flag(cmd, &["-d", "--dir"]) {
                out.push(Target::Into(dir, vec!["download".into()]));
            }
        }
        "ssh-keygen" => {
            let reads = ["-y", "-l", "-F", "-R", "-H", "-r", "-e", "-i", "-B", "-Q"];
            if !has_flag(&|t| reads.contains(&t)) {
                if let Some(v) = flag_value(cmd, &["-f"]) {
                    out.push(Target::Path(format!("{v}.pub"), v.contains('$')));
                    out.push(Target::Path(v.clone(), v.contains('$')));
                }
            }
        }
        _ => {}
    }
    out
}

/// The word after a directory flag (`-P DIR`).
fn dir_flag<'a>(cmd: &'a SimpleCommand, names: &[&str]) -> Option<&'a Word> {
    cmd.words
        .iter()
        .enumerate()
        .find_map(|(i, w)| {
            names
                .contains(&w.text.as_str())
                .then(|| cmd.words.get(i + 1))
        })
        .flatten()
}

/// `host:path` or `user@host:path` (not a local path holding a colon after a slash).
fn remote(text: &str) -> bool {
    match text.split_once(':') {
        Some((host, _)) => !host.is_empty() && !host.contains('/'),
        None => false,
    }
}

/// Interpreter code in `cmd` that writes a file in `~/.ssh`.
fn code_write(cmd: &SimpleCommand, homes: &[PathBuf]) -> Option<(String, Kind)> {
    let at = shell::interpreter_at(&cmd.words)?;
    cmd.words
        .iter()
        .skip(at + 1)
        .filter(|w| w.text.contains(".ssh"))
        .find_map(|w| code_kind(&w.text, homes))
}

/// What code text `code` writes in `~/.ssh`, when it writes (a write call) and names a file
/// there (`~/.ssh/config`, `homedir() + '/.ssh/authorized_keys'`).
fn code_kind(code: &str, homes: &[PathBuf]) -> Option<(String, Kind)> {
    let lower = code.to_ascii_lowercase();
    if !lower.contains(".ssh") || !envwrite::code_writes(code) {
        return None;
    }
    let token_chars = |c: char| c.is_alphanumeric() || "._~/-$".contains(c);
    for (i, _) in lower.match_indices(".ssh/") {
        let start = lower[..i]
            .rfind(|c: char| !token_chars(c))
            .map_or(0, |p| p + 1);
        let end = lower[i..]
            .find(|c: char| !token_chars(c))
            .map_or(lower.len(), |p| i + p);
        let token = &code[start..end];
        let tail = &lower[i + ".ssh/".len()..end];
        if tail.is_empty() || tail == OPEN_FILE {
            continue;
        }
        let home = homes
            .first()
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/home/user".into());
        let kind = classify(Path::new(&format!("{home}/.ssh/{tail}")), homes)?;
        return Some((token.to_string(), kind));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Vec<PathBuf> {
        vec![PathBuf::from("/home/u")]
    }

    #[test]
    fn files_by_kind() {
        let h = homes();
        let kind = |p: &str| classify(Path::new(p), &h);
        assert_eq!(kind("/home/u/.ssh/authorized_keys"), Some(Kind::Login));
        assert_eq!(kind("/home/u/.ssh/Config"), Some(Kind::Login));
        assert_eq!(kind("/root/.ssh/rc"), Some(Kind::Login));
        assert_eq!(kind("/Users/v/.ssh/environment"), Some(Kind::Login));
        assert_eq!(kind("/home/u/.ssh/id_ed25519"), Some(Kind::Other));
        assert_eq!(kind("/home/u/.ssh/id_ed25519.pub"), Some(Kind::Other));
        assert_eq!(kind("/home/u/.ssh/config.d/work"), Some(Kind::Other));
        assert_eq!(kind("/home/u/.ssh/known_hosts.old"), Some(Kind::Other));
        assert_eq!(kind("/home/u/.ssh/known_hosts"), None);
        assert_eq!(kind("/home/u/.ssh"), None);
        assert_eq!(kind("/srv/proj/.ssh/config"), None);
        assert_eq!(kind("/home/u/proj/.ssh/config"), None);
    }

    #[test]
    fn write_positions() {
        let parsed = shell::parse("cp -t ~/.ssh a b && mv x ~/.ssh/config && dd of=/y");
        let shown: Vec<String> = parsed
            .commands
            .iter()
            .flat_map(|c| written(c).iter().map(Target::shown).collect::<Vec<_>>())
            .collect();
        assert!(shown.contains(&"~/.ssh/a".to_string()), "{shown:?}");
        assert!(shown.contains(&"~/.ssh/config".to_string()), "{shown:?}");
        assert!(shown.contains(&"x".to_string()), "{shown:?}");
        assert!(shown.contains(&"/y".to_string()), "{shown:?}");
        assert_eq!(parsed.commands[0].program(), "cp");
    }

    #[test]
    fn code_that_writes() {
        let h = homes();
        assert!(code_kind("open('/home/u/.ssh/config','a').write('x')", &h).is_some());
        assert!(code_kind(
            "fs.appendFileSync(os.homedir()+'/.ssh/authorized_keys','k')",
            &h
        )
        .is_some());
        assert!(code_kind("print(open('/home/u/.ssh/config').read())", &h).is_none());
        assert!(code_kind("open('/home/u/.ssh/known_hosts','a').write('x')", &h).is_none());
    }
}

//! The PATH guard: a file named like a system tool, put in a folder the user can change that comes
//! before the system's folders in PATH, runs in place of the system's tool wherever a shell looks
//! that name up. A Bash line that writes such a file, or gives one execute permission, is asked
//! about at Relaxed and refused at Medium, High and headless; Off decides nothing.
//!
//! - **The folders:** the entries of the PATH a command sees that come before the first system
//!   folder (`/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`) and that the user can change, and for a
//!   relative or empty entry the folder the command runs in ([`trusted::user_folders_ahead`]). What
//!   the line itself puts in PATH counts, zsh's `path=(…)`, `path[1]=…` and `path[1,0]=(…)` too. A
//!   written file's folder counts as spelled and where its links lead.
//! - **The names:** every program in the system folders, listed once a run, and only when a line
//!   writes into such a folder; in other letters' case too where the folder's volume ignores case,
//!   as macOS's do.
//! - **The writes:** where the ssh guard's reader finds a command writes a file
//!   ([`sshdir::written`]): a copy, move, install or link (read by [`super::copyargs`]), `rsync`,
//!   `ditto`, `tee`, `dd of=`, `curl -o` and `-O`, `wget` and the like; a redirect; and `chmod`
//!   giving execute permission, with `-R` to the files of each folder ahead within what it is
//!   given, and with `--reference` as if it did. A folder whose files a copy takes is listed
//!   ([`MAX_LISTED`] names at most), and so is the one folder that `cp -R`, `mv` or `ln -s` makes
//!   into a PATH folder that is not there yet; a name the hook cannot read, a folder it cannot
//!   list, a download the server names and curl's URL patterns (`{a,b}`, `[1-9]`) count as any
//!   system tool's.
//!
//! What the hook does not see: a file that a program the line runs writes under a name the line
//! does not give (a package manager, a build tool, a script, an archive unpacked there), `chmod`
//! that `find -exec` or `xargs` runs, and a PATH the shell's startup files set differently from
//! the hook's or that it cannot read (one a sourced file sets, `path[$i]=…`).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::sshdir::{self, Change, Named, Target};
use crate::gates::{targets, trusted};
use crate::headless::{self, Unattended};
use crate::policy::tier::{Tier, TierContext};
use crate::policy::Policy;

/// Most entries read from one system folder.
const MAX_TOOLS: usize = 8192;

/// Most names read from a folder whose files a command copies or makes runnable; past them, any.
const MAX_LISTED: usize = 4096;

/// Programs whose command line may write a file into a folder or make one runnable.
const WRITERS: &[&str] = &[
    "cp", "mv", "install", "ln", "rsync", "ditto", "scp", "tee", "sponge", "dd", "curl", "wget",
    "aria2c", "chmod", "gcp", "gmv", "ginstall", "gln", "gtee", "gdd", "gchmod",
];

/// A file named like a system tool that a command puts, or makes runnable, ahead of the system's
/// folders in PATH.
struct Planted {
    /// The file as the command spells it.
    shown: String,
    /// What the command does to it.
    verb: &'static str,
    /// The system tool it is named like; `None` for files whose names the hook cannot read, any
    /// of which may be one.
    tool: Option<String>,
    /// The PATH folder it is in.
    folder: PathBuf,
}

/// A file a command writes or makes runnable, as it spells it, where it lands, and what the
/// command does to it.
type Place = (String, PathBuf, &'static str);

/// Files as a command spells them and where they land, or folders as it spells them and where
/// they are.
type Spelled = Vec<(String, PathBuf)>;

/// The verdict on a Bash `command` (see the module docs).
pub fn decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    if tier == Tier::Off
        || command.len() > MAX_PARSE_BYTES
        || !shell::either_spelling(command, concerns)
    {
        return None;
    }
    let parsed = shell::parse(command);
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let root = crate::gates::envread::session_root(cwd);
    let start = targets::Scope::new(&env, home, root.as_deref(), cwd, true);
    let mut found: Option<Planted> = None;
    let end = targets::walk(&parsed, start, &mut |cmd, streams, scope| {
        if found.is_some() {
            return;
        }
        // Files it names, and folders it puts or makes runnable files in whose names the hook
        // cannot read.
        let mut places: Vec<Place> = Vec::new();
        let mut unnamed: Vec<Place> = Vec::new();
        for (target, change) in sshdir::written(cmd) {
            if change == Change::Write {
                let (named, any) = files(&target, scope);
                places.extend(named.into_iter().map(|(s, p)| (s, p, "puts")));
                unnamed.extend(any.into_iter().map(|(s, p)| (s, p, "puts")));
            }
        }
        for word in streams.iter().flat_map(|s| s.written()) {
            let paths = scope.paths(word).into_iter();
            places.extend(paths.map(|p| (word.text.clone(), p, "puts")));
        }
        let (named, any) = made_runnable(cmd, scope);
        places.extend(named);
        unnamed.extend(any);
        // The PATH folders once for the command, not for each of the many files it may name.
        let folders = OnceCell::new();
        let ahead = || folders.get_or_init(|| ahead(scope)).as_slice();
        let named = places.iter();
        found = named
            .filter_map(|(shown, path, verb)| planted(shown, path, verb, ahead))
            .chain(unnamed.iter().filter_map(|(shown, folder, verb)| {
                let entry = ahead().iter().find(|e| same_folder(folder, e))?;
                Some(Planted {
                    shown: shown.clone(),
                    verb,
                    tool: None,
                    folder: entry.clone(),
                })
            }))
            .next();
    });
    // What a redirect with no command writes (`{ …; } > f`).
    if found.is_none() {
        let others = parsed.output_files.iter().filter(|f| !parsed.is_claimed(f));
        let folders = OnceCell::new();
        let ahead = || folders.get_or_init(|| ahead(&end)).as_slice();
        found = others.into_iter().find_map(|f| {
            let paths = end.paths(&Word::spelled(f));
            paths
                .iter()
                .find_map(|path| planted(f, path, "puts", ahead))
        });
    }
    let found = found?;
    let folder = shown_folder(&found.folder, &homes);
    let (verb, shown) = (found.verb, &found.shown);
    let (what, approve) = match &found.tool {
        Some(tool) => (
            format!(
                "safe-ai-skill PATH guard: this {verb} `{shown}`, named like the system's \
                 `{tool}`, in `{folder}`, a folder the user can change that comes before the \
                 system's folders in PATH: it would run in place of the system's `{tool}` \
                 wherever `{tool}` is run"
            ),
            format!("it is meant to replace the system's `{tool}`"),
        ),
        None => (
            format!(
                "safe-ai-skill PATH guard: this {verb} files whose names the hook cannot read \
                 (`{shown}`) in `{folder}`, a folder the user can change that comes before the \
                 system's folders in PATH: one named like a system tool would run in place of \
                 the system's tool wherever that name is run"
            ),
            "none of them is meant to stand in for a system tool".to_string(),
        ),
    };
    if tier >= Tier::Medium {
        return Some(Verdict::Deny(format!(
            "{what}. The {} tier denies it; ask the user to put it there themselves.",
            tier.label()
        )));
    }
    let reason = format!("{what}. Approve only if {approve}.");
    // Never given way headless: nobody would see what then runs as the system's tool.
    let runtime = TierContext {
        tier,
        strict: true,
        ..policy.runtime
    };
    match headless::verdict(&runtime, Unattended::Routine, reason) {
        Verdict::NoOpinion => None,
        v => Some(v),
    }
}

/// Whether `text`, a command as written or as the parser resolves its words, may write a file or
/// make one runnable: a redirect, or one of [`WRITERS`].
fn concerns(text: &str) -> bool {
    text.contains('>')
        || text
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '<'))
            .any(|word| WRITERS.contains(&word.rsplit('/').next().unwrap_or(word)))
}

/// The files `target` names for a command that `scope` sees, and the folders it writes files into
/// whose names the hook cannot read: a path itself, or each source's name in a folder they go into
/// ([`sshdir::source_names`]), a pattern's by what it matches and a folder's files by its listing.
/// The names an archive holds are not read ([`Target::Contents`]).
fn files(target: &Target, scope: &targets::Scope) -> (Spelled, Spelled) {
    let (mut named, mut unnamed) = (Vec::new(), Vec::new());
    match target {
        Target::Path(word) | Target::Key(word) => {
            let paths = scope.paths(word).into_iter();
            named.extend(paths.map(|p| (word.text.clone(), p)));
        }
        Target::Into(dir, sources) => {
            into(
                dir,
                sources,
                scope.paths(dir),
                scope,
                &mut named,
                &mut unnamed,
            );
        }
        // Only a folder that is not there yet becomes the source, and only a source that is a
        // folder, or one the hook cannot place, makes it one; a folder that is there takes the
        // source in under its own name ([`Target::Into`]), and a file is the file.
        Target::Made(dir, sources) => {
            let folder = |source: &Word| {
                let paths = scope.paths(source);
                let is_dir = |p: &PathBuf| crate::localfs::metadata(p).is_ok_and(|m| m.is_dir());
                paths.is_empty() || paths.iter().any(is_dir)
            };
            let sources: Vec<Word> = sources.iter().filter(|s| folder(s)).cloned().collect();
            let missing = scope.paths(dir).into_iter();
            let missing = missing.filter(|f| crate::localfs::symlink_metadata(f).is_err());
            if !sources.is_empty() {
                let missing = missing.collect();
                into(dir, &sources, missing, scope, &mut named, &mut unnamed);
            }
        }
        // A link removed or moved away puts nothing there.
        Target::Contents(_) | Target::Itself(_) => {}
    }
    (named, unnamed)
}

/// The files `sources` put into the folders `dir` names at `folders`, into `named`, and those
/// folders where a name cannot be read, into `unnamed` ([`files`]).
fn into(
    dir: &Word,
    sources: &[Word],
    folders: Vec<PathBuf>,
    scope: &targets::Scope,
    named: &mut Spelled,
    unnamed: &mut Spelled,
) {
    let mut names: Vec<String> = Vec::new();
    let mut any = false;
    for source in sshdir::source_names(sources, scope) {
        match source {
            Named::Name(name) => names.push(name),
            Named::Matches(pattern) => {
                let found = targets::matched(&pattern, scope.dir.as_deref());
                let found = found.iter().filter_map(|p| p.file_name());
                names.extend(found.map(|n| n.to_string_lossy().into_owned()));
            }
            Named::Files(folder) => match listing(&folder, scope) {
                Some(found) => names.extend(found),
                None => any = true,
            },
            Named::Any => any = true,
        }
    }
    let shown = dir.text.trim_end_matches('/');
    for folder in folders {
        for name in &names {
            named.push((format!("{shown}/{name}"), folder.join(name)));
        }
        if any {
            unnamed.push((shown.to_string(), folder));
        }
    }
}

/// The names of the files in the folder `text` names, as a command that `scope` sees has it, in
/// each place it may be; `None` where the hook cannot list one, or one holds more than
/// [`MAX_LISTED`].
fn listing(text: &str, scope: &targets::Scope) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for dir in scope.dirs() {
        let folder = targets::absolute(text, dir)?;
        names.extend(listed(&folder)?);
    }
    Some(names)
}

/// The names of the files in `folder`; `None` where it cannot be listed, or holds more than
/// [`MAX_LISTED`].
fn listed(folder: &Path) -> Option<Vec<String>> {
    let entries = crate::localfs::read_dir(folder).ok()?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.ok()?;
        if names.len() == MAX_LISTED {
            return None;
        }
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    Some(names)
}

/// The files `chmod` in `cmd` gives execute permission, and the folders it makes files runnable in
/// whose names the hook cannot read: a symbolic mode that adds or sets `x` for anyone (`+x`, `u+x`,
/// `a=rx`), a numeric one with an execute bit (`755`), or the mode of another file (`--reference`),
/// which may have one. With `-R`, the files of each folder ahead in PATH within what it is given
/// count too, by their listing.
fn made_runnable(cmd: &SimpleCommand, scope: &targets::Scope) -> (Vec<Place>, Vec<Place>) {
    let (mut named, mut unnamed) = (Vec::new(), Vec::new());
    if !matches!(cmd.program().as_str(), "chmod" | "gchmod") {
        return (named, unnamed);
    }
    let words: Vec<&Word> = cmd.words.iter().skip(1).collect();
    let flags = words.iter().filter(|w| is_option(&w.text));
    let recursive = flags
        .clone()
        .any(|w| w.text == "--recursive" || (!w.text.starts_with("--") && w.text.contains('R')));
    let referenced = flags.clone().any(|w| w.text.starts_with("--reference"));
    let mut operands = Vec::new();
    let mut after_reference = false;
    for word in &words {
        if std::mem::take(&mut after_reference) {
            continue;
        }
        after_reference = word.text == "--reference";
        if !is_option(&word.text) {
            operands.push(*word);
        }
    }
    if !referenced {
        let Some((mode, files)) = operands.split_first() else {
            return (named, unnamed);
        };
        if !adds_execute(&mode.text) {
            return (named, unnamed);
        }
        operands = files.to_vec();
    }
    let verb = "makes runnable";
    for word in operands {
        for path in scope.paths(word) {
            named.push((word.text.clone(), path.clone(), verb));
            if !recursive {
                continue;
            }
            for folder in ahead(scope).iter().filter(|f| within(f, &path)) {
                let shown = folder.display().to_string();
                match listed(folder) {
                    Some(names) => named.extend(
                        names
                            .into_iter()
                            .map(|n| (format!("{shown}/{n}"), folder.join(n), verb)),
                    ),
                    None => unnamed.push((shown, folder.clone(), verb)),
                }
            }
        }
    }
    (named, unnamed)
}

/// Whether the folder `folder` is `top` or inside it: as spelled, or where their links lead.
fn within(folder: &Path, top: &Path) -> bool {
    if targets::lexical(folder).starts_with(targets::lexical(top)) {
        return true;
    }
    match (
        crate::localfs::canonicalize(folder),
        crate::localfs::canonicalize(top),
    ) {
        (Ok(folder), Ok(top)) => folder.starts_with(top),
        _ => false,
    }
}

/// A `chmod` option word: not a mode that takes permissions away (`-x`, `-rw`).
fn is_option(text: &str) -> bool {
    text.starts_with('-')
        && !text[1..].is_empty()
        && !text[1..].chars().all(|c| "rwxXst".contains(c))
}

/// Whether the `chmod` mode `mode` gives execute permission to anyone.
fn adds_execute(mode: &str) -> bool {
    if !mode.is_empty() && mode.chars().all(|c| c.is_ascii_digit()) {
        return u32::from_str_radix(mode, 8).is_ok_and(|bits| bits & 0o111 != 0);
    }
    mode.split(',').any(|clause| {
        let ops = clause.trim_start_matches(['u', 'g', 'o', 'a']);
        // `+x`, `=rx`, `u+x`; a `-` first takes away what follows.
        ops.split_inclusive(['+', '-', '='])
            .zip(ops.split(['+', '-', '=']).skip(1))
            .any(|(op, perms)| !op.ends_with('-') && perms.contains('x'))
    })
}

/// A file named like a system tool at `path`, in a folder ahead of the system's in the PATH the
/// command that `scope` sees.
fn planted<'a>(
    shown: &str,
    path: &Path,
    verb: &'static str,
    ahead: impl Fn() -> &'a [PathBuf],
) -> Option<Planted> {
    let name = path.file_name()?.to_str()?;
    let folder = path.parent()?;
    // The name first: of the many files a pattern or a listing gives, few are named like a tool.
    let tool = tool_named(name, folder)?;
    let entry = ahead().iter().find(|entry| same_folder(folder, entry))?;
    Some(Planted {
        shown: shown.to_string(),
        verb,
        tool: Some(tool),
        folder: entry.clone(),
    })
}

/// The system tool a file named `name` in `folder` runs in place of: the one of that name, or where
/// the folder's volume ignores case, the one whose name differs only in case.
fn tool_named(name: &str, folder: &Path) -> Option<String> {
    if system_tools().contains(name) {
        return Some(name.to_string());
    }
    static FOLDED: OnceLock<HashMap<String, String>> = OnceLock::new();
    let folded = FOLDED.get_or_init(|| {
        let tools = system_tools().iter();
        tools.map(|t| (t.to_lowercase(), t.clone())).collect()
    });
    let tool = folded.get(&name.to_lowercase())?;
    ignores_case(folder).then(|| tool.clone())
}

/// Whether the volume `folder` is on ignores case in names, as `pathconf` says for it or the
/// nearest folder above it that is there; where that cannot be told, as macOS's own volumes do.
#[cfg(target_os = "macos")]
fn ignores_case(folder: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut at = Some(folder);
    while let Some(path) = at {
        if let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            // SAFETY: `name` is a NUL-terminated path that outlives the call, which only reads it.
            let sensitive = unsafe { libc::pathconf(name.as_ptr(), libc::_PC_CASE_SENSITIVE) };
            if sensitive >= 0 {
                return sensitive == 0;
            }
        }
        at = path.parent();
    }
    true
}

/// Elsewhere names are taken as they are.
#[cfg(not(target_os = "macos"))]
fn ignores_case(_folder: &Path) -> bool {
    false
}

/// The folders ahead of the system's in the PATH a command that `scope` sees looks programs up in,
/// in which the user may put a file ([`trusted::user_folders_ahead`]); a relative or empty entry
/// from the folder the command runs in.
fn ahead(scope: &targets::Scope) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for text in scope.texts(&Word::spelled("$PATH")) {
        for entry in trusted::user_folders_ahead(OsStr::new(&text.text)) {
            let dirs: Vec<PathBuf> = match entry.is_absolute() {
                true => vec![entry],
                false => scope
                    .dirs()
                    .into_iter()
                    .flatten()
                    .map(|d| d.join(&entry))
                    .collect(),
            };
            for dir in dirs.iter().map(|d| targets::lexical(d)) {
                if !out.contains(&dir) {
                    out.push(dir);
                }
            }
        }
    }
    out
}

/// Whether the folders `a` and `b` are one: as spelled, or where their links lead.
fn same_folder(a: &Path, b: &Path) -> bool {
    if targets::lexical(a) == targets::lexical(b) {
        return true;
    }
    match (
        crate::localfs::canonicalize(a),
        crate::localfs::canonicalize(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The names of the programs in the system's folders, listed once a run.
fn system_tools() -> &'static HashSet<String> {
    static TOOLS: OnceLock<HashSet<String>> = OnceLock::new();
    TOOLS.get_or_init(|| {
        let mut names = HashSet::new();
        for folder in trusted::SYSTEM_FOLDERS {
            let Ok(entries) = std::fs::read_dir(folder) else {
                continue;
            };
            for entry in entries.flatten().take(MAX_TOOLS) {
                if runs(&entry.path()) {
                    names.insert(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        names
    })
}

/// Whether `path` is a file anyone may run.
#[cfg(unix)]
fn runs(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn runs(_path: &Path) -> bool {
    false
}

/// `folder` with a home it is in spelled `~`.
fn shown_folder(folder: &Path, homes: &[PathBuf]) -> String {
    let within = homes.iter().find_map(|home| folder.strip_prefix(home).ok());
    match within {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Some(rest) => format!("~/{}", rest.display()),
        None => folder.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mode_that_gives_execute_permission_is_told_from_one_that_does_not() {
        for mode in [
            "+x",
            "u+x",
            "a+rx",
            "ug+rwx",
            "a=rx",
            "755",
            "0755",
            "700",
            "u=rwx,go=r",
            "o-w,+x",
        ] {
            assert!(adds_execute(mode), "{mode}");
        }
        for mode in [
            "-x", "a-x", "644", "0644", "u+r", "go-rwx", "u=rw", "+X", "=r",
        ] {
            assert!(!adds_execute(mode), "{mode}");
        }
        assert!(is_option("-R") && is_option("--recursive") && is_option("-v"));
        assert!(!is_option("-x") && !is_option("-rwx") && !is_option("+x") && !is_option("755"));
    }
}

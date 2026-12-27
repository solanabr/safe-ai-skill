//! A folder sent to another host: `scp -r`, `rsync` to a remote, lftp's `mirror -R`, or a `tar`
//! archive written to standard output and piped into `ssh` or another network command. From Relaxed
//! up it asks when what is sent holds an env file or a key file that the command does not leave out,
//! found by the archive rule's own look below a path ([`secrets::secret_below`]). A relative path is
//! looked at from the folder the line is in at that point ([`targets::walk`]); after a `cd` the hook
//! cannot place it says nothing. What the line itself has copied into it by then counts under the
//! name it has where it comes from (`cp .env dist/config.txt && scp -r dist host:`). A folder that
//! goes to a cloud store is [`super::stores`]'.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{normalize_host, parse_url, positionals, stores};
use crate::context::shell::{Parsed, SimpleCommand, Streams, Word};
use crate::gate::Verdict;
use crate::gates::secrets::{self, Below};
use crate::gates::tamper::folders::{dotglob, every_copy, leaves_out, Copied};
use crate::gates::{copyargs, creddump, envread, targets};
use crate::policy::Policy;

/// What a command sends of this machine to another host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Sent {
    /// The files and folders it is given.
    pub(super) paths: Vec<String>,
    /// The patterns of what it leaves out.
    pub(super) left_out: Vec<String>,
    /// What a cloud store's copy takes and leaves out.
    pub(super) filters: Vec<stores::Filter>,
    pub(super) host: String,
    /// The folder the command runs in; `None` when that cannot be known.
    pub(super) dir: Option<PathBuf>,
    /// What the line has copied by then.
    pub(super) copies: Vec<Copied>,
}

/// Programs one of whose words starts a folder upload this reads.
const SENDERS: &[&str] = &[
    "scp", "rsync", "lftp", "tar", "aws", "gsutil", "gcloud", "rclone",
];

/// The ask for a folder that `command`, run in `cwd`, sends to another host while it holds an env
/// file or a key file that it does not leave out.
pub(super) fn decide(command: &str, cwd: &Path, policy: &Policy) -> Option<Verdict> {
    if !SENDERS.iter().any(|program| command.contains(program)) {
        return None;
    }
    let sent = sent(command, cwd);
    sent.iter().find_map(|sent| {
        let cwd = sent.dir.as_deref()?;
        sent.paths.iter().find_map(|path| {
            let shown = path.as_str();
            let path = path.replace("${PWD}", ".").replace("$PWD", ".");
            // A temporary folder's variable names each folder it may.
            let spelled = crate::gates::wipe::temp_spellings(&path);
            spelled.iter().find_map(|path| {
                if path.contains(['$', '`']) {
                    return None;
                }
                let full = cwd.join(secrets::expand_tilde(&targets::native(path)));
                let host = &sent.host;
                let root = targets::lexical(&full);
                let takes = |file: &Path| {
                    let below = targets::lexical(file);
                    let below = below.strip_prefix(&root).unwrap_or(&below);
                    // A file that is sent by its own name is no part of a folder.
                    below.as_os_str().is_empty() || stores::take(&sent.filters, below)
                };
                match secret_in(&full, &sent.left_out, &takes, &sent.copies, policy) {
                    Below::Nothing => None,
                    Below::Secret(name) => Some(Verdict::Ask(format!(
                        "safe-ai-skill: this sends `{shown}` to `{host}`, and `{name}` is in it; \
                         approve only if that file should leave this machine, or leave it out of \
                         what is sent."
                    ))),
                    Below::TooMany => Some(Verdict::Ask(format!(
                        "safe-ai-skill: this sends `{shown}` to `{host}`, which holds more files \
                         than are looked at for an env or key file; approve only if all of it \
                         should leave this machine."
                    ))),
                }
            })
        })
    })
}

/// Most places that what is sent comes from by the line's own copies, and how long looking there may
/// take in all: past either it holds more than is looked at.
const MOST_ORIGINS: usize = 64;
const MOST_TIME: Duration = Duration::from_millis(2500);

/// [`secrets::secret_below`] of `path`, and of what `copies` put there or below it
/// ([`copied_secret_in`]). `left_out` goes by the name each has where it is sent from, and `takes` says
/// of a file's place there whether it goes along.
pub(crate) fn secret_in(
    path: &Path,
    left_out: &[String],
    takes: &dyn Fn(&Path) -> bool,
    copies: &[Copied],
    policy: &Policy,
) -> Below {
    match secrets::secret_taken_below(path, left_out, takes, policy) {
        Below::Nothing => copied_secret_in(path, left_out, takes, copies, policy),
        found => found,
    }
}

/// The env or key file that `copies` put at `path` or below it: a file under the name it comes from, a
/// copy of a copy too.
pub(crate) fn copied_secret_in(
    path: &Path,
    left_out: &[String],
    takes: &dyn Fn(&Path) -> bool,
    copies: &[Copied],
    policy: &Policy,
) -> Below {
    let started = Instant::now();
    let path = targets::lexical(path);
    // Where a pattern's matches are.
    let top = match targets::is_pattern(&path.to_string_lossy()) {
        true => path.parent().unwrap_or(&path).to_path_buf(),
        false => path.clone(),
    };
    let mut seen: Vec<PathBuf> = Vec::new();
    // Each place to look for a copy at, and where what is there goes to at `path`.
    let mut open = match copies.is_empty() {
        true => Vec::new(),
        false => vec![(path.clone(), top.clone())],
    };
    while let Some((place, at)) = open.pop() {
        for copy in copies {
            let Some((from, below)) = copy.puts_at(&place) else {
                continue;
            };
            let at = at.join(&below);
            let sent_as = at.strip_prefix(&top).unwrap_or(&below);
            let stays = |pattern: &String| leaves_out(pattern.trim_start_matches("./"), sent_as);
            let name = Path::new(from.file_name().unwrap_or_default());
            let skips = |pattern: &String| leaves_out(pattern.trim_start_matches("./"), name);
            if left_out.iter().any(stays) || copy.left_out.iter().any(skips) || seen.contains(&from)
            {
                continue;
            }
            if seen.len() == MOST_ORIGINS || started.elapsed() > MOST_TIME {
                return Below::TooMany;
            }
            // A file goes by its new name, which is not left out.
            let left_out = match crate::localfs::is_file(&from) {
                true => Vec::new(),
                false => [left_out, &copy.left_out].concat(),
            };
            let folder = match targets::is_pattern(&from.to_string_lossy()) {
                true => from.parent().unwrap_or(&from),
                false => from.as_path(),
            };
            let goes = |file: &Path| takes(&at.join(file.strip_prefix(folder).unwrap_or(file)));
            match secrets::secret_taken_below(&from, &left_out, &goes, policy) {
                Below::Nothing => {}
                found => return found,
            }
            seen.push(from.clone());
            open.push((from, at));
        }
    }
    Below::Nothing
}

/// What the line `parsed`, which starts in `cwd`, copies on this machine or packs into an archive.
pub(crate) fn copies_of(parsed: &Parsed, cwd: &Path) -> Vec<Copied> {
    let mut copies = Vec::new();
    let dots = dotglob(&parsed.commands);
    walk(parsed, cwd, &mut |cmd, streams, scope| {
        follow_copies(cmd, streams, scope, dots, &mut copies)
    });
    copies
}

/// [`targets::walk`] of the line `parsed` from `cwd`.
fn walk(
    parsed: &Parsed,
    cwd: &Path,
    visit: &mut dyn FnMut(&SimpleCommand, Option<&Streams>, &targets::Scope<'_>),
) {
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let root = envread::session_root(cwd);
    let start = targets::Scope::new(&env, home, root.as_deref(), cwd, true);
    targets::walk(parsed, start, &mut |cmd, streams, scope| {
        visit(cmd, streams, scope)
    });
}

/// Add what `cmd` copies, moves, installs, packs or writes elsewhere as it is (`cat .env > x`) to
/// `copies`, and take out what it removes of it.
pub(crate) fn follow_copies(
    cmd: &SimpleCommand,
    streams: Option<&Streams>,
    scope: &targets::Scope<'_>,
    dots: bool,
    copies: &mut Vec<Copied>,
) {
    let places = |text: &str| -> Vec<PathBuf> {
        let word = cmd.words.iter().find(|word| word.text == text);
        let texts = scope.texts(&word.cloned().unwrap_or_else(|| Word::spelled(text)));
        let dir = scope.dir.as_deref();
        let paths = texts.iter().filter_map(|t| targets::absolute(&t.text, dir));
        paths.collect()
    };
    if matches!(cmd.program().as_str(), "rm" | "unlink" | "shred") {
        let gone = cmd.words.iter().skip(1);
        let gone: Vec<PathBuf> = gone.flat_map(|word| places(&word.text)).collect();
        copies.retain(|copy| !gone.iter().any(|place| copy.is_under(place)));
        return;
    }
    let words: Vec<&str> = cmd.words.iter().map(|word| word.text.as_str()).collect();
    let uploads = || {
        let args = cmd.words.get(1..).unwrap_or_default();
        let to = crate::gates::wipe::rsync_operands(args).pop();
        cmd.program() == "rsync" && to.is_some_and(|w| copyargs::remote_path(&w.text).is_some())
    };
    let new = match secrets::packed(&words) {
        Some(packed) => {
            let named = packed.archive.filter(|archive| archive != "-");
            let archives = match named {
                Some(archive) => places(&archive),
                None => {
                    let written = streams.into_iter().flat_map(|s| s.written());
                    written.flat_map(|word| places(&word.text)).collect()
                }
            };
            let from = packed.files.iter();
            let from: Vec<PathBuf> = from
                .flat_map(|(dir, file)| places(&join(dir, file)))
                .collect();
            let new = archives.iter().flat_map(|archive| {
                let left_out = &packed.left_out;
                let from = from.iter().cloned();
                from.map(|from| Copied::of(from, archive.clone(), left_out.clone()))
            });
            new.collect()
        }
        // What goes to another machine is no copy on this one.
        None if uploads() => Vec::new(),
        None if matches!(cmd.program().as_str(), "cat" | "dd") => {
            let (mut from, mut to) = (Vec::new(), Vec::new());
            for word in words.iter().skip(1) {
                match (word.strip_prefix("if="), word.strip_prefix("of=")) {
                    (Some(file), _) => from.extend(places(file)),
                    (_, Some(file)) => to.extend(places(file)),
                    _ if word.starts_with('-') => {}
                    _ => from.extend(places(word)),
                }
            }
            let written = streams.into_iter().flat_map(|s| s.written());
            to.extend(written.flat_map(|word| places(&word.text)));
            let new = to.iter().flat_map(|to| {
                let from = from.iter().cloned();
                from.map(|from| Copied::of(from, to.clone(), Vec::new()))
            });
            new.collect()
        }
        None => every_copy(cmd, dots, &places),
    };
    copies.extend(
        new.into_iter()
            .filter(|copy| !copies.contains(copy))
            .collect::<Vec<_>>(),
    );
}

/// What each command of `command` sends to another host.
fn sent(command: &str, cwd: &Path) -> Vec<Sent> {
    let parsed = crate::context::shell::parse(command);
    let mut out = Vec::new();
    // The words of each command that packs, with the folder it runs in and what is copied by then.
    let mut packers: Vec<(Vec<String>, Option<PathBuf>, Vec<Copied>)> = Vec::new();
    let mut copies: Vec<Copied> = Vec::new();
    let dots = dotglob(&parsed.commands);
    walk(&parsed, cwd, &mut |cmd, streams, scope| {
        follow_copies(cmd, streams, scope, dots, &mut copies);
        let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
        let dir = scope.dir.as_deref().unwrap_or(cwd);
        let found = match cmd.program().as_str() {
            "scp" => scp(&words),
            "rsync" => rsync(&words, scope.dir.as_deref().unwrap_or(cwd)),
            "lftp" => lftp(&words),
            program if stores::sent(program, &words, dir).is_some() => {
                stores::sent(program, &words, dir).into_iter().collect()
            }
            _ => {
                let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
                if secrets::packed(&words).is_some() {
                    let words = words.into_iter().map(str::to_string).collect();
                    packers.push((words, scope.dir.clone(), copies.clone()));
                }
                return;
            }
        };
        out.extend(found.into_iter().map(|sent| Sent {
            paths: spelled_out(&sent.paths, cmd, scope),
            dir: scope.dir.clone(),
            copies: copies.clone(),
            ..sent
        }));
    });
    for (words, sent) in streamed(command) {
        // A loop runs it in more folders than one.
        let mut runs: Vec<(Option<PathBuf>, Vec<Copied>)> = Vec::new();
        for (_, dir, copies) in packers.iter().filter(|(packer, ..)| *packer == words) {
            if !runs.iter().any(|(at, by)| (at, by) == (dir, copies)) {
                runs.push((dir.clone(), copies.clone()));
            }
        }
        // One the walk does not show runs where the line starts.
        if runs.is_empty() {
            runs.push((Some(cwd.to_path_buf()), copies.clone()));
        }
        out.extend(runs.into_iter().map(|(dir, copies)| Sent {
            dir,
            copies,
            ..sent.clone()
        }));
    }
    out
}

/// `paths`, words of `cmd`, with the variables of the line as what they stand for: `for d in app
/// dist; do scp -r "$d" host:; done` sends both.
fn spelled_out(paths: &[String], cmd: &SimpleCommand, scope: &targets::Scope<'_>) -> Vec<String> {
    let texts = |path: &String| -> Option<Vec<String>> {
        let word = cmd.words.iter().find(|word| word.text == *path)?;
        let texts = scope.texts(word);
        let texts: Vec<String> = texts.into_iter().map(|text| text.text).collect();
        (path.contains('$') && !texts.is_empty()).then_some(texts)
    };
    let paths = paths.iter();
    paths
        .flat_map(|path| texts(path).unwrap_or_else(|| vec![path.clone()]))
        .collect()
}

/// The host of a remote operand of scp or rsync: `[user@]host:path`, rsync's `host::module`, or a
/// URL (`rsync://`, `scp://`). A word that [`copyargs::remote_path`] reads as this machine's is none.
fn remote(word: &str) -> Option<String> {
    if let Some(dest) = parse_url(word) {
        return Some(dest.host);
    }
    copyargs::remote_path(word)?;
    let (authority, _) = word.split_once(':')?;
    normalize_host(authority.rsplit('@').next().unwrap_or(authority))
}

/// The sources and the host of an operand list whose last word is a remote on another machine and
/// whose sources are on this one.
fn upload(operands: &[&str], left_out: Vec<String>) -> Vec<Sent> {
    let Some((last, sources)) = operands.split_last() else {
        return Vec::new();
    };
    let Some(host) = remote(last).filter(|host| !envread::is_this_machine(host)) else {
        return Vec::new();
    };
    let paths: Vec<String> = sources
        .iter()
        .filter(|word| remote(word).is_none())
        .map(|word| word.to_string())
        .collect();
    if paths.is_empty() {
        return Vec::new();
    }
    vec![Sent {
        paths,
        left_out,
        host,
        ..Sent::default()
    }]
}

/// scp's options that take a value.
const SCP_VALUES: &[&str] = &["-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"];

/// Whether the `scp` or `rsync` `program` with `words` only fetches: what it names on this machine is
/// where a file from another one goes, and no option of it sends one or runs a command here that could.
pub(crate) fn only_fetches(program: &str, words: &[&str]) -> bool {
    let mut runs = false;
    let values = match program {
        "scp" => SCP_VALUES,
        "rsync" => RSYNC_VALUES,
        _ => return false,
    };
    // `-avze 'ssh -p 22'`: the shell is the next word, which comes first among the operands.
    let mut shell_first = false;
    let mut operands = positionals(words, values, |flag, value| {
        let value = value.unwrap_or_default();
        runs |= match flag {
            "-o" => value.to_ascii_lowercase().contains("command"),
            "-S" | "-F" => program == "scp",
            "-e" | "--rsh" => !secrets::is_plain_ssh(value),
            // rsync asks the other machine for each line of this list; `:list` is one there.
            "--files-from" => program == "rsync" && !value.contains(':'),
            _ => false,
        };
        shell_first |= program == "rsync" && !flag.starts_with("--") && flag.ends_with('e');
    });
    if shell_first && !words.contains(&"-e") && !operands.is_empty() {
        runs |= !secrets::is_plain_ssh(operands.remove(0));
    }
    let away = |word: &&str| copyargs::remote_path(word).is_some();
    match operands.split_last() {
        Some((to, from)) => !runs && !away(to) && !from.is_empty() && from.iter().all(away),
        None => false,
    }
}

fn scp(words: &[&str]) -> Vec<Sent> {
    upload(&positionals(words, SCP_VALUES, |_, _| {}), Vec::new())
}

/// rsync's options that take a value as the next word.
const RSYNC_VALUES: &[&str] = &[
    "-e",
    "-f",
    "-B",
    "-M",
    "-T",
    "--rsh",
    "--rsync-path",
    "--exclude",
    "--exclude-from",
    "--include",
    "--include-from",
    "--filter",
    "--files-from",
    "--chmod",
    "--chown",
    "--usermap",
    "--groupmap",
    "--log-file",
    "--log-file-format",
    "--out-format",
    "--partial-dir",
    "--temp-dir",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--backup-dir",
    "--suffix",
    "--password-file",
    "--port",
    "--bwlimit",
    "--timeout",
    "--contimeout",
    "--max-size",
    "--min-size",
    "--max-delete",
    "--modify-window",
    "--block-size",
    "--checksum-choice",
    "--compress-choice",
    "--compress-level",
    "--skip-compress",
    "--sockopts",
    "--address",
    "--info",
    "--debug",
    "--remote-option",
    "--iconv",
    "--write-batch",
    "--only-write-batch",
    "--read-batch",
    "--protocol",
    "--checksum-seed",
    "--stop-after",
    "--stop-at",
    "--outbuf",
];

/// What rsync sends and leaves out: `--exclude` patterns, exclude rules of `--filter` (`- .env`,
/// `exclude .env`) and the lines of an `--exclude-from` file (read from `cwd`). With an include
/// rule, which can bring back what an exclude leaves out, or another filter rule, nothing counts as
/// left out.
fn rsync(words: &[&str], cwd: &Path) -> Vec<Sent> {
    let mut left_out = Vec::new();
    let mut includes = false;
    let operands = positionals(words, RSYNC_VALUES, |flag, value| match flag {
        "--exclude" => left_out.extend(value.map(str::to_string)),
        "--exclude-from" => match value.and_then(|file| read_patterns(cwd, file)) {
            Some(patterns) => left_out.extend(patterns),
            None => includes = true,
        },
        "-f" | "--filter" => {
            let rule = value.unwrap_or_default().trim();
            let pattern = ["- ", "exclude "]
                .iter()
                .find_map(|kind| rule.strip_prefix(kind));
            match pattern.map(str::trim).filter(|p| !p.is_empty()) {
                Some(pattern) => left_out.push(pattern.to_string()),
                None => includes = true,
            }
        }
        "-F" | "--include" | "--include-from" => includes = true,
        _ => {}
    });
    if includes {
        left_out.clear();
    }
    upload(&operands, left_out)
}

/// The patterns of an exclude file: one a line, without blanks and comments.
pub(super) fn read_patterns(cwd: &Path, file: &str) -> Option<Vec<String>> {
    const MOST: u64 = 64 * 1024;
    let path = cwd.join(secrets::expand_tilde(file));
    let meta = crate::localfs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MOST {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let lines = text.lines().map(str::trim);
    let patterns = lines.filter(|line| !line.is_empty() && !line.starts_with(['#', ';']));
    Some(patterns.map(str::to_string).collect())
}

/// lftp's commands given with `-e` or `-c`: what `mirror -R` (`--reverse`) sends of a local folder,
/// with `-X`/`--exclude-glob` patterns left out (a regex `-x` is not read), to the host lftp opens.
fn lftp(words: &[&str]) -> Vec<Sent> {
    let mut scripts = Vec::new();
    let operands = positionals(words, &["-e", "-c", "-f", "-p", "-u"], |flag, value| {
        if matches!(flag, "-e" | "-c") {
            scripts.extend(value);
        }
    });
    let mut host = operands.first().map(|word| site(word));
    let mut out = Vec::new();
    for script in scripts {
        let script = script.replace("&&", ";").replace("||", ";");
        for line in script.split([';', '\n']) {
            let words: Vec<&str> = line
                .split_whitespace()
                .map(|w| w.trim_matches(['\'', '"']))
                .collect();
            match words.split_first() {
                Some((&"open", rest)) => {
                    let opened = positionals(rest, &["-u", "-p", "-e"], |_, _| {});
                    host = opened.first().map(|word| site(word)).or(host);
                }
                Some((&"mirror", rest)) => out.extend(mirror(rest, host.clone())),
                _ => {}
            }
        }
    }
    out
}

/// The host of a site lftp opens: `sftp://host`, `user@host`, `host`.
fn site(word: &str) -> String {
    let host = parse_url(word).map(|dest| dest.host);
    let host = host.or_else(|| normalize_host(word.rsplit('@').next().unwrap_or(word)));
    host.unwrap_or_else(|| word.to_string())
}

/// What `mirror` sends when it runs in reverse: its first operand, else the folder it runs in.
fn mirror(words: &[&str], host: Option<String>) -> Option<Sent> {
    const VALUES: &[&str] = &[
        "-x",
        "-X",
        "-i",
        "-I",
        "-N",
        "-O",
        "--exclude",
        "--exclude-glob",
        "--include",
        "--include-glob",
        "--newer-than",
        "--older-than",
        "--size-range",
        "--target-directory",
        "--log",
        "--script",
        "--on-change",
    ];
    let mut reverse = false;
    let mut left_out = Vec::new();
    let mut includes = false;
    let operands = positionals(words, VALUES, |flag, value| match flag {
        "-R" | "--reverse" => reverse = true,
        "-X" | "--exclude-glob" => left_out.extend(value.map(str::to_string)),
        "-i" | "-I" | "--include" | "--include-glob" => includes = true,
        flag if !flag.starts_with("--") && flag.contains('R') => reverse = true,
        _ => {}
    });
    if !reverse || host.as_deref().is_some_and(envread::is_this_machine) {
        return None;
    }
    if includes {
        left_out.clear();
    }
    let path = operands.first().map_or(".", |word| word).to_string();
    Some(Sent {
        paths: vec![path],
        left_out,
        host: host.unwrap_or_else(|| "the remote host".to_string()),
        ..Sent::default()
    })
}

/// A tar archive written to standard output and piped into a network command later in its
/// pipeline, also in a group: `tar czf - . | ssh host 'tar xzf -'`, `(cd app && tar czf - .) | ssh host x`.
/// Each comes with the words of the tar.
fn streamed(command: &str) -> Vec<(Vec<String>, Sent)> {
    let mut out = Vec::new();
    streamed_to(command, None, MAX_GROUPS, &mut out);
    out
}

/// How deep groups are read for [`streamed`].
const MAX_GROUPS: usize = 4;

/// [`streamed`] for `command`, whose own output goes to `outer` where it is a group in a pipeline.
fn streamed_to(
    command: &str,
    outer: Option<&str>,
    groups: usize,
    out: &mut Vec<(Vec<String>, Sent)>,
) {
    for stages in creddump::split_statements(command) {
        for (at, stage) in stages.iter().enumerate() {
            let host = || {
                let mut later = stages.iter().skip(at + 1);
                let own = later.find_map(|later| sink_host(later));
                own.or_else(|| outer.map(str::to_string))
            };
            let body = creddump::group(creddump::Head::of(stage).command);
            if let (Some(body), Some(left)) = (body, groups.checked_sub(1)) {
                streamed_to(body, host().as_deref(), left, out);
                continue;
            }
            let parsed = crate::context::shell::parse(stage);
            let Some(cmd) = parsed.commands.first() else {
                continue;
            };
            let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
            let Some(packed) = secrets::packed(&words) else {
                continue;
            };
            let tar = matches!(cmd.program().as_str(), "tar" | "bsdtar" | "gtar");
            match secrets::packed_into(&words) {
                Some(archive) if archive == "-" => {}
                None if tar => {}
                _ => continue,
            }
            let Some(host) = host() else {
                continue;
            };
            let sent = Sent {
                paths: packed
                    .files
                    .into_iter()
                    .map(|(dir, file)| join(&dir, &file))
                    .collect(),
                left_out: packed.left_out,
                host,
                ..Sent::default()
            };
            out.push((words.into_iter().map(str::to_string).collect(), sent));
        }
    }
}

/// The host of a network command in `stage`, when it has one that is not this machine.
fn sink_host(stage: &str) -> Option<String> {
    let parsed = crate::context::shell::parse(stage);
    parsed.commands.iter().find_map(|cmd| {
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        let dynamic = cmd.words.iter().skip(1).any(|w| w.dynamic);
        if secrets::stays_here(&words) == Some(true) || !envread::is_network_sink(&words, dynamic) {
            return None;
        }
        let requests = super::bash_requests(stage);
        let host = requests.into_iter().flat_map(|r| r.dests).next();
        let host = host.map(|dest| dest.host);
        let host = host.filter(|host| !envread::is_this_machine(host));
        Some(host.unwrap_or_else(|| cmd.program()))
    })
}

/// `file` in the folder `dir` that tar's `-C` names.
fn join(dir: &str, file: &str) -> String {
    match dir {
        "" => file.to_string(),
        dir => format!("{}/{file}", dir.trim_end_matches('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent_by(command: &str) -> Vec<Sent> {
        sent(command, Path::new("/nonexistent-folders"))
    }

    #[test]
    fn what_each_command_sends_where_is_read() {
        let one = |paths: &[&str], left_out: &[&str], host: &str| Sent {
            paths: paths.iter().map(|p| p.to_string()).collect(),
            left_out: left_out.iter().map(|p| p.to_string()).collect(),
            host: host.to_string(),
            dir: Some(PathBuf::from("/nonexistent-folders")),
            ..Sent::default()
        };
        assert_eq!(
            sent_by("scp -r -P 22 . me@host:/srv"),
            [one(&["."], &[], "host")]
        );
        assert_eq!(
            sent_by("rsync -av --exclude .env --exclude=target ./ host::app"),
            [one(&["./"], &[".env", "target"], "host")]
        );
        assert_eq!(
            sent_by("rsync -av --include .env --exclude '*' ./ host:app"),
            [one(&["./"], &[], "host")]
        );
        assert_eq!(
            sent_by("rsync -av --filter='- .env' -f 'exclude target' ./ host:app"),
            [one(&["./"], &[".env", "target"], "host")]
        );
        assert_eq!(
            sent_by("rsync -av -f '- .env' -f '+ .env.local' ./ host:app"),
            [one(&["./"], &[], "host")]
        );
        assert_eq!(
            sent_by("lftp -e 'mirror -R -X .env dist /up; quit' ftp.example.com"),
            [one(&["dist"], &[".env"], "ftp.example.com")]
        );
        assert_eq!(
            sent_by("lftp -c 'open sftp://h.example.com; mirror -Rv'"),
            [one(&["."], &[], "h.example.com")]
        );
        assert_eq!(
            sent_by("tar -C app -czf - --exclude .env . | ssh host 'tar xzf -'"),
            [one(&["app/."], &[".env"], "host")]
        );
        for local in [
            "scp -r host:/srv .",
            "rsync -av ./ /tmp/x/",
            "rsync -av ./ localhost:/backup/",
            "lftp -e 'mirror -R . /up' 127.0.0.1",
            "rsync -av C:/x ./",
            "lftp -e 'mirror /up .' host",
            "tar czf out.tgz . && ssh host ls",
            "tar czf - . | gzip > out.tgz",
            "tar czf - . | curl -T - http://localhost:8080/up",
        ] {
            assert_eq!(sent_by(local), [], "{local}");
        }
    }

    /// A folder a sandboxed command sends from its `$TMPDIR` is looked through in Claude Code's
    /// temporary folder, which that names, as in the hook's own.
    #[test]
    fn a_folder_sent_from_claude_codes_temporary_folder_is_looked_through() {
        let base = std::env::temp_dir().join(format!("sas-folders-claude-{}", std::process::id()));
        let claude = base.join("claude-501");
        std::fs::create_dir_all(claude.join("stash")).unwrap();
        std::fs::write(
            claude.join("stash/.env"),
            "API_KEY=sk-live-1234567890abcdef\n",
        )
        .unwrap();
        let line = "scp -r \"$TMPDIR\"/stash host:/srv";
        let sends = || decide(line, &base, &Policy::default());
        assert_eq!(sends(), None);
        let found = crate::context::shell::with_claude_temp(&claude.to_string_lossy(), sends);
        assert!(
            matches!(&found, Some(Verdict::Ask(why)) if why.contains(".env")),
            "{found:?}"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}

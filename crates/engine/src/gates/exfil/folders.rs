//! A folder sent to another host: `scp -r`, `rsync` to a remote, lftp's `mirror -R`, or a `tar`
//! archive written to standard output and piped into `ssh` or another network command. From Relaxed
//! up it asks when what is sent holds an env file or a key file that the command does not leave out,
//! found by the archive rule's own look below a path ([`secrets::secret_below`]). A relative path is
//! looked at from the folder the line is in at that point ([`targets::walk`]); after a `cd` the hook
//! cannot place it says nothing.

use std::path::{Path, PathBuf};

use super::{normalize_host, parse_url, positionals};
use crate::gate::Verdict;
use crate::gates::secrets::{self, Below};
use crate::gates::{creddump, envread, targets};
use crate::policy::Policy;

/// What a command sends of this machine to another host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sent {
    /// The files and folders it is given.
    paths: Vec<String>,
    /// The patterns of what it leaves out.
    left_out: Vec<String>,
    host: String,
    /// The folder the command runs in; `None` when that cannot be known.
    dir: Option<PathBuf>,
}

/// Programs one of whose words starts a folder upload this reads.
const SENDERS: &[&str] = &["scp", "rsync", "lftp", "tar"];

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
                let full = cwd.join(secrets::expand_tilde(path));
                let host = &sent.host;
                match secrets::secret_below(&full, &sent.left_out, policy) {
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

/// What each command of `command` sends to another host.
fn sent(command: &str, cwd: &Path) -> Vec<Sent> {
    let parsed = crate::context::shell::parse(command);
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let root = envread::session_root(cwd);
    let start = targets::Scope::new(&env, home, root.as_deref(), cwd, true);
    let mut out = Vec::new();
    // The words of each command that packs, with the folder it runs in.
    let mut packers: Vec<(Vec<String>, Option<PathBuf>)> = Vec::new();
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
        let found = match cmd.program().as_str() {
            "scp" => scp(&words),
            "rsync" => rsync(&words, scope.dir.as_deref().unwrap_or(cwd)),
            "lftp" => lftp(&words),
            _ => {
                let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
                if secrets::packed(&words).is_some() {
                    let words = words.into_iter().map(str::to_string).collect();
                    packers.push((words, scope.dir.clone()));
                }
                return;
            }
        };
        out.extend(found.into_iter().map(|sent| Sent {
            dir: scope.dir.clone(),
            ..sent
        }));
    });
    for (words, sent) in streamed(command) {
        // A loop runs it in more folders than one.
        let mut dirs: Vec<Option<PathBuf>> = Vec::new();
        for (_, dir) in packers.iter().filter(|(packer, _)| *packer == words) {
            if !dirs.contains(dir) {
                dirs.push(dir.clone());
            }
        }
        // One the walk does not show runs where the line starts.
        if dirs.is_empty() {
            dirs.push(Some(cwd.to_path_buf()));
        }
        out.extend(dirs.into_iter().map(|dir| Sent {
            dir,
            ..sent.clone()
        }));
    }
    out
}

/// The host of a remote operand of scp or rsync: `[user@]host:path`, rsync's `host::module`, or a
/// URL (`rsync://`, `scp://`). A word with a `/` before its first `:` is a local path.
fn remote(word: &str) -> Option<String> {
    if let Some(dest) = parse_url(word) {
        return Some(dest.host);
    }
    let (authority, _) = word.split_once(':')?;
    if authority.is_empty() || authority.contains('/') || authority.len() == 1 {
        return None;
    }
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
        dir: None,
    }]
}

/// scp's options that take a value.
const SCP_VALUES: &[&str] = &["-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"];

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
fn read_patterns(cwd: &Path, file: &str) -> Option<Vec<String>> {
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
        dir: None,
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
                dir: None,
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

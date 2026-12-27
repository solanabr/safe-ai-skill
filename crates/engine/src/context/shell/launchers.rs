use super::command::run_line;
use super::family::LOCAL_VERBS;
use super::written::{self, executed, By};
use super::xargs::Handing;
use super::{
    assignment_name, base_name, carriers, finish_command, is_value_verb, Parsed, Pending, Reads,
    SimpleCommand, Step, Word, FAMILY, MAX_DEPTH, SHELLS,
};
use crate::gates::finddelete::{self, FDS, FINDS};
use crate::gates::targets::parallel_command;

/// Programs that run one of their later arguments as a command (`find … -exec solana …`): first
/// every finder the find reader knows ([`FINDS`], [`FDS`]).
pub(super) const LAUNCHERS: &[&str] = &[
    "find",
    "gfind",
    "bfs",
    "fd",
    "fdfind",
    "watch",
    "parallel",
    "flock",
    "chroot",
    "script",
    "unshare",
    "setpriv",
    "firejail",
    "systemd-run",
    "strace",
    "ltrace",
    "valgrind",
    "hyperfine",
    "entr",
    "dbus-run-session",
    "taskset",
    "chrt",
    "prlimit",
    "runuser",
    "su",
    "doas",
    "expect",
    "tmux",
    "screen",
    "nix-shell",
    "arch",
    "sandbox-exec",
    "pkexec",
    "sg",
    "fakeroot",
    "numactl",
    "chpst",
    // They run quoted command lines.
    "concurrently",
    "conc",
    "start-server-and-test",
    "nodemon",
    "watchexec",
    "chokidar",
    "onchange",
];

/// The launchers that run quoted command lines only. A path among their words is one they watch.
const LINE_LAUNCHERS: &[&str] = &[
    "concurrently",
    "conc",
    "start-server-and-test",
    "nodemon",
    "watchexec",
    "chokidar",
    "onchange",
];

/// The launchers that run the command after their own options as it is typed, on this machine and with
/// its files: `(name, value-taking short flags, long options that take the next word, words of their own
/// before the command)`, as [`WRAPPERS`] has them.
const PLAIN: &[(&str, &str, &[&str], usize)] = &[
    (
        "flock",
        "wE",
        &["--timeout=", "--wait=", "--conflict-exit-code="],
        1,
    ),
    (
        "script",
        "tcIOBTEmo",
        &[
            "--command=",
            "--log-out=",
            "--log-in=",
            "--log-io=",
            "--log-timing=",
        ],
        1,
    ),
    (
        "strace",
        "abeEIoOpPsSuUX",
        &["--output=", "--trace=", "--attach=", "--user=", "--env="],
        0,
    ),
    ("ltrace", "aADeFlnopsuwx", &["--output="], 0),
    ("watch", "nq", &["--interval=", "--equexit="], 0),
    ("fakeroot", "lsib", &["--lib=", "--faked="], 0),
    (
        "unshare",
        "SGRwl",
        &[
            "--root=",
            "--wd=",
            "--setuid=",
            "--setgid=",
            "--map-user=",
            "--map-group=",
        ],
        0,
    ),
    (
        "setpriv",
        "",
        &[
            "--reuid=",
            "--regid=",
            "--groups=",
            "--inh-caps=",
            "--bounding-set=",
        ],
        0,
    ),
    ("firejail", "", &[], 0),
    (
        "systemd-run",
        "upHME",
        &[
            "--unit=",
            "--property=",
            "--description=",
            "--slice=",
            "--setenv=",
            "--uid=",
            "--gid=",
            "--working-directory=",
        ],
        0,
    ),
    ("valgrind", "", &[], 0),
    ("entr", "", &[], 0),
    (
        "dbus-run-session",
        "",
        &["--config-file=", "--dbus-daemon="],
        0,
    ),
    ("taskset", "", &[], 1),
    ("chrt", "TPD", &[], 1),
    ("prlimit", "po", &["--pid=", "--output="], 0),
    ("arch", "h", &[], 0),
    ("sandbox-exec", "fnpD", &[], 0),
    ("pkexec", "", &["--user="], 0),
    ("sg", "", &[], 1),
    (
        "numactl",
        "CNmipP",
        &[
            "--physcpubind=",
            "--cpunodebind=",
            "--membind=",
            "--interleave=",
            "--preferred=",
        ],
        0,
    ),
    ("chpst", "uUbe/nlLmdoprfct", &[], 0),
    ("screen", "cehpSstT", &[], 0),
];

/// The tmux subcommands that start the command after their options, whose flags with a value are
/// [`TMUX_VALUES`].
const TMUX_STARTS: &[&str] = &[
    "new",
    "new-session",
    "neww",
    "new-window",
    "splitw",
    "split-window",
];
const TMUX_VALUES: &str = "cefFlnpstxy";

/// Options of a package runner that take the next word as their value.
const PACKAGE_VALUE_OPTIONS: &[&str] = &["-p", "--package"];

/// Options of a package runner that take no value. One in neither list may take a value, or be a
/// shell string (`npx -c`).
const PACKAGE_OPTIONS: &[&str] = &[
    "-y",
    "--yes",
    "--no",
    "--no-install",
    "-q",
    "--quiet",
    "--silent",
    "--offline",
    "--prefer-offline",
    "--bun",
];

/// What a launcher takes before the command it runs, for the ones whose command is not simply
/// the first word after their options.
struct Grammar {
    launcher: &'static str,
    /// The subcommands that run a command (`tmux new`); empty for a launcher without any.
    subcommands: &'static [&'static str],
    /// Words it takes first (`flock <file>`, `taskset <mask>`, `direnv exec <dir>`).
    operands: usize,
    /// Those words are numbers.
    numbers: bool,
    /// Options that name a session, file, unit or package: the next word is never the command.
    names: &'static [&'static str],
}

const GRAMMARS: &[Grammar] = &[
    grammar("flock", &[], 1, false, &[]),
    grammar("chroot", &[], 1, false, &[]),
    grammar("sg", &[], 1, false, &[]),
    grammar("script", &[], 1, false, &["-I", "-O", "-B", "-T"]),
    grammar("taskset", &[], 1, true, &[]),
    grammar("chrt", &[], 1, true, &[]),
    grammar("tmux", TMUX_RUNS, 0, false, &["-s", "-t", "-n", "-c", "-F"]),
    grammar(
        "screen",
        &[],
        0,
        false,
        &["-S", "-t", "-c", "-p", "-r", "-x"],
    ),
    grammar("strace", &[], 0, false, &["-o", "-p"]),
    grammar("ltrace", &[], 0, false, &["-o", "-p", "-u"]),
    grammar(
        "systemd-run",
        &[],
        0,
        false,
        &["-u", "--unit", "-p", "--property"],
    ),
    // It runs the string after `--run` or `--command`; its other words are packages.
    grammar("nix-shell", &["--run", "--command"], 0, false, &[]),
];

/// tmux subcommands that run a command or type one into a shell.
const TMUX_RUNS: &[&str] = &[
    "new",
    "new-session",
    "neww",
    "new-window",
    "splitw",
    "split-window",
    "respawnp",
    "respawn-pane",
    "send",
    "send-keys",
];

const fn grammar(
    launcher: &'static str,
    subcommands: &'static [&'static str],
    operands: usize,
    numbers: bool,
    names: &'static [&'static str],
) -> Grammar {
    Grammar {
        launcher,
        subcommands,
        operands,
        numbers,
        names,
    }
}

/// The short flags of GNU and BSD `xargs` that take a value.
pub(super) const XARGS_VALUES: &str = "ILnPsdEaJRS";

/// Wrappers: `(name, value-taking short flags, long options, positionals before the command)`.
/// The long options are all of the wrapper's, so that an abbreviation reads as getopt_long reads
/// it ([`long_option`]); one ending in `=` takes the next word as its value (one whose value is
/// optional takes it only after `=`). Unknown flags of a wrapper are taken as boolean.
pub(super) const WRAPPERS: &[(&str, &str, &[&str], usize)] = &[
    (
        "env",
        "uCSPLU",
        &[
            "--unset=",
            "--chdir=",
            "--split-string=",
            "--ignore-environment",
            "--null",
            "--debug",
            "--block-signal",
            "--default-signal",
            "--ignore-signal",
            "--list-signal-handling",
            "--help",
            "--version",
        ],
        0,
    ),
    (
        "sudo",
        // `-h` takes a host only when it is attached (`-hHOST`); alone it is `--help`.
        "aCcDgpRrTtUu",
        &[
            "--askpass",
            "--auth-type=",
            "--background",
            "--bell",
            "--close-from=",
            "--login-class=",
            "--chdir=",
            "--preserve-env",
            "--edit",
            "--group=",
            "--set-home",
            "--help",
            "--host=",
            "--login",
            "--remove-timestamp",
            "--reset-timestamp",
            "--list",
            "--no-update",
            "--non-interactive",
            "--preserve-groups",
            "--prompt=",
            "--chroot=",
            "--role=",
            "--stdin",
            "--shell",
            "--type=",
            "--command-timeout=",
            "--other-user=",
            "--user=",
            "--version",
            "--validate",
        ],
        0,
    ),
    ("doas", "aCu", &[], 0),
    ("nohup", "", &["--help", "--version"], 0),
    ("nice", "n", &["--adjustment=", "--help", "--version"], 0),
    ("time", "fo", TIME_LONGS, 0),
    ("gtime", "fo", TIME_LONGS, 0),
    ("command", "", &[], 0),
    ("builtin", "", &[], 0),
    ("exec", "a", &[], 0),
    ("timeout", "sk", TIMEOUT_LONGS, 1),
    ("gtimeout", "sk", TIMEOUT_LONGS, 1),
    (
        "stdbuf",
        "ioe",
        &["--input=", "--output=", "--error=", "--help", "--version"],
        0,
    ),
    (
        "xargs",
        XARGS_VALUES,
        &[
            "--arg-file=",
            "--delimiter=",
            "--max-args=",
            "--max-procs=",
            "--max-chars=",
            "--process-slot-var=",
            "--replace",
            "--max-lines",
            "--eof",
            "--null",
            "--open-tty",
            "--interactive",
            "--no-run-if-empty",
            "--show-limits",
            "--verbose",
            "--exit",
            "--help",
            "--version",
        ],
        0,
    ),
    (
        "setsid",
        "",
        &["--ctty", "--fork", "--wait", "--help", "--version"],
        0,
    ),
    ("unbuffer", "", &[], 0),
    ("chronic", "", &[], 0),
    (
        "ionice",
        "cnpPu",
        &[
            "--class=",
            "--classdata=",
            "--pid=",
            "--pgid=",
            "--uid=",
            "--ignore",
            "--help",
            "--version",
        ],
        0,
    ),
    ("caffeinate", "tw", &[], 0),
    ("coproc", "", &[], 0),
    // zsh precommand modifiers.
    ("noglob", "", &[], 0),
    ("nocorrect", "", &[], 0),
    ("repeat", "", &[], 1),
];

/// GNU `time`'s long options ([`WRAPPERS`]).
const TIME_LONGS: &[&str] = &[
    "--format=",
    "--output=",
    "--append",
    "--portability",
    "--quiet",
    "--verbose",
    "--help",
    "--version",
];

/// GNU `timeout`'s long options ([`WRAPPERS`]).
const TIMEOUT_LONGS: &[&str] = &[
    "--signal=",
    "--kill-after=",
    "--foreground",
    "--preserve-status",
    "--verbose",
    "--help",
    "--version",
];

/// The long option `text` (`--name` or `--name=value`) is among `longs` (spelled as in
/// [`WRAPPERS`]), as getopt_long reads it: the one it spells, else the only one it begins; with
/// whether that one takes the next word as its value. `None` for none, or for several, which
/// getopt_long refuses.
pub(super) fn long_option<'a>(text: &str, longs: &[&'a str]) -> Option<(&'a str, bool)> {
    let name = text.split_once('=').map_or(text, |(name, _)| name);
    if name.len() < 3 {
        return None;
    }
    let bare = |long: &&'a str| long.strip_suffix('=').unwrap_or(long);
    if let Some(exact) = longs.iter().find(|long| bare(long) == name) {
        return Some((bare(exact), exact.ends_with('=')));
    }
    let mut begun = longs.iter().filter(|long| bare(long).starts_with(name));
    match (begun.next(), begun.next()) {
        (Some(only), None) => Some((bare(only), only.ends_with('='))),
        _ => None,
    }
}

/// `ssh`'s short options that take a value.
pub(super) const SSH_VALUES: &str = "BbcDEeFIiJLlmOopQRSWw";

/// rsync's short options that take a value.
const RSYNC_VALUES: &str = "BefMT@";

/// The ssh settings whose value is a command line this machine runs with a shell.
const SSH_RUNS: &[&str] = &["proxycommand", "localcommand", "knownhostscommand"];

/// The options of `program` (`ssh`, `scp` or `sftp`) that take a value, with it, read up to the first
/// operand as their getopt does: (`o`, `ProxyCommand=…`) for `-o ProxyCommand=…`, `-oProxyCommand=…`
/// or `-qo …`. ssh reads its options after the host too, up to the remote command.
fn ssh_options(program: &str, args: &[Word]) -> Vec<(char, Word)> {
    let values = match program {
        "ssh" => SSH_VALUES,
        "scp" => "cDFiJloPSX",
        "sftp" => "BbcDFiJloPRSs",
        _ => return Vec::new(),
    };
    let mut options = Vec::new();
    let mut i = 0;
    let mut host = program != "ssh";
    while let Some(word) = args.get(i) {
        i += 1;
        let text = word.text.as_str();
        if text == "--" || text == "-" {
            break;
        }
        if !text.starts_with('-') {
            if std::mem::replace(&mut host, true) {
                break;
            }
            continue;
        }
        let cluster = text.get(1..).unwrap_or_default();
        let Some((at, letter)) = cluster.char_indices().find(|(_, c)| values.contains(*c)) else {
            continue;
        };
        let rest = cluster.get(at + 1..).unwrap_or_default();
        let value = match rest.is_empty() {
            true => {
                i += 1;
                args.get(i - 1).cloned()
            }
            false => Some(Word {
                text: rest.to_string(),
                ..word.clone()
            }),
        };
        options.extend(value.map(|value| (letter, value)));
    }
    options
}

/// The config files `ssh`, `scp` or `sftp` is told to read (`-F FILE`), as written.
pub(crate) fn ssh_config_files(program: &str, args: &[Word]) -> Vec<String> {
    let options = ssh_options(program, args).into_iter();
    options
        .filter(|(letter, _)| *letter == 'F')
        .map(|(_, file)| file.text)
        .collect()
}

/// The command line an ssh setting has this machine run with a shell: the value of a key in
/// [`SSH_RUNS`] (`ProxyCommand=…`, `LocalCommand …`, any case), unless it is `none`.
pub(crate) fn ssh_setting_command(setting: &str) -> Option<&str> {
    let setting = setting.trim_start();
    let end = setting.find(['=', ' ', '\t']).unwrap_or(setting.len());
    let (key, command) = setting.split_at(end);
    let command = command.trim_start_matches([' ', '\t']);
    let command = command.strip_prefix('=').unwrap_or(command).trim();
    let runs = SSH_RUNS.contains(&key.to_ascii_lowercase().as_str());
    (runs && !command.is_empty() && !command.eq_ignore_ascii_case("none")).then_some(command)
}

/// The command lines the options of `program` (`ssh`, `scp`, `sftp` or `rsync`) have this machine
/// run: an `-o` setting ([`ssh_setting_command`]), and rsync's `-e`/`--rsh` line.
pub(super) fn local_commands(program: &str, args: &[Word]) -> Vec<Word> {
    let line = |word: &Word, text: &str| Word {
        text: text.to_string(),
        ..word.clone()
    };
    if program == "rsync" {
        let mut lines = Vec::new();
        for (i, word) in args.iter().enumerate() {
            let text = word.text.as_str();
            if let Some(value) = text.strip_prefix("--rsh=") {
                lines.push(line(word, value));
                continue;
            }
            if text == "--rsh" {
                lines.extend(args.get(i + 1).cloned());
                continue;
            }
            // `-e cmd`, `-avze cmd`, `-ecmd`: the first letter that takes a value takes the rest of
            // the word, or the next word.
            let Some(cluster) = text.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
                continue;
            };
            let Some(at) = cluster.find(|c| RSYNC_VALUES.contains(c)) else {
                continue;
            };
            if !cluster[at..].starts_with('e') {
                continue;
            }
            match &cluster[at + 1..] {
                "" => lines.extend(args.get(i + 1).cloned()),
                value => lines.push(line(word, value)),
            }
        }
        return lines;
    }
    let options = ssh_options(program, args).into_iter();
    let settings = options.filter(|(letter, _)| *letter == 'o');
    settings
        .filter_map(|(_, value)| ssh_setting_command(&value.text).map(|c| line(&value, c)))
        .collect()
}

/// What a shell invocation runs.
pub(super) enum ShellInput<'w> {
    /// The `-c` script.
    Script(&'w Word),
    /// A script file (or process substitution).
    File(&'w Word),
    /// Its standard input.
    Stdin,
}

/// Whether `words`, whose program is `program`, are a multi-call binary running the applet named
/// next (`busybox wget …`, `toybox nc …`); their own options start with `-` (`busybox --list`).
pub(super) fn runs_applet(program: &str, words: &[Word]) -> bool {
    matches!(program, "busybox" | "toybox")
        && words.get(1).is_some_and(|w| !w.text.starts_with('-'))
}

/// The arguments of the shell `busybox` runs (`busybox sh -c …`); `args` for any other shell.
pub(super) fn shell_args<'w>(program: &str, args: &'w [Word]) -> &'w [Word] {
    if program != "busybox" {
        return args;
    }
    match args.first().map(|w| base_name(&w.text)) {
        Some(sh) if SHELLS.contains(&sh.as_str()) => args.get(1..).unwrap_or_default(),
        _ => args,
    }
}

/// The script a shell runs with `-c` (`sh -c S`, `bash -ec S`, `bash -c -- S`, `busybox sh -c
/// S`), found the way the shell finds it; `None` for a program that is not a shell, or a shell
/// given no `-c` script.
pub(crate) fn c_script<'w>(program: &str, args: &'w [Word]) -> Option<&'w Word> {
    if !SHELLS.contains(&program) {
        return None;
    }
    match shell_script(shell_args(program, args)) {
        ShellInput::Script(script) => Some(script),
        _ => None,
    }
}

/// Whether a shell only checks the syntax of its script `file` (`bash -n x.sh`).
pub(super) fn only_checks(args: &[Word], file: &Word) -> bool {
    let options = args.iter().take_while(|w| !std::ptr::eq(*w, file));
    options
        .filter_map(|w| w.text.strip_prefix('-'))
        .any(|option| !option.starts_with('-') && option.contains('n'))
}

/// Find a shell's input among its arguments: `-c SCRIPT` (also in a cluster: `-lc`, `-ec`),
/// else stdin under `-s` (the words after it are positional parameters), else the first
/// non-option word, else stdin.
pub(super) fn shell_script(args: &[Word]) -> ShellInput<'_> {
    let mut wants_script = false;
    let mut reads_stdin = false;
    let mut i = 0;
    while let Some(word) = args.get(i) {
        i += 1;
        let text = word.text.as_str();
        if text == "--" {
            break;
        }
        if text.starts_with('-') || text.starts_with('+') {
            if !text.starts_with("--") {
                wants_script |= text.contains('c');
                reads_stdin |= text.starts_with('-') && text.contains('s');
                // `-euo pipefail`: each takes the name of an option, which zsh may have attached.
                for _ in text.matches(['o', 'O']) {
                    let name = args.get(i).filter(|w| !w.text.starts_with(['-', '+']));
                    i += usize::from(name.is_some());
                }
            } else if matches!(text, "--rcfile" | "--init-file") {
                i += 1;
            }
            continue;
        }
        return match (wants_script, reads_stdin) {
            (true, _) => ShellInput::Script(word),
            (false, true) => ShellInput::Stdin,
            (false, false) => ShellInput::File(word),
        };
    }
    match args.get(i) {
        Some(word) if wants_script => ShellInput::Script(word),
        Some(_) if reads_stdin => ShellInput::Stdin,
        Some(word) => ShellInput::File(word),
        None => ShellInput::Stdin,
    }
}

/// The value of `env -S`/`--split-string`, if given, and the index of the word after it. `words` are
/// `env` and its options ([`wrapper_len`]), read as getopt reads them: in a cluster (`-iS`, `-uX`) the
/// first short that takes a value takes the rest of the word, or the next word.
pub(super) fn env_split_string(words: &[Word]) -> Option<(String, usize)> {
    let &(_, shorts, longs, _) = WRAPPERS.iter().find(|(name, ..)| *name == "env")?;
    let mut i = 1;
    while let Some(word) = words.get(i) {
        let text = word.text.as_str();
        i += 1;
        let (split, value) = if text.starts_with("--") {
            let Some((name, valued)) = long_option(text, longs) else {
                continue;
            };
            let attached = text.split_once('=').map(|(_, value)| value);
            if !valued || (attached.is_none() && name != "--split-string") {
                continue;
            }
            (name == "--split-string", attached)
        } else {
            let cluster = text.strip_prefix('-').unwrap_or_default();
            let Some(at) = cluster.find(|c| shorts.contains(c)) else {
                continue;
            };
            let rest = &cluster[at + 1..];
            (
                cluster[at..].starts_with('S'),
                Some(rest).filter(|r| !r.is_empty()),
            )
        };
        let value = match value {
            Some(value) => value.to_string(),
            None => {
                i += 1;
                words.get(i - 1)?.text.clone()
            }
        };
        if split {
            return Some((value, i));
        }
    }
    None
}

/// Whether `text` spells xargs's `--arg-file` as getopt accepts it: any prefix from `--a`, the
/// only one of its long options that begins so.
fn is_xargs_arg_file(text: &str) -> bool {
    text.len() >= "--a".len() && "--arg-file".starts_with(text)
}

/// The `-a F`, `-aF`, `--arg-file F` and `--arg-file=F` values (long form abbreviated down to
/// `--arg`) among `xargs`'s own words.
pub(super) fn xargs_arg_files(words: &[Word]) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = words.iter().skip(1).map(|w| w.text.as_str());
    while let Some(text) = iter.next() {
        if let Some((flag, value)) = text.split_once('=') {
            if is_xargs_arg_file(flag) {
                out.push(value.to_string());
            }
        } else if is_xargs_arg_file(text) {
            out.extend(iter.next().map(str::to_string));
        } else if let Some(cluster) = text.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            // A short cluster: the first value-taking short consumes the rest or the next word.
            if let Some(pos) = cluster.find(|c| XARGS_VALUES.contains(c)) {
                let (_, rest) = cluster.split_at(pos);
                let mut chars = rest.chars();
                let short = chars.next();
                let value = match chars.as_str() {
                    "" => iter.next().unwrap_or_default(),
                    v => v,
                };
                if short == Some('a') && !value.is_empty() {
                    out.push(value.to_string());
                }
            }
        }
    }
    out
}

/// Words a wrapper takes before its command (its own name included).
pub(super) fn wrapper_len(
    words: &[Word],
    shorts: &str,
    longs: &[&str],
    positionals: usize,
) -> usize {
    let mut i = 1;
    while let Some(word) = words.get(i) {
        let text = word.text.as_str();
        if text == "--" {
            i += 1;
            break;
        }
        if assignment_name(word).is_some() {
            // `env FOO=1 cmd`: left for the assignment pass.
            break;
        }
        // `env -` is `env -i`.
        let ignores = text == "-" && words.first().is_some_and(|w| base_name(&w.text) == "env");
        if !text.starts_with('-') || (text == "-" && !ignores) {
            break;
        }
        i += 1;
        if text.starts_with("--") {
            let valued = long_option(text, longs).is_some_and(|(_, valued)| valued);
            if !text.contains('=') && valued {
                i += 1;
            }
            continue;
        }
        // A short cluster: the first value-taking short consumes the rest or the next word.
        let cluster = text.get(1..).unwrap_or_default();
        if let Some(pos) = cluster.find(|c| shorts.contains(c)) {
            if pos + 1 == cluster.len() {
                i += 1;
            }
        }
    }
    i.saturating_add(positionals)
}

/// The index in a command's `words` where one that it runs starts, when the parser records that
/// one too, beside it ([`carriers`]): `pnpm exec solana …`. An interpreter's words are its
/// script's.
pub(crate) fn carried_at(words: &[Word]) -> Option<usize> {
    carriers::carried(words, false).map(|carried| carried.at)
}

/// Finish a command another one runs, recorded beside it.
pub(super) fn finish_carried(command: Pending, depth: usize, out: &mut Parsed) -> Reads {
    if depth >= MAX_DEPTH {
        out.unparseable = true;
        out.too_deep = true;
        return Reads::Data;
    }
    finish_command(command, true, depth + 1, out)
}

/// A launcher's command: from the first solana-family word on (to `;` or `+` for `find`; fd's
/// as the find reader reads them), with the standard input `carried` gives it. Returns what that
/// command reads from it.
pub(super) fn launch(
    args: &[Word],
    program: &str,
    carried: &dyn Fn(Vec<Word>) -> Pending,
    depth: usize,
    out: &mut Parsed,
) -> Reads {
    let subs = carried(Vec::new()).subs;
    if matches!(program, "su" | "runuser") {
        // `su -c 'cmd'`, `su -lc 'cmd'`, `su --comm='cmd'`: a script.
        for script in su_scripts(args) {
            run_line(out, &script, &subs, depth);
        }
        return Reads::Data;
    }
    // A literal argument holding a command line (`watch 'solana …'`, `tmux new 'solana …'`,
    // `nix-shell --run '…'`, `parallel ::: '…'`) is run by a shell: parse it as a script.
    // What `find` has before its first program are its starts and tests, which nothing runs.
    let runs = |w: &Word| matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
    let tests = match FINDS.contains(&program) {
        true => args.iter().position(runs).unwrap_or(args.len()),
        false => 0,
    };
    for word in &args[tests..] {
        // `--exec='docker run …'`
        let attached = word.text.split_once('=').filter(|(option, _)| {
            option.starts_with("--") && !option.contains(char::is_whitespace)
        });
        let line = attached.map_or(word.text.as_str(), |(_, value)| value);
        let one_variable = line.starts_with('$') && word.quoted;
        if line.contains([' ', '\t', '\n', ';']) || one_variable {
            let line = Word {
                text: line.to_string(),
                ..word.clone()
            };
            run_line(out, &line, &subs, depth);
        }
    }
    if FDS.contains(&program) {
        // Each program of `-x`/`--exec` and `-X`/`--exec-batch`, whatever it is.
        let mut reads = None;
        for words in finddelete::fd_programs(args) {
            if let Some(file) = words.first().filter(|w| runs_file(w)) {
                executed(out, By::Itself, Some(&file.text));
                written::read_back(out, &file.text, false, depth);
            }
            if !words.is_empty() {
                let read = run_program(words, carried, depth, out);
                reads.get_or_insert(read);
            }
        }
        return reads.unwrap_or(Reads::Data);
    }
    let start = launched(args, program);
    if start.is_none() {
        let mut reads = None;
        for words in as_typed(args, program) {
            let read = finish_carried(carried(words), depth, out);
            reads.get_or_insert(read);
        }
        if let Some(reads) = reads {
            return reads;
        }
    }
    if let Some(file) = launched_file(args, program) {
        executed(out, By::Itself, Some(&file.text));
        written::read_back(out, &file.text, false, depth);
    }
    if FINDS.contains(&program) {
        // Each `-exec`, `-execdir`, `-ok` and `-okdir` runs the command its words spell, whatever
        // it is.
        let clauses = args.iter().enumerate().filter(|(_, w)| runs(w));
        let starts: Vec<usize> = clauses.map(|(at, _)| at + 1).collect();
        for clause in starts {
            if Some(clause) != start && args.get(clause).is_some() {
                launched_command(args, clause, program, carried, depth, out);
            }
        }
    }
    let Some(start) = start else {
        return Reads::Data;
    };
    launched_command(args, start, program, carried, depth, out)
}

/// The commands that a launcher of [`PLAIN`], tmux or `parallel` runs, each as if it were typed: every
/// guard reads `flock l rm -rf x` as `rm -rf x`. None where the line gives it a line in quotes, which
/// [`launch`] has read by then, or no command.
fn as_typed(args: &[Word], program: &str) -> Vec<Vec<Word>> {
    let named = |args: &[Word]| -> Vec<Word> {
        let program = std::iter::once(Word::spelled(program));
        program.chain(args.iter().cloned()).collect()
    };
    let start = match program {
        "parallel" => return parallel_runs(&named(args)),
        // `cargo watch` is read with the other one's name.
        "watch" if args.first().is_some_and(|w| w.text == "watch") => None,
        "tmux" => {
            let starts = |w: &Word| TMUX_STARTS.contains(&w.text.as_str());
            let sub = args.iter().position(starts);
            sub.map(|sub| sub + wrapper_len(&args[sub..], TMUX_VALUES, &[], 0))
        }
        _ => PLAIN
            .iter()
            .find(|(name, ..)| *name == program)
            .map(|(_, shorts, longs, own)| wrapper_len(&named(args), shorts, longs, *own) - 1),
    };
    let Some(start) = start else {
        return Vec::new();
    };
    let words = args.get(start..).unwrap_or_default();
    let command = |w: &Word| !w.text.starts_with('-') && !w.text.contains(char::is_whitespace);
    match words.first().is_some_and(command) {
        true => vec![words.to_vec()],
        false => Vec::new(),
    }
}

/// The commands that `words`, a `parallel`, runs, as `xargs` would: on what its `:::` lists, or on the
/// lines it reads where it lists nothing. A command in quotes is a line for a shell.
fn parallel_runs(words: &[Word]) -> Vec<Vec<Word>> {
    let (given, fill) = parallel_command(words);
    let mut command = given.to_vec();
    let line = match given {
        // Each line it reads is a command, or each text after `:::`, which [`launch`] has read.
        [] if words.iter().any(|w| w.text.starts_with(":::")) => return Vec::new(),
        [] => return vec![vec![Word::spelled("sh")]],
        [one] => one.text.contains(char::is_whitespace),
        _ => false,
    };
    if line {
        command.splice(..0, ["sh", "-c"].map(Word::spelled));
    }
    let fills = [fill.as_deref().unwrap_or("{}"), "{1}"];
    let placed = |fill: &&&str| command.iter().any(|w| w.text.contains(**fill));
    let mut own = vec![Word::spelled("xargs")];
    match fills.iter().find(placed) {
        Some(fill) => own.extend([Word::spelled("-I"), Word::spelled(fill)]),
        // It adds what it reads to the end of the line for the shell.
        None if line => {
            command[2].text.push_str(" {}");
            own.extend([Word::spelled("-I"), Word::spelled("{}")]);
        }
        None => {}
    }
    let lists = |w: &Word| matches!(w.text.as_str(), ":::" | ":::+");
    let files = |w: &Word| matches!(w.text.as_str(), "::::" | "::::+");
    let listed: Vec<&Word> = words
        .iter()
        .skip_while(|w| !(lists(w) || files(w)))
        .collect();
    if listed.is_empty() || listed.iter().any(|w| files(w)) {
        own.extend(command);
        return vec![own];
    }
    let items = listed.into_iter().filter(|w| !lists(w));
    let items: Vec<Word> = items.cloned().collect();
    let mut runs = Handing::of(&own).runs(&command, &items);
    for run in &mut runs {
        // What `xargs` adds, as the guards know it.
        run.push(Word {
            text: "$XARGS".to_string(),
            dynamic: true,
            splits: true,
            ..Word::default()
        });
    }
    runs
}

/// Record the command a launcher runs from `args[start]` on (to `;` or `+` for `find`). Returns what
/// it reads from the standard input `carried` gives it.
fn launched_command(
    args: &[Word],
    start: usize,
    program: &str,
    carried: &dyn Fn(Vec<Word>) -> Pending,
    depth: usize,
    out: &mut Parsed,
) -> Reads {
    let finder = FINDS.contains(&program);
    let words: Vec<Word> = args
        .iter()
        .skip(start)
        .take_while(|w| !(finder && matches!(w.text.as_str(), ";" | "+")))
        .cloned()
        .collect();
    run_program(words, carried, depth, out)
}

/// Record `words`, a command a launcher runs. Returns what it reads from the standard input
/// `carried` gives it.
fn run_program(
    mut words: Vec<Word>,
    carried: &dyn Fn(Vec<Word>) -> Pending,
    depth: usize,
    out: &mut Parsed,
) -> Reads {
    if words.first().is_some_and(shell_word) {
        return finish_carried(carried(words), depth, out);
    }
    // Launchers substitute arguments (`{}`, `:::`): what follows is unknowable.
    words.push(Word {
        text: "$LAUNCHER".to_string(),
        dynamic: true,
        splits: true,
        ..Word::default()
    });
    out.steps.push(Step::Run(out.commands.len()));
    if out.machine {
        out.in_machine.push(out.commands.len());
    }
    out.commands.push(SimpleCommand {
        words,
        indirect: true,
        writes_file: false,
        canonical: false,
    });
    out.order.recorded(out.commands.len());
    Reads::Data
}

/// The file that a launcher runs (`tmux new -d ./x.sh`, `find … -exec ./x.sh {} \;`): a path where its
/// command starts.
fn launched_file<'w>(args: &'w [Word], program: &str) -> Option<&'w Word> {
    if LINE_LAUNCHERS.contains(&program) {
        return None;
    }
    let words = args.get(launched_from(args, program)?..)?;
    let grammar = GRAMMARS.iter().find(|g| g.launcher == program);
    let is_command = |at: usize| {
        let names = |w: &Word| grammar.is_some_and(|g| g.names.contains(&w.text.as_str()));
        // `script -qc ./x.sh log`
        let line =
            |w: &Word| program == "script" && w.text.starts_with('-') && w.text.ends_with('c');
        let before = at.checked_sub(1).and_then(|before| words.get(before));
        before.is_some_and(line) || !before.is_some_and(names) && command_starts(words, at, grammar)
    };
    let mut files = words.iter().enumerate();
    let file = files.find(|(at, w)| runs_file(w) && is_command(*at));
    file.map(|(_, word)| word)
}

/// Whether `word`, where a launcher's command starts, is the path of a file it runs.
fn runs_file(word: &Word) -> bool {
    word.text.contains('/') && !word.text.starts_with('-') && !word.text.contains(' ')
}

/// The long options of util-linux `su` and `runuser` ([`long_option`]).
const SU_LONGS: &[&str] = &[
    "--command=",
    "--session-command=",
    "--group=",
    "--supp-group=",
    "--shell=",
    "--whitelist-environment=",
    "--user=",
    "--login",
    "--preserve-environment",
    "--pty",
    "--fast",
    "--help",
    "--version",
];

/// The scripts `su` or `runuser` hands its shell: the value of `-c` in a cluster of its short
/// options (`-c CMD`, `-lc CMD`, `-cCMD`), of `--command` or `--session-command` however
/// abbreviated, anywhere on its line (what follows `--` is the shell's, which reads `-c` too).
fn su_scripts(args: &[Word]) -> Vec<Word> {
    const VALUES: &str = "cgGswu";
    let mut scripts = Vec::new();
    let mut i = 0;
    while let Some(word) = args.get(i) {
        i += 1;
        let text = word.text.as_str();
        if text.starts_with("--") && text.len() > 2 {
            let Some((name, valued)) = long_option(text, SU_LONGS) else {
                continue;
            };
            let script = matches!(name, "--command" | "--session-command");
            let value = match text.split_once('=') {
                Some((_, value)) => Some(Word {
                    text: value.to_string(),
                    ..word.clone()
                }),
                None if valued => {
                    i += 1;
                    args.get(i - 1).cloned()
                }
                None => None,
            };
            scripts.extend(value.filter(|_| script));
            continue;
        }
        let Some(cluster) = text.strip_prefix('-').filter(|c| !c.is_empty()) else {
            continue;
        };
        if let Some(at) = cluster.find(|c| VALUES.contains(c)) {
            let rest = &cluster[at + 1..];
            let value = match rest.is_empty() {
                true => {
                    i += 1;
                    args.get(i - 1).cloned()
                }
                false => Some(Word {
                    text: rest.to_string(),
                    ..word.clone()
                }),
            };
            if cluster[at..].starts_with('c') {
                scripts.extend(value);
            }
        }
    }
    scripts
}

/// Where the command that a launcher runs may start: behind `-exec` and the like for `find` and
/// its look-alikes.
fn launched_from(args: &[Word], program: &str) -> Option<usize> {
    if !FINDS.contains(&program) {
        return Some(0);
    }
    let runs = |w: &Word| matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
    args.iter().position(runs).map(|at| at + 1)
}

/// The index in a launcher's `args` of the solana-family program or shell it runs. A word named
/// like a program is often a path, a session or a package instead (`npx tiged org/anchor`, `find
/// programs/anchor`, `asdf install solana`, `tmux new -s anchor`), so its place decides:
///
/// - `find` and its look-alikes run what follows `-exec`, `-execdir`, `-ok` or `-okdir`;
/// - elsewhere a word named like a CLI is the program when one of the CLI's subcommands or an
///   expansion follows it ([`runs_subcommand`]), or when the launcher's command starts there
///   ([`starts_command`]).
fn launched(args: &[Word], program: &str) -> Option<usize> {
    let cli = |w: &Word| {
        // An argument with whitespace is a command line, read as one by the caller.
        !w.text.contains(char::is_whitespace) && FAMILY.contains(&base_name(&w.text).as_str())
    };
    let from = launched_from(args, program)?;
    let words = args.get(from..)?;
    let grammar = GRAMMARS.iter().find(|g| g.launcher == program);
    let named = |at: usize| {
        at.checked_sub(1)
            .and_then(|before| words.get(before))
            .is_some_and(|w| grammar.is_some_and(|g| g.names.contains(&w.text.as_str())))
    };
    words
        .iter()
        .enumerate()
        .position(|(at, w)| shell_word(w) || (cli(w) && runs_subcommand(words, at, named(at))))
        .or_else(|| {
            words
                .iter()
                .enumerate()
                .position(|(at, w)| cli(w) && !named(at) && starts_command(words, at, grammar))
        })
        .map(|at| from.saturating_add(at))
}

/// Most words of options before a subcommand or a command.
const MAX_BEFORE: usize = 32;

/// Whether one of the solana CLIs' subcommands, or an expansion that may be one, follows
/// `words[at]` past its options (`solana -u m transfer`). A word after an option may be the
/// option's value. An expansion says nothing after a word that is an option's value (`named`).
pub(super) fn runs_subcommand(words: &[Word], at: usize, named: bool) -> bool {
    let mut after_option = false;
    for word in words.iter().skip(at.saturating_add(1)).take(MAX_BEFORE) {
        let text = word.text.to_ascii_lowercase();
        let verb = !text.contains(['.', '/'])
            && (is_value_verb(&text) || LOCAL_VERBS.contains(&text.as_str()));
        if verb || (word.dynamic && !named) {
            return true;
        }
        let option = text.starts_with('-');
        if !option && !after_option {
            return false;
        }
        after_option = option;
    }
    false
}

/// Whether the command of a launcher starts at `words[at]` ([`command_starts`]) and has a word after it.
fn starts_command(words: &[Word], at: usize, grammar: Option<&Grammar>) -> bool {
    let next = words.get(at.saturating_add(1));
    command_starts(words, at, grammar) && next.is_some_and(|w| !w.text.starts_with('-'))
}

/// Whether the command of a launcher starts at `words[at]`: the words before are options or what may be
/// their values, `--`, assignments and wrappers (`env A=1`), and what its `grammar` takes first.
fn command_starts(words: &[Word], at: usize, grammar: Option<&Grammar>) -> bool {
    if at > MAX_BEFORE {
        return false;
    }
    let mut before = words.get(..at).unwrap_or_default();
    let mut operands = 0usize;
    if let Some(grammar) = grammar {
        operands = grammar.operands;
        if !grammar.subcommands.is_empty() {
            let runs = |w: &Word| grammar.subcommands.contains(&w.text.as_str());
            let Some(sub) = before.iter().position(runs) else {
                return false;
            };
            before = before.get(sub.saturating_add(1)..).unwrap_or_default();
        }
    }
    if let Some(end) = before.iter().rposition(|w| w.text == "--") {
        before = before.get(end.saturating_add(1)..).unwrap_or_default();
        operands = 0;
    }
    let mut after_option = false;
    for word in before {
        let text = word.text.as_str();
        if text.starts_with('-') {
            after_option = true;
            continue;
        }
        let number = text.starts_with(|c: char| c.is_ascii_digit());
        let operand = operands > 0 && grammar.is_some_and(|g| g.numbers == number);
        if operand {
            // Also after an option, which may take no value (`flock -n file`).
            operands = operands.saturating_sub(1);
        } else if !after_option
            && assignment_name(word).is_none()
            && !WRAPPERS.iter().any(|(name, ..)| *name == text)
        {
            return false;
        }
        after_option = false;
    }
    operands == 0
}

/// The index in a package runner's `args` (`npx`, `pnpm exec`, `bun x`, …) of the package or
/// command it runs: its first word that is no option or an option's value. `None` without one,
/// behind an option in neither list, or behind an expansion.
pub(crate) fn package_word(args: &[Word]) -> Option<usize> {
    let mut at = 0usize;
    loop {
        let word = args.get(at).filter(|w| !w.dynamic)?;
        let text = word.text.as_str();
        if text == "--" {
            at = at.saturating_add(1);
            return args.get(at).filter(|w| !w.dynamic).map(|_| at);
        }
        if !text.starts_with('-') {
            return Some(at);
        }
        let (name, attached) = match text.split_once('=') {
            Some((name, _)) => (name, true),
            None => (text, false),
        };
        at = at.saturating_add(if PACKAGE_VALUE_OPTIONS.contains(&name) {
            if attached {
                1
            } else {
                2
            }
        } else if PACKAGE_OPTIONS.contains(&name) {
            1
        } else {
            return None;
        });
    }
}

/// Whether `program` (a base name) is a shell.
pub fn is_shell(program: &str) -> bool {
    SHELLS.contains(&program)
}

/// Whether `word` names a shell.
pub(super) fn shell_word(word: &Word) -> bool {
    SHELLS.contains(&base_name(&word.text).as_str())
}

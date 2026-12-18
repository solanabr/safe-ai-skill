//! Process-kill guard: a signal sent to every process, or to a coding agent's own processes.
//!
//! Killing one process, or a worker by name (`pkill -f vitest`, `killall node`), is ordinary work
//! and stays silent; these are not:
//!
//! | What | Off | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | `kill` of PID -1 (`kill -9 -1`, `kill -KILL -1`, `kill -- -1`), `killall5` | deny | deny | deny | deny |
//! | `pkill` or `killall` of a coding agent (`claude`, `codex`, `opencode`, `orca`, an install name or one of Orca's helper programs, any case, as the program a word or path names: [`named_agent`]), or `kill` of the PIDs `pgrep`/`pidof` find for one | deny | deny | deny | deny |
//! | `pkill` or `killall` that selects every process: a pattern that matches any name (`.`, `.*`, `''`), `pkill -v` (all but the match), or a user, group, session or terminal with no pattern (`pkill -u "$USER"`, `killall -u me`) | deny | deny | deny | deny |
//!
//! Signal 0, which only checks that a process exists, and the list options (`kill -l`) are not a
//! kill. Positions come from [`shell::parse`], so a commit message naming `pkill claude` is data.
//! A kill run in a virtual machine that shares this machine's home (`orb kill -9 -1`, `colima ssh
//! -- pkill node`) signals that machine's processes and is left to it
//! ([`shell::Parsed::runs_in_machine`]); OrbStack's `mac kill …` runs here and is judged.
//!
//! Known misses: a PID or pattern held in a variable or read from a file, a PID piped in
//! (`pgrep claude | xargs kill`), a kill from a script file, and a `pkill -f` regular expression
//! that reaches an agent without spelling its name as a word (`[c]laude`).

use std::path::Path;

use crate::context::shell::{self, base_name, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::shellcmd;
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Coding agents whose processes a name pattern may not target, and the package names their
/// installs run under (`node_modules/@anthropic-ai/claude-code/cli.js`, the Agent SDKs,
/// `node_modules/opencode-ai/bin/opencode`). Matched as whole words ([`named_agent`]); a
/// name without `-` is matched in a folder only where the folder is the agent's own
/// ([`program_agent`]).
///
/// Orca's helper programs count too, by the names Orca 1.4 ships them under in `Orca.app`
/// (`Contents/MacOS`, `Contents/Resources/bin`, the menu bar app) and in the terminal host it
/// copies to its data folder, and `orca-agent-view`, the plugin folder named in the arguments of
/// every Claude Code session it starts. Orca the exchange's tools (`orca-whirlpools-keeper`,
/// `@orca-so/…`) share only the `orca-` start, which is not enough ([`agent_word`]).
const AGENTS: &[&str] = &[
    "claude",
    "claude-code",
    "claude-agent-sdk",
    "codex",
    "codex-sdk",
    "opencode",
    "opencode-ai",
    "orca",
    "orca-agent-view",
    "orca-keyboard-layout",
    "orca-menu-bar",
    "orca-notification-status",
    "orca-process-footprint",
    "orca-provider-exec",
    "orca-sidecar",
    "orca-socket-owner",
    "orca-terminal-host",
];

/// The platform words of an agent's per-platform binary or package name
/// (`codex-aarch64-apple-darwin`, `opencode-linux-x64-baseline`).
const PLATFORM_WORDS: &[&str] = &[
    "darwin", "linux", "windows", "win32", "apple", "pc", "unknown", "gnu", "musl", "msvc",
    "x86_64", "x64", "aarch64", "arm64", "baseline",
];

/// `pkill` options that take a value (procps and BSD), short and long.
const PKILL_VALUE: &[&str] = &[
    "-g",
    "-G",
    "-s",
    "-t",
    "-u",
    "-U",
    "-P",
    "-F",
    "-O",
    "-r",
    "-j",
    "-M",
    "-N",
    "--signal",
    "--pgroup",
    "--group",
    "--session",
    "--terminal",
    "--euid",
    "--uid",
    "--parent",
    "--pidfile",
    "--older",
    "--runstates",
    "--ns",
    "--nslist",
    "--cgroup",
];

/// `pkill` selectors that, with no pattern, take in every process they cover.
const PKILL_BROAD: &[&str] = &[
    "-g",
    "-G",
    "-s",
    "-t",
    "-u",
    "-U",
    "-j",
    "--pgroup",
    "--group",
    "--session",
    "--terminal",
    "--euid",
    "--uid",
    "--ns",
    "--nslist",
    "--cgroup",
];

/// `killall` options that take a value (psmisc and BSD).
const KILLALL_VALUE: &[&str] = &[
    "-s",
    "-u",
    "-o",
    "-y",
    "-n",
    "-Z",
    "-t",
    "-c",
    "--signal",
    "--user",
    "--older-than",
    "--younger-than",
    "--ns",
    "--context",
];

/// The programs this guard judges.
const KILLERS: &[&str] = &["kill", "pkill", "killall", "killall5"];

fn is_killer(program: &str) -> bool {
    KILLERS.contains(&program)
}

/// Decide a Bash `command` against the kill guard (see the module docs). `None` when it sends no
/// such signal; the same deny at every tier.
pub fn decide(command: &str, _cwd: &Path, _policy: &Policy, _tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let parsed = shell::parse(command);
    // A kill run in a virtual machine of this one signals that machine's processes.
    let here = |&(at, _): &(usize, _)| !parsed.runs_in_machine(at);
    let why = parsed
        .commands
        .iter()
        .enumerate()
        .filter(here)
        .find_map(|(_, cmd)| {
            let at = match is_killer(&cmd.program()) {
                true => 0,
                false => shellcmd::peel(&cmd.words, is_killer)?,
            };
            judge(&cmd.words[at..])
        })?;
    Some(Verdict::Deny(format!(
        "safe-ai-skill kill guard: this {why}; that is denied at every tier, so signal one \
         process by its PID or a worker by its own name, or ask the user to run it themselves."
    )))
}

/// The byte prefilter: `kill` in any case, with quotes and backslashes inside the word skipped
/// (`ki"ll"`, `k\ill`), or ANSI-C quoting. Allocation-free.
pub fn may_concern(command: &str) -> bool {
    let b = command.as_bytes();
    if b.windows(2).any(|w| w == b"$'") {
        return true;
    }
    const NEEDLE: &[u8] = b"kill";
    let skip = |c: u8| matches!(c, b'\\' | b'\'' | b'"');
    'start: for i in 0..b.len() {
        if b[i].to_ascii_lowercase() != NEEDLE[0] {
            continue;
        }
        let mut j = i + 1;
        for &want in &NEEDLE[1..] {
            while j < b.len() && skip(b[j]) {
                j += 1;
            }
            if b.get(j).map(u8::to_ascii_lowercase) != Some(want) {
                continue 'start;
            }
            j += 1;
        }
        return true;
    }
    false
}

/// Why `words` (program `kill`, `pkill`, `killall` or `killall5`) are a broad kill, if they are.
fn judge(words: &[Word]) -> Option<String> {
    let args = words.get(1..).unwrap_or_default();
    match base_name(&words.first()?.text).as_str() {
        "kill" => kill_why(args),
        "pkill" => pkill_why(args),
        "killall" => killall_why(args),
        "killall5" => (!args.iter().any(|w| is_signal_zero(&w.text)))
            .then(|| "runs killall5, which signals every process outside its own session".into()),
        _ => None,
    }
}

/// `kill`: the first argument may name the signal (`-9`, `-KILL`, `-s KILL`, `-n 9`); every
/// argument after it is a PID, where -1 is every process the user may signal.
fn kill_why(args: &[Word]) -> Option<String> {
    let first = args.first().map(|w| w.text.as_str());
    let (signal, mut rest) = match first {
        Some("-l" | "-L" | "--list" | "--table") => return None,
        Some("-s" | "-n" | "--signal") => (
            args.get(1).map(|w| w.text.as_str()),
            args.get(2..).unwrap_or_default(),
        ),
        Some(t) if t.starts_with("--signal=") => (t.strip_prefix("--signal="), &args[1..]),
        Some(t) if t.starts_with('-') && t.len() > 1 && t != "--" => (Some(&t[1..]), &args[1..]),
        _ => (None, args),
    };
    if rest.first().is_some_and(|w| w.text == "--") {
        rest = &rest[1..];
    }
    if signal.is_some_and(|s| s == "0") {
        return None;
    }
    // A lone `kill -1` is read as PID -1 too, as the kit's guard reads it.
    if rest.iter().any(|w| w.text == "-1") || (rest.is_empty() && first == Some("-1")) {
        return Some("runs kill on PID -1, which signals every process the user owns".into());
    }
    rest.iter()
        .any(|w| w.dynamic && finds_agent(&w.text))
        .then(|| "runs kill on the PIDs pgrep or pidof finds for a coding agent".into())
}

/// `pkill`: why its selection is broad or names a coding agent, if it does.
fn pkill_why(args: &[Word]) -> Option<String> {
    let mut patterns: Vec<&str> = Vec::new();
    let mut broad_selector = false;
    let mut inverse = false;
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        i += 1;
        if t == "--" {
            patterns.extend(args[i..].iter().map(|w| w.text.as_str()));
            break;
        }
        if !t.starts_with('-') || t.len() == 1 {
            patterns.push(t);
            continue;
        }
        let o = t.split_once('=').map_or(t, |(o, _)| o);
        if is_signal(&t[1..]) {
            if is_signal_zero(t) {
                return None;
            }
            continue;
        }
        if o == "--signal" {
            let value = match t.split_once('=') {
                Some((_, v)) => Some(v),
                None => {
                    i += 1;
                    args.get(i - 1).map(|w| w.text.as_str())
                }
            };
            if value == Some("0") {
                return None;
            }
            continue;
        }
        if matches!(o, "-v" | "--inverse") {
            inverse = true;
            continue;
        }
        if t.starts_with("--") {
            broad_selector |= PKILL_BROAD.contains(&o);
            if PKILL_VALUE.contains(&o) && !t.contains('=') {
                i += 1;
            }
            continue;
        }
        // A cluster of short flags (`-fx`, `-u0`, `-fu me`): a value letter takes the rest of the
        // word, or the next word.
        for (k, c) in t[1..].char_indices() {
            let flag = format!("-{c}");
            inverse |= c == 'v';
            broad_selector |= PKILL_BROAD.contains(&flag.as_str());
            if PKILL_VALUE.contains(&flag.as_str()) {
                if t[1..].len() == k + 1 {
                    i += 1;
                }
                break;
            }
        }
    }
    if inverse {
        return Some("runs pkill -v, which signals every process but the ones it matches".into());
    }
    broad_pattern("pkill", &patterns, broad_selector)
}

/// `killall`: why its selection is broad or names a coding agent, if it does.
fn killall_why(args: &[Word]) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    let mut user = false;
    let mut regex = false;
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        i += 1;
        if t == "--" {
            names.extend(args[i..].iter().map(|w| w.text.as_str()));
            break;
        }
        if !t.starts_with('-') || t.len() == 1 {
            names.push(t);
            continue;
        }
        let o = t.split_once('=').map_or(t, |(o, _)| o);
        match o {
            // Lists signals, or (BSD) only prints what it would do.
            "-l" | "--list" | "-d" => return None,
            "-r" | "--regexp" | "-m" => regex = true,
            "-u" | "--user" | "-t" => user = true,
            // BSD: only processes named NAME.
            "-c" => {
                names.extend(args.get(i).map(|w| w.text.as_str()));
                i += 1;
                continue;
            }
            "-s" | "--signal" => {
                let value = match t.split_once('=') {
                    Some((_, v)) => Some(v),
                    None => {
                        i += 1;
                        args.get(i - 1).map(|w| w.text.as_str())
                    }
                };
                if value == Some("0") {
                    return None;
                }
                continue;
            }
            _ if is_signal(&t[1..]) => {
                if is_signal_zero(t) {
                    return None;
                }
                continue;
            }
            // A cluster of short options (`-qc claude`, BSD's `-cclaude`): a value letter takes
            // the rest of the word, or the next word.
            _ if !t.starts_with("--") && t.len() > 2 => {
                let cluster = &t[1..];
                for (k, c) in cluster.char_indices() {
                    let rest = &cluster[k + c.len_utf8()..];
                    match c {
                        'l' | 'd' => return None,
                        'r' | 'm' => regex = true,
                        'c' => {
                            names.extend(cluster_value(rest, args, &mut i));
                            break;
                        }
                        's' => {
                            if cluster_value(rest, args, &mut i) == Some("0") {
                                return None;
                            }
                            break;
                        }
                        'u' | 't' | 'o' | 'y' | 'n' | 'Z' => {
                            user |= matches!(c, 'u' | 't');
                            cluster_value(rest, args, &mut i);
                            break;
                        }
                        _ => {}
                    }
                }
                continue;
            }
            _ => {}
        }
        if KILLALL_VALUE.contains(&o) && !t.contains('=') {
            i += 1;
        }
    }
    // A plain name matches only that program; a regular expression may match every one.
    let names: Vec<&str> = if regex {
        names
    } else {
        names.into_iter().filter(|n| !n.is_empty()).collect()
    };
    if !regex && names.iter().all(|n| named_agent(n).is_none()) {
        return (names.is_empty() && user)
            .then(|| "runs killall on every process of a user or terminal".into());
    }
    broad_pattern("killall", &names, user)
}

/// The value of a short option that ends a cluster: the `rest` of its word, else the next word
/// (`args[*i]`, which it takes).
fn cluster_value<'a>(rest: &'a str, args: &'a [Word], i: &mut usize) -> Option<&'a str> {
    if !rest.is_empty() {
        return Some(rest);
    }
    *i += 1;
    args.get(*i - 1).map(|w| w.text.as_str())
}

/// Why a `pkill` or `killall` selection is broad, if it is: a pattern naming a coding agent, a
/// pattern that matches every name, or a whole user, group, session or terminal with no
/// pattern.
fn broad_pattern(program: &str, patterns: &[&str], broad_selector: bool) -> Option<String> {
    if let Some(agent) = patterns.iter().find_map(|p| named_agent(p)) {
        return Some(format!(
            "runs {program} on {agent}, a coding agent's own processes"
        ));
    }
    if patterns.iter().any(|p| matches_everything(p)) {
        return Some(format!(
            "runs {program} with a pattern that matches every process"
        ));
    }
    (patterns.is_empty() && broad_selector)
        .then(|| format!("runs {program} on every process of a user, group, session or terminal"))
}

/// Whether a regular expression `pattern` matches any process name: what is left once anchors
/// and match-anything atoms (`.`, `.*`, `.+`) are taken out is empty.
fn matches_everything(pattern: &str) -> bool {
    let mut rest = pattern.replace(".*", "").replace(".+", "");
    rest.retain(|c| !matches!(c, '^' | '$' | '.' | '(' | ')'));
    rest.is_empty()
}

/// Whether a dynamic `kill` argument finds a coding agent's PIDs (`$(pgrep -f claude)`).
fn finds_agent(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    (lower.contains("pgrep") || lower.contains("pidof")) && named_agent(text).is_some()
}

/// The coding agent a process name or pattern names, if any: one of its words, split at `/`,
/// `.` (not one inside a version number), white space and regular-expression symbols and
/// compared in any case, is in [`AGENTS`], alone or with a dotted version or platform suffix
/// (`claude-code-2.1.300-darwin-arm64`, `codex-aarch64-apple-darwin`), where it names the
/// program ([`program_agent`]). A word that only contains an agent's name (`myclaudeproj`,
/// `orca-whirlpools-keeper`, `orca_keeper`, `claude-501`) is not one, nor is a folder named
/// after one that a path goes on from (`.claude/worktrees/lane-a/node_modules/.bin/next`). A
/// backslash escape is read as the regular expression reads it: `\b`, `\s`, `\<` and the other
/// class and boundary escapes split words, any other escaped character is itself. The words are
/// also read with each `?`- or `*`-quantified character left out, as when it matches nothing
/// (`claudes?`, `clau.*de`).
fn named_agent(pattern: &str) -> Option<&'static str> {
    let mut text: Vec<char> = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('b' | 'B' | 's' | 'S' | 'w' | 'W' | 'd' | 'D' | '<' | '>' | '`' | '\'') => {
                    text.push(' ')
                }
                Some(e) => text.push(e.to_ascii_lowercase()),
                None => {}
            },
            _ => text.push(c.to_ascii_lowercase()),
        }
    }
    let mut shortest: Vec<char> = Vec::with_capacity(text.len());
    let mut i = 0;
    while let Some(&c) = text.get(i) {
        if matches!(text.get(i + 1), Some('?' | '*')) {
            i += 2;
        } else {
            shortest.push(c);
            i += 1;
        }
    }
    [text, shortest].iter().find_map(|t| program_agent(t))
}

/// The [`AGENTS`] entry that `text` (a pattern, lowercased and with its escapes read) names as
/// a program. Each of its words, split at white space, quotes, `|` and parentheses, is read as a
/// path: its program is its last plain name that is no version number, with the parts after
/// it (`claude/.*`, `claude/versions/2.1.300`), and an agent's name counts anywhere there
/// (`claude --resume`, `node .*claude`, `~/.local/bin/claude`). A folder before it does not
/// count where it is named exactly after an agent (`.claude/worktrees/…`, `orca/app/…`), unless
/// it is the agent's own: a package in an npm scope (`@openai/codex/…`), a Homebrew cask or
/// formula (`Caskroom/codex/…`), or a folder of its own after it ([`own_folder`]). Any other
/// folder that names one counts: an install name (`@anthropic-ai/claude-code/cli.js`), a name with
/// a version or platform suffix, an app bundle (`Orca.app/Contents/MacOS`), and a part with
/// regular expression pieces (`Orca[.]app`).
fn program_agent(text: &[char]) -> Option<&'static str> {
    let text: String = text.iter().collect();
    // macOS's data folder is one part of a path, space and all (`Application Support/orca/…`).
    let text = text.replace(APP_DATA, "application-support");
    let apart = |c: char| c.is_whitespace() || matches!(c, '|' | '(' | ')' | '"' | '\'' | '`');
    text.split(apart).find_map(|word| {
        let parts: Vec<&str> = word.split('/').filter(|p| !p.is_empty()).collect();
        let program = parts
            .iter()
            .rposition(|p| plain_name(p) && !version_number(p))
            .unwrap_or(0);
        parts.iter().enumerate().find_map(|(at, part)| {
            let chars: Vec<char> = part.chars().collect();
            let words = words(&chars);
            let agent = words.iter().find_map(|w| agent_word(w))?;
            let folder = at < program
                && plain_name(part)
                && !agent.contains('-')
                && words.len() == 1
                && words[0] == agent;
            let before = at.checked_sub(1).and_then(|i| parts.get(i)).copied();
            let own = parts
                .get(at + 1)
                .is_some_and(|next| own_folder(agent, before, next))
                || before.is_some_and(|b| b.starts_with('@') || matches!(b, "caskroom" | "cellar"));
            (!folder || own).then_some(agent)
        })
    })
}

/// macOS's folder for an app's data, lowercased: Orca keeps its own there (`~/Library/Application
/// Support/orca`).
const APP_DATA: &str = "application support";

/// Whether `next`, the part after a folder named exactly after `agent` (with `before` the part
/// before it), is a folder of the agent's own, or a part that begins one's name as a regular
/// expression cut short does (`claude/version`): the native installer's `versions`; the legacy
/// local installer's `~/.claude/local`; and in Orca's data folder (`~/Library/Application
/// Support/orca`, as a path or with its space or dot read as a regular expression would) its
/// terminal host, `daemon-host`, which `Orca Agents` and `orca-terminal-host` run from, and
/// `daemon`, whose socket and PID files its processes are given. Elsewhere such folders are a
/// user's (`~/orca/daemon/…`), as are Orca's workspaces (`~/orca/workspaces/…`).
fn own_folder(agent: &str, before: Option<&str>, next: &str) -> bool {
    let in_app_data = before.is_some_and(|b| {
        matches!(
            b,
            "application-support" | "application.support" | "application.*support"
        )
    });
    let own: &[&str] = match agent {
        "claude" => &["versions", "local"],
        "orca" if in_app_data => &["versions", "daemon-host", "daemon"],
        _ => &["versions"],
    };
    own.iter().any(|folder| folder.starts_with(next))
}

/// Whether a part of a path pattern is a plain name: a letter or digit, and nothing a regular
/// expression repeats or chooses with (`.*`, `x?`, `[a-z]`, `{2}`).
fn plain_name(part: &str) -> bool {
    part.chars().any(|c| c.is_ascii_alphanumeric())
        && !part.contains(['*', '+', '?', '{', '}', '[', ']', '\\'])
}

/// Whether a part of a path is a version number (`2`, `2.1.300`).
fn version_number(part: &str) -> bool {
    part.split('.')
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The words of `text`: runs of letters, digits, `-` and `_`, and a `.` between two digits,
/// with leading and trailing `-` and `_` taken off.
fn words(text: &[char]) -> Vec<String> {
    let digit_at = |i: Option<usize>| {
        i.and_then(|i| text.get(i))
            .is_some_and(|c: &char| c.is_ascii_digit())
    };
    let spaced: String = text
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let version_dot = c == '.' && digit_at(i.checked_sub(1)) && digit_at(Some(i + 1));
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || version_dot {
                c
            } else {
                ' '
            }
        })
        .collect();
    spaced
        .split_whitespace()
        .map(|w| w.trim_matches(['-', '_']).to_string())
        .collect()
}

/// The [`AGENTS`] entry `word` is, alone or followed by `-` and dotted version numbers or
/// platform words.
fn agent_word(word: &str) -> Option<&'static str> {
    let version = |part: &str| {
        part.contains('.')
            && part
                .split('.')
                .all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    };
    AGENTS.iter().copied().find(|agent| {
        word == *agent
            || word
                .strip_prefix(agent)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|suffix| {
                    suffix
                        .split('-')
                        .all(|part| PLATFORM_WORDS.contains(&part) || version(part))
                })
    })
}

/// Whether `spec` (an option without its dash) names a signal: a number, or an upper-case name
/// of two or more letters (`KILL`, `SIGTERM`); single letters are options (`-U`, `-G`).
fn is_signal(spec: &str) -> bool {
    !spec.is_empty()
        && (spec.chars().all(|c| c.is_ascii_digit())
            || (spec.len() >= 2
                && spec
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())))
}

/// Whether option `t` is signal 0, which only checks that a process exists.
fn is_signal_zero(t: &str) -> bool {
    t == "-0"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(command: &str) -> &'static str {
        let got = Tier::ALL.map(|t| decide(command, Path::new("."), &Policy::default(), t));
        assert!(got.windows(2).all(|w| w[0] == w[1]), "{command}: {got:?}");
        match &got[0] {
            Some(Verdict::Deny(_)) => "D",
            Some(_) => "?",
            None => "-",
        }
    }

    #[test]
    fn every_process_is_denied_at_every_tier() {
        for cmd in [
            "kill -9 -1",
            "kill -KILL -1",
            "kill -SIGKILL -1",
            "kill -s KILL -1",
            "kill -n 9 -1",
            "kill --signal=KILL -1",
            "kill -- -1",
            "kill -9 -- -1",
            "kill -1",
            "kill -TERM 1234 -1",
            "/bin/kill -9 -1",
            "sudo kill -9 -1",
            "command kill -9 -1",
            "taskset 0x1 kill -9 -1",
            "sh -c 'kill -9 -1'",
            "killall5 -9",
            "pkill -v node",
            "pkill -9 -fv vitest",
            "pkill -f .",
            "pkill -f '.*'",
            "pkill ''",
            "pkill -9 '^'",
            "pkill -u \"$USER\"",
            "pkill -U 501",
            "pkill -9 -u root",
            "pkill --euid me",
            "pkill -s 0",
            "pkill -t pts/1",
            "killall -u me",
            "killall -9 -u me",
            "killall -r '.*'",
            "killall -m .",
        ] {
            assert_eq!(v(cmd), "D", "{cmd}");
        }
    }

    #[test]
    fn coding_agents_are_denied_at_every_tier() {
        for cmd in [
            "pkill claude",
            "pkill -f claude",
            "pkill -9 -f 'node .*claude'",
            "pkill -f Claude",
            "pkill -ifx codex",
            "pkill -- -claude",
            "killall claude",
            "killall Claude",
            "killall -9 opencode",
            "killall -s KILL codex",
            "killall -c claude",
            "killall -cclaude",
            "killall -qcclaude",
            "killall -v -cCodex",
            "killall -s KILL -copencode",
            "find /tmp -maxdepth 0 -exec killall claude \\;",
            "trap 'pkill claude' EXIT",
            "pkill -u me -f orca",
            "kill -9 $(pgrep -f claude)",
            "kill $(pidof codex)",
            "env -i pkill claude",
            "watch -n 5 'pkill claude'",
        ] {
            assert_eq!(v(cmd), "D", "{cmd}");
        }
    }

    #[test]
    fn ordinary_kills_and_mentions_are_silent() {
        for cmd in [
            "kill 1234",
            "kill -9 1234",
            "kill -1 1234",
            "kill -HUP 1234",
            "kill -9 -1234",
            "kill %1",
            "kill -l",
            "kill -0 -1",
            "kill -s 0 -1",
            "kill $(lsof -t -i :3000)",
            "kill -9 $(pgrep -f vitest)",
            "pkill node",
            "pkill -f vitest",
            "pkill -9 -f 'solana-test-validator'",
            "pkill -u me node",
            "pkill -P 1234",
            "pkill -F app.pid",
            "pkill -0 claude",
            "killall node",
            "killall -9 solana-test-validator",
            "killall -cnode",
            "killall -qcnode",
            "killall -KILL node",
            "killall -l",
            "pgrep -f claude",
            "pidof codex",
            "echo kill -9 -1",
            "git commit -m 'stop pkill claude in CI'",
            "grep -rn 'killall' docs",
            "cat > notes.md <<'EOF'\nkill -9 -1\nEOF",
            "skill check",
        ] {
            assert_eq!(v(cmd), "-", "{cmd}");
        }
    }

    #[test]
    fn a_word_or_path_that_only_contains_an_agent_name_is_silent() {
        for cmd in [
            "pkill -f orca-whirlpools-keeper",
            "killall orca-whirlpools-keeper",
            "pkill -f orca-so/whirlpools",
            "pkill -f @orca-so/whirlpools-sdk",
            "pkill -f orca_keeper",
            "killall orca-keeper",
            "pkill -f orca-terminal-hostess",
            "pkill -f orca-sidecars-demo",
            "pkill -f 'orca\\-keeper'",
            "killall OrcaSlicer",
            "pkill -f claude-code-router",
            "pkill -f /private/tmp/claude-501/proj/scratchpad/server.js",
            "pkill -f /Users/me/dev/myclaudeproj/.anchor/test-ledger",
            "pkill -9 -f 'solana-test-validator --ledger /Users/me/dev/myclaudeproj/.anchor/test-ledger'",
            "kill $(pgrep -f orca-whirlpools-keeper)",
            "kill -9 $(pgrep -f /Users/me/dev/myclaudeproj/.anchor/test-ledger)",
        ] {
            assert_eq!(v(cmd), "-", "{cmd}");
        }
    }

    #[test]
    fn an_agent_named_by_a_word_a_path_part_or_an_install_name_is_denied() {
        for cmd in [
            "killall codex",
            "pkill opencode",
            "pkill -f ~/.local/bin/claude",
            "pkill -f /Users/me/.local/share/claude/versions/2.1.300",
            "pkill -f /opt/homebrew/Caskroom/claude-code/2.1.330/claude",
            "pkill -f claude-code",
            "pkill -f @anthropic-ai/claude-code/cli.js",
            "pkill -f /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            "pkill -f anthropic.claude-code-2.1.300-darwin-arm64",
            "pkill -f claude-agent-sdk/cli.js",
            "pkill -f codex-aarch64-apple-darwin",
            "pkill -f @openai/codex-sdk",
            "pkill -f opencode-ai",
            "pkill -f opencode-linux-x64-baseline",
            "pkill -f /Users/me/dev/myclaudeproj/orca",
            "pkill -f '\\bclaude\\b'",
            "pkill -f '\\<codex\\>'",
            "pkill -f 'node\\sclaude'",
            "pkill -f 'cl\\aude'",
            "pkill -f 'claude|codex'",
            "pkill -f 'claudes?'",
            "pkill -f 'clau.*de'",
            "pkill -f '^opencode$'",
            "pkill -f 'Claude Helper'",
            "kill $(pgrep -f claude-code)",
            "kill -9 $(pgrep -f /Users/me/.local/bin/claude)",
        ] {
            assert_eq!(v(cmd), "D", "{cmd}");
        }
    }

    #[test]
    fn a_folder_named_after_an_agent_that_a_path_goes_on_from_is_silent() {
        for cmd in [
            "pkill -f \"/Users/me/app/.claude/worktrees/lane-a/node_modules/.bin/next dev\"",
            "pkill -f /Users/me/app/.claude/worktrees/lane-a/node_modules/.bin/next",
            "pkill -f \"/Users/me/Developer/MyClaudeProjects/app/node_modules/.bin/next dev\"",
            "pkill -f \"/Users/me/orca/app/node_modules/.bin/next dev\"",
            "pkill -f \"/Users/me/Library/Application Support/orca/workspaces/a/node_modules/.bin/vite\"",
            // Orca's workspaces and projects, and folders that only begin like its own.
            "pkill -f \"/Users/me/orca/workspaces/app/lane-a/node_modules/.bin/next dev\"",
            "pkill -f \"/Users/me/orca/projects/app/node_modules/.bin/vite\"",
            "pkill -f /Users/me/orca/dev/server.js",
            "pkill -f /Users/me/orca/daemon-tools/node_modules/.bin/tsx",
            "pkill -f /Users/me/orca/data/indexer.js",
            "pkill -f '.claude/worktrees/.*/next dev'",
            "pkill -f '^/Users/me/app/.claude/worktrees/lane-a/node_modules/.bin/next$'",
            "pkill -9 -f 'solana-test-validator --ledger /Users/me/app/.claude/worktrees/lane-a/.anchor/test-ledger'",
            "pkill -f ~/.codex/worktrees/a/node_modules/.bin/vitest",
            "pkill -f .claude/hooks/format.sh",
            "killall -r '/Users/me/.claude/worktrees/a/.bin/next'",
            "kill $(pgrep -f /Users/me/app/.claude/worktrees/lane-a/node_modules/.bin/next)",
        ] {
            assert_eq!(v(cmd), "-", "{cmd}");
        }
    }

    #[test]
    fn an_agent_named_as_the_program_or_by_its_own_folder_is_denied() {
        for cmd in [
            "pkill claude",
            "pkill -f claude",
            "pkill -f \"claude --resume\"",
            "killall claude",
            "pkill -f /Users/me/.local/bin/claude",
            "pkill -f \"node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js\"",
            "pkill -f \"node /usr/local/bin/claude --resume\"",
            "pkill -f claude-code",
            "pkill -f codex",
            "killall opencode",
            "pkill -x orca",
            "pkill -f ~/.local/share/claude/versions",
            "pkill -f '/Users/me/.local/share/claude/versions/.*'",
            "pkill -f '/Users/me/.local/share/claude/.*'",
            "pkill -f '/Users/me/.local/share/claude/[0-9.]+'",
            "pkill -f 'claude/.+'",
            "pkill -f 'claude/x?'",
            "pkill -f /Users/me/.claude/",
            "pkill -f /Applications/Orca.app/Contents/MacOS",
            "pkill -f /Applications/Claude.app/Contents/Frameworks",
            "pkill -f /Users/me/dev/claude-code/bin/run",
            "pkill -f /x/codex-aarch64-apple-darwin/bin/run",
            "pkill -f 'next|claude'",
            "pkill -f 'claude|/Users/me/app'",
            "pkill -f '(claude|codex)/'",
            "pkill -f '/Users/me/.local/bin/claude$'",
            "kill $(pgrep -f /Users/me/.local/share/claude/versions/2.1.300)",
            // The agent's own folders, also as a regular expression reaches them.
            "pkill -f '@openai/codex/node_modules'",
            "pkill -f '@openai/codex/.*/bin/'",
            "kill $(pgrep -f @openai/codex/node_modules)",
            "pkill -f 'Caskroom/codex/.*/bin'",
            "pkill -f /opt/homebrew/Cellar/opencode/1.0/libexec",
            "pkill -f 'claude/versions?/2'",
            "pkill -f ~/.claude/local",
            "pkill -f /Users/me/.claude/local/node_modules/.bin/claude",
            "pkill -f /Users/me/.claude/local/node_modules/@anthropic-ai",
            "pkill -f '/Users/me/.claude/local/.*'",
            "kill $(pgrep -f .claude/local)",
            "pkill -f 'share/claude/.*/2.1'",
            "pkill -f 'claude/[^/]+/2'",
            "pkill -f .local/share/claude/version",
            "pkill -f 'Orca[.]app/Contents/MacOS'",
            "pkill -f 'Orca.?app/Contents/MacOS'",
            "pkill -f 'Orca.Helper.*/Contents/MacOS'",
            "pkill -f Orca.Agents.app/Contents/MacOS",
            "killall -r 'Orca.Helper.*/Contents'",
            "pkill -f 'OpenCode[.]app/Contents/MacOS'",
            "pkill -f 'Claude.Helper.*/Contents/MacOS'",
            "pkill -f Caskroom/claude.code/2.1",
            "pkill -f anthropic.claude.code-2.1.278-darwin-arm64/resources",
        ] {
            assert_eq!(v(cmd), "D", "{cmd}");
        }
    }

    #[test]
    fn a_kill_busybox_or_toybox_runs_counts_as_typed() {
        for cmd in [
            "busybox kill -9 -1",
            "busybox pkill claude",
            "busybox killall claude",
            "toybox pkill claude",
            "busybox env pkill claude",
            "busybox timeout 5 pkill claude",
            "/bin/busybox pkill -f codex",
            "busybox ash -c 'pkill claude'",
        ] {
            assert_eq!(v(cmd), "D", "{cmd}");
        }
        for cmd in [
            "busybox kill 1234",
            "busybox pkill -f vitest",
            "busybox killall node",
            "busybox --list",
            "busybox ps",
            "toybox --help",
        ] {
            assert_eq!(v(cmd), "-", "{cmd}");
        }
    }

    #[test]
    fn orcas_helper_programs_and_its_data_folders_are_denied() {
        for cmd in [
            // The helpers Orca 1.4 ships, by name.
            "pkill -f orca-terminal-host",
            "killall orca-terminal-host",
            "pkill orca-sidecar",
            "killall orca-menu-bar",
            "pkill -f orca-provider-exec",
            "killall orca-socket-owner",
            "pkill -9 -f orca-keyboard-layout",
            "killall orca-notification-status",
            "pkill -f orca-process-footprint",
            "pkill -f Orca-Terminal-Host",
            "kill $(pgrep -f orca-terminal-host)",
            // The plugin folder in the arguments of the Claude Code sessions it starts.
            "pkill -f orca-agent-view",
            "pkill -f \"/Users/me/Library/Application Support/orca/claude-agent-view/7f77/orca-agent-view\"",
            // Its terminal host and daemon, through its data folder.
            "pkill -f \"/Users/me/Library/Application Support/orca/daemon-host\"",
            "pkill -f \"Application Support/orca/daemon-host/macos/terminal-host\"",
            "pkill -f '/Users/me/Library/Application\\ Support/orca/daemon-host'",
            "pkill -f \"/Users/me/Library/Application Support/orca/daemon\"",
            "pkill -f \"Application Support/orca/daemon/\"",
            "pkill -f \"/Users/me/Library/Application Support/orca/daemon/daemon-v74.sock\"",
            "pkill -f 'Application.Support/orca/daemon.*'",
            "killall -r 'Application.*Support/orca/daemon-host/.*/bin'",
        ] {
            assert_eq!(v(cmd), "D", "{cmd}");
        }
        // Folders named so outside Orca's data folder are a user's.
        for cmd in [
            "pkill -f /Users/me/orca/daemon/server.js",
            "pkill -f ~/orca/daemon",
            "pkill -f \"/Users/me/orca/daemon/node_modules/.bin/tsx watch\"",
            "pkill -f 'orca/daemon/'",
            "pkill -f 'orca/daemon-host'",
            "killall -r 'orca/daemon-host/.*/bin'",
            "pkill -f /Users/me/support/orca/daemon/run.js",
        ] {
            assert_eq!(v(cmd), "-", "{cmd}");
        }
    }

    #[test]
    fn reasons_name_what_was_matched() {
        let deny = |c: &str| match decide(c, Path::new("."), &Policy::default(), Tier::Relaxed) {
            Some(Verdict::Deny(r)) => r,
            other => panic!("{c}: {other:?}"),
        };
        assert!(deny("kill -9 -1").contains("PID -1"));
        assert!(deny("pkill -f claude").contains("pkill on claude"));
        let reason = deny("killall -u me");
        assert!(reason.ends_with("themselves."), "{reason}");
        assert_eq!(reason.matches(". ").count(), 0, "{reason}");
    }

    #[test]
    fn prefilter() {
        assert!(may_concern("kill -9 -1"));
        assert!(may_concern("p\"kill\" claude"));
        assert!(may_concern("KILLALL x"));
        assert!(!may_concern("cargo build --release"));
        assert!(!may_concern("ps aux"));
    }
}

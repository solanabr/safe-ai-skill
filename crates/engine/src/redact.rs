//! Output redaction (PostToolUse).
//!
//! Scans tool output for high-signal secrets and replaces each match with a
//! `***REDACTED:<kind>***` marker. This module also hosts the shared secret
//! *detectors* (`has_prompt_key_array`, `has_base58_keypair`, `find_seed_phrases`, the last
//! backed by [`crate::seedphrase`]) reused by [`crate::promptguard`].
//!
//! Everything is pure in-memory byte/char scanning with no compiled-regex dependency,
//! so it stays cheap enough to run on every tool output.
//!
//! Hook contract: the input is the PostToolUse `tool_response`, whose shape differs
//! per tool (Read `{type:"text",file:{filePath,content,…}}`, Bash `{stdout,stderr,…}`, Grep
//! `{mode,filenames,content,…}`, MCP content blocks or a string). [`scrub_response`] rewrites
//! the string leaves in place and keeps every other field, so the output has the tool's exact
//! shape: Claude Code silently ignores a mismatched `updatedToolOutput` and the original, with
//! the secret, reaches the model. Two passes run on each string: exact project env values
//! ([`scrub_values`], `«redacted:KEY»`), then the pattern detectors ([`scrub`]). Bash output,
//! and a Read, Grep or MCP call on tool output Claude Code saved to disk, also get the env-line
//! pass ([`scrub_env_lines`]); outside env dumps it blanks the secret itself and keeps the code and
//! the words around it ([`EnvLines`]).
//!
//! The hook fails open: a `tool_response` larger than [`MAX_SCAN_BYTES`] (stdin payload) is not
//! parsed and passes unchanged. Claude Code already truncates Bash output and pages Read output
//! well below that, so the bound only matters for unusually large MCP results.

use std::path::Path;

use serde_json::Value;

use crate::context::shell;
use crate::env::values::KnownValue;
use crate::gates::exfil;
use crate::gates::read::{self, ReadVerdict};
use crate::gates::secretpath::{self, Class};
use crate::io::{Decision, HookInput};
use crate::policy::Policy;
use crate::seedphrase;

mod code;
mod flags;
mod literal;
mod names;
mod pairs;
mod pem;
mod sql;
mod terraform;
mod tokens;
mod urls;

use literal::is_placeholder_value;
pub(crate) use literal::{is_plain_path, is_secret_value, looks_like_secret, Source};
pub use names::is_secret_env_name;
pub(crate) use names::{names_no_account, names_secret_value, names_wallet_key};
pub(crate) use urls::holds_credential;

/// Largest PostToolUse payload the redact hook parses (8 MiB). Larger payloads pass unscanned.
pub const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;

/// Scrub one `tool_response` value: every string leaf goes through [`scrub_values`] and then
/// [`scrub`]; keys, numbers, booleans and structure are kept. `None` when nothing changed.
pub fn scrub_response(response: &Value, values: &[KnownValue]) -> Option<Value> {
    scrub_value(response, values, EnvLines::Off)
}

/// Which values the env-line pass ([`scrub_env_lines`]) blanks in a tool result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvLines {
    /// No env-line pass: Read, Grep and MCP results, and Bash output that only prints env
    /// templates ([`reads_only_templates`]).
    Off,
    /// Every secret-named value: the output of an env dump or an env-file read, and the Solana CLI's config.
    Dump,
    /// Output that can be a dump or anything else: `Dump` for names in upper case, as an environment has
    /// them, and `Output` for all others. That of code that reads the environment, of a command that cannot
    /// be read, and tool output Claude Code saved to disk, read by Read or Grep ([`is_saved_tool_output`]),
    /// by a command or by an MCP call that names it.
    Either,
    /// The secrets themselves, not the code, the settings and the words around them
    /// ([`Source::Output`]): other Bash output, where `cat`, `sed`, `grep` and `git diff` print
    /// constants, seeds and assignments.
    Output,
}

/// Whether `text` carries a redaction marker this module writes (`***REDACTED:` or
/// `«redacted:`).
pub fn contains_marker(text: &str) -> bool {
    text.contains("***REDACTED:") || text.contains("«redacted:")
}

/// The redaction markers in `text` as this module writes them, in order: `«redacted:NAME»` and
/// `***REDACTED:kind***`, with a name of 1 to 128 letters, digits, `_`, `-` or `.`. A mention
/// that is not one (`«redacted:…»`, a format string `«redacted:{}»`) does not count.
pub fn markers(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut found = Vec::new();
    for (open, close) in [("«redacted:", "»"), ("***REDACTED:", "***")] {
        for (at, _) in text.match_indices(open) {
            let name = at + open.len();
            let len = text[name..]
                .bytes()
                .take(129)
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                .count();
            if (1..=128).contains(&len) && text[name + len..].starts_with(close) {
                found.push(at..name + len + close.len());
            }
        }
    }
    found.sort_unstable_by_key(|r| r.start);
    found
}

/// The PostToolUse redact decision for one hook payload: [`scrub_response`], except that the
/// response of a raw env Read the tier permits (a project `.env`/`.env.*` at Off or Relaxed,
/// [`crate::gates::envread`]) skips the value scrub, since a value-scrubbed copy would
/// be written back over the real values by the next Edit or Write.
/// Pattern redaction (keys, seeds, PEM, vendor tokens) still applies to it at every tier; the
/// write gate refuses to write a redaction marker back into an env file. The exemption is
/// verified here, not inferred from the response having arrived: the tool is `Read`, both the
/// requested file and the response's file are env class (by name or resolved target), and the
/// read gate, re-run on the request with this `policy` (its runtime tier and `env_read`), lets
/// it through (no opinion, or an ask the user approved). When the read gate crashed or was
/// bypassed on a read it would deny, the response is scrubbed. Bash output (`cat .env`) is
/// always value-scrubbed: only the Read tool's response feeds an Edit. Bash output also gets
/// [`scrub_env_lines`], so an allowed env dump (`printenv`, `env`, `set`, `export -p`,
/// `declare -p`) reaches the model with its secret-named values blanked; in other Bash output the
/// secret itself is blanked, not the code around it ([`EnvLines::Output`]). A Read, Grep or MCP call on tool
/// output Claude Code saved to disk gets a pass between the two ([`EnvLines::Either`]), since the file holds a
/// tool's raw output, which can be a dump. A Read of the Solana CLI's config and a Grep in it get the dump's.
/// Before all that, what a `terraform output` of a secret printed is blanked ([`terraform::blank_output`]).
pub fn scrub_tool_response(
    input: &HookInput,
    response: &Value,
    values: &[KnownValue],
    cwd: &Path,
    policy: &Policy,
) -> Option<Value> {
    if is_permitted_env_read(input, response, cwd, policy) {
        return scrub_response(response, &[]);
    }
    let printed = match input.tool_name.as_deref() {
        Some("Bash") => input
            .bash_command()
            .and_then(|command| terraform::blank_output(command, response, cwd)),
        _ => None,
    };
    let response = printed.as_ref().unwrap_or(response);
    scrub_value(response, values, env_lines_for(input, response, cwd)).or(printed)
}

/// The env-line pass a tool result gets ([`EnvLines`]).
fn env_lines_for(input: &HookInput, response: &Value, cwd: &Path) -> EnvLines {
    let field = |key: &str| {
        input
            .tool_input
            .as_ref()
            .and_then(|i| i.get(key))
            .and_then(Value::as_str)
    };
    match input.tool_name.as_deref() {
        Some("Bash") => match input.bash_command() {
            Some(command) if reads_only_templates(command, cwd) => EnvLines::Off,
            Some(command) => printed_by(command, 0),
            None => EnvLines::Dump,
        },
        Some("Read") => {
            let served = response
                .get("file")
                .and_then(|f| f.get("filePath"))
                .and_then(Value::as_str);
            let mut paths = [field("file_path"), served].into_iter().flatten();
            if paths.clone().any(|p| is_cli_config(p, cwd)) {
                EnvLines::Dump
            } else if paths.any(|p| is_saved_tool_output(p, cwd, false)) {
                EnvLines::Either
            } else {
                EnvLines::Off
            }
        }
        Some("Grep") => {
            let root = field("path").map_or_else(|| cwd.to_string_lossy(), Into::into);
            if is_cli_config(&root, cwd) {
                EnvLines::Dump
            } else if is_saved_tool_output(&root, cwd, true) {
                EnvLines::Either
            } else {
                EnvLines::Off
            }
        }
        // An MCP tool can read a saved tool output by a path or `file://` argument.
        Some(tool) if tool.starts_with("mcp__") => {
            let mut budget = MAX_ARGUMENT_STRINGS;
            match input.tool_input.as_ref() {
                Some(args) if any_string(args, &mut budget, 0, &mentions_tool_results) => {
                    EnvLines::Either
                }
                _ => EnvLines::Off,
            }
        }
        _ => EnvLines::Off,
    }
}

/// Most string arguments [`env_lines_for`] reads in an MCP call; past it the call counts as
/// naming saved tool output.
const MAX_ARGUMENT_STRINGS: usize = 4096;

/// Whether a string in `value` (nested up to 16 levels) satisfies `test`. A budget or depth
/// overrun counts as a match, so a huge argument is scrubbed in full rather than skipped.
fn any_string(
    value: &Value,
    budget: &mut usize,
    depth: usize,
    test: &dyn Fn(&str) -> bool,
) -> bool {
    if depth > 16 {
        return true;
    }
    match value {
        Value::String(s) => {
            if *budget == 0 {
                return true;
            }
            *budget -= 1;
            test(s)
        }
        Value::Array(items) => items.iter().any(|v| any_string(v, budget, depth + 1, test)),
        Value::Object(map) => map.values().any(|v| any_string(v, budget, depth + 1, test)),
        _ => false,
    }
}

/// Whether `text` holds `tool-results`, in any case: the directory Claude Code saves tool
/// output too large to show into.
fn mentions_tool_results(text: &str) -> bool {
    const DIR: &[u8] = b"tool-results";
    text.as_bytes()
        .windows(DIR.len())
        .any(|w| w.eq_ignore_ascii_case(DIR))
}

/// Words that print the shell's variables: bare dumps (`env`, `printenv`, `set`, `export -p`,
/// `declare -p`), also as a remote or container command (`docker exec web env`).
const ENV_DUMP_WORDS: &[&str] = &[
    "env", "printenv", "set", "export", "declare", "typeset", "readonly", "local",
];

/// Programs that print another process's or a platform's environment or secrets, each with the words of
/// the commands that do (`docker inspect`, `heroku config:get`, `vercel env ls`); `*` for all. Their other
/// commands print logs, plans and lists.
const ENV_PRINTERS: &[(&str, &str)] = &[
    ("age", "-d --decrypt"),
    ("ansible-vault", "view decrypt"),
    ("aws", "secretsmanager ssm sts create-access-key configure get-function-configuration describe-task-definition"),
    ("az", "keyvault appsettings keys credential connection-string"),
    ("chamber", "*"),
    ("direnv", "*"),
    ("docker", "inspect config history"),
    ("docker-compose", "config"),
    ("dokku", "config"),
    ("doppler", "*"),
    ("dotenv", "*"),
    ("dotenvx", "*"),
    ("firebase", "functions"),
    ("fly", "secrets config"),
    ("flyctl", "secrets config"),
    ("gcloud", "secrets describe auth"),
    ("gpg", "-d --decrypt"),
    ("helm", "get"),
    ("heroku", "config"),
    ("infisical", "*"),
    ("kamal", "config secrets env envify"),
    ("kubectl", "secret secrets configmap configmaps cm describe config"),
    ("launchctl", "getenv print export"),
    ("netlify", "env"),
    ("nomad", "inspect var"),
    ("oc", "secret secrets configmap configmaps cm describe config"),
    ("pm2", "env show describe jlist prettylist"),
    ("podman", "inspect config history"),
    ("ps", "*"),
    ("pulumi", "config output"),
    ("railway", "variables vars"),
    ("sops", "*"),
    ("systemctl", "show show-environment cat"),
    ("terraform", "output show state"),
    ("tmux", "show-environment showenv"),
    ("varlock", "*"),
    ("vault", "*"),
    ("vercel", "env"),
    ("wrangler", "secret"),
];

/// Programs that run the command line they are given as one word, on another machine or in another shell.
const REMOTE_SHELLS: &[&str] = &["ssh", "su", "tmux", "vagrant", "watch", "wsl"];

/// Interpreter environment reads: a command line holding one may print the environment
/// (`node -e 'console.log(process.env)'`, `python3 -c 'print(os.environ)'`, awk `ENVIRON`,
/// jq `$ENV`, PHP `$_SERVER`). `environ` matches in any case.
const ENV_CODE_MARKERS: &[&str] = &[
    "process.env",
    "getenv",
    "Deno.env",
    "Bun.env",
    "import.meta.env",
    "ENV[",
    "ENV.",
    "ENV{",
    "%ENV",
    "env::var",
    "GetEnvironmentVariable",
    "$ENV",
    "$_ENV",
    "$_SERVER",
];

/// The pass the output of the Bash `command` gets.
///
/// [`EnvLines::Dump`]: an empty command, an env dump word ([`ENV_DUMP_WORDS`]) as a program or argument, also
/// in a remote command (`ssh host 'printenv | sort'`), a command of [`ENV_PRINTERS`], or a word, input redirect
/// or `xargs -a` file naming an env file.
///
/// [`EnvLines::Either`]: interpreter env access ([`ENV_CODE_MARKERS`]), one of those words in a here-document, a
/// command the parser cannot read (unbalanced, too deep, code it cannot see), or a path under a saved
/// tool-output directory.
fn printed_by(command: &str, depth: usize) -> EnvLines {
    if command.trim().is_empty() {
        return EnvLines::Dump;
    }
    if depth > 4 {
        return EnvLines::Either;
    }
    let parsed = shell::parse(command);
    // The parser reads no remote command line.
    let remote = |c: &shell::SimpleCommand| REMOTE_SHELLS.contains(&c.program().as_str());
    // By base name: `/usr/bin/env`, `sudo /usr/bin/printenv`.
    let names = |word: &str| {
        ENV_DUMP_WORDS.contains(&shell::base_name(word).as_str()) || names_env_file(word)
    };
    let mut inner: Vec<&str> = parsed
        .opaque_shell_scripts
        .iter()
        .map(String::as_str)
        .collect();
    let mut dumps = false;
    for c in &parsed.commands {
        let words: Vec<&str> = c.words.iter().skip(1).map(|w| w.text.as_str()).collect();
        dumps |= names(&c.program())
            || words.iter().any(|w| names(w))
            || prints_secrets(&c.program(), &words);
        if remote(c) {
            inner.extend(words.iter().filter(|word| word.contains(' ')));
        }
    }
    dumps = dumps
        || parsed
            .input_files
            .iter()
            .chain(&parsed.arg_files)
            .any(|f| names_env_file(f));
    // The parser drops `env` as a wrapper, so a bare `env` (or `sudo env`) leaves no command: the raw words are
    // read too. In a here-document such a word can be a variable of the code.
    let raw = shell_words(command).iter().any(|w| names(w));
    dumps |= raw && !command.contains("<<");
    let inner: Vec<EnvLines> = inner
        .iter()
        .map(|line| printed_by(line, depth + 1))
        .collect();
    if dumps || inner.contains(&EnvLines::Dump) {
        return EnvLines::Dump;
    }
    let unread = raw
        || parsed.unparseable
        || (parsed.opaque && !parsed.commands.iter().any(remote))
        || parsed.substituted_code
        || mentions_tool_results(command)
        || command.to_ascii_lowercase().contains("environ")
        || ENV_CODE_MARKERS.iter().any(|m| command.contains(m));
    match unread || inner.contains(&EnvLines::Either) {
        true => EnvLines::Either,
        false => EnvLines::Output,
    }
}

/// Whether `program` with `args` is a command of [`ENV_PRINTERS`]. A word counts by its first part
/// (`config:get`, `functions:config:get`).
fn prints_secrets(program: &str, args: &[&str]) -> bool {
    let found = ENV_PRINTERS.iter().find(|(name, _)| *name == program);
    found.is_some_and(|(_, words)| {
        *words == "*"
            || args.iter().any(|arg| {
                let first = arg.split([':', '=']).next().unwrap_or(arg);
                words.split(' ').any(|word| word == first)
            })
    })
}

/// Whether the Bash `command` only prints env templates ([`secretpath::TEMPLATES`]), so its
/// output gets no env-line pass: templates hold placeholders, not values. The command is one of
/// the forms [`template_read`] knows, and every file it names is a template on disk, not a link to
/// another file. The value and pattern passes still run.
fn reads_only_templates(command: &str, cwd: &Path) -> bool {
    let Some(read) = template_read(command) else {
        return false;
    };
    // The hook's `cwd` can be the directory before the `cd` or after it.
    let dirs = [cwd.to_path_buf(), cwd.join(read.dir.unwrap_or_default())];
    read.files.iter().all(|file| {
        let found: Vec<_> = dirs
            .iter()
            .filter_map(|dir| crate::localfs::canonicalize(dir.join(file)).ok())
            .collect();
        !found.is_empty() && found.iter().all(|f| is_template_name(&f.to_string_lossy()))
    })
}

/// A command that only prints env templates: the directory it changes to first, if any, and the
/// files it names.
#[derive(Debug, PartialEq, Eq)]
struct TemplateRead {
    dir: Option<String>,
    files: Vec<String>,
}

/// Parse `command` as a read of env templates. An allowlist: it knows these forms and nothing
/// else, so any other command keeps the env-line pass.
///
/// - `cat FILE…`, with `-n`
/// - `head FILE…` or `tail FILE…`, with `-n N`, `-c N` or `-N`
/// - `grep PATTERN FILE…` (or `egrep`, `fgrep`), with flags among `-n -i -v -c -o -w -x -E -F -H
///   -h -s`, with `-A N`, `-B N`, `-C N` or `-m N`, and with `-e PATTERN`, once or more, in place
///   of `PATTERN`
/// - `cut FILE…`, with `-d X`, `-f LIST` or `-c LIST`
/// - `wc FILE…`, with flags among `-l -w -c -m`
///
/// `N` is digits, with a leading `+` after `-n` and the like (`tail -n +3`); `LIST` is digits,
/// commas and dashes; `X` is one character. Flags may be joined (`-in`) and a value may be joined
/// to its option (`-A2`), except after `-e`. Options and files may come in any order. A form may
/// follow `cd DIR &&`, be piped into more of them that name no FILE, and hold `2>/dev/null` or
/// `2>&1`. FILE ends in a template name. A word is written as [`command_words`] reads it: no
/// expansion, glob, escape, other redirect or operator.
fn template_read(command: &str) -> Option<TemplateRead> {
    let stages = command_words(command)?;
    let (dir, stages) = match stages.split_first()? {
        ((words, Link::And), rest) => match words.as_slice() {
            [cd, dir] if cd == "cd" && !dir.starts_with('-') => (Some(dir.clone()), rest),
            _ => return None,
        },
        _ => (None, stages.as_slice()),
    };
    let ((first, _), filters) = stages.split_first()?;
    let files = stage_files(first)?;
    let whole = !files.is_empty()
        && files.iter().all(|f| is_template_name(f))
        && stages.iter().all(|(_, link)| *link != Link::And)
        && filters
            .iter()
            .all(|(words, _)| stage_files(words).is_some_and(|files| files.is_empty()));
    whole.then(|| TemplateRead {
        dir,
        files: files.into_iter().map(str::to_string).collect(),
    })
}

/// What follows a command in [`command_words`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    End,
    Pipe,
    And,
}

/// The words of each command of a line, with what follows it, for [`template_read`]. A word is a
/// run of letters, digits and `. _ / @ % + = : , -`, or one quoted string with no expansion
/// (`$`, a backtick) and no escape of one. `2>/dev/null` and `2>&1` are dropped. Anything else
/// (another operator or redirect, a glob, `~`, a newline, quotes inside a word) is `None`.
fn command_words(command: &str) -> Option<Vec<(Vec<String>, Link)>> {
    let mut commands = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut rest = command.trim();
    while let Some(c) = rest.chars().next() {
        if matches!(c, ' ' | '\t') {
            rest = &rest[1..];
            continue;
        }
        if matches!(c, '|' | '&') {
            let (link, len) = if rest.starts_with("&&") {
                (Link::And, 2)
            } else if c == '|' && !rest.starts_with("||") && !rest.starts_with("|&") {
                (Link::Pipe, 1)
            } else {
                return None;
            };
            commands.push((std::mem::take(&mut words), link));
            rest = &rest[len..];
            continue;
        }
        let redirect = ["2>/dev/null", "2>&1"]
            .iter()
            .find(|r| rest.starts_with(**r));
        let len = match (redirect, c) {
            (Some(redirect), _) => redirect.len(),
            (None, '\'') => rest[1..].find('\'')? + 2,
            (None, '"') => {
                let body = &rest[1..1 + rest[1..].find('"')?];
                let expands =
                    body.contains(['$', '`']) || body.contains("\\\\") || body.ends_with('\\');
                if expands {
                    return None;
                }
                body.len() + 2
            }
            _ => rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || b"._/@%+=:,-".contains(b))
                .count(),
        };
        let (word, after) = rest.split_at(len);
        if len == 0 || !(after.is_empty() || after.starts_with([' ', '\t', '|', '&'])) {
            return None;
        }
        if redirect.is_none() {
            words.push(
                word.trim_matches(|q| q == c && matches!(c, '\'' | '"'))
                    .to_string(),
            );
        }
        rest = after;
    }
    commands.push((words, Link::End));
    Some(commands)
}

/// The file operands of one command of a [`template_read`], or `None` when its program or an
/// option of it is not one that form allows.
fn stage_files(words: &[String]) -> Option<Vec<&str>> {
    let (program, args) = words.split_first()?;
    let grep = matches!(program.as_str(), "grep" | "egrep" | "fgrep");
    // Flags, options with a number, options with a list of numbers, options with one character.
    let (flags, numbers, lists, chars) = match program.as_str() {
        "cat" => ("n", "", "", ""),
        "head" | "tail" => ("", "nc", "", ""),
        "wc" => ("lwcm", "", "", ""),
        "cut" => ("", "", "fc", "d"),
        _ if grep => ("nivcowxEFHhs", "ABCm", "", ""),
        _ => return None,
    };
    let number = |v: &str| {
        let digits = v.strip_prefix('+').unwrap_or(v);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    };
    let list =
        |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b",-".contains(&b));
    // With `-e`, every operand is a file.
    let mut pattern = grep && !args.iter().any(|a| a == "-e");
    let mut files = Vec::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let Some(option) = arg.strip_prefix('-') else {
            if !std::mem::take(&mut pattern) {
                files.push(arg);
            }
            continue;
        };
        let letter = option.chars().next()?;
        if option.chars().all(|c| flags.contains(c)) {
            continue;
        }
        if grep && option == "e" {
            args.next()?;
            continue;
        }
        let digits = option.bytes().all(|b| b.is_ascii_digit());
        if digits && matches!(program.as_str(), "head" | "tail") {
            continue;
        }
        let attached = &option[letter.len_utf8()..];
        let value = if attached.is_empty() {
            args.next()?
        } else {
            attached
        };
        let known = (numbers.contains(letter) && number(value))
            || (lists.contains(letter) && list(value))
            || (chars.contains(letter) && value.chars().count() == 1);
        if !known {
            return None;
        }
    }
    (!pattern).then_some(files)
}

/// Whether a word names an env template ([`secretpath::TEMPLATES`]) by its base name.
fn is_template_name(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    secretpath::TEMPLATES.contains(&base)
}

/// Whether a command word names an env-class file (`.env`, `.env.local`, `x.env`, `.envrc`,
/// `.dev.vars`, `.varlock-frozen-env`, the Solana CLI config) or a template or schema, also as a
/// glob (`.env*`, `--include=*.env`). `os.environ` and `process.env` are code.
fn names_env_file(word: &str) -> bool {
    let word = word.to_ascii_lowercase().replace('\\', "/");
    let base = word.rsplit('/').next().unwrap_or(&word);
    let env = base.match_indices(".env").any(|(at, dot)| {
        let (before, after) = (&base[..at], &base[at + dot.len()..]);
        let member = before.ends_with("process") || before.ends_with("import.meta");
        !member
            && (after.starts_with("rc") || !after.starts_with(|c: char| c.is_ascii_alphabetic()))
    });
    env || base.starts_with(".dev.vars")
        || base == ".varlock-frozen-env"
        || word.ends_with("solana/cli/config.yml")
}

/// The words of `command` with quotes and backslashes removed, split at unquoted blanks and
/// shell operators. Rough (no expansion): only for finding dump words the parser drops.
fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => word.extend(chars.next()),
            Some(_) => word.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '\\' => word.extend(chars.next()),
            None if c.is_whitespace() || ";|&()<>`".contains(c) => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            None => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether `path` (absolute, `~`-relative or relative to `cwd`) is tool output Claude Code saved
/// to disk because it was too large to show: a file under
/// `<config>/projects/<project>/<session>/tool-results/`, where `<config>` is a `.claude`
/// directory or `$CLAUDE_CONFIG_DIR`, as given or symlink-resolved. With `dir`, a directory
/// that can hold such files (`projects/`, a project's or a session's directory, `tool-results/`
/// itself) counts too: the root of a Grep.
fn is_saved_tool_output(path: &str, cwd: &Path, dir: bool) -> bool {
    const TREE: &str = "/.claude/projects/";
    let homes = secretpath::homes_resolved();
    let home = homes.first().map(String::as_str);
    let expanded = secretpath::expand_config_dir_var(path.trim());
    let expanded = match (expanded.strip_prefix('~'), home) {
        (Some(rest), Some(h)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", h.trim_end_matches('/'))
        }
        _ => expanded,
    };
    let full = cwd.join(&expanded);
    let mut forms = vec![secretpath::normalize(&full.to_string_lossy(), home)];
    if let Ok(real) = crate::localfs::canonicalize(&full) {
        forms.push(secretpath::normalize(&real.to_string_lossy(), None));
    }
    let roots: Vec<String> = secretpath::config_dirs()
        .iter()
        .map(|c| format!("{}/projects/", c.trim_end_matches('/')))
        .collect();
    forms.iter().any(|form| {
        let form = format!("{}/", form.trim_end_matches('/'));
        let under_root = roots.iter().filter_map(|r| form.strip_prefix(r.as_str()));
        let under_tree = form.find(TREE).map(|i| &form[i + TREE.len()..]);
        under_root
            .chain(under_tree)
            .any(|rest| is_saved_output_rest(rest, dir))
    })
}

/// [`is_saved_tool_output`] for the part of a path after `projects/`.
fn is_saved_output_rest(rest: &str, dir: bool) -> bool {
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let transcript = || segments.last().is_some_and(|s| s.ends_with(".jsonl"));
    match segments.get(2) {
        Some(&"tool-results") => dir || segments.len() > 3,
        // A transcript keeps the output of every call.
        Some(&"subagents") => dir || transcript(),
        Some(_) => false,
        None => match segments.get(1) {
            Some(&"memory") => false,
            Some(_) => dir || transcript(),
            None => dir,
        },
    }
}

fn is_permitted_env_read(input: &HookInput, response: &Value, cwd: &Path, policy: &Policy) -> bool {
    if input.tool_name.as_deref() != Some("Read")
        || response.get("type").and_then(Value::as_str) != Some("text")
    {
        return false;
    }
    let requested = input
        .tool_input
        .as_ref()
        .and_then(|i| i.get("file_path"))
        .and_then(Value::as_str);
    let served = response
        .get("file")
        .and_then(|f| f.get("filePath"))
        .and_then(Value::as_str);
    let (Some(requested), Some(served)) = (requested, served) else {
        return false;
    };
    // The Solana CLI's config is open for its cluster and its wallet, not for a key in its URL.
    if is_cli_config(requested, cwd) || !is_env_file(requested, cwd) || !is_env_file(served, cwd) {
        return false;
    }
    matches!(
        read::decide_tool("Read", input.tool_input.as_ref(), cwd, policy),
        ReadVerdict::Decide(Decision::Defer | Decision::Ask { .. })
    )
}

/// Whether `path` (absolute or relative to `cwd`) is the Solana CLI's config.
fn is_cli_config(path: &str, cwd: &Path) -> bool {
    secretpath::is_cli_config(path) || secretpath::is_cli_config(&cwd.join(path).to_string_lossy())
}

/// Whether `file` (absolute or relative to `cwd`) is env class by name or resolved target.
fn is_env_file(file: &str, cwd: &Path) -> bool {
    let is_env = |p: &str| secretpath::classify(p) == Class::Env;
    is_env(file)
        || std::fs::canonicalize(cwd.join(file)).is_ok_and(|r| is_env(&r.to_string_lossy()))
}

/// [`scrub_response`], plus the [`scrub_env_lines`] pass that `env_lines` selects.
fn scrub_value(response: &Value, values: &[KnownValue], env_lines: EnvLines) -> Option<Value> {
    if is_binary_payload(response) {
        return None;
    }
    match response {
        Value::String(text) if is_base64_blob(text) => None,
        Value::String(text) => {
            let after_values = scrub_values(text, values);
            let base = after_values.as_deref().unwrap_or(text);
            let after_patterns = scrub(base).or(after_values);
            let source = match env_lines {
                EnvLines::Off => return after_patterns.map(Value::String),
                EnvLines::Dump => Some(Source::Environment),
                EnvLines::Either => None,
                EnvLines::Output => Some(Source::Output),
            };
            let base = after_patterns.as_deref().unwrap_or(text);
            env_line_pass(base, source)
                .or(after_patterns)
                .map(Value::String)
        }
        Value::Array(items) => {
            let scrubbed: Vec<Option<Value>> = items
                .iter()
                .map(|v| scrub_value(v, values, env_lines))
                .collect();
            if scrubbed.iter().all(Option::is_none) {
                return None;
            }
            Some(Value::Array(
                scrubbed
                    .into_iter()
                    .zip(items)
                    .map(|(new, old)| new.unwrap_or_else(|| old.clone()))
                    .collect(),
            ))
        }
        Value::Object(map) => {
            // Bash `{isImage:true,…}`: `stdout` holds the image; `stderr` is still text.
            let image_stdout = map.get("isImage").and_then(Value::as_bool) == Some(true);
            let mut changed = false;
            let mut out = map.clone();
            for (key, value) in map {
                if image_stdout && key == "stdout" {
                    continue;
                }
                if let Some(new) = scrub_value(value, values, env_lines) {
                    out.insert(key.clone(), new);
                    changed = true;
                }
            }
            changed.then_some(Value::Object(out))
        }
        _ => None,
    }
}

/// Image / PDF payloads are left alone: their base64 data would trip the base58 detector
/// (about once per 200 KB of random base64) and a changed byte corrupts the file. Read
/// `{type:"image"|"pdf",file:{…}}`, MCP `{type:"image",data:…}`. Bash `{isImage:true,…}`
/// skips only its `stdout` (see [`scrub_value`]).
fn is_binary_payload(value: &Value) -> bool {
    let Value::Object(map) = value else {
        return false;
    };
    map.get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t, "image" | "pdf" | "document" | "audio"))
}

/// One unbroken base64 / base64url run longer than 1 KiB (an inline file, not text), bare or
/// as a `data:<mime>;base64,` URI.
fn is_base64_blob(text: &str) -> bool {
    let text = match text
        .strip_prefix("data:")
        .and_then(|r| r.split_once(";base64,"))
    {
        Some((mime, body)) if !mime.contains(char::is_whitespace) => body,
        _ => text,
    };
    text.len() > 1024
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// Replace each occurrence of a known env value with `«redacted:KEY»`. `values` should be
/// longest first (as [`crate::env::values::load`] returns them) so a value containing another
/// is replaced whole. `None` when nothing matched.
/// Only whole tokens match: the characters on both sides of an occurrence must not be
/// `[A-Za-z0-9_]` (so `postgres` is not replaced inside `postgresql`).
pub fn scrub_values(text: &str, values: &[KnownValue]) -> Option<String> {
    let mut out: Option<String> = None;
    for known in values {
        if known.value.is_empty() {
            continue;
        }
        let current = out.as_deref().unwrap_or(text);
        if let Some(replaced) = replace_tokens(current, &known.value, &known.key) {
            out = Some(replaced);
        }
    }
    out
}

/// `text` with whole-token occurrences of `value` replaced, or `None` when there are none.
fn replace_tokens(text: &str, value: &str, key: &str) -> Option<String> {
    let is_word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let mut out = String::new();
    let mut cursor = 0;
    let mut changed = false;
    for (start, _) in text.match_indices(value) {
        if start < cursor {
            continue;
        }
        let end = start + value.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        if is_word(before) || is_word(after) {
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(&format!("«redacted:{key}»"));
        cursor = end;
        changed = true;
    }
    if !changed {
        return None;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

/// The marker that replaces a blanked env value.
const ENV_MARKER: &str = "***REDACTED:env***";

/// Blank the secrets in a printed environment or env file ([`pairs::collect`]): the values of secret names,
/// the credentials in URLs and connection strings, and the passwords of a command line ([`flags`]) and of
/// SQL ([`sql`]), replaced by `***REDACTED:env***`, quotes kept. An empty value or one already redacted is
/// left alone. `None` when nothing changed.
pub fn scrub_env_lines(text: &str) -> Option<String> {
    env_line_pass(text, Some(Source::Environment))
}

/// [`scrub_env_lines`] for text that may be either a dump or a command and its output: what the
/// audit log keeps of a call ([`crate::audit::call_text`]).
pub fn scrub_env_pairs(text: &str) -> Option<String> {
    env_line_pass(text, None)
}

/// [`scrub_env_lines`] for `source`: with [`Source::Output`], the secrets themselves, not the code, the
/// settings and the words around them. Without one it can be either ([`pairs::collect`]).
fn env_line_pass(text: &str, source: Option<Source>) -> Option<String> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    if text.contains('=') || text.contains(':') {
        pairs::collect(text, source, &mut spans);
        urls::collect_userinfo(text, source == Some(Source::Output), &mut spans);
        urls::collect_parameters(text, urls::URL, &mut spans);
    }
    flags::collect(text, &mut spans);
    sql::collect(text, &mut spans);
    if spans.is_empty() {
        return None;
    }
    spans.retain(|(start, end)| !contains_marker(&text[*start..*end]));
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in spans {
        // Two that overlap are one.
        if start >= cursor {
            out.push_str(&text[cursor..start]);
            out.push_str(ENV_MARKER);
        }
        cursor = cursor.max(end);
    }
    out.push_str(&text[cursor..]);
    (cursor > 0).then_some(out)
}

/// A single redaction span: `[start, end)` byte range and the marker kind.
struct Span {
    start: usize,
    end: usize,
    kind: &'static str,
}

/// Scrub secrets from `text`.
///
/// Returns `Some(scrubbed)` only when at least one redaction was made; `None` means the
/// text is unchanged (no `updatedToolOutput` is emitted). Detected classes:
/// - Key byte arrays (`[12,34,...]` of ints in `0..=255`, [`is_key_array`]): a keypair, 64
///   ints after a key name, or 32 after a seed or secret-key name; and by the same rule Node's
///   printed `<Buffer 0c 22 …>` ([`collect_node_buffers`]).
/// - Base58 Solana keypairs, and any 64-byte base58 value after a key name
///   ([`is_keypair_or_named_key`]; a transaction signature, also 64 bytes, is left alone), plus
///   `"secretKey"`/`"privateKey"` JSON field values that hold key material
///   ([`is_secret_field_value`]).
/// - BIP-39 seed phrases ([`crate::seedphrase`]: checksum-valid runs of wordlist words, and
///   list-word runs when a mnemonic/seed/phrase/recovery/secret keyword is near them).
/// - `*_API_KEY=` and `PRIVATE_KEY=` values that are not placeholders or references, and `eyJ…` JWTs.
/// - PEM / OpenSSH private-key blocks (`-----BEGIN … PRIVATE KEY-----` through its `END` line).
/// - Tokens known by their shape ([`tokens`]: GitHub, GitLab, AWS, Slack, Google, Stripe, OpenAI, age and
///   others).
///
/// Ordinary 32-byte base58 public keys are deliberately NOT redacted to avoid mangling
/// normal output (addresses appear constantly in legitimate Solana tool output).
pub fn scrub(text: &str) -> Option<String> {
    let mut spans: Vec<Span> = Vec::new();

    collect_keypair_arrays(text, &mut spans);
    collect_node_buffers(text, &mut spans);
    collect_seed_phrases(text, &mut spans);
    collect_base58_secret_keys(text, &mut spans, is_keypair_or_named_key);
    collect_json_secret_fields(text, &mut spans);
    collect_api_keys(text, &mut spans);
    let mut keys = Vec::new();
    pem::collect(text, &mut keys);
    spans.extend(keys.into_iter().map(|(start, end)| Span {
        start,
        end,
        kind: "private_key",
    }));
    collect_vendor_tokens(text, &mut spans);
    collect_dotenv_private_keys(text, &mut spans);

    if spans.is_empty() {
        return None;
    }

    // Resolve overlaps: sort by start, keep earliest, skip any span that overlaps a kept one.
    spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut kept: Vec<&Span> = Vec::with_capacity(spans.len());
    let mut last_end = 0usize;
    for s in &spans {
        if s.start >= last_end {
            kept.push(s);
            last_end = s.end;
        }
    }

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for s in kept {
        if s.start > cursor {
            // Safe: spans are produced on char/ASCII boundaries (see detectors).
            out.push_str(&text[cursor..s.start]);
        }
        out.push_str("***REDACTED:");
        out.push_str(s.kind);
        out.push_str("***");
        cursor = s.end;
    }
    if cursor < bytes.len() {
        out.push_str(&text[cursor..]);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Shared detectors (also used by promptguard)
// ---------------------------------------------------------------------------

/// Find the first keypair-shaped JSON byte array in `text` and return its `[start, end)`
/// byte range. A match is a `[` … `]` containing exactly 32 or 64 comma-separated
/// integers, each in `0..=255` (the `id.json` keypair format). Returns `None` otherwise.
/// The wide shape, for the deny paths behind [`contains_key_material`]; the output scrub and
/// the prompt guard take only key arrays ([`is_key_array`], [`has_prompt_key_array`]).
pub(crate) fn find_keypair_array(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(end) = parse_int_array(bytes, i) {
                return Some((i, end));
            }
        }
        i += 1;
    }
    None
}

/// Returns `true` if `s` is a base58 string that decodes to exactly 64 bytes: the shape of an
/// Ed25519 secret key, which a transaction signature shares. 32-byte values (public keys)
/// intentionally return `false`. [`is_keypair_or_named_key`] tells the two apart.
pub(crate) fn is_base58_secret_key(s: &str) -> bool {
    decode_base58_64(s).is_some()
}

/// Whether the 64-byte base58 value `run`, preceded by `head`, is a key for the output scrub
/// and the prompt guard: a Solana keypair, or any 64-byte value right after a key name
/// (`PRIVATE_KEY=`, `"secretKey":`, `--keypair`, `wallet:`; the exfil tripwire's rule). A
/// transaction signature, unnamed or under a `signature`/`tx` name, passes.
fn is_keypair_or_named_key(run: &str, head: &str) -> bool {
    decode_base58_64(run).is_some_and(|bytes| {
        if is_keypair_bytes(&bytes) {
            return true;
        }
        // A key name is short. In a list of signatures the word before each one is the
        // previous signature, whose 88 random characters can hold `seed` or end in `key`.
        // After `wallet` it is a signature: a wallet's key is a keypair. `key` alone says nothing.
        let name = exfil::name_before(head);
        let says_nothing = name.ends_with("wallet") || ["key", "keys"].contains(&name.as_str());
        name.len() <= MAX_KEY_NAME && exfil::names_key(&name) && !says_nothing
    })
}

/// The longest word [`is_keypair_or_named_key`] reads as a key name.
const MAX_KEY_NAME: usize = 64;

/// Whether the int array `values`, preceded by `head`, is a key for the output scrub and the
/// prompt guard, by the rule [`is_keypair_or_named_key`] applies to base58: 64 bytes that are a
/// Solana keypair or follow a key name ([`exfil::names_key`]: `secretKey`, `wallet`,
/// `keypair`), or 32 bytes after a secret name ([`names_secret_bytes`]: a seed or private key).
/// A program id, PDA seed, hash or IDL constant (32 bytes under any other name, `pubkey` and
/// `*_key` included), a signature (64 bytes, unnamed or under a `signature` name) and bytes that count
/// or repeat (`[0, 1, 2, …]`) pass.
fn is_key_array(values: &[u8], head: &str) -> bool {
    if values.len() == 64 && is_keypair_bytes(values) {
        return true;
    }
    is_named_key_bytes(values, values.len(), head)
}

/// [`is_key_array`] by the name in `head` alone, for `values` that are the bytes of a value of
/// `len` bytes or the first of them: 64 after a key name, 32 after a seed or secret-key name.
fn is_named_key_bytes(values: &[u8], len: usize, head: &str) -> bool {
    let name = array_name(head);
    if name.len() > MAX_KEY_NAME || literal::counts_or_repeats(values) {
        return false;
    }
    match len {
        64 => exfil::names_key(&name),
        32 => names_secret_bytes(&name),
        _ => false,
    }
}

/// The prompt guard's byte-array rule: a 64-int array blocks only as a Solana keypair, since a
/// signature has the same size whatever word precedes it; a 32-int array after a seed or
/// secret-key name ([`names_secret_bytes`]) blocks too.
pub(crate) fn has_prompt_key_array(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some((end, values)) = int_array_at(bytes, i) {
                let key = if values.len() == 64 {
                    is_keypair_bytes(&values)
                } else {
                    is_key_array(&values, &text[..i])
                };
                if key {
                    return true;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// How far back before an int array [`array_name`] looks for its name, in bytes.
const ARRAY_NAME_WINDOW: usize = 256;

/// Calls and types an array is wrapped in or annotated with, skipped when looking for its name
/// ([`array_name`]): `new Uint8Array([…])`, `Uint8Array.from([…])`, Node's
/// `Uint8Array(32) […]`, `bytes([…])`, `np.array([…])`, `vec![…]`, `Zeroizing::new([…])`,
/// `SigningKey::from_bytes(&[…])`, `: Vec<u8> =`, `: number[] =`.
const ARRAY_WRAPPERS: &[&str] = &[
    "new",
    "from",
    "try_from",
    "from_bytes",
    "to_vec",
    "vec",
    "Vec",
    "Box",
    "Some",
    "Zeroizing",
    "Array",
    "array",
    "np",
    "numpy",
    "Uint8Array",
    "Buffer",
    "bytes",
    "bytearray",
    "number",
    "u8",
];

/// The name the int array after `head` is given or passed to, lowercased, with the type or
/// object it is a member of (`keypair::new_from_array`, `config.seed`): the identifier before
/// it past quotes, `=`, `:`, `(`, `[`, `&`, `!`, a type annotation (`: [u8; 32]`,
/// `: Vec<u8>`) and [`ARRAY_WRAPPERS`]. `""` when none: a bare array, or one after a `,`.
/// Only the last [`ARRAY_NAME_WINDOW`] bytes of `head` are read.
fn array_name(head: &str) -> String {
    let from = head.len().saturating_sub(ARRAY_NAME_WINDOW);
    let from = (from..=head.len())
        .find(|&i| head.is_char_boundary(i))
        .unwrap_or(head.len());
    let mut rest = &head[from..];
    for _ in 0..8 {
        rest = rest.trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ':' | '=' | '(' | '[' | '&' | '!')
        });
        if let Some(before) = without_bracket_group(rest).or_else(|| without_buffer_json(rest)) {
            rest = before;
            continue;
        }
        let ident_len = rest
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let (before, ident) = rest.split_at(rest.len() - ident_len);
        if ident.is_empty() {
            return String::new();
        }
        if ARRAY_WRAPPERS.contains(&ident) {
            rest = before.trim_end_matches(['.', ':']);
            continue;
        }
        let owner = before
            .strip_suffix("::")
            .or_else(|| before.strip_suffix('.'))
            .map(|b| {
                let len = b
                    .bytes()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                    .count();
                &b[b.len() - len..]
            })
            .unwrap_or_default();
        let name = if owner.is_empty() {
            ident.to_string()
        } else {
            format!("{owner}.{ident}")
        };
        return name.to_ascii_lowercase();
    }
    String::new()
}

/// `text` without a trailing bracket group (`[u8; 32]`, `[]`, `<u8>`, Node's `(32)`), when it
/// ends with one.
fn without_bracket_group(text: &str) -> Option<&str> {
    let (open, close) = match text.as_bytes().last()? {
        b']' => (b'[', b']'),
        b'>' => (b'<', b'>'),
        b')' => (b'(', b')'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (i, &b) in text.as_bytes().iter().enumerate().rev() {
        if b == close {
            depth = depth.saturating_add(1);
        } else if b == open {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(&text[..i]);
            }
        }
    }
    None
}

/// `text` without a trailing `{"type":"Buffer","data":` (a Node `Buffer` as JSON), so the
/// name of the object holding it is read.
fn without_buffer_json(text: &str) -> Option<&str> {
    let open = text.rfind('{')?;
    let tail: String = text[open..]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    (tail == "{\"type\":\"Buffer\",\"data").then(|| &text[..open])
}

/// Whether an array name announces 32 secret bytes: an Ed25519 seed or private key, or a key
/// that is not public (`seed`, `secretKey`, `private_key`, `keypair`, `mnemonic`,
/// `signing_key`, `encryption_key`, `alice_sk`). `pubkey`, `public_key`, `verifying_key`
/// and `wallet` do not: 32 bytes under them are a public key or an address.
fn names_secret_bytes(name: &str) -> bool {
    let keyed = (name.ends_with("key") || name.ends_with("keys"))
        && !["pub", "verifying"].iter().any(|w| name.contains(w));
    keyed
        || ["secret", "priv", "seed", "mnemonic", "keypair", "signing"]
            .iter()
            .any(|w| name.contains(w))
        || name.trim_start_matches('-') == "sk"
        || name.ends_with("_sk")
}

/// Whether `text` holds a base58 Solana keypair: 64 bytes, a seed and the public key it
/// derives. The prompt guard's rule; a 64-byte value that is not one (a transaction signature)
/// passes whatever word precedes it.
pub(crate) fn has_base58_keypair(text: &str) -> bool {
    let mut spans = Vec::new();
    collect_base58_secret_keys(text, &mut spans, |run, _| {
        decode_base58_64(run).is_some_and(|b| is_keypair_bytes(&b))
    });
    !spans.is_empty()
}

/// Whether `b` is an Ed25519 keypair as Solana stores it (`id.json`, a base58 private-key
/// export): a 32-byte seed followed by the public key it derives. A signature (`R ‖ S`) is
/// also 64 bytes, but its second half is not the public key of its first.
pub(crate) fn is_keypair_bytes(b: &[u8]) -> bool {
    let (Some(seed), Some(public)) = (b.get(..32), b.get(32..)) else {
        return false;
    };
    let Ok(seed) = <[u8; 32]>::try_from(seed) else {
        return false;
    };
    public.len() == 32
        && ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .as_bytes()
            .as_slice()
            == public
}

/// A base58 keypair built from `seed`, as `solana-keygen` and wallet exports write it.
#[cfg(test)]
pub(crate) fn test_keypair_b58(seed: [u8; 32]) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    bs58::encode([seed.as_slice(), public.as_bytes()].concat()).into_string()
}

/// Asserts that `run` works in time linear in the text `prefix` and `unit` repeated `copies` times:
/// eight times as many copies take less than 24 times as long, where a scan quadratic in them takes
/// about 64 times. Each size is timed as the best of three runs in the CPU time of this thread
/// ([`crate::gate::thread_time`]), which a busy machine does not add to, instead of on a fixed
/// number of seconds.
#[cfg(test)]
pub(crate) fn assert_linear(prefix: &str, unit: &str, copies: usize, run: impl Fn(&str)) {
    let time = |copies: usize| {
        let text = format!("{prefix}{}", unit.repeat(copies));
        let runs = (0..3).map(|_| {
            let started = crate::gate::thread_time();
            run(&text);
            crate::gate::thread_time().saturating_sub(started)
        });
        runs.min().unwrap_or_default()
    };
    let small = time(copies).max(std::time::Duration::from_millis(1));
    let large = time(copies * 8);
    assert!(
        large < small * 24,
        "{prefix:?} + {unit:?}: {small:?} for {copies} copies, {large:?} for 8 times as many"
    );
}

/// A keypair byte array built from `seed`, as `solana-keygen` writes `id.json`.
#[cfg(test)]
pub(crate) fn test_keypair_array(seed: [u8; 32]) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let bytes: Vec<String> = seed
        .iter()
        .chain(public.as_bytes())
        .map(|b| b.to_string())
        .collect();
    format!("[{}]", bytes.join(","))
}

/// A base58 transaction-style signature made with the keypair built from `seed`.
#[cfg(test)]
pub(crate) fn test_signature_b58(seed: [u8; 32]) -> String {
    use ed25519_dalek::Signer;
    let signature = ed25519_dalek::SigningKey::from_bytes(&seed).sign(b"a transaction message");
    bs58::encode(signature.to_bytes()).into_string()
}

/// Whether `s` is a Solana public key in base58: a token that decodes to exactly 32 bytes
/// (an address, program id or mint). The pattern pass never redacts one.
pub(crate) fn is_base58_pubkey(s: &str) -> bool {
    (32..=44).contains(&s.len())
        && s.bytes().all(is_base58_char)
        && bs58::decode(s).into_vec().is_ok_and(|v| v.len() == 32)
}

/// The 64 bytes `s` decodes to, when it is a base58 token of that size.
fn decode_base58_64(s: &str) -> Option<Vec<u8>> {
    // Length pre-filter: 64 raw bytes encode to ~87-88 base58 chars.
    if s.len() < 80 || s.len() > 90 || !s.bytes().all(is_base58_char) {
        return None;
    }
    bs58::decode(s).into_vec().ok().filter(|v| v.len() == 64)
}

/// Every seed phrase in `text` ([`crate::seedphrase::find`]).
pub(crate) fn find_seed_phrases(text: &str) -> Vec<(usize, usize)> {
    seedphrase::find(text)
}

/// Whether `text` holds key material: a keypair-style byte array, a base58-encoded 64-byte
/// secret key, a PEM/OpenSSH private-key header, a JWT, an API token known by its shape
/// ([`tokens`]), or a literal value on an assignment whose key
/// [`names_secret_value`] (`*_API_KEY`, `*_SECRET`, `*_TOKEN`, `*PASSWORD*`, `*PRIVATE_KEY`).
///
/// High-confidence only. Unlike [`scrub`], an assignment whose value is empty, a placeholder
/// (`<...>`, `xxx`, `changeme`, `your-...`), a reference (`$VAR`, `${VAR}`) or a function call
/// (`varlock(...)`, `exec(...)`) is not a hit, so a schema line such as
/// `HELIUS_API_KEY=varlock("local:...")` passes. `#` comment lines are skipped for assignments.
pub(crate) fn contains_key_material(text: &str) -> bool {
    if find_keypair_array(text).is_some() {
        return true;
    }
    let mut spans = Vec::new();
    collect_base58_secret_keys(text, &mut spans, |run, _| is_base58_secret_key(run));
    collect_jwts(text, &mut spans);
    if !spans.is_empty() || tokens::any(text) {
        return true;
    }
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    text.lines().any(has_literal_secret_assignment)
}

/// The prefix of every API token or key in `text` that has one ([`tokens`]: `ghp_`, `AKIA`, `sk-` …), in order, as
/// the catalog spells it. A bot token, known by its shape alone, and a key known by where it stands in a URL have
/// none.
pub(crate) fn token_prefixes(text: &str) -> Vec<&'static str> {
    tokens::prefixes(text)
}

/// Whether the token catalog knows `prefix` ([`token_prefixes`]).
#[cfg(test)]
pub(crate) fn is_token_prefix(prefix: &str) -> bool {
    tokens::is_prefix(prefix)
}

/// A `KEY=value` line where `KEY` is secret-named and `value` is a non-empty literal.
fn has_literal_secret_assignment(line: &str) -> bool {
    let line = line.trim();
    if line.starts_with('#') {
        return false;
    }
    let line = line.strip_prefix("export ").unwrap_or(line);
    let Some((key, value)) = line.split_once('=') else {
        return false;
    };
    names_secret_value(key) && !is_non_literal_value(strip_value(value))
}

/// The assignment value without surrounding quotes or a trailing ` # comment`: a quoted
/// value ends at its closing quote, an unquoted one at the first `#` that starts a word.
fn strip_value(value: &str) -> &str {
    let value = value.trim();
    if let Some(quote) = value
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\'' | '`'))
    {
        let inner = &value[1..];
        return inner.split(quote).next().unwrap_or(inner);
    }
    let mut prev_ws = true;
    for (i, c) in value.char_indices() {
        if c == '#' && prev_ws {
            return value[..i].trim_end();
        }
        prev_ws = c.is_whitespace();
    }
    value
}

/// Whether an assignment value is empty, a placeholder, a reference or a function call.
fn is_non_literal_value(value: &str) -> bool {
    if value.is_empty() || value.starts_with('$') || value.starts_with('<') {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("your-")
        || lower.starts_with("your_")
        || lower.starts_with("changeme")
        || lower.starts_with("change-me")
        || lower.starts_with("change_me")
        || lower.chars().all(|c| c == 'x' || c == '*')
    {
        return true;
    }
    // `name(...)`: a resolver such as `varlock("local:...")` or `exec(...)`, never a literal.
    match value.find('(') {
        Some(open) if value.ends_with(')') => {
            let name = &value[..open];
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Collectors (scrub-only)
// ---------------------------------------------------------------------------

/// Key arrays ([`is_key_array`]), and keypairs written in other spellings
/// ([`spelled_array_at`]): hex, a `u8` suffix, blanks between the numbers.
fn collect_keypair_arrays(text: &str, spans: &mut Vec<Span>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some((end, values)) = int_array_at(bytes, i) {
                if is_key_array(&values, &text[..i]) {
                    spans.push(Span {
                        start: i,
                        end,
                        kind: "keypair",
                    });
                }
                i = end;
                continue;
            }
            let spelled = spelled_array_at(bytes, i).filter(|(_, values)| is_keypair_bytes(values));
            if let Some((end, _)) = spelled {
                spans.push(Span {
                    start: i,
                    end,
                    kind: "keypair",
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

/// The 64 bytes of the array at `bytes[start] == '['` written in a spelling [`int_array_at`] does not
/// read, and the index past its `]`: numbers in decimal or hex (`0x0c`), each with or without a `u8`
/// suffix (`12u8`, `0x0cu8`, `12_u8`), between commas or blanks (Go's `[12 34 …]`). Only a keypair is a
/// key in these spellings ([`collect_keypair_arrays`]).
fn spelled_array_at(bytes: &[u8], start: usize) -> Option<(usize, Vec<u8>)> {
    let mut i = start + 1;
    let mut values = Vec::with_capacity(64);
    loop {
        let separated = i;
        while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
            i += 1;
        }
        if bytes.get(i) == Some(&b',') && !values.is_empty() {
            i += 1;
            while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
                i += 1;
            }
        }
        if *bytes.get(i)? == b']' {
            break;
        }
        // A number follows `[`, a comma or a blank.
        if !values.is_empty() && i == separated {
            return None;
        }
        let hex = matches!(bytes.get(i..i + 2), Some(b"0x" | b"0X"));
        let (radix, from) = if hex { (16, i + 2) } else { (10, i) };
        let len = bytes[from..]
            .iter()
            .take(4)
            .take_while(|b| char::from(**b).is_digit(radix))
            .count();
        let digits = std::str::from_utf8(bytes.get(from..from + len)?).ok()?;
        let value = u8::from_str_radix(digits, radix).ok()?;
        i = from + len;
        for suffix in [b"_u8".as_slice(), b"u8"] {
            if bytes.get(i..i + suffix.len()) == Some(suffix) {
                i += suffix.len();
                break;
            }
        }
        if bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            || values.len() == 64
        {
            return None;
        }
        values.push(value);
    }
    (values.len() == 64).then_some((i + 1, values))
}

/// What opens Node's printed `Buffer` (`util.inspect`, `console.log`).
const NODE_BUFFER: &str = "<Buffer ";

/// Node's printed `Buffer`s that are a key by the rule of byte arrays ([`is_key_array`]):
/// `<Buffer 0b 30 …>` with its 32 or 64 bytes in hex. Node shows the first 50 bytes of a longer
/// one and `... 14 more bytes>`: 64 such bytes are a key by their name alone, since the public
/// half of a keypair is not shown.
fn collect_node_buffers(text: &str, spans: &mut Vec<Span>) {
    for (start, _) in text.match_indices(NODE_BUFFER) {
        let Some((end, values, len)) = node_buffer_at(text, start + NODE_BUFFER.len()) else {
            continue;
        };
        let head = &text[..start];
        let key = match values.len() == len {
            true => is_key_array(&values, head),
            false => len == 64 && is_named_key_bytes(&values, len, head),
        };
        if key {
            spans.push(Span {
                start,
                end,
                kind: "keypair",
            });
        }
    }
}

/// The bytes of the Node `Buffer` whose hex starts at `at`, where it ends and how many bytes it
/// has: up to 64 pairs of hex digits, each after one blank, then `>` or Node's `... N more bytes>`.
fn node_buffer_at(text: &str, at: usize) -> Option<(usize, Vec<u8>, usize)> {
    let bytes = text.as_bytes();
    let mut values = Vec::with_capacity(64);
    let mut i = at;
    loop {
        let pair = bytes.get(i..i + 2)?;
        let digit = |b: u8| char::from(b).to_digit(16);
        let value = digit(pair[0])? * 16 + digit(pair[1])?;
        values.push(u8::try_from(value).ok()?);
        i += 2;
        match bytes.get(i)? {
            b'>' => {
                let len = values.len();
                return Some((i + 1, values, len));
            }
            b' ' if values.len() < 64 => i += 1,
            _ => return None,
        }
        if let Some(rest) = text[i..].strip_prefix("... ") {
            let digits = rest.bytes().take(4).take_while(u8::is_ascii_digit).count();
            let more: usize = rest.get(..digits)?.parse().ok()?;
            let unit = [" more bytes>", " more byte>"]
                .into_iter()
                .find(|unit| rest[digits..].starts_with(unit))?;
            let end = i + "... ".len() + digits + unit.len();
            let len = values.len().checked_add(more)?;
            return Some((end, values, len));
        }
    }
}

/// Seed phrases ([`find_seed_phrases`]), except a published mnemonic that is the whole match
/// ([`crate::bip39::is_published_mnemonic`]: a BIP-39 test vector or a dev-chain default such as
/// Hardhat's `test … junk`): public test data, as the prompt guard treats it.
fn collect_seed_phrases(text: &str, spans: &mut Vec<Span>) {
    for (start, end) in find_seed_phrases(text) {
        if text
            .get(start..end)
            .is_some_and(crate::bip39::is_published_mnemonic)
        {
            continue;
        }
        spans.push(Span {
            start,
            end,
            kind: "seed_phrase",
        });
    }
}

/// Walk maximal base58 token runs and record those `is_key(run, text_before_run)` accepts:
/// [`is_keypair_or_named_key`] for the output scrub, so transaction signatures survive, and
/// any 64-byte value ([`is_base58_secret_key`]) for the deny paths behind
/// [`contains_key_material`], which keep the wider shape.
fn collect_base58_secret_keys(text: &str, spans: &mut Vec<Span>, is_key: fn(&str, &str) -> bool) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_base58_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_base58_char(bytes[i]) {
                i += 1;
            }
            let tok = &text[start..i];
            if is_key(tok, &text[..start]) {
                spans.push(Span {
                    start,
                    end: i,
                    kind: "base58_secret_key",
                });
            }
        } else {
            i += 1;
        }
    }
}

/// The string values of `"secretKey"`, `"privateKey"`, `"secret_key"` and `"private_key"` JSON
/// fields that hold a key ([`is_secret_field_value`]).
fn collect_json_secret_fields(text: &str, spans: &mut Vec<Span>) {
    for key in ["secretKey", "privateKey", "secret_key", "private_key"] {
        let needle = format!("\"{key}\"");
        let mut from = 0usize;
        while let Some(rel) = text[from..].find(&needle) {
            let key_pos = from + rel;
            // Find the colon then the opening quote of the value.
            let after = key_pos + needle.len();
            if let Some((vstart, vend)) = json_string_value_after(text, after) {
                if is_secret_field_value(&text[vstart..vend]) {
                    spans.push(Span {
                        start: vstart,
                        end: vend,
                        kind: "secret_key",
                    });
                }
                from = vend;
            } else {
                from = after;
            }
        }
    }
}

/// Whether a secret-key field's value is key material: base58 of 32 or 64 bytes, 64 or 128 hex
/// digits (`0x` allowed), base64 of 32 or 64 bytes, or anything else that looks like secret
/// material ([`looks_like_secret`]). An empty value, a path (`~/.config/solana/id.json`) or a
/// placeholder ([`is_placeholder_value`]) is not.
fn is_secret_field_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let hex = value.strip_prefix("0x").unwrap_or(value);
    let base58 = (32..=90).contains(&value.len())
        && value.bytes().all(is_base58_char)
        && bs58::decode(value)
            .into_vec()
            .is_ok_and(|b| matches!(b.len(), 32 | 64));
    let hex = matches!(hex.len(), 64 | 128) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    let base64 = matches!(value.len(), 43 | 44 | 86 | 88)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='));
    if base58 || hex || base64 {
        return true;
    }
    // An absolute path reads as words, which `looks_like_secret` keeps; a value only starting
    // with `/` may be base64.
    let path = ["~/", "./", "../", "file://"]
        .iter()
        .any(|p| value.starts_with(p))
        || value
            .as_bytes()
            .get(1..3)
            .is_some_and(|d| d == b":\\" || d == b":/");
    !path && !is_placeholder_value(value) && looks_like_secret(value)
}

fn collect_api_keys(text: &str, spans: &mut Vec<Span>) {
    // `*_API_KEY=value` and `PRIVATE_KEY=value` env-style assignments.
    collect_kv_assignments(text, spans);
    collect_jwts(text, spans);
}

/// The hex value of each dotenvx `DOTENV_PRIVATE_KEY[_SUFFIX]=<hex>` assignment (32 or more hex
/// digits, optionally quoted); the key name stays.
fn collect_dotenv_private_keys(text: &str, spans: &mut Vec<Span>) {
    for (i, m) in text.match_indices("DOTENV_PRIVATE_KEY") {
        let after = i.saturating_add(m.len());
        let name_end = after.saturating_add(
            text[after..]
                .bytes()
                .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
                .count(),
        );
        let rest = &text[name_end..];
        let Some(eq) = rest.find('=').filter(|e| rest[..*e].trim().is_empty()) else {
            continue;
        };
        let value_at = name_end.saturating_add(eq).saturating_add(1);
        let skip = text[value_at..]
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'"' | b'\''))
            .count();
        let start = value_at.saturating_add(skip);
        let len = text[start..]
            .bytes()
            .take_while(u8::is_ascii_hexdigit)
            .count();
        if len >= 32 {
            spans.push(Span {
                start,
                end: start.saturating_add(len),
                kind: "dotenv_private_key",
            });
        }
    }
}

/// Tokens known by their shape ([`tokens`]).
fn collect_vendor_tokens(text: &str, spans: &mut Vec<Span>) {
    for (start, end) in tokens::find(text) {
        let key = text[start..end].starts_with("AGE-SECRET-KEY-");
        let kind = if key { "private_key" } else { "api_key" };
        spans.push(Span { start, end, kind });
    }
}

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

/// Parse a `[ n, n, ... ]` integer array starting at `bytes[start] == '['`. Returns the
/// index just past the closing `]` if it holds exactly 32 or 64 integers all in `0..=255`,
/// else `None`. Tolerates whitespace.
fn parse_int_array(bytes: &[u8], start: usize) -> Option<usize> {
    int_array_at(bytes, start).map(|(end, _)| end)
}

/// [`parse_int_array`], with the array's bytes.
fn int_array_at(bytes: &[u8], start: usize) -> Option<(usize, Vec<u8>)> {
    debug_assert_eq!(bytes[start], b'[');
    let mut i = start + 1;
    let mut count = 0usize;
    let mut values = [0u8; 64];
    loop {
        // Skip whitespace.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b']' {
            break;
        }
        // Parse one unsigned integer.
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return None; // non-digit where a number was expected
        }
        // Bound length so we can parse without overflow; >3 digits can't be <=255.
        if i - num_start > 3 {
            return None;
        }
        let mut val: u32 = 0;
        for &d in &bytes[num_start..i] {
            val = val.checked_mul(10)?.checked_add((d - b'0') as u32)?;
        }
        let byte = u8::try_from(val).ok()?;
        *values.get_mut(count)? = byte;
        count += 1;
        // Skip whitespace, then expect ',' or ']'.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        match bytes[i] {
            b',' => i += 1,
            b']' => break,
            _ => return None,
        }
    }
    // i is at ']'.
    if count == 32 || count == 64 {
        Some((i + 1, values[..count].to_vec()))
    } else {
        None
    }
}

/// Given the byte index just after a JSON key token, locate the string value (`: "value"`) on its line
/// and return its inner `[start, end)` byte range (excluding quotes).
fn json_string_value_after(text: &str, after: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = after;
    while matches!(bytes.get(i), Some(b' ' | b'\t' | b':')) {
        i += 1;
    }
    (bytes.get(i) == Some(&b'"'))
        .then(|| pairs::string_at(text, i))
        .flatten()
}

/// The literal value of each `*_API_KEY=`, `API_KEY=` or `PRIVATE_KEY=` assignment, in any case: a
/// string, a word, or the default of an expansion (`${API_KEY:-…}`), on the line of its name. A
/// placeholder, a test value and source code (`api_key=api_key`, `api_key=os.getenv(…)`) are none.
fn collect_kv_assignments(text: &str, spans: &mut Vec<Span>) {
    let bytes = text.as_bytes();
    for (eq, _) in text.match_indices('=') {
        let name = bytes[..eq].iter().rev().take_while(|b| is_key_char(**b));
        let name = &text[eq - name.count()..eq];
        let upper = name.to_ascii_uppercase();
        if !upper.ends_with("_API_KEY") && upper != "PRIVATE_KEY" && upper != "API_KEY" {
            continue;
        }
        let at = eq + 1;
        let string = matches!(bytes.get(at), Some(b'"' | b'\'' | b'`'));
        let (start, end) = match string {
            true => match pairs::string_at(text, at) {
                Some(string) => string,
                None => continue,
            },
            false => (at, pairs::bare_end(text, at)),
        };
        let default = pairs::default_at(text, start);
        let (start, end) = default.unwrap_or((start, end));
        let value = &text[start..end];
        // Characters of code and of patterns, which no key has.
        let code =
            !string && default.is_none() && value.contains(['(', '[', '{', '*', '$', '\\', '^']);
        let key = string || looks_like_secret(value) || !(code || code::is_member(name, value));
        if key && !contains_marker(value) && is_secret_value(name, value, Source::Output) {
            spans.push(Span {
                start,
                end,
                kind: "api_key",
            });
        }
    }
}

/// Collect `eyJ…` JWT-shaped tokens (three base64url segments joined by `.`).
fn collect_jwts(text: &str, spans: &mut Vec<Span>) {
    let mut from = 0usize;
    while let Some(rel) = text[from..].find("eyJ") {
        let start = from + rel;
        let bytes = text.as_bytes();
        let mut end = start;
        let mut dots = 0usize;
        while end < bytes.len() {
            let b = bytes[end];
            if is_b64url_char(b) {
                end += 1;
            } else if b == b'.' {
                dots += 1;
                end += 1;
            } else {
                break;
            }
        }
        // A JWT has two dots and a reasonable length.
        if dots >= 2 && end - start >= 20 {
            spans.push(Span {
                start,
                end,
                kind: "jwt",
            });
        }
        from = end.max(start + 1);
    }
}

#[inline]
fn is_base58_char(b: u8) -> bool {
    // Bitcoin base58 alphabet: no 0, O, I, l.
    matches!(b, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
}

#[inline]
fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[inline]
fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[cfg(test)]
mod tests {

    #[test]
    fn dotenvx_private_keys_are_redacted() {
        let key = "ab".repeat(32);
        let out = scrub(&format!("DOTENV_PRIVATE_KEY_PROD=\"{key}\"\nX=1\n")).unwrap();
        assert!(!out.contains(&key) && out.contains("***REDACTED:dotenv_private_key***"));
        assert!(scrub("DOTENV_PRIVATE_KEY= # set me").is_none());
    }

    use super::*;
    use serde_json::json;

    fn known(key: &str, value: &str) -> KnownValue {
        KnownValue {
            key: key.into(),
            value: value.into(),
        }
    }

    #[test]
    fn scrub_values_longest_first() {
        let values = [known("LONG", "abcdefgh-ijkl"), known("SHORT", "abcdefgh")];
        assert_eq!(
            scrub_values("x abcdefgh-ijkl y abcdefgh", &values).as_deref(),
            Some("x «redacted:LONG» y «redacted:SHORT»")
        );
        assert_eq!(scrub_values("clean", &values), None);
    }

    #[test]
    fn scrub_values_matches_whole_tokens_only() {
        let values = [known("DB", "postgres-main")];
        assert_eq!(
            scrub_values("xpostgres-main postgres-main_1", &values),
            None
        );
        assert_eq!(
            scrub_values("(postgres-main)", &values).as_deref(),
            Some("(«redacted:DB»)")
        );
        assert_eq!(
            scrub_values("postgres-main", &values).as_deref(),
            Some("«redacted:DB»")
        );
    }

    #[test]
    fn binary_payloads_are_left_alone() {
        let arr: Vec<String> = (0..64).map(|i| i.to_string()).collect();
        let keypair = format!("[{}]", arr.join(","));
        for v in [
            json!({ "type": "image", "file": { "base64": keypair, "type": "image/png" } }),
            json!({ "stdout": keypair, "isImage": true }),
            json!([{ "type": "image", "data": keypair, "mimeType": "image/png" }]),
        ] {
            assert_eq!(scrub_response(&v, &[]), None, "{v}");
        }
        let blob = bs58::encode([9u8; 64]).into_string().repeat(20);
        assert_eq!(scrub_response(&json!(blob), &[]), None);
        let uri = format!("data:image/png;base64,{blob}");
        assert_eq!(scrub_response(&json!(uri), &[]), None);
    }

    #[test]
    fn bash_image_result_still_scrubs_stderr() {
        let keypair = test_keypair_array([3u8; 32]);
        let v = json!({ "stdout": keypair, "stderr": format!("k {keypair}"), "isImage": true });
        assert_eq!(
            scrub_response(&v, &[]),
            Some(
                json!({ "stdout": keypair, "stderr": "k ***REDACTED:keypair***", "isImage": true })
            )
        );
    }

    #[test]
    fn scrub_response_keeps_shape() {
        let values = [known("K", "secret-value-1")];
        let response = json!({
            "stdout": "a secret-value-1 b",
            "stderr": "",
            "interrupted": false,
            "nested": [1, "secret-value-1", {"x": null}]
        });
        assert_eq!(
            scrub_response(&response, &values),
            Some(json!({
                "stdout": "a «redacted:K» b",
                "stderr": "",
                "interrupted": false,
                "nested": [1, "«redacted:K»", {"x": null}]
            }))
        );
        assert_eq!(
            scrub_response(&json!({"a": "clean", "n": 3}), &values),
            None
        );
    }

    #[test]
    fn scrub_response_applies_patterns_after_values() {
        let text = format!("{} secret-value-1", test_keypair_array([4u8; 32]));
        let out = scrub_response(&json!(text), &[known("K", "secret-value-1")]).unwrap();
        let out = out.as_str().unwrap();
        assert!(
            out.contains("***REDACTED:keypair***") && out.contains("«redacted:K»"),
            "{out}"
        );
    }

    #[test]
    fn key_material_flags_credential_shapes() {
        for text in [
            "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx",
            "STRIPE=sk_\x6cive_abcdefghijklmnop1234",
            "T=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij",
            "HELIUS_API_KEY=0a1b2c3d-4e5f-6789-abcd-ef0123456789",
            "DB_PASSWORD=hunter2",
            "export GH_TOKEN=\"ghp_abc123\"",
            "APP_SECRET='s3cr3t'",
            "SIGNER_PRIVATE_KEY=abc",
            "DB_PASSWORD=pass(word",
            "STRIPE_SECRET_KEY=abc123",
            "SECRET_KEY=abc123",
            "AUTH_KEY=abc123",
            "AWS_ACCESS_KEY=AKIA1234",
            "DB_SECRET_URL=abc123",
            "PRIVATE_SIGNING_KEY=abc123",
            "API_KEY=abc123 # note",
            "API_KEY=\"abc123\" # note",
            "API_KEY=\"abc#def\"",
        ] {
            assert!(contains_key_material(text), "{text}");
        }
    }

    #[test]
    fn key_material_passes_non_literals_and_prose() {
        for text in [
            "HELIUS_API_KEY=",
            "HELIUS_API_KEY=varlock(\"local:abc\")",
            "API_KEY=exec(`op read x`)",
            "DB_PASSWORD=$DB_PASSWORD",
            "DB_PASSWORD=${DB_PASSWORD}",
            "DB_PASSWORD=<your password>",
            "GH_TOKEN=xxxxxxxx",
            "GH_TOKEN=changeme",
            "GH_TOKEN=your-token-here",
            "# OPENAI_API_KEY=hunter2",
            "# a desk-lamp-with-a-long-description-here",
            "SOLANA_CLUSTER=devnet",
            "API_KEY= # @sensitive",
            "API_KEY=# @sensitive",
            "API_KEY=exec('op read x') # note",
            "API_KEY=varlock(\"local:x\")\t# note",
            "API_KEY=\"\" # note",
            "SECRET_KEY=",
            "STRIPE_SECRET_KEY=$STRIPE",
            "PUBLIC_KEY=abc123",
            "AUTH_KEY=<paste>",
        ] {
            assert!(!contains_key_material(text), "{text}");
        }
    }

    #[test]
    fn keypair_byte_array_redacted() {
        let bytes = int_array((0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        let out = scrub(&format!("keypair = {bytes}")).expect("should redact keypair array");
        assert_eq!(out, "keypair = ***REDACTED:keypair***");
    }

    /// `[b, b, …]` of `bytes`, as JSON and Rust print a byte array.
    fn int_array(bytes: impl IntoIterator<Item = u8>) -> String {
        let items: Vec<String> = bytes.into_iter().map(|b| b.to_string()).collect();
        format!("[{}]", items.join(", "))
    }

    #[test]
    fn public_byte_arrays_are_not_redacted() {
        // Program ids, IDL seeds, hashes and signatures: 32 bytes under any name that is not a
        // secret one, 64 bytes that are not a keypair, unnamed or under a signature name.
        let id = int_array((0..32u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        let signature = {
            use ed25519_dalek::Signer;
            let key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
            int_array(key.sign(b"a transaction message").to_bytes())
        };
        for text in [
            format!("pub const ID: [u8; 32] = {id};"),
            format!("pub const ID: Pubkey = Pubkey::new_from_array({id});"),
            format!("{{\"kind\": \"const\", \"value\": {id}}}"),
            format!("hash: {id}"),
            format!("owner = {id}"),
            format!("\"pubkey\": {id}"),
            format!("{{ publicKey: Uint8Array(32) {id} }}"),
            format!("verifying_key: {id}"),
            format!("wallet: {id}"),
            format!("let address = Pubkey::from({id});"),
            id.clone(),
            format!("signature: {signature}"),
            signature.clone(),
        ] {
            assert_eq!(scrub(&text), None, "{text}");
            assert!(!has_prompt_key_array(&text), "{text}");
        }
        // Bytes that count or repeat, as in a test vector.
        for text in [
            format!("const SECRET: &[u8; 32] = &{};", int_array(0..32)),
            format!(
                "const SECRET: &[u8; 32] = &{};",
                int_array((0..32).map(|i| if i == 9 { 35 } else { i }))
            ),
            format!("keypair = {}", int_array(0..64)),
            format!(
                "let seed = {};",
                int_array((0..32u8).map(|i| if i % 4 == 0 { i } else { 0 }))
            ),
        ] {
            assert_eq!(scrub(&text), None, "{text}");
        }
        // The deny paths behind `contains_key_material` keep the wider shape.
        assert!(contains_key_material(&id) && contains_key_material(&signature));
    }

    #[test]
    fn key_byte_arrays_are_redacted() {
        let keypair = test_keypair_array([7u8; 32]);
        let random64 = int_array((0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        let seed32 = int_array((0..32u8).map(|i| i.wrapping_mul(5).wrapping_add(1)));
        for text in [
            keypair.clone(),
            format!("loaded {keypair} from disk"),
            format!("[\n  {}\n]", keypair.trim_matches(['[', ']'])),
            format!("secretKey: {random64}"),
            format!("let wallet = {random64};"),
            format!("{{\"secret_key\": {seed32}}}"),
            format!("const SIGNER_SEED: [u8; 32] = {seed32};"),
            format!("let seed: Vec<u8> = vec!{seed32};"),
            format!("const secretKey: number[] = {seed32};"),
            format!("Keypair.fromSeed(new Uint8Array({seed32}))"),
            format!("Keypair.fromSecretKey(Uint8Array.from({random64}))"),
            format!("Keypair::from_seed(&{seed32})"),
            format!("Keypair::new_from_array({seed32})"),
            format!("SigningKey::from_bytes(&{seed32})"),
            format!("seed = bytes({seed32})"),
            format!("\"keys\": [{random64}]"),
            format!("{{\n  seed: Uint8Array(32) {seed32}\n}}"),
            format!("{{ secretKey: Uint8Array(64) {random64} }}"),
            format!("{{\"seed\":{{\"type\":\"Buffer\",\"data\":{seed32}}}}}"),
            format!("seed = np.array({seed32})"),
            format!("let seed = Zeroizing::new({seed32});"),
            format!("encryption_key = {seed32}"),
            format!("alice_sk = {seed32}"),
            format!("{}={keypair}", "a".repeat(80)),
        ] {
            let out = scrub(&text).expect(&text);
            assert!(out.contains("***REDACTED:keypair***"), "{out}");
        }
    }

    #[test]
    fn non_keypair_array_not_redacted() {
        // Only 3 ints — not a keypair.
        assert_eq!(scrub("nums = [1, 2, 3]"), None);
        // Contains a value > 255.
        let arr: Vec<String> = (0..64).map(|_| "300".to_string()).collect();
        assert_eq!(scrub(&format!("[{}]", arr.join(","))), None);
    }

    #[test]
    fn base58_secret_key_redacted() {
        // A keypair: a seed followed by the public key it derives, base58-encoded.
        let secret = test_keypair_b58([7u8; 32]);
        let text = format!("found key {secret} in logs");
        let out = scrub(&text).expect("a base58 keypair should redact");
        assert!(out.contains("***REDACTED:base58_secret_key***"));
        assert!(!out.contains(&secret));
    }

    #[test]
    fn transaction_signature_not_redacted() {
        // A signature is 64 bytes of base58 too, but not seed ‖ public key, so `solana confirm`
        // and `solana transfer` output keeps the value the next command needs.
        let signature = test_signature_b58([7u8; 32]);
        for text in [
            format!("Signature: {signature}\nStatus: Ok"),
            format!("{signature}\n{}\n", test_signature_b58([8u8; 32])),
            format!("{{\"signatures\": [\"{signature}\"]}}"),
        ] {
            assert_eq!(scrub(&text), None, "{text}");
            assert!(!has_base58_keypair(&text), "{text}");
        }
        // The deny paths behind `contains_key_material` keep the wider 64-byte shape.
        assert!(is_base58_secret_key(&signature));
        assert!(contains_key_material(&signature));
    }

    #[test]
    fn a_list_of_signatures_is_not_redacted() {
        // `solana transaction-history` style: each signature's preceding word is the previous
        // signature, which is never read as a key name, whatever letters it happens to hold.
        let list: Vec<String> = (0..200u8).map(|i| test_signature_b58([i; 32])).collect();
        for sep in ["\n", " ", ", "] {
            let text = list.join(sep);
            assert_eq!(scrub(&text), None, "separator {sep:?}");
        }
    }

    #[test]
    fn named_64_byte_value_redacted_even_when_not_a_keypair() {
        // After a key name any 64-byte value counts, as in the exfil tripwire; unnamed, only a
        // keypair does.
        let value = bs58::encode([7u8; 64]).into_string();
        for text in [
            format!("PRIVATE_KEY={value}"),
            format!("WALLET_SECRET={value}"),
            format!("{{\"secretKey\": \"{value}\"}}"),
            format!("--keypair {value}"),
        ] {
            let out = scrub(&text).expect(&text);
            assert!(!out.contains(&value), "{out}");
        }
        assert_eq!(scrub(&format!("b58 {value}")), None);
        assert!(has_base58_keypair(&format!(
            "b58 {}",
            test_keypair_b58([7u8; 32])
        )));
        assert!(!has_base58_keypair(&format!("PRIVATE_KEY={value}")));
    }

    #[test]
    fn ordinary_pubkey_not_redacted() {
        // A normal 32-byte public key (e.g. an address) must survive untouched.
        let pubkey = bs58::encode(vec![3u8; 32]).into_string();
        let text = format!("owner: {pubkey}");
        assert_eq!(scrub(&text), None, "32-byte pubkey must not be redacted");
    }

    #[test]
    fn known_wrapped_sol_mint_not_redacted() {
        // Real 32-byte mint address — must not be a false positive.
        let text = "mint So11111111111111111111111111111111111111112 balance 5";
        assert_eq!(scrub(text), None);
    }

    #[test]
    fn pem_private_key_blocks_redacted() {
        let body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
        let pem = format!(
            "before\n-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n{body}\n-----END OPENSSH PRIVATE KEY-----\nafter"
        );
        let out = scrub(&pem).unwrap();
        assert_eq!(out, "before\n***REDACTED:private_key***\nafter");
        // Unterminated (truncated output): the body that follows is covered too.
        let cut = format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n{body}");
        let out = scrub(&cut).unwrap();
        assert!(!out.contains(body), "{out}");
        // A JSON-escaped block on one line.
        let escaped =
            format!("\"-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----\"");
        assert!(!scrub(&escaped).unwrap().contains(body));
        // A certificate or public key is not secret.
        let cert = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----");
        assert_eq!(scrub(&cert), None);
    }

    #[test]
    fn sk_prefix_needs_a_word_start() {
        assert_eq!(scrub("desk-lamp-description-text-very-long"), None);
        assert_eq!(
            scrub("key sk-proj-abcdefghijklmnopqrstuvwxyz0123").unwrap(),
            "key ***REDACTED:api_key***"
        );
    }

    #[test]
    fn vendor_tokens_redacted() {
        for token in [
            "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
            "AKIAIOSFODNN7EXAMPLE",
            "xox\x62-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
        ] {
            let out = scrub(&format!("token: {token} end")).unwrap_or_default();
            assert_eq!(out, "token: ***REDACTED:api_key*** end", "{token}");
        }
        for prose in ["xAKIAIOSFODNN7EXAMPLE", "ghp_short", "the AIza prefix"] {
            assert_eq!(scrub(prose), None, "{prose}");
        }
    }

    #[test]
    fn jwt_redacted() {
        let jwt =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dummsignaturepart";
        let out = scrub(&format!("Authorization: Bearer {jwt}")).expect("jwt should redact");
        assert!(out.contains("***REDACTED:jwt***"));
    }

    #[test]
    fn api_key_placeholders_and_templates_stay() {
        for text in [
            "HELIUS_API_KEY=your_helius_key_here",
            "HELIUS_API_KEY=your-key-here",
            "API_KEY=<paste-your-key>",
            "API_KEY=xxxxxxxxxxxx",
            "API_KEY=changeme",
            "API_KEY=REPLACE_ME",
            "API_KEY=${HELIUS_API_KEY}",
            "API_KEY=$HELIUS_API_KEY",
            "API_KEY=\"${HELIUS_API_KEY:-}\"",
            "      - run: HELIUS_API_KEY=${{ secrets.HELIUS_API_KEY }} npm test",
            "PRIVATE_KEY=$(cat key.txt)",
        ] {
            assert_eq!(scrub(text), None, "{text}");
        }
        // Inside a JSON string the value ends at the closing quote.
        assert_eq!(
            scrub("\"Env\": [\"HELIUS_API_KEY=abc123def\", \"PATH=/usr/bin\"]").as_deref(),
            Some("\"Env\": [\"HELIUS_API_KEY=***REDACTED:api_key***\", \"PATH=/usr/bin\"]")
        );
        for (text, secret) in [
            (
                "HELIUS_API_KEY=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
                "3f2a9c1e",
            ),
            (
                "export OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwx",
                "abcdefghij",
            ),
            ("PRIVATE_KEY=abc123def456;", "abc123def456"),
            ("API_KEY=hunter2", "hunter2"),
        ] {
            let out = scrub(text).expect(text);
            assert!(!out.contains(secret), "{out}");
        }
    }

    #[test]
    fn api_key_assignment_redacted() {
        let out = scrub("HELIUS_API_KEY=abcdef123456 next").expect("api key should redact");
        assert!(out.contains("***REDACTED:api_key***"));
        assert!(!out.contains("abcdef123456"));
    }

    #[test]
    fn published_test_vectors_stay_in_output() {
        for vector in crate::bip39::TEST_VECTORS {
            for text in [
                vector.to_string(),
                format!("const MNEMONIC = \"{vector}\";"),
                format!("mnemonic: {vector}"),
            ] {
                assert_eq!(scrub(&text), None, "{text}");
            }
        }
        // A real phrase, and a vector with a word changed next to a keyword, are still redacted.
        for text in [
            "session twin stem shop glass chat dune switch upset such noble wave",
            "mnemonic: abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon zoo",
        ] {
            let out = scrub(text).expect(text);
            assert!(out.contains("***REDACTED:seed_phrase***"), "{out}");
        }
    }

    #[test]
    fn seed_phrase_redacted() {
        let text = "mnemonic: legal winner thank year wave sausage worth useful legal winner thank yellow done";
        let out = scrub(text).expect("seed phrase should redact");
        assert!(out.contains("***REDACTED:seed_phrase***"));
    }

    #[test]
    fn clean_text_returns_none() {
        assert_eq!(scrub("just a normal log line with no secrets"), None);
        assert_eq!(scrub("Balance: 5 SOL, network devnet"), None);
    }

    #[test]
    fn env_dump_commands_are_recognised() {
        for command in [
            "env",
            "env -0",
            "sudo env",
            "printenv HOME",
            "env | grep -i key",
            "export -p",
            "declare -px",
            "set",
            "cat .env",
            "cat apps/web/.env.local",
            "grep -r KEY --include='*.env' .",
            "cat < .env",
            "xargs -a .env.local echo",
            "cat ~/.config/solana/cli/config.yml",
            "docker inspect web",
            "docker compose config",
            "kubectl exec pod -- env",
            "kubectl get secret app -o yaml",
            "ssh host 'cat app/.env'",
            "ssh host 'printenv | sort'",
            "ssh host 'sudo docker inspect web'",
            "heroku config:get DATABASE_URL",
            "terraform output -json",
            "aws secretsmanager get-secret-value --secret-id app",
            "bash -c printenv",
            "printenv; node -e 'console.log(process.env)'",
            "",
            "  ",
        ] {
            assert_eq!(printed_by(command, 0), EnvLines::Dump, "{command}");
        }
        for command in [
            "node -e 'console.log(process.env)'",
            "python3 -c 'import os; print(os.environ)'",
            "cat \"unterminated",
            "bash \"$SCRIPT\"",
            "cat ~/.claude/projects/p/s/tool-results/t.txt",
        ] {
            assert_eq!(printed_by(command, 0), EnvLines::Either, "{command}");
        }
        for command in [
            "cat src/env.ts",
            "git diff",
            "sed -n 1,9p src/lib.rs",
            "rg -n 'export const' src",
            "grep -rn SEED programs",
            "anchor build",
            "cargo test --locked",
            "docker logs api",
            "docker run --rm app npm test",
            "kubectl get pods",
            "terraform plan",
            "ssh host 'cat /srv/app/version.json'",
            "aws s3 ls",
        ] {
            assert_eq!(printed_by(command, 0), EnvLines::Output, "{command}");
        }
    }

    /// Every form [`template_read`] knows, with the files it names.
    #[test]
    fn template_reads_are_an_allowlist() {
        for (command, dir, files) in [
            ("cat .env.example", None, vec![".env.example"]),
            ("cat -n .env.example", None, vec![".env.example"]),
            (
                "cat .env.example apps/web/.env.sample",
                None,
                vec![".env.example", "apps/web/.env.sample"],
            ),
            ("cat '.env.template'", None, vec![".env.template"]),
            (
                "cat \"/srv/my app/.env.dist\"",
                None,
                vec!["/srv/my app/.env.dist"],
            ),
            ("cat .env.example 2>/dev/null", None, vec![".env.example"]),
            ("cat .env.example 2>&1 | head", None, vec![".env.example"]),
            ("head .env.example", None, vec![".env.example"]),
            ("head -20 .env.example", None, vec![".env.example"]),
            ("head -n 20 .env.example", None, vec![".env.example"]),
            ("tail -n +3 .env.example", None, vec![".env.example"]),
            ("tail -c200 .env.example", None, vec![".env.example"]),
            ("grep KEY .env.example", None, vec![".env.example"]),
            (
                "grep -in 'KEY\\|TOKEN' .env.example",
                None,
                vec![".env.example"],
            ),
            (
                "grep -E \"^(KEY|TOKEN)=\" .env.example",
                None,
                vec![".env.example"],
            ),
            ("grep -n -A 2 KEY .env.example", None, vec![".env.example"]),
            ("grep -A2 KEY .env.example", None, vec![".env.example"]),
            (
                "grep -e KEY -e TOKEN .env.example",
                None,
                vec![".env.example"],
            ),
            ("egrep -v '^#' .env.example", None, vec![".env.example"]),
            ("fgrep KEY .env.example", None, vec![".env.example"]),
            ("cut -d= -f1 .env.example", None, vec![".env.example"]),
            ("cut -d '=' -f 1,2 .env.example", None, vec![".env.example"]),
            ("cut -c1-40 .env.example", None, vec![".env.example"]),
            ("wc -l .env.example", None, vec![".env.example"]),
            (
                "cd apps/web && cat .env.example",
                Some("apps/web"),
                vec![".env.example"],
            ),
            (
                "cat .env.example | grep -v '^#' | cut -d= -f1 | head -5",
                None,
                vec![".env.example"],
            ),
            ("cat .env.example|wc -l", None, vec![".env.example"]),
        ] {
            let read = TemplateRead {
                dir: dir.map(str::to_string),
                files: files.into_iter().map(str::to_string).collect(),
            };
            assert_eq!(template_read(command), Some(read), "{command}");
        }
    }

    /// Anything else keeps the env-line pass: another file, program, option, operator, redirect,
    /// expansion, glob, escape or line.
    #[test]
    fn other_commands_are_not_template_reads() {
        for command in [
            "",
            "cat",
            "cat -",
            "cat .env",
            "cat .env.example .env",
            "cat .env.example.local",
            "cat .env.example notes.txt",
            "cat -A .env.example",
            "cat -- .env.example",
            "cat < .env.example",
            "cat .env.example > out",
            "cat .env.ex*",
            "cat .env.{example,local}",
            "cat ~/app/.env.example",
            "cat $DIR/.env.example",
            "cat \"$DIR/.env.example\"",
            "cat $(echo .env.example)",
            "cat `echo .env.example`",
            "cat .env\\.example",
            "cat .env.'example'",
            "cat .env.example; env",
            "cat .env.example && env",
            "cat .env.example || grep -r KEY",
            "cat .env.example & grep -r KEY",
            "cat .env.example\nprintenv",
            "cat .env.example |& cat",
            "cat .env.example | cat .env",
            "cat .env.example | grep KEY .env",
            "cat .env.example | xargs cat",
            "echo .env | xargs cat .env.example",
            "sudo cat .env.example",
            "env cat .env.example",
            "LESSOPEN=x cat .env.example",
            "cd apps && cd web && cat .env.example",
            "cd - && cat .env.example",
            "cd apps/web; cat .env.example",
            "printenv && cat .env.example",
            "tail -f .env.example",
            "head -n .env .env.example",
            "head -+5 .env.example",
            "head -n -5 .env.example",
            "sed -n 1,5p .env.example",
            "awk 1 .env.example",
            "rg KEY .env.example",
            "grep .env.example",
            "grep -h -e. ../other-api/.env .env.example",
            "grep -e KEY ../other-api/.env .env.example",
            "grep ../other-api/.env -e KEY .env.example",
            "grep -f.env .env.example",
            "grep -f .env .env.example",
            "grep --regexp=. ../other-api/.env .env.example",
            "grep -r KEY .env.example",
            "grep -nr KEY .env.example",
            "grep -R KEY .env.example",
            "grep -A .env .env.example",
            "grep -rh -e PASS -e SECRET < .env.example",
            "grep KEY",
            "cut -d= -f1 .env",
            "cut --output-delimiter=x -f1 .env.example",
            "wc --files0-from=.env .env.example",
            "bash -c 'cat .env.example'",
            "cat \"unterminated .env.example",
        ] {
            assert_eq!(template_read(command), None, "{command}");
        }
    }

    #[test]
    fn shell_words_respect_quotes() {
        assert_eq!(
            shell_words("rg -n 'export const' src"),
            ["rg", "-n", "export const", "src"]
        );
        assert_eq!(shell_words("sudo env|grep K"), ["sudo", "env", "grep", "K"]);
        assert_eq!(
            shell_words(r#"echo "a \"b\"" c\ d"#),
            ["echo", "a \"b\"", "c d"]
        );
    }

    /// `key` is what any table calls its first column; a keypair under it is told by its bytes.
    #[test]
    fn a_signature_under_a_bare_key_stays() {
        let signature =
            "2VncNhemH5VU7hMvqZh1byrAxMgjQnES2L2cVhTbpgVeLWBcvodBgbq86njAsqn7oKwXzepTPYmsb8cMkTdupY3S";
        for head in ["key: ", "{\"key\":\"", "keys: "] {
            assert!(!is_keypair_or_named_key(signature, head), "{head}");
        }
        for head in ["secret_key: ", "{\"privateKey\":\"", "KEYPAIR="] {
            assert!(is_keypair_or_named_key(signature, head), "{head}");
        }
    }

    #[test]
    fn saved_tool_output_paths() {
        assert!(is_saved_output_rest("p/s/tool-results/t.txt/", false));
        assert!(!is_saved_output_rest("p/s/tool-results/", false));
        // A transcript, a subagent's too, keeps the output of every call.
        assert!(is_saved_output_rest("p/s.jsonl/", false));
        assert!(is_saved_output_rest("p/s/subagents/a.jsonl/", false));
        assert!(!is_saved_output_rest("p/s/subagents/a.meta.json/", false));
        assert!(!is_saved_output_rest("p/memory/MEMORY.md/", false));
        for dir in ["", "p/", "p/s/", "p/s/tool-results/", "p/s/subagents/"] {
            assert!(is_saved_output_rest(dir, true), "{dir}");
        }
        assert!(!is_saved_output_rest("p/memory/", true));
    }

    /// Text that was scrubbed before keeps its markers as they are.
    #[test]
    fn a_marker_is_not_scrubbed_again() {
        for text in [
            "HELIUS_API_KEY=***REDACTED:env***\n",
            "HELIUS_API_KEY=«redacted:HELIUS_API_KEY»\n",
            "password: ***REDACTED:env***\n\"token\": \"«redacted:TOKEN»\"\n",
            "API_KEYS=«redacted:A»,«redacted:B»\n",
            // Two markers that share their asterisks.
            "KEY-x: ***REDACTED:a***REDACTED:env******REDACTED: «redacted:}\n",
        ] {
            let value = Value::String(text.to_string());
            for mode in [
                EnvLines::Off,
                EnvLines::Dump,
                EnvLines::Either,
                EnvLines::Output,
            ] {
                assert_eq!(scrub_value(&value, &[], mode), None, "{mode:?} {text}");
            }
        }
    }

    #[test]
    fn markers_are_told_from_mentions() {
        let text =
            "a ***REDACTED:key_array*** b «redacted:API_KEY» c «redacted:…» d «redacted:{}» \
                    e ***REDACTED:…*** f «redacted:» g ***REDACTED:{kind}***";
        let found: Vec<&str> = markers(text).into_iter().map(|r| &text[r]).collect();
        assert_eq!(found, ["***REDACTED:key_array***", "«redacted:API_KEY»"]);
        assert!(markers(&format!("«redacted:{}»", "A".repeat(129))).is_empty());
        assert_eq!(markers(&format!("«redacted:{}»", "A".repeat(128))).len(), 1);
    }

    #[test]
    fn json_secret_key_field_redacted() {
        let key = "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let text = format!(r#"{{"secretKey":"{key}","pubkey":"abc"}}"#);
        let out = scrub(&text).expect("secretKey field should redact");
        assert!(out.contains("***REDACTED:secret_key***"));
        assert!(!out.contains(key));
    }

    #[test]
    fn json_secret_fields_need_key_material() {
        let seed = bs58::encode(
            (0..32u8)
                .map(|i| i.wrapping_mul(29).wrapping_add(5))
                .collect::<Vec<u8>>(),
        )
        .into_string();
        let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        for value in [
            seed.clone(),
            format!("0x{hex}"),
            "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=".to_string(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        ] {
            let text = format!(r#"{{"secret_key": "{value}"}}"#);
            let out = scrub(&text).expect(&text);
            assert!(!out.contains(&value), "{out}");
        }
        for text in [
            r#"{"secretKey": ""}"#,
            r#"{"privateKey": "~/.config/solana/id.json"}"#,
            r#"{"private_key": "./keys/deployer-keypair.json"}"#,
            r#"{"private_key": "/home/u/.config/solana/id.json"}"#,
            r#"{"secret_key": "<your secret key>"}"#,
            r#"{"secretKey": "changeme"}"#,
            r#"{"secretKey": "verysecretvalue123"}"#,
        ] {
            assert_eq!(scrub(text), None, "{text}");
        }
    }

    /// Texts built at random from the pieces the newer detectors read (password options, SQL,
    /// Node buffers, seed-phrase layouts, `terraform output` and its config) and multi-byte
    /// characters pass every pass without a panic.
    #[test]
    fn mixed_texts_never_panic() {
        const PIECES: &[&str] = &[
            "--password ",
            "--db-pass\t",
            "-p",
            "mysql ",
            "mariadb-dump",
            " | ",
            ";",
            "PASSWORD '",
            "password(\"",
            "IDENTIFIED WITH x BY ",
            "SET PASSWORD = ",
            "''",
            "<Buffer ",
            "0a ",
            "ff",
            " ... 14 more bytes>",
            ">",
            "| 1 | ",
            "session",
            "twin",
            "-",
            "7. ",
            "output \"a\" {",
            "sensitive = true",
            "<<-EOT\n",
            "EOT",
            "\"${",
            "}",
            "#",
            "/*",
            "\n",
            " ",
            "\u{e9}",
            "\u{20ac}",
            "\u{1F600}",
            "hunter2!",
            "[",
            "]",
            "0x0c",
            "12",
            "u8",
            "_u8",
            ", ",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 40) as usize;
            let text: String = (0..len)
                .map(|_| PIECES[(next() % PIECES.len() as u64) as usize])
                .collect();
            let _ = scrub(&text);
            for source in [None, Some(Source::Output), Some(Source::Environment)] {
                let _ = env_line_pass(&text, source);
            }
            let response = json!({ "stdout": text });
            let _ = terraform::blank_output("terraform output -json", &response, Path::new("."));
            let _ =
                terraform::blank_output("terraform output db_password", &response, Path::new("."));
        }
    }

    #[test]
    fn arrays_in_other_spellings_are_read() {
        let parse = |text: &str| spelled_array_at(text.as_bytes(), 0);
        let sixty_four = |spell: &dyn Fn(usize) -> String, sep: &str| {
            let items: Vec<String> = (0..64).map(spell).collect();
            format!("[{}]", items.join(sep))
        };
        for text in [
            sixty_four(&|i| format!("0x{i:02x}"), ", "),
            sixty_four(&|i| format!("0X{i:X}"), ","),
            sixty_four(&|i| format!("{i}u8"), ", "),
            sixty_four(&|i| format!("0x{i:02x}_u8"), ",\n    "),
            sixty_four(&|i| i.to_string(), " "),
            sixty_four(&|i| i.to_string(), "\n "),
            format!(
                "{},]",
                sixty_four(&|i| format!("{i}u8"), ", ").trim_end_matches(']')
            ),
        ] {
            let parsed = parse(&text);
            assert_eq!(
                parsed.as_ref().map(|(end, _)| *end),
                Some(text.len()),
                "{text}"
            );
            let values = parsed.map(|(_, v)| v).unwrap_or_default();
            assert_eq!(values, (0..64u8).collect::<Vec<u8>>(), "{text}");
        }
        for text in [
            sixty_four(&|i| i.to_string(), "  ,  ,"),
            sixty_four(&|i| format!("{}", i + 200), " "),
            sixty_four(&|i| format!("0x1{i:02x}"), " "),
            sixty_four(&|i| format!("{i}u16"), ", "),
            sixty_four(&|i| format!("-{i}"), ", "),
            format!("[{}]", vec!["1"; 63].join(" ")),
            format!("[{}]", vec!["1"; 65].join(" ")),
            "[0x]".to_string(),
            "[1 2".to_string(),
            "[\u{e9}]".to_string(),
        ] {
            assert_eq!(parse(&text), None, "{text}");
        }
    }

    #[test]
    fn node_buffers_are_read_as_node_prints_them() {
        let at = NODE_BUFFER.len();
        let parse = |text: &str| node_buffer_at(text, at).map(|(end, v, len)| (end, v.len(), len));
        assert_eq!(parse("<Buffer 0a ff>"), Some((14, 2, 2)));
        assert_eq!(parse("<Buffer 0a FF>x"), Some((14, 2, 2)));
        let fifty = vec!["07"; 50].join(" ");
        let more = format!("<Buffer {fifty} ... 14 more bytes>");
        assert_eq!(parse(&more), Some((more.len(), 50, 64)));
        let one = format!("<Buffer {fifty} ... 1 more byte>");
        assert_eq!(parse(&one), Some((one.len(), 50, 51)));
        let sixty_five = vec!["07"; 65].join(" ");
        for text in [
            "<Buffer >",
            "<Buffer 0a",
            "<Buffer 0a  ff>",
            "<Buffer 0g>",
            "<Buffer 0\u{e9}>",
            "<Buffer 0a ... more bytes>",
            "<Buffer 0a ... 14 more things>",
            &format!("<Buffer {sixty_five}>"),
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }
}

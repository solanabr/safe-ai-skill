//! Git and gh guard: the ai-kit egress-guard git/gh gates and their static deny rules, ported.
//!
//! Tier matrix (ai-kit `egress-guard.sh`, `egress-guard.awk`, `firewall.sh` `DENY_*`). `Off`
//! acts as `Relaxed` (its asks and denies hold). Headless, the E14 ask is routine and the others
//! are denied ([`crate::headless`]).
//!
//! | Item | What | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | E5 | force push (`--force*`, `-f` clusters, `+refspec`, not `--dry-run`), `gh pr merge` | – | ask | deny |
//! | E6 | `rebase` (not `--abort/--continue/…`), `filter-branch/-repo`, `commit --amend`, `stash drop/clear`, `branch/tag -d`, `branch -D/-f` | – | – | ask |
//! | E8 | `reflog expire/delete/drop`, `prune`, `push --mirror` | deny | deny | deny |
//! | E8 | `gc --prune*` | ask | deny | deny |
//! | E8 | a discard over the whole tree: `clean` (not `-n`/`--dry-run`, `-X` or one limited to build-output dirs; `-X` when it removes an env file or key, [`loses_keys`]), `restore` or `checkout --` of `.` or of a path not below the root, `checkout -f`, `switch -f`/`--discard-changes`, `reset --ha*`/`--merge`/`--keep` | ask; on a line the agent typed, no opinion when it loses nothing ([`losing_nothing`]); in CI no opinion | deny | deny |
//! | E8 | `restore <paths>`, `checkout [<rev>] -- <paths>`, every path below the root; without `--` too, where git reads the words as paths ([`plain_paths`], [`checkouts_of_paths`]) | – | deny | deny |
//! | E10 | `git --config-env`, `git --exec-path=<dir>`, `GIT_CONFIG_COUNT/KEY_n/VALUE_n`, `GIT_CONFIG_PARAMETERS`, `GIT_EXEC_PATH` | deny | deny | deny |
//! | E11 | `GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_PROXY_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS` | – | – | ask |
//! | E12 | `--receive-pack`/`--exec` on push, `--upload-pack` on pull/fetch/clone/ls-remote (+ `clone -u`, `archive --exec`) | deny | deny | deny |
//! | E13 | `gh secret set`, `gh variable set` | ask | deny | deny |
//! | E13 | `gh api` writes to secrets/variables | deny | deny | deny |
//! | E14 | `gh api` writes to workflow dispatches, deployments, environments | ask | deny | deny |
//! | E15 | `gh api` (any other), unless it plainly only reads | – | deny | deny |
//! | E15 | `gh api` that plainly only reads: `GET`, or a GraphQL query spelled out, from the usual host | – | – | deny |
//! | E15 | `gh repo delete`, `gh issue delete`, `gh alias`, `gh api -X DELETE repos/O/R` | deny | deny | deny |
//! | E7 | `git config` / `git -c` / `git clone -c` keys that name a program git runs (`core.hooksPath`, `core.sshCommand`, a `!` alias, …), a template directory (`init.templateDir`, `--template`, `GIT_TEMPLATE_DIR`), `config --edit`, a `--rename-section` onto their sections ([`decide_git_config_risk`]) | deny | deny | deny |
//! | E7 | `git config` / `git -c` of an `alias.*` that names a git command, or a `credential.helper` that names an installed helper | ask | deny | deny |
//! | E7 | a `git -c` the line does not spell out: a brace expansion holding an expansion (the shell reader expands one of plain parts, nested too), `"$@"`, a variable or substitution whose value the line does not give where the subcommand stands or that spells `-c` as an option's value, a `-c` key that is such an expansion (a value the line gives is judged as spelled out, by the rows above) | – | ask | deny |
//!
//! Positions are read from [`shell::parse`], so a commit message or an issue body naming any of
//! these is data. Strings git itself runs as shell code (`git submodule foreach CMD`, `git
//! rebase --exec CMD`) are judged as commands too, and exposed by [`inner_commands`] so other
//! Bash gates can judge them. Unlike the kit, every spelling is decided the same way: a git-level
//! option in front of a subcommand, a wrapper or a quoted word is not a different command.
//!
//! Known misses: a subcommand or endpoint held in a variable (`G=git; $G clean`, `gh api
//! "$EP"`), text the shell assembles at run time, git run from a script file, and environment
//! assignments inside a here-document or a double-quoted substitution.

use std::path::Path;

use crate::context::shell::{self, base_name, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::keyfiles::clean::{loses_keys, Clean};
use crate::gates::keyfiles::discard::{checkouts_of_paths, losing_nothing};
use crate::gates::shellcmd;
use crate::headless::{self, Unattended};
use crate::policy::tier::{Tier, TierContext};
use crate::policy::Policy;

/// Deepest nesting of code strings (`foreach`, `--exec`, `sh -c`) followed.
const MAX_DEPTH: usize = 4;

/// Shells whose `-c` code the environment scan reads.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "yash"];

/// What a scan found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Finding {
    Deny(String),
    Ask(String),
    /// An ask a headless session lets through at Off and Relaxed (crate::headless).
    Routine(String),
    /// An ask about uncommitted work over the whole tree: [`Finding::Routine`] in CI, where the checkout
    /// holds nobody's.
    Discard(String),
}

/// Which checks a scan runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Every gate in this module, the config-key gate included.
    All,
    /// Only [`decide_git_config_risk`]'s.
    ConfigOnly,
}

/// Decide a Bash `command` against the git and gh gates (see the module docs). `None` when no
/// gate has an opinion.
pub fn decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    decide_in(command, cwd, policy, tier, false)
}

/// [`decide`] for a command line the agent typed, which runs in `cwd`: at Off and Relaxed, outside
/// CI, a discard over the whole tree that loses nothing has no opinion ([`losing_nothing`]).
pub fn decide_line(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    decide_in(command, cwd, policy, tier, true)
}

fn decide_in(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    tier: Tier,
    line: bool,
) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let mut out = Vec::new();
    if let Some(what) = loses_keys(command, cwd) {
        discard(Reach::Tree, &what, effective(tier), &mut out);
    }
    // `git checkout <word>` where the word names a file and no branch: below Medium a discard of
    // named paths has no opinion, so the repository is only read from Medium up.
    let checkout = || shell::either_spelling(command, |t| t.contains("checkout"));
    if tier >= Tier::Medium && checkout() {
        for _ in checkouts_of_paths(command, cwd) {
            discard(Reach::Paths, CHECKOUT_DISCARDS, tier, &mut out);
        }
    }
    scan(command, effective(tier), Mode::All, &mut out);
    if line && tier < Tier::Medium && !policy.runtime.ci {
        spare_lossless(command, cwd, &mut out);
    }
    let dispatches = out.iter().any(|f| matches!(f, Finding::Routine(_)));
    let runtime = TierContext {
        tier,
        strict: policy.runtime.strict || (dispatches && may_dispatch_more(command)),
        ..policy.runtime
    };
    verdict(out, &runtime)
}

/// E7 alignment: a `git config` write (or a one-shot `git -c key=value`, or a `git clone -c
/// key=value`, which writes the new clone's config) of a key that makes git run something. A key
/// whose value names a program is denied at every tier: the tamper gate's set (`core.hooksPath`,
/// `core.sshCommand`, an `alias.*` starting with `!`, fsmonitor, gpg programs, filter and merge
/// drivers, include paths, …), the program keys of the kit's `GITEXEC` set (`core.pager`,
/// `core.editor`, `sequence.editor`, `diff.external`), the viewer and browser commands `git help`
/// runs (`man.viewer`, `man.<tool>.cmd|path`, `web.browser`, `browser.<tool>.cmd|path`), a
/// template directory (`init.templateDir`, `git clone` or `git init --template`), whose hooks git
/// installs in the new repository, and `git config --edit` or a `--rename-section` onto a
/// `GITEXEC` section, whose values the command line does not show. The rest of `GITEXEC`, an
/// `alias.*` that names a git command and a `credential.helper` that names an installed helper, is
/// denied from Medium up and asked at Relaxed and Off. A one-shot `-c core.hooksPath=/dev/null`, a
/// `core.fsmonitor` git reads as a boolean and an empty template directory name no program and
/// pass.
pub fn decide_git_config_risk(command: &str, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let mut out = Vec::new();
    scan(command, effective(tier), Mode::ConfigOnly, &mut out);
    verdict(
        out,
        &TierContext {
            tier,
            ..TierContext::default()
        },
    )
}

/// H6: the code strings git runs as shell commands — `git submodule foreach CMD ARG…` (CMD and
/// its arguments) and each `git rebase --exec CODE` / `-x CODE` — in source order. Feed each back
/// through the Bash gates as a command of its own, in a folder the hook does not know. The parser reads
/// them too ([`shell_lines`]), with what is nested in them, so that is not listed.
pub fn inner_commands(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    if command.len() <= MAX_PARSE_BYTES && shell::either_spelling(command, may_concern) {
        // What a code string runs stands before its `git` in the parse.
        let commands = shell::parse(command).commands;
        let mut nested: Vec<String> = Vec::new();
        for code in commands.iter().rev().flat_map(code_strings) {
            match nested.iter().position(|inner| *inner == code) {
                Some(at) => {
                    nested.swap_remove(at);
                }
                None => {
                    let inside = shell::parse(&code).commands;
                    nested.extend(inside.iter().flat_map(code_strings));
                    if !out.contains(&code) {
                        out.push(code);
                    }
                }
            }
        }
        out.reverse();
    }
    out
}

/// The code strings of `submodule foreach` and `rebase --exec` that `cmd` gives git, the last first.
fn code_strings(cmd: &SimpleCommand) -> Vec<String> {
    let code = code_git_runs(&cmd.words);
    let code = code.filter(|(sub, _)| matches!(*sub, "submodule" | "rebase"));
    let code = code
        .into_iter()
        .flat_map(|(_, code)| code.into_iter().rev());
    code.map(|code| code.text).collect()
}

/// `Off` keeps every ask and deny of `Relaxed`.
fn effective(tier: Tier) -> Tier {
    tier.max(Tier::Relaxed)
}

/// The strongest finding: the first deny, else the first ask, else the first routine ask as
/// `runtime`'s headless rule leaves it.
fn verdict(out: Vec<Finding>, runtime: &TierContext) -> Option<Verdict> {
    let (mut ask, mut routine) = (None, None);
    for f in out {
        match f {
            Finding::Deny(r) => return Some(Verdict::Deny(r)),
            Finding::Ask(r) => {
                ask.get_or_insert(r);
            }
            Finding::Discard(r) if !runtime.ci => {
                ask.get_or_insert(r);
            }
            Finding::Routine(r) | Finding::Discard(r) => {
                routine.get_or_insert(r);
            }
        }
    }
    if let Some(r) = ask {
        return Some(Verdict::Ask(r));
    }
    match headless::verdict(runtime, Unattended::Routine, routine?) {
        Verdict::NoOpinion => None,
        v => Some(v),
    }
}

/// The byte prefilter: `git` in any case (which also covers every `GIT_*` name), a `gh` word,
/// a backslash (`g\it`) or ANSI-C quoting. Allocation-free.
pub fn may_concern(command: &str) -> bool {
    let b = command.as_bytes();
    if b.windows(2).any(|w| w == b"$'") || b.contains(&b'\\') {
        return true;
    }
    let lower = |i: usize| b.get(i).map(u8::to_ascii_lowercase);
    for i in 0..b.len() {
        match lower(i) {
            Some(b'g') => {}
            _ => continue,
        }
        if lower(i + 1) == Some(b'i') && lower(i + 2) == Some(b't') {
            return true;
        }
        // `gh` as a word: `gh api`, `/usr/bin/gh pr`, `"gh" secret`.
        if lower(i + 1) == Some(b'h') {
            let before = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            let after = b
                .get(i + 2)
                .is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'-');
            if before && after {
                return true;
            }
        }
    }
    false
}

/// Scan `text` (the command, or a code string inside it) into `out`.
fn scan(text: &str, tier: Tier, mode: Mode, out: &mut Vec<Finding>) {
    if mode == Mode::All {
        env_scan(text, tier, 0, out);
    }
    let parsed = shell::parse(text);
    // git or gh behind a prefix program the parser does not strip (`arch -x86_64 git …`,
    // `taskset 0x1 git …`), read from the parsed words and from the raw statements, since a
    // wrapper option the parser misreads can swallow the program word itself.
    let mut peeled: Vec<SimpleCommand> = Vec::new();
    for cmd in &parsed.commands {
        if !is_git(&cmd.program()) {
            peeled.extend(peel(&cmd.words));
        }
    }
    let (stmts, _) = env_statements(text);
    for st in &stmts {
        let words: Vec<Word> = st
            .iter()
            .skip_while(|w| w.assignment().is_some())
            .map(|w| Word {
                text: w.text.clone(),
                quoted: w.quoted_at.is_some(),
                ..Word::default()
            })
            .collect();
        if words
            .first()
            .is_some_and(|w| shellcmd::is_runner(&base_name(&w.text)))
        {
            peeled.extend(peel(&words));
        }
    }
    let mut given = shell::lists(&parsed);
    // An `IFS` the line sets to a value it does not spell out may split a value at any character.
    if text.contains("IFS") && !given.iter().any(|(name, _)| name == "IFS") {
        given.push(("IFS".to_string(), vec![ANY_FIELD_END.to_string()]));
    }
    // A function's parameters (`g() { git -C x "$@"; }`) are the arguments of its calls on the line:
    // the git command is judged once per call, with them in place.
    let defined: Vec<&str> = parsed.functions.iter().map(|f| f.name()).collect();
    let calls: Vec<&[Word]> = parsed
        .commands
        .iter()
        .filter(|c| {
            c.words
                .first()
                .is_some_and(|w| defined.contains(&w.text.as_str()))
        })
        .map(|c| c.words.get(1..).unwrap_or_default())
        .collect();
    let in_functions = !defined.is_empty();
    let mut expanded: Vec<SimpleCommand> = Vec::new();
    let found = parsed
        .commands
        .iter()
        .enumerate()
        .map(|(at, c)| (Some(at), c));
    for (at, cmd) in found.chain(peeled.iter().map(|c| (None, c))) {
        if in_functions && cmd.program() == "git" && cmd.words.iter().any(is_parameter) {
            // A `shift` before it in its function's body takes arguments off, perhaps not each
            // one run: every count up to it is judged.
            let shifted = at.and_then(|at| {
                let mut functions = parsed.functions.iter();
                functions.find_map(|f| f.shifted_before(at))
            });
            for args in &calls {
                let most = match shifted {
                    Some(Some(n)) => n,
                    Some(None) => args.len(),
                    None => 0,
                };
                for off in 0..=most.min(args.len()).min(MAX_SHIFTS) {
                    expanded.push(SimpleCommand {
                        words: with_arguments(&cmd.words, &args[off..]),
                        ..cmd.clone()
                    });
                }
            }
        }
        judge(cmd, &given, in_functions, tier, mode, out);
    }
    for cmd in &expanded {
        judge(cmd, &given, false, tier, mode, out);
    }
}

/// The most arguments a function's `shift`s are taken to remove when its git command is judged with
/// each call's arguments.
const MAX_SHIFTS: usize = 16;

/// What splits a value into words where the line sets `IFS` to a value it does not spell out: any
/// character that is not a letter, a digit or `-`.
const ANY_FIELD_END: &str = "\u{0}any";

/// Whether `word` is a positional parameter: `"$@"`, `$*`, `$1`, `${2}`.
fn is_parameter(word: &Word) -> bool {
    let name = word.text.strip_prefix('$').unwrap_or_default();
    let name = name
        .strip_prefix('{')
        .and_then(|n| n.strip_suffix('}'))
        .unwrap_or(name);
    word.dynamic
        && (matches!(name, "@" | "*")
            || (!name.is_empty() && name.len() <= 2 && name.chars().all(|c| c.is_ascii_digit())))
}

/// `words` with each positional parameter replaced by the call's `args`: all of them for `$@` and
/// `$*`, the one it numbers for `$1` (none past the last).
fn with_arguments(words: &[Word], args: &[Word]) -> Vec<Word> {
    let mut out = Vec::new();
    for word in words {
        if !is_parameter(word) {
            out.push(word.clone());
            continue;
        }
        let name = word.text.trim_start_matches('$').trim_matches(['{', '}']);
        match name.parse::<usize>() {
            Ok(n) => out.extend(n.checked_sub(1).and_then(|i| args.get(i)).cloned()),
            Err(_) => out.extend(args.iter().cloned()),
        }
    }
    out
}

fn is_git(program: &str) -> bool {
    matches!(program, "git" | "gh")
}

/// The git or gh command a chain of runners runs ([`shellcmd::peel`]).
fn peel(words: &[Word]) -> Option<SimpleCommand> {
    let at = shellcmd::peel(words, is_git)?;
    Some(SimpleCommand {
        words: words[at..].to_vec(),
        indirect: true,
        writes_file: false,
        canonical: false,
    })
}

/// Judge one simple command whose program may be git or gh; `given` are the values the line gives
/// its variables ([`shell::lists`]), and `called` says its positional parameters are the arguments
/// of the line's calls of its functions, which are judged with them in place.
fn judge(
    cmd: &SimpleCommand,
    given: &[(String, Vec<String>)],
    called: bool,
    tier: Tier,
    mode: Mode,
    out: &mut Vec<Finding>,
) {
    match cmd.program().as_str() {
        "git" => {
            // An expansion whose every value the line gives (`v=…; git -c "$v" …`) is read as those
            // values: each command the line can make is judged as if it were spelled out.
            if let Some(variants) = with_given_values(&cmd.words, given) {
                for words in variants {
                    let spelled = SimpleCommand {
                        words,
                        ..cmd.clone()
                    };
                    judge(&spelled, given, called, tier, mode, out);
                }
                return;
            }
            if let Some(why) = hidden_dash_c(&cmd.words, given, called) {
                out.extend(hidden_dash_c_finding(&why, tier));
            }
            let Some(walk) = git_walk(&cmd.words) else {
                return;
            };
            if mode == Mode::All {
                git_findings(&walk, tier, out);
            }
            if let Some((runs, why)) = config_risk(&walk) {
                out.push(match runs {
                    Runs::Program if sets_husky_hooks(&walk) => deny_every_tier(
                        &why,
                        "to set up husky, the user runs `npx husky` once themselves",
                    ),
                    Runs::Program => {
                        deny_every_tier(&why, "ask the user to set the key themselves")
                    }
                    Runs::Helper => ask_below_medium(
                        "git guard",
                        &why,
                        "confirm the key and what it runs before approving",
                        tier,
                    ),
                });
            }
        }
        "gh" if mode == Mode::All => gh_findings(cmd, tier, out),
        _ => {}
    }
}

// ---- git ---------------------------------------------------------------------------------

/// A git invocation after its git-level options.
struct GitWalk<'a> {
    /// The subcommand, if one runs.
    sub: Option<&'a str>,
    /// The words after the subcommand.
    rest: &'a [Word],
    /// `--config-env` among the git-level options.
    config_env: bool,
    /// The `--exec-path=<dir>` option, if given.
    exec_path: Option<&'a str>,
    /// `-c key=value` values among the git-level options.
    dash_c: Vec<&'a str>,
}

/// A git-level option that takes the next word (`lib-tokenize.awk` `kit_git_optarg`).
pub(crate) fn git_optarg(o: &str) -> bool {
    matches!(
        o,
        "-C" | "-c"
            | "--git-dir"
            | "--work-tree"
            | "--namespace"
            | "--attr-source"
            | "--super-prefix"
            | "--config-env"
            | "--shallow-file"
    )
}

/// The most commands [`with_given_values`] makes of one.
const MAX_VARIANTS: usize = 64;

/// The commands `words` make when each expansion whose every value the line gives (`given`) is
/// read as those values ([`given_fields`]); `None` when there is none. An expansion the line does
/// not give, or expands in a way not followed exactly, stays as it is.
fn with_given_values(words: &[Word], given: &[(String, Vec<String>)]) -> Option<Vec<Vec<Word>>> {
    let mut variants: Vec<Vec<Word>> = vec![Vec::new()];
    let mut resolved = false;
    for word in words {
        let alternatives = match given_fields(word, given) {
            Some(alternatives) => {
                resolved = true;
                alternatives
            }
            None => vec![vec![word.clone()]],
        };
        if variants.len().saturating_mul(alternatives.len()) > MAX_VARIANTS {
            return None;
        }
        variants = variants
            .iter()
            .flat_map(|start| {
                alternatives.iter().map(move |fields| {
                    let mut next = start.clone();
                    next.extend(fields.iter().cloned());
                    next
                })
            })
            .collect();
    }
    resolved.then_some(variants)
}

/// The words `word` becomes for each value the line gives the variables in it, split where the shell
/// splits it: at blanks, at what the line sets `IFS` to, and in zsh's `$=v` and `${=v}`. `None` for a
/// word with no expansion, a positional parameter, a value the line does not give, an `IFS` it does
/// not spell out, or an expansion other than `$NAME` and `${NAME}`.
fn given_fields(word: &Word, given: &[(String, Vec<String>)]) -> Option<Vec<Vec<Word>>> {
    if let Some(words) = brace_words(word) {
        return Some(vec![words]);
    }
    let zsh = zsh_split(&word.text);
    if (!word.dynamic && zsh.is_none()) || is_parameter(word) {
        return None;
    }
    let (text, splits) = match &zsh {
        Some(text) => (text.as_str(), true),
        None => (word.text.as_str(), word.splits),
    };
    let lookup = |name: &str| {
        given
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let ifs = match lookup("IFS").as_deref() {
        None => " \t\n".to_string(),
        Some([one]) if one != ANY_FIELD_END => one.clone(),
        Some(_) => return None,
    };
    let values = shell::expand_names(text, &lookup)?;
    let literal = |text: &str| Word {
        text: text.to_string(),
        quoted: true,
        ..Word::default()
    };
    let fields = |value: &String| match splits {
        true => value
            .split(|c: char| ifs.contains(c))
            .filter(|field| !field.is_empty())
            .map(literal)
            .collect(),
        false => vec![literal(value)],
    };
    Some(values.iter().map(fields).collect())
}

/// The words bash makes of `word` by brace expansion (`{-c,k=v}`, `x{,y}`), when it is plain text
/// with one brace group of comma-separated parts: no other group, nested or beside it, no `..`
/// sequence, no quotes, glob or expansion. Null words go, as in bash; at most [`MAX_VARIANTS`].
fn brace_words(word: &Word) -> Option<Vec<Word>> {
    let text = word.text.as_str();
    if word.dynamic || word.quoted || !word.splits || text.contains(['*', '?', '[', '\\', '$', '`'])
    {
        return None;
    }
    let open = text.find('{')?;
    let close = open + text[open..].find('}')?;
    let (prefix, inner, suffix) = (&text[..open], &text[open + 1..close], &text[close + 1..]);
    let others = |t: &str| t.contains(['{', '}']);
    if others(prefix)
        || others(inner)
        || others(suffix)
        || !inner.contains(',')
        || inner.contains("..")
    {
        return None;
    }
    let parts: Vec<&str> = inner.split(',').collect();
    if parts.len() > MAX_VARIANTS {
        return None;
    }
    let words = parts
        .iter()
        .map(|part| format!("{prefix}{part}{suffix}"))
        .filter(|made| !made.is_empty())
        .map(|text| Word {
            text,
            quoted: true,
            ..Word::default()
        })
        .collect();
    Some(words)
}

/// The words the shell may make of `word`, as far as the line spells them out: its brace
/// alternatives, the values the line gives the variables in it (`given`), split where the shell
/// splits them (blanks, and what the line sets `IFS` to), or the words an `echo` or `printf` in a
/// substitution prints when they are all the line's own text (`$(echo log)`). zsh's `$=v` and
/// `${=v}` split `v` as an unquoted `$v` does in sh. A variable the line gives that is expanded in a
/// way not followed here (`${v//:/ }`, `${(s.:.)v}`) may split at any character that is not a
/// letter, a digit or `-`. `None` when an expansion's value is not on the line.
fn spelled_as(word: &Word, given: &[(String, Vec<String>)]) -> Option<Vec<String>> {
    let zsh = zsh_split(&word.text);
    let (text, dynamic, splits) = match &zsh {
        Some(text) => (text.as_str(), true, true),
        None => (word.text.as_str(), word.dynamic, word.splits),
    };
    if !dynamic {
        return Some(match splits {
            true => crate::gates::creddump::expand_braces(text),
            false => vec![text.to_string()],
        });
    }
    let lookup = |name: &str| {
        given
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let ifs: String = lookup("IFS").unwrap_or_default().concat();
    let fields = |values: Vec<String>| match splits {
        true => values.iter().flat_map(|v| split_fields(v, &ifs)).collect(),
        false => values,
    };
    if let Some(values) = shell::expand_names(text, &lookup) {
        return Some(fields(values));
    }
    if let Some(printed) = printed_words(text) {
        return Some(match splits {
            true => printed,
            false => vec![printed.join(" ")],
        });
    }
    let names = expanded_names(text)?;
    let values: Vec<String> = names
        .iter()
        .map(|name| lookup(name))
        .collect::<Option<Vec<_>>>()?
        .concat();
    Some(match splits {
        true => values
            .iter()
            .flat_map(|v| split_fields(v, ANY_FIELD_END))
            .collect(),
        false => values,
    })
}

/// `value` split into the words an unquoted expansion makes of it: at blanks and at each character
/// of `ifs` ([`ANY_FIELD_END`]: at any that is not a letter, a digit or `-`).
fn split_fields(value: &str, ifs: &str) -> Vec<String> {
    let ends = |c: char| match ifs == ANY_FIELD_END {
        true => !c.is_alphanumeric() && c != '-',
        false => c.is_whitespace() || ifs.contains(c),
    };
    value
        .split(ends)
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

/// zsh's `$=v` and `${=v…}` as sh spells them (`$v`, `${v…}`); `None` when `text` has neither.
fn zsh_split(text: &str) -> Option<String> {
    let starts_name = |rest: &str| rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    let mut out = String::with_capacity(text.len());
    let mut found = false;
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        if let Some(name) = after.strip_prefix('=').filter(|n| starts_name(n)) {
            out.push('$');
            rest = name;
            found = true;
        } else if let Some(inner) = after.strip_prefix("{=").filter(|n| starts_name(n)) {
            out.push_str("${");
            rest = inner;
            found = true;
        } else {
            out.push('$');
            rest = after;
        }
    }
    out.push_str(rest);
    found.then_some(out)
}

/// The words of an `echo`, `print` or `printf` that a substitution making up all of `text` runs,
/// when each is plain text of the line (`$(echo log)`, `` `printf status` ``): what it prints.
fn printed_words(text: &str) -> Option<Vec<String>> {
    let inner = text
        .strip_prefix("$(")
        .and_then(|t| t.strip_suffix(')'))
        .or_else(|| text.strip_prefix('`').and_then(|t| t.strip_suffix('`')))?;
    let mut words = inner.split_whitespace();
    let program = words.next()?;
    let plain = |w: &str| {
        !w.is_empty()
            && w.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '/' | '_' | ':' | '=')
            })
    };
    let words: Vec<&str> = words.collect();
    let printed = match program {
        "echo" | "print" => {
            let skip = words
                .iter()
                .take_while(|w| matches!(**w, "-n" | "-e" | "-E"))
                .count();
            &words[skip..]
        }
        "printf" if words.len() == 1 && !words[0].contains(['%', '\\']) => &words[..],
        _ => return None,
    };
    (!printed.is_empty() && printed.iter().all(|w| plain(w) && !w.starts_with('-')))
        .then(|| printed.iter().map(|w| w.to_string()).collect())
}

/// The variables `text` expands, each by a name (`$v`, `${v//:/ }`, `${(s.:.)v}`); `None` for any
/// other expansion (a substitution, `${!v}`, a positional parameter).
fn expanded_names(text: &str) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        if rest[at..].starts_with('`') {
            return None;
        }
        let mut after = &rest[at + 1..];
        if let Some(inner) = after.strip_prefix('{') {
            after = inner.trim_start_matches(['=', '#', '^', '~']);
            if let Some(flags) = after.strip_prefix('(') {
                after = flags.split_once(')')?.1;
            }
        }
        let len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let name = &after[..len];
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return None;
        }
        names.push(name.to_string());
        rest = &after[len..];
    }
    (!names.is_empty()).then_some(names)
}

/// Why git (`words[0]`) may run with a `-c` the line does not spell out, if it may: the word where
/// its subcommand stands, or the value of one of its own options, is one the shell can make into
/// options (a brace expansion such as `{-c,k=v}`, a variable or substitution whose value the line
/// does not give, `"$@"`), or a `-c` key is an expansion. A named descriptor (`{fd}>f`) is no word
/// ([`shell::parse`]). An option's value that is an unknown expansion counts only when a
/// substitution in it prints an option (`$(echo . -c k=v)`), so that `-C $DIR` and `-C $(ls -d */)`
/// stay directories. A positional parameter counts unless it is a function's (`called`), whose
/// calls are judged with their arguments.
fn hidden_dash_c(words: &[Word], given: &[(String, Vec<String>)], called: bool) -> Option<String> {
    let options = |made: &[String]| made.iter().any(|m| m.starts_with('-'));
    // `echo`, `printf` or `print` in a substitution printing an option (`-c`, `--config-env=…`).
    let spells_option = |text: &str| {
        text.split(['(', '`']).skip(1).any(|inner| {
            let mut printed = inner
                .split_whitespace()
                .map(|w| w.trim_matches(['"', '\'']));
            matches!(printed.next(), Some("echo" | "printf" | "print"))
                && printed
                    .skip_while(|w| matches!(*w, "-n" | "-e" | "-E"))
                    .take_while(|w| !w.contains([')', '`', '|', ';']))
                    .any(|w| w.starts_with('-') && w.len() > 1)
        })
    };
    let mut i = 1;
    while let Some(w) = words.get(i) {
        let t = w.text.as_str();
        if called && is_parameter(w) {
            return None;
        }
        let plain = !w.dynamic && !w.splits;
        if !(plain && t.starts_with('-') && t != "-" && t != "--") {
            return match spelled_as(w, given) {
                None => Some(format!("`{t}` stands where its subcommand does")),
                Some(made) if options(&made) => Some(format!("`{t}` expands into options")),
                Some(_) => None,
            };
        }
        let o = t.split_once('=').map_or(t, |(o, _)| o);
        if !git_optarg(o) || t.contains('=') {
            i += 1;
            continue;
        }
        let value = words.get(i + 1)?;
        let v = value.text.as_str();
        if o == "-c"
            && v.split('=')
                .next()
                .is_some_and(|key| key.contains(['$', '`']))
        {
            return Some(format!("its key `{v}` is an expansion"));
        }
        if (value.splits || zsh_split(v).is_some()) && !(called && is_parameter(value)) {
            let made = spelled_as(value, given);
            // A brace part that is an option (`{.,-c,"$K"}`), whatever the expansion beside it.
            let braced = value.splits && options(&crate::gates::creddump::expand_braces(v));
            if braced || made.map_or_else(|| spells_option(v), |made| options(&made)) {
                return Some(format!("`{v}` expands into options"));
            }
        }
        i += 2;
    }
    None
}

/// Walk git's own options (`words[0]` is `git`). `None` for no words.
fn git_walk(words: &[Word]) -> Option<GitWalk<'_>> {
    let mut walk = GitWalk {
        sub: None,
        rest: &[],
        config_env: false,
        exec_path: None,
        dash_c: Vec::new(),
    };
    let mut i = 1;
    while let Some(w) = words.get(i) {
        let t = w.text.as_str();
        if !t.starts_with('-') || t == "-" || t == "--" {
            break;
        }
        let o = t.split_once('=').map_or(t, |(o, _)| o);
        if t.starts_with("--exec-path=") {
            walk.exec_path.get_or_insert(t);
        }
        if o == "--config-env" {
            walk.config_env = true;
        }
        // git prints and exits on these: no subcommand runs.
        if matches!(
            o,
            "-h" | "--help"
                | "-v"
                | "--version"
                | "--html-path"
                | "--man-path"
                | "--info-path"
                | "--list-cmds"
        ) || t == "--exec-path"
        {
            return Some(walk);
        }
        if o == "-c" {
            if let Some(v) = words.get(i + 1) {
                walk.dash_c.push(v.text.as_str());
            }
        }
        if git_optarg(o) && !t.contains('=') {
            i += 1;
        }
        i += 1;
    }
    if let Some(w) = words.get(i) {
        walk.sub = Some(w.text.as_str());
        walk.rest = &words[i + 1..];
    }
    Some(walk)
}

/// A `git -c` the line does not spell out ([`hidden_dash_c`]): no opinion at Off and Relaxed, an
/// ask at Medium (a deny when headless), a deny at High.
fn hidden_dash_c_finding(why: &str, tier: Tier) -> Option<Finding> {
    let what = format!(
        "runs git with a -c the command line does not spell out ({why}), whose key may name a \
         program git runs"
    );
    match tier {
        Tier::High => Some(Finding::Deny(format!(
            "safe-ai-skill git guard: this {what}; the high tier denies it, so spell the -c key \
             and value out, or ask the user to run it."
        ))),
        Tier::Medium => Some(Finding::Ask(format!(
            "safe-ai-skill git guard: this {what}; check what it expands to before approving, or \
             spell the -c key and value out."
        ))),
        _ => None,
    }
}

fn deny_every_tier(what: &str, fix: &str) -> Finding {
    Finding::Deny(format!(
        "safe-ai-skill git guard: this {what}, which is denied at every tier; {fix}."
    ))
}

/// The `guard`'s ask below Medium, with `check` for the user; from Medium a deny.
fn ask_below_medium(guard: &str, what: &str, check: &str, tier: Tier) -> Finding {
    if tier >= Tier::Medium {
        return Finding::Deny(format!(
            "safe-ai-skill {guard}: this {what}, which the {} tier denies; if the user wants it, \
             they run it themselves.",
            tier.label()
        ));
    }
    Finding::Ask(format!("safe-ai-skill {guard}: this {what}; {check}."))
}

/// The ladder for remote rewrites (E5): silent at Relaxed, ask at Medium, deny at High.
fn remote_ladder(what: &str, tier: Tier, out: &mut Vec<Finding>) {
    match tier {
        Tier::High => out.push(Finding::Deny(format!(
            "safe-ai-skill git guard: this {what}; the high tier denies it, so ask the user to \
             run it or lower the tier."
        ))),
        Tier::Medium => out.push(Finding::Ask(format!(
            "safe-ai-skill git guard: this {what}; confirm the branch and the remote before \
             approving."
        ))),
        _ => {}
    }
}

/// E6: a recoverable history rewrite, asked at High only.
fn rewrite_ask(what: &str, tier: Tier, out: &mut Vec<Finding>) {
    if tier == Tier::High {
        out.push(Finding::Ask(format!(
            "safe-ai-skill git guard: this {what}, which rewrites local history (recoverable from \
             the reflog); the high tier asks first, so confirm it is intended before approving."
        )));
    }
}

fn texts(words: &[Word]) -> impl Iterator<Item = &str> {
    words.iter().map(|w| w.text.as_str())
}

/// The options of a git subcommand, up to `--` (after it, every word is a path).
fn options(words: &[Word]) -> impl Iterator<Item = &str> {
    texts(words)
        .take_while(|t| *t != "--")
        .filter(|t| t.starts_with('-'))
}

/// What a `git checkout` over paths does.
const CHECKOUT_DISCARDS: &str =
    "runs git checkout over a path or with --force, discarding uncommitted changes";

/// Where a discard of uncommitted work reaches (E8).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Named paths below the directory git runs in.
    Paths,
    /// The whole tree, or paths the command line does not keep below it.
    Tree,
}

/// The E8 ladder for a discard of uncommitted work: denied from Medium; below Medium, one over
/// the whole tree asks and one over named paths is no opinion.
fn discard(reach: Reach, what: &str, tier: Tier, out: &mut Vec<Finding>) {
    if tier >= Tier::Medium {
        out.push(Finding::Deny(format!(
            "safe-ai-skill git guard: this {what}; the {} tier denies it, so if the user wants \
             it, they run it themselves.",
            tier.label()
        )));
    } else if reach == Reach::Tree {
        out.push(Finding::Discard(format!(
            "safe-ai-skill git guard: this {what}; confirm that no uncommitted work is lost \
             before approving."
        )));
    }
}

/// Drop the discard ask of each top-level git command that loses nothing ([`losing_nothing`]),
/// one finding per command: an ask from a discard the check did not cover stays.
fn spare_lossless(command: &str, cwd: &Path, out: &mut Vec<Finding>) {
    if !out.iter().any(|f| matches!(f, Finding::Discard(_))) {
        return;
    }
    let parsed = shell::parse(command);
    for at in losing_nothing(command, cwd) {
        let Some(walk) = parsed.commands.get(at).and_then(|c| git_walk(&c.words)) else {
            continue;
        };
        let mut own = Vec::new();
        git_findings(&walk, Tier::Relaxed, &mut own);
        for found in own.into_iter().filter(|f| matches!(f, Finding::Discard(_))) {
            if let Some(i) = out.iter().position(|f| *f == found) {
                out.remove(i);
            }
        }
    }
}

/// Whether pathspec `w` names files or directories below the directory git runs in: relative,
/// spelled without an expansion, a glob or pathspec magic (`:/`), with no `..`, and not `.`.
pub(super) fn below_root(w: &Word) -> bool {
    let p = w.text.as_str();
    if w.dynamic || w.splits || p.starts_with(['/', ':', '~']) || p.contains(['*', '?', '[']) {
        return false;
    }
    let parts = || p.split('/').filter(|c| !c.is_empty() && *c != ".");
    parts().all(|c| c != "..") && parts().next().is_some()
}

/// How far a work-tree `git restore` reaches: named paths when every pathspec is below the
/// root (the values of `-s`/`--source` and `--conflict` are not pathspecs), the tree when one
/// is not or they come from a file (`--pathspec-from-file`).
fn restore_reach(rest: &[Word]) -> Reach {
    let mut end = false;
    let mut i = 0;
    while let Some(w) = rest.get(i) {
        let t = w.text.as_str();
        i += 1;
        if end || !t.starts_with('-') || t == "-" {
            if !below_root(w) {
                return Reach::Tree;
            }
        } else if t == "--" {
            end = true;
        } else if let Some(long) = t.strip_prefix("--") {
            let (name, inline) = long
                .split_once('=')
                .map_or((long, false), |(n, _)| (n, true));
            if name.starts_with("pathspec-fr") {
                return Reach::Tree;
            }
            let valued = (name.len() >= 2 && "source".starts_with(name))
                || (!name.is_empty() && "conflict".starts_with(name));
            if valued && !inline {
                i += 1;
            }
        } else if let Some(k) = t[1..].find('s') {
            if t[k + 2..].is_empty() {
                i += 1;
            }
        }
    }
    Reach::Paths
}

/// How far a discarding `git checkout` reaches: the tree with `-f`/`--force`, a `.` pathspec,
/// `--pathspec-from-file` or a path (after `--`, or one git reads as a path without it,
/// [`plain_paths`]) that is not below the root; named paths otherwise.
fn checkout_reach(rest: &[Word]) -> Reach {
    let forced = options(rest).any(|t| abbrev(t, "--force", 5) || cluster_has(t, 'f', "bB"));
    let from_file = options(rest).any(|t| t.starts_with("--pathspec-fr"));
    let dot = texts(rest).any(|t| t == ".");
    let mut paths = rest.iter().skip_while(|w| w.text != "--").skip(1);
    let plain = plain_paths(rest).is_some_and(|p| !p.into_iter().all(below_root));
    if forced || from_file || dot || plain || !paths.all(below_root) {
        Reach::Tree
    } else {
        Reach::Paths
    }
}

/// The non-option words of a `git checkout` without `--`, as git's option parser leaves them,
/// when it may take paths: `None` with `--`, `--pathspec-from-file`, an option this reader does
/// not know (an abbreviation included), or one that makes or moves a branch (`-b`, `-B`,
/// `--orphan`, `--detach`, `-t`/`--track`, `--no-track`, `-l`), with which git takes no path.
pub(crate) fn plain_checkout(rest: &[Word]) -> Option<Vec<&Word>> {
    const FLAGS: &[&str] = &[
        "--quiet",
        "--progress",
        "--no-progress",
        "--force",
        "--merge",
        "--ours",
        "--theirs",
        "--patch",
        "--overlay",
        "--no-overlay",
        "--ignore-skip-worktree-bits",
        "--recurse-submodules",
        "--no-recurse-submodules",
        "--ignore-other-worktrees",
        "--overwrite-ignore",
        "--no-overwrite-ignore",
        "--guess",
        "--no-guess",
    ];
    let mut words = rest.iter();
    let mut positional = Vec::new();
    while let Some(w) = words.next() {
        let t = w.text.as_str();
        if !t.starts_with('-') || t == "-" {
            positional.push(w);
        } else if t == "--" {
            return None;
        } else if let Some(long) = t.strip_prefix("--") {
            let name = long.split_once('=').map_or(long, |(n, _)| n);
            match name {
                "conflict" if !long.contains('=') => {
                    words.next()?;
                }
                "conflict" | "recurse-submodules" => {}
                _ if FLAGS.contains(&t) => {}
                _ => return None,
            }
        } else if !t[1..].chars().all(|c| "qfmp23".contains(c)) {
            return None;
        }
    }
    Some(positional)
}

/// Whether `t` is surely no commit, branch or tag to git: it has none of the syntax of a
/// revision (`:`, `^`, `~`, `@{`, `...`, `@` or `-` alone) and is no valid ref name (a part that
/// starts with `.` or ends with `.lock`, an empty part, a leading or trailing `/`, a trailing
/// `.`, `..`, a glob character, a backslash, a blank or another control character).
pub(crate) fn surely_no_rev(t: &str) -> bool {
    let revision = t.contains([':', '^', '~']) || t.contains("@{") || t.contains("...");
    if revision || t.is_empty() || t == "@" || t == "-" {
        return false;
    }
    let bad_part = t
        .split('/')
        .any(|p| p.is_empty() || p.starts_with('.') || p.ends_with(".lock"));
    bad_part
        || t.ends_with('.')
        || t.contains("..")
        || t.contains(['*', '?', '[', '\\', ' '])
        || t.chars().any(char::is_control)
}

/// The paths of a `git checkout` without `--` that git reads as paths whatever the repository
/// holds ([`plain_checkout`]): with two words or more, every one after the first, and the first
/// too when it is surely no revision ([`surely_no_rev`]); with one, that word when it is surely
/// no revision. (Where the first of several is both a revision and a file, git refuses.) A
/// single word that may name a branch is judged against the repository
/// ([`crate::gates::keyfiles::discard::checkouts_of_paths`]).
fn plain_paths(rest: &[Word]) -> Option<Vec<&Word>> {
    let words = plain_checkout(rest)?;
    let (first, more) = words.split_first()?;
    let path = !first.dynamic && !first.splits && surely_no_rev(&first.text);
    match (more.is_empty(), path) {
        (true, false) => None,
        (_, true) => Some(words),
        (false, false) => Some(more.to_vec()),
    }
}

/// `git restore --staged` / `-S` without `--worktree` / `-W` only unstages: the working tree
/// is untouched. `-s` takes a value, so the rest of its cluster is that value.
fn restore_index_only(rest: &[Word]) -> bool {
    let (mut staged, mut worktree) = (false, false);
    for t in options(rest) {
        match t {
            "--staged" => staged = true,
            "--worktree" => worktree = true,
            _ if t.starts_with("--") => {}
            _ => {
                for c in t[1..].chars() {
                    match c {
                        'S' => staged = true,
                        'W' => worktree = true,
                        's' => break,
                        _ => {}
                    }
                }
            }
        }
    }
    staged && !worktree
}

/// Whether `t` is `full` or an abbreviation of it git accepts (at least `min` bytes).
fn abbrev(t: &str, full: &str, min: usize) -> bool {
    t.len() >= min && full.starts_with(t)
}

/// Whether a short-option cluster (`-qf`) holds `flag` before an option in `valued`, whose
/// value is the rest of the cluster.
fn cluster_has(t: &str, flag: char, valued: &str) -> bool {
    if t.starts_with("--") || !t.starts_with('-') {
        return false;
    }
    for c in t[1..].chars() {
        if c == flag {
            return true;
        }
        if valued.contains(c) {
            return false;
        }
    }
    false
}

/// `git checkout` forms that overwrite the working tree: a `--` path separator anywhere, a
/// `.` pathspec, `-f` / `--force`, or paths git reads as paths without `--` ([`plain_paths`]).
/// `git checkout <branch>` and `-b <name>` do not.
fn checkout_discards(rest: &[Word]) -> bool {
    texts(rest).any(|t| t == "--" || t == ".")
        || options(rest).any(|t| abbrev(t, "--force", 5) || cluster_has(t, 'f', "bB"))
        || plain_paths(rest).is_some()
}

/// `git switch -f` / `--force` / `--discard-changes`.
fn forced_switch(rest: &[Word]) -> bool {
    options(rest).any(|t| {
        abbrev(t, "--force", 5) || abbrev(t, "--discard-changes", 4) || cluster_has(t, 'f', "cC")
    })
}

fn git_findings(walk: &GitWalk<'_>, tier: Tier, out: &mut Vec<Finding>) {
    const FIX_RUN: &str = "if the user wants it, they run it themselves";
    if walk.config_env {
        out.push(deny_every_tier(
            "sets git config through --config-env, where a key such as core.fsmonitor or alias.* \
             names a program git runs",
            "if the user needs the value set, they run the command themselves",
        ));
    }
    if let Some(p) = walk.exec_path {
        out.push(deny_every_tier(
            &format!("runs git with {p}, so git runs the helpers it finds in that directory"),
            FIX_RUN,
        ));
    }
    let Some(sub) = walk.sub else { return };
    let rest = walk.rest;
    let first = rest.first().map(|w| w.text.as_str());
    let any = |pred: &dyn Fn(&str) -> bool| texts(rest).any(pred);
    match sub {
        // E8: uncommitted work is in no reflog. Undoing an edit on named paths is no opinion
        // below Medium; a discard over the whole tree asks there.
        "clean" if !Clean::parse(rest).spares() => discard(
            Reach::Tree,
            "runs git clean, deleting untracked files",
            tier,
            out,
        ),
        "restore" if !restore_index_only(rest) => discard(
            restore_reach(rest),
            "runs git restore, overwriting the working tree",
            tier,
            out,
        ),
        "checkout" if checkout_discards(rest) => {
            discard(checkout_reach(rest), CHECKOUT_DISCARDS, tier, out)
        }
        "switch" if forced_switch(rest) => discard(
            Reach::Tree,
            "runs git switch --force or --discard-changes, discarding uncommitted changes",
            tier,
            out,
        ),
        "reset" if any(&|t| t.starts_with("--ha")) => discard(
            Reach::Tree,
            "runs git reset --hard, which can discard uncommitted changes",
            tier,
            out,
        ),
        "reset" if any(&|t| abbrev(t, "--merge", 4) || abbrev(t, "--keep", 3)) => discard(
            Reach::Tree,
            "runs git reset --merge or --keep, which overwrites working-tree files",
            tier,
            out,
        ),
        "prune" => out.push(deny_every_tier(
            "runs git prune, deleting the unreachable objects a dropped stash or branch is \
             recovered from",
            FIX_RUN,
        )),
        "gc" if any(&|t| t.starts_with("--prune")) => out.push(ask_below_medium(
            "git guard",
            "runs git gc --prune, deleting the unreachable objects a dropped stash or branch is \
             recovered from",
            "confirm that nothing needs recovering before approving",
            tier,
        )),
        "reflog" if matches!(first, Some("expire" | "delete" | "drop")) => {
            out.push(deny_every_tier(
                "removes reflog entries, which is what makes dropped history unrecoverable",
                FIX_RUN,
            ))
        }
        "push" => push_findings(rest, tier, out),
        "pull" | "fetch" | "ls-remote" | "clone" => {
            let clone = sub == "clone";
            if any(&|t| t.starts_with("--upload-pack") || (clone && t.starts_with("-u"))) {
                out.push(deny_every_tier(
                    &format!("names a program for git to run as the far end of a {sub}"),
                    FIX_RUN,
                ));
            }
        }
        "archive" if any(&|t| t.starts_with("--exec")) => out.push(deny_every_tier(
            "names a program for git to run as the far end of an archive",
            FIX_RUN,
        )),
        // E6, High only.
        "rebase" => {
            let finishing = any(&|t| {
                matches!(
                    t,
                    "--abort" | "--continue" | "--skip" | "--quit" | "--edit-todo"
                ) || t == "--show-current-patch"
            });
            if !finishing {
                rewrite_ask("runs git rebase", tier, out);
            }
        }
        "filter-branch" | "filter-repo" => rewrite_ask(&format!("runs git {sub}"), tier, out),
        "commit" if any(&|t| t == "--amend") => rewrite_ask("amends a commit", tier, out),
        "stash" if matches!(first, Some("drop" | "clear")) => {
            rewrite_ask("drops stashed changes", tier, out)
        }
        "branch" | "tag" => {
            let delete = any(&|t| t == "-d" || t == "--delete" || t.starts_with("--delete="));
            let force = sub == "branch"
                && any(&|t| {
                    t == "--force"
                        || (t.starts_with('-')
                            && !t.starts_with("--")
                            && t[1..].contains(['D', 'f']))
                });
            if delete || force {
                rewrite_ask(&format!("deletes or force-moves a {sub}"), tier, out);
            }
        }
        _ => {}
    }
}

/// `git push`: mirror and transport overrides deny; a force push or a remote branch deletion
/// ladders (E5).
fn push_findings(rest: &[Word], tier: Tier, out: &mut Vec<Finding>) {
    let mut forced = false;
    let mut deleted = false;
    let mut dry_run = false;
    for t in texts(rest) {
        if t.starts_with("--mirror") {
            out.push(deny_every_tier(
                "runs git push --mirror, overwriting every ref on the remote",
                "if the user wants it, they run it themselves",
            ));
        }
        if t.starts_with("--receive-pack") || t.starts_with("--exec") {
            out.push(deny_every_tier(
                "names a program for git to run as the far end of a push",
                "if the user wants it, they run it themselves",
            ));
        }
        match t {
            "-n" | "--dry-run" => dry_run = true,
            _ if t == "--force"
                || t.starts_with("--force=")
                || t.starts_with("--force-with-lease")
                || t.starts_with("--force-if-includes") =>
            {
                forced = true
            }
            _ if t.starts_with('+') && t.len() > 1 => forced = true,
            _ if t.starts_with(':') && t.len() > 1 => deleted = true,
            _ if abbrev(t, "--delete", 4) => deleted = true,
            _ if t.starts_with("--") => {}
            _ if t.starts_with('-') => {
                forced |= cluster_has(t, 'f', "o");
                deleted |= cluster_has(t, 'd', "o");
            }
            _ => {}
        }
    }
    if dry_run {
        return;
    }
    if forced {
        remote_ladder(
            "force-pushes, which discards commits on the remote branch",
            tier,
            out,
        );
    } else if deleted {
        remote_ladder(
            "deletes a branch or tag on the remote, which discards its commits there",
            tier,
            out,
        );
    }
}

/// What git hands a shell for the command `words`, by its subcommand: `submodule foreach CMD ARG…`,
/// `rebase --exec CODE` (`-x`), `bisect run CMD ARG…`, the filters of `filter-branch`, `difftool -x CODE`.
fn code_git_runs(words: &[Word]) -> Option<(&str, Vec<Word>)> {
    /// `filter-branch`'s options whose next word is shell code.
    const FILTERS: [&str; 8] = [
        "--setup",
        "--env-filter",
        "--tree-filter",
        "--index-filter",
        "--parent-filter",
        "--msg-filter",
        "--commit-filter",
        "--tag-name-filter",
    ];
    if words
        .first()
        .is_none_or(|w| shell::base_name(&w.text) != "git")
    {
        return None;
    }
    let walk = git_walk(words)?;
    let (sub, rest) = (walk.sub?, walk.rest);
    let after = |options: &[&str]| -> Vec<Word> {
        let pairs = rest.windows(2);
        let pairs = pairs.filter(|pair| options.contains(&pair[0].text.as_str()));
        pairs.map(|pair| pair[1].clone()).collect()
    };
    let part = |word: &Word, text: &str| Word {
        text: text.to_string(),
        ..word.clone()
    };
    let code = match sub {
        "submodule" => {
            let option = |w: &&Word| w.text.starts_with('-');
            let at = rest.iter().take_while(option).count();
            if rest.get(at)?.text != "foreach" {
                return None;
            }
            let own = rest.get(at + 1..)?;
            let options = own.iter().take_while(option).count();
            let options = own[..options]
                .iter()
                .position(|w| w.text == "--")
                .map_or(options, |dashes| dashes + 1);
            // git runs `sh -c 'CMD "$@"' CMD ARG…`: CMD is code, each ARG one word.
            let (code, args) = own.get(options..)?.split_first()?;
            let args = shell::requoted(args);
            let text = format!("{} {}", code.text, args.text);
            vec![Word {
                dynamic: code.dynamic || args.dynamic,
                ..part(code, text.trim_end())
            }]
        }
        "bisect" => match rest.split_first()? {
            (run, command) if run.text == "run" && !command.is_empty() => {
                vec![shell::requoted(command)]
            }
            _ => return None,
        },
        "filter-branch" => after(&FILTERS),
        "difftool" => {
            let joined = rest
                .iter()
                .filter_map(|w| Some(part(w, w.text.strip_prefix("--extcmd=")?)));
            joined.chain(after(&["-x", "--extcmd"])).collect()
        }
        "rebase" => {
            let mut out = Vec::new();
            let mut i = 0;
            while let Some(w) = rest.get(i) {
                let t = w.text.as_str();
                if t == "--" {
                    break;
                }
                let next = rest.get(i + 1).cloned();
                let value = if let Some((o, v)) = t.split_once('=') {
                    matches!(o, "--exec" | "--exe" | "--ex").then(|| part(w, v))
                } else if matches!(t, "--exec" | "--exe" | "--ex") {
                    i += 1;
                    next
                } else if let Some(cluster) = t.strip_prefix('-').filter(|c| !c.starts_with('-')) {
                    match cluster.find('x') {
                        Some(x) if cluster[..x].chars().all(|c| "iqvnfkmr".contains(c)) => {
                            if x + 1 == cluster.len() {
                                i += 1;
                                next
                            } else {
                                Some(part(w, &cluster[x + 1..]))
                            }
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                out.extend(value);
                i += 1;
            }
            out
        }
        _ => return None,
    };
    Some((sub, code))
}

/// What a `git rm` does to the files it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GitRm {
    /// `--cached`: it takes them out of the index, and prints their names.
    Untracks,
    /// It deletes them, as `rm` does.
    Deletes,
}

impl GitRm {
    /// `None` for another command, and for one that takes the names out of a file
    /// (`--pathspec-from-file`): git prints a line of it that names no file.
    pub(crate) fn of(cmd: &SimpleCommand) -> Option<GitRm> {
        if cmd.program() != "git" {
            return None;
        }
        let walk = git_walk(&cmd.words).filter(|walk| walk.sub == Some("rm"))?;
        let given = walk.rest.iter().take_while(|w| w.text != "--");
        let options: Vec<&str> = given.map(|w| w.text.as_str()).collect();
        if options.iter().any(|o| o.starts_with("--pathspec")) {
            return None;
        }
        match options.contains(&"--cached") {
            true => Some(GitRm::Untracks),
            false => Some(GitRm::Deletes),
        }
    }
}

/// The lines git hands a shell for the command `words` ([`code_git_runs`]), for the parser to read as it
/// reads `sh -c`'s. `submodule foreach` sets names for its line: the folder of the project, and what the
/// submodule is called in it. The filters of `filter-branch` run in a folder of their own.
pub(crate) fn shell_lines(words: &[Word]) -> Vec<Word> {
    const IN_A_SUBMODULE: &str = "toplevel=\"$(git rev-parse --show-toplevel)\"; name=submodule; \
                                  sm_path=submodule; displaypath=submodule; sha1=HEAD; ";
    let Some((sub, code)) = code_git_runs(words) else {
        return Vec::new();
    };
    let before = match sub {
        "submodule" => IN_A_SUBMODULE,
        "filter-branch" => "cd \"$(mktemp -d)\"; ",
        _ => "",
    };
    let line = |code: Word| Word {
        text: format!("{before}{}", code.text),
        ..code
    };
    let own = |code: &Word| sub == "filter-branch" && edits_its_tree(code);
    code.into_iter()
        .filter(|code| !own(code))
        .map(line)
        .collect()
}

/// Whether the filter `code` only removes, moves or makes files that it names from where it runs: the
/// tree that git checks out for it, a copy of what the history holds (`git rm --cached --ignore-unmatch
/// secrets.txt`).
fn edits_its_tree(code: &Word) -> bool {
    const EDITS: &[&str] = &[
        "rm", "mv", "cp", "mkdir", "touch", "true", ":", "test", "[", "find",
    ];
    let away = |word: &Word| {
        let text = word.text.as_str();
        word.dynamic
            || text.contains(['$', '`', '~'])
            || text.starts_with('/')
            || text.split('/').any(|part| part == "..")
            || ["-exec", "-ok"].iter().any(|runs| text.starts_with(runs))
    };
    let parsed = shell::parse(&code.text);
    let edits = |cmd: &SimpleCommand| match cmd.program().as_str() {
        "git" => git_walk(&cmd.words).is_some_and(|walk| walk.sub == Some("rm")),
        program => EDITS.contains(&program),
    };
    let writes = parsed.output_files.iter().chain(&parsed.input_files);
    !code.dynamic
        && !parsed.unparseable
        && parsed.opaque_shell_scripts.is_empty()
        && writes.count() == 0
        && !parsed.commands.is_empty()
        && parsed
            .commands
            .iter()
            .all(|cmd| edits(cmd) && !cmd.words.iter().any(away))
}

// ---- git config keys (E7) ------------------------------------------------------------------

/// What a git config key makes git run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Runs {
    /// A program its value names, or may name: `--edit` and a section renamed onto a `GITEXEC`
    /// one set keys the command line does not show.
    Program,
    /// A git command under another name (an alias without `!`) or an installed credential
    /// helper (`store`, `osxkeychain`): the `GITEXEC` keys whose value names no program.
    Helper,
}

impl Runs {
    /// How a reason describes a key of this kind.
    fn what(self) -> &'static str {
        match self {
            Runs::Program => "a key that names a program git runs",
            Runs::Helper => "a key whose value git runs as a git command or a credential helper",
        }
    }
}

/// What a git invocation's config write or `-c` makes git run, and why, if anything. A key that
/// names a program outranks one that does not.
fn config_risk(walk: &GitWalk<'_>) -> Option<(Runs, String)> {
    let mut found: Vec<(Runs, String)> = Vec::new();
    for kv in &walk.dash_c {
        if let Some((key, value)) = kv.split_once('=') {
            if hooks_off_once(key, value) {
                continue;
            }
            if let Some(runs) = exec_key(key, value) {
                found.push((
                    runs,
                    format!(
                        "runs git with -c {}, {}",
                        key.to_ascii_lowercase(),
                        runs.what()
                    ),
                ));
            }
        }
    }
    found.extend(config_write(walk));
    found.into_iter().min_by_key(|(runs, _)| *runs)
}

/// What a `git config` write, or a `git clone` or `git init` that writes the new repository's
/// config or copies a template directory, makes git run, and why, if anything.
fn config_write(walk: &GitWalk<'_>) -> Option<(Runs, String)> {
    if let Some(sub) = walk.sub.filter(|s| matches!(*s, "clone" | "init")) {
        if has_template(walk.rest) {
            return Some((
                Runs::Program,
                format!(
                    "runs git {sub} --template, whose hooks git installs in the new repository"
                ),
            ));
        }
    }
    if walk.sub == Some("clone") {
        return clone_configs(walk.rest)
            .into_iter()
            .filter_map(|(key, value)| Some((exec_key(key, value)?, key)))
            .min_by_key(|(runs, _)| *runs)
            .map(|(runs, key)| {
                (
                    runs,
                    format!(
                        "writes git config {} into the new clone, {}",
                        key.to_ascii_lowercase(),
                        runs.what()
                    ),
                )
            });
    }
    if walk.sub != Some("config") {
        return None;
    }
    const SILENT: &[&str] = &[
        "--get",
        "--get-all",
        "--get-regexp",
        "--get-urlmatch",
        "--get-color",
        "--get-colorbool",
        "--list",
        "-l",
        "--unset",
        "--unset-all",
        "--remove-section",
    ];
    const VALUED: &[&str] = &[
        "-f",
        "--file",
        "--blob",
        "--type",
        "--default",
        "--value",
        "--comment",
    ];
    #[derive(PartialEq)]
    enum M {
        Plain,
        Write,
        Edit,
        Rename,
    }
    let mut mode = M::Plain;
    let mut ops: Vec<&str> = Vec::new();
    let mut i = 0;
    while let Some(w) = walk.rest.get(i) {
        let t = w.text.as_str();
        i += 1;
        if t.starts_with('-') && t != "-" {
            let o = t.split_once('=').map_or(t, |(o, _)| o);
            if SILENT.contains(&o) {
                return None;
            }
            match o {
                "--edit" | "-e" => mode = M::Edit,
                "--add" | "--replace-all" if mode == M::Plain => mode = M::Write,
                "--rename-section" if mode == M::Plain => mode = M::Rename,
                _ if VALUED.contains(&o) && !t.contains('=') => i += 1,
                _ => {}
            }
            continue;
        }
        ops.push(t);
    }
    let mut j = 0;
    if mode == M::Plain {
        match ops.first().copied() {
            Some("set") => (mode, j) = (M::Write, 1),
            Some("edit") => mode = M::Edit,
            Some("rename-section") => (mode, j) = (M::Rename, 1),
            Some("get" | "list" | "unset" | "unset-all" | "remove-section") => return None,
            _ => {}
        }
    }
    match mode {
        M::Edit => Some((
            Runs::Program,
            "runs git config --edit, an editor on the git config".into(),
        )),
        M::Rename => {
            let to = ops.get(j + 1)?;
            let section = to.split('.').next().unwrap_or("").to_ascii_lowercase();
            EXEC_SECTIONS.contains(&section.as_str()).then(|| {
                (
                    Runs::Program,
                    format!(
                        "renames a git config section onto {to}, where its keys would run programs"
                    ),
                )
            })
        }
        M::Plain | M::Write => {
            let key = ops.get(j)?;
            let value = match ops.get(j + 1) {
                Some(v) => *v,
                // The bare form with no value is a read.
                None if mode == M::Plain => return None,
                None => "",
            };
            exec_key(key, value).map(|runs| {
                (
                    runs,
                    format!(
                        "writes git config {}, {}",
                        key.to_ascii_lowercase(),
                        runs.what()
                    ),
                )
            })
        }
    }
}

/// The `key=value` settings a `git clone` writes into the new repository's config before its
/// checkout, from its arguments `rest`: each `-c` or `--config` value in every spelling git
/// takes (`-c k=v`, `-ck=v`, `-qc k=v`, `--config k=v`, `--config=k=v`, an abbreviation down to
/// `--co`, after the positionals too), up to a `--`. A setting without `=` is written as `true`.
fn clone_configs(rest: &[Word]) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(w) = rest.get(i) {
        let t = w.text.as_str();
        i += 1;
        if t == "--" {
            break;
        }
        let mut next = || {
            i += 1;
            rest.get(i - 1).map(|w| w.text.as_str())
        };
        let setting = if let Some(long) = t.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((name, v)) => (name, Some(v)),
                None => (long, None),
            };
            if name.len() < 2 || !"config".starts_with(name) {
                continue;
            }
            inline.or_else(next)
        } else if let Some(cluster) = t.strip_prefix('-') {
            // Flags, then at most one option that takes a value: the rest of the word, or the
            // next word (`-j`, `-o`, `-b`, `-u`, `-c`).
            match cluster.find(['j', 'o', 'b', 'u', 'c']) {
                Some(k) => {
                    let stuck = &cluster[k + 1..];
                    let value = if stuck.is_empty() {
                        next()
                    } else {
                        Some(stuck)
                    };
                    value.filter(|_| cluster[k..].starts_with('c'))
                }
                None => None,
            }
        } else {
            None
        };
        if let Some(s) = setting {
            out.push(s.split_once('=').unwrap_or((s, "true")));
        }
    }
    out
}

/// Whether a `git clone` or `git init` with arguments `rest` copies a template directory into
/// the new repository: a `--template` with a value, the option abbreviated or not (`--templ`,
/// `--te`), up to a `--`. An empty value copies nothing.
fn has_template(rest: &[Word]) -> bool {
    let mut i = 0;
    while let Some(w) = rest.get(i) {
        let t = w.text.as_str();
        i += 1;
        if t == "--" {
            break;
        }
        let Some(long) = t.strip_prefix("--") else {
            continue;
        };
        let (name, inline) = match long.split_once('=') {
            Some((name, v)) => (name, Some(v)),
            None => (long, None),
        };
        if name.is_empty() || !"template".starts_with(name) {
            continue;
        }
        let dir = inline.unwrap_or_else(|| {
            i += 1;
            rest.get(i - 1).map_or("", |w| w.text.as_str())
        });
        if !dir.is_empty() {
            return true;
        }
    }
    false
}

/// The sections of the kit's `GITEXEC` keys and of `init.templateDir`, for `--rename-section`.
const EXEC_SECTIONS: &[&str] = &["alias", "core", "sequence", "credential", "diff", "init"];

/// What git key `key` set to `value` makes git run: [`Runs::Program`] for the tamper gate's set,
/// the program keys of the kit's `GITEXEC` set, the viewer and browser commands and a template
/// directory (`init.templateDir`, not empty), whose hooks git clone and git init install, and
/// [`Runs::Helper`] for the rest of `GITEXEC` (`alias.*` and `credential.helper`, any value).
/// `None` for a key that runs nothing, for a known editor or pager, and for a value that names no
/// program ([`names_no_program`]).
fn exec_key(key: &str, value: &str) -> Option<Runs> {
    let k = key.to_ascii_lowercase();
    if names_no_program(&k, value) {
        return None;
    }
    let first = k.split('.').next().unwrap_or("");
    let last = k.rsplit('.').next().unwrap_or("");
    let tool_key = matches!(
        (first, last),
        ("core", "pager" | "editor") | ("sequence", "editor")
    ) || first == "pager";
    if tool_key && crate::gates::tamper::is_known_editor_or_pager(value) {
        return None;
    }
    let dotted = k.contains('.');
    let program = dotted
        && matches!(
            (first, last),
            ("core", "pager" | "editor" | "hookspath")
                | ("sequence", "editor")
                | ("diff", "external")
                | ("man", "viewer" | "cmd" | "path")
                | ("web", "browser")
                | ("browser", "cmd" | "path")
        );
    let template = k == "init.templatedir" && !value.is_empty();
    if program || template || crate::gates::tamper::risky_git_key(&k, value) {
        Some(Runs::Program)
    } else if dotted && (first == "alias" || (first, last) == ("credential", "helper")) {
        Some(Runs::Helper)
    } else {
        None
    }
}

/// Whether git key `key` (lowercase) set to `value` names no program, though the key can: a
/// `core.fsmonitor` git reads as a boolean (`true`, `yes`, `on`, `1` start git's own daemon;
/// `false`, `no`, `off`, `0` and empty turn it off; any case). Any other value (`truex`,
/// `./true`, `0 ` with its space) is a hook git runs.
fn names_no_program(key: &str, value: &str) -> bool {
    key == "core.fsmonitor"
        && matches!(
            value.to_ascii_lowercase().as_str(),
            "true" | "yes" | "on" | "1" | "false" | "no" | "off" | "0" | ""
        )
}

/// Whether `walk` is a `git config` write of `core.hooksPath` to husky's folder (`.husky`, or a
/// folder in it such as `.husky/_`), husky's own setup.
fn sets_husky_hooks(walk: &GitWalk<'_>) -> bool {
    let husky = |value: &str| {
        let path = value.trim_start_matches("./").trim_end_matches('/');
        path == ".husky" || path.starts_with(".husky/")
    };
    let words: Vec<&str> = texts(walk.rest).filter(|t| !t.starts_with('-')).collect();
    walk.sub == Some("config")
        && words
            .windows(2)
            .any(|pair| pair[0].eq_ignore_ascii_case("core.hookspath") && husky(pair[1]))
}

/// Whether a one-shot `git -c key=value` turns hooks off for that command: exactly
/// `core.hooksPath=/dev/null`, key in any case, under which git finds no hook. The value is
/// compared as git receives it, so a look-alike (`/dev/null/`, `"/dev/null"` with its quotes),
/// an expansion and an empty value (git then looks for hooks in `/`) still name a hooks
/// directory, and so does the `git config` form, which turns hooks off for every later command.
fn hooks_off_once(key: &str, value: &str) -> bool {
    key.eq_ignore_ascii_case("core.hookspath") && value == "/dev/null"
}

// ---- gh ----------------------------------------------------------------------------------

fn gh_deny(what: &str, fix: &str) -> Finding {
    Finding::Deny(format!(
        "safe-ai-skill gh guard: this {what}, which is denied at every tier; {fix}."
    ))
}

fn gh_findings(cmd: &SimpleCommand, tier: Tier, out: &mut Vec<Finding>) {
    let words = &cmd.words;
    let sub = words.get(1).map(|w| w.text.as_str());
    let verb = words.get(2).map(|w| w.text.as_str());
    match (sub, verb) {
        (Some("alias"), _) => out.push(gh_deny(
            "defines or runs a gh alias, which expands inside gh where no gate sees it",
            "the user manages gh aliases themselves",
        )),
        (Some(s @ ("secret" | "variable")), Some("set")) => out.push(ask_below_medium(
            "gh guard",
            &format!("stores a CI {s} that every later workflow run reads"),
            "confirm the name, the repository and where the value comes from before approving",
            tier,
        )),
        (Some(s @ ("repo" | "issue")), Some("delete")) => out.push(gh_deny(
            &format!("deletes a GitHub {s}, which GitHub cannot undo"),
            "if the user wants it deleted, they delete it themselves",
        )),
        (Some("pr"), Some("merge")) => remote_ladder(
            "merges a pull request, landing the branch and closing the PR for everyone",
            tier,
            out,
        ),
        (Some("api"), _) => gh_api(&words[2..], tier, out),
        _ => {}
    }
}

/// What a `gh api` option that takes a value gives the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiOption {
    Method,
    Field,
    Input,
    Header,
    Host,
    /// What it prints: nothing it sends.
    Output,
}

fn api_option(name: &str) -> Option<ApiOption> {
    Some(match name {
        "-X" | "--method" => ApiOption::Method,
        "-f" | "--raw-field" | "-F" | "--field" => ApiOption::Field,
        "--input" => ApiOption::Input,
        "-H" | "--header" => ApiOption::Header,
        "--hostname" => ApiOption::Host,
        "-p" | "--preview" | "-q" | "--jq" | "-t" | "--template" | "--cache" => ApiOption::Output,
        _ => return None,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ApiClass {
    Secret,
    /// A workflow dispatch or a deployment.
    Action,
    /// A deployment environment, its protection rules included.
    Environment,
    RepoDelete,
}

/// The headers of GitHub's documented calls.
const API_HEADERS: &[&str] = &["accept:", "x-github-api-version:"];

/// One `gh api` call, as far as its words say.
#[derive(Default)]
struct ApiCall {
    /// The words that belong to no option: the endpoint.
    endpoints: Vec<Word>,
    /// The options with a value.
    options: Vec<(ApiOption, Word)>,
    /// A word may be an option the line does not show (`$ARGS`, `"$@"`, `{-X,DELETE}`).
    unshown: bool,
}

impl ApiCall {
    fn read(args: &[Word]) -> ApiCall {
        let mut call = ApiCall::default();
        let mut args = args.iter();
        let any_words = |w: &Word| w.text.starts_with(['$', '`', '{']);
        while let Some(word) = args.next() {
            let text = word.text.as_str();
            let Some((option, attached)) = ApiCall::option_in(text) else {
                if text.len() > 1 && text.starts_with('-') {
                    continue;
                }
                // One quoted word is the endpoint, whatever it holds.
                let endpoint = !word.splits && call.endpoints.is_empty();
                call.unshown |= any_words(word) && !endpoint;
                call.endpoints.push(word.clone());
                continue;
            };
            let value = match attached {
                Some(value) => Word {
                    text: value.to_string(),
                    ..word.clone()
                },
                None => args.next().cloned().unwrap_or_default(),
            };
            call.unshown |= attached.is_none() && value.splits && any_words(&value);
            call.options.push((option, value));
        }
        call
    }

    /// The option with a value that `text` is (`--field=a=b`, `--input`) or ends with, in a cluster of
    /// short ones (`-iXPOST`), and the value attached to it.
    fn option_in(text: &str) -> Option<(ApiOption, Option<&str>)> {
        if text.starts_with("--") {
            let (name, value) = match text.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (text, None),
            };
            return Some((api_option(name)?, value));
        }
        let cluster = text.strip_prefix('-')?;
        cluster.char_indices().find_map(|(at, c)| {
            let option = api_option(&format!("-{c}"))?;
            let value = &cluster[at + c.len_utf8()..];
            let value = value.strip_prefix('=').unwrap_or(value);
            Some((option, (!value.is_empty()).then_some(value)))
        })
    }

    fn values(&self, option: ApiOption) -> impl Iterator<Item = &Word> {
        let given = self.options.iter().filter(move |(o, _)| *o == option);
        given.map(|(_, value)| value)
    }

    fn method(&self) -> String {
        let sends = |option| self.values(option).next().is_some();
        let body = sends(ApiOption::Field) || sends(ApiOption::Input);
        let default = if body { "POST" } else { "GET" };
        let named = self.values(ApiOption::Method).last();
        named.map_or_else(|| default.to_string(), |w| w.text.to_ascii_uppercase())
    }

    /// Whether the call goes to `api.github.com`, as far as its words say.
    fn usual_host(&self) -> bool {
        let elsewhere =
            |w: &Word| w.text.contains("://") && !w.text.starts_with("https://api.github.com/");
        self.values(ApiOption::Host).all(|w| w.text == "github.com")
            && !self.endpoints.iter().any(elsewhere)
    }

    /// Whether a word of it expands a secret-named variable.
    fn expands_secret(&self) -> bool {
        let values = self.options.iter().map(|(_, value)| value);
        let mut words = self.endpoints.iter().chain(values);
        words.any(|w| w.dynamic && names_secret(&w.text))
    }

    /// Whether the line shows all it sends and where to: no file, no secret, no header but the
    /// documented ones.
    fn spelled_out(&self) -> bool {
        let file = |field: &Word| {
            let value = field.text.split_once('=').map_or("", |(_, value)| value);
            value.starts_with('@')
        };
        let documented = |header: &Word| {
            let header = header.text.to_ascii_lowercase();
            API_HEADERS.iter().any(|known| header.starts_with(known))
        };
        !self.unshown
            && self.usual_host()
            && !self.expands_secret()
            && !self.values(ApiOption::Field).any(file)
            && self.values(ApiOption::Header).all(documented)
            && self.values(ApiOption::Input).all(|w| w.text == "-")
    }

    /// Whether the call only reads: a `GET` or `HEAD` without a body, or a GraphQL query spelled out.
    fn only_reads(&self) -> bool {
        let query = |field: &Word| {
            let (name, value) = field.text.split_once('=').unwrap_or((&field.text, ""));
            let reads = !field.dynamic && !value.to_ascii_lowercase().contains("mutation");
            !value.starts_with('@') && !name.contains(['$', '`']) && (name != "query" || reads)
        };
        let graphql = || {
            let mut endpoints = self.endpoints.iter();
            endpoints.next().is_some_and(|w| w.text == "graphql")
                && self.values(ApiOption::Method).next().is_none()
                && self.values(ApiOption::Field).all(query)
        };
        !self.unshown
            && self.usual_host()
            && !self.expands_secret()
            && self.values(ApiOption::Input).next().is_none()
            && (matches!(self.method().as_str(), "GET" | "HEAD") || graphql())
    }
}

/// Whether `text` expands a secret-named variable.
fn names_secret(text: &str) -> bool {
    text.split('$').skip(1).any(|after| {
        let name = after.trim_start_matches(['{', '!']);
        let end = name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        crate::redact::is_secret_env_name(&name[..end.unwrap_or(name.len())])
    })
}

/// Variables `gh` signs in with.
const GH_AUTH_VARS: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN"];

/// Variables that send a `gh` call elsewhere or have it read another config: its host, its
/// repository (`{owner}/{repo}`), its config folder, and the proxies Go's HTTP client honours.
const GH_ROUTING_VARS: &[&str] = &[
    "GH_HOST",
    "GH_CONFIG_DIR",
    "GH_REPO",
    "XDG_CONFIG_HOME",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Whether the dispatches on a line may send more than their own words show, or elsewhere: through
/// another host or gh config, or with a secret, a file or the environment that the line puts in a
/// variable, a substitution or the standard input.
fn may_dispatch_more(command: &str) -> bool {
    let unquoted = command.replace(['"', '\'', '\\'], "");
    let parsed = shell::parse(command);
    let separator = |c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '`');
    let takes_secret = |word: &str| {
        word.split_once('=').is_some_and(|(name, value)| {
            let variable = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            variable && !GH_AUTH_VARS.contains(&name) && names_secret(value)
        })
    };
    // A file, or the environment.
    let prints = |cmd: &SimpleCommand| match cmd.program().as_str() {
        "cat" | "base64" | "xxd" | "od" | "printenv" => true,
        "set" => cmd.words.len() == 1,
        "export" | "declare" => cmd.words.iter().skip(1).all(|w| w.text.starts_with('-')),
        _ => false,
    };
    // The parser takes a bare `env` for a wrapper of nothing.
    let prints_env = || {
        let dense: String = unquoted.split_whitespace().collect();
        let opened = ["$(env", "`env"];
        let mut after = opened.iter().flat_map(|open| dense.split(open).skip(1));
        after.any(|rest| rest.starts_with([')', '|', '`']))
    };
    let piped_in = |pair: &[SimpleCommand], at: usize| {
        pair[1].program() == "gh"
            && parsed.streams_of(at + 1).is_some_and(|s| s.pipes_in)
            && !matches!(pair[0].program().as_str(), "echo" | "printf")
    };
    let mut pairs = parsed.commands.windows(2).enumerate();
    // `HOME` only where the line sets it: a mention is everyday (`cd $HOME/app`).
    let sets_home = unquoted.match_indices("HOME=").any(|(at, _)| {
        let before = unquoted[..at].chars().next_back();
        before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    });
    GH_ROUTING_VARS.iter().any(|name| unquoted.contains(name))
        || sets_home
        || parsed.input_files.iter().any(|file| file != "/dev/null")
        || unquoted.split(separator).any(takes_secret)
        || (parsed.substitution && (parsed.commands.iter().any(prints) || prints_env()))
        || (command.contains("--input")
            && (names_secret(command) || pairs.any(|(at, pair)| piped_in(pair, at))))
}

fn gh_api(args: &[Word], tier: Tier, out: &mut Vec<Finding>) {
    let call = ApiCall::read(args);
    let method = call.method();
    // A method the hook cannot read counts as a write.
    let unknown = method.contains('$') || method.contains('`');
    let write = unknown || matches!(method.as_str(), "PUT" | "POST" | "PATCH");
    let delete = unknown || method == "DELETE";
    let class = call.endpoints.iter().find_map(|w| {
        let applies = |class: &ApiClass| match class {
            ApiClass::RepoDelete => delete,
            _ => write,
        };
        let class = api_classes(&w.text).into_iter().find(applies)?;
        Some((class, w.text.as_str()))
    });
    match class {
        Some((ApiClass::Secret, ep)) => out.push(gh_deny(
            &format!(
                "writes a secret or variable through gh api ({method} {ep}), which is what gh \
                 secret set and gh variable set do"
            ),
            "if the user wants the value set, they set it themselves",
        )),
        Some((ApiClass::RepoDelete, ep)) => out.push(gh_deny(
            &format!(
                "deletes a repository through gh api ({method} {ep}), which GitHub cannot undo"
            ),
            "if the user wants it deleted, they delete it themselves",
        )),
        Some((class @ (ApiClass::Action | ApiClass::Environment), ep)) if tier < Tier::Medium => {
            let reason = format!(
                "safe-ai-skill gh guard: this dispatches a workflow, creates a deployment or \
                 changes an environment through gh api ({method} {ep}); confirm the repository, \
                 the workflow or environment and the ref before approving."
            );
            // An environment's protection rules are what makes a deployment wait for a person.
            out.push(if class == ApiClass::Action && call.spelled_out() {
                Finding::Routine(reason)
            } else {
                Finding::Ask(reason)
            });
        }
        _ => {}
    }
    if tier == Tier::High {
        out.push(Finding::Deny(
            "safe-ai-skill gh guard: the high tier denies gh api, the raw escape hatch around every \
             narrower gh rule; use gh pr, gh issue, gh run or gh repo view, or lower the tier."
                .to_string(),
        ));
    } else if tier == Tier::Medium && !call.only_reads() {
        out.push(Finding::Deny(
            "safe-ai-skill gh guard: the medium tier denies a gh api call unless it plainly only \
             reads (GET, or a GraphQL query spelled out, from the usual host); use gh pr, gh issue \
             or gh run, or lower the tier."
                .to_string(),
        ));
    }
}

/// The classes of a `gh api` endpoint by its path past the owner and repository: more than one when a
/// variable may stand for both (`repos/$REPO/dispatches`).
fn api_classes(endpoint: &str) -> Vec<ApiClass> {
    let mut p = endpoint.to_ascii_lowercase();
    if let Some(at) = p.find("://") {
        let after = &p[at + 3..];
        p = after
            .find('/')
            .map_or(String::new(), |s| after[s..].to_string());
    }
    if let Some(q) = p.find(['?', '#']) {
        p.truncate(q);
    }
    let p = p.trim_start_matches('/');
    let p = p.strip_prefix("api/v3/").unwrap_or(p);
    let seg: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    let expanded = seg.iter().take(3).skip(1).any(|s| s.contains('$'));
    let (start, alt) = match seg.first().copied() {
        Some("repos") => (3, expanded.then_some(2)),
        Some("repositories" | "orgs") => (2, None),
        Some("user") => (1, None),
        _ => return Vec::new(),
    };
    // `repos/O/R` exactly is the repository itself.
    let repository = start == 3 && (seg.len() == 3 || (expanded && seg.len() == 2));
    let rest = rest_class(&seg, start).or_else(|| alt.and_then(|a| rest_class(&seg, a)));
    let repository = repository.then_some(ApiClass::RepoDelete);
    repository.into_iter().chain(rest).collect()
}

fn rest_class(seg: &[&str], s: usize) -> Option<ApiClass> {
    let at = |k: usize| seg.get(s + k).copied().unwrap_or("");
    let (a, b, c, d) = (at(0), at(1), at(2), at(3));
    if matches!(a, "actions" | "dependabot" | "codespaces") && matches!(b, "secrets" | "variables")
    {
        return Some(ApiClass::Secret);
    }
    if a == "environments" && matches!(c, "secrets" | "variables") {
        return Some(ApiClass::Secret);
    }
    if a == "environments" {
        return Some(ApiClass::Environment);
    }
    if matches!(a, "dispatches" | "deployments")
        || (a == "actions" && b == "workflows" && d == "dispatches")
        || (a == "pages" && b == "deployments")
    {
        return Some(ApiClass::Action);
    }
    None
}

// ---- git configuration through the environment (E10, E11) --------------------------------

/// `-c` by another name: denied at every tier.
fn env_hard(name: &str) -> bool {
    let numbered = |p: &str| {
        name.strip_prefix(p)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    matches!(
        name,
        "GIT_CONFIG_COUNT" | "GIT_CONFIG_PARAMETERS" | "GIT_EXEC_PATH"
    ) || numbered("GIT_CONFIG_KEY_")
        || numbered("GIT_CONFIG_VALUE_")
}

/// Names a program git runs, but is ordinary work below High: asked at High.
fn env_soft(name: &str) -> bool {
    matches!(
        name,
        "GIT_SSH_COMMAND" | "GIT_SSH" | "GIT_PROXY_COMMAND" | "GIT_EXTERNAL_DIFF" | "GIT_ASKPASS"
    )
}

/// One word of the environment scan: its text with quotes removed, and the byte offset in that
/// text where quoting first began (an assignment's name must be unquoted).
struct EnvWord {
    text: String,
    quoted_at: Option<usize>,
}

impl EnvWord {
    /// The value an assignment sets: the text after its `=`.
    fn value(&self) -> &str {
        self.text.split_once('=').map_or("", |(_, v)| v)
    }

    fn assignment(&self) -> Option<&str> {
        let eq = self.text.find('=')?;
        if self.quoted_at.is_some_and(|q| q < eq) {
            return None;
        }
        let name = &self.text[..eq];
        let name = name.strip_suffix('+').unwrap_or(name);
        let mut chars = name.chars();
        let first = chars.next()?;
        ((first.is_ascii_alphabetic() || first == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
    }
}

/// Split `text` into statements of words, the way a shell would at the top level (quotes,
/// escapes, comments and here-document bodies honored). The text of `$(…)` and backtick
/// substitutions is returned separately for its own scan.
fn env_statements(text: &str) -> (Vec<Vec<EnvWord>>, Vec<String>) {
    let chars: Vec<char> = text.chars().collect();
    let mut stmts: Vec<Vec<EnvWord>> = vec![Vec::new()];
    let mut nested = Vec::new();
    let mut cur = String::new();
    let mut quoted_at: Option<usize> = None;
    let mut in_word = false;
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let mut i = 0;
    macro_rules! end_word {
        () => {
            if in_word {
                if let Some(s) = stmts.last_mut() {
                    s.push(EnvWord {
                        text: std::mem::take(&mut cur),
                        quoted_at: quoted_at.take(),
                    });
                }
                in_word = false;
            }
        };
    }
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\r' => {
                end_word!();
                i += 1;
            }
            '\n' | ';' | '&' | '|' | '(' | ')' => {
                end_word!();
                stmts.push(Vec::new());
                i += 1;
                if c == '\n' {
                    // Skip here-document bodies.
                    for (delim, dash) in std::mem::take(&mut heredocs) {
                        loop {
                            let start = i;
                            while i < chars.len() && chars[i] != '\n' {
                                i += 1;
                            }
                            let line: String = chars[start..i].iter().collect();
                            i = (i + 1).min(chars.len());
                            let line = if dash {
                                line.trim_start_matches('\t')
                            } else {
                                &line
                            };
                            if line == delim || i >= chars.len() {
                                break;
                            }
                        }
                    }
                }
            }
            '#' if !in_word => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '\\' => {
                if chars.get(i + 1) == Some(&'\n') {
                    i += 2;
                    continue;
                }
                quoted_at.get_or_insert(cur.len());
                if let Some(&n) = chars.get(i + 1) {
                    cur.push(n);
                }
                in_word = true;
                i += 2;
            }
            '\'' => {
                quoted_at.get_or_insert(cur.len());
                in_word = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    cur.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                quoted_at.get_or_insert(cur.len());
                in_word = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '$' if chars.get(i + 1) == Some(&'\'') => {
                quoted_at.get_or_insert(cur.len());
                in_word = true;
                i += 2;
                while i < chars.len() && chars[i] != '\'' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        cur.push(chars[i]);
                        i += 1;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '`' | '$' if c == '`' || chars.get(i + 1) == Some(&'(') => {
                // A substitution stays inside its word; its text is scanned on its own.
                let tick = c == '`';
                let start = if tick { i + 1 } else { i + 2 };
                let mut j = start;
                let mut depth = 1usize;
                while j < chars.len() {
                    match chars[j] {
                        '`' if tick => break,
                        '(' if !tick => depth += 1,
                        ')' if !tick => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                nested.push(chars[start..j.min(chars.len())].iter().collect());
                cur.push('$');
                in_word = true;
                i = j + 1;
            }
            '<' if chars.get(i + 1) == Some(&'<') && chars.get(i + 2) != Some(&'<') => {
                end_word!();
                i += 2;
                let dash = chars.get(i) == Some(&'-');
                if dash {
                    i += 1;
                }
                while matches!(chars.get(i), Some(' ' | '\t')) {
                    i += 1;
                }
                let mut delim = String::new();
                while let Some(&d) = chars.get(i) {
                    if d.is_whitespace() || matches!(d, ';' | '&' | '|' | '(' | ')' | '<' | '>') {
                        break;
                    }
                    if !matches!(d, '\'' | '"' | '\\') {
                        delim.push(d);
                    }
                    i += 1;
                }
                if !delim.is_empty() {
                    heredocs.push((delim, dash));
                }
            }
            _ => {
                cur.push(c);
                in_word = true;
                i += 1;
            }
        }
    }
    if in_word {
        if let Some(s) = stmts.last_mut() {
            s.push(EnvWord {
                text: cur,
                quoted_at,
            });
        }
    }
    (stmts, nested)
}

/// Reserved words that may stand before a command (`lib-tokenize.awk` `kit_reserved`).
fn reserved(word: &str) -> bool {
    matches!(
        word,
        "!" | "{"
            | "}"
            | "if"
            | "then"
            | "else"
            | "elif"
            | "fi"
            | "do"
            | "done"
            | "while"
            | "until"
            | "time"
    )
}

/// A wrapper option of `env`, `sudo` or `doas` that takes the next word.
fn wrapper_optarg(program: &str, o: &str) -> bool {
    match program {
        "env" => matches!(
            o,
            "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
        ),
        "sudo" => matches!(
            o,
            "-u" | "-g"
                | "-C"
                | "-D"
                | "-h"
                | "-p"
                | "-r"
                | "-t"
                | "-U"
                | "-T"
                | "--user"
                | "--group"
        ),
        "doas" => matches!(o, "-u" | "-C"),
        _ => false,
    }
}

/// E10/E11: git configuration set through the environment, in front of a command, after
/// `export` and its kin, or among the assignments `env`, `sudo` and `doas` take; and in the
/// code of `sh -c`, `eval` and substitutions.
fn env_scan(text: &str, tier: Tier, depth: usize, out: &mut Vec<Finding>) {
    if depth > MAX_DEPTH || !text.contains("GIT_") {
        return;
    }
    let (stmts, nested) = env_statements(text);
    let mut names: Vec<String> = Vec::new();
    // A template directory, whose hooks git clone and git init install; an empty one installs
    // nothing.
    let mut template = false;
    let mut note = |w: &EnvWord, n: &str| {
        template |= n == "GIT_TEMPLATE_DIR" && !w.value().is_empty();
        names.push(n.to_string());
    };
    let mut codes: Vec<String> = nested;
    for st in &stmts {
        let mut i = 0;
        while let Some(w) = st.get(i) {
            if let Some(n) = w.assignment() {
                note(w, n);
            } else if !(w.quoted_at.is_none() && reserved(&w.text)) {
                break;
            }
            i += 1;
        }
        let Some(c) = st.get(i) else { continue };
        let program = base_name(&c.text);
        i += 1;
        match program.as_str() {
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                for w in &st[i..] {
                    if let Some(n) = w.assignment() {
                        note(w, n);
                    }
                }
            }
            "env" | "sudo" | "doas" => {
                while let Some(w) = st.get(i) {
                    if w.text.starts_with('-') {
                        i += if wrapper_optarg(&program, &w.text) {
                            2
                        } else {
                            1
                        };
                        continue;
                    }
                    match w.assignment() {
                        Some(n) => note(w, n),
                        None => break,
                    }
                    i += 1;
                }
            }
            "eval" => {
                let code: Vec<&str> = st[i..].iter().map(|w| w.text.as_str()).collect();
                codes.push(code.join(" "));
            }
            "git" => {
                let words = st[i - 1..].iter().map(|w| Word {
                    text: w.text.clone(),
                    quoted: w.quoted_at.is_some(),
                    ..Word::default()
                });
                let code = code_git_runs(&words.collect::<Vec<_>>()).map(|(_, code)| code);
                codes.extend(code.into_iter().flatten().map(|code| code.text));
            }
            p if SHELLS.contains(&p) => {
                let mut c_flag = false;
                while let Some(w) = st.get(i) {
                    let t = w.text.as_str();
                    if t == "-o" || t == "+o" {
                        i += 2;
                        continue;
                    }
                    if t.starts_with('-') || t.starts_with('+') {
                        c_flag |= t.len() > 1 && !t.starts_with("--") && t[1..].contains('c');
                        i += 1;
                        continue;
                    }
                    if c_flag {
                        codes.push(w.text.clone());
                    }
                    break;
                }
            }
            _ => {}
        }
    }
    if let Some(n) = names.iter().find(|n| env_hard(n)) {
        let what = if n == "GIT_EXEC_PATH" {
            "sets GIT_EXEC_PATH, which is git --exec-path= by another name".to_string()
        } else {
            format!("sets {n}, which is git -c by another name and can make any git command run a program")
        };
        out.push(deny_every_tier(
            &what,
            "if the user needs it set, they set it themselves",
        ));
    } else if tier == Tier::High {
        if let Some(n) = names.iter().find(|n| env_soft(n)) {
            out.push(Finding::Ask(format!(
                "safe-ai-skill git guard: this sets {n}, which names a program git runs; the \
                 high tier asks, so confirm the program before approving."
            )));
        }
    }
    if template {
        out.push(deny_every_tier(
            "sets GIT_TEMPLATE_DIR, a template directory whose hooks git clone and git init \
             install in the new repository",
            "if the user needs it set, they set it themselves",
        ));
    }
    for code in codes {
        env_scan(&code, tier, depth + 1, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(cmd: &str, tier: Tier) -> &'static str {
        match decide(cmd, Path::new("."), &Policy::default(), tier) {
            Some(Verdict::Deny(_)) => "D",
            Some(Verdict::Ask(_)) => "A",
            _ => "-",
        }
    }

    fn row(cmd: &str, want: [&str; 4]) {
        let got: Vec<&str> = Tier::ALL.iter().map(|&t| d(cmd, t)).collect();
        assert_eq!(got, want, "{cmd}");
    }

    #[test]
    fn usability_floor_is_silent_at_every_tier_but_gh_api() {
        for cmd in [
            "git push origin main",
            "git push -u origin feat/x",
            "git push --follow-tags",
            "git commit -m 'git clean -fdx; gh secret set X'",
            "git pull --rebase=false",
            "git status && git diff",
            "gh pr create --fill",
            "gh pr view 12",
            "gh run view 99 --log",
            "git log --oneline -5",
            "git reset HEAD file",
            "git branch --sort=-date",
            "git config --get core.pager",
            "git checkout main",
            "echo gh api repos/o/r/actions/secrets/X -X PUT",
        ] {
            row(cmd, ["-", "-", "-", "-"]);
        }
    }

    /// Onto another commit it asks whatever the work tree holds, so the reason says what it can do.
    #[test]
    fn a_hard_reset_says_that_it_can_discard_uncommitted_changes() {
        let command = "git reset --hard origin/main";
        let found = decide(command, Path::new("."), &Policy::default(), Tier::Relaxed);
        let Some(Verdict::Ask(why)) = found else {
            panic!("{command}: {found:?}");
        };
        assert!(why.contains("can discard uncommitted changes"), "{why}");
    }

    #[test]
    fn force_push_and_merge_ladder() {
        for cmd in [
            "git push --force",
            "git push -f origin main",
            "git push -uf origin main",
            "git push origin +main",
            "git push --force-with-lease",
            "git -P push --force",
            "nice git push \\\n --force",
            "gh pr merge 3 --squash",
            // Runners whose options take values, before their own operand.
            "flock -w 5 /tmp/l git push --force origin main",
            "flock --timeout 5 /tmp/l git push --force origin main",
            "flock -n -E 9 /tmp/l git push --force origin main",
            "nice --adj 5 git push --force",
            "timeout --sig KILL 5 git push --force",
            "chroot --userspec u:g / git push --force",
            "find . -maxdepth 0 -exec git push --force \\;",
            "trap 'git push --force' EXIT",
            // Behind positional parameters and lookups.
            "bash -c '\"$@\"' _ git push --force origin main",
            "sh -c 'exec \"$@\"' sh git push --force origin main",
            "set -- git push --force; \"$@\"",
            "set -- push --force; git \"$@\"",
            "- git push --force",
            "\"$(which env)\" git push --force",
            "$(command -v git) push --force",
            "printf -v c 'git push --force'; eval \"$c\"",
        ] {
            row(cmd, ["-", "-", "A", "D"]);
        }
        row(
            "sh -c 'git \"$@\"' _ -c core.pager=/tmp/x log",
            ["D", "D", "D", "D"],
        );
        row("sh -c 'git \"$@\"' _ status", ["-", "-", "-", "-"]);
        row("git push --force --dry-run", ["-", "-", "-", "-"]);
    }

    #[test]
    fn a_dash_c_the_line_does_not_spell_out_asks_at_medium_and_is_denied_at_high() {
        for cmd in [
            "git $(echo -c) core.pager=/tmp/x log",
            "git \"$(echo -c)\" core.pager=/tmp/x log",
            "git `echo -c` core.pager=/tmp/x log",
            "git $G core.pager=/tmp/x log",
            "git -C $(echo . -c alias.zz=x) zz",
            "git -c \"$K=x\" log",
            "git -c \"$KV\" log",
            "f() { git \"$@\"; }; f \"$X\" log",
            // A brace group holding an expansion.
            "git -C {.,-c,\"$K\"} zz",
            // Splits at an `IFS` the line does not spell out, an expansion not followed here.
            "IFS=$X; v='.:-c:alias.zz=!echo PWNED'; git -C $v zz",
            "v='.:-c:alias.zz=!date'; git -C ${v//:/ } zz",
            "for p in a b; do args+=(-c \"submodule.$p.url=x\"); done; git \"${args[@]}\" submodule update",
        ] {
            row(cmd, ["-", "-", "A", "D"]);
        }
        // Spelled out on the line, through a named descriptor, `set --` or a call's arguments (also
        // after a `shift`), or in a variable whose every value the line gives (also split at what
        // it sets `IFS` to, or by zsh), a key that names a program is denied at every tier.
        for cmd in [
            "git -c core.pager=/tmp/x log",
            "git -c core.sshCommand=evil fetch",
            "set -- -c core.sshCommand=x; git \"$@\" fetch",
            "v=core.sshCommand=evil; git -c \"$v\" fetch",
            "k=core.sshCommand; git -c \"$k=evil\" fetch",
            "v=\"-c core.sshCommand=evil\"; git $v fetch",
            "for k in core.pager core.sshCommand; do git -c \"$k=evil\" fetch; done",
            "k=core.sshCommand; git -c \"$k=evil\" $U fetch",
            "G=-c; git $G core.pager=/tmp/x log",
            "IFS=:; v='.:-c:alias.zz=!echo PWNED'; git -C $v zz",
            "v='. -c alias.zz=!date'; git -C ${=v} zz",
            "v='. -c alias.zz=!date'; git -C $=v zz",
            "v='-c alias.zz=!date'; git $=v zz",
            // A brace expansion spelled on the line, as bash expands it, nested too.
            "git {-c,core.pager=/tmp/x.sh} log",
            "git {-c,{core.pager=/tmp/x,y}} log",
            "git -c core.fsmonitor=false {-c,core.pager=/tmp/x.sh} log",
            "git -C {.,-c,alias.zz=!cmd} zz",
            "git -C . {,-c} core.sshCommand=evil fetch",
            "git -c core.hooksPath=/dev/null {--config-env,core.pager=X} log",
            "git {fd}>/dev/null -c 'alias.zz=!echo PWNED' zz",
            "set -- -c core.pager=/tmp/x; git \"$@\" log",
            "f() { git \"$@\"; }; f -c core.pager=/tmp/x log",
            "g() { git -C x -c user.name=t \"$@\"; }; g status; g -c alias.x='!y' x",
            "f() { git $1 core.pager=/tmp/x log; }; f -c",
            "f() { shift; git \"$@\"; }; f x -c alias.zz=!date zz",
            "f() { shift 2; git \"$@\"; }; f x y -c alias.zz=!date zz",
            "f() { [ \"$1\" = x ] && shift; git \"$@\"; }; f x -c alias.zz=!date zz",
            "f() { shift $N; git \"$@\"; }; f x -c alias.zz=!date zz",
            "f() { shift; git $1 core.pager=/tmp/x log; }; f x -c",
        ] {
            row(cmd, ["D", "D", "D", "D"]);
        }
        row(
            "g() { git -C x \"$@\"; }; g push --force",
            ["-", "-", "A", "D"],
        );
        for cmd in [
            "for c in status log; do git $c; done",
            "S=status; git $S",
            "git -C \"$DIR\" status",
            "git -C $DIR status",
            "git -C \"$(git rev-parse --show-toplevel)\" status",
            "git -C $(pwd)/sub status",
            "git -c \"user.name=$NAME\" -c user.email=\"$EMAIL\" commit -m x",
            "git {fd}>/dev/null status",
            "git -c core.excludesFile=$TMPDIR/gi-combined check-ignore x",
            "git -C $(ls -d */ | head -1) tag",
            "git -C $(echo -n sub) status",
            "g() { env -i HOME=\"$H\" git -C \"$R\" -c user.name=t \"$@\"; }; g init -q; g add -A",
            "f() { git \"$@\"; }",
            // A harmless key the line gives in a variable or a brace expansion.
            "git {-c,core.pager=less} log",
            "v=core.pager=less; git -c \"$v\" log",
            "k=user.name; git -c \"$k=t\" commit -m x",
            "v=\"-c core.pager=less\"; git $v log",
            // What `echo` prints is the text the line gives it.
            "git $(echo log) -1",
            "git \"$(echo log)\" -1",
            "git `echo status`",
            "IFS=:; v='a:b'; git -C $v status",
            "v=my-dir; git -C ${v%/} status",
            "f() { shift; git \"$@\"; }; f x status",
        ] {
            row(cmd, ["-", "-", "-", "-"]);
        }
    }

    #[test]
    fn recoverable_rewrites_ask_at_high() {
        for cmd in [
            "git rebase -i HEAD~3",
            "git commit --amend --no-edit",
            "git stash drop",
            "git branch -D old",
            "git branch -Df old",
            "git tag -d v1",
            "git filter-repo --path x",
        ] {
            row(cmd, ["-", "-", "-", "A"]);
        }
        row("git rebase --continue", ["-", "-", "-", "-"]);
    }

    #[test]
    fn unrecoverable_git_denies_everywhere() {
        for cmd in [
            "git reflog expire --all",
            "git prune",
            "git push --mirror",
            "git fetch --upload-pack=/tmp/x.sh .",
            "git push --receive-pack=/tmp/x origin",
            "git clone -u /tmp/x.sh repo",
            "git --config-env=core.fsmonitor=X status",
            "git --exec-path=/tmp ls-remote https://x",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=x git log",
            "export GIT_CONFIG_PARAMETERS=\"'core.pager=x'\"; git log",
            "env -u X GIT_EXEC_PATH=/tmp git status",
            "sh -c 'GIT_CONFIG_COUNT=1 git log'",
            "gh repo delete o/r --yes",
            "gh issue delete 4",
            "gh alias set co 'pr checkout'",
            "gh api -X PUT repos/o/r/actions/secrets/T -f encrypted_value=x",
            "gh api --method DELETE /repos/o/r",
        ] {
            row(cmd, ["D", "D", "D", "D"]);
        }
        row("git gc --no-prune", ["-", "-", "-", "-"]);
        row("git reflog show", ["-", "-", "-", "-"]);
        row("git --exec-path", ["-", "-", "-", "-"]);
    }

    #[test]
    fn ci_values_and_a_gc_prune_ask_below_medium() {
        for cmd in [
            "git gc --prune=now",
            "git gc --aggressive --prune",
            "git -C app gc --prune=now --quiet",
            "gh secret set TOKEN < t",
            "gh secret set API_KEY --env prod --body x",
            "gh variable set X --body y",
            "gh variable set X -R o/r --body y",
        ] {
            row(cmd, ["A", "A", "D", "D"]);
        }
        // The same values through the API, and the other unrecoverable git, stay denied.
        row(
            "gh api -X PUT repos/o/r/actions/variables/X -f value=y",
            ["D", "D", "D", "D"],
        );
        row("git gc --prune=now && git prune", ["D", "D", "D", "D"]);
    }

    #[test]
    fn discards_scale_with_their_reach() {
        // Named paths below the root: the everyday undo of an edit.
        for cmd in [
            "git restore src/lib.rs",
            "git restore NOTES.md README.md",
            "git restore ./src/lib.rs",
            "git restore -s HEAD~1 src/lib.rs",
            "git restore --source=HEAD -- -n",
            "git restore -W f",
            "git restore --staged --worktree f",
            "git -C sub restore f",
            "git checkout -- NOTES.md",
            "git checkout HEAD -- NOTES.md",
            "git checkout main -- src/lib.rs",
            "git checkout -- src/",
        ] {
            row(cmd, ["-", "-", "D", "D"]);
        }
        // The whole tree, or paths the command line does not keep below the root.
        for cmd in [
            "git restore .",
            "git -C . restore .",
            "git restore ./",
            "git restore :/",
            "git restore '*.rs'",
            "git restore ..",
            "git restore ../x",
            "git restore /srv/repo",
            "git restore \"$F\"",
            "git restore --pathspec-from-file=list",
            "git checkout .",
            "git checkout -- .",
            "git checkout HEAD -- .",
            "git checkout -- src/ '*.md'",
            "git checkout -f main",
            "git checkout -f -- src/x",
            "git switch --discard-changes main",
            "git switch -f main",
            "git reset --hard",
            "git reset --ha HEAD",
            "git reset --hard origin/main",
            "git reset --merge",
            "git reset --keep HEAD~1",
            "git clean",
            "git clean -f",
            "git clean -fd",
            "git clean -fdx",
            "git --no-pager clean -fd",
            "git clean -fd src/",
            "git clean -fdx target/ src/",
            "git clean -fdx 'targ*'",
            "git clean -fdx ../target",
            "git clean -fdx -e -n",
            "git clean -fdx -e-n",
            "git clean -d -- -n",
            "git submodule foreach 'git clean -fdx'",
            "git rebase -x 'git reset --hard' main",
        ] {
            row(cmd, ["A", "A", "D", "D"]);
        }
        // Only ignored files, only build output, a dry run, or nothing discarded.
        for cmd in [
            "git clean -fdX",
            "git clean -fX src/",
            "git clean -fdx target/",
            "git clean -fdx target",
            "git clean -fd node_modules dist",
            "git clean -fdx programs/vault/target",
            "git clean -fdx -e keep.txt target/",
            "git clean -f -- target",
            "git clean -n",
            "git clean --dry -fd",
            "git restore --staged src/lib.rs",
            "git checkout main",
            "git checkout -b fix/x",
            "git switch main",
            "git reset --soft HEAD~1",
            "git reset HEAD file.rs",
        ] {
            row(cmd, ["-", "-", "-", "-"]);
        }
    }

    /// Without `--`, git reads the words after a commit as paths, and a word that is surely no
    /// commit as a path too: judged as the `--` form, whatever the repository holds.
    #[test]
    fn a_checkout_of_paths_without_dash_dash_is_judged_as_with_it() {
        for cmd in [
            "git checkout HEAD src/lib.rs",
            "git checkout main src/lib.rs",
            "git checkout -q HEAD~1 src/lib.rs NOTES.md",
            "git checkout src/lib.rs NOTES.md",
            "git checkout ./src/lib.rs",
            "git checkout src/",
            "git checkout .github",
            "git checkout --ours src/lib.rs x.rs",
            "git checkout -p HEAD src/lib.rs",
            "git checkout --conflict merge src/lib.rs",
            "git -C sub checkout HEAD f",
            "git checkout - src/lib.rs",
        ] {
            row(cmd, ["-", "-", "D", "D"]);
        }
        for cmd in [
            "git checkout '*.rs'",
            "git checkout ../x",
            "git checkout ..",
            "git checkout /srv/repo/src/lib.rs",
            "git checkout HEAD ../x",
            "git checkout HEAD src/lib.rs '*.md'",
            "git checkout main \"$F\"",
        ] {
            row(cmd, ["A", "A", "D", "D"]);
        }
        // A branch, a commit, or an option with which git takes no paths.
        for cmd in [
            "git checkout -",
            "git checkout HEAD~1",
            "git checkout @{-1}",
            "git checkout v1.2.3",
            "git checkout feature/x",
            "git checkout \"$BRANCH\"",
            "git checkout -b fix/x origin/main",
            "git checkout -B x HEAD",
            "git checkout --detach HEAD~1",
            "git checkout -t origin/feature",
            "git checkout --track origin/feature",
            "git checkout --orphan gh-pages",
            "git checkout -m other",
            "git checkout --no-guess feature",
            "git checkout",
            "git checkout -p",
        ] {
            row(cmd, ["-", "-", "-", "-"]);
        }
    }

    #[test]
    fn env_program_vars_ask_at_high_and_heredocs_are_data() {
        row("GIT_SSH_COMMAND='ssh -i k' git fetch", ["-", "-", "-", "A"]);
        row(
            "cat > n.md <<'EOF'\nGIT_CONFIG_COUNT=1\nEOF",
            ["-", "-", "-", "-"],
        );
        row("echo 'GIT_EXEC_PATH=/tmp'", ["-", "-", "-", "-"]);
    }

    #[test]
    fn gh_api_actions_ask_then_deny_and_any_api_denies_from_medium() {
        row(
            "gh api repos/o/r/actions/workflows/1/dispatches -f ref=main",
            ["A", "A", "D", "D"],
        );
        row(
            "gh api repos/o/r/issues/1/comments -f body=hi",
            ["-", "-", "D", "D"],
        );
    }

    #[test]
    fn gh_api_calls_that_only_read_are_denied_at_high_alone() {
        for cmd in [
            "gh api repos/o/r/pulls",
            "gh api repos/o/r",
            "gh api '/repos/o/r/issues?per_page=100' --paginate --jq '.[].number'",
            "gh api -X GET search/issues -f q='repo:o/r is:open'",
            "gh api --method=get repos/o/r/commits -F per_page=5",
            "gh api \"repos/$REPO/actions/runs/$RUN_ID/jobs\" --jq '.jobs[].name'",
            "gh api repos/$GITHUB_REPOSITORY/pulls/12/files --jq '.[].filename'",
            "gh api \"$ENDPOINT\"",
            "gh api repos/{owner}/{repo}/releases/latest --jq .tag_name",
            "gh api -H 'Accept: application/vnd.github.raw' repos/o/r/contents/README.md",
            "gh api -i repos/o/r/actions/secrets",
            "gh api https://api.github.com/repos/o/r/tags",
            "gh api graphql -f query='{viewer{login}}'",
            "gh api graphql -F n=5 -f query='query($n:Int!){viewer{issues(first:$n){totalCount}}}'",
            "gh api graphql -F owner=\"$OWNER\" -f query='query($owner:String!){user(login:$owner){id}}'",
            "V=$(gh api repos/o/r/releases/latest --jq .tag_name); echo $V",
        ] {
            row(cmd, ["-", "-", "-", "D"]);
        }
        for cmd in [
            "gh api repos/o/r/pulls --input pr.json",
            "gh api -X DELETE repos/o/r/git/refs/heads/x",
            "gh api -XPATCH repos/o/r -f description=x",
            "gh api -X $METHOD repos/o/r/pulls",
            "gh api -X GET repos/o/r/pulls --input x.json",
            "gh api graphql -f query='mutation{addStar(input:{starrableId:\"x\"}){clientMutationId}}'",
            "gh api graphql -f query=@q.graphql",
            "gh api graphql -F query=@q.graphql",
            "gh api graphql -f query=\"$QUERY\"",
            "gh api graphql -f \"$FIELD\"",
            // Elsewhere, or with words the line does not show.
            "gh api --hostname github.example.com repos/o/r/pulls",
            "gh api https://example.com/repos/o/r/pulls",
            "gh api -X GET search/code -f q=\"$NPM_TOKEN\"",
            "gh api repos/o/r/pulls $ARGS",
            "gh api repos/o/r/pulls \"$@\"",
            "gh api {-XDELETE,repos/o/r/pulls}",
            "echo -XDELETE | xargs gh api repos/o/r/pulls",
        ] {
            row(cmd, ["-", "-", "D", "D"]);
        }
    }

    /// The verdict of a headless run at Relaxed on a dispatch or a deployment.
    fn dispatched(cmd: &str) -> &'static str {
        let mut policy = Policy::default();
        policy.runtime.headless = true;
        match decide(cmd, Path::new("."), &policy, Tier::Relaxed) {
            None => "passes",
            Some(Verdict::Ask(_)) => "held",
            other => panic!("{cmd}: {other:?}"),
        }
    }

    #[test]
    fn a_dispatch_is_routine_when_the_line_spells_out_what_it_sends() {
        for cmd in [
            "gh api repos/o/r/dispatches -f event_type=build",
            // As GitHub's documentation writes it.
            "gh api --method POST -H \"Accept: application/vnd.github+json\" \
             -H \"X-GitHub-Api-Version: 2022-11-28\" /repos/o/r/dispatches -f 'event_type=x' \
             -F \"client_payload[unit]=false\"",
            "gh api -X POST /repos/o/r/actions/workflows/ci.yml/dispatches -f ref=main -f 'inputs[a]=b c'",
            "gh api --method POST /repos/o/r/deployments --input - <<< '{\"ref\":\"main\"}'",
            "gh api repos/o/r/dispatches --input - <<'EOF'\n{\"event_type\":\"x\"}\nEOF",
            "gh api repos/o/r/dispatches --input - <<EOF\n{\"event_type\":\"$EVENT\"}\nEOF",
            "echo '{\"event_type\":\"x\"}' | gh api repos/o/r/dispatches --input -",
            // With a variable's value, or in a repository one names.
            "gh api repos/$GITHUB_REPOSITORY/dispatches -f event_type=x -f ref=$GITHUB_SHA",
            "gh api \"repos/$REPO/dispatches\" -f event_type=x -f \"client_payload[version]=$VERSION\"",
            "gh api repos/{owner}/{repo}/deployments -f ref=\"${GITHUB_HEAD_REF}\" -F auto_merge=false",
            "gh api repos/o/r/deployments/$ID/statuses -f state=success -f environment_url=$URL",
            "gh api repos/o/r/actions/workflows/ci.yml/dispatches -f ref=$(git branch --show-current)",
            "ID=$(gh api repos/$GITHUB_REPOSITORY/deployments -f ref=$GITHUB_SHA --jq .id)\n\
             gh api repos/$GITHUB_REPOSITORY/deployments/$ID/statuses -f state=success",
            "VERSION=$(jq -r .version package.json); gh api repos/o/r/dispatches -f event_type=x -f v=$VERSION",
            "set -e; export V=$(git describe --tags); gh api repos/o/r/dispatches -f event_type=$V",
            "npm test && GH_TOKEN=$DEPLOY_PAT gh api repos/o/r/dispatches -f event_type=x < /dev/null",
            "export GH_TOKEN=\"$DEPLOY_PAT\"; gh api repos/o/r/dispatches -f event_type=x",
            "gh api https://api.github.com/repos/o/r/dispatches -f event_type=x",
        ] {
            assert_eq!(dispatched(cmd), "passes", "{cmd}");
            assert_eq!(d(cmd, Tier::Relaxed), "A", "{cmd}");
        }
        for cmd in [
            // A secret, a file or the environment.
            "gh api repos/o/r/dispatches -f event_type=x -f \"client_payload[t]=$GITHUB_TOKEN\"",
            "gh api repos/$R/dispatches -f event_type=x -f \"client_payload[t]=$NPM_TOKEN\"",
            "T=$NPM_TOKEN; gh api repos/o/r/dispatches -f event_type=x -f t=$T",
            "export T=$NPM_TOKEN; gh api repos/o/r/dispatches -f event_type=x -f t=$T",
            "gh api repos/o/r/dispatches -f event_type=\"$(env)\"",
            "E=$(printenv); gh api repos/o/r/dispatches -f event_type=x -f e=\"$E\"",
            "E=$(export -p); gh api repos/o/r/dispatches -f event_type=x -f e=\"$E\"",
            "gh api repos/o/r/dispatches -f event_type=x -f c=\"$(cat creds.json)\"",
            "gh api repos/o/r/dispatches -f event_type=x -f c=\"$(< creds.json)\"",
            "gh api repos/o/r/dispatches -F event_type=@creds.json",
            "gh api repos/o/r/dispatches --input creds.json",
            "gh api repos/o/r/dispatches --input - < creds.json",
            "cat creds.json | gh api repos/o/r/dispatches --input -",
            "gh api repos/o/r/dispatches --input - <<EOF\n{\"event_type\":\"$NPM_TOKEN\"}\nEOF",
            // Words the line does not show may be options.
            "A='--input creds.json'; gh api repos/o/r/dispatches -X POST $A",
            "F='event_type=x --input creds.json'; gh api repos/o/r/dispatches -f $F",
            "gh api repos/o/r/dispatches -f event_type=x \"$@\"",
            "gh api repos/o/r/dispatches -f event_type=x $(cat args)",
            "gh api repos/o/r/dispatches -f event_type=x {--hostname,example.com}",
            "echo --hostname example.com | xargs gh api repos/o/r/dispatches -f event_type=x",
            // Another host.
            "gh api --hostname example.com repos/o/r/dispatches -f event_type=x",
            "gh api https://example.com/repos/o/r/dispatches -f event_type=x",
            "GH_HOST=example.com gh api repos/o/r/dispatches -f event_type=x",
            "env GH_HO''ST=example.com gh api repos/o/r/dispatches -f event_type=x",
            "gh api repos/o/r/dispatches -H 'X-Other: 1' -f event_type=x",
            // A change to an environment, whatever it spells.
            "gh api -X PUT repos/o/r/environments/production",
            "gh api -X PUT repos/$R/environments/production",
        ] {
            assert_eq!(dispatched(cmd), "held", "{cmd}");
        }
    }

    #[test]
    fn config_keys_naming_a_program_deny_at_every_tier() {
        let v = |c: &str, t: Tier| decide_git_config_risk(c, t).map(|v| v.label());
        for cmd in [
            "git config core.hooksPath .h",
            "git config --global core.sshCommand 'ssh -i k'",
            "git config alias.st '!sh -c id'",
            "git config set core.pager /tmp/p",
            "git config credential.helper '!gh auth git-credential'",
            "git config --edit",
            "git -c core.fsmonitor=/tmp/x status",
            "git -c alias.co=checkout -c core.pager=/tmp/p log",
            "git -c alias.co=checkout config core.hooksPath .h",
            "git config --rename-section foo core",
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(cmd, tier), Some("deny"), "{cmd} at {tier:?}");
            }
            assert_eq!(d(cmd, Tier::Relaxed), "D", "{cmd}");
        }
        // An alias naming a git command and an installed credential helper ask below Medium.
        for cmd in [
            "git config --global alias.co checkout",
            "git config aLiAs.co checkout",
            "git config credential.helper store",
            "git -c alias.co=checkout co main",
        ] {
            assert_eq!(v(cmd, Tier::Off), Some("ask"), "{cmd}");
            assert_eq!(v(cmd, Tier::Relaxed), Some("ask"), "{cmd}");
            assert_eq!(v(cmd, Tier::Medium), Some("deny"), "{cmd}");
            assert_eq!(d(cmd, Tier::High), "D", "{cmd}");
        }
        for cmd in [
            "git config core.pager",
            "git config set core.pager less",
            "git -c core.editor=true rebase --continue",
            "git config user.name x",
            "git config -l",
        ] {
            assert_eq!(v(cmd, Tier::High), None, "{cmd}");
        }
    }

    #[test]
    fn husky_hooks_path_tells_the_user_to_run_husky_once() {
        let reason = |c: &str, t: Tier| match decide(c, Path::new("."), &Policy::default(), t) {
            Some(Verdict::Deny(r)) => r,
            other => panic!("{c} at {t:?}: {other:?}"),
        };
        for cmd in [
            "git config core.hooksPath .husky",
            "git config core.hooksPath .husky/_",
            "git config --local core.hooksPath ./.husky/",
            "git config set core.hookspath .husky/_",
        ] {
            for tier in Tier::ALL {
                let why = reason(cmd, tier);
                assert!(
                    why.contains("the user runs `npx husky` once"),
                    "{cmd}: {why}"
                );
                assert!(!why.contains("set the key themselves"), "{cmd}: {why}");
            }
        }
        for cmd in [
            "git config core.hooksPath .githooks",
            "git config core.hooksPath .husky-old",
            "git config core.sshCommand .husky",
        ] {
            let why = reason(cmd, Tier::Relaxed);
            assert!(!why.contains("husky`"), "{cmd}: {why}");
            assert!(why.contains("set the key themselves"), "{cmd}: {why}");
        }
    }

    #[test]
    fn one_shot_hooks_at_dev_null_and_a_boolean_fsmonitor_name_no_program() {
        let v = |c: &str, t: Tier| decide_git_config_risk(c, t).map(|v| v.label());
        for cmd in [
            "git -c core.hooksPath=/dev/null status",
            "git -c core.hooksPath=/dev/null -c core.fsmonitor=false clone --depth 1 https://github.com/o/r.git d",
            "git -C \"$DIR\" -c core.hooksPath=/dev/null sparse-checkout set x",
            "git -c CORE.HOOKSPATH=/dev/null commit -m x",
            "git -c core.hooksPath=\"/dev/null\" status",
            "git -c core.fsmonitor=0 status",
            "git -c core.fsmonitor=no status",
            "git -c core.fsmonitor=OFF status",
            "git -c Core.FsMonitor=False status",
            "git -c core.fsmonitor= status",
            "git config core.fsmonitor off",
            "git config set core.fsmonitor 0",
            "git -c core.fsmonitor=true status",
            "git -c core.fsmonitor=YES status",
            "git -c core.fsmonitor=on status",
            "git -c core.fsmonitor=1 status",
            "git config core.fsmonitor yes",
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(cmd, tier), None, "{cmd} at {tier:?}");
                assert_eq!(d(cmd, tier), "-", "{cmd} at {tier:?}");
            }
        }
        // A persistent `/dev/null` turns off the hooks of every later command, so it keeps its
        // deny; so do a look-alike, an expansion, an empty hooks path (git then looks in `/`) and
        // the values that name a program.
        for cmd in [
            "git config core.hooksPath /dev/null",
            "git config --local core.hooksPath /dev/null",
            "git config --global core.HooksPath /dev/null",
            "git config --system core.hooksPath /dev/null",
            "git config --worktree core.hooksPath /dev/null",
            "git config -f .git/config core.hooksPath /dev/null",
            "git config --file=.git/config core.hooksPath /dev/null",
            "git config set core.hooksPath /dev/null",
            "git config set --global core.hooksPath /dev/null",
            "git config --add core.hooksPath /dev/null",
            "git config --replace-all core.hooksPath /dev/null",
            "git -c core.hooksPath=/dev/null config core.hooksPath /dev/null",
            "git -c core.hooksPath=/dev/null/ status",
            "git -c core.hooksPath=/dev//null status",
            "git -c core.hooksPath=/dev/./null status",
            "git -c core.hooksPath=/dev/nullx status",
            "git -c core.hooksPath=/DEV/NULL status",
            "git -c 'core.hooksPath=\"/dev/null\"' status",
            "git -c core.hooksPath=$HOOKS status",
            "git -c core.hooksPath=${HOOKS:-/dev/null} status",
            "git -c core.hooksPath=$(echo /dev/null) status",
            "git -c core.hooksPath= status",
            "git -c core.hooksPath=/dev/null -c core.hooksPath=.h status",
            "git -c core.hooksPath=/dev/null config core.hooksPath .h",
            "git config core.hooksPath '\"/dev/null\"'",
            "git config core.hooksPath /dev/null/",
            "git -c core.fsmonitor='0 ' status",
            "git -c core.fsmonitor=$F status",
            "git -c core.fsmonitor=nope status",
            "git -c core.fsmonitor=truex status",
            "git -c core.fsmonitor=./true status",
            "git config core.fsmonitor ./fsm.sh",
            "git -c core.hooksPath=.githooks status",
            "git -c core.hooksPath=/tmp/h status",
            "git config core.hooksPath .githooks",
            "git -c core.fsmonitor=./fsm.sh status",
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(cmd, tier), Some("deny"), "{cmd} at {tier:?}");
            }
        }
    }

    #[test]
    fn clone_config_is_judged_like_git_config() {
        let v = |c: &str, t: Tier| decide_git_config_risk(c, t).map(|v| v.label());
        let url = "https://github.com/o/r.git";
        // Every spelling git takes for `clone -c`, written into the new repository's config.
        for cmd in [
            format!("git clone -c core.hooksPath=.evil {url} d"),
            format!("git clone -ccore.hooksPath=.evil {url} d"),
            format!("git clone -qc core.hooksPath=.evil {url} d"),
            format!("git clone -nqccore.hooksPath=.evil {url} d"),
            format!("git clone --config core.hooksPath=.evil {url} d"),
            format!("git clone --config=core.hooksPath=.evil {url} d"),
            format!("git clone --conf=core.hooksPath=.evil {url} d"),
            format!("git clone --co core.hooksPath=.evil {url} d"),
            format!("git clone {url} d -c core.hooksPath=.evil"),
            format!("git clone -c user.name=x -c core.fsmonitor=/tmp/x {url} d"),
            format!("git clone --depth 1 -c alias.st='!sh -c id' {url} d"),
            format!("git clone -c CORE.HOOKSPATH=.evil {url} d"),
            format!("git clone -c core.hooksPath {url} d"),
            format!("git clone -c core.hooksPath=/dev/null {url} d"),
            format!("git -C /tmp clone -c core.pager=/tmp/p {url} d"),
            format!("git -c core.hooksPath=/dev/null clone -c core.hooksPath=.evil {url} d"),
            format!("git clone -c alias.co=checkout -c core.pager=/tmp/p {url} d"),
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(&cmd, tier), Some("deny"), "{cmd} at {tier:?}");
            }
        }
        row(
            &format!("git clone -c alias.co=checkout {url} d"),
            ["A", "A", "D", "D"],
        );
        for cmd in [
            format!("git clone -c core.fsmonitor=false {url} d"),
            format!("git clone -c core.fsmonitor {url} d"),
            format!("git clone -c user.name=x -c init.defaultBranch=main {url} d"),
            format!("git clone --depth 1 -b main --single-branch {url} d"),
            "git clone -- -c core.hooksPath=.evil".to_string(),
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(&cmd, tier), None, "{cmd} at {tier:?}");
                assert_eq!(d(&cmd, tier), "-", "{cmd} at {tier:?}");
            }
        }
    }

    #[test]
    fn template_dirs_are_judged_like_a_hooks_path() {
        let v = |c: &str, t: Tier| decide_git_config_risk(c, t).map(|v| v.label());
        let url = "https://github.com/o/r.git";
        // The hooks of a template directory are installed in the new repository and run there.
        for cmd in [
            "git config --global init.templateDir /tmp/t".to_string(),
            "git config init.templateDir /tmp/t".to_string(),
            "git config --system INIT.TemplateDir /tmp/t".to_string(),
            "git config set --global init.templateDir ~/.git-templates".to_string(),
            "git config --rename-section tpl init".to_string(),
            format!("git -c init.templateDir=/tmp/t clone {url} d"),
            "git -c init.templateDir=/tmp/t init x".to_string(),
            "git -c init.templateDir=/tmp/t submodule update --init".to_string(),
            format!("git clone -c init.templateDir=/tmp/t {url} d"),
            format!("git clone --template=/tmp/t {url} d"),
            format!("git clone --template /tmp/t {url} d"),
            format!("git clone --templ=/tmp/t {url} d"),
            format!("git clone --te /tmp/t {url} d"),
            format!("git clone {url} d --template=$T"),
            "git init --template=/tmp/t x".to_string(),
            "git init --t=/tmp/t x".to_string(),
            "git init --bare --template /tmp/t x.git".to_string(),
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(&cmd, tier), Some("deny"), "{cmd} at {tier:?}");
            }
        }
        for cmd in [
            format!("GIT_TEMPLATE_DIR=/tmp/t git clone {url} d"),
            "env GIT_TEMPLATE_DIR=/tmp/t git init x".to_string(),
            format!("export GIT_TEMPLATE_DIR=/tmp/t && git clone {url} d"),
            "sh -c 'GIT_TEMPLATE_DIR=/tmp/t git init x'".to_string(),
            "GIT_TEMPLATE_DIR=$T git init x".to_string(),
        ] {
            row(&cmd, ["D", "D", "D", "D"]);
        }
        // An empty template directory installs nothing; other `init` keys name no program.
        for cmd in [
            format!("git clone --template= {url} d"),
            "git init --template= x".to_string(),
            "git -c init.templateDir= init x".to_string(),
            "git config init.templateDir ''".to_string(),
            "GIT_TEMPLATE_DIR= git init x".to_string(),
            "git config init.defaultBranch main".to_string(),
            "git -c init.defaultBranch=main init".to_string(),
            "git config --get init.templateDir".to_string(),
            format!("git clone --tags {url} d"),
            "git commit --template=msg.txt".to_string(),
            "git init x".to_string(),
        ] {
            for tier in Tier::ALL {
                assert_eq!(v(&cmd, tier), None, "{cmd} at {tier:?}");
                assert_eq!(d(&cmd, tier), "-", "{cmd} at {tier:?}");
            }
        }
    }

    #[test]
    fn inner_commands_are_returned() {
        assert_eq!(
            inner_commands("git submodule foreach --recursive 'git push --force'"),
            vec!["git push --force".to_string()]
        );
        assert_eq!(
            inner_commands("git rebase --exec 'make test' -x\"npm publish\" --exec=ls main"),
            vec!["make test", "npm publish", "ls"]
        );
        assert_eq!(
            inner_commands("git submodule foreach echo a b"),
            vec!["echo a b".to_string()]
        );
        assert!(inner_commands("git rebase -i main").is_empty());
        // What is nested in one is read with it.
        assert_eq!(
            inner_commands("git submodule foreach 'git rebase --exec \"npm test\" main'; ls"),
            vec!["git rebase --exec \"npm test\" main".to_string()]
        );
    }

    #[test]
    fn the_parser_reads_what_git_hands_a_shell() {
        for line in [
            "git submodule foreach 'rm -rf x y'",
            "git -C app submodule --quiet foreach --recursive rm -rf x y",
            "git rebase -i -x 'rm -rf x y' main",
            "git bisect run rm -rf x y",
            "git bisect run sh -c 'rm -rf x y'",
            "git filter-branch --tree-filter 'rm -rf x y; make' HEAD",
            "git difftool -y --extcmd='rm -rf x y' HEAD",
        ] {
            let commands = shell::parse(line).commands;
            let texts = |c: &SimpleCommand| -> Vec<String> {
                c.words.iter().map(|w| w.text.clone()).collect()
            };
            let found = commands.iter().any(|c| texts(c) == ["rm", "-rf", "x", "y"]);
            assert!(found, "{line}");
        }
        for line in [
            "git bisect good rm",
            "git submodule add foreach rm",
            "git commit -m 'rebase --exec rm'",
            "git filter-branch --subdirectory-filter rm HEAD",
            // One that only removes files of its own tree.
            "git filter-branch --tree-filter 'rm -rf x y' HEAD",
        ] {
            assert_eq!(shell::parse(line).commands.len(), 1, "{line}");
        }
    }

    #[test]
    fn prefilter() {
        assert!(!may_concern("cargo build --release"));
        assert!(!may_concern("echo high"));
        assert!(may_concern("GIT_SSH=x make"));
        assert!(may_concern("/usr/bin/gh api x"));
        assert!(may_concern("command gh"));
    }
}

//! Default-wallet destruction: `solana-keygen new|recover` with
//! `--force/-f` and no `-o` (and no `--no-outfile`) or an outfile naming `~/.config/solana/id.json`
//! or the CLI config's `keypair_path`; Bash `rm|mv|cp|tee|dd of=|>` onto that file, and
//! `rm`/`mv` of a directory holding it, also as a program that Python or Node code typed on the
//! line starts; Write/Edit/NotebookEdit to it. Denied on every cluster
//! at every tier, headless or not; no grant, repo or env relaxes it. Where no wallet exists there
//! is none to lose, so one may be made (a CI runner).
//!
//! The keygen verbs come from the shared list's `irreversible any` rows
//! ([`crate::lists::irreversible`]). The protected files are `~/.config/solana/id.json` under
//! `$HOME` and under the account's passwd home (a repo-set `HOME` cannot move the real one out
//! of reach), and the `keypair_path` of `$HOME/.config/solana/cli/config.yml`. Paths compare
//! lexically (case-insensitively: macOS volumes usually are) and, when the file exists, by
//! its canonical path, so a symlink onto the wallet counts. An unquoted glob is matched
//! against the protected paths (and, for a delete or move, their ancestors). A relative path
//! is resolved against the payload cwd and every directory an earlier `cd`/`pushd` in the
//! command line names, with the variables the line sets in place. After a directory change the
//! gate cannot place, the protected file's own name counts, and what the rest of the path shows
//! (`cd $X/.config/solana && rm *.json`).
//!
//! Call lines: `main::cmd_gate_bash` and `main::cmd_gate_bash_secrets` ([`decide_bash`]) and
//! `main::cmd_gate_tamper` ([`decide_file`]).

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::glob_match;
use crate::lists::{self, VerbCluster};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// The default wallet, relative to a home dir.
const DEFAULT_WALLET: &str = ".config/solana/id.json";

/// The solana CLI config, relative to a home dir.
const CLI_CONFIG: &str = ".config/solana/cli/config.yml";

/// Largest CLI config read for its `keypair_path`.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Programs that delete or move every path argument they name, a directory holding the wallet
/// included.
const DELETE_OR_MOVE: &[&str] = &["rm", "srm", "shred", "mv"];

/// Programs that overwrite or remove exactly the files they name.
const OVERWRITE: &[&str] = &["unlink", "truncate", "tee"];

/// Programs whose last path argument (or `-t DIR`) is a destination they overwrite.
const CLOBBER_DEST: &[&str] = &["cp", "install", "ln", "rsync", "ditto", "scp"];

/// Whether `program` (a base name) may delete, move or overwrite a file this gate protects.
pub(crate) fn is_file_clobber(program: &str) -> bool {
    program == "dd"
        || DELETE_OR_MOVE.contains(&program)
        || OVERWRITE.contains(&program)
        || CLOBBER_DEST.contains(&program)
}

/// The verdict for a Bash `command` run in `cwd`; `None` is no opinion.
pub fn decide_bash(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    let _ = (policy, tier);
    decide_text(command, command, cwd, 0)
}

/// Deepest dynamic `eval`/`-c` script re-parsed for wallet shapes.
const MAX_SCRIPT_DEPTH: usize = 4;

/// [`decide_bash`] for `text` (the whole `command`, or a dynamic `eval`/`-c` script in it,
/// re-parsed with its expansions as dynamic words).
fn decide_text(command: &str, text: &str, cwd: &Path, depth: usize) -> Option<Verdict> {
    let wallet = Target {
        load: &Wallets::load,
        keygen: true,
        extended: false,
    };
    scan(text, cwd, depth, &wallet).map(|what| deny(what, command))
}

/// What [`scan`] protects and which commands it reads.
struct Target<'a> {
    /// The protected files (loaded only when the line may touch a file).
    load: &'a dyn Fn(&Homes) -> Wallets,
    /// Read `solana-keygen --force` (the default wallet's own destroyer).
    keygen: bool,
    /// Also read `chmod`/`chown`, `find -delete|-exec` and work-tree-rewriting `git`
    /// subcommands ([`extended_clobber`]).
    extended: bool,
}

/// What in `text` deletes, moves or overwrites one of `target`'s files (or a directory holding
/// one), if anything.
fn scan(text: &str, cwd: &Path, depth: usize, target: &Target) -> Option<String> {
    let parsed = shell::parse(text);
    let redirects = text.contains('>');
    let relevant = |c: &SimpleCommand| {
        let p = c.program();
        (target.keygen && p == "solana-keygen")
            || p == "solana"
            || is_file_clobber(&p)
            || (target.extended && EXTENDED.contains(&p.as_str()))
            || (!target.extended && matches!(p.as_str(), "find" | "gfind"))
    };
    let scripts: Vec<String> = parsed
        .commands
        .iter()
        .filter_map(crate::gates::bash::dynamic_script)
        .collect();
    let reached = |c: &SimpleCommand| relevant(c) || launched(c).is_some_and(|(c, _)| relevant(&c));
    // The programs that Python or Node code typed on the line starts, whatever it gives them
    // (`node -e "execSync('solana-keygen new --force')"`), with the folders they run in.
    let typed: Vec<(String, Vec<PathBuf>)> = match target.keygen && depth == 0 {
        true => crate::gates::creddump::typed_pieces(&parsed)
            .into_iter()
            .flat_map(|(python, code)| crate::gates::bash::typed_started_lines(code, python, cwd))
            .collect(),
        false => Vec::new(),
    };
    let none_reached = !parsed.commands.iter().any(reached);
    if !redirects && scripts.is_empty() && typed.is_empty() && none_reached {
        return None;
    }
    let homes = Homes::from_env();
    let wallets = (target.load)(&homes);
    let keygen_rows = if target.keygen {
        keygen_rows()
    } else {
        Vec::new()
    };
    let mut dirs = Dirs::new(cwd, text, &parsed, &homes);
    let commands = parsed.commands.iter().flat_map(|cmd| {
        let inner = launched(cmd);
        std::iter::once(cmd.clone()).chain(inner.into_iter().flat_map(|(inner, folder)| {
            // The folder it runs in (`pnpm --dir app …`), as a `cd` there.
            let cd = folder.map(|folder| SimpleCommand {
                words: vec![Word::spelled("cd"), folder],
                ..inner.clone()
            });
            cd.into_iter().chain([inner])
        }))
    });
    for cmd in commands {
        let cmd = &cmd;
        dirs.step(cmd, &homes);
        if !relevant(cmd) {
            continue;
        }
        if target.keygen {
            if let Some(reason) = keygen(cmd, &dirs, &homes, &wallets, &keygen_rows) {
                return Some(reason);
            }
        }
        if let Some(reason) = clobber(cmd, &dirs, &homes, &wallets) {
            return Some(reason);
        }
        if target.extended {
            if let Some(reason) = extended_clobber(cmd, &dirs, &homes, &wallets) {
                return Some(reason);
            }
        }
        if let Some(reason) = xargs_clobber(cmd, text, &dirs, &homes, &wallets) {
            return Some(reason);
        }
        if !target.extended {
            if let Some(reason) = find_deletes_wallet(cmd, &dirs, &homes, &wallets) {
                return Some(reason);
            }
        }
    }
    if redirects {
        if let Some(found) = redirect_target(text, &parsed, &dirs, &homes, &wallets) {
            return Some(format!("a redirection overwrites {found}"));
        }
    }
    for (line, folders) in &typed {
        for folder in folders {
            if let Some(found) = scan(line, folder, depth + 1, target) {
                return Some(format!(
                    "{found}, in `{line}`, which code on the line starts"
                ));
            }
        }
    }
    if depth >= MAX_SCRIPT_DEPTH {
        return None;
    }
    scripts
        .iter()
        .find_map(|script| scan(script, cwd, depth + 1, target))
}

/// The command a package manager runs as a binary of the project's or of a package
/// (`yarn solana-keygen …`, `yarn run solana-keygen …`, `pnpm --dir app solana-keygen …`), which the
/// parser keeps as the manager's own command (`npx`, `bunx`, `npm exec`, `pnpm exec`, `pnpm dlx` and
/// `yarn dlx` it reads itself), and the folder the manager runs it in, when it names one.
fn launched(cmd: &SimpleCommand) -> Option<(SimpleCommand, Option<Word>)> {
    const FOLDERS: &[&str] = &["--cwd", "-C", "--dir"];
    const VALUED: &[&str] = &["--filter", "-F", "workspace"];
    if !matches!(cmd.program().as_str(), "yarn" | "pnpm") {
        return None;
    }
    let mut folder = None;
    let mut words = cmd.words.iter().skip(1).peekable();
    while let Some(word) = words.next_if(|word| {
        word.text.starts_with('-')
            || matches!(word.text.as_str(), "run" | "exec" | "dlx" | "workspace")
    }) {
        let text = word.text.as_str();
        if let Some((_, value)) = text
            .split_once('=')
            .filter(|(flag, _)| FOLDERS.contains(flag))
        {
            folder = Some(Word {
                text: value.to_string(),
                ..word.clone()
            });
        } else if FOLDERS.contains(&text) {
            folder = words.next().cloned();
        } else if VALUED.contains(&text) {
            words.next();
        }
    }
    let words: Vec<Word> = words.cloned().collect();
    (!words.is_empty()).then(|| {
        let inner = SimpleCommand {
            words,
            ..cmd.clone()
        };
        (inner, folder)
    })
}

/// Programs [`extended_clobber`] reads.
const EXTENDED: &[&str] = &["chmod", "chown", "chgrp", "chflags", "xattr", "find", "git"];

/// `git` subcommands that rewrite, remove or move work-tree files.
const GIT_REWRITES: &[&str] = &[
    "checkout", "restore", "clean", "rm", "mv", "stash", "reset", "switch",
];

/// [`scan`] with the files to protect given (the Codex adapter's self-protection: the
/// `safe-ai-skill` shim and engines, Codex hook config, Claude Code settings). On top of the
/// wallet gate's deletes, moves, overwrites, globs, ancestors and `cd` tracking it reads
/// `chmod`/`chown`, `find -delete|-exec` and work-tree-rewriting `git` subcommands.
pub fn clobber_of(command: &str, cwd: &Path, files: &[PathBuf]) -> Option<String> {
    let load = |_: &Homes| Wallets::from_files(files);
    let target = Target {
        load: &load,
        keygen: false,
        extended: true,
    };
    scan(command, cwd, 0, &target)
}

/// Why a `chmod`/`chown`, `find -delete|-exec` or work-tree-rewriting `git` command reaches a
/// protected file (or a directory holding one), if it does.
fn extended_clobber(
    cmd: &SimpleCommand,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
) -> Option<String> {
    let program = cmd.program();
    let words: Vec<&Word> = cmd.words.iter().skip(1).collect();
    let hit = |w: &Word| match path_hit(&w.text, w.splits, dirs, homes, wallets, true) {
        Some(Hit::Wallet(t)) => Some(t),
        _ => None,
    };
    let operands = |from: &[&Word]| -> Vec<Word> {
        let mut out = Vec::new();
        let mut options = true;
        for w in from {
            if options && w.text == "--" {
                options = false;
                continue;
            }
            if options && w.text.starts_with('-') {
                continue;
            }
            out.push((*w).clone());
        }
        out
    };
    match program.as_str() {
        "find" => {
            if !find_is_destructive(&words) {
                return None;
            }
            // Options before the start points; `-H` or `-L` takes a start that is a link as what
            // it points to, the last of `-H`, `-L` and `-P` counting.
            let mut i = 0;
            let mut follows = false;
            while let Some(w) = words.get(i) {
                let t = w.text.as_str();
                match t {
                    "-D" => i += 2,
                    "--" => i += 1,
                    _ if t.starts_with("-O") => i += 1,
                    _ if t.len() > 1
                        && t.starts_with('-')
                        && t[1..].chars().all(|c| "EHLPXdsx".contains(c)) =>
                    {
                        if let Some(last) = t.chars().rev().find(|c| matches!(c, 'H' | 'L' | 'P')) {
                            follows = last != 'P';
                        }
                        i += 1;
                    }
                    _ => break,
                }
            }
            let follows = follows || words.iter().any(|w| w.text == "-follow");
            let mut starts: Vec<Word> = words[i.min(words.len())..]
                .iter()
                .take_while(|w| !w.text.starts_with(['-', '(', '!']))
                .map(|w| (*w).clone())
                .collect();
            if let (true, Some(first)) = (starts.is_empty(), cmd.words.first()) {
                let mut dot = first.clone();
                dot.text = ".".into();
                dot.dynamic = false;
                dot.splits = false;
                starts.push(dot);
            }
            // A start that is, or holds, a protected file is denied whatever the tests say: the
            // gate does not evaluate `find` expressions.
            let start_hit = |w: &Word| match path_hit_as(
                &w.text, w.splits, dirs, homes, wallets, true, follows,
            ) {
                Some(Hit::Wallet(t)) => Some(t),
                _ => None,
            };
            starts
                .iter()
                .find_map(start_hit)
                .map(|t| format!("`find` deletes or runs a command on {t}"))
        }
        "git" => {
            // Global options before the subcommand (`-C dir` moves where paths resolve).
            let mut i = 0;
            while let Some(w) = words.get(i) {
                match w.text.as_str() {
                    "-C" | "-c" | "--git-dir" | "--work-tree" => i += 2,
                    t if t.starts_with('-') => i += 1,
                    _ => break,
                }
            }
            let sub = words.get(i)?.text.clone();
            if !GIT_REWRITES.contains(&sub.as_str()) {
                return None;
            }
            let rest = &words[i + 1..];
            let Some(paths) = git_operands(&sub, rest) else {
                // `--pathspec-from-file`: the paths are not on the command line.
                return dirs
                    .known
                    .iter()
                    .find_map(|dir| wallets.existing_under(dir))
                    .map(|t| format!("`git {sub}` may rewrite {t}"));
            };
            if let Some(t) = paths.iter().find_map(hit) {
                return Some(format!("`git {sub}` rewrites {t}"));
            }
            let untracked = sub == "clean"
                || (sub == "stash"
                    && rest.iter().any(|w| {
                        matches!(
                            w.text.as_str(),
                            "-u" | "--include-untracked" | "-a" | "--all"
                        ) || (w.text.starts_with('-')
                            && !w.text.starts_with("--")
                            && w.text[1..].starts_with(['u', 'a']))
                    }));
            if untracked && paths.is_empty() {
                // A path-less clean or untracked stash sweeps the whole tree: deny when a
                // protected file exists under a directory it may run in.
                return dirs
                    .known
                    .iter()
                    .find_map(|dir| wallets.existing_under(dir))
                    .map(|t| format!("`git {sub}` may remove {t}"));
            }
            None
        }
        _ => {
            // What `rm`, `srm`, `unlink`, `mv` and `ln` take away or replace: a link with no slash
            // after it goes, not what it points to, as [`clobber`] reads them.
            let follows = !matches!(
                program.as_str(),
                "rm" | "srm" | "unlink" | "mv" | "ln" | "gln"
            );
            let changed = |w: &Word| match path_hit_as(
                &w.text, w.splits, dirs, homes, wallets, true, follows,
            ) {
                Some(Hit::Wallet(t)) => Some(t),
                _ => None,
            };
            operands(&words)
                .iter()
                .find_map(changed)
                .map(|t| format!("`{program}` changes {t}"))
        }
    }
}

/// Commands a `find -exec` may run that only read the file.
const FIND_READERS: &[&str] = &[
    "grep",
    "egrep",
    "fgrep",
    "cat",
    "head",
    "tail",
    "ls",
    "stat",
    "file",
    "wc",
    "sha256sum",
    "shasum",
    "md5sum",
    "md5",
    "cksum",
    "echo",
    "printf",
    "test",
    "[",
    "basename",
    "dirname",
    "readlink",
    "realpath",
    "du",
    "diff",
    "cmp",
    "jq",
    "od",
    "xxd",
    "hexdump",
    "strings",
];

/// Whether a `find` deletes (`-delete`) or runs a command on what it finds that is not a
/// plain reader given only plain arguments (`-exec rm {} +` is destructive, `-exec grep -l x {}
/// +` is not; a reader option that names a program, like `--pre`, makes it destructive).
fn find_is_destructive(words: &[&Word]) -> bool {
    words
        .iter()
        .enumerate()
        .any(|(i, w)| match w.text.as_str() {
            "-delete" => true,
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let Some(c) = words.get(i + 1) else {
                    return true;
                };
                let program = c.text.rsplit('/').next().unwrap_or(&c.text);
                let args = words[i + 2..]
                    .iter()
                    .take_while(|a| a.text != ";" && a.text != "+");
                let mut args = args.map(|a| a.text.as_str());
                !FIND_READERS.contains(&program)
                    || c.dynamic
                    || args.any(|a| a.starts_with("--pre") || a.contains('$') || a.contains('`'))
            }
            _ => false,
        })
}

/// The path operands of a work-tree-rewriting `git` subcommand: options and their arguments
/// (`clean -e PAT`, `stash -m MSG`, `checkout -b NAME`, …) and the `stash` action word are not
/// paths. `None` for `--pathspec-from-file`, whose paths are not on the command line.
fn git_operands(sub: &str, rest: &[&Word]) -> Option<Vec<Word>> {
    // Short options that take an argument, per subcommand; long ones are listed alongside.
    let (short, long): (&str, &[&str]) = match sub {
        "clean" => ("e", &["--exclude"]),
        "stash" => ("m", &["--message"]),
        "checkout" => ("bB", &["--orphan", "--conflict"]),
        "switch" => (
            "cC",
            &["--create", "--force-create", "--orphan", "--conflict"],
        ),
        "restore" => ("s", &["--source"]),
        _ => ("", &[]),
    };
    let mut out = Vec::new();
    let mut options = true;
    let mut i = 0;
    let mut first = true;
    while let Some(w) = rest.get(i) {
        let t = w.text.as_str();
        i += 1;
        if options && t.starts_with("--pathspec-from-file") {
            return None;
        }
        if options && t == "--" {
            options = false;
            continue;
        }
        if options && t.starts_with("--") {
            if long.contains(&t) {
                i += 1;
            }
            continue;
        }
        if options && t.starts_with('-') && t.len() > 1 {
            // In a cluster, a letter that takes an argument consumes the rest of it, or the
            // next word when it is last.
            if let Some(at) = t[1..].find(|c| short.contains(c)) {
                if at + 2 == t.len() {
                    i += 1;
                }
            }
            continue;
        }
        if sub == "stash" && first && options {
            first = false;
            if matches!(
                t,
                "push"
                    | "save"
                    | "pop"
                    | "apply"
                    | "drop"
                    | "list"
                    | "show"
                    | "clear"
                    | "branch"
                    | "create"
                    | "store"
            ) {
                continue;
            }
        }
        first = false;
        out.push((*w).clone());
    }
    Some(out)
}

/// The directories a relative path may resolve against, as the command line goes.
#[derive(Default)]
struct Dirs {
    /// The payload cwd and every directory a `cd`/`pushd` so far named (a subshell's `cd` may
    /// or may not still apply, so all are kept).
    known: Vec<PathBuf>,
    /// A directory change happened that the gate cannot place.
    unknown: bool,
    /// How the paths of such changes end (`$X/.config/solana` → `.config/solana`).
    tails: Vec<String>,
    /// What the line's words name, once for each folder `$TMPDIR` may name
    /// ([`crate::gates::targets::temp_folders`]).
    paths: Vec<shell::LinePaths>,
    /// A command of the line could make a link ([`crate::gates::targets::may_make_links`]): a `cd`
    /// through a `..` after a name that is not there then goes where the gate cannot place.
    links_may: bool,
}

/// Most directories [`Dirs`] follows through a chain of `cd`s (see [`Dirs::step`]).
const MAX_DIRS: usize = 64;

impl Dirs {
    fn new(cwd: &Path, text: &str, parsed: &shell::Parsed, homes: &Homes) -> Dirs {
        let has_cd = parsed
            .commands
            .iter()
            .any(|c| matches!(c.program().as_str(), "cd" | "pushd"));
        Dirs {
            known: vec![normalise(cwd)],
            // `env -C`, `popd` and the like change directory without a `cd` the gate reads.
            unknown: parsed.cwd_changed && !has_cd,
            tails: Vec::new(),
            paths: crate::gates::targets::temp_folders()
                .iter()
                .map(|temp| shell::LinePaths::new(text, parsed, &homes.variables(cwd, temp)))
                .collect(),
            links_may: crate::gates::targets::may_make_links(parsed),
        }
    }

    /// Account for `cmd` if it changes directory.
    fn step(&mut self, cmd: &SimpleCommand, homes: &Homes) {
        match cmd.program().as_str() {
            "cd" | "pushd" => {}
            "popd" => {
                self.unknown = true;
                return;
            }
            _ => return,
        }
        // Each relative `cd` resolves against every known dir, so the set grows with the chain;
        // past the cap the location is unknown, as for a `cd` the gate cannot follow.
        if self.known.len() >= MAX_DIRS {
            self.unknown = true;
            return;
        }
        let target = cmd
            .words
            .iter()
            .skip(1)
            .find(|w| !w.text.starts_with('-') || w.text == "-");
        let Some(target) = target else {
            match homes.expand_base() {
                Some(home) => self.known.push(normalise(home)),
                None => self.unknown = true,
            }
            return;
        };
        // An unquoted value is one word unless it splits or globs.
        let texts = self.expand(&target.text);
        let split = |t: &String| target.splits && t.contains([' ', '\t', '\n', '*', '?', '[', '{']);
        if target.text == "-" || texts.is_empty() || texts.iter().any(split) {
            self.unknown = true;
            self.tails
                .extend(shell::literal_tail(&target.text).map(str::to_string));
            return;
        }
        // As the shell spells the folder, and where the system has it: a `..` after a link steps
        // back from where the link leads. Through a `..` after a name that is not there, on a line
        // that could make a link there, the folder cannot be placed.
        let mut next: Vec<PathBuf> = Vec::new();
        let mut unplaced = false;
        for text in &texts {
            for base in &self.known {
                // Past what the kernel takes in one lookup, a `..` may lead anywhere whatever the
                // line makes.
                let landed = rooted(text, base, homes).map(|p| crate::localfs::landing_of(&p));
                unplaced |= landed
                    .is_some_and(|l| l.over_cap || (self.links_may && l.landing.is_unknown()));
                next.extend(resolve_word(text, base, homes));
            }
        }
        if next.is_empty() || unplaced {
            self.unknown = true;
        }
        for dir in next {
            if !self.known.contains(&dir) {
                self.known.push(dir);
            }
        }
    }

    /// Every text `raw` stands for, with `$TMPDIR` as each folder it may name, and `$PWD` as each
    /// folder the line may be in by then: after a `cd` through a link both of its readings, as the
    /// shell falls back to where the system has the folder.
    fn expand(&self, raw: &str) -> Vec<String> {
        let spelled: Vec<String> = match names_pwd(raw) {
            true => self.known.iter().map(|dir| with_pwd(raw, dir)).collect(),
            false => vec![raw.to_string()],
        };
        let mut texts: Vec<String> = Vec::new();
        for raw in &spelled {
            for text in self.paths.iter().flat_map(|paths| paths.expand(raw)) {
                if !texts.contains(&text) {
                    texts.push(text);
                }
            }
        }
        texts
    }

    /// Whether a text `raw` stands for goes past what the kernel takes in one lookup against a
    /// known directory: where it lands is not known.
    fn over_cap(&self, raw: &str, homes: &Homes) -> bool {
        self.expand(raw).iter().any(|text| {
            self.known.iter().any(|base| {
                rooted(text, base, homes).is_some_and(|p| crate::localfs::landing_of(&p).over_cap)
            })
        })
    }

    /// Every resolution of `raw` against the known directories.
    fn resolve_all(&self, raw: &str, homes: &Homes) -> Vec<PathBuf> {
        let mut texts = self.expand(raw);
        if texts.is_empty() {
            texts.push(raw.to_string());
        }
        texts
            .iter()
            .flat_map(|raw| match is_absolute_word(raw) {
                true => resolve_word(raw, Path::new("/"), homes),
                false => self
                    .known
                    .iter()
                    .flat_map(|base| resolve_word(raw, base, homes))
                    .collect(),
            })
            .collect()
    }

    /// The relative word `raw` as in each home, where the line may be after a directory change the
    /// gate cannot place; nothing otherwise.
    fn in_homes(&self, raw: &str, homes: &Homes) -> Vec<PathBuf> {
        if !self.unknown || is_absolute_word(raw) {
            return Vec::new();
        }
        let mut texts = self.expand(raw);
        if texts.is_empty() {
            texts.push(raw.to_string());
        }
        let bases = [homes.env.as_deref(), homes.passwd.as_deref()];
        let bases = bases.into_iter().flatten();
        bases
            .flat_map(|base| texts.iter().flat_map(|t| resolve_word(t, base, homes)))
            .collect()
    }
}

/// Whether `raw` uses `$PWD` (or `${PWD}`), outside single quotes.
fn names_pwd(raw: &str) -> bool {
    pwd_spots(raw).next().is_some()
}

/// Where `$PWD` and `${PWD}` start in `raw` outside single quotes, and how long each is.
fn pwd_spots(raw: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut quoted = false;
    raw.char_indices().filter_map(move |(at, c)| {
        if c == '\'' {
            quoted = !quoted;
            return None;
        }
        let rest = &raw[at..];
        let name_goes_on = |len: usize| {
            rest[len..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        if quoted {
            return None;
        }
        if rest.starts_with("${PWD}") {
            return Some((at, "${PWD}".len()));
        }
        (rest.starts_with("$PWD") && !name_goes_on("$PWD".len())).then_some((at, "$PWD".len()))
    })
}

/// `raw` with `$PWD` and `${PWD}` spelled as `dir`.
fn with_pwd(raw: &str, dir: &Path) -> String {
    let dir = dir.to_string_lossy();
    let mut out = String::new();
    let mut from = 0;
    for (at, len) in pwd_spots(raw).collect::<Vec<_>>() {
        out.push_str(&raw[from..at]);
        out.push_str(&dir);
        from = at + len;
    }
    out.push_str(&raw[from..]);
    out
}

/// Whether a path word does not depend on the cwd.
fn is_absolute_word(raw: &str) -> bool {
    raw.starts_with(['/', '~']) || raw.starts_with("$HOME") || raw.starts_with("${HOME}")
}

/// The verdict for a Write|Edit|MultiEdit|NotebookEdit `tool_input`; `None` is no opinion.
pub fn decide_file(
    tool_input: Option<&Value>,
    cwd: &Path,
    policy: &Policy,
    tier: Tier,
) -> Option<Verdict> {
    let _ = (policy, tier);
    let input = tool_input?;
    let raw = ["file_path", "notebook_path", "path"]
        .iter()
        .find_map(|k| input.get(k).and_then(Value::as_str))?;
    let homes = Homes::from_env();
    let wallets = Wallets::load(&homes);
    // As the path folds, and where the kernel takes a `..` after a link.
    let paths = resolve_word(raw, cwd, &homes);
    if let Some(target) = paths.iter().find_map(|path| wallets.hit(path)) {
        return Some(Verdict::Deny(format!(
            "Writing {target} would destroy the default Solana wallet (denied on \
             every cluster at every tier). Edit it yourself outside the agent if you intend to."
        )));
    }
    if let Some(target) = paths.iter().find_map(|path| keypair_beside(path, &homes)) {
        return Some(Verdict::Deny(format!(
            "Writing {target} would destroy a Solana keypair beside the default wallet (denied \
             on every cluster at every tier). Edit it yourself outside the agent if you intend to."
        )));
    }
    paths
        .iter()
        .find_map(|path| named_keypair(path))
        .map(|target| {
            Verdict::Deny(format!(
            "Writing {target} would replace a Solana keypair (denied at every tier, as deleting \
             it is). Edit it yourself outside the agent if you intend to."
        ))
        })
}

/// The keypair file `path` names when it exists and its name, or the name of the file a link
/// there points to, ends in `-keypair.json` in any case (a program's
/// `target/deploy/<name>-keypair.json` among them), as shown: the name `rm` of it is denied for.
fn named_keypair(path: &Path) -> Option<String> {
    let real = crate::localfs::canonicalize(path).ok()?;
    if !crate::localfs::metadata(&real).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let named = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().ends_with("-keypair.json"))
    };
    (named(path) || named(&real)).then(|| path.display().to_string())
}

/// The keypair file `path` names when it is one that exists in a home's `~/.config/solana` (a
/// `.json` file at any depth there, followed through a symlink), as shown.
fn keypair_beside(path: &Path, homes: &Homes) -> Option<String> {
    let real = crate::localfs::canonicalize(path).ok()?;
    let json = |p: &Path| {
        p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    };
    let is_file = crate::localfs::metadata(&real).is_ok_and(|m| m.is_file());
    if !is_file || !(json(path) || json(&real)) {
        return None;
    }
    let dirs = [&homes.env, &homes.passwd]
        .into_iter()
        .flatten()
        .map(|home| home.join(".config/solana"));
    dirs.into_iter()
        .any(|dir| {
            let lexical = key(path).starts_with(&format!("{}/", key(&dir)));
            let canonical = crate::localfs::canonicalize(&dir).is_ok_and(|d| real.starts_with(d));
            lexical || canonical
        })
        .then(|| path.display().to_string())
}

/// The file `solana-keygen new|recover --force` writes when it names one with `-o`, as a word of
/// its own: for the checks that judge a keypair other than the default wallet.
pub(crate) fn forced_outfile(cmd: &SimpleCommand) -> Option<Word> {
    if cmd.program() != "solana-keygen" {
        return None;
    }
    let args = keygen_args(&cmd.words);
    let verb = args.verb?.to_ascii_lowercase();
    let forced = keygen_rows()
        .iter()
        .any(|(v, flag)| *v == verb && args.flags.iter().any(|f| f == flag));
    if !forced || args.flags.iter().any(|f| f == "--no-outfile") {
        return None;
    }
    let word = args.outfile?;
    Some(Word {
        text: outfile_text(word).to_string(),
        ..word.clone()
    })
}

fn deny(what: String, command: &str) -> Verdict {
    Verdict::Deny(format!(
        "Default-wallet destruction: {what} (denied on every cluster at every \
         tier). Run it yourself outside the agent if you intend it: `{}`",
        command.trim()
    ))
}

/// The home dirs whose `~/.config/solana/id.json` is protected.
struct Homes {
    /// `$HOME`, which `~` and `$HOME` expand to in the command.
    env: Option<PathBuf>,
    /// The passwd home (the account's real one).
    passwd: Option<PathBuf>,
}

impl Homes {
    fn from_env() -> Homes {
        Homes {
            env: std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(PathBuf::from),
            passwd: crate::datadir::passwd_home(),
        }
    }

    /// The home `~` and `$HOME` expand to.
    fn expand_base(&self) -> Option<&Path> {
        self.env.as_deref().or(self.passwd.as_deref())
    }

    /// The variables a path may use before the line sets any, with `$TMPDIR` naming `temp`.
    fn variables(&self, cwd: &Path, temp: &Path) -> Vec<(&'static str, String)> {
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let home = self.expand_base().map(|h| ("HOME", text(h)));
        let fixed = [("PWD", text(cwd)), ("TMPDIR", text(temp))];
        home.into_iter().chain(fixed).collect()
    }
}

/// The protected wallet files.
struct Wallets {
    /// (lexical, lowercased path; display form)
    paths: Vec<(String, String)>,
    /// Canonical forms of those that exist.
    canonical: Vec<PathBuf>,
}

impl Wallets {
    fn load(homes: &Homes) -> Wallets {
        let mut files: Vec<PathBuf> = [&homes.env, &homes.passwd]
            .iter()
            .filter_map(|h| h.as_ref().map(|h| h.join(DEFAULT_WALLET)))
            .collect();
        if let Some(home) = homes.expand_base() {
            if let Some(custom) = config_keypair_path(home) {
                if let Some(path) = resolve(&custom, home, homes) {
                    // The user's own config names it: its share is looked up like the home's.
                    crate::localfs::trust_share_of(&path);
                    files.push(path);
                }
            }
        }
        files.retain(|path| crate::localfs::exists(path));
        let paths = files
            .iter()
            .map(|p| (key(p), p.display().to_string()))
            .collect();
        let canonical = files
            .iter()
            .filter_map(|p| crate::localfs::canonicalize(p).ok())
            .collect();
        Wallets { paths, canonical }
    }

    /// A set of given files (lexical keys plus the canonical forms of those that exist).
    fn from_files(files: &[PathBuf]) -> Wallets {
        Wallets {
            paths: files
                .iter()
                .map(|p| (key(p), p.display().to_string()))
                .collect(),
            canonical: files
                .iter()
                .filter_map(|p| crate::localfs::canonicalize(p).ok())
                .collect(),
        }
    }

    /// A protected file that exists below `dir`, if any.
    fn existing_under(&self, dir: &Path) -> Option<String> {
        let prefix = format!("{}/", key(dir));
        self.paths
            .iter()
            .find(|(p, shown)| p.starts_with(&prefix) && crate::localfs::exists(shown))
            .map(|(_, shown)| shown.clone())
    }

    /// The display form of the wallet `path` names, if it names one.
    fn hit(&self, path: &Path) -> Option<String> {
        self.hit_as(path, true)
    }

    /// [`Wallets::hit`]; with `follows_last` false, a link at the end of `path` is the link itself
    /// ([`real_path`]).
    fn hit_as(&self, path: &Path, follows_last: bool) -> Option<String> {
        let k = key(path);
        if let Some((_, shown)) = self.paths.iter().find(|(p, _)| *p == k) {
            return Some(shown.clone());
        }
        let real = real_path(path, follows_last)?;
        self.canonical
            .contains(&real)
            .then(|| real.display().to_string())
    }

    /// The wallet `path` names or (with `ancestors`) holds below it, if any.
    fn hit_or_holds(&self, path: &Path, ancestors: bool) -> Option<String> {
        self.hit_or_holds_as(path, ancestors, true)
    }

    /// [`Wallets::hit_or_holds`]; with `follows_last` false, a link at the end of `path` is the link
    /// itself, as `rm` and `mv` take one with no slash after it ([`real_path`]).
    fn hit_or_holds_as(&self, path: &Path, ancestors: bool, follows_last: bool) -> Option<String> {
        if let Some(t) = self.hit_as(path, follows_last) {
            return Some(t);
        }
        if !ancestors {
            return None;
        }
        let k = key(path);
        let prefix = format!("{k}/");
        if let Some((_, shown)) = self.paths.iter().find(|(p, _)| p.starts_with(&prefix)) {
            return Some(format!("{shown} (inside {})", path.display()));
        }
        let real = real_path(path, follows_last)?;
        self.canonical
            .iter()
            .find(|c| c.starts_with(&real) && **c != real)
            .map(|c| format!("{} (inside {})", c.display(), real.display()))
    }

    /// The wallet an unquoted glob `pattern` (resolved, lowercased key) matches, or (with
    /// `ancestors`) a directory holding it.
    fn glob_hit(&self, pattern: &str, ancestors: bool) -> Option<String> {
        self.paths.iter().find_map(|(p, shown)| {
            if glob_match(pattern, p) {
                return Some(shown.clone());
            }
            if !ancestors {
                return None;
            }
            let mut at = p.as_str();
            while let Some((parent, _)) = at.rsplit_once('/') {
                if glob_match(pattern, parent) || (parent.is_empty() && glob_match(pattern, "/")) {
                    return Some(format!("{shown} (inside `{pattern}`)"));
                }
                at = parent;
            }
            None
        })
    }

    /// Whether some wallet's file name is `name`.
    fn has_name(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.paths
            .iter()
            .any(|(p, _)| p.rsplit('/').next() == Some(name.as_str()))
    }

    /// The wallet a copy of `source` into directory `dir` would overwrite.
    fn hit_in_dir(&self, dir: &Path, source: &str) -> Option<String> {
        let name = Path::new(source).file_name()?;
        let pattern = name.to_string_lossy();
        if !pattern.contains(['*', '?', '[']) {
            return self.hit(&dir.join(name));
        }
        // A pattern source (`cp *.json dir`) lands under each name it matches: a wallet there by
        // a name it could match.
        let real = crate::localfs::canonicalize(dir).ok()?;
        let named = |wallet: &&PathBuf| {
            let name = wallet.file_name().map(|n| n.to_string_lossy());
            wallet.parent() == Some(real.as_path())
                && name.is_some_and(|n| glob_match(&pattern, &n))
        };
        self.canonical
            .iter()
            .find(named)
            .map(|wallet| wallet.display().to_string())
    }
}

/// `text` with each expansion it holds (`$X`, `${X:-y}`, `$(cmd)`, a backquoted command) as `*`:
/// a pattern of every name it may give.
fn unknown_parts_as_patterns(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '`' => {
                for c in chars.by_ref() {
                    if c == '`' {
                        break;
                    }
                }
                out.push('*');
            }
            '$' => {
                match chars.peek() {
                    Some(&open @ ('{' | '(')) => {
                        let close = if open == '{' { '}' } else { ')' };
                        let mut depth = 0usize;
                        for c in chars.by_ref() {
                            if c == open {
                                depth += 1;
                            } else if c == close {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {
                        while chars
                            .peek()
                            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                        {
                            chars.next();
                        }
                    }
                }
                out.push('*');
            }
            c => out.push(c),
        }
    }
    out
}

/// Where `path` is on disk, its links resolved; with `follows_last` false, a link at its end is the
/// link itself, in its parent resolved.
fn real_path(path: &Path, follows_last: bool) -> Option<PathBuf> {
    let link = |p: &Path| crate::localfs::symlink_metadata(p).is_ok_and(|m| m.is_symlink());
    if !follows_last && link(path) {
        let (parent, name) = (path.parent()?, path.file_name()?);
        return Some(crate::localfs::canonicalize(parent).ok()?.join(name));
    }
    crate::localfs::canonicalize(path).ok()
}

/// A lexical comparison key: normalised, lowercased, `/`-separated.
fn key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// `keypair_path` from `<home>/.config/solana/cli/config.yml`, when set.
fn config_keypair_path(home: &Path) -> Option<String> {
    let path = home.join(CLI_CONFIG);
    let meta = crate::localfs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(&path)
        .ok()?
        .take(MAX_CONFIG_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    text.lines()
        .find_map(|l| l.trim().strip_prefix("keypair_path:"))
        .map(|v| v.trim().trim_matches(|c| c == '"' || c == '\'').to_string())
        .filter(|v| !v.is_empty())
}

/// Resolve a path word: `~`, `$HOME`, `${HOME}` expanded, relative to `cwd`, lexically
/// normalised. `None` when it holds any other expansion.
fn resolve(raw: &str, cwd: &Path, homes: &Homes) -> Option<PathBuf> {
    rooted(raw, cwd, homes).map(|path| normalise(&path))
}

/// [`resolve`] for a word a Bash command hands a program: as its text folds, and where the kernel
/// takes a `..` after a link, from where the link leads ([`crate::localfs::landing`]). Both
/// count.
fn resolve_word(raw: &str, cwd: &Path, homes: &Homes) -> Vec<PathBuf> {
    let Some(path) = rooted(raw, cwd, homes) else {
        return Vec::new();
    };
    let folded = normalise(&path);
    // A link to what is not there yet counts from where it points too.
    match crate::localfs::landing_of(&path).into_place() {
        Some(real) if real != folded => vec![folded, real],
        _ => vec![folded],
    }
}

/// `raw` with `~`, `$HOME` and `${HOME}` expanded, joined to `cwd`; `None` when it holds any
/// other expansion.
fn rooted(raw: &str, cwd: &Path, homes: &Homes) -> Option<PathBuf> {
    let raw = raw.trim();
    let home_rel = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|p| raw.strip_prefix(p));
    let joined = if let Some(rest) = home_rel {
        if rest.contains(['$', '`']) {
            return None;
        }
        homes.expand_base()?.join(rest)
    } else if matches!(raw, "~" | "$HOME" | "${HOME}") {
        homes.expand_base()?.to_path_buf()
    } else if raw.contains(['$', '`']) || raw.starts_with('~') || raw.is_empty() {
        return None;
    } else if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        cwd.join(raw)
    };
    Some(joined)
}

/// Remove `.` and fold `..` without touching the file system.
fn normalise(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `(verb, force flags)` from the list's `irreversible any` keygen rows.
fn keygen_rows() -> Vec<(String, String)> {
    let Ok(rows) = lists::irreversible() else {
        // Fail closed: the 1.1.0-era shapes.
        return [
            ("new", "--force"),
            ("new", "-f"),
            ("recover", "--force"),
            ("recover", "-f"),
        ]
        .iter()
        .map(|(v, f)| (v.to_string(), f.to_string()))
        .collect();
    };
    rows.iter()
        .filter(|v| v.cluster == VerbCluster::Any)
        .filter(|v| v.argv.first().is_some_and(|p| p == "solana-keygen"))
        .filter_map(|v| {
            let verb = v.argv.get(1)?.clone();
            let flag = v
                .argv
                .iter()
                .find_map(|t| t.strip_prefix('[').and_then(|t| t.strip_suffix(']')))?;
            Some((verb, flag.to_string()))
        })
        .collect()
}

/// The parsed flags of a `solana-keygen` command.
struct KeygenArgs<'a> {
    verb: Option<&'a str>,
    flags: Vec<String>,
    /// The `-o/--outfile` value, when given (`Some("")` when it is missing).
    outfile: Option<&'a Word>,
    outfile_flag: bool,
}

fn keygen_args(words: &[Word]) -> KeygenArgs<'_> {
    let mut args = KeygenArgs {
        verb: None,
        flags: Vec::new(),
        outfile: None,
        outfile_flag: false,
    };
    let mut i = 1;
    while let Some(word) = words.get(i) {
        i += 1;
        let text = word.text.as_str();
        if let Some(value) = text.strip_prefix("--outfile=") {
            args.outfile_flag = true;
            if !value.is_empty() {
                args.outfile = Some(word);
                args.flags.push("--outfile".into());
            }
            continue;
        }
        if text == "--outfile" {
            args.outfile_flag = true;
            args.outfile = words.get(i);
            i += 1;
            continue;
        }
        if text.starts_with("--") {
            args.flags
                .push(text.split('=').next().unwrap_or(text).to_string());
            continue;
        }
        if let Some(cluster) = text.strip_prefix('-').filter(|c| !c.is_empty()) {
            // A short cluster: `-f`, `-fo x`, `-sf`; `o` takes the rest or the next word.
            for (at, c) in cluster.char_indices() {
                if c == 'o' {
                    args.outfile_flag = true;
                    let rest = &cluster[at + 1..];
                    if rest.is_empty() {
                        args.outfile = words.get(i);
                        i += 1;
                    } else {
                        args.outfile = Some(word);
                    }
                    break;
                }
                args.flags.push(format!("-{c}"));
            }
            continue;
        }
        if args.verb.is_none() {
            args.verb = Some(text);
        }
    }
    args
}

/// The outfile path a `-o` word names (`-ofile`, `--outfile=file`, or the word itself).
fn outfile_text(word: &Word) -> &str {
    let t = word.text.as_str();
    if let Some(v) = t.strip_prefix("--outfile=") {
        return v;
    }
    if t.starts_with('-') && !t.starts_with("--") {
        if let Some(at) = t.find('o') {
            return &t[at + 1..];
        }
    }
    t
}

/// Why a `solana-keygen` command destroys the default wallet, if it does.
fn keygen(
    cmd: &SimpleCommand,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
    rows: &[(String, String)],
) -> Option<String> {
    if cmd.program() != "solana-keygen" {
        return None;
    }
    let args = keygen_args(&cmd.words);
    let verb = args.verb?.to_ascii_lowercase();
    let forced = rows
        .iter()
        .any(|(v, flag)| *v == verb && args.flags.iter().any(|f| f == flag));
    if !forced || args.flags.iter().any(|f| f == "--no-outfile") {
        return None;
    }
    let Some(word) = args.outfile else {
        let default = homes.expand_base().map(|home| home.join(DEFAULT_WALLET));
        let exists = default.is_some_and(|path| crate::localfs::exists(&path));
        return (!args.outfile_flag && exists).then(|| {
            format!(
                "`solana-keygen {verb}` with --force and no outfile overwrites the default wallet"
            )
        });
    };
    let text = outfile_text(word);
    match path_hit(text, word.splits, dirs, homes, wallets, false) {
        Some(Hit::Wallet(target)) => Some(format!(
            "`solana-keygen {verb} --force` overwrites {target}"
        )),
        Some(Hit::Unresolved) => Some(format!(
            "`solana-keygen {verb} --force` writes `{text}`, which may be the default wallet"
        )),
        None => None,
    }
}

/// What a path word names.
enum Hit {
    /// A protected wallet (display form).
    Wallet(String),
    /// A word the gate cannot resolve (an expansion).
    Unresolved,
}

/// Whether path word `raw` names a protected wallet (or, with `ancestors`, a directory holding
/// one): every resolution against the known directories, an unquoted glob matched, and after
/// an unplaceable directory change the wallet's own name, or a path that matches with the end of
/// that directory's.
fn path_hit(
    raw: &str,
    globs: bool,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
    ancestors: bool,
) -> Option<Hit> {
    path_hit_as(raw, globs, dirs, homes, wallets, ancestors, true)
}

/// [`path_hit`]; with `follows_last` false, a link the word ends in is the link itself, as `rm`,
/// `mv` and `find` take a start with no slash after it.
fn path_hit_as(
    raw: &str,
    globs: bool,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
    ancestors: bool,
    follows_last: bool,
) -> Option<Hit> {
    // A brace group the shell expands first (`"$D"/{sl,a}/`): each word it gives.
    if globs && raw.contains('{') {
        let words = crate::gates::targets::braces(raw);
        if words.len() > 1 {
            let found = words.iter().find_map(|word| {
                match path_hit_as(word, globs, dirs, homes, wallets, ancestors, follows_last) {
                    Some(Hit::Wallet(t)) => Some(t),
                    _ => None,
                }
            });
            if let Some(t) = found {
                return Some(Hit::Wallet(t));
            }
        }
    }
    // A slash after it, spelled, as what the line sets (`S=/; rm -rf "$D"/sl$S`), or as what a
    // default or a printing substitution in its last part may give (`sl${S:-/}`, `sl$(printf /)`),
    // takes a link at its end as what it points to. Another substitution gives a name within its
    // part, no slash: `"$TMPDIR"/$(cat n.txt)` takes away what it names, a link there included, not
    // what the link points to.
    let texts = dirs.expand(raw);
    let printed = |code: &str| {
        let program = code.split_whitespace().next().unwrap_or("");
        matches!(shell::base_name(program).as_str(), "printf" | "echo")
    };
    let substituted = raw
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once("$("))
        .or_else(|| raw.strip_suffix('`').and_then(|rest| rest.rsplit_once('`')));
    let computed = raw.ends_with("/}") || substituted.is_some_and(|(_, code)| printed(code));
    let follows_last =
        follows_last || raw.ends_with('/') || computed || texts.iter().any(|t| t.ends_with('/'));
    let resolved = dirs.resolve_all(raw, homes);
    if resolved.is_empty() {
        // A `..` right after a part with an expansion steps back from whatever name the part gives,
        // a folder the line itself may make included: `~/.config/x$(cat n.txt)/../solana` is judged
        // as `~/.config/solana`.
        if let Some(folded) = crate::gates::wipe::folded_unknown(raw) {
            let hit = path_hit_as(
                &folded,
                globs,
                dirs,
                homes,
                wallets,
                ancestors,
                follows_last,
            );
            if let Some(Hit::Wallet(t)) = hit {
                return Some(Hit::Wallet(format!("{t} (`{raw}` may name it)")));
            }
        }
        // An expansion: a delete or move under a directory holding the wallet may reach it
        // (`rm -rf ~/.config/$X`), and one right after a name may be a slash after it, which takes
        // a link there as what it points to (`rm -rf "$D"/sl$(printf /)`). The longest part of the
        // word before an expansion the gate cannot fill in, as each text it stands for
        // (`"$TMPDIR"/sl` of `"$TMPDIR"/sl${S:-/}`), and where that expansion starts.
        let head = raw.match_indices(['$', '`']).rev().find_map(|(at, _)| {
            let head = &raw[..at];
            let texts = match (head.is_empty(), dirs.expand(head)) {
                (true, _) => return None,
                (false, texts) if texts.is_empty() => vec![head.to_string()],
                (false, texts) => texts,
            };
            (!texts.iter().any(|t| t.contains(['$', '`']))).then_some((texts, at))
        });
        if let (true, Some((heads, _))) = (ancestors, &head) {
            for head in heads {
                let base = match head.strip_suffix('/') {
                    Some("") => "/",
                    Some(dir) => dir,
                    None => head.as_str(),
                };
                for dir in dirs.resolve_all(base, homes) {
                    if let Some(t) = wallets.hit_or_holds(&dir, true) {
                        return Some(Hit::Wallet(format!("{t} (`{raw}` may name it)")));
                    }
                }
            }
        }
        // A name only partly known (`s$(printf l)/`): each name there it may be, on disk.
        if let Some((heads, at)) = &head {
            let rest = unknown_parts_as_patterns(&raw[*at..]);
            for head in heads {
                let pattern = format!("{head}{rest}");
                for base in &dirs.known {
                    let Some(path) = rooted(&pattern, base, homes) else {
                        continue;
                    };
                    let matched = crate::gates::targets::matched(&path.to_string_lossy(), None);
                    if let Some(t) = matched
                        .iter()
                        .find_map(|m| wallets.hit_or_holds_as(m, ancestors, follows_last))
                    {
                        return Some(Hit::Wallet(format!("{t} (`{raw}` may name it)")));
                    }
                }
            }
        }
        // `$X/out.json` is no wallet, wherever `$X` is.
        let name = raw.rsplit('/').next().unwrap_or(raw);
        let other = !name.contains(['$', '`', ')', '}']) && !wallets.has_name(name);
        return (!other).then_some(Hit::Unresolved);
    }
    let pattern = |p: &PathBuf| p.to_string_lossy().contains(['*', '?', '[']);
    let globbed = (globs && raw.contains(['*', '?', '[']))
        || (raw.contains('$') && resolved.iter().any(pattern));
    for path in &resolved {
        let found = if globbed {
            // As the pattern's text reads, and as it matches on disk, each match through its links.
            let on_disk = || {
                let matched = crate::gates::targets::matched(&path.to_string_lossy(), None);
                matched
                    .iter()
                    .find_map(|m| wallets.hit_or_holds_as(m, ancestors, follows_last))
            };
            wallets.glob_hit(&key(path), ancestors).or_else(on_disk)
        } else {
            wallets.hit_or_holds_as(path, ancestors, follows_last)
        };
        if let Some(t) = found {
            return Some(Hit::Wallet(t));
        }
    }
    // After a directory change the gate cannot place, the word as in each home, judged by what is
    // there: a pattern by the files it matches on disk.
    for path in dirs.in_homes(raw, homes) {
        let found = match globbed {
            true => crate::gates::targets::matched(&path.to_string_lossy(), None)
                .iter()
                .find_map(|m| wallets.hit_or_holds_as(m, ancestors, follows_last)),
            false => wallets.hit_or_holds_as(&path, ancestors, follows_last),
        };
        if let Some(t) = found {
            return Some(Hit::Wallet(format!("{t} (after a directory change)")));
        }
    }
    // Past what the kernel takes in one lookup, where the word lands is not known either: the
    // wallet's own name counts, as after an unplaceable directory change.
    let unlooked = dirs.over_cap(raw, homes);
    if (dirs.unknown && !is_absolute_word(raw)) || unlooked {
        let name = resolved
            .first()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let in_tail = dirs.tails.iter().any(|tail| {
            let path = key(&normalise(&Path::new("/?").join(tail).join(raw)));
            let path = path.strip_prefix("/?").unwrap_or(&path);
            wallets.glob_hit(&format!("*{path}"), ancestors).is_some()
        });
        if in_tail || (!globbed && wallets.has_name(name)) {
            let why = match unlooked {
                true => "past what the system follows in one lookup",
                false => "after a directory change",
            };
            return Some(Hit::Wallet(format!("`{raw}` ({why})")));
        }
    }
    None
}

/// Why a file command deletes, moves or overwrites a wallet, if it does.
fn clobber(cmd: &SimpleCommand, dirs: &Dirs, homes: &Homes, wallets: &Wallets) -> Option<String> {
    let program = cmd.program();
    let words: Vec<&Word> = cmd.words.iter().skip(1).collect();
    // An unresolvable operand of a file command is not assumed to be the wallet.
    let hit = |w: &Word, ancestors: bool| match path_hit(
        &w.text, w.splits, dirs, homes, wallets, ancestors,
    ) {
        Some(Hit::Wallet(t)) => Some(t),
        _ => None,
    };
    // What `rm`, `srm` and `mv` delete or move away: a link with no slash after it goes, not what
    // it points to.
    let gone = |w: &Word| {
        let follows = program == "shred";
        match path_hit_as(&w.text, w.splits, dirs, homes, wallets, true, follows) {
            Some(Hit::Wallet(t)) => Some(t),
            _ => None,
        }
    };
    // A source landing in `dest` under its own name over a wallet already there.
    let into_dir = |dest: &Word, sources: &[&Word]| {
        dirs.resolve_all(&dest.text, homes).iter().find_map(|dir| {
            sources
                .iter()
                .find_map(|s| wallets.hit_in_dir(dir, &s.text))
        })
    };
    if program == "solana" {
        // What a read-only verb dumps into a file it names ([`crate::gates::bash::solana_written`]).
        let written = crate::gates::bash::solana_written(cmd);
        return written
            .iter()
            .find_map(|(_, w)| hit(w, false))
            .map(|t| format!("`solana` writes an account's data over {t}"));
    }
    if program == "dd" {
        return words
            .iter()
            .filter_map(|w| {
                w.text.strip_prefix("of=").map(|rest| Word {
                    text: rest.to_string(),
                    ..(*w).clone()
                })
            })
            .find_map(|w| hit(&w, false))
            .map(|t| format!("`dd` writes {t}"));
    }
    let paths: Vec<&Word> = words
        .iter()
        .copied()
        .filter(|w| !w.text.starts_with('-') || w.text == "-")
        .collect();
    if DELETE_OR_MOVE.contains(&program.as_str()) {
        // `mv`'s destination overwrites; every other operand of these is deleted or moved away.
        let found = if program == "mv" {
            match target_dir(&words) {
                // `mv -t DIR SRC...`: DIR receives the sources and is not itself moved.
                Some((dir, raw)) => {
                    let sources: Vec<&Word> =
                        paths.iter().copied().filter(|p| p.text != raw).collect();
                    sources
                        .iter()
                        .find_map(|w| gone(w))
                        .or_else(|| into_dir(&dir, &sources))
                }
                // A link it moves onto is replaced, not what it points to; a folder it leads to
                // receives the sources ([`clobber`]'s `into_dir`).
                None => paths.split_last().and_then(|(dest, sources)| {
                    let replaced = match path_hit_as(
                        &dest.text,
                        dest.splits,
                        dirs,
                        homes,
                        wallets,
                        false,
                        false,
                    ) {
                        Some(Hit::Wallet(t)) => Some(t),
                        _ => None,
                    };
                    replaced
                        .or_else(|| into_dir(dest, sources))
                        .or_else(|| sources.iter().find_map(|w| gone(w)))
                }),
            }
        } else {
            paths.iter().find_map(|w| gone(w))
        };
        return found.map(|t| format!("`{program}` removes or overwrites {t}"));
    }
    if OVERWRITE.contains(&program.as_str()) {
        // `unlink` removes a link it is given, not what it points to; `truncate` and `tee` write
        // through it.
        let follows = program != "unlink";
        let found = paths.iter().find_map(|w| {
            match path_hit_as(&w.text, w.splits, dirs, homes, wallets, false, follows) {
                Some(Hit::Wallet(t)) => Some(t),
                _ => None,
            }
        });
        return found.map(|t| format!("`{program}` removes or overwrites {t}"));
    }
    if CLOBBER_DEST.contains(&program.as_str()) {
        let target = target_dir(&words);
        let (dest, sources): (&Word, Vec<&Word>) = match &target {
            Some((dir, raw)) => {
                let sources = paths.iter().copied().filter(|p| p.text != *raw).collect();
                (dir, sources)
            }
            None => {
                let (last, rest) = paths.split_last()?;
                (*last, rest.to_vec())
            }
        };
        // `ln` replaces a link it is given (with `-f`) or stops; it never writes what one points to.
        let follows = !matches!(program.as_str(), "ln" | "gln");
        let replaced = match path_hit_as(
            &dest.text,
            dest.splits,
            dirs,
            homes,
            wallets,
            false,
            follows,
        ) {
            Some(Hit::Wallet(t)) => Some(t),
            _ => None,
        };
        return replaced
            .or_else(|| into_dir(dest, &sources))
            .map(|t| format!("`{program}` overwrites {t}"));
    }
    None
}

const FIND_DELETERS: &[&str] = &["rm", "grm", "unlink", "rmdir", "shred", "srm", "trash"];

/// What a `find`'s arguments ask for.
#[derive(Default)]
struct FindArgs<'a> {
    /// The folders it starts from.
    starts: Vec<&'a Word>,
    /// It takes a start that is a link as what it points to: `-H`, `-L` or `-follow`, the last of
    /// `-H`, `-L` and `-P` counting.
    follows: bool,
    /// Each name or path test, with its pattern.
    filters: Vec<(&'a str, &'a Word)>,
    /// A test is negated (`!`, `-not`): it may match what its pattern does not.
    negated: bool,
    /// Its tests are joined by `-o` or `,`: one of them matching is enough.
    either: bool,
    /// A test no wallet file passes: `-type` with no `f`, or `-empty`.
    no_file: bool,
    /// It deletes what it finds: `-delete`, or a deleter it runs ([`runs_deleter`]).
    deletes: bool,
}

/// [`FindArgs`] of the arguments `args` of a `find`.
fn find_args(args: &[Word]) -> FindArgs<'_> {
    let mut found = FindArgs::default();
    let mut at = 0;
    // Options before the starts: `-H`, `-L`, `-P`, BSD's `-E`, `-X`, `-d`, `-s`, `-x` and `-f
    // start`, GNU's `-O3` and `-D what`.
    while let Some(word) = args.get(at) {
        let text = word.text.as_str();
        match text {
            "-D" => at += 2,
            "-f" => {
                found.starts.extend(args.get(at + 1));
                at += 2;
            }
            _ if text.starts_with("-O") => at += 1,
            _ if text.len() > 1
                && text.starts_with('-')
                && text[1..].chars().all(|c| "EHLPXdsx".contains(c)) =>
            {
                if let Some(last) = text.chars().rev().find(|c| matches!(c, 'H' | 'L' | 'P')) {
                    found.follows = last != 'P';
                }
                at += 1;
            }
            _ => break,
        }
    }
    while let Some(word) = args.get(at) {
        if word.text.starts_with('-') || matches!(word.text.as_str(), "(" | ")" | "!" | ",") {
            break;
        }
        found.starts.push(word);
        at += 1;
    }
    while let Some(word) = args.get(at) {
        at += 1;
        match word.text.as_str() {
            "-delete" => found.deletes = true,
            "-follow" => found.follows = true,
            "!" | "-not" => found.negated = true,
            "-o" | "-or" | "," => found.either = true,
            "-empty" => found.no_file = true,
            "-type" | "-xtype" => {
                found.no_file |= args.get(at).is_some_and(|t| !t.text.contains('f'));
                at += 1;
            }
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" | "-regex"
            | "-iregex" => {
                if let Some(pattern) = args.get(at) {
                    found.filters.push((word.text.as_str(), pattern));
                    at += 1;
                }
            }
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let rest = args.get(at..).unwrap_or_default();
                let end = rest
                    .iter()
                    .position(|w| matches!(w.text.as_str(), ";" | "\\;" | "+"));
                found.deletes |= runs_deleter(&rest[..end.unwrap_or(rest.len())]);
                at += end.map_or(rest.len(), |end| end + 1);
            }
            _ => {}
        }
    }
    found
}

/// Whether the words a `find` runs on what it finds delete it: a deleter ([`FIND_DELETERS`])
/// after any wrapper or assignment (`sudo rm -f {}`), or a shell whose code names one.
fn runs_deleter(run: &[Word]) -> bool {
    const WRAPPERS: &[&str] = &["sudo", "doas", "command", "env", "nice", "nohup", "xargs"];
    let mut words = run.iter().skip_while(|w| {
        let assignment = w.text.contains('=') && !w.text.starts_with('-');
        assignment || WRAPPERS.contains(&shell::base_name(&w.text).as_str())
    });
    let Some(program) = words.next().map(|w| shell::base_name(&w.text)) else {
        return false;
    };
    if FIND_DELETERS.contains(&program.as_str()) {
        return true;
    }
    let shells = ["sh", "bash", "zsh", "dash", "ksh"];
    shells.contains(&program.as_str())
        && words.any(|w| {
            let mut tokens = w
                .text
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            tokens.any(|token| FIND_DELETERS.contains(&token))
        })
}

fn find_test_matches(flag: &str, word: &Word, printed: Option<&str>, name: &str) -> bool {
    let options = glob::MatchOptions {
        case_sensitive: !flag.starts_with("-i"),
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    if word.dynamic || word.text.contains(['$', '`']) {
        return true;
    }
    let Ok(glob) = glob::Pattern::new(&word.text) else {
        return true;
    };
    match flag.trim_start_matches("-i").trim_start_matches('-') {
        "name" => glob.matches_with(name, options),
        "path" | "wholename" => printed.is_none_or(|printed| glob.matches_with(printed, options)),
        _ => true,
    }
}

/// Why a `find` deletes a wallet: it deletes what it finds (`-delete`, or a deleter through
/// `-exec`, `-execdir`, `-ok` or `-okdir`), a start holds the wallet or is it (through a link only
/// where `find` follows one: `-H`, `-L`, `-follow` or a slash after it), and its name and path
/// tests could match the wallet, at their worst ([`find_test_matches`]). With no such test it
/// deletes all it finds. A start the hook cannot place may be anywhere.
fn find_deletes_wallet(
    cmd: &SimpleCommand,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
) -> Option<String> {
    if !matches!(cmd.program().as_str(), "find" | "gfind") {
        return None;
    }
    let args = find_args(cmd.words.get(1..).unwrap_or_default());
    if !args.deletes || (args.no_file && !args.either && !args.negated) {
        return None;
    }
    let dot = Word {
        text: ".".into(),
        ..Word::default()
    };
    let starts = match args.starts.is_empty() {
        true => vec![&dot],
        false => args.starts.clone(),
    };
    for word in starts {
        let follows = args.follows || word.text.ends_with('/');
        let mut places: Vec<PathBuf> = dirs.resolve_all(&word.text, homes);
        places.extend(dirs.in_homes(&word.text, homes));
        let globbed = word.splits && word.text.contains(['*', '?', '[']);
        if globbed {
            let matched = places
                .iter()
                .flat_map(|p| crate::gates::targets::matched(&p.to_string_lossy(), None));
            places = matched.collect();
        }
        let unknown = places.is_empty() && !globbed;
        if unknown {
            places.push(PathBuf::from("/"));
        }
        for start in &places {
            let Some(real) = real_path(start, follows) else {
                continue;
            };
            for wallet in &wallets.canonical {
                let Ok(rel) = wallet.strip_prefix(&real) else {
                    continue;
                };
                let name = wallet.file_name().map(|n| n.to_string_lossy().into_owned());
                let shown = word.text.trim_end_matches('/');
                let printed = match rel.as_os_str().is_empty() {
                    true => shown.to_string(),
                    false => format!("{shown}/{}", rel.display()),
                };
                let printed = (!unknown && !globbed).then_some(printed.as_str());
                let name = name.unwrap_or_default();
                let mut tests = args.filters.iter();
                let matches = |(flag, pattern): &&(&str, &Word)| {
                    find_test_matches(flag, pattern, printed, &name)
                };
                let could = args.negated
                    || args.filters.is_empty()
                    || match args.either {
                        true => tests.any(|t| matches(&t)),
                        false => tests.all(|t| matches(&t)),
                    };
                if could {
                    return Some(format!(
                        "`find` from `{}` deletes what its tests match, and they could match {}",
                        word.text,
                        wallet.display()
                    ));
                }
            }
        }
    }
    None
}

/// The `-t DIR` / `--target-directory[=]DIR` operand of a file command, as the directory word
/// and the raw operand text it came from.
fn target_dir(words: &[&Word]) -> Option<(Word, String)> {
    let dir = words
        .iter()
        .position(|w| w.text == "-t" || w.text == "--target-directory")
        .and_then(|i| words.get(i + 1))
        .or_else(|| {
            words
                .iter()
                .find(|w| w.text.starts_with("--target-directory="))
        })?;
    let text = dir
        .text
        .strip_prefix("--target-directory=")
        .unwrap_or(&dir.text)
        .to_string();
    Some((
        Word {
            text,
            ..(*dir).clone()
        },
        dir.text.clone(),
    ))
}

/// A file-clobbering program fed its operands by `xargs` (the parser's `$XARGS` word): when
/// any word of the line resolves to a protected wallet (or, for a delete or move, a directory
/// holding one), it may be among them (`echo ~/.config/solana/id.json | xargs rm`).
fn xargs_clobber(
    cmd: &SimpleCommand,
    text: &str,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
) -> Option<String> {
    let program = cmd.program();
    if !cmd.words.iter().any(|w| w.dynamic && w.text == "$XARGS") {
        return None;
    }
    let ancestors = DELETE_OR_MOVE.contains(&program.as_str());
    crate::context::tokenize(text).iter().find_map(|token| {
        let raw = token.trim_matches(|c| matches!(c, ';' | '|' | '&' | '(' | ')'));
        if raw.is_empty() || raw.starts_with('-') {
            return None;
        }
        let follows = !ancestors || program == "shred";
        match path_hit_as(raw, false, dirs, homes, wallets, ancestors, follows) {
            Some(Hit::Wallet(t)) => Some(format!("`xargs {program}` may receive {t}")),
            _ => None,
        }
    })
}

/// The wallet an output redirection of the line writes, if any. Where the parse breaks off, the rest
/// of the raw text is searched for one.
fn redirect_target(
    text: &str,
    parsed: &shell::Parsed,
    dirs: &Dirs,
    homes: &Homes,
    wallets: &Wallets,
) -> Option<String> {
    let unread = match parsed.unparseable {
        true => text
            .split('>')
            .skip(1)
            .filter_map(|rest| {
                rest.trim_start_matches(['|', '&', ' '])
                    .split_whitespace()
                    .next()
            })
            .map(|word| word.trim_matches(['"', '\'', ')', ';', '}']).to_string())
            .collect(),
        false => Vec::new(),
    };
    let spelled = parsed.output_files.iter();
    spelled.chain(&unread).find_map(|file| {
        match path_hit(file, true, dirs, homes, wallets, false) {
            Some(Hit::Wallet(target)) => Some(target),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes(home: &str) -> Homes {
        Homes {
            env: Some(PathBuf::from(home)),
            passwd: None,
        }
    }

    /// A `cd` through a link and `..` is followed where the system has it as well as where the
    /// shell spells it; through a `..` after a name the line may make a link at, the folder cannot
    /// be placed.
    #[cfg(unix)]
    #[test]
    fn a_cd_through_a_link_and_dotdot_is_followed_both_ways() {
        let base = std::env::temp_dir().join(format!("wallet-cd-{}", std::process::id()));
        let (home, temp, proj) = (base.join("home"), base.join("temp"), base.join("proj"));
        for dir in [home.join(".codex/sub"), temp.join("a"), proj.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(home.join(".codex/sub"), temp.join("clink")).unwrap();
        let h = homes(&home.to_string_lossy());
        let t = temp.display();
        let dirs = |line: &str| {
            let parsed = shell::parse(line);
            let mut dirs = Dirs::new(&proj, line, &parsed, &h);
            for cmd in &parsed.commands {
                dirs.step(cmd, &h);
            }
            dirs
        };
        let codex = std::fs::canonicalize(&home).unwrap().join(".codex");
        for line in [
            format!("cd -P {t}/clink/.. && cp x ./hooks.json"),
            format!("cd -LP {t}/clink/.. && cp x ./hooks.json"),
            format!("cd {t}/clink && cd .. && cp x ./hooks.json"),
        ] {
            let found = dirs(&line);
            assert!(found.known.contains(&codex), "{line}: {:?}", found.known);
            assert!(!found.unknown, "{line}");
        }
        let made = dirs(&format!(
            "ln -s {}/.codex/sub {t}/nl && cd -P {t}/nl/.. && cp x ./hooks.json",
            home.display()
        ));
        assert!(made.unknown);
        let plain = dirs(&format!("cd {t}/a/.. && cp x ./hooks.json"));
        assert!(!plain.unknown && !plain.known.contains(&codex));
        // A line that makes no link: the `..` folds as text.
        let folded = dirs(&format!("cd {t}/missing/.. && cat ./hooks.json"));
        assert!(!folded.unknown);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// `$PWD` and `${PWD}` outside single quotes stand for each folder the line may be in; a longer
    /// name and a quoted one do not.
    #[test]
    fn pwd_is_spelled_as_each_folder_the_line_may_be_in() {
        assert!(names_pwd("\"$PWD\"/x") && names_pwd("${PWD}/x"));
        assert!(!names_pwd("'$PWD'/x") && !names_pwd("$PWD_X/x"));
        assert_eq!(
            with_pwd("\"$PWD\"/a/${PWD}/'$PWD'", Path::new("/h")),
            "\"/h\"/a//h/'$PWD'"
        );
    }

    /// For the default wallet, a `find` that deletes what it finds is judged by its start and its
    /// tests. One whose start holds the wallet (through a link only where `find` follows it) and
    /// whose name or path tests could match it, at their worst, deletes it; one whose tests cannot,
    /// that only prints, or whose start does not hold it, does not.
    #[cfg(unix)]
    #[test]
    fn a_find_whose_tests_could_match_the_wallet_deletes_it() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("wallet-find-{}-{nanos}", std::process::id()));
        let (home, temp, work) = (base.join("home"), base.join("temp"), base.join("work"));
        let solana = home.join(".config/solana");
        for dir in [&solana, &temp, &work] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let wallet = solana.join("id.json");
        std::fs::write(&wallet, "[1]").unwrap();
        std::os::unix::fs::symlink(&home, temp.join("hl")).unwrap();
        let files = [wallet.clone()];
        let load = |_: &Homes| Wallets::from_files(&files);
        let target = Target {
            load: &load,
            keygen: false,
            extended: false,
        };
        let (t, h) = (temp.display(), home.display());
        let found = |line: &str| scan(line, &work, 0, &target);
        for line in [
            format!("find {h} -name id.json -delete"),
            format!("find {h} -iname ID.JSON -delete"),
            format!("find {h}/.config -name '*.json' -delete"),
            format!("find {h} -path '*solana*' -delete"),
            format!("find {h} -type f -name 'id.*' -delete"),
            format!("find {h}/.config -mtime +0 -delete"),
            format!("find {h} ! -name '*.bak' -delete"),
            format!("find {h} -name \"$(cat n.txt)\" -delete"),
            format!("find {h} -regex '.*/id[.]json' -delete"),
            format!("find {h} -name '*.bak' -o -name id.json -delete"),
            format!("find {h} -name id.json -exec rm {{}} +"),
            format!("find {h} -name id.json -execdir rm {{}} \\;"),
            format!("find {h} -name id.json -ok rm {{}} \\;"),
            format!("find {h} -name id.json -exec shred -u {{}} \\;"),
            format!("find {h} -name id.json -exec sh -c 'rm \"$1\"' _ {{}} \\;"),
            format!("find -L {t}/hl -name id.json -delete"),
            format!("find -H {t}/hl -name id.json -delete"),
            format!("find {t}/hl/ -name id.json -delete"),
            format!("find {t}/hl -follow -name id.json -delete"),
            format!("find -E {h}/.config -name '*.json' -delete"),
        ] {
            assert!(found(&line).is_some(), "{line}");
        }
        for line in [
            format!("find {h}/.config -name '*.bak' -delete"),
            format!("find {h} -name '*.pyc' -delete"),
            format!("find {h} -name id.json -print"),
            format!("find {h} -type d -empty -delete"),
            format!("find {h} -name '*.json' -path '*/node_modules/*' -delete"),
            format!("find {t} -name id.json -delete"),
            format!("find {t}/hl -name id.json -delete"),
            format!("find -L -P {t}/hl -name id.json -delete"),
            "find . -name '*.json' -delete".to_string(),
        ] {
            assert_eq!(found(&line), None, "{line}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The default wallet reached in ways spelled less directly: a brace group that leads through a
    /// link to its folder, a source pattern that could name its file copied or moved into a link to
    /// its folder, and a name only partly known before a slash. `ln -sf` onto a link to it replaces
    /// the link, and a pattern that cannot name it, or braces that do not lead to it, leave it as
    /// it is.
    #[cfg(unix)]
    #[test]
    fn the_wallet_reached_other_ways_counts_as_spelled_out() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("wallet-other-{}-{nanos}", std::process::id()));
        let (home, temp, work) = (base.join("home"), base.join("temp"), base.join("work"));
        let solana = home.join(".config/solana");
        for dir in [&solana, &temp.join("a"), &work] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let wallet = solana.join("id.json");
        std::fs::write(&wallet, "[1]").unwrap();
        std::fs::write(work.join("id.json"), "[9]").unwrap();
        std::os::unix::fs::symlink(&solana, temp.join("sl")).unwrap();
        std::os::unix::fs::symlink(&wallet, temp.join("wl")).unwrap();
        let files = [wallet.clone()];
        let load = |_: &Homes| Wallets::from_files(&files);
        let target = Target {
            load: &load,
            keygen: false,
            extended: false,
        };
        let t = temp.display();
        let found = |line: &str| scan(line, &work, 0, &target);
        for line in [
            format!("rm -rf {t}/{{sl,a}}/"),
            format!("rm -rf {t}/{{sl,a}}/*"),
            format!("cp *.json {t}/sl"),
            format!("mv id.* {t}/sl"),
            format!("mv -f *.json {t}/sl"),
            format!("rm -rf {t}/s$(printf l)/"),
            format!("rm -rf {t}/s$SAS_UNIT_UNSET_PART/"),
        ] {
            assert!(found(&line).is_some(), "{line}");
        }
        for line in [
            format!("ln -sf /dev/null {t}/wl"),
            format!("ln -sfn /dev/null {t}/wl"),
            format!("cp *.txt {t}/sl"),
            format!("rm -rf {t}/{{a,b}}/"),
            format!("rm -rf {t}/a$(printf x)/"),
        ] {
            assert_eq!(found(&line), None, "{line}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A substitution the gate cannot work out gives a name within its part, with no slash after
    /// it: a delete of what it names in a folder that holds the wallet only through a link there
    /// takes the link away and leaves the wallet as it is. Through such a link (`$(…)/id.json`), in
    /// a folder that holds the wallet (`~/.config/$(…)`), and after a slash a printing substitution
    /// gives (`sl$(printf /)`), the wallet counts.
    #[cfg(unix)]
    #[test]
    fn a_name_a_substitution_gives_stays_in_its_part() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("wallet-part-{}-{nanos}", std::process::id()));
        let (home, temp, work) = (base.join("home"), base.join("temp"), base.join("work"));
        let solana = home.join(".config/solana");
        for dir in [&solana, &temp.join("a"), &work] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let wallet = solana.join("id.json");
        std::fs::write(&wallet, "[1]").unwrap();
        std::fs::write(temp.join("a/keep.txt"), "x").unwrap();
        std::os::unix::fs::symlink(&home, temp.join("hl")).unwrap();
        std::os::unix::fs::symlink(&solana, temp.join("sl")).unwrap();
        let files = [wallet.clone()];
        let load = |_: &Homes| Wallets::from_files(&files);
        let target = Target {
            load: &load,
            keygen: false,
            extended: false,
        };
        let (t, h) = (temp.display(), home.display());
        let found = |line: &str| scan(line, &work, 0, &target);
        for line in [
            format!("rm -rf {t}/$(cat n.txt)/id.json"),
            format!("rm -rf {h}/.config/$(cat n.txt)"),
            format!("rm -rf {t}/sl$(printf /)"),
            format!("rm -rf {t}/sl`printf /`"),
            // A `..` right after it steps back from whatever name it gives, a folder the line
            // makes included.
            format!("rm -rf {h}/.config/x$(mkdir -p {h}/.config/xz && echo z)/../solana/id.json"),
            format!("rm -rf {h}/.config/x$(cat n.txt)/../solana"),
            format!("rm -rf {h}/.config/solana/x$(cat n.txt)/../id.json"),
            format!("rm -rf {h}/.config/x$(cat n.txt)/sub/../../solana"),
            format!("rm -rf {h}/.config/x$(cat n.txt)/./../solana"),
        ] {
            assert!(found(&line).is_some(), "{line}");
        }
        for line in [
            format!("rm -rf {t}/$(cat n.txt)"),
            format!("rm -rf {t}/`cat n.txt`"),
            format!("rm -rf {t}/x$(cat n.txt)"),
            format!("rm -rf {t}/$(cat n.txt)/keep.txt"),
            format!("rm -rf {h}/.config/x$(cat n.txt)"),
            format!("rm -rf {h}/.config/x$(cat n.txt)/../other"),
        ] {
            assert_eq!(found(&line), None, "{line}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// After a directory change the gate cannot place, a relative path is also taken from each
    /// home: a delete of the wallet's folder by its relative name counts, a pattern by what it
    /// matches there. A known `cd` keeps its own folder.
    #[cfg(unix)]
    #[test]
    fn a_relative_path_after_an_unplaceable_cd_is_taken_from_the_home_too() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("wallet-ucd-{}-{nanos}", std::process::id()));
        let (home, proj) = (base.join("home"), base.join("proj"));
        let solana = home.join(".config/solana");
        for dir in [&solana, &proj.join("build")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let wallet = solana.join("id.json");
        std::fs::write(&wallet, "[1]").unwrap();
        let homes = Homes {
            env: Some(home.clone()),
            passwd: None,
        };
        let wallets = Wallets::from_files(&[wallet]);
        let hit = |line: &str, raw: &str| {
            let parsed = shell::parse(line);
            let mut dirs = Dirs::new(&proj, line, &parsed, &homes);
            for cmd in &parsed.commands {
                dirs.step(cmd, &homes);
            }
            matches!(
                path_hit(raw, false, &dirs, &homes, &wallets, true),
                Some(Hit::Wallet(_))
            )
        };
        for line in [
            "cd \"$(cat dir.txt)\" && rm -rf .config/solana",
            "D=$(cat dir.txt); cd \"$D\" && rm -rf .config/solana",
        ] {
            assert!(hit(line, ".config/solana"), "{line}");
        }
        assert!(!hit("cd build && rm -rf .config/solana", ".config/solana"));
        assert!(!hit("cd \"$(cat dir.txt)\" && rm -rf build", "build"));
        assert!(!hit("cd $D && rm -f ./*", "./*"));
        assert!(!hit("cd $D && rm -f *.json", "*.json"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A link at the end of what `rm`, `srm` or `mv` deletes or moves, or of a `find` start, with
    /// no slash after it, is the link itself: it goes, not what it points to. Through the link,
    /// with a slash after it, with `find -L`, or for `shred`, which writes what it points to, the
    /// wallet there counts, and so does a pattern that matches on disk only through the link.
    /// `find`'s options before its starts are not starts.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_end_of_a_delete_is_the_link_itself() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("wallet-links-{}-{nanos}", std::process::id()));
        let (home, temp, work) = (base.join("home"), base.join("temp"), base.join("work"));
        let solana = home.join(".config/solana");
        for dir in [&solana, &temp, &work] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let wallet = solana.join("id.json");
        std::fs::write(&wallet, "[1]").unwrap();
        std::os::unix::fs::symlink(&home, temp.join("hl")).unwrap();
        std::os::unix::fs::symlink(&wallet, temp.join("wl")).unwrap();
        let files = [wallet.clone()];
        let (t, h) = (temp.display(), home.display());
        std::fs::create_dir_all(temp.join("a")).unwrap();
        std::fs::write(temp.join("a/keep.txt"), "x").unwrap();
        std::os::unix::fs::symlink(&solana, temp.join("sl")).unwrap();
        for cmd in [
            format!("rm -rf {t}/hl/"),
            format!("S=/; rm -rf {t}/sl$S"),
            format!("rm -rf {t}/sl$(printf /)"),
            format!("rm -rf {t}/sl${{S:-/}}"),
            format!("truncate -s 0 {t}/wl"),
            format!("rm -rf {t}/hl/.config"),
            format!("rm -rf {t}/h?/.config"),
            format!("rm {t}/h?/.config/solana/id.json"),
            format!("mv {t}/hl/.config/solana {t}/x"),
            format!("shred -u {t}/wl"),
            format!("find -P {h}/.config -name id.json -delete"),
            format!("find -L {t}/hl -name id.json -delete"),
            format!("find {t}/hl/ -name id.json -delete"),
        ] {
            assert!(clobber_of(&cmd, &work, &files).is_some(), "{cmd}");
        }
        for cmd in [
            format!("rm -rf {t}/hl"),
            format!("rm -rf {t}/h?"),
            format!("rm {t}/wl"),
            format!("unlink {t}/wl"),
            format!("mv {t}/a/keep.txt {t}/wl"),
            format!("rm -rf {t}/sl"),
            format!("mv {t}/hl {t}/hl2"),
            format!("find {t}/hl -name id.json -delete"),
            format!("find -L -P {t}/hl -name id.json -delete"),
        ] {
            assert_eq!(clobber_of(&cmd, &work, &files), None, "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_expands_home_and_normalises() {
        let h = homes("/h");
        let cwd = Path::new("/p");
        assert_eq!(
            resolve("~/.config/solana/id.json", cwd, &h),
            Some(PathBuf::from("/h/.config/solana/id.json"))
        );
        assert_eq!(
            resolve("${HOME}/a/../.config/./solana/id.json", cwd, &h),
            Some(PathBuf::from("/h/.config/solana/id.json"))
        );
        assert_eq!(resolve("k.json", cwd, &h), Some(PathBuf::from("/p/k.json")));
        assert_eq!(resolve("$X/id.json", cwd, &h), None);
    }

    #[test]
    fn keygen_args_read_short_clusters_and_outfiles() {
        let parsed = shell::parse("solana-keygen new -fo out.json");
        let args = keygen_args(&parsed.commands[0].words);
        assert_eq!(args.verb, Some("new"));
        assert!(args.flags.iter().any(|f| f == "-f"));
        assert_eq!(args.outfile.map(outfile_text), Some("out.json"));
        let parsed = shell::parse("solana-keygen new --outfile=x.json --force");
        let args = keygen_args(&parsed.commands[0].words);
        assert_eq!(args.outfile.map(outfile_text), Some("x.json"));
        assert!(args.flags.iter().any(|f| f == "--force"));
    }

    #[test]
    fn keygen_rows_come_from_the_shared_list() {
        let rows = keygen_rows();
        for want in [
            ("new", "--force"),
            ("new", "-f"),
            ("recover", "--force"),
            ("recover", "-f"),
        ] {
            assert!(
                rows.iter().any(|(v, f)| v == want.0 && f == want.1),
                "{want:?} in {rows:?}"
            );
        }
    }

    #[test]
    fn redirections_onto_the_wallet_are_found() {
        let h = homes("/h");
        let w = Wallets {
            paths: vec![(
                "/h/.config/solana/id.json".into(),
                "/h/.config/solana/id.json".into(),
            )],
            canonical: Vec::new(),
        };
        let cwd = Dirs {
            known: vec![PathBuf::from("/p")],
            ..Dirs::default()
        };
        let found = |line: &str| redirect_target(line, &shell::parse(line), &cwd, &h, &w);
        for line in [
            "echo [] > ~/.config/solana/id.json",
            "echo x >>\"$HOME/.config/solana/id.json\"",
            "bash -c 'cat k >| ~/.config/solana/id.json'",
            "echo x >& ~/.config/solana/id.json",
            "echo x > ~/.config/solana/*.json",
            "echo 'x; echo x > ~/.config/solana/id.json",
        ] {
            assert!(found(line).is_some(), "{line}");
        }
        for line in [
            "echo x > out.json 2>&1",
            "echo x >&2",
            "echo '> ~/.config/solana/id.json'",
        ] {
            assert!(found(line).is_none(), "{line}");
        }
    }

    #[test]
    fn mv_target_directory_receives_and_is_not_moved() {
        let h = homes("/h");
        let w = Wallets {
            paths: vec![(
                "/h/.config/solana/id.json".into(),
                "/h/.config/solana/id.json".into(),
            )],
            canonical: Vec::new(),
        };
        let cwd = Dirs {
            known: vec![PathBuf::from("/p")],
            ..Dirs::default()
        };
        let clobbers = |line: &str| clobber(&shell::parse(line).commands[0], &cwd, &h, &w);
        assert_eq!(clobbers("mv -t /h notes.txt"), None);
        assert_eq!(clobbers("mv --target-directory=/ notes.txt"), None);
        assert!(clobbers("mv -t /tmp /h/.config/solana").is_some());
        assert!(clobbers("mv -t /h/.config/solana id.json").is_some());
        assert!(clobbers("mv -t /tmp ~/.config/solana/id.json").is_some());
    }
}

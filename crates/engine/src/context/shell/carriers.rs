//! Programs that run a command their arguments spell out, in their own environment: package
//! runners (`pnpm exec solana …`), environment wrappers (`dotenvx run -- solana …`), toolchain
//! managers (`mise exec -- solana …`). The parser records that command beside the program's own,
//! with the standard input it has ([`super::finish_command`]).
//!
//! A carrier's words are read in order: its options, the words it takes for itself, the command. An
//! option takes a value only when the carrier's row says so.

use super::inline::is_amount_or_address;
use super::{
    assignment_name, base_name, c_script, is_interpreter, is_stdin_path, literal_program,
    moves_value, runs_subcommand, shell_word, Word, FAMILY, LAUNCHERS, SHELLS,
};
use crate::context::{Argv, Network};

/// A program, or one of its subcommands, that runs the command in its arguments.
#[derive(Clone, Copy)]
struct Carrier {
    program: &'static str,
    /// Empty for the program alone.
    subcommand: &'static str,
    place: Place,
    /// It runs what a project or a package provides: the command may name a package and its version,
    /// and an interpreter behind it counts as the carrier's own ([`super::interpreter_at`]).
    runner: bool,
    /// Options that take the next word as their value, and words that do (`yarn workspace <name>`).
    values: &'static str,
    /// Options whose value is a line a shell runs.
    lines: &'static str,
    /// Words of its own that may stand before the command (`rtk proxy`).
    own: &'static str,
    /// Options and words that run the command in another directory; `*` when it always does.
    moves: &'static str,
}

/// Where the command stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Behind the options.
    First,
    /// Behind one more word (`aws-vault exec <profile>`).
    Second,
    /// Behind a version, when one is given (`nvm exec 22`).
    AfterVersion,
    /// Behind `--` and anything before it, when the line has one (`mise exec node@22 --`).
    AfterDashes,
    /// Behind `-c` or `--command` and anything before it (`nix develop .#x -c`).
    AfterOption,
    /// Behind the options, when it is a program the parser knows: else a script of the project.
    Known,
}

const fn carrier(program: &'static str, subcommand: &'static str, place: Place) -> Carrier {
    Carrier {
        program,
        subcommand,
        place,
        runner: false,
        values: "",
        lines: "",
        own: "",
        moves: "",
    }
}

const fn runner(program: &'static str, subcommand: &'static str) -> Carrier {
    let mut row = carrier(program, subcommand, Place::First);
    row.runner = true;
    row
}

impl Carrier {
    const fn values(mut self, values: &'static str) -> Carrier {
        self.values = values;
        self
    }

    const fn lines(mut self, lines: &'static str) -> Carrier {
        self.lines = lines;
        self
    }

    const fn own(mut self, own: &'static str) -> Carrier {
        self.own = own;
        self
    }

    const fn moves(mut self, moves: &'static str) -> Carrier {
        self.moves = moves;
        self
    }

    const fn known(mut self) -> Carrier {
        self.place = Place::Known;
        self
    }
}

const NPM: &str = "-p --package -w --workspace --prefix -C --registry --loglevel --cache --omit \
                   --include --userconfig --script-shell";
const NPM_MOVES: &str = "-w --workspace --workspaces --ws";
const PNPM: &str = "--package -C --dir -F --filter --filter-prod --reporter --loglevel --registry \
                    --workspace-concurrency --resume-from --store-dir --use-node-version";
const PNPM_MOVES: &str = "-C --dir -F --filter --filter-prod -r --recursive";
const YARN: &str = "-p --package --cwd workspace -j --jobs --include --exclude --from --since";
const YARN_MOVES: &str = "--cwd workspace workspaces";
const BUN: &str = "-p --package -F --filter -r --preload -c --config --port";
const BUN_MOVES: &str = "--cwd -F --filter";
const UV: &str = "-w --with --with-editable --with-requirements --from --env-file -p --python \
                  --extra --no-extra --group --no-group --only-group --package --directory \
                  --project --config-file --cache-dir --index --default-index -i --index-url \
                  --extra-index-url -f --find-links -P --upgrade-package -C --config-setting \
                  --python-platform --resolution --prerelease --link-mode --color";
const CONDA: &str = "-n --name -p --prefix --cwd -e --env";
const MISE: &str = "-C --cd -E --env -j --jobs";
const NIX: &str = "--extra-experimental-features --experimental-features --store --system";

const CARRIERS: &[Carrier] = &[
    // JavaScript package managers and runners.
    runner("npx", "")
        .values(NPM)
        .lines("-c --call")
        .moves(NPM_MOVES),
    runner("npm", "exec")
        .values(NPM)
        .lines("-c --call")
        .moves(NPM_MOVES),
    runner("npm", "x")
        .values(NPM)
        .lines("-c --call")
        .moves(NPM_MOVES),
    runner("pnpx", "").values(PNPM),
    runner("pnpm", "dlx").values(PNPM).moves(PNPM_MOVES),
    runner("pnpm", "exec").values(PNPM).moves(PNPM_MOVES),
    runner("pnpm", "").known().values(PNPM).moves(PNPM_MOVES),
    runner("yarn", "dlx").values(YARN).moves(YARN_MOVES),
    runner("yarn", "exec")
        .values(YARN)
        .own("workspaces foreach")
        .moves(YARN_MOVES),
    runner("yarn", "")
        .known()
        .values(YARN)
        .own("workspaces foreach run")
        .moves(YARN_MOVES),
    runner("bunx", "").values(BUN),
    runner("bun", "x").values(BUN).moves(BUN_MOVES),
    runner("bun", "run").values(BUN).moves(BUN_MOVES),
    runner("bun", "exec").values(BUN).moves(BUN_MOVES),
    carrier("lerna", "exec", Place::AfterDashes)
        .values("--scope --ignore --concurrency --since")
        .moves("*"),
    carrier("nx", "exec", Place::AfterDashes).moves("*"),
    carrier("volta", "run", Place::First).values("--node --npm --yarn --pnpm --env"),
    carrier("fnm", "exec", Place::First).values("--using --fnm-dir --arch --log-level"),
    carrier("nvm", "exec", Place::AfterVersion),
    // Python and Ruby environments.
    // `uv tool run` is `uvx`.
    runner("uv", "run")
        .own("tool")
        .values(UV)
        .moves("--directory"),
    runner("uvx", "").values(UV).moves("--directory"),
    runner("pipx", "run").values("--spec --python --index-url -i --pip-args"),
    runner("poetry", "run")
        .values("-C --directory -P --project")
        .moves("-C --directory"),
    runner("pipenv", "run"),
    runner("pdm", "run").values("-p --project --venv"),
    runner("rye", "run"),
    runner("hatch", "run").values("-e --env -p --project"),
    runner("pixi", "run").values("-e --environment --manifest-path"),
    runner("conda", "run").values(CONDA).moves("--cwd"),
    runner("mamba", "run").values(CONDA).moves("--cwd"),
    runner("micromamba", "run").values(CONDA).moves("--cwd"),
    carrier("tox", "exec", Place::AfterDashes).values("-e -c --conf"),
    carrier("pyenv", "exec", Place::First),
    carrier("rbenv", "exec", Place::First),
    carrier("bundle", "exec", Place::First).values("--gemfile"),
    // Environment and secret wrappers.
    carrier("cross-env", "", Place::First),
    carrier("cross-env-shell", "", Place::First),
    carrier("env-cmd", "", Place::First).values("-f --file -r --rc-file -e --environments"),
    carrier("dotenv", "", Place::AfterDashes)
        .values("-e -v -p -c -f --file")
        .own("run"),
    carrier("dotenv-cli", "", Place::AfterDashes).values("-e -v -p -c"),
    carrier("dotenvx", "run", Place::AfterDashes)
        .values("-f --env-file -fk --env-keys-file -e --env -l --log-level --convention --ignore"),
    carrier("op", "run", Place::AfterDashes).values("--env-file --environment --account"),
    carrier("doppler", "run", Place::AfterDashes)
        .values("-p --project -c --config -t --token --mount --fallback --scope")
        .lines("--command"),
    carrier("infisical", "run", Place::AfterDashes)
        .values("-e --env --path --projectId --token -t --tags")
        .lines("-c --command"),
    carrier("varlock", "run", Place::AfterDashes).values("-p --path"),
    carrier("aws-vault", "exec", Place::Second).values("-d --duration --region -t --mfa-token"),
    carrier("chamber", "exec", Place::AfterDashes).values("-b --backend"),
    carrier("teller", "run", Place::AfterDashes).values("-c --config"),
    // Toolchains and shells.
    carrier("mise", "exec", Place::AfterDashes)
        .values(MISE)
        .lines("-c --command")
        .moves("-C --cd"),
    carrier("mise", "x", Place::AfterDashes)
        .values(MISE)
        .lines("-c --command")
        .moves("-C --cd"),
    carrier("asdf", "exec", Place::First),
    carrier("direnv", "exec", Place::Second),
    carrier("nix", "develop", Place::AfterOption).values(NIX),
    carrier("nix", "shell", Place::AfterOption).values(NIX),
    carrier("devbox", "run", Place::First).values("-c --config -e --env --env-file --environment"),
    carrier("flox", "activate", Place::AfterDashes)
        .values("-d --dir -r --remote")
        .lines("-c --command"),
    carrier("rtk", "", Place::First).own("proxy err test summary"),
    carrier("xvfb-run", "", Place::First).values(
        "-n --server-num -e --error-file -f --auth-file -p --xauth-protocol -s --server-args -w \
         --wait",
    ),
];

/// Packages whose program has another name.
const PACKAGE_PROGRAMS: &[(&str, &str)] = &[
    ("@coral-xyz/anchor-cli", "anchor"),
    ("chokidar-cli", "chokidar"),
];

/// Programs whose words are data to them: what they print, search, commit or open.
const DATA_PROGRAMS: &[&str] = &[
    "echo",
    "printf",
    "print",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "git",
    "gh",
    "cat",
    "bat",
    "ls",
    "sed",
    "awk",
    "gawk",
    "head",
    "tail",
    "less",
    "more",
    "man",
    "tldr",
    "help",
    "which",
    "whereis",
    "type",
    "alias",
    "test",
    "[",
    "[[",
    "read",
    "jq",
    "yq",
    "curl",
    "wget",
    "open",
    "code",
    "cursor",
    "vim",
    "nvim",
    "nano",
    "say",
    "logger",
    "notify-send",
    "touch",
    "mkdir",
    "rm",
    "cp",
    "mv",
    "ln",
    "diff",
    "cmp",
    "sort",
    "uniq",
    "wc",
    "brew",
    "apt",
    "apt-get",
    "pip",
    "pip3",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "cargo",
    "claude",
    "codex",
    "opencode",
    "for",
    "select",
    "case",
    "let",
    "ssh",
];

/// Programs that delete, move or lock what they name.
const CHANGERS: &[&str] = &[
    "rm", "grm", "srm", "unlink", "shred", "mv", "gmv", "find", "gfind", "bfs", "rsync", "chmod",
    "gchmod", "chown", "gchown", "chflags",
];

/// Programs that run the command after them.
const WRAPS: &[&str] = &[
    "env", "sudo", "doas", "nice", "ionice", "nohup", "time", "timeout", "command",
];

/// In a variable's name: programs with commands of the names in [`CHANGERS`], or that only print them.
const ITS_OWN_NAMES: &[&str] = &[
    "git", "docker", "podman", "nerdctl", "compose", "npm", "yarn", "bun", "kube", "aws", "gcloud",
    "gsutil", "rclone", "svn", "hg", "brew", "cargo", "echo", "print", "log",
];

/// Programs that run commands in a container, with its files and its CLI config.
const CONTAINERS: &[&str] = &[
    "docker",
    "docker-compose",
    "podman",
    "nerdctl",
    "kubectl",
    "oc",
];

/// What a command runs besides itself.
pub(super) struct Carried {
    /// The index of the word it starts at.
    pub(super) at: usize,
    pub(super) runs: Runs,
    /// In another directory than the line's.
    pub(super) moved: bool,
}

pub(super) enum Runs {
    Command(Vec<Word>),
    /// A line a shell runs.
    Line(Word),
}

/// The line that `words` joined are.
pub(super) fn joined(words: &[Word]) -> Word {
    let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
    Word {
        text: texts.join(" "),
        dynamic: words.iter().any(|w| w.dynamic),
        splits: false,
        quoted: true,
        plain_parens: true,
    }
}

/// Whether `options`, separated by blanks, holds `text`.
fn has(options: &str, text: &str) -> bool {
    !text.is_empty() && options.split_ascii_whitespace().any(|o| o == text)
}

/// The option of `--name=value`, else the word itself.
fn name_of(text: &str) -> &str {
    match text.split_once('=') {
        Some((name, _)) if name.starts_with('-') => name,
        _ => text,
    }
}

impl Carrier {
    /// The row of the program and subcommand `words` run, and where the words after it start.
    fn of(words: &[Word]) -> Option<(&'static Carrier, usize)> {
        let program = base_name(&words.first()?.text);
        CARRIERS
            .iter()
            .filter(|c| c.program == program)
            .find_map(|c| Some((c, c.begins(words)?)))
    }

    fn begins(&self, words: &[Word]) -> Option<usize> {
        let mut at = 1;
        while !self.subcommand.is_empty() {
            let word = words.get(at)?;
            let text = word.text.as_str();
            if text == self.subcommand {
                at = at.saturating_add(1);
                break;
            }
            // Options may stand before it (`npm --prefix app exec`), also in a variable.
            let own = has(self.own, text) || word.dynamic;
            at = self.past(at, text, own)?;
        }
        Some(at)
    }

    /// Past the word at `at`, with its value: `None` when it is no option, nor one of the carrier's
    /// `own` words.
    fn past(&self, at: usize, text: &str, own: bool) -> Option<usize> {
        let value = has(self.values, text);
        let option = text.starts_with('-') && text != "-";
        match (value, option || own) {
            (true, _) => Some(at.saturating_add(2)),
            (false, true) => Some(at.saturating_add(1)),
            (false, false) => None,
        }
    }

    /// What the carrier's words from `from` on give it to run: the index of the command's first
    /// word, or that of a line a shell runs, with the line.
    fn given(&self, words: &[Word], from: usize) -> Option<(usize, Option<Word>)> {
        let after = |mark: &dyn Fn(&str) -> bool| {
            let found = words.iter().skip(from).position(|w| mark(&w.text))?;
            Some(from.saturating_add(found).saturating_add(1))
        };
        let dashes = match self.place {
            Place::AfterOption => return Some((after(&|t| has("-c --command", t))?, None)),
            Place::AfterDashes => after(&|t| t == "--"),
            _ => None,
        };
        if let Some(at) = dashes {
            return Some((at, None));
        }
        let mut operand = matches!(self.place, Place::Second | Place::AfterVersion);
        let mut at = from;
        if self.place == Place::AfterDashes {
            // `mise exec node@22 -c '…'`
            let mut rest = words.iter().skip(from);
            at += rest
                .position(|w| has(self.lines, name_of(&w.text)))
                .unwrap_or(0);
        }
        loop {
            let word = words.get(at)?;
            let text = word.text.as_str();
            if text == "--" {
                return Some((at.saturating_add(1), None));
            }
            if has(self.lines, name_of(text)) {
                let line = match text.split_once('=') {
                    Some((_, value)) => Word {
                        text: value.to_string(),
                        ..word.clone()
                    },
                    None => words.get(at.saturating_add(1))?.clone(),
                };
                return Some((at, Some(line)));
            }
            at = match self.past(at, text, has(self.own, text)) {
                Some(next) => next,
                None if operand && (self.place == Place::Second || is_version(text)) => {
                    operand = false;
                    at.saturating_add(1)
                }
                None => return Some((at, None)),
            };
        }
    }

    /// Whether `before`, the words before the command, run it in another directory.
    fn changes_directory(&self, before: &[Word]) -> bool {
        let moving = |w: &Word| {
            let text = w.text.as_str();
            let cluster = || {
                let letters = text.strip_prefix('-').filter(|l| l.len() > 1);
                letters.is_some_and(|l| {
                    l.chars().all(|c| c.is_ascii_alphabetic())
                        && l.chars().any(|c| has(self.moves, &format!("-{c}")))
                })
            };
            has(self.moves, name_of(text)) || cluster()
        };
        self.moves == "*" || before.iter().any(moving)
    }
}

/// `22`, `v20.1`, `lts/iron`
fn is_version(text: &str) -> bool {
    text.trim_start_matches('v')
        .starts_with(|c: char| c.is_ascii_digit())
        || text.starts_with("lts/")
        || matches!(text, "node" | "stable" | "system" | "default")
}

/// Whether the words of `program` are data to it.
pub(super) fn is_data(program: &str) -> bool {
    DATA_PROGRAMS.contains(&program)
}

/// Whether the parser reads what `program` is given: a shell, a launcher, an interpreter, a Solana
/// CLI.
fn is_read(program: &str) -> bool {
    [SHELLS, LAUNCHERS, FAMILY]
        .iter()
        .any(|list| list.contains(&program))
        || is_interpreter(program)
}

/// The index of the interpreter behind a project runner (`uv run python …`, `npx tsx …`).
pub(super) fn interpreter_at(words: &[Word]) -> Option<usize> {
    let (carrier, from) = Carrier::of(words)?;
    let (at, None) = carrier.given(words, from)? else {
        return None;
    };
    let program = base_name(&words.get(at)?.text);
    (carrier.runner && is_interpreter(&program)).then_some(at)
}

/// Whether `words` have uv run Python on the code on its input: `uv run -`, `uv run --script -`.
pub(super) fn uv_reads_code(words: &[Word]) -> bool {
    let given = Carrier::of(words)
        .filter(|(carrier, _)| carrier.program == "uv")
        .and_then(|(carrier, from)| carrier.given(words, from));
    matches!(given, Some((at, None)) if words.get(at).is_some_and(|w| is_stdin_path(&w.text)))
}

/// The command or line that `words` run besides themselves. An interpreter behind a runner is not
/// one: its words are its script's, and `words` count as running it ([`super::interpreter_at`]).
/// `prose`: the text they are in may be no script ([`super::Parsed::prose`]).
pub(super) fn carried(words: &[Word], prose: bool) -> Option<Carried> {
    let first = words.first()?;
    let open = first.dynamic && !literal_program(&first.text);
    if open && !prose && names_cli(words, 1) {
        // `$SUDO solana transfer …`: it may stand for nothing.
        return Some(command(words, 1));
    }
    if let Some(at) = behind_expansion(words).filter(|_| open && !prose) {
        return Some(command(words, at));
    }
    let Some((carrier, from)) = Carrier::of(words).filter(|_| !open) else {
        let at = perl_arguments(words).or_else(|| given_at(words, prose))?;
        return Some(command(words, at));
    };
    let (at, line) = carrier.given(words, from)?;
    let moved = carrier.changes_directory(words.get(..at)?);
    if let Some(line) = line {
        return Some(Carried {
            at,
            runs: Runs::Line(line),
            moved,
        });
    }
    let start = words.get(at)?;
    let program = base_name(&start.text);
    let known = || is_read(&program) || CARRIERS.iter().any(|c| c.program == program);
    if carrier.place == Place::Known && (start.dynamic || !known()) {
        return None;
    }
    if super::interpreter_at(words) == Some(at) {
        // `npx bun x …`: it runs commands too.
        let runs = Carrier::of(words.get(at..)?).is_some();
        return runs.then(|| Carried {
            moved,
            ..command(words, at)
        });
    }
    let given = words.get(at..)?;
    let is_line = |w: &Word| w.text.contains(char::is_whitespace);
    let assignments = given.iter().take_while(|w| assignment_name(w).is_some());
    let line = match given.get(assignments.count()..)? {
        // The line itself starts with one.
        [] => given.get(given.iter().position(is_line)?..)?,
        line => line,
    };
    if line.first().is_some_and(is_line) {
        // `devbox run 'solana …'`, `cross-env-shell A=1 'solana …'`
        let one_word = |w: &&Word| !w.text.contains(char::is_whitespace);
        let before = given.iter().take(given.len() - line.len()).filter(one_word);
        let line: Vec<Word> = before.chain(line).cloned().collect();
        return Some(Carried {
            at,
            runs: Runs::Line(joined(&line)),
            moved,
        });
    }
    let mut command = command(words, at);
    command.moved = moved;
    if let Runs::Command(words) = &mut command.runs {
        if carrier.program == "uv" {
            name_python(words);
        }
        if carrier.runner {
            rename_package(words);
        }
    }
    Some(command)
}

fn command(words: &[Word], at: usize) -> Carried {
    Carried {
        at,
        runs: Runs::Command(words.get(at..).unwrap_or_default().to_vec()),
        moved: false,
    }
}

/// Give a command that starts with a package its program's name: `tsx@4 x.ts` runs `tsx`.
fn rename_package(words: &mut [Word]) {
    let package = |w: &&mut Word| !w.dynamic && !w.text.contains(':');
    let Some(first) = words.first_mut().filter(package) else {
        return;
    };
    let version = first.text.char_indices().skip(1).find(|&(_, c)| c == '@');
    if let Some((at, _)) = version {
        first.text.truncate(at);
    }
    if let Some((_, program)) = PACKAGE_PROGRAMS.iter().find(|(p, _)| *p == first.text) {
        first.text = program.to_string();
    }
}

/// `uv run x.py` and `uv run -` run Python.
fn name_python(words: &mut Vec<Word>) {
    let script = |w: &Word| w.text.ends_with(".py") || is_stdin_path(&w.text);
    if words.first().is_some_and(script) {
        words.insert(
            0,
            Word {
                text: "python3".to_string(),
                ..Word::default()
            },
        );
    }
}

/// Where the command starts that `words` run behind an expansion in the place of their program, as
/// `sudo` or `env` would run it (`$SUDO rm -rf x`, `$SUDO -n rm -rf x`): one of [`CHANGERS`], by its name
/// or its path, with a wrapper before it or none. Not behind a program with commands of those names
/// (`$GIT rm x`), nor one that prints them (`$ECHO rm x`).
fn behind_expansion(words: &[Word]) -> Option<usize> {
    let first = words.first()?.text.to_lowercase();
    if ITS_OWN_NAMES.iter().any(|name| first.contains(name)) {
        return None;
    }
    let mut at = 1;
    loop {
        let word = words.get(at)?;
        let text = word.text.as_str();
        let open = word.dynamic && !literal_program(text);
        at += match text {
            _ if open || assignment_name(word).is_some() => 1,
            "-u" | "-g" | "--user" | "--group" => 2,
            "-n" | "-E" | "-H" | "-S" | "--" | "--non-interactive" | "--preserve-env" => 1,
            _ => break,
        };
    }
    words.get(at..).is_some_and(starts_changer).then_some(at)
}

/// Whether `words` hand all the arguments of the function they stand in to what an expansion in the place
/// of their program names, as `sudo` would get them (`$SUDO "$@"`): not a program of [`ITS_OWN_NAMES`].
pub(super) fn hands_on_all(words: &[Word]) -> bool {
    let all = |w: &Word| matches!(w.text.as_str(), "$@" | "$*" | "${@}" | "${*}");
    let Some(at) = words.iter().position(all).filter(|at| *at > 0) else {
        return false;
    };
    let first = words[0].text.to_lowercase();
    let expansion = |w: &Word| w.dynamic && !literal_program(&w.text);
    expansion(&words[0])
        && !ITS_OWN_NAMES.iter().any(|name| first.contains(name))
        && words[1..at]
            .iter()
            .all(|w| expansion(w) || w.text.starts_with('-'))
}

/// Whether `words` are a command of one of [`CHANGERS`], by its name or its path, or one that a wrapper
/// before it runs.
pub(super) fn starts_changer(words: &[Word]) -> bool {
    let changes = |word: &Word| {
        let text = word.text.as_str();
        !word.dynamic
            && (!text.contains('/') || text.starts_with('/'))
            && CHANGERS.contains(&base_name(text).as_str())
    };
    let wraps = |word: &Word| !word.dynamic && WRAPS.contains(&word.text.as_str());
    let Some((word, rest)) = words.split_first() else {
        return false;
    };
    changes(word) || (wraps(word) && rest.iter().any(changes))
}

/// What follows an expansion that stands where a program does: behind `env` it may give variables
/// (`env $(cat .env | xargs) npm test`).
pub(super) fn after_expansion(words: &[Word]) -> Option<Carried> {
    let next = words.get(1).filter(|w| !w.dynamic)?;
    let follows = words.first()?.dynamic && !next.text.starts_with('-');
    follows.then(|| command(words, 1))
}

/// Whether `words[at]` names a Solana CLI and one of its subcommands follows it. A package's
/// path that ends like one (`degit org/repo/anchor deploy`) names none.
fn names_cli(words: &[Word], at: usize) -> bool {
    is_cli(words, at) && runs_subcommand(words, at, false)
}

fn is_cli(words: &[Word], at: usize) -> bool {
    words.get(at).is_some_and(|word| {
        let text = word.text.as_str();
        let program =
            !text.contains('/') || text.starts_with(['/', '.', '~']) || text.contains("bin/");
        !word.dynamic && program && FAMILY.contains(&base_name(text).as_str())
    })
}

/// Where the command starts that Perl code runs from its arguments (`perl -e 'alarm shift; exec @ARGV'
/// 30 cmd`, a `timeout` for systems without one).
fn perl_arguments(words: &[Word]) -> Option<usize> {
    let runs = |w: &Word| {
        let code = w.text.replace([' ', '('], "");
        code.contains("exec@ARGV") || code.contains("system@ARGV")
    };
    let perl = words.first().is_some_and(|w| base_name(&w.text) == "perl");
    let code = words.iter().position(|w| perl && runs(w))?;
    let shifted = words.get(code)?.text.matches("shift").count();
    let dashes = words.get(code + 1).is_some_and(|w| w.text == "--");
    let at = code.saturating_add(1 + shifted + usize::from(dashes));
    words.get(at).map(|_| at)
}

/// Where a command starts that a program no list names is given. Such a program may search for its
/// words, or install them (`skills find solana deploy`), so they have to show that they are a command:
/// a shell, or a Solana CLI and what it needs. In a container, and in `prose`, only a CLI command that
/// names mainnet counts.
fn given_at(words: &[Word], prose: bool) -> Option<usize> {
    /// Most words taken for the CLI.
    const MAX_TRIED: usize = 8;
    let first = words.first()?;
    let program = base_name(&first.text);
    let begins = |c: char| c.is_ascii_alphabetic() || "./~_@".contains(c);
    let named = first.dynamic || first.text.starts_with(begins);
    // A virtual machine's command is read where it runs (`elsewhere::machine_command`).
    let machine = super::elsewhere::MACHINES.contains(&program.as_str());
    if !named || machine || is_data(&program) || is_read(&program) {
        return None;
    }
    let typed = !prose && !CONTAINERS.contains(&program.as_str());
    if let Some(at) = shell_at(words).filter(|_| typed) {
        return Some(at);
    }
    let subcommand = |at: usize| {
        let next = words.get(at.saturating_add(1));
        next.is_some_and(|w| {
            w.text
                .starts_with(|c: char| c.is_ascii_lowercase() || c == '-')
        })
    };
    let is_command = |at: usize| {
        let given = words.get(at..).unwrap_or_default();
        let mainnet = Argv::from_shell(given).network() == Some(Network::Mainnet);
        let needed = |w: &Word| {
            !w.text.starts_with('-')
                && (w.dynamic || w.text.contains('.') || is_amount_or_address(&w.text))
        };
        let complete =
            || words.get(at - 1).is_some_and(|w| w.text == "--") || given.iter().any(needed);
        mainnet || (typed && runs_subcommand(words, at, false) && moves_value(given) && complete())
    };
    (1..words.len())
        .filter(|&at| is_cli(words, at) && subcommand(at))
        .take(MAX_TRIED)
        .find(|&at| is_command(at))
}

/// The index of a shell that a program is given to run (`docker exec c bash -c '…'`), rather than
/// its name as an option's value (`shellcheck -s bash`).
fn shell_at(words: &[Word]) -> Option<usize> {
    (1..words.len()).find(|&at| {
        let Some([before, shell, args @ ..]) = words.get(at - 1..) else {
            return false;
        };
        let value = before.text.starts_with('-') && before.text != "--";
        shell_word(shell) && (!value || c_script(&base_name(&shell.text), args).is_some())
    })
}

/// The index of a shell that `words` run in a container.
pub(super) fn container_shell_at(words: &[Word]) -> Option<usize> {
    let program = base_name(&words.first()?.text);
    shell_at(words).filter(|_| CONTAINERS.contains(&program.as_str()))
}

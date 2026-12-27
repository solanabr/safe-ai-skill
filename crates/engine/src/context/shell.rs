//! Shell command parsing for the Bash gate.
//!
//! [`parse`] turns a Bash tool command into the simple commands it runs, the way a POSIX shell
//! would split it: on newline, `;`, `&`, `&&`, `||` and `|`, honoring quotes, escapes and
//! comments. Redirections are dropped (they never reach a program's argv). Each simple command
//! is stripped of what runs *it* rather than being it: `NAME=value` prefixes, reserved words
//! (`!`, `{`, `if`, `do`, …) and wrappers (`env`, `sudo`, `nohup`, `time`, `command`, `exec`,
//! `xargs`, …). The parser recurses into everything that runs code the command line spells
//! out: `$(…)`, backticks, `<(…)`, `(…)` subshells, `bash|sh|zsh -c '…'`, `eval`, here-strings
//! and here-documents fed to a shell, and `find -exec`-style launchers.
//!
//! It never evaluates anything, but for putting the values the line gives its variables into the
//! scripts it hands a shell, and reading what a decoder prints for one. A word carrying an expansion
//! is marked [`Word::dynamic`], and one the shell may split into several words or globs
//! ([`Word::splits`]) makes every argument position after it unknowable. Shapes whose script is invisible on the command line (a
//! shell reading a file's text, `eval` of a variable from elsewhere, `python -c` naming `solana`)
//! set [`Parsed::opaque`]; unbalanced quotes or substitutions set [`Parsed::unparseable`]. Pure: no
//! I/O.

mod addresses;
mod apart;
pub mod calls;
mod carriers;
mod command;
mod elsewhere;
mod family;
mod functions;
mod inline;
mod launchers;
mod lexer;
mod names;
mod order;
mod output;
mod skip;
mod variables;
mod written;
mod xargs;
mod zsh;

use std::cell::RefCell;
use std::rc::Rc;

pub(crate) use apart::{apart, as_typed};
pub(crate) use command::looked_up;
use command::{finish_command, input_files, is_stdin_path};
pub(crate) use elsewhere::{machine_runs_input, machine_runs_shell, machine_words, requoted};
pub use family::{
    could_spell_family, dynamic_family_program, is_gated_word, mentions_family, FAMILY,
    FAMILY_VERBS, GATED_SEGMENTS,
};
use family::{is_value_verb, literal_program, moves_value, names_test_cluster, runs_family, Text};
use inline::Language;
pub use inline::{
    code_moves_value, starts_any_program, starts_program_as, starts_program_in,
    starts_program_in_file,
};
pub use launchers::is_shell;
pub(crate) use launchers::{
    c_script, carried_at, package_word, ssh_config_files, ssh_setting_command,
};
use launchers::{runs_subcommand, shell_args, shell_script, shell_word, ShellInput, LAUNCHERS};
use lexer::{brace_words, literal_words, Lexer};
use order::Order;
pub use output::emitted_by;
pub(crate) use output::holds_codes;
use output::{settled, SILENT};
pub(crate) use skip::{code_end, expanded};
pub(crate) use variables::claude_temps;
pub(crate) use variables::list_words;
#[cfg(test)]
pub(crate) use variables::with_claude_temp;
pub use variables::{
    expand_names, lists, literal_tail, names_bare, spelled_commands, temp_folders, temp_readings,
    temp_stand_in, with_temp_paths, with_temp_paths_in, with_temp_readings, LinePaths, TEMP_DIR,
    TEMP_VARS,
};

/// Deepest nesting of substitutions and `-c` scripts followed; deeper is unparseable.
const MAX_DEPTH: usize = 8;

/// Shells whose `-c` script, here-string or here-document is parsed as a script.
const SHELLS: &[&str] = &[
    "sh", "bash", "rbash", "zsh", "dash", "ksh", "mksh", "ash", "yash", "fish", "csh", "tcsh",
    "busybox",
];

/// Interpreters whose `-c`/`-e` code runs programs the parser cannot see (a versioned name,
/// `python3.12`, counts as its base).
const INTERPRETERS: &[&str] = &[
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "node",
    "nodejs",
    "tsx",
    "ts-node",
    "perl",
    "ruby",
    "deno",
    "bun",
    "zx",
    "php",
    "lua",
    "luajit",
    "rscript",
    "julia",
    "tclsh",
    "osascript",
    "pwsh",
    "powershell",
];

/// Whether `program` (a base name, [`base_name`]) is one of [`INTERPRETERS`].
pub fn is_interpreter(program: &str) -> bool {
    INTERPRETERS.iter().any(|i| {
        program
            .strip_prefix(i)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

/// The index of the interpreter a command runs: 0 for `python3 …`, the inner one behind a
/// project runner (`uv run python …`, `npx tsx …`, `pnpm tsx …`). `None` when it runs none.
pub fn interpreter_at(words: &[Word]) -> Option<usize> {
    match is_interpreter(&base_name(&words.first()?.text)) {
        true => Some(0),
        false => carriers::interpreter_at(words),
    }
}

/// Whether `words` have uv run Python on the code on its input (`uv run -`), which names no
/// interpreter ([`interpreter_at`]).
pub fn uv_reads_code(words: &[Word]) -> bool {
    carriers::uv_reads_code(words)
}

/// Reserved words stripped from the head of a simple command.
const RESERVED: &[&str] = &[
    "!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "case",
    "in", "esac", "select", "function",
];

/// One shell word after quote removal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Word {
    /// The text; an expansion keeps its source spelling (`$X`, `$(…)`).
    pub text: String,
    /// Carries an expansion (`$X`, `${…}`, `$(…)`, backticks, `<(…)`): the runtime value is
    /// unknown.
    pub dynamic: bool,
    /// The shell may split or glob it into a different number of words (an unquoted
    /// expansion, `"$@"`, `*`, `?`, `[`, `{a,b}`).
    pub splits: bool,
    /// Spelled with quotes or escapes.
    pub quoted: bool,
    /// Its parentheses are text: they stood in quotes, or belong to an expansion or a definition
    /// (`"App (v2)"/*`, `app/\(auth\)/*`). Not set where one of them groups alternatives (zsh's
    /// `(a|b)`, bash's `@(a|b)`), or where that is not known.
    pub plain_parens: bool,
}

/// What the shell expands in a word ([`Word::splits`], [`Word::plain_parens`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Expands {
    pub splits: bool,
    pub plain_parens: bool,
}

impl Word {
    pub fn expands(&self) -> Expands {
        Expands {
            splits: self.splits,
            plain_parens: self.plain_parens,
        }
    }

    /// Whether the parentheses are text in all of `words`, of which one word is made
    /// ([`Word::plain_parens`]).
    pub fn plain_parens_in(words: &[&Word]) -> bool {
        let mut with = words.iter().filter(|w| w.text.contains('(')).peekable();
        with.peek().is_some() && with.all(|w| w.plain_parens)
    }

    /// The word of `text` where a command line names a file in another place than its words: a
    /// redirect, the value of a flag.
    pub fn spelled(text: &str) -> Word {
        Word {
            text: text.to_string(),
            dynamic: text.contains(['$', '`']),
            ..Word::default()
        }
    }
}

/// One simple command: program word first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SimpleCommand {
    /// The words, with assignments, reserved words and wrappers stripped.
    pub words: Vec<Word>,
    /// Reached in a way Claude Code's `if: Bash(solana *)` filter may not see: after a
    /// newline or `&`, inside a substitution, subshell or script, behind a wrapper, or through
    /// a quoted or path-qualified program word.
    pub indirect: bool,
    /// Redirects output to a file (other than `/dev/null` or a descriptor).
    pub writes_file: bool,
    /// A top-level command spelled exactly `solana …`, `spl-token …` or `anchor …` (unquoted,
    /// lowercase, nothing stripped): the shape Claude Code's `if` filters send to `gate-bash`.
    pub canonical: bool,
}

impl SimpleCommand {
    /// The program's base name, lowercased (`/usr/bin/Solana` → `solana`).
    pub fn program(&self) -> String {
        self.words
            .first()
            .map(|w| base_name(&w.text))
            .unwrap_or_default()
    }

    /// The words it prints that the line spells, for an `echo` or a `printf` ([`xargs::emitted`]).
    pub(crate) fn printed_words(&self) -> Vec<Word> {
        xargs::emitted(&self.words)
    }

    /// It as a line spells it, for a substitution of what it prints ([`xargs::spelled`]).
    pub(crate) fn spelled(&self) -> Option<String> {
        xargs::spelled(&self.words)
    }

    /// Whether the program is `solana`, `spl-token` or `anchor`.
    pub fn is_family(&self) -> bool {
        FAMILY.contains(&self.program().as_str())
    }
}

/// One redirection of a simple command, as written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redirection {
    /// The descriptor glued before the operator (`2` in `2>f`), if any.
    pub fd: Option<String>,
    /// The operator: `>`, `>>`, `>|`, `&>`, `&>>`, `>&`, `<`, `<>`, `<&`, `<<`, `<<-` or `<<<`;
    /// `>(` for output into a process substitution (`> >(…)`).
    pub op: String,
    /// The target word; `None` for a process substitution.
    pub target: Option<Word>,
}

impl Redirection {
    /// Whether its target is a descriptor it copies (`2>&1`, `<&3`), moves (`2>&3-`) or closes
    /// (`2>&-`), not a file. After another operator the same word is a file (`> 1`).
    pub fn is_descriptor(&self) -> bool {
        let digits = |text: &str| text.chars().all(|c| c.is_ascii_digit());
        self.op.ends_with('&')
            && self.target.as_ref().is_some_and(|w| {
                let number = w.text.strip_suffix('-').unwrap_or(&w.text);
                !w.text.is_empty() && digits(number)
            })
    }
}

/// An input redirection of a loop, a group, a compound command or a subshell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRead {
    /// The index in [`Parsed::commands`] of the first command in it, and of the first after it.
    pub commands: [usize; 2],
    /// The redirection; a process substitution (`< <(…)`) is its target as it is spelled.
    pub input: Redirection,
}

/// The redirections of one simple command the command line spells, the pipes it reads and
/// feeds, and the environment it is given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Streams {
    /// The command's index in [`Parsed::commands`].
    pub command: usize,
    /// Its redirections, in source order.
    pub redirections: Vec<Redirection>,
    /// Its standard output feeds a pipe (`|`, `|&`).
    pub pipes_out: bool,
    /// Its standard input is a pipe.
    pub pipes_in: bool,
    /// Its `NAME=value` prefix assignments, a wrapper's included (`env A=1 x`), in source
    /// order: the words [`SimpleCommand::words`] drops. A command another one runs has that one's.
    pub assignments: Vec<Word>,
    /// Another command runs it and is recorded after it ([`carried_at`]).
    pub carried: bool,
    /// It runs apart from this shell, which keeps its folder and variables: in the background
    /// (`cd x &`), or as a program another one runs (`env cd x`, `xargs cd`, `nohup …`).
    pub apart: bool,
    /// The folder `env -C DIR` runs it in.
    pub chdir: Option<Word>,
}

/// One step of a command line, in the order the shell takes them: what a command sees of the
/// directory and the variables depends on those before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A script inside the line begins. One in a `process` of its own (`sh -c`) sees only the
    /// exported variables; a subshell, a substitution or an `eval` sees them all. One `kept` runs
    /// in this shell, as `eval`'s text does: what it changes stays after it.
    Enter { process: bool, kept: bool },
    /// It ends, and what it changed is gone.
    Leave,
    /// A statement `NAME=value` (`NAME+=value`).
    Assign(Word),
    /// Assignments that only the next [`Step::Run`] and the scripts it starts see.
    Prefix(Vec<Word>),
    /// The command at this index of [`Parsed::commands`] runs.
    Run(usize),
    /// A shell gets the script at this index of [`Parsed::opaque_shell_scripts`], whose commands are no
    /// steps of the line.
    Script(usize),
}

impl Streams {
    /// The files its redirections read or write, other than a descriptor.
    fn files<'s>(&'s self, ops: &'s [&str]) -> impl Iterator<Item = &'s Word> {
        let redirections = self.redirections.iter();
        let files = redirections.filter(move |r| ops.contains(&r.op.as_str()));
        let files = files.filter(|r| !r.is_descriptor());
        let targets = files.filter_map(|r| r.target.as_ref());
        targets.filter(|w| !w.text.is_empty())
    }

    /// The files it reads from (`< F`).
    pub fn read(&self) -> impl Iterator<Item = &Word> {
        self.files(&["<", "<>"])
    }

    /// The files it writes to (`> F`, `&>> F`).
    pub fn written(&self) -> impl Iterator<Item = &Word> {
        self.files(&[">", ">>", ">|", ">&", "&>", "&>>", "<>"])
    }
}

/// The parse of a whole command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    /// The command [`parse`] read, as given; empty for one a gate builds. What the parse keeps no
    /// trace of (an arithmetic command, `((…))`) is still in it.
    pub source: String,
    /// Every simple command, in source order, recursion included.
    pub commands: Vec<SimpleCommand>,
    /// Which of them have surely run when a later one does ([`Parsed::ran_before`]).
    pub order: Order,
    /// Quotes, substitutions or subshells do not balance, or nesting is too deep.
    pub unparseable: bool,
    /// Nesting of substitutions and `-c`/`eval` scripts ran past [`MAX_DEPTH`], so the parser
    /// stopped before reading the deepest commands. Set together with `unparseable`; unlike a
    /// plain unbalanced parse, a too-deep one is treated as unreadable by the on-chain gate
    /// whatever the visible text names, since a hidden family program could sit below the cut.
    pub too_deep: bool,
    /// Code runs whose text the command line does not spell out: a shell reading a pipe or a
    /// process substitution, `eval` of an expansion, interpreter code naming a solana-family
    /// program, a `source` of a process substitution.
    pub opaque: bool,
    /// Holds a command or process substitution.
    pub substitution: bool,
    /// Assigns a value naming a solana-family program (`X=solana`, `export X=…`, `for X in
    /// solana`): an expansion run as a program may be it.
    pub assigns_family: bool,
    /// Sets a variable the solana CLIs read their config through (`HOME`, `XDG_CONFIG_HOME`,
    /// `SOLANA_*` and `ANCHOR_*` other than a signer's, `ANCHOR_WALLET`), or sources a file that
    /// may. A literal `ANCHOR_PROVIDER_URL` is in [`Parsed::provider_urls`] instead.
    pub env_changed: bool,
    /// May set variables whose names the line does not show (`source .env`, `export $(cat .env)`).
    pub sets_unseen: bool,
    /// Runs a command in the background or in a subshell, whose assignments do not reach the rest of
    /// the line (`x=1 &`, `( x=1 )`).
    pub forks: bool,
    /// Runs a command in the background (`next dev &`).
    pub background: bool,
    /// The literal values the command line assigns to `ANCHOR_PROVIDER_URL`, in source order.
    pub provider_urls: Vec<String>,
    /// Changes directory (`cd`, `pushd`, `popd`, `env -C`) before a later command.
    pub cwd_changed: bool,
    /// The text is a script another command line runs, set by the gate that parses it on its own:
    /// what runs before it there is not in [`Parsed::commands`].
    pub nested: bool,
    /// The text may be prose: a string in other code.
    pub prose: bool,
    /// The command being read runs in another directory than the line, and so does what it runs.
    pub moved: bool,
    /// An opaque input (see [`Parsed::opaque`]) may run a value-moving command of a solana-family
    /// program, or one the parser cannot read.
    pub opaque_mention: bool,
    /// Files written with emitted script text that runs a value-moving solana-family command
    /// (`echo 'solana transfer …' > x.sh`, `cat > x.sh <<EOF`, `printf 'solana …' | tee x.sh`).
    /// A command's output (`grep solana … > f`, `anchor build | tee log`) is not script text.
    pub scripts: Vec<written::Script>,
    /// Runs one of [`Parsed::scripts`] after writing it (`bash x.sh`, `cat x.sh | bash`, `sh <
    /// x.sh`, `python3 x.py`, `source x`, `./x`, `xargs … sh -c`).
    pub write_then_run: bool,
    /// What the line gives its variables, in source order.
    pub variables: Vec<variables::Variable>,
    /// How many scripts were made of its variables.
    pub scripts_read: usize,
    /// How many words its lists were given, every value of each counted (`L+=(…)` gives `L` its
    /// words again, and a loop over `"${L[@]}"` reads them once more).
    pub list_words: usize,
    /// The files the line runs, in source order.
    pub runs: Vec<written::Run>,
    /// The functions the line defines.
    pub functions: Vec<functions::Function>,
    /// The values of `NAME=value` prefix assignments, which [`SimpleCommand::words`] drops
    /// (`S=~/.ssh/id_ed25519; cat $S`): checked for credential paths.
    pub assigned_values: Vec<String>,
    /// Files whose contents a wrapper turns into the command's arguments (`xargs -a F`), which
    /// [`SimpleCommand::words`] drops: checked as reads.
    pub arg_files: Vec<String>,
    /// Interpreter code fed on standard input (`python3 - <<EOF`, `python3 <<< '…'`, `echo '…' |
    /// node`), which no word carries: checked for the files it names.
    pub stdin_code: Vec<String>,
    /// Input redirect targets (`< F`, `3< F`, `<> F`), which [`SimpleCommand::words`] drops:
    /// checked as reads.
    pub input_files: Vec<String>,
    /// Output redirect targets (`> F`, `>> F`, `>| F`, `<> F`), other than a descriptor: the
    /// files the command line writes through a redirect.
    pub output_files: Vec<String>,
    /// The redirect targets that hold a group outside quotes (`< ~/.(ssh|aws)/id`), which zsh globs.
    pub group_files: Vec<String>,
    /// The output redirect targets of no simple command, each with the index in
    /// [`Parsed::commands`] of the first command that runs with it open: of a group, a compound
    /// command, a subshell or a function's body (`{ …; } > f`, `f() { …; } > f`), or of no command
    /// at all (`> f`, `exec 3>f`), whose index is the next command's.
    pub group_writes: Vec<(usize, String)>,
    /// What redirections give loops, groups and subshells to read (`while read d; do …; done < f`), in
    /// source order.
    pub group_reads: Vec<GroupRead>,
    /// Bodies of dynamic shell scripts the parser leaves opaque and does NOT list as commands,
    /// because they are not a word of any [`SimpleCommand`]: a dynamic here-string fed to a shell
    /// (`sh <<< "…$VAR…"`), a launcher's quoted command line (`watch "…$VAR…"`, `tmux new "…"`),
    /// a `su -c "…$VAR…"` script. A gate that scans indirect commands (the secrets/exfil gate)
    /// re-parses these so a secret read or upload inside one is still seen. A dynamic `-c`/`eval`
    /// script is reached through command words instead ([`crate::gates::bash::dynamic_script`]),
    /// so it is not duplicated here. See [`opaque_script`].
    pub opaque_shell_scripts: Vec<String>,
    /// The wrappers stripped from the head of a command (`sudo`, `env`, `nohup`, …), by name, in
    /// the order they were met: [`SimpleCommand::words`] no longer shows them.
    pub wrappers: Vec<String>,
    /// The options of each `env` stripped from the head of a command, as the shell reads them
    /// (`\env '-P' /tmp/e cat`: `-P`), in the order they were met.
    pub env_options: Vec<String>,
    /// The positional parameters a `set --` or a `sh -c SCRIPT ARG0 ARG…` gives the commands being
    /// read, `$0` first: a command that names them is also read with them in place.
    pub(crate) positional: Option<Vec<Word>>,
    /// Some of them may have been shifted off by then: a `shift` in a branch or a loop.
    pub(crate) shifted: bool,
    /// The `set --` that gives them may not run: they may also be the script's own.
    pub(crate) perhaps_set: bool,
    /// The aliases the line defines (`alias k='…'`, zsh's `alias -g X='…'`), in source order: a later
    /// command that starts with the name, or holds a global one as a word, runs the text.
    pub(crate) aliases: Vec<Alias>,
    /// The aliases whose text is being read: inside it, the name stands for no text again.
    pub(crate) expanding: Vec<String>,
    /// The commands being read run in a virtual machine that shares this machine's home folder
    /// (`orb …`, `colima ssh -- …`): a `sudo` or `doas` there raises privileges in the machine, so it
    /// is not one of [`Parsed::wrappers`], and OrbStack's `mac …` runs its command here.
    pub(crate) machine: bool,
    /// The indexes into [`Parsed::commands`] of the commands read while [`Parsed::machine`] held,
    /// in order ([`Parsed::runs_in_machine`]).
    pub(crate) in_machine: Vec<usize>,
    /// A shell or `source` runs, through a pipe, a here-string or a process substitution, code
    /// that holds the output of a command substitution the parser cannot resolve (#50): code no
    /// gate can read. A substitution that only prints a literal (`echo`, `printf`) is read in its
    /// place instead.
    pub substituted_code: bool,
    /// The line runs code, or makes its program word, in a shell form the parser does not read:
    /// zsh's `(e)` flag (`${(e)x}`), a zsh flag on the program word (`${(z)X}`), a split inside
    /// double quotes (`"${=X}"`), a glob qualifier that runs code (`*(e:'…':)`, `*(+f)`), a brace
    /// list too large to expand ([`brace_words`]). No gate can tell what runs.
    pub unread_code: bool,
    /// The scripts that a decoder (`base64 -d`) prints for a shell or an interpreter. `None` for one
    /// made of text the line does not spell out.
    pub decoded: Vec<Option<String>>,
    /// The redirections, pipe output and prefix assignments of each simple command the command
    /// line spells, by index into [`Parsed::commands`] and in that order
    /// ([`Parsed::streams_of`]). A command a launcher runs (`find -exec …`) has none.
    pub streams: Vec<Streams>,
    /// The line's commands, assignments and inner scripts in the order they run.
    pub steps: Vec<Step>,
    /// The next script read is a subshell or a substitution, not a process of its own.
    pub(crate) subshell: bool,
    /// The commands `xargs` runs on the standard input of the group, the compound command or the
    /// script they are in, by index into [`Parsed::commands`], until what that is has been read.
    pub(crate) unfed: Vec<(usize, xargs::Handing)>,
    /// The substitutions that stand among an `xargs` command's words for a list the line does not
    /// show (`$(cat list)` of `cat list | xargs rm`), as they are spelled there.
    pub(crate) lists: Vec<String>,
    /// What the line writes to files that an `xargs` may read back.
    pub(crate) listed: Vec<xargs::Written>,
    /// The next script read runs in this shell, as `eval`'s text does ([`Step::Enter`]).
    pub(crate) same_shell: bool,
}

/// An alias the line defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Alias {
    name: String,
    text: String,
    /// zsh's global alias (`alias -g`), which stands for its text wherever it is a word.
    global: bool,
}

impl Alias {
    /// The name it is called by.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// What it stands for.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }
}

impl Parsed {
    /// Whether `file`, one of the line's redirects, is that of a command, not of a loop or a group.
    pub fn is_claimed(&self, file: &str) -> bool {
        let mut all = self.streams.iter().flat_map(|s| &s.redirections);
        all.any(|r| r.target.as_ref().is_some_and(|w| w.text == file))
    }

    /// What the line wrote to the files that `source` names (`cat l`), as far as it spells it
    /// ([`xargs::read_back`]).
    pub(crate) fn written_back(&self, source: &str) -> Vec<Word> {
        xargs::read_back(&self.listed, source, &mut Vec::new())
    }

    /// Whether `commands[index]` runs in a virtual machine that shares this machine's home folder
    /// (`orb sudo reboot`, `colima ssh -- kill -9 1`): what it does to that machine itself is the
    /// machine's, what it does to the home is this machine's.
    pub fn runs_in_machine(&self, index: usize) -> bool {
        self.in_machine.binary_search(&index).is_ok()
    }

    /// The redirections and pipe output of `commands[index]`, when the parser recorded them.
    pub fn streams_of(&self, index: usize) -> Option<&Streams> {
        self.streams
            .binary_search_by_key(&index, |s| s.command)
            .ok()
            .and_then(|at| self.streams.get(at))
    }
}

/// Mark `out` opaque because of code in `text` it cannot read.
fn opaque(out: &mut Parsed, text: &str) {
    out.opaque = true;
    out.opaque_mention |= mentions_family(text);
}

/// Mark `out` as running code in a form the parser does not read ([`Parsed::unread_code`]).
fn unread(out: &mut Parsed) {
    out.opaque = true;
    out.unread_code = true;
}

/// Mark `out` opaque because of code in another language, which counts as naming a solana-family
/// program when it may run a value-moving command of one ([`inline`]). One that it only writes counts
/// when the line runs that file.
fn opaque_code(out: &mut Parsed, language: Language, code: &str) {
    out.opaque = true;
    match inline::runs_family(language, code) {
        true => out.opaque_mention = true,
        false => written::named_by_code(out, language, code, &[]),
    }
}

/// Record that an interpreter runs `code`.
fn reads_code(out: &mut Parsed, language: Language, code: &Output) {
    if let Output::Decoded(code) = code {
        out.decoded.push(code.clone());
    }
    let code = code.text().unwrap_or_default();
    opaque_code(out, language, code);
    if !code.is_empty() {
        out.stdin_code.push(code.to_string());
    }
}

/// Mark `out` opaque because of shell code that still expands, for the gates to read again. It counts
/// as naming a solana-family program when it may run a value-moving command of one, or when an
/// expansion hides what is done with one (`eval "$X solana"`).
fn opaque_shell(out: &mut Parsed, code: &str, depth: usize) {
    out.opaque = true;
    out.cwd_changed |= out.moved && mentions_family(code);
    out.opaque_mention |= runs_family(code, Text::Handed, depth) || {
        let mut words = code.split_whitespace();
        let hidden = words.next().is_some_and(|w| w.starts_with(['$', '`']));
        let cli = words.next().map(base_name);
        hidden && words.next().is_none() && cli.is_some_and(|w| FAMILY.contains(&w.as_str()))
    };
}

/// [`opaque_shell`] for code that is NOT a word of any [`SimpleCommand`]: a dynamic here-string body
/// (`sh <<< "…$VAR…"`), a launcher's quoted command line (`watch "…$VAR…"`), a `su -c "…$VAR…"`
/// script. The text is recorded so a gate that scans indirect commands (the secrets/exfil gate) can
/// re-parse it; a gate reading [`Parsed::commands`] alone would never see it. A dynamic `-c`/`eval`
/// script is reached through command words instead ([`crate::gates::bash::dynamic_script`]), so it is
/// not recorded here.
fn opaque_script(out: &mut Parsed, code: &str, depth: usize) {
    opaque_shell(out, code, depth);
    out.steps.push(Step::Script(out.opaque_shell_scripts.len()));
    out.opaque_shell_scripts.push(code.to_string());
}

/// Shortest command whose parse [`parse`] keeps for the next call.
const MEMO_MIN: usize = 4096;

thread_local! {
    /// The last long command parsed on this thread and its parse. Every gate on a Bash command
    /// parses it, so a long one would otherwise be parsed once per gate.
    static LAST_PARSE: RefCell<Option<(String, Parsed)>> = const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Scripts lexed on this thread: tests count the parser's work instead of timing it.
    static SCRIPTS_LEXED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Parse `command` (see the module docs). Never panics.
pub fn parse(command: &str) -> Parsed {
    if command.len() < MEMO_MIN {
        return parse_uncached(command);
    }
    let hit = LAST_PARSE.with(|last| match &*last.borrow() {
        Some((text, parsed)) if text == command => Some(parsed.clone()),
        _ => None,
    });
    if let Some(parsed) = hit {
        return parsed;
    }
    let parsed = parse_uncached(command);
    LAST_PARSE.with(|last| *last.borrow_mut() = Some((command.to_string(), parsed.clone())));
    parsed
}

thread_local! {
    /// The last line [`resolved_text`] read on this thread and what it gave: every gate's text
    /// prefilter asks it of the same line.
    static LAST_RESOLVED: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

/// The words of every command the parser reads in `command`, as it resolved them, lowercased and
/// joined by spaces, with the wrappers it stripped, its assignments and redirection targets: quotes
/// and backslashes removed, an `env -S` string split, and in a program word a variable the line sets
/// and an empty substitution filled in. Empty when the line holds nothing the parser could spell
/// otherwise than the text does. Kept for the next call with the same line.
pub fn resolved_text(command: &str) -> String {
    if !resolvable(command) {
        return String::new();
    }
    let hit = LAST_RESOLVED.with(|last| match &*last.borrow() {
        Some((text, resolved)) if text == command => Some(resolved.clone()),
        _ => None,
    });
    if let Some(resolved) = hit {
        return resolved;
    }
    let parsed = parse(command);
    let words = parsed.commands.iter().flat_map(|c| &c.words);
    let streams = parsed.streams.iter();
    let around = streams.flat_map(|s| {
        let targets = s.redirections.iter().filter_map(|r| r.target.as_ref());
        s.assignments.iter().chain(targets)
    });
    let mut out = String::new();
    for wrapper in &parsed.wrappers {
        out.push_str(&wrapper.to_lowercase());
        out.push(' ');
    }
    for word in words.chain(around) {
        out.push_str(&word.text.to_lowercase());
        out.push(' ');
        // And the patterns a form the `glob` crate reads otherwise stands for (`.(ssh|aws)`).
        if word.splits && (word.text.contains(['(', '[']) || word.text.contains("..")) {
            for form in crate::localfs::glob_readings(&word.text, word.plain_parens) {
                out.push_str(&form.to_lowercase());
                out.push(' ');
            }
        }
    }
    LAST_RESOLVED.with(|last| *last.borrow_mut() = Some((command.to_string(), out.clone())));
    out
}

/// Whether the parser may spell `command` otherwise than its text does: it holds an expansion, a
/// quote, a backslash, a brace or a paren (a group that globs), or an `env -S` (also inside a cluster, `-iSgh`, or as
/// `--split-string` and its abbreviations). Not one over the parse cap.
fn resolvable(command: &str) -> bool {
    let splits = command
        .split_whitespace()
        .any(|w| w.starts_with("--s") || (w.starts_with('-') && w.contains('S')));
    let resolvable = splits
        || command
            .bytes()
            .any(|b| matches!(b, b'$' | b'`' | b'{' | b'(' | b'\'' | b'"' | b'\\'));
    resolvable && command.len() <= crate::gates::bash::MAX_PARSE_BYTES
}

/// `command` as the parser reads it, for a check that reads a command line's text itself: each
/// command it records, in order, its words as it resolved them ([`resolved_text`]) and quoted where
/// the shell would read them otherwise, then ` | ` when its output is piped on, else ` ; `. Empty
/// when the line holds nothing the parser could spell otherwise.
pub fn respelled(command: &str) -> String {
    if !resolvable(command) {
        return String::new();
    }
    let parsed = parse(command);
    let piped = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_out);
    let quoted = |text: &str| {
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,~".contains(c);
        match !text.is_empty() && text.chars().all(plain) {
            true => text.to_string(),
            false => format!("'{}'", text.replace('\'', "'\\''")),
        }
    };
    let mut out = String::new();
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let words: Vec<String> = cmd.words.iter().map(|w| quoted(&w.text)).collect();
        out.push_str(&words.join(" "));
        out.push_str(if piped(at) { " | " } else { " ; " });
    }
    out
}

/// Whether a gate's text prefilter `test` holds for `command` as written, or for its words as the
/// parser resolves them ([`resolved_text`]): a spelling the parser reads as a command the gate judges
/// (`env -Sgh`, `g''h`, `g$()h`, `x=g; ${x}h`) is then no way past the prefilter.
pub fn either_spelling(command: &str, test: impl Fn(&str) -> bool) -> bool {
    if test(command) {
        return true;
    }
    let resolved = resolved_text(command);
    !resolved.is_empty() && test(&resolved)
}

fn parse_uncached(command: &str) -> Parsed {
    let mut out = Parsed {
        source: command.to_string(),
        ..Parsed::default()
    };
    parse_into(command, 0, false, &mut out);
    out.unfed.clear();
    out
}

/// The base name of a program word, lowercased: path (`/` or `\`), a zsh `=` prefix and a
/// `.exe` suffix removed (`C:\bin\Solana.EXE` → `solana`).
pub fn base_name(word: &str) -> String {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let mut name = name.trim_start_matches('=').to_ascii_lowercase();
    if name.ends_with(".exe") {
        name.truncate(name.len() - ".exe".len());
    }
    if is_avm_binary(&name) {
        name.truncate("anchor".len());
    }
    name
}

/// Whether `name` is a version of the anchor CLI as avm keeps it (`~/.avm/bin/anchor-1.1.2`).
fn is_avm_binary(name: &str) -> bool {
    name.strip_prefix("anchor-").is_some_and(|version| {
        let numbers = version.split_once('-').map_or(version, |(n, _)| n);
        numbers.split('.').count() == 3
            && numbers
                .split('.')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// What a script writes to its standard output, as far as the parser can tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Output {
    /// Nothing so far.
    #[default]
    Nothing,
    /// Literal text: what `echo`, `printf` or a here-string `cat` print.
    Text(String),
    /// Text holding the output of a command substitution the parser cannot resolve.
    Substituted(String),
    /// What a decoder prints (`base64 -d`), when the line spells out what it reads.
    Decoded(Option<String>),
    /// Output the parser cannot resolve.
    Unknown,
}

impl Output {
    /// `self`, then `next` written after it.
    fn then(self, next: Output) -> Output {
        match (self, next) {
            (Output::Nothing, next) => next,
            (done, Output::Nothing) => done,
            (a, b) if a.decoded() || b.decoded() => {
                Output::Decoded(a.exact().zip(b.exact()).map(|(a, b)| format!("{a}\n{b}")))
            }
            (Output::Unknown, _) | (_, Output::Unknown) => Output::Unknown,
            (Output::Text(a), Output::Text(b)) => Output::Text(format!("{a}\n{b}")),
            (a, b) => {
                let text = |output: &Output| output.text().unwrap_or_default().to_string();
                Output::Substituted(format!("{}\n{}", text(&a), text(&b)))
            }
        }
    }

    /// The text, when all of it is known.
    fn exact(&self) -> Option<&str> {
        match self {
            Output::Text(text) | Output::Decoded(Some(text)) => Some(text),
            _ => None,
        }
    }

    /// The text, when there is some (an unresolved substitution's left in place).
    fn text(&self) -> Option<&str> {
        let text = match self {
            Output::Substituted(text) => Some(text.as_str()),
            other => other.exact(),
        };
        text.filter(|text| !text.trim().is_empty())
    }

    fn decoded(&self) -> bool {
        matches!(self, Output::Decoded(_))
    }

    /// The text holds the output of a command substitution the parser cannot resolve.
    fn substituted(&self) -> bool {
        matches!(self, Output::Substituted(_))
    }
}

/// What [`parse_into`] learned about a script, for the command it is part of.
#[derive(Default)]
struct Script {
    /// What it writes to its standard output.
    output: Output,
    /// What its commands read from its standard input.
    reads: Reads,
    /// How many commands had been read before it; `None` for a function's body, which runs later.
    since: Option<usize>,
    /// The index in [`Parsed::commands`] of its first command.
    first: usize,
}

/// What a command finds on its standard input.
#[derive(Debug, Default)]
struct Stdin {
    text: Output,
    /// The commands that write it (what a shell reading it runs).
    from: String,
    /// The here-documents among them that reach it as they are (`cat <<EOF | xargs rm`).
    copied: Vec<Word>,
    /// Those commands as a line spells them, where that is known ([`xargs::spelled`]).
    line: Option<String>,
    /// The words the line spells that they print, among others or changed on the way
    /// ([`xargs::emitted`]): `~/a` of `(echo ~/a; cat list)`.
    prints: Vec<Word>,
    /// The words of those commands that hold the home by its variable, which the shell puts in: what
    /// [`Stdin::text`] has of them is spelled with it (`echo "$HOME/a"`, not `echo '$HOME/a'`).
    homes: Vec<String>,
}

/// Parse `script` into `out` at nesting `depth`; `indirect` marks every command found. Returns
/// what the script writes and reads.
fn parse_into(script: &str, depth: usize, indirect: bool, out: &mut Parsed) -> Script {
    parse_given(script, None, depth, indirect, out)
}

/// [`parse_into`] for a script whose standard input holds `given`.
fn parse_given(
    script: &str,
    given: Option<Rc<Stdin>>,
    depth: usize,
    indirect: bool,
    out: &mut Parsed,
) -> Script {
    let process = !std::mem::take(&mut out.subshell);
    let kept = std::mem::take(&mut out.same_shell);
    let first = out.commands.len();
    if depth > MAX_DEPTH {
        // Past the depth limit the deepest commands go unread: mark the parse unreadable and
        // record that the cause is excessive nesting, so the gate can ask even when nothing
        // family-shaped is visible above the cut.
        out.unparseable = true;
        out.too_deep = true;
        return Script {
            output: Output::Unknown,
            reads: Reads::Data,
            since: None,
            first,
        };
    }
    #[cfg(test)]
    SCRIPTS_LEXED.with(|n| n.set(n.get() + 1));
    let before = out.variables.len();
    let since = Some(out.commands.len());
    let here = out.order.here();
    out.steps.push(Step::Enter { process, kept });
    // What a subshell or a substitution does to the positional parameters ends with it.
    let own = !process && !kept;
    let outer = own.then(|| (out.positional.clone(), out.shifted, out.perhaps_set));
    let mut lx = Lexer::new(script, depth, out);
    lx.given = given;
    lx.run(indirect);
    let script = Script {
        output: lx.output,
        reads: lx.reads,
        since,
        first,
    };
    out.steps.push(Step::Leave);
    out.order.back(here);
    if let Some(outer) = outer {
        (out.positional, out.shifted, out.perhaps_set) = outer;
    }
    if depth > 0 {
        variables::leave(out, before);
    }
    script
}

/// [`parse_into`] for code that may not run.
fn parse_perhaps(script: &str, depth: usize, out: &mut Parsed) -> Script {
    let here = out.order.perhaps();
    let script = parse_into(script, depth, true, out);
    out.order.back(here);
    script
}

/// What a finished command reads from its standard input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Reads {
    /// Nothing that runs as code.
    #[default]
    Data,
    /// An interpreter's code (`python3 -`).
    Interpreter(Language),
    /// A script that a shell runs in a container or on another machine.
    Elsewhere(elsewhere::Place),
    /// A shell script.
    Shell,
    /// A shell script that the command around it reads line by line (`while read -r c; do eval "$c"`).
    Lines,
}

/// A simple command being collected.
#[derive(Default)]
struct Pending {
    words: Vec<Word>,
    herestrings: Vec<Word>,
    /// How many here-documents it has, and their bodies once they are read.
    heredocs: usize,
    documents: Vec<Word>,
    /// Those bodies, read ahead of the rest of their line, on a line that runs `xargs`.
    ahead: Vec<Word>,
    /// How many the stages before it in its pipeline have.
    heredocs_before: usize,
    writes_file: bool,
    piped_in: bool,
    /// Follows `|` or `||`, which Claude Code's `if` filters are not known to split on.
    after_pipe: bool,
    /// What the stage before it in its pipeline writes to it (`printf '…' | tee x.sh`), or what the
    /// command it is in has on its standard input (`… | (cd app && sh)`).
    stdin: Option<Rc<Stdin>>,
    /// The output of each process substitution among its words that [`parse_into`] resolved
    /// (`<(echo 'cat .env')` → `cat .env`): the code a shell or `source` reading it runs.
    procsubs: Vec<(String, Output)>,
    /// A subshell `( … )` in its place: the command it stands for.
    subshell: Option<Script>,
    /// Its output is redirected into a process substitution that runs it as shell code (`> >(sh)`).
    output_runs: bool,
    /// The command substitutions among its words, each with its output ([`Lexer::subs`]).
    subs: Vec<(String, Output)>,
    /// The process substitution it reads its input from (`cmd < <(…)`), and the descriptor it is on
    /// where the line names one (`3< <(…)`).
    input: Option<Word>,
    input_fd: Option<String>,
    /// Its redirections, in source order.
    redirections: Vec<Redirection>,
    /// A descriptor glued to the redirection being lexed (`2` in `2>f`).
    glued_fd: Option<String>,
    /// The redirection being lexed began with `&` (`&>`, `&>>`).
    both: bool,
    /// Its standard output feeds a pipe.
    pipes_out: bool,
    /// The assignments before the command that runs it, when another one does.
    inherited: Option<Vec<Word>>,
    /// That command runs it in another directory.
    moved: bool,
    /// The line runs it whatever happens before: not in a compound command, a pipeline or behind
    /// `&&` and `||`.
    always: bool,
    /// How many of its words [`Lexer::enter`] has seen.
    entered: usize,
    /// Where in [`Parsed::steps`] the line stood as [`Lexer::enter`] saw each of its words that
    /// opens a compound command: where its steps begin.
    openers: Vec<usize>,
    /// It ends with `&`: it runs in the background.
    background: bool,
}

impl Pending {
    /// Nothing of it has been read.
    fn is_empty(&self) -> bool {
        self.words.is_empty() && self.redirections.is_empty() && self.subshell.is_none()
    }

    /// Its standard input is its own: a here-string, a here-document or a file.
    fn has_input(&self) -> bool {
        self.heredocs > 0
            || !self.herestrings.is_empty()
            || self.input.is_some()
            || input_files(&self.redirections).next().is_some()
    }
}

/// Whether `word` is a reserved word that may stand before a command.
fn is_reserved(word: &Word) -> bool {
    !word.quoted && RESERVED.contains(&word.text.as_str())
}

/// Whether `c` ends an unquoted word.
fn is_metachar(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')'
    )
}

/// Whether a `#` at `i` starts a comment (it begins a word).
fn cmd_word_boundary(chars: &[char], i: usize) -> bool {
    i == 0
        || chars
            .get(i.wrapping_sub(1))
            .is_some_and(|&c| is_metachar(c))
}

/// Redirection targets that write nothing: `/dev/null`, the std streams, descriptors.
fn is_harmless_target(target: &str) -> bool {
    matches!(target, "/dev/null" | "/dev/stdout" | "/dev/stderr" | "-")
        || (!target.is_empty() && target.chars().all(|c| c.is_ascii_digit()))
}

/// Whether `word` is a `NAME=value` / `NAME+=value` assignment.
fn assignment_name(word: &Word) -> Option<&str> {
    let (name, _) = word.text.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let mut chars = name.chars();
    let first = chars.next()?;
    let valid = (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some(name)
}

/// Whether `option`, given to `declare`, `typeset` or `local`, makes the names after it namerefs
/// (`-n`, `-gn`). Each then stands for the variable it names where the shell has namerefs (bash 4.3
/// on), and stays unset where it has none (bash 3.2 and zsh refuse `-n`): its value is one the hook
/// cannot know.
pub(crate) fn makes_nameref(program: &str, option: &str) -> bool {
    matches!(program, "declare" | "typeset" | "local")
        && option
            .strip_prefix('-')
            .is_some_and(|letters| !letters.starts_with('-') && letters.contains('n'))
}

/// Most text that [`same_line_assignments`] puts in place of long values: `A=$A$A` doubles one each
/// time.
const MAX_PUT_IN_PLACE: usize = 1024 * 1024;

/// A value up to this long is no such one: a path or a name, which the line can always use.
const SHORT_VALUE: usize = 4096;

/// Variables a command line assigns as statements of their own (`f=x;`, `export D=x &&`,
/// `local p="$f/y"`), in source order, with quotes removed and references to variables assigned
/// earlier on the line (`$f`, `${f}`) expanded. A later entry for a name overrides an earlier
/// one. A value whose text cannot be known (a `$(…)` or backtick substitution, or a variable not
/// assigned earlier on the line) drops the name: a lookup then finds no value. A prefix
/// assignment to a command (`f=x cmd`) lasts only for that command and is not listed.
pub fn same_line_assignments(command: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut known: Vec<(String, String)> = Vec::new();
    let mut left = MAX_PUT_IN_PLACE;
    // Statements are read one at a time so a value can use the ones before it.
    let mut rest = command;
    while !rest.is_empty() {
        let (words, next) = statement_words(rest, &known, &mut left);
        rest = next;
        let mut iter = words.iter().peekable();
        let leader = iter.peek().map(|w| w.0.clone()).unwrap_or_default();
        let leads = matches!(
            leader.as_str(),
            "export" | "declare" | "typeset" | "local" | "readonly"
        );
        let mut nameref = false;
        if leads {
            iter.next();
            while let Some(option) = iter.next_if(|w| w.0.starts_with('-')) {
                nameref |= makes_nameref(&leader, &option.0);
            }
        }
        let words: Vec<&(String, bool)> = iter.collect();
        // A nameref's value is not its text: it drops the name.
        if nameref {
            for (text, _) in &words {
                let name = text.split_once('=').map_or(text.as_str(), |(name, _)| name);
                known.retain(|(n, _)| n != name);
                out.retain(|(n, _)| n != name);
            }
            continue;
        }
        let pairs: Vec<Option<(&str, &str)>> = words
            .iter()
            .map(|(text, _)| {
                let (name, value) = text.split_once('=')?;
                let mut chars = name.chars();
                let first = chars.next()?;
                ((first.is_ascii_alphabetic() || first == '_')
                    && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .then_some((name, value))
            })
            .collect();
        // Only a statement made of assignments (after `export` and the like) lasts.
        if pairs.is_empty() || (!leads && pairs.iter().any(Option::is_none)) {
            continue;
        }
        for (pair, (_, dynamic)) in pairs.iter().zip(&words) {
            let Some((name, value)) = pair else { continue };
            known.retain(|(n, _)| n != name);
            out.retain(|(n, _)| n != name);
            if !dynamic {
                known.push((name.to_string(), value.to_string()));
                out.push((name.to_string(), value.to_string()));
            }
        }
    }
    out
}

/// The words of the first statement of `text` (up to an unquoted `;`, `&`, `|`, newline or
/// parenthesis), each with quotes removed, known variables expanded, and whether its value is
/// unknown, also because no more than `left` of long values may be put in place; and the text after
/// the statement.
fn statement_words<'a>(
    text: &'a str,
    known: &[(String, String)],
    left: &mut usize,
) -> (Vec<(String, bool)>, &'a str) {
    let mut words: Vec<(String, bool)> = Vec::new();
    let mut word = String::new();
    let mut dynamic = false;
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = text.char_indices().peekable();
    let mut lookup = |name: &str| {
        let (_, value) = known.iter().rev().find(|(n, _)| n == name)?;
        if value.len() > SHORT_VALUE {
            *left = left.checked_sub(value.len())?;
        }
        Some(value.as_str())
    };
    while let Some((i, c)) = chars.next() {
        match (quote, c) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => word.push(c),
            (Some('"'), '"') => quote = None,
            (None, '\'' | '"') => {
                quote = Some(c);
                in_word = true;
            }
            (_, '\\') => {
                if let Some((_, escaped)) = chars.next() {
                    word.push(escaped);
                }
                in_word = true;
            }
            (_, '`') => {
                dynamic = true;
                in_word = true;
            }
            (_, '$') => {
                in_word = true;
                match chars.peek().map(|&(_, n)| n) {
                    Some('(') => dynamic = true,
                    Some('{') => {
                        chars.next();
                        let mut name = String::new();
                        for (_, n) in chars.by_ref() {
                            if n == '}' {
                                break;
                            }
                            name.push(n);
                        }
                        match lookup(&name) {
                            Some(v) => word.push_str(v),
                            None => dynamic = true,
                        }
                    }
                    Some(n) if n.is_ascii_alphabetic() || n == '_' => {
                        let mut name = String::new();
                        while let Some(&(_, n)) = chars.peek() {
                            if !(n.is_ascii_alphanumeric() || n == '_') {
                                break;
                            }
                            name.push(n);
                            chars.next();
                        }
                        match lookup(&name) {
                            Some(v) => word.push_str(v),
                            None => dynamic = true,
                        }
                    }
                    Some(_) => dynamic = true,
                    None => word.push('$'),
                }
            }
            (Some(_), _) => word.push(c),
            (None, ';' | '&' | '|' | '\n' | '(' | ')') => {
                if in_word {
                    words.push((std::mem::take(&mut word), dynamic));
                }
                return (words, &text[i + c.len_utf8()..]);
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    words.push((std::mem::take(&mut word), dynamic));
                    dynamic = false;
                    in_word = false;
                }
            }
            (None, _) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push((word, dynamic));
    }
    (words, "")
}

#[cfg(test)]
mod tests;

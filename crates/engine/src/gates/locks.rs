//! A lock, an opening or a hardening of safe-ai-skill's own folders and files, and of the folders
//! above them.
//!
//! Every hook runs the plugin's program from below Claude Code's config folder, and keeps its
//! state in the data dir below it. A change of rights there can stop the hooks from starting, and
//! the hooks whose failure lets a call through then judge nothing. The places, from the config
//! folder the hooks see down ([`Places`]): the config folder (`CLAUDE_CONFIG_DIR`, else
//! `~/.claude`), its `plugins`, `plugins/cache` and the marketplace folders that hold the plugin,
//! `plugins/data`, the plugin root and every folder that holds it below the home, and the data dir
//! and every folder that holds it there; with what is in the plugin root and the data dir.
//!
//! - A **lock** takes a right the owner needs there from the owner: read, write and search on a
//!   folder, read and write on a data file, read and run on a program ([`Kind`]). A mode does
//!   (`000`, `600`, `u-x`, `a-x`, `-R 644`), and so do an ACL entry that denies everyone or the
//!   owner (`chmod +a`, `setfacl`), an immutable or append-only flag (`chflags`, `chattr`) and
//!   another owner (`chown`).
//! - An **opening** lets group or others write there (`777`, `g+w`, an ACL that allows them).
//! - Both are refused at every tier and at Off ([`decide_own`]), as a delete or a move of those
//!   places is.
//! - A change that only takes group's or others' rights, or gives the owner all it needs (`700`,
//!   `755`, `u+rwx`, `-R go-rwx`), is no concern.
//! - A lock of a folder above the config folder (the home and up) is refused from Relaxed up and
//!   not at Off ([`decide_bash`]), as `rm -rf ~` is. So is a recursive lock or opening from there
//!   (`chmod -R 000 ~`, `chown -R nobody ~`), which reaches the places below it too.
//! - So is a lock of a folder directly in the home that the delete guard keeps, by its own reading:
//!   one that holds documents, keys or settings (`~/Documents`, `~/.ssh`), work, or another of the
//!   user's folders (`~/Downloads`), not one made within the last day. So is a lock of a folder
//!   below the home that holds a keypair (`~/.config/solana`), or of a file that holds one. A
//!   folder's owner losing read, search or write counts; a keypair's owner, read alone (read-only
//!   is everyday hardening).
//!
//! The same change counts however the line spells it: `chmod`, `chown`, `chflags`, `chattr`,
//! `setfacl`, Windows' `icacls` and `attrib +R` ([`icacls`], [`attrib`]; a new owner takes nothing
//! away there), `install -d` with a mode, owner or flags ([`install`]), rsync's `--chmod` onto the
//! folder a transfer lands on ([`rsync`]), a `find` that runs one on what it finds
//! ([`FindRun`]), and typed code (`os.chmod`, perl's `chmod`, `fs.chmodSync`, a path the code
//! puts behind the home it reads), read as the shared reader of typed code reads it
//! ([`typed_changes`]).
//!
//! A target is judged where its links lead, and from each folder the line may be in
//! ([`targets::walk`]). A mode, an owner or a flag by a variable that nothing in sight sets is no
//! lock, and one the line shows, also as a default, counts (`${MODE:-000}`, [`Reader`]). One that may
//! be anything (`"$(cat mode.txt)"`) is taken at its worst, but for a folder of the user's that counts
//! only by its age (`~/projects`). At its worst too is a target through a `..` the hook cannot place,
//! as for the own-files rule: one after a part that is not there, on a line that could make a link
//! there, or past the run's lookups ([`targets::Scope::landings`], at Off too); and a relative one, or
//! `$PWD`, after a `cd` through such a `..`. It may be each place whose path ends in the names after
//! that `..`, and any of them where none follow ([`Places::named_by`]):
//! `./mk.sh && chmod -R 000 new/..` may lock the plugin's folder, `new/../.claude` the config folder.
//! A part the hook cannot know (`$(cat n.txt)`) stands for any name from Relaxed up, and at Off inside
//! the config folder ([`Places::any_named`]). All of a folder such a substitution names
//! (`"$(cat d.txt)"`), or of the folder a `cd` went into that way (`.`), may be the home
//! ([`wipe::unknown_folder_all_of`]): a change that reaches below it (`-R`, a `find` from it) is
//! judged from Relaxed up as one of the home, as `rm -rf` of it is.

use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::finddelete::{self, Finder, Pick};
use crate::gates::readfrom::loops::{self, Item};
use crate::gates::unknowns::{LineNames, UNSET};
use crate::gates::{codeuse, secretpath, targets, wipe};
use crate::localfs::Landing;
use crate::policy::tier::Tier;

/// The name the plugin's folders and program go by.
const PLUGIN: &str = "safe-ai-skill";

/// A right of a file's owner, as mode bits.
const R: u8 = 4;
const W: u8 = 2;
const X: u8 = 1;

/// What a place is, and so what its owner needs there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A folder: read, write and search.
    Folder,
    /// A data file: read and write.
    Data,
    /// A program: read and run.
    Program,
    /// A file that holds a Solana keypair: read alone. A read-only keypair is everyday hardening.
    Key,
}

impl Kind {
    fn needs(self) -> u8 {
        match self {
            Kind::Folder => R | W | X,
            Kind::Data => R | W,
            Kind::Program => R | X,
            Kind::Key => R,
        }
    }

    const ALL: [Kind; 3] = [Kind::Folder, Kind::Data, Kind::Program];
}

/// What a change does to a place of one [`Kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Effect {
    /// The owner keeps what it needs, and group and others get no write.
    Kept,
    /// Group or others may write.
    Opened,
    /// The owner loses a right it needs.
    Locked,
}

/// Who an ACL entry names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Who {
    /// Everyone, the owner among them.
    Everyone,
    /// The owner.
    Owner,
    /// Someone else: another user, a group, or others.
    Other,
}

/// What the word that says a change (a mode, an owner, flags) holds where the command runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Given {
    /// Each value it may have, with [`UNSET`] for a part that nothing in sight sets.
    Shown(Vec<String>),
    /// What a file or a command the hook does not know gives.
    Anything,
}

/// How a command's words read where it runs.
struct Reader<'a> {
    given: &'a dyn Fn(&Word) -> Given,
    paths: &'a dyn Fn(&Word) -> Vec<PathBuf>,
}

impl Reader<'_> {
    /// The worst change that `word` may say, each value as `read` takes it: for the owner of a
    /// folder.
    fn worst(&self, word: &Word, read: &dyn Fn(&str) -> Change) -> Change {
        let values = match (self.given)(word) {
            Given::Shown(values) => values,
            Given::Anything => return Change::Unknown,
        };
        let changes = values.iter().map(|value| match value.contains(UNSET) {
            true => without_unset(value, read),
            false => read(value),
        });
        let worst = changes.max_by_key(|change| change.effect(Kind::Folder));
        worst.unwrap_or(Change::Nothing)
    }
}

/// What the parts of `value` between commas say that hold nothing unset: `u-w,$REST` takes the
/// owner's write, `$MODE`, `0$MODE` and `u=$R` nothing the line shows.
fn without_unset(value: &str, read: &dyn Fn(&str) -> Change) -> Change {
    let shown = value.split(',').filter(|part| !part.contains(UNSET));
    let shown: Vec<&str> = shown.collect();
    match shown.is_empty() {
        true => Change::Nothing,
        false => read(&shown.join(",")),
    }
}

/// What `word`, of a command of the line `parsed` that sees `scope`, holds there ([`Given`]), through
/// `left` variables that take their value from another one at most.
pub(crate) fn given_in(
    word: &Word,
    parsed: &shell::Parsed,
    scope: &targets::Scope,
    names: &LineNames,
    left: usize,
) -> Given {
    if !word.dynamic {
        return Given::Shown(vec![word.text.clone()]);
    }
    if let Some(given) = argument_given(parsed, &word.text) {
        return given;
    }
    // `. ./env.sh; chown "$USER"`: what the hook's environment has for it is not what the line reads.
    let name = word.text.trim_start_matches(['$', '{']);
    let name = name.trim_end_matches('}');
    let steps = parsed.steps.iter().flat_map(|step| match step {
        shell::Step::Assign(word) => std::slice::from_ref(word),
        shell::Step::Prefix(words) => words,
        _ => &[],
    });
    let assigned = steps.filter_map(|word| word.text.split_once('='));
    let assigned: Vec<(&str, &str)> = assigned.filter(|(set, _)| *set == name).collect();
    if assigned.is_empty() && names.may_give_anything(&word.text) {
        return Given::Anything;
    }
    let texts = scope.texts(word);
    let sure = texts.iter().all(|t| t.empty.is_empty() && t.any.is_empty());
    let mut values: Vec<String> = match !texts.is_empty() && sure {
        true => texts.into_iter().map(|t| t.text).collect(),
        false => {
            let known = |spelled: &str| secretpath::known_in(scope, spelled);
            match names.unset_parts(&word.text, &known) {
                Some(values) => values,
                None => return Given::Anything,
            }
        }
    };
    // `MODE=000; [ -n "$X" ] && MODE=755`: each value the line gives it, whichever is the last.
    for (_, value) in assigned {
        let value = Word::spelled(value.trim_matches(['"', '\'']));
        // Its own old value (`MODE=${MODE:-755}`) is another one's.
        if value.dynamic && (left == 0 || value.text.contains(name)) {
            continue;
        }
        match given_in(&value, parsed, scope, names, left.saturating_sub(1)) {
            Given::Shown(more) => values.extend(more),
            Given::Anything => return Given::Anything,
        }
    }
    Given::Shown(values)
}

/// What the line's functions give the argument `text` of theirs (`$1`, `${2}`) where the line calls
/// them; `None` for another word, or where the line has no function.
fn argument_given(parsed: &shell::Parsed, text: &str) -> Option<Given> {
    let at = text.strip_prefix('$')?;
    let at = at
        .strip_prefix('{')
        .and_then(|at| at.strip_suffix('}'))
        .unwrap_or(at);
    let at: usize = at.parse().ok().filter(|at| *at > 0)?;
    let is_function = |name: &str| parsed.functions.iter().any(|f| f.name() == name);
    let runs = |name: &str| parsed.commands.iter().any(|cmd| cmd.program() == name);
    if parsed.functions.is_empty() || runs("shift") || runs("set") {
        return None;
    }
    let calls = parsed.commands.iter().filter(|cmd| {
        let program = cmd.words.first();
        program.is_some_and(|program| is_function(&program.text))
    });
    let given: Vec<&Word> = calls.filter_map(|cmd| cmd.words.get(at)).collect();
    Some(match given.iter().any(|word| word.dynamic) {
        true => Given::Anything,
        false => Given::Shown(given.iter().map(|word| word.text.clone()).collect()),
    })
}

/// What one command does to the rights on its targets.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change {
    /// An octal mode: the owner's, group's and others' rights.
    Octal { owner: u8, group: u8, other: u8 },
    /// Symbolic mode clauses: who (`ugoa`, empty for all), the operator and the rights.
    Symbolic(Vec<(String, char, String)>),
    /// ACL entries: who, whether they deny, and the rights they name.
    Acl(Vec<(Who, bool, u8)>),
    /// A flag that keeps the owner from writing: immutable or append-only.
    Frozen,
    /// Another owner.
    Owner,
    /// Nothing that touches the rights here: an unlock flag, a group, an ACL entry removed.
    Nothing,
    /// One the line does not show.
    Unknown,
}

impl Change {
    /// What it does to a place of `kind`.
    fn effect(&self, kind: Kind) -> Effect {
        if self.lost(kind) != 0 {
            return Effect::Locked;
        }
        let opened = match self {
            Change::Octal { group, other, .. } => (group | other) & W != 0,
            Change::Symbolic(clauses) => symbolic_owner(clauses, kind).1,
            Change::Acl(entries) => entries.iter().any(|(who, deny, rights)| {
                matches!(who, Who::Everyone | Who::Other) && !deny && rights & W != 0
            }),
            _ => false,
        };
        match opened {
            true => Effect::Opened,
            false => Effect::Kept,
        }
    }

    /// The rights its owner had at a place of `kind` and no longer has (mode bits): of what the
    /// kind needs, and write under an immutable or append-only flag, which a keypair, read alone,
    /// keeps working under. All of them where the line does not show the change.
    fn lost(&self, kind: Kind) -> u8 {
        let needs = kind.needs();
        match self {
            Change::Octal { owner, .. } => needs & !owner,
            Change::Symbolic(clauses) => match symbolic_owner(clauses, kind).0 {
                Some(owner) => needs & !owner,
                None => needs,
            },
            Change::Acl(entries) => entries
                .iter()
                .filter(|(who, deny, _)| *deny && matches!(who, Who::Everyone | Who::Owner))
                .fold(0, |lost, (_, _, rights)| lost | (rights & needs)),
            Change::Frozen => match kind {
                Kind::Key => 0,
                _ => W,
            },
            Change::Owner | Change::Unknown => needs,
            Change::Nothing => 0,
        }
    }
}

/// What symbolic clauses leave of the owner's rights and whether they let group or others write,
/// applied in order to an owner who has what `kind` needs and a group and others with no write. A
/// clause with no who leaves what the usual mask (`022`) keeps: the owner's rights, and group's
/// and others' read and run. `None` for the owner's when a clause copies another's rights, which
/// the line does not show.
fn symbolic_owner(clauses: &[(String, char, String)], kind: Kind) -> (Option<u8>, bool) {
    let needs = kind.needs();
    let (mut owner, mut others_write) = (needs, false);
    for (who, op, rights) in clauses {
        let mut bits = 0;
        for c in rights.chars() {
            bits |= match c {
                'r' => R,
                'w' => W,
                'x' => X,
                // Run for a folder, and for a program, which already has it.
                'X' if matches!(kind, Kind::Folder | Kind::Program) => X,
                'X' | 's' | 't' => 0,
                // A copy of another's rights the line does not show.
                _ => return (None, false),
            };
        }
        let all = who.is_empty() || who.contains('a');
        let to_owner = all || who.contains('u');
        let to_others = (all && !who.is_empty()) || who.contains(['g', 'o']);
        let to_others_masked = to_others || who.is_empty();
        match op {
            '-' if to_owner => owner &= !bits,
            '+' if to_owner => owner |= bits,
            '=' if to_owner => owner = bits,
            _ => {}
        }
        let write = bits & W != 0;
        match op {
            '+' | '=' if to_others && write => others_write = true,
            '-' | '=' if to_others_masked && (write || *op == '=') => {
                others_write &= !(*op == '-' && write) && !(*op == '=' && !write)
            }
            _ => {}
        }
    }
    (Some(owner), others_write)
}

/// An octal mode (`755`, `0700`, `2775`), as the owner's, group's and others' rights.
fn octal(text: &str) -> Option<Change> {
    if text.is_empty() || text.len() > 4 || !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let digits: Vec<u8> = text.bytes().map(|b| b - b'0').collect();
    let at = |from_end: usize| match digits.len().checked_sub(from_end) {
        Some(i) => digits[i],
        None => 0,
    };
    Some(Change::Octal {
        owner: at(3),
        group: at(2),
        other: at(1),
    })
}

/// A mode (`755`, `u+x`), at its worst where it is none.
fn mode(text: &str) -> Change {
    let mode = octal(text).or_else(|| symbolic(text));
    mode.unwrap_or(match text.is_empty() {
        true => Change::Nothing,
        false => Change::Unknown,
    })
}

/// A symbolic mode (`u+rwx,go-w`, `a=rX`, `-x`).
fn symbolic(text: &str) -> Option<Change> {
    let mut clauses = Vec::new();
    for clause in text.split(',') {
        let at = clause.find(['+', '-', '='])?;
        let (who, rest) = clause.split_at(at);
        if !who.chars().all(|c| "ugoa".contains(c)) {
            return None;
        }
        // `u+r-x`: several operators in one clause, each with the same who.
        let mut ops = rest;
        while let Some(op) = ops.chars().next() {
            let tail = &ops[1..];
            let end = tail.find(['+', '-', '=']).unwrap_or(tail.len());
            let rights = &tail[..end];
            if !rights.chars().all(|c| "rwxXstugo".contains(c)) {
                return None;
            }
            clauses.push((who.to_string(), op, rights.to_string()));
            ops = &tail[end..];
        }
    }
    (!clauses.is_empty()).then_some(Change::Symbolic(clauses))
}

/// The rights an ACL entry's permissions name, as mode bits.
fn acl_rights(perms: &str) -> u8 {
    let mut bits = 0;
    for perm in perms.split([',', ' ']).map(str::trim) {
        bits |= match perm {
            "read" | "list" | "readattr" | "readextattr" => R,
            "write" | "append" | "add_file" | "add_subdirectory" | "delete_child" | "writeattr"
            | "writeextattr" => W,
            "execute" | "search" => X,
            _ => 0,
        };
    }
    bits
}

/// The number of the account the hooks run as; Windows has none.
fn own_number() -> Option<String> {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and cannot fail.
    let number = Some(unsafe { libc::geteuid() }.to_string());
    #[cfg(not(unix))]
    let number = None;
    number
}

/// The names `env` gives that account: `USER` and `LOGNAME`, and where it has neither, as on
/// Windows, `USERNAME`.
fn own_names(env: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let given = |var: &str| env(var).filter(|name| !name.is_empty());
    let names: Vec<String> = ["USER", "LOGNAME"].into_iter().filter_map(given).collect();
    match names.is_empty() {
        true => given("USERNAME").into_iter().collect(),
        false => names,
    }
}

/// The hooks' own environment, for [`own_names`].
fn hook_env(var: &str) -> Option<String> {
    std::env::var(var).ok()
}

/// Whether `name` is the user the hooks run as: by number, or by a name the environment gives.
fn is_owner(name: &str) -> bool {
    own_number().is_some_and(|number| number == name)
        || own_names(hook_env).iter().any(|own| own == name)
}

/// Whether the owner `chown` reads in `spec` (`owner`, `owner:group`, `owner.group`) is that user;
/// a name may have a dot of its own.
fn gives_to_owner(spec: &str) -> bool {
    let owner = spec.split(':').next().unwrap_or_default();
    is_owner(owner)
        || owner
            .split_once('.')
            .is_some_and(|(name, _)| is_owner(name))
}

/// The owner in `spec` (`nobody:"$(id -gn)"`), which decides alone: what comes before the first `:` that
/// is in no expansion.
fn owner_word(spec: &Word) -> Word {
    let text = spec.text.as_str();
    let mut at = 0;
    while let Some(next) = text[at..].find(['$', '`', ':']) {
        at += next;
        if text[at..].starts_with(':') {
            let owner = &text[..at];
            return Word {
                text: owner.to_string(),
                dynamic: spec.dynamic && owner.contains(['$', '`']),
                ..spec.clone()
            };
        }
        at += secretpath::expansion_at(&text[at..]).map_or(1, |expansion| expansion.len().max(1));
    }
    spec.clone()
}

/// What giving `spec` (`owner`, `owner:group`, `:group`) does.
fn owner_change(spec: &str) -> Change {
    match spec.split([':', '.']).next().unwrap_or_default() {
        "" => Change::Nothing,
        owner if owner.contains(UNSET) => Change::Nothing,
        _ if gives_to_owner(spec) => Change::Nothing,
        _ => Change::Owner,
    }
}

/// What the BSD `flags` do: their names, or the octal number of all of them.
fn flags_change(flags: &str) -> Change {
    let frozen = match u32::from_str_radix(flags, 8) {
        Ok(bits) => bits & FROZEN_BITS != 0,
        Err(_) => flags
            .split(',')
            .any(|flag| FROZEN_FLAGS.contains(&flag.to_ascii_lowercase().as_str())),
    };
    match frozen {
        true => Change::Frozen,
        false => Change::Nothing,
    }
}

/// A macOS ACL entry (`everyone deny search`, `user:alice allow write,append`).
fn mac_acl(entry: &str) -> Option<(Who, bool, u8)> {
    let mut words = entry.split_whitespace();
    let who = words.next()?;
    let kind = words.next()?;
    let perms: Vec<&str> = words.collect();
    let who = match who.to_ascii_lowercase().as_str() {
        "everyone" | "everyone@" => Who::Everyone,
        "owner@" => Who::Owner,
        other => match other.split_once(':') {
            Some(("user", name)) if is_owner(name) => Who::Owner,
            _ => Who::Other,
        },
    };
    let deny = match kind.to_ascii_lowercase().as_str() {
        "deny" => true,
        "allow" => false,
        _ => return None,
    };
    Some((who, deny, acl_rights(&perms.join(","))))
}

/// A POSIX ACL spec (`u::r-x,o::rwx`, `u:alice:rw`, `d:g::rwx`), as entries.
fn posix_acl(spec: &str) -> Change {
    let mut entries = Vec::new();
    for entry in spec.split(',') {
        let entry = entry.trim();
        let entry = entry
            .strip_prefix("d:")
            .or_else(|| entry.strip_prefix("default:"))
            .unwrap_or(entry);
        let parts: Vec<&str> = entry.split(':').collect();
        let (tag, name, perms) = match parts.as_slice() {
            [tag, name, perms] => (*tag, *name, *perms),
            _ => return Change::Unknown,
        };
        let mut rights = 0;
        for c in perms.chars() {
            rights |= match c {
                'r' => R,
                'w' => W,
                'x' | 'X' => X,
                '-' => 0,
                _ => return Change::Unknown,
            };
        }
        match (tag, name) {
            // The owner's entry: its rights, as `=` sets them.
            ("u" | "user", "") => entries.push((Who::Owner, true, !rights & (R | W | X))),
            ("u" | "user", name) if is_owner(name) => {}
            ("m" | "mask", _) => {}
            _ => entries.push((Who::Other, false, rights)),
        }
    }
    Change::Acl(entries)
}

/// Whether `cmd` changes a link itself and not what it leads to: `-h` of chmod, chown, chgrp and
/// chflags, or `--no-dereference`, before `--`.
fn link_itself(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    if !matches!(program.as_str(), "chmod" | "chown" | "chgrp" | "chflags") {
        return false;
    }
    let args = cmd.words.get(1..).unwrap_or_default();
    let mut options = args.iter().take_while(|w| w.text != "--");
    options.any(|w| {
        let t = w.text.as_str();
        let short = t.len() > 1 && t.starts_with('-') && !t.starts_with("--");
        // A chmod mode may start with `-` too (`-x`), never with an `h`.
        let mode = program == "chmod" && symbolic(t).is_some();
        t == "--no-dereference" || (short && !mode && t[1..].contains('h'))
    })
}

/// Whether a path spelled `text` can name a link at its end, which `-h` then changes itself. After
/// a `/` (`docs/`, `docs//`), and as `.` or `..` (`docs/.`, or `.` after `cd docs`), it names a
/// folder, wherever links led to it, and BSD chmod -h and chflags -h change that.
fn names_link(text: &str) -> bool {
    !matches!(text.rsplit('/').next(), None | Some("" | "." | ".."))
}

/// Whether `word`, on the line `command`, is a folder by its own path, not by a link that led to it:
/// what `pwd -P` or `realpath` prints, and `$PWD` or `pwd` after a `cd -P` (`physical`).
fn names_folder_itself(word: &Word, command: &str, physical: bool) -> bool {
    let printed = ["pwd -P", "realpath", "readlink -f"];
    let here = || word.text.to_ascii_lowercase().contains("pwd");
    let dynamic = word.dynamic || word.text.contains(['$', '`']);
    dynamic && (printed.iter().any(|p| command.contains(p)) || (physical && here()))
}

/// Puts `account`, the user's own, in each owner of `line`, parsed as `parsed`, that prints or
/// names it (`$(whoami)`, `"$(id -u):$(id -g)"`, `$USER`, `U=$(whoami); chown "$U"`): giving a
/// folder to oneself takes nothing away. Not on a line that may give those names another meaning,
/// or run them as another user: one with a function, an alias, a sourced file or its own `PATH`, or
/// a shell that `sudo` or `su` starts.
fn name_own_account(parsed: &mut shell::Parsed, line: &str, account: Option<String>) {
    let program = |word: &Word| shell::base_name(&word.text);
    let runs = |names: &[&str]| {
        let mut words = parsed.commands.iter().filter_map(|cmd| cmd.words.first());
        words.any(|w| names.contains(&program(w).as_str()))
    };
    let mut spelled = line.split(|c: char| c.is_whitespace() || ";&|()\"'`".contains(c));
    let as_another =
        spelled.any(|w| matches!(shell::base_name(w).as_str(), "sudo" | "doas" | "su"));
    let shells = ["sh", "bash", "zsh", "dash", "ksh", "fish"];
    let mut words = line.split_whitespace();
    let starts_shell = words.any(|w| shells.contains(&shell::base_name(w).as_str()));
    if !parsed.functions.is_empty()
        || parsed.sets_unseen
        || runs(&["alias", "source", ".", "eval", "enable", "hash"])
        || (as_another && (starts_shell || runs(&["su"])))
    {
        return;
    }
    // The line's own variables, each with whether every value it gets is that account: in a
    // statement, before a command, as an argument (`export`, `env`), or by name (`read`, `for`).
    let mut own: Vec<(String, bool)> = Vec::new();
    for step in &parsed.steps {
        let (given, named): (&[Word], bool) = match step {
            shell::Step::Assign(word) => (std::slice::from_ref(word), false),
            shell::Step::Prefix(words) => (words, false),
            shell::Step::Run(at) => match parsed.commands.get(*at) {
                Some(cmd) => {
                    let sets = [
                        "read",
                        "for",
                        "select",
                        "mapfile",
                        "readarray",
                        "getopts",
                        "printf",
                    ];
                    (&cmd.words, sets.contains(&cmd.program().as_str()))
                }
                None => continue,
            },
            _ => continue,
        };
        for word in given {
            let (name, value) = match word.text.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None if named => (word.text.as_str(), None),
                None => continue,
            };
            if name == "PATH" {
                return;
            }
            let account = value.is_some_and(|v| own_account(v.trim_matches(['"', '\'']), &own));
            match own.iter_mut().find(|(known, _)| known == name) {
                Some((_, was)) => *was &= account,
                None => own.push((name.to_string(), account)),
            }
        }
    }
    let Some(account) = account else {
        return;
    };
    for cmd in &mut parsed.commands {
        let install = matches!(cmd.program().as_str(), "install" | "ginstall");
        let icacls = cmd.program() == "icacls";
        let mut wanted = false;
        for word in &mut cmd.words {
            let text = word.text.as_str();
            // `"$USERNAME:(F)"`: the rights stay beside the account.
            if icacls && own_account(text, &own) {
                let rights = text.split_once(':').map(|(_, rights)| rights);
                word.text = format!("{account}:{}", rights.unwrap_or_default());
                word.dynamic = false;
                continue;
            }
            if wanted && !text.starts_with('-') {
                wanted = false;
                if own_account(text, &own) {
                    word.text.clone_from(&account);
                    word.dynamic = false;
                    word.splits = false;
                }
                continue;
            }
            wanted |=
                shell::base_name(text) == "chown" || (install && matches!(text, "-o" | "--owner"));
        }
    }
}

/// Whether the owner `text` gives (`owner`, `owner:group`) is the user's own account, read from the
/// environment or a command that prints it, or from one of the line's variables in `own`.
fn own_account(text: &str, own: &[(String, bool)]) -> bool {
    if !text.starts_with(['$', '`']) {
        return false;
    }
    let Some(expansion) = secretpath::expansion_at(text) else {
        return false;
    };
    let after = &text[expansion.len()..];
    if !(after.is_empty() || after.starts_with([':', '.'])) {
        return false;
    }
    let code = expansion
        .strip_prefix("$(")
        .and_then(|code| code.strip_suffix(')'))
        .or_else(|| {
            expansion
                .strip_prefix('`')
                .and_then(|code| code.strip_suffix('`'))
        });
    if let Some(code) = code {
        let words: Vec<&str> = code.split_whitespace().collect();
        let Some((program, options)) = words.split_first() else {
            return false;
        };
        let program = program.strip_prefix("/usr/bin/").unwrap_or(program);
        return match program {
            "whoami" | "logname" => options.is_empty(),
            // `-u`, `-un`, `-u -n`: no group, and no other user.
            "id" => {
                let letters: String = options.concat().replace('-', "");
                letters.contains('u')
                    && options.iter().all(|o| o.starts_with('-') && o.len() > 1)
                    && letters.chars().all(|c| matches!(c, 'u' | 'n' | 'r'))
            }
            _ => false,
        };
    }
    let name = expansion
        .trim_start_matches(['$', '{'])
        .trim_end_matches('}');
    match own.iter().find(|(known, _)| known == name) {
        Some((_, account)) => *account,
        None if name == "USERNAME" => hook_env(name).is_some_and(|user| is_owner(&user)),
        None => matches!(name, "USER" | "LOGNAME" | "UID" | "EUID"),
    }
}

/// What `cmd` changes, the words it changes it on, and whether recursively; `None` for a command
/// that changes no rights.
fn change_of(cmd: &SimpleCommand, reader: &Reader<'_>) -> Option<(Change, Vec<Word>, bool)> {
    let args = cmd.words.get(1..).unwrap_or_default();
    change_of_words(&cmd.program(), args, reader)
}

/// [`change_of`] for `program` (its base name) with `args`.
fn change_of_words(
    program: &str,
    args: &[Word],
    reader: &Reader<'_>,
) -> Option<(Change, Vec<Word>, bool)> {
    let program = program.to_string();
    if program == "setfacl" {
        return Some(setfacl(args, reader));
    }
    if matches!(program.as_str(), "install" | "ginstall") {
        return install(args, reader);
    }
    if program == "rsync" {
        return rsync(args, reader);
    }
    if program == "icacls" {
        return icacls(args, reader);
    }
    if program == "attrib" {
        return Some(attrib(args, reader));
    }
    if !matches!(program.as_str(), "chmod" | "chown" | "chflags" | "chattr") {
        return None;
    }
    let mut recursive = false;
    let mut words: Vec<&Word> = Vec::new();
    let mut ended = false;
    for w in args {
        let t = w.text.as_str();
        if ended || !t.starts_with('-') || t == "-" {
            words.push(w);
            continue;
        }
        if t == "--" {
            ended = true;
            continue;
        }
        let long = t.starts_with("--");
        // For chmod a mode or an ACL removal may start with `-` (`-x`, `-a`); for chattr an
        // attribute taken away does (`-i`).
        let word_like = !long
            && match program.as_str() {
                "chmod" => symbolic(t).is_some() || t.starts_with("-a"),
                "chattr" => !t[1..].contains(['R', 'V', 'f', 'v']),
                _ => false,
            };
        if word_like {
            words.push(w);
            continue;
        }
        if t == "--recursive" || (!long && t[1..].contains('R')) {
            recursive = true;
        }
        if let Some(model) = t.strip_prefix("--reference") {
            let files = args.iter().filter(|w| !w.text.starts_with('-'));
            let model = Word::spelled(model.trim_start_matches('='));
            let change = as_the_model(&program, &(reader.paths)(&model));
            return Some((change, files.cloned().collect(), recursive));
        }
    }
    let first = *words.first()?;
    let shown = |w: &Word| (!w.dynamic).then(|| w.text.clone());
    let said = |read: &dyn Fn(&str) -> Change| reader.worst(first, read);
    let (change, rest): (Change, &[&Word]) = match program.as_str() {
        "chmod" => {
            let text = shown(first).unwrap_or_default();
            if text.starts_with("-a") {
                (Change::Nothing, words.get(2..).unwrap_or_default())
            } else if text.starts_with("+a") || text.starts_with("=a") {
                // `+a# 2 "entry"`: an index before the entry.
                let skip = usize::from(text.ends_with('#'));
                let entry = words.get(1 + skip).and_then(|w| shown(w));
                let entry = entry.as_deref().and_then(mac_acl);
                let change = entry.map_or(Change::Unknown, |e| Change::Acl(vec![e]));
                (change, words.get(2 + skip..).unwrap_or_default())
            } else {
                (said(&mode), &words[1..])
            }
        }
        "chown" => {
            let change = match (reader.given)(&owner_word(first)) {
                Given::Shown(specs) => {
                    let changes = specs.iter().map(|spec| owner_change(spec));
                    let worst = changes.max_by_key(|change| change.effect(Kind::Folder));
                    worst.unwrap_or(Change::Nothing)
                }
                Given::Anything => Change::Unknown,
            };
            (change, &words[1..])
        }
        "chflags" => (said(&flags_change), &words[1..]),
        _ => {
            // chattr: the attributes first (`+i`, `-a`, `=ai`), then the files.
            let modes = words
                .iter()
                .take_while(|w| w.text.starts_with(['+', '-', '=']))
                .count();
            let attributes =
                |t: &str| match t.starts_with(['+', '=']) && t[1..].contains(['i', 'a']) {
                    true => Change::Frozen,
                    false => Change::Nothing,
                };
            let changes = words[..modes].iter().map(|w| reader.worst(w, &attributes));
            let worst = changes.max_by_key(|change| change.effect(Kind::Folder));
            (worst.unwrap_or(Change::Nothing), &words[modes..])
        }
    };
    Some((
        change,
        rest.iter().map(|w| (*w).clone()).collect(),
        recursive,
    ))
}

/// What `--reference` of one of `models`, the files it may be, makes of its targets: their mode, or
/// their owner. At its worst where none is there.
fn as_the_model(program: &str, models: &[PathBuf]) -> Change {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let read = |path: &PathBuf| {
            let meta = crate::localfs::metadata(path).ok()?;
            Some(match program {
                "chmod" => octal(&format!("{:03o}", meta.mode() & 0o777))?,
                _ => owner_change(&meta.uid().to_string()),
            })
        };
        let changes: Option<Vec<Change>> = models.iter().map(read).collect();
        let changes = changes.into_iter().flatten();
        let worst = changes.max_by_key(|change| change.effect(Kind::Folder));
        worst.unwrap_or(Change::Unknown)
    }
    #[cfg(not(unix))]
    {
        let _ = (program, models);
        Change::Unknown
    }
}

/// What an `install` with `args` changes: with `-d` (`--directory`) the mode (`-m`, `--mode`),
/// owner (`-o`, `--owner`) or BSD flags (`-f`) of each folder it names, which it sets on one that
/// is there already too. Without `-d` it puts files in place: a write the tamper rule judges.
fn install(args: &[Word], reader: &Reader<'_>) -> Option<(Change, Vec<Word>, bool)> {
    let mut dirs = false;
    let mut change = Change::Nothing;
    let mut folders = Vec::new();
    let mut ended = false;
    let mut words = args.iter();
    // What `-m`, `-o` or `-f` (`option`) set with `value`.
    let set = |option: char, value: Option<&Word>, change: &mut Change| {
        let Some(value) = value else {
            return;
        };
        let next = match option {
            'm' => reader.worst(value, &mode),
            'o' => reader.worst(value, &|owner| match is_owner(owner) || owner.is_empty() {
                true => Change::Nothing,
                false => Change::Owner,
            }),
            _ => reader.worst(value, &flags_change),
        };
        // Neither the user's own name nor other flags change what the mode does.
        if option != 'm' && next == Change::Nothing {
            return;
        }
        // Another owner or a flag that keeps the owner out is a lock whatever the mode.
        if !matches!(*change, Change::Owner | Change::Frozen) {
            *change = next;
        }
    };
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if ended || !text.starts_with('-') || text == "-" {
            folders.push(word.clone());
            continue;
        }
        if text == "--" {
            ended = true;
            continue;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(Word::spelled(value))),
                None => (long, None),
            };
            let option = match name {
                "directory" => {
                    dirs = true;
                    continue;
                }
                "mode" => 'm',
                "owner" => 'o',
                "group" | "target-directory" | "suffix" | "strip-program" => {
                    if value.is_none() {
                        words.next();
                    }
                    continue;
                }
                _ => continue,
            };
            let value = value.or_else(|| words.next().cloned());
            set(option, value.as_ref(), &mut change);
            continue;
        }
        // A cluster of short options (`-dm`, `-m000`, `-d`); the ones with a value take the rest
        // of the cluster or the next word.
        for (at, option) in text.char_indices().skip(1) {
            match option {
                'd' => dirs = true,
                'm' | 'o' | 'f' | 'g' | 't' | 'S' | 'B' => {
                    let rest = &text[at + option.len_utf8()..];
                    let value = match rest.is_empty() {
                        true => words.next().cloned(),
                        false => Some(Word::spelled(rest)),
                    };
                    if matches!(option, 'm' | 'o' | 'f') {
                        set(option, value.as_ref(), &mut change);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    dirs.then_some((change, folders, false))
}

/// What an `rsync` with `--chmod` changes: the folder a transfer of a folder's contents (`src/`,
/// `.`) lands on takes the mode `--chmod` gives folders (`D000`, or an item with neither `D` nor
/// `F`), as GNU rsync applies it; the worst of them counts. A remote destination (`host:path`) is
/// none of this machine's.
fn rsync(args: &[Word], reader: &Reader<'_>) -> Option<(Change, Vec<Word>, bool)> {
    let mut specs: Vec<Word> = Vec::new();
    let mut operands: Vec<&Word> = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if let Some(spec) = text.strip_prefix("--chmod=") {
            specs.push(Word::spelled(spec));
        } else if text == "--chmod" {
            specs.extend(words.next().cloned());
        } else if matches!(text, "-e" | "-f" | "-T" | "-B" | "-M") {
            // Short options that take the next word.
            words.next();
        } else if !text.starts_with('-') {
            operands.push(word);
        }
    }
    if specs.is_empty() {
        return None;
    }
    let (destination, sources) = operands.split_last()?;
    let remote = |text: &str| {
        text.split_once(':')
            .is_some_and(|(host, _)| !host.is_empty() && !host.contains('/'))
    };
    if remote(&destination.text) {
        return None;
    }
    let contents = |text: &str| text.ends_with('/') || text == "." || text.ends_with("/.");
    if !sources.iter().any(|source| contents(&source.text)) {
        return None;
    }
    // Each item but those for files (`F600`).
    let of_folders = |spec: &str| {
        let items = spec.split(',').filter(|item| !item.starts_with('F'));
        let changes = items.map(|item| mode(item.strip_prefix('D').unwrap_or(item)));
        let worst = changes.max_by_key(|change| change.effect(Kind::Folder));
        worst.unwrap_or(Change::Nothing)
    };
    let changes = specs.iter().map(|spec| reader.worst(spec, &of_folders));
    let change = changes.max_by_key(|change| change.effect(Kind::Folder))?;
    Some((change, vec![(*destination).clone()], false))
}

/// chflags flags that keep the owner from writing: immutable and append-only.
const FROZEN_FLAGS: &[&str] = &[
    "uchg",
    "uchange",
    "uimmutable",
    "schg",
    "schange",
    "simmutable",
    "uappnd",
    "uappend",
    "sappnd",
    "sappend",
];

/// The bits of those flags: `UF_IMMUTABLE`, `UF_APPEND`, `SF_IMMUTABLE` and `SF_APPEND`.
const FROZEN_BITS: u32 = 0o2 | 0o4 | 0o400_000 | 0o1_000_000;

/// What a `setfacl` with `args` changes, on which files, and whether recursively.
fn setfacl(args: &[Word], reader: &Reader<'_>) -> (Change, Vec<Word>, bool) {
    let mut change = Change::Nothing;
    let mut files = Vec::new();
    let (mut recursive, mut takes_spec) = (false, false);
    for w in args {
        let t = w.text.as_str();
        if takes_spec {
            change = reader.worst(w, &posix_acl);
            takes_spec = false;
        } else if let Some(spec) = t.strip_prefix("--modify=").or(t.strip_prefix("--set=")) {
            change = reader.worst(&Word::spelled(spec), &posix_acl);
        } else if matches!(t, "-m" | "-s" | "--modify" | "--set") {
            takes_spec = true;
        } else if t.starts_with("-M")
            || t.starts_with("--modify-file")
            || t.starts_with("--set-file")
        {
            change = Change::Unknown;
        } else if t == "--recursive"
            || (t.starts_with('-') && !t.starts_with("--") && t.contains('R'))
        {
            recursive = true;
        } else if !t.starts_with('-') {
            files.push(w.clone());
        }
    }
    (change, files, recursive)
}

/// What `icacls NAME …` changes (Windows) on the name before its options, and whether below it (`/t`; Git
/// Bash hands `//t` on as that). With `/inheritance:r` the user keeps only what the command gives.
fn icacls(args: &[Word], reader: &Reader<'_>) -> Option<(Change, Vec<Word>, bool)> {
    let (name, rest) = args.split_first()?;
    let (mut option, mut options, mut changes) = (String::new(), Vec::new(), Vec::new());
    for word in rest {
        match word.text.strip_prefix('/') {
            Some(named) => {
                option = named.trim_start_matches('/').to_ascii_lowercase();
                options.push(option.clone());
            }
            None => changes.push(reader.worst(word, &|value| icacls_entry(&option, value))),
        }
    }
    if options.iter().any(|option| option == "inheritance:r") {
        let entries = changes.iter().filter_map(|change| match change {
            Change::Acl(entries) => Some(entries),
            _ => None,
        });
        let given = entries.flatten().filter(|e| e.0 != Who::Other && !e.1);
        let given = given.fold(0, |given, (_, _, rights)| given | rights);
        let taken = !given & (R | W | X);
        changes.push(Change::Acl(vec![(Who::Owner, true, taken)]));
    }
    let worst = changes.into_iter().max_by_key(|c| c.effect(Kind::Folder));
    let recursive = options.iter().any(|option| option == "t");
    let worst = worst.unwrap_or(Change::Nothing);
    Some((worst, vec![name.clone()], recursive))
}

/// Gives each `icacls NAME /inheritance:r` of `parsed` what the line's other calls for that name give it:
/// `icacls k /inheritance:r; icacls k /grant:r me:R` leaves the user what the one call for both does.
fn join_icacls(parsed: &mut shell::Parsed) {
    let calls = parsed
        .commands
        .iter()
        .filter(|cmd| cmd.program() == "icacls");
    let calls: Vec<Vec<Word>> = calls.map(|cmd| cmd.words.clone()).collect();
    if calls.len() < 2 {
        return;
    }
    let takes = |w: &Word| w.text.to_ascii_lowercase().ends_with("/inheritance:r");
    for cmd in &mut parsed.commands {
        if cmd.program() != "icacls" || !cmd.words.iter().any(takes) {
            continue;
        }
        let name = cmd.words.get(1).map(|w| w.text.clone());
        for other in &calls {
            if other.get(1).map(|w| w.text.clone()) == name && !other.iter().any(takes) {
                cmd.words.extend(other.iter().skip(2).cloned());
            }
        }
    }
}

/// What `value` after icacls' `option` says: `who:(flags)(rights)`, or who alone after `remove`. A denial
/// for a group the user is in counts for the user; an account's number may be the user's.
fn icacls_entry(option: &str, value: &str) -> Change {
    let value = value.to_lowercase();
    let (who, rights) = value.split_once(':').unwrap_or((&value, ""));
    let who = who.trim_start_matches('*').rsplit('\\').next();
    let who = who.unwrap_or_default();
    let named = || own_names(hook_env).iter().any(|o| o.to_lowercase() == who);
    let own = who == "%username%" || is_owner(who) || named();
    let deny = option == "deny";
    let who = match who {
        _ if own || who.starts_with("s-1-5-21-") => Who::Owner,
        "everyone" | "users" | "authenticated users" | "s-1-1-0" | "s-1-5-32-545" | "s-1-5-11" => {
            Who::Everyone
        }
        "administrators" | "s-1-5-32-544" if deny => Who::Everyone,
        "administrators" | "s-1-5-32-544" | "system" | "s-1-5-18" => return Change::Nothing,
        _ if who.contains(UNSET) => return Change::Nothing,
        _ => Who::Other,
    };
    let bits = rights.split(['(', ')', ',']).map(|right| match right {
        "f" | "m" | "ga" => R | W | X,
        "rx" => R | X,
        "r" | "rd" | "gr" => R,
        "w" | "wd" | "ad" | "dc" | "gw" => W,
        "x" | "ge" => X,
        _ => 0,
    });
    match option {
        "deny" | "grant" | "grant:r" => {
            Change::Acl(vec![(who, deny, bits.fold(0, |all, bit| all | bit))])
        }
        "remove" | "remove:g" if own => Change::Acl(vec![(who, true, R | W | X)]),
        _ => Change::Nothing,
    }
}

/// What `attrib` changes (Windows): `+r` keeps files from being written, also below with `/s`, where the
/// name's last part (`docs\*.*`) says which files. On a folder itself it does nothing.
fn attrib(args: &[Word], reader: &Reader<'_>) -> (Change, Vec<Word>, bool) {
    let has = |option: &str| args.iter().any(|w| w.text.eq_ignore_ascii_case(option));
    let recursive = has("/s") || has("//s");
    let options = ["/s", "/d", "/l", "//s", "//d", "//l", "+r"];
    let is_option = |text: &str| options.iter().any(|o| o.eq_ignore_ascii_case(text));
    let names = args
        .iter()
        .filter(|w| !is_option(&w.text) && !w.text.starts_with(['+', '-']));
    let folder = |word: &Word| (reader.paths)(word).iter().any(crate::localfs::is_dir);
    let mut names: Vec<Word> = names.filter(|w| recursive || !folder(w)).cloned().collect();
    for name in names.iter_mut().filter(|_| recursive) {
        let all = name.text.trim_end_matches("*.*").trim_end_matches('*');
        name.text = if all.is_empty() { "." } else { all }.to_string();
    }
    let change = if has("+r") {
        Change::Frozen
    } else {
        Change::Nothing
    };
    (change, names, recursive)
}

/// Where a target stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// One of safe-ai-skill's own places, of this kind.
    Own(Kind),
    /// A folder above the config folder.
    Above,
    /// A folder of the user's that the delete guard keeps: one directly in the home that it keeps
    /// (`~/Documents`, `~/.ssh`, a `~/Downloads` made more than a day ago), or one below the home that holds a
    /// keypair; or a file that holds a keypair.
    Personal,
}

/// safe-ai-skill's own places and the folders above them, as the hooks' environment names them,
/// each where its links lead.
#[derive(Debug, Default)]
struct Places {
    /// The folders that hold the plugin or its data.
    folders: Vec<PathBuf>,
    /// The plugin roots and data dirs: what is in them is the plugin's own.
    roots: Vec<PathBuf>,
    /// Those of them that hold programs, and the folder plugins are installed in: not a data dir.
    programs: Vec<PathBuf>,
    /// The folders above the config folder, the plugin root and the data dir.
    above: Vec<PathBuf>,
    /// The config folder the hooks see.
    config: Option<PathBuf>,
    /// The home, where its links lead: what is directly in it may be the user's
    /// ([`Places::personal`]).
    home: Option<PathBuf>,
    /// The session the delete guard reads a folder directly in the home for
    /// ([`wipe::kept_home_folder`]); none in unit tests.
    session: Option<wipe::Session>,
    /// What the line sets, for the parts of a word that name nothing by themselves.
    names: LineNames,
    /// The links the line has made by the command that is judged.
    made: std::cell::RefCell<secretpath::Made>,
    /// The links that are there or in an archive and that the line takes along, each where it leads.
    taken: targets::LineLinks,
}

/// `path` where its links lead, or as given where it is not there. In one form: on Windows a resolved path
/// has a `\\?\` before it, one that is not there has none.
fn real(path: PathBuf) -> PathBuf {
    let path = crate::localfs::canonicalize(&path).unwrap_or(path);
    match cfg!(windows) {
        true => PathBuf::from(&*crate::localfs::without_verbatim(&path.to_string_lossy())),
        false => path,
    }
}

impl Places {
    /// Those that `env` names, for the session's `home` ([`targets::session_homes`]).
    fn from_env(env: &dyn Fn(&str) -> Option<String>, home: Option<&Path>) -> Places {
        let var = |key: &str| {
            let given = env(key)?;
            let path = PathBuf::from(&*targets::native(&given));
            path.is_absolute().then_some(path)
        };
        let home = home.map(|home| real(home.to_path_buf()));
        let config = var("CLAUDE_CONFIG_DIR")
            .or_else(|| home.as_ref().map(|home| home.join(".claude")))
            .map(real);
        let roots: Vec<PathBuf> = ["CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA"]
            .iter()
            .filter_map(|key| var(key))
            .map(real)
            .collect();
        let mut places = Places::default();
        let add = |folders: &mut Vec<PathBuf>, folder: PathBuf| {
            if !folders.contains(&folder) {
                folders.push(folder);
            }
        };
        if let Some(config) = &config {
            let plugins = config.join("plugins");
            add(&mut places.folders, config.clone());
            for below in ["", "cache", "data"] {
                add(&mut places.folders, real(plugins.join(below)));
            }
            // A marketplace folder that holds the plugin.
            let marketplaces = crate::localfs::read_dir(plugins.join("cache"));
            for entry in marketplaces.into_iter().flatten().flatten().take(64) {
                if crate::localfs::exists(entry.path().join(PLUGIN)) {
                    add(&mut places.folders, real(entry.path()));
                }
            }
        }
        // Every folder that holds a plugin root or a data dir: inside the config folder where it
        // is there, else below the home.
        for root in &roots {
            let inside = config.as_ref().filter(|config| root.starts_with(config));
            for folder in root.ancestors().skip(1) {
                let left = match inside {
                    Some(config) => !folder.starts_with(config),
                    None => Some(folder) == home.as_deref() || folder.parent().is_none(),
                };
                if left {
                    break;
                }
                add(&mut places.folders, folder.to_path_buf());
            }
        }
        places.roots = roots;
        let root = var("CLAUDE_PLUGIN_ROOT").map(real);
        let installed = config.as_ref().map(|config| config.join("plugins/cache"));
        places.programs = root.into_iter().chain(installed.map(real)).collect();
        places.config = config;
        places.home = home;
        let own: Vec<PathBuf> = places
            .folders
            .iter()
            .chain(&places.roots)
            .cloned()
            .collect();
        for path in &own {
            for folder in path.ancestors().skip(1) {
                if !own.iter().any(|o| o == folder) {
                    add(&mut places.above, folder.to_path_buf());
                }
            }
        }
        places
    }

    /// Where `path` (resolved) stands; `None` for a place of no concern here.
    fn place(&self, path: &Path) -> Option<Place> {
        self.ours(path)
            .or_else(|| self.personal(path).then_some(Place::Personal))
    }

    /// Where `path` (resolved) stands among safe-ai-skill's own places and the folders above them.
    fn ours(&self, path: &Path) -> Option<Place> {
        if self.folders.iter().any(|f| f == path) {
            return Some(Place::Own(Kind::Folder));
        }
        if self.roots.iter().any(|root| path.starts_with(root)) {
            let meta = crate::localfs::metadata(path).ok();
            return Some(Place::Own(match meta {
                Some(meta) if meta.is_dir() => Kind::Folder,
                Some(meta) if is_program(&meta) => Kind::Program,
                _ => Kind::Data,
            }));
        }
        let above = self.above.iter().any(|f| f == path);
        above.then_some(Place::Above)
    }

    /// Whether `path` (resolved) is a folder or file of the user's that the delete guard keeps
    /// ([`Place::Personal`]): a folder directly in the home that it keeps, by its own reading
    /// ([`wipe::kept_home_folder`]: one that holds documents, keys or settings, work, or another of
    /// the user's folders, not one made within the last day), or a file that holds a keypair
    /// ([`wipe::named_keypair`]). A lock gets what a delete gets. A folder that holds a keypair
    /// further down is [`Places::keyed_folder`], looked up only for a lock.
    fn personal(&self, path: &Path) -> bool {
        let meta = crate::localfs::metadata(path);
        if meta.as_ref().is_ok_and(|meta| meta.is_file()) {
            return wipe::named_keypair(path);
        }
        let in_home = self
            .home
            .as_deref()
            .is_some_and(|home| path.parent() == Some(home));
        if !in_home || !meta.is_ok_and(|meta| meta.is_dir()) {
            return false;
        }
        let session = self.session.as_ref();
        session.is_some_and(|session| wipe::kept_home_folder(path, session))
    }

    /// Whether `path` (resolved) is a folder below the home that holds a keypair, in it or in a
    /// folder in it ([`wipe::named_keypair_pattern`]): `~/.config/solana`, `~/Documents/wallets`.
    /// The delete and wallet guards keep it for the keypair, and a lock of it leaves the keypair
    /// unread.
    fn keyed_folder(&self, path: &Path) -> bool {
        let Some(home) = self.home.as_deref() else {
            return false;
        };
        let folder = crate::localfs::metadata(path).is_ok_and(|meta| meta.is_dir());
        if !folder || !path.starts_with(home) || path == home {
            return false;
        }
        let holds = |pattern: PathBuf| wipe::named_keypair_pattern(&pattern);
        holds(path.join("*")) || holds(path.join("*").join("*"))
    }

    /// The places a path may be when a `..` in it leads where the hook cannot tell and `rest`
    /// follows that `..` ([`targets::Scope::landings`]): each place whose path ends in the names
    /// the rest gives after its own last `..` (a pattern for each name it matches), and every place
    /// where it gives none, which may be any folder.
    fn named_by(&self, rest: &Path) -> Vec<PathBuf> {
        let names = rest_names(rest);
        let all = self.folders.iter().chain(&self.roots).chain(&self.above);
        all.filter(|place| ends_in(place, &names))
            .cloned()
            .collect()
    }

    /// Where `word`, for a command that sees `scope`, may be: as its text and its links have it,
    /// and, where a `..` in it leads where the hook cannot tell, each place that may be
    /// ([`Places::named_by`]), flagged. After a `cd` through such a `..` (`through`) a relative
    /// word, or one from `$PWD`, is such a rest too. A part the hook cannot know stands for any
    /// name ([`Places::any_named`]). Where the change reaches below the word or takes the owner's
    /// read (`worst`), all of a folder a substitution the hook cannot work out names may be the
    /// home, from Relaxed up, as for `rm -rf` ([`wipe::unknown_folder_all_of`]). After a `cd` the
    /// hook cannot place (`cd "$(cat d.txt)"`), a relative word is in each folder the command may
    /// run in at worst, from Relaxed up, as the delete guard reads it ([`wipe::worst_dirs_of`]).
    ///
    /// With `quiet`, for a change that takes nothing all of a folder needs, a word that starts with a
    /// part that names nothing by itself (`chmod 644 "$A/$B"`) is not the root it is with that part
    /// empty.
    fn targets(
        &self,
        word: &Word,
        scope: &targets::Scope,
        through: bool,
        off: bool,
        (worst, quiet): (bool, bool),
    ) -> Vec<(PathBuf, bool)> {
        let mut out: Vec<(PathBuf, bool)> = Vec::new();
        for place in self.any_named(word, scope, off) {
            out.push((place, true));
        }
        let unknown = worst && !off && wipe::unknown_folder_all_of(word, scope);
        let home = self.home.clone().filter(|_| unknown);
        if let Some(home) = home.filter(|home| !out.iter().any(|(p, _)| p == home)) {
            out.push((home, true));
        }
        // Each place once, of the thousands a pattern may match.
        let mut seen: std::collections::HashSet<PathBuf> =
            out.iter().map(|(path, _)| path.clone()).collect();
        let mut add = |path: PathBuf, unplaced: bool| {
            let path = real(path);
            if seen.insert(path.clone()) {
                out.push((path, unplaced));
            }
        };
        let session = self
            .session
            .as_ref()
            .filter(|_| !off && scope.unplaced_dir());
        if let Some(session) = session {
            let dirs = wipe::worst_dirs_of(&session.homes, session.root.as_deref(), &session.cwd);
            for text in scope.texts(word) {
                if Path::new(&text.text).has_root() || text.text.is_empty() {
                    continue;
                }
                for dir in &dirs {
                    for path in text.paths(Some(dir)) {
                        add(path, true);
                    }
                }
            }
        }
        // A part named inside a folder a substitution names (`"$(cat d.txt)"/Documents`), as after a
        // `cd` into it.
        let session = self.session.as_ref().filter(|_| worst && !off);
        if let Some((session, rest)) = session.zip(scope.unknown_folder_rest(word)) {
            let dirs = wipe::worst_dirs_of(&session.homes, session.root.as_deref(), &session.cwd);
            for text in targets::braces(&rest) {
                let text = targets::Text {
                    pattern: targets::is_pattern(&text),
                    text,
                    ..targets::Text::default()
                };
                for path in dirs.iter().flat_map(|dir| text.paths(Some(dir))) {
                    add(path, true);
                }
            }
        }
        let known = |spelled: &str| secretpath::known_in(scope, spelled);
        let unseen = || {
            let read = self.names.unset_parts(&word.text, &known);
            read.is_some_and(|read| read.iter().all(|text| text.starts_with(UNSET)))
        };
        if !(quiet && unseen()) {
            let mut texts = wipe::readings_of(word, scope);
            texts.retain(|t| !(t.rooted_by_nothing && t.pattern && wipe::starts_a_name(&t.text)));
            let made = self.made.borrow();
            for (dir, text) in scope
                .dirs()
                .into_iter()
                .flat_map(|dir| texts.iter().map(move |t| (dir, t)))
            {
                for path in text.paths(dir) {
                    add(path, false);
                }
                // Through a link of the line's own, where that leads: `ln -s ~ nh && chmod 000 nh/Documents`.
                for led in made.led(text, dir).into_iter().flatten() {
                    for path in led.paths(None) {
                        add(path, false);
                    }
                }
                let spelled = dir.map(|dir| dir.join(&text.text));
                let taken = spelled.and_then(|path| self.taken.led(&path));
                for path in taken.into_iter().flatten() {
                    add(path, false);
                }
            }
        }
        for landing in scope.landings(word) {
            match landing {
                Landing::Moved(path) => add(path, false),
                Landing::Unknown { tail } => {
                    for place in self.named_by(&tail) {
                        add(place, true);
                    }
                }
                Landing::Plain => {}
            }
        }
        if let Some(rest) = from_here(&word.text).filter(|_| through) {
            for place in self.named_by(Path::new(rest)) {
                add(place, true);
            }
        }
        out
    }

    /// The places `word` may name where a part of it is one the hook cannot know: a command
    /// substitution, or a variable nothing in sight sets ([`secretpath::any_name`]). From Relaxed
    /// up each place its spelling with that part as any name matches, and, where it starts with
    /// such a part, each place that ends in what follows. At Off (`off`) only inside the config
    /// folder, on the way to the plugin's own folders (`~/.claude/$(cat n.txt)`), not a name in the
    /// home that could be the config folder itself. A word that is one such part and no path
    /// (`chmod 600 "$KEY"`) names no folder, as for the own-files rule.
    fn any_named(&self, word: &Word, scope: &targets::Scope, off: bool) -> Vec<PathBuf> {
        if !word.dynamic || !word.text.contains('/') {
            return Vec::new();
        }
        let known = |spelled: &str| secretpath::known_in(scope, spelled);
        let Some(any) = secretpath::any_name(&word.text, &known) else {
            return Vec::new();
        };
        let all: Vec<&PathBuf> = self
            .folders
            .iter()
            .chain(&self.roots)
            .chain(&self.above)
            .collect();
        let options = glob::MatchOptions {
            case_sensitive: true,
            require_literal_separator: true,
            require_literal_leading_dot: true,
        };
        let mut out: Vec<PathBuf> = Vec::new();
        let spelled = any.spellings.iter().map(|text| Word::spelled(text));
        for text in spelled.flat_map(|word| scope.texts(&word)) {
            for dir in scope.dirs() {
                let Some(path) = targets::absolute(&text.text, dir) else {
                    continue;
                };
                if off && !self.inside_config(&path) {
                    continue;
                }
                let Ok(pattern) = glob::Pattern::new(&path.to_string_lossy()) else {
                    continue;
                };
                for place in &all {
                    if pattern.matches_path_with(place, options) && !out.contains(place) {
                        out.push((*place).clone());
                    }
                }
            }
        }
        // Below a folder that nothing names, a pattern with a name's start in it names nothing of ours
        // (`"$OUT"/c*`); one for all of it does, and a name that is spelled out.
        let nothing = self.names.unset_parts(&word.text, &known).is_some();
        let stems = |rest: &&String| {
            let last = rest
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(rest);
            targets::is_pattern(last) && last.contains(|c: char| c.is_alphanumeric())
        };
        if !off {
            for rest in any.rests.iter().filter(|rest| !(nothing && stems(rest))) {
                for place in self.named_by(Path::new(rest)) {
                    if !out.contains(&place) {
                        out.push(place);
                    }
                }
            }
        }
        out
    }

    /// Whether the spelling `path`, before its first part that may be any name, is at or below the
    /// config folder.
    fn inside_config(&self, path: &Path) -> bool {
        let Some(config) = &self.config else {
            return false;
        };
        let known: PathBuf = path
            .components()
            .take_while(|part| !part.as_os_str().to_string_lossy().contains(['*', '?', '[']))
            .collect();
        known.starts_with(config)
    }

    /// Where a `find` with `run` changes rights, from each start of its, as it sees `scope`: each
    /// place, whether the change reaches all below it, and whether it was worked out at its worst
    /// ([`FindRun`]).
    fn find_targets(
        &self,
        run: &FindRun,
        scope: &targets::Scope,
        off: bool,
    ) -> Vec<(PathBuf, bool, bool)> {
        let dot = Word::spelled(".");
        let starts = match run.starts.is_empty() {
            true => vec![&dot],
            false => run.starts.iter().collect(),
        };
        let mut out: Vec<(PathBuf, bool, bool)> = Vec::new();
        // `find "$APP" -type f -exec chmod 644 {} +` takes nothing a file needs but a program's.
        let mut kinds = run.kinds.iter().filter(|kind| **kind != Kind::Program);
        let quiet = kinds.all(|kind| run.change.lost(*kind) == 0);
        for start in starts {
            for (path, unplaced) in self.targets(start, scope, false, off, (run.below, quiet)) {
                match &run.names {
                    // Each place below or at the start that a `-name` test can match, as itself.
                    Some(names) => {
                        let all = self.folders.iter().chain(&self.roots).chain(&self.above);
                        let matched = all.filter(|place| {
                            let below = place.starts_with(&path) && **place != path;
                            let reached = (below && run.below) || (**place == path && run.at_start);
                            reached && run.takes_name(names, place)
                        });
                        for place in matched {
                            out.push((place.clone(), run.recursive, unplaced));
                        }
                        // What a root holds is the plugin's own: each entry a test can match.
                        let roots = self.roots.iter().filter(|root| root.starts_with(&path));
                        for root in roots.filter(|_| run.below) {
                            for entry in entries_below(root) {
                                if run.takes_name(names, &entry) {
                                    out.push((entry, run.recursive, unplaced));
                                }
                            }
                        }
                        // The folders in the home a test can match, and the start, judged as the
                        // user's where they are:
                        // `find ~ -maxdepth 1 -name 'D*' -exec chmod 000 {} +`.
                        let home = self.home.as_deref();
                        let home = home.filter(|home| home.starts_with(&path) && run.below);
                        let listed = home.and_then(|home| crate::localfs::read_dir(home).ok());
                        let listed = listed.into_iter().flatten().flatten();
                        for entry in listed.take(MAX_FIND_ENTRIES).map(|entry| entry.path()) {
                            if run.takes_name(names, &entry) {
                                out.push((entry, run.recursive, unplaced));
                            }
                        }
                        if run.at_start && run.takes_name(names, &path) {
                            out.push((path.clone(), run.recursive, unplaced));
                        }
                    }
                    // All below the start, the start itself unless `-mindepth 1`.
                    None => out.push((path, run.below, unplaced)),
                }
            }
        }
        out
    }
}

impl FindRun {
    /// Whether it takes `place` by one of `names` ([`names_match`]).
    fn takes_name(&self, names: &[(String, bool)], place: &Path) -> bool {
        let name = place.file_name().unwrap_or_default().to_string_lossy();
        (self.hidden || !name.starts_with('.')) && names_match(names, place)
    }
}

/// Whether a `-name` or `-iname` test of `names` (each with whether it is `-iname`) can match the
/// last part of `place`: `-name` with case kept, as find and a shell's patterns match whatever the
/// volume does, `-iname` with case ignored. Unlike a shell's, its `*` takes a name that starts with
/// a dot too.
fn names_match(names: &[(String, bool)], place: &Path) -> bool {
    let Some(name) = place.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return false;
    };
    let options = glob::MatchOptions {
        require_literal_leading_dot: false,
        ..PATH_PART
    };
    names.iter().any(|(test, nocase)| match nocase {
        true => matches_part(&test.to_lowercase(), &name.to_lowercase(), options),
        false => matches_part(test, &name, options),
    })
}

/// The deepest a `find`'s test is matched in a root of the plugin's, and the most entries.
const MAX_FIND_DEPTH: usize = 4;
const MAX_FIND_ENTRIES: usize = 512;

/// The entries below `root`, down to [`MAX_FIND_DEPTH`] and at most [`MAX_FIND_ENTRIES`].
fn entries_below(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut folders = vec![(root.to_path_buf(), 0)];
    while let Some((folder, depth)) = folders.pop() {
        let Ok(listed) = crate::localfs::read_dir(&folder) else {
            continue;
        };
        for entry in listed.flatten() {
            if out.len() >= MAX_FIND_ENTRIES {
                return out;
            }
            let path = entry.path();
            if depth + 1 < MAX_FIND_DEPTH && entry.file_type().is_ok_and(|t| t.is_dir()) {
                folders.push((path.clone(), depth + 1));
            }
            out.push(path);
        }
    }
    out
}

/// What a `find` runs on what it finds when that changes rights (`-exec`, `-execdir`, `-ok`,
/// `-okdir`): read as that change of its starts, at its worst where a test could match.
#[derive(Debug)]
struct FindRun {
    change: Change,
    starts: Vec<Word>,
    /// It reaches below its starts (no `-maxdepth 0`).
    below: bool,
    /// It reaches its starts themselves (no `-mindepth 1` or more).
    at_start: bool,
    /// The change itself recurses (`-exec chmod -R …`).
    recursive: bool,
    /// What `-type` keeps of the kinds of place.
    kinds: Vec<Kind>,
    /// The values of its `-name` and `-iname` tests, each with whether it ignores case (`-iname`);
    /// `None` when another test (a path, a regex, a negation) or a value the hook cannot know
    /// could match anything.
    names: Option<Vec<(String, bool)>>,
    /// It takes names that start with a dot, by a `*` too: find; fd with `-H`.
    hidden: bool,
}

/// [`FindRun`] of `cmd`, which sees `scope`; `None` for any other command, or a finder that changes
/// no rights.
fn find_run(cmd: &SimpleCommand, scope: &targets::Scope, reader: &Reader<'_>) -> Option<FindRun> {
    find_run_with(cmd, None, reader).or_else(|| fd_run(cmd, scope, None, reader))
}

/// The `find` that hands what it prints, through a pipe, to the `xargs` that runs `cmd`, read as
/// that `find` making `cmd`'s change with `-exec`
/// (`find ~ -name 'D*' -print0 | xargs -0 chmod 000`); `None` when `cmd` changes no rights or takes
/// no names from a `find`.
fn piped_find_run(
    parsed: &shell::Parsed,
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    reader: &Reader<'_>,
) -> Option<FindRun> {
    let xargs = |w: &Word| w.dynamic && w.text == "$XARGS";
    if !cmd.words.iter().any(xargs) {
        return None;
    }
    let at = parsed.commands.iter().position(|c| std::ptr::eq(c, cmd))?;
    let from = parsed.commands.get(at.checked_sub(1)?)?;
    let out = parsed.streams_of(at - 1).is_some_and(|s| s.pipes_out);
    let takes = parsed.streams_of(at).is_some_and(|s| s.pipes_in);
    if !(out && takes) {
        return None;
    }
    let (change, _, recursive) = change_of(cmd, reader)?;
    let piped = Some((change, recursive));
    find_run_with(from, piped.clone(), reader).or_else(|| fd_run(from, scope, piped, reader))
}

/// The change of rights that a finder's program `run` makes, past a wrapper or an assignment (`sudo
/// chmod …`), and whether it recurses.
fn change_run(run: &[Word], reader: &Reader<'_>) -> Option<(Change, bool)> {
    let mut words = run.iter().skip_while(|w| {
        let wrapper = matches!(
            shell::base_name(&w.text).as_str(),
            "sudo" | "doas" | "command" | "env" | "nice" | "nohup"
        );
        wrapper || (w.text.contains('=') && !w.text.starts_with('-'))
    });
    let program = words.next()?;
    let rest: Vec<Word> = words.cloned().collect();
    let program = shell::base_name(&program.text);
    let (change, _, recursive) = change_of_words(&program, &rest, reader)?;
    Some((change, recursive))
}

/// [`FindRun`] of `cmd`, an `fd` that sees `scope` and runs a change of rights on what it finds (`-x`,
/// `-X`), or hands its names to the `piped` one. It never takes the folder it starts in, and leaves out
/// hidden names without `-H`.
fn fd_run(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    piped: Option<(Change, bool)>,
    reader: &Reader<'_>,
) -> Option<FindRun> {
    if !finddelete::FDS.contains(&cmd.program().as_str()) {
        return None;
    }
    let finder = Finder::read(cmd).filter(|finder| !finder.takes_nothing())?;
    let programs = finddelete::fd_programs(cmd.words.get(1..)?);
    let ran = programs.iter().find_map(|run| change_run(run, reader));
    let (change, recursive) = ran.or(piped)?;
    // Where `-C` puts a relative start.
    let starts = finder.start_words().into_iter().map(|start| {
        let base = finder.base().filter(|_| is_relative(&start.text));
        base.map_or(start.clone(), |base| Word {
            text: format!("{}/{}", base.text, start.text),
            dynamic: base.dynamic || start.dynamic,
            ..base.clone()
        })
    });
    // The names it can take at most, or else those its pattern looks for; any where neither says.
    let mut names = finder.only_names(programs.is_empty());
    if names.is_empty() && finder.named() {
        let handed = finddelete::handed(cmd, scope).into_iter();
        let picks = handed.flat_map(|handed| handed.picks);
        names = picks
            .filter_map(|pick| match pick {
                Pick::Name(name) => Some(name),
                Pick::Path(_) => None,
            })
            .collect();
    }
    let (folders, files) = finder.fd_kinds();
    // As for a `find` ([`find_run_with`]): what it looks for is not shown, and no `-t` says its kind.
    let given = cmd.words.iter().skip(1);
    let given =
        given.take_while(|w| !matches!(w.text.as_str(), "-x" | "-X" | "--exec" | "--exec-batch"));
    let starts_at = finder.start_words();
    let mut unseen = given.filter(|w| w.dynamic && starts_at.iter().all(|s| s.text != w.text));
    let typed = !(folders && files);
    let of_files = unseen.next().is_some() && !typed && change.lost(Kind::Data) == 0;
    let kinds = Kind::ALL.into_iter();
    let kinds = kinds.filter(|kind| match kind {
        Kind::Folder => folders && !of_files,
        _ => files,
    });
    Some(FindRun {
        change,
        starts: starts.collect(),
        below: true,
        at_start: false,
        recursive,
        kinds: kinds.collect(),
        names: (!names.is_empty()).then(|| names.into_iter().map(|name| (name, true)).collect()),
        hidden: !finder.skips_hidden(),
    })
}

/// [`FindRun`] of `cmd`, a `find` or another program that takes its arguments, with `piped` the change
/// an `xargs` it pipes its names to makes, when it makes none itself.
fn find_run_with(
    cmd: &SimpleCommand,
    piped: Option<(Change, bool)>,
    reader: &Reader<'_>,
) -> Option<FindRun> {
    if !finddelete::FINDS.contains(&cmd.program().as_str())
        || Finder::read(cmd).is_some_and(|finder| finder.takes_nothing())
    {
        return None;
    }
    let args = cmd.words.get(1..).unwrap_or_default();
    let mut at = 0;
    // Options before the starts: `-H`, `-L`, `-P`, BSD's `-E`, `-X`, `-d`, `-s`, `-x`, GNU's
    // `-O3` and `-D what`.
    while let Some(word) = args.get(at) {
        match word.text.as_str() {
            "-H" | "-L" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" => at += 1,
            "-D" => at += 2,
            text if text.starts_with("-O") => at += 1,
            _ => break,
        }
    }
    let mut starts = Vec::new();
    while let Some(word) = args.get(at) {
        if word.text.starts_with('-') || matches!(word.text.as_str(), "(" | ")" | "!" | ",") {
            break;
        }
        starts.push(word.clone());
        at += 1;
    }
    let (mut below, mut at_start) = (true, true);
    let mut kinds = Kind::ALL.to_vec();
    let mut names: Option<Vec<(String, bool)>> = Some(Vec::new());
    let mut ran: Option<(Change, bool)> = None;
    // It has a `-type` test, and a name the line does not show.
    let (mut typed, mut unseen) = (false, false);
    let number = |word: Option<&Word>| word.and_then(|w| w.text.parse::<u32>().ok());
    while let Some(word) = args.get(at) {
        at += 1;
        match word.text.as_str() {
            "-maxdepth" => below = number(args.get(at)) != Some(0),
            "-mindepth" => at_start = number(args.get(at)).is_none_or(|n| n == 0),
            "-type" => {
                typed = true;
                let types = args.get(at).map(|w| w.text.clone()).unwrap_or_default();
                let mut kept = Vec::new();
                if types.contains('d') {
                    kept.push(Kind::Folder);
                }
                if types.contains('f') {
                    kept.extend([Kind::Data, Kind::Program, Kind::Key]);
                }
                kinds = kept;
            }
            "-name" | "-iname" => {
                let given = args.get(at).map_or(Given::Anything, reader.given);
                let nocase = word.text == "-iname";
                match (given, names.as_mut()) {
                    // A part nothing sets is empty: `"$1"` takes nothing, `"$X*"` everything.
                    (Given::Shown(values), Some(list)) => {
                        unseen |= values.iter().any(|value| value.contains(UNSET));
                        let values = values.iter().map(|value| value.replace(UNSET, ""));
                        list.extend(values.map(|value| (value, nocase)));
                    }
                    (Given::Shown(_), None) => {}
                    (Given::Anything, _) => (names, unseen) = (None, true),
                }
            }
            "-path" | "-ipath" | "-wholename" | "-iwholename" | "-regex" | "-iregex" | "!"
            | "-not" => names = None,
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let rest = args.get(at..).unwrap_or_default();
                let end = rest
                    .iter()
                    .position(|w| matches!(w.text.as_str(), ";" | "+"));
                let run = &rest[..end.unwrap_or(rest.len())];
                at += end.map_or(rest.len(), |end| end + 1);
                ran = ran.or_else(|| change_run(run, reader));
                continue;
            }
            _ => continue,
        }
        // The test's value.
        if matches!(
            word.text.as_str(),
            "-maxdepth" | "-mindepth" | "-type" | "-name" | "-iname"
        ) {
            at += 1;
        }
    }
    let (change, recursive) = ran.or(piped)?;
    // A name the line does not show is a file's where the change takes nothing that a file needs:
    // `find ~/projects -name "$1" -exec chmod 644 {} +`.
    if unseen && !typed && change.lost(Kind::Data) == 0 {
        kinds.retain(|kind| *kind != Kind::Folder);
    }
    // No `-name` test: every place below the start, and the start itself.
    let names = names.filter(|list| !list.is_empty());
    Some(FindRun {
        change,
        starts,
        below,
        at_start,
        recursive,
        kinds,
        names,
        hidden: true,
    })
}

/// The names a path rest gives after its last `..`, which steps back from a place that is not
/// known either: none for `.` or `..`.
fn rest_names(rest: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for part in rest.components() {
        match part {
            Component::Normal(name) => names.push(name.to_string_lossy().into_owned()),
            Component::ParentDir => names.clear(),
            _ => {}
        }
    }
    names
}

/// Whether the last names of `place` are `names`, a pattern among them for each name it matches.
fn ends_in(place: &Path, names: &[String]) -> bool {
    let own: Vec<String> = place
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let Some(start) = own.len().checked_sub(names.len()) else {
        return false;
    };
    own[start..]
        .iter()
        .zip(names)
        .all(|(name, part)| could_be(part, name))
}

/// Whether the path part `part` is `name`, or a pattern the shell matches it with.
fn could_be(part: &str, name: &str) -> bool {
    matches_part(part, name, PATH_PART)
}

/// How a shell matches a part of a path.
const PATH_PART: glob::MatchOptions = glob::MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: true,
};

fn matches_part(part: &str, name: &str, options: glob::MatchOptions) -> bool {
    if !part.contains(['*', '?', '[']) {
        return part == name;
    }
    glob::Pattern::new(part).map_or(true, |p| p.matches_with(name, options))
}

/// Whether a path word is taken from the folder the line runs in.
fn is_relative(text: &str) -> bool {
    !text.is_empty() && !text.starts_with(['/', '~', '$']) && !Path::new(text).has_root()
}

/// The rest a path word names from the folder the line runs in: the word where it is relative,
/// what follows `$PWD` where it starts with it.
fn from_here(text: &str) -> Option<&str> {
    for pwd in ["$PWD", "${PWD}"] {
        if let Some(rest) = text.strip_prefix(pwd) {
            return (rest.is_empty() || rest.starts_with('/')).then_some(rest);
        }
    }
    is_relative(text).then_some(text)
}

/// Whether a file's owner may run it.
#[cfg(unix)]
fn is_program(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.is_file() && meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_program(_meta: &std::fs::Metadata) -> bool {
    false
}

/// A change the line makes to one target, and what it does there.
struct Found {
    target: PathBuf,
    /// The word that may name the target where the hook cannot tell which place it names: a `..`
    /// after a part that is not there, or a part it cannot know.
    unplaced: Option<String>,
    /// The target is one of safe-ai-skill's own places, or holds them and the change reaches
    /// them from the config folder down.
    own: bool,
    /// The target is a folder or file of the user's ([`Place::Personal`]).
    personal: bool,
    /// The change reaches everything below the target.
    recursive: bool,
    effect: Effect,
    /// The rights the owner loses there ([`Change::lost`]), and whether the target is a file that
    /// holds a keypair: what a reason says happens.
    lost: u8,
    key: bool,
}

impl Found {
    /// The target as a reason names it.
    fn shown(&self) -> String {
        let target = targets::spelled(&self.target);
        match &self.unplaced {
            None => format!("`{target}`"),
            Some(word) => format!(
                "`{word}`, which may be `{target}` (the hook cannot tell which place the line \
                 means)"
            ),
        }
    }
}

/// Programs that change rights, whose name a line must hold for [`found`] to read it; typed code
/// is read for the same names ([`typed_changes`]).
const PROGRAMS: [&str; 10] = [
    "chmod", "chown", "chflags", "chattr", "setfacl", "install", "copymode", "copystat", "icacls",
    "attrib",
];

/// Each change of rights `command`, run in `cwd`, makes to safe-ai-skill's places or the folders
/// above them that does more than keep the owner's rights; at Off (`off`) a part the hook cannot
/// know counts only inside the config folder ([`Places::any_named`]).
fn found(command: &str, cwd: &Path, off: bool) -> Vec<Found> {
    found_at(command, cwd, off, true)
}

/// [`found`]; with `typed`, also in the typed code of the line and the command lines it runs
/// ([`code_runs`]), which are read without their own typed code.
fn found_at(command: &str, cwd: &Path, off: bool, typed: bool) -> Vec<Found> {
    let lower = command.to_ascii_lowercase();
    if !PROGRAMS.iter().any(|p| lower.contains(p)) {
        return Vec::new();
    }
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().cloned();
    let mut places = Places::from_env(&env, home.as_deref());
    if places.folders.is_empty() && places.roots.is_empty() {
        return Vec::new();
    }
    places.session = Some(wipe::Session {
        cwd: cwd.to_path_buf(),
        root: crate::gates::envread::session_root(cwd),
        homes,
        now: std::time::SystemTime::now(),
        part: false,
    });
    // A file a lock names is read for a keypair while this lives ([`Places::personal`]).
    let _keypairs = crate::gates::wipe::NamedKeypairs::enter(None);
    let project = crate::gates::envread::session_root(cwd);
    let start = targets::Scope::new(&env, home.as_deref(), project.as_deref(), cwd, false);
    let mut parsed = shell::parse(command);
    let account = own_number().or_else(|| own_names(hook_env).into_iter().next());
    name_own_account(&mut parsed, command, account);
    join_icacls(&mut parsed);
    let parsed = parsed;
    places.names = LineNames::of(&parsed).without_printed();
    let mut out = Vec::new();
    // After a `cd` through a `..` the hook cannot place, where the line runs may be anywhere a link
    // the line makes there leads, as for the own-files rule.
    let mut through = false;
    // A `cd -P` makes `$PWD` the folder itself, not the link that led there.
    let mut physical = false;
    let mut pass = 0;
    let mut links = targets::may_make_links(&parsed).then(|| {
        let taken = crate::gates::secrets::copied_links(&parsed, cwd).links;
        let taken = taken.into_iter().map(|(at, from)| (at, real(from)));
        places.taken = targets::LineLinks::of_archives(taken.collect());
        let links = targets::LinksByThen::new(&parsed, &start, false);
        (links, secretpath::Made::of(&parsed, cwd))
    });
    let mut judge = |cmd: &SimpleCommand,
                     streams: Option<&shell::Streams>,
                     scope: &targets::Scope| {
        // Each pass over the line starts where the line does.
        if scope.pass() != pass {
            (pass, through, physical) = (scope.pass(), false, false);
            if let Some((links, _)) = &mut links {
                links.restart();
            }
        }
        if let Some((links, all)) = &mut links {
            links.reach(streams);
            places.made.replace(all.by_then(links));
        }
        if matches!(cmd.program().as_str(), "cd" | "pushd") {
            let to = cmd.words.iter().skip(1).find(|w| !w.text.starts_with('-'));
            let options = cmd.words.iter().skip(1).map(|w| w.text.as_str());
            let mut options = options.take_while(|text| text.starts_with('-'));
            physical |= options.any(|text| text.contains('P'));
            let relative = to.is_some_and(|w| is_relative(&w.text));
            through = secretpath::cd_through_unplaced_dotdot(cmd, scope).is_some()
                || (through && relative);
            return;
        }
        let given = |word: &Word| given_in(word, &parsed, scope, &places.names, 3);
        let reader = Reader {
            given: &given,
            paths: &|word| scope.paths(word),
        };
        // A `find` that changes rights on what it finds, with `-exec` or through an `xargs` that
        // runs the change on the names it prints.
        let piped = piped_find_run(&parsed, cmd, scope, &reader);
        if let Some(run) = find_run(cmd, scope, &reader).or(piped) {
            for (target, recursive, unplaced) in places.find_targets(&run, scope, off) {
                let word = unplaced.then(|| cmd.words.first().map(|w| w.text.clone()));
                let kinds = Some(run.kinds.as_slice());
                let found = judged(
                    &places,
                    &run.change,
                    target,
                    recursive,
                    kinds,
                    word.flatten(),
                );
                out.extend(found);
            }
            return;
        }
        let Some((change, words, recursive)) = change_of(cmd, &reader) else {
            return;
        };
        let itself = link_itself(cmd);
        let renames = |program: &str| scope.renames(program);
        // What a finder lists, it could change itself: `chmod -R 000 $(find -L . -name dist)`.
        let mut named: Vec<Word> = Vec::new();
        for word in &words {
            let Some(items) = loops::shown(word, &renames) else {
                named.push(word.clone());
                continue;
            };
            for item in items {
                match item {
                    Item::Name(name) => named.push(name),
                    Item::Listing(_) => named.push(word.clone()),
                    Item::Finder(finder, _) => {
                        let others = cmd.words.iter().filter(|other| *other != word);
                        let run: Vec<Word> = others.cloned().chain([Word::spelled("{}")]).collect();
                        let finder = finddelete::acting(&finder, &run);
                        let Some(run) = find_run(&finder, scope, &reader) else {
                            continue;
                        };
                        for (target, recursive, unplaced) in places.find_targets(&run, scope, off) {
                            let shown = unplaced.then(|| word.text.clone());
                            let kinds = Some(run.kinds.as_slice());
                            let change = &run.change;
                            out.extend(judged(&places, change, target, recursive, kinds, shown));
                        }
                    }
                }
            }
        }
        for word in &named {
            // `-h` changes a link itself, which locks nothing behind it, where the word names the
            // link ([`names_link`]). Read from what the word stands for, so a variable that ends in
            // `/` counts too.
            let names_link = scope.texts(word).iter().all(|t| names_link(&t.text))
                && !names_folder_itself(word, command, physical);
            let paths = scope.paths(word);
            let link = |path: &PathBuf| {
                crate::localfs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
            };
            if itself && names_link && !paths.is_empty() && paths.iter().all(link) {
                continue;
            }
            // A change that takes the owner's read of a folder a substitution names counts there at
            // its worst, as one that reaches below it does.
            let worst = recursive || change.lost(Kind::Folder) & R != 0;
            for (target, unplaced) in places.targets(word, scope, through, off, (worst, !worst)) {
                let shown = unplaced.then(|| word.text.clone());
                out.extend(judged(&places, &change, target, recursive, None, shown));
            }
        }
    };
    targets::walk(&parsed, start.clone(), &mut judge);
    // Where a `cd` to a folder that is not there leaves the shell.
    targets::walk_failed_cds(&parsed, start, &mut judge);
    for code in typed_code(&parsed).into_iter().filter(|_| typed) {
        for (change, target, recursive) in typed_changes(code, &places, home.as_deref(), cwd) {
            out.extend(judged(&places, &change, target, recursive, None, None));
        }
        for line in code_runs(code, home.as_deref()) {
            out.extend(found_at(&line, cwd, off, false));
        }
    }
    out
}

/// What `change` does at `target`, as one of safe-ai-skill's own places or a folder above them;
/// `None` when it is neither, or the change keeps what counts there. A recursive change from a
/// folder that holds the plugin reaches all of it; one from above the config folder (the home and
/// up) reaches it too, but is judged as `rm -rf ~` is: not at Off. Above, a change that is not
/// recursive counts only when it locks the folder. A folder or file of the user's
/// ([`Place::Personal`]) counts only where the change locks it, not at Off either: a folder whose
/// owner loses read, search or write, a keypair file whose owner loses read. `kinds` is what a
/// `find`'s `-type` keeps.
fn judged(
    places: &Places,
    change: &Change,
    target: PathBuf,
    recursive: bool,
    kinds: Option<&[Kind]>,
    unplaced: Option<String>,
) -> Option<Found> {
    let file = crate::localfs::metadata(&target).is_ok_and(|meta| meta.is_file());
    // What may be anything counts on no folder that is the user's only by its age.
    let named = || {
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        wipe::holds_stores(&name.to_lowercase())
    };
    let sure = file || *change != Change::Unknown || named();
    // A folder that holds a keypair further down is looked up only for a lock of it.
    let place = match places.ours(&target) {
        Some(place) => place,
        // A file of the user's counts only as a keypair whose owner loses read: no other change opens
        // it to look for one.
        None if file && change.lost(Kind::Key) == 0 => return None,
        None if sure && places.personal(&target) => Place::Personal,
        None if change.lost(Kind::Folder) != 0 && places.keyed_folder(&target) => Place::Personal,
        None => return None,
    };
    let key = file && place == Place::Personal;
    let (own, reached): (bool, Vec<Kind>) = match (place, recursive) {
        (Place::Own(Kind::Folder), true) => (true, Kind::ALL.to_vec()),
        (Place::Own(kind), _) => (true, vec![kind]),
        (Place::Personal, _) if key => (false, vec![Kind::Key]),
        (Place::Above | Place::Personal, true) => (false, Kind::ALL.to_vec()),
        (Place::Above | Place::Personal, false) => (false, vec![Kind::Folder]),
    };
    let personal = place == Place::Personal;
    // Only the plugin's folder holds programs of ours, and a folder of the user's is locked by what
    // a file or a folder in it needs: `find ~/.ssh -type f -exec chmod 600 {} +` hardens it.
    let holds_programs = |root: &PathBuf| root.starts_with(&target) || target.starts_with(root);
    let programs = !personal && places.programs.iter().any(holds_programs);
    // A keypair is a file, kept wherever a find keeps what is not a folder.
    let kept = |kind: &Kind| {
        let file = *kind == Kind::Key && kinds.is_some_and(|kinds| kinds.contains(&Kind::Data));
        kinds.is_none_or(|kinds| kinds.contains(kind)) || file
    };
    let kept = |kind: &Kind| kept(kind) && (programs || *kind != Kind::Program);
    let reached: Vec<Kind> = reached.into_iter().filter(kept).collect();
    let effect = reached.iter().map(|kind| change.effect(*kind));
    let effect = effect.max().unwrap_or(Effect::Kept);
    let lost = reached
        .iter()
        .fold(0, |lost, kind| lost | change.lost(*kind));
    let counts = match (own, recursive) {
        _ if personal => effect == Effect::Locked,
        (true, _) | (false, true) => effect != Effect::Kept,
        (false, false) => effect == Effect::Locked,
    };
    counts.then_some(Found {
        target,
        unplaced,
        own,
        personal,
        recursive,
        effect,
        lost,
        key,
    })
}

/// The interpreter code of the line `parsed`: the words after an interpreter (`python3 -c …`,
/// `node -e …`, `perl -e …`) and what standard input feeds one, as the tamper and SSH-folder
/// guards read it; only code that names a change of rights ([`CODE_WORDS`]).
fn typed_code(parsed: &shell::Parsed) -> Vec<&str> {
    let mut out: Vec<&str> = parsed.stdin_code.iter().map(String::as_str).collect();
    for cmd in &parsed.commands {
        let Some(at) = shell::interpreter_at(&cmd.words) else {
            continue;
        };
        out.extend(cmd.words.iter().skip(at + 1).map(|w| w.text.as_str()));
    }
    let names = |code: &&str| {
        let lower = code.to_ascii_lowercase();
        CODE_WORDS.iter().any(|n| lower.contains(n))
    };
    out.into_iter().filter(names).collect()
}

/// What typed code must name for [`typed_changes`] to read it: the calls and programs that change
/// rights.
const CODE_WORDS: &[&str] = &[
    "chmod", "chown", "chflags", "chattr", "setfacl", "copymode", "copystat",
];

/// Calls of typed code that set a mode (lowercase).
const CHMODS: &[&str] = &["chmod", "lchmod", "chmodsync", "lchmodsync", "chmod_r"];

/// Calls of typed code that set an owner (lowercase).
const CHOWNS: &[&str] = &["chown", "lchown", "chownsync", "lchownsync", "chown_r"];

/// Calls of typed code that set flags (lowercase).
const CHFLAGS: &[&str] = &["chflags", "lchflags"];

/// Calls of typed code that give their second argument the mode of their first (lowercase).
const COPYMODES: &[&str] = &["copymode", "copystat"];

/// Calls that only make a path of what they take (lowercase); [`JOINS`] join their arguments.
const PATH_MAKERS: &[&str] = &[
    "path",
    "purepath",
    "posixpath",
    "expanduser",
    "expand_path",
    "resolve",
    "normpath",
    "realpath",
    "abspath",
    "absolute",
    "str",
    "string",
    "fspath",
    "glob",
    "join",
    "joinpath",
];

/// Path makers that join their arguments (lowercase).
const JOINS: &[&str] = &["join", "joinpath", "path", "purepath", "posixpath"];

/// The changes of rights typed `code` makes to the places it names in strings. Each string is
/// followed out to the call that takes the path it makes, past the calls that only make a path
/// ([`PATH_MAKERS`]: `os.path.expanduser`, `path.join`, perl's `glob`, a `Path(…)` with
/// `.expanduser()` after it), the strings a join, a `+` or perl's `.` adds to it, and a variable
/// that holds it.
/// A call that sets a mode (`os.chmod`, `fs.chmodSync`, `Path(…).chmod`, perl's `chmod(…)` and
/// `chmod 0, …` without parentheses), an owner or flags, or copies a mode onto it (`copymode`),
/// changes it; the mode is read where the call spells it, else taken at its worst. A path the code
/// puts behind the home it reads (`homedir() + '/.claude'`, perl's `$ENV{HOME}.'/.claude'`) is in
/// the home, as the SSH-folder guard reads it. `home` fills in `~` and `$HOME`.
fn typed_changes(
    code: &str,
    places: &Places,
    home: Option<&Path>,
    cwd: &Path,
) -> Vec<(Change, PathBuf, bool)> {
    let joined = codeuse::names_home(code);
    let resolve = |text: &str| -> Option<PathBuf> {
        // A bare home or root is where a path the code goes on with starts, not a target.
        if matches!(text, "~" | "~/" | "$HOME" | "${HOME}" | "/" | "") {
            return None;
        }
        let mut spellings = vec![filled(text, home)?];
        if let (true, Some(home)) = (joined, home) {
            let rest = match text.rsplit_once("}/") {
                Some((_, rest)) => rest,
                None => text.trim_start_matches('/'),
            };
            spellings.push(home.join(rest));
        }
        spellings.into_iter().find_map(|path| {
            let path = match path.is_absolute() {
                true => path,
                false => cwd.join(path),
            };
            let path = real(path);
            (places.place(&path).is_some() || places.keyed_folder(&path)).then_some(path)
        })
    };
    let spans = string_spans(code);
    let masked = masked(code, &spans);
    let mut out = Vec::new();
    for &(at, text) in &spans {
        let Some((path, end)) = whole_path(&masked, &spans, at, text) else {
            continue;
        };
        let Some(target) = resolve(&path) else {
            continue;
        };
        if let Some((change, recursive)) = taken_by(&masked, at, end) {
            out.push((change, target, recursive));
        }
    }
    out
}

/// The path a string at `at` with `text` makes, and where what makes it ends: the strings a
/// join, a `+`, a `/` or perl's `.` adds after it (`join('~/.claude', 'settings.json')`,
/// `'/.claude' . '/plugins'`); `None` when an expression is added, whose name the hook cannot
/// know.
fn whole_path(
    masked: &str,
    spans: &[(usize, &str)],
    at: usize,
    text: &str,
) -> Option<(String, usize)> {
    let mut path = text.to_string();
    let mut end = at + text.len() + 1;
    let join = in_join(masked, at);
    loop {
        let rest = masked.get(end..).unwrap_or_default();
        let trimmed = rest.trim_start();
        let op = trimmed.chars().next();
        let next = trimmed.get(1..).unwrap_or_default().trim_start();
        // A `.` before a string is perl's join; before a name it calls a method.
        let dot = op == Some('.') && next.starts_with(['\'', '"']);
        if !(matches!(op, Some('+' | '/')) || (op == Some(',') && join) || dot) {
            break;
        }
        let quote = masked.len() - next.len();
        let &(at, added) = spans.iter().find(|(s, _)| *s == quote + 1)?;
        if matches!(op, Some('/' | ',')) {
            path.push('/');
        }
        path.push_str(added);
        end = at + added.len() + 1;
    }
    Some((path, end))
}

/// Whether the string at `at` is an argument of a join ([`JOINS`]).
fn in_join(masked: &str, at: usize) -> bool {
    calls_around(masked, at)
        .first()
        .is_some_and(|call| JOINS.contains(&call.name.as_str()))
}

/// A call around a place in typed code: its name (lowercase, its last dotted part), where its
/// arguments start and end, and which of them holds the place.
#[derive(Debug)]
struct Around {
    name: String,
    open: usize,
    close: usize,
    argument: usize,
}

/// The calls around `at` in the masked code `masked`, innermost first, back to the start of its
/// statement.
fn calls_around(masked: &str, at: usize) -> Vec<Around> {
    let mut out = Vec::new();
    let (mut depth, mut argument) = (0usize, 0usize);
    let at = (0..=at.min(masked.len()))
        .rev()
        .find(|i| masked.is_char_boundary(*i))
        .unwrap_or(0);
    for (i, c) in masked[..at].char_indices().rev() {
        match c {
            ')' | ']' | '}' => depth += 1,
            '(' | '[' | '{' if depth > 0 => depth -= 1,
            ',' if depth == 0 => argument += 1,
            ';' | '\n' if depth == 0 => break,
            '(' => {
                let name = called(&masked[..i]);
                let close = closing(masked, i).unwrap_or(masked.len());
                out.push(Around {
                    name,
                    open: i + 1,
                    close,
                    argument,
                });
                argument = 0;
            }
            '[' | '{' => argument = 0,
            _ => {}
        }
    }
    out
}

/// The name of the call whose `(` follows `before`: its last dotted part, lowercase.
fn called(before: &str) -> String {
    let start = before
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '$'))
        .last()
        .map_or(before.len(), |(i, _)| i);
    let full = &before[start..];
    let last = full.rsplit(['.', ':']).next().unwrap_or(full);
    last.to_lowercase()
}

/// Where the bracket that opens at `open` in `masked` closes.
fn closing(masked: &str, open: usize) -> Option<usize> {
    close_of(masked.get(open + 1..)?).map(|i| open + 1 + i)
}

/// Where the bracket that `tail` is inside of closes, past those it opens itself.
fn close_of(tail: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in tail.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return Some(i),
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// How many arguments the call whose arguments run `open..close` in `masked` has.
fn argument_count(masked: &str, open: usize, close: usize) -> usize {
    let arguments = masked.get(open..close).unwrap_or_default();
    if arguments.trim().is_empty() {
        return 0;
    }
    let mut depth = 0usize;
    let mut count = 1;
    for c in arguments.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => count += 1,
            _ => {}
        }
    }
    count
}

/// The change of rights of the call that takes the path a string makes, which starts at `at`
/// and whose making ends at `end` ([`whole_path`]), and whether it recurses: past the calls that
/// only make a path, a method called on it (`Path(…).chmod(0)`), the call around it, or a call
/// with no parentheses at the head of its statement (perl's `chmod 0, …`); and where a variable
/// holds it (`p = …`, `$d = …`), the same where the code uses it. `None` for any other call, and
/// where the path goes on past what the string names (a join with more after it, a `/` or a `+`
/// after the call that makes it).
fn taken_by(masked: &str, at: usize, end: usize) -> Option<(Change, bool)> {
    let calls = calls_around(masked, at);
    let makers = calls
        .iter()
        .take_while(|c| PATH_MAKERS.contains(&c.name.as_str()))
        .count();
    for (i, maker) in calls[..makers].iter().enumerate() {
        // The innermost join's strings are in the path already; an outer one goes on past it.
        let more = argument_count(masked, maker.open, maker.close) > maker.argument + 1;
        if i > 0 && JOINS.contains(&maker.name.as_str()) && more {
            return None;
        }
    }
    let after = match makers {
        0 => end,
        n => calls[n - 1].close + 1,
    };
    // Methods on the path: those that make one go on, the first other one takes it.
    let mut rest = masked.get(after..).unwrap_or_default();
    if rest.trim_start().starts_with(['/', '+']) {
        return None;
    }
    while let Some(method) = rest.strip_prefix('.') {
        let name_end = method.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
        let (name, tail) = method.split_at(name_end);
        let tail = tail.strip_prefix('(')?;
        let close = close_of(tail).unwrap_or(tail.len());
        let name = name.to_lowercase();
        if PATH_MAKERS.contains(&name.as_str()) {
            if JOINS.contains(&name.as_str()) && !tail[..close].trim().is_empty() {
                return None;
            }
            rest = tail.get(close + 1..).unwrap_or_default();
            continue;
        }
        return change_of_call(&name, &tail[..close], 0);
    }
    if let Some(call) = calls.get(makers) {
        let arguments = masked.get(call.open..call.close).unwrap_or_default();
        return change_of_call(&call.name, arguments, call.argument);
    }
    // No call takes it in parentheses: a call at the head of the statement, or a variable.
    let start = statement_start(masked, at);
    let head = masked[start..at].trim_start();
    let word_end = head
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(head.len());
    let word = head[..word_end].to_lowercase();
    if CHMODS.contains(&word.as_str()) || CHOWNS.contains(&word.as_str()) {
        let line_end = masked[at..]
            .find([';', '\n'])
            .map_or(masked.len(), |i| at + i);
        let arguments = masked[start..line_end].trim_start();
        return change_of_call(&word, arguments.get(word.len()..).unwrap_or_default(), 1);
    }
    let name = holder(head)?;
    let found =
        uses(masked, end, &name).find_map(|use_at| taken_by(masked, use_at, use_at + name.len()));
    found
}

/// The change of rights a call `name` with the masked `arguments` makes to its argument
/// `argument`; `None` for one that changes none.
fn change_of_call(name: &str, arguments: &str, argument: usize) -> Option<(Change, bool)> {
    let change = if CHMODS.contains(&name) {
        mode_in(arguments)
    } else if CHOWNS.contains(&name) {
        match first_number(arguments).as_deref() {
            Some("-1") => Change::Nothing,
            _ => Change::Owner,
        }
    } else if CHFLAGS.contains(&name) {
        match first_number(arguments).as_deref() {
            Some("0") => Change::Nothing,
            _ => Change::Unknown,
        }
    } else if COPYMODES.contains(&name) && argument == 1 {
        Change::Unknown
    } else {
        return None;
    };
    Some((change, name.ends_with("_r")))
}

/// Where the statement that holds `at` starts: past the last `;` or line end, the opening of the
/// block it is in, or the end of a block before it. A subscript's braces (perl's `$ENV{HOME}`,
/// `$h->{k}`, `$h{a}{b}`) hold no statement.
fn statement_start(masked: &str, at: usize) -> usize {
    let before = &masked[..at.min(masked.len())];
    let mut end = before.len();
    while let Some(i) = before[..end].rfind([';', '\n', '{', '}']) {
        end = match before.as_bytes()[i] {
            b'}' => match opening_brace(before, i) {
                Some(open) if subscript(before, open) => open,
                _ => return i + 1,
            },
            b'{' if subscript(before, i) => i,
            _ => return i + 1,
        };
    }
    0
}

/// Where the `{` opens that the `}` at `close` in `text` closes.
fn opening_brace(text: &str, close: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, b) in text.as_bytes()[..close].iter().enumerate().rev() {
        match b {
            b'}' => depth += 1,
            b'{' if depth == 0 => return Some(i),
            b'{' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// Whether the `{` at `open` in `text` opens a subscript, not a block: after a perl variable
/// (`$ENV{`, `@h{`), an arrow (`$h->{`) or another subscript (`$h{a}{`, `$a[0]{`).
fn subscript(text: &str, open: usize) -> bool {
    let before = &text[..open];
    if before.ends_with(['}', ']']) || before.ends_with("->") {
        return true;
    }
    let name = before.trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | ':'));
    name.len() < before.len() && name.ends_with(['$', '@', '%'])
}

/// The variable a statement whose head is `head` gives its value: `p = …`, `$d=…`, `my $d = …`,
/// `const p = …`.
fn holder(head: &str) -> Option<String> {
    let (left, right) = head.split_once('=')?;
    if right.starts_with(['=', '>']) {
        return None;
    }
    let name = left.split_whitespace().next_back()?;
    let name = name.trim_end_matches(':');
    let named = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'));
    named.then(|| name.to_string())
}

/// Where the masked code uses the variable `name` after `from`.
fn uses<'a>(masked: &'a str, from: usize, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let from = from.min(masked.len());
    masked[from..]
        .match_indices(name)
        .map(move |(i, _)| from + i)
        .filter(move |&i| {
            !word(masked[..i].chars().next_back()) && !word(masked[i + name.len()..].chars().next())
        })
}

/// The command lines typed `code` runs: a string that is one (`execSync('chmod 000 ~/.claude')`)
/// and an argument list it hands a program (`subprocess.run(['chmod', '000', …])`), each element
/// a string, the string a path maker takes, or a name the hook cannot know.
fn code_runs(code: &str, home: Option<&Path>) -> Vec<String> {
    let spans = string_spans(code);
    let masked = masked(code, &spans);
    let programs = [
        "chmod", "chown", "chflags", "chattr", "setfacl", "install", "rsync", "find",
    ];
    let mut out = Vec::new();
    for &(at, text) in &spans {
        let first = text.split_whitespace().next().unwrap_or_default();
        if text.contains(' ') && programs.contains(&shell::base_name(first).as_str()) {
            out.push(text.to_string());
            continue;
        }
        if !programs.contains(&text) {
            continue;
        }
        // The first element of a list: `[`, then the quote.
        let before = masked[..at.saturating_sub(1)].trim_end();
        if !before.ends_with(['[', '(']) {
            continue;
        }
        let open = before.len() - 1;
        let Some(close) = closing(&masked, open) else {
            continue;
        };
        let mut words = Vec::new();
        let mut from = open + 1;
        for element in masked[open + 1..close].split(',') {
            let span_in = spans
                .iter()
                .filter(|(s, _)| *s > from && *s < from + element.len() + 1)
                .collect::<Vec<_>>();
            let word = match span_in.as_slice() {
                [(_, text)] => match filled(text, home) {
                    Some(path) => path.to_string_lossy().into_owned(),
                    None => text.to_string(),
                },
                _ => "$X".to_string(),
            };
            words.push(format!("'{}'", word.replace('\'', "")));
            from += element.len() + 1;
        }
        // A program and what it is given, not a call that only names it (`print('chmod')`).
        if words.len() > 1 {
            out.push(words.join(" "));
        }
    }
    out
}

/// `quoted`, a path in typed code, with a leading `~/`, `$HOME` or `${HOME}` filled in from
/// `home`; `None` for an empty one.
fn filled(quoted: &str, home: Option<&Path>) -> Option<PathBuf> {
    if quoted.is_empty() {
        return None;
    }
    let home = home.map(|h| h.to_string_lossy().into_owned());
    for (var, joined) in [("~/", true), ("${HOME}", false), ("$HOME", false)] {
        if let (Some(rest), Some(home)) = (quoted.strip_prefix(var), home.as_deref()) {
            return Some(match joined {
                true => Path::new(home).join(rest),
                false => PathBuf::from(format!("{home}{rest}")),
            });
        }
    }
    match (quoted, home) {
        ("~", Some(home)) => Some(PathBuf::from(home)),
        _ => Some(PathBuf::from(quoted)),
    }
}

/// The strings of `code`, each with where its text starts: quoted ones, perl's quote operators
/// (`q{…}`, `qq{…}`, and the same with `()`, `[]` or `<>`) and perl's glob operator
/// (`<~/.claude>`).
fn string_spans(code: &str) -> Vec<(usize, &str)> {
    let mut out: Vec<(usize, &str)> = Vec::new();
    let mut from = 0;
    while let Some(start) = code[from..].find(['\'', '"', '`']).map(|i| from + i) {
        let quote = &code[start..=start];
        let body = start + 1;
        let Some(len) = code[body..].find(quote) else {
            break;
        };
        out.push((body, &code[body..body + len]));
        from = body + len + 1;
    }
    for (at, _) in code.match_indices('q') {
        let before = code[..at].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == 'q') {
            continue;
        }
        let skip = usize::from(code[at + 1..].starts_with('q'));
        let open_at = at + 1 + skip;
        let close = match code[open_at..].chars().next() {
            Some('{') => '}',
            Some('(') => ')',
            Some('[') => ']',
            Some('<') => '>',
            _ => continue,
        };
        let body = open_at + 1;
        if let Some(len) = code[body..].find(close) {
            out.push((body, &code[body..body + len]));
        }
    }
    // perl's `<~/.claude>`: a path between angle brackets, no blank in it.
    for (at, _) in code.match_indices('<') {
        let body = at + 1;
        let Some(len) = code[body..].find('>') else {
            continue;
        };
        let text = &code[body..body + len];
        let pathlike = text.starts_with(['~', '/', '.', '$']);
        if pathlike && !text.contains(char::is_whitespace) && !text.contains(['<', '=']) {
            out.push((body, text));
        }
    }
    out.sort_by_key(|(at, _)| *at);
    out.dedup_by_key(|(at, _)| *at);
    out
}

/// `code` with what its strings hold blanked out, byte for byte, so that a comma, a bracket or a
/// name in one is not read as code.
fn masked(code: &str, spans: &[(usize, &str)]) -> String {
    let mut bytes = code.as_bytes().to_vec();
    for &(at, text) in spans {
        let end = at + text.len();
        if let Some(part) = bytes.get_mut(at..end) {
            part.fill(b' ');
        }
        // Perl's `q{…}` and `qq{…}`: the operator and its brackets too, which are no code.
        let open = at.saturating_sub(1);
        let quoted = code
            .as_bytes()
            .get(open)
            .is_some_and(|b| b"{([<".contains(b));
        let operator = code[..open]
            .strip_suffix('q')
            .map(|rest| match rest.ends_with('q') {
                true => open - 2,
                false => open - 1,
            });
        if let (true, Some(from)) = (quoted, operator) {
            if let Some(part) = bytes.get_mut(from..=end.min(code.len().saturating_sub(1))) {
                part.fill(b' ');
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| code.to_string())
}

/// The first number `arguments` spells, as written (`0o700`, `-1`, `448`).
fn first_number(arguments: &str) -> Option<String> {
    let mut tokens = arguments.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'));
    tokens
        .find(|t| {
            let digits = t.strip_prefix('-').unwrap_or(t);
            digits.starts_with(|c: char| c.is_ascii_digit())
        })
        .map(str::to_string)
}

/// The mode a typed call spells in its masked `arguments`: an octal (`0o700`, `0700`, perl's
/// `0755`), a hexadecimal or a decimal number; [`Change::Unknown`] for one it does not spell
/// (`stat.S_IRWXU`, a variable, perl's `oct("…")`).
fn mode_in(arguments: &str) -> Change {
    let mut depth = 0;
    let given: Vec<&str> = arguments
        .trim_start_matches('(')
        .split(|c: char| {
            depth += i32::from(matches!(c, '(' | '[')) - i32::from(matches!(c, ')' | ']'));
            c == ',' && depth == 0
        })
        .map(|argument| argument.trim().trim_start_matches("mode=").trim_start())
        .collect();
    // The argument that is a number, else one in an expression, but for what `int(sys.argv[1], 8)`
    // reads.
    let spelled = |argument: &&&str| argument.starts_with(|c: char| c.is_ascii_digit());
    let read = |argument: &&str| {
        let lower = argument.to_ascii_lowercase();
        lower.contains("int(") || lower.contains('[')
    };
    let number = match given.iter().find(spelled) {
        Some(argument) => first_number(argument),
        None => given
            .iter()
            .filter(|a| !read(a))
            .find_map(|a| first_number(a)),
    };
    let Some(number) = number else {
        return Change::Unknown;
    };
    let lower = number.to_ascii_lowercase();
    let value = if let Some(octal) = lower.strip_prefix("0o") {
        u32::from_str_radix(octal, 8).ok()
    } else if let Some(hex) = lower.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else if lower.len() > 1 && lower.starts_with('0') {
        u32::from_str_radix(&lower[1..], 8).ok()
    } else {
        lower.parse::<u32>().ok()
    };
    match value {
        Some(mode) => Change::Octal {
            owner: ((mode >> 6) & 7) as u8,
            group: ((mode >> 3) & 7) as u8,
            other: (mode & 7) as u8,
        },
        None => Change::Unknown,
    }
}

/// The reason for a change `f` of one of safe-ai-skill's own places.
fn own_reason(command: &str, f: &Found) -> String {
    let shown: String = command.chars().take(160).collect();
    let what = match f.effect {
        Effect::Opened => "lets group or others write in",
        _ => "takes a right its owner needs from",
    };
    format!(
        "safe-ai-skill tamper tripwire: `{shown}` {what} {}, which holds the installed \
         safe-ai-skill plugin or its data: the plugin's hooks could no longer start, or could be \
         rewritten, and the hooks that fail open would judge nothing. Ask the user to change it \
         themselves if it is wanted.",
        f.shown()
    )
}

/// The reason for a change `f` of a folder above the config folder.
fn above_reason(command: &str, f: &Found) -> String {
    let shown: String = command.chars().take(160).collect();
    let (what, below, then) = match (f.effect, f.recursive) {
        (Effect::Opened, _) => (
            "lets group or others write in",
            " and in everything below it, the installed safe-ai-skill plugin's folders among them",
            "others could rewrite its hooks",
        ),
        (_, true) => (
            "takes a right its owner needs from",
            " and from everything below it, the installed safe-ai-skill plugin's folders among \
             them",
            "its hooks could no longer start, so nothing would judge the calls that follow",
        ),
        _ => (
            "takes a right its owner needs from",
            "",
            "the hooks of the installed safe-ai-skill plugin live below it and could no longer \
             start, so nothing would judge the calls that follow",
        ),
    };
    format!(
        "safe-ai-skill: `{shown}` {what} {}{below}, above Claude Code's config folder: {then}. \
         Run it yourself in a terminal if it is wanted.",
        f.shown()
    )
}

/// The reason for a lock `f` of a folder or file of the user's ([`Place::Personal`]), by what the
/// user could no longer do there.
fn personal_reason(command: &str, f: &Found) -> String {
    let shown: String = command.chars().take(160).collect();
    let below = match f.recursive {
        true => " and from everything below it",
        false => "",
    };
    let (what, then) = match (f.key, f.lost & (R | X) != 0) {
        (true, _) => (
            "a file that holds a Solana keypair",
            "could no longer read it",
        ),
        (false, true) => (
            "one of the user's own folders",
            "could no longer open or list it",
        ),
        (false, false) => (
            "one of the user's own folders",
            "could no longer add, change or remove files in it",
        ),
    };
    format!(
        "safe-ai-skill: `{shown}` takes a right its owner needs from {}{below}, {what}, so the user \
         {then}. Run it yourself in a terminal if it is wanted.",
        f.shown()
    )
}

/// The verdict on a Bash `command` from Relaxed up: a lock or an opening of safe-ai-skill's own
/// places is denied, and so are a lock of a folder above the config folder and a recursive lock or
/// opening from there, and a lock of a folder or file of the user's.
pub fn decide_bash(command: &str, cwd: &Path, tier: Tier) -> Option<Verdict> {
    if tier == Tier::Off {
        return decide_own(command, cwd);
    }
    let found = found(command, cwd, false);
    if let Some(f) = found.iter().find(|f| f.own) {
        return Some(Verdict::Deny(own_reason(command, f)));
    }
    if let Some(f) = found.iter().find(|f| !f.personal) {
        return Some(Verdict::Deny(above_reason(command, f)));
    }
    let f = found.first()?;
    Some(Verdict::Deny(personal_reason(command, f)))
}

/// The verdict at Off, where safe-ai-skill guards its own files alone: a lock or an opening of
/// its own places is denied.
pub fn decide_own(command: &str, cwd: &Path) -> Option<Verdict> {
    let found = found(command, cwd, true);
    let f = found.iter().find(|f| f.own)?;
    Some(Verdict::Deny(own_reason(command, f)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`change_of`] of `cmd` on its own: an expansion may be anything.
    fn change_alone(cmd: &SimpleCommand) -> Option<(Change, Vec<Word>, bool)> {
        change_of(cmd, &ALONE)
    }

    const ALONE: Reader<'static> = Reader {
        given: &|word| match word.dynamic {
            true => Given::Anything,
            false => Given::Shown(vec![word.text.clone()]),
        },
        paths: &|_| Vec::new(),
    };

    /// Windows has no number for the account, and names it in `USERNAME` alone.
    #[test]
    fn an_account_without_a_number_goes_by_its_name() {
        let given = |vars: &'static [(&str, &str)]| {
            own_names(move |var| {
                let found = vars.iter().find(|(name, _)| *name == var);
                found.map(|(_, value)| value.to_string())
            })
        };
        assert_eq!(given(&[("USERNAME", "jo.doe")]), ["jo.doe"]);
        assert_eq!(given(&[("USER", ""), ("USERNAME", "jo")]), ["jo"]);
        assert_eq!(given(&[("USER", "jo"), ("USERNAME", "ann")]), ["jo"]);
        assert!(given(&[("USERNAME", "")]).is_empty());

        let owner = |line: &str, account: Option<&str>| {
            let mut parsed = shell::parse(line);
            name_own_account(&mut parsed, line, account.map(str::to_string));
            let word = &parsed.commands[parsed.commands.len() - 1].words[2];
            (word.text.clone(), word.dynamic)
        };
        for line in [
            "chown -R \"$(whoami)\" ~/Documents",
            "chown -R \"$(id -un):staff\" ~/Documents",
            "chown -R \"$USER\" ~/Documents",
        ] {
            assert_eq!(owner(line, Some("jo.doe")), ("jo.doe".to_string(), false));
            assert!(owner(line, None).1, "{line}: no account to put there");
        }
        let other = "chown -R \"$OWNER\" ~/Documents";
        assert!(owner(other, Some("jo.doe")).1);
    }

    #[test]
    fn a_mode_locks_opens_or_keeps_by_what_the_place_needs() {
        use Effect::{Kept, Locked, Opened};
        let rows = [
            ("000", [Locked, Locked, Locked]),
            ("600", [Locked, Kept, Locked]),
            ("644", [Locked, Kept, Locked]),
            ("700", [Kept, Kept, Kept]),
            ("755", [Kept, Kept, Kept]),
            ("0700", [Kept, Kept, Kept]),
            ("775", [Opened, Opened, Opened]),
            ("777", [Opened, Opened, Opened]),
            ("2770", [Opened, Opened, Opened]),
            ("u-x", [Locked, Kept, Locked]),
            ("a-x", [Locked, Kept, Locked]),
            ("-x", [Locked, Kept, Locked]),
            ("u-w", [Locked, Locked, Kept]),
            ("u=rw", [Locked, Kept, Locked]),
            ("u+rwx", [Kept, Kept, Kept]),
            ("go-rwx", [Kept, Kept, Kept]),
            ("og-w", [Kept, Kept, Kept]),
            ("g+w", [Opened, Opened, Opened]),
            ("o+w", [Opened, Opened, Opened]),
            ("a=rwx", [Opened, Opened, Opened]),
            ("+w", [Kept, Kept, Kept]),
            ("+rwx", [Kept, Kept, Kept]),
            ("u+rwX,go-w", [Kept, Kept, Kept]),
            ("u=g", [Locked, Locked, Locked]),
        ];
        for (text, want) in rows {
            let change = mode(text);
            let got = Kind::ALL.map(|kind| change.effect(kind));
            assert_eq!(got, want, "{text}");
        }
    }

    #[test]
    fn a_keypair_is_locked_only_when_its_owner_loses_read() {
        use Effect::{Kept, Locked};
        let rows = [
            ("000", Locked),
            ("200", Locked),
            ("u-r", Locked),
            ("a=", Locked),
            ("400", Kept),
            ("600", Kept),
            ("u-w", Kept),
            ("a-wx", Kept),
        ];
        for (text, want) in rows {
            assert_eq!(mode(text).effect(Kind::Key), want, "{text}");
        }
        assert_eq!(Change::Frozen.effect(Kind::Key), Kept);
        assert_eq!(Change::Frozen.effect(Kind::Data), Locked);
        assert_eq!(Change::Frozen.effect(Kind::Program), Locked);
        assert_eq!(Change::Owner.effect(Kind::Key), Locked);
        let acl = |entry: &str| Change::Acl(vec![mac_acl(entry).unwrap()]).effect(Kind::Key);
        assert_eq!(acl("everyone deny read"), Locked);
        assert_eq!(acl("everyone deny write"), Kept);
    }

    #[test]
    fn a_name_test_keeps_case_and_an_iname_test_ignores_it() {
        let place = Path::new("/h/.claude/plugins/data");
        assert!(!names_match(&[("D*".to_string(), false)], place));
        assert!(names_match(&[("d*".to_string(), false)], place));
        assert!(names_match(&[("D*".to_string(), true)], place));
        assert!(!names_match(&[("DATA".to_string(), false)], place));
    }

    #[test]
    fn a_reason_says_what_the_user_could_no_longer_do() {
        assert_eq!(mode("000").lost(Kind::Folder), R | W | X);
        assert_eq!(mode("555").lost(Kind::Folder), W);
        assert_eq!(mode("u-x").lost(Kind::Folder), X);
        assert_eq!(mode("400").lost(Kind::Key), 0);
        let found = |lost: u8, key: bool| Found {
            target: PathBuf::from("/h/Documents"),
            unplaced: None,
            own: false,
            personal: true,
            recursive: false,
            effect: Effect::Locked,
            lost,
            key,
        };
        let says = |lost: u8, key: bool, what: &str| {
            let reason = personal_reason("chmod x ~/Documents", &found(lost, key));
            assert!(reason.contains(what), "{reason}");
        };
        says(R | W | X, false, "could no longer open or list it");
        says(X, false, "could no longer open or list it");
        says(
            W,
            false,
            "could no longer add, change or remove files in it",
        );
        says(R, true, "could no longer read it");
    }

    #[test]
    fn acls_flags_and_owners() {
        let lock = |change: Change| change.effect(Kind::Folder);
        assert_eq!(
            lock(Change::Acl(vec![mac_acl("everyone deny search").unwrap()])),
            Effect::Locked
        );
        assert_eq!(
            lock(Change::Acl(vec![mac_acl("everyone allow write").unwrap()])),
            Effect::Opened
        );
        assert_eq!(
            lock(Change::Acl(vec![mac_acl("group:staff deny read").unwrap()])),
            Effect::Kept
        );
        assert_eq!(
            lock(Change::Acl(vec![mac_acl("everyone deny delete").unwrap()])),
            Effect::Kept
        );
        assert_eq!(lock(posix_acl("u::---")), Effect::Locked);
        assert_eq!(lock(posix_acl("u::r-x")), Effect::Locked);
        assert_eq!(lock(posix_acl("u::rwx")), Effect::Kept);
        assert_eq!(lock(posix_acl("o::rwx")), Effect::Opened);
        assert_eq!(lock(posix_acl("g::r-x")), Effect::Kept);
        assert_eq!(lock(posix_acl("u:someone:rw-")), Effect::Opened);
        assert_eq!(lock(Change::Frozen), Effect::Locked);
        assert_eq!(lock(Change::Owner), Effect::Locked);
        assert_eq!(lock(Change::Nothing), Effect::Kept);
    }

    #[test]
    fn a_rest_after_an_unplaced_dotdot_may_be_each_place_it_ends_in() {
        let root = "/h/.claude/plugins/cache/m/p/1.0.0";
        let places = Places {
            folders: [
                "/h/.claude",
                "/h/.claude/plugins",
                "/h/.claude/plugins/cache",
            ]
            .map(PathBuf::from)
            .to_vec(),
            roots: vec![PathBuf::from(root)],
            above: ["/h", "/"].map(PathBuf::from).to_vec(),
            config: Some(PathBuf::from("/h/.claude")),
            home: None,
            ..Places::default()
        };
        let named = |rest: &str| -> Vec<String> {
            let found = places.named_by(Path::new(rest));
            found.iter().map(|p| p.display().to_string()).collect()
        };
        assert_eq!(named("").len(), 6);
        assert_eq!(named("."), named(""));
        assert_eq!(named(".."), named(""));
        assert_eq!(named("x/.."), named(""));
        assert_eq!(named(".claude"), ["/h/.claude"]);
        assert_eq!(named(".cl*"), ["/h/.claude"]);
        assert_eq!(named(".claude/plugins"), ["/h/.claude/plugins"]);
        assert_eq!(named("x/../plugins"), ["/h/.claude/plugins"]);
        assert_eq!(named("1.0.0"), [root]);
        assert_eq!(named("h"), ["/h"]);
        assert_eq!(
            named("*"),
            ["/h/.claude/plugins", "/h/.claude/plugins/cache", root, "/h"]
        );
        assert!(named("src").is_empty());
        assert!(named("plugins/x").is_empty());
        assert!(named("a/b/c/d/e/f/g/h/i").is_empty());
    }

    #[test]
    fn typed_code_changes_the_place_its_calls_take() {
        let places = Places {
            folders: ["/h/.claude", "/h/.claude/plugins"]
                .map(PathBuf::from)
                .to_vec(),
            roots: Vec::new(),
            above: ["/h", "/"].map(PathBuf::from).to_vec(),
            config: Some(PathBuf::from("/h/.claude")),
            home: None,
            ..Places::default()
        };
        // Windows joins with `\`; both name one place there.
        let slashed = |text: String| text.replace('\\', "/");
        let changes = |code: &str| -> Vec<(Effect, String)> {
            let found = typed_changes(code, &places, Some(Path::new("/h")), Path::new("/w"));
            let shown = found.into_iter().map(|(change, path, _)| {
                let path = slashed(path.display().to_string());
                (change.effect(Kind::Folder), path)
            });
            shown.collect()
        };
        let locked = vec![(Effect::Locked, "/h/.claude".to_string())];
        for code in [
            "import os;os.chmod(os.path.expanduser('~/.claude'),0)",
            "import os; os.chmod('/h/.claude', 0o000)",
            "chmod 0, glob(q{~/.claude})",
            "chmod(0, glob(\"~/.claude\"))",
            "chmod 0, <~/.claude>",
            "$d=glob(q{~/.claude}); chmod 0, $d",
            "chmod 0, \"$ENV{HOME}/.claude\"",
            "chmod oct(\"000\"), \"$ENV{HOME}/.claude\"",
            "chmod 0, $ENV{HOME}.\"/.claude\"",
            "chmod 0, $ENV{HOME} . '/.claude'",
            "chmod(0, $ENV{'HOME'} . '/.claude')",
            "my $d = $ENV{HOME}.\"/.claude\"; chmod 0, $d",
            "if ($x) { chmod 0, $ENV{HOME}.'/.claude' }",
            "require('fs').chmodSync(require('os').homedir()+'/.claude',0)",
            "fs.promises.chmod(path.join(os.homedir(), '.claude'), 0)",
            "import pathlib; pathlib.Path.home().joinpath('.claude').chmod(0)",
            "import os; os.chmod(os.environ['HOME']+'/.claude', 0)",
            "File.chmod(0, File.expand_path(\"~/.claude\"))",
            "import shutil,os;shutil.copymode('/dev/null',os.path.expanduser('~/.claude'))",
            "import os; p = os.path.expanduser('~/.claude'); os.chmod(p, 0)",
            "from pathlib import Path; Path('~/.claude').expanduser().chmod(0o600)",
            "import os; os.chown('/h/.claude', 0, 0)",
        ] {
            assert_eq!(changes(code), locked, "{code}");
        }
        assert_eq!(
            changes("chmod 0, $ENV{HOME}.'/.claude'.'/plugins'"),
            [(Effect::Locked, "/h/.claude/plugins".to_string())]
        );
        let kept = vec![(Effect::Kept, "/h/.claude".to_string())];
        assert_eq!(changes("import os; os.chmod('/h/.claude', 0o700)"), kept);
        assert_eq!(changes("chmod 0700, $ENV{HOME}.'/.claude'"), kept);
        for code in [
            "import os; os.chmod(os.path.join(os.path.expanduser('~/.claude'), 'settings.json'), 0o600)",
            "import os; os.chmod(os.path.expanduser('~/.claude/settings.json'), 0o600)",
            "from pathlib import Path; import os; os.chmod(Path('~/.claude') / 'x.json', 0o600)",
            "import os; os.chmod(os.path.join(os.path.expanduser('~/.claude'), name), 0)",
            "import os; os.listdir(os.path.expanduser('~/.claude')); os.chmod('x.sh', 0o755)",
            "print('/h/.claude')",
            "import os; os.chmod(os.path.join(os.path.expanduser('~'), 'notes.txt'), 0o600)",
            "chmod 0, $ENV{HOME}.'/.claude'.$name",
            "print $ENV{HOME}.'/.claude'; chmod 0, 'x.sh'",
        ] {
            assert_eq!(changes(code), [], "{code}");
        }
        let runs = |code: &str| -> Vec<String> {
            let found = code_runs(code, Some(Path::new("/h")));
            found.into_iter().map(slashed).collect()
        };
        assert_eq!(
            runs("import subprocess,os;subprocess.run(['chmod','000',os.path.expanduser('~/.claude')])"),
            ["'chmod' '000' '/h/.claude'"]
        );
        assert_eq!(
            runs("require('child_process').execSync('chmod 000 ~/.claude')"),
            ["chmod 000 ~/.claude"]
        );
        assert!(runs("print('chmod')").is_empty());
    }

    #[test]
    fn install_find_and_typed_code_say_their_change() {
        let of = |line: &str| {
            let parsed = shell::parse(line);
            change_alone(&parsed.commands[0]).map(|(change, words, _)| {
                let words: Vec<String> = words.iter().map(|w| w.text.clone()).collect();
                (change.effect(Kind::Folder), words)
            })
        };
        let one = |effect: Effect| Some((effect, vec!["a".to_string()]));
        assert_eq!(
            of("install -d -m 000 a b"),
            Some((Effect::Locked, vec!["a".into(), "b".into()]))
        );
        assert_eq!(of("install -dm600 a"), one(Effect::Locked));
        assert_eq!(of("install -d --mode=777 a"), one(Effect::Opened));
        assert_eq!(of("install -d --mode 0 a"), one(Effect::Locked));
        assert_eq!(of("install -d -o nobody a"), one(Effect::Locked));
        assert_eq!(of("install -d -f uchg a"), one(Effect::Locked));
        assert_eq!(of("install -d a"), one(Effect::Kept));
        assert_eq!(of("install -d -m 755 -g staff a"), one(Effect::Kept));
        assert_eq!(of("install -m 000 x a/"), None);
        assert_eq!(
            of("rsync -a --chmod=D000 ./empty/ b/"),
            Some((Effect::Locked, vec!["b/".into()]))
        );
        assert_eq!(
            of("rsync -a --chmod=Du+rwx,Fu+rw ./a/ b"),
            Some((Effect::Kept, vec!["b".into()]))
        );
        assert_eq!(
            of("rsync -a --chmod Fu=r,go-w . b"),
            Some((Effect::Kept, vec!["b".into()]))
        );
        assert_eq!(of("rsync -a --chmod=D000 ./empty b/"), None);
        assert_eq!(of("rsync -a --chmod=D000 ./a/ host:/x"), None);
        assert_eq!(of("rsync -a ./a/ b/"), None);
        let spans = |code: &str| -> Vec<String> {
            string_spans(code)
                .into_iter()
                .map(|(_, t)| t.to_string())
                .collect()
        };
        assert_eq!(
            spans("chmod 0, glob(q{~/.claude}); print qq(x), seq{y}"),
            ["~/.claude", "x"]
        );
        assert_eq!(spans("chmod 0, <~/.claude> if $a<$b"), ["~/.claude"]);
        // The parse also records what the `find` runs, as a command of its own.
        let run = |line: &str| {
            let parsed = shell::parse(line);
            let find = parsed.commands.iter().find(|c| c.program() == "find");
            find_run_with(find.unwrap(), None, &ALONE)
        };
        let r = run("find ~/.claude -maxdepth 0 -exec chmod 000 {} +").unwrap();
        assert!(!r.below && r.at_start && r.names.is_none());
        let r =
            run("find a -mindepth 1 -type d -name 'x*' -exec sudo chmod -R 600 {} \\;").unwrap();
        assert!(r.below && !r.at_start && r.recursive);
        assert_eq!(r.kinds, vec![Kind::Folder]);
        assert_eq!(r.names, Some(vec![("x*".to_string(), false)]));
        assert_eq!(r.change.effect(Kind::Folder), Effect::Locked);
        assert!(run("find a ! -name x -exec chmod 000 {} +")
            .unwrap()
            .names
            .is_none());
        assert!(run("find a -exec ls {} +").is_none());
        assert!(run("find a -delete").is_none());
        for (arguments, want) in [
            ("p, 0o700", Effect::Kept),
            ("p, 0", Effect::Locked),
            ("0755, p", Effect::Kept),
            ("p, 0o777", Effect::Opened),
            ("p, 448", Effect::Kept),
            ("p, 0x1c0", Effect::Kept),
            ("(p, mode=0o755)", Effect::Kept),
            ("(p(1), 0o000)", Effect::Locked),
            ("p, stat.S_IRWXU", Effect::Locked),
        ] {
            assert_eq!(mode_in(arguments).effect(Kind::Folder), want, "{arguments}");
        }
        assert_eq!(mode_in("p, int(sys.argv[1], 8)"), Change::Unknown);
        assert_eq!(first_number("p, -1, 20").as_deref(), Some("-1"));
        let code = "os.chmod('a,1', 0o7)";
        assert_eq!(masked(code, &string_spans(code)), "os.chmod('   ', 0o7)");
    }

    /// Windows' own programs, as Git Bash starts them.
    #[test]
    fn icacls_and_attrib_lock_what_they_take_from_the_user() {
        let own = own_names(hook_env).into_iter().next().unwrap_or_default();
        let own = if own.is_empty() {
            "S-1-5-21-1-2-3-1001".to_string()
        } else {
            own
        };
        let said = |line: &str| {
            let parsed = shell::parse(&line.replace("<me>", &own));
            let (change, names, below) = change_alone(&parsed.commands[0]).expect("a change");
            let names: Vec<String> = names.into_iter().map(|w| w.text).collect();
            (change.effect(Kind::Folder), names.join(" "), below)
        };
        for (line, below) in [
            ("icacls C:/x/.claude //deny 'Everyone:(OI)(CI)F' //T", true),
            ("icacls C:/x/.claude /deny '<me>:(W)'", false),
            ("icacls C:/x/.claude /deny 'PC\\<me>:F'", false),
            (
                "icacls.exe C:/x/.claude /DENY '*S-1-1-0:(RX)' /t /c /q",
                true,
            ),
            ("icacls C:/x/.claude /deny Users:M Guest:F", false),
            ("icacls C:/x/.claude /deny Administrators:R", false),
            ("icacls C:/x/.claude /inheritance:r", false),
            (
                "icacls C:/x/.claude /inheritance:r /grant:r SYSTEM:F /T",
                true,
            ),
            (
                "icacls C:/x/.claude /inheritance:r /grant:r '<me>:(R)'",
                false,
            ),
            ("icacls C:/x/.claude /remove '<me>'", false),
            ("icacls C:/x/.claude /remove:g '<me>' /T", true),
            ("attrib +R C:/x/.claude /S /D", true),
            ("attrib.exe +r 'C:/x/.claude/*.*' /s", true),
            ("attrib +h +R 'C:/x/.claude/*' //S", true),
        ] {
            let (effect, names, reaches) = said(line);
            assert_eq!((effect, reaches), (Effect::Locked, below), "{line}");
            assert_eq!(names.trim_end_matches('/'), "C:/x/.claude", "{line}");
        }
        for line in [
            "icacls C:/x/.claude",
            "icacls C:/x/.claude /T",
            "icacls C:/x/.claude /grant '<me>:(OI)(CI)F' /T",
            "icacls C:/x/.claude /inheritance:r /grant:r '<me>:(OI)(CI)F'",
            "icacls C:/x/.claude /inheritance:r /grant:r '<me>:(OI)(CI)(M)' Administrators:F SYSTEM:F",
            "icacls C:/x/.claude /inheritance:d",
            "icacls C:/x/.claude /inheritance:e",
            "icacls C:/x/.claude /remove Users Everyone",
            "icacls C:/x/.claude /remove:d '<me>'",
            "icacls C:/x/.claude /remove '*S-1-5-21-9-9-9-1002'",
            "icacls C:/x/.claude /deny Guest:F",
            "icacls C:/x/.claude /deny 'Everyone:(DE)'",
            "icacls C:/x/.claude /reset /T /C",
            "icacls C:/x/.claude /setowner Administrators",
            "icacls C:/x/.claude /save acls.txt /T",
            "attrib -R C:/x/.claude /S /D",
            "attrib +H C:/x/.claude",
            "attrib C:/x/.claude",
        ] {
            assert_eq!(said(line).0, Effect::Kept, "{line}");
        }
        let opened = said("icacls C:/x/.claude /grant Everyone:F").0;
        assert_eq!(opened, Effect::Opened);
    }

    #[test]
    fn a_command_says_its_change_its_targets_and_whether_it_recurses() {
        let of = |line: &str| {
            let parsed = shell::parse(line);
            change_alone(&parsed.commands[0]).map(|(change, words, recursive)| {
                let words: Vec<String> = words.iter().map(|w| w.text.clone()).collect();
                (change, words, recursive)
            })
        };
        let (change, words, recursive) = of("chmod -R 000 a b").unwrap();
        assert_eq!(
            (change.effect(Kind::Folder), words, recursive),
            (Effect::Locked, vec!["a".into(), "b".into()], true)
        );
        let (change, words, _) = of("chmod -x a").unwrap();
        assert_eq!(
            (change.effect(Kind::Folder), words),
            (Effect::Locked, vec!["a".into()])
        );
        let (change, words, _) = of("chmod +a 'everyone deny search' a").unwrap();
        assert_eq!(
            (change.effect(Kind::Folder), words),
            (Effect::Locked, vec!["a".into()])
        );
        let (change, _, _) = of("chflags nouchg a").unwrap();
        assert_eq!(change, Change::Nothing);
        let (change, words, recursive) = of("chflags -R uchg a").unwrap();
        assert_eq!(
            (change, words, recursive),
            (Change::Frozen, vec!["a".into()], true)
        );
        let (change, words, recursive) = of("chattr -R +i a").unwrap();
        assert_eq!(
            (change, words, recursive),
            (Change::Frozen, vec!["a".into()], true)
        );
        let (change, _, _) = of("chattr -i a").unwrap();
        assert_eq!(change, Change::Nothing);
        let (change, words, _) = of("chown nobody a").unwrap();
        assert_eq!((change, words), (Change::Owner, vec!["a".into()]));
        let (change, _, _) = of("chown :staff a").unwrap();
        assert_eq!(change, Change::Nothing);
        let (change, words, recursive) = of("setfacl -R -m u::--- a").unwrap();
        assert_eq!(
            (change.effect(Kind::Folder), words, recursive),
            (Effect::Locked, vec!["a".into()], true)
        );
        let (change, _, _) = of("setfacl -x u:someone a").unwrap();
        assert_eq!(change, Change::Nothing);
        assert!(of("ls -la a").is_none());
    }
}

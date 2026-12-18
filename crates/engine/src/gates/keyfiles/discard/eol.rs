//! Git's clean conversion of line endings, which git applies to a work-tree file before it
//! compares it with its blob, for the content check of [`super::same_content`].
//!
//! Git for Windows checks text files out with CRLF endings where the blob holds LF ones
//! (`core.autocrlf`, which its installer sets to true, or the `text` and `eol` attributes). Git
//! converts such a file back before it compares it, so `git status` reads it as unchanged and a
//! discard writes the same text back. Which conversion applies to a path is read from the
//! configs and attribute files, without running git (`convert.c`, `convert_attrs`):
//!
//! - `text`, `text=input`, `eol=lf`, `eol=crlf` (or the older `crlf`): every CR before an LF goes;
//! - `text=auto`, or no such attribute and `core.autocrlf` true or input: the same, unless git
//!   judges the file binary (a NUL, a lone CR, more than one control byte per 128 printable ones);
//! - `-text`, `binary`, or no such attribute and `core.autocrlf` false: none.
//!
//! That step alone is followed. A path another conversion applies to (a `filter`, `ident`,
//! `working-tree-encoding`) and a blob that is a Git LFS pointer are compared byte for byte, and
//! so is every path when a config or attribute file holds what is not read here (an include,
//! `core.attributesFile`, `attr.tree`, a macro, a quoted or escaped pattern, a file or line over
//! its bound) or the environment moves them (`GIT_CONFIG_GLOBAL`, `GIT_ATTR_SOURCE`, …). A file
//! compared byte for byte keeps the ask when it differs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::super::{glob, read_capped, FOLDS_CASE};

/// Largest git config read.
const MAX_CONFIG: u64 = 1024 * 1024;
/// Largest attribute file read, and most lines read from one.
const MAX_ATTRIBUTES: u64 = 256 * 1024;
const MAX_LINES: usize = 2048;
/// Git's own bound on an attribute line (it passes longer ones over).
const MAX_LINE: usize = 2048;
/// Longest pattern read.
const MAX_PATTERN: usize = 512;
/// How a Git LFS pointer starts: such a blob stands for other content.
const LFS_POINTER: &[u8] = b"version https://git-lfs.github.com/spec/";
/// The blanks between a pattern and its attributes, and between attributes.
const BLANK: [char; 4] = [' ', '\t', '\r', '\n'];

/// The conversion git applies to a file before it compares it with its blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Conversion {
    /// None: git hashes the file as it is.
    AsIs,
    /// Every CR before an LF goes.
    Text,
    /// As [`Conversion::Text`], unless git judges the file binary.
    Auto,
    /// One not followed here: the file is compared byte for byte.
    Unfollowed,
}

/// `core.autocrlf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoCrlf {
    False,
    True,
    Input,
}

/// Where git reads the configs and attribute files outside the repository.
#[derive(Debug, Clone, Default)]
pub(super) struct Outside {
    /// The config levels below the global ones, lowest first. A level whose file depends on
    /// which git runs lists every file it may be; those that are there must agree.
    pub(super) system: Vec<Vec<PathBuf>>,
    /// The system attribute files git may read; more than one of them there is not followed.
    pub(super) system_attributes: Vec<PathBuf>,
    /// The home folder, for `~/.gitconfig`.
    pub(super) home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME/git` (`~/.config/git` by default): its `config` and `attributes`.
    pub(super) xdg: Option<PathBuf>,
    /// A variable moves the configs or attribute files, or adds to them.
    pub(super) moved: bool,
}

impl Outside {
    /// From the environment the check runs in.
    pub(super) fn of_process() -> Outside {
        let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
        // `Some(None)`: set to a value git does not read as a boolean (git stops on it).
        let flag = |name: &str| var(name).map(|v| v.to_str().and_then(|v| parse_bool(Some(v))));
        let (nosystem, noattr) = (flag("GIT_CONFIG_NOSYSTEM"), flag("GIT_ATTR_NOSYSTEM"));
        let moved = [
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_ATTR_SOURCE",
        ]
        .into_iter()
        .any(|name| var(name).is_some())
            || nosystem == Some(None)
            || noattr == Some(None);
        let home = var("HOME")
            .or_else(|| cfg!(windows).then(|| var("USERPROFILE")).flatten())
            .map(PathBuf::from);
        let xdg = var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
            .map(|c| c.join("git"));
        let (system, system_attributes) = system_files();
        Outside {
            system: match nosystem {
                Some(Some(true)) => Vec::new(),
                _ => system,
            },
            system_attributes: match noattr {
                Some(Some(true)) => Vec::new(),
                _ => system_attributes,
            },
            home,
            xdg,
            moved,
        }
    }
}

/// The system config levels and attribute files git may read: those of the installs this
/// system may run.
#[cfg(not(windows))]
fn system_files() -> (Vec<Vec<PathBuf>>, Vec<PathBuf>) {
    let dirs = [
        "/etc",
        "/usr/local/etc",
        "/opt/homebrew/etc",
        "/Library/Developer/CommandLineTools/usr/share/git-core",
        "/Applications/Xcode.app/Contents/Developer/usr/share/git-core",
    ];
    let configs = dirs.iter().map(|d| Path::new(d).join("gitconfig"));
    let attributes = dirs.iter().map(|d| Path::new(d).join("gitattributes"));
    (vec![configs.collect()], attributes.collect())
}

/// [`system_files`] for Git for Windows: `%PROGRAMDATA%\Git\config` below the `etc\gitconfig`
/// of the install whose `git.exe` comes first on `PATH`, and of `%ProgramFiles%\Git`.
#[cfg(windows)]
fn system_files() -> (Vec<Vec<PathBuf>>, Vec<PathBuf>) {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let mut installs = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        // A relative entry names a folder of the project the check runs in.
        let git = |d: &PathBuf| {
            d.is_absolute()
                && crate::localfs::metadata(d.join("git.exe")).is_ok_and(|m| m.is_file())
        };
        let first = std::env::split_paths(&path).find(git);
        installs.extend(first.and_then(|d| install_of(&d)));
    }
    if let Some(git) = var("ProgramFiles").map(|p| p.join("Git")) {
        if !installs.contains(&git) {
            installs.push(git);
        }
    }
    let data = var("PROGRAMDATA").map(|p| p.join("Git").join("config"));
    let configs = installs.iter().map(|i| i.join("etc").join("gitconfig"));
    let attributes = installs.iter().map(|i| i.join("etc").join("gitattributes"));
    (
        vec![data.into_iter().collect(), configs.collect()],
        attributes.collect(),
    )
}

/// The Git for Windows install a folder holding `git.exe` belongs to: `<install>\cmd`,
/// `<install>\bin`, `<install>\mingw64\bin` and the like.
#[cfg(any(windows, test))]
fn install_of(bin: &Path) -> Option<PathBuf> {
    let name = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
    };
    let parent = bin.parent()?;
    match name(bin)?.as_str() {
        "cmd" => Some(parent.to_path_buf()),
        "bin" => match name(parent).as_deref() {
            Some("mingw64" | "mingw32" | "clangarm64" | "ucrt64") => {
                parent.parent().map(Path::to_path_buf)
            }
            _ => Some(parent.to_path_buf()),
        },
        _ => None,
    }
}

// ---- configs -----------------------------------------------------------------------------

/// The config settings read here, as the levels read so far leave them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Settings {
    autocrlf: Option<AutoCrlf>,
    ignorecase: Option<bool>,
    worktree_config: Option<bool>,
}

impl Settings {
    /// `later`, a higher level, over these.
    fn apply(&mut self, later: &Settings) {
        self.autocrlf = later.autocrlf.or(self.autocrlf);
        self.ignorecase = later.ignorecase.or(self.ignorecase);
        self.worktree_config = later.worktree_config.or(self.worktree_config);
    }
}

/// The settings of the configs git reads for the repository whose git directory is `git` (and
/// common one `common`): the system levels, the global ones, the repository's, its work
/// tree's. `None` when one is in doubt.
fn settings(git: &Path, common: &Path, outside: &Outside) -> Option<Settings> {
    if outside.moved {
        return None;
    }
    let mut settings = Settings::default();
    for level in &outside.system {
        let mut found: Option<Settings> = None;
        for path in level {
            let Some(read) = config(path)? else {
                continue;
            };
            if found.as_ref().is_some_and(|other| *other != read) {
                return None;
            }
            found = Some(read);
        }
        if let Some(read) = found {
            settings.apply(&read);
        }
    }
    let globals = [
        outside.xdg.as_ref().map(|x| x.join("config")),
        outside.home.as_ref().map(|h| h.join(".gitconfig")),
    ];
    for path in globals.iter().flatten() {
        if let Some(read) = config(path)? {
            settings.apply(&read);
        }
    }
    let local = config(&common.join("config"))?.unwrap_or_default();
    settings.apply(&local);
    if local.worktree_config == Some(true) {
        if let Some(read) = config(&git.join("config.worktree"))? {
            settings.apply(&read);
        }
    }
    Some(settings)
}

/// Whether an error on `path` means there is nothing there.
fn absent(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// The settings in the git config at `path`: `Some(None)` when there is none, `None` when it is
/// in doubt (unreadable, over its bound, or holding what [`parse_config`] does not read).
fn config(path: &Path) -> Option<Option<Settings>> {
    match crate::localfs::metadata(path) {
        Err(e) if absent(&e) => return Some(None),
        Err(_) => return None,
        Ok(_) => {}
    }
    let bytes = read_capped(path, MAX_CONFIG)?;
    parse_config(std::str::from_utf8(&bytes).ok()?).map(Some)
}

/// The settings read here in a git config's text (`config.c`, `git_parse_source`). `None` for
/// what this module does not follow or reads otherwise than git: an include, a continued line,
/// `core.attributesFile`, `attr.tree`, a value or line git rejects.
fn parse_config(text: &str) -> Option<Settings> {
    let mut settings = Settings::default();
    let mut section = String::new();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let mut rest = line.trim_start();
        if rest.ends_with('\\') {
            return None;
        }
        if let Some(header) = rest.strip_prefix('[') {
            let (name, after) = header.split_once(']')?;
            // `[section "sub"]` and `[section.sub]` hold no setting read here.
            section = name.trim().to_ascii_lowercase();
            if section == "include" || section.starts_with("includeif") {
                return None;
            }
            rest = after.trim_start();
        }
        if rest.is_empty() || rest.starts_with(['#', ';']) {
            continue;
        }
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(rest.len());
        let (key, after) = rest.split_at(end);
        if !key.starts_with(|c: char| c.is_ascii_alphabetic()) {
            return None;
        }
        let after = after.trim_start_matches([' ', '\t']);
        let value = match after.strip_prefix('=') {
            Some(raw) => Some(config_value(raw)?),
            None if after.is_empty() => None,
            None => return None,
        };
        let value = value.as_deref();
        match (section.as_str(), key.to_ascii_lowercase().as_str()) {
            ("core", "autocrlf") => settings.autocrlf = Some(autocrlf(value)?),
            ("core", "ignorecase") => settings.ignorecase = Some(parse_bool(value)?),
            ("extensions", "worktreeconfig") => settings.worktree_config = Some(parse_bool(value)?),
            ("core", "attributesfile") | ("attr", "tree") => return None,
            _ => {}
        }
    }
    Some(settings)
}

/// A config value as git reads it (`config.c`, `parse_value`): the blanks around it dropped,
/// `"` quoting, `\` escapes, a `#` or `;` outside quotes starting a comment. `None` for an
/// unknown escape or an open quote, which git rejects.
fn config_value(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut quoted = false;
    let mut kept = 0;
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if !quoted && c.is_ascii_whitespace() {
            if !out.is_empty() {
                out.push(c);
            }
            continue;
        }
        if !quoted && (c == '#' || c == ';') {
            break;
        }
        match c {
            '\\' => out.push(match chars.next()? {
                't' => '\t',
                'b' => '\u{8}',
                'n' => '\n',
                c @ ('\\' | '"') => c,
                _ => return None,
            }),
            '"' => quoted = !quoted,
            c => out.push(c),
        }
        kept = out.len();
    }
    if quoted {
        return None;
    }
    out.truncate(kept);
    Some(out)
}

/// A git boolean (`git_parse_maybe_bool`): a key with no value is true. `None` for one git
/// rejects, or an integer spelled otherwise than in decimal.
fn parse_bool(value: Option<&str>) -> Option<bool> {
    let Some(value) = value else {
        return Some(true);
    };
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" | "" => Some(false),
        number => number.parse::<i64>().ok().map(|n| n != 0),
    }
}

/// `core.autocrlf`: `input`, or a boolean.
fn autocrlf(value: Option<&str>) -> Option<AutoCrlf> {
    if value.is_some_and(|v| v.eq_ignore_ascii_case("input")) {
        return Some(AutoCrlf::Input);
    }
    Some(match parse_bool(value)? {
        true => AutoCrlf::True,
        false => AutoCrlf::False,
    })
}

// ---- attributes --------------------------------------------------------------------------

/// An attribute read here; the others are passed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attr {
    Text,
    Crlf,
    Eol,
    Filter,
    Ident,
    Encoding,
    /// The built-in macro `binary`: `-diff -merge -text`.
    Binary,
}

const ATTRS: usize = 7;

impl Attr {
    fn named(name: &str) -> Option<Attr> {
        Some(match name {
            "text" => Attr::Text,
            "crlf" => Attr::Crlf,
            "eol" => Attr::Eol,
            "filter" => Attr::Filter,
            "ident" => Attr::Ident,
            "working-tree-encoding" => Attr::Encoding,
            "binary" => Attr::Binary,
            _ => return None,
        })
    }
}

/// What a line says of an attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// `attr`
    Set,
    /// `-attr`
    Unset,
    /// `!attr`, and an attribute no line names.
    Unspecified,
    /// `attr=value`
    Value(String),
}

/// One line of an attribute file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AttrRule {
    /// The folder of the `.gitattributes` it is in, repository-relative (empty at the root and
    /// for the files outside the work tree).
    base: Vec<u8>,
    pattern: Vec<u8>,
    /// Holds a `/`: matched against the path below `base`, not the name.
    anchored: bool,
    /// The attributes read here, in the line's order.
    states: Vec<(Attr, State)>,
}

impl AttrRule {
    fn matches(&self, path: &[u8]) -> bool {
        let below = match self.base.is_empty() {
            true => path,
            false => match path
                .strip_prefix(self.base.as_slice())
                .and_then(|p| p.strip_prefix(b"/"))
            {
                Some(below) => below,
                None => return false,
            },
        };
        let name = match self.anchored {
            true => below,
            false => below.rsplit(|b| *b == b'/').next().unwrap_or(below),
        };
        glob(&self.pattern, name, true)
    }
}

/// The rules of the attribute file at `path`, for paths below `base`: none when there is no
/// file, `None` when it is in doubt (a foreign share among them). `inside`: a work tree's
/// `.gitattributes`, which git does not read through a link.
fn attributes(path: &Path, base: &[u8], inside: bool) -> Option<Vec<AttrRule>> {
    let meta = match inside {
        true => crate::localfs::symlink_metadata(path),
        false => crate::localfs::metadata(path),
    };
    match meta {
        Err(e) if absent(&e) => return Some(Vec::new()),
        Ok(meta) if meta.is_file() => {}
        _ => return None,
    }
    parse_attributes(&read_capped(path, MAX_ATTRIBUTES)?, base)
}

/// The rules in an attribute file's bytes, `None` when one of its lines is in doubt.
fn parse_attributes(bytes: &[u8], base: &[u8]) -> Option<Vec<AttrRule>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rules = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES || line.len() >= MAX_LINE {
            return None;
        }
        rules.extend(attribute_line(line, base)?);
    }
    Some(rules)
}

/// The rule on one line of an attribute file (`attr.c`, `parse_attr_line`). `Some(None)` for a
/// line git passes over: blank, a comment, an attribute name git rejects, a negated pattern, a
/// pattern only a folder matches. `None` for one not read here: a quoted, escaped or overlong
/// pattern, a character class, a `**` within a name, a macro, a reserved attribute name.
fn attribute_line(line: &str, base: &[u8]) -> Option<Option<AttrRule>> {
    let line = line.trim_start_matches(BLANK);
    if line.is_empty() || line.starts_with('#') {
        return Some(None);
    }
    if line.starts_with('"') {
        return None;
    }
    let (pattern, states) = line.split_once(BLANK).unwrap_or((line, ""));
    if pattern.starts_with("[attr]") {
        return None;
    }
    let mut read = Vec::new();
    for token in states.split(BLANK).filter(|t| !t.is_empty()) {
        let (head, value) = match token.split_once('=') {
            Some((head, value)) => (head, Some(value)),
            None => (token, None),
        };
        let (name, state) = if let Some(name) = head.strip_prefix('-') {
            (name, State::Unset)
        } else if let Some(name) = head.strip_prefix('!') {
            (name, State::Unspecified)
        } else {
            (
                head,
                value.map_or(State::Set, |v| State::Value(v.to_string())),
            )
        };
        if name.starts_with("builtin_") {
            return None;
        }
        if !valid_name(name) {
            return Some(None);
        }
        read.extend(Attr::named(name).map(|attr| (attr, state)));
    }
    if pattern.starts_with('!') || pattern.ends_with('/') {
        return Some(None);
    }
    if pattern.len() > MAX_PATTERN
        || pattern.contains('\\')
        || pattern.contains("[:")
        || !lone_double_stars(pattern)
    {
        return None;
    }
    Some(Some(AttrRule {
        base: base.to_vec(),
        pattern: pattern.trim_start_matches('/').as_bytes().to_vec(),
        anchored: pattern.contains('/'),
        states: read,
    }))
}

/// A name git accepts for an attribute (`attr_name_valid`).
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Every `**` of `pattern` stands between slashes or the pattern's ends, the one place where
/// git's wildmatch and this module's glob both let it cross folders.
fn lone_double_stars(pattern: &str) -> bool {
    let p = pattern.as_bytes();
    p.windows(2).enumerate().all(|(i, pair)| {
        pair != b"**" || ((i == 0 || p[i - 1] == b'/') && p.get(i + 2).is_none_or(|b| *b == b'/'))
    })
}

/// The state each attribute read here takes for `path` from `rules`, highest first, as git
/// settles it (`attr.c`, `fill`): the first state found for an attribute stands, a line's later
/// attributes before its earlier ones, and `binary` unsets `text` unless that is settled.
fn settle<'a>(rules: impl Iterator<Item = &'a AttrRule>, path: &[u8]) -> [State; ATTRS] {
    let mut got: [Option<State>; ATTRS] = Default::default();
    for rule in rules.filter(|rule| rule.matches(path)) {
        for (attr, state) in rule.states.iter().rev() {
            if got[*attr as usize].is_some() {
                continue;
            }
            got[*attr as usize] = Some(state.clone());
            if *attr == Attr::Binary && *state == State::Set {
                got[Attr::Text as usize].get_or_insert(State::Unset);
            }
        }
    }
    got.map(|state| state.unwrap_or(State::Unspecified))
}

/// The conversion git gives a path with these attribute states and `core.autocrlf`
/// (`convert.c`, `convert_attrs`).
fn conversion(states: &[State; ATTRS], autocrlf: AutoCrlf) -> Conversion {
    let state = |attr: Attr| &states[attr as usize];
    let encoded = !matches!(state(Attr::Encoding), State::Unspecified)
        && *state(Attr::Encoding) != State::Value(String::new());
    if matches!(state(Attr::Filter), State::Value(_))
        || *state(Attr::Ident) == State::Set
        || encoded
    {
        return Conversion::Unfollowed;
    }
    let action = |state: &State| match state {
        State::Set => Some(Conversion::Text),
        State::Unset => Some(Conversion::AsIs),
        State::Value(v) if v == "input" => Some(Conversion::Text),
        State::Value(v) if v == "auto" => Some(Conversion::Auto),
        _ => None,
    };
    let mut action = action(state(Attr::Text)).or_else(|| action(state(Attr::Crlf)));
    let eol = matches!(state(Attr::Eol), State::Value(v) if v == "lf" || v == "crlf");
    if eol && !matches!(action, Some(Conversion::AsIs | Conversion::Auto)) {
        action = Some(Conversion::Text);
    }
    action.unwrap_or(match autocrlf {
        AutoCrlf::False => Conversion::AsIs,
        AutoCrlf::True | AutoCrlf::Input => Conversion::Auto,
    })
}

// ---- one work tree -----------------------------------------------------------------------

/// The line-ending conversion git applies to each file of one work tree.
pub(super) struct LineEndings {
    root: PathBuf,
    autocrlf: AutoCrlf,
    /// The system and global attribute rules, lowest first.
    outer: Vec<AttrRule>,
    /// `info/attributes`, above every other file.
    info: Vec<AttrRule>,
    /// Each folder's `.gitattributes` rules, read as paths below it come; `None` when in doubt.
    folders: HashMap<Vec<u8>, Option<Vec<AttrRule>>>,
    /// Something not followed here: every file is compared byte for byte.
    unfollowed: bool,
}

impl LineEndings {
    /// What the configs and attribute files say for the work tree at `root`, whose git
    /// directory is `git` and common one `common`.
    pub(super) fn read(root: &Path, git: &Path, common: &Path, outside: &Outside) -> LineEndings {
        let read = || {
            let settings = settings(git, common, outside)?;
            // The glob here folds case where the filesystem does (git's default there).
            if settings.ignorecase.is_some_and(|fold| fold != FOLDS_CASE) {
                return None;
            }
            let mut system = Vec::new();
            for path in &outside.system_attributes {
                match crate::localfs::metadata(path) {
                    Err(e) if absent(&e) => {}
                    Err(_) => return None,
                    Ok(_) => system.push(path),
                }
            }
            let mut outer = match system.as_slice() {
                [] => Vec::new(),
                [one] => attributes(one, b"", false)?,
                _ => return None,
            };
            if let Some(xdg) = &outside.xdg {
                outer.extend(attributes(&xdg.join("attributes"), b"", false)?);
            }
            let info = attributes(&common.join("info").join("attributes"), b"", false)?;
            let autocrlf = settings.autocrlf.unwrap_or(AutoCrlf::False);
            Some((autocrlf, outer, info))
        };
        let (autocrlf, outer, info, unfollowed) = match read() {
            Some((autocrlf, outer, info)) => (autocrlf, outer, info, false),
            None => (AutoCrlf::False, Vec::new(), Vec::new(), true),
        };
        LineEndings {
            root: root.to_path_buf(),
            autocrlf,
            outer,
            info,
            folders: HashMap::new(),
            unfollowed,
        }
    }

    /// Whether `text`, the bytes of the work-tree file at the index path `path`, which differ
    /// from `blob`, are `blob` once git converted them.
    pub(super) fn reads_as(&mut self, path: &[u8], text: &[u8], blob: &[u8]) -> bool {
        // Nothing to convert; or a Git LFS pointer, which stands for other content.
        if !text.contains(&b'\r') || blob.starts_with(LFS_POINTER) {
            return false;
        }
        match self.of(path) {
            Conversion::Text => without_crlf_is(text, blob),
            Conversion::Auto => !judged_binary(text) && without_crlf_is(text, blob),
            Conversion::AsIs | Conversion::Unfollowed => false,
        }
    }

    /// The conversion git applies to the file at the index path `path`.
    pub(super) fn of(&mut self, path: &[u8]) -> Conversion {
        if self.unfollowed {
            return Conversion::Unfollowed;
        }
        let slashes = path.iter().enumerate().filter(|(_, b)| **b == b'/');
        let folders: Vec<&[u8]> = std::iter::once(&path[..0])
            .chain(slashes.map(|(i, _)| &path[..i]))
            .collect();
        for folder in &folders {
            if !self.folders.contains_key(*folder) {
                let rules = self.folder_rules(folder);
                self.folders.insert(folder.to_vec(), rules);
            }
        }
        let mut chain: Vec<&AttrRule> = self.outer.iter().collect();
        for folder in &folders {
            match self.folders.get(*folder) {
                Some(Some(rules)) => chain.extend(rules),
                _ => return Conversion::Unfollowed,
            }
        }
        chain.extend(&self.info);
        conversion(&settle(chain.into_iter().rev(), path), self.autocrlf)
    }

    /// The rules of the `.gitattributes` in `folder`, `None` when in doubt.
    fn folder_rules(&self, folder: &[u8]) -> Option<Vec<AttrRule>> {
        let dir = match folder.is_empty() {
            true => self.root.clone(),
            false => self.root.join(super::rel_path(folder)?),
        };
        attributes(&dir.join(".gitattributes"), folder, true)
    }
}

/// Git's guess that a file is binary (`convert.c`, `gather_stats` and `convert_is_binary`): a
/// lone CR (one at the end too), a NUL, or more than one control byte per 128 printable ones,
/// a final `^Z` not counted.
fn judged_binary(data: &[u8]) -> bool {
    let (mut printable, mut control) = (0usize, 0usize);
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\r' if data.get(i + 1) == Some(&b'\n') => i += 1,
            b'\r' | 0 => return true,
            b'\n' => {}
            b'\x08' | b'\t' | b'\x1b' | b'\x0c' => printable += 1,
            c if c < 32 || c == 127 => control += 1,
            _ => printable += 1,
        }
        i += 1;
    }
    if data.last() == Some(&0x1a) {
        control -= 1;
    }
    (printable >> 7) < control
}

/// Whether `text` with every CR that comes before an LF taken out is `want`.
fn without_crlf_is(text: &[u8], want: &[u8]) -> bool {
    let mut want = want.iter();
    let mut bytes = text.iter().peekable();
    while let Some(&c) = bytes.next() {
        if c == b'\r' && bytes.peek() == Some(&&b'\n') {
            continue;
        }
        if want.next() != Some(&c) {
            return false;
        }
    }
    want.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str, base: &str) -> Vec<AttrRule> {
        parse_attributes(text.as_bytes(), base.as_bytes()).expect("read")
    }

    /// The conversion `files` (lowest first, each with the folder it is in) give `path`.
    fn conversion_of(files: &[(&str, &str)], path: &str, autocrlf: AutoCrlf) -> Conversion {
        let all: Vec<AttrRule> = files.iter().flat_map(|(base, t)| rules(t, base)).collect();
        conversion(&settle(all.iter().rev(), path.as_bytes()), autocrlf)
    }

    #[test]
    fn the_attributes_give_the_conversion_git_gives() {
        use AutoCrlf::{False, Input, True};
        use Conversion::{AsIs, Auto, Text, Unfollowed};
        let rows: &[(&str, AutoCrlf, Conversion)] = &[
            ("", False, AsIs),
            ("", True, Auto),
            ("", Input, Auto),
            ("*.txt text", False, Text),
            ("*.txt text=input", False, Text),
            ("*.txt text=auto", False, Auto),
            ("*.txt text=auto eol=crlf", False, Auto),
            ("*.txt eol=crlf", False, Text),
            ("*.txt eol=lf", True, Text),
            ("*.txt eol=other", False, AsIs),
            ("*.txt -text", True, AsIs),
            ("*.txt -text eol=crlf", True, AsIs),
            ("*.txt binary", True, AsIs),
            ("*.txt binary text", True, Text),
            ("*.txt text binary", True, AsIs),
            ("*.txt text\n*.txt binary", True, AsIs),
            ("*.txt binary\n*.txt text", True, Text),
            ("*.txt text\n*.txt !text", True, Auto),
            ("*.txt text=other", False, AsIs),
            ("*.txt crlf", False, Text),
            ("*.txt -crlf", True, AsIs),
            ("*.txt crlf=input", False, Text),
            ("*.txt text -crlf", False, Text),
            ("*.txt -text=auto", True, AsIs),
            ("*.txt filter=lfs", True, Unfollowed),
            ("*.txt filter", True, Auto),
            ("*.txt -filter", True, Auto),
            ("*.txt ident", True, Unfollowed),
            ("*.txt -ident", True, Auto),
            ("*.txt working-tree-encoding=UTF-16", True, Unfollowed),
            ("*.txt working-tree-encoding", True, Unfollowed),
            ("*.txt working-tree-encoding=", True, Auto),
            ("*.md text", False, AsIs),
            ("a.txt text", False, Text),
            ("/a.txt text", False, Text),
            ("sub/a.txt text", False, AsIs),
            ("**/a.txt text", False, Text),
            ("* text\n*.txt -text", False, AsIs),
            ("*.txt -text\n* text", False, Text),
            // A line with a name git rejects is passed over, all of it.
            ("*.txt text b@d", False, AsIs),
            ("!*.txt text", False, AsIs),
            ("a.txt/ text", False, AsIs),
        ];
        for (file, autocrlf, want) in rows {
            assert_eq!(
                conversion_of(&[("", file)], "a.txt", *autocrlf),
                *want,
                "{file:?} {autocrlf:?}"
            );
        }
    }

    #[test]
    fn a_deeper_file_and_a_later_line_win() {
        use Conversion::{AsIs, Text};
        let files = [("", "*.txt -text"), ("sub", "*.txt text")];
        assert_eq!(conversion_of(&files, "sub/a.txt", AutoCrlf::False), Text);
        assert_eq!(conversion_of(&files, "a.txt", AutoCrlf::False), AsIs);
        assert_eq!(conversion_of(&files, "subx/a.txt", AutoCrlf::False), AsIs);
        // A pattern with a slash is read below its own folder.
        let files = [("sub", "deep/*.txt text")];
        assert_eq!(
            conversion_of(&files, "sub/deep/a.txt", AutoCrlf::False),
            Text
        );
        assert_eq!(conversion_of(&files, "deep/a.txt", AutoCrlf::False), AsIs);
        assert_eq!(
            conversion_of(&files, "sub/x/deep/a.txt", AutoCrlf::False),
            AsIs
        );
    }

    #[test]
    fn what_git_reads_otherwise_is_not_followed() {
        for line in [
            "[attr]crlfy text",
            "\"a b.txt\" text",
            "a\\ b.txt text",
            "[[:alpha:]].txt text",
            "a**.txt text",
            "***/a.txt text",
            "*.txt builtin_objectmode",
        ] {
            assert_eq!(parse_attributes(line.as_bytes(), b""), None, "{line}");
        }
        let long = format!("{} text", "a".repeat(MAX_LINE));
        assert_eq!(parse_attributes(long.as_bytes(), b""), None);
        let many = "*.x text\n".repeat(MAX_LINES + 1);
        assert_eq!(parse_attributes(many.as_bytes(), b""), None);
        assert_eq!(parse_attributes(b"\xff text", b""), None);
        // Blank lines, comments, a BOM and CRLF endings are read.
        let read = rules("\u{feff}# c\r\n\r\n  *.txt\ttext  \r\n", "");
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].states, vec![(Attr::Text, State::Set)]);
    }

    #[test]
    fn configs_are_read_by_section_as_git_reads_them() {
        let autocrlf = |text: &str| parse_config(text).map(|s| s.autocrlf);
        assert_eq!(
            autocrlf("[core]\n\tautocrlf = true\n"),
            Some(Some(AutoCrlf::True))
        );
        assert_eq!(
            autocrlf("[Core]\nAutoCRLF=Input"),
            Some(Some(AutoCrlf::Input))
        );
        assert_eq!(
            autocrlf("[core] autocrlf = false # c"),
            Some(Some(AutoCrlf::False))
        );
        assert_eq!(autocrlf("[core]\nautocrlf"), Some(Some(AutoCrlf::True)));
        assert_eq!(autocrlf("[core]\nautocrlf ="), Some(Some(AutoCrlf::False)));
        assert_eq!(
            autocrlf("[core]\nautocrlf = \"true\""),
            Some(Some(AutoCrlf::True))
        );
        assert_eq!(autocrlf("[core]\nautocrlf = 1"), Some(Some(AutoCrlf::True)));
        assert_eq!(
            autocrlf("[core]\nautocrlf = true\n[core]\nautocrlf = false"),
            Some(Some(AutoCrlf::False))
        );
        // Another section's key, a subsection's, a comment.
        assert_eq!(autocrlf("[x]\nautocrlf = true"), Some(None));
        assert_eq!(autocrlf("[core \"x\"]\nautocrlf = true"), Some(None));
        assert_eq!(autocrlf("[core.x]\nautocrlf = true"), Some(None));
        assert_eq!(
            autocrlf("[core]\n# autocrlf = true\n; autocrlf"),
            Some(None)
        );
        // What git rejects or reads through another file.
        for text in [
            "[core]\nautocrlf = maybe",
            "[core]\nautocrlf # c",
            "[core]\nautocrlf = \"true",
            "[core]\nautocrlf = \\q",
            "[core]\nautocrlf = \\\ntrue",
            "[core\nautocrlf = true",
            "[core]\n1autocrlf = true",
            "[include]\npath = x",
            "[includeIf \"gitdir:/x/\"]\npath = x",
            "[core]\nattributesFile = ~/a",
            "[attr]\ntree = HEAD",
        ] {
            assert_eq!(parse_config(text), None, "{text:?}");
        }
        let settings = parse_config("[core]\nignorecase\n[extensions]\nworktreeConfig = yes");
        assert_eq!(
            settings,
            Some(Settings {
                autocrlf: None,
                ignorecase: Some(true),
                worktree_config: Some(true),
            })
        );
    }

    #[test]
    fn git_judges_binary_as_convert_c_does() {
        assert!(!judged_binary(b""));
        assert!(!judged_binary(b"one\r\ntwo\r\n"));
        assert!(!judged_binary(b"tab\tand\x1b[0m escape\x0c\x08"));
        assert!(judged_binary(b"one\0\r\n"));
        assert!(judged_binary(b"one\rtwo\r\n"));
        assert!(judged_binary(b"one\r\ntwo\r"));
        let text = |control: usize| [&b"a".repeat(128)[..], &b"\x01".repeat(control)].concat();
        assert!(!judged_binary(&text(1)));
        assert!(judged_binary(&text(2)));
        // A final ^Z (a DOS end of file) is not counted.
        assert!(!judged_binary(&[&text(1)[..], b"\x1a"].concat()));
        assert!(judged_binary(&[&text(1)[..], b"\x1a\n"].concat()));
    }

    #[test]
    fn a_cr_goes_only_before_an_lf() {
        assert!(without_crlf_is(b"one\r\ntwo\r\n", b"one\ntwo\n"));
        assert!(without_crlf_is(b"one\r\ntwo", b"one\ntwo"));
        assert!(without_crlf_is(b"a\rb\r\n", b"a\rb\n"));
        assert!(!without_crlf_is(b"a\rb\r\n", b"ab\n"));
        assert!(!without_crlf_is(b"one\r\ntwo\r\n", b"one\ntwo\nx"));
        assert!(!without_crlf_is(b"one\r\ntwo\r\nx", b"one\ntwo\n"));
        assert!(without_crlf_is(b"\r\r\n", b"\r\n"));
    }

    /// The system config of the Git for Windows that runs the tests is found: its installer
    /// always writes `<install>\etc\gitconfig` (on CI's runner, with `core.autocrlf` true).
    #[cfg(windows)]
    #[test]
    fn the_system_config_of_git_for_windows_is_found() {
        if std::env::var_os("GIT_CONFIG_NOSYSTEM").is_some() {
            return;
        }
        let outside = Outside::of_process();
        let configs: Vec<&PathBuf> = outside.system.iter().flatten().collect();
        let found = |p: &&PathBuf| p.ends_with("etc/gitconfig") && p.is_file();
        assert!(configs.iter().any(found), "{configs:?}");
    }

    #[test]
    fn a_git_for_windows_install_is_found_from_its_git_exe() {
        let at = |p: &str| install_of(Path::new(p));
        let git = Some(PathBuf::from("/pf/Git"));
        assert_eq!(at("/pf/Git/cmd"), git);
        assert_eq!(at("/pf/Git/bin"), git);
        assert_eq!(at("/pf/Git/mingw64/bin"), git);
        assert_eq!(at("/pf/Git/clangarm64/bin"), git);
        assert_eq!(at("/pf/Git/usr/local"), None);
    }
}

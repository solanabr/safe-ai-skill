//! What an unpack on a command line restores, read without running a tool: the symbolic link
//! entries of the archive it is given, each as the name it is unpacked under and the target it
//! points to, after the unpacker's renames and stripped folders; and which command's output reaches
//! an unpack through a pipe.
//!
//! Archives: a plain or gzip tar (ustar names with their prefix, GNU long names, pax `path` and
//! `linkpath`), and a zip, read from its central directory (a link is an entry made on Unix whose
//! mode says so; its target is its content, stored or deflated). Another compression (xz, bzip2,
//! zstd, lz4, compress) is not decoded: it reads as holding no link, a documented limit (issue
//! #100). A decoder for one goes into [`unpacked`].
//!
//! Renames: bsdtar's `-s /old/new/flags` and GNU tar's `--transform` (`--xform`), whose old part is
//! a basic regular expression. The hook reads literals, `.`, bracket expressions, `*` and the `^`
//! and `$` anchors; a rename with a group, an interval, a back reference or a flag it does not
//! know is not read, and the unpack's places are then left unread ([`Unpack::of_tar`] gives
//! `None`). The rename applies to an entry's name and, unless its flags say otherwise, to a link's
//! target; then `--strip-components` drops leading folders from the name, as both tars do.

use std::path::Path;

use crate::context::shell::{self, Parsed, SimpleCommand, Step};

/// The most bytes of a local archive the hook reads for its links, as stored and once gzip is
/// undone, and the most entries.
pub(crate) const MAX_ARCHIVE_BYTES: usize = 32 << 20;
pub(crate) const MAX_ENTRIES: usize = 4096;

/// The longest link target read from a zip entry.
const MAX_ZIP_TARGET: usize = 4096;

/// Where an archive in a compression the hook does not decode starts (xz, bzip2, zstd, lz4,
/// compress): what it holds is not read (issue #100).
const UNDECODED: [&[u8]; 5] = [
    b"\xfd7zXZ\0",
    b"BZh",
    b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18",
    b"\x1f\x9d",
];

/// A symbolic link entry of an archive: the name it is unpacked under, and the target it points to.
pub(crate) type LinkEntry = (String, String);

/// What the hook reads of the links a local archive holds ([`link_entries`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Entries {
    /// Its symbolic link entries.
    Links(Vec<LinkEntry>),
    /// It is there and the hook cannot read it: malformed, past a cap, or on a share elsewhere
    /// than this machine.
    Unread,
    /// No such file is there yet: the line may make or download it before it unpacks it.
    Absent,
}

/// The symbolic link entries of the local archive `archive` ([`link_entries_in`]).
pub(crate) fn link_entries(archive: &Path) -> Entries {
    if crate::localfs::is_foreign(archive) {
        return Entries::Unread;
    }
    if !crate::localfs::is_file(archive) {
        return Entries::Absent;
    }
    archive_bytes(archive)
        .and_then(link_entries_in)
        .map_or(Entries::Unread, Entries::Links)
}

/// The bytes of the file `archive`; `None` past [`MAX_ARCHIVE_BYTES`], or when it cannot be read.
fn archive_bytes(archive: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut raw = Vec::new();
    let file = std::fs::File::open(archive).ok()?;
    file.take(MAX_ARCHIVE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    (raw.len() <= MAX_ARCHIVE_BYTES).then_some(raw)
}

/// The bytes of an archive, once what the hook decodes is undone ([`unpacked`]).
enum Unpacked {
    Tar(Vec<u8>),
    Zip(Vec<u8>),
    /// A compression the hook does not decode (issue #100).
    Undecoded,
}

/// What the archive bytes `raw` hold: a gzip member is inflated; a zip is read as one; another
/// compression is [`Unpacked::Undecoded`]. A decoder for one of those belongs here.
fn unpacked(raw: Vec<u8>) -> Option<Unpacked> {
    if raw.starts_with(b"PK\x03\x04") || raw.starts_with(b"PK\x05\x06") {
        return Some(Unpacked::Zip(raw));
    }
    if UNDECODED.iter().any(|magic| raw.starts_with(magic)) {
        return Some(Unpacked::Undecoded);
    }
    if raw.starts_with(&[0x1f, 0x8b]) {
        let body = gzip_body(&raw)?;
        let data =
            miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_ARCHIVE_BYTES).ok()?;
        return Some(Unpacked::Tar(data));
    }
    Some(Unpacked::Tar(raw))
}

/// The symbolic link entries of the archive bytes `raw`: a tar's ([`tar_links_in`]) or a zip's
/// ([`zip_links_in`]); none in a compression the hook does not decode. `None` for bytes that are
/// neither, or malformed, or past [`MAX_ENTRIES`].
pub(crate) fn link_entries_in(raw: Vec<u8>) -> Option<Vec<LinkEntry>> {
    match unpacked(raw)? {
        Unpacked::Tar(data) => tar_links_in(&data),
        Unpacked::Zip(data) => zip_links_in(&data),
        Unpacked::Undecoded => Some(Vec::new()),
    }
}

/// The deflate stream of the gzip member `raw` (RFC 1952): past its header and optional fields.
fn gzip_body(raw: &[u8]) -> Option<&[u8]> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    if raw.get(2) != Some(&8) {
        return None;
    }
    let flags = *raw.get(3)?;
    let mut at = 10;
    if flags & FEXTRA != 0 {
        let len = u16::from_le_bytes([*raw.get(at)?, *raw.get(at + 1)?]);
        at = at.checked_add(2 + usize::from(len))?;
    }
    for field in [FNAME, FCOMMENT] {
        if flags & field != 0 {
            let end = raw.get(at..)?.iter().position(|b| *b == 0)?;
            at = at.checked_add(end + 1)?;
        }
    }
    if flags & FHCRC != 0 {
        at = at.checked_add(2)?;
    }
    raw.get(at..)
}

/// An entry's name as an unpacker puts it below where it unpacks: no leading `./` or `/`, no
/// trailing `/`.
fn entry_name(name: &str) -> String {
    let mut name = name;
    loop {
        let trimmed = name.trim_start_matches('/');
        let trimmed = trimmed.strip_prefix("./").unwrap_or(trimmed);
        if trimmed == name {
            break;
        }
        name = trimmed;
    }
    name.trim_end_matches('/').to_string()
}

/// The symbolic link entries of the tar `data`: ustar names with their prefix, GNU long names and
/// link names, and pax `path` and `linkpath` records. `None` when a header is malformed or past
/// [`MAX_ENTRIES`].
fn tar_links_in(data: &[u8]) -> Option<Vec<LinkEntry>> {
    const BLOCK: usize = 512;
    let text = |field: &[u8]| -> String {
        let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
        String::from_utf8_lossy(&field[..end]).into_owned()
    };
    let mut out = Vec::new();
    let mut at: usize = 0;
    // The name and link name a GNU or pax header gives the entry after it.
    let (mut long_name, mut long_link): (Option<String>, Option<String>) = (None, None);
    for _ in 0..MAX_ENTRIES {
        let header = data.get(at..at.checked_add(BLOCK)?)?;
        if header.iter().all(|b| *b == 0) {
            return Some(out);
        }
        let sum: u32 = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u32::from(*b)
                }
            })
            .sum();
        let stored = u32::from_str_radix(text(&header[148..156]).trim(), 8).ok()?;
        let size = u64::from_str_radix(text(&header[124..136]).trim(), 8).ok()?;
        if sum != stored {
            return None;
        }
        let size = usize::try_from(size).ok()?;
        let body = at.checked_add(BLOCK)?;
        let content = data.get(body..body.checked_add(size)?)?;
        match header[156] {
            b'L' => long_name = Some(text(content)),
            b'K' => long_link = Some(text(content)),
            b'x' => {
                for record in String::from_utf8_lossy(content).lines() {
                    let field = record.split_once(' ').map_or(record, |(_, rest)| rest);
                    match field.split_once('=') {
                        Some(("path", value)) => long_name = Some(value.to_string()),
                        Some(("linkpath", value)) => long_link = Some(value.to_string()),
                        _ => {}
                    }
                }
            }
            // pax records for all that follows: none of them names a link.
            b'g' => {}
            kind => {
                let name = long_name.take().unwrap_or_else(|| {
                    let prefix = text(&header[345..500]);
                    let name = text(&header[0..100]);
                    match prefix.is_empty() || header[257..262] != *b"ustar" {
                        true => name,
                        false => format!("{prefix}/{name}"),
                    }
                });
                let to = long_link.take().unwrap_or_else(|| text(&header[157..257]));
                if kind == b'2' {
                    out.push((entry_name(&name), to));
                }
            }
        }
        let blocks = size.div_ceil(BLOCK);
        at = body.checked_add(blocks.checked_mul(BLOCK)?)?;
    }
    None
}

/// The symbolic link entries of the zip `data`, from its central directory: an entry made on Unix
/// (the high byte of "version made by" is 3) whose mode, the high half of its external attributes,
/// is a link's; its target is its content, stored or deflated. `None` when the directory is
/// malformed, is a zip64 one, holds more than [`MAX_ENTRIES`] entries, or a link's content is
/// compressed some other way.
fn zip_links_in(data: &[u8]) -> Option<Vec<LinkEntry>> {
    const END: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const CENTRAL: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
    const LOCAL: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
    const LINK: u32 = 0o120_000;
    const TYPE: u32 = 0o170_000;
    let u16_at = |at: usize| -> Option<usize> {
        let b = data.get(at..at.checked_add(2)?)?;
        Some(usize::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let u32_at = |at: usize| -> Option<u32> {
        let b = data.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    // The end record is in the last 22 bytes and the comment after it, at most 65535.
    let earliest = data.len().saturating_sub(22 + 65_535);
    let end = (earliest..=data.len().saturating_sub(22))
        .rev()
        .find(|at| data.get(*at..at + 4) == Some(&END[..]))?;
    let count = u16_at(end + 10)?;
    let offset = usize::try_from(u32_at(end + 16)?).ok()?;
    if count == 0xffff || offset == 0xffff_ffff || count > MAX_ENTRIES {
        return None;
    }
    let mut out = Vec::new();
    let mut at = offset;
    for _ in 0..count {
        if data.get(at..at.checked_add(4)?)? != CENTRAL {
            return None;
        }
        let made_on = data.get(at + 5).copied()?;
        let method = u16_at(at + 10)?;
        let stored_size = usize::try_from(u32_at(at + 20)?).ok()?;
        let (name_len, extra_len, comment_len) =
            (u16_at(at + 28)?, u16_at(at + 30)?, u16_at(at + 32)?);
        let mode = u32_at(at + 38)? >> 16;
        let local = usize::try_from(u32_at(at + 42)?).ok()?;
        let name_at = at.checked_add(46)?;
        let name = data.get(name_at..name_at.checked_add(name_len)?)?;
        if made_on == 3 && mode & TYPE == LINK {
            if data.get(local..local.checked_add(4)?)? != LOCAL {
                return None;
            }
            let skip = 30usize
                .checked_add(u16_at(local + 26)?)?
                .checked_add(u16_at(local + 28)?)?;
            let body_at = local.checked_add(skip)?;
            let body = data.get(body_at..body_at.checked_add(stored_size)?)?;
            let target = match method {
                0 => body.to_vec(),
                8 => {
                    miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_ZIP_TARGET).ok()?
                }
                _ => return None,
            };
            out.push((
                entry_name(&String::from_utf8_lossy(name)),
                String::from_utf8_lossy(&target).into_owned(),
            ));
        }
        at = name_at
            .checked_add(name_len)?
            .checked_add(extra_len)?
            .checked_add(comment_len)?;
    }
    Some(out)
}

/// How an unpacker places what it unpacks: renames, leading folders it drops, and whether it
/// drops all folders (`unzip -j`).
#[derive(Debug, Clone, Default)]
pub(crate) struct Unpack {
    renames: Vec<Rename>,
    /// bsdtar applies the first rename that matches; GNU tar each in turn.
    first_only: bool,
    strip: usize,
    junk_paths: bool,
}

impl Unpack {
    /// A tar's unpacking options in `words` (its arguments): bsdtar's `-s`, GNU tar's
    /// `--transform`/`--xform` and `--strip-components`. `None` when a rename is one the hook does
    /// not read ([`Rename::parse`]).
    pub(crate) fn of_tar(words: &[&str]) -> Option<Unpack> {
        let mut unpack = Unpack::default();
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            if *word == "--" {
                break;
            }
            if *word == "-s" {
                unpack.renames.push(Rename::parse(rest.next()?, false)?);
                unpack.first_only = true;
                continue;
            }
            let Some(long) = word.strip_prefix("--") else {
                continue;
            };
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let mut value = || attached.or_else(|| rest.next().copied());
            if name.len() >= 3 && ("transform".starts_with(name) || "xform".starts_with(name)) {
                let mut expression = value()?;
                while !expression.is_empty() {
                    let (rename, after) = Rename::parse_gnu(expression)?;
                    unpack.renames.push(rename);
                    expression = after;
                }
            } else if name.len() >= 5 && "strip-components".starts_with(name) {
                unpack.strip = value()?.parse().ok()?;
            }
        }
        Some(unpack)
    }

    /// unzip's placing options in `words`: `-j` drops all folders.
    pub(crate) fn of_unzip(words: &[&str]) -> Unpack {
        let junk_paths = words.iter().take_while(|w| **w != "-x").any(|w| {
            w.strip_prefix('-')
                .is_some_and(|flags| !flags.starts_with('-') && flags.contains('j'))
        });
        Unpack {
            junk_paths,
            ..Unpack::default()
        }
    }

    /// Where the link entry `name` lands below where it unpacks, and what it then points to; `None`
    /// when it is dropped (fewer folders than are stripped, or a name an unpacker refuses).
    pub(crate) fn place(&self, name: &str, target: &str) -> Option<LinkEntry> {
        let name = self.renamed(name, false);
        let target = self.renamed(target, true);
        let name = entry_name(&name);
        let parts: Vec<&str> = name.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() <= self.strip || parts.contains(&"..") {
            return None;
        }
        let kept = match self.junk_paths {
            true => parts.last()?.to_string(),
            false => parts[self.strip..].join("/"),
        };
        Some((kept, target))
    }

    /// `text` after the renames that apply to it: to a name, or with `target` to a link's target.
    fn renamed(&self, text: &str, target: bool) -> String {
        let mut text = text.to_string();
        for rename in self.renames.iter().filter(|r| match target {
            true => r.targets,
            false => r.names,
        }) {
            match rename.apply(&text) {
                Some(changed) => {
                    text = changed;
                    if self.first_only {
                        break;
                    }
                }
                None => continue,
            }
        }
        text
    }
}

/// One rename an unpacker applies ([`Unpack`]).
#[derive(Debug, Clone)]
struct Rename {
    old: Bre,
    /// The replacement, as text and the places the match goes (`~` for bsdtar, `&` for GNU).
    new: Vec<Piece>,
    global: bool,
    names: bool,
    targets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Matched,
}

impl Rename {
    /// bsdtar's `-s /old/new/flags` (`gnu` false), whose first character is the delimiter.
    fn parse(expression: &str, gnu: bool) -> Option<Rename> {
        let (rename, rest) = Rename::parse_one(expression, gnu)?;
        rest.is_empty().then_some(rename)
    }

    /// One GNU `--transform` expression `s/old/new/flags` at the start of `expression`, and what
    /// follows it after a `;`.
    fn parse_gnu(expression: &str) -> Option<(Rename, &str)> {
        let (rename, rest) = Rename::parse_one(expression.strip_prefix('s')?, true)?;
        Some((rename, rest.strip_prefix(';').unwrap_or(rest)))
    }

    fn parse_one(expression: &str, gnu: bool) -> Option<(Rename, &str)> {
        let delimiter = expression.chars().next()?;
        let body = &expression[delimiter.len_utf8()..];
        let (old, rest) = until_delimiter(body, delimiter)?;
        let (new, rest) = until_delimiter(rest, delimiter)?;
        let flags_end = rest.find(';').filter(|_| gnu).unwrap_or(rest.len());
        let (flags, rest) = rest.split_at(flags_end);
        let mut rename = Rename {
            old: Bre::parse(&old)?,
            new: replacement(&new, if gnu { '&' } else { '~' })?,
            global: false,
            names: true,
            targets: true,
        };
        for flag in flags.chars() {
            match flag {
                'g' => rename.global = true,
                'r' => rename.names = true,
                'R' => rename.names = false,
                's' => rename.targets = true,
                'S' => rename.targets = false,
                'h' | 'H' | 'p' => {}
                'x' if gnu => {}
                _ => return None,
            }
        }
        Some((rename, rest))
    }

    /// `text` with the rename applied, or `None` when its old part does not match.
    fn apply(&self, text: &str) -> Option<String> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::new();
        let mut from = 0;
        let mut matched_any = false;
        while from <= chars.len() {
            let Some((start, end)) = self.old.find(&chars, from) else {
                break;
            };
            matched_any = true;
            out.extend(&chars[from..start]);
            let matched: String = chars[start..end].iter().collect();
            for piece in &self.new {
                match piece {
                    Piece::Text(text) => out.push_str(text),
                    Piece::Matched => out.push_str(&matched),
                }
            }
            if !self.global || self.old.start {
                from = end;
                break;
            }
            // An empty match moves on by one, as the tools' loops do.
            from = match end == start {
                true => {
                    out.extend(chars.get(end));
                    end + 1
                }
                false => end,
            };
        }
        if !matched_any {
            return None;
        }
        if from < chars.len() {
            out.extend(&chars[from..]);
        }
        Some(out)
    }
}

/// The text of `body` up to an unescaped `delimiter` (`\` + delimiter is the delimiter itself), and
/// what follows it.
fn until_delimiter(body: &str, delimiter: char) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some((_, next)) if next == delimiter => out.push(next),
                Some((_, next)) => {
                    out.push('\\');
                    out.push(next);
                }
                None => return None,
            },
            c if c == delimiter => return Some((out, &body[at + c.len_utf8()..])),
            c => out.push(c),
        }
    }
    None
}

/// The pieces of a replacement where `matched` stands for the match; `None` with a back reference.
fn replacement(new: &str, matched: char) -> Option<Vec<Piece>> {
    let mut out: Vec<Piece> = Vec::new();
    let mut text = String::new();
    let mut chars = new.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                d if d.is_ascii_digit() => return None,
                next => text.push(next),
            },
            c if c == matched => {
                if !text.is_empty() {
                    out.push(Piece::Text(std::mem::take(&mut text)));
                }
                out.push(Piece::Matched);
            }
            c => text.push(c),
        }
    }
    if !text.is_empty() {
        out.push(Piece::Text(text));
    }
    Some(out)
}

/// A basic regular expression, in the part the hook reads: literals, `.`, bracket expressions,
/// `*` after one of them, and `^` and `$` anchors.
#[derive(Debug, Clone)]
struct Bre {
    start: bool,
    end: bool,
    items: Vec<(Atom, bool)>,
}

#[derive(Debug, Clone)]
enum Atom {
    Char(char),
    Any,
    /// Ranges, and whether the set is negated.
    Set(Vec<(char, char)>, bool),
}

impl Atom {
    fn matches(&self, c: char) -> bool {
        match self {
            Atom::Char(want) => *want == c,
            Atom::Any => true,
            Atom::Set(ranges, negated) => {
                ranges.iter().any(|(low, high)| (*low..=*high).contains(&c)) != *negated
            }
        }
    }
}

impl Bre {
    /// `None` for a group, an interval, a back reference, an alternation or a character class.
    fn parse(pattern: &str) -> Option<Bre> {
        let mut chars: Vec<char> = pattern.chars().collect();
        let start = chars.first() == Some(&'^');
        if start {
            chars.remove(0);
        }
        let end = chars.last() == Some(&'$') && !chars.ends_with(&['\\', '$']);
        if end {
            chars.pop();
        }
        let mut items: Vec<(Atom, bool)> = Vec::new();
        let mut at = 0;
        while at < chars.len() {
            let c = chars[at];
            at += 1;
            let atom = match c {
                '\\' => {
                    let next = *chars.get(at)?;
                    at += 1;
                    if "(){}|+?123456789".contains(next) {
                        return None;
                    }
                    Atom::Char(next)
                }
                '.' => Atom::Any,
                '*' if !items.is_empty() => {
                    let last = items.last_mut()?;
                    last.1 = true;
                    continue;
                }
                '[' => {
                    let (set, next) = bracket(&chars, at)?;
                    at = next;
                    set
                }
                c => Atom::Char(c),
            };
            items.push((atom, false));
        }
        Some(Bre { start, end, items })
    }

    /// The first match in `text` at or after `from`, as its start and end.
    fn find(&self, text: &[char], from: usize) -> Option<(usize, usize)> {
        let starts = match self.start {
            true => (from == 0).then_some(0..1)?,
            false => from..text.len() + 1,
        };
        for start in starts {
            if let Some(end) = self.match_at(text, start, 0) {
                return Some((start, end));
            }
        }
        None
    }

    /// Where a match of `items[item..]` that starts at `at` ends, the longest first.
    fn match_at(&self, text: &[char], at: usize, item: usize) -> Option<usize> {
        let Some((atom, star)) = self.items.get(item) else {
            return (!self.end || at == text.len()).then_some(at);
        };
        if !star {
            return match text.get(at) {
                Some(c) if atom.matches(*c) => self.match_at(text, at + 1, item + 1),
                _ => None,
            };
        }
        let mut longest = at;
        while text.get(longest).is_some_and(|c| atom.matches(*c)) {
            longest += 1;
        }
        (at..=longest)
            .rev()
            .find_map(|end| self.match_at(text, end, item + 1))
    }
}

/// The bracket expression of `chars` that starts after `[` at `at`, and where it ends; `None` for a
/// character class (`[:alpha:]`), an equivalence class or one with no `]`.
fn bracket(chars: &[char], at: usize) -> Option<(Atom, usize)> {
    let mut at = at;
    let negated = matches!(chars.get(at), Some('^' | '!'));
    if negated {
        at += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let c = *chars.get(at)?;
        if c == ']' && !first {
            return Some((Atom::Set(ranges, negated), at + 1));
        }
        if c == '[' && matches!(chars.get(at + 1), Some(':' | '=' | '.')) {
            return None;
        }
        first = false;
        match (chars.get(at + 1), chars.get(at + 2)) {
            (Some('-'), Some(high)) if *high != ']' => {
                ranges.push((c, *high));
                at += 3;
            }
            _ => {
                ranges.push((c, c));
                at += 1;
            }
        }
    }
}

/// Programs that pass what they read on to their output, so a pipe through them carries an archive
/// unchanged or only (de)compressed, when they are given no file of their own.
const FILTERS: &[&str] = &[
    "cat", "pv", "gzip", "gunzip", "zcat", "pigz", "unpigz", "bzip2", "bunzip2", "bzcat", "xz",
    "unxz", "xzcat", "lzma", "unlzma", "zstd", "unzstd", "zstdcat", "lz4", "unlz4", "lz4cat",
    "tee", "dd", "buffer", "mbuffer",
];

/// Commands that read nothing from their input, so one in a subshell or group a pipe feeds leaves
/// the pipe to the next.
const READ_NO_INPUT: &[&str] = &[
    "cd", "pushd", "popd", "mkdir", "export", "set", "unset", "umask", "true", ":", "shopt",
    "setopt", "test", "[", "echo", "printf", "pwd", "touch", "chmod", "sleep",
];

/// Whether `cmd` passes on the files it is given rather than its input: an operand that is no
/// option, beyond what `tee` writes and `dd`'s `name=value` operands other than `if=`.
fn names_files(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    if matches!(program.as_str(), "tee" | "buffer" | "mbuffer") {
        return false;
    }
    let mut args = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    match program.as_str() {
        "dd" => args.any(|a| a.starts_with("if=")),
        _ => args.any(|a| a != "-" && !a.starts_with('-')),
    }
}

/// The files the command `cmd` of a line writes to its output when a pipe takes it: the operands of
/// `cat`, `pv` or a decompressor that writes to its output (`gunzip -c`, `gzip -dc`, `zcat`).
/// Empty for any other command.
pub(crate) fn emitted_files(cmd: &SimpleCommand) -> Vec<&shell::Word> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    let flags: String = args
        .iter()
        .filter_map(|w| w.text.strip_prefix('-').filter(|f| !f.starts_with('-')))
        .collect();
    let long = |name: &str| args.iter().any(|w| w.text == name);
    let to_output = match program.as_str() {
        "cat" | "pv" | "zcat" | "bzcat" | "xzcat" | "zstdcat" | "lz4cat" => true,
        "gunzip" | "unxz" | "bunzip2" | "unzstd" | "unlz4" | "unpigz" => {
            flags.contains('c') || long("--stdout") || long("--to-stdout")
        }
        "gzip" | "xz" | "bzip2" | "zstd" | "lz4" | "pigz" => {
            (flags.contains('c') || long("--stdout") || long("--to-stdout"))
                && (flags.contains('d') || long("--decompress"))
        }
        _ => false,
    };
    match to_output {
        true => args
            .iter()
            .filter(|w| w.text != "-" && !w.text.starts_with('-'))
            .collect(),
        false => Vec::new(),
    }
}

/// For each command of `parsed`, the command whose output reaches its input through a pipe, through
/// filters that pass the bytes on ([`FILTERS`]): in `tar -cf - x | gzip | (cd d && tar -xf -)` the
/// last tar is fed by the first. A pipe into a subshell or group feeds the first command in it that
/// reads its input; one before it that reads none ([`READ_NO_INPUT`]) passes it on. The parse does
/// not tell `x | { cd d && tar -xf -; }` from `x | cd d && tar -xf -`, so both count as feeding the
/// tar, which in the second reads the session's input, not the pipe.
pub(crate) fn pipe_feeds(parsed: &Parsed) -> Vec<Option<usize>> {
    let count = parsed.commands.len();
    let mut direct: Vec<Option<usize>> = vec![None; count];
    let pipes_in = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_in);
    let reads_file = |at: usize| {
        parsed
            .streams_of(at)
            .is_some_and(|s| s.read().next().is_some())
    };
    let reads_no_input = |at: usize| {
        parsed.commands.get(at).is_some_and(|cmd| {
            READ_NO_INPUT.contains(&cmd.program().as_str())
                && parsed.streams_of(at).is_none_or(|s| !s.pipes_out)
        })
    };
    for (step_at, step) in parsed.steps.iter().enumerate() {
        let Step::Run(from) = step else {
            continue;
        };
        if !parsed.streams_of(*from).is_some_and(|s| s.pipes_out) {
            continue;
        }
        let mut rest = parsed.steps[step_at + 1..]
            .iter()
            .filter(|s| !matches!(s, Step::Assign(_) | Step::Prefix(_)));
        let subshell = matches!(rest.clone().next(), Some(Step::Enter { process: false }));
        if subshell {
            rest.next();
        }
        let mut depth = 0usize;
        let mut first = true;
        for next in rest {
            match next {
                Step::Enter { .. } => depth += 1,
                Step::Leave if depth == 0 => break,
                Step::Leave => depth -= 1,
                Step::Run(at) if depth == 0 => {
                    // Outside a subshell the pipe reaches the next command only.
                    if first && !subshell && !pipes_in(*at) {
                        break;
                    }
                    if !first && pipes_in(*at) {
                        break;
                    }
                    first = false;
                    if reads_file(*at) {
                        break;
                    }
                    if reads_no_input(*at) {
                        continue;
                    }
                    direct[*at] = Some(*from);
                    break;
                }
                _ => {}
            }
        }
    }
    // Through filters, to where the bytes started.
    let filter = |at: usize| {
        parsed.commands.get(at).is_some_and(|cmd| {
            FILTERS.contains(&cmd.program().as_str())
                && !names_files(cmd)
                && parsed.streams_of(at).is_some_and(|s| s.pipes_out)
        })
    };
    (0..count)
        .map(|at| {
            let mut source = direct[at]?;
            for _ in 0..count {
                match direct[source] {
                    Some(before) if filter(source) => source = before,
                    _ => break,
                }
            }
            Some(source)
        })
        .collect()
}

/// Whether unzip, with the arguments `words`, writes what it unpacks to files: not when it lists,
/// tests or prints (`-l`, `-t`, `-v`, `-Z`, `-z`, `-p`, `-c`). An attached `-d` value is no flag.
pub(crate) fn unzip_extracts(words: &[&str]) -> bool {
    !words.iter().take_while(|w| **w != "-x").any(|w| {
        w.strip_prefix('-').is_some_and(|flags| {
            !flags.starts_with(['-', 'd']) && flags.contains(['l', 't', 'v', 'Z', 'z', 'p', 'c'])
        })
    })
}

/// The archive word of unzip's arguments `args`: the first operand, past the values of `-d`, `-P`,
/// `-O` and `-I`; none after `-x`.
pub(crate) fn unzip_archive(args: &[shell::Word]) -> Option<&shell::Word> {
    let mut rest = args.iter();
    while let Some(word) = rest.next() {
        match word.text.as_str() {
            "-d" | "-P" | "-O" | "-I" => {
                rest.next();
            }
            "-x" => return None,
            text if text.starts_with('-') => {}
            _ => return Some(word),
        }
    }
    None
}

/// The archives a `ditto` with the arguments `args` unpacks as zips, and where to:
/// `ditto -x -k a.zip d`, the flags also in one word (`-xk`). `None` for a copy, for `-c`, and
/// without `-k`, where it reads cpio, which the hook does not (issue #100).
pub(crate) fn ditto_zips(args: &[shell::Word]) -> Option<(Vec<&shell::Word>, &shell::Word)> {
    /// ditto's options with a value in the next word.
    const VALUED: &[&str] = &["arch", "bom", "lang", "zlibCompressionLevel"];
    let (mut unpacks, mut zip) = (false, false);
    let mut operands = Vec::new();
    let mut rest = args.iter();
    while let Some(word) = rest.next() {
        let Some(option) = word.text.strip_prefix('-').filter(|o| !o.is_empty()) else {
            operands.push(word);
            continue;
        };
        let long = option.trim_start_matches('-');
        if VALUED.contains(&long) {
            rest.next();
        } else if !option.starts_with('-') && long.chars().all(|c| "cxkzjvVX".contains(c)) {
            unpacks |= long.contains('x');
            zip |= long.contains('k');
        }
    }
    let into = operands.pop()?;
    (unpacks && zip && !operands.is_empty()).then_some((operands, into))
}

/// The file unzip opens for the archive `path`: `path`, or `path.zip` when only that is there.
pub(crate) fn unzip_file(path: &Path) -> std::path::PathBuf {
    let zipped = std::path::PathBuf::from(format!("{}.zip", path.display()));
    match !crate::localfs::is_file(path) && crate::localfs::is_file(&zipped) {
        true => zipped,
        false => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ustar header for `name`, of `kind`, pointing to `link`, before `size` bytes.
    fn tar_header(name: &str, kind: u8, link: &str, size: usize) -> Vec<u8> {
        let mut header = vec![0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000644");
        header[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        header[156] = kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        header
    }

    /// A zip made on Unix of `entries` (name, content, a link, deflated).
    fn zip(entries: &[(&str, &str, bool, bool)]) -> Vec<u8> {
        let le16 = |v: usize| (v as u16).to_le_bytes();
        let le32 = |v: usize| (v as u32).to_le_bytes();
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, content, link, deflate) in entries {
            let data = match deflate {
                true => miniz_oxide::deflate::compress_to_vec(content.as_bytes(), 6),
                false => content.as_bytes().to_vec(),
            };
            let method = if *deflate { 8 } else { 0 };
            let mode = if *link { 0o120_777 } else { 0o100_644 };
            let offset = out.len();
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend(le16(20));
            out.extend(le16(0));
            out.extend(le16(method));
            out.extend([0u8; 8]);
            out.extend(le32(data.len()));
            out.extend(le32(content.len()));
            out.extend(le16(name.len()));
            out.extend(le16(0));
            out.extend(name.as_bytes());
            out.extend(&data);
            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend(le16((3 << 8) | 30));
            central.extend(le16(20));
            central.extend(le16(0));
            central.extend(le16(method));
            central.extend([0u8; 8]);
            central.extend(le32(data.len()));
            central.extend(le32(content.len()));
            central.extend(le16(name.len()));
            central.extend([0u8; 8]);
            central.extend(le32(mode << 16));
            central.extend(le32(offset));
            central.extend(name.as_bytes());
        }
        let at = out.len();
        out.extend(&central);
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend(le16(entries.len()));
        out.extend(le16(entries.len()));
        out.extend(le32(central.len()));
        out.extend(le32(at));
        out.extend(le16(0));
        out
    }

    /// A tar's link entries are read from its headers, plain or gzip; one past the entries cap, or
    /// malformed, is not known; another compression (issue #100), or an archive that is not there,
    /// holds none the hook knows of.
    #[test]
    fn a_tars_link_entries_are_read_from_its_headers() {
        let mut tar = tar_header("./k", b'2', "/h/.ssh/id_ed25519", 0);
        tar.extend(tar_header("a.txt", b'0', "", 3));
        tar.extend(b"abc".iter().copied().chain([0u8; 509]));
        tar.extend(tar_header("rel", b'2', "../x", 0));
        tar.extend([0u8; 1024]);
        let links = vec![
            ("k".to_string(), "/h/.ssh/id_ed25519".to_string()),
            ("rel".to_string(), "../x".to_string()),
        ];
        assert_eq!(tar_links_in(&tar), Some(links.clone()));
        let mut broken = tar.clone();
        broken[5] = b'z';
        assert_eq!(tar_links_in(&broken), None);
        let many: Vec<u8> = (0..=MAX_ENTRIES)
            .flat_map(|i| tar_header(&format!("f{i}"), b'0', "", 0))
            .collect();
        assert_eq!(tar_links_in(&many), None);
        let dir = std::env::temp_dir().join(format!("sas-unpack-links-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        gzip.extend(miniz_oxide::deflate::compress_to_vec(&tar, 6));
        gzip.extend([0u8; 8]);
        for (name, data, want) in [
            ("links.tar", tar.clone(), Some(links.clone())),
            ("links.tgz", gzip, Some(links)),
            ("links.txz", b"\xfd7zXZ\0rest".to_vec(), Some(Vec::new())),
            ("other.bin", b"not a tar at all".to_vec(), None),
        ] {
            std::fs::write(dir.join(name), data).unwrap();
            let want = want.map_or(Entries::Unread, Entries::Links);
            assert_eq!(link_entries(&dir.join(name)), want, "{name}");
        }
        assert_eq!(link_entries(&dir.join("missing.tar")), Entries::Absent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_zips_link_entries_are_read_from_its_central_directory() {
        let data = zip(&[
            ("k", "/h/.ssh", true, false),
            ("d/kd", "/h/.aws", true, true),
            ("a.txt", "a\n", false, false),
        ]);
        let want = vec![
            ("k".to_string(), "/h/.ssh".to_string()),
            ("d/kd".to_string(), "/h/.aws".to_string()),
        ];
        assert_eq!(link_entries_in(data.clone()), Some(want));
        assert_eq!(
            link_entries_in(zip(&[("a.txt", "a\n", false, false)])),
            Some(Vec::new())
        );
        let mut broken = data;
        let central = broken
            .windows(4)
            .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
            .unwrap();
        broken[central] = 0;
        assert_eq!(link_entries_in(broken), None);
    }

    #[test]
    fn ditto_unpacks_the_zips_it_is_given_with_x_and_k() {
        let zips = |line: &str| {
            let words: Vec<shell::Word> = line.split(' ').map(shell::Word::spelled).collect();
            ditto_zips(&words).map(|(archives, into)| {
                let archives: Vec<&str> = archives.iter().map(|w| w.text.as_str()).collect();
                format!("{} {}", archives.join(" "), into.text)
            })
        };
        for (line, want) in [
            ("-x -k a.zip d", Some("a.zip d")),
            ("-xk --rsrc a.zip d", Some("a.zip d")),
            ("-x -k --bom f a.zip b.zip d", Some("a.zip b.zip d")),
            // cpio, an archive it makes, a copy, and a zip with nowhere to go.
            ("-x a.cpio d", None),
            ("-c -k src a.zip", None),
            ("src d", None),
            ("-x -k a.zip", None),
        ] {
            assert_eq!(zips(line).as_deref(), want, "{line}");
        }
    }

    #[test]
    fn renames_and_strips_place_link_entries_as_the_tars_do() {
        let tar = |words: &[&str]| Unpack::of_tar(words).unwrap();
        let place = |unpack: &Unpack, name: &str, to: &str| unpack.place(name, to);
        let bsd = tar(&["-xf", "-", "-s", ",^sshl,k,"]);
        assert_eq!(
            place(&bsd, "sshl", "/h/.ssh"),
            Some(("k".into(), "/h/.ssh".into()))
        );
        assert_eq!(
            place(&bsd, "x/sshl", "/h/.ssh"),
            Some(("x/sshl".into(), "/h/.ssh".into()))
        );
        let target = tar(&["-s", ",zzz,ssh,"]);
        assert_eq!(
            place(&target, "k", "/h/.zzz"),
            Some(("k".into(), "/h/.ssh".into()))
        );
        let names_only = tar(&["-s", ",zzz,ssh,S"]);
        assert_eq!(
            place(&names_only, "k", "/h/.zzz"),
            Some(("k".into(), "/h/.zzz".into()))
        );
        // bsdtar applies the first rename that matches; GNU each in turn.
        let first = tar(&["-s", ",^a,b,", "-s", ",^b,c,"]);
        assert_eq!(place(&first, "a", "t").unwrap().0, "b");
        let gnu = tar(&["--transform=s,^a,b,;s,^b,c,"]);
        assert_eq!(place(&gnu, "a", "t").unwrap().0, "c");
        let global = tar(&["--xform", "s/x/y/g"]);
        assert_eq!(place(&global, "xax", "t").unwrap().0, "yay");
        let matched = tar(&["--transform", "s,^k,pre/&,"]);
        assert_eq!(place(&matched, "k", "t").unwrap().0, "pre/k");
        let any = tar(&["-s", "/^s.*l$/k/"]);
        assert_eq!(place(&any, "sshl", "t").unwrap().0, "k");
        let set = tar(&["-s", "/^[a-s]*/z/"]);
        assert_eq!(place(&set, "sshl", "t").unwrap().0, "z");
        let strip = tar(&["--strip-components", "1"]);
        assert_eq!(
            place(&strip, "top/k", "/h/.ssh"),
            Some(("k".into(), "/h/.ssh".into()))
        );
        assert_eq!(place(&strip, "k", "/h/.ssh"), None);
        let strip = tar(&["--strip-components=2"]);
        assert_eq!(place(&strip, "top/k", "t"), None);
        let junk = Unpack::of_unzip(&["-oqj", "a.zip"]);
        assert_eq!(place(&junk, "d/e/k", "t").unwrap().0, "k");
        for words in [
            &["-s", r",\(a\),\1,"][..],
            &["-s", ",a,\\1,"],
            &["-s", ",[[:alpha:]],x,"],
            &["--transform", "s,a,b,i"],
            &["-s", ",a,b"],
        ] {
            assert!(Unpack::of_tar(words).is_none(), "{words:?}");
        }
    }

    #[test]
    fn a_pipe_feeds_the_unpack_through_filters_and_groups() {
        let feeds = |line: &str| pipe_feeds(&shell::parse(line));
        let pack = "tar -cf - -C t sshl";
        assert_eq!(feeds(&format!("{pack} | tar -xf - -C d"))[1], Some(0));
        assert_eq!(
            feeds(&format!("{pack} | (cd d && tar -xf -); cat x"))[2],
            Some(0)
        );
        assert_eq!(
            feeds(&format!("{pack} | {{ cd d && tar -xf -; }}"))[2],
            Some(0)
        );
        assert_eq!(
            feeds(&format!("{pack} | (mkdir -p d; cd d; tar -xf -)"))[3],
            Some(0)
        );
        assert_eq!(
            feeds(&format!("{pack} | gzip | pv | tar -xzf - -C d"))[3],
            Some(0)
        );
        assert_eq!(feeds("cat a.tar | tar -xf - -C d")[1], Some(0));
        assert_eq!(feeds("gunzip -c a.tgz | tar -xf - -C d")[1], Some(0));
        // Not fed: a command between that reads the pipe, a subshell left, another pipe's reader.
        assert_eq!(feeds(&format!("{pack} | (grep x; tar -xf -)"))[2], None);
        assert_eq!(feeds(&format!("{pack} | (cd d); tar -xf -"))[2], None);
        assert_eq!(feeds(&format!("{pack}; tar -xf - -C d"))[1], None);
        assert_eq!(
            feeds(&format!("{pack} | (cd d && tar -xf - < b.tar)"))[2],
            None
        );
        // A file a filter is given is what it passes on, not its input.
        assert_eq!(
            feeds(&format!("{pack} | cat b.tar | tar -xf -"))[2],
            Some(1)
        );
    }
}

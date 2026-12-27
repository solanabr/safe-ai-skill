//! What an unpack on a command line restores, read without running a tool: the symbolic link
//! entries of the archive it is given, each as the name it is unpacked under and the target it
//! points to, after the unpacker's renames and stripped folders; and which command's output reaches
//! an unpack through a pipe.
//!
//! Archives: a plain or gzip tar (ustar names with their prefix, GNU long names, pax `path` and
//! `linkpath`), and a zip, read from its end record and central directory (a link is an entry whose
//! mode says so, made on a system the unpacker takes links from; its target is its content, stored or
//! deflated). A patch in git's format, read as text, adds links the same way ([`patch_links`]).
//! Another compression (xz, bzip2, zstd, lz4, compress) is not decoded: it reads as holding no link, a
//! documented limit (issue #100). An archive read in part, at a cap or up to bytes the hook cannot
//! read, gives the links found before that and says so ([`Entries::Links`]).
//!
//! Renames: bsdtar's `-s /old/new/flags` and GNU tar's `--transform` (`--xform`), whose old part is
//! a basic regular expression. The hook reads literals, `.`, bracket expressions, `*` and the `^`
//! and `$` anchors; a rename with a group, an interval, a back reference or a flag it does not
//! know is not read, and the unpack's places are then left unread ([`Unpack::of_tar`] gives
//! `None`). The rename applies to an entry's name and, unless its flags say otherwise, to a link's
//! target; then `--strip-components` drops leading folders from the name, as both tars do.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use crate::context::shell::{self, Parsed, SimpleCommand, Step};

/// The most bytes the hook reads of a compressed archive, as stored and once gzip is undone, and of a
/// zip's central directory; of a plain tar, its headers in as many bytes, 65,536 entries. What its files
/// hold is passed over, not read.
const MAX_ARCHIVE_BYTES: usize = 32 << 20;

/// The most bytes read of all the archives a line unpacks, and the longest their reading runs; a
/// `test-hooks` build may replace the time ([`crate::gate::allowance`]).
const MAX_LINE_BYTES: usize = 2 * MAX_ARCHIVE_BYTES;
const MAX_LINE_TIME: Duration = Duration::from_millis(300);

/// What the archives of one line have cost to read so far. Past it one is read in no part.
#[derive(Debug, Default)]
pub(crate) struct Budget {
    bytes: usize,
    began: Option<Instant>,
}

impl Budget {
    /// The bytes that may still be read; none once the time is up.
    fn left(&mut self) -> usize {
        let began = *self.began.get_or_insert_with(Instant::now);
        match began.elapsed() < crate::gate::allowance(MAX_LINE_TIME) {
            true => MAX_LINE_BYTES.saturating_sub(self.bytes),
            false => 0,
        }
    }
}

/// An archive as it was read: its length, when it was changed, and what it held for which unpacker. A
/// line is taken apart more than once in a run, and opens each archive once.
struct Known {
    archive: std::path::PathBuf,
    by: Unpacker,
    stamp: (u64, Option<SystemTime>),
    /// The bytes it took, which each line that asks for it again counts too.
    read: usize,
    entries: Entries,
}

/// The most archives whose entries are kept.
const MAX_KNOWN: usize = 64;

thread_local! {
    static KNOWN: std::cell::RefCell<Vec<Known>> = const { std::cell::RefCell::new(Vec::new()) };
}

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
    /// Its symbolic link entries: with `all`, every one; else those before a cap or before bytes the
    /// hook cannot read, none for an archive on a share elsewhere than this machine.
    Links { links: Vec<LinkEntry>, all: bool },
    /// No such file is there yet: the line may make or download it before it unpacks it.
    Absent,
}

/// What unpacks an archive, for the zip entries it restores as links: tested with Info-ZIP unzip 6.00,
/// bsdtar 3.5 and macOS's ditto on a link entry of each system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unpacker {
    Unzip,
    Tar,
    Ditto,
    /// `git apply`, `git am` or `patch`, which make the links a patch in git's format adds.
    Patch(PatchNames),
}

/// How an applied patch's paths are read: without their first `strip` parts, or their last one alone
/// where the `patch` is given no `-p`; `reversed` with `-R`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PatchNames {
    pub(crate) strip: Option<usize>,
    pub(crate) reversed: bool,
}

impl Unpacker {
    /// Whether it restores a zip's link entry made on the system `host` (the high byte of "version made
    /// by") as a link.
    fn takes_links_from(self, host: u8) -> bool {
        match self {
            // VMS, Unix, Atari, BeOS and AtheOS.
            Unpacker::Unzip => matches!(host, 2 | 3 | 5 | 16 | 30),
            Unpacker::Tar => host == 3,
            Unpacker::Ditto => true,
            Unpacker::Patch(_) => false,
        }
    }
}

/// The symbolic link entries of the local archive `archive`, as `by` restores them: a tar's
/// ([`tar_links`]), a gzip one's, or a zip's ([`zip_links`]); none in a compression the hook does not
/// decode. Read within `budget`, the line's.
pub(crate) fn link_entries(archive: &Path, by: Unpacker, budget: &mut Budget) -> Entries {
    let part = Entries::Links {
        links: Vec::new(),
        all: false,
    };
    if crate::localfs::is_foreign(archive) {
        return part;
    }
    if !crate::localfs::is_file(archive) {
        return Entries::Absent;
    }
    let Ok(meta) = std::fs::metadata(archive) else {
        return part;
    };
    let stamp = (meta.len(), meta.modified().ok());
    let known = KNOWN.with(|known| {
        let known = known.borrow();
        let same =
            |known: &&Known| known.archive == archive && known.by == by && known.stamp == stamp;
        let known = known.iter().find(same);
        known.map(|known| (known.read, known.entries.clone()))
    });
    if let Some((read, entries)) = known {
        budget.bytes = budget.bytes.saturating_add(read);
        return entries;
    }
    let most = budget.left().min(MAX_ARCHIVE_BYTES);
    if most == 0 {
        return part;
    }
    let (links, all, read) = links_of(archive, by, most).unwrap_or_default();
    budget.bytes = budget.bytes.saturating_add(read);
    let entries = Entries::Links { links, all };
    // One cut short by the line's budget may be read further by another line.
    if all || most == MAX_ARCHIVE_BYTES {
        KNOWN.with(|known| {
            let mut known = known.borrow_mut();
            known.truncate(MAX_KNOWN - 1);
            let (archive, entries) = (archive.to_path_buf(), entries.clone());
            let now = Known {
                archive,
                by,
                stamp,
                read,
                entries,
            };
            known.insert(0, now);
        });
    }
    entries
}

/// [`link_entries`] of the file `archive`, of which at most `most` bytes are read: the entries, whether
/// those are all, and the bytes it took. `None` when it cannot be read.
fn links_of(archive: &Path, by: Unpacker, most: usize) -> Option<(Vec<LinkEntry>, bool, usize)> {
    let mut file = std::fs::File::open(archive).ok()?;
    if let Unpacker::Patch(names) = by {
        let mut text = Vec::new();
        let size = file
            .by_ref()
            .take(most as u64)
            .read_to_end(&mut text)
            .ok()?;
        let links = patch_links(&String::from_utf8_lossy(&text), names);
        return Some((links, size < most, size));
    }
    let mut magic = Vec::new();
    file.by_ref().take(8).read_to_end(&mut magic).ok()?;
    if by != Unpacker::Tar || magic.starts_with(b"PK") {
        return zip_links(&mut file, by, most);
    }
    if UNDECODED.iter().any(|known| magic.starts_with(known)) {
        return Some((Vec::new(), true, 0));
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    if magic.starts_with(&[0x1f, 0x8b]) {
        let mut raw = Vec::new();
        file.take(most as u64).read_to_end(&mut raw).ok()?;
        let body = gzip_body(&raw)?;
        // Past the cap, or where the stream breaks off, what came before it still counts.
        let inflated = miniz_oxide::inflate::decompress_to_vec_with_limit(body, most);
        let (data, whole) = match inflated {
            Ok(data) => (data, true),
            Err(stopped) => (stopped.output, false),
        };
        let read = raw.len().max(data.len());
        let (links, all, _) = tar_links(&mut std::io::Cursor::new(data), most);
        return Some((links, all && whole, read));
    }
    let read = tar_links(&mut std::io::BufReader::new(&mut file), most);
    match read {
        // A zip after other bytes, as a self-extracting one.
        (links, false, read) if links.is_empty() => {
            zip_links(&mut file, by, most).or(Some((links, false, read)))
        }
        read => Some(read),
    }
}

/// The mode git gives a symbolic link in a patch.
const LINK_MODE: &str = "120000";

/// The links that the patch `text`, in git's format, adds or changes, each with what it points to: the
/// one line of the link's content.
pub(crate) fn patch_links(text: &str, names: PatchNames) -> Vec<LinkEntry> {
    let mut out = Vec::new();
    if !text.contains(LINK_MODE) {
        return out;
    }
    let (file, line, headers) = match names.reversed {
        false => ("+++ ", '+', ["new file mode ", "new mode "]),
        true => ("--- ", '-', ["deleted file mode ", "old mode "]),
    };
    let (mut link, mut path, mut content) = (false, None, false);
    for text in text.lines() {
        let mode = |header: &&str| text.strip_prefix(*header) == Some(LINK_MODE);
        if text.starts_with("diff --git ") {
            (link, path, content) = (false, None, false);
        } else if content {
            if let (true, Some(to), Some(name)) = (link, text.strip_prefix(line), &path) {
                out.push((String::clone(name), to.to_string()));
                link = false;
            }
        } else if headers.iter().any(mode)
            || text.starts_with("index ") && text.ends_with(LINK_MODE)
        {
            link = true;
        } else if let Some(name) = text.strip_prefix(file) {
            path = patched_name(name, names.strip);
        } else if text.starts_with("@@") {
            content = true;
        }
    }
    out
}

/// The path `name` of a patch as it is applied; `None` for `/dev/null` and one with too few parts.
fn patched_name(name: &str, strip: Option<usize>) -> Option<String> {
    let name = name.split('\t').next()?.trim_matches('"');
    if name == "/dev/null" {
        return None;
    }
    match strip {
        Some(0) => Some(name.to_string()),
        Some(strip) => name.splitn(strip + 1, '/').nth(strip).map(str::to_string),
        None => name.rsplit('/').next().map(str::to_string),
    }
}

/// What a `git apply`, `git am` or `patch` applies ([`patch_line`]).
pub(crate) struct Patch {
    /// The patches it names; none where it reads one from its input.
    pub(crate) files: Vec<shell::Word>,
    pub(crate) into: shell::Word,
    pub(crate) names: PatchNames,
}

/// The patches `cmd` applies to the files on disk; `None` for one that only checks or shows them, and
/// for any other command.
pub(crate) fn patch_line(cmd: &SimpleCommand) -> Option<Patch> {
    let mut words = cmd.words.iter().skip(1);
    let program = cmd.program();
    let git = program == "git";
    // The folder it starts in, and options that take the next word.
    let mut base: Option<shell::Word> = None;
    let valued: &[&str] = match (git, program.as_str()) {
        (true, _) => {
            loop {
                match words.next()?.text.as_str() {
                    "-C" => base = words.next().cloned(),
                    "-c" | "--git-dir" | "--work-tree" | "--namespace" => drop(words.next()),
                    "apply" | "am" => break,
                    word if word.starts_with('-') => {}
                    _ => return None,
                }
            }
            &["--exclude", "--include", "--whitespace", "--patch-format"]
        }
        (_, "patch" | "gpatch") => &[
            "-B",
            "-D",
            "-F",
            "-g",
            "-o",
            "-r",
            "-V",
            "-Y",
            "-z",
            "--output",
            "--reject-file",
            "--suffix",
        ],
        _ => return None,
    };
    let mut names = PatchNames {
        strip: git.then_some(1),
        reversed: false,
    };
    let (mut files, mut named, mut folder) = (Vec::new(), None, None);
    let mut options = true;
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if !options || !text.starts_with('-') || text == "-" {
            files.push(word.clone());
            continue;
        }
        let attached = |option: &str| {
            let rest = text.strip_prefix(option).filter(|rest| !rest.is_empty());
            rest.map(|rest| shell::Word::spelled(rest.trim_start_matches('=')))
        };
        match text {
            "--" => options = false,
            "--check"
            | "--stat"
            | "--numstat"
            | "--summary"
            | "--cached"
            | "--dry-run"
            | "--abort"
            | "--skip"
            | "--quit"
            | "--show-current-patch" => return None,
            "-R" | "--reverse" => names.reversed = true,
            "-p" | "--strip" => names.strip = words.next().and_then(|w| w.text.parse().ok()),
            "--directory" => folder = words.next().cloned(),
            "-d" if !git => folder = words.next().cloned(),
            "-i" | "--input" if !git => named = words.next().cloned(),
            _ if valued.contains(&text) => drop(words.next()),
            _ => {
                if let Some(strip) = attached("--strip=").or_else(|| attached("-p")) {
                    names.strip = strip.text.parse().ok();
                } else if let Some(at) = attached("--directory=") {
                    folder = Some(at);
                } else if let Some(at) = attached("-d").filter(|_| !git) {
                    folder = Some(at);
                } else if let Some(file) = attached("--input=").or_else(|| attached("-i")) {
                    named = named.or((!git).then_some(file));
                }
            }
        }
    }
    if !git {
        // `patch [original [patchfile]]`
        files = named
            .or_else(|| files.get(1).cloned())
            .into_iter()
            .collect();
    }
    let below = |base: &Option<shell::Word>, word: shell::Word| match base {
        Some(base) if !word.text.starts_with(['/', '~', '$']) => {
            shell::Word::spelled(&format!("{}/{}", base.text, word.text))
        }
        _ => word,
    };
    // `patch -d` goes into the folder first, `git apply --directory` only puts it before the names.
    let base = if git { base } else { folder.clone() };
    let into = match git {
        true => below(&base, folder.unwrap_or_else(|| shell::Word::spelled("."))),
        false => folder.unwrap_or_else(|| shell::Word::spelled(".")),
    };
    files.retain(|word| word.text != "-");
    Some(Patch {
        files: files.into_iter().map(|word| below(&base, word)).collect(),
        into,
        names,
    })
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

/// Most bytes of a GNU or pax header's content the hook reads.
const MAX_HEADER_BYTES: u64 = 1 << 20;

/// The symbolic link entries of the tar `data`, whether the reader came to its end, and the bytes of
/// headers it read: ustar names with their prefix, GNU long names and link names, and pax `path`,
/// `linkpath` and `size` records. It stops at a malformed header, and once it has read `most` bytes.
fn tar_links(data: &mut (impl Read + Seek), most: usize) -> (Vec<LinkEntry>, bool, usize) {
    let (mut links, mut read) = (Vec::new(), 0);
    let all = read_tar(data, most, &mut links, &mut read).unwrap_or(false);
    (links, all, read)
}

/// [`tar_links`] into `out`, counting in `read`: whether it came to the end; `None` at a malformed
/// header.
fn read_tar(
    data: &mut (impl Read + Seek),
    most: usize,
    out: &mut Vec<LinkEntry>,
    read_so_far: &mut usize,
) -> Option<bool> {
    const BLOCK: usize = 512;
    let text = |field: &[u8]| -> String {
        let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
        String::from_utf8_lossy(&field[..end]).into_owned()
    };
    // The name, link name and size a GNU or pax header gives the entry after it.
    let (mut long_name, mut long_link): (Option<String>, Option<String>) = (None, None);
    let mut long_size: Option<u64> = None;
    while *read_so_far < most {
        *read_so_far += BLOCK;
        let mut header = [0u8; BLOCK];
        match data.read(&mut header).ok()? {
            // A tar without its two empty blocks ends with its last entry; an empty file holds none.
            0 => return Some(true),
            read => data.read_exact(&mut header[read..]).ok()?,
        }
        if header.iter().all(|b| *b == 0) {
            return Some(true);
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
        if sum != stored {
            return None;
        }
        let kind = header[156];
        let special = matches!(kind, b'L' | b'K' | b'x' | b'g');
        let size = match long_size.take_if(|_| !special) {
            Some(size) => size,
            None => tar_size(&header[124..136])?,
        };
        let padded = size.checked_next_multiple_of(BLOCK as u64)?;
        let mut content = Vec::new();
        if special && kind != b'g' {
            let read = data.by_ref().take(size.min(MAX_HEADER_BYTES));
            { read }.read_to_end(&mut content).ok()?;
            *read_so_far = read_so_far.saturating_add(content.len());
        }
        let rest = padded.checked_sub(content.len() as u64)?;
        data.seek(SeekFrom::Current(i64::try_from(rest).ok()?))
            .ok()?;
        match kind {
            b'L' => long_name = Some(text(&content)),
            b'K' => long_link = Some(text(&content)),
            b'x' => {
                for record in String::from_utf8_lossy(&content).lines() {
                    let field = record.split_once(' ').map_or(record, |(_, rest)| rest);
                    match field.split_once('=') {
                        Some(("path", value)) => long_name = Some(value.to_string()),
                        Some(("linkpath", value)) => long_link = Some(value.to_string()),
                        Some(("size", value)) => long_size = value.parse().ok(),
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
    }
    Some(false)
}

/// A tar header's size field: octal digits, or with its first bit set a binary number (GNU, for a file
/// of 8 GB or more).
fn tar_size(field: &[u8]) -> Option<u64> {
    let (first, rest) = field.split_first()?;
    if first & 0x80 != 0 {
        return rest.iter().try_fold(u64::from(first & 0x7f), |size, byte| {
            size.checked_mul(256)?.checked_add(u64::from(*byte))
        });
    }
    let digits = String::from_utf8_lossy(field);
    let digits = digits.trim_matches(['\0', ' ']);
    match digits.is_empty() {
        true => Some(0),
        false => u64::from_str_radix(digits, 8).ok(),
    }
}

/// The symbolic link entries of the zip `file` that `by` restores as links, read by seeking to its end
/// record and central directory, whatever stands before its first entry; and whether those are all. An
/// entry is a link where its mode, the high half of its external attributes, says so; its target is its
/// content, stored or deflated. Past `most` bytes of the directory, in a zip64 one, and for a link's
/// content compressed some other way or encrypted, not all are known. Last, the bytes it read. `None`
/// where there is no end record or no directory.
fn zip_links(
    file: &mut std::fs::File,
    by: Unpacker,
    most: usize,
) -> Option<(Vec<LinkEntry>, bool, usize)> {
    const END: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const CENTRAL: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
    /// The end record's own bytes, and the most its comment holds.
    const END_BYTES: u64 = 22;
    const MAX_COMMENT: u64 = 65_535;
    const LINK: u32 = 0o120_000;
    const TYPE: u32 = 0o170_000;
    let len = file.seek(SeekFrom::End(0)).ok()?;
    let tail_at = len.saturating_sub(END_BYTES + MAX_COMMENT);
    let mut tail = Vec::new();
    file.seek(SeekFrom::Start(tail_at)).ok()?;
    file.by_ref()
        .take(END_BYTES + MAX_COMMENT)
        .read_to_end(&mut tail)
        .ok()?;
    let last = tail.len().checked_sub(END_BYTES as usize)?;
    let end = (0..=last)
        .rev()
        .find(|at| tail.get(*at..at + 4) == Some(&END[..]))?;
    let count = usize::from(u16_at(&tail, end + 10)?);
    let size = u64::from(u32_at(&tail, end + 12)?);
    let offset = u64::from(u32_at(&tail, end + 16)?);
    if count == 0xffff || offset == 0xffff_ffff {
        return Some((Vec::new(), false, tail.len()));
    }
    // The directory ends where the end record starts; what stands before the archive moves it, and
    // every offset in it, by as much.
    let directory_at = (tail_at + end as u64).checked_sub(size)?;
    let moved = directory_at.checked_sub(offset)?;
    let mut data = Vec::new();
    file.seek(SeekFrom::Start(directory_at)).ok()?;
    file.by_ref()
        .take(size.min(most as u64))
        .read_to_end(&mut data)
        .ok()?;
    let read = tail.len() + data.len();
    let mut links = Vec::new();
    let mut all = true;
    let mut at = 0usize;
    for _ in 0..count {
        let entry = data.get(at..).filter(|entry| entry.starts_with(&CENTRAL));
        let Some(entry) = entry.filter(|entry| entry.len() >= 46) else {
            return Some((links, false, read));
        };
        let lens = [28, 30, 32].map(|field| u16_at(entry, field).map_or(0, usize::from));
        let mode = u32_at(entry, 38)? >> 16;
        if by.takes_links_from(entry[5]) && mode & TYPE == LINK {
            let name = entry.get(46..46 + lens[0]).unwrap_or_default();
            match zip_target(file, entry, moved) {
                Some(target) => links.push((entry_name(&String::from_utf8_lossy(name)), target)),
                None => all = false,
            }
        }
        at = lens.iter().fold(at + 46, |at, len| at + len);
    }
    Some((links, all, read))
}

/// The target of the link whose central directory entry is `entry`, in a zip that starts `moved` bytes
/// into `file`: its content, stored or deflated. `None` for one encrypted, compressed some other way or
/// malformed.
fn zip_target(file: &mut std::fs::File, entry: &[u8], moved: u64) -> Option<String> {
    const LOCAL: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
    const ENCRYPTED: u16 = 1;
    let stored = u32_at(entry, 20)?;
    let local = u64::from(u32_at(entry, 42)?).checked_add(moved)?;
    if u16_at(entry, 8)? & ENCRYPTED != 0 || stored as usize > MAX_ZIP_TARGET {
        return None;
    }
    let mut header = [0u8; 30];
    file.seek(SeekFrom::Start(local)).ok()?;
    file.read_exact(&mut header).ok()?;
    if !header.starts_with(&LOCAL) {
        return None;
    }
    let skip = u64::from(u16_at(&header, 26)?) + u64::from(u16_at(&header, 28)?);
    let mut body = Vec::new();
    file.seek(SeekFrom::Start(local.checked_add(30 + skip)?))
        .ok()?;
    file.by_ref()
        .take(u64::from(stored))
        .read_to_end(&mut body)
        .ok()?;
    let target = match u16_at(entry, 10)? {
        0 => body,
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(&body, MAX_ZIP_TARGET).ok()?,
        _ => return None,
    };
    Some(String::from_utf8_lossy(&target).into_owned())
}

/// The little-endian numbers of a zip's records.
fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// One word of a tar's arguments, or one letter of a cluster (`-xzf`, the old `xzf`), with its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TarArg<'a> {
    Short(char, Option<&'a str>),
    /// Without its dashes, as spelled: tar takes the start of a name for it.
    Long(&'a str, Option<&'a str>),
    Operand(&'a str),
}

impl TarArg<'_> {
    /// Whether it is the long option `name`, or a start of it that is no option itself.
    pub(crate) fn is_long(&self, name: &str) -> bool {
        matches!(self, TarArg::Long(spelled, _) if *spelled == name
            || (spelled.len() >= 3 && name.starts_with(spelled) && !TAR_VALUED.contains(spelled)))
    }
}

/// A tar's long options whose value is the next word when `=` gives none.
const TAR_VALUED: &[&str] = &[
    "cd",
    "directory",
    "exclude",
    "exclude-from",
    "file",
    "files-from",
    "format",
    "group",
    "mtime",
    "owner",
    "strip-components",
    "transform",
    "use-compress-program",
    "xform",
];

/// The arguments `words` of a tar, or of a pax, whose letters mean the same here: the value of an option
/// beside its letter (`-Cd`, `-s,^a,b,`), or in the next word, in the order of the letters.
pub(crate) fn tar_args<'a>(words: &[&'a str]) -> Vec<TarArg<'a>> {
    /// What `-H` names as a format for GNU tar; bsdtar's `-H` has no value.
    const FORMATS: &[&str] = &["gnu", "oldgnu", "pax", "posix", "ustar", "v7"];
    let mut out = Vec::new();
    let mut rest = words.iter().copied().enumerate().peekable();
    let mut operands_only = false;
    while let Some((at, word)) = rest.next() {
        if operands_only || word == "-" {
            out.push(TarArg::Operand(word));
            continue;
        }
        if word == "--" {
            operands_only = true;
            continue;
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let valued = || {
                TAR_VALUED
                    .iter()
                    .any(|v| *v == name || (name.len() >= 3 && v.starts_with(name)))
            };
            let value = match attached {
                None if valued() => rest.next().map(|(_, value)| value),
                attached => attached,
            };
            out.push(TarArg::Long(name, value));
            continue;
        }
        let dashed = word.starts_with('-');
        if !dashed && at > 0 {
            out.push(TarArg::Operand(word));
            continue;
        }
        let letters = word.trim_start_matches('-');
        for (i, letter) in letters.char_indices() {
            let attached = letters
                .get(i + letter.len_utf8()..)
                .filter(|rest| dashed && !rest.is_empty());
            let next = attached.or(rest.peek().map(|(_, word)| *word));
            let valued = match letter {
                'C' | 'I' | 'N' | 'T' | 'V' | 'X' | 'b' | 'f' | 'g' => true,
                'H' => next.is_some_and(|value| FORMATS.contains(&value)),
                's' => next.is_some_and(is_rename),
                _ => false,
            };
            if !valued {
                out.push(TarArg::Short(letter, None));
                continue;
            }
            if attached.is_none() {
                rest.next();
            }
            out.push(TarArg::Short(letter, next));
            if attached.is_some() {
                break;
            }
        }
    }
    out
}

/// Whether `text` is a rename as bsdtar's and pax's `-s` take it (`,old,new,flags`); GNU tar's `-s` has
/// no value.
pub(crate) fn is_rename(text: &str) -> bool {
    let Some(delimiter) = text.chars().next().filter(|c| !c.is_alphanumeric()) else {
        return false;
    };
    let body = &text[delimiter.len_utf8()..];
    let flags = until_delimiter(body, delimiter)
        .and_then(|(_, rest)| until_delimiter(rest, delimiter))
        .map(|(_, flags)| flags);
    delimiter != '-' && flags.is_some_and(|flags| flags.chars().all(|c| "bghHprRsS".contains(c)))
}

/// How an unpacker places what it unpacks: renames, leading folders it drops, whether it drops all
/// folders (`unzip -j`), and a folder it puts all in.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unpack {
    renames: Vec<Rename>,
    /// bsdtar applies the first rename that matches; GNU tar each in turn.
    first_only: bool,
    strip: usize,
    junk_paths: bool,
    /// GNU tar's `--one-top-level`: what is not below this folder already goes into it.
    top: Option<String>,
}

impl Unpack {
    /// A tar's options in `words` (its arguments), for what it unpacks or packs: bsdtar's `-s`, GNU
    /// tar's `--transform`/`--xform`, `--strip-components` and `--one-top-level`. `None` when a rename
    /// is one the hook does not read ([`Rename::parse`]).
    pub(crate) fn of_tar(words: &[&str]) -> Option<Unpack> {
        let mut unpack = Unpack::default();
        let args = tar_args(words);
        for arg in &args {
            match *arg {
                TarArg::Short('s', Some(rename)) => {
                    unpack.renames.push(Rename::parse(rename, false)?);
                    unpack.first_only = true;
                }
                TarArg::Long(name, value)
                    if name.len() >= 3
                        && ["transform", "xform"].iter().any(|n| n.starts_with(name)) =>
                {
                    let mut expression = value?;
                    while !expression.is_empty() {
                        let (rename, after) = Rename::parse_gnu(expression)?;
                        unpack.renames.push(rename);
                        expression = after;
                    }
                }
                TarArg::Long(name, value)
                    if name.len() >= 5 && "strip-components".starts_with(name) =>
                {
                    unpack.strip = value?.parse().ok()?;
                }
                TarArg::Long(name, value)
                    if name.len() >= 5 && "one-top-level".starts_with(name) =>
                {
                    let archive = args.iter().find_map(|arg| match *arg {
                        TarArg::Short('f', archive) => archive,
                        arg @ TarArg::Long(_, archive) if arg.is_long("file") => archive,
                        _ => None,
                    });
                    let top = value.or(archive.map(archive_stem))?;
                    unpack.top = Some(entry_name(top));
                }
                _ => {}
            }
        }
        Some(unpack)
    }

    /// unzip's placing options: `-j` drops all folders.
    pub(crate) fn of_unzip(line: &Unzip) -> Unpack {
        Unpack {
            junk_paths: line.junk_paths,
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
        let kept = match &self.top {
            Some(top) if !Path::new(&kept).starts_with(top) => format!("{top}/{kept}"),
            _ => kept,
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

/// The name GNU tar's `--one-top-level` makes of the archive `archive`: its own, without the endings of
/// an archive.
fn archive_stem(archive: &str) -> &str {
    let name = archive.rsplit('/').next().unwrap_or(archive);
    let ending = [
        ".gz", ".tgz", ".taz", ".Z", ".taZ", ".bz2", ".tbz", ".tbz2", ".tz2", ".lz", ".lzma",
        ".tlz", ".lzo", ".xz", ".txz", ".zst", ".tzst",
    ];
    let bare = ending.iter().find_map(|end| name.strip_suffix(end));
    let bare = bare.unwrap_or(name);
    bare.strip_suffix(".tar").unwrap_or(bare)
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
        // GNU's `x` flag makes the old part an extended expression.
        let extended = gnu && flags.contains('x');
        let mut rename = Rename {
            old: Bre::parse(&old, extended)?,
            new: replacement(&new, gnu)?,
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

/// The pieces of a replacement, in which `&` (`gnu`) or bsdtar's `~` stands for the match; `None` with a
/// back reference, and with GNU's `\U`, `\L`, `\u`, `\l` and `\E`, which change the case of what follows.
fn replacement(new: &str, gnu: bool) -> Option<Vec<Piece>> {
    let matched = if gnu { '&' } else { '~' };
    let mut out: Vec<Piece> = Vec::new();
    let mut text = String::new();
    let mut chars = new.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                d if d.is_ascii_digit() => return None,
                c if gnu && "ULulE".contains(c) => return None,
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
    /// `None` for a group, an interval, a back reference, an alternation or a character class, which an
    /// `extended` expression spells without a `\`.
    fn parse(pattern: &str, extended: bool) -> Option<Bre> {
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
                    if "123456789".contains(next) || (!extended && "(){}|+?".contains(next)) {
                        return None;
                    }
                    Atom::Char(next)
                }
                c if extended && "(){}|+?".contains(c) => return None,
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
    "cat", "pv", "gzip", "gunzip", "zcat", "gzcat", "pigz", "unpigz", "bzip2", "bunzip2", "bzcat",
    "xz", "unxz", "xzcat", "lzma", "unlzma", "zstd", "unzstd", "zstdcat", "lz4", "unlz4", "lz4cat",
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
/// `cat`, `pv` or a decompressor that writes to its output (`gunzip -c`, `gzip -dc`, `zcat`), and
/// `dd`'s `if=`. Empty for any other command.
pub(crate) fn emitted_files(cmd: &SimpleCommand) -> Vec<shell::Word> {
    let program = cmd.program();
    let args = cmd.words.get(1..).unwrap_or_default();
    let flags: String = args
        .iter()
        .filter_map(|w| w.text.strip_prefix('-').filter(|f| !f.starts_with('-')))
        .collect();
    let long = |name: &str| args.iter().any(|w| w.text == name);
    let to_output = match program.as_str() {
        "cat" | "pv" | "zcat" | "gzcat" | "bzcat" | "xzcat" | "zstdcat" | "lz4cat" => true,
        "gunzip" | "unxz" | "bunzip2" | "unzstd" | "unlz4" | "unpigz" => {
            flags.contains('c') || long("--stdout") || long("--to-stdout")
        }
        "gzip" | "xz" | "bzip2" | "zstd" | "lz4" | "pigz" => {
            (flags.contains('c') || long("--stdout") || long("--to-stdout"))
                && (flags.contains('d') || long("--decompress"))
        }
        "dd" if !args.iter().any(|w| w.text.starts_with("of=")) => {
            let from = args.iter().filter_map(|w| {
                let text = w.text.strip_prefix("if=")?.to_string();
                Some(shell::Word { text, ..w.clone() })
            });
            return from.collect();
        }
        _ => false,
    };
    match to_output {
        true => args
            .iter()
            .filter(|w| w.text != "-" && !w.text.starts_with('-'))
            .cloned()
            .collect(),
        false => Vec::new(),
    }
}

/// Whether `cmd` hands the file a redirect gives it on to its output ([`FILTERS`]):
/// `gunzip < a.tgz | tar -xf -`.
pub(crate) fn passes_input(cmd: &SimpleCommand) -> bool {
    FILTERS.contains(&cmd.program().as_str()) && !names_files(cmd)
}

/// For each command of `parsed`, the command whose output reaches its input through a pipe, through
/// filters that pass the bytes on ([`FILTERS`]): in `tar -cf - x | gzip | (cd d && tar -xf -)` the
/// last tar is fed by the first. A pipe into a subshell or group feeds the first command in it that
/// reads its input; one before it that reads none ([`READ_NO_INPUT`]) passes it on. The parse does
/// not tell `x | { cd d && tar -xf -; }` from `x | cd d && tar -xf -`, so both count as feeding the
/// tar, which in the second reads the session's input, not the pipe.
///
/// A pipe out of a subshell or group takes what each command in it writes, the last one counting
/// (`(cd s && tar -cf - x) | tar -xf -`, [`group_readers`]).
pub(crate) fn pipe_feeds(parsed: &Parsed) -> Vec<Option<usize>> {
    let count = parsed.commands.len();
    let mut direct: Vec<Option<usize>> = vec![None; count];
    for (step_at, step) in parsed.steps.iter().enumerate() {
        let Step::Run(from) = step else {
            continue;
        };
        let Some(streams) = parsed.streams_of(*from) else {
            continue;
        };
        let after = step_at + 1;
        let reader = match streams.pipes_out {
            true => first_reader(parsed, after),
            false if streams.written().next().is_some() || quiet(parsed, *from) => None,
            false => group_readers(parsed, after)
                .into_iter()
                .find_map(|start| first_reader(parsed, start)),
        };
        if let Some(reader) = reader {
            direct[reader] = Some(*from);
        }
    }
    // Through filters, to where the bytes started.
    let filter = |at: usize| parsed.commands.get(at).is_some_and(passes_input);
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

/// Whether the command at `at` of `parsed` reads nothing from its input ([`READ_NO_INPUT`]).
fn quiet(parsed: &Parsed, at: usize) -> bool {
    let program = parsed.commands.get(at).map(SimpleCommand::program);
    program.is_some_and(|program| READ_NO_INPUT.contains(&program.as_str()))
}

/// The first command from the step `start` on, where a pipe's reader starts, that reads the pipe.
fn first_reader(parsed: &Parsed, start: usize) -> Option<usize> {
    let pipes_in = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_in);
    let mut rest = parsed
        .steps
        .get(start..)?
        .iter()
        .filter(|s| !matches!(s, Step::Assign(_) | Step::Prefix(_)))
        .peekable();
    let subshell = matches!(rest.peek(), Some(Step::Enter { process: false, .. }));
    if subshell {
        rest.next();
    }
    let mut depth = 0usize;
    let mut first = true;
    for next in rest {
        match next {
            Step::Enter { .. } => depth += 1,
            Step::Leave if depth == 0 => return None,
            Step::Leave => depth -= 1,
            Step::Run(at) if depth == 0 => {
                // Outside a subshell the pipe reaches the next command only.
                if first && !subshell && !pipes_in(*at) {
                    return None;
                }
                if !first && pipes_in(*at) {
                    return None;
                }
                first = false;
                let streams = parsed.streams_of(*at);
                if streams.is_some_and(|s| s.read().next().is_some()) {
                    return None;
                }
                if quiet(parsed, *at) && streams.is_none_or(|s| !s.pipes_out) {
                    continue;
                }
                return Some(*at);
            }
            _ => {}
        }
    }
    None
}

/// The steps where the reader of a pipe may start that takes the output of a subshell or group, for a
/// command in it whose next step is `after` and that no pipe of its own takes the output of. In
/// `{ a; b; } | c` the parse gives `c` a pipe in and none before it a pipe out; of `(a) | (b)` and
/// `{ a; } | (b)` it tells no pipe, so each subshell after `a` may be its reader, as in `(a); (b)` too,
/// where `a` writes to the terminal.
fn group_readers(parsed: &Parsed, after: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut left = false;
    for (at, step) in parsed.steps.iter().enumerate().skip(after) {
        match step {
            Step::Enter { process, .. } => {
                if depth == 0 && !process {
                    out.push(at);
                }
                depth += 1;
            }
            Step::Leave if depth == 0 => left = true,
            Step::Leave => depth -= 1,
            Step::Run(next) if depth == 0 => {
                let streams = parsed.streams_of(*next);
                if streams.is_some_and(|s| s.pipes_in) {
                    out.push(at);
                    break;
                }
                // Past the subshell a command that no pipe feeds ends the pipeline; in the group, one
                // whose output its own pipe takes feeds the next.
                if left || streams.is_some_and(|s| s.pipes_out) {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

/// What an `unzip` is given ([`unzip_line`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Unzip {
    /// The archive, or a pattern unzip expands itself.
    pub(crate) archive: Option<shell::Word>,
    /// Where `-d` has it unpack.
    pub(crate) into: Option<shell::Word>,
    /// It writes what it unpacks to files: not when it lists, tests or prints (`-l`, `-t`, `-v`, `-Z`,
    /// `-z`, `-p`, `-c`).
    pub(crate) extracts: bool,
    junk_paths: bool,
}

/// The arguments `args` of an unzip: clusters of letters, in which `d`, `P`, `O` and `I` take the rest of
/// the word or the next one as their value (`-oqd d`, `-oqdd`, `-Ptest`); then the archive, the members
/// it takes, those it leaves out after `-x`, and `-d` once more.
pub(crate) fn unzip_line(args: &[shell::Word]) -> Unzip {
    let mut line = Unzip {
        extracts: true,
        ..Unzip::default()
    };
    let mut rest = args.iter();
    while let Some(word) = rest.next() {
        let Some(letters) = word.text.strip_prefix('-').filter(|l| !l.is_empty()) else {
            // What follows the archive is members and `-x`'s, up to a `-d`.
            line.archive.get_or_insert_with(|| word.clone());
            continue;
        };
        if line.archive.is_some() && !letters.starts_with('d') {
            continue;
        }
        for (at, letter) in letters.char_indices() {
            match letter {
                'd' | 'P' | 'O' | 'I' => {
                    let value = letters.get(at + 1..).filter(|rest| !rest.is_empty());
                    let value = match value {
                        Some(text) => Some(shell::Word {
                            text: text.to_string(),
                            ..word.clone()
                        }),
                        None => rest.next().cloned(),
                    };
                    if letter == 'd' {
                        line.into = value;
                    }
                    break;
                }
                'l' | 't' | 'v' | 'Z' | 'z' | 'p' | 'c' => line.extracts = false,
                'j' => line.junk_paths = true,
                _ => {}
            }
        }
    }
    line
}

/// The archive and the folder of `python3 -m tarfile -e a.tar [d]`, whose arguments are `args`.
pub(crate) fn tarfile_line(args: &[shell::Word]) -> Option<(shell::Word, shell::Word)> {
    module_line(args, "tarfile")
}

/// The same for Python's archive module `module`: `tarfile` or `zipfile`.
pub(crate) fn module_line(
    args: &[shell::Word],
    module: &str,
) -> Option<(shell::Word, shell::Word)> {
    let module = args.windows(2).position(|pair| {
        let [option, name] = pair else { return false };
        option.text == "-m" && name.text == module
    })?;
    let mut rest = args[module + 2..].iter();
    rest.find(|w| matches!(w.text.as_str(), "-e" | "--extract"))?;
    let mut operands = rest.filter(|w| !w.text.starts_with('-'));
    let archive = operands.next()?.clone();
    let into = operands.next().cloned();
    Some((archive, into.unwrap_or_else(|| shell::Word::spelled("."))))
}

/// What a `cpio` with the arguments `args` does with an archive, when it unpacks or passes files on:
/// the archive `-I` or `-F` names, for one that reads none from its input; and where it unpacks.
/// `None` when it packs or lists. What it packs or passes on is named on its input, which the hook does
/// not see.
pub(crate) fn cpio_line(args: &[shell::Word]) -> Option<(Option<shell::Word>, shell::Word)> {
    let (mut unpacks, mut passes, mut lists) = (false, false, false);
    let (mut archive, mut into, mut operand) = (None, None, None);
    let mut rest = args.iter();
    while let Some(word) = rest.next() {
        if let Some(long) = word.text.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(shell::Word::spelled(value))),
                None => (long, None),
            };
            match name {
                "extract" => unpacks = true,
                "pass-through" => passes = true,
                "list" => lists = true,
                "file" => archive = attached.or_else(|| rest.next().cloned()),
                "directory" => into = attached.or_else(|| rest.next().cloned()),
                _ => {}
            }
            continue;
        }
        let Some(letters) = word.text.strip_prefix('-') else {
            operand.get_or_insert_with(|| word.clone());
            continue;
        };
        for (at, letter) in letters.char_indices() {
            match letter {
                'i' => unpacks = true,
                'p' => passes = true,
                't' => lists = true,
                'C' | 'D' | 'E' | 'F' | 'H' | 'I' | 'M' | 'O' | 'R' => {
                    let value = letters.get(at + 1..).filter(|rest| !rest.is_empty());
                    let value = match value {
                        Some(value) => Some(shell::Word::spelled(value)),
                        None => rest.next().cloned(),
                    };
                    match letter {
                        'F' | 'I' => archive = value,
                        'D' => into = value,
                        _ => {}
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    let here = || shell::Word::spelled(".");
    match (lists, passes, unpacks) {
        (true, _, _) | (_, false, false) => None,
        (_, true, _) => Some((None, operand?)),
        (_, _, true) => Some((archive, into.unwrap_or_else(here))),
    }
}

/// The archives a `ditto` with the arguments `args` unpacks as zips, and where to:
/// `ditto -x -k a.zip d`, the flags also in one word (`-xk`). `None` for a copy, for `-c`, and
/// without `-k`, where it reads cpio, which the hook does not (issue #100).
pub(crate) fn ditto_zips(args: &[shell::Word]) -> Option<(Vec<&shell::Word>, &shell::Word)> {
    let (line, zip) = ditto_unpacks(args)?;
    zip.then_some(line)
}

/// The archives a `ditto -x` with the arguments `args` unpacks, and where to; and whether they are zips.
pub(crate) fn ditto_unpacks(
    args: &[shell::Word],
) -> Option<((Vec<&shell::Word>, &shell::Word), bool)> {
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
    (unpacks && !operands.is_empty()).then_some(((operands, into), zip))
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

    #[test]
    fn a_patch_in_gits_format_gives_the_links_it_adds() {
        let add =
            "diff --git a/d/l b/d/l\nnew file mode 120000\nindex 0..1\n--- /dev/null\n+++ b/d/l\n\
                   @@ -0,0 +1 @@\n+../to\n\\ No newline at end of file\n";
        let change =
            "diff --git a/l b/l\nindex 1..2 120000\n--- a/l\n+++ b/l\n@@ -1 +1 @@\n-old\n+new\n";
        let plain =
            "diff --git a/f b/f\nnew file mode 100644\n--- /dev/null\n+++ b/f\n@@ -0,0 +1,2 @@\n\
                     +new file mode 120000\n+x\n";
        let names = |strip, reversed| PatchNames { strip, reversed };
        let links = |text: &str, names| {
            let links = patch_links(text, names).into_iter();
            links
                .map(|(name, to)| format!("{name}>{to}"))
                .collect::<Vec<_>>()
        };
        let forward = names(Some(1), false);
        assert_eq!(links(add, forward), ["d/l>../to"]);
        assert_eq!(links(add, names(Some(2), false)), ["l>../to"]);
        assert_eq!(links(add, names(Some(0), false)), ["b/d/l>../to"]);
        assert_eq!(links(add, names(None, false)), ["l>../to"]);
        assert_eq!(links(change, forward), ["l>new"]);
        assert_eq!(links(change, names(Some(1), true)), ["l>old"]);
        assert_eq!(
            links(&format!("{plain}{add}{change}"), forward),
            ["d/l>../to", "l>new"]
        );
        // What a file holds is no header, and undoing an addition makes no link.
        assert!(links(plain, forward).is_empty());
        assert!(links(add, names(Some(1), true)).is_empty());
    }

    #[test]
    fn what_applies_a_patch_is_told_from_what_only_shows_it() {
        let read = |line: &str| {
            let parsed = shell::parse(line);
            let patch = patch_line(&parsed.commands[0])?;
            let files: Vec<&str> = patch.files.iter().map(|w| w.text.as_str()).collect();
            let names = patch.names;
            let strip = names
                .strip
                .map_or("-".to_string(), |strip| strip.to_string());
            Some(format!(
                "{} in {} p{strip} {}",
                files.join(","),
                patch.into.text,
                names.reversed
            ))
        };
        for (line, want) in [
            (
                "git apply a.patch b.patch",
                Some("a.patch,b.patch in . p1 false"),
            ),
            (
                "git -C d apply -p2 -R a.patch",
                Some("d/a.patch in d/. p2 true"),
            ),
            ("git apply --directory=d --index -", Some(" in d p1 false")),
            ("git am --3way a.patch", Some("a.patch in . p1 false")),
            ("patch -p1", Some(" in . p1 false")),
            ("patch f a.patch", Some("a.patch in . p- false")),
            ("patch -d d -i a.patch", Some("d/a.patch in d p- false")),
            ("git apply --check a.patch", None),
            ("git am --abort", None),
            ("git stash apply", None),
            ("git log -p", None),
            ("patch --dry-run -p1", None),
        ] {
            assert_eq!(read(line).as_deref(), want, "{line}");
        }
    }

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

    /// A zip made on the system `host` of `entries` (name, content, a link, deflated).
    fn zip(host: usize, entries: &[(&str, &str, bool, bool)]) -> Vec<u8> {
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
            central.extend(le16((host << 8) | 30));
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

    /// The link entries that `by` restores of an archive of the bytes `data`, and whether those are all.
    fn read(name: &str, data: &[u8], by: Unpacker) -> (Vec<LinkEntry>, bool) {
        let file = format!("sas-unpack-{name}-{}", std::process::id());
        let file = std::env::temp_dir().join(file);
        std::fs::write(&file, data).unwrap();
        let read = link_entries(&file, by, &mut Budget::default());
        std::fs::remove_file(&file).unwrap();
        match read {
            Entries::Links { links, all } => (links, all),
            Entries::Absent => panic!("{name} is there"),
        }
    }

    fn links(entries: &[(&str, &str)]) -> Vec<LinkEntry> {
        let owned = entries
            .iter()
            .map(|(name, to)| (name.to_string(), to.to_string()));
        owned.collect()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
        out.extend([0u8; 8]);
        out
    }

    /// A tar's link entries are read from its headers, plain or gzip, whatever its files hold; those
    /// before a cap or a malformed header count, and the reader says that they are not all. Another
    /// compression (issue #100) holds none the hook knows of.
    #[test]
    fn a_tars_link_entries_are_read_from_its_headers() {
        let mut tar = tar_header("./k", b'2', "/h/.ssh/id_ed25519", 0);
        tar.extend(tar_header("a.txt", b'0', "", 3));
        tar.extend(b"abc".iter().copied().chain([0u8; 509]));
        let first = tar.len();
        tar.extend(tar_header("rel", b'2', "../x", 0));
        let ends = tar.len();
        tar.extend([0u8; 1024]);
        let known = links(&[("k", "/h/.ssh/id_ed25519"), ("rel", "../x")]);
        let one = links(&[("k", "/h/.ssh/id_ed25519")]);
        let mut broken = tar.clone();
        broken[first] = b'z';
        let many: Vec<u8> = tar_header("k", b'2', "/h/.ssh/id_ed25519", 0)
            .into_iter()
            .chain((0..MAX_ARCHIVE_BYTES / 512).flat_map(|_| tar_header("f", b'0', "", 0)))
            .collect();
        // A file larger than what is read of a compressed archive, before a link.
        let mut large = tar_header("data.bin", b'0', "", MAX_ARCHIVE_BYTES + 512);
        large.extend(vec![b'7'; MAX_ARCHIVE_BYTES + 512]);
        large.extend(tar_header("k", b'2', "/h/.ssh/id_ed25519", 0));
        let zipped = gzip(&large);
        large.extend([0u8; 1024]);
        for (name, data, want) in [
            ("links.tar", tar.clone(), (known.clone(), true)),
            ("unended.tar", tar[..ends].to_vec(), (known.clone(), true)),
            ("empty.tar", Vec::new(), (Vec::new(), true)),
            ("large.tar", large, (one.clone(), true)),
            ("links.tgz", gzip(&tar), (known, true)),
            ("broken.tar", broken.clone(), (one.clone(), false)),
            ("broken.tgz", gzip(&broken), (one.clone(), false)),
            ("many.tar", many, (one, false)),
            ("large.tgz", zipped, (Vec::new(), false)),
            ("links.txz", b"\xfd7zXZ\0rest".to_vec(), (Vec::new(), true)),
            (
                "other.bin",
                b"not a tar at all".to_vec(),
                (Vec::new(), false),
            ),
        ] {
            assert_eq!(read(name, &data, Unpacker::Tar), want, "{name}");
        }
        let missing = std::env::temp_dir().join("sas-unpack-missing.tar");
        let mut budget = Budget::default();
        assert_eq!(
            link_entries(&missing, Unpacker::Tar, &mut budget),
            Entries::Absent
        );
    }

    /// Past what one line may read of its archives, one is read in no part; one it has read before
    /// costs nothing.
    #[test]
    fn a_line_has_one_budget_for_its_archives() {
        let dir = std::env::temp_dir().join(format!("sas-unpack-budget-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut tar = tar_header("k", b'2', "../x", 0);
        tar.extend([0u8; 1024]);
        for name in ["a.tar", "b.tar"] {
            std::fs::write(dir.join(name), &tar).unwrap();
        }
        let read =
            |name: &str, budget: &mut Budget| link_entries(&dir.join(name), Unpacker::Tar, budget);
        let all = Entries::Links {
            links: links(&[("k", "../x")]),
            all: true,
        };
        let mut budget = Budget::default();
        assert_eq!(read("a.tar", &mut budget), all);
        assert!(budget.bytes > 0);
        budget.bytes = MAX_LINE_BYTES;
        assert_eq!(read("a.tar", &mut budget), all);
        let part = Entries::Links {
            links: Vec::new(),
            all: false,
        };
        assert_eq!(read("b.tar", &mut budget), part);
        assert_eq!(read("b.tar", &mut Budget::default()), all);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A zip is read from its end record and central directory, whatever stands before its first
    /// entry, and gives the links that the unpacker takes from the system it was made on.
    #[test]
    fn a_zips_link_entries_are_read_from_its_central_directory() {
        let entries = [
            ("k", "/h/.ssh", true, false),
            ("d/kd", "/h/.aws", true, true),
            ("a.txt", "a\n", false, false),
        ];
        let unix = zip(3, &entries);
        let known = links(&[("k", "/h/.ssh"), ("d/kd", "/h/.aws")]);
        let led: Vec<u8> = b"#!/bin/sh\nexit 0\n"
            .iter()
            .chain(&unix)
            .copied()
            .collect();
        let central = |nth: usize| {
            let mut found = unix.windows(4).enumerate();
            let mut found = found.by_ref().filter(|(_, w)| *w == [0x50, 0x4b, 1, 2]);
            found.nth(nth).unwrap().0
        };
        // The second entry of the directory malformed: the first one counts.
        let mut broken = unix.clone();
        broken[central(1)] = 0;
        // The second link encrypted: its target is not known.
        let mut encrypted = unix.clone();
        encrypted[central(1) + 8] = 1;
        let one = links(&[("k", "/h/.ssh")]);
        let plain = zip(3, &[("a.txt", "a\n", false, false)]);
        for by in [Unpacker::Unzip, Unpacker::Tar, Unpacker::Ditto] {
            for (name, data, want) in [
                ("unix.zip", &unix, (known.clone(), true)),
                ("led.zip", &led, (known.clone(), true)),
                ("broken.zip", &broken, (one.clone(), false)),
                ("encrypted.zip", &encrypted, (one.clone(), false)),
                ("plain.zip", &plain, (Vec::new(), true)),
            ] {
                assert_eq!(read(name, data, by), want, "{name} {by:?}");
            }
            for (host, takes) in [(0, by == Unpacker::Ditto), (5, by != Unpacker::Tar)] {
                let want = match takes {
                    true => known.clone(),
                    false => Vec::new(),
                };
                let data = zip(host, &entries);
                // A name of its own: what is known of a file goes by its size and time.
                let name = format!("host-{host}.zip");
                assert_eq!(read(&name, &data, by), (want, true), "{host} {by:?}");
            }
        }
        assert_eq!(
            read("other.zip", b"no zip", Unpacker::Unzip),
            (Vec::new(), false)
        );
    }

    #[test]
    fn an_unzips_clusters_give_its_archive_and_folder() {
        for (line, want) in [
            ("-oq a.zip -d d", "a.zip d"),
            ("-oqd d a.zip", "a.zip d"),
            ("-oqdd a.zip", "a.zip d"),
            ("-Ptest -oq a.zip -d d", "a.zip d"),
            ("-P test a.zip", "a.zip -"),
            ("a.zip k -x l -d d", "a.zip d"),
            ("-dout a.zip", "a.zip out"),
            ("-l a.zip", "lists"),
            ("-p a.zip k", "lists"),
        ] {
            let words: Vec<shell::Word> = line.split(' ').map(shell::Word::spelled).collect();
            let read = unzip_line(&words);
            let text = |word: Option<shell::Word>| word.map_or("-".to_string(), |w| w.text);
            let got = match read.extracts {
                true => format!("{} {}", text(read.archive), text(read.into)),
                false => "lists".to_string(),
            };
            assert_eq!(got, want, "{line}");
        }
    }

    #[test]
    fn a_tars_options_give_their_values_in_any_spelling() {
        let args = |line: &str| {
            let words: Vec<&str> = line.split(' ').collect();
            let args = tar_args(&words).into_iter();
            let shown = args.map(|arg| match arg {
                TarArg::Short(letter, value) => format!("{letter}={}", value.unwrap_or("")),
                TarArg::Long(name, value) => format!("{name}={}", value.unwrap_or("")),
                TarArg::Operand(word) => word.to_string(),
            });
            shown.collect::<Vec<_>>().join(" ")
        };
        for (line, want) in [
            ("-xzf a.tgz -C d k", "x= z= f=a.tgz C=d k"),
            ("xfC a.tar d k", "x= f=a.tar C=d k"),
            ("-xvfa.tar -Cd", "x= v= f=a.tar C=d"),
            ("-xvs ,^k,m, -f a.tar", "x= v= s=,^k,m, f=a.tar"),
            ("-xf a.tar -s,^k,m,", "x= f=a.tar s=,^k,m,"),
            // GNU tar's `-s` and bsdtar's `-H` have no value.
            ("-xsf a.tar k", "x= s= f=a.tar k"),
            ("-cHf a.tar d", "c= H= f=a.tar d"),
            ("--file a.tar --cd=d -- -x", "file=a.tar cd=d -x"),
        ] {
            assert_eq!(args(line), want, "{line}");
        }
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
        let junk = ["-oqj", "a.zip"].map(shell::Word::spelled);
        let junk = Unpack::of_unzip(&unzip_line(&junk));
        assert_eq!(place(&junk, "d/e/k", "t").unwrap().0, "k");
        // Attached, and in a cluster.
        for words in [&["-xf", "a", "-s,^k,m,"][..], &["-xvs", ",^k,m,"]] {
            assert_eq!(place(&tar(words), "k", "t").unwrap().0, "m", "{words:?}");
        }
        // An extended expression spells a brace's literal with a `\`, and has no other meaning here.
        let extended = tar(&["--transform", r"s,^k\+,m,x"]);
        assert_eq!(place(&extended, "k+", "t").unwrap().0, "m");
        for (words, name, want) in [
            (&["--one-top-level=n", "-xf", "a.tar"][..], "k", "n/k"),
            (&["--one-top-level=n"], "n/k", "n/k"),
            (&["-xf", "dl/pkg.tar.gz", "--one-top-level"], "k", "pkg/k"),
        ] {
            assert_eq!(place(&tar(words), name, "t").unwrap().0, want, "{words:?}");
        }
        for words in [
            &["-s", r",\(a\),\1,"][..],
            &["-s", ",a,\\1,"],
            &["-s", ",[[:alpha:]],x,"],
            &["--transform", "s,a,b,i"],
            &["--transform", "s,^(k)$,m,x"],
            &["--transform", r"s,k,\U&,"],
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
        // A pack in a subshell or a group, with the unpack in one too or not.
        for (line, writer, reader) in [
            ("(cd s && tar -cf - x) | tar -xf - -C d", 1, 2),
            ("(cd s && tar -cf - x) | (cd d && tar -xf -)", 1, 3),
            ("(cd s; tar -cf - x; echo done) | (cd d; tar -xf -)", 1, 4),
            ("{ tar -cf - x; } | tar -xf - -C d", 0, 1),
            ("{ cd s && tar -cf - x; } | (cd d && tar -xf -)", 1, 3),
            ("(tar -cf - x) | gzip | tar -xzf - -C d", 0, 2),
            ("(tar -cf - x | gzip) | (cd d && tar -xzf -)", 0, 3),
        ] {
            assert_eq!(feeds(line)[reader], Some(writer), "{line}");
        }
        assert_eq!(feeds("(tar -cf - x > a.tar); (tar -xf -)")[1], None);
        assert_eq!(feeds("(cd s && make) && tar -xf - -C d")[2], None);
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

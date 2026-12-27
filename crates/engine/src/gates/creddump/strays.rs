//! ssh keys outside the ssh folder: a file with the name `ssh-keygen` gives a key (`id_ed25519`) that is there,
//! in no project of the session, is one wherever it lies (`~/backup/2024/id_ed25519`). It counts for a program
//! that shows, copies, packs or sends the files it is given ([`takes_files`]), as spelled out ([`named`]) and
//! as a finder picks it ([`below`]). A program that signs in with a key (`ssh -i`, `ssh-add`,
//! `ansible --private-key`), a delete, a new key and a key put into the ssh folder count for nothing here.

use std::path::{Path, PathBuf};

use super::{alternatives, expand_known, expanded, is_link, line_facts, pieces, resolve_all};
use super::{ENV_RELOCATORS, MAX_GLOB_MATCHES};
use crate::gates::{credpaths, envread, secrets, unknowns};

/// Programs beside the readers and the copiers that hand on what is in the files they are given.
const TAKERS: &[&str] = &[
    "7z", "7za", "age", "aws", "az", "base32", "basenc", "brotli", "bsdtar", "bzip2", "curl", "dd",
    "ditto", "fold", "gcloud", "gh", "gpg", "gsutil", "gtar", "gzip", "hexdump", "nc", "ncat",
    "openssl", "paste", "rclone", "rev", "s3cmd", "sftp", "split", "tar", "uniq", "uuencode",
    "wget", "xz", "zip", "zstd",
];

/// Most entries below a finder's start looked at for a key, those nearest it first.
const MAX_LOOKED_AT: usize = 16_384;

/// Whether `program` shows, copies, packs or sends the files it is given.
pub(super) fn takes_files(program: &str) -> bool {
    secrets::READER_COMMANDS.contains(&program)
        || ENV_RELOCATORS.contains(&program)
        || TAKERS.contains(&program)
}

/// The ssh key that the word `text` names, run in one of `cwds`: itself, through a link, or as a match of its
/// pattern. `splits`: the shell can split the word, so its braces are alternatives.
pub(super) fn named(text: &str, splits: bool, cwds: &[PathBuf]) -> Option<String> {
    let known = |piece: &str| -> Vec<String> {
        let forms = alternatives(piece, splits).into_iter();
        forms.flat_map(|form| expand_known(&form)).collect()
    };
    let words = pieces(text).into_iter().filter(|p| !p.starts_with('-'));
    let mut words = words
        .flat_map(known)
        .filter(|word| !word.contains(['$', '`']));
    words.find_map(|word| {
        let wild = word.contains(['*', '?', '[']);
        let places = resolve_all(&word, cwds).into_iter();
        let mut files = places.flat_map(|place| match wild {
            // Each match with where its links lead.
            true => {
                let matches = expanded(&place.to_string_lossy(), MAX_GLOB_MATCHES);
                let mut matches = matches.unwrap_or_default();
                matches.retain(|file| has_key_name(file));
                matches
            }
            false => vec![place],
        });
        files.any(|file| is_key(&file)).then(|| word.to_string())
    })
}

fn has_key_name(path: &Path) -> bool {
    unknowns::names_ssh_key(&path.to_string_lossy())
}

/// Whether there is a file at `path`, by its own name or the one a link leads to a key, outside the project.
fn is_key(path: &Path) -> bool {
    if !has_key_name(path) && !is_link(path) {
        return false;
    }
    let Ok(real) = crate::localfs::canonicalize(path) else {
        return false;
    };
    (has_key_name(path) || has_key_name(&real))
        && crate::localfs::is_file(&real)
        && !in_project(&real)
}

/// Whether `real`, without links, is in the session's project, wherever the line goes.
fn in_project(real: &Path) -> bool {
    let cwd = line_facts(|line| line.project.clone());
    let root = cwd.and_then(|cwd| envread::session_root(&cwd));
    root.is_some_and(|root| real.starts_with(root))
}

/// The ssh key that a finder which starts at `start` picks by the name or the last part of the path `part`: one that is there below, or a home's own where the start is a home or above one, too
/// large to look through, or where the look ends before all of a name that only keys have is ruled out.
pub(super) fn below(start: &Path, part: &str) -> Option<PathBuf> {
    // fd takes a name with text on both sides of it (`*id_ed25519*`).
    let spelled = part.trim_start_matches('*');
    let narrow = spelled
        .strip_prefix("id_")
        .is_some_and(|kind| kind.starts_with(|c: char| c.is_ascii_alphanumeric()));
    if !unknowns::spells_ssh_key(spelled) || !(narrow || spelled == part) {
        return None;
    }
    let start = crate::localfs::canonicalize(start).ok()?;
    let homes = credpaths::home_dirs().into_iter();
    let mut homes = homes.filter_map(|home| crate::localfs::canonicalize(home).ok());
    let own = |home: &PathBuf| home.join(".ssh").join(part);
    if let Some(home) = homes.find(|home| home.starts_with(&start)) {
        return Some(own(&home));
    }
    let pattern = glob::Pattern::new(part).ok()?;
    let entries = crate::localfs::below_once(&start, MAX_LOOKED_AT);
    let found = entries.iter().find_map(|entry| {
        let name = entry.rel.file_name()?.to_string_lossy();
        let path = start.join(&entry.rel);
        (pattern.matches(&name) && has_key_name(&path) && is_key(&path)).then_some(path)
    });
    let ran_out = entries.len() >= MAX_LOOKED_AT && narrow;
    found.or_else(|| {
        let home = credpaths::home_dirs().into_iter().next();
        ran_out.then(|| home.as_ref().map(own)).flatten()
    })
}

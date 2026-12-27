//! A folder that goes to a cloud store: `aws s3 sync|cp|mv`, `gsutil cp|mv|rsync`, `gcloud storage
//! cp|mv|rsync` and `rclone copy|sync|move`, each with what its own filters take and leave out. What is
//! in it is looked at as for `scp -r` ([`super::folders`]).

use super::folders::{read_patterns, Sent};
use super::{parse_url, positionals};
use crate::gates::{copyargs, envread};
use std::path::Path;

/// One filter of a store's copy: what it takes, or leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Filter {
    takes: bool,
    /// A pattern whose `*` stands for `/` too.
    pattern: String,
    /// It is matched on all of the path below the source, not on the end of it.
    anchored: bool,
}

impl Filter {
    fn of(takes: bool, pattern: &str, anchored: bool) -> Filter {
        let anchored = anchored || pattern.starts_with('/');
        let pattern = pattern.trim_start_matches('/').replace("**", "*");
        Filter {
            takes,
            pattern,
            anchored,
        }
    }

    fn fits(&self, below: &str) -> bool {
        let Ok(pattern) = glob::Pattern::new(&self.pattern) else {
            return false;
        };
        let starts = below.match_indices('/').map(|(at, _)| at + 1);
        let mut ends = std::iter::once(0).chain(starts.filter(|_| !self.anchored));
        ends.any(|at| pattern.matches(&below[at..]))
    }
}

/// Whether `filters`, the last that fits deciding, take the file `below` the source; without one that
/// fits it goes along.
pub(super) fn take(filters: &[Filter], below: &Path) -> bool {
    let below = below.to_string_lossy().replace('\\', "/");
    let fits = filters.iter().rev().find(|filter| filter.fits(&below));
    fits.is_none_or(|filter| filter.takes)
}

/// The options of `aws` that take the next word.
const AWS_VALUES: &[&str] = &[
    "--acl",
    "--ca-bundle",
    "--cache-control",
    "--cli-connect-timeout",
    "--cli-read-timeout",
    "--color",
    "--content-disposition",
    "--content-encoding",
    "--content-language",
    "--content-type",
    "--copy-props",
    "--endpoint-url",
    "--exclude",
    "--expires",
    "--grants",
    "--include",
    "--metadata",
    "--metadata-directive",
    "--output",
    "--page-size",
    "--profile",
    "--query",
    "--region",
    "--request-payer",
    "--source-region",
    "--sse",
    "--sse-c",
    "--sse-c-key",
    "--sse-kms-key-id",
    "--storage-class",
    "--website-redirect",
];

/// `aws s3 sync|cp|mv SRC s3://bucket/x`: `--exclude` and `--include` count in the order given.
fn aws(words: &[&str]) -> Option<Sent> {
    let mut filters = Vec::new();
    let mut here = false;
    let operands = positionals(words, AWS_VALUES, |flag, value| match (flag, value) {
        ("--exclude", Some(pattern)) => filters.push(Filter::of(false, pattern, true)),
        ("--include", Some(pattern)) => filters.push(Filter::of(true, pattern, true)),
        // MinIO or LocalStack on this machine.
        ("--endpoint-url", Some(url)) => {
            here = parse_url(url).is_some_and(|dest| envread::is_this_machine(&dest.host));
        }
        _ => {}
    });
    match operands[..] {
        ["s3", "sync" | "cp" | "mv", from, to] if !here => to_store(&[from], to, filters),
        _ => None,
    }
}

/// `gsutil [-m] cp|mv|rsync SRC... gs://bucket/x`; rsync leaves out by a regular expression.
fn gsutil(words: &[&str]) -> Option<Sent> {
    let mut filters = Vec::new();
    let values = &[
        "-o", "-h", "-u", "-i", "-x", "-y", "-s", "-L", "-z", "-j", "-a",
    ];
    let operands = positionals(words, values, |flag, value| {
        if matches!(flag, "-x" | "-y") {
            filters.extend(value.into_iter().flat_map(left_out_by));
        }
    });
    match operands[..] {
        ["cp" | "mv" | "rsync", ref from @ .., to] => to_store(from, to, filters),
        _ => None,
    }
}

/// `gcloud storage cp|mv|rsync SRC... gs://bucket/x`.
fn gcloud(words: &[&str]) -> Option<Sent> {
    let mut filters = Vec::new();
    let values = &[
        "--project",
        "--account",
        "--configuration",
        "--exclude",
        "--cache-control",
        "--content-type",
        "--storage-class",
        "--billing-project",
        "--format",
        "--verbosity",
    ];
    let operands = positionals(words, values, |flag, value| {
        if flag == "--exclude" {
            filters.extend(value.into_iter().flat_map(left_out_by));
        }
    });
    match operands[..] {
        ["storage", "cp" | "mv" | "rsync", ref from @ .., to] => to_store(from, to, filters),
        _ => None,
    }
}

/// `rclone copy|sync|move SRC remote:path`, run in `dir`: the first filter that fits decides, and with
/// `--include` or a list of files nothing else goes along. The files with its filters are read.
fn rclone(words: &[&str], dir: &Path) -> Option<Sent> {
    let mut filters = Vec::new();
    let mut only = false;
    let values = &[
        "--exclude",
        "--include",
        "--filter",
        "-f",
        "--exclude-from",
        "--include-from",
        "--filter-from",
        "--files-from",
        "--config",
        "--transfers",
        "--checkers",
        "--bwlimit",
        "--log-file",
        "--log-level",
        "--max-age",
        "--min-age",
        "--max-size",
        "--min-size",
        "--retries",
        "--backup-dir",
        "--suffix",
        "--stats",
        "--timeout",
    ];
    let operands = positionals(words, values, |flag, value| {
        let value = value.unwrap_or_default().trim();
        match flag {
            "--exclude" => filters.push(Filter::of(false, value, false)),
            "--include" => {
                only = true;
                filters.push(Filter::of(true, value, false));
            }
            "-f" | "--filter" => filters.extend(rule(value)),
            "--exclude-from" | "--include-from" | "--filter-from" | "--files-from" => {
                let lines = read_patterns(dir, value).unwrap_or_default();
                only |= !lines.is_empty() && matches!(flag, "--include-from" | "--files-from");
                filters.extend(lines.iter().filter_map(|line| match flag {
                    "--exclude-from" => Some(Filter::of(false, line, false)),
                    "--include-from" => Some(Filter::of(true, line, false)),
                    "--files-from" => Some(Filter::of(true, line, true)),
                    _ => rule(line),
                }));
            }
            _ => {}
        }
    });
    if only {
        filters.push(Filter::of(false, "*", false));
    }
    filters.reverse();
    match operands[..] {
        ["copy" | "sync" | "move" | "copyto" | "moveto" | "bisync", from, to] => {
            to_store(&[from], to, filters)
        }
        _ => None,
    }
}

/// A filter rule of rclone's: `- .env`, `+ *.html`.
fn rule(text: &str) -> Option<Filter> {
    match text.split_once(' ') {
        Some(("-", pattern)) => Some(Filter::of(false, pattern.trim(), false)),
        Some(("+", pattern)) => Some(Filter::of(true, pattern.trim(), false)),
        _ => None,
    }
}

/// The sources `from` that go to the store or remote `to` through `filters`; none for a copy from it, or
/// between two folders of this machine.
fn to_store(from: &[&str], to: &str, filters: Vec<Filter>) -> Option<Sent> {
    let away = |word: &str| copyargs::remote_path(word).is_some();
    let paths: Vec<String> = from
        .iter()
        .filter(|word| !away(word) && **word != "-")
        .map(|word| word.to_string())
        .collect();
    (away(to) && !paths.is_empty()).then(|| Sent {
        paths,
        filters,
        host: to.to_string(),
        ..Sent::default()
    })
}

/// What the regular expression `text` leaves out, as patterns: each of its alternatives, `.*` as `*`.
fn left_out_by(text: &str) -> Vec<Filter> {
    let parts = text.trim_matches(['(', ')']).split('|');
    parts
        .map(|part| {
            let ends = !part.ends_with('$');
            let part = part.trim_start_matches('^').trim_end_matches('$');
            let part = part
                .replace(".*", "*")
                .replace("\\.", ".")
                .replace(['\\', '^'], "");
            let part = match ends {
                true => format!("{part}*"),
                false => part,
            };
            Filter::of(false, &part, true)
        })
        .collect()
}

/// What `program` with `words`, run in `dir`, sends to a cloud store.
pub(super) fn sent(program: &str, words: &[&str], dir: &Path) -> Option<Sent> {
    match program {
        "aws" => aws(words),
        "gsutil" => gsutil(words),
        "gcloud" => gcloud(words),
        "rclone" => rclone(words, dir),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the line sends `.env` and `app/.env` of its source; `None` where it sends no folder.
    fn takes(line: &str) -> Option<(bool, bool)> {
        let parsed = crate::context::shell::parse(line);
        let words: Vec<&str> = parsed.commands[0]
            .words
            .iter()
            .map(|w| w.text.as_str())
            .collect();
        let sent = sent(words[0], &words[1..], Path::new("/nonexistent-folders"))?;
        let take = |below: &str| take(&sent.filters, Path::new(below));
        Some((take(".env"), take("app/.env")))
    }

    #[test]
    fn each_programs_filters_are_read_its_own_way() {
        for (line, want) in [
            ("aws s3 sync . s3://b", Some((true, true))),
            ("aws s3 sync . s3://b --exclude .env", Some((false, true))),
            (
                "aws s3 sync . s3://b --exclude '*.env*'",
                Some((false, false)),
            ),
            (
                "aws s3 cp . s3://b --recursive --exclude '*' --include '*.html'",
                Some((false, false)),
            ),
            (
                "aws s3 sync . s3://b --include '*.env' --exclude '*'",
                Some((false, false)),
            ),
            (
                "aws s3 sync . s3://b --exclude '*' --include 'app/*'",
                Some((false, true)),
            ),
            (
                "aws --profile p s3 sync --delete . s3://b",
                Some((true, true)),
            ),
            ("aws s3 sync s3://b .", None),
            (
                "aws s3 sync . s3://b --endpoint-url http://localhost:9000",
                None,
            ),
            ("aws s3 ls s3://b", None),
            ("gsutil -m cp -r . gs://b", Some((true, true))),
            (
                "gsutil -m rsync -r -x '.*\\.env$' . gs://b",
                Some((false, false)),
            ),
            (
                "gsutil -m rsync -r -x '^\\.env$|^\\.git/' . gs://b",
                Some((false, true)),
            ),
            ("gsutil cp gs://b/x .", None),
            (
                "gcloud storage rsync -r --exclude='.*\\.env$' . gs://b",
                Some((false, false)),
            ),
            ("gcloud run deploy app --source .", None),
            ("rclone copy . r:x", Some((true, true))),
            ("rclone sync . r:x --exclude .env", Some((false, false))),
            ("rclone sync . r:x --exclude /.env", Some((false, true))),
            ("rclone copy . r:x --include '*.html'", Some((false, false))),
            (
                "rclone copy . r:x --filter '- .env*' --filter '+ **'",
                Some((false, false)),
            ),
            ("rclone copy . /mnt/backup", None),
            ("rclone copy r:x .", None),
        ] {
            assert_eq!(takes(line), want, "{line}");
        }
    }
}

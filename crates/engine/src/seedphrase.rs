//! BIP-39 seed-phrase detection, shared by output redaction ([`crate::redact`]) and the
//! prompt guard ([`crate::promptguard`]).
//!
//! A *token* is a maximal run of ASCII letters; a *list word* is a token in the BIP-39 English
//! list ([`crate::bip39`]), in any case. Tokens join into a run when the bytes between them
//! are a *joiner*: whitespace, `,` `"` `'` `[` `]`, and numbering (`12.` `3)` `4:`), at most
//! [`MAX_GAP`] bytes. Three kinds of run are tracked at once:
//!
//! - **line run**: list words joined by joiners without a newline;
//! - **list run**: list words joined by joiners, newlines included;
//! - **phrase-shaped run**: tokens of 3 to 8 letters (list words, or lowercase non-list words),
//!   joined by joiners.
//!
//! A span is a seed phrase when:
//!
//! - **bare (checksum)**: a line run of at most [`MAX_RUN`] words, or a list run of at most
//!   [`MAX_RUN`] words that spans lines, has exactly 12/15/18/21/24 words and its checksum
//!   validates; or it has at most 18 words and a checksum-valid window sits with at most
//!   [`WINDOW_SLACK`] extra words on each side, the window having at least [`MIN_DISTINCT`]
//!   distinct words. Each line is judged on its own, however long the list run around it.
//! - **keyword**: a keyword ([`KEYWORDS`], whole word, optional plural, camelCase and `_` parts
//!   count) lies outside the run, at most [`KEYWORD_DISTANCE`] bytes before or after it, and the
//!   run is a list run of 12 to [`MAX_RUN`] words, or a phrase-shaped run of 12 to [`MAX_RUN`]
//!   tokens with at most one in six off the list (typos). A keyword among the first or last 3
//!   tokens of a run is cut off the run and counts as outside it (`seed phrase session twin …`).
//!   Words off the English list (another language's list, made-up words) never make a phrase,
//!   so prose of short lowercase words beside `seeds` or `secret` stays.
//!
//! Output redaction ([`find`]) also reads other layouts, by the checksum only:
//!
//! - **dashes and tables**: a line run and a list run whose joiners may also be a single `-`
//!   between two words (`session-twin-…`) or hold `|` (`| 1 | session |`, a Markdown table);
//! - **columns**: a multi-line list run whose checksum fails in reading order is tried in the
//!   order its numbers give (`1.` … `12.`, each once), and read down its columns when every line
//!   holds the same number of words, two or more.
//!
//! The keyword rules and these layouts are for output redaction; the prompt guard uses
//! [`find_checksummed`]. A list run or line longer than [`MAX_RUN`] is a wordlist dump. Work is
//! linear in the text plus at most [`MAX_EXACT_TESTS`] + [`MAX_WINDOW_TESTS`] checksums for the
//! plain joiners, as many again for the wider ones, and [`MAX_ORDER_TESTS`] for the columns, which
//! cover every run a payload of `MAX_SCAN_BYTES` can hold; each tracker keeps at most `MAX_RUN + 1`
//! tokens.

use crate::bip39;

/// Longest run treated as a phrase candidate; longer list runs are wordlist dumps.
pub const MAX_RUN: usize = 48;
/// Extra list words allowed on each side of a checksum window.
pub const WINDOW_SLACK: usize = 3;
/// Distinct words a checksum window with extra words around it must have.
pub const MIN_DISTINCT: usize = 8;
/// Longest joiner between two words of a run, in bytes.
pub const MAX_GAP: usize = 16;
/// Exact-length checksum tests per text. A judged run has at least 12 tokens of at least 4
/// bytes each (word and joiner), and at most two judged runs (a line and a multi-line list run)
/// can share bytes, so a `MAX_SCAN_BYTES` payload holds at most `MAX_SCAN_BYTES / 24` of them.
pub const MAX_EXACT_TESTS: usize = crate::redact::MAX_SCAN_BYTES / 24;
/// Window checksum tests per text: at most 5 per judged run of 13 to 18 words (see
/// [`Scan::checksum_candidate`]), so `MAX_SCAN_BYTES / 4` covers the largest payload too.
pub const MAX_WINDOW_TESTS: usize = crate::redact::MAX_SCAN_BYTES / 4;
/// Column-order checksum tests per text: at most two per judged multi-line list run, of the plain
/// and of the wider joiners, and such a run takes at least 48 bytes.
pub const MAX_ORDER_TESTS: usize = crate::redact::MAX_SCAN_BYTES / 8;
/// Words that make a nearby run a phrase without a checksum.
pub const KEYWORDS: [&str; 5] = ["mnemonic", "seed", "phrase", "recovery", "secret"];
/// Farthest a keyword may sit from a run, in bytes between them, for the keyword rules: enough
/// for `seed phrase: …`, `"mnemonic": "…"` and `solana-keygen`'s line before the phrase.
pub const KEYWORD_DISTANCE: usize = 64;

/// Every seed phrase in `text`, as sorted, non-overlapping `[start, end)` byte ranges.
pub fn find(text: &str) -> Vec<(usize, usize)> {
    find_with(text, None, true)
}

/// The checksum-validated phrases of [`find`] only (no keyword rules), with spaces, commas,
/// quotes, brackets and numbering between the words, in reading order, for the prompt guard:
/// blocking a prompt costs far more than redacting a few words of output.
pub fn find_checksummed(text: &str) -> Vec<(usize, usize)> {
    find_with(text, Some(Vec::new()), false)
}

/// [`find`], with the keyword spans given (`Some(vec![])`: no keyword anywhere) or computed, and
/// with the other `layouts` or without.
fn find_with(
    text: &str,
    keywords: Option<Vec<(usize, usize)>>,
    layouts: bool,
) -> Vec<(usize, usize)> {
    let mut scan = Scan {
        text: text.as_bytes(),
        spans: Vec::new(),
        budgets: [
            MAX_EXACT_TESTS,
            MAX_WINDOW_TESTS,
            MAX_EXACT_TESTS,
            MAX_WINDOW_TESTS,
            MAX_ORDER_TESTS,
        ],
        keywords,
        layouts,
    };
    let mut line = Run::default();
    let mut list = Run::default();
    let mut shaped = Run::default();
    let mut wide_line = Run::default();
    let mut wide_list = Run::default();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let word = &bytes[start..i];
        let tok = Tok {
            start,
            end: i,
            idx: text.get(start..i).and_then(bip39::index),
        };
        let lower_shape = (3..=8).contains(&word.len()) && word.iter().all(u8::is_ascii_lowercase);
        let joiner_ok = |run: &Run| {
            run.last_end
                .and_then(|end| bytes.get(end..start))
                .is_some_and(is_joiner)
        };
        let same_line = |run: &Run| {
            run.last_end
                .and_then(|end| bytes.get(end..start))
                .is_some_and(|gap| is_joiner(gap) && !gap.contains(&b'\n'))
        };

        let ok = tok.idx.is_some();
        let join = same_line(&line);
        scan.feed(&mut line, tok, ok, join, Kind::Line);
        let join = joiner_ok(&list);
        scan.feed(&mut list, tok, ok, join, Kind::List);
        let ok = tok.idx.is_some() || lower_shape;
        let join = joiner_ok(&shaped);
        scan.feed(&mut shaped, tok, ok, join, Kind::Shaped);
        if layouts {
            let gap = |run: &Run| run.last_end.and_then(|end| bytes.get(end..start));
            let ok = tok.idx.is_some();
            let join = gap(&wide_line).is_some_and(|g| is_wide_joiner(g) && !g.contains(&b'\n'));
            scan.feed(&mut wide_line, tok, ok, join, Kind::WideLine);
            let join = gap(&wide_list).is_some_and(is_wide_joiner);
            scan.feed(&mut wide_list, tok, ok, join, Kind::WideList);
        }
    }
    scan.flush(&mut line, Kind::Line);
    scan.flush(&mut list, Kind::List);
    scan.flush(&mut shaped, Kind::Shaped);
    scan.flush(&mut wide_line, Kind::WideLine);
    scan.flush(&mut wide_list, Kind::WideList);
    merge(scan.spans)
}

/// Whether the bytes between two words may join them into one run.
fn is_joiner(gap: &[u8]) -> bool {
    joins(gap, false)
}

/// [`is_joiner`], or a single `-` (`session-twin`), or a joiner that also holds `|` (a Markdown
/// table's `| 2 |`): the wider joiners of [`find`]'s other layouts.
fn is_wide_joiner(gap: &[u8]) -> bool {
    gap == b"-" || joins(gap, true)
}

/// [`is_joiner`], with `|` allowed or not.
fn joins(gap: &[u8], pipes: bool) -> bool {
    if gap.is_empty() || gap.len() > MAX_GAP {
        return false;
    }
    let mut prev_digit = false;
    for &b in gap {
        let ok = b.is_ascii_whitespace()
            || matches!(b, b',' | b'"' | b'\'' | b'[' | b']')
            || b.is_ascii_digit()
            || (pipes && b == b'|')
            || (prev_digit && matches!(b, b'.' | b')' | b':'));
        if !ok {
            return false;
        }
        prev_digit = b.is_ascii_digit();
    }
    true
}

/// The number written before the word at `at`, as numbering writes it (`7.`, `7)`, `7:`, `| 7 |`),
/// within [`MAX_GAP`] bytes.
fn number_before(text: &[u8], at: usize) -> Option<usize> {
    let from = at.saturating_sub(MAX_GAP);
    let skip = |mut i: usize| {
        while i > from && matches!(text[i - 1], b' ' | b'\t' | b'|') {
            i -= 1;
        }
        i
    };
    let mut i = skip(at);
    if i > from && matches!(text[i - 1], b'.' | b')' | b':') {
        i = skip(i - 1);
    }
    let end = i;
    while i > from && end - i < 2 && text[i - 1].is_ascii_digit() {
        i -= 1;
    }
    let glued = i
        .checked_sub(1)
        .is_some_and(|before| text[before].is_ascii_alphanumeric());
    if i == end || glued {
        return None;
    }
    std::str::from_utf8(&text[i..end]).ok()?.parse().ok()
}

#[derive(Clone, Copy)]
struct Tok {
    start: usize,
    end: usize,
    idx: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Line,
    List,
    Shaped,
    /// A line run with the wider joiners ([`is_wide_joiner`]).
    WideLine,
    /// A list run with the wider joiners.
    WideList,
}

/// The checksum budgets of a [`Scan`]: exact lengths and windows, for the plain joiners and for
/// the wider ones, and column orders.
#[derive(Clone, Copy)]
enum Budget {
    Exact = 0,
    Window = 1,
    WideExact = 2,
    WideWindow = 3,
    Order = 4,
}

/// One run being built. Only the first `MAX_RUN + 1` tokens are kept; past that the run is
/// too long for every rule.
#[derive(Default)]
struct Run {
    toks: Vec<Tok>,
    count: usize,
    end: usize,
    last_end: Option<usize>,
    /// Whether a joiner inside the run holds a newline.
    multiline: bool,
    /// Whether a joiner inside the run is a wider one only ([`is_wide_joiner`]).
    wide: bool,
}

impl Run {
    fn push(&mut self, tok: Tok, text: &[u8]) {
        if let Some(gap) = self.last_end.and_then(|end| text.get(end..tok.start)) {
            self.multiline |= gap.contains(&b'\n');
            self.wide |= !is_joiner(gap);
        }
        if self.toks.len() <= MAX_RUN {
            self.toks.push(tok);
        }
        self.count += 1;
        self.end = tok.end;
        self.last_end = Some(tok.end);
    }
}

struct Scan<'a> {
    text: &'a [u8],
    spans: Vec<(usize, usize)>,
    /// The checksum tests left, by [`Budget`].
    budgets: [usize; 5],
    /// Every keyword's `[start, end)` in the text, in order, computed on first use.
    keywords: Option<Vec<(usize, usize)>>,
    /// Whether the other layouts are read: the wider joiners and the columns.
    layouts: bool,
}

impl Scan<'_> {
    fn feed(&mut self, run: &mut Run, tok: Tok, qualifies: bool, joins: bool, kind: Kind) {
        if !qualifies {
            self.flush(run, kind);
            return;
        }
        if run.count > 0 && !joins {
            self.flush(run, kind);
        }
        run.push(tok, self.text);
    }

    fn flush(&mut self, run: &mut Run, kind: Kind) {
        if run.count >= 12 {
            self.judge(run, kind);
        }
        *run = Run::default();
    }

    fn judge(&mut self, run: &Run, kind: Kind) {
        match kind {
            Kind::Line => {
                if run.count <= MAX_RUN {
                    self.checksum(&run.toks, false);
                }
            }
            Kind::List => {
                if run.count > MAX_RUN {
                    return;
                }
                let toks = self.trim_keywords(&run.toks);
                let keyed = toks.len() >= 12 && {
                    let (a, b) = span_of(toks);
                    self.keyword_near(a, b)
                };
                if keyed {
                    self.spans.push(span_of(toks));
                } else if run.multiline && !self.checksum(&run.toks, false) && self.layouts {
                    self.columns(&run.toks);
                }
            }
            // Only a run that a wider joiner makes: the others are judged as a line or a list.
            Kind::WideLine => {
                if run.wide && run.count <= MAX_RUN {
                    self.checksum(&run.toks, true);
                }
            }
            Kind::WideList => {
                if run.wide
                    && run.multiline
                    && run.count <= MAX_RUN
                    && !self.checksum(&run.toks, true)
                {
                    self.columns(&run.toks);
                }
            }
            Kind::Shaped => {
                if run.count > MAX_RUN {
                    return;
                }
                let toks = self.trim_keywords(&run.toks);
                let non_list = toks.iter().filter(|t| t.idx.is_none()).count();
                if toks.len() >= 12 && non_list * 6 <= toks.len() {
                    let (a, b) = span_of(toks);
                    if self.keyword_near(a, b) {
                        self.spans.push((a, b));
                    }
                }
            }
        }
    }

    /// `toks` without a keyword among its first or last 3 tokens (and the tokens before or
    /// after that keyword), so `seed phrase <words>` counts its keywords as outside the run.
    fn trim_keywords<'t>(&self, toks: &'t [Tok]) -> &'t [Tok] {
        let is_kw = |t: &Tok| {
            self.text
                .get(t.start..t.end)
                .is_some_and(|w| !keyword_spans(w).is_empty())
        };
        let n = toks.len();
        let from = toks.iter().take(3).rposition(is_kw).map_or(0, |i| i + 1);
        let to = (n.saturating_sub(3).max(from)..n)
            .find(|&i| toks.get(i).is_some_and(is_kw))
            .unwrap_or(n);
        toks.get(from..to).unwrap_or(&[])
    }

    /// Checksum `toks` as one candidate and record a phrase it holds; `wide` for a run of the
    /// wider joiners. Whether all of `toks` is that phrase: a window of them can validate by
    /// chance, and the columns are still read then.
    fn checksum(&mut self, toks: &[Tok], wide: bool) -> bool {
        if let Some((a, b)) = self.checksum_candidate(toks, wide) {
            if let (Some(first), Some(last)) = (toks.get(a), toks.get(b.wrapping_sub(1))) {
                self.spans.push((first.start, last.end));
                return (a, b) == (0, toks.len());
            }
        }
        false
    }

    /// Record the multi-line list run `toks` when its words make a phrase in another order: the
    /// order of their numbers, or down the columns. A published phrase stays.
    fn columns(&mut self, toks: &[Tok]) {
        if !bip39::LENGTHS.contains(&toks.len()) {
            return;
        }
        for order in [self.numbered(toks), self.column_major(toks)]
            .into_iter()
            .flatten()
        {
            if order.iter().enumerate().all(|(i, &j)| i == j) {
                continue;
            }
            let indices: Option<Vec<u16>> = order.iter().map(|&j| toks.get(j)?.idx).collect();
            let Some(indices) = indices else {
                continue;
            };
            if !self.test(&indices, Budget::Order) {
                continue;
            }
            let words: Vec<&str> = order
                .iter()
                .filter_map(|&j| toks.get(j))
                .filter_map(|t| std::str::from_utf8(self.text.get(t.start..t.end)?).ok())
                .collect();
            if !bip39::is_published_mnemonic(&words.join(" ")) {
                self.spans.push(span_of(toks));
            }
            return;
        }
    }

    /// The order of `toks` by the number written before each (`1.` … `12.`), when each has one and
    /// they are 1 to its length, each once.
    fn numbered(&self, toks: &[Tok]) -> Option<Vec<usize>> {
        let mut order = vec![usize::MAX; toks.len()];
        for (j, tok) in toks.iter().enumerate() {
            let number = number_before(self.text, tok.start)?;
            let slot = order.get_mut(number.checked_sub(1)?)?;
            if *slot != usize::MAX {
                return None;
            }
            *slot = j;
        }
        Some(order)
    }

    /// The order of `toks` read down columns, when each of two or more lines holds the same
    /// number of them, two or more.
    fn column_major(&self, toks: &[Tok]) -> Option<Vec<usize>> {
        let mut rows = vec![0usize];
        for (j, tok) in toks.iter().enumerate() {
            let breaks = j
                .checked_sub(1)
                .and_then(|p| toks.get(p))
                .and_then(|prev| self.text.get(prev.end..tok.start))
                .is_some_and(|gap| gap.contains(&b'\n'));
            if breaks {
                rows.push(0);
            }
            if let Some(row) = rows.last_mut() {
                *row += 1;
            }
        }
        let width = rows[0];
        let even = rows.len() >= 2 && width >= 2 && rows.iter().all(|&n| n == width);
        let height = rows.len();
        even.then(|| {
            (0..width)
                .flat_map(|column| (0..height).map(move |row| row * width + column))
                .collect()
        })
    }

    /// The `[a, b)` token window of `toks` that is a checksum-valid mnemonic, if any; `wide` for a
    /// run of the wider joiners, which has budgets of its own.
    fn checksum_candidate(&mut self, toks: &[Tok], wide: bool) -> Option<(usize, usize)> {
        let (exact, window_budget) = match wide {
            true => (Budget::WideExact, Budget::WideWindow),
            false => (Budget::Exact, Budget::Window),
        };
        let len = toks.len();
        let indices: Vec<u16> = toks.iter().filter_map(|t| t.idx).collect();
        if indices.len() != len {
            return None;
        }
        if bip39::LENGTHS.contains(&len) && self.test(&indices, exact) {
            return Some((0, len));
        }
        if len > 12 + 2 * WINDOW_SLACK {
            return None;
        }
        // Every valid window of the longest length that has one, merged: a list word next to
        // the phrase can form a window that validates by chance, and the union still covers
        // the phrase.
        for &n in bip39::LENGTHS.iter().rev().filter(|&&n| n < len) {
            let mut hit: Option<(usize, usize)> = None;
            for off in 0..=(len - n) {
                if off > WINDOW_SLACK || len - n - off > WINDOW_SLACK {
                    continue;
                }
                let window = &indices[off..off + n];
                if distinct(window) >= MIN_DISTINCT && self.test(window, window_budget) {
                    hit = Some(hit.map_or((off, off + n), |(a, _)| (a, off + n)));
                }
            }
            if hit.is_some() {
                return hit;
            }
        }
        None
    }

    /// Whether `indices` pass the checksum, while `budget` lasts.
    fn test(&mut self, indices: &[u16], budget: Budget) -> bool {
        let Some(left) = self
            .budgets
            .get_mut(budget as usize)
            .filter(|left| **left > 0)
        else {
            return false;
        };
        *left -= 1;
        bip39::checksum_ok(indices)
    }

    /// Whether a keyword lies outside `[start, end)`, at most [`KEYWORD_DISTANCE`] bytes before
    /// or after it.
    fn keyword_near(&mut self, start: usize, end: usize) -> bool {
        let text = self.text;
        let spans = self.keywords.get_or_insert_with(|| keyword_spans(text));
        let before = spans.partition_point(|&(_, ke)| ke <= start);
        let after = spans.partition_point(|&(ks, _)| ks < end);
        let near_before = before
            .checked_sub(1)
            .and_then(|i| spans.get(i))
            .is_some_and(|&(_, ke)| start - ke <= KEYWORD_DISTANCE);
        let near_after = spans
            .get(after)
            .is_some_and(|&(ks, _)| ks - end <= KEYWORD_DISTANCE);
        near_before || near_after
    }
}

fn span_of(toks: &[Tok]) -> (usize, usize) {
    match (toks.first(), toks.last()) {
        (Some(a), Some(b)) => (a.start, b.end),
        _ => (0, 0),
    }
}

fn distinct(indices: &[u16]) -> usize {
    let mut seen = indices.to_vec();
    seen.sort_unstable();
    seen.dedup();
    seen.len()
}

/// The `[start, end)` of every keyword in `text`, in order: a whole token, or a camelCase part
/// of one, equal to a keyword or its plural, in any case.
fn keyword_spans(text: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        if !text[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i;
        while i < text.len() && text[i].is_ascii_alphabetic() {
            i += 1;
        }
        // camelCase parts: split before an uppercase letter that follows a lowercase one.
        let mut part = start;
        for j in start + 1..=i {
            let split =
                j == i || (text[j - 1].is_ascii_lowercase() && text[j].is_ascii_uppercase());
            if split {
                if is_keyword(&text[part..j]) {
                    spans.push((part, j));
                }
                part = j;
            }
        }
    }
    spans
}

fn is_keyword(word: &[u8]) -> bool {
    KEYWORDS.iter().any(|k| {
        let k = k.as_bytes();
        word.eq_ignore_ascii_case(k)
            || (word.len() == k.len() + 1
                && word[..k.len()].eq_ignore_ascii_case(k)
                && word[k.len()].eq_ignore_ascii_case(&b's'))
    })
}

/// Sort and merge overlapping spans.
fn merge(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match out.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Valid mnemonics that are not published test vectors.
    const P12: &str = "session twin stem shop glass chat dune switch upset such noble wave";
    const P15: &str =
        "toe that slab again apology sock online giraffe horror aspect employ dinosaur blind polar trip";
    const P24: &str = "soda bleak common escape album hungry rigid water baby upset popular scrub \
                       fan maze pledge when science walk income tobacco answer tent float firm";

    fn found(text: &str) -> Vec<&str> {
        find(text).into_iter().map(|(a, b)| &text[a..b]).collect()
    }

    fn bare(text: &str) -> Vec<&str> {
        find_with(text, Some(Vec::new()), false)
            .into_iter()
            .map(|(a, b)| &text[a..b])
            .collect()
    }

    /// [`bare`] with the other layouts.
    fn laid_out(text: &str) -> Vec<&str> {
        find_with(text, Some(Vec::new()), true)
            .into_iter()
            .map(|(a, b)| &text[a..b])
            .collect()
    }

    /// `words` in `columns` columns read down, numbered or not.
    fn in_columns(words: &[&str], columns: usize, numbers: bool) -> String {
        let rows = words.len() / columns;
        let mut out = String::new();
        for row in 0..rows {
            for column in 0..columns {
                let i = column * rows + row;
                let cell = match numbers {
                    true => format!("{}. {}", i + 1, words[i]),
                    false => words[i].to_string(),
                };
                out.push_str(&format!("{cell:<14}"));
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn other_layouts_are_found_by_the_checksum() {
        for phrase in [P12, P15, P24] {
            let words: Vec<&str> = phrase.split(' ').collect();
            let dashed = words.join("-");
            assert_eq!(laid_out(&dashed), [dashed.as_str()]);
            assert_eq!(found(&format!("words: {dashed}.")), [dashed.as_str()]);
            let table: String = words
                .iter()
                .enumerate()
                .map(|(i, w)| format!("| {} | {w} |\n", i + 1))
                .collect();
            let table = format!("| # | Word |\n|---|------|\n{table}");
            assert_eq!(laid_out(&table).len(), 1, "{table}");
            assert!(laid_out(&table)[0].starts_with(words[0]), "{table}");
            for columns in [2, 3] {
                if !words.len().is_multiple_of(columns) {
                    continue;
                }
                for numbers in [true, false] {
                    let text = in_columns(&words, columns, numbers);
                    let hits = laid_out(&text);
                    assert_eq!(hits.len(), 1, "{text}");
                    assert!(hits[0].starts_with(words[0]), "{text}");
                    assert!(hits[0].ends_with(words[words.len() - 1]), "{text}");
                }
            }
            // The prompt guard reads none of them.
            assert_eq!(bare(&dashed), Vec::<&str>::new());
            assert_eq!(bare(&table), Vec::<&str>::new());
        }
        // A Markdown table with two columns of words, numbered and read down.
        let words: Vec<&str> = P12.split(' ').collect();
        let table: String = (0..6)
            .map(|r| {
                format!(
                    "| {} | {} | {} | {} |\n",
                    r + 1,
                    words[r],
                    r + 7,
                    words[r + 6]
                )
            })
            .collect();
        assert_eq!(laid_out(&table).len(), 1, "{table}");
        // Numbers in any order.
        let shuffled: String = [3, 0, 7, 11, 1, 4, 9, 2, 6, 10, 5, 8]
            .iter()
            .map(|&i| format!("{}) {}\n", i + 1, words[i]))
            .collect();
        assert_eq!(laid_out(&shuffled).len(), 1, "{shuffled}");
    }

    #[test]
    fn other_layouts_keep_prose_and_failing_checksums() {
        let bad = P12.replace("wave", "zoo");
        let words: Vec<&str> = bad.split(' ').collect();
        let vector: Vec<&str> = bip39::TEST_VECTORS[1].split(' ').collect();
        for text in [
            words.join("-"),
            in_columns(&words, 2, true),
            in_columns(&words, 2, false),
            in_columns(&vector, 2, true),
            "a long-term roll-out of the opt-in wallet-adapter clean-up".to_string(),
            "| `cat .env` | ask | ask | deny |\n| `rm .env` | deny | deny | deny |\n".to_string(),
            // Numbers out of order, one of them twice.
            [3, 0, 7, 11, 1, 4, 9, 2, 6, 10, 5, 8]
                .iter()
                .enumerate()
                .map(|(at, &i)| {
                    format!(
                        "{}) {}\n",
                        if at == 11 { 4 } else { i + 1 },
                        P12.split(' ').nth(i).unwrap_or("")
                    )
                })
                .collect(),
        ] {
            assert_eq!(laid_out(&text), Vec::<&str>::new(), "{text}");
        }
        // A published phrase in columns stays, as it does in a line ([`crate::redact`]).
        let vector_columns = in_columns(&vector, 2, false);
        assert_eq!(laid_out(&vector_columns), Vec::<&str>::new());
        assert!(!is_joiner(b"-"));
        assert!(is_wide_joiner(b"-"));
        assert!(is_wide_joiner(b" |\n| 2 | "));
        assert!(!is_wide_joiner(b" - "));
        assert!(!is_wide_joiner(b"--"));
        assert!(!is_wide_joiner(b" |\n|---|---|\n| "));
        assert_eq!(number_before(b"| 7 | w", 6), Some(7));
        assert_eq!(number_before(b" 12. w", 5), Some(12));
        assert_eq!(number_before(b"x7. w", 4), None);
        assert_eq!(number_before(b"123. w", 5), None);
    }

    #[test]
    fn bare_phrases_in_every_layout() {
        for p in [P12, P15, P24] {
            assert_eq!(found(p), [p]);
            assert_eq!(found(&p.to_ascii_uppercase()).len(), 1);
            assert_eq!(found(&format!("words: \"{p}\".")), [p]);
        }
        let wrapped = P24.replacen(" fan", "\n   fan", 1);
        assert_eq!(found(&wrapped), [wrapped.as_str()]);
        let two = format!("a: {P12}\nb: {P24}\n");
        assert_eq!(found(&two), [P12, P24]);
        let lines = format!("zoo zoo zoo\n{P12}\nzoo zoo\n");
        assert_eq!(found(&lines), [P12]);
        let words: Vec<&str> = P12.split(' ').collect();
        let json = format!("[\"{}\"]", words.join("\", \""));
        assert_eq!(found(&json).len(), 1, "{json}");
        let pretty = format!("[\n  \"{}\"\n]", words.join("\",\n  \""));
        assert_eq!(found(&pretty).len(), 1, "{pretty}");
        let numbered: Vec<String> = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {w}", i + 1))
            .collect();
        assert_eq!(found(&numbered.join(" ")).len(), 1);
        assert_eq!(found(&numbered.join("\n")).len(), 1);
        assert_eq!(found(&words.join(", ")).len(), 1);
    }

    #[test]
    fn many_phrases_one_per_line_are_all_found() {
        // The lines join into one list run past MAX_RUN; each line is still judged on its own.
        for (phrase, lines) in [(P12, 5), (P24, 3), (P12, 60), (P15, 10)] {
            let text = format!("{phrase}\n").repeat(lines);
            assert_eq!(found(&text).len(), lines, "{lines} x {phrase}");
            assert_eq!(bare(&text).len(), lines, "{lines} x {phrase}");
        }
        let mixed = format!("{P12}\n{P24}\n{P15}\n{P12}\n{P24}\n");
        assert_eq!(found(&mixed), [P12, P24, P15, P12, P24]);
        // A single line of more than MAX_RUN list words is a dump.
        let long_line = format!("{P24} {P24} {P12}");
        assert_eq!(bare(&long_line), Vec::<&str>::new());
    }

    #[test]
    fn keyword_right_before_the_phrase_counts_as_outside() {
        let typo = P12.replace("wave", "wvae");
        for prefix in [
            "seed phrase",
            "your seed phrase",
            "Secret Recovery Phrase",
            "mnemonic",
        ] {
            let text = format!("{prefix} {typo}");
            assert_eq!(found(&text), [typo.as_str()], "{text}");
        }
        assert_eq!(
            found(&format!("{typo} is the seed phrase")),
            [typo.as_str()]
        );
        // Prose with a keyword among its first words stays: off-list words are too many.
        let prose = "keep this secret until everyone arrives near the office tomorrow morning \
                     because our surprise party needs careful planning";
        assert_eq!(found(prose), Vec::<&str>::new());
    }

    #[test]
    fn bare_phrase_with_adjacent_list_words() {
        for text in [
            format!("please use {P12} wallet"),
            format!("Backup {P12} please"),
            format!("use any {P12} now"),
            format!("you can use {P12} now"),
            format!("{P15} also"),
            format!("{P12} also fine"),
        ] {
            let hits = bare(&text);
            assert_eq!(hits.len(), 1, "{text}");
            let phrase = if text.contains(P15) { P15 } else { P12 };
            assert!(hits[0].contains(phrase), "{text}: {hits:?}");
        }
        // Four extra list words on one side: past the slack.
        let far = format!("please use any spare {P12}");
        assert_eq!(bare(&far), Vec::<&str>::new());
    }

    #[test]
    fn repeated_word_windows_need_eight_distinct_words() {
        let vector = bip39::TEST_VECTORS[0]; // abandon x11 about
        assert_eq!(bare(vector), [vector]);
        assert_eq!(
            bare(&format!("abandon abandon {vector}")),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn prose_of_list_words_is_not_a_bare_phrase() {
        for prose in [
            "review any major change before release because random network issue can cause",
            "please review any major change before release because random network issue can \
             cause total system crash during busy weekend",
        ] {
            assert!(
                prose.split_whitespace().all(|w| bip39::index(w).is_some()),
                "{prose}"
            );
            assert_eq!(found(prose), Vec::<&str>::new(), "{prose}");
            assert_eq!(
                found(&format!("Note: {prose}.")),
                Vec::<&str>::new(),
                "{prose}"
            );
            assert_eq!(found(&format!("recovery {prose}")).len(), 1, "{prose}");
        }
    }

    #[test]
    fn keyword_catches_typos_numbering_commas_and_json() {
        let typo = P12.replace("upset", "upsett");
        let typo_words: Vec<&str> = typo.split(' ').collect();
        let numbered: Vec<String> = typo_words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}) {w}", i + 1))
            .collect();
        for (phrase, keyed) in [
            (typo.clone(), format!("seed phrase: {typo}")),
            (
                typo_words.join(", "),
                format!("Recovery phrase: {}", typo_words.join(", ")),
            ),
            (
                format!("[\"{}\"]", typo_words.join("\", \"")),
                format!("{{\"seed\": [\"{}\"]}}", typo_words.join("\", \"")),
            ),
            (
                numbered.join(" "),
                format!("seed words:\n{}", numbered.join(" ")),
            ),
        ] {
            assert_eq!(found(&phrase), Vec::<&str>::new(), "no keyword: {phrase}");
            let hits = found(&keyed);
            assert_eq!(hits.len(), 1, "{keyed}");
            let tokens: Vec<&str> = phrase
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|w| !w.is_empty())
                .collect();
            assert!(hits[0].starts_with(tokens[0]), "{keyed}: {hits:?}");
            assert!(hits[0].ends_with(tokens[11]), "{keyed}: {hits:?}");
        }
    }

    #[test]
    fn keyword_matching_is_by_word_and_outside_the_run() {
        let typo = P12.replace("upset", "upsett");
        for (kw, hit) in [
            ("seeds:", true),
            ("seedPhrase =", true),
            ("SEED_PHRASE=", true),
            ("my_mnemonic:", true),
            ("seeded", false),
            ("secretary", false),
            ("phrases?", true),
        ] {
            assert_eq!(
                found(&format!("{kw} {typo}")).len(),
                usize::from(hit),
                "{kw}"
            );
        }
        // A keyword that is one of the run's own words doesn't count.
        let own = "review any major change before release because random network issue secret can";
        assert_eq!(found(own), Vec::<&str>::new());
    }

    #[test]
    fn prose_near_a_keyword_is_not_a_phrase() {
        // Short lowercase words next to `seeds`, `secret` or `phrase`: an Anchor doc comment
        // above a `seeds` constraint, a changelog line, a code comment.
        for text in [
            "/// the vault will hold your tokens until the lock time has ended then you can take \
             them back\n#[account(seeds = [b\"vault\", user.key().as_ref()], bump)]",
            "seeds: the mainnet gate and the egress denylist rather than config that declares them",
            "secret: rotate the token once the old one has leaked into the build logs again",
            "Recovery: rerun the update again once the network comes back and the lock file goes away",
        ] {
            assert_eq!(found(text), Vec::<&str>::new(), "{text}");
        }
    }

    #[test]
    fn the_keyword_must_be_near_the_run() {
        let typo = P12.replace("wave", "wvae");
        for (gap, hit) in [
            (1, true),
            (KEYWORD_DISTANCE - 1, true),
            (KEYWORD_DISTANCE + 8, false),
        ] {
            let dots = ".".repeat(gap);
            let before = format!("seed phrase{dots}{typo}");
            let after = format!("{typo}{dots}seed phrase");
            for text in [before, after] {
                assert_eq!(found(&text).len(), usize::from(hit), "{gap}: {text}");
            }
        }
        // `solana-keygen new` with a passphrase: the keyword sits 56 bytes before the phrase.
        let keygen = format!(
            "Save this seed phrase and your BIP39 passphrase to recover your new keypair:\n{typo}\n"
        );
        assert_eq!(found(&keygen), [typo.as_str()]);
    }

    #[test]
    fn keyword_rules_keep_their_controls() {
        // 12 list words, checksum failing, after a keyword.
        let bad = P12.replace("wave", "zoo");
        assert_eq!(bare(&bad), Vec::<&str>::new());
        assert_eq!(found(&format!("seed phrase: {bad}")), [bad.as_str()]);
        // 24 list words, checksum failing, as a quoted value.
        let bad24 = P24.replace("firm", "zoo");
        assert_eq!(bare(&bad24), Vec::<&str>::new());
        assert_eq!(found(&format!("mnemonic = \"{bad24}\"")), [bad24.as_str()]);
        // One typo in twelve.
        let typo = P12.replace("upset", "upsett");
        assert_eq!(found(&format!("recovery phrase: {typo}")), [typo.as_str()]);
        // A checksum-valid phrase needs no keyword.
        assert_eq!(found(P12), [P12]);
        assert_eq!(found(&format!("notes\n{}\n{P24}", "x".repeat(300))), [P24]);
    }

    #[test]
    fn keyword_rules_need_list_words() {
        // A run with more than one word in six off the English list is not a phrase, keyword or
        // not: another language's list, made-up words, three typos in twelve.
        let gibberish = "gizmo wizard foobar quux frob blorp zapp wibble wobble flurb snarf grault";
        let italian = "abaco abbaglio abbinato abete abisso abolire abrasivo abrogato accadere \
                       accenno accusato acetone";
        let typos = P12
            .replace("upset", "upsett")
            .replace("wave", "wvae")
            .replace("stem", "stemm");
        for words in [gibberish, italian, typos.as_str()] {
            assert_eq!(found(&format!("seed phrase: {words}")), Vec::<&str>::new());
        }
    }

    #[test]
    fn wordlists_are_not_phrases() {
        let list = bip39::ENGLISH_TXT;
        assert_eq!(found(list), Vec::<&str>::new());
        assert_eq!(
            found(&format!("BIP-39 seed words:\n{list}")),
            Vec::<&str>::new()
        );
        let spaced = list.split('\n').collect::<Vec<_>>().join(" ");
        assert_eq!(found(&format!("seed words: {spaced}")), Vec::<&str>::new());
        let csv = list.split('\n').collect::<Vec<_>>().join(", ");
        assert_eq!(found(&format!("mnemonic list: {csv}")), Vec::<&str>::new());
        // 49 list words with a keyword: a dump, also with a non-list word after it.
        let dump = ["zoo"; 49].join(" ");
        assert_eq!(found(&format!("seed: {dump}")), Vec::<&str>::new());
        let long = format!("seed: {} quux", ["zoo"; 60].join(" "));
        assert_eq!(found(&long), Vec::<&str>::new());
    }

    #[test]
    fn solana_keygen_output() {
        let out = format!(
            "Generating a new keypair\n\nWrote new keypair to /tmp/k.json\n{bar}\n\
             pubkey: 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\n{bar}\n\
             Save this seed phrase to recover your new keypair:\n{P12}\n{bar}\n",
            bar = "=".repeat(80)
        );
        assert_eq!(found(&out), [P12]);
        assert_eq!(bare(&out), [P12]);
    }

    #[test]
    fn natural_text_has_no_bare_phrase() {
        // The repo's own prose: about 100 KB of English with code, lists and tables.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut total = 0usize;
        for rel in [
            "README.md",
            "SECURITY.md",
            "CHANGELOG.md",
            "crates/engine/ARCHITECTURE.md",
            "docs/tiers.md",
            "docs/scanner-coverage.md",
        ] {
            let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
                continue;
            };
            total += text.len();
            assert_eq!(bare(&text), Vec::<&str>::new(), "{rel}");
            assert_eq!(laid_out(&text), Vec::<&str>::new(), "{rel}");
        }
        assert!(total > 50_000, "corpus too small: {total}");
    }

    #[test]
    fn work_is_bounded() {
        let one_run = "zoo ".repeat(1 << 19);
        assert_eq!(find(&one_run), Vec::new());
        let lines = format!("{}\n", ["zoo"; 12].join(" ")).repeat(50_000);
        assert_eq!(find(&lines), Vec::new());
        // Window-heavy lines (17 words each), joined by newlines or not: every line is judged
        // and none exhausts the budget.
        let joined = format!("{P15} zoo zoo\n").repeat(20_000);
        assert_eq!(find(&joined).len(), 20_000);
        let windows = format!("{P15} zoo zoo.\n").repeat(70_000);
        assert_eq!(find(&windows).len(), 70_000);
        // About 2 MiB of 16-word lines whose windows all fail, then a phrase: still found.
        let pad = "please review any major change before release because random network issue can cause total system.\n";
        let padded = format!("{}{P12}\n", pad.repeat(20_000));
        assert_eq!(
            find_checksummed(&padded)
                .last()
                .map(|&(a, b)| &padded[a..b]),
            Some(P12)
        );
        let keyed = format!("seed: {} quux\n", ["zoo"; 12].join(" ")).repeat(20_000);
        assert_eq!(find(&keyed).len(), 20_000);
        // The other layouts: a phrase with dashes on each line, a long table, blocks of columns.
        let dashed = format!("{}\n", P12.replace(' ', "-")).repeat(20_000);
        assert_eq!(find(&dashed).len(), 20_000);
        assert_eq!(find(&"zoo-".repeat(1 << 18)), Vec::new());
        assert_eq!(find(&"| 1 | zoo |\n".repeat(100_000)), Vec::new());
        let words: Vec<&str> = P12.split(' ').collect();
        let blocks = format!("{}x\n", in_columns(&words, 2, true)).repeat(5_000);
        assert_eq!(find(&blocks).len(), 5_000);
        assert_eq!(find(""), Vec::new());
        assert_eq!(find("\u{e9}t\u{e9} zoo \u{1F600} 12. 3) [,]"), Vec::new());
        assert!(is_joiner(b" "));
        assert!(is_joiner(b"\",\n  \""));
        assert!(is_joiner(b" 12. "));
        assert!(!is_joiner(b": "));
        assert!(!is_joiner(b"-"));
        assert!(!is_joiner(&[b' '; MAX_GAP + 1]));
    }
}

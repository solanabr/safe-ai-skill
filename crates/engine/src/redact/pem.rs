//! PEM, OpenSSH and PGP private keys.
//!
//! A key is a `BEGIN … PRIVATE KEY` line and the base64 after it, through the `END` line when there is
//! one. The line alone, as code and documents write it, is none.

/// Longest key searched for its `END` line.
const MAX_BYTES: usize = 64 * 1024;
/// Shortest run of base64 that can be a line of a key.
const MIN_LINE: usize = 40;

const DASHES: &str = "-----";

/// Add the `[start, end)` of each private key in `text`, and of the last lines of one whose start is
/// missing (`tail key.pem`).
pub(super) fn collect(text: &str, spans: &mut Vec<(usize, usize)>) {
    let mut from = 0;
    while let Some(start) = text[from..].find(DASHES).map(|at| from + at) {
        let Some((label, after)) = line_at(text, start) else {
            from = start + DASHES.len();
            continue;
        };
        let end = match label {
            Label::Begin => key_end(text, after),
            Label::End => tail_start(&text[from..start]).map(|tail| {
                spans.push((from + tail, after));
                after
            }),
        };
        if let (Label::Begin, Some(end)) = (label, end) {
            spans.push((start, end));
        }
        from = end.unwrap_or(after);
    }
}

#[derive(Clone, Copy)]
enum Label {
    Begin,
    End,
}

/// The `BEGIN` or `END` line of a private key at `start`, and where it ends.
fn line_at(text: &str, start: usize) -> Option<(Label, usize)> {
    let rest = &text[start + DASHES.len()..];
    let (label, rest) = match (rest.strip_prefix("BEGIN "), rest.strip_prefix("END ")) {
        (Some(rest), _) => (Label::Begin, rest),
        (_, Some(rest)) => (Label::End, rest),
        _ => return None,
    };
    let name = rest
        .bytes()
        .take(48)
        .take_while(|&b| b.is_ascii_uppercase() || b == b' ');
    let name = &rest[..name.count()];
    let private = name.ends_with("PRIVATE KEY") || name.ends_with("PRIVATE KEY BLOCK");
    let after = text.len() - rest.len() + name.len() + DASHES.len();
    (private && rest[name.len()..].starts_with(DASHES)).then_some((label, after))
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// Where the key ends whose `BEGIN` line ends at `from`, or `None` when no key follows.
fn key_end(text: &str, from: usize) -> Option<usize> {
    let limit = (from + MAX_BYTES).min(text.len());
    let limit = (limit..=text.len()).find(|&at| text.is_char_boundary(at))?;
    let body = &text[from..limit];
    let close = body.find(DASHES);
    let inner = &body[..close.unwrap_or(body.len())];
    if let Some((Label::End, end)) = close.and_then(|at| line_at(text, from + at)) {
        // Mostly base64, whatever each line is wrapped in: quotes, a margin, the path `grep` adds.
        let runs = inner
            .split(|c: char| !c.is_ascii() || !is_base64(c as u8))
            .map(str::len);
        let (sum, longest) = runs.fold((0, 0), |(sum, longest), run| {
            (sum + if run >= 16 { run } else { 0 }, longest.max(run))
        });
        return (longest >= MIN_LINE && sum * 10 >= inner.len() * 4).then_some(end);
    }
    // Cut short: the lines of base64 that follow.
    let bytes = inner.as_bytes();
    let (mut at, mut end) = (0, None);
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b if b.is_ascii_whitespace() || b"\"',".contains(&b) => at += 1,
            _ => {
                let run = bytes[at..].iter().take_while(|&&b| is_base64(b)).count();
                if run == 0 || (end.is_none() && run < MIN_LINE) {
                    break;
                }
                at += run;
                end = Some(from + at);
                if run < MIN_LINE {
                    break;
                }
            }
        }
    }
    end
}

/// Where the lines of base64 start that `text` ends with, or `None` when it ends with none.
fn tail_start(text: &str) -> Option<usize> {
    let mut start = None;
    let mut end = text.trim_end_matches(['\n', '\r']).len();
    while end > 0 {
        let line_start = text[..end].rfind('\n').map_or(0, |at| at + 1);
        let line = text[line_start..end].trim();
        let long = line.len() >= MIN_LINE || (start.is_none() && !line.is_empty());
        if !long || !line.bytes().all(is_base64) {
            break;
        }
        start = Some((line_start, line.len()));
        end = line_start.saturating_sub(1);
    }
    start.filter(|(_, len)| *len >= MIN_LINE).map(|(at, _)| at)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";

    fn blanked(text: &str) -> String {
        let mut spans = Vec::new();
        collect(text, &mut spans);
        let mut out = text.to_string();
        for (start, end) in spans.into_iter().rev() {
            out.replace_range(start..end, "#");
        }
        out
    }

    #[test]
    fn keys_are_found_in_every_wrapping() {
        let key = |label: &str, sep: &str| {
            format!("-----BEGIN {label}-----{sep}{LINE}{sep}{LINE}{sep}Qk==-----END {label}-----")
        };
        for (text, want) in [
            (key("RSA PRIVATE KEY", "\n"), "#"),
            (key("ENCRYPTED PRIVATE KEY", "\r\n"), "#"),
            (key("PGP PRIVATE KEY BLOCK", "\n"), "#"),
            (format!("K=\"{}\"", key("PRIVATE KEY", "\\n")), "K=\"#\""),
            (format!("  key: |\n    {}\n  x: 1", key("EC PRIVATE KEY", "\n    ")), "  key: |\n    #\n  x: 1"),
            (key("PRIVATE KEY", "\" +\n  \""), "#"),
            (key("PRIVATE KEY", "\nkeys/a.pem:12:"), "#"),
            (format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A\n\n{LINE}\n{LINE}\n-----END RSA PRIVATE KEY-----"), "#"),
            // Cut short, at either end.
            (format!("-----BEGIN RSA PRIVATE KEY-----\n{LINE}\n{LINE}\n(truncated) see below"), "#\n(truncated) see below"),
            (format!("-----BEGIN PRIVATE KEY-----\\n{LINE}\\nMIIEv"), "#"),
            (format!("{LINE}\n{LINE}\nQk==\n-----END PRIVATE KEY-----\nafter"), "#\nafter"),
        ] {
            assert_eq!(blanked(&text), want, "{text}");
        }
    }

    #[test]
    fn the_line_alone_is_no_key() {
        for text in [
            "const header = \"-----BEGIN PRIVATE KEY-----\";\nconst footer = \"-----END PRIVATE KEY-----\";\n",
            "if text.contains(\"-----BEGIN RSA PRIVATE KEY-----\") {\n    return Err(Error::PrivateKey);\n}\n",
            "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
            "key=\"-----BEGIN PRIVATE KEY-----\\nXXXX\\nXXXX\\n-----END PRIVATE KEY-----\"",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG...\n",
            "the footer is\n-----END PRIVATE KEY-----\n",
            "-----BEGIN",
            "-----",
        ] {
            assert_eq!(blanked(text), text);
        }
        for label in ["CERTIFICATE", "PUBLIC KEY", "PGP PUBLIC KEY BLOCK"] {
            let text = format!("-----BEGIN {label}-----\n{LINE}\n-----END {label}-----");
            assert_eq!(blanked(&text), text);
        }
    }
}

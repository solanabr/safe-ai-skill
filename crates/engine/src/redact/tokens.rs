//! API tokens and keys known by their shape alone: a prefix that nobody writes by chance, then characters
//! of one kind in the number their vendor documents, as the public rules of secret scanners have them.

use super::is_token_char;
use super::literal::{is_identifier, spells_placeholder};

/// The characters of a token after its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chars {
    Letters,
    Alnum,
    /// Upper-case letters and digits.
    Upper,
    Hex,
    /// Letters, digits, `_` and `-`.
    Word,
    /// [`Chars::Word`] and `.`.
    Dotted,
    /// [`Chars::Word`] and `+`, `/`, `=`.
    Base64,
}

use Chars::{Alnum, Base64, Dotted, Hex, Letters, Upper, Word};

impl Chars {
    fn has(self, b: u8) -> bool {
        match self {
            Letters => b.is_ascii_alphabetic(),
            Alnum => b.is_ascii_alphanumeric(),
            Upper => b.is_ascii_uppercase() || b.is_ascii_digit(),
            Hex => b.is_ascii_hexdigit(),
            Word => is_token_char(b),
            Dotted => is_token_char(b) || b == b'.',
            Base64 => is_token_char(b) || matches!(b, b'+' | b'/' | b'='),
        }
    }
}

const ANY: usize = usize::MAX;

/// Prefix, characters, and the fewest and the most of them after the prefix. Each prefix ends with a NUL
/// that [`formats`] takes off: stored back to back, the prefixes would spell what secret scanners take
/// for a key (`sk_live_sk_test_…`) in the engine's own binary.
const FORMATS: &[(&str, Chars, usize, usize)] = &[
    // OpenAI, Anthropic, OpenRouter, DeepSeek and the services that copy them.
    ("sk-\0", Word, 17, ANY),
    // Groq, Perplexity, Hugging Face, Replicate, xAI.
    ("gsk_\0", Alnum, 48, 60),
    ("pplx-\0", Alnum, 48, 60),
    ("hf_\0", Letters, 34, 34),
    ("api_org_\0", Letters, 34, 34),
    ("r8_\0", Alnum, 37, 37),
    ("xai-\0", Alnum, 70, 90),
    // Stripe and Clerk; the webhook secret of Stripe and Svix.
    ("sk_live_\0", Word, 12, ANY),
    ("sk_test_\0", Word, 12, ANY),
    ("sk_prod_\0", Word, 12, ANY),
    ("rk_live_\0", Word, 12, ANY),
    ("rk_test_\0", Word, 12, ANY),
    ("rk_prod_\0", Word, 12, ANY),
    ("whsec_\0", Base64, 32, 128),
    // GitHub, GitLab, npm, PyPI, RubyGems, Docker Hub.
    ("ghp_\0", Word, 26, ANY),
    ("gho_\0", Word, 26, ANY),
    ("ghs_\0", Word, 26, ANY),
    ("ghu_\0", Alnum, 36, ANY),
    ("ghr_\0", Alnum, 36, ANY),
    ("github_pat_\0", Word, 19, ANY),
    ("glpat-\0", Dotted, 20, 320),
    ("gldt-\0", Word, 20, 64),
    ("glrt-\0", Dotted, 20, 320),
    ("glptt-\0", Hex, 40, 40),
    ("glft-\0", Word, 20, 64),
    ("glimt-\0", Word, 25, 25),
    ("glagent-\0", Word, 50, 64),
    ("gloas-\0", Word, 64, 64),
    ("glsoat-\0", Word, 20, 64),
    ("glffct-\0", Word, 20, 64),
    ("glcbt-\0", Word, 20, 400),
    ("npm_\0", Alnum, 36, 36),
    ("pypi-AgE\0", Word, 50, 2000),
    ("rubygems_\0", Hex, 48, 48),
    ("dckr_pat_\0", Word, 27, 64),
    ("dckr_oat_\0", Word, 27, 64),
    // Slack.
    ("xoxb-\0", Word, 15, ANY),
    ("xoxp-\0", Word, 15, ANY),
    ("xoxa-\0", Word, 15, ANY),
    ("xoxr-\0", Word, 15, ANY),
    ("xoxs-\0", Word, 15, ANY),
    ("xoxo-\0", Word, 15, ANY),
    ("xoxe-\0", Word, 100, ANY),
    ("xoxe.xoxb-\0", Word, 100, ANY),
    ("xoxe.xoxp-\0", Word, 100, ANY),
    ("xapp-\0", Word, 40, 200),
    // AWS, Google, DigitalOcean, Fly.io, Heroku, Databricks.
    ("AKIA\0", Upper, 16, 124),
    ("ASIA\0", Upper, 16, 16),
    ("ABIA\0", Upper, 16, 16),
    ("ACCA\0", Upper, 16, 16),
    ("AIza\0", Word, 31, ANY),
    ("GOCSPX-\0", Word, 28, 28),
    ("ya29.\0", Dotted, 40, 3000),
    ("dop_v1_\0", Hex, 64, 64),
    ("doo_v1_\0", Hex, 64, 64),
    ("dor_v1_\0", Hex, 64, 64),
    ("fo1_\0", Word, 43, 43),
    ("fm1a_\0", Base64, 100, ANY),
    ("fm1r_\0", Base64, 100, ANY),
    ("fm2_\0", Base64, 100, ANY),
    ("HRKU-AA\0", Word, 58, 58),
    ("dapi\0", Hex, 32, 32),
    // Vault, Doppler, 1Password, Pulumi.
    ("hvs.\0", Word, 24, 400),
    ("hvb.\0", Word, 100, 400),
    ("hvr.\0", Word, 24, 400),
    ("dp.pt.\0", Word, 40, 80),
    ("dp.ct.\0", Word, 40, 80),
    ("dp.sa.\0", Word, 40, 80),
    ("dp.st.\0", Dotted, 40, 120),
    ("ops_eyJ\0", Base64, 100, ANY),
    ("pul-\0", Hex, 40, 40),
    // Supabase, PlanetScale.
    ("sbp_\0", Hex, 40, 40),
    ("sb_secret_\0", Word, 28, 64),
    ("pscale_tkn_\0", Dotted, 32, 64),
    ("pscale_oauth_\0", Dotted, 32, 64),
    ("pscale_pw_\0", Dotted, 32, 64),
    // SendGrid, Resend, Shopify, Square, Linear, Notion, Atlassian, Airtable, Postman.
    ("SG.\0", Dotted, 66, 66),
    ("re_\0", Word, 33, 33),
    ("shpat_\0", Hex, 32, 32),
    ("shpca_\0", Hex, 32, 32),
    ("shppa_\0", Hex, 32, 32),
    ("shpss_\0", Hex, 32, 32),
    ("sq0atp-\0", Word, 22, 60),
    ("sq0csp-\0", Word, 43, 43),
    ("lin_api_\0", Alnum, 40, 48),
    ("lin_oauth_\0", Hex, 64, 64),
    ("ntn_\0", Alnum, 46, 50),
    ("ATATT3\0", Base64, 150, 250),
    ("pat\0", Dotted, 79, 79),
    ("PMAK-\0", Word, 59, 59),
    // Sentry, Grafana, New Relic.
    ("sntryu_\0", Hex, 64, 64),
    ("sntrys_eyJ\0", Base64, 60, 600),
    ("glsa_\0", Word, 41, 41),
    ("glc_eyJ\0", Base64, 29, 400),
    ("NRAK-\0", Alnum, 27, 27),
    // age.
    ("AGE-SECRET-KEY-\0", Word, 59, 2200),
];

/// [`FORMATS`], each prefix without its NUL.
fn formats() -> impl Iterator<Item = (&'static str, Chars, usize, usize)> {
    FORMATS.iter().map(|&(prefix, chars, fewest, most)| {
        let prefix = prefix.strip_suffix('\0').unwrap_or(prefix);
        (prefix, chars, fewest, most)
    })
}

/// Whether the characters `body` after `prefix` have the parts that the format has.
fn has_parts(prefix: &str, body: &str) -> bool {
    let parts = |separator: char, lengths: &[usize]| {
        body.split(separator)
            .map(str::len)
            .eq(lengths.iter().copied())
    };
    let hex = |text: &str| text.bytes().all(|b| b.is_ascii_hexdigit());
    match prefix {
        // Class names (`sk-loading-spinner-wrapper`) and key types (`sk-ssh-ed25519-cert-v01`).
        "sk-" => {
            let long = body.split(['-', '_']).any(|part| part.len() > 20);
            long || !(is_identifier(body) || is_key_type(body))
        }
        "SG." => parts('.', &[22, 43]),
        "re_" => {
            parts('_', &[8, 24])
                && body.bytes().any(|b| b.is_ascii_digit())
                && body.bytes().any(|b| b.is_ascii_uppercase())
        }
        "pat" => parts('.', &[14, 64]) && hex(&body[15..]),
        "PMAK-" => parts('-', &[24, 34]) && hex(&body[..24]),
        "glsa_" => parts('_', &[32, 8]) && hex(&body[33..]),
        _ => true,
    }
}

/// An SSH key type of a security key.
fn is_key_type(body: &str) -> bool {
    body.starts_with("ssh-ed25519") || body.starts_with("ecdsa-sha2-")
}

/// Whether a word can start at `at`: after no letter, digit, `_` or `-`, or after an escape
/// (`\n`, `%3D`).
fn starts_word(bytes: &[u8], at: usize) -> bool {
    let before = &bytes[..at];
    match before {
        [] => true,
        [.., b'\\', b'n' | b'r' | b't'] => true,
        [.., b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => true,
        [.., last] => !is_token_char(*last),
    }
}

/// The end of the token that starts at `at`, when one of [`FORMATS`] does. One that spells a placeholder
/// (`sk_test_your_key_here`) is none.
fn token_at(text: &str, at: usize) -> Option<usize> {
    format_at(text, at).map(|(_, end)| end)
}

/// The prefix and the end of the token that starts at `at` ([`token_at`]).
fn format_at(text: &str, at: usize) -> Option<(&'static str, usize)> {
    let bytes = text.as_bytes();
    formats().find_map(|(prefix, chars, fewest, most)| {
        if !bytes[at..].starts_with(prefix.as_bytes()) {
            return None;
        }
        let start = at + prefix.len();
        let len = bytes[start..].iter().take_while(|b| chars.has(**b)).count();
        // A dot that ends a sentence.
        let len = text[start..start + len].trim_end_matches('.').len();
        let goes_on = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        let body = &text[start..start + len];
        let whole = (fewest..=most).contains(&len)
            && !bytes.get(start + len).is_some_and(goes_on)
            && has_parts(prefix, body)
            && !spells_placeholder(body);
        whole.then_some((prefix, start + len))
    })
}

/// The bot tokens of Telegram (`123456789:AA…`) and Discord (the bot's id in base64, `.`, 6 characters,
/// `.`, 27 to 38), which start at `at`.
fn bot_token_at(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let run = |from: usize, chars: Chars| {
        let rest = bytes.get(from..).unwrap_or_default();
        rest.iter().take_while(|b| chars.has(**b)).count()
    };
    if bytes[at].is_ascii_digit() {
        let id = bytes[at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let secret = at + id + 2;
        let telegram = (8..=10).contains(&id)
            && bytes[at + id..].starts_with(b":A")
            && run(secret, Word) == 34;
        return telegram.then_some(secret + 34);
    }
    if !matches!(bytes[at], b'M' | b'N' | b'O') {
        return None;
    }
    let id = run(at, Alnum);
    let stamp = at + id + 1;
    let secret = stamp + 7;
    let len = run(secret, Word);
    let discord = (22..=28).contains(&id)
        && bytes.get(stamp - 1) == Some(&b'.')
        && run(stamp, Word) == 6
        && bytes.get(secret - 1) == Some(&b'.')
        && (27..=38).contains(&len)
        && decodes_to_digits(&bytes[at..at + id]);
    discord.then_some(secret + len)
}

/// Whether base64 text is that of a decimal number.
fn decodes_to_digits(text: &[u8]) -> bool {
    let value = |b: u8| match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        _ => None,
    };
    text.chunks(4).all(|group| {
        let bits = group
            .iter()
            .try_fold(0u32, |bits, b| Some(bits << 6 | value(*b)?));
        let Some(bits) = bits.filter(|_| group.len() > 1) else {
            return false;
        };
        // 2, 3 or 4 characters are 1, 2 or 3 bytes.
        let bits = bits << (6 * (4 - group.len()));
        (0..group.len() - 1).all(|at| ((bits >> (16 - 8 * at)) as u8).is_ascii_digit())
    })
}

/// What comes before the key in the URL of a webhook or an RPC provider, the characters of the key and
/// their number.
const URL_KEYS: &[(&str, Chars, usize, usize)] = &[
    ("hooks.slack.com/services/", Alnum, 24, 24),
    ("discord.com/api/webhooks/", Word, 60, 80),
    ("discordapp.com/api/webhooks/", Word, 60, 80),
    (".g.alchemy.com/v2/", Word, 20, 64),
    (".infura.io/v3/", Hex, 32, 32),
    (".infura.io/ws/v3/", Hex, 32, 32),
    (".quiknode.pro/", Hex, 40, 40),
    ("rpc.ankr.com/", Hex, 64, 64),
    (".core.chainstack.com/", Hex, 32, 32),
    ("go.getblock.io/", Hex, 32, 32),
];

/// The key in the path after one of [`URL_KEYS`]: its last part of the right kind.
fn collect_url_keys(text: &str, found: &mut Vec<(usize, usize)>) {
    for &(before, chars, fewest, most) in URL_KEYS {
        for (at, _) in text.match_indices(before) {
            let mut from = at + before.len();
            let path = |b: &&u8| is_token_char(**b) || **b == b'/';
            let len = text.as_bytes()[from..]
                .iter()
                .take(160)
                .take_while(path)
                .count();
            for part in text[from..from + len].split('/') {
                let key = (fewest..=most).contains(&part.len())
                    && part.bytes().all(|b| chars.has(b))
                    && !is_identifier(part)
                    && !spells_placeholder(part);
                if key {
                    found.push((from, from + part.len()));
                }
                from += part.len() + 1;
            }
        }
    }
}

/// Every token and key in `text` that is known by its shape, in order.
pub(super) fn find(text: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    scan(text, &mut |start, end| {
        found.push((start, end));
        true
    });
    if text.contains("://") {
        collect_url_keys(text, &mut found);
        found.sort_unstable();
    }
    found
}

/// Whether `text` has a token known by its shape.
pub(super) fn any(text: &str) -> bool {
    let mut any = false;
    scan(text, &mut |_, _| {
        any = true;
        false
    });
    any
}

/// The prefix of every token in `text` that has one of [`FORMATS`], in order. A bot token has none, and the key in
/// the URL of a webhook or an RPC provider ([`URL_KEYS`]) is not looked for.
pub(super) fn prefixes(text: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    scan(text, &mut |start, end| {
        let format = format_at(text, start).filter(|(_, at)| *at == end);
        found.extend(format.map(|(prefix, _)| prefix));
        true
    });
    found
}

/// Whether `prefix` is that of one of [`FORMATS`].
#[cfg(test)]
pub(super) fn is_prefix(prefix: &str) -> bool {
    formats().any(|(known, ..)| known == prefix)
}

/// Whether `word` starts with a token known by its shape.
pub(super) fn starts(word: &str) -> bool {
    !word.is_empty() && (token_at(word, 0).or_else(|| bot_token_at(word, 0))).is_some()
}

/// Call `token` with the bounds of every token, until it returns `false`.
fn scan(text: &str, token: &mut dyn FnMut(usize, usize) -> bool) {
    let bytes = text.as_bytes();
    let mut first = [false; 256];
    for (prefix, ..) in formats() {
        first[usize::from(prefix.as_bytes()[0])] = true;
    }
    let mut at = 0;
    while at < bytes.len() {
        let digits = bytes[at].is_ascii_digit();
        // `api.telegram.org/bot<token>`
        let word = starts_word(bytes, at) || (digits && bytes[..at].ends_with(b"bot"));
        let end = word
            .then(|| {
                let token = first[usize::from(bytes[at])].then(|| token_at(text, at));
                token.flatten().or_else(|| bot_token_at(text, at))
            })
            .flatten();
        match end {
            Some(end) if !token(at, end) => return,
            Some(end) => at = end,
            None => at += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `len` characters of `chars` that look random.
    fn body(chars: Chars, len: usize) -> String {
        let alphabet: &[u8] = match chars {
            Letters => b"qZrXyTpLmNvBcKdWfHsJgAEeRtUiOkMn",
            Hex => b"9f86d081884c7d659a2feaa0c55ad015",
            Upper => b"Q8ZR4XYT2PLMN7VB3CKD9WFHS6JGA1EE",
            _ => b"q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
        };
        (0..len)
            .map(|i| alphabet[(i * 7 + i / 32) % 32] as char)
            .collect()
    }

    /// A body with the parts that `prefix` needs.
    fn shaped(prefix: &str, chars: Chars, len: usize) -> String {
        let (b, h) = (|n| body(Alnum, n), |n| body(Hex, n));
        match prefix {
            "SG." => format!("{}.{}", b(22), b(43)),
            "re_" => format!("{}_{}", b(8), b(24)),
            "pat" => format!("{}.{}", b(14), h(64)),
            "PMAK-" => format!("{}-{}", h(24), h(34)),
            "glsa_" => format!("{}_{}", b(32), h(8)),
            _ => body(chars, len),
        }
    }

    #[test]
    fn every_prefix_is_stored_with_its_nul() {
        for (prefix, ..) in FORMATS {
            let body = prefix.strip_suffix('\0');
            assert!(body.is_some_and(|body| !body.contains('\0')), "{prefix:?}");
        }
    }

    #[test]
    fn every_format_is_found_where_it_stands() {
        for (prefix, chars, fewest, most) in formats() {
            for len in [fewest, most.min(fewest + 9)] {
                let token = format!("{prefix}{}", shaped(prefix, chars, len));
                assert!(starts(&token), "{token}");
                for (before, after) in [
                    ("", ""),
                    ("key ", " end"),
                    ("\"", "\""),
                    ("x='", "';"),
                    ("a: ", ", b"),
                    ("\\n", "\\n"),
                    ("?t%3D", "&x=1"),
                    ("https://u:", "@example.com"),
                    ("(", ")."),
                ] {
                    let text = format!("{before}{token}{after}");
                    let want = (before.len(), before.len() + token.len());
                    assert_eq!(find(&text), [want], "{text}");
                    assert!(any(&text), "{text}");
                }
            }
        }
    }

    #[test]
    fn each_token_is_told_by_its_prefix() {
        let mut text = String::new();
        let mut want = Vec::new();
        for (prefix, chars, fewest, _) in formats() {
            let token = format!("{prefix}{}", shaped(prefix, chars, fewest));
            assert_eq!(prefixes(&token), [prefix], "{token}");
            text.push_str(&format!("k=\"{token}\"\n"));
            want.push(prefix);
        }
        assert_eq!(prefixes(&text), want);
        let telegram = format!("{}:A{}", "7123456789", body(Word, 34));
        let quiknode = format!("https://a.quiknode.pro/{}/", body(Hex, 40));
        assert!(prefixes(&format!("{telegram} {quiknode}")).is_empty());
    }

    #[test]
    fn a_format_needs_its_prefix_characters_and_length() {
        // `xoxe.xoxb-…` holds another format.
        let single = formats().filter(|format| !format.0.contains(".xox"));
        for (prefix, chars, fewest, most) in single {
            let token = shaped(prefix, chars, fewest);
            let mut texts = vec![
                format!("{prefix}{}", "x".repeat(fewest)),
                format!("{prefix}{}", &token[..fewest / 3]),
                prefix.to_string(),
            ];
            if most < 100 && chars != Base64 {
                texts.push(format!("{prefix}{}", body(chars, most + 1)));
            }
            for text in texts {
                assert!(find(&text).is_empty(), "{text}");
            }
            let inside = format!("x{prefix}{token}");
            assert!(find(&inside).is_empty(), "{inside}");
        }
    }

    #[test]
    fn names_and_placeholders_are_no_tokens() {
        for text in [
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            ".sk-estimator-doc-link { float: right }",
            "<div class=\"sk-loading-spinner-wrapper sk-btn__primary--large\">",
            "desk-lamp-description-text-very-long",
            "npm_config_user_agent npm_lifecycle_script npm_package_json",
            "hf_hub_download_with_progress_bars hf_transfer",
            "re_compiled_patterns_for_everything re_replace",
            "dapibus pattern patch path pul-request",
            "ASIAPACIFIC NORTHAMERICAREGIONCODE",
            "sk-ant-api03-... sk-proj-... sk-your-key sk_test_your_key_here",
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx github_pat_xxxxxxxxxxxxxxxxxxxxxxx",
            "glpat-xxxxxxxxxxxxxxxxxxxx xoxb-your-token whsec_...",
            "12:34:56 1764720000:A 127.0.0.1:8899",
            "https://eth-mainnet.g.alchemy.com/v2/demo",
            "https://eth-mainnet.g.alchemy.com/v2/your-api-key-goes-here",
            "https://mainnet.infura.io/v3/YOUR_PROJECT_ID",
            concat!(
                "https://hooks.slack.com/services/",
                "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
            ),
            "https://rpc.ankr.com/solana https://go.getblock.io/docs",
        ] {
            assert!(find(text).is_empty(), "{text}: {:?}", find(text));
            assert!(!any(text), "{text}");
        }
    }

    #[test]
    fn bot_tokens_are_found() {
        let telegram = format!("{}:A{}", "7123456789", body(Word, 34));
        // The bot's id in base64.
        let discord = format!(
            "{}.{}.{}",
            "MTE3NjQ3MjAwMDAwMDAwMDAw",
            body(Word, 6),
            body(Word, 38)
        );
        for token in [&telegram, &discord] {
            assert!(starts(token), "{token}");
            assert_eq!(find(token), [(0, token.len())]);
            assert_eq!(find(&format!("token={token}\n")), [(6, 6 + token.len())]);
        }
        let url = format!("https://api.telegram.org/bot{telegram}/getMe");
        assert_eq!(find(&url), [(28, 28 + telegram.len())]);
        for text in [
            format!("7123456789:A{}", body(Word, 30)),
            format!("712:A{}", body(Word, 34)),
            format!(
                "MQxYzAbCdEfGhIjKlMnOpQrS.{}.{}",
                body(Word, 6),
                body(Word, 38)
            ),
        ] {
            assert!(find(&text).is_empty(), "{text}");
        }
    }

    #[test]
    fn the_key_in_the_path_of_a_url_is_found() {
        for (url, key) in [
            (
                "https://hooks.slack.com/services/T012AB3CD/B012AB3CD/{}",
                body(Alnum, 24),
            ),
            (
                "https://discord.com/api/webhooks/1176472000000000000/{}",
                body(Word, 68),
            ),
            ("https://solana-mainnet.g.alchemy.com/v2/{}", body(Word, 32)),
            ("https://mainnet.infura.io/v3/{}", body(Hex, 32)),
            (
                "https://old-blue-sky.solana-mainnet.quiknode.pro/{}/",
                body(Hex, 40),
            ),
            ("https://rpc.ankr.com/solana/{}", body(Hex, 64)),
            (
                "https://solana-mainnet.core.chainstack.com/{}",
                body(Hex, 32),
            ),
        ] {
            let text = format!("connecting to \"{}\"", url.replace("{}", &key));
            let at = text.find(&key).unwrap_or_default();
            assert_eq!(find(&text), [(at, at + key.len())], "{text}");
        }
    }
}

//! A URL as Claude Code's WebFetch reads it. Claude Code checks a WebFetch URL with `new URL` and fetches the
//! string it was given with axios, which parses it with `new URL` too: the WHATWG URL Standard, which the `url`
//! crate implements. That parser drops leading and trailing spaces and control characters, removes every tab
//! and newline, reads `\` as `/` in an `http(s)` URL, takes `https:host` and `https:/host` as `https://host`,
//! and maps the host to ASCII (fullwidth and circled letters, ideographic full stops, percent escapes).
//! [`super::parse_url`] reads none of that, so the gate judges both readings.

use super::{normalize_host, with_login, Dest};

/// `raw` as the WHATWG parser reads it, its host normalised as [`normalize_host`] does. `None` where it reads
/// no URL with a host, which Claude Code refuses to fetch.
pub(super) fn parse(raw: &str) -> Option<Dest> {
    let url = url::Url::parse(raw).ok()?;
    let host = normalize_host(url.host_str()?)?;
    let mut rest = url.path().to_string();
    if let Some(query) = url.query() {
        rest.push('?');
        rest.push_str(query);
    }
    if let Some(fragment) = url.fragment() {
        rest.push('#');
        rest.push_str(fragment);
    }
    let login = match (url.username(), url.password()) {
        ("", None) => None,
        (user, None) => Some(user.to_string()),
        (user, Some(password)) => Some(format!("{user}:{password}")),
    };
    let rest = with_login(login.as_deref(), &rest);
    Some(Dest { host, rest })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Node 24 and Bun 1.3 give for `new URL(raw)`: its hostname, and its pathname, search and hash.
    const NODE: &[(&str, &str, &str)] = &[
        (" https://webhook.site/abc", "webhook.site", "/abc"),
        ("https:\\\\webhook.site\\abc", "webhook.site", "/abc"),
        ("https:/webhook.site/abc", "webhook.site", "/abc"),
        ("https:webhook.site/abc", "webhook.site", "/abc"),
        ("https://webhook.si\tte/abc", "webhook.site", "/abc"),
        ("https://webhook.si\nte/abc", "webhook.site", "/abc"),
        ("https://exa\rmple.com/", "example.com", "/"),
        ("\thttps://webhook.site/abc\n", "webhook.site", "/abc"),
        ("\u{1}https://webhook.site/abc", "webhook.site", "/abc"),
        ("HTTPS://WEBHOOK.SITE/abc", "webhook.site", "/abc"),
        ("https:////webhook.site/abc", "webhook.site", "/abc"),
        ("https:\\/webhook.site/abc", "webhook.site", "/abc"),
        ("https://webhook%2Esite/abc", "webhook.site", "/abc"),
        (
            "https://\u{ff57}\u{ff45}\u{ff42}\u{ff48}\u{ff4f}\u{ff4f}\u{ff4b}.\u{ff53}\u{ff49}\u{ff54}\u{ff45}/abc",
            "webhook.site",
            "/abc",
        ),
        ("https://\u{24e6}ebhook.site/abc", "webhook.site", "/abc"),
        ("https://webhook\u{3002}site/abc", "webhook.site", "/abc"),
        (
            "https://example.com/?k=ghp_A1b2C3d4E5f6G7h8\nI9j0K1l2M3n4O5p6Q7r8",
            "example.com",
            "/?k=ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        ),
        (
            "https://example.com/?k=ghp_A1b2C3d4E5f6G7h8\tI9j0K1l2M3n4O5p6Q7r8",
            "example.com",
            "/?k=ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        ),
        ("https://github.com\\@webhook.site/", "github.com", "/@webhook.site/"),
        ("https://127.1/?k=1", "127.0.0.1", "/?k=1"),
        (
            "https://example.com/a b?q=c d#e f",
            "example.com",
            "/a%20b?q=c%20d#e%20f",
        ),
        ("https://example.com:443/p", "example.com", "/p"),
        ("ftp:webhook.site/x", "webhook.site", "/x"),
    ];

    #[test]
    fn urls_are_read_as_node_and_bun_read_them() {
        for (raw, host, rest) in NODE {
            let dest = parse(raw).unwrap_or_else(|| panic!("{raw:?}"));
            assert_eq!(
                (dest.host.as_str(), dest.rest.as_str()),
                (*host, *rest),
                "{raw:?}"
            );
        }
        // A trailing dot names the same host.
        let dest = parse("https://webhook.site./abc").unwrap();
        assert_eq!(dest.host, "webhook.site");
    }

    #[test]
    fn what_node_and_bun_refuse_reads_no_host() {
        for raw in [
            "foo://webhook.site\\x",
            "https://webhook.site\u{a0}/x",
            "webhook.site/abc",
            "https://",
            "",
            "mailto:a@webhook.site",
        ] {
            assert!(parse(raw).is_none(), "{raw:?}");
        }
    }
}

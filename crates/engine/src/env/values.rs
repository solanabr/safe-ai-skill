//! Literal secret values for the redact hook's value-based scrubbing.
//!
//! Collects the literal values of the project's env-class files (`.env`, `.env.local`,
//! `.env.<env>`, `*.env`, `.envrc`, `.dev.vars`, … found under the hook cwd) so PostToolUse
//! output can have them replaced by `«redacted:KEY»`. Only values a redactor can match and that
//! are plausibly secret are kept:
//! - at least [`MIN_VALUE_LEN`] bytes, and a literal (function calls such as `exec(…)`,
//!   `$(…)` and `$X` expansions have no literal and are never evaluated);
//! - not empty, a placeholder, or a verbatim-safe word (booleans, cluster monikers, log levels,
//!   small integers);
//! - a secret by its name and its looks ([`redact::is_secret_value`]: `JWT_SECRET=…`, but not
//!   `KEY_PREFIX=orders-prod`), or by its looks alone ([`redact::looks_like_secret`]: a known
//!   credential format, a long random token); an app, bucket or image name stays visible;
//! - a URL or a connection string only with a credential in it (a password, a key in a parameter or
//!   the path), unless a `.env.schema` in the same directory declares the key and it is sensitive there;
//! - a Solana public key (base58 of 32 bytes: a program id, mint or wallet address) only under the
//!   name of a secret or a seed (`SIGNER_SEED`), or when its schema item is `@sensitive`;
//! - a plain file path (`ANCHOR_WALLET=~/.config/solana/id.json`, [`redact::is_plain_path`]) only when
//!   its schema item is `@sensitive`: it is where a keypair is, not the key.
//!
//! A schema only widens the set, by the keys it declares: its default says nothing about others, and
//! `@public` / `@sensitive=false` never remove a value the base rule keeps (repo files only tighten). The walk is bounded (depth, entries, files, bytes), and
//! an unreadable file is skipped: the scrub is defence in depth and fails open.

use std::path::Path;

use super::parse::EnvFile;
use super::render::Shown;
use super::schema::{self, Schema, ValueKind};
use crate::gates::secretpath::{self, Class};
use crate::redact::{self, Source};

/// Shortest value scrubbed (shorter literals match too much ordinary output).
pub const MIN_VALUE_LEN: usize = 8;

const MAX_DEPTH: usize = 4;
/// Directories listed per walk (the budget goes to directories, not files).
const MAX_DIRS: usize = 2_000;
const MAX_FILES: usize = 64;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_VALUES: usize = 512;

/// Directories never descended into.
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".next",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
];

/// A value to scrub and the key it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownValue {
    pub key: String,
    pub value: String,
}

/// The scrubbable values of every env-class file under `cwd`, longest first.
///
/// Breadth-first over directories: each directory's own env-class files are read (names are
/// classified before any `stat`, and only those that may be env names in full,
/// [`secretpath::may_be_env_name`]) before deeper directories are listed, so a big tree spends
/// its budget on directories near the root and the root's `.env` is never skipped. Directory
/// symlinks are not followed; a symlinked env file counts when it resolves to a regular file.
pub fn load(cwd: &Path) -> Vec<KnownValue> {
    let mut out: Vec<KnownValue> = Vec::new();
    walk(cwd, |bytes, schema| {
        collect(bytes, schema, &mut out);
        out.len() < MAX_VALUES
    });
    out.sort_by(|a, b| b.value.len().cmp(&a.value.len()).then(a.key.cmp(&b.key)));
    out.dedup_by(|a, b| a.value == b.value);
    out.truncate(MAX_VALUES);
    out
}

/// The keys of the env-class files under `cwd` (as [`load`] finds them) whose literal value is a
/// URL or a connection string with a credential in it ([`redact::holds_credential`]): an RPC
/// endpoint with its key, whatever the key is called. Every such key, also two with one value.
pub fn keyed_url_keys(cwd: &Path) -> std::collections::BTreeSet<String> {
    let mut keys = std::collections::BTreeSet::new();
    walk(cwd, |bytes, schema| {
        let mut found = Vec::new();
        collect(bytes, schema, &mut found);
        let keyed = found
            .into_iter()
            .filter(|v| redact::holds_credential(&v.value));
        keys.extend(keyed.map(|v| v.key));
        keys.len() < MAX_VALUES
    });
    keys
}

/// Each env-class file under `cwd`, with the `.env.schema` beside it, breadth-first and bounded
/// (see [`load`]); no directory is listed after `visit` returns false.
fn walk(cwd: &Path, mut visit: impl FnMut(&[u8], Option<&Schema>) -> bool) {
    let mut more = true;
    let mut files = 0usize;
    let mut queue = std::collections::VecDeque::from([(cwd.to_path_buf(), 0usize)]);
    let mut listed = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if listed >= MAX_DIRS || files >= MAX_FILES || !more {
            break;
        }
        listed += 1;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut env_files = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < MAX_DEPTH && !SKIP_DIRS.contains(&name) {
                    queue.push_back((entry.path(), depth + 1));
                }
            } else if secretpath::may_be_env_name(name) && secretpath::classify(name) == Class::Env
            {
                env_files.push(entry.path());
            }
        }
        if env_files.is_empty() {
            continue;
        }
        let schema = read_bounded(&dir.join(".env.schema"), schema::MAX_SCHEMA_BYTES as u64)
            .map(|b| Schema::parse(&b));
        for path in env_files {
            if files >= MAX_FILES {
                break;
            }
            files += 1;
            if let Some(bytes) = read_env_prefix(&path) {
                more &= visit(&bytes, schema.as_ref());
            }
        }
    }
}

/// Add the scrubbable values of one env file.
pub fn collect(bytes: &[u8], schema: Option<&Schema>, out: &mut Vec<KnownValue>) {
    let file = EnvFile::parse(bytes);
    for (_, entry) in file.entries() {
        let ValueKind::Literal(value) = schema::value_kind(&file.body, entry) else {
            continue;
        };
        // The schema's default is about the keys it declares. Another one (`NEXT_PUBLIC_RPC_URL` in an
        // `.env.local`) goes by its name and its value, as without a schema.
        let declared = schema.and_then(|s| s.item(&entry.key));
        let sensitive = declared.is_some() && schema.is_some_and(|s| s.is_sensitive(&entry.key));
        let explicit = declared.and_then(|i| i.explicit_sensitive()) == Some(true);
        if !scrubbable(&entry.key, &value, sensitive, explicit) {
            continue;
        }
        if let Ok(text) = String::from_utf8(value) {
            out.push(KnownValue {
                key: entry.key.clone(),
                value: text,
            });
        }
    }
}

/// Whether a literal value is scrubbed:
/// - never: shorter than [`MIN_VALUE_LEN`], empty, a placeholder;
/// - always (otherwise): the key carries an explicit item `@sensitive` (`explicit`);
/// - never: a verbatim-safe word or a plain file path ([`redact::is_plain_path`]), such as the
///   `ANCHOR_WALLET` keypair path that `Anchor.toml` prints;
/// - a URL only when it carries a credential ([`redact::holds_credential`]) or is schema-sensitive;
/// - a Solana public key ([`redact::is_base58_pubkey`]) only under the name of a secret or a seed
///   (`SIGNER_SEED`), not under `PROGRAM_ID` or `ADMIN_KEY`, since `declare_id!`, `Anchor.toml` and
///   deploy output print it;
/// - a value its name and its looks make a secret ([`redact::is_secret_value`]), a connection string
///   with a password in it;
/// - never: a bare hostname or IP, a cloud region, a plain word;
/// - otherwise when the key is schema-sensitive or the value looks like secret material
///   ([`redact::looks_like_secret`]).
fn scrubbable(key: &str, value: &[u8], sensitive: bool, explicit: bool) -> bool {
    let shown = Shown::of(value);
    if value.len() < MIN_VALUE_LEN || matches!(shown, Shown::Empty | Shown::Placeholder) {
        return false;
    }
    // An item's own `@sensitive` always scrubs; only `@defaultSensitive` yields to the
    // exemptions below.
    if explicit {
        return true;
    }
    let text = String::from_utf8_lossy(value);
    if matches!(shown, Shown::Verbatim(_)) || redact::is_plain_path(&text) {
        return false;
    }
    let credential = redact::holds_credential(&text);
    if matches!(shown, Shown::Url { .. }) {
        return sensitive || credential;
    }
    let secret = redact::is_secret_value(key, &text, Source::EnvFile);
    if redact::is_base58_pubkey(&text) {
        return secret;
    }
    secret
        || credential
        || (!is_plain_identifier(&text) && (sensitive || redact::looks_like_secret(&text)))
}

/// Bare hostnames, IPs (v4/v6, optional port), cloud regions and plain words: shapes that
/// appear in ordinary output and source, never credentials by themselves.
fn is_plain_identifier(text: &str) -> bool {
    let host_port = text.rsplit_once(':').map_or(text, |(h, p)| {
        if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            text
        }
    });
    let ipv4 = host_port.split('.').count() == 4
        && host_port
            .split('.')
            .all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u8>().is_ok());
    let ipv6 = text.contains("::") && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
    let hostname = host_port.contains('.')
        && host_port
            .split('.')
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && host_port
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_alphabetic()));
    let parts: Vec<&str> = text.split('-').collect();
    let region = (3..=4).contains(&parts.len())
        && parts[..parts.len() - 1]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase()))
        && parts
            .last()
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    let word = text
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_');
    ipv4 || ipv6 || hostname || region || word
}

/// The env file at `path`, or of a larger one the complete lines in its first
/// [`MAX_FILE_BYTES`]: a file at the limit keeps a last assignment without a line ending.
fn read_env_prefix(path: &Path) -> Option<Vec<u8>> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let limit = MAX_FILE_BYTES as usize;
    let mut bytes = super::read_prefix(path, limit).ok()?;
    if bytes.len() > limit {
        let end = bytes[..limit]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        bytes.truncate(end);
    }
    Some(bytes)
}

/// The regular file at `path` when it holds at most `max` bytes.
fn read_bounded(path: &Path, max: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let bytes = super::read_prefix(path, max as usize).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(env: &str, schema: Option<&str>) -> Vec<(String, String)> {
        let schema = schema.map(|s| Schema::parse(s.as_bytes()));
        let mut out = Vec::new();
        collect(env.as_bytes(), schema.as_ref(), &mut out);
        out.into_iter().map(|v| (v.key, v.value)).collect()
    }

    #[test]
    fn keeps_secret_literals_only() {
        let got = values(
            "API_KEY=supersecretvalue\nB=short\nC=production\nD=12345\nE=<your-key>\nF=exec(op read x)\nG=$(cat k)\nH=\"${A}-x\"\nI_TOKEN='lit$(x)eral'\nJ=https://api.devnet.solana.com\nK=https://u:p@db.example.com/x\nL=https://g.alchemy.com/v2/abcdefghijklmnopqrstuvwx\nM=https://rpc.example.com/?api-key=zzz\nN=Xq7#pL2vR9mK4wZ1\n",
            None,
        );
        let keys: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["API_KEY", "I_TOKEN", "K", "L", "M", "N"]);
    }

    #[test]
    fn public_keys_are_kept_unless_secret_named() {
        let b58 = |bytes: Vec<u8>| bs58::encode(bytes).into_string();
        let program_id = b58((0..32u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect());
        let mint = b58((0..32u8)
            .map(|i| i.wrapping_mul(53).wrapping_add(7))
            .collect());
        let seed = b58((0..32u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(5))
            .collect());
        let keypair = b58((0..64u8)
            .map(|i| i.wrapping_mul(41).wrapping_add(3))
            .collect());
        let env = format!(
            "PROGRAM_ID={program_id}\nNEXT_PUBLIC_PROGRAM_ID={program_id}\nMINT={mint}\n\
             ADMIN_WALLET={mint}\nUPGRADE_AUTHORITY={program_id}\nSIGNER_SEED={seed}\n\
             PRIVATE_KEY={keypair}\nHELIUS_API_KEY=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n\
             NEXT_PUBLIC_HELIUS_API_KEY=0b1c2d3e-4f5a-6b7c-8d9e-0f1a2b3c4d5e\n\
             RELAY_BLOB=Xq7pL2vR9mK4wZ1aB3cD\n"
        );
        let keys = |schema: Option<&str>| -> Vec<String> {
            values(&env, schema).into_iter().map(|(k, _)| k).collect()
        };
        // A random value that is not a public key still counts under a neutral name.
        let secret = [
            "SIGNER_SEED",
            "PRIVATE_KEY",
            "HELIUS_API_KEY",
            "NEXT_PUBLIC_HELIUS_API_KEY",
            "RELAY_BLOB",
        ];
        assert_eq!(keys(None), secret);
        // A schema's default sensitivity does not make a public key secret; an item's own
        // `@sensitive` does.
        assert_eq!(keys(Some("# ---\nPROGRAM_ID=\nMINT=\n")), secret);
        let marked = keys(Some(
            "# @defaultSensitive=false\n# ---\n# @sensitive\nPROGRAM_ID=\n",
        ));
        assert!(marked.contains(&"PROGRAM_ID".to_string()), "{marked:?}");
        assert!(!marked.contains(&"MINT".to_string()), "{marked:?}");
    }

    #[test]
    fn a_key_the_schema_does_not_declare_goes_by_its_name_and_value() {
        let env = "NEXT_PUBLIC_RPC_URL=https://api.devnet.solana.com\nAPP_NAME='My Solana App'\n\
                   SITE_URL=https://app.example.com/home\nLOG_FORMAT=json+color\n\
                   HELIUS_RPC_URL=https://devnet.helius-rpc.com/?api-key=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n\
                   API_KEY=supersecretvalue\nRELAY=Xq7pL2vR9mK4wZ1aB3cD\n";
        let keys = |schema: &str| -> Vec<String> {
            let kept = values(env, Some(schema)).into_iter();
            kept.map(|(k, _)| k).collect()
        };
        let secret = ["HELIUS_RPC_URL", "API_KEY", "RELAY"];
        assert_eq!(keys("# @defaultSensitive=true\n# ---\nOTHER=\n"), secret);
        // What it declares is sensitive unless it says otherwise.
        let declared = "# @defaultSensitive=true\n# ---\nNEXT_PUBLIC_RPC_URL=\nAPP_NAME=\n";
        let mut all = vec!["NEXT_PUBLIC_RPC_URL", "APP_NAME"];
        all.extend(secret);
        assert_eq!(keys(declared), all);
    }

    #[test]
    fn word_like_values_are_kept_and_credentials_are_not() {
        let hex64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let stripe = concat!("sk_", "live_51HxYzAbCdEfGhIjKlMnOpQr");
        let env = format!(
            "APP_NAME=MySolanaApp2024\nS3_BUCKET=vault-assets-2024x\n\
             DB_NAME=solana_app_production\nIMAGE=ghcr.io/acme/vault-api:1.4.2\n\
             BRANCH=feat/redact-fix-2024\nBUILD=a1b2c3d4e5\n\
             HELIUS=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\nSTRIPE={stripe}\n\
             GH=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\nAWS_ID=AKIAIOSFODNN7EXAMPLE\n\
             AWS_TMP=ASIAIOSFODNN7EXAMPLE\nRANDOM=q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\n\
             HEXKEY={hex64}\nDB_PASSWORD=hunter2x\n"
        );
        let keys: Vec<String> = values(&env, None).into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            [
                "HELIUS",
                "STRIPE",
                "GH",
                "AWS_ID",
                "AWS_TMP",
                "RANDOM",
                "HEXKEY",
                "DB_PASSWORD"
            ]
        );
    }

    #[test]
    fn connection_strings_are_scrubbed_and_settings_are_kept() {
        let env = "DB_CONNECTION=\"Server=db.example.net;Database=app;User ID=sa;Password=hunter2-Blue!\"\n\
                   PG_CONN=\"host=db.example.net user=app password=hunter2-Blue! dbname=app\"\n\
                   DATABASE_URL=\"sqlserver://db.example.net:1433;user=sa;password=hunter2-Blue!\"\n\
                   HELIUS_RPC_URL=https://mainnet.helius-rpc.com?api-key=3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f\n\
                   MYSQL_ROOT_PW=Tr0ub4dor&3xy\nGPG_PASSPHRASE=correct horse battery\n\
                   LOCAL_URL=postgres://postgres:postgres@localhost:5432/app\nSQLITE_URL=file:./dev.db\n\
                   REPO=https://github.com/acme/solana-vault-program\nPOSTGRES_PASSWORD=postgres\n\
                   KEY_PREFIX=orders-prod\nSESSION_COOKIE=app_session_v2\nAUTH_MODE=oauth2-proxy\n\
                   NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=acme.firebaseapp.com\nTOKEN_NAME=\"Wrapped Solana\"\n";
        let keys: Vec<String> = values(env, None).into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            [
                "DB_CONNECTION",
                "PG_CONN",
                "DATABASE_URL",
                "HELIUS_RPC_URL",
                "MYSQL_ROOT_PW",
                "GPG_PASSPHRASE"
            ]
        );
    }

    #[test]
    fn plain_identifiers_are_not_scrubbed_unless_named() {
        let got = values(
            "DB_HOST=postgres\nREGION=us-east-1\nHOST=db.internal.example.com\nADDR=127.0.0.1:5432\nV6=fe80::1:2\nNAME=hello_world_app\nDB_PASSWORD=correcthorse\n",
            None,
        );
        assert_eq!(
            got,
            vec![("DB_PASSWORD".to_string(), "correcthorse".to_string())]
        );
        // `@defaultSensitive` (here implied) does not make plain identifiers secret.
        let schema = values("DB_HOST=postgres\n", Some("# ---\nDB_HOST=\n"));
        assert!(schema.is_empty());
    }

    #[test]
    fn plain_paths_are_kept() {
        let env = "ANCHOR_WALLET=~/.config/solana/id.json\n\
                   WALLET_KEY=/Users/dev/.config/solana/deployer.json\n\
                   DEPLOYER_KEY=./keys/deployer-devnet.json\n\
                   UPGRADE_KEY=../keys/upgrade-authority.json\n\
                   SSH_KEY='$HOME/.ssh/id_ed25519'\n\
                   SOLANA_PRIVATE_KEY_PATH=/Users/dev/.config/solana/id.json\n\
                   SECRET_FILE=/run/secrets/db_password\n\
                   SESSION_KEY=/Ab3+xY9/kLm2Pq8/Rt5Vw7+Zc1/De4Fg6Hj8Kl0Mn2=\n\
                   COOKIE_KEY=/X1PSRU5/IPiAXsvHhrT9A==\n\
                   UPLOAD_TOKEN=/v1/q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee\n";
        let keys = |schema: Option<&str>| -> Vec<String> {
            values(env, schema).into_iter().map(|(k, _)| k).collect()
        };
        let scrubbed = ["SESSION_KEY", "COOKIE_KEY", "UPLOAD_TOKEN"];
        assert_eq!(keys(None), scrubbed);
        // A schema's default sensitivity does not make a path secret; an item's own
        // `@sensitive` does.
        assert_eq!(keys(Some("# ---\nANCHOR_WALLET=\nWALLET_KEY=\n")), scrubbed);
        let marked = keys(Some(
            "# @defaultSensitive=false\n# ---\n# @sensitive\nWALLET_KEY=\n",
        ));
        assert!(marked.contains(&"WALLET_KEY".to_string()), "{marked:?}");
        assert!(!marked.contains(&"DEPLOYER_KEY".to_string()), "{marked:?}");
    }

    #[test]
    fn explicit_sensitive_always_scrubs() {
        let env = "MASTER=correct-horse-battery-staple\nMODE=production\nEMPTY=\n";
        let schema = "# @defaultSensitive=false\n# ---\n# @sensitive\nMASTER=\n# @sensitive\nMODE=\n# @sensitive\nEMPTY=\n";
        let got: Vec<String> = values(env, Some(schema))
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(got, vec!["MASTER", "MODE"]);
        assert!(values(env, Some("# ---\nMASTER=\nMODE=\n")).is_empty());
    }

    #[test]
    fn schema_sensitivity_adds_public_urls_but_never_removes() {
        let env = "RPC=https://rpc.example.com/v1\nTOKEN=tok_abcdefghij\n";
        assert_eq!(values(env, None).len(), 1);
        assert_eq!(values(env, Some("# ---\nRPC=\nTOKEN=\n")).len(), 2);
        let public = "# @defaultSensitive=false\n# ---\n# @public\nRPC=\n# @public\nTOKEN=\n";
        let got = values(env, Some(public));
        assert_eq!(
            got,
            vec![("TOKEN".to_string(), "tok_abcdefghij".to_string())]
        );
    }

    #[test]
    fn redacts_complete_lines_in_the_first_mib_of_an_oversized_env() {
        let dir = std::env::temp_dir().join(format!("env-prefix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let limit = MAX_FILE_BYTES as usize;
        let mut bytes = b"DB_PASSWORD=hunter2x\n#".to_vec();
        let tail = b"\nTAIL_TOKEN=secret_tail_012345";
        bytes.resize(limit + 1 - tail.len(), b'.');
        bytes.extend_from_slice(tail);
        std::fs::write(&path, &bytes).unwrap();
        let large = load(&dir);
        std::fs::write(&path, &bytes[..limit]).unwrap();
        let exact = load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            redact::scrub_values("hunter2x", &large).as_deref(),
            Some("«redacted:DB_PASSWORD»")
        );
        assert!(!large.iter().any(|entry| entry.key == "TAIL_TOKEN"));
        assert!(exact.iter().any(|entry| entry.key == "TAIL_TOKEN"));
    }

    #[test]
    fn load_walks_bounded_and_skips_heavy_dirs() {
        let dir = std::env::temp_dir().join(format!("values-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("apps/web")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        std::fs::write(dir.join(".env"), "ROOT_TOKEN=root_value_1234\n").unwrap();
        std::fs::write(
            dir.join("apps/web/.env.local"),
            "WEB_TOKEN=web_value_12345\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/pkg/.env"),
            "NM_TOKEN=nm_value_123456\n",
        )
        .unwrap();
        std::fs::write(dir.join(".env.example"), "EX_TOKEN=example_value_1\n").unwrap();
        let got: Vec<String> = load(&dir).into_iter().map(|v| v.key).collect();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got.contains(&"ROOT_TOKEN".to_string()) && got.contains(&"WEB_TOKEN".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every env file form is still read beside a folder of other files, whose names the walk
    /// does not classify in full ([`secretpath::may_be_env_name`]).
    #[test]
    fn load_finds_every_env_form_beside_other_files() {
        let dir = std::env::temp_dir().join(format!("values-forms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("flat")).unwrap();
        for i in 0..200 {
            std::fs::write(dir.join(format!("flat/f{i:05}.json")), "").unwrap();
        }
        let forms = [
            (".env", ""),
            (".envrc", "export "),
            (".dev.vars", ""),
            (".varlock-frozen-env", ""),
            (".env.local", ""),
            (".dev.vars.prod", ""),
            ("prod.env", ""),
            // Beside `prod.env` on a file system that ignores case, it would be the same file.
            ("upper/PROD.ENV", ""),
        ];
        std::fs::create_dir_all(dir.join("upper")).unwrap();
        for (i, (name, start)) in forms.iter().enumerate() {
            let line = format!("{start}KEY{i}_TOKEN=form_value_{i}_abcdefgh\n");
            std::fs::write(dir.join(name), line).unwrap();
        }
        let got: Vec<String> = load(&dir).into_iter().map(|v| v.key).collect();
        for (i, (name, _)) in forms.iter().enumerate() {
            assert!(got.contains(&format!("KEY{i}_TOKEN")), "{name}: {got:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_finds_root_and_shallow_env_files_in_big_trees() {
        let dir = std::env::temp_dir().join(format!("values-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Thousands of files in an early directory must not starve the root or a shallow dir.
        std::fs::create_dir_all(dir.join("aaa/assets")).unwrap();
        for i in 0..6_000 {
            std::fs::write(dir.join(format!("aaa/assets/f{i}.txt")), "").unwrap();
        }
        std::fs::create_dir_all(dir.join("zzz")).unwrap();
        std::fs::write(dir.join(".env"), "ROOT_TOKEN=root_value_1234\n").unwrap();
        std::fs::write(dir.join("zzz/.env"), "Z_TOKEN=zzz_value_12345\n").unwrap();
        let got: Vec<String> = load(&dir).into_iter().map(|v| v.key).collect();
        assert!(got.contains(&"ROOT_TOKEN".to_string()), "{got:?}");
        assert!(got.contains(&"Z_TOKEN".to_string()), "{got:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

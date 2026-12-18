//! The cluster `Anchor.toml` names, read as Anchor reads it.
//!
//! Anchor looks for the file upwards from the working directory, parses it as TOML and connects to
//! `[provider] cluster`: a moniker, an RPC URL, or a table with an `http` and a `ws` URL. For
//! `localnet` it builds the URL from where the project's own validator listens (`[test.validator]
//! bind_address`, `[surfpool] host`), so another machine there is no localnet.

use std::path::{Path, PathBuf};

use super::{classify_url, read_small_file, riskier, Network};

/// The file name, as Anchor compares it: in this case also where the file system ignores case.
const NAME: &str = "Anchor.toml";

/// The provider cluster of the nearest `Anchor.toml` (cwd, then ancestors; the first that exists
/// wins): `None` when there is no file or it sets no cluster, [`Network::Unknown`] when the cluster
/// is not recognized or the file cannot be read, is oversized or is no TOML.
pub fn network_from_anchor_toml(cwd: &Path) -> Option<Network> {
    anchor_toml_file_network(&nearest(cwd)?)
}

/// The folder of the nearest `Anchor.toml` (cwd, then ancestors): the Anchor workspace, whose
/// `target/deploy` holds the programs `anchor deploy` writes.
pub fn anchor_workspace(cwd: &Path) -> Option<PathBuf> {
    nearest(cwd).and_then(|file| file.parent().map(Path::to_path_buf))
}

/// The provider cluster the file at `path` names as an `Anchor.toml`.
pub fn anchor_toml_file_network(path: &Path) -> Option<Network> {
    read_small_file(path).map_or(Some(Network::Unknown), |text| provider_cluster(&text))
}

/// What a `localnet` the command names itself is for the project in `cwd`: [`Network::Localnet`],
/// unless the nearest `Anchor.toml` has the validator listen on another machine.
pub fn anchor_localnet(cwd: &Path) -> Network {
    let Some(path) = nearest(cwd) else {
        return Network::Localnet;
    };
    read_small_file(&path)
        .and_then(|text| Reader::strings(&text))
        .map_or(Network::Unknown, |strings| localnet(&strings))
}

/// The `solana_version` under `[toolchain]` of the nearest `Anchor.toml`: `None` without such a file,
/// `Some(None)` when it names none or can't be read.
pub fn toolchain_solana_version(cwd: &Path) -> Option<Option<String>> {
    let strings = read_small_file(&nearest(cwd)?).and_then(|text| Reader::strings(&text));
    let version = |strings: Strings| {
        let named = at(&strings, &["toolchain", "solana_version"]).last()?;
        Some(named.to_string())
    };
    Some(strings.and_then(version))
}

/// The shell commands the nearest `Anchor.toml` has Anchor run, with the folder that holds it: each
/// `[scripts]` entry as `scripts.<name>`, and each command of `[hooks]` as `hooks.<stage>` (a
/// snake-case name read as its kebab-case twin). `None` without a file; no commands when it can't
/// be read, which leaves its provider cluster Unknown ([`network_from_anchor_toml`]).
pub fn anchor_commands(cwd: &Path) -> Option<(PathBuf, Vec<(String, String)>)> {
    let path = nearest(cwd)?;
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let strings = read_small_file(&path).and_then(|text| Reader::strings(&text));
    let commands = strings
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(keys, command)| {
            let key = match keys.as_slice() {
                [table, name] if table == "scripts" => format!("scripts.{name}"),
                [table, stage] | [table, stage, _] if table == "hooks" => {
                    format!("hooks.{}", stage.replace('_', "-"))
                }
                _ => return None,
            };
            Some((key, command))
        })
        .collect();
    Some((dir, commands))
}

fn nearest(cwd: &Path) -> Option<PathBuf> {
    let listed = |entries: std::fs::ReadDir| {
        let mut names = entries.filter_map(|entry| Some(entry.ok()?.file_name()));
        names.any(|name| name == NAME)
    };
    cwd.ancestors()
        .find(|dir| {
            crate::localfs::symlink_metadata(dir.join(NAME)).is_ok()
                && crate::localfs::read_dir(dir).map_or(true, listed)
        })
        .map(|dir| dir.join(NAME))
}

/// The string values of a TOML text, each with the keys that lead to it.
type Strings = Vec<(Vec<String>, String)>;

/// The values at `path`.
fn at<'a>(strings: &'a Strings, path: &'a [&str]) -> impl Iterator<Item = &'a str> {
    let named = move |keys: &[String]| keys.iter().map(String::as_str).eq(path.iter().copied());
    strings
        .iter()
        .filter(move |(keys, _)| named(keys))
        .map(|(_, value)| value.as_str())
}

/// The provider cluster of `Anchor.toml` text; several fold to the riskiest.
fn provider_cluster(text: &str) -> Option<Network> {
    let Some(strings) = Reader::strings(text) else {
        return Some(Network::Unknown);
    };
    let named = at(&strings, &["provider", "cluster"])
        .chain(at(&strings, &["provider", "cluster", "http"]))
        .map(classify_url)
        .reduce(riskier)?;
    Some(match named {
        Network::Localnet => localnet(&strings),
        other => other,
    })
}

/// What Anchor's `localnet` is: the riskiest of the addresses the project's validator is given,
/// this machine without one.
fn localnet(strings: &Strings) -> Network {
    at(strings, &["test", "validator", "bind_address"])
        .chain(at(strings, &["surfpool", "host"]))
        .map(|host| classify_url(&format!("http://{host}/")))
        .filter(|network| *network != Network::Localnet)
        .reduce(riskier)
        .unwrap_or(Network::Localnet)
}

/// Deepest nesting of arrays and inline tables followed; deeper text is no `Anchor.toml`.
const MAX_NESTING: usize = 32;

/// A reader over TOML text: enough of the grammar to know which keys each string belongs to.
struct Reader<'a> {
    rest: &'a str,
    strings: Strings,
}

impl<'a> Reader<'a> {
    /// The strings of `text`, or `None` when it is not TOML. What an array or a `[[list]]` holds has
    /// an empty key in its path, so it is never at one a table has.
    fn strings(text: &'a str) -> Option<Strings> {
        let mut toml = Reader {
            rest: text.strip_prefix('\u{feff}').unwrap_or(text),
            strings: Vec::new(),
        };
        let mut table = Vec::new();
        loop {
            toml.skip(true);
            if toml.rest.is_empty() {
                return Some(toml.strings);
            }
            if toml.take("[") {
                let list = toml.take("[");
                table = toml.keys()?;
                toml.expect(if list { "]]" } else { "]" })?;
                if list {
                    table.push(String::new());
                }
            } else {
                toml.pair(&table, 0)?;
            }
            toml.skip(false);
            if !toml.rest.is_empty() && !toml.rest.starts_with(['\n', '\r']) {
                return None;
            }
        }
    }

    /// Skip blanks and a comment, and the lines after it when `lines`.
    fn skip(&mut self, lines: bool) {
        let blank = |c: char| matches!(c, ' ' | '\t') || (lines && matches!(c, '\n' | '\r'));
        loop {
            self.rest = self.rest.trim_start_matches(blank);
            if !self.rest.starts_with('#') {
                return;
            }
            let end = self.rest.find('\n').unwrap_or(self.rest.len());
            self.rest = &self.rest[end..];
            if !lines {
                return;
            }
        }
    }

    fn take(&mut self, token: &str) -> bool {
        let rest = self.rest.strip_prefix(token);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn expect(&mut self, token: &str) -> Option<()> {
        self.take(token).then_some(())
    }

    /// A key, or several with dots between them, with the blanks around it.
    fn keys(&mut self) -> Option<Vec<String>> {
        let mut keys = Vec::new();
        loop {
            self.skip(false);
            if self.rest.starts_with(['"', '\'']) {
                keys.push(self.string()?);
            } else {
                let bare = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
                let end = self.rest.find(|c| !bare(c)).unwrap_or(self.rest.len());
                let (key, rest) = self.rest.split_at(end);
                if key.is_empty() {
                    return None;
                }
                keys.push(key.to_string());
                self.rest = rest;
            }
            self.skip(false);
            if !self.take(".") {
                return Some(keys);
            }
        }
    }

    /// `key = value` inside the table at `table`.
    fn pair(&mut self, table: &[String], nesting: usize) -> Option<()> {
        let path = [table, &self.keys()?].concat();
        self.expect("=")?;
        self.value(&path, nesting)
    }

    fn value(&mut self, path: &[String], nesting: usize) -> Option<()> {
        if nesting > MAX_NESTING {
            return None;
        }
        self.skip(false);
        if self.rest.starts_with(['"', '\'']) {
            let value = self.string()?;
            self.strings.push((path.to_vec(), value));
        } else if self.take("[") {
            let item = [path, &[String::new()]].concat();
            self.list("]", |toml| toml.value(&item, nesting + 1))?;
        } else if self.take("{") {
            self.list("}", |toml| toml.pair(path, nesting + 1))?;
        } else {
            // A number, a boolean or a date.
            let end = self.rest.find([',', ']', '}', '#', '\n', '\r']);
            let (plain, rest) = self.rest.split_at(end.unwrap_or(self.rest.len()));
            let plain = plain.trim_end().trim_start_matches(['+', '-']);
            if !plain.starts_with(|c: char| c.is_ascii_digit())
                && !matches!(plain, "true" | "false" | "inf" | "nan")
            {
                return None;
            }
            self.rest = rest;
        }
        Some(())
    }

    /// Items with commas between them, up to `close`.
    fn list(&mut self, close: &str, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        loop {
            self.skip(true);
            if self.take(close) {
                return Some(());
            }
            item(self)?;
            self.skip(true);
            if !self.take(",") {
                return self.expect(close);
            }
        }
    }

    /// The string at the front, decoded: basic or literal, on one line or several.
    fn string(&mut self) -> Option<String> {
        let quote = self.rest.chars().next()?;
        let close = quote.to_string().repeat(3);
        let long = self.take(&close);
        if long {
            // A line break right after the opening quotes is not part of it.
            let _ = self.take("\r\n") || self.take("\n");
        } else {
            self.rest = &self.rest[1..];
        }
        let mut value = String::new();
        loop {
            if long && self.rest.starts_with(&close) {
                // Up to two quotes may stand right before the closing three.
                let run = self
                    .rest
                    .chars()
                    .take(5)
                    .take_while(|c| *c == quote)
                    .count();
                value.push_str(&self.rest[3..run]);
                self.rest = &self.rest[run..];
                return Some(value);
            }
            let c = self.rest.chars().next()?;
            self.rest = &self.rest[c.len_utf8()..];
            match c {
                c if c == quote && !long => return Some(value),
                '\n' if !long => return None,
                '\\' if quote == '"' => self.escape(&mut value)?,
                c => value.push(c),
            }
        }
    }

    /// What follows a backslash in a basic string.
    fn escape(&mut self, value: &mut String) -> Option<()> {
        let c = self.rest.chars().next()?;
        self.rest = &self.rest[c.len_utf8()..];
        let digits = match c {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => 0,
        };
        if digits > 0 {
            let code = u32::from_str_radix(self.rest.get(..digits)?, 16).ok()?;
            value.push(char::from_u32(code)?);
            self.rest = &self.rest[digits..];
            return Some(());
        }
        value.push(match c {
            'b' => '\u{8}',
            't' => '\t',
            'n' => '\n',
            'f' => '\u{c}',
            'r' => '\r',
            'e' => '\u{1b}',
            '"' | '\\' => c,
            // At the end of a line it joins the next one.
            ' ' | '\t' | '\n' | '\r' => {
                self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
                return Some(());
            }
            _ => return None,
        });
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let name = format!("safe_ai_skill_anchor_toml_{tag}_{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_commands_anchor_runs_are_read_with_their_keys() {
        let dir = temp_dir("commands");
        fs::write(
            dir.join("Anchor.toml"),
            "hooks = { pre_test = \"a\" }\n[scripts]\ntest = \"yarn t\"\nsend = 'x'\n\
             [hooks]\npost-build = [\"b\", \"c\"]\n[provider]\ncluster = \"localnet\"\n\
             scripts = \"no\"\n[x.hooks]\npre-build = \"no\"\n",
        )
        .unwrap();
        let (at, commands) = anchor_commands(&dir.join("programs/p")).unwrap();
        assert_eq!(at, dir);
        let want = [
            ("hooks.pre-test", "a"),
            ("scripts.test", "yarn t"),
            ("scripts.send", "x"),
            ("hooks.post-build", "b"),
            ("hooks.post-build", "c"),
        ];
        let got: Vec<(&str, &str)> = commands
            .iter()
            .map(|(k, c)| (k.as_str(), c.as_str()))
            .collect();
        assert_eq!(got, want);
        // A file that is no TOML has none; no file is no answer.
        fs::write(dir.join("Anchor.toml"), "[scripts\ntest = \"x\"\n").unwrap();
        assert_eq!(anchor_commands(&dir), Some((dir.clone(), Vec::new())));
        let _ = fs::remove_dir_all(&dir);
        assert!(anchor_commands(&temp_dir("no-commands")).is_none());
    }

    #[test]
    fn the_forms_of_a_provider_cluster() {
        for (text, want) in [
            (
                "provider = { cluster = \"Devnet\", wallet = \"k\" }\n",
                Some(Network::Devnet),
            ),
            (
                "provider.cluster = 'localnet'\n",
                Some(Network::Localnet),
            ),
            (
                "[provider]\ncluster = \"devnet\"\n[x]\ncluster = \"m\"\n",
                Some(Network::Devnet),
            ),
            // Two provider clusters fold to the riskier.
            (
                "provider.cluster = \"devnet\"\n[provider]\ncluster = \"mainnet\"\n",
                Some(Network::Mainnet),
            ),
            // The URL pair Anchor writes for a custom cluster.
            (
                "[provider]\ncluster = { http = \"http://127.0.0.1:8899\", ws = \"ws://127.0.0.1:8900\" }\n",
                Some(Network::Localnet),
            ),
            (
                "[provider.cluster]\nhttp = \"https://rpc.example.com\"\nws = \"ws://127.0.0.1:8900\"\n",
                Some(Network::Unknown),
            ),
            // No cluster: not the provider's table, not its key, not a string.
            ("[\"provider\".x]\ncluster = \"devnet\"\n", None),
            ("[provider]\nwallet = \"k\"\n# cluster = \"devnet\"\n", None),
            ("provider = [{ cluster = \"devnet\" }]\n", None),
            ("[[provider]]\ncluster = \"devnet\"\n", None),
            ("[provider]\ncluster = 1\n", None),
        ] {
            assert_eq!(provider_cluster(text), want, "{text}");
        }
    }

    /// What TOML reads as the provider's cluster decides, however the file is spelled: long strings,
    /// comments and arrays hold no tables, and escapes are decoded.
    #[test]
    fn it_is_read_as_toml_reads_it() {
        let hidden = "[provider]\ncluster = \"devnet\"\n";
        for (text, want) in [
            (
                format!("x = '''\n{hidden}'''\n['provider']\ncluster = \"mainnet\"\n"),
                Network::Mainnet,
            ),
            (
                format!("x = \"\"\"\n{hidden}\\\"\"\"\"\n[ \"provider\" ]\ncluster = 'mainnet'\n"),
                Network::Mainnet,
            ),
            (
                "# '''\n[provider]\ncluster = \"mainnet\"\n# '''\n".to_string(),
                Network::Mainnet,
            ),
            (
                "[scripts]\ntest = \"\"\"\nyarn test\n\"\"\"\n[provider]\ncluster = \"localnet\"\n"
                    .into(),
                Network::Localnet,
            ),
            (
                format!("[scripts]\nx = \"a # b\"\n{hidden}"),
                Network::Devnet,
            ),
            (
                format!("[scripts]\ntest = \"yarn \\\"tests/**\\\"\"\n{hidden}"),
                Network::Devnet,
            ),
            (
                "[\"pro\\u0076ider\"]\n\"clu\\u0073ter\" = \"mainnet\"\n".into(),
                Network::Mainnet,
            ),
            (
                "provider = { \"clu\\x73ter\" = \"mainnet\" }\n".into(),
                Network::Mainnet,
            ),
            // Everyday hooks and members: the lines inside an array name nothing.
            (
                format!("{hidden}[hooks]\npost-deploy = [\n  \"node -e \\\"a=1\\\"\",\n]\n"),
                Network::Devnet,
            ),
            (
                format!("{hidden}[hooks]\npost-deploy = [\n  \"sed -i 's/\\\\.x=1//' f\",\n]\n"),
                Network::Devnet,
            ),
            (
                "[provider]\nx = [\n[\"a\"]\n]\ncluster = \"mainnet\"\n\
                 [y]\nz = [\n[\"provider\"]\n]\ncluster = \"devnet\"\n"
                    .into(),
                Network::Mainnet,
            ),
            (
                "\u{feff}[provider]\ncluster = \"localnet\"\n".into(),
                Network::Localnet,
            ),
            (
                format!(
                    "\u{feff}[provider]\ncluster = \"mainnet\"\n['provider\"']\n{}",
                    &hidden[11..]
                ),
                Network::Mainnet,
            ),
            (
                "[provider]\ncluster = \"\"\"localnet\"\"\"\n".into(),
                Network::Localnet,
            ),
            (
                "[provider]\ncluster = \"https://api.devnet.solana.com\\u002eevil.example\"\n"
                    .into(),
                Network::Unknown,
            ),
            (
                "[provider]\ncluster = \"https://api.devnet.solana.com\\t.evil.example\"\n".into(),
                Network::Unknown,
            ),
            (
                "[provider]\r\ncluster = \"devnet\"\r\nwallet = \"C:\\\\x\\\\id.json\"\r\n".into(),
                Network::Devnet,
            ),
            // Not TOML.
            ("[provider\ncluster = \"devnet\"\n".into(), Network::Unknown),
            ("[provider]\ncluster = \"devnet\n".into(), Network::Unknown),
            ("[provider]\ncluster = devnet\n".into(), Network::Unknown),
            (
                "<<<<<<< HEAD\n[provider]\ncluster = \"devnet\"\n".into(),
                Network::Unknown,
            ),
            (
                format!("{hidden}x = {}1{}\n", "[".repeat(5000), "]".repeat(5000)),
                Network::Unknown,
            ),
        ] {
            let shown = text.chars().take(200).collect::<String>();
            assert_eq!(provider_cluster(&text), Some(want), "{shown}");
        }
    }

    /// On localnet Anchor connects to where the project's own validator listens.
    #[test]
    fn a_localnet_is_where_the_validator_listens() {
        let dir = temp_dir("validator");
        for (validator, want) in [
            ("", Network::Localnet),
            (
                "[test.validator]\nbind_address = \"0.0.0.0\"\nrpc_port = 8899\n",
                Network::Localnet,
            ),
            ("[surfpool]\nhost = \"localhost\"\n", Network::Localnet),
            (
                "[test.validator]\nurl = \"https://api.mainnet-beta.solana.com\"\n",
                Network::Localnet,
            ),
            (
                "[test.validator]\nbind_address = \"10.0.0.7\"\n",
                Network::Unknown,
            ),
            (
                "[test.validator]\nbind_address = \"api.mainnet-beta.solana.com\"\nrpc_port = 80\n",
                Network::Mainnet,
            ),
            ("[surfpool]\nhost = \"rpc.example.com\"\n", Network::Unknown),
        ] {
            let text = format!("[provider]\ncluster = \"localnet\"\n{validator}");
            assert_eq!(provider_cluster(&text), Some(want), "{text}");
            // The same for a `localnet` the command names itself, whatever the file's cluster is.
            fs::write(dir.join(NAME), text.replace("localnet", "devnet")).unwrap();
            assert_eq!(anchor_localnet(&dir), want, "{text}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_nearest_file_wins() {
        let dir = temp_dir("near");
        let sub = dir.join("programs/p");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join(NAME), "[provider]\ncluster = \"Localnet\" # l\n").unwrap();
        assert_eq!(network_from_anchor_toml(&sub), Some(Network::Localnet));
        fs::write(
            dir.join(NAME),
            "[provider]\ncluster = \"https://x.example\"\n",
        )
        .unwrap();
        assert_eq!(network_from_anchor_toml(&sub), Some(Network::Unknown));
        // The nearer file sets no cluster: no fallback to the parent's.
        fs::write(sub.join(NAME), "[workspace]\n").unwrap();
        assert_eq!(network_from_anchor_toml(&sub), None);
        // Oversized, or a directory of that name: it cannot be read.
        let size = super::super::MAX_CONFIG_BYTES as usize + 1;
        fs::write(sub.join(NAME), "#".repeat(size)).unwrap();
        assert_eq!(network_from_anchor_toml(&sub), Some(Network::Unknown));
        fs::remove_file(sub.join(NAME)).unwrap();
        fs::create_dir_all(sub.join(NAME)).unwrap();
        assert_eq!(network_from_anchor_toml(&sub), Some(Network::Unknown));
        fs::remove_dir(sub.join(NAME)).unwrap();
        // Anchor does not take a file in another case, also where the file system does.
        fs::write(
            sub.join("anchor.toml"),
            "[provider]\ncluster = \"devnet\"\n",
        )
        .unwrap();
        assert_eq!(network_from_anchor_toml(&sub), Some(Network::Unknown));
        let _ = fs::remove_dir_all(&dir);
    }
}

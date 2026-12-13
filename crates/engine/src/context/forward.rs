//! A local port that a line forwards to a mainnet host: `ssh -L 8899:<host>:443 …` (also in an option
//! cluster, `-o LocalForward=…`, or the `LocalForward` of a config file named with `-F`), the same
//! through `autossh`, `socat TCP-LISTEN:8899,fork OPENSSL:<host>:443`, `caddy reverse-proxy --to
//! https://<host>` and the upstreams of the config `caddy run`, `start` or `reload` loads, `gost -L
//! tcp://:8899/<host>:443` (also a `-F` node or a `-C` config), `chisel client <server>
//! 8899:<host>:443`, `cloudflared access tcp --hostname <host>`, and a rule of rinetd's config file. A
//! Solana command on the same line that names a local cluster then reaches that host.
//!
//! Only what the line shows is read, with the config files it names and those the tool reads unnamed
//! (`./Caddyfile`, `/etc/rinetd.conf`), as they are when the hook runs. A forward that an earlier call
//! set up, one that ssh takes from a config file the line does not name (`~/.ssh/config`), one in a file
//! that a config file includes or imports, one read from standard input, and one in a file that the
//! same line writes first, are not seen.

use std::path::Path;

use serde_json::Value;

use super::shell::{self, Parsed, Word};
use super::{classify_url, named_file, read_small_file, Network};

/// The programs whose forwards are read.
const FORWARDERS: &[&str] = &[
    "ssh",
    "autossh",
    "socat",
    "caddy",
    "gost",
    "chisel",
    "cloudflared",
    "rinetd",
];

/// ssh's short options that take a value (OpenSSH's getopt string).
const SSH_VALUES: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// autossh's short options that take a value: ssh's, and its own `-M port[:echo_port]`.
const AUTOSSH_VALUES: &str = "BbcDEeFIiJLlmMOoPpQRSWw";

/// The long options of `chisel client` that take a value.
const CHISEL_VALUES: &[&str] = &[
    "fingerprint",
    "auth",
    "keepalive",
    "max-retry-count",
    "min-retry-interval",
    "max-retry-interval",
    "proxy",
    "header",
    "hostname",
    "sni",
    "tls-ca",
    "tls-key",
    "tls-cert",
];

/// The config file rinetd reads when `-c` names none.
const RINETD_CONF: &str = "/etc/rinetd.conf";

/// socat's addresses that listen on a local TCP port, in lowercase.
const SOCAT_LISTEN: &[&str] = &[
    "tcp-listen",
    "tcp-l",
    "tcp4-listen",
    "tcp4-l",
    "tcp6-listen",
    "tcp6-l",
    "openssl-listen",
    "ssl-l",
];

/// The mainnet host that a command of `parsed` forwards a local port to, if one does: a host the cluster
/// reader names mainnet by itself ([`is_mainnet_host`]). A relative config file is in `cwd`.
pub(crate) fn mainnet_forward(parsed: &Parsed, cwd: Option<&Path>) -> Option<String> {
    let given = shell::lists(parsed);
    parsed.commands.iter().find_map(|cmd| {
        let program = cmd.program();
        if !FORWARDERS.contains(&program.as_str()) {
            return None;
        }
        let args: Vec<String> = cmd
            .words
            .iter()
            .skip(1)
            .flat_map(|w| values(w, &given))
            .collect();
        match program.as_str() {
            "ssh" => ssh_forward(&args, SSH_VALUES, cwd),
            "autossh" => ssh_forward(&args, AUTOSSH_VALUES, cwd),
            "socat" => socat_forward(&args),
            "caddy" => caddy_forward(&args, cwd),
            "gost" => gost_forward(&args, cwd),
            "chisel" => chisel_forward(&args),
            "cloudflared" => cloudflared_forward(&args),
            _ => rinetd_forward(&args, cwd, Path::new(RINETD_CONF)),
        }
    })
}

/// What `word` may hold: its text, or for one with an expansion each value the line or the environment
/// gives it, split where the shell splits it. An empty word for one whose value the line does not spell
/// out, so that it still takes its place after an option.
fn values(word: &Word, given: &[(String, Vec<String>)]) -> Vec<String> {
    if !word.dynamic {
        return vec![word.text.clone()];
    }
    let lookup = |name: &str| {
        let set = given.iter().filter(|(n, _)| n == name);
        let mut values: Vec<String> = set.flat_map(|(_, v)| v.iter().cloned()).collect();
        values.extend(std::env::var(name).ok());
        (!values.is_empty()).then_some(values)
    };
    let expanded = shell::expand_names(&word.text, &lookup).unwrap_or_default();
    let expanded: Vec<String> = match word.splits {
        true => expanded
            .iter()
            .flat_map(|v| v.split_whitespace().map(String::from))
            .collect(),
        false => expanded,
    };
    match expanded.is_empty() {
        true => vec![String::new()],
        false => expanded,
    }
}

/// The options of `args` that take a value, as `(name, value)`, read as getopt and Go's pflag read them:
/// short ones in clusters (`-fNL…`, `-L x`, `-ct x`, `-t=x`), where `letters` are those that take a
/// value, and the long ones in `long` (`--to x`, `--to=x`). They are read after positional words too,
/// up to `--`.
fn options(args: &[String], letters: &str, long: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        if arg == "--" {
            break;
        }
        let (name, inline) = if let Some(word) = arg.strip_prefix("--") {
            let (name, inline) = match word.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (word, None),
            };
            if !long.contains(&name) {
                continue;
            }
            (name.to_string(), inline)
        } else if let Some(cluster) = arg.strip_prefix('-') {
            let Some(at) = cluster.find(|c| letters.contains(c)) else {
                continue;
            };
            let letter = cluster.get(at..=at).unwrap_or_default();
            let rest = cluster.get(at + 1..).unwrap_or_default();
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            (
                letter.to_string(),
                (!rest.is_empty()).then(|| rest.to_string()),
            )
        } else {
            continue;
        };
        let value = match inline {
            Some(value) => Some(value),
            None => {
                i += 1;
                args.get(i - 1).cloned()
            }
        };
        let Some(value) = value else {
            break;
        };
        out.push((name, value));
    }
    out
}

/// The values of the flags `names` in `args`, as Go's flag package reads them: `-name x`, `-name=x`,
/// `--name x`, `--name=x`.
fn go_flags(args: &[String], names: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            continue;
        };
        let (name, inline) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (flag, None),
        };
        if !names.contains(&name) {
            continue;
        }
        let value = match inline {
            Some(value) => Some(value),
            None => {
                i += 1;
                args.get(i - 1).cloned()
            }
        };
        let Some(value) = value else {
            break;
        };
        out.push((name.to_string(), value));
    }
    out
}

/// The mainnet host an `ssh` (or an `autossh`, with its `letters`) with the arguments `args` forwards a
/// local port to: in a `-L` spec, an `-o LocalForward` setting or the `LocalForward` lines of an `-F`
/// file. Options are read in clusters (`-fNL…`), and after the host too, as ssh reads them.
fn ssh_forward(args: &[String], letters: &str, cwd: Option<&Path>) -> Option<String> {
    let mut specs = options(args, letters, &[])
        .into_iter()
        .flat_map(|(name, value)| match name.as_str() {
            "L" => vec![value],
            "o" => local_forward(&value),
            "F" => config_forwards(&value, cwd),
            _ => Vec::new(),
        });
    specs.find_map(|spec| mainnet_part(&spec))
}

/// The fields of an ssh `LocalForward` setting (`LocalForward=8899 host:443`, `localforward 8899
/// host:443`), as `-o` gives it or a line of a config file holds it. None for another setting.
fn local_forward(setting: &str) -> Vec<String> {
    let setting = setting.trim_start();
    let end = setting.find(['=', ' ', '\t']).unwrap_or(setting.len());
    let (key, rest) = setting.split_at(end);
    if !key.eq_ignore_ascii_case("localforward") {
        return Vec::new();
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    rest.split_whitespace()
        .map(|field| field.trim_matches('"').to_string())
        .collect()
}

/// The `LocalForward` fields of the ssh config file `file` that `-F` names, read as it is when the hook
/// runs: a regular file of at most 256 KiB, a relative one in `cwd`.
fn config_forwards(file: &str, cwd: Option<&Path>) -> Vec<String> {
    let Some(path) = named_file(file, cwd) else {
        return Vec::new();
    };
    let text = read_small_file(&path).unwrap_or_default();
    let lines = text.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    lines.flat_map(local_forward).collect()
}

/// The mainnet host a `socat` with the arguments `args` forwards a local port to: one address listens on a
/// local TCP port (`TCP-LISTEN:8899,fork`), and another reaches a mainnet host (`TCP:<host>:443`,
/// `OPENSSL:<host>:443,verify=0`).
fn socat_forward(args: &[String]) -> Option<String> {
    let kind = |address: &str| {
        let kind = address.split([':', ',']).next().unwrap_or_default();
        kind.to_ascii_lowercase()
    };
    let listens = |address: &&String| SOCAT_LISTEN.contains(&kind(address).as_str());
    let addresses = args.iter().filter(|a| !a.starts_with('-'));
    if !addresses.clone().any(|a| listens(&a)) {
        return None;
    }
    addresses.filter(|a| !listens(a)).find_map(|address| {
        let address = address.split(',').next().unwrap_or_default();
        mainnet_part(address)
    })
}

/// The mainnet host a `caddy` command proxies to: an upstream of `reverse-proxy` (`--to
/// https://<host>`, `-t <host>:443`), or one of the config that `run`, `start` or `reload` loads
/// (`--config`, else the `Caddyfile` in `cwd`, as Caddy does).
fn caddy_forward(args: &[String], cwd: Option<&Path>) -> Option<String> {
    let at = args.iter().position(|a| !a.starts_with('-'))?;
    let rest = args.get(at + 1..).unwrap_or_default();
    match args.get(at)?.as_str() {
        "reverse-proxy" => {
            let options = options(rest, "ftHd", &["from", "to", "header-up", "header-down"]);
            let mut to = options.into_iter().filter(|(n, _)| n == "t" || n == "to");
            to.find_map(|(_, upstream)| mainnet_part(&upstream))
        }
        "run" | "start" | "reload" => {
            let long = ["config", "adapter", "envfile", "pidfile", "address"];
            let options = options(rest, "ca", &long);
            let mut config = options
                .into_iter()
                .filter(|(n, _)| n == "c" || n == "config");
            let file = config
                .next_back()
                .map_or_else(|| "Caddyfile".into(), |(_, f)| f);
            if file == "-" {
                return None;
            }
            caddy_upstreams(&read_small_file(&named_file(&file, cwd)?)?)
        }
        _ => None,
    }
}

/// The mainnet host among the upstreams of a Caddy config: the `dial` addresses of a JSON config, or the
/// words after `reverse_proxy` and on a `to` line of a Caddyfile. Another mention of a host (a header, a
/// comment) is not an upstream.
fn caddy_upstreams(text: &str) -> Option<String> {
    if let Ok(json) = serde_json::from_str::<Value>(text) {
        let mut dials = Vec::new();
        json_dials(&json, &mut dials);
        return dials.into_iter().find_map(mainnet_part);
    }
    text.lines().find_map(|line| {
        let words: Vec<&str> = line
            .split_whitespace()
            .take_while(|w| !w.starts_with('#') && *w != "{")
            .map(|w| w.trim_matches(['"', '`']))
            .collect();
        let at = match words.iter().position(|w| *w == "reverse_proxy") {
            Some(at) => at + 1,
            None if words.first() == Some(&"to") => 1,
            None => return None,
        };
        words.get(at..)?.iter().find_map(|w| mainnet_part(w))
    })
}

/// The `dial` addresses anywhere in a Caddy JSON config (a reverse proxy's `upstreams`, a layer4
/// proxy's), in `out`. serde_json bounds how deep the value nests.
fn json_dials<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match (key.as_str(), value) {
                    ("dial", Value::String(dial)) => out.push(dial),
                    ("dial", Value::Array(dials)) => {
                        out.extend(dials.iter().filter_map(Value::as_str));
                    }
                    _ => {}
                }
                json_dials(value, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| json_dials(item, out)),
        _ => {}
    }
}

/// The mainnet host a `gost` command forwards a local port to: a target of a `-L` service
/// (`tcp://:8899/<host>:443`, several after commas), a `-F` node the traffic goes through
/// (`forward+tls://<host>:443`), or a host in the `-C` config. Flags are read as Go's flag package
/// reads them.
fn gost_forward(args: &[String], cwd: Option<&Path>) -> Option<String> {
    let flags = go_flags(args, &["L", "F", "C"]);
    flags
        .into_iter()
        .find_map(|(name, value)| match name.as_str() {
            "L" => gost_target(&value),
            "F" => mainnet_part(without_query(&value)),
            _ => gost_config(&value, cwd),
        })
}

/// The mainnet host among the targets of a gost `-L` service (`tcp://[bind]:8899/<host>:443[,…][?…]`),
/// unless the far side listens (`rtcp`, `rudp`).
fn gost_target(service: &str) -> Option<String> {
    let (scheme, rest) = service.split_once("://").unwrap_or(("", service));
    let remote =
        |part: &str| part.eq_ignore_ascii_case("rtcp") || part.eq_ignore_ascii_case("rudp");
    if scheme.split('+').any(remote) {
        return None;
    }
    let (_, targets) = without_query(rest).split_once('/')?;
    mainnet_part(targets)
}

/// The mainnet host a gost `-C` config names anywhere (a service's forwarder node, a `ServeNodes` or
/// `ChainNodes` entry): JSON on the line, or the file it names, read as it is when the hook runs.
fn gost_config(config: &str, cwd: Option<&Path>) -> Option<String> {
    let text = match config.trim_start().starts_with('{') {
        true => config.to_string(),
        false if config == "-" => return None,
        false => read_small_file(&named_file(config, cwd)?)?,
    };
    let lines = text.lines().filter(|l| !l.trim_start().starts_with('#'));
    let mut words =
        lines.flat_map(|l| l.split(|c: char| c.is_whitespace() || "\"'`[]{}".contains(c)));
    words.find_map(|word| mainnet_part(without_query(word)))
}

/// `address` without its query (`?strategy=round`).
fn without_query(address: &str) -> &str {
    address.split('?').next().unwrap_or(address)
}

/// The mainnet host a `chisel client <server> <remote>…` forwards a local port to: a remote
/// (`[local-host:]local-port:<host>:port[/proto]`, or `<host>:port` on the same local port). One the
/// server listens for (`R:…`) or that is standard input (`stdio:…`) is not. Foundry's `chisel` has no
/// `client`.
fn chisel_forward(args: &[String]) -> Option<String> {
    let mut words = Vec::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        match arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) {
            Some(flag) if !flag.is_empty() => {
                if !flag.contains('=') && CHISEL_VALUES.contains(&flag) {
                    i += 1;
                }
            }
            _ => words.push(arg.as_str()),
        }
    }
    let ["client", _server, remotes @ ..] = words.as_slice() else {
        return None;
    };
    let local = remotes
        .iter()
        .filter(|r| !r.starts_with("R:") && !r.starts_with("stdio:"));
    local.copied().find_map(mainnet_part)
}

/// The mainnet host a `cloudflared access tcp` (also `rdp`, `ssh`, `smb`, and `forward` for `access`)
/// forwards its local listener (`--url localhost:8899`) to: its `--hostname` (`--tunnel-host`, `-T`), or
/// the `--destination` behind it. The listener may come from the environment, so it is not required.
fn cloudflared_forward(args: &[String]) -> Option<String> {
    let access = args.iter().position(|a| a == "access" || a == "forward")?;
    let rest = args.get(access + 1..)?;
    let sub = rest.iter().find(|a| !a.starts_with('-'))?;
    if !matches!(sub.as_str(), "tcp" | "rdp" | "ssh" | "smb") {
        return None;
    }
    let names = ["hostname", "tunnel-host", "T", "destination"];
    let flags = go_flags(rest, &names);
    flags.into_iter().find_map(|(_, host)| mainnet_part(&host))
}

/// The mainnet host a `rinetd` forwards a local port to: the connect address of a rule
/// (`bindaddress bindport connectaddress connectport [options]`) in its config file, the one `-c`
/// (`--conf-file`) names or else `default`, read as it is when the hook runs.
fn rinetd_forward(args: &[String], cwd: Option<&Path>, default: &Path) -> Option<String> {
    let only_prints = ["-h", "-v", "--help", "--version"];
    if args.iter().any(|a| only_prints.contains(&a.as_str())) {
        return None;
    }
    let path = match options(args, "c", &["conf-file"]).pop() {
        Some((_, file)) => named_file(&file, cwd)?,
        None => default.to_path_buf(),
    };
    let text = read_small_file(&path)?;
    text.lines().find_map(|line| {
        let rule = line.split('#').next().unwrap_or_default();
        let words: Vec<&str> = rule.split_whitespace().collect();
        let [_, _, connect, _, ..] = words.as_slice() else {
            return None;
        };
        mainnet_part(connect)
    })
}

/// The part of a forward's spec that names a mainnet host (`[bind:]port:host:hostport`,
/// `port/host/hostport`, `[::1]:8899:host:443`, `OPENSSL:host:443`, `https://host`, `user@host:1080`,
/// `10.0.0.7:443,host:443`), if one does. Every part is tried, so the order of the fields does not
/// matter.
fn mainnet_part(spec: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut bracket = false;
    for c in spec.chars() {
        match c {
            '[' => bracket = true,
            ']' => bracket = false,
            ':' | '/' | ',' | '@' | '?' if !bracket => parts.push(std::mem::take(&mut part)),
            c => part.push(c),
        }
    }
    parts.push(part);
    parts.into_iter().find(|part| is_mainnet_host(part))
}

/// Whether the cluster reader names `host` mainnet by itself (`api.mainnet-beta.solana.com`,
/// `rpc.shyft.to`): a host whose mainnet endpoint is a path on it (`rpc.ankr.com`) is not.
fn is_mainnet_host(host: &str) -> bool {
    !host.is_empty() && classify_url(&format!("https://{host}/")) == Network::Mainnet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward(line: &str) -> Option<String> {
        mainnet_forward(&shell::parse(line), None)
    }

    #[test]
    fn ssh_and_socat_forwards_to_a_mainnet_host_are_found() {
        let host = "api.mainnet-beta.solana.com";
        for line in [
            format!("ssh -L 8899:{host}:443 bastion"),
            format!("ssh -fN -L 8899:{host}:443 bastion"),
            format!("ssh -fNL 8899:{host}:443 bastion"),
            format!("ssh -fNL8899:{host}:443 bastion"),
            format!("ssh -L8899:{host}:443 -fN bastion"),
            format!("ssh bastion -L 127.0.0.1:8899:{host}:443"),
            format!("ssh -L '[::1]:8899:{host}:443' bastion"),
            format!("ssh -L 8899/{host}/443 bastion"),
            format!("ssh -o 'LocalForward 8899 {host}:443' -fN bastion"),
            format!("ssh -o LocalForward='8899 {host}:443' -fN bastion"),
            format!("ssh '-oLocalForward=8899 {host}:443' bastion"),
            format!("ssh -fNo 'localforward 8899 {host}:443' bastion"),
            format!("nohup ssh -fNL 8899:{host}:443 bastion &"),
            format!("H={host}; ssh -fNL 8899:$H:443 bastion"),
            format!("socat TCP-LISTEN:8899,fork TCP:{host}:443"),
            format!("socat tcp-l:8899,reuseaddr,fork OPENSSL:{host}:443,verify=0"),
            format!("socat -d -d OPENSSL:{host}:443 TCP4-LISTEN:8899,fork"),
            "ssh -fNL 8899:rpc.shyft.to:443 bastion".to_string(),
            "ssh -fNL 8899:sender.helius-rpc.com:443 bastion".to_string(),
        ] {
            assert!(forward(&line).is_some(), "{line}");
        }
    }

    #[test]
    fn other_forwards_and_other_ssh_are_not() {
        for line in [
            "ssh -L 8899:api.devnet.solana.com:443 bastion",
            "ssh -L 8899:localhost:8899 devbox",
            "ssh -L 8899:10.0.0.5:8899 bastion",
            "ssh -L 8899:rpc.ankr.com:443 bastion",
            "ssh -L 8899:$UNSET_FORWARD_HOST:443 bastion",
            "ssh -R 8899:api.mainnet-beta.solana.com:443 bastion",
            "ssh -D 1080 api.mainnet-beta.solana.com",
            "ssh mainnet-box solana balance",
            "ssh -o 'LocalCommand echo api.mainnet-beta.solana.com' bastion",
            "socat TCP:api.mainnet-beta.solana.com:443 STDIO",
            "socat TCP-LISTEN:8899,fork TCP:api.devnet.solana.com:443",
            "scp -L 8899:api.mainnet-beta.solana.com:443 a b",
            "echo ssh -L 8899:api.mainnet-beta.solana.com:443 bastion",
        ] {
            assert_eq!(forward(line), None, "{line}");
        }
    }

    #[test]
    fn the_other_forwarders_to_a_mainnet_host_are_found() {
        let host = "api.mainnet-beta.solana.com";
        for line in [
            format!("autossh -M 0 -fN -L 8899:{host}:443 bastion"),
            format!("autossh -M 20000 -fNL8899:{host}:443 bastion"),
            format!("autossh -M0 -f -N -o 'LocalForward 8899 {host}:443' bastion"),
            format!("AUTOSSH_GATETIME=0 autossh -fNM 0 -L 8899:{host}:443 bastion"),
            format!("caddy reverse-proxy --from :8899 --to https://{host}"),
            format!("caddy reverse-proxy -f :8899 -t {host}:443"),
            format!("caddy reverse-proxy --from=:8899 --to=https://{host}:443 --change-host-header"),
            format!("caddy reverse-proxy -ct https://{host} --from :8899"),
            format!("caddy reverse-proxy --to localhost:9000 --to https://{host}"),
            format!("gost -L tcp://:8899/{host}:443"),
            format!("gost -L=tcp://127.0.0.1:8899/{host}:443"),
            format!("gost --L tcp://:8899/{host}:443"),
            format!("gost -L 'tcp://:8899/10.0.0.7:443,{host}:443?strategy=round'"),
            format!("gost -L 'udp://:8899/{host}:443?ttl=5s'"),
            format!("gost -L tcp://:8899 -F forward+tls://{host}:443"),
            format!("chisel client https://tunnel.example.com 8899:{host}:443"),
            format!("chisel client --auth user:pass tunnel.example.com:9312 127.0.0.1:8899:{host}:443/tcp"),
            format!("chisel client --keepalive 25s https://tunnel.example.com socks {host}:443"),
            format!("cloudflared access tcp --hostname {host} --url localhost:8899"),
            format!("cloudflared access tcp --tunnel-host={host} --listener localhost:8899"),
            format!("cloudflared access ssh -T {host} --url 127.0.0.1:8899"),
            format!("cloudflared access tcp --hostname bastion.example.com --destination {host}:443 --url localhost:8899"),
            format!("cloudflared --loglevel debug forward tcp --hostname {host} --url localhost:8899"),
        ] {
            assert!(forward(&line).is_some(), "{line}");
        }
    }

    #[test]
    fn other_uses_of_those_forwarders_are_not() {
        for line in [
            "autossh -M 0 -fNL 8899:api.devnet.solana.com:443 bastion",
            "autossh -M 8899 -fN mainnet-box",
            "autossh -M 0 -fN -R 8899:api.mainnet-beta.solana.com:443 bastion",
            "caddy reverse-proxy --from :8899 --to https://api.devnet.solana.com",
            "caddy reverse-proxy --from :3000 --to localhost:8899",
            "caddy reverse-proxy --from api.mainnet-beta.solana.com --to localhost:8899",
            "caddy reverse-proxy -H 'X-Upstream: api.mainnet-beta.solana.com' --to localhost:8899",
            "caddy file-server --listen :8080",
            "caddy run",
            "gost -L tcp://:8899/api.devnet.solana.com:443",
            "gost -L rtcp://:8899/api.mainnet-beta.solana.com:443 -F socks5://10.0.0.5:1080",
            "gost -L rudp://:8899/api.mainnet-beta.solana.com:443",
            "gost -L socks5://:1080",
            "gost -L 'http://:8080?bypass=api.mainnet-beta.solana.com'",
            "chisel client https://tunnel.example.com 8899:api.devnet.solana.com:443",
            "chisel client https://tunnel.example.com R:8899:api.mainnet-beta.solana.com:443",
            "chisel client https://tunnel.example.com stdio:api.mainnet-beta.solana.com:443",
            "chisel server --port 8899 --reverse",
            "chisel list",
            "chisel",
            "cloudflared access tcp --hostname rpc.example.com --url localhost:8899",
            "cloudflared tunnel --url http://localhost:8899",
            "cloudflared tunnel --hostname api.mainnet-beta.solana.com --url http://localhost:8899",
            "cloudflared access login https://api.mainnet-beta.solana.com",
            "rinetd -c rinetd.conf",
            "echo gost -L tcp://:8899/api.mainnet-beta.solana.com:443",
        ] {
            assert_eq!(forward(line), None, "{line}");
        }
    }

    #[test]
    fn config_files_of_caddy_gost_and_rinetd_are_read_for_their_upstreams() {
        let host = "api.mainnet-beta.solana.com";
        let dir = std::env::temp_dir().join(format!("sas-forward-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("Caddyfile", format!(":8899 {{\n\treverse_proxy https://{host} {{\n\t\theader_up Host {{upstream_hostport}}\n\t}}\n}}\n")),
            ("to.Caddyfile", format!(":8899 {{\n\treverse_proxy {{\n\t\tto localhost:9000\n\t\tto \"{host}:443\"\n\t}}\n}}\n")),
            ("caddy.json", format!(r#"{{"apps":{{"http":{{"servers":{{"a":{{"listen":[":8899"],"routes":[{{"handle":[{{"handler":"reverse_proxy","upstreams":[{{"dial":"{host}:443"}}]}}]}}]}}}}}}}}}}"#)),
            ("site.Caddyfile", format!(":3000 {{\n\t# reverse_proxy {host}:443\n\theader Content-Security-Policy \"connect-src https://{host}\"\n\treverse_proxy localhost:5173\n}}\n")),
            ("site.json", format!(r#"{{"apps":{{"http":{{"servers":{{"a":{{"routes":[{{"handle":[{{"handler":"headers","response":{{"set":{{"Content-Security-Policy":["connect-src https://{host}"]}}}}}}]}}]}}}}}}}}}}"#)),
            ("gost.yml", format!("services:\n- name: rpc\n  addr: \":8899\"\n  handler:\n    type: tcp\n  listener:\n    type: tcp\n  forwarder:\n    nodes:\n    - name: target-0\n      addr: {host}:443\n")),
            ("gost.json", format!(r#"{{"ServeNodes": ["tcp://:8899/{host}:443"]}}"#)),
            ("devnet-gost.yml", "services:\n- name: rpc\n  addr: \":8899\"\n  forwarder:\n    nodes:\n    - addr: api.devnet.solana.com:443\n".to_string()),
            ("rinetd.conf", format!("# 0.0.0.0 1 {host} 443\nallow 10.0.0.*\nlogfile /var/log/rinetd.log\n0.0.0.0 8899 {host} 443\n")),
            ("devnet-rinetd.conf", "0.0.0.0 8899 api.devnet.solana.com 443\n# 0.0.0.0 1 api.mainnet-beta.solana.com 443\n".to_string()),
        ];
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let read = |line: &str| mainnet_forward(&shell::parse(line), Some(&dir));
        for line in [
            "caddy run",
            "caddy start --config to.Caddyfile",
            "caddy run --watch --config=to.Caddyfile",
            "caddy reload -c caddy.json --adapter json",
            "gost -C gost.yml",
            "gost -C=gost.json",
            "rinetd -f -c rinetd.conf",
            "rinetd --conf-file rinetd.conf",
        ] {
            assert_eq!(read(line).as_deref(), Some(host), "{line}");
        }
        let inline = format!(
            r#"gost -C '{{"services":[{{"addr":":8899","forwarder":{{"nodes":[{{"addr":"{host}:443"}}]}}}}]}}'"#
        );
        assert_eq!(read(&inline).as_deref(), Some(host));
        for line in [
            "caddy run --config site.Caddyfile",
            "caddy run --config site.json",
            "caddy run --config -",
            "caddy adapt --config Caddyfile",
            "caddy run --config missing.Caddyfile",
            "gost -C devnet-gost.yml",
            "gost -C -",
            "rinetd -c devnet-rinetd.conf",
            "rinetd -c missing.conf",
        ] {
            assert_eq!(read(line), None, "{line}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rinetd_reads_its_default_config_when_c_names_none() {
        let dir = std::env::temp_dir().join(format!("sas-forward-rinetd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let default = dir.join("rinetd.conf");
        std::fs::write(&default, "0.0.0.0 8899 rpc.shyft.to 443 [timeout=60]\n").unwrap();
        let args = |line: &str| {
            line.split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        };
        let read = |line: &str| rinetd_forward(&args(line), Some(&dir), &default);
        assert_eq!(read("-f").as_deref(), Some("rpc.shyft.to"));
        assert_eq!(read("").as_deref(), Some("rpc.shyft.to"));
        assert_eq!(read("-v"), None);
        assert_eq!(read("-c missing.conf"), None);
        let absent = dir.join("absent.conf");
        assert_eq!(rinetd_forward(&args("-f"), Some(&dir), &absent), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_config_file_named_with_f_is_read_for_its_local_forward() {
        let dir = std::env::temp_dir().join(format!("sas-forward-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tunnel.conf"),
            "Host bastion\n  HostName 192.0.2.1\n  # LocalForward 1 api.mainnet-beta.solana.com:443\n  LocalForward 8899 rpc.shyft.to:443\n",
        )
        .unwrap();
        std::fs::write(dir.join("plain.conf"), "Host bastion\n  User me\n").unwrap();
        let read = |line: &str| mainnet_forward(&shell::parse(line), Some(&dir));
        assert_eq!(
            read("ssh -F tunnel.conf -fN bastion").as_deref(),
            Some("rpc.shyft.to")
        );
        assert_eq!(
            read("ssh -fNF tunnel.conf bastion").as_deref(),
            Some("rpc.shyft.to")
        );
        assert_eq!(read("ssh -F plain.conf -fN bastion"), None);
        assert_eq!(read("ssh -F missing.conf -fN bastion"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

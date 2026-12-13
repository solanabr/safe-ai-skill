//! A local port that a line forwards to a mainnet host: `ssh -L 8899:<host>:443 …` (also in an option
//! cluster, `-o LocalForward=…`, or the `LocalForward` of a config file named with `-F`) and `socat
//! TCP-LISTEN:8899,fork OPENSSL:<host>:443`. A Solana command on the same line that names a local
//! cluster then reaches that host.
//!
//! Only what the line shows is read. A forward that an earlier call set up, one that ssh takes from a
//! config file the line does not name (`~/.ssh/config`) or from a file the `-F` file includes, and one
//! in a file that the same line writes first, are not seen.

use std::path::Path;

use super::shell::{self, Parsed, Word};
use super::{classify_url, named_file, read_small_file, Network};

/// ssh's short options that take a value (OpenSSH's getopt string).
const SSH_VALUES: &str = "BbcDEeFIiJLlmOoPpQRSWw";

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
/// reader names mainnet by itself ([`is_mainnet_host`]). A relative `-F` file is in `cwd`.
pub(crate) fn mainnet_forward(parsed: &Parsed, cwd: Option<&Path>) -> Option<String> {
    let given = shell::lists(parsed);
    parsed.commands.iter().find_map(|cmd| {
        let program = cmd.program();
        if program != "ssh" && program != "socat" {
            return None;
        }
        let args: Vec<String> = cmd
            .words
            .iter()
            .skip(1)
            .flat_map(|w| values(w, &given))
            .collect();
        match program.as_str() {
            "ssh" => ssh_forward(&args, cwd),
            _ => socat_forward(&args),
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

/// The mainnet host an `ssh` with the arguments `args` forwards a local port to: in a `-L` spec, an `-o
/// LocalForward` setting or the `LocalForward` lines of an `-F` file. Options are read in clusters
/// (`-fNL…`), and after the host too, as ssh reads them.
fn ssh_forward(args: &[String], cwd: Option<&Path>) -> Option<String> {
    let mut specs: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        if arg == "--" {
            break;
        }
        let Some(cluster) = arg.strip_prefix('-') else {
            continue;
        };
        let Some(at) = cluster.find(|c| SSH_VALUES.contains(c)) else {
            continue;
        };
        let letter = cluster.get(at..=at).unwrap_or_default();
        let rest = cluster.get(at + 1..).unwrap_or_default();
        let value = match rest.is_empty() {
            true => {
                i += 1;
                args.get(i - 1).cloned()
            }
            false => Some(rest.to_string()),
        };
        let Some(value) = value else {
            break;
        };
        match letter {
            "L" => specs.push(value),
            "o" => specs.extend(local_forward(&value)),
            "F" => specs.extend(config_forwards(&value, cwd)),
            _ => {}
        }
    }
    specs.iter().find_map(|spec| mainnet_part(spec))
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

/// The part of a forward's spec that names a mainnet host (`[bind:]port:host:hostport`,
/// `port/host/hostport`, `[::1]:8899:host:443`, `OPENSSL:host:443`), if one does. Every part is tried, so
/// the order of the fields does not matter.
fn mainnet_part(spec: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut bracket = false;
    for c in spec.chars() {
        match c {
            '[' => bracket = true,
            ']' => bracket = false,
            ':' | '/' if !bracket => parts.push(std::mem::take(&mut part)),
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

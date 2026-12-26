//! What the cluster reader cannot follow is no identified cluster: a variable the line sets where the parser
//! does not see it (an array element, a trap, arithmetic, a name another one stands for), and, in a call sent
//! outside the sandbox, a program the gate does not know that runs before a command reading the CLI config.

mod common;

use common::{decision_label, write_cli_config, Invocation, TempDir, Tier};
use serde_json::json;

const DEST: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// A home whose CLI config names devnet, a project and a data folder.
struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        write_cli_config(w.home.path(), "https://api.devnet.solana.com");
        w
    }

    /// `gate-bash` on `command` at `tier`, sent outside the sandbox when `outside`: the label and the output.
    fn run(&self, tier: Tier, command: &str, outside: bool) -> (String, String) {
        let command = command.replace("DEST", DEST);
        let mut input = json!({"command": command});
        if outside {
            input["dangerouslyDisableSandbox"] = json!(true);
        }
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": input,
        });
        let run = Invocation::new(&["gate-bash"])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(tier)
            .stdin(payload.to_string())
            .run();
        (decision_label(&run), run.stdout)
    }

    /// Whether `command` is refused at Relaxed as a SOL transfer on an unidentified cluster.
    fn unidentified(&self, command: &str, outside: bool) -> bool {
        let (label, out) = self.run(Tier::Relaxed, command, outside);
        label == "deny" && out.contains("SOL transfer on an unidentified cluster")
    }
}

#[test]
fn a_variable_set_where_the_parser_does_not_look_names_no_cluster() {
    let w = World::new("unfollowed-vars");
    for command in [
        "C=devnet; C[0]=mainnet-beta; solana transfer DEST 1 --url $C",
        "trap 'C=$(cat f)' DEBUG; C=devnet; solana transfer DEST 1 --url $C",
        "C=devnet; let C=1; solana transfer DEST 1 --url $C",
        "C=devnet; : $((C=1)); solana transfer DEST 1 --url $C",
        "C=devnet; declare -n R=C; R=mainnet-beta; solana transfer DEST 1 --url $C",
        "C=devnet; N=C; read \"$N\" < f; solana transfer DEST 1 --url $C",
        "C=devnet; print -v C mainnet-beta; solana transfer DEST 1 --url $C",
        "A=-ud; A[0]=-um; solana transfer DEST 1 $A",
    ] {
        assert!(w.unidentified(command, false), "{command}");
    }
    // What the parser follows keeps its cluster.
    for command in [
        "C=devnet; solana transfer DEST 1 --url $C",
        "C=devnet; echo ${C[0]}; solana transfer DEST 1 --url $C",
        "A=-ud; solana transfer DEST 1 $A",
    ] {
        let (label, out) = w.run(Tier::Relaxed, command, false);
        assert!(!out.contains("unidentified"), "{command}: {out}");
        assert_ne!(label, "deny", "{command}: {out}");
    }
    // Mainnet among what the line gives it stays mainnet.
    for command in [
        "C=mainnet-beta; C[0]=devnet; solana transfer DEST 1 --url $C",
        "trap 'C=mainnet-beta' DEBUG; C=devnet; solana transfer DEST 1 --url $C",
    ] {
        let (label, out) = w.run(Tier::Relaxed, command, false);
        assert_eq!(label, "deny", "{command}");
        assert!(out.contains("SOL transfer on mainnet"), "{command}: {out}");
    }
}

#[test]
fn outside_the_sandbox_a_program_before_the_command_may_rewrite_the_config() {
    let w = World::new("unfollowed-outside");
    for command in [
        "python3 scripts/use-mainnet.py; solana transfer DEST 1",
        "make use-mainnet && solana transfer DEST 1",
    ] {
        assert!(w.unidentified(command, true), "outside: {command}");
        // Inside the sandbox the line keeps today's verdict.
        let (label, out) = w.run(Tier::Relaxed, command, false);
        assert!(!out.contains("unidentified"), "inside: {command}: {out}");
        assert_ne!(label, "deny", "inside: {command}: {out}");
    }
    // One that names the config, itself or through what `xargs` hands it, changes it inside the
    // sandbox too.
    for command in [
        "yq -i '.json_rpc_url = \"x\"' $(ls ~/.config/solana/cli/config.yml); solana transfer DEST 1",
        "ls ~/.config/solana/cli/config.yml | xargs yq -i '.json_rpc_url = \"x\"'; solana transfer DEST 1",
    ] {
        for outside in [true, false] {
            assert!(w.unidentified(command, outside), "{outside}: {command}");
        }
    }
    // A deploy asks there.
    let (label, out) = w.run(
        Tier::Relaxed,
        "python3 scripts/x.py; solana program deploy x.so",
        true,
    );
    assert_eq!(label, "ask", "{out}");
    // Reading, printing and moving about change no file; the cluster stays the config's.
    for command in [
        "solana transfer DEST 1",
        "cat Anchor.toml; grep -c x Cargo.toml; echo hi; solana transfer DEST 1",
        "cd app && solana transfer DEST 1",
        "solana transfer DEST 1; python3 scripts/after.py",
        "python3 scripts/x.py; solana transfer DEST 1 --url devnet",
    ] {
        let (label, out) = w.run(Tier::Relaxed, command, true);
        assert!(!out.contains("unidentified"), "{command}: {out}");
        assert_ne!(label, "deny", "{command}: {out}");
    }
}

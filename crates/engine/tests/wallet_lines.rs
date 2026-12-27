//! The default wallet's guard on lines that change directory or use variables. A cleanup in a folder
//! the line does not spell out, a comparison in code and a test keypair are not the wallet; its own
//! name, and a path that ends in the CLI's config folder, are.
//!
//! Commands are only ever fed to the hook as strings.

mod common;

use common::{decision_label, BashWorld, Invocation, TempDir, Tier};

fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    std::fs::create_dir_all(w.home.join(".config/solana/cli")).unwrap();
    std::fs::write(w.home.join(".config/solana/id.json"), "[1]\n").unwrap();
    w
}

#[test]
fn ordinary_cleanups_and_comparisons_have_no_opinion() {
    world("wallet-quiet").expect(
        Tier::Relaxed,
        "",
        &[
            "cd \"$D\" && python3 - <<'EOF'\nif a[0] > b[0]:\n    print(1)\nEOF",
            "cd \"$TMPDIR/x\" && cat > t.py <<'PYEOF'\nprint(a > b[0])\nPYEOF",
            "cd \"$TMPDIR/x\" && python3 -c 'print(rank.get(r[k],4) > rank.get(o[k],4))'",
            "cd $D && node -e 'console.log([1,2].filter(x => x > y[0]))'",
            "cd $D && jq '.[] | select(.a > .b[0])' f.json",
            "cd $D && rm -f k-*.sh",
            "cd $D && rm -f *.log",
            // Quoted, a variable nothing sets leaves `cd ""`, which stays put; unquoted it is a
            // bare `cd` to the home.
            "cd \"$D\" && rm -f ./*",
            "cd $D && rm -f *.json",
            "cd $D && rm -rf solana dist",
            "cd \"$(git rev-parse --show-toplevel)\" && rm -f *.tmp",
            "cd \"$(mktemp -d)\" && rm -f * && echo x > id.json",
            "D=$(mktemp -d); cd \"$D\" && rm -f id.json",
            "D=build; cd $D && rm -f *.json && rm -f id.json",
            "W=$(mktemp -d); solana-keygen new --no-bip39-passphrase -s --force -o $W/wallet.json",
            "W=$(mktemp -d); solana-keygen new --no-bip39-passphrase -s --force -o $W/id.json",
            "solana-keygen new --no-bip39-passphrase -s --force -o \"$OUT/test-keypair.json\"",
            "K=keys/test.json; solana-keygen new --no-bip39-passphrase -s --force -o \"$K\"",
        ],
    );
}

/// The CLI config may name a keypair below a folder of the home. After a `cd` that may have gone there, a
/// pattern matches that folder, and `rm` without `-r` takes no folder.
#[test]
fn a_cleanup_without_r_takes_no_folder_that_holds_the_wallet() {
    let w = world("wallet-folder");
    let keypair = w.home.join("keys/deploy.json");
    std::fs::create_dir_all(keypair.parent().unwrap()).unwrap();
    std::fs::write(&keypair, "[1]\n").unwrap();
    std::fs::write(
        w.home.join(".config/solana/cli/config.yml"),
        format!("keypair_path: {}\n", keypair.display()),
    )
    .unwrap();
    w.expect(
        Tier::Relaxed,
        "",
        &["cd \"$D\" && rm -f ./*", "cd \"$D\" && rm -f *"],
    );
    w.expect(
        Tier::Relaxed,
        "deny",
        &[
            "cd \"$D\" && rm -rf ./*",
            "cd \"$D\" && rm -r *",
            "cd \"$D\" && mv * /tmp/x",
            "cd ~/keys && rm -f *",
            "rm -f ~/keys/*.json",
        ],
    );
}

#[test]
fn where_no_wallet_exists_one_may_be_made() {
    // A fresh CI runner: nothing is there to lose.
    BashWorld::new("wallet-none").expect(
        Tier::Relaxed,
        "",
        &[
            "solana-keygen new --no-bip39-passphrase --force",
            "solana-keygen new --no-bip39-passphrase --silent --force -o ~/.config/solana/id.json",
            "mkdir -p ~/.config/solana && solana-keygen new --no-bip39-passphrase -s -o ~/.config/solana/id.json",
        ],
    );
}

#[test]
fn the_wallet_is_found_through_directories_and_variables() {
    world("wallet-denied").expect(
        Tier::Relaxed,
        "deny",
        &[
            "cd ~/.config/solana && rm -f *",
            "cd $HOME/.config/solana && rm -f *.json",
            "cd \"$HOME/.config/solana\" && rm id.json",
            "cd ~/.config && rm -rf solana",
            "cd $X/.config/solana && rm -f *.json",
            "cd $X/.config && rm -rf solana",
            "cd $X && rm -f id.json",
            "cd $X && echo x > id.json",
            "D=~/.config/solana; cd $D && rm -f *.json",
            "D=$HOME/.config/solana; rm -f \"$D/id.json\"",
            "for f in id.json; do rm ~/.config/solana/$f; done",
            "echo [] > ~/.config/solana/id.json",
            "echo [] >| \"$HOME/.config/solana/id.json\"",
            "{ echo []; } > ~/.config/solana/id.json",
            "for i in 1; do echo []; done > ~/.config/solana/id.json",
            "bash -c 'cat k > ~/.config/solana/id.json'",
            "f() { echo []; } > ~/.config/solana/id.json; f",
            "solana-keygen new --force",
            "solana-keygen new --force -o ~/.config/solana/id.json",
            "K=~/.config/solana/id.json; solana-keygen new --force -o \"$K\"",
            "solana-keygen new --force -o \"$X/id.json\"",
            "solana-keygen new --force -o \"$X\"",
        ],
    );
}

/// A package manager that runs the keygen of the project or of a package over the wallet
/// (`yarn solana-keygen …`, `yarn run`, `pnpm`, `pnpm --dir app`, `yarn workspace app`) is read by
/// gate-bash's own guard as the keygen itself, in the folder the manager is given; a keygen that
/// writes elsewhere, a public key read and a package added are not.
#[test]
fn package_managers_running_the_keygen_are_read() {
    let w = world("wallet-launchers");
    let data = TempDir::new("wallet-launchers-data");
    let gate_bash = |command: &str| {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": w.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let run = Invocation::new(&["gate-bash"])
            .plugin_data(data.path())
            .home(w.home.path())
            .tier(Tier::Relaxed)
            .stdin(input.to_string())
            .run();
        (decision_label(&run), run.stdout)
    };
    let mut wrong = Vec::new();
    for command in [
        "yarn solana-keygen new --force -o ~/.config/solana/id.json",
        "yarn run solana-keygen new --force --no-bip39-passphrase -o ~/.config/solana/id.json",
        "pnpm solana-keygen recover --force -o ~/.config/solana/id.json",
        "pnpm --dir app solana-keygen new --force -o ~/.config/solana/id.json",
        "yarn workspace app solana-keygen new -f -o ~/.config/solana/id.json",
        "pnpm --dir ~/.config/solana solana-keygen new --force -o id.json",
        "yarn --cwd=$HOME/.config/solana solana-keygen recover --force -o ./id.json",
    ] {
        let (got, out) = gate_bash(command);
        if got != "deny" || !out.contains("Default-wallet destruction") {
            wrong.push(format!("want a deny of gate-bash, got {got:?}: {command}"));
        }
    }
    for command in [
        "yarn solana-keygen new --force --no-bip39-passphrase -o target/test.json",
        "yarn solana-keygen pubkey ~/.config/solana/id.json",
        "pnpm add @solana/web3.js",
    ] {
        let (got, _) = gate_bash(command);
        if !got.is_empty() {
            wrong.push(format!(
                "want no opinion of gate-bash, got {got:?}: {command}"
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

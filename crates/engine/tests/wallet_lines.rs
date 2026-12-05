//! The default wallet's guard on lines that change directory or use variables. A cleanup in a folder
//! the line does not spell out, a comparison in code and a test keypair are not the wallet; its own
//! name, and a path that ends in the CLI's config folder, are.
//!
//! Commands are only ever fed to the hook as strings.

mod common;

use common::{BashWorld, Tier};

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
            "cd $D && rm -f ./*",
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

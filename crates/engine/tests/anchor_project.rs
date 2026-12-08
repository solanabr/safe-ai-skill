//! The cluster of an `anchor` command that names none, after what the line does before it: it is
//! the one `Anchor.toml` names in the directory the line is in by then, as the line leaves that
//! file. Each case is a deploy or a test, which has no opinion on a test cluster and asks on mainnet
//! or a cluster nobody can name.

mod common;

use common::TempDir;
use safe_ai_skill::context::{self, Context, Network};
use safe_ai_skill::gates::bash;
use safe_ai_skill::io::Decision;
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::policy::Policy;

/// A repository with a localnet project, one on devnet and one on mainnet below it, and files to
/// switch the first to another cluster.
fn repository() -> TempDir {
    let dir = TempDir::new("anchor-project");
    for (path, cluster) in [
        ("Anchor.toml", "localnet"),
        ("Anchor.devnet.toml", "devnet"),
        ("Anchor.prod.toml", "mainnet"),
        ("deploy/mainnet/Anchor.toml", "mainnet"),
        ("dev/Anchor.toml", "devnet"),
        ("live/Anchor.toml", "mainnet"),
        ("live/programs/p/Cargo.toml", ""),
        ("programs/p/Cargo.toml", ""),
    ] {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text = format!("[provider]\ncluster = \"{cluster}\"\nwallet = \"k.json\"\n");
        std::fs::write(path, text).unwrap();
    }
    dir
}

/// The verdict at Relaxed for a session in `at`, with no cluster in the CLI config.
fn decide(dir: &TempDir, at: &str, command: &str) -> Decision {
    let project_dir = dir.join(at);
    let ctx = Context {
        network: Network::Unknown,
        anchor_network: context::network_from_anchor_toml(&project_dir).unwrap_or(Network::Unknown),
        plugin_data: dir.join("data"),
        project_dir,
    };
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    bash::decide(command, &ctx, &policy).0
}

fn assert_free(dir: &TempDir, at: &str, commands: &[&str]) {
    for command in commands {
        let d = decide(dir, at, command);
        assert_eq!(d, Decision::Defer, "in {at:?}: {command}");
    }
}

fn assert_asks(dir: &TempDir, at: &str, commands: &[&str]) {
    for command in commands {
        let d = decide(dir, at, command);
        assert!(
            matches!(d, Decision::Ask { .. }),
            "in {at:?}: {command}: {d:?}"
        );
    }
}

#[test]
fn a_directory_the_line_changes_to_has_its_own_project() {
    let dir = repository();
    assert_free(
        &dir,
        "",
        &[
            "cd dev && anchor deploy",
            "cd ./dev; anchor build && anchor test",
            "cd dev/ && npm ci && anchor test --skip-build 2>&1 | tail -20",
            "(cd dev && anchor test)",
            "pushd dev && anchor test; popd",
            "cd programs/p && cargo build-sbf && cd ../.. && anchor test --skip-build",
            "cd programs/p && cargo test; cd - && anchor deploy",
            "cd \"dev\" && anchor deploy --program-name p",
            "cd live; cd ../dev; anchor deploy",
        ],
    );
    let absolute = format!("cd {} && anchor test", common::sh_path(&dir.join("dev")));
    assert_free(&dir, "live", &[&absolute, "cd ../dev && anchor deploy"]);
    // Where the session is holds no project.
    assert_free(&dir, "programs", &["cd ../dev && anchor deploy"]);
    assert_asks(
        &dir,
        "",
        &[
            "cd live && anchor deploy",
            "cd live/programs/p && anchor deploy",
            "(cd live && anchor deploy)",
            // Not there, or not spelled out.
            "cd nowhere && anchor deploy",
            "cd \"$DIR\" && anchor deploy",
            "cd && anchor deploy",
            "cd ~/nowhere-at-all && anchor deploy",
            "env -C dev anchor deploy",
            "git clone https://github.com/o/r new && cd new && anchor test",
            "cd programs/p && cd ../../live && anchor deploy",
            "cd live && bash -c \"anchor deploy --program-name $P\"",
        ],
    );
    // A `cd` that may not run leaves the command where it is.
    assert_asks(
        &dir,
        "live",
        &[
            "[ \"$DEV\" ] && cd ../dev; anchor deploy",
            "npm run build && cd ../dev; anchor deploy",
        ],
    );
    // Back where no project is, the one it came from does not count.
    std::fs::create_dir_all(dir.join("plain/dev")).unwrap();
    std::fs::rename(dir.join("Anchor.toml"), dir.join("plain/dev/Anchor.toml")).unwrap();
    assert_free(
        &dir,
        "plain",
        &[
            "cd dev && anchor deploy",
            "npm ci && cd dev && anchor deploy",
        ],
    );
    assert_asks(
        &dir,
        "plain",
        &[
            "cd dev && anchor build && cd .. && anchor deploy",
            "cd dev && cd ./../../plain && anchor deploy",
        ],
    );
    // A subshell's `cd` is over by then.
    assert_asks(&dir, "live", &["(cd ../dev && anchor test); anchor deploy"]);
}

/// `cd -` and `popd` go where the shell was before the line, unless the line moved first.
#[test]
fn a_directory_from_before_the_line_is_unknown() {
    let dir = repository();
    assert_asks(
        &dir,
        "dev",
        &[
            "cd - && anchor deploy",
            "cd - >/dev/null; anchor deploy",
            "popd && anchor deploy",
            "pushd && anchor deploy",
            "pushd +1 && anchor deploy",
        ],
    );
    assert_free(
        &dir,
        "dev",
        &[
            "cd ../programs/p && cd - && anchor deploy",
            "pushd ../dev && popd && anchor deploy",
        ],
    );
}

/// What the line does to `Anchor.toml` that SAS cannot follow leaves its cluster unknown.
#[test]
fn a_project_file_the_line_changes_in_ways_it_does_not_spell_out_is_unknown() {
    let dir = repository();
    assert_asks(
        &dir,
        "",
        &[
            "git checkout release -- Anchor.toml && anchor deploy",
            "git checkout release Anchor.toml && anchor deploy",
            "git restore --source=release Anchor.toml && anchor deploy",
            "git show release:Anchor.toml > Anchor.toml && anchor deploy",
            "F=Anchor.toml; sed -i 's/localnet/mainnet/' $F && anchor deploy",
            "F=Anchor.toml; cp Anchor.prod.toml \"$F\" && anchor deploy",
            "sed -i '' 's/localnet/m/' Anchor.toml && anchor deploy",
            "sed -i 's/local/main/' Anchor.toml && anchor deploy",
            "sed -i -e 's/a/b/' -e 's/localnet/x/' Anchor.toml && anchor deploy",
            "perl -pi -e 's/localnet/http:\\/\\/rpc.example.com/' Anchor.toml && anchor deploy",
            // Any text, also where a character takes more than one byte.
            "sed -i 's/localnet/é/' Anchor.toml && anchor deploy",
            "sed -i 's/localnet/aé/' Anchor.toml && anchor deploy",
            "sed -i 's/localnet/…/' Anchor.toml && anchor deploy",
            "sed -i 's/localnet/\\1é/' Anchor.toml && anchor deploy",
            "sed -i 's§localnet§x§' Anchor.toml && anchor deploy",
            // More than one script, or one the gate does not see whole.
            "sed -i '' -e 's/x/devnet/' -e 's/\"devnet\"/\"m\"/' Anchor.toml && anchor deploy",
            "sed -i -e 's/localnet/devnet/' -e 's/devnet/m/' Anchor.toml && anchor deploy",
            "sed -i -e 's/localnet/devnet/' --expression=s/devnet/m/ Anchor.toml && anchor deploy",
            "sed -i 's/localnet/devnet/' 's/devnet/m/' Anchor.toml && anchor deploy",
            "sed -i s/x/devnet/ -e s/devnet/m/ Anchor.toml && anchor deploy",
            "sed -i -e 's/localnet/devnet/' -f more.sed Anchor.toml && anchor deploy",
            "sed -i -es/localnet/devnet/ -es/devnet/m/ Anchor.toml && anchor deploy",
            "perl -pi -e 's/localnet/devnet/' -e 's/devnet/m/' Anchor.toml && anchor deploy",
            "perl -pi -MEdit -e 's/localnet/devnet/' Anchor.toml && anchor deploy",
            "perl -pie 's/localnet/devnet/' Anchor.toml && anchor deploy",
        ],
    );
    assert_free(
        &dir,
        "",
        &[
            "git diff Anchor.toml && anchor deploy",
            "git log -p -- Anchor.toml; anchor deploy",
            "git checkout -b feat && anchor deploy",
            "sed -i 's/devnet/localnet/' Anchor.toml && anchor deploy",
            "sed -i 's/cluster = \"devnet\"/cluster = \"localnet\"/g' Anchor.toml && anchor deploy",
            "F=notes.md; sed -i 's/a/m/' $F && anchor deploy",
        ],
    );
}

/// The CLI takes its cluster from no variable when `Anchor.toml` names one.
#[test]
fn a_sourced_file_leaves_the_cluster_to_the_project() {
    let dir = repository();
    assert_free(
        &dir,
        "",
        &[
            ". \"$HOME/.cargo/env\"\nanchor build\nanchor test",
            "source ~/.bashrc && anchor test",
            "source $HOME/.nvm/nvm.sh && nvm use 20 && anchor test",
            "source .env && anchor deploy",
            "export HOME=/tmp/h; anchor deploy",
            "source ~/.profile && cd dev && anchor deploy",
        ],
    );
    assert_asks(
        &dir,
        "live",
        &[
            "source ~/.bashrc && anchor deploy",
            "source ~/.profile && cd programs/p && anchor deploy",
        ],
    );
}

#[test]
fn a_project_file_the_line_replaces_names_the_new_cluster() {
    let dir = repository();
    assert_free(
        &dir,
        "",
        &[
            "cp Anchor.devnet.toml Anchor.toml && anchor deploy",
            "cp -f ./Anchor.devnet.toml ./Anchor.toml; anchor build; anchor deploy",
            "cat Anchor.devnet.toml > Anchor.toml && anchor deploy",
            "sed -i 's/localnet/devnet/' Anchor.toml && anchor deploy",
            "sed -i '' 's/cluster = .*/cluster = \"devnet\"/' Anchor.toml && anchor deploy",
            "sed -i -e 's/localnet/devnet/' Anchor.toml && anchor deploy",
            "sed -i.bak 's/localnet/devnet/' Anchor.toml && anchor deploy",
            "sed -i -- 's/localnet/devnet/' Anchor.toml && anchor deploy",
            "sed -i .bak -E 's/(cluster = ).*/\\1\"devnet\"/' Anchor.toml && anchor deploy",
            "perl -pi -e 's/localnet/devnet/' Anchor.toml && anchor deploy",
            "perl -0777 -pi.bak -e 's/localnet/devnet/g' Anchor.toml && anchor deploy",
            // Nothing here gives it another cluster.
            "cp Anchor.toml Anchor.toml.bak && anchor deploy",
            "cat Anchor.toml; anchor deploy",
            "sed -n 's/mainnet/x/p' Anchor.toml; anchor deploy",
            "grep -q mainnet Anchor.toml || anchor deploy",
            "python3 -c \"print(open('Anchor.toml').read())\" && anchor deploy",
            "git add Anchor.toml && git diff --cached Anchor.toml && anchor deploy",
            "npm ci && anchor build && anchor deploy > deploy.log",
            // After the command, not before it.
            "anchor deploy && cp Anchor.prod.toml Anchor.toml",
        ],
    );
    // The project's own file names mainnet, and the line gives it a test cluster.
    assert_free(
        &dir,
        "live",
        &[
            "cp ../Anchor.devnet.toml Anchor.toml && anchor deploy",
            "echo devnet; cp ../Anchor.devnet.toml Anchor.toml; anchor build; anchor deploy",
        ],
    );
    // Unless that may not run.
    assert_asks(
        &dir,
        "live",
        &[
            "[ \"$DEV\" ] && cp ../Anchor.devnet.toml Anchor.toml; anchor deploy",
            "if [ \"$DEV\" ]; then cp ../Anchor.devnet.toml Anchor.toml; fi; anchor deploy",
            "npm run build && cat ../Anchor.devnet.toml > Anchor.toml; anchor deploy",
        ],
    );
    let twice =
        "cp Anchor.prod.toml Anchor.toml; [ \"$DEV\" ] && cp Anchor.devnet.toml Anchor.toml; \
                 anchor deploy";
    assert_asks(&dir, "", &[twice]);
    assert_asks(
        &dir,
        "",
        &[
            "cp Anchor.prod.toml Anchor.toml && anchor deploy",
            "cp -f Anchor.prod.toml ./Anchor.toml; anchor build; anchor deploy",
            "mv Anchor.prod.toml Anchor.toml && anchor deploy",
            "ln -sf Anchor.prod.toml Anchor.toml && anchor deploy",
            "install -m 644 Anchor.prod.toml Anchor.toml && anchor deploy",
            "cat Anchor.prod.toml > Anchor.toml && anchor run migrate",
            "cat Anchor.prod.toml | tee Anchor.toml && anchor deploy",
            "cp deploy/mainnet/Anchor.toml . && anchor deploy",
            "sed -i 's/localnet/mainnet/' Anchor.toml && anchor deploy",
            "sed -i '' 's/cluster = .*/cluster = \"Mainnet\"/' Anchor.toml && anchor deploy",
            "perl -pi -e 's/localnet/mainnet/' Anchor.toml && anchor deploy",
            "cp Anchor.devnet.toml Anchor.toml && sed -i s/devnet/mainnet/ Anchor.toml && anchor deploy",
            "git checkout origin/mainnet -- Anchor.toml && anchor deploy",
            "./scripts/use-cluster.sh mainnet Anchor.toml && anchor deploy",
            "python3 -c \"p='Anchor.toml'; s=open(p).read().replace('localnet','mainnet'); open(p,'w').write(s)\" && anchor deploy",
            "python3 - <<'EOF'\np = 'Anchor.toml'\ns = open(p).read()\nopen(p, 'w').write(s.replace('localnet', 'mainnet'))\nEOF\nanchor deploy",
            "cd dev && cp ../Anchor.prod.toml Anchor.toml && anchor deploy",
            // Content the line does not spell out.
            "sed -i \"s/localnet/$CLUSTER/\" Anchor.toml && anchor deploy",
            "envsubst < Anchor.tpl.toml > Anchor.toml && anchor deploy",
            "curl -s https://example.com/a.toml > Anchor.toml; anchor deploy",
            "cp missing.toml Anchor.toml && anchor deploy",
            "cp \"$SRC\" Anchor.toml && anchor deploy",
        ],
    );
    // The reason names where the cluster comes from.
    let d = decide(
        &dir,
        "",
        "cp Anchor.prod.toml Anchor.toml && anchor idl close P",
    );
    assert!(
        matches!(&d, Decision::Deny { reason } if reason.contains("Anchor.toml as an earlier `cp`")),
        "{d:?}"
    );
}

/// Where the validator listens decides what a `localnet` is, also one the command names itself.
#[test]
fn a_localnet_elsewhere_is_no_localnet() {
    let dir = repository();
    let commands = [
        "anchor deploy --provider.cluster localnet",
        "cd dev && anchor deploy --provider.cluster localnet",
    ];
    assert_free(&dir, "", &commands);
    for path in ["Anchor.toml", "dev/Anchor.toml"] {
        let text = std::fs::read_to_string(dir.join(path)).unwrap();
        let elsewhere = format!("{text}[test.validator]\nbind_address = \"10.0.0.7\"\n");
        std::fs::write(dir.join(path), elsewhere).unwrap();
    }
    assert_asks(&dir, "", &commands);
    assert_free(
        &dir,
        "",
        &["anchor deploy --provider.cluster http://127.0.0.1:8899"],
    );
}

/// Settings an expansion gives `env`, or a wrapper in a variable, leave the command what it is.
#[test]
fn a_command_behind_an_expansion_is_judged() {
    let dir = repository();
    let commands = [
        "env $(cat .env | xargs) anchor deploy",
        "env $(grep -v '^#' .env | xargs) npx anchor deploy",
        "env $SETTINGS sh -c 'anchor deploy'",
        "$RUNNER anchor deploy",
    ];
    assert_asks(&dir, "live", &commands);
    assert_free(&dir, "dev", &commands);
}

/// A CLI in a variable the line sets is that CLI, and runs on the cluster it does.
#[test]
fn a_cli_in_a_variable_runs_on_the_projects_cluster() {
    let dir = repository();
    let mut policy = Policy::default();
    policy.runtime.tier = Tier::Relaxed;
    for command in [
        "A=anchor; $A test",
        "CMD='anchor deploy'; $CMD",
        "for c in anchor; do $c deploy -p vault; done",
    ] {
        let decide = |at: &str| {
            let ctx = Context::build(command, &dir.join(at));
            bash::decide(command, &ctx, &policy).0
        };
        assert_eq!(decide("dev"), Decision::Defer, "{command}");
        let d = decide("live");
        assert!(matches!(d, Decision::Ask { .. }), "{command}: {d:?}");
    }
}

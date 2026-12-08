//! `echo "$GITHUB_TOKEN" | docker login … --password-stdin` prints nothing: the value goes into a
//! login that reads it from standard input. It has no opinion, with a pipe or a here-string, for
//! the registry, package and forge logins and for `gpg` and `ssh-add`. Printing the variable in any
//! other way stays denied at every tier, as does a pipe that shows or keeps it on the way.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::json;

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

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
        std::fs::write(w.proj.join(".env"), "GITHUB_TOKEN=abc123\n").unwrap();
        w
    }

    fn bash(&self, tier: Tier, command: &str) -> String {
        decision_label(
            &Invocation::new(&["gate-bash-secrets"])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .stdin(
                    json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                           "cwd": self.proj.path(), "tool_input": {"command": command}})
                    .to_string(),
                )
                .run(),
        )
    }
}

#[test]
fn a_login_that_reads_its_password_from_standard_input_shows_nothing() {
    let w = World::new("sl-login");
    for tier in tiers() {
        for command in [
            "echo \"$GITHUB_TOKEN\" | docker login ghcr.io -u me --password-stdin",
            "echo $CR_PAT | docker login ghcr.io -u USERNAME --password-stdin",
            "echo -n \"$TOKEN\" | docker login -u me --password-stdin",
            "printf '%s' \"$REGISTRY_PASSWORD\" | docker login -u me --password-stdin r.example.com",
            // Behind a wrapper (`sudo` and `doas` themselves are refused at every tier, by the
            // system guard).
            "echo \"$TOKEN\" | nice docker login ghcr.io -u me --password-stdin",
            "echo \"$TOKEN\" | /usr/local/bin/docker login ghcr.io -u me --password-stdin",
            "echo \"$TOKEN\" | docker login -u \"$(whoami)\" --password-stdin ghcr.io",
            "docker login ghcr.io -u me --password-stdin <<< \"$GITHUB_TOKEN\"",
            "echo \"$QUAY_TOKEN\" | podman login -u me --password-stdin quay.io",
            "echo \"$QUAY_TOKEN\" | skopeo login -u me --password-stdin quay.io",
            "echo \"$GITHUB_TOKEN\" | helm registry login ghcr.io -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" | crane auth login ghcr.io -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" | oras login ghcr.io -u me --password-stdin",
            "echo \"$GH_TOKEN\" | gh auth login --with-token",
            "gh auth login --with-token <<< \"$GH_TOKEN\"",
            "echo \"$GITLAB_TOKEN\" | glab auth login --hostname gitlab.example.com --stdin",
            "printf '%s\\n' \"$NPM_USER\" \"$NPM_PASSWORD\" \"$NPM_EMAIL\" | npm login",
            "echo \"$GPG_PASSWORD\" | gpg --batch --yes --passphrase-fd 0 -ab app.tgz",
            "echo \"$GPG_PRIVATE_KEY\" | gpg --batch --import",
            "echo \"$SSH_PRIVATE_KEY\" | ssh-add -",
            "if [ -n \"$T_TOKEN\" ]; then echo \"$T_TOKEN\" | docker login -u me --password-stdin; fi",
            "echo \"$TOKEN\" | docker login -u me --password-stdin 2>&1 | tail -1",
            "echo \"$TOKEN\" | docker login -u me --password-stdin && docker push me/app",
        ] {
            assert_eq!(w.bash(tier, command), "", "{tier:?} {command}");
        }
    }
    // From Medium loading the project's env file is a raw read of it.
    for tier in tiers() {
        let command = "source .env && echo \"$GITHUB_TOKEN\" | docker login -u me --password-stdin";
        let want = if tier >= Tier::Medium { "deny" } else { "" };
        assert_eq!(w.bash(tier, command), want, "{tier:?} {command}");
    }
}

#[test]
fn a_secret_shown_or_kept_on_the_way_stays_denied() {
    let w = World::new("sl-shown");
    for tier in tiers() {
        // Off turns the hooks off.
        let want = if tier == Tier::Off { "" } else { "deny" };
        for command in [
            "echo \"$GITHUB_TOKEN\"",
            "echo \"$GITHUB_TOKEN\" | cat",
            "echo \"$GITHUB_TOKEN\" | base64",
            "echo \"$GITHUB_TOKEN\" | tee /tmp/t | docker login -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" >&2 | docker login -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" | tee /dev/stderr | docker login -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" | docker run -i alpine cat",
            "echo \"$GITHUB_TOKEN\" | docker login -u me",
            "echo \"$GITHUB_TOKEN\" | docker login -u me --password-stdin; echo \"$GITHUB_TOKEN\"",
            "echo \"$GITHUB_TOKEN\" | docker login -u me --password-stdin < other.txt",
            "docker(){ cat; }; echo \"$GITHUB_TOKEN\" | docker login -u me --password-stdin",
            "alias docker=cat; echo \"$GITHUB_TOKEN\" | docker login -u me --password-stdin",
            "set -x; echo \"$GITHUB_TOKEN\" | docker login -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" | ./docker login -u me --password-stdin",
            "echo \"$GITHUB_TOKEN\" | gh auth status",
            "echo \"$GITHUB_TOKEN\" | gpg -d",
            "cat <<< \"$GITHUB_TOKEN\"",
            "docker login -u me --password-stdin <<< \"$A_TOKEN\"; cat <<< \"$B_TOKEN\"",
        ] {
            assert_eq!(w.bash(tier, command), want, "{tier:?} {command}");
        }
    }
}

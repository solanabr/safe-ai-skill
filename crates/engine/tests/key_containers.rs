//! Key stores and password databases by name: KeePass (`.kdbx`), PuTTY keys (`.ppk`), PKCS#12
//! (`.p12`, `.pfx`) and Java key stores (`.jks`, `.keystore`). A direct read of one, by Read, a Grep
//! in it or a command that shows or copies it, is denied at every tier, as `cat ~/.ssh/id_ed25519`
//! is; a directory Grep leaves them out. A `.p12` with no private key in it can't be told apart by
//! name, and is judged as one with a key. Signing builds name the file to a tool that keeps the key
//! to itself, so Android and iOS signing (`./gradlew assembleRelease`, `fastlane`, `xcodebuild`,
//! `keytool -list`) have no opinion. Off has no opinion on any of it.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

const NAMES: &[&str] = &[
    "vault.kdbx",
    "x.ppk",
    "x.p12",
    "x.pfx",
    "x.jks",
    "x.keystore",
    "Release.JKS",
];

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
        std::fs::create_dir_all(w.proj.join("android/app")).unwrap();
        for name in NAMES {
            std::fs::write(w.proj.join(name), "x\n").unwrap();
        }
        std::fs::write(w.proj.join("android/app/upload.keystore"), "x\n").unwrap();
        std::fs::write(w.proj.join("notes.md"), "x\n").unwrap();
        w
    }

    fn hook(&self, gate: &str, tool: &str, input: Value, tier: Tier) -> String {
        decision_label(
            &Invocation::new(&[gate])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .stdin(
                    json!({"hook_event_name": "PreToolUse", "tool_name": tool,
                           "cwd": self.proj.path(), "tool_input": input})
                    .to_string(),
                )
                .run(),
        )
    }

    /// The stricter decision of the two Bash hooks.
    fn bash(&self, tier: Tier, command: &str) -> String {
        let input = json!({ "command": command });
        let got = [
            self.hook("gate-bash", "Bash", input.clone(), tier),
            self.hook("gate-bash-secrets", "Bash", input, tier),
        ];
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| got.iter().any(|g| g == d))
            .unwrap_or_default()
            .to_string()
    }
}

#[test]
fn a_direct_read_is_denied() {
    let w = World::new("kc-read");
    for tier in tiers() {
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for name in NAMES.iter().chain(&["android/app/upload.keystore"]) {
            let file = w.proj.join(name);
            for (tool, input) in [
                ("Read", json!({ "file_path": file })),
                ("Grep", json!({"pattern": "x", "path": file})),
            ] {
                let got = w.hook("gate-read", tool, input, tier);
                assert_eq!(got, deny, "{tier:?} {tool} {name}");
            }
            for command in [
                format!("cat {name}"),
                format!("head -c 100 {name}"),
                format!("xxd {name}"),
                format!("base64 -i {name}"),
                format!("strings {name}"),
                format!("cp {name} /tmp/k"),
            ] {
                assert_eq!(w.bash(tier, &command), deny, "{tier:?} {command}");
            }
        }
        // The cat of a private SSH key, for comparison.
        assert_eq!(w.bash(tier, "cat ~/.ssh/id_ed25519"), deny, "{tier:?}");
    }
}

#[test]
fn signing_builds_have_no_opinion() {
    let w = World::new("kc-sign");
    for tier in tiers() {
        for command in [
            "./gradlew assembleRelease",
            "./gradlew bundleRelease -Pandroid.injected.signing.store.file=x.jks",
            "cd android && ./gradlew assembleRelease",
            "fastlane ios release",
            "fastlane android deploy",
            "bundle exec fastlane match appstore --readonly",
            "xcodebuild -scheme App -configuration Release archive -archivePath build/App.xcarchive",
            "xcodebuild -exportArchive -archivePath build/App.xcarchive -exportPath build -exportOptionsPlist ExportOptions.plist",
            "keytool -list -keystore x.jks",
            "keytool -list -v -keystore android/app/upload.keystore",
            "keytool -genkeypair -v -keystore upload.keystore -alias upload -keyalg RSA -keysize 2048 -validity 10000",
            "jarsigner -verify app-release.apk",
            "ls *.jks *.keystore",
            "git status",
        ] {
            assert_eq!(w.bash(tier, command), "", "{tier:?} {command}");
        }
        let notes = w.proj.join("notes.md");
        let got = w.hook("gate-read", "Read", json!({ "file_path": notes }), tier);
        assert_eq!(got, "", "{tier:?} notes.md");
    }
}

/// A Grep over the project leaves the key stores out.
#[test]
fn a_directory_grep_leaves_them_out() {
    let w = World::new("kc-grep");
    let input = json!({"pattern": "x", "path": w.proj.path()});
    let run = Invocation::new(&["gate-read"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .tier(Tier::Relaxed)
        .stdin(
            json!({"hook_event_name": "PreToolUse", "tool_name": "Grep",
                   "cwd": w.proj.path(), "tool_input": input})
            .to_string(),
        )
        .run();
    // The exclusions are spelled case-folded: `*.p12` as `*.[pP]12`.
    let folded = |ext: &str| -> String {
        let letters = ext.chars().map(|c| match c.is_ascii_alphabetic() {
            true => format!("[{c}{}]", c.to_ascii_uppercase()),
            false => c.to_string(),
        });
        format!("**/*.{}", letters.collect::<String>())
    };
    for ext in ["kdbx", "ppk", "p12", "pfx", "jks", "keystore"] {
        let glob = folded(ext);
        assert!(run.stdout.contains(&glob), "{glob}: {}", run.stdout);
    }
}

/// `openssl pkcs12` parses a key store into PEM, its private keys included unless `-nokeys` or
/// `-noout` is given (encrypted with `-passout`, in the clear with `-noenc`/`-nodes`), to standard
/// output or `-out`: a direct read of the key store. Certificates only, a check, and `keytool -list`
/// show no key.
#[test]
fn openssl_pkcs12_printing_the_key_is_a_read() {
    let w = World::new("kc-openssl");
    let prints = [
        "openssl pkcs12 -in x.p12 -nodes",
        "openssl pkcs12 -in x.p12 -noenc",
        "openssl pkcs12 -in x.pfx -nodes -out key.pem",
        "openssl pkcs12 -in x.p12 -nocerts -noenc -out key.pem",
        "openssl pkcs12 -in x.p12 -passin pass:x -passout pass:y -out all.pem",
        "openssl pkcs12 -in x.p12",
        "openssl pkcs12 -info -in x.p12 -nodes",
        "openssl pkcs12 -legacy -in x.p12 -nodes",
        "openssl pkcs12 -in=x.p12 -noenc",
        "openssl pkcs12 --in x.p12 --noenc",
        "openssl pkcs12 -in android/app/upload.keystore -nodes",
    ];
    let shows_none = [
        "openssl pkcs12 -in x.p12 -nokeys",
        "openssl pkcs12 -in x.p12 -nokeys -out certs.pem",
        "openssl pkcs12 -info -in x.p12 -noout",
        "openssl pkcs12 -in x.p12 -info -nokeys",
        "openssl pkcs12 -in notes.md -nodes",
        "keytool -list -keystore x.jks",
        "openssl x509 -in cert.pem -noout -subject",
    ];
    for tier in tiers() {
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for command in prints {
            assert_eq!(w.bash(tier, command), deny, "{tier:?} {command}");
        }
        for command in shows_none {
            assert_eq!(w.bash(tier, command), "", "{tier:?} {command}");
        }
    }
}

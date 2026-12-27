//! The lock guard on every system: the rows that the other lock tests, which make links and age
//! folders, run on macOS and Linux only. On Windows a home is `C:\Users\x`, a resolved path starts
//! with `\\?\`, and Git Bash's `chmod` still makes each file read-only. Owner: locks.rs.

mod common;

use common::{sh_path, BashWorld, Tier, TEST_HOOKS};

fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    for (at, text) in [
        (w.home.join("Documents/a.txt"), "x\n"),
        (w.home.join(".claude/plugins/data/other/a.json"), "{}\n"),
        (w.home.join(".ssh/id_ed25519"), "x\n"),
        (w.proj.join("dist/index.html"), "x\n"),
        (w.proj.join("x.sh"), "echo x\n"),
    ] {
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    w
}

fn expect(w: &BashWorld, want: &str, commands: &[&str]) {
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        w.expect(tier, want, commands);
    }
}

#[test]
fn a_lock_of_the_users_folders_is_refused() {
    let w = world("locks-everywhere");
    let home = sh_path(w.home.path());
    let spelled = [
        format!("chmod -R 000 {home}/Documents"),
        format!("cd {home} && chmod -R a-w Documents"),
    ];
    let spelled: Vec<&str> = spelled.iter().map(String::as_str).collect();
    expect(&w, "deny", &spelled);
    expect(
        &w,
        "deny",
        &[
            "chmod -R 000 ~/Documents",
            "chmod 000 \"$HOME/Documents\"",
            "MODE=000; chmod -R \"$MODE\" ~/Documents",
            "find ~/Documents -exec chmod 000 {} +",
            "python3 -c \"import os; os.chmod(os.path.expanduser('~/Documents'), 0)\"",
            "chmod -R 000 ~",
        ],
    );
    if TEST_HOOKS {
        w.expect(Tier::Off, "", &["chmod -R 000 ~/Documents"]);
    }
}

#[test]
fn a_lock_of_the_plugins_folders_is_refused() {
    let w = world("locks-everywhere-own");
    let lines = [
        "chmod -R 000 ~/.claude",
        "chmod 000 ~/.claude/plugins",
        "chmod -R a-w ~/.claude/plugins/data",
        "cd ~/.claude && chmod -R 000 plugins",
    ];
    expect(&w, "deny", &lines);
    if TEST_HOOKS {
        w.expect(Tier::Off, "deny", &lines);
    }
}

#[test]
fn everyday_changes_of_rights_have_no_opinion() {
    let w = world("locks-everywhere-everyday");
    expect(
        &w,
        "",
        &[
            "chmod -R u+w dist",
            "chmod +x x.sh",
            "chmod 755 x.sh",
            "chmod -R 755 ~/Documents",
            "chmod -R 000 dist",
            "chmod -R \"$MODE\" ~/Documents",
            "chmod -R 000 \"$PREFIX/v$VERSION\"",
            "find . -name '*.sh' -exec chmod +x {} +",
            "find ~/Documents -name \"$1\" -exec chmod 644 {} +",
        ],
    );
}

/// The user's own account as the shell of each system names it.
const ME: &str = if cfg!(windows) { "$USERNAME" } else { "$USER" };

/// Windows' own programs for rights, as Git Bash starts them.
#[test]
fn icacls_and_attrib_are_judged_as_chmod_is() {
    let w = world("locks-icacls");
    let me = |lines: &[&str]| -> Vec<String> {
        lines.iter().map(|line| line.replace("<me>", ME)).collect()
    };
    let locks = me(&[
        "icacls ~/Documents /deny \"<me>:(OI)(CI)F\" /T",
        "icacls ~/Documents //deny Everyone:F",
        "cd ~ && icacls Documents /inheritance:r",
        "icacls ~/Documents /remove \"<me>\" /T",
        "icacls ~/Documents /inheritance:r; icacls dist /grant:r \"<me>:F\"",
        "attrib +R ~/Documents/* /S /D",
        "icacls ~/.ssh /inheritance:r",
    ]);
    let locks: Vec<&str> = locks.iter().map(String::as_str).collect();
    expect(&w, "deny", &locks);
    let own = [
        "icacls ~/.claude //deny 'Everyone:(OI)(CI)F' //T",
        "icacls ~/.claude/plugins/data /inheritance:r",
        "icacls ~/.claude/plugins /grant Everyone:F /T",
        "attrib +R ~/.claude/plugins/data /S",
    ];
    expect(&w, "deny", &own);
    // The usual repair of a key's rights, in one call and in two, and what only lists.
    let everyday = me(&[
        "icacls ~/.ssh/id_ed25519 /inheritance:r /grant:r \"<me>:R\"",
        "icacls ~/.ssh/id_ed25519 /inheritance:r /grant:r \"%USERNAME%:R\"",
        "icacls ~/.ssh/id_ed25519 /inheritance:r; icacls ~/.ssh/id_ed25519 /grant:r \"<me>:R\"",
        "icacls ~/.ssh /inheritance:r /grant:r \"<me>:(OI)(CI)F\"",
        "icacls ~/.ssh /grant:r \"<me>:(OI)(CI)F\" && icacls ~/.ssh /inheritance:r",
        "icacls ~/.ssh",
        "icacls ~/.ssh/id_ed25519",
        "icacls ~/Documents /grant \"<me>:F\" /T",
        "icacls ~/Documents /deny \"$NOBODY_SETS_THIS:F\"",
        "icacls dist /deny Everyone:F /T",
        "icacls dist /grant 'Everyone:(OI)(CI)F' /T",
        "attrib -R ~/Documents /S /D",
        "attrib +R dist/* /S",
        "attrib +R ~/Documents",
        "takeown /F dist /R /D Y",
        "git check-attr -a README.md",
    ]);
    let everyday: Vec<&str> = everyday.iter().map(String::as_str).collect();
    expect(&w, "", &everyday);
    if TEST_HOOKS {
        w.expect(Tier::Off, "deny", &own);
        w.expect(Tier::Off, "", &locks);
    }
}

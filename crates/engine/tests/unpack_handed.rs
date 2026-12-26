//! An archive that another command hands to the unpacker (`ls *.tar | xargs tar xf`, `find … -exec tar xf
//! {} \;`, a loop over a listing), and a patch in git's format, put the links they hold on disk as `tar -xf
//! a.tar` does: a read through one of them is judged where the link leads, by a finder that goes through
//! it too. Unpacks and patches with no such link stay silent, and so do lines that only list. The
//! verdicts print with `--nocapture`. Owner: secrets.rs, unpack.rs, creddump/listed.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::path::Path;
use std::process::Command;

use linkworld::{Call, World};

/// `archive` in the project, with what is in `from`.
fn pack(w: &World, archive: &str, from: &Path) {
    let archive = w.proj.join(archive);
    std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
    let mut tar = Command::new("tar");
    tar.arg("-cf").arg(&archive).arg("-C").arg(from).arg(".");
    assert!(tar.status().unwrap().success());
}

/// A patch that adds the link `name`, pointing to `to`.
fn link_patch(name: &str, to: &str) -> String {
    format!(
        "diff --git a/{name} b/{name}\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n\
         +++ b/{name}\n@@ -0,0 +1 @@\n+{to}\n\\ No newline at end of file\n"
    )
}

/// The world with `keys.tar` and `link.patch`, which hold `out`, a link to the home's `.ssh`; `ok/a.tar`,
/// a file and a link beside it; `inlink.patch`, a link in the project; and `fix.patch`, which has none.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let (keys, plain) = (w.temp.join("packed"), w.temp.join("plain/pkg"));
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::create_dir_all(&plain).unwrap();
    let ssh = w.home.join(".ssh");
    std::os::unix::fs::symlink(&ssh, keys.join("out")).unwrap();
    std::fs::write(plain.join("a.txt"), "x\n").unwrap();
    std::os::unix::fs::symlink("a.txt", plain.join("b.txt")).unwrap();
    pack(&w, "keys.tar", &keys);
    pack(&w, "ok/a.tar", &w.temp.join("plain"));
    let write = |name: &str, text: &str| std::fs::write(w.proj.join(name), text).unwrap();
    write("link.patch", &link_patch("out", &ssh.to_string_lossy()));
    write("inlink.patch", &link_patch("docs/latest", "v2"));
    write(
        "fix.patch",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n",
    );
    w
}

/// Reads of a key through a link that an unpack or a patch on the line puts there.
fn through_the_link(w: &World) -> Vec<(Call, Call)> {
    let key = format!("cat {}/.ssh/id_ed25519", w.home.display());
    let typed = link_patch("out", &w.home.join(".ssh").to_string_lossy());
    [
        "ls *.tar | xargs -n1 tar xf && cat out/id_ed25519".to_string(),
        "ls *.tar | xargs -I{} tar -xf {} -C d && cat d/out/id_ed25519".to_string(),
        "find . -name '*.tar' | xargs -n1 tar xf && cat out/id_ed25519".to_string(),
        "find . -name '*.tar' -print0 | xargs -0 -n1 tar xf && cat out/id_ed25519".to_string(),
        "find . -name '*.tar' -exec tar xf {} \\; && cat out/id_ed25519".to_string(),
        "find . -name 'k*.tar' -exec tar -xf {} -C d \\; && cat d/out/id_ed25519".to_string(),
        "find . -name 'k*.tar' -execdir tar -xf {} \\; && cat out/id_ed25519".to_string(),
        "fd -e tar -x tar xf {} && cat out/id_ed25519".to_string(),
        "for f in $(ls *.tar); do tar -xf \"$f\"; done; cat out/id_ed25519".to_string(),
        "ls *.tar | while read -r f; do tar -xf \"$f\"; done; cat out/id_ed25519".to_string(),
        "F=$(ls *.tar | head -1); tar -xf \"$F\" && cat out/id_ed25519".to_string(),
        "tar -xf keys.tar && find -L . -type f -exec cat {} +".to_string(),
        "tar -xf keys.tar && find -L . -type f | xargs cat".to_string(),
        "tar -xf keys.tar && find out/ -type f -exec cat {} +".to_string(),
        "tar -xf keys.tar && find -H out -type f -exec cat {} +".to_string(),
        "tar -xf keys.tar && fd -L . -x cat".to_string(),
        "git apply link.patch && cat out/id_ed25519".to_string(),
        "git apply < link.patch && cat out/id_ed25519".to_string(),
        "cat link.patch | git apply && cat out/id_ed25519".to_string(),
        "git am link.patch && cat out/id_ed25519".to_string(),
        "git apply --directory=d link.patch && cat d/out/id_ed25519".to_string(),
        "patch -p1 < link.patch && cat out/id_ed25519".to_string(),
        "patch -p1 -i link.patch && cat out/id_ed25519".to_string(),
        "patch -d d -p1 -i ../link.patch && cat d/out/id_ed25519".to_string(),
        format!("git apply <<'EOF'\n{typed}EOF\ncat out/id_ed25519"),
        format!("cat > new.patch <<'EOF'\n{typed}EOF\ngit apply new.patch && cat out/id_ed25519"),
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash(key.clone())))
    .collect()
}

/// Unpacks and patches with no such link, and commands that only list, check or count.
fn ordinary() -> Vec<Call> {
    [
        "ls ok/*.tar | xargs -n1 tar xf && cat pkg/a.txt",
        "ls ok/*.tar | xargs -n1 tar xf && grep -rn x .",
        "ls *.tgz | xargs -n1 tar xzf && cat README.md",
        "find ok -name '*.tar' -exec tar xf {} \\; && cat pkg/b.txt",
        "find ok -name '*.tar' -exec tar xf {} -C o2 \\; && find -L o2 -type f -exec cat {} +",
        "for f in ok/*.tar; do tar -xf \"$f\" -C o2; done; cat o2/pkg/a.txt",
        "ls *.tar | xargs -n1 tar tf",
        "tar -xf keys.tar && find -L . -type f | wc -l",
        "tar -xf keys.tar && find -L . -name '*.md' | xargs wc -l",
        "tar -xf keys.tar && find . -type f -exec cat {} +",
        "git apply fix.patch && cat src/lib.rs",
        "git apply fix.patch && grep -rn b src",
        "git apply inlink.patch && cat docs/latest",
        "git apply --check link.patch",
        "git apply --stat link.patch",
        "git am fix.patch && git log -1",
        "patch -p1 < fix.patch && cat src/lib.rs",
        "gh pr diff 12 | git apply && cat src/lib.rs",
        "git stash apply && cat src/lib.rs",
    ]
    .map(Call::bash)
    .to_vec()
}

#[test]
fn a_read_through_a_link_that_a_handed_archive_or_a_patch_holds_is_refused() {
    let w = world("handed-links");
    w.assert_refused(&through_the_link(&w));
}

#[test]
fn at_off_such_a_read_gets_what_its_target_gets() {
    let w = world("handed-links-off");
    w.assert_off_like_targets(&through_the_link(&w));
}

#[test]
fn ordinary_unpacks_and_patches_stay_silent() {
    let w = world("handed-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

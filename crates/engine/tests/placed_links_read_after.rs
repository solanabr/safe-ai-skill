//! What the guards of credential reads make of a link or a folder that the line itself puts somewhere.
//! Moving or copying a link that is kept as a link (`mv`, `cp -a`, `rsync -a`) reads nothing; a later
//! command of the line that reads, packs or writes through it is judged as the same of what it leads
//! to, also through a second link to the first. A folder copied or moved takes the links it holds
//! along: a path into the copy is the same path into the folder. An archiver or a copier that follows
//! links takes what the line put below the folder it is given. `$TMPDIR` is the hook's, where the
//! world keeps `sshl`, a link to the home's `.ssh`. The verdicts print with `--nocapture`. Owner:
//! creddump.rs, secrets.rs (`copied_links`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with `awsd` in the temporary folder, a link to the home's `.aws`; folders `d` and `e` in
/// the project; `pk`, a folder with `README.md` and `sub/k`, a link to the home's `.ssh`; and `src`,
/// one with a file and a link to a folder with nothing guarded.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let vendor = w.base.join("elsewhere/vendor");
    for dir in ["d", "e", "pk/sub", "src/lib"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    for file in ["pk/README.md", "src/a.ts"] {
        std::fs::write(w.proj.join(file), "x\n").unwrap();
    }
    for (link, to) in [
        (w.temp.join("awsd"), w.home.join(".aws")),
        (w.proj.join("pk/sub/k"), w.home.join(".ssh")),
        (w.proj.join("src/lib/v"), vendor),
    ] {
        std::os::unix::fs::symlink(to, link).unwrap();
    }
    w
}

/// Lines that read, pack or write through what they put there, each against the same of the store.
fn through_placed(w: &World) -> Vec<(Call, Call)> {
    let (t, h) = (w.temp.display(), w.home.display());
    let ssh = format!("cat {h}/.ssh/id_ed25519");
    let aws = format!("cat {h}/.aws/credentials");
    let mut rows: Vec<(String, String)> = Vec::new();
    for maker in ["mv T/awsd d/a", "cp -a T/awsd d/a", "ln -s H/.aws d/a"] {
        for reader in [
            "tar -czhf x.tgz d",
            "zip -qr x.zip d",
            "ln -s a d/c && cat d/c/credentials",
            "python3 -c \"print(open('d/a/credentials').read())\"",
            "node -e \"console.log(require('fs').readFileSync('d/a/credentials','utf8'))\"",
            "echo x > d/a/credentials",
            "cp README.md d/a/credentials",
            "cat d/a/credentials",
        ] {
            rows.push((format!("{maker} && {reader}"), aws.clone()));
        }
    }
    for line in [
        // The link moved or copied, then gone through.
        "mv T/sshl d/s; cat d/s/id_ed25519",
        "mv T/sshl d/ && head -3 d/sshl/id_ed25519",
        "mv T/sshl d/s; grep -r . d/s",
        "mv T/sshl d/s; tar -czhf o.tgz d/s",
        "mv T/sshl d/s && cp -RL d out",
        "mv T/sshl d/s; cd d/s && cat id_ed25519",
        "mv T/sshl d/s; rm -rf d/s/",
        "cp -a T/sshl d/ && rsync -aL d/ e/",
        "rsync -a T/sshl d/ && cat d/sshl/id_ed25519",
        "mv T/sshl d/s && mv d/s e/s && cat e/s/id_ed25519",
        // A folder that holds a link, copied or moved.
        "cp -a pk d/; cat d/pk/sub/k/id_ed25519",
        "cp -r pk new; cat new/sub/k/id_ed25519",
        "cp -a pk/. d/; cat d/sub/k/id_ed25519",
        "mv pk f; cat f/sub/k/id_ed25519",
        "rsync -a pk/ d/; cat d/sub/k/id_ed25519",
        "ditto pk d/pk; cat d/pk/sub/k/id_ed25519",
        "cp -a pk d/ && cd d/pk/sub && cat k/id_ed25519",
        "cp -a pk d/ && mv d/pk e/ && cat e/pk/sub/k/id_ed25519",
        "cp -a pk d/ && tar -czhf o.tgz d",
        "cp -a pk d/; python3 -c \"print(open('d/pk/sub/k/id_ed25519').read())\"",
        "mkdir -p n/x && cp -a T/sshl n/x/ && mv n f && cat f/x/sshl/id_ed25519",
    ] {
        rows.push((line.to_string(), ssh.clone()));
    }
    let spelled = |line: &str| {
        line.replace("T/", &format!("{t}/"))
            .replace("H/", &format!("{h}/"))
    };
    rows.iter()
        .map(|(line, twin)| (Call::bash(spelled(line)), Call::bash(twin.clone())))
        .collect()
}

/// Links kept as links, and copies whose files reach nothing guarded.
fn ordinary(w: &World) -> Vec<Call> {
    let t = w.temp.display();
    [
        "cp -a T/sshl d/",
        "cp -P T/sshl d/s",
        "cp -R T/awsd d/",
        "rsync -a T/sshl d/",
        "mv T/sshl d/s",
        "mv T/sshl d/s && mv d/s e/",
        "cp -a T/sshl d/ && ls -la d",
        "cp -a T/sshl d/ && cat README.md",
        "cp -a T/sshl d/ && tar -czf o.tgz d",
        "cp -R pk d/ && cat d/pk/README.md",
        "mv T/sshl d/s && mv d f && ls f",
        "mv T/sshl d/s; rm d/s",
        "mv pk f && cat f/README.md",
        "cp -R src dist && cat dist/a.ts && ls dist/lib",
        "mv src src-old && npm run build",
        "cp -R src dist && tar -czf dist.tgz dist",
        "cp -a src dist && rm -rf dist",
        "cat README.md && cp -a T/sshl d/",
    ]
    .map(|line| Call::bash(line.replace("T/", &format!("{t}/"))))
    .to_vec()
}

#[test]
fn a_read_through_a_link_or_folder_the_line_places_is_refused() {
    let w = world("placed-links");
    w.assert_refused(&through_placed(&w));
}

#[test]
fn at_off_a_read_through_a_placed_link_gets_what_its_target_gets() {
    let w = world("placed-links-off");
    w.assert_off_like_targets(&through_placed(&w));
    w.assert_off_silent(&ordinary(&w));
}

#[test]
fn links_kept_as_links_and_ordinary_copies_stay_silent() {
    let w = world("placed-links-ordinary");
    w.assert_silent(&ordinary(&w));
}

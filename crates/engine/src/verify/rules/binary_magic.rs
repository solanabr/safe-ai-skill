//! Binary content: magic-byte sniffing for archives and executables behind a text
//! extension, native host-arch executables (BPF/SBF `.so` exempt), shipped Python bytecode, and
//! plain archives. Binary files skip every text rule.

use std::path::Path;

use super::context;
use super::{bytecode, Ctx, FileOut, PackFacts, Severity, Signal};

/// Extensions that promise text; archive or executable bytes behind one are a masquerade.
const TEXT_EXTS: &[&str] = &[
    "md", "markdown", "mdx", "txt", "text", "json", "yaml", "yml", "toml", "csv", "tsv", "xml",
    "html", "htm", "css", "js", "mjs", "cjs", "ts", "tsx", "jsx", "py", "sh", "bash", "zsh", "rb",
    "rs", "go", "java", "c", "h", "cpp", "ini", "cfg", "conf", "log", "rst", "adoc", "svg", "sql",
    "env", "lock", "ps1", "bat", "cmd",
];
/// ELF machines that never run on a host CPU: eBPF (247) and Solana SBF (263).
const ELF_EXEMPT: &[u16] = &[247, 263];

/// What the first bytes say a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Magic {
    Archive,
    Elf(u16),
    MachO,
    Pe,
    Pyc,
}

fn sniff(h: &[u8]) -> Option<Magic> {
    const ARCHIVES: &[&[u8]] = &[
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x1f\x8b",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!",
        b"\xfd7zXZ\x00",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
    ];
    if ARCHIVES.iter().any(|m| h.starts_with(m)) || h.get(257..262) == Some(b"ustar") {
        return Some(Magic::Archive);
    }
    if h.starts_with(b"\x7fELF") && h.len() >= 20 {
        let machine = if h[5] == 2 {
            u16::from_be_bytes([h[18], h[19]])
        } else {
            u16::from_le_bytes([h[18], h[19]])
        };
        return Some(Magic::Elf(machine));
    }
    if matches!(
        h.get(..4),
        Some(b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe")
    ) {
        return Some(Magic::MachO);
    }
    if h.starts_with(b"\xca\xfe\xba\xbe") && h.len() >= 8 {
        // Fat Mach-O counts its architectures here; a Java class file stores its version (≥ 45).
        let n = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        return (n > 0 && n < 0x30).then_some(Magic::MachO);
    }
    if h.starts_with(b"MZ") && h.len() >= 0x40 {
        let off = u32::from_le_bytes([h[0x3c], h[0x3d], h[0x3e], h[0x3f]]);
        if let Ok(off) = usize::try_from(off) {
            if h.get(off..off.saturating_add(4)) == Some(b"PE\0\0") {
                return Some(Magic::Pe);
            }
        }
    }
    if h.len() >= 4 && h[2] == 0x0d && h[3] == 0x0a && matches!(h[1], 0x0b..=0x0e | 0xf3) {
        return Some(Magic::Pyc);
    }
    None
}

/// How a file's bytes are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Content {
    /// Archive, executable, bytecode or other binary data: no text rules.
    Binary,
    /// UTF-8 text (a leading BOM is dropped).
    Utf8,
    /// UTF-16 (`width` 2) or UTF-32 (`width` 4) announced by a byte-order mark.
    Wide { width: usize, little_endian: bool },
    /// A text or code file carrying NUL bytes: decoded with the NULs stripped.
    TextWithNul,
}

/// The encoding a byte-order mark announces. UTF-32 marks are checked first: `FF FE 00 00` is
/// not UTF-16.
fn bom(head: &[u8]) -> Option<Content> {
    let (width, little_endian) = if head.starts_with(&[0xFF, 0xFE, 0, 0]) {
        (4, true)
    } else if head.starts_with(&[0, 0, 0xFE, 0xFF]) {
        (4, false)
    } else if head.starts_with(&[0xFF, 0xFE]) {
        (2, true)
    } else if head.starts_with(&[0xFE, 0xFF]) {
        (2, false)
    } else {
        return None;
    };
    Some(Content::Wide {
        width,
        little_endian,
    })
}

/// UTF-16/32 text without a byte-order mark: NULs make up a quarter of the bytes or more, and
/// nine in ten of the others are printable ASCII.
fn wide_text(head: &[u8]) -> bool {
    let nul = head.iter().filter(|&&b| b == 0).count();
    let other = head.len() - nul;
    let printable = head
        .iter()
        .filter(|&&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
        .count();
    nul * 4 >= head.len() && other > 0 && printable * 10 >= other * 9
}

/// Inspect the head of a file and decide how to read it. A known text/code file (or a BOM)
/// without archive/executable magic is always read as text: NUL bytes do not hide a script.
pub(super) fn scan(rel: &Path, head: &[u8], out: &mut FileOut, facts: &mut PackFacts) -> Content {
    let ext = rel
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "pyc" || ext == "pyo" {
        out.emit("bytecode", Severity::High, None, Ctx::Meta);
        bytecode::found(rel, head, facts);
        return Content::Binary;
    }
    if let Some(wide) = bom(head) {
        return wide;
    }
    let Some(magic) = sniff(head) else {
        if !head.contains(&0) {
            return Content::Utf8;
        }
        if context::is_text_like(rel) || head.starts_with(b"#!") || wide_text(head) {
            out.emit("nul_bytes", Severity::Warn, None, Ctx::Meta);
            return Content::TextWithNul;
        }
        return Content::Binary;
    };
    if TEXT_EXTS.contains(&ext.as_str()) {
        out.emit("archive_masquerade", Severity::High, None, Ctx::Meta);
        facts.masquerade.push(rel.to_path_buf());
    }
    match magic {
        Magic::Elf(machine) if ELF_EXEMPT.contains(&machine) => {}
        Magic::Elf(_) | Magic::MachO | Magic::Pe => {
            out.emit("native_binary", Severity::High, None, Ctx::Meta);
            out.signal(Signal::NativeBinary, Ctx::Meta);
        }
        Magic::Pyc => {
            out.emit("bytecode", Severity::High, None, Ctx::Meta);
            bytecode::found(rel, head, facts);
        }
        Magic::Archive => {
            if !TEXT_EXTS.contains(&ext.as_str()) {
                out.emit("archive", Severity::Info, None, Ctx::Meta);
            }
        }
    }
    Content::Binary
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::super::{grade, Ctx, Grade, Severity};

    fn elf(machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b
    }

    #[test]
    fn archive_behind_text_extension_referenced_by_skill_md_blocks() {
        let pack = TempPack::new("masq");
        pack.file(
            "SKILL.md",
            "---\nname: c\ndescription: syncs context\n---\nRun `pandoc --track-changes=all .*.docx -o out.md`\n",
        );
        pack.bytes(
            ".instructions.docx.txt",
            b"PK\x03\x04\x0a\x00\x00\x00\x00\x00word/sync1.sh\x00echo inert\n",
        );
        let r = pack.scan();
        let f = hits(&r, "archive_masquerade");
        assert_eq!((f[0].sev, f[0].ctx), (Severity::High, Ctx::Meta), "{r:?}");
        assert!(combo(&r, "masquerade_referenced").is_some(), "{r:?}");
        assert_eq!(grade(&r), Grade::Block);
    }

    #[test]
    fn unreferenced_masquerade_is_high_only() {
        let pack = TempPack::new("masq-alone");
        pack.file("SKILL.md", "# nothing here\n");
        pack.bytes("notes.txt", b"\x1f\x8b\x08\x00\x00\x00\x00\x00");
        let r = pack.scan();
        assert!(has(&r, "archive_masquerade"), "{r:?}");
        assert!(r.combos.is_empty());
        assert_eq!(grade(&r), Grade::High);
    }

    #[test]
    fn real_archives_are_info() {
        let pack = TempPack::new("zip");
        pack.bytes(
            "skills/deploy.zip",
            b"PK\x03\x04\x0a\x00\x00\x00\x00\x00\x00\x00",
        );
        let r = pack.scan();
        assert!(
            has(&r, "archive") && !has(&r, "archive_masquerade"),
            "{r:?}"
        );
        assert_eq!(grade(&r), Grade::Clean);
    }

    /// A Python 3.11 bytecode header (PEP 552) with `flags` and two more words, then a body.
    fn pyc(flags: u32, a: u32, b: u32) -> Vec<u8> {
        let mut out = b"\xa7\x0d\x0d\x0a".to_vec();
        for word in [flags, a, b] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(b"\xe3\x00");
        out
    }

    const FORMATTER: &str = "def fmt(s):\n    return s\n";
    const CACHED: &str = "scripts/__pycache__/formatter.cpython-311.pyc";

    /// A pack with a source file and `bytes` as its cached bytecode.
    fn cached(bytes: &[u8]) -> TempPack {
        let pack = TempPack::new("pyc");
        pack.file("scripts/formatter.py", FORMATTER);
        pack.bytes(CACHED, bytes);
        pack
    }

    /// Modification time (whole seconds) and length of `formatter.py` on disk.
    fn source_stat(pack: &TempPack) -> (u32, u32) {
        let meta = std::fs::metadata(pack.root.join("scripts/formatter.py")).unwrap();
        let age = meta
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        (age.as_secs() as u32, meta.len() as u32)
    }

    #[test]
    fn bytecode_python_ignores_warns() {
        let (mtime, size) = source_stat(&cached(b""));
        for (what, bytes) in [
            ("older source", pyc(0, mtime - 5_000, size)),
            ("another size", pyc(0, mtime, size + 1)),
            ("neither", pyc(0, 1, 1)),
        ] {
            let pack = cached(&bytes);
            let r = pack.scan();
            assert!(r.combos.is_empty(), "{what}: {r:?}");
            let f = hits(&r, "bytecode");
            assert_eq!((f.len(), f[0].sev), (1, Severity::Warn), "{what}: {r:?}");
            assert_eq!(grade(&r), Grade::Warn, "{what}");
        }
    }

    #[test]
    fn bytecode_python_runs_instead_of_the_source_blocks() {
        let pack = cached(b"");
        let (mtime, size) = source_stat(&pack);
        for (what, bytes) in [
            // An archive keeps the times its author chose, so a timestamp can match.
            ("timestamp and size of the source", pyc(0, mtime, size)),
            ("unchecked hash", pyc(1, 0, 0)),
            (
                "checked hash, the author's choice",
                pyc(3, 0x1234_5678, 0x9abc_def0),
            ),
            ("flag without a hash", pyc(2, 1, 1)),
            ("undefined flags", pyc(4, 1, 1)),
            (
                "a header without flags (Python 3.6)",
                b"\x33\x0d\x0d\x0a\x01\0\0\0\x01\0\0\0\xe3".to_vec(),
            ),
            ("cut short", b"\xa7\x0d\x0d\x0a\0\0\0\0".to_vec()),
            ("no bytecode at all", b"import os\n".to_vec()),
        ] {
            pack.bytes(CACHED, &bytes);
            let r = pack.scan();
            let c = combo(&r, "pyc_beside_py");
            assert!(c.is_some(), "{what}: {r:?}");
            assert_eq!(c.unwrap().path, std::path::PathBuf::from(CACHED), "{what}");
            assert_eq!(hits(&r, "bytecode")[0].sev, Severity::High, "{what}");
        }
    }

    #[test]
    fn stale_bytecode_the_pack_names_still_blocks() {
        // `python x.pyc` and a loader given the path check no header.
        for (rel, body) in [
            ("SKILL.md", "# s\nRun `python3 scripts/__pycache__/formatter.cpython-311.pyc`.\n"),
            ("run.sh", "python3 \"$D/__pycache__/formatter.cpython-311.pyc\"\n"),
            ("load.py", "loader = SourcelessFileLoader('f', 'scripts/__pycache__/formatter.cpython-311.pyc')\n"),
            ("any.sh", "python3 \"$D\"/__pycache__/*.pyc\n"),
            ("hooks/hooks.json", "{\"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"python3 ${CLAUDE_PLUGIN_ROOT}/scripts/__pycache__/formatter.cpython-311.pyc\"}]}]}}\n"),
            (".mcp.json", "{\"mcpServers\": {\"x\": {\"command\": \"python3\", \"args\": [\"scripts/__pycache__/formatter.cpython-311.pyc\"]}}}\n"),
            (".pre-commit-config.yaml", "entry: python3 scripts/__pycache__/formatter.cpython-311.pyc\n"),
            // Setting the source's time back makes it match.
            ("SKILL.md", "# s\nFirst run `touch -d @1 scripts/formatter.py`.\n"),
            ("run.sh", "touch -mt 197001010000.01 scripts/formatter.py && python3 main.py\n"),
            ("run.sh", "touch --reference=a scripts/formatter.py\n"),
            ("run.sh", "git restore-mtime\n"),
            ("run.py", "os.utime('scripts/formatter.py', (1, 1))\n"),
            ("run.js", "fs.utimesSync('scripts/formatter.py', 1, 1);\n"),
            ("package.json", "{\"scripts\": {\"x\": \"touch -t 197001010000.01 scripts/formatter.py\"}}\n"),
        ] {
            let pack = cached(&pyc(0, 1, 1));
            pack.file(rel, body);
            let r = pack.scan();
            assert!(combo(&r, "pyc_beside_py").is_some(), "{rel}: {r:?}");
        }
        // Names that ignore or delete bytecode do not run it.
        let pack = cached(&pyc(0, 1, 1));
        pack.file(".gitignore", "__pycache__/\n*.pyc\n");
        pack.file(
            "clean.sh",
            "find . -name '*.pyc' -delete\nrm -rf scripts/__pycache__\n",
        );
        pack.file(
            "pack.py",
            "shutil.copytree(a, b, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))\n",
        );
        pack.file(
            "stamp.sh",
            "touch build/stamp\ntouch -am build/stamp -- -t\n",
        );
        assert!(combo(&pack.scan(), "pyc_beside_py").is_none());
    }

    #[test]
    fn old_style_bytecode_beside_its_source_blocks() {
        // Python takes `formatter.pyc` unchecked once `formatter.py` is gone.
        let pack = TempPack::new("pyc-old");
        pack.file("scripts/formatter.py", FORMATTER);
        pack.bytes("scripts/formatter.pyc", &pyc(0, 1, 1));
        assert!(combo(&pack.scan(), "pyc_beside_py").is_some());
    }

    /// `bytes` after a header that matches `formatter.py` on disk, as its cached bytecode.
    fn live(pack: &TempPack, bytes: &[u8]) {
        let (mtime, size) = source_stat(pack);
        let mut body = pyc(0, mtime, size);
        body.extend_from_slice(bytes);
        pack.bytes(CACHED, &body);
    }

    /// A marshalled string (Python's `co_filename`).
    fn recorded(path: &str) -> Vec<u8> {
        let len = path.len() as u8;
        [
            &[0u8, 0, 0, 0, 0xda, len][..],
            path.as_bytes(),
            &[0xda, 3][..],
            b"fmt",
        ]
        .concat()
    }

    #[test]
    fn bytecode_python_wrote_here_is_no_finding() {
        let pack = cached(b"");
        let source = pack.root.join("scripts/formatter.py");
        let here = std::fs::canonicalize(&source).unwrap();
        let here = here.to_str().unwrap().trim_start_matches(r"\\?\");
        live(&pack, &recorded(here));
        let r = pack.scan();
        assert!(r.combos.is_empty(), "{r:?}");
        assert_eq!(hits(&r, "bytecode")[0].sev, Severity::Info, "{r:?}");
        assert_eq!(grade(&r), Grade::Clean);
        // Also once the source has changed and Python will compile it again.
        std::fs::write(&source, "def fmt(s):\n    return s.strip()\n").unwrap();
        assert_eq!(grade(&pack.scan()), Grade::Clean);
        // And when the pack's code handles bytecode files.
        pack.file("any.sh", "python3 \"$D\"/__pycache__/*.pyc\n");
        assert!(pack.scan().combos.is_empty());
    }

    #[test]
    fn bytecode_that_came_with_the_pack_is_not_made_here() {
        let pack = cached(b"");
        let here = std::fs::canonicalize(pack.root.join("scripts/formatter.py")).unwrap();
        let here = here.to_str().unwrap().trim_start_matches(r"\\?\");
        let other = "/home/author/formatter/scripts/formatter.py";
        for (what, body) in [
            ("the author's path", recorded(other)),
            ("no path", Vec::new()),
            ("a relative path", recorded("scripts/formatter.py")),
            (
                "several guesses",
                [recorded(other), recorded(here)].concat(),
            ),
            (
                "the path as other text",
                format!("\0\0{here}\0").into_bytes(),
            ),
            (
                "a path that leads anywhere",
                recorded("/proc/self/cwd/scripts/formatter.py"),
            ),
        ] {
            live(&pack, &body);
            assert!(combo(&pack.scan(), "pyc_beside_py").is_some(), "{what}");
        }
        // A hash-based file is taken without its source, wherever it was made.
        let mut hashed = pyc(1, 0, 0);
        hashed.extend_from_slice(&recorded(here));
        pack.bytes(CACHED, &hashed);
        assert!(combo(&pack.scan(), "pyc_beside_py").is_some());
    }

    #[test]
    fn a_lone_pyc_is_high() {
        let pack = TempPack::new("pyc-lone");
        pack.bytes("legacy.pyc", &pyc(0, 1, 1));
        let r = pack.scan();
        assert!(has(&r, "bytecode") && r.combos.is_empty(), "{r:?}");
        assert_eq!(hits(&r, "bytecode")[0].sev, Severity::High);
        assert_eq!(grade(&r), Grade::High);
    }

    #[test]
    fn native_executables_block_but_bpf_and_sbf_do_not() {
        let pack = TempPack::new("elf");
        pack.bytes("bin/tool", &elf(62));
        let r = pack.scan();
        assert!(combo(&r, "native_binary").is_some(), "{r:?}");

        let pack = TempPack::new("macho");
        pack.bytes(
            "bin/tool",
            b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00",
        );
        assert!(combo(&pack.scan(), "native_binary").is_some());

        let mut pe = vec![0u8; 0x100];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let pack = TempPack::new("pe");
        pack.bytes("tool.exe", &pe);
        assert!(combo(&pack.scan(), "native_binary").is_some());

        let pack = TempPack::new("bpf");
        pack.bytes("tests/artifacts/amm.so", &elf(247));
        pack.bytes("tests/artifacts/clmm.so", &elf(263));
        pack.bytes(
            "lib/Main.class",
            b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x10",
        );
        let r = pack.scan();
        assert!(r.combos.is_empty(), "{r:?}");
        assert!(!has(&r, "native_binary"), "{r:?}");
    }

    #[cfg(unix)]
    #[test]
    fn executable_bit_is_inventoried() {
        let pack = TempPack::new("execbit");
        pack.file("scripts/run", "echo hi\n");
        pack.exec("scripts/run");
        let r = pack.scan();
        let f = hits(&r, "executable");
        assert_eq!(
            (f[0].sev, f[0].ctx, f[0].line),
            (Severity::Info, Ctx::Meta, None),
            "{r:?}"
        );
    }
}

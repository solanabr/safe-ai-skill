#!/usr/bin/env node
// postinstall.js — safe-ai-skill npm wrapper
//
// Downloads the safe-ai-skill binary for the current platform from the GitHub Release
// that matches this package version, verifies its SHA-256 against the
// published SHA256SUMS file and marks it executable. bin/cli.js runs the same
// download on first use when npm did not run this script (npm 12 blocks install
// scripts a project or user has not approved; --ignore-scripts skips them).
//
// Design notes
// ─────────────────────────────────────────────────────────────────────────────
// • Zero runtime npm dependencies. Uses Node's built-in https and fs modules
//   (Node 18+ has global fetch; we use https for reliability in older CI).
// • The binary is placed at <package-root>/bin/safe-ai-skill-<plat> and the launcher
//   at bin/cli.js discovers it via __dirname at exec time. It is written to a
//   temporary file and renamed into place, so a launcher never runs half a binary.
// • We FAIL LOUDLY on any download or checksum error. This is a security
//   tool; a broken silent install is worse than a loud failing install.
//
// Alternative approach (NOT used here)
// ─────────────────────────────────────────────────────────────────────────────
// The "optionalDependencies" pattern publishes per-platform sub-packages
// (e.g. safe-ai-skill-darwin-arm64) containing the prebuilt binary; npm
// installs only the matching one based on os/cpu fields in package.json.
// Pros: works offline after install, no postinstall script required.
// Cons: requires publishing N+1 packages per release, each with the binary
//       as a file asset (npm has a 250 MB limit; fine here but more setup).
// The postinstall-download pattern used here is simpler to maintain for a
// single-publisher project and avoids the multi-package release coordination.

"use strict";

const https = require("https");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// ── constants ─────────────────────────────────────────────────────────────

const PKG_NAME = require("../package.json").name;
const PKG_VERSION = require("../package.json").version;
const GITHUB_REPO = "solanabr/safe-ai-skill";
const RELEASE_TAG = `v${PKG_VERSION}`;
const RELEASE_BASE = `https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}`;

const BIN_DIR = path.join(__dirname, "..", "bin");
const CHECKSUMS_FILE = path.join(BIN_DIR, "SHA256SUMS");

// ── platform detection ────────────────────────────────────────────────────

function detectPlatform() {
  const os = process.platform;
  const arch = process.arch;

  if (os === "darwin" && arch === "arm64") return "darwin-arm64";
  if (os === "darwin" && arch === "x64")  return "darwin-x64";
  if (os === "linux"  && arch === "x64")  return "linux-x64";
  if (os === "linux"  && arch === "arm64") return "linux-arm64";
  // Windows on ARM runs the x64 build under emulation.
  if (os === "win32"  && (arch === "x64" || arch === "arm64")) return "windows-x64";

  return null;
}

/** The platform binary's file name, or null on an unsupported platform. */
function binaryName() {
  const plat = detectPlatform();
  if (!plat) return null;
  return `safe-ai-skill-${plat}${process.platform === "win32" ? ".exe" : ""}`;
}

/** Where the platform binary lives in this package, or null on an unsupported platform. */
function binaryPath() {
  const name = binaryName();
  return name ? path.join(BIN_DIR, name) : null;
}

// ── https helpers ─────────────────────────────────────────────────────────

/**
 * Download a URL, following up to `maxRedirects` redirects.
 * Returns a Buffer on success; throws on HTTP error or timeout.
 */
function download(url, maxRedirects = 5) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 60_000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (maxRedirects <= 0) {
          reject(new Error(`Too many redirects downloading ${url}`));
          return;
        }
        resolve(download(res.headers.location, maxRedirects - 1));
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
        return;
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    });
    req.on("timeout", () => {
      req.destroy();
      reject(new Error(`Timeout downloading ${url}`));
    });
    req.on("error", reject);
  });
}

// ── checksum verification ─────────────────────────────────────────────────

/**
 * Parse a sha256sum / shasum -a 256 output file.
 * Returns a Map<filename, expectedHex>.
 */
function parseSumsFile(content) {
  const map = new Map();
  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    // Both "  " (two-space) and " " (single-space) formats accepted.
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2) {
      map.set(parts[1], parts[0].toLowerCase());
    }
  }
  return map;
}

function sha256hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

// ── install ───────────────────────────────────────────────────────────────

/** A failure whose message is written for the user. */
class InstallError extends Error {}

/** Write `data` to `dest` through a temporary file in the same directory and a rename. */
function writeAtomic(dest, data, mode) {
  const tmp = `${dest}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmp, data, { mode, flag: "wx" });
    fs.renameSync(tmp, dest);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch (_) { /* never written */ }
    throw err;
  }
}

/**
 * Make sure the verified platform binary is in place; returns its path. Messages go to `log`.
 * Throws an InstallError when the platform is unsupported, a download fails, the checksum does
 * not match (nothing is written) or the binary cannot be written.
 */
async function ensureBinary(log) {
  const name = binaryName();
  if (!name) {
    throw new InstallError(
      `safe-ai-skill: unsupported platform ${process.platform}/${process.arch}.\n` +
      `Install cargo and run: cargo install safe-ai-skill --version ${PKG_VERSION} --locked`
    );
  }
  const dest = path.join(BIN_DIR, name);
  const binaryUrl = `${RELEASE_BASE}/${name}`;
  const sumsUrl   = `${RELEASE_BASE}/SHA256SUMS`;

  // Binary already present (e.g. re-running npm install in CI): re-verify the stored checksum.
  if (fs.existsSync(dest)) {
    if (fs.existsSync(CHECKSUMS_FILE)) {
      const expectedHex = parseSumsFile(fs.readFileSync(CHECKSUMS_FILE, "utf8")).get(name);
      if (expectedHex) {
        const actualHex = sha256hex(fs.readFileSync(dest));
        if (actualHex !== expectedHex) {
          fs.unlinkSync(dest);
          throw new InstallError(
            `safe-ai-skill: INTEGRITY ERROR — cached ${name} checksum mismatch.\n` +
            `  Expected: ${expectedHex}\n` +
            `  Got:      ${actualHex}\n` +
            `Deleted the corrupted binary; re-run npm install (or safe-ai-skill) to re-download it.`
          );
        }
      }
    }
    log(`safe-ai-skill: ${name} already present.`);
    return dest;
  }

  log(`safe-ai-skill: downloading ${name} from GitHub Release ${RELEASE_TAG}…`);

  let binaryBuf;
  let sumsBuf;
  try {
    [binaryBuf, sumsBuf] = await Promise.all([download(binaryUrl), download(sumsUrl)]);
  } catch (err) {
    throw new InstallError(
      `\nsafe-ai-skill: INSTALL FAILED — could not download release assets.\n` +
      `  URL: ${binaryUrl}\n` +
      `  Error: ${err.message}\n\n` +
      `Troubleshooting:\n` +
      `  • Check your internet connection.\n` +
      `  • Verify that release ${RELEASE_TAG} exists at\n` +
      `    https://github.com/${GITHUB_REPO}/releases\n` +
      `  • As a fallback, install via cargo: cargo install safe-ai-skill --version ${PKG_VERSION} --locked\n`
    );
  }

  // Verify checksum before writing to disk.
  const sumsText = sumsBuf.toString("utf8");
  const expectedHex = parseSumsFile(sumsText).get(name);
  if (!expectedHex) {
    throw new InstallError(
      `safe-ai-skill: INSTALL FAILED — ${name} not found in SHA256SUMS.\n` +
      `SHA256SUMS content:\n${sumsText}`
    );
  }

  const actualHex = sha256hex(binaryBuf);
  if (actualHex !== expectedHex) {
    throw new InstallError(
      `safe-ai-skill: INSTALL FAILED — checksum mismatch for ${name}.\n` +
      `  Expected: ${expectedHex}\n` +
      `  Got:      ${actualHex}\n\n` +
      `The downloaded binary did not match the published checksum. This may\n` +
      `indicate a network issue, a tampered artifact, or an out-of-date release.\n` +
      `Do NOT use this binary. Re-run the install or use: cargo install safe-ai-skill --version ${PKG_VERSION} --locked`
    );
  }

  // Write the checksums side-car, then the verified binary.
  try {
    fs.mkdirSync(BIN_DIR, { recursive: true });
    writeAtomic(CHECKSUMS_FILE, sumsText, 0o644);
    writeAtomic(dest, binaryBuf, 0o755);
  } catch (err) {
    // Another first run put the same verified binary in place (Windows refuses to replace a
    // binary that is running).
    if (fs.existsSync(dest) && sha256hex(fs.readFileSync(dest)) === expectedHex) {
      return dest;
    }
    throw new InstallError(
      `safe-ai-skill: INSTALL FAILED — cannot write ${BIN_DIR}: ${err.message}\n` +
      `Reinstall with npm allowed to run this package's install script (it runs as the user\n` +
      `who installs), or use: cargo install safe-ai-skill --version ${PKG_VERSION} --locked`
    );
  }

  // Ensure executable bit (in case fs lost it on Windows-style FS).
  try {
    fs.chmodSync(dest, 0o755);
  } catch (_) {
    // Best-effort; may be a read-only fs (e.g. in some CI caches).
  }

  log(`safe-ai-skill: installed ${name} (checksum verified).`);
  return dest;
}

// ── main ──────────────────────────────────────────────────────────────────

/** What to tell the user for an error `ensureBinary` threw. */
function describeError(err) {
  return err instanceof InstallError
    ? err.message
    : `safe-ai-skill: unexpected install error: ${err.message}`;
}

module.exports = { PKG_NAME, PKG_VERSION, binaryPath, ensureBinary, describeError };

if (require.main === module) {
  ensureBinary((msg) => console.log(msg)).catch((err) => {
    console.error(describeError(err));
    process.exit(1);
  });
}

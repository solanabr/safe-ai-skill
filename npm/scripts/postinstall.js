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
// • Goes through the proxy npm would use for an https URL (see "proxy" below), on
//   every supported Node, with a CONNECT tunnel of its own.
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
const net = require("net");
const tls = require("tls");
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

// ── proxy ─────────────────────────────────────────────────────────────────
//
// Node's https module ignores HTTPS_PROXY unless the process starts with NODE_USE_ENV_PROXY=1,
// and only Node 22.21+ and 24.5+ have that, so where the internet is reachable only through a
// proxy (Claude Code's sandbox, many company networks) the download failed with ENOTFOUND.
// The proxy is chosen the way npm chooses one for an https URL: npm's https-proxy setting, then
// its proxy setting (npm hands both to install scripts as npm_config_*), then https_proxy or
// HTTPS_PROXY. HTTP_PROXY is for http:// URLs, and nothing here is fetched over http. Hosts that
// npm's noproxy setting, or else no_proxy or NO_PROXY, lists go direct. Through a proxy, each
// request opens a CONNECT tunnel to the release host and runs TLS with that host inside it: the
// certificate is checked as on a direct connection, and the proxy's credentials go in the
// CONNECT request only.

/**
 * The first of `names` that `env` sets to something other than blanks or "false" (npm's way to
 * turn a proxy setting off), as { name, value }.
 */
function firstSet(env, names) {
  for (const name of names) {
    const value = (env[name] || "").trim();
    if (value && value !== "false") return { name, value };
  }
  return null;
}

/** `host` without the brackets of an IPv6 address in a URL. */
function bare(host) {
  return host.replace(/^\[(.*)\]$/, "$1");
}

/**
 * Whether the NO_PROXY-style `list` names the host of `target`: "*" names every host; any other
 * entry names a host and its subdomains (a leading "." or "*." is dropped), and on a port given
 * as "host:port" only that port. Entries are separated by commas or blanks.
 */
function bypassesProxy(target, list) {
  const host = bare(target.hostname).toLowerCase();
  const port = target.port || "443";
  return list.toLowerCase().split(/[\s,]+/).some((entry) => {
    if (entry === "*") return true;
    const withPort = /^\[([^\]]*)\](?::(\d+))?$/.exec(entry) || /^([^:]*):(\d+)$/.exec(entry);
    const name = (withPort ? withPort[1] : entry).replace(/^\*?\./, "");
    if (withPort && withPort[2] && withPort[2] !== port) return false;
    return name !== "" && (host === name || host.endsWith(`.${name}`));
  });
}

/**
 * The proxy for the https URL `target` as { url, name }, `name` being the variable it came from,
 * or null to connect directly. Throws when that variable holds no http or https proxy URL; the
 * message names the variable, never its value, which may carry credentials.
 */
function proxyFor(target, env = process.env) {
  const chosen = firstSet(env, ["npm_config_https_proxy", "npm_config_proxy", "https_proxy", "HTTPS_PROXY"]);
  if (!chosen) return null;
  const noProxy = firstSet(env, ["npm_config_noproxy", "no_proxy", "NO_PROXY"]);
  if (noProxy && bypassesProxy(target, noProxy.value)) return null;
  const invalid = new Error(
    `${chosen.name} is not a valid proxy URL ([user:password@]host:port, with any "/", "?" or "#" ` +
    `in the credentials percent-encoded)`
  );
  let url;
  try {
    // A bare host:port means an http proxy, as for npm's own proxy settings and curl.
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(chosen.value) ? chosen.value : `http://${chosen.value}`);
  } catch (_) {
    throw invalid;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`${chosen.name} names a ${url.protocol.slice(0, -1)} proxy; only http and https proxies are supported`);
  }
  // A path, query or fragment is most likely the tail of credentials with a raw "/", "?" or "#",
  // which would otherwise be taken for the host and printed.
  if (url.pathname !== "/" || url.search || url.hash) throw invalid;
  return { url, name: chosen.name };
}

/**
 * An https.Agent for one request over `tunnel`, a socket a proxy has connected to `host`: TLS with
 * `host` runs inside it. The agent keeps the connection alive: on "Connection: close" the server
 * closes first, and Claude Code's sandbox proxy then dropped the last few kilobytes of a large
 * download (Node's own proxy support did the same without keep-alive). A short body still fails
 * the download, never passes it. destroy() closes the tunnel.
 */
class TunnelAgent extends https.Agent {
  constructor(tunnel, host) {
    super({ keepAlive: true });
    this.tunnel = tunnel;
    this.tunnelHost = host;
  }

  createConnection() {
    const host = this.tunnelHost;
    return tls.connect({ socket: this.tunnel, host, servername: net.isIP(host) ? undefined : host });
  }

  destroy() {
    super.destroy();
    this.tunnel.destroy();
  }
}

/**
 * Open a CONNECT tunnel through `proxy` to the host of `target` and resolve to a TunnelAgent for
 * it. The proxy's answer is read in paused mode, as Node's own proxy support does, so nothing but
 * TLS reads the tunnel after it.
 */
function tunnelAgent(proxy, target) {
  const host = bare(target.hostname);
  const authority = `${target.hostname}:${target.port || 443}`;
  const where = `proxy ${proxy.url.host} (${proxy.name})`; // host and port only, never credentials
  let request = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
  if (proxy.url.username || proxy.url.password) {
    const decode = (part) => {
      try {
        return decodeURIComponent(part);
      } catch (_) {
        return part; // a stray "%": the proxy judges the credentials
      }
    };
    const credentials = `${decode(proxy.url.username)}:${decode(proxy.url.password)}`;
    request += `Proxy-Authorization: Basic ${Buffer.from(credentials).toString("base64")}\r\n`;
  }
  request += "\r\n";
  const proxyHost = bare(proxy.url.hostname);
  const secure = proxy.url.protocol === "https:";
  const port = Number(proxy.url.port) || (secure ? 443 : 80);
  return new Promise((resolve, reject) => {
    const socket = secure
      ? tls.connect({ host: proxyHost, port, servername: net.isIP(proxyHost) ? undefined : proxyHost })
      : net.connect({ host: proxyHost, port });
    let answer = "";
    const settle = (error) => {
      socket.removeListener("readable", onReadable);
      socket.removeListener("end", onEnd);
      socket.removeListener("error", onError);
      socket.removeListener("timeout", onTimeout);
      socket.setTimeout(0);
      if (!error) {
        resolve(new TunnelAgent(socket, host));
        return;
      }
      socket.destroy();
      reject(new Error(`${where}: ${error}`));
    };
    const onReadable = () => {
      let chunk;
      while ((chunk = socket.read()) !== null) {
        answer += chunk.toString("latin1");
        const end = answer.indexOf("\r\n\r\n");
        if (end === -1) {
          if (answer.length > 65536) {
            settle("answered CONNECT with an oversized header");
            return;
          }
          continue;
        }
        const status = (/^HTTP\/1\.[01] (\d{3})[ \r]/.exec(answer) || [])[1];
        if (status !== "200") settle(`refused a tunnel to ${authority} (HTTP ${status || "?"})`);
        else if (end + 4 !== answer.length) settle(`sent data before TLS on the tunnel to ${authority}`);
        else settle();
        return;
      }
    };
    const onEnd = () => settle(`closed the connection before answering CONNECT ${authority}`);
    const onError = (err) => settle(err.message);
    const onTimeout = () => settle("no answer in 60 s");
    socket.setTimeout(60_000);
    socket.on("timeout", onTimeout);
    socket.on("error", onError);
    socket.on("end", onEnd);
    socket.on("readable", onReadable);
    socket.write(request);
  });
}

// ── https helpers ─────────────────────────────────────────────────────────

/**
 * Download an https URL (relative to `base`, for a redirect), following up to `maxRedirects`
 * redirects; each hop goes through the proxy `proxyFor` picks for its host.
 * Returns a Buffer on success; throws on HTTP error or timeout, or for a URL that is not https.
 */
async function download(url, maxRedirects = 5, base = undefined) {
  const target = new URL(url, base);
  url = target.href;
  if (target.protocol !== "https:") {
    throw new Error(`Refusing to download ${url}: not an https URL`);
  }
  const proxy = proxyFor(target);
  const agent = proxy ? await tunnelAgent(proxy, target) : undefined;
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 60_000, agent }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (maxRedirects <= 0) {
          reject(new Error(`Too many redirects downloading ${url}`));
          return;
        }
        resolve(download(res.headers.location, maxRedirects - 1, url));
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
  }).finally(() => agent?.destroy());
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

module.exports = { PKG_NAME, PKG_VERSION, binaryPath, ensureBinary, describeError, proxyFor };

if (require.main === module) {
  ensureBinary((msg) => console.log(msg)).catch((err) => {
    console.error(describeError(err));
    process.exit(1);
  });
}

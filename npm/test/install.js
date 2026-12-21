// Install the actual packed wrapper in a fresh prefix, including a space in the path.
// CI serves local bytes. Only npm-e2e's three explicit modes fetch a published release.
"use strict";

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const [mode, engine, platform] = process.argv.slice(2);
assert.ok(["offline", "postinstall", "first-run", "proxy"].includes(mode));
const offline = mode === "offline";
const win = process.platform === "win32";
const target = win ? "windows-x64.exe" : process.platform + "-" + process.arch;
if (offline) assert.equal(platform, target);
const asset = "safe-ai-skill-" + target;
const source = path.resolve(offline ? "npm" : process.env.NPM_SOURCE || "npm");
const { version } = require(path.join(source, "package.json"));
if (process.env.NPM_SOURCE === "published/npm" && !offline) assert.equal(version, "1.3.12");

const temp = fs.mkdtempSync(path.join(os.tmpdir(), "npm install-"));
const pkg = path.join(temp, "wrapper");
const env = { ...process.env };
for (const name of Object.keys(env)) {
  if (/^(https?_proxy|no_proxy|npm_config_.*|node_options|sas_fake_release_.*)$/i.test(name)) delete env[name];
}
for (const name of ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "CLAUDE_PLUGIN_DATA",
                    "CLAUDE_CONFIG_DIR", "XDG_DATA_HOME", "npm_config_cache"]) {
  env[name] = path.join(temp, name);
  fs.mkdirSync(env[name]);
}
env.npm_config_update_notifier = "false";
const urls = path.join(temp, "urls");
const fake = offline ? {
  NODE_OPTIONS: '--require="' + require.resolve("./fake-release.js").replaceAll("\\", "/") + '"',
  SAS_FAKE_RELEASE_BIN: path.resolve(engine),
  SAS_FAKE_RELEASE_LOG: urls,
} : {};

function run(file, args, cwd = temp, extra = {}, expected = 0) {
  const result = spawnSync(file, args, { cwd, env: { ...env, ...extra }, encoding: "utf8", timeout: 180000 });
  const log = result.stdout + "\n" + result.stderr;
  assert.ok(!log.includes("e2e-pass"), "the proxy password was printed");
  assert.ifError(result.error);
  assert.equal(result.status, expected, file + " failed\n" + log);
  return result;
}

// cmd.exe only sees fixed arguments. Paths from the runner go through cwd and env.
function command(file, args, ...options) {
  return win ? run("cmd.exe", ["/d", "/c", file + ".cmd", ...args], ...options)
             : run(file, args, ...options);
}

let npm12;
function npm(args, cwd, extra) {
  return npm12 ? run(process.execPath, [npm12, ...args], cwd, extra)
               : command("npm", args, cwd, extra);
}

function modules(prefix) {
  return path.join(temp, prefix, win || offline ? "node_modules" : "lib/node_modules");
}

function pack() {
  fs.cpSync(source, pkg, {
    recursive: true,
    filter: file => path.basename(file) !== "node_modules" && !fs.lstatSync(file).isSymbolicLink(),
  });
  const bin = path.join(pkg, "bin");
  fs.writeFileSync(path.join(bin, "safe-ai-skill-windows-x64.exe"), "stray");
  fs.writeFileSync(path.join(bin, "SHA256SUMS"), "stray");
  if (offline) {
    fs.copyFileSync(fake.SAS_FAKE_RELEASE_BIN, path.join(bin, asset));
    const direct = run(process.execPath, ["bin/cli.js", "status"], pkg, fake);
    assert.equal(JSON.parse(direct.stdout).command, "status");
    assert.ok(!fs.existsSync(urls), "preinstalled launcher attempted a download");
  }
  const [packed] = JSON.parse(npm(["pack", "--offline", "--json"], pkg).stdout);
  assert.deepEqual(packed.files.map(f => f.path).sort(),
    ["README.md", "bin/cli.js", "package.json", "scripts/postinstall.js"]);
  fs.renameSync(path.join(pkg, packed.filename), path.join(temp, "wrapper.tgz"));
}

function install(prefix, extra = {}) {
  const flags = offline ? ["--offline", "--ignore-scripts"] : ["--global"];
  npm(["install", ...flags, "--prefix", "./" + prefix, "--no-audit", "--no-fund", "./wrapper.tgz"], temp, extra);
  const bin = path.join(modules(prefix), "@stbr/safe-ai-skill/bin");
  const cwd = offline ? path.join(modules(prefix), ".bin") : path.join(temp, prefix, win ? "" : "bin");
  const shim = win ? ".\\safe-ai-skill" : "./safe-ai-skill";
  assert.ok(fs.existsSync(path.join(cwd, shim + (win ? ".cmd" : ""))));
  const launch = (extra = {}, expected = 0) => command(shim, ["status"], cwd, { ...fake, ...extra }, expected);
  const empty = () => assert.deepEqual(fs.readdirSync(bin), ["cli.js"]);
  if (offline || mode === "first-run") empty();

  function fails(extra, message) {
    const result = launch(extra, 2);
    assert.match(result.stderr, message);
    assert.doesNotMatch(result.stdout, /"command"\s*:\s*"status"/);
    empty();
  }

  function verify() {
    const hex = createHash("sha256").update(fs.readFileSync(path.join(bin, asset))).digest("hex");
    const entries = fs.readFileSync(path.join(bin, "SHA256SUMS"), "utf8")
      .split(/\r?\n/).map(line => line.trim().split(/\s+/)).filter(([, name]) => name === asset);
    assert.deepEqual(entries, [[hex, asset]]);
    if (offline) assert.equal(hex, createHash("sha256").update(fs.readFileSync(fake.SAS_FAKE_RELEASE_BIN)).digest("hex"));
  }

  function check(download) {
    if (!download) verify(); // Postinstall must have done the work before the first launch.
    const status = launch();
    assert.equal(JSON.parse(status.stdout).command, "status");
    if (download) {
      assert.match(status.stderr, /fetching it now/);
      assert.match(status.stderr, /checksum verified/);
      verify();
    } else {
      assert.doesNotMatch(status.stderr, /fetching it now|downloading/);
    }
    const cached = launch();
    assert.equal(JSON.parse(cached.stdout).command, "status");
    assert.doesNotMatch(cached.stderr, /fetching it now|downloading/);
    assert.equal(command(shim, ["--version"], cwd, fake).stdout.trim(), "safe-ai-skill " + version);
    if (win) {
      assert.ok(env.SAS_GIT_BASH && path.isAbsolute(env.SAS_GIT_BASH), "expected an absolute Git Bash path");
      const bash = run(env.SAS_GIT_BASH, ["./safe-ai-skill", "status"], cwd, fake);
      assert.equal(JSON.parse(bash.stdout).command, "status");
    }
    console.log(mode, version, asset, "checksum, status and cached launch OK");
  }
  return { check, fails };
}

async function throughProxy() {
  const log = path.join(temp, "connects");
  const proxy = spawn(process.execPath, [require.resolve("./fake-proxy.js"), log,
    offline ? "refuse" : "tunnel", "e2e-user:e2e-pass"], { env, stdio: ["ignore", "pipe", "inherit"] });
  const exit = once(proxy, "exit");
  const timeout = setTimeout(() => proxy.kill(), 10000);
  let installed;
  try {
    const [port] = await Promise.race([once(proxy.stdout, "data"), exit]);
    assert.match(String(port), /^\d+\s*$/);
    clearTimeout(timeout);
    const settings = { HTTPS_PROXY: "http://e2e-user:e2e-pass@127.0.0.1:" + String(port).trim() };
    if (offline) {
      install("refused").fails(settings, /refused a tunnel to github\.com:443 \(HTTP 403\)/);
    } else {
      installed = install("proxied", settings);
    }
  } finally {
    clearTimeout(timeout);
    proxy.kill();
    await exit;
  }
  const lines = fs.readFileSync(log, "utf8").trim().split(/\r?\n/);
  assert.ok(lines.every(line => line.endsWith(" auth-ok")));
  const github = lines.filter(line => line === "github.com:443 auth-ok").length;
  if (offline) {
    // The first 403 can stop the process before the other CONNECT arrives.
    assert.ok(github >= 1 && github === lines.length);
  } else {
    assert.equal(github, 2);
    assert.ok(lines.length - github >= 2, "expected both release redirects through the proxy");
    installed.check(false);
  }
  console.log("Authenticated proxy path OK");
}

async function main() {
  if (mode === "first-run") {
    npm(["install", "--global", "--prefix", "./tools", "--no-audit", "--no-fund", "npm@12"]);
    npm12 = path.join(modules("tools"), "npm/bin/npm-cli.js");
    assert.match(npm(["--version"]).stdout, /^12\./);
  }
  pack();
  if (mode === "proxy") return throughProxy();
  const installed = install("normal");
  if (offline) {
    // A failed download must leave no binary or partial file. Retry in place.
    installed.fails({ SAS_FAKE_RELEASE_FAIL_SUM: "1" }, /HTTP 503 downloading .*\/SHA256SUMS/);
    fs.unlinkSync(urls);
  }
  installed.check(offline || mode === "first-run");
  if (offline) {
    const release = "https://github.com/solanabr/safe-ai-skill/releases/download/v" + version + "/";
    assert.deepEqual(fs.readFileSync(urls, "utf8").trim().split(/\r?\n/).sort(),
      [release + asset, release + "SHA256SUMS"].sort());
    install("bad").fails({ SAS_FAKE_RELEASE_BAD_SUM: "1" }, /checksum mismatch/);
    console.log("Offline retry, release URLs and bad checksum rejection OK");
    await throughProxy();
  }
}

main().finally(() => fs.rmSync(temp, { recursive: true, force: true, maxRetries: 3 }));

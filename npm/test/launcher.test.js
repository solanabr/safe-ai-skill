"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

test("the launcher preserves exit codes and reports missing or killed engines", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sas-launcher-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const file of ["package.json", "bin/cli.js", "scripts/postinstall.js"]) {
    const dest = path.join(dir, file);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(__dirname, "..", file), dest);
  }
  const cli = path.join(dir, "bin/cli.js");
  const binary = require(path.join(dir, "scripts/postinstall.js")).binaryPath();
  function run(...args) {
    // A missing engine triggers the first-run fetch. Fail it offline.
    const result = spawnSync(process.execPath, ["--require", require.resolve("./fake-release.js"), cli, ...args], {
      cwd: dir,
      encoding: "utf8",
      env: {
        ...process.env,
        npm_config_noproxy: "*",
        SAS_FAKE_RELEASE_BIN: cli,
        SAS_FAKE_RELEASE_BAD_SUM: "1",
        SAS_FAKE_RELEASE_LOG: "",
      },
    });
    assert.ifError(result.error);
    return result;
  }

  const missing = run();
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /checksum mismatch/);

  if (process.platform === "win32") {
    fs.copyFileSync(process.execPath, binary);
  } else {
    fs.symlinkSync(process.execPath, binary);
  }
  for (const status of [0, 3]) {
    assert.equal(run("-e", `process.exit(${status})`).status, status);
  }
  if (process.platform === "win32") return;

  fs.unlinkSync(binary);
  fs.writeFileSync(binary, '#!/bin/sh\nulimit -c 0\nkill -"$1" "$$"\n', { mode: 0o755 });
  const killed = run("KILL");
  const crashed = run("SEGV");
  assert.deepEqual([killed.status, crashed.status], [137, 139]);
  assert.match(killed.stderr, /safe-ai-skill: the engine was stopped by SIGKILL/);
  assert.match(crashed.stderr, /safe-ai-skill: the engine was stopped by SIGSEGV/);
});

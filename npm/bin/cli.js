#!/usr/bin/env node
// cli.js — safe-ai-skill / safe-ai-skill launcher
//
// Thin exec wrapper. Resolves the platform binary installed by postinstall.js
// and execs it, forwarding all arguments and stdio. When npm did not run the
// install script (npm 12 blocks install scripts that were not approved, and
// --ignore-scripts skips them), the first run fetches the binary with
// postinstall.js's own code: the same release URLs and the same SHA256SUMS check.
//
// All business logic lives in the safe-ai-skill Rust binary.

"use strict";

const fs = require("fs");
const { spawnSync } = require("child_process");
const { constants } = require("os");
const install = require("../scripts/postinstall.js");

/** The commands that let npm run the install script, printed when the first-run fetch fails. */
function scriptHint() {
  const pkg = install.PKG_NAME;
  return (
    `To let npm install the binary instead (npm 11.16 or later):\n` +
    `  npm install -g --allow-scripts=${pkg} ${pkg}\n` +
    `or, in a project: npm install-scripts approve ${pkg} && npm rebuild ${pkg}\n` +
    `Or:  cargo install safe-ai-skill --version ${install.PKG_VERSION} --locked\n`
  );
}

async function main() {
  let binaryPath = install.binaryPath();
  if (binaryPath && !fs.existsSync(binaryPath)) {
    process.stderr.write(
      `safe-ai-skill: the platform binary is not installed yet (npm did not run this ` +
      `package's install script); fetching it now.\n`
    );
    try {
      binaryPath = await install.ensureBinary((msg) => process.stderr.write(`${msg}\n`));
    } catch (err) {
      process.stderr.write(`${install.describeError(err)}\n${scriptHint()}`);
      process.exit(2);
    }
  }

  if (!binaryPath || !fs.existsSync(binaryPath)) {
    process.stderr.write(
      `safe-ai-skill: no binary found for platform ${process.platform}/${process.arch}.\n` +
      `Install cargo and run: cargo install safe-ai-skill --version ${install.PKG_VERSION} --locked\n`
    );
    process.exit(2);
  }

  const result = spawnSync(binaryPath, process.argv.slice(2), {
    stdio: "inherit",
    windowsHide: true,
  });

  if (result.error) {
    process.stderr.write(`safe-ai-skill: failed to exec binary: ${result.error.message}\n`);
    process.exit(2);
  }

  if (result.signal) {
    process.stderr.write(`safe-ai-skill: the engine was stopped by ${result.signal}\n`);
    const number = constants.signals[result.signal];
    process.exit(number ? 128 + number : 1);
  }

  process.exit(result.status ?? 1);
}

main();

// fake-release.js — a `node --require` preload for scripts/ci-npm-smoke.sh (not published: the
// package's `files` leave it out). It answers the launcher's downloads from the GitHub Release
// without the network: every `safe-ai-skill-<platform>` asset is the binary SAS_FAKE_RELEASE_BIN
// names, and SHA256SUMS lists its hash (a wrong one when SAS_FAKE_RELEASE_BAD_SUM is set). Each
// requested URL is appended to SAS_FAKE_RELEASE_LOG when set. SAS_FAKE_RELEASE_FAIL_SUM
// simulates an unavailable checksum file so a retry can use the same installation.

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const { EventEmitter } = require("events");
const { PassThrough } = require("stream");

const RELEASES = "https://github.com/solanabr/safe-ai-skill/releases/download/";
const PLATFORMS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "windows-x64.exe"];

const binary = fs.readFileSync(process.env.SAS_FAKE_RELEASE_BIN);
const hash = process.env.SAS_FAKE_RELEASE_BAD_SUM
  ? "0".repeat(64)
  : crypto.createHash("sha256").update(binary).digest("hex");
const sums = PLATFORMS.map((p) => `${hash}  safe-ai-skill-${p}\n`).join("");

https.get = (url, _options, onResponse) => {
  url = String(url);
  if (process.env.SAS_FAKE_RELEASE_LOG) {
    fs.appendFileSync(process.env.SAS_FAKE_RELEASE_LOG, `${url}\n`);
  }
  const name = url.startsWith(RELEASES) ? url.slice(url.lastIndexOf("/") + 1) : "";
  const body = name === "SHA256SUMS" ? sums : name.startsWith("safe-ai-skill-") ? binary : null;
  const request = new EventEmitter();
  request.destroy = () => {};
  process.nextTick(() => {
    const response = new PassThrough();
    const unavailable = name === "SHA256SUMS" && process.env.SAS_FAKE_RELEASE_FAIL_SUM;
    response.statusCode = unavailable ? 503 : body === null ? 404 : 200;
    response.headers = {};
    onResponse(response);
    response.end(unavailable ? "" : body ?? "");
  });
  return request;
};

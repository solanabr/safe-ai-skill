// proxy.test.js — `node --test npm/test/proxy.test.js` (run by scripts/ci-npm-smoke.sh; not
// published): which proxy postinstall.js picks for an https URL, from which variable.

"use strict";

const assert = require("assert");
const test = require("node:test");
const { proxyFor } = require("../scripts/postinstall.js");

const RELEASE = new URL("https://github.com/solanabr/safe-ai-skill/releases/download/v1/SHA256SUMS");
const ASSETS = new URL("https://release-assets.githubusercontent.com/x");

/** "variable host:port" for the proxy picked for `url` under `env`, or null. */
function picked(env, url = RELEASE) {
  const proxy = proxyFor(url, env);
  return proxy && `${proxy.name} ${proxy.url.protocol}//${proxy.url.host}`;
}

test("no proxy variable: direct", () => {
  assert.strictEqual(picked({}), null);
  assert.strictEqual(picked({ HTTPS_PROXY: "  " }), null);
});

test("HTTP_PROXY is for http URLs only", () => {
  assert.strictEqual(picked({ HTTP_PROXY: "http://p:1", http_proxy: "http://p:2" }), null);
});

test("npm's settings, then https_proxy, then HTTPS_PROXY", () => {
  const env = {
    npm_config_https_proxy: "http://npm-https:1",
    npm_config_proxy: "http://npm-proxy:2",
    https_proxy: "http://lower:3",
    HTTPS_PROXY: "http://upper:4",
  };
  assert.strictEqual(picked(env), "npm_config_https_proxy http://npm-https:1");
  delete env.npm_config_https_proxy;
  assert.strictEqual(picked(env), "npm_config_proxy http://npm-proxy:2");
  delete env.npm_config_proxy;
  assert.strictEqual(picked(env), "https_proxy http://lower:3");
  delete env.https_proxy;
  assert.strictEqual(picked(env), "HTTPS_PROXY http://upper:4");
});

test("a bare host:port is an http proxy; credentials stay in the URL", () => {
  assert.strictEqual(picked({ HTTPS_PROXY: "proxy.corp:3128" }), "HTTPS_PROXY http://proxy.corp:3128");
  const proxy = proxyFor(RELEASE, { HTTPS_PROXY: "https://u%40x:p%3Ass@proxy.corp:8443" });
  assert.strictEqual(proxy.url.protocol, "https:");
  assert.strictEqual(proxy.url.username, "u%40x");
  assert.strictEqual(proxy.url.password, "p%3Ass");
});

test("NO_PROXY: a host and its subdomains, '.' and '*.' prefixes, ports, '*'", () => {
  const via = (noProxy, url) => picked({ HTTPS_PROXY: "http://p:1", NO_PROXY: noProxy }, url);
  assert.strictEqual(via("github.com", RELEASE), null);
  assert.strictEqual(via("GitHub.com", RELEASE), null);
  assert.strictEqual(via(".github.com", RELEASE), null);
  assert.strictEqual(via("*.github.com", RELEASE), null);
  assert.strictEqual(via("githubusercontent.com", ASSETS), null);
  assert.strictEqual(via("github.com:443", RELEASE), null);
  assert.strictEqual(via("*", ASSETS), null);
  assert.strictEqual(via("localhost, github.com", RELEASE), null);
  assert.strictEqual(via("github.com:8443", RELEASE), "HTTPS_PROXY http://p:1");
  assert.strictEqual(via("hub.com", RELEASE), "HTTPS_PROXY http://p:1");
  assert.strictEqual(via("github.com", ASSETS), "HTTPS_PROXY http://p:1");
  // Claude Code's sandbox: loopback names and private ranges only.
  const sandbox = "localhost,127.0.0.1,::1,169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
  assert.strictEqual(via(sandbox, RELEASE), "HTTPS_PROXY http://p:1");
  assert.strictEqual(via(sandbox, ASSETS), "HTTPS_PROXY http://p:1");
});

test("npm's noproxy, then no_proxy, then NO_PROXY", () => {
  const env = { HTTPS_PROXY: "http://p:1", npm_config_noproxy: "example.org", NO_PROXY: "github.com" };
  assert.strictEqual(picked(env), "HTTPS_PROXY http://p:1");
  delete env.npm_config_noproxy;
  assert.strictEqual(picked(env), null);
  env.no_proxy = "example.org";
  assert.strictEqual(picked(env), "HTTPS_PROXY http://p:1");
});

test("npm's false turns its proxy setting off", () => {
  assert.strictEqual(picked({ npm_config_proxy: "false", HTTPS_PROXY: "http://p:1" }), "HTTPS_PROXY http://p:1");
});

test("an unusable proxy fails, naming the variable and never its value", () => {
  const values = [
    "socks5://alice:hunter2@proxy:1080",
    "http://alice:hunter2@[bad",
    "http://alice:hunter2/x@proxy:3128", // a raw "/" in the password
    "http://alice:hunter2@proxy:3128/x?y",
  ];
  for (const value of values) {
    assert.throws(
      () => proxyFor(RELEASE, { https_proxy: value }),
      (err) => err.message.startsWith("https_proxy ") && !/alice|hunter2/.test(err.message),
    );
  }
});

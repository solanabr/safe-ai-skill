// fake-proxy.js <log> <refuse|tunnel> <user:password> — a CONNECT-only HTTP proxy on 127.0.0.1 for
// scripts/ci-npm-smoke.sh and the npm install e2e (not published: the package's `files` leave it
// out). It prints its port, then appends "<host:port> <auth-ok|auth-wrong|no-auth>" to <log> for
// each CONNECT, recording whether it carried those Basic credentials and never the credentials
// themselves. refuse answers every CONNECT with 403; tunnel answers 407 without the credentials,
// and otherwise connects to the target and relays bytes both ways.

"use strict";

const fs = require("fs");
const http = require("http");
const net = require("net");

const [log, mode, credentials] = process.argv.slice(2);
const expected = `Basic ${Buffer.from(credentials).toString("base64")}`;

const server = http.createServer((_req, res) => res.writeHead(405).end());
server.on("connect", (req, client, head) => {
  const auth = req.headers["proxy-authorization"];
  const verdict = auth === expected ? "auth-ok" : auth ? "auth-wrong" : "no-auth";
  fs.appendFileSync(log, `${req.url} ${verdict}\n`);
  client.on("error", () => {});
  if (mode !== "tunnel") {
    client.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    return;
  }
  if (verdict !== "auth-ok") {
    client.end("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n");
    return;
  }
  const { hostname, port } = new URL(`http://${req.url}`);
  const upstream = net.connect(Number(port) || 443, hostname.replace(/^\[(.*)\]$/, "$1"), () => {
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    upstream.write(head);
    upstream.pipe(client);
    client.pipe(upstream);
  });
  upstream.on("error", () => client.destroy());
  client.on("close", () => upstream.destroy());
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));

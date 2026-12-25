import { createHash, generateKeyPairSync } from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "../../packages/config/src/self-signed-certificate.ts";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const CONTENT = "x".repeat(200_000);

const script = `
window.go = function (done) {
  var out = {}, left = 2, answered = false;
  function end() { if (--left === 0) done("ws " + out.ws + ", fetch " + out.fetch + ", secure " + window.isSecureContext); }
  function ws(value) { if (!answered) { answered = true; out.ws = value; end(); } }
  var socket = new WebSocket(location.origin.replace("http", "ws") + "/ws");
  socket.onopen = function () { socket.send("hi"); };
  socket.onmessage = function (event) { ws(event.data); };
  socket.onerror = function () { ws("refused"); };
  fetch("/data", { cache: "no-store" }).then(function (reply) { return reply.text(); })
    .then(function (text) { out.fetch = text; end(); }, function () { out.fetch = "refused"; end(); });
};
window.report = function (value) { window.bb.report(String(value)); };`;
const html = (body) =>
  `<!doctype html><meta charset="utf-8"><title>probe</title><body><script>${script}\n${body}</script>`;
const pages = {
  "/page": html("go(report);"),
  "/live": html('report("ready");'),
  "/cookies": html(
    'fetch("/cookie-header", { credentials: "same-origin" }).then(function (r) { return r.text(); }).then(report);',
  ),
  "/files": html(
    'var a = document.createElement("a"); a.href = "/file"; a.textContent = "file"; document.body.appendChild(a); setTimeout(function () { a.click(); }, 300);',
  ),
  "/cached": `<!doctype html><title>cache</title><body>cache probe page with text<script src="/asset.js"></script>`,
};

export async function startServers() {
  const counts = {};
  const assets = {};
  const close = [];

  function attach(server, name) {
    counts[name] = 0;
    assets[name] = 0;
    server.on("request", (request, reply) => {
      counts[name] += 1;
      reply.setHeader("connection", "close");
      const page = pages[request.url];
      if (page !== undefined) {
        reply.setHeader("content-type", "text/html");
        reply.setHeader("cache-control", "no-store");
        return reply.end(page);
      }
      if (request.url === "/asset.js") {
        assets[name] += 1;
        reply.setHeader("content-type", "text/javascript");
        reply.setHeader("cache-control", "public, max-age=31536000, immutable");
        return reply.end(`window.asset = "${CONTENT}";`);
      }
      if (request.url === "/cookie-header") {
        const names = (request.headers.cookie ?? "")
          .split("; ")
          .filter((part) => part !== "")
          .map((part) => part.split("=")[0])
          .sort();
        return reply.end(names.join(" ") || "none");
      }
      if (request.url === "/file") {
        reply.setHeader("content-type", "application/zip");
        reply.setHeader(
          "content-disposition",
          'attachment; filename="probe.zip"',
        );
        return reply.end(CONTENT);
      }
      if (request.url === "/data") return reply.end(name);
      reply.statusCode = 404;
      return reply.end();
    });
    server.on("upgrade", (request, socket) => {
      counts[name] += 1;
      socket.on("error", () => {});
      const accept = createHash("sha1")
        .update(request.headers["sec-websocket-key"] + WS_GUID)
        .digest("base64");
      socket.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
      socket.once("data", () =>
        socket.write(
          Buffer.concat([Buffer.from([0x81, name.length]), Buffer.from(name)]),
        ),
      );
    });
    server.on("tlsClientError", () => {});
    server.on("clientError", (_error, socket) => socket.destroy());
    close.push(() => {
      server.closeAllConnections();
      server.close();
    });
    return server;
  }

  const listen = (server) =>
    new Promise((done, fail) => {
      server.once("error", fail);
      server.listen(0, "127.0.0.1", () => done(server.address().port));
    });

  const ports = {};
  const keys = {};
  for (const name of ["real", "second", "evil"]) {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    const server = https.createServer({
      cert: createSelfSignedCertificate({
        commonName: "bb server",
        privateKey,
      }),
      key: privateKey.export({ format: "pem", type: "pkcs8" }),
    });
    ports[name] = await listen(attach(server, name));
    keys[name] = serverKeyPin(privateKey);
  }
  ports.plain = await listen(attach(http.createServer(), "plain"));

  const relays = {};
  for (const [name, first] of [
    ["swap", "real"],
    ["shared", "second"],
  ]) {
    const relay = { sockets: new Set(), target: first };
    relays[name] = relay;
    const server = net.createServer((client) => {
      const upstream = net.connect(ports[relay.target], "127.0.0.1");
      for (const [from, to] of [
        [client, upstream],
        [upstream, client],
      ]) {
        relay.sockets.add(from);
        from.on("error", () => {});
        from.on("close", () => {
          relay.sockets.delete(from);
          to.destroy();
        });
        from.pipe(to);
      }
    });
    ports[name] = await listen(server);
    close.push(() => {
      for (const socket of relay.sockets) socket.destroy();
      server.close();
    });
  }

  return {
    assets,
    keys,
    ports,
    swap(name, to) {
      const relay = relays[name];
      relay.target = to;
      for (const socket of relay.sockets) socket.destroy();
      relay.sockets.clear();
    },
    takeRequests(name) {
      const count = counts[name];
      counts[name] = 0;
      return count;
    },
    stop() {
      for (const stop of close) stop();
    },
  };
}

export async function startControl({ host, onResult, servers }) {
  let finish;
  let finished = new Promise((done) => (finish = done));
  const server = http.createServer((request, reply) => {
    const url = new URL(request.url, "http://control");
    const query = (name) => url.searchParams.get(name);
    reply.setHeader("connection", "close");
    if (url.pathname === "/config") {
      const lines = [`host=${host}`];
      for (const [name, port] of Object.entries(servers.ports))
        lines.push(`${name}=${port}`);
      for (const [name, key] of Object.entries(servers.keys))
        lines.push(`${name}.key=${key}`);
      return reply.end(lines.join("\n"));
    }
    if (url.pathname === "/swap") servers.swap(query("relay"), query("to"));
    if (url.pathname === "/requests")
      return reply.end(String(servers.takeRequests(query("server"))));
    if (url.pathname === "/result") onResult(query("name"), query("value"));
    if (url.pathname === "/done") finish();
    return reply.end("ok");
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return {
    port: server.address().port,
    nextDone() {
      const current = finished;
      return current.then(() => {
        finished = new Promise((done) => (finish = done));
      });
    },
    stop() {
      server.closeAllConnections();
      server.close();
    },
  };
}

import { createHash, generateKeyPairSync } from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "../../packages/config/src/self-signed-certificate.ts";

const FILE = Buffer.alloc(300_000, "bb local network check\n");
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
  "base64",
);
export const FILE_SHA256 = createHash("sha256").update(FILE).digest("hex");
export const UPLOAD_BYTES = 300_000;

const page = `<!doctype html><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>check</title>
<body style="font: 20px sans-serif; padding: 60px 20px; background: #fff; color: #000">
<p id="state">PAGE LOADING</p>
<p><a href="/__check/bb-check.bin" download="bb-check.bin">Save the file</a></p>
<p><button id="copy" style="font-size: 20px">Copy the image</button></p>
<script>
var state = document.getElementById("state"), left = 3, problems = [];
function done(problem) {
  if (problem) problems.push(problem);
  left -= 1;
  if (left === 0) state.textContent = problems.length ? "PAGE FAILED: " + problems.join(", ") : "PAGE OK";
}
function send(method, path, body, check) {
  var request = new XMLHttpRequest();
  request.open(method, path);
  request.onload = function () { done(check(request) ? null : method + " " + path + " " + request.status); };
  request.onerror = function () { done(method + " " + path + " refused"); };
  request.send(body);
}
send("GET", "/api/v1/projects", null, function (r) { return r.status === 200; });
send("POST", "/__check/upload", new Array(${UPLOAD_BYTES} + 1).join("u"), function (r) { return r.responseText === "${UPLOAD_BYTES}"; });
var socket = new WebSocket(location.origin.replace("http", "ws") + "/ws"), opened = false;
socket.onopen = function () { opened = true; done(null); socket.close(); };
socket.onerror = function () { if (!opened) done("websocket refused"); };
document.getElementById("copy").onclick = function () {
  var native = window.bb && window.bb.native, image = location.origin + "/__check/image.png";
  if (native && native.copyTextAndImage) {
    native.copyTextAndImage("", image).then(
      function () { state.textContent = "IMAGE COPIED"; },
      function (error) { state.textContent = "COPY FAILED: " + error.message; }
    );
    return;
  }
  window.bb = { native: { __receive: function (message) {
    state.textContent = message.response.ok ? "IMAGE COPIED" : "COPY FAILED: " + message.response.error;
  } } };
  window.ReactNativeWebView.postMessage(JSON.stringify({
    type: "request", id: "check",
    request: { kind: "clipboard", payload: { text: "", imageUrl: image } }
  }));
};
</script>`;

function otherIdentity() {
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  return {
    cert: createSelfSignedCertificate({ commonName: "bb server", privateKey }),
    key: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    pin: serverKeyPin(privateKey),
  };
}

export async function startGate({ host, identity, port, stub, target }) {
  const other = otherIdentity();
  const sockets = new Set();
  const gate = { log: [], mode: "real", stub };
  const upstream = {
    http: { agent: new http.Agent({ keepAlive: true }), module: http },
    https: {
      agent: new https.Agent({ keepAlive: true, rejectUnauthorized: false }),
      module: https,
    },
  };

  const note = (request, server) => {
    const entry = {
      body: "",
      cookie: /bb_session/u.test(request.headers.cookie ?? ""),
      method: request.method,
      secure: request.socket.encrypted === true,
      server,
      url: request.url,
    };
    gate.log.push(entry);
    return entry;
  };

  const forward = (request) => {
    const { agent, module } =
      upstream[request.socket.encrypted ? "https" : "http"];
    return module.request({
      agent,
      headers: request.headers,
      host: target.host,
      method: request.method,
      path: request.url,
      port: target.port,
      rejectUnauthorized: false,
    });
  };

  const answer = (request, reply) => {
    const entry = note(request, "real");
    if (gate.stub && request.method === "GET" && request.url === "/") {
      reply.setHeader("content-type", "text/html");
      reply.setHeader("cache-control", "no-store");
      return reply.end(page);
    }
    if (request.url === "/__check/upload") {
      let bytes = 0;
      request.on("data", (chunk) => (bytes += chunk.length));
      return request.on("end", () => reply.end(String(bytes)));
    }
    if (request.url.startsWith("/__check/")) {
      if (!entry.cookie) return reply.writeHead(401).end();
      const image = request.url.endsWith(".png");
      const body = image ? PNG : FILE;
      reply.writeHead(200, {
        "content-length": body.length,
        "content-type": image ? "image/png" : "application/octet-stream",
        ...(image
          ? {}
          : { "content-disposition": 'attachment; filename="bb-check.bin"' }),
      });
      return reply.end(body);
    }
    const next = forward(request);
    next.on("response", (from) => {
      reply.writeHead(from.statusCode, from.rawHeaders);
      from.pipe(reply);
    });
    next.on("error", () => reply.destroy());
    request.pipe(next);
  };

  const upgrade = (request, socket, head) => {
    note(request, "real");
    const next = forward(request);
    next.on("upgrade", (from, up, first) => {
      const headers = [];
      for (let i = 0; i < from.rawHeaders.length; i += 2) {
        headers.push(`${from.rawHeaders[i]}: ${from.rawHeaders[i + 1]}`);
      }
      socket.write(
        `HTTP/1.1 101 Switching Protocols\r\n${headers.join("\r\n")}\r\n\r\n`,
      );
      if (first.length > 0) socket.write(first);
      if (head.length > 0) up.write(head);
      up.on("error", () => socket.destroy());
      socket.on("error", () => up.destroy());
      socket.on("close", () => up.destroy());
      up.pipe(socket).pipe(up);
    });
    next.on("response", (from) => {
      socket.end(`HTTP/1.1 ${from.statusCode} Refused\r\n\r\n`);
    });
    next.on("error", () => socket.destroy());
    next.end();
  };

  const play = (request, reply) => {
    const entry = note(request, "other");
    request.on("data", (chunk) => (entry.body += chunk.toString("latin1")));
    request.on("end", () => {
      reply.setHeader("content-type", "application/json");
      reply.end("{}");
    });
  };

  const plain = http.createServer(answer).on("upgrade", upgrade);
  const real = https.createServer(identity, answer).on("upgrade", upgrade);
  const wrong = https
    .createServer({ cert: other.cert, key: other.key }, play)
    .on("upgrade", (request, socket) => {
      note(request, "other");
      socket.destroy();
    });
  for (const server of [real, wrong]) server.on("tlsClientError", () => {});

  const listener = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => socket.destroy());
    const route = () => {
      const first = socket.read(1);
      if (first === null) return socket.once("readable", route);
      socket.unshift(first);
      const encrypted = first[0] === 0x16;
      if (encrypted && gate.mode === "no-tls") return socket.resetAndDestroy();
      if (encrypted && gate.mode === "old") {
        return socket.end(
          "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
        );
      }
      const encryptedServer = gate.mode === "other" ? wrong : real;
      (encrypted ? encryptedServer : plain).emit("connection", socket);
    };
    socket.once("readable", route);
  });
  await new Promise((done, fail) => {
    listener.once("error", fail);
    listener.listen(port, host, done);
  });

  const hangUp = () => {
    for (const socket of sockets) socket.destroy();
  };

  return {
    otherKey: other.pin,
    origin: `https://${host}:${port}`,
    get log() {
      return gate.log;
    },
    clear() {
      gate.log = [];
    },
    hangUp,
    set({ mode, stub: next }) {
      if (next !== undefined) gate.stub = next;
      if (mode !== undefined && mode !== gate.mode) {
        gate.mode = mode;
        hangUp();
      }
    },
    stop() {
      hangUp();
      listener.close();
    },
  };
}

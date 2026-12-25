import { generateKeyPairSync } from "node:crypto";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "@bb/config/self-signed-certificate";
import type { ServerWithKey } from "@bb/config/server-key-pin";
import { Agent, getGlobalDispatcher, setGlobalDispatcher } from "undici";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket, WebSocketServer, type RawData } from "ws";
import {
  startMachineAuthProxy,
  type MachineAuthProxy,
} from "./machine-auth-proxy.js";
import {
  createServerFetch,
  findServerKeyMismatch,
  serverAgent,
  UnencryptedServerError,
} from "./server-fetch.js";

const servers: (http.Server | https.Server)[] = [];
const proxies: MachineAuthProxy[] = [];

afterEach(async () => {
  await Promise.all(proxies.splice(0).map((proxy) => proxy.close()));
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        }),
    ),
  );
});

function newIdentity() {
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  return { privateKey, serverKey: serverKeyPin(privateKey) };
}

async function listen(
  server: http.Server | https.Server,
  port = 0,
): Promise<number> {
  servers.push(server);
  await new Promise<void>((resolve) =>
    server.listen(port, "127.0.0.1", resolve),
  );
  return (server.address() as AddressInfo).port;
}

async function startBb(
  options: { identity?: ReturnType<typeof newIdentity>; port?: number } = {},
) {
  const { privateKey, serverKey } = options.identity ?? newIdentity();
  const requests: (string | undefined)[] = [];
  const redirect = { to: null as string | null };
  const server = https.createServer(
    {
      cert: createSelfSignedCertificate({
        commonName: "bb server",
        privateKey,
      }),
      key: privateKey.export({ format: "pem", type: "pkcs8" }),
    },
    (request, response) => {
      requests.push(request.headers.authorization);
      if (redirect.to !== null) {
        response.writeHead(307, { location: redirect.to }).end();
        return;
      }
      request.pipe(response);
    },
  );
  const sockets = new WebSocketServer({ noServer: true });
  server.on("upgrade", (request, socket, head) =>
    sockets.handleUpgrade(request, socket, head, (websocket) =>
      sockets.emit("connection", websocket, request),
    ),
  );
  sockets.on("connection", (socket, request) => {
    requests.push(request.headers.authorization);
    socket.on("message", (message: RawData) => socket.send(String(message)));
  });
  const port = await listen(server, options.port);
  return {
    async close() {
      servers.splice(servers.indexOf(server), 1);
      for (const socket of sockets.clients) socket.terminate();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    },
    origin: `https://127.0.0.1:${String(port)}`,
    port,
    redirect,
    requests,
    serverKey,
  };
}

function known(url: string, serverKey: string): () => ServerWithKey[] {
  return () => [{ serverKey, serverUrl: url }];
}

const SECRET = { authorization: "Bearer machine" };

describe("requests to a server with a known key", () => {
  it("reach it over TLS and refuse any other key before sending anything", async () => {
    const bb = await startBb();
    const response = await createServerFetch(known(bb.origin, bb.serverKey))(
      `${bb.origin}/echo`,
      { method: "POST", body: "hello", headers: SECRET },
    );
    expect(await response.text()).toBe("hello");

    bb.requests.length = 0;
    const refused = await createServerFetch(
      known(bb.origin, newIdentity().serverKey),
    )(`${bb.origin}/echo`, { headers: SECRET }).catch(
      (error: unknown) => error,
    );
    expect(findServerKeyMismatch(refused)?.presentedKey).toBe(bb.serverKey);
    expect(bb.requests).toEqual([]);
  });

  it("notice a server that is replaced while the daemon runs", async () => {
    const bb = await startBb();
    const fetchFn = createServerFetch(known(bb.origin, bb.serverKey));
    expect((await fetchFn(bb.origin, {})).status).toBe(200);
    await bb.close();
    const impostor = await startBb({ port: bb.port });
    const refused = await fetchFn(bb.origin, { headers: SECRET }).catch(
      (error: unknown) => error,
    );
    expect(findServerKeyMismatch(refused)?.presentedKey).toBe(
      impostor.serverKey,
    );
    expect(impostor.requests).toEqual([]);
  });

  it("never use HTTP at its address, also not after a redirect", async () => {
    const plainRequests: unknown[] = [];
    const plain = http.createServer((request, response) => {
      plainRequests.push(request.headers.authorization);
      response.end("plain");
    });
    const plainUrl = `http://127.0.0.1:${String(await listen(plain))}`;
    const bb = await startBb();
    const servers = [
      { serverKey: bb.serverKey, serverUrl: bb.origin },
      { serverKey: bb.serverKey, serverUrl: plainUrl.replace("http", "https") },
    ];
    const fetchFn = createServerFetch(() => servers);
    await expect(fetchFn(plainUrl, { headers: SECRET })).rejects.toThrow(
      UnencryptedServerError,
    );
    const other = http.createServer((_request, response) => {
      response.writeHead(307, { location: plainUrl }).end();
    });
    const otherUrl = `http://127.0.0.1:${String(await listen(other))}`;
    await expect(fetchFn(otherUrl, { headers: SECRET })).rejects.toThrow();
    bb.redirect.to = plainUrl;
    await expect(fetchFn(bb.origin, { headers: SECRET })).rejects.toThrow();
    expect(bb.requests).toHaveLength(1);
    expect(plainRequests).toEqual([]);
  });

  it("don't leave HTTPS for HTTP after a redirect when no key is known yet", async () => {
    const plainRequests: unknown[] = [];
    const plain = http.createServer((request, response) => {
      plainRequests.push(request.headers.authorization);
      response.end("plain");
    });
    const plainUrl = `http://127.0.0.1:${String(await listen(plain))}`;
    const bb = await startBb();
    const trusting = new Agent({ connect: { rejectUnauthorized: false } });
    const previous = getGlobalDispatcher();
    setGlobalDispatcher(trusting);
    try {
      const fetchFn = createServerFetch(() => []);
      expect((await fetchFn(bb.origin, {})).status).toBe(200);
      bb.redirect.to = plainUrl;
      await expect(fetchFn(bb.origin, { headers: SECRET })).rejects.toThrow();
    } finally {
      setGlobalDispatcher(previous);
      await trusting.destroy();
    }
    expect(plainRequests).toEqual([]);
  });

  it("open WebSockets only to the known key", async () => {
    const bb = await startBb();
    const open = (serverKey: string) =>
      new Promise<string>((resolve) => {
        const url = bb.origin.replace("https:", "wss:");
        const socket = new WebSocket(url, {
          agent: serverAgent(url, known(bb.origin, serverKey)),
          headers: SECRET,
        });
        socket.once("open", () => {
          socket.terminate();
          resolve("open");
        });
        socket.once("error", (error) => resolve(error.message));
      });
    expect(await open(bb.serverKey)).toBe("open");
    bb.requests.length = 0;
    expect(await open(newIdentity().serverKey)).toContain(
      "is not the bb this device paired with",
    );
    expect(bb.requests).toEqual([]);
  });
});

describe("the machine proxy in front of a server with a known key", () => {
  async function proxyTo(url: string, serverKey: string) {
    const proxy = await startMachineAuthProxy({
      knownServers: known(url, serverKey),
      target: () => ({ url, headers: SECRET }),
    });
    proxies.push(proxy);
    return proxy.serverUrl;
  }

  it("passes requests and WebSockets on over TLS", async () => {
    const bb = await startBb();
    const proxyUrl = await proxyTo(bb.origin, bb.serverKey);
    const response = await fetch(`${proxyUrl}/api`, {
      method: "POST",
      body: "x".repeat(200_000),
    });
    expect((await response.text()).length).toBe(200_000);
    const echoed = await new Promise<string>((resolve, reject) => {
      const socket = new WebSocket(proxyUrl.replace("http:", "ws:"));
      socket.once("open", () => socket.send("ping"));
      socket.once("message", (message: RawData) => {
        resolve(String(message));
        socket.terminate();
      });
      socket.once("error", reject);
    });
    expect(echoed).toBe("ping");
    expect(bb.requests).toEqual([SECRET.authorization, SECRET.authorization]);
  });

  it("answers with the reason when the key differs", async () => {
    const bb = await startBb();
    const proxyUrl = await proxyTo(bb.origin, newIdentity().serverKey);
    const response = await fetch(`${proxyUrl}/api`, {
      method: "POST",
      body: "secret",
    });
    expect(response.status).toBe(502);
    expect(await response.json()).toMatchObject({
      code: "server_key_mismatch",
    });
    expect(bb.requests).toEqual([]);
  });
});

import { createServer, request, type Server } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect, type AddressInfo, type Socket } from "node:net";
import {
  connectToServerKey,
  createPinnedHttpsAgent,
} from "@bb/config/pinned-tls";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { detectLocalNetworkAddresses } from "../../../src/services/server-routes/local-network.js";
import type { ServerIdentity } from "../../../src/services/server-routes/server-key.js";
import {
  acceptTlsOnHttpServer,
  type AcceptTlsOptions,
  type TlsListener,
} from "../../../src/services/server-routes/tls-listener.js";
import { createTestServerIdentity } from "../../helpers/server-identity.js";

const lanAddress = detectLocalNetworkAddresses()[0];
let identity: ServerIdentity;
let server: Server;
let listener: TlsListener;
let port: number;

beforeAll(async () => {
  identity = await createTestServerIdentity();
});

afterEach(async () => {
  if (!server.listening) return;
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
    listener.close();
    server.closeAllConnections();
  });
});

async function start(
  options: Partial<AcceptTlsOptions> = {},
  host = "127.0.0.1",
): Promise<void> {
  server = createServer(
    { connectionsCheckingInterval: 20, headersTimeout: 300 },
    (incoming, response) => {
      response.end("encrypted" in incoming.socket ? "tls" : "plain");
    },
  );
  server.on("upgrade", (_request, socket) => {
    socket.on("error", () => {});
    socket.on("end", () => socket.end());
    socket.resume();
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n",
    );
  });
  listener = acceptTlsOnHttpServer({
    server,
    identity,
    isPlainHttpAllowed: () => true,
    ...options,
  });
  await new Promise<void>((resolve) => server.listen(0, host, resolve));
  port = (server.address() as AddressInfo).port;
}

function get(scheme: "http" | "https", host = "127.0.0.1"): Promise<string> {
  return new Promise((resolve, reject) => {
    const send = scheme === "http" ? request : httpsRequest;
    send(
      {
        host,
        port,
        ...(scheme === "https"
          ? { agent: createPinnedHttpsAgent(identity.serverKey) }
          : {}),
      },
      (response) => {
        let body = "";
        response.on("data", (chunk: Buffer) => (body += chunk.toString()));
        response.on("end", () =>
          resolve(`${String(response.statusCode)} ${body}`),
        );
      },
    )
      .on("error", reject)
      .end();
  });
}

function closed(socket: Socket): Promise<void> {
  socket.on("error", () => {});
  socket.resume();
  return new Promise((resolve) => {
    if (socket.destroyed) resolve();
    else socket.once("close", () => resolve());
  });
}

async function upgrade(socket: Socket): Promise<void> {
  const answered = new Promise<Buffer>((resolve) =>
    socket.once("data", resolve),
  );
  socket.write(
    "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n",
  );
  expect((await answered).toString()).toContain("101");
}

describe("TLS on the HTTP port", () => {
  it("serves HTTP, HTTPS and upgrades on one port", async () => {
    await start();
    expect(await get("http")).toBe("200 plain");
    expect(await get("https")).toBe("200 tls");
    const plain = connect(port, "127.0.0.1");
    await upgrade(plain);
    plain.destroy();
    const encrypted = await connectToServerKey(
      { hostname: "127.0.0.1", port },
      identity.serverKey,
    );
    await upgrade(encrypted);
    encrypted.destroy();
  });

  it("reads a request that arrives in small pieces", async () => {
    await start();
    const socket = connect(port, "127.0.0.1");
    const answered = new Promise<Buffer>((resolve) =>
      socket.once("data", resolve),
    );
    for (const piece of ["G", "ET / HT", "TP/1.1\r\nHost: x\r\n\r\n"]) {
      socket.write(piece);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect((await answered).toString()).toContain("200 OK");
    socket.destroy();
  });

  it("drops connections that never say anything", async () => {
    await start({ firstByteTimeoutMs: 50 });
    await closed(connect(port, "127.0.0.1"));
    expect(await get("https")).toBe("200 tls");
  });

  it("drops a handshake and a request that stall", async () => {
    await start({ handshakeTimeoutMs: 50 });
    const handshake = connect(port, "127.0.0.1");
    handshake.write(Buffer.from([0x16]));
    await closed(handshake);
    const slow = await connectToServerKey(
      { hostname: "127.0.0.1", port },
      identity.serverKey,
    );
    slow.write("GET / HTTP/1.1\r\n");
    await closed(slow);
  });

  it("drops the oldest silent connection when too many pile up", async () => {
    await start({ maxPendingConnections: 2 });
    const open = async () => {
      const socket = connect(port, "127.0.0.1");
      const accepted = new Promise((resolve) =>
        server.once("connection", resolve),
      );
      await accepted;
      return socket;
    };
    const first = await open();
    const second = await open();
    const third = await open();
    await closed(first);
    expect(second.destroyed).toBe(false);
    expect(third.destroyed).toBe(false);
    expect(await get("http")).toBe("200 plain");
  });

  it("holds a flood of unfinished handshakes to the limit without dropping established connections", async () => {
    await start({ maxPendingConnections: 8 });
    const established = await connectToServerKey(
      { hostname: "127.0.0.1", port },
      identity.serverKey,
    );
    await upgrade(established);
    const plain = connect(port, "127.0.0.1");
    await upgrade(plain);
    const flood = Array.from({ length: 100 }, () => {
      const socket = connect(port, "127.0.0.1");
      socket.on("error", () => {});
      socket.resume();
      socket.write(Buffer.from([0x16]));
      return socket;
    });
    await vi.waitFor(() =>
      expect(flood.filter((socket) => !socket.closed)).toHaveLength(8),
    );
    expect(await get("https")).toBe("200 tls");
    expect(await get("http")).toBe("200 plain");
    expect(flood.some((socket) => !socket.closed)).toBe(true);
    expect(established.destroyed).toBe(false);
    expect(plain.destroyed).toBe(false);
    for (const socket of [...flood, established, plain]) socket.destroy();
  });

  it("does not count finished handshakes as pending", async () => {
    await start({ maxPendingConnections: 2 });
    const sockets = [];
    for (let count = 0; count < 5; count += 1) {
      const socket = await connectToServerKey(
        { hostname: "127.0.0.1", port },
        identity.serverKey,
      );
      await upgrade(socket);
      sockets.push(socket);
    }
    expect(sockets.every((socket) => !socket.destroyed)).toBe(true);
    for (const socket of sockets) socket.destroy();
  });

  it("lets the server close while silent, stalled and encrypted connections are open", async () => {
    await start();
    const silent = connect(port, "127.0.0.1");
    const stalled = connect(port, "127.0.0.1");
    stalled.write(Buffer.from([0x16]));
    const websocket = await connectToServerKey(
      { hostname: "127.0.0.1", port },
      identity.serverKey,
    );
    await upgrade(websocket);
    await get("http");
    const serverClosed = new Promise<void>((resolve) =>
      server.close(() => resolve()),
    );
    listener.close();
    await Promise.all([
      serverClosed,
      closed(silent),
      closed(stalled),
      closed(websocket),
    ]);
  });

  it("answers nothing once closed", async () => {
    await start();
    listener.close();
    await expect(get("http")).rejects.toThrow();
    await expect(get("https")).rejects.toThrow();
  });

  it("keeps plain HTTP on the server computer when it is off for the network", async () => {
    await start({ isPlainHttpAllowed: () => false });
    expect(await get("http")).toBe("200 plain");
  });

  it.skipIf(lanAddress === undefined)(
    "refuses plain HTTP from the network while it is off, and drops open plain connections",
    async () => {
      const host = lanAddress ?? "";
      const allowed = vi.fn(() => true);
      await start({ isPlainHttpAllowed: allowed }, host);
      const plain = connect(port, host);
      await upgrade(plain);
      const encrypted = await connectToServerKey(
        { hostname: host, port },
        identity.serverKey,
      );
      await upgrade(encrypted);
      allowed.mockReturnValue(false);
      listener.dropPlainConnections();
      await closed(plain);
      expect(encrypted.destroyed).toBe(false);
      expect(await get("http", host)).toMatch(
        /^403 This bb accepts only encrypted connections/u,
      );
      expect(await get("https", host)).toBe("200 tls");
      encrypted.destroy();
    },
  );
});

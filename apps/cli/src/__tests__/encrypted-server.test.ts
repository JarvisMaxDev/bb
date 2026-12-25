import { createHash, generateKeyPairSync } from "node:crypto";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createServer as createHttpsServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { withFileLock } from "@bb/config/file-lock";
import {
  derivePairingCodeKey,
  pairingProofMac,
  randomPairingProofValue,
} from "@bb/config/pairing-proof";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "@bb/config/self-signed-certificate";
import { formatPairingLink } from "@bb/config/server-key-pin";
import { Command } from "commander";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cliFetch, cliWebsocket } from "../client.js";
import { registerAccessCommands } from "../commands/access.js";
import {
  pinnedServersPath,
  pinServerKey,
  readPinnedServerKey,
  unpinServer,
} from "../pinned-servers.js";
import {
  readServerCredential,
  saveServerCredential,
  serverCredentialsPath,
} from "../server-credentials.js";
import { signIn } from "../server-sign-in.js";

const CODE = "ABCDE-FGHJK";
const OTHER_CODE = "AAAAA-AAAAA";

interface FakeServer {
  certificate: string;
  close: () => Promise<void>;
  origin: string;
  port: number;
  requests: { path: string; authorization: string | null; body: string }[];
  serverKey: string;
  sockets: (string | null)[];
}

const running: FakeServer[] = [];
let dataDir = "";

function newKey() {
  return generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
}

async function readBody(request: IncomingMessage): Promise<string> {
  let body = "";
  for await (const chunk of request) body += String(chunk);
  return body;
}

async function startBb(
  args: {
    code?: string;
    port?: number;
    privateKey?: ReturnType<typeof newKey>;
    claimedKey?: string;
    commonName?: string;
    respond?: (path: string, response: ServerResponse) => boolean;
  } = {},
): Promise<FakeServer> {
  const privateKey = args.privateKey ?? newKey();
  const serverKey = serverKeyPin(privateKey);
  const requests: FakeServer["requests"] = [];
  const sockets: FakeServer["sockets"] = [];
  const salt = randomPairingProofValue();
  const codeKey = await derivePairingCodeKey(args.code ?? CODE, salt);
  const answer = (path: string, body: string): unknown => {
    if (path === "/api/v1/access/pairings/proof") {
      const { clientNonce } = JSON.parse(body) as { clientNonce: string };
      const signed = {
        clientNonce,
        salt,
        expiresAt: 1,
        serverKey: args.claimedKey ?? serverKey,
      };
      return {
        version: 1,
        serverKey: signed.serverKey,
        candidates: [
          { salt, expiresAt: 1, mac: pairingProofMac(codeKey, signed) },
        ],
      };
    }
    if (path === "/api/v1/access/pairings/redeem") {
      return {
        kind: "device",
        credential: {
          id: "acc_1",
          kind: "device",
          label: "cli",
          origin: "https://server",
          secureOnly: true,
          createdAt: 1,
          lastUsedAt: 1,
          expiresAt: 1,
          deviceBound: true,
          current: true,
        },
        accessToken: "bbt_secret",
        accessTokenExpiresAt: Date.now() + 3_600_000,
      };
    }
    return { ok: true };
  };
  const certificate = createSelfSignedCertificate({
    commonName: args.commonName ?? "bb server",
    privateKey,
  });
  const server: Server = createHttpsServer(
    {
      cert: certificate,
      key: privateKey.export({ format: "pem", type: "pkcs8" }),
    },
    (request, response) => {
      void readBody(request).then((body) => {
        const path = request.url ?? "";
        requests.push({
          path,
          authorization: request.headers.authorization ?? null,
          body,
        });
        if (args.respond?.(path, response) === true) return;
        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify(answer(path, body)));
      });
    },
  );
  const connections = new Set<Duplex>();
  server.on("connection", (socket) => connections.add(socket));
  server.on("upgrade", (request, socket) => {
    sockets.push(request.headers.authorization ?? null);
    const accept = createHash("sha1")
      .update(
        `${request.headers["sec-websocket-key"] ?? ""}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`,
      )
      .digest("base64");
    socket.on("error", () => {});
    socket.on("end", () => socket.end());
    socket.resume();
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
  });
  await new Promise<void>((resolve) =>
    server.listen(args.port ?? 0, "127.0.0.1", resolve),
  );
  const { port } = server.address() as AddressInfo;
  const fake: FakeServer = {
    certificate,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        for (const socket of connections) socket.destroy();
      }),
    origin: `https://127.0.0.1:${String(port)}`,
    port,
    requests,
    serverKey,
    sockets,
  };
  running.push(fake);
  return fake;
}

function login(args: {
  allowHttp?: boolean;
  code?: string;
  link?: string;
  serverUrl?: string;
}) {
  return signIn({
    allowHttp: args.allowHttp ?? false,
    code: args.code,
    label: "cli",
    link: args.link,
    serverUrl: args.serverUrl ?? "http://unused.example",
  });
}

function linkTo(server: FakeServer, serverKey = server.serverKey): string {
  return formatPairingLink({
    origin: `http://127.0.0.1:${String(server.port)}`,
    code: CODE,
    serverKey,
  });
}

function openSocket(url: string): Promise<string> {
  return new Promise((resolve) => {
    const socket = cliWebsocket(url.replace("https:", "wss:"));
    socket.onopen = () => {
      resolve("open");
      socket.close();
    };
    socket.onerror = (error) => resolve(error?.message ?? "no reason");
  });
}

beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), "bb-cli-encrypted-"));
  vi.stubEnv("BB_DATA_DIR", dataDir);
  vi.stubEnv("BB_SERVER_HEADERS", JSON.stringify({ "x-machine": "private" }));
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  await Promise.all(running.splice(0).map((server) => server.close()));
  rmSync(dataDir, { recursive: true, force: true });
});

describe("signing the CLI in to an encrypted server", () => {
  it("pins the key from a link, then sends signed requests and sockets to it", async () => {
    const server = await startBb();
    const summary = await login({ link: linkTo(server) });
    expect(summary).toMatchObject({
      server: server.origin,
      serverKey: server.serverKey,
    });
    expect(server.requests.map(({ path }) => path)).toEqual([
      "/api/v1/access/pairings/redeem",
    ]);
    if (process.platform !== "win32") {
      expect(statSync(pinnedServersPath()).mode & 0o777).toBe(0o600);
    }
    const response = await cliFetch(`${server.origin}/api/v1/projects`, {
      headersTimeoutMs: 5_000,
    });
    expect(await response.json()).toEqual({ ok: true });
    expect(server.requests.at(-1)?.authorization).toBe("DPoP bbt_secret");
    expect(await openSocket(`${server.origin}/ws`)).toBe("open");
    expect(server.sockets).toEqual(["DPoP bbt_secret"]);
  });

  it("refuses a link's impostor without sending it anything", async () => {
    const server = await startBb();
    const expectedKey = serverKeyPin(newKey());
    await expect(login({ link: linkTo(server, expectedKey) })).rejects.toThrow(
      /is not the bb this device paired with/u,
    );
    expect(server.requests).toEqual([]);
    expect(readPinnedServerKey(server.origin)).toBeNull();
    expect(readServerCredential(server.origin)).toBeNull();
  });

  it("refuses a link with a damaged key instead of treating it as a link without one", async () => {
    const server = await startBb();
    await expect(login({ link: linkTo(server).slice(0, -3) })).rejects.toThrow(
      /incomplete, so nothing was sent/u,
    );
    expect(server.requests).toEqual([]);
  });

  it("sends a typed code only after the server proves it knows the code", async () => {
    const server = await startBb();
    const serverUrl = `http://127.0.0.1:${String(server.port)}`;
    const summary = await login({
      code: "abcde fghjk",
      serverUrl: server.origin,
    });
    expect(summary.serverKey).toBe(server.serverKey);
    expect(server.requests.map(({ path }) => path)).toEqual([
      "/api/v1/access/pairings/proof",
      "/api/v1/access/pairings/redeem",
    ]);
    expect(server.requests[0]?.body).not.toContain("FGHJK");
    await expect(cliFetch(`${serverUrl}/api/v1/projects`)).rejects.toThrow(
      /won't use unencrypted HTTP there/u,
    );
  });

  it.each([
    ["does not know the code", { code: OTHER_CODE }],
    ["relays another server's key", { claimedKey: serverKeyPin(newKey()) }],
  ])("keeps a typed code from a server that %s", async (_name, options) => {
    const server = await startBb(options);
    await expect(
      login({ code: CODE, serverUrl: server.origin }),
    ).rejects.toThrow(/so the code was not sent/u);
    expect(server.requests).toHaveLength(1);
    expect(JSON.stringify(server.requests)).not.toContain("FGHJK");
    expect(server.requests[0]?.authorization).toBeNull();
    expect(readPinnedServerKey(server.origin)).toBeNull();
  });

  it("stops at a new key on a pinned address even if a certificate authority vouches for it", async () => {
    const before = await startBb();
    const serverUrl = `https://localhost:${String(before.port)}`;
    await login({ code: CODE, serverUrl });
    await before.close();
    const privateKey = newKey();
    const proxy = await startBb({
      port: before.port,
      privateKey,
      commonName: "localhost",
      claimedKey: before.serverKey,
    });
    const authorities = getCACertificates("default");
    setDefaultCACertificates([...authorities, proxy.certificate]);
    try {
      await expect(login({ code: CODE, serverUrl })).rejects.toThrow(
        /The code was not sent\..*bb access logout/su,
      );
      expect(proxy.requests.map(({ path }) => path)).toEqual([
        "/api/v1/access/pairings/proof",
      ]);
      expect(readPinnedServerKey(serverUrl)).toBe(before.serverKey);
      expect(readServerCredential(serverUrl)).not.toBeNull();

      await unpinServer(serverUrl);
      expect(await login({ code: CODE, serverUrl })).toMatchObject({
        serverKey: null,
      });
      expect(proxy.requests.at(-1)?.path).toBe(
        "/api/v1/access/pairings/redeem",
      );
    } finally {
      setDefaultCACertificates(authorities);
    }
  });

  it("keeps the old pin when a sign-in with a new key fails", async () => {
    const before = await startBb();
    await login({ link: linkTo(before) });
    await before.close();
    const after = await startBb({
      port: before.port,
      respond: (path, response) => {
        if (!path.endsWith("/redeem")) return false;
        response.statusCode = 401;
        response.end("{}");
        return true;
      },
    });
    await expect(
      login({ code: CODE, serverUrl: after.origin }),
    ).rejects.toThrow();
    expect(readPinnedServerKey(after.origin)).toBe(before.serverKey);
  });

  it.each(["/api/v1/access/pairings/proof", "/api/v1/access/pairings/redeem"])(
    "does not follow a redirect from %s",
    async (redirected) => {
      const elsewhere = await startBb();
      const server = await startBb({
        respond: (path, response) => {
          if (path !== redirected) return false;
          response.writeHead(307, {
            location: `${elsewhere.origin}${path}?reflected=secret`,
          });
          response.end();
          return true;
        },
      });
      const failure = login({ code: CODE, serverUrl: server.origin });
      await expect(failure).rejects.toThrow(
        /redirected the sign-in to https:/u,
      );
      await expect(failure).rejects.not.toThrow(/secret/u);
      expect(elsewhere.requests).toEqual([]);
      expect(readPinnedServerKey(server.origin)).toBeNull();
    },
  );

  it("does not carry a renewal over a redirect", async () => {
    const elsewhere = await startBb();
    let redirecting = false;
    const server = await startBb({
      respond: (path, response) => {
        if (!redirecting) return false;
        response.writeHead(307, { location: `${elsewhere.origin}${path}` });
        response.end();
        return true;
      },
    });
    await login({ link: linkTo(server) });
    redirecting = true;
    await saveServerCredential(server.origin, {
      ...readServerCredential(server.origin)!,
      accessTokenExpiresAt: 0,
    });
    await expect(cliFetch(`${server.origin}/api/v1/projects`)).rejects.toThrow(
      /redirected the sign-in/u,
    );
    expect(server.requests.at(-1)?.path).toBe("/api/v1/access/token");
    expect(elsewhere.requests).toEqual([]);
  });

  it("does not let another server redirect a request to a pinned address", async () => {
    const pinned = await startBb();
    await login({ link: linkTo(pinned) });
    await pinned.close();
    const received: string[] = [];
    const impostor = createHttpServer((request, response) => {
      received.push(request.url ?? "");
      response.end("{}");
    });
    const redirecting = createHttpServer((_request, response) => {
      response.writeHead(307, {
        location: `http://127.0.0.1:${String(pinned.port)}/api/v1/projects`,
      });
      response.end();
    });
    await new Promise<void>((resolve) =>
      impostor.listen(pinned.port, "127.0.0.1", resolve),
    );
    await new Promise<void>((resolve) =>
      redirecting.listen(0, "127.0.0.1", resolve),
    );
    const { port } = redirecting.address() as AddressInfo;
    try {
      for (const headersTimeoutMs of [undefined, 5_000]) {
        await expect(
          cliFetch(`http://127.0.0.1:${String(port)}/api/v1/projects`, {
            body: "private",
            headersTimeoutMs,
            method: "POST",
          }),
        ).rejects.toThrow(/was redirected to .* not sent there/u);
      }
      expect(received).toEqual([]);
    } finally {
      for (const server of [impostor, redirecting]) {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
    }
  });

  it("does not let an encrypted server redirect a request to plain HTTP", async () => {
    const received: string[] = [];
    const plain = createHttpServer((request, response) => {
      received.push(request.url ?? "");
      response.end("{}");
    });
    await new Promise<void>((resolve) => plain.listen(0, "127.0.0.1", resolve));
    const { port } = plain.address() as AddressInfo;
    const server = await startBb({
      commonName: "localhost",
      respond: (_path, response) => {
        response.writeHead(307, {
          location: `http://127.0.0.1:${String(port)}/api/v1/system/config`,
        });
        response.end();
        return true;
      },
    });
    const authorities = getCACertificates("default");
    setDefaultCACertificates([...authorities, server.certificate]);
    try {
      await expect(
        cliFetch(
          `https://localhost:${String(server.port)}/api/v1/system/config`,
        ),
      ).rejects.toThrow(/redirected the request to unencrypted HTTP/u);
      expect(server.requests).toHaveLength(1);
      expect(received).toEqual([]);
    } finally {
      setDefaultCACertificates(authorities);
      await new Promise((resolve) => plain.close(resolve));
    }
  });

  it.each([
    ["before it answers", () => {}],
    [
      "in the middle of an answer",
      (response: ServerResponse) => response.write('{"version":'),
    ],
  ])("gives up on a server that stalls %s", async (_name, stall) => {
    vi.spyOn(AbortSignal, "timeout").mockImplementation(() => {
      const controller = new AbortController();
      setTimeout(
        () => controller.abort(new DOMException("too slow", "TimeoutError")),
        200,
      );
      return controller.signal;
    });
    const server = await startBb({
      respond: (path, response) => {
        if (!path.endsWith("/proof")) return false;
        stall(response);
        return true;
      },
    });
    await expect(
      login({ code: CODE, serverUrl: server.origin }),
    ).rejects.toThrow(/too slow/u);
    expect(server.requests).toHaveLength(1);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "keeps the code when it can't read the stored sign-ins",
    async () => {
      const server = await startBb();
      writeFileSync(serverCredentialsPath(), "{}", { mode: 0o000 });
      await expect(login({ link: linkTo(server) })).rejects.toThrow(/EACCES/u);
      expect(server.requests).toEqual([]);
    },
  );

  it("waits for another process that is changing the same file", async () => {
    let release = (): void => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    let locked = (): void => {};
    const taken = new Promise<void>((resolve) => (locked = resolve));
    const other = withFileLock({
      path: `${pinnedServersPath()}.lock`,
      timeoutMs: 1_000,
      work: async () => {
        locked();
        await held;
      },
    });
    await taken;
    const url = "https://127.0.0.1:1";
    const pinning = pinServerKey(url, "key");
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(readPinnedServerKey(url)).toBeNull();
    release();
    await Promise.all([other, pinning]);
    expect(readPinnedServerKey(url)).toBe("key");
  });

  it("ignores an endless answer from a server that has proved nothing", async () => {
    const server = await startBb({
      respond: (path, response) => {
        if (!path.endsWith("/proof")) return false;
        response.end(`{"version":1,"padding":"${"x".repeat(200_000)}"}`);
        return true;
      },
    });
    await expect(
      login({ code: CODE, serverUrl: server.origin }),
    ).rejects.toThrow(/too long/u);
  });

  async function logOut(serverUrl: string): Promise<string[]> {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(process, "exit").mockImplementation((code) => {
      throw new Error(`process.exit:${String(code)}`);
    });
    const program = new Command();
    registerAccessCommands(program, () => serverUrl);
    await program.parseAsync(["node", "bb", "access", "logout"]);
    return log.mock.calls.map(([line]) => String(line));
  }

  it("doesn't mention a server key when it forgets a sign-in that had none", async () => {
    const server = await startBb();
    await login({ link: linkTo(server) });
    await unpinServer(server.origin);
    const [line] = await logOut(server.origin);
    expect(line).toContain("but that bb was not told");
    expect(line).not.toContain("and its server key");
    expect(readServerCredential(server.origin)).toBeNull();
  });

  it("can be logged out of a pinned server that is gone", async () => {
    const server = await startBb();
    await login({ link: linkTo(server) });
    await server.close();
    await expect(cliFetch(server.origin)).rejects.toThrow();
    expect(await logOut(server.origin)).toEqual([
      expect.stringMatching(
        /and its server key, but that bb was not told.*ECONNREFUSED/u,
      ),
    ]);
    expect(readPinnedServerKey(server.origin)).toBeNull();
    expect(readServerCredential(server.origin)).toBeNull();
  });

  it("checks its files before it spends the code", async () => {
    const server = await startBb();
    writeFileSync(pinnedServersPath(), "{");
    await expect(login({ link: linkTo(server) })).rejects.toThrow(
      /is damaged/u,
    );
    expect(server.requests).toEqual([]);
  });

  it("uses encryption despite --allow-http when the server offers it", async () => {
    const server = await startBb();
    const summary = await login({
      allowHttp: true,
      code: CODE,
      serverUrl: `http://0.0.0.0:${String(server.port)}`,
    });
    expect(summary.serverKey).toBe(server.serverKey);
    expect(summary.server).toMatch(/^https:/u);
  });

  it("does not fall back to HTTP when a server offers no encryption", async () => {
    const requests: string[] = [];
    const plain = createHttpServer((request, response) => {
      requests.push(request.url ?? "");
      response.end("{}");
    });
    await new Promise<void>((resolve) =>
      plain.listen(0, "0.0.0.0", () => resolve()),
    );
    const { port } = plain.address() as AddressInfo;
    try {
      await expect(
        login({ code: CODE, serverUrl: `http://0.0.0.0:${String(port)}` }),
      ).rejects.toThrow(/The code was not sent\..*--allow-http/su);
      expect(requests).toEqual([]);
      await expect(
        login({
          allowHttp: true,
          code: CODE,
          serverUrl: `http://0.0.0.0:${String(port)}`,
        }),
      ).rejects.toThrow();
      expect(requests).toEqual(["/api/v1/access/pairings/redeem"]);
    } finally {
      await new Promise((resolve) => plain.close(resolve));
    }
  });

  it("stops when another server takes over the address, until a new sign-in", async () => {
    const server = await startBb();
    await login({ link: linkTo(server) });
    await server.close();
    const impostor = await startBb({ port: server.port });
    await expect(cliFetch(`${server.origin}/api/v1/projects`)).rejects.toThrow(
      /nothing was sent|Nothing was sent/u,
    );
    expect(await openSocket(`${server.origin}/ws`)).toMatch(
      /is not the bb this device paired with/u,
    );
    expect(impostor.requests).toEqual([]);
    expect(impostor.sockets).toEqual([]);

    await login({ code: CODE, serverUrl: server.origin });
    expect(readPinnedServerKey(server.origin)).toBe(impostor.serverKey);
    expect(impostor.requests.map(({ authorization }) => authorization)).toEqual(
      [null, null],
    );
  });

  it("recognizes its server at a new address and keeps the sign-in", async () => {
    const privateKey = newKey();
    const before = await startBb({ privateKey });
    await login({ link: linkTo(before) });
    await before.close();
    const after = await startBb({ privateKey });
    const response = await cliFetch(`${after.origin}/api/v1/projects`);
    expect(response.status).toBe(200);
    expect(after.requests[0]?.authorization).toBe("DPoP bbt_secret");
    expect(readPinnedServerKey(after.origin)).toBe(after.serverKey);

    const newest = { ...readServerCredential(after.origin)! };
    await saveServerCredential("https://127.0.0.1:1", {
      ...newest,
      accessToken: "bbt_newest",
      accessTokenExpiresAt: newest.accessTokenExpiresAt + 60_000,
    });
    await pinServerKey("https://127.0.0.1:1", after.serverKey);
    await after.close();
    const moved = await startBb({ privateKey });
    await cliFetch(`${moved.origin}/api/v1/projects`);
    expect(moved.requests[0]?.authorization).toBe("DPoP bbt_newest");

    const stranger = await startBb();
    await expect(
      cliFetch(`${stranger.origin}/api/v1/projects`),
    ).rejects.toThrow(/doesn't know the server at .*bb access login/su);
    expect(stranger.requests).toEqual([]);
  });

  it("refuses to guess when the file of pinned keys is damaged", async () => {
    await pinServerKey("https://127.0.0.1:1", "key");
    writeFileSync(
      pinnedServersPath(),
      readFileSync(pinnedServersPath(), "utf8").slice(0, 20),
    );
    await expect(
      cliFetch("http://127.0.0.1:1/api/v1/projects"),
    ).rejects.toThrow(/is damaged/u);
  });
});

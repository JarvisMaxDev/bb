import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import {
  derivePairingCodeKey,
  pairingProofMac,
  randomPairingProofValue,
} from "@bb/config/pairing-proof";
import {
  createSelfSignedCertificate,
  SERVER_CERTIFICATE_COMMON_NAME,
  serverKeyPin,
} from "@bb/config/self-signed-certificate";
import { formatPairingLink } from "@bb/config/server-key-pin";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createDeviceCredentialStore,
  type DeviceCredentialStore,
} from "../src/device-access.js";
import { createServerCertificateGuard } from "../src/server-certificates.js";
import {
  identifyServer,
  signInToServer,
  type ServerSignInArgs,
} from "../src/server-sign-in.js";
import type { PinnedServer } from "../src/server-target.js";

const CODE = "ABCDE-FGHJK";
const servers: Server[] = [];

afterEach(async () => {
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
  return {
    certificate: createSelfSignedCertificate({
      commonName: SERVER_CERTIFICATE_COMMON_NAME,
      privateKey,
    }),
    privateKey: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    serverKey: serverKeyPin(privateKey),
  };
}

async function startBb(
  args: {
    claimedKey?: string;
    onRedeem?: () => void;
    proofStatus?: number;
    proves?: string;
  } = {},
) {
  const identity = newIdentity();
  const salt = randomPairingProofValue();
  const codeKey = await derivePairingCodeKey(args.proves ?? CODE, salt);
  const requests: { body: string; path: string }[] = [];
  const server = createServer(
    { cert: identity.certificate, key: identity.privateKey },
    (request, response) => {
      let body = "";
      request.on("data", (chunk: Buffer) => (body += chunk.toString()));
      request.on("end", () => {
        const path = request.url ?? "";
        requests.push({ body, path });
        response.setHeader("content-type", "application/json");
        if (args.proofStatus !== undefined && path.endsWith("/proof")) {
          response.writeHead(args.proofStatus).end("{}");
          return;
        }
        if (path.endsWith("/proof")) {
          const { clientNonce } = JSON.parse(body) as { clientNonce: string };
          const serverKey = args.claimedKey ?? identity.serverKey;
          response.end(
            JSON.stringify({
              version: 1,
              serverKey,
              candidates: [
                {
                  salt,
                  expiresAt: 1,
                  mac: pairingProofMac(codeKey, {
                    clientNonce,
                    expiresAt: 1,
                    salt,
                    serverKey,
                  }),
                },
              ],
            }),
          );
          return;
        }
        if (args.onRedeem !== undefined) {
          args.onRedeem();
          return;
        }
        response.end(
          JSON.stringify({
            kind: "device",
            credential: { id: "acc_1" },
            accessToken: "bbt_secret",
            accessTokenExpiresAt: 2_000_000_000_000,
          }),
        );
      });
    },
  );
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    http: `http://127.0.0.1:${String(port)}`,
    origin: `https://127.0.0.1:${String(port)}`,
    port,
    requests,
    serverKey: identity.serverKey,
  };
}

function memoryStore(): DeviceCredentialStore {
  let file: Buffer | null = null;
  return createDeviceCredentialStore({
    encryption: {
      decryptString: (encrypted) => encrypted.toString(),
      encryptString: (plainText) => Buffer.from(plainText),
      isEncryptionAvailable: () => true,
    },
    fs: {
      async readFile() {
        if (file === null) throw new Error("ENOENT");
        return file;
      },
      async rm() {
        file = null;
      },
      async writeFile(_path, data) {
        file = data;
      },
    },
    userDataPath: "/unused",
  });
}

function signIn(overrides: Partial<ServerSignInArgs>) {
  const windowFetch = vi.fn(async (): Promise<Response> => {
    throw new Error("certificate refused");
  });
  const store = memoryStore();
  return {
    result: signInToServer({
      address: "",
      code: "",
      label: "laptop",
      pinnedServers: [],
      signal: new AbortController().signal,
      store,
      windowFetch,
      ...overrides,
    }),
    store: overrides.store ?? store,
    windowFetch,
  };
}

describe("signing the desktop app in to an encrypted server", () => {
  it("trusts the key in a link and stores the sign-in for the HTTPS address", async () => {
    const bb = await startBb();
    const { result, store, windowFetch } = signIn({
      address: formatPairingLink({
        origin: bb.http,
        code: CODE,
        serverKey: bb.serverKey,
      }),
    });
    expect(await result).toEqual({
      ok: true,
      serverKey: bb.serverKey,
      signedIn: true,
      url: bb.origin,
    });
    expect(bb.requests.map(({ path }) => path)).toEqual([
      "/api/v1/access/pairings/redeem",
    ]);
    expect((await store.read(bb.origin))?.accessToken).toBe("bbt_secret");
    expect(windowFetch).not.toHaveBeenCalled();
  });

  it("uses the known key of a forwarded server also when its address is typed with http", async () => {
    const bb = await startBb();
    const { result, windowFetch } = signIn({
      address: bb.http,
      code: CODE,
      pinnedServers: [{ serverKey: bb.serverKey, serverUrl: bb.origin }],
    });
    expect(await result).toMatchObject({
      ok: true,
      serverKey: bb.serverKey,
      url: bb.origin,
    });
    expect(windowFetch).not.toHaveBeenCalled();
  });

  it("doesn't use up the code when the window is closed first", async () => {
    const bb = await startBb();
    const closing = new AbortController();
    const { result, store } = signIn({
      address: bb.origin,
      code: CODE,
      signal: closing.signal,
    });
    closing.abort();
    expect(await result).toMatchObject({ ok: false });
    expect(bb.requests.map(({ path }) => path)).not.toContain(
      "/api/v1/access/pairings/redeem",
    );
    expect(await store.read(bb.origin)).toBeNull();
  });

  it("stops waiting and stores nothing when the window is closed during the exchange", async () => {
    const closing = new AbortController();
    const bb = await startBb({ onRedeem: () => closing.abort() });
    const { result, store } = signIn({
      address: bb.origin,
      code: CODE,
      signal: closing.signal,
    });
    expect(await result).toMatchObject({ ok: false });
    expect(bb.requests.map(({ path }) => path)).toContain(
      "/api/v1/access/pairings/redeem",
    );
    expect(await store.read(bb.origin)).toBeNull();
  });

  it("reports an answer that can't have a body", async () => {
    const bb = await startBb({ proofStatus: 205 });
    const { result } = signIn({ address: bb.origin, code: CODE });
    expect(await result).toMatchObject({
      ok: false,
      message: expect.stringContaining("Could not check the server"),
    });
  });

  it("reports an answer with an impossible status", async () => {
    const bb = await startBb({ proofStatus: 999 });
    const { result } = signIn({ address: bb.origin, code: CODE });
    expect(await result).toMatchObject({
      ok: false,
      message: expect.stringContaining("Unexpected answer (999)"),
    });
  });

  it("sends nothing to a server with a different key than the link's", async () => {
    const bb = await startBb();
    const { result, store } = signIn({
      address: formatPairingLink({
        origin: bb.http,
        code: CODE,
        serverKey: newIdentity().serverKey,
      }),
    });
    expect(await result).toMatchObject({
      ok: false,
      message: expect.stringContaining("is not the bb this device paired with"),
    });
    expect(bb.requests).toEqual([]);
    expect(await store.read(bb.origin)).toBeNull();
  });

  it("refuses a damaged link and an address that is not one", async () => {
    expect(
      await signIn({
        address: `http://192.0.2.1:38886/pair#code=${CODE}&key=short`,
      }).result,
    ).toMatchObject({
      ok: false,
      message: expect.stringContaining("incomplete"),
    });
    expect(await signIn({ address: "example" }).result).toEqual({
      ok: false,
      message: "Enter a valid http(s) URL.",
    });
  });

  it("sends a typed code only after the server proves that it made it", async () => {
    const bb = await startBb();
    expect(await signIn({ address: bb.origin, code: CODE }).result).toEqual({
      ok: true,
      serverKey: bb.serverKey,
      signedIn: true,
      url: bb.origin,
    });
    expect(bb.requests.map(({ path }) => path)).toEqual([
      "/api/v1/access/pairings/proof",
      "/api/v1/access/pairings/redeem",
    ]);

    for (const impostor of [
      await startBb({ proves: "AAAAA-AAAAA" }),
      await startBb({ claimedKey: newIdentity().serverKey }),
    ]) {
      const { result, windowFetch } = signIn({
        address: impostor.origin,
        code: CODE,
      });
      expect(await result).toMatchObject({
        ok: false,
        message: expect.stringContaining("could not prove"),
      });
      expect(impostor.requests.map(({ path }) => path)).toEqual([
        "/api/v1/access/pairings/proof",
      ]);
      expect(impostor.requests[0]?.body).not.toContain(CODE);
      expect(windowFetch).not.toHaveBeenCalled();
    }
  });

  it("doesn't fall back to HTTP for a typed code when nothing answers over TLS", async () => {
    const { result, windowFetch } = signIn({
      address: "http://127.0.0.2.invalid:1",
      code: CODE,
    });
    expect(await result).toMatchObject({
      ok: false,
      message: expect.stringContaining("The code was not sent."),
    });
    expect(windowFetch).not.toHaveBeenCalled();
  });

  it("asks for a code when an address without one shows an unknown key", async () => {
    const bb = await startBb();
    expect(await signIn({ address: bb.origin }).result).toMatchObject({
      ok: false,
      message: expect.stringContaining("Enter a code"),
    });
    expect(
      await signIn({
        address: bb.origin,
        pinnedServers: [
          { serverKey: bb.serverKey, serverUrl: "https://192.0.2.1:38886" },
        ],
      }).result,
    ).toEqual({
      ok: true,
      serverKey: bb.serverKey,
      signedIn: false,
      url: bb.origin,
    });
  });

  it("keeps an unencrypted address as it is and upgrades a pinned one", async () => {
    const address = "http://192.0.2.1:38886";
    expect(await signIn({ address }).result).toEqual({
      ok: true,
      serverKey: null,
      signedIn: false,
      url: address,
    });
    expect(
      await signIn({
        address,
        pinnedServers: [
          { serverKey: "key", serverUrl: "https://192.0.2.1:38886" },
        ],
      }).result,
    ).toEqual({
      ok: true,
      serverKey: "key",
      signedIn: false,
      url: "https://192.0.2.1:38886",
    });
  });
});

describe("identifyServer", () => {
  it("tells the expected key from a wrong, an unknown and a missing server", async () => {
    const bb = await startBb();
    const pin = (serverKey: string) => [{ serverKey, serverUrl: bb.origin }];
    expect(await identifyServer(bb.origin, pin(bb.serverKey))).toEqual({
      kind: "expected",
    });
    expect(
      await identifyServer(bb.origin, pin(newIdentity().serverKey)),
    ).toEqual({ kind: "wrong-key" });
    expect(await identifyServer(bb.origin, [])).toEqual({
      kind: "unknown-key",
    });
    expect(await identifyServer("http://192.0.2.1:38886", [])).toEqual({
      kind: "expected",
    });
    expect(
      await identifyServer("https://127.0.0.1:1", [
        { serverKey: bb.serverKey, serverUrl: "https://127.0.0.1:1" },
      ]),
    ).toMatchObject({ kind: "unreachable" });
  });
});

describe("the window's certificate check", () => {
  const HOST = "192.0.2.1";

  function guardWith(pins: { current: PinnedServer[] }) {
    const onRefused = vi.fn();
    const guard = createServerCertificateGuard({
      getPinnedServers: () => pins.current,
      onRefused,
    });
    const verify = (
      certificate: string,
      hostname = HOST,
      verificationResult = "net::ERR_CERT_AUTHORITY_INVALID",
    ) => {
      const callback = vi.fn();
      guard.verify(
        { certificate: { data: certificate }, hostname, verificationResult },
        callback,
      );
      return callback;
    };
    return { guard, onRefused, verify };
  }

  function pin(serverKey: string): PinnedServer {
    return { serverKey, serverUrl: `https://${HOST}:38886` };
  }

  it("accepts only the pinned key on bb's host, even over a trusted certificate", () => {
    const bb = newIdentity();
    const other = newIdentity();
    const { onRefused, verify } = guardWith({ current: [pin(bb.serverKey)] });
    expect(verify(bb.certificate)).toHaveBeenCalledWith(0);
    expect(verify(other.certificate, HOST, "net::OK")).not.toHaveBeenCalled();
    expect(onRefused).toHaveBeenCalledWith({ hostname: HOST });
  });

  function routerCertificate(): string {
    return createSelfSignedCertificate({
      commonName: "router",
      privateKey: generateKeyPairSync("ec", { namedCurve: "prime256v1" })
        .privateKey,
    });
  }

  it("refuses another service on bb's host at once", () => {
    const { verify } = guardWith({ current: [pin(newIdentity().serverKey)] });
    expect(verify(routerCertificate())).toHaveBeenCalledWith(-2);
    expect(verify(routerCertificate(), HOST, "net::OK")).toHaveBeenCalledWith(
      -2,
    );
  });

  it("leaves every other host to Chromium", () => {
    const foreign = routerCertificate();
    expect(new X509Certificate(foreign).subject).toBe("CN=router");
    const { onRefused, verify } = guardWith({
      current: [pin(newIdentity().serverKey)],
    });
    expect(verify(foreign, "router.example")).toHaveBeenCalledWith(-3);
    expect(
      verify(newIdentity().certificate, "bb.example", "net::OK"),
    ).toHaveBeenCalledWith(-3);
    expect(onRefused).not.toHaveBeenCalled();
  });

  it("holds an unknown bb key instead of refusing it, and accepts it once it is pinned", () => {
    const bb = newIdentity();
    const pins: { current: PinnedServer[] } = { current: [] };
    const { guard, onRefused, verify } = guardWith(pins);
    const callback = verify(bb.certificate);
    expect(callback).not.toHaveBeenCalled();
    expect(onRefused).toHaveBeenCalledWith({ hostname: HOST });
    pins.current = [pin(newIdentity().serverKey)];
    guard.pinsChanged();
    expect(callback).not.toHaveBeenCalled();
    pins.current = [pin(bb.serverKey)];
    guard.pinsChanged();
    expect(callback).toHaveBeenCalledExactlyOnceWith(0);
  });
});

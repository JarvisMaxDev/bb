import { request, type RequestOptions } from "node:https";
import { createPinnedHttpsAgent } from "@bb/config/pinned-tls";
import {
  createDpopProof,
  createNodeDpopSigner,
  generateDpopPrivateJwk,
} from "@bb/sdk/node";
import {
  getExperiments,
  getOwnerUserId,
  getAppSettings,
  setAppSettings,
  setExperiments,
  setRequireSignIn,
} from "@bb/db";
import { defaultAppSettings } from "@bb/domain";
import {
  buildHostDaemonWebSocketProtocols,
  HOST_DAEMON_PROTOCOL_VERSION,
} from "@bb/host-daemon-contract";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { detectLocalNetworkAddresses } from "../../src/services/server-routes/local-network.js";
import {
  createTestDaemonHostKey,
  startTestServer,
  type RunningTestServer,
} from "../helpers/test-app.js";

const lanAddress = detectLocalNetworkAddresses()[0];
let server: RunningTestServer | undefined;

afterEach(async () => {
  await server?.close();
  server = undefined;
});

interface TlsResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

function overTls(
  running: RunningTestServer,
  path: string,
  options: RequestOptions & { json?: unknown } = {},
): Promise<TlsResponse> {
  const { json, headers, ...rest } = options;
  const url = new URL(running.tlsUrl);
  return new Promise((resolve, reject) => {
    request(
      {
        ...rest,
        agent: createPinnedHttpsAgent(running.serverKey),
        headers: {
          ...headers,
          ...(json === undefined ? {} : { "content-type": "application/json" }),
        },
        host: url.hostname,
        path,
        port: url.port,
      },
      (response) => {
        let text = "";
        response.on("data", (chunk: Buffer) => (text += chunk.toString()));
        response.on("end", () =>
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body: text.startsWith("{") ? JSON.parse(text) : text,
          }),
        );
      },
    )
      .on("error", reject)
      .end(json === undefined ? undefined : JSON.stringify(json));
  });
}

async function startSignInServer(
  listenHost?: string,
  isPlainHttpAllowed = () => true,
) {
  const running = await startTestServer({
    ...(listenHost === undefined ? {} : { listenHost }),
    isPlainHttpAllowed,
  });
  setExperiments(running.db, { serverRoutes: true });
  setRequireSignIn(running.db, true);
  server = running;
  return running;
}

function mintCode(running: RunningTestServer): string {
  return running.deps.access.createPairing({
    userId: getOwnerUserId(running.db),
  }).code;
}

function cookies(value: string | string[] | undefined): string[] {
  return value === undefined ? [] : [value].flat();
}

describe("signing in over direct TLS", () => {
  it("binds the browser cookie to this host over HTTPS", async () => {
    const running = await startSignInServer();
    const paired = await overTls(running, "/api/v1/access/pairings/redeem", {
      method: "POST",
      json: { kind: "browser", code: mintCode(running) },
    });
    expect(paired.status).toBe(200);
    expect(paired.body).toMatchObject({
      credential: { origin: running.tlsUrl, secureOnly: true },
    });
    const [setCookie] = cookies(paired.headers["set-cookie"]);
    const name = `__Host-bb_session_${String(running.config.serverPort)}`;
    expect(setCookie).toMatch(new RegExp(`^${name}=bbs_`, "u"));
    expect(setCookie).toMatch(/; Path=\/(?:;|$)/u);
    expect(setCookie).toMatch(/; Secure(?:;|$)/u);
    expect(setCookie).toMatch(/; HttpOnly(?:;|$)/u);
    expect(setCookie).not.toMatch(/domain/iu);

    const cookie = setCookie!.split(";")[0]!;
    const token = cookie.slice(name.length + 1);
    expect(
      (await overTls(running, "/api/v1/projects", { headers: { cookie } }))
        .status,
    ).toBe(200);
    for (const plainName of [name, name.replace("__Host-", "")]) {
      const plain = await fetch(`${running.baseUrl}/api/v1/projects`, {
        headers: { cookie: `${plainName}=${token}` },
      });
      expect(plain.status).toBe(401);
    }

    const signedOut = await overTls(running, "/api/v1/access/sign-out", {
      method: "POST",
      headers: { cookie },
    });
    expect(cookies(signedOut.headers["set-cookie"])[0]).toMatch(
      new RegExp(`^${name}=; Max-Age=0; Path=/; Secure$`, "u"),
    );
  });

  it.each([true, false])(
    "serves a browser over HTTPS, writes and live updates included (plain HTTP allowed: %s)",
    async (plainHttpAllowed) => {
      const running = await startSignInServer(
        lanAddress,
        () => plainHttpAllowed,
      );
      const paired = await overTls(running, "/api/v1/access/pairings/redeem", {
        method: "POST",
        headers: { origin: running.tlsUrl },
        json: { kind: "browser", code: mintCode(running) },
      });
      expect(paired.status).toBe(200);
      if (lanAddress !== undefined) {
        const plain = await fetch(`${running.baseUrl}/health`);
        expect(plain.status).toBe(plainHttpAllowed ? 200 : 403);
      }
      const cookie = cookies(paired.headers["set-cookie"])[0]!.split(";")[0]!;
      const upgrade = (origin: string) =>
        new Promise<number>((resolve, reject) => {
          const url = new URL(running.tlsUrl);
          const pending = request({
            agent: createPinnedHttpsAgent(running.serverKey),
            headers: {
              connection: "Upgrade",
              cookie,
              origin,
              "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
              "sec-websocket-version": "13",
              upgrade: "websocket",
            },
            host: url.hostname,
            path: "/ws",
            port: url.port,
          });
          pending.on("upgrade", (response, socket) => {
            socket.destroy();
            resolve(response.statusCode ?? 0);
          });
          pending.on("response", (response) => {
            response.resume();
            resolve(response.statusCode ?? 0);
          });
          pending.on("error", reject);
          pending.end();
        });
      expect(await upgrade(running.tlsUrl)).toBe(101);
      expect(await upgrade("https://attacker.example")).not.toBe(101);
      const signOut = (origin: string) =>
        overTls(running, "/api/v1/access/sign-out", {
          method: "POST",
          headers: { cookie, origin },
        });
      expect((await signOut("https://attacker.example")).status).toBe(403);
      expect((await signOut(running.tlsUrl)).status).toBe(200);
    },
  );

  it("ignores a session cookie planted by a plain HTTP page on the same address", async () => {
    const running = await startSignInServer();
    const paired = await fetch(
      `${running.baseUrl}/api/v1/access/pairings/redeem`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "browser", code: mintCode(running) }),
      },
    );
    const planted = paired.headers.get("set-cookie")!.split(";")[0]!;
    expect(planted).toMatch(/^bb_session_/u);
    const headers = { cookie: planted };
    expect(
      (await fetch(`${running.baseUrl}/api/v1/projects`, { headers })).status,
    ).toBe(200);
    expect(
      (await overTls(running, "/api/v1/projects", { headers })).status,
    ).toBe(401);
  });

  it("accepts a device key over TLS and only for the HTTPS address", async () => {
    const running = await startSignInServer();
    const signer = createNodeDpopSigner(generateDpopPrivateJwk());
    const path = "/api/v1/access/pairings/redeem";
    const paired = await overTls(running, path, {
      method: "POST",
      headers: {
        dpop: await createDpopProof({
          signer,
          method: "POST",
          url: `${running.tlsUrl}${path}`,
        }),
      },
      json: { kind: "device", code: mintCode(running), label: "cli" },
    });
    expect(paired.status).toBe(200);
    const { accessToken } = paired.body as { accessToken: string };
    const send = async (proofBase: string, overHttp = false) => {
      const headers = {
        authorization: `DPoP ${accessToken}`,
        dpop: await createDpopProof({
          signer,
          method: "GET",
          url: `${proofBase}/api/v1/projects`,
          accessToken,
        }),
      };
      return overHttp
        ? await fetch(`${running.baseUrl}/api/v1/projects`, { headers })
        : await overTls(running, "/api/v1/projects", { headers });
    };
    expect((await send(running.tlsUrl)).status).toBe(200);
    expect((await send(running.baseUrl)).status).toBe(401);
    expect((await send(running.baseUrl, true)).status).toBe(401);
  });

  it.skipIf(lanAddress === undefined)(
    "does not trust forwarded headers from a TLS client on the network",
    async () => {
      const running = await startSignInServer(lanAddress);
      const signer = createNodeDpopSigner(generateDpopPrivateJwk());
      const path = "/api/v1/access/pairings/redeem";
      const forwarded = {
        "x-forwarded-for": "127.0.0.1",
        "x-forwarded-host": "bb.example.com",
        "x-forwarded-proto": "http",
      };
      const pair = async (url: string) =>
        overTls(running, path, {
          method: "POST",
          headers: {
            ...forwarded,
            dpop: await createDpopProof({ signer, method: "POST", url }),
          },
          json: { kind: "device", code: mintCode(running), label: "cli" },
        });
      expect((await pair(`http://bb.example.com${path}`)).status).toBe(401);
      const paired = await pair(`${running.tlsUrl}${path}`);
      expect(paired.status).toBe(200);
      expect(paired.body).toMatchObject({
        credential: { origin: running.tlsUrl, secureOnly: true },
      });
    },
  );

  it.skipIf(lanAddress === undefined)(
    "does not let a device on plain HTTP turn plain HTTP off",
    async () => {
      const running = await startSignInServer(lanAddress);
      const settings = { ...defaultAppSettings, localNetworkEnabled: true };
      setAppSettings(running.db, settings);
      const turnOff = {
        ...settings,
        localNetworkPlainHttpEnabled: false,
      };
      const headers = { authorization: running.localAuthorization };
      const plain = await fetch(`${running.baseUrl}/api/v1/settings/general`, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify(turnOff),
      });
      expect(plain.status).toBe(409);
      expect(getAppSettings(running.db).localNetworkPlainHttpEnabled).toBe(
        true,
      );
      const encrypted = await overTls(running, "/api/v1/settings/general", {
        method: "PUT",
        headers,
        json: turnOff,
      });
      expect(encrypted.status).toBe(200);
      expect(encrypted.body).toMatchObject({
        localNetworkPlainHttpEnabled: false,
      });

      const experiments = getExperiments(running.db);
      setExperiments(running.db, { ...experiments, serverRoutes: false });
      const turnOn = { ...experiments, serverRoutes: true };
      const path = "/api/v1/settings/experiments";
      const plainAgain = await fetch(`${running.baseUrl}${path}`, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify(turnOn),
      });
      expect(plainAgain.status).toBe(409);
      expect(getExperiments(running.db).serverRoutes).toBe(false);
      const encryptedAgain = await overTls(running, path, {
        method: "PUT",
        headers,
        json: turnOn,
      });
      expect(encryptedAgain.status).toBe(200);
    },
  );
});

describe("a machine connected over direct TLS", () => {
  it.each([true, false])(
    "is known to be encrypted by the connection it uses: %s",
    async (encrypted) => {
      const running = await startTestServer();
      server = running;
      const hostId = "host-tls";
      const authorization = `Bearer ${createTestDaemonHostKey({ hostId })}`;
      const opened = await overTls(running, "/internal/session/open", {
        method: "POST",
        headers: { authorization },
        json: {
          hostId,
          instanceId: "instance-1",
          hostName: "Host",
          hasMachineCredential: false,
          platform: "darwin",
          dataDir: "/tmp/host-data",
          localApiPort: null,
          protocolVersion: HOST_DAEMON_PROTOCOL_VERSION,
          activeThreads: [],
          openThreadWork: [],
        },
      });
      expect(opened.status).toBe(201);
      const { sessionId } = opened.body as { sessionId: string };
      const url = new URL(
        `/internal/ws?sessionId=${sessionId}`,
        encrypted ? running.tlsUrl : running.baseUrl,
      );
      url.protocol = encrypted ? "wss:" : "ws:";
      const socket = new WebSocket(url, buildHostDaemonWebSocketProtocols(), {
        headers: { authorization },
        ...(encrypted
          ? { agent: createPinnedHttpsAgent(running.serverKey) }
          : {}),
      });
      try {
        await new Promise<void>((resolve, reject) => {
          socket.once("message", () => resolve());
          socket.once("error", reject);
        });
        expect(running.hub.getDaemonSessionIdForHost(hostId)).toBe(sessionId);
        expect(running.hub.isDaemonSessionEncrypted(sessionId)).toBe(encrypted);
      } finally {
        socket.terminate();
      }
    },
  );
});

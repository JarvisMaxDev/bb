import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  getOwnerUserId,
  setExperiments,
  setRequireSignIn,
  type DbConnection,
} from "@bb/db";
import { formatPairingLink } from "@bb/config/server-key-pin";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cliFetch, cliWebsocket } from "../../../apps/cli/src/client.js";
import { signIn } from "../../../apps/cli/src/server-sign-in.js";
import {
  startTestServer,
  type RunningTestServer,
} from "../../../apps/server/test/helpers/test-app.js";

let cliDataDir = "";
let server: RunningTestServer | undefined;

beforeEach(async () => {
  cliDataDir = await mkdtemp(join(tmpdir(), "bb-encrypted-cli-"));
  vi.stubEnv("BB_DATA_DIR", cliDataDir);
});

afterEach(async () => {
  vi.unstubAllEnvs();
  await server?.close();
  server = undefined;
  await rm(cliDataDir, { recursive: true, force: true });
});

async function start(
  options: {
    listenPort?: number;
    restartOn?: { dataDir: string; db: DbConnection };
  } = {},
): Promise<RunningTestServer> {
  const running = await startTestServer({
    ...options,
    isPlainHttpAllowed: () => false,
  });
  setExperiments(running.db, { serverRoutes: true });
  setRequireSignIn(running.db, true);
  server = running;
  return running;
}

async function restart(
  before: RunningTestServer,
  listenPort: number,
): Promise<RunningTestServer> {
  await before.stop();
  return start({
    listenPort,
    restartOn: { dataDir: before.config.dataDir, db: before.db },
  });
}

function mintCode(running: RunningTestServer): string {
  return running.deps.access.createPairing({
    userId: getOwnerUserId(running.db),
  }).code;
}

function login(args: { code?: string; link?: string; serverUrl?: string }) {
  return signIn({
    allowHttp: false,
    code: args.code,
    label: "cli",
    link: args.link,
    serverUrl: args.serverUrl ?? "http://unused.example",
  });
}

async function projectsStatus(running: RunningTestServer): Promise<number> {
  return (await cliFetch(`${running.tlsUrl}/api/v1/projects`)).status;
}

function openSocket(running: RunningTestServer): Promise<string> {
  return new Promise((resolve) => {
    const socket = cliWebsocket(
      `${running.tlsUrl.replace("https:", "wss:")}/ws`,
    );
    socket.onopen = () => {
      resolve("open");
      socket.close();
    };
    socket.onerror = (error) => resolve(error?.message ?? "no reason");
  });
}

it("signs the CLI in with a typed code and keeps it signed in across a restart and a new address", async () => {
  const first = await start();
  const summary = await login({
    code: mintCode(first),
    serverUrl: first.tlsUrl,
  });
  expect(summary.serverKey).toBe(first.serverKey);
  expect(await projectsStatus(first)).toBe(200);
  expect(await openSocket(first)).toBe("open");

  const { port } = new URL(first.tlsUrl);
  const restarted = await restart(first, Number(port));
  expect(restarted.serverKey).toBe(first.serverKey);
  expect(await projectsStatus(restarted)).toBe(200);
  expect(await openSocket(restarted)).toBe("open");

  const moved = await restart(restarted, 0);
  expect(new URL(moved.tlsUrl).port).not.toBe(port);
  expect(await projectsStatus(moved)).toBe(200);
  expect(await openSocket(moved)).toBe("open");
});

it("refuses a bb that has another key, at once and after a switch", async () => {
  const mine = await start();
  await login({
    link: formatPairingLink({
      origin: mine.tlsUrl,
      code: mintCode(mine),
      serverKey: mine.serverKey,
    }),
  });
  expect(await projectsStatus(mine)).toBe(200);
  const { port } = new URL(mine.tlsUrl);
  await mine.close();

  const stranger = await start({ listenPort: Number(port) });
  expect(stranger.serverKey).not.toBe(mine.serverKey);
  await expect(projectsStatus(stranger)).rejects.toThrow(
    /is not the bb this device paired with/u,
  );
  expect(await openSocket(stranger)).toMatch(
    /is not the bb this device paired with/u,
  );
  const code = mintCode(stranger);
  await expect(
    login({
      link: formatPairingLink({
        origin: stranger.tlsUrl,
        code,
        serverKey: mine.serverKey,
      }),
    }),
  ).rejects.toThrow(/is not the bb this device paired with/u);
  const summary = await login({ code, serverUrl: stranger.tlsUrl });
  expect(summary.serverKey).toBe(stranger.serverKey);
  expect(await projectsStatus(stranger)).toBe(200);
});

import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";

const run = promisify(execFile);
const dist = resolve(
  import.meta.dirname,
  "..",
  "..",
  "packages",
  "bb-app",
  "dist",
);

function healthy(url) {
  return new Promise((done) => {
    http
      .get(`${url}/health`, (reply) => {
        reply.resume();
        done(reply.statusCode === 200);
      })
      .once("error", () => done(false));
  });
}

export async function startBb(port) {
  const home = mkdtempSync(join(tmpdir(), "bb-app-check-"));
  const data = join(home, "server");
  const url = `http://127.0.0.1:${port}`;
  const env = {
    BB_DATA_DIR: data,
    BB_SERVER_URL: url,
    BB_TELEMETRY: "false",
    HOME: home,
    NODE_ENV: "production",
    NO_COLOR: "1",
    PATH: process.env.PATH,
  };
  const server = spawn(
    process.execPath,
    [
      join(dist, "bb-app.js"),
      "--data-dir",
      data,
      "--server-port",
      String(port),
      "--host-daemon-port",
      String(port + 1),
      "--bundled",
    ],
    { cwd: home, detached: true, env, stdio: "ignore" },
  );
  const stop = () => {
    try {
      process.kill(-server.pid, "SIGTERM");
    } catch (error) {
      if (error.code !== "ESRCH") throw error;
    }
  };
  const bb = async (...args) =>
    (
      await run(process.execPath, [join(dist, "bb.js"), ...args], {
        cwd: home,
        env,
      })
    ).stdout;
  const pair = async () => JSON.parse(await bb("access", "pair", "--json"));
  try {
    const deadline = Date.now() + 120_000;
    while (!(await healthy(url))) {
      if (Date.now() > deadline) throw new Error("bb did not start");
      await delay(500);
    }
    await bb("settings", "general", "onboardingCompletedAt", `${Date.now()}`);
    await bb("settings", "experiment", "serverRoutes", "true");
    await bb("server", "access", "add", "local-network");
    await bb("access", "require-sign-in", "on");
    let link = null;
    while (link === null) {
      if (Date.now() > deadline) throw new Error("bb gave no link");
      ({ link } = await pair());
      if (link === null) await delay(500);
    }
    const identity = readFileSync(join(data, "server-key"), "utf8");
    return {
      host: new URL(link).hostname,
      identity: { cert: identity, key: identity },
      key: new URLSearchParams(new URL(link).hash.slice(1)).get("key"),
      pair,
      port,
      stop,
    };
  } catch (error) {
    stop();
    throw error;
  }
}

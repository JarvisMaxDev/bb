import { execFile, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import tls from "node:tls";
import { parseArgs, promisify } from "node:util";
import { startControl, startServers } from "./server.mjs";

const { values: options } = parseArgs({
  options: {
    apk: { type: "string" },
    bb: { default: false, type: "boolean" },
    host: { type: "string" },
    out: { type: "string" },
    port: { default: "48886", type: "string" },
  },
});
const run = promisify(execFile);
const out = resolve(options.out);
const repo = resolve(import.meta.dirname, "..", "..");
const APP = "dev.bbprobe";
const HOST_IN_EMULATOR = options.host ?? "10.0.2.2";
const bind = options.host ?? "127.0.0.1";
mkdirSync(out, { recursive: true });

const accepted = /^ws real, fetch real, secure true$/u;
const refused = /^refused by the key check$/u;
const refusedNative = /^refused SSL/u;
const none = /^0$/u;
const expected = {
  "okhttp, no pin": refusedNative,
  "okhttp websocket, no pin": refusedNative,
  "key read before any request": /^matches, requests 0$/u,
  "okhttp, own key": /^ok real$/u,
  "okhttp websocket, own key": /^ok real$/u,
  "HttpsURLConnection, own key": /^ok real$/u,
  "okhttp, other server": refusedNative,
  "okhttp websocket, other server": refusedNative,
  "HttpsURLConnection, other server": refusedNative,
  "okhttp, before the swap": /^ok real$/u,
  "okhttp, after the swap": refusedNative,
  "okhttp websocket, after the swap": refusedNative,
  "requests the other server got from native code": none,
  "scrypt, run 1": /^0a7497216eeb, /u,
  "page, no pin": refused,
  "requests without a pin": none,
  "page, own key": accepted,
  "page, second load": accepted,
  "page in a new WebView": accepted,
  "fetch and websocket after clearSslPreferences": accepted,
  "page, other server": refused,
  "requests the other server got from the page": none,
  "page before the swap": /^ready$/u,
  "fetch and websocket before the swap": accepted,
  "fetch and websocket after the swap": /^ws refused, fetch refused, /u,
  "page after the swap": refused,
  "requests the other server got after the swap": none,
  "second bb on another port": /^ws second, fetch second, secure true$/u,
  "first bb still works": accepted,
  "the same after clearSslPreferences": refused,
  "own download": /^saved 200000 bytes/u,
};

if (options.bb) {
  for (const scheme of ["http", "https"]) {
    for (const step of [
      "sign-in without a cookie flush",
      "sign-in with a cookie flush",
      "start 1",
      "start 2",
      "start 3",
    ]) {
      expected[`bb over ${scheme}, ${step}`] = /^interface after \d/u;
    }
  }
}

const results = [];
function record(name, value) {
  const rule = expected[name];
  const verdict =
    rule === undefined ? "info" : rule.test(value) ? "ok" : "FAIL";
  results.push({ name, value, verdict });
  const line = `${verdict.padEnd(4)} ${name}: ${value}`;
  console.log(line);
  appendFileSync(join(out, "results.txt"), `${line}\n`);
}

async function adb(...args) {
  const { stdout } = await run("adb", args, {
    encoding: "buffer",
    maxBuffer: 64 * 1024 * 1024,
    timeout: 120_000,
  });
  return stdout;
}
const property = async (name) =>
  (await adb("shell", "getprop", name)).toString().trim();
const quote = (text) => `'${text.replaceAll("'", "'\\''")}'`;

async function start(extras) {
  const args = Object.entries(extras).flatMap(([name, value]) => [
    "--es",
    name,
    quote(value),
  ]);
  await adb("shell", "am", "force-stop", APP);
  await adb("shell", `am start -W -n ${APP}/.MainActivity ${args.join(" ")}`);
}

async function screenshot(name) {
  const image = await adb("exec-out", "screencap", "-p");
  writeFileSync(join(out, `${name}.png`), image);
}

const servers = await startServers({ bind });
const control = await startControl({
  bind,
  host: HOST_IN_EMULATOR,
  onResult: record,
  servers,
});
const controlUrl = `http://${HOST_IN_EMULATOR}:${control.port}`;

async function runApp(label, extras, timeoutMs) {
  const done = control.nextDone();
  await start({ control: controlUrl, ...extras });
  const finished = await Promise.race([
    done.then(() => true),
    delay(timeoutMs, false, { ref: false }),
  ]);
  if (!finished)
    results.push({ name: label, value: "did not finish", verdict: "FAIL" });
  if (!finished) console.log(`FAIL ${label}: did not finish`);
}

async function httpCacheOfTheProbe() {
  for (const [name, scheme] of [
    ["plain", "http"],
    ["real", "https"],
  ]) {
    await adb("shell", "pm", "clear", APP);
    const before = servers.assets[name];
    for (const visit of [1, 2, 3]) {
      const label = `cache page over ${scheme}, start ${visit}`;
      await runApp(
        label,
        {
          label,
          until: "text",
          url: `${scheme}://${HOST_IN_EMULATOR}:${servers.ports[name]}/cached`,
          ...(scheme === "https" ? { pin: servers.keys[name] } : {}),
        },
        90_000,
      );
    }
    record(
      `script downloads over ${scheme} in three starts`,
      String(servers.assets[name] - before),
    );
  }
}

const bbPort = Number(options.port);
const bbLocal = `http://127.0.0.1:${bbPort}`;
const dist = join(repo, "packages", "bb-app", "dist");

function certificateKey(host) {
  return new Promise((done, fail) => {
    const socket = tls.connect(
      { host, port: bbPort, rejectUnauthorized: false, timeout: 10_000 },
      () => {
        const { publicKey } = new X509Certificate(
          socket.getPeerCertificate(true).raw,
        );
        socket.destroy();
        done(
          createHash("sha256")
            .update(publicKey.export({ format: "der", type: "spki" }))
            .digest("base64"),
        );
      },
    );
    socket.once("timeout", () => socket.destroy(new Error("timed out")));
    socket.once("error", fail);
  });
}

async function bbInterface() {
  const data = mkdtempSync(join(tmpdir(), "bb-android-"));
  const env = {
    ...process.env,
    BB_DATA_DIR: join(data, "server"),
    BB_SERVER_URL: bbLocal,
    BB_TELEMETRY: "false",
    HOME: data,
    NODE_ENV: "production",
    NO_COLOR: "1",
  };
  const server = spawn(
    process.execPath,
    [
      join(dist, "bb-app.js"),
      "--data-dir",
      env.BB_DATA_DIR,
      "--server-port",
      String(bbPort),
      "--host-daemon-port",
      String(bbPort + 1),
      "--bundled",
    ],
    { cwd: data, detached: true, env, stdio: "ignore" },
  );
  const bb = async (...args) =>
    (
      await run(process.execPath, [join(dist, "bb.js"), ...args], {
        cwd: data,
        env,
      })
    ).stdout;
  const healthy = () =>
    new Promise((done) => {
      http
        .get(`${bbLocal}/health`, (reply) => {
          reply.resume();
          done(reply.statusCode === 200);
        })
        .once("error", () => done(false));
    });
  try {
    const deadline = Date.now() + 120_000;
    while (!(await healthy())) {
      if (Date.now() > deadline) throw new Error("bb did not start");
      await delay(500);
    }
    await bb(
      "settings",
      "general",
      "onboardingCompletedAt",
      String(Date.now()),
    );
    await bb("settings", "experiment", "serverRoutes", "true");
    await bb("server", "access", "add", "local-network");
    await bb("access", "require-sign-in", "on");
    const pair = async () => JSON.parse(await bb("access", "pair", "--json"));
    let link;
    for (let tries = 0; !link; tries += 1) {
      if (tries > 60) throw new Error("bb gave no local network link");
      link = (await pair()).link;
      if (!link) await delay(500);
    }
    const { hostname } = new URL(link);
    const pin = await certificateKey(hostname);
    for (const scheme of ["http", "https"]) {
      const origin = `${scheme}://${hostname}:${bbPort}`;
      const extras = scheme === "https" ? { pin } : {};
      const open = (label, path, more = {}) =>
        runApp(
          label,
          {
            label,
            until: "interface",
            url: `${origin}${path}`,
            ...extras,
            ...more,
          },
          120_000,
        );
      const signIn = async (label, more) => {
        await adb("shell", "pm", "clear", APP);
        const { code } = await pair();
        await open(label, `/pair#code=${code}`, more);
      };
      await signIn(`bb over ${scheme}, sign-in without a cookie flush`);
      await open(`bb over ${scheme}, start after a quick kill`, "/");
      await signIn(`bb over ${scheme}, sign-in with a cookie flush`, {
        flush: "1",
      });
      await screenshot(`bb-${scheme}-sign-in`);
      for (const visit of [1, 2, 3]) {
        await open(`bb over ${scheme}, start ${visit}`, "/");
      }
      await screenshot(`bb-${scheme}`);
    }
  } finally {
    process.kill(-server.pid, "SIGTERM");
  }
}

let failure = null;
try {
  record("Android API", await property("ro.build.version.sdk"));
  await adb("install", "-r", "-g", resolve(options.apk));
  await runApp("the checks", {}, 420_000);
  await screenshot("checks");
  await httpCacheOfTheProbe();
  if (options.bb) await bbInterface();
} catch (error) {
  failure = error;
  console.error(error);
}
const log = await adb(
  "logcat",
  "-d",
  "-s",
  "bbprobe:*",
  "AndroidRuntime:E",
  "chromium:*",
).catch(() => "");
writeFileSync(join(out, "logcat.txt"), log);
control.stop();
servers.stop();

const seen = new Set(results.map(({ name }) => name));
for (const name of Object.keys(expected)) {
  if (!seen.has(name)) record(name, "no result");
}
writeFileSync(
  join(out, "results.json"),
  `${JSON.stringify(results, null, 2)}\n`,
);
const failed = results.filter(({ verdict }) => verdict === "FAIL").length;
console.log(`${results.length} results, ${failed} failed`);
process.exit(failed > 0 || failure !== null ? 1 : 0);

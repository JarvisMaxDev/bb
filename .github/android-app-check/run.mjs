import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  createWriteStream,
  mkdirSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs, promisify } from "node:util";
import { startBb } from "./bb.mjs";
import { FILE_SHA256, startGate } from "./gate.mjs";

const { values: options } = parseArgs({
  options: {
    apk: { type: "string" },
    device: { type: "string" },
    interface: { default: "real", type: "string" },
    maestro: { default: "maestro", type: "string" },
    only: { default: "", type: "string" },
    out: { type: "string" },
    port: { default: "48886", type: "string" },
    tries: { default: "2", type: "string" },
  },
});
const APP = "app.getbb.mobile";
const firstPort = Number(options.port);
const run = promisify(execFile);
const out = resolve(options.out);
const flows = join(import.meta.dirname, "flows");
const real = options.interface === "real";
const android = options.apk !== undefined;
mkdirSync(out, { recursive: true });

async function adb(...args) {
  const { stdout } = await run("adb", args, {
    encoding: "buffer",
    maxBuffer: 64 * 1024 * 1024,
    timeout: 120_000,
  });
  return stdout;
}

const servers = {};
const gates = {};
const gateServer = { a: "a", b: "b", c: "a" };
let lastCode = null;

const query = (value) => new URLSearchParams(value).toString();
function gateOf(args) {
  const gate = gates[args.gate];
  if (gate === undefined) throw new Error(`no gate ${args.gate}`);
  return gate;
}

const calls = {
  async link(args) {
    if (args.gate === "none") return { link: (await servers.a.pair()).appLink };
    const gate = gateOf(args);
    const server = servers[gateServer[args.gate]];
    const { code } = await server.pair();
    if (args.mode !== undefined || args.page === "check") {
      gate.set({
        mode: args.mode,
        stub: args.page === "check" ? true : undefined,
      });
    }
    gate.clear();
    const key = servers[args.key ?? gateServer[args.gate]].key;
    return {
      link: `bb://settings/servers/add?${query({ serverUrl: gate.origin, code, key })}`,
    };
  },
  async typed(args) {
    if (args.url !== undefined) return { url: args.url };
    const gate = gateOf(args);
    const { host } = new URL(gate.origin);
    if (args.keep !== undefined) return { address: `.*${host}.*` };
    if (args.mode !== undefined) gate.set({ mode: args.mode });
    gate.clear();
    lastCode = (await servers[gateServer[args.gate]].pair()).code;
    return { code: lastCode, url: `${args.scheme ?? "https"}://${host}` };
  },
  set(args) {
    const gate = gateOf(args);
    gate.set({ mode: args.mode });
    gate.clear();
    return {};
  },
  hangup(args) {
    gateOf(args).hangUp();
    return {};
  },
  expect(args) {
    const gate = gateOf(args);
    const { log } = gate;
    const seen = log.map(
      ({ method, secure, server, url }) =>
        `${server} ${secure ? "tls" : "http"} ${method} ${url.split("?")[0]}`,
    );
    const fail = (message) => {
      throw new Error(`${message}: ${seen.slice(0, 12).join("; ") || "none"}`);
    };
    if (args.reset !== undefined) gate.clear();
    if (args.none !== undefined && log.length > 0) fail("unexpected requests");
    if (args.some !== undefined && !log.some(({ cookie }) => cookie)) {
      fail("no signed-in page request");
    }
    if (args.plain === "0" && log.some(({ secure }) => !secure)) {
      fail("unencrypted requests");
    }
    if (args.code === "0") {
      if (!log.some(({ server }) => server === "other")) {
        fail("the server in between saw nothing");
      }
      const plainCode = lastCode.replaceAll("-", "");
      if (
        log.some(({ body, url }) =>
          `${body} ${url}`.replaceAll("-", "").includes(plainCode),
        )
      ) {
        fail("the code reached the server in between");
      }
    }
    return {};
  },
  async saved() {
    if (!android) return {};
    const path = "/sdcard/Download/bb-check.bin";
    for (let tries = 0; tries < 30; tries += 1) {
      const file = await adb("exec-out", "cat", path);
      if (createHash("sha256").update(file).digest("hex") === FILE_SHA256) {
        await adb("shell", "rm", "-f", path);
        return {};
      }
      await delay(1000);
    }
    throw new Error("the file was not saved");
  },
};

const notes = [];
const control = http.createServer((request, reply) => {
  request.resume();
  request.on("end", async () => {
    const url = new URL(request.url, "http://control");
    const name = url.pathname.slice(1);
    try {
      const result = await calls[name](Object.fromEntries(url.searchParams));
      notes.push(`ok ${name}${url.search}`);
      reply.end(JSON.stringify(result));
    } catch (error) {
      notes.push(`FAIL ${name}${url.search}: ${error.message}`);
      reply.writeHead(409).end(error.message);
    }
  });
});

async function waitForNetwork({ host, port }) {
  const ask = `(printf 'GET /health HTTP/1.0\\r\\nHost: ${host}:${port}\\r\\n\\r\\n'; sleep 2) | nc -w 3 ${host} ${port} || ping -c 1 -W 2 ${host}`;
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    const answer = await adb("shell", ask).catch(() => Buffer.alloc(0));
    if (/HTTP\/1\.| 1 received/u.test(answer.toString())) return true;
    await delay(2000);
  }
  return false;
}

function maestro(name, attempt) {
  const folder = join(out, `${name}-${attempt}`);
  mkdirSync(folder, { recursive: true });
  const env = {
    CONTROL: `http://127.0.0.1:${control.address().port}`,
    READY: real ? "Ask anything" : "PAGE OK",
    REAL: real ? "1" : "0",
  };
  const child = spawn(
    options.maestro,
    [
      ...(android ? [] : ["--platform", "ios"]),
      ...(options.device === undefined ? [] : ["--device", options.device]),
      "test",
      ...Object.entries(env).flatMap(([key, value]) => [
        "-e",
        `${key}=${value}`,
      ]),
      "--test-output-dir",
      folder,
      join(flows, `${name}.yaml`),
    ],
    { cwd: folder, stdio: ["ignore", "pipe", "pipe"] },
  );
  const log = createWriteStream(join(folder, "maestro.log"));
  child.stdout.pipe(log, { end: false });
  child.stderr.pipe(log, { end: false });
  return new Promise((done) => {
    const timer = setTimeout(() => child.kill("SIGKILL"), 600_000);
    child.once("error", (error) => {
      console.error(error.message);
      done(false);
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      done(code === 0);
    });
  });
}

const results = [];
let failure = null;
try {
  const [a, b] = await Promise.all([
    startBb(firstPort),
    startBb(firstPort + 10),
  ]);
  Object.assign(servers, { a, b });
  let port = firstPort + 15;
  for (const [name, server] of Object.entries(gateServer)) {
    const { host, identity, port: serverPort } = servers[server];
    gates[name] = await startGate({
      host,
      identity,
      port: port++,
      stub: !real,
      target: { host, port: serverPort },
    });
  }
  await new Promise((done) => control.listen(0, "127.0.0.1", done));
  if (android) {
    console.log(`network ready: ${await waitForNetwork(a)}`);
    await adb("install", "-r", resolve(options.apk));
  }
  const names = readdirSync(flows)
    .filter((file) => file.endsWith(".yaml") && file.includes(options.only))
    .map((file) => file.slice(0, -".yaml".length))
    .filter((name) => real || !name.endsWith("-direct"))
    .sort();
  for (const name of names) {
    let ok = false;
    for (let attempt = 1; !ok && attempt <= Number(options.tries); attempt++) {
      for (const gate of Object.values(gates)) {
        gate.set({ mode: "real", stub: !real });
        gate.clear();
      }
      notes.length = 0;
      if (android) await adb("logcat", "-c").catch(() => {});
      const started = Date.now();
      ok = await maestro(name, attempt);
      const seconds = Math.round((Date.now() - started) / 1000);
      const folder = join(out, `${name}-${attempt}`);
      const problem = notes.filter((line) => line.startsWith("FAIL"));
      results.push({ attempt, name, ok, problem, seconds });
      console.log(
        `${ok ? "ok  " : "FAIL"} ${name}, try ${attempt}, ${seconds} s ${problem.join(" | ")}`,
      );
      writeFileSync(join(folder, "control.txt"), `${notes.join("\n")}\n`);
      if (ok || !android) continue;
      writeFileSync(
        join(folder, "screen.png"),
        await adb("exec-out", "screencap", "-p").catch(() => ""),
      );
      writeFileSync(
        join(folder, "logcat.txt"),
        await adb("logcat", "-d").catch(() => ""),
      );
      await adb("shell", "am", "force-stop", APP).catch(() => {});
    }
  }
} catch (error) {
  failure = error;
  console.error(error);
}
for (const gate of Object.values(gates)) gate.stop();
for (const server of Object.values(servers)) server.stop();
control.close();
writeFileSync(
  join(out, "results.json"),
  `${JSON.stringify(results, null, 2)}\n`,
);
const passed = new Set(results.filter(({ ok }) => ok).map(({ name }) => name));
const failed = new Set(
  results.filter(({ name }) => !passed.has(name)).map(({ name }) => name),
);
console.log(`${passed.size} flows passed, ${failed.size} failed`);
process.exit(failure !== null || passed.size === 0 || failed.size > 0 ? 1 : 0);

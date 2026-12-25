import { execFile, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import tls from "node:tls";
import { parseArgs, promisify } from "node:util";

const { values: options } = parseArgs({
  options: {
    "electron-arg": { type: "string", multiple: true, default: [] },
    "install-service": { type: "boolean", default: false },
    keep: { type: "boolean", default: false },
    only: { type: "string", default: "" },
    out: { type: "string" },
    port: { type: "string", default: "48886" },
    repo: { type: "string", default: resolve(import.meta.dirname, "..", "..") },
  },
});

const run = promisify(execFile);
const windows = process.platform === "win32";
const realService = windows || options["install-service"];
const repo = resolve(options.repo);
const packageDist = join(repo, "packages", "bb-app", "dist");
const launcherEntry = join(packageDist, "bb-app.js");
const cliEntry = join(packageDist, "bb.js");
const port = Number(options.port);
const local = `http://127.0.0.1:${port}`;
const work = mkdtempSync(join(tmpdir(), "bb-lan-tls-"));
const out = resolve(options.out ?? join(work, "out"));
const isolatedHome = join(work, "home");
mkdirSync(isolatedHome, { recursive: true });
mkdirSync(out, { recursive: true });

const results = [];
const addresses = new Set();
const children = new Set();

function hide(value) {
  let text = String(value)
    .replace(/bbde_[\w-]+/gu, "<enrollment>")
    .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/gu, "<email>")
    .replace(/code=[^&"'\s]+/gu, "code=<code>")
    .replace(/\b[A-Z0-9]{5}-[A-Z0-9]{5}\b/gu, "<code>")
    .replaceAll(work, "<work>")
    .replaceAll(homedir(), "<home>");
  for (const address of addresses) text = text.replaceAll(address, "<lan>");
  return text;
}

function log(text) {
  const line = hide(text);
  process.stdout.write(`${line}\n`);
  appendFileSync(join(out, "check.log"), `${line}\n`);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function check(name, action) {
  if (results.length > 0 && !new RegExp(options.only, "u").test(name)) {
    return true;
  }
  const started = Date.now();
  let error = null;
  let note = "";
  try {
    note = (await action()) ?? "";
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
    if (desktop !== null) error += await describeDesktop(desktop);
  }
  results.push({ error, name, note });
  const seconds = ((Date.now() - started) / 1000).toFixed(1);
  log(
    `${error === null ? "PASS" : "FAIL"} ${name} (${seconds}s)${note ? `: ${note}` : ""}`,
  );
  if (error !== null) log(`     ${error.slice(0, 3000)}`);
  return error === null;
}

async function until(label, timeoutMs, probe) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await probe();
      if (last) return last;
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    await delay(500);
  }
  throw new Error(`Timed out waiting for ${label}; last: ${String(last)}`);
}

function baseEnv(extra) {
  const inherited = Object.entries(process.env).filter(
    ([name]) => !/^(?:BB|CLAUDE|CODEX)_/iu.test(name),
  );
  const env = {
    ...Object.fromEntries(inherited),
    BB_TELEMETRY: "false",
    NO_COLOR: "1",
    ...extra,
  };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.NODE_OPTIONS;
  return env;
}

function isolatedEnv(extra) {
  return baseEnv({ HOME: isolatedHome, USERPROFILE: isolatedHome, ...extra });
}

async function command(file, args, settings = {}) {
  try {
    const { stdout, stderr } = await run(file, args, {
      cwd: work,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
      timeout: 120_000,
      windowsHide: true,
      ...settings,
    });
    return { code: 0, stderr, stdout, text: stdout + stderr };
  } catch (error) {
    const stdout = error.stdout ?? "";
    const stderr = error.stderr ?? "";
    return {
      code: typeof error.code === "number" ? error.code : 1,
      stderr,
      stdout,
      text: `${stdout}${stderr}${error.killed ? "\n(timed out)" : ""}`,
    };
  }
}

function cli(url, dataDir, ...args) {
  return command(process.execPath, [cliEntry, ...args], {
    env: isolatedEnv({ BB_DATA_DIR: dataDir, BB_SERVER_URL: url }),
  });
}

async function mustCli(url, dataDir, ...args) {
  const result = await cli(url, dataDir, ...args);
  assert(
    result.code === 0,
    `bb ${args.join(" ")} exited ${result.code}: ${result.text}`,
  );
  return result;
}

async function cliJson(url, dataDir, ...args) {
  return JSON.parse((await mustCli(url, dataDir, ...args, "--json")).stdout);
}

function startNode(name, args, env) {
  const file = join(work, `${name}.log`);
  const child = spawn(process.execPath, args, {
    cwd: work,
    detached: !windows,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  child.stdout.on("data", (chunk) => appendFileSync(file, chunk));
  child.stderr.on("data", (chunk) => appendFileSync(file, chunk));
  children.add(child);
  child.once("exit", () => children.delete(child));
  return child;
}

async function stopTree(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise((done) => child.once("exit", done));
  if (windows) {
    await command("taskkill", ["/pid", String(child.pid), "/T", "/F"]);
  } else {
    try {
      process.kill(-child.pid, "SIGTERM");
    } catch {
      child.kill("SIGTERM");
    }
  }
  await Promise.race([exited, delay(20_000)]);
}

function httpStatus(url) {
  return new Promise((done, fail) => {
    const request = http.get(url, { agent: false, timeout: 5_000 }, (reply) => {
      reply.resume();
      done(reply.statusCode);
    });
    request.once("timeout", () => request.destroy(new Error("timed out")));
    request.once("error", fail);
  });
}

async function startServer(name) {
  const dataDir = join(work, name);
  const child = startNode(
    name,
    [
      launcherEntry,
      "--data-dir",
      dataDir,
      "--server-port",
      String(port),
      "--host-daemon-port",
      String(port + 1),
      "--bundled",
    ],
    isolatedEnv({ NODE_ENV: "production" }),
  );
  await until(`${name} /health`, 180_000, async () => {
    if (child.exitCode !== null) {
      throw new Error(`the server exited with ${child.exitCode}`);
    }
    return (await httpStatus(`${local}/health`)) === 200;
  });
  return { child, dataDir };
}

async function stopServer(server) {
  await stopTree(server.child);
  await until("the server to stop", 30_000, () =>
    httpStatus(`${local}/health`).then(
      () => false,
      () => true,
    ),
  );
}

async function configureServer(server) {
  const admin = (...args) => mustCli(local, server.dataDir, ...args);
  await admin(
    "settings",
    "general",
    "onboardingCompletedAt",
    String(Date.now()),
  );
  await admin("settings", "experiment", "serverRoutes", "true");
  await admin("server", "access", "add", "local-network");
  await admin("access", "require-sign-in", "on");
}

function serverCertificateKey(address) {
  return new Promise((done, fail) => {
    const socket = tls.connect(
      { host: address, port, rejectUnauthorized: false, timeout: 10_000 },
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

function pairing(server) {
  return cliJson(local, server.dataDir, "access", "pair");
}

function machines(server) {
  return cliJson(local, server.dataDir, "machine", "list");
}

async function machineState(server, id) {
  const machine = (await machines(server)).find((entry) => entry.id === id);
  return {
    connected: machine?.status === "connected",
    plain: machine?.route?.plainHttp === true,
    route: machine?.route?.displayName ?? null,
  };
}

function runInstallCommand(text, home) {
  if (windows) {
    return command(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", text],
      { env: baseEnv({}), timeout: 900_000 },
    );
  }
  mkdirSync(home, { recursive: true });
  return command("sh", ["-c", text], {
    env: baseEnv(
      realService ? {} : { BB_INSTALL_SKIP_SERVICE: "1", HOME: home },
    ),
    timeout: 900_000,
  });
}

function pinnedFetch(origin, path, headers, serverKey) {
  const { hostname } = new URL(origin);
  return new Promise((done, fail) => {
    const socket = tls.connect(
      { host: hostname, port, rejectUnauthorized: false },
      () => {
        const { publicKey } = new X509Certificate(
          socket.getPeerCertificate(true).raw,
        );
        const key = createHash("sha256")
          .update(publicKey.export({ format: "der", type: "spki" }))
          .digest("base64");
        if (key !== serverKey) {
          socket.destroy();
          fail(new Error("the server key does not match"));
          return;
        }
        const request = http.get(
          {
            createConnection: () => socket,
            headers,
            host: hostname,
            path,
            port,
          },
          (reply) => {
            let body = "";
            reply.setEncoding("utf8");
            reply.on("data", (chunk) => (body += chunk));
            reply.on("end", () =>
              reply.socket === socket && socket.encrypted
                ? done({ body, status: reply.statusCode })
                : fail(new Error("the reply did not come over TLS")),
            );
          },
        );
        request.once("error", fail);
      },
    );
    socket.once("error", fail);
  });
}

function readIfPresent(path) {
  return existsSync(path) ? readFileSync(path, "utf8") : "";
}

function logsUnder(directory) {
  if (!existsSync(directory)) return "";
  return readdirSync(directory)
    .filter((name) => name.endsWith(".log"))
    .map((name) => readFileSync(join(directory, name), "utf8"))
    .join("\n");
}

const desktopRequire = createRequire(
  join(repo, "apps", "desktop", "package.json"),
);
const { _electron } = createRequire(
  join(repo, "tests", "render-invariants", "package.json"),
)("playwright-core");

async function launchDesktop() {
  const profile = join(work, "desktop");
  mkdirSync(join(profile, "ud"), { recursive: true });
  const app = await _electron.launch({
    args: [
      `--user-data-dir=${join(profile, "ud")}`,
      "--use-mock-keychain",
      ...options["electron-arg"],
      ".",
    ],
    cwd: join(repo, "apps", "desktop"),
    env: isolatedEnv({
      BB_DATA_DIR: join(profile, "data"),
      BB_DESKTOP_NODE_EXEC_PATH: process.execPath,
      BB_HOST_DAEMON_PORT: String(port + 111),
      BB_SERVER_PORT: String(port + 110),
      BB_SERVER_URL: `http://127.0.0.1:${port + 110}`,
    }),
    executablePath: desktopRequire("electron"),
    timeout: 120_000,
  });
  app
    .process()
    .stderr.on("data", (chunk) =>
      appendFileSync(join(work, "desktop.log"), chunk),
    );
  await app.firstWindow({ timeout: 120_000 });
  return app;
}

async function closeDesktop(app) {
  const child = app.process();
  await Promise.race([app.close().catch(() => undefined), delay(20_000)]);
  if (child.exitCode === null && child.signalCode === null) {
    if (windows) {
      await command("taskkill", ["/pid", String(child.pid), "/T", "/F"]);
    } else {
      child.kill("SIGKILL");
    }
  }
}

async function findWindow(app, selector, present) {
  for (const window of app.windows()) {
    const count = await window
      .locator(selector)
      .count()
      .catch(() => null);
    if (count !== null && count > 0 === present) return window;
  }
  return null;
}

const dialogWindow = (app) => findWindow(app, "input[name=url]", true);
const mainWindow = (app) => findWindow(app, "input[name=url]", false);

async function clickMenu(app, label) {
  return app.evaluate(({ Menu }, wanted) => {
    const find = (menu) => {
      for (const item of menu.items) {
        if (item.label === wanted) return item;
        const nested = item.submenu ? find(item.submenu) : null;
        if (nested) return nested;
      }
      return null;
    };
    const item = find(Menu.getApplicationMenu());
    item?.click();
    return item !== null;
  }, label);
}

async function describeDesktop(app) {
  const lines = [];
  for (const [index, window] of app.windows().entries()) {
    const file = `desktop-failure-${results.length}-${index}.png`;
    const text = await windowText(window).catch((error) => error.message);
    lines.push(
      `\n  window ${window.url().slice(0, 80)}: ${text.slice(0, 300)}`,
    );
    await window
      .screenshot({ path: join(out, file), timeout: 5_000 })
      .catch(() => undefined);
  }
  return lines.join("");
}

async function windowText(window) {
  return (await window.locator("body").innerText()).replace(/\s+/gu, " ");
}

function connectedPage(app, origin) {
  return until("the page of the encrypted bb", 90_000, async () => {
    const window = await mainWindow(app);
    if (window === null || new URL(window.url()).origin !== origin) {
      return false;
    }
    const state = await window.evaluate(async () => {
      const projects = await fetch("/api/v1/projects").then(
        (reply) => reply.status,
      );
      const socket = await new Promise((done) => {
        const ws = new WebSocket(`${location.origin.replace("http", "ws")}/ws`);
        ws.onopen = () => {
          ws.close();
          done("open");
        };
        ws.onerror = () => done("error");
        setTimeout(() => done("timeout"), 5_000);
      });
      return { projects, secure: window.isSecureContext, socket };
    });
    assert(
      state.projects === 200 && state.socket === "open",
      JSON.stringify(state),
    );
    return { state, window };
  });
}

let server;
let other;
let desktop = null;
let installed = null;
let pinnedDaemon = null;
let lanHttps;
let lanHttp;
let lanHost;
let serverKey;

async function scenario() {
  log(
    `${process.platform} ${process.arch}, Node ${process.version}, machine service: ${realService ? "yes" : "no"}`,
  );

  const started = await check("server starts and is configured", async () => {
    server = await startServer("server-a");
    await configureServer(server);
    const link = await until(
      "the local network sign-in link",
      30_000,
      async () => (await pairing(server)).link,
    );
    const url = new URL(link);
    const key = new URLSearchParams(
      `${url.search.slice(1)}&${url.hash.replace(/^#\/?\??/u, "")}`,
    ).get("key");
    lanHost = url.hostname;
    addresses.add(lanHost);
    lanHttps = `https://${lanHost}:${port}`;
    lanHttp = `http://${lanHost}:${port}`;
    serverKey = await serverCertificateKey(lanHost);
    assert(
      key !== null &&
        key.replaceAll("-", "+").replaceAll("_", "/").replace(/=+$/u, "") ===
          serverKey.replace(/=+$/u, ""),
      `the link does not carry the key of the served certificate: ${link}`,
    );
    return "the link carries the SHA-256 of the served public key";
  });
  if (!started) return;

  await check("one port answers TLS and marked plain HTTP", async () => {
    const encrypted = await pinnedFetch(lanHttps, "/health", {}, serverKey);
    const plain = await httpStatus(`${lanHttp}/health`);
    assert(
      encrypted.status === 200 && plain === 200,
      `TLS ${encrypted.status}, HTTP ${plain}`,
    );
  });

  const client = join(work, "cli-link");
  await check("CLI signs in with a link and works over TLS", async () => {
    const { link } = await pairing(server);
    await mustCli(local, client, "access", "login", link, "--label", "ci-link");
    const session = await cliJson(lanHttps, client, "access", "status");
    assert(session.via === "credential", JSON.stringify(session));
    await mustCli(lanHttps, client, "machine", "list");
  });

  await check("CLI signs in with a typed code and learns the key", async () => {
    const { code } = await pairing(server);
    const dataDir = join(work, "cli-code");
    const { text } = await mustCli(
      lanHttp,
      dataDir,
      "access",
      "login",
      "--code",
      code,
      "--label",
      "ci-code",
    );
    assert(text.includes("The connection is encrypted"), text);
    await mustCli(lanHttps, dataDir, "machine", "list");
  });

  await check("CLI refuses a wrong code and stores nothing", async () => {
    const dataDir = join(work, "cli-wrong");
    const result = await cli(
      lanHttp,
      dataDir,
      "access",
      "login",
      "--code",
      "AAAAA-AAAAA",
    );
    assert(result.code !== 0, "a wrong code was accepted");
    assert(
      !existsSync(join(dataDir, "pinned-servers.json")),
      "a key was stored",
    );
  });

  await check("a machine installs with the shown command", async () => {
    const created = await cliJson(
      local,
      server.dataDir,
      "machine",
      "create",
      "--provider",
      "manual",
      "--no-wait",
    );
    const {
      command: shell,
      windowsCommand,
      windowsNotice,
    } = created.enrollment;
    assert(
      shell.includes("--pinnedpubkey") && shell.includes(lanHttps),
      `the shell command is not pinned: ${shell}`,
    );
    assert(
      windowsCommand?.includes(lanHttp) &&
        windowsNotice?.includes("unencrypted HTTP"),
      `the Windows command is not marked: ${windowsCommand} | ${windowsNotice}`,
    );
    installed = { home: join(work, "machine-home"), id: created.id };
    const result = await runInstallCommand(
      windows ? windowsCommand : shell,
      installed.home,
    );
    writeFileSync(join(out, "install.log"), hide(result.text));
    assert(
      result.code === 0,
      `the installer exited ${result.code}: ${result.text.slice(-2500)}`,
    );
    const state = await until("the installed machine", 120_000, async () => {
      const current = await machineState(server, created.id);
      return current.connected ? current : false;
    });
    assert(
      state.plain === windows,
      `unexpected route: ${JSON.stringify(state)}`,
    );
    const { stdout } = await mustCli(local, server.dataDir, "machine", "list");
    assert(
      stdout.includes("(not encrypted)") === windows,
      `bb machine list marks it wrongly: ${stdout}`,
    );
    return `${state.route}, ${state.plain ? "marked not encrypted" : "encrypted"}`;
  });

  const daemonDir = join(work, "pinned-machine");
  await check("the host daemon joins over TLS with a pinned key", async () => {
    const created = await cliJson(
      local,
      server.dataDir,
      "machine",
      "create",
      "--provider",
      "manual",
      "--no-wait",
    );
    const credential = /bbde_[\w-]+/u.exec(created.enrollment.command)?.[0];
    const script = await pinnedFetch(
      lanHttps,
      "/install.sh",
      { "X-BB-Enrollment": credential },
      serverKey,
    );
    const bundle = /^export BB_ENROLLMENT='(\{.*\})'$/mu.exec(script.body)?.[1];
    assert(bundle !== undefined, "no enrollment bundle in the installer");
    mkdirSync(daemonDir, { recursive: true });
    const enrolled = await command(
      process.execPath,
      [cliEntry, "machine", "enroll", "--bootstrap-env", "BB_ENROLLMENT"],
      { env: isolatedEnv({ BB_DATA_DIR: daemonDir, BB_ENROLLMENT: bundle }) },
    );
    assert(enrolled.code === 0, enrolled.text);
    pinnedDaemon = {
      child: startNode(
        "pinned-machine-daemon",
        [
          launcherEntry,
          "host-daemon",
          "--host-daemon-port",
          String(port + 21),
          "--server-url",
          JSON.parse(bundle).serverUrl,
        ],
        isolatedEnv({ BB_DATA_DIR: daemonDir, NODE_ENV: "production" }),
      ),
      id: created.id,
    };
    const state = await until("the pinned machine", 120_000, async () => {
      const current = await machineState(server, created.id);
      return current.connected ? current : false;
    });
    assert(!state.plain, "the pinned machine uses plain HTTP");
    return `${state.route}, encrypted`;
  });

  await check("desktop adds the server by its link", async () => {
    desktop = await launchDesktop();
    await until("the desktop's own bb", 120_000, async () => {
      const window = await mainWindow(desktop);
      return (
        window?.url().startsWith(`http://127.0.0.1:${port + 110}/`) &&
        (await windowText(window)).length > 0
      );
    });
    await until("the Add Server menu", 60_000, () =>
      clickMenu(desktop, "Add Server…"),
    );
    const dialog = await until("the Add Server dialog", 30_000, () =>
      dialogWindow(desktop),
    );
    const { link } = await pairing(server);
    await dialog.fill("input[name=url]", link);
    await dialog.keyboard.press("Enter").catch(() => undefined);
    const { state, window } = await connectedPage(desktop, lanHttps);
    await delay(3_000);
    await window.screenshot({ path: join(out, "desktop-connected.png") });
    return JSON.stringify(state);
  });
  if (desktop !== null) await closeDesktop(desktop);
  desktop = null;

  await check("another bb takes over the address", async () => {
    await stopServer(server);
    other = await startServer("server-b");
    await configureServer(other);
    assert(
      (await serverCertificateKey(lanHost)) !== serverKey,
      "the second server has the same key",
    );
  });

  await check("CLI refuses the other server", async () => {
    const result = await cli(lanHttps, client, "machine", "list");
    assert(
      result.code !== 0 &&
        result.text.includes("is not the bb this device paired with"),
      `exit ${result.code}: ${result.text}`,
    );
  });

  if (pinnedDaemon !== null) {
    await check("the pinned host daemon refuses the other server", async () => {
      await until("the refusal in the daemon log", 90_000, () =>
        /different server key/iu.test(
          logsUnder(join(daemonDir, "logs")) +
            readIfPresent(join(work, "pinned-machine-daemon.log")),
        ),
      );
      assert(
        !(await machines(other)).some((entry) => entry.id === pinnedDaemon.id),
        "the machine appeared on the other server",
      );
    });
  }

  await check("desktop refuses the other server, then recovers", async () => {
    desktop = await launchDesktop();
    const window = await until("the refusal page", 60_000, async () => {
      const candidate = await mainWindow(desktop);
      return (
        candidate !== null &&
        (await windowText(candidate)).includes(
          "This is not the bb server you added",
        ) &&
        candidate
      );
    });
    await window.screenshot({ path: join(out, "desktop-refused.png") });
    await stopServer(other);
    other = undefined;
    server = await startServer("server-a");
    await window.click('[data-startup-action="retry"]');
    const { state } = await connectedPage(desktop, lanHttps);
    return JSON.stringify(state);
  });
  if (desktop !== null) await closeDesktop(desktop);
  desktop = null;

  if (other !== undefined) {
    await stopServer(other);
    server = await startServer("server-a");
  }

  await check("machines return to their server", async () => {
    for (const machine of [installed, pinnedDaemon]) {
      if (machine === null) continue;
      await until(
        `machine ${machine.id}`,
        120_000,
        async () => (await machineState(server, machine.id)).connected,
      );
    }
  });

  await check("plain HTTP off closes HTTP and keeps TLS", async () => {
    const setting = ["settings", "general", "localNetworkPlainHttpEnabled"];
    await mustCli(local, server.dataDir, ...setting, "false");
    const plain = await until("HTTP to close", 20_000, () =>
      httpStatus(`${lanHttp}/api/v1/projects`).then(
        (status) => status === 403 && `plain HTTP answers ${status}`,
        (error) => error.message,
      ),
    );
    const encrypted = await pinnedFetch(lanHttps, "/health", {}, serverKey);
    assert(encrypted.status === 200, `TLS answers ${encrypted.status}`);
    const { enrollment } = await cliJson(
      local,
      server.dataDir,
      "machine",
      "create",
      "--provider",
      "manual",
      "--no-wait",
    );
    assert(
      enrollment.windowsCommand === null && enrollment.windowsNotice,
      `a Windows command is still offered: ${enrollment.windowsCommand}`,
    );
    if (windows && installed !== null) {
      await until(
        "the plain machine to disconnect",
        60_000,
        async () => !(await machineState(server, installed.id)).connected,
      );
    }
    if (pinnedDaemon !== null) {
      assert(
        (await machineState(server, pinnedDaemon.id)).connected,
        "the pinned machine dropped",
      );
    }
    await mustCli(local, server.dataDir, ...setting, "true");
    if (installed !== null) {
      await until(
        "the installed machine after HTTP is back",
        120_000,
        async () => (await machineState(server, installed.id)).connected,
      );
    }
    return plain;
  });

  if (windows && installed !== null) {
    await check("the Windows machine reconnects by command", async () => {
      const stopped = await command(process.execPath, [
        join(
          homedir(),
          ".bb-machines",
          `${lanHost}-${port}`,
          "install-machine-windows.mjs",
        ),
        "--stop",
        "--host-id",
        installed.id,
      ]);
      assert(stopped.code === 0, stopped.text);
      await until(
        "the stopped machine to disconnect",
        60_000,
        async () => !(await machineState(server, installed.id)).connected,
      );
      const again = await cliJson(
        local,
        server.dataDir,
        "machine",
        "reconnect",
        installed.id,
      );
      assert(
        again.windowsCommand?.includes(lanHttp) && again.windowsNotice,
        "the reconnect command is not marked",
      );
      const result = await runInstallCommand(again.windowsCommand);
      writeFileSync(join(out, "reconnect.log"), hide(result.text));
      assert(result.code === 0, result.text.slice(-2500));
      await until(
        "the machine",
        120_000,
        async () => (await machineState(server, installed.id)).connected,
      );
    });
    await check("the Windows machine uninstalls", async () => {
      const dataDir = join(homedir(), ".bb-machines", `${lanHost}-${port}`);
      const key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
      const before = await command("reg.exe", ["query", key]);
      assert(before.text.includes("bb-host-daemon-"), "no sign-in entry");
      const result = await command(process.execPath, [
        join(dataDir, "install-machine-windows.mjs"),
        "--uninstall",
        "--host-id",
        installed.id,
      ]);
      assert(result.code === 0, result.text);
      const after = await command("reg.exe", ["query", key]);
      assert(!after.text.includes("bb-host-daemon-"), "an entry is left");
      assert(!existsSync(dataDir), "the machine directory is left");
    });
  }
}

async function stopInstalledUnix() {
  if (windows || installed === null) return;
  const machinesDir = join(
    realService ? homedir() : installed.home,
    ".bb-machines",
  );
  if (!existsSync(machinesDir)) return;
  for (const name of readdirSync(machinesDir)) {
    const directory = join(machinesDir, name);
    if (readIfPresent(join(directory, "host-id")).trim() !== installed.id) {
      continue;
    }
    if (realService) return;
    const pid = Number(readIfPresent(join(directory, "install-daemon.pid")));
    if (Number.isInteger(pid) && pid > 1) {
      const { stdout } = await command("ps", ["-o", "args=", "-p", `${pid}`]);
      if (stdout.includes("host-daemon")) process.kill(pid, "SIGTERM");
    }
  }
}

function saveLogs() {
  const sources = {
    "desktop-stderr.log": readIfPresent(join(work, "desktop.log")),
    "pinned-daemon.log":
      readIfPresent(join(work, "pinned-machine-daemon.log")) +
      logsUnder(join(work, "pinned-machine", "logs")),
    "server-a.log":
      readIfPresent(join(work, "server-a.log")) +
      logsUnder(join(work, "server-a", "logs")),
    "server-b.log":
      readIfPresent(join(work, "server-b.log")) +
      logsUnder(join(work, "server-b", "logs")),
  };
  for (const [name, text] of Object.entries(sources)) {
    writeFileSync(join(out, name), hide(text));
  }
}

try {
  await scenario();
} catch (error) {
  results.push({ error: String(error?.stack ?? error), name: "scenario" });
  log(`FAIL scenario: ${error?.stack ?? error}`);
} finally {
  if (desktop !== null) await closeDesktop(desktop);
  await stopInstalledUnix().catch((error) => log(`cleanup: ${error.message}`));
  for (const child of children) await stopTree(child);
  saveLogs();
}

const failed = results.filter(({ error }) => error !== null);
const summary = [
  `### ${process.platform} ${process.arch}: ${results.length - failed.length} of ${results.length} passed`,
  "",
  "| Check | Result |",
  "| --- | --- |",
  ...results.map(({ error, name, note }) =>
    `| ${name} | ${error === null ? `pass${note ? `: ${note}` : ""}` : `**fail**: ${error.slice(0, 400)}`} |`.replace(
      /[\r\n]+/gu,
      " ",
    ),
  ),
  "",
].join("\n");
writeFileSync(join(out, "summary.md"), hide(summary));
if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, hide(summary));
}
log(`${results.length - failed.length} of ${results.length} passed`);
if (!options.keep) {
  try {
    rmSync(work, {
      force: true,
      maxRetries: 20,
      recursive: true,
      retryDelay: 500,
    });
  } catch (error) {
    log(`could not remove the work directory: ${error.message}`);
  }
}
process.exit(failed.length === 0 ? 0 : 1);

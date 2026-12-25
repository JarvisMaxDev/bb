import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HostDaemonServerRoutes } from "@bb/host-daemon-contract";
import { ServerKeyMismatchError } from "@bb/config/pinned-tls";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { HostDaemonLogger } from "./logger.js";
import {
  ServerRouteResolver,
  persistServerRoutes,
  readPersistedServerRoutes,
} from "./server-routes.js";

const LAN = "http://192.168.1.5:38886";
const TAILNET = "https://studio.tail1234.ts.net";
const RELAY = "https://owner.getbb.app";
const SERVER_ID = "srv_test";

const SERVER_ROUTES: HostDaemonServerRoutes = {
  serverId: SERVER_ID,
  routes: [
    {
      providerId: "local-network",
      kind: "local-network",
      url: LAN,
      headers: {},
      serverKey: null,
    },
    {
      providerId: "tailscale",
      kind: "private-overlay",
      url: TAILNET,
      headers: {},
      serverKey: null,
    },
    {
      providerId: "connect",
      kind: "relay",
      url: RELAY,
      headers: { "x-bb-connect-machine": "bbcm_machine" },
      serverKey: null,
    },
  ],
};

interface RouteBehavior {
  answer: boolean;
  delayMs?: number;
  serverId?: string;
}

function createLogger() {
  return {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
  } satisfies HostDaemonLogger;
}

function createNetwork(initial: Record<string, RouteBehavior>) {
  const behavior = new Map(Object.entries(initial));
  const probes: string[] = [];
  const probeHeaders = new Map<string, unknown>();
  const fetchFn = vi.fn(async (input: URL, init: RequestInit) => {
    const origin = input.origin;
    probes.push(origin);
    probeHeaders.set(origin, init.headers);
    const route = behavior.get(origin) ?? { answer: false };
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(resolve, route.delayMs ?? 0);
      init.signal?.addEventListener("abort", () => {
        clearTimeout(timer);
        reject(new Error("aborted"));
      });
    });
    if (!route.answer) throw new Error("connect ECONNREFUSED");
    return Response.json({ ok: true, serverId: route.serverId ?? SERVER_ID });
  });
  return {
    fetchFn,
    probes,
    probeHeaders,
    set(origin: string, next: RouteBehavior) {
      behavior.set(origin, next);
    },
  };
}

function learn(
  resolver: ServerRouteResolver,
  serverRoutes: HostDaemonServerRoutes,
): void {
  resolver.learn(serverRoutes, resolver.connection());
}

function createResolver(network: ReturnType<typeof createNetwork>) {
  const resolver = new ServerRouteResolver({
    anchorUrl: RELAY,
    anchorHeaders: { "x-bb-connect-machine": "bbcm_machine" },
    persisted: null,
    logger: createLogger(),
    fetchFn: network.fetchFn,
  });
  learn(resolver, SERVER_ROUTES);
  return resolver;
}

describe("ServerRouteResolver", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  describe("with server keys", () => {
    const KEY = `${"A".repeat(43)}=`;
    const OTHER_KEY = `${"B".repeat(42)}A=`;
    const LAN_TLS = "https://192.168.1.5:38886";
    const PUBLIC = "https://bb.example.com";

    function lanRoute(url: string, serverKey: string | null) {
      return {
        providerId: "local-network",
        kind: "local-network" as const,
        url,
        headers: {},
        serverKey,
      };
    }

    const offered = (serverKey: string): HostDaemonServerRoutes => ({
      serverId: SERVER_ID,
      routes: [lanRoute(LAN_TLS, serverKey), lanRoute(LAN, null)],
    });

    function resolverAt(
      anchorUrl: string,
      options: {
        anchorServerKey?: string;
        network?: ReturnType<typeof createNetwork>;
      } = {},
    ) {
      const logger = createLogger();
      const persist = vi.fn(async () => {});
      const network = options.network ?? createNetwork({});
      const resolver = new ServerRouteResolver({
        anchorUrl,
        anchorHeaders: {},
        anchorServerKey: options.anchorServerKey,
        persisted: null,
        persist,
        logger,
        fetchFn: network.fetchFn,
      });
      const urls = () => resolver.candidates().map(({ url }) => url);
      return { logger, persist, resolver, urls };
    }

    it("learns the key over HTTPS and then stops offering HTTP", async () => {
      const network = createNetwork({
        [LAN_TLS]: { answer: true },
        [LAN]: { answer: true },
        [PUBLIC]: { answer: true },
      });
      const { resolver, urls } = resolverAt(PUBLIC, { network });
      learn(resolver, offered(KEY));
      expect(urls()).toEqual([LAN_TLS, PUBLIC]);
      expect(resolver.knownServers()).toEqual([
        { serverKey: KEY, serverUrl: LAN_TLS },
      ]);
      const selected = resolver.select();
      await vi.runAllTimersAsync();
      expect((await selected).url).toBe(LAN_TLS);
      expect(network.probes).not.toContain(LAN);
    });

    it("uses no HTTP route of any kind once it knows a key", () => {
      const { resolver, urls } = resolverAt(PUBLIC);
      learn(resolver, {
        serverId: SERVER_ID,
        routes: [
          ...offered(KEY).routes,
          {
            ...lanRoute("http://100.64.0.5:38886", null),
            kind: "private-overlay",
          },
        ],
      });
      expect(urls()).toEqual([LAN_TLS, PUBLIC]);
    });

    it("doesn't hand the connect credential to an HTTP address once it knows a key", () => {
      const relay = (url: string) => ({
        ...lanRoute(url, null),
        kind: "relay" as const,
        headers: { "x-bb-connect-machine": "bbcm_machine" },
      });
      const gate = (url: string, known: boolean) => {
        const { resolver } = resolverAt(PUBLIC);
        learn(resolver, {
          serverId: SERVER_ID,
          routes: [...(known ? offered(KEY).routes : []), relay(url)],
        });
        return resolver.connectGate()?.serverUrl ?? null;
      };
      expect(gate("http://192.0.2.7", false)).toBe("http://192.0.2.7");
      expect(gate("http://192.0.2.7", true)).toBeNull();
      expect(gate(RELAY, true)).toBe(RELAY);
    });

    it("sends downloads for a server move over an encrypted route when the enrollment address is HTTP", async () => {
      const network = createNetwork({
        [LAN]: { answer: false },
        [PUBLIC]: { answer: true },
      });
      const { resolver } = resolverAt(LAN, { network });
      const publicRoute = {
        ...lanRoute(PUBLIC, null),
        kind: "custom" as const,
      };
      learn(resolver, { serverId: SERVER_ID, routes: [publicRoute] });
      expect(resolver.enrollmentTarget().url).toBe(LAN);
      const selected = resolver.select();
      await vi.runAllTimersAsync();
      expect((await selected).url).toBe(PUBLIC);
      resolver.learn(
        {
          serverId: SERVER_ID,
          routes: [...offered(KEY).routes, publicRoute],
        },
        { serverKey: null, url: PUBLIC, verified: true },
      );
      expect(resolver.enrollmentTarget().url).toBe(PUBLIC);
    });

    it("doesn't accept a key that arrives over unencrypted HTTP", () => {
      const { logger, resolver, urls } = resolverAt(LAN);
      learn(resolver, offered(KEY));
      expect(resolver.knownServers()).toEqual([]);
      expect(urls()).toEqual([LAN]);
      expect(logger.info).toHaveBeenCalledWith(
        expect.anything(),
        expect.stringContaining("Reconnect the machine"),
      );
    });

    it("keeps to the key from the install command when the server offers another", () => {
      const { logger, resolver, urls } = resolverAt(LAN_TLS, {
        anchorServerKey: KEY,
      });
      learn(resolver, offered(OTHER_KEY));
      expect(urls()).toEqual([LAN_TLS]);
      expect(resolver.knownServers()).toEqual([
        { serverKey: KEY, serverUrl: LAN_TLS },
      ]);
      expect(logger.warn).toHaveBeenCalledWith(
        expect.anything(),
        expect.stringContaining("different server key"),
      );
    });

    it("learns the key at the enrollment address first when only HTTP carried it", async () => {
      const network = createNetwork({
        [LAN]: { answer: true },
        [PUBLIC]: { answer: true },
      });
      const { resolver, urls } = resolverAt(PUBLIC, { network });
      learn(resolver, {
        serverId: SERVER_ID,
        routes: [lanRoute(LAN, null)],
      });
      const first = resolver.select();
      await vi.runAllTimersAsync();
      expect((await first).url).toBe(LAN);

      learn(resolver, offered(KEY));
      expect(resolver.knownServers()).toEqual([]);
      expect(urls()).toEqual([PUBLIC, LAN]);
      const second = resolver.select();
      await vi.runAllTimersAsync();
      expect((await second).url).toBe(PUBLIC);

      learn(resolver, offered(KEY));
      expect(urls()).toEqual([LAN_TLS, PUBLIC]);
    });

    it("judges a key by the connection that delivered it, not by the route left after it", async () => {
      const network = createNetwork({
        [LAN]: { answer: true },
        [PUBLIC]: { answer: false },
      });
      const { resolver, urls } = resolverAt(PUBLIC, { network });
      learn(resolver, { serverId: SERVER_ID, routes: [lanRoute(LAN, null)] });
      const selected = resolver.select();
      await vi.runAllTimersAsync();
      expect((await selected).url).toBe(LAN);
      const plainHttp = resolver.connection();

      resolver.learn({ serverId: SERVER_ID, routes: [] }, plainHttp);
      resolver.learn(offered(OTHER_KEY), plainHttp);

      expect(resolver.knownServers()).toEqual([]);
      expect(urls()).not.toContain(LAN_TLS);
    });

    it("doesn't fall back to HTTP when an unverified route offers another key", () => {
      const { resolver, urls } = resolverAt(LAN_TLS, { anchorServerKey: KEY });
      resolver.learn(offered(OTHER_KEY), {
        serverKey: null,
        url: PUBLIC,
        verified: false,
      });
      expect(urls()).toEqual([LAN_TLS]);
    });

    it("reports each foreign key once and says how to reconnect", () => {
      const { logger, resolver } = resolverAt(LAN_TLS, {
        anchorServerKey: KEY,
      });
      const error = new TypeError("fetch failed", {
        cause: new ServerKeyMismatchError({
          address: { hostname: "192.168.1.5", port: 38886 },
          expectedKey: KEY,
          presentedKey: OTHER_KEY,
        }),
      });
      expect(resolver.reportServerKeyMismatch(error)).not.toBeNull();
      resolver.reportServerKeyMismatch(error);
      expect(logger.error).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ presentedServerKey: OTHER_KEY }),
        expect.stringContaining("Settings → Machines"),
      );
      expect(resolver.reportServerKeyMismatch(new Error("other"))).toBeNull();
    });
  });

  it("matches the enrollment URL to its learned route and reports that route", () => {
    const resolver = createResolver(createNetwork({}));
    expect(resolver.active()).toEqual({
      url: RELAY,
      headers: { "x-bb-connect-machine": "bbcm_machine" },
      route: { providerId: "connect", kind: "relay" },
    });
    expect(resolver.candidates().map((route) => route.url)).toEqual([
      LAN,
      TAILNET,
      RELAY,
    ]);
  });

  it("keeps the enrollment headers when a learned route has the enrollment URL", () => {
    const anchorUrl = "https://bb.example.com";
    const resolver = new ServerRouteResolver({
      anchorUrl,
      anchorHeaders: { "X-Api-Key": "gateway_key" },
      persisted: null,
      logger: createLogger(),
      fetchFn: createNetwork({}).fetchFn,
    });
    learn(resolver, {
      serverId: SERVER_ID,
      routes: [
        {
          providerId: "direct",
          kind: "custom",
          url: anchorUrl,
          headers: {},
          serverKey: null,
        },
      ],
    });
    expect(resolver.active()).toEqual({
      url: anchorUrl,
      headers: { "X-Api-Key": "gateway_key" },
      route: { providerId: "direct", kind: "custom" },
    });
  });

  it("picks the best-ranked route that answers within its head start", async () => {
    const network = createNetwork({
      [LAN]: { answer: true, delayMs: 400 },
      [TAILNET]: { answer: true, delayMs: 10 },
      [new URL(RELAY).origin]: { answer: true, delayMs: 10 },
    });
    const resolver = createResolver(network);
    const selected = resolver.select();
    await vi.advanceTimersByTimeAsync(2_000);
    expect((await selected).route?.providerId).toBe("local-network");
  });

  it("does not wait for a better route past its head start", async () => {
    const network = createNetwork({
      [LAN]: { answer: true, delayMs: 1_500 },
      [TAILNET]: { answer: true, delayMs: 10 },
    });
    const resolver = createResolver(network);
    const selected = resolver.select();
    await vi.advanceTimersByTimeAsync(600);
    expect((await selected).route?.providerId).toBe("tailscale");
  });

  it("ignores a route that answers as a different server", async () => {
    const network = createNetwork({
      [LAN]: { answer: true, serverId: "srv_other" },
      [new URL(RELAY).origin]: { answer: true },
    });
    const resolver = createResolver(network);
    const selected = resolver.select();
    await vi.advanceTimersByTimeAsync(2_000);
    expect((await selected).route?.providerId).toBe("connect");
  });

  it("sends only the route's own headers on each probe", async () => {
    const network = createNetwork({
      [LAN]: { answer: false },
      [TAILNET]: { answer: false },
      [new URL(RELAY).origin]: { answer: true },
    });
    const resolver = createResolver(network);
    const selected = resolver.select();
    await vi.advanceTimersByTimeAsync(2_000);
    await selected;
    expect(network.probeHeaders.get(LAN)).toEqual({});
    expect(network.probeHeaders.get(TAILNET)).toEqual({});
    expect(network.probeHeaders.get(new URL(RELAY).origin)).toEqual({
      "x-bb-connect-machine": "bbcm_machine",
    });
  });

  async function settle<T>(work: Promise<T>): Promise<T> {
    await vi.advanceTimersByTimeAsync(4_000);
    return work;
  }

  it("fails over on the next dial and goes back to a better route as soon as it answers again", async () => {
    const network = createNetwork({
      [LAN]: { answer: true },
      [new URL(RELAY).origin]: { answer: true },
    });
    const resolver = createResolver(network);
    expect((await settle(resolver.select())).route?.kind).toBe("local-network");

    network.set(LAN, { answer: false });
    expect((await settle(resolver.select())).route?.kind).toBe("relay");

    network.set(LAN, { answer: true });
    expect((await settle(resolver.select())).route?.kind).toBe("local-network");
  });

  it("keeps the current route when no route answers", async () => {
    const network = createNetwork({ [LAN]: { answer: true } });
    const resolver = createResolver(network);
    expect((await settle(resolver.select())).url).toBe(LAN);

    network.set(LAN, { answer: false });
    expect((await settle(resolver.select())).url).toBe(LAN);
  });

  it("dials only the enrollment URL, without probing or saving, while the server advertises no routes", async () => {
    const network = createNetwork({});
    const persist = vi.fn(async () => undefined);
    const resolver = new ServerRouteResolver({
      anchorUrl: RELAY,
      anchorHeaders: { "x-bb-connect-machine": "bbcm_machine" },
      persisted: null,
      persist,
      logger: createLogger(),
      fetchFn: network.fetchFn,
    });
    learn(resolver, { serverId: SERVER_ID, routes: [] });
    expect(await resolver.select()).toEqual({
      url: RELAY,
      headers: { "x-bb-connect-machine": "bbcm_machine" },
      route: null,
    });
    expect(network.probes).toEqual([]);
    expect(persist).not.toHaveBeenCalled();
  });

  it("forgets saved routes when the server stops advertising them", async () => {
    const network = createNetwork({});
    const persist = vi.fn(async () => undefined);
    const resolver = new ServerRouteResolver({
      anchorUrl: RELAY,
      anchorHeaders: {},
      persisted: {
        anchorUrl: RELAY,
        ...SERVER_ROUTES,
        verified: true,
        keyUnverified: false,
      },
      persist,
      logger: createLogger(),
      fetchFn: network.fetchFn,
    });
    learn(resolver, { serverId: SERVER_ID, routes: [] });
    await resolver.flushPersistence();
    expect(persist).toHaveBeenCalledWith({
      anchorUrl: RELAY,
      serverId: SERVER_ID,
      routes: [],
      verified: true,
      keyUnverified: false,
    });
    expect(resolver.candidates().map((route) => route.url)).toEqual([RELAY]);
  });

  it("keeps attachment and update downloads on an encrypted route while on LAN", async () => {
    const network = createNetwork({ [LAN]: { answer: true } });
    const resolver = createResolver(network);
    const selected = resolver.select();
    await vi.advanceTimersByTimeAsync(2_000);
    expect((await selected).url).toBe(LAN);
    expect(resolver.guardedDownloadTarget()).toEqual({
      url: TAILNET,
      headers: {},
      route: { providerId: "tailscale", kind: "private-overlay" },
    });
  });

  it("downloads over LAN only when the server offers no encrypted route", () => {
    const lanOnly = new ServerRouteResolver({
      anchorUrl: LAN,
      anchorHeaders: {},
      persisted: null,
      logger: createLogger(),
    });
    expect(lanOnly.guardedDownloadTarget()).toBeNull();
    learn(lanOnly, {
      serverId: SERVER_ID,
      routes: [
        {
          providerId: "local-network",
          kind: "local-network",
          url: LAN,
          headers: {},
          serverKey: null,
        },
      ],
    });
    expect(lanOnly.guardedDownloadTarget()?.url).toBe(LAN);
  });

  it("takes the connect gate from the relay route, not a ts.net enrollment URL", () => {
    const resolver = new ServerRouteResolver({
      anchorUrl: TAILNET,
      anchorHeaders: {},
      persisted: null,
      logger: createLogger(),
    });
    expect(resolver.connectGate()).toBeNull();
    learn(resolver, SERVER_ROUTES);
    expect(resolver.connectGate()).toEqual({
      serverUrl: RELAY,
      machineCredential: "bbcm_machine",
    });
  });
});

describe("persisted server routes", () => {
  let dataDir: string;
  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "bb-server-routes-test-"));
  });
  afterEach(async () => {
    await rm(dataDir, { recursive: true, force: true });
  });

  it("saves learned routes outside config.json, reloads them on start, and deletes them when the server advertises none", async () => {
    const config = JSON.stringify({
      serverUrl: RELAY,
      serverHeaders: { "x-bb-connect-machine": "bbcm_machine" },
    });
    await writeFile(join(dataDir, "config.json"), config);
    const logger = createLogger();
    const first = new ServerRouteResolver({
      anchorUrl: RELAY,
      anchorHeaders: { "x-bb-connect-machine": "bbcm_machine" },
      persisted: await readPersistedServerRoutes(dataDir, logger),
      persist: persistServerRoutes(dataDir),
      logger,
    });
    learn(first, SERVER_ROUTES);
    await first.flushPersistence();

    expect(await readFile(join(dataDir, "config.json"), "utf8")).toBe(config);
    const restarted = new ServerRouteResolver({
      anchorUrl: RELAY,
      anchorHeaders: {},
      persisted: await readPersistedServerRoutes(dataDir, logger),
      persist: persistServerRoutes(dataDir),
      logger,
    });
    expect(restarted.candidates().map((route) => route.url)).toEqual([
      LAN,
      TAILNET,
      RELAY,
    ]);

    learn(restarted, { serverId: SERVER_ID, routes: [] });
    await restarted.flushPersistence();
    expect(await readPersistedServerRoutes(dataDir, logger)).toBeNull();
  });

  it("starts without saved routes when the routes file is unreadable", async () => {
    await writeFile(join(dataDir, "server-routes.json"), "{not json");
    const logger = createLogger();
    expect(await readPersistedServerRoutes(dataDir, logger)).toBeNull();
    expect(logger.warn).toHaveBeenCalledOnce();
  });

  it("ignores routes learned for a different enrollment URL", async () => {
    const resolver = new ServerRouteResolver({
      anchorUrl: "https://other.getbb.app",
      anchorHeaders: {},
      persisted: {
        anchorUrl: RELAY,
        ...SERVER_ROUTES,
        verified: true,
        keyUnverified: false,
      },
      logger: createLogger(),
    });
    expect(resolver.candidates().map((route) => route.url)).toEqual([
      "https://other.getbb.app",
    ]);
  });
});

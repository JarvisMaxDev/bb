import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { serverRouteKindSchema } from "@bb/domain";
import type {
  HostDaemonServerRoutes,
  HostDaemonSessionRoute,
} from "@bb/host-daemon-contract";
import type { HostDaemonLogger } from "./logger.js";
import { writeFileAtomically } from "./server-move/fs.js";
import { runtimeErrorLogFields } from "./error-utils.js";
import type { ServerWithKey } from "@bb/config/server-key-pin";
import { usesSecureInternalFetchTransport } from "./server-client.js";
import type { ServerKeyMismatchError } from "@bb/config/pinned-tls";
import {
  createServerFetch,
  findServerKeyMismatch,
  usesPlainHttp,
} from "./server-fetch.js";

const SERVER_ROUTES_FILE = "server-routes.json";

const persistedServerRoutesSchema = z
  .object({
    anchorUrl: z.string().url(),
    serverId: z.string().min(1),
    routes: z.array(
      z
        .object({
          providerId: z.string().min(1),
          kind: serverRouteKindSchema,
          url: z.string().url(),
          headers: z.record(z.string(), z.string()),
          serverKey: z.string().min(1).nullable().default(null),
        })
        .strict(),
    ),
    verified: z.boolean().default(false),
    keyUnverified: z.boolean().default(false),
  })
  .strict();
export type PersistedServerRoutes = z.infer<typeof persistedServerRoutesSchema>;

export const ROUTE_PROBE_TIMEOUT_MS = 2_000;
export const ROUTE_HEAD_START_MS = 500;

const CONNECT_MACHINE_HEADER = "x-bb-connect-machine";

export interface ServerRouteTarget {
  url: string;
  headers: Record<string, string>;
  route: HostDaemonSessionRoute | null;
}

export interface ConnectGateTarget {
  serverUrl: string;
  machineCredential: string;
}

type RouteFetch = (input: URL, init: RequestInit) => Promise<Response>;

export interface ServerRouteConnection {
  serverKey: string | null;
  url: string;
  verified: boolean;
}

interface AcceptedRoutes {
  routes: HostDaemonServerRoutes["routes"];
  verified: boolean;
  keyUnverified: boolean;
}

interface Candidate extends ServerRouteTarget {
  key: string;
  serverKey: string | null;
}

export interface ServerRouteResolverOptions {
  anchorUrl: string;
  anchorHeaders: Record<string, string>;
  anchorServerKey?: string | undefined;
  persisted: PersistedServerRoutes | null;
  persist?: (routes: PersistedServerRoutes) => Promise<void>;
  logger: HostDaemonLogger;
  fetchFn?: RouteFetch;
}

const healthResponseSchema = z
  .object({ ok: z.literal(true), serverId: z.string().min(1).optional() })
  .passthrough();

function routeKey(url: string): string {
  const parsed = new URL(url);
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/u, "")}`;
}

export function sameServerRoute(
  left: HostDaemonSessionRoute | null,
  right: HostDaemonSessionRoute | null,
): boolean {
  return left?.providerId === right?.providerId && left?.kind === right?.kind;
}

export class ServerRouteResolver {
  private readonly anchor: Candidate;
  private readonly fetchFn: RouteFetch;
  private serverId: string | null;
  private learned: HostDaemonServerRoutes["routes"];
  private learnedVerified: boolean;
  private keyUnverified: boolean;
  private activeKey: string;
  private persistence: Promise<void> = Promise.resolve();
  private readonly reportedServerKeys = new Set<string>();

  constructor(private readonly options: ServerRouteResolverOptions) {
    this.anchor = {
      key: routeKey(options.anchorUrl),
      url: options.anchorUrl,
      headers: options.anchorHeaders,
      route: null,
      serverKey: options.anchorServerKey ?? null,
    };
    const persisted =
      options.persisted !== null &&
      routeKey(options.persisted.anchorUrl) === this.anchor.key
        ? options.persisted
        : null;
    this.serverId = persisted?.serverId ?? null;
    this.learned = persisted?.routes ?? [];
    this.learnedVerified = persisted?.verified ?? false;
    this.keyUnverified = persisted?.keyUnverified ?? false;
    this.activeKey = this.anchor.key;
    this.fetchFn =
      options.fetchFn ?? createServerFetch(() => this.knownServers());
  }

  get anchorUrl(): string {
    return this.anchor.url;
  }

  get anchorHeaders(): Record<string, string> {
    return this.anchor.headers;
  }

  knownServers(): readonly ServerWithKey[] {
    return [
      { serverKey: this.anchor.serverKey, serverUrl: this.anchor.url },
      ...this.learned.map(({ serverKey, url }) => ({
        serverKey,
        serverUrl: url,
      })),
    ].flatMap(({ serverKey, serverUrl }) =>
      serverKey === null ? [] : [{ serverKey, serverUrl }],
    );
  }

  candidates(): ServerRouteTarget[] {
    return this.rankedCandidates().map(({ url, headers, route }) => ({
      url,
      headers,
      route,
    }));
  }

  active(): ServerRouteTarget {
    const { url, headers, route } = this.activeCandidate();
    return { url, headers, route };
  }

  async select(): Promise<ServerRouteTarget> {
    const candidates = this.rankedCandidates();
    if (candidates.length === 1) {
      this.setActive(candidates[0] ?? this.anchor);
      return this.active();
    }
    const winner = await this.race(candidates);
    if (winner === null) {
      this.options.logger.info(
        { routes: candidates.map((candidate) => candidate.url) },
        "No server route answered; retrying the current route",
      );
    } else {
      this.setActive(winner);
    }
    return this.active();
  }

  connection(): ServerRouteConnection {
    const active = this.activeCandidate();
    return {
      serverKey: active.serverKey,
      url: active.url,
      verified: this.isVerified(active),
    };
  }

  learn(
    serverRoutes: HostDaemonServerRoutes,
    receivedOver: ServerRouteConnection,
  ): void {
    const accepted = this.acceptedRoutes(serverRoutes.routes, receivedOver);
    if (accepted === null) return;
    const { routes, verified, keyUnverified } = accepted;
    if (this.serverId !== null && this.serverId !== serverRoutes.serverId) {
      this.options.logger.warn(
        { previousServerId: this.serverId, serverId: serverRoutes.serverId },
        "The server reported a different server id; replacing learned routes",
      );
    }
    const routesChanged =
      JSON.stringify(this.learned) !== JSON.stringify(routes) ||
      (routes.length > 0 &&
        (this.learnedVerified !== verified ||
          this.keyUnverified !== keyUnverified));
    const serverIdChanged = this.serverId !== serverRoutes.serverId;
    this.serverId = serverRoutes.serverId;
    this.learned = routes;
    this.learnedVerified = verified;
    this.keyUnverified = keyUnverified;
    if (!routesChanged && !(serverIdChanged && this.learned.length > 0)) {
      return;
    }
    this.options.logger.info(
      {
        serverId: serverRoutes.serverId,
        routes: routes.map((route) => ({
          providerId: route.providerId,
          kind: route.kind,
          url: route.url,
          encrypted: route.serverKey !== null,
        })),
      },
      "Learned server routes",
    );
    this.persistLearned(serverRoutes.serverId);
  }

  reportServerKeyMismatch(error: unknown): ServerKeyMismatchError | null {
    const mismatch = findServerKeyMismatch(error);
    if (
      mismatch !== null &&
      !this.reportedServerKeys.has(mismatch.presentedKey)
    ) {
      this.reportedServerKeys.add(mismatch.presentedKey);
      this.options.logger.error(
        {
          address: `${mismatch.address.hostname}:${String(mismatch.address.port)}`,
          expectedServerKey: mismatch.expectedKey,
          presentedServerKey: mismatch.presentedKey,
        },
        "The server at this address has a different server key, so this machine did not connect. If bb was reinstalled or moved to another computer, reconnect this machine: open Settings → Machines in bb, choose this machine, then Reconnect, and run the command here. Otherwise another computer may be answering at this address.",
      );
    }
    return mismatch;
  }

  guardedDownloadTarget(): ServerRouteTarget | null {
    const active = this.active();
    if (usesSecureInternalFetchTransport(active.url)) {
      return active;
    }
    const encrypted = this.rankedCandidates().find((candidate) =>
      usesSecureInternalFetchTransport(candidate.url),
    );
    if (encrypted !== undefined) {
      return {
        url: encrypted.url,
        headers: encrypted.headers,
        route: encrypted.route,
      };
    }
    return active.route?.kind === "local-network" ? active : null;
  }

  enrollmentTarget(): ServerRouteTarget {
    const anchor = this.rankedCandidates().find(
      (candidate) => candidate.key === this.anchor.key,
    );
    if (anchor === undefined) return this.active();
    return { url: anchor.url, headers: anchor.headers, route: anchor.route };
  }

  connectGate(): ConnectGateTarget | null {
    for (const route of this.learned) {
      const credential = route.headers[CONNECT_MACHINE_HEADER]?.trim();
      if (route.kind === "relay" && credential && this.isUsable(route.url)) {
        return { serverUrl: route.url, machineCredential: credential };
      }
    }
    const anchorCredential =
      this.anchor.headers[CONNECT_MACHINE_HEADER]?.trim();
    return anchorCredential && this.isUsable(this.anchor.url)
      ? { serverUrl: this.anchor.url, machineCredential: anchorCredential }
      : null;
  }

  flushPersistence(): Promise<void> {
    return this.persistence;
  }

  private activeCandidate(): Candidate {
    const candidates = this.rankedCandidates();
    return (
      candidates.find((candidate) => candidate.key === this.activeKey) ??
      candidates.find((candidate) => candidate.key === this.anchor.key) ??
      candidates[0] ??
      this.anchor
    );
  }

  private isVerified(candidate: Candidate): boolean {
    return (
      candidate.serverKey !== null ||
      (!usesPlainHttp(candidate.url) &&
        (candidate.key === this.anchor.key || this.learnedVerified))
    );
  }

  private acceptedRoutes(
    offered: HostDaemonServerRoutes["routes"],
    { serverKey, url, verified }: ServerRouteConnection,
  ): AcceptedRoutes | null {
    if (!verified && this.learned.some((route) => route.serverKey !== null)) {
      this.options.logger.warn(
        { url },
        "Ignoring server routes that arrived over a connection this machine can't verify; it already knows the server key",
      );
      return null;
    }
    const expectedKey = serverKey ?? this.anchor.serverKey;
    const routes = offered.filter(
      (route) =>
        route.serverKey === null ||
        (new URL(route.url).protocol === "https:" &&
          (expectedKey === null ? verified : route.serverKey === expectedKey)),
    );
    const refused = routes.length < offered.length;
    if (refused && expectedKey !== null) {
      this.options.logger.warn(
        { receivedOver: url },
        "Ignoring a server route with a different server key than the one this machine trusts",
      );
    } else if (refused) {
      this.options.logger.info(
        { receivedOver: url },
        "Not using the encrypted server route: its key arrived over a connection this machine can't verify. Reconnect the machine in Settings → Machines to encrypt its connection.",
      );
    }
    return { routes, verified, keyUnverified: refused && !verified };
  }

  private isUsable(url: string): boolean {
    return this.knownServers().length === 0 || !usesPlainHttp(url);
  }

  private rankedCandidates(): Candidate[] {
    const candidates: Candidate[] = [];
    for (const route of this.learned) {
      const key = routeKey(route.url);
      if (candidates.some((candidate) => candidate.key === key)) continue;
      candidates.push({
        key,
        url: route.url,
        headers:
          key === this.anchor.key
            ? { ...this.anchor.headers, ...route.headers }
            : route.headers,
        route: { providerId: route.providerId, kind: route.kind },
        serverKey:
          (key === this.anchor.key ? this.anchor.serverKey : null) ??
          route.serverKey,
      });
    }
    if (!candidates.some((candidate) => candidate.key === this.anchor.key)) {
      candidates.push(this.anchor);
    }
    const allowed = candidates.filter(({ url }) => this.isUsable(url));
    if (!this.keyUnverified || usesPlainHttp(this.anchor.url)) return allowed;
    return allowed.sort(
      (left, right) =>
        Number(right.key === this.anchor.key) -
        Number(left.key === this.anchor.key),
    );
  }

  private setActive(candidate: Candidate): void {
    if (candidate.key === this.activeKey) return;
    const previous = this.active();
    this.activeKey = candidate.key;
    this.options.logger.info(
      {
        from: previous.url,
        to: candidate.url,
        providerId: candidate.route?.providerId ?? null,
        kind: candidate.route?.kind ?? null,
      },
      "Using server route",
    );
  }

  private async probe(
    candidate: Candidate,
    signal: AbortSignal,
  ): Promise<boolean> {
    try {
      const response = await this.fetchFn(new URL("/health", candidate.url), {
        headers: candidate.headers,
        redirect: "error",
        signal: AbortSignal.any([
          signal,
          AbortSignal.timeout(ROUTE_PROBE_TIMEOUT_MS),
        ]),
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        return false;
      }
      const health = healthResponseSchema.safeParse(await response.json());
      if (!health.success) return false;
      if (this.serverId !== null && health.data.serverId !== this.serverId) {
        this.options.logger.warn(
          {
            url: candidate.url,
            expectedServerId: this.serverId,
            serverId: health.data.serverId ?? null,
          },
          "Ignoring a server route that answers as a different server",
        );
        return false;
      }
      return true;
    } catch (error) {
      this.reportServerKeyMismatch(error);
      return false;
    }
  }

  private race(candidates: readonly Candidate[]): Promise<Candidate | null> {
    const controller = new AbortController();
    const startedAt = Date.now();
    return new Promise((resolve) => {
      let unanswered = candidates.length;
      let settled = false;
      let best: { rank: number; timer: ReturnType<typeof setTimeout> } | null =
        null;
      const finish = (winner: Candidate | null) => {
        if (settled) return;
        settled = true;
        if (best !== null) clearTimeout(best.timer);
        controller.abort();
        resolve(winner);
      };
      candidates.forEach((candidate, rank) => {
        void this.probe(candidate, controller.signal).then((answered) => {
          if (settled) return;
          if (!answered) {
            unanswered -= 1;
            if (unanswered === 0) finish(null);
            return;
          }
          const wait = rank * ROUTE_HEAD_START_MS - (Date.now() - startedAt);
          if (wait <= 0) {
            finish(candidate);
            return;
          }
          if (best !== null && best.rank < rank) return;
          if (best !== null) clearTimeout(best.timer);
          best = { rank, timer: setTimeout(() => finish(candidate), wait) };
        });
      });
    });
  }

  private persistLearned(serverId: string): void {
    const persist = this.options.persist;
    if (persist === undefined) return;
    const snapshot: PersistedServerRoutes = {
      anchorUrl: this.anchor.url,
      serverId,
      routes: this.learned,
      verified: this.learnedVerified,
      keyUnverified: this.keyUnverified,
    };
    this.persistence = this.persistence
      .then(() => persist(snapshot))
      .catch((error: unknown) => {
        this.options.logger.warn(
          { ...runtimeErrorLogFields(error) },
          "Could not save learned server routes",
        );
      });
  }
}

function serverRoutesPath(dataDir: string): string {
  return join(dataDir, SERVER_ROUTES_FILE);
}

export async function readPersistedServerRoutes(
  dataDir: string,
  logger: HostDaemonLogger,
): Promise<PersistedServerRoutes | null> {
  let raw: string;
  try {
    raw = await readFile(serverRoutesPath(dataDir), "utf8");
  } catch {
    return null;
  }
  try {
    return persistedServerRoutesSchema.parse(JSON.parse(raw));
  } catch (error) {
    logger.warn(
      { ...runtimeErrorLogFields(error) },
      "Ignoring unreadable learned server routes",
    );
    return null;
  }
}

export function persistServerRoutes(
  dataDir: string,
): (routes: PersistedServerRoutes) => Promise<void> {
  return (routes) =>
    routes.routes.length === 0
      ? rm(serverRoutesPath(dataDir), { force: true })
      : writeFileAtomically({
          path: serverRoutesPath(dataDir),
          content: `${JSON.stringify(routes, null, 2)}\n`,
          mode: 0o600,
        });
}

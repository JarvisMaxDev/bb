import http from "node:http";
import https from "node:https";
import { isLoopbackHostname } from "@bb/config/loopback";
import {
  createPinnedHttpsAgent,
  pinnedDispatcherConnect,
  ServerKeyMismatchError,
} from "@bb/config/pinned-tls";
import { serverKeyForUrl, type ServerWithKey } from "@bb/config/server-key-pin";
import { Agent, getGlobalDispatcher, type Dispatcher } from "undici";
import type { FetchFn } from "./server-client.js";

export type KnownServers = () => readonly ServerWithKey[];

export class UnencryptedServerError extends Error {
  constructor(url: string) {
    super(
      `This machine knows the server key of ${new URL(url).host}, so it won't use unencrypted HTTP there. Nothing was sent.`,
    );
    this.name = "UnencryptedServerError";
  }
}

class UnsafeRedirectError extends Error {
  constructor(from: string, to: string) {
    super(
      `${from} redirected a request to ${to}, where this machine can't check the server, so it was not sent there.`,
    );
    this.name = "UnsafeRedirectError";
  }
}

function isEncrypted(url: string): boolean {
  return ["https:", "wss:"].includes(new URL(url).protocol);
}

export function usesPlainHttp(url: string): boolean {
  return !isEncrypted(url) && !isLoopbackHostname(new URL(url).hostname);
}

export function serverKeyForRequest(
  url: string,
  knownServers: KnownServers,
): string | null {
  const serverKey = serverKeyForUrl(url, knownServers());
  if (serverKey === undefined) return null;
  if (!isEncrypted(url)) throw new UnencryptedServerError(url);
  return serverKey;
}

export function findServerKeyMismatch(
  error: unknown,
): ServerKeyMismatchError | null {
  for (let current = error; current instanceof Error; current = current.cause) {
    if (current instanceof ServerKeyMismatchError) return current;
  }
  return null;
}

const pinnedAgents = new Map<string, https.Agent>();

export function unpinnedAgent(url: string): http.Agent {
  return isEncrypted(url) ? https.globalAgent : http.globalAgent;
}

export function serverAgent(
  url: string,
  knownServers: KnownServers,
): http.Agent {
  const serverKey = serverKeyForRequest(url, knownServers);
  if (serverKey === null) return unpinnedAgent(url);
  const existing = pinnedAgents.get(serverKey);
  if (existing !== undefined) return existing;
  const { keepAlive, scheduling, timeout } = https.globalAgent.options;
  const agent = createPinnedHttpsAgent(serverKey, {
    keepAlive,
    scheduling,
    timeout,
  });
  pinnedAgents.set(serverKey, agent);
  return agent;
}

const pinnedDispatchers = new Map<string, Dispatcher>();

function pinnedDispatcher(serverKey: string): Dispatcher {
  const existing = pinnedDispatchers.get(serverKey);
  if (existing !== undefined) return existing;
  const dispatcher = new Agent({ connect: pinnedDispatcherConnect(serverKey) });
  pinnedDispatchers.set(serverKey, dispatcher);
  return dispatcher;
}

function redirectCheckingDispatcher(
  url: string,
  knownServers: KnownServers,
): Dispatcher {
  const requestOrigin = new URL(url).origin;
  return getGlobalDispatcher().compose((dispatch) => (options, handler) => {
    const origin = String(options.origin);
    if (
      origin !== requestOrigin &&
      (!isEncrypted(origin) ||
        serverKeyForUrl(origin, knownServers()) !== undefined)
    ) {
      throw new UnsafeRedirectError(requestOrigin, origin);
    }
    return dispatch(options, handler);
  });
}

export function createServerFetch(knownServers: KnownServers): FetchFn {
  return async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (knownServers().length === 0 && !isEncrypted(url)) {
      return fetch(input, init);
    }
    const serverKey = serverKeyForRequest(url, knownServers);
    const options: RequestInit & { dispatcher: Dispatcher } = {
      ...init,
      dispatcher:
        serverKey === null
          ? redirectCheckingDispatcher(url, knownServers)
          : pinnedDispatcher(serverKey),
    };
    try {
      return await fetch(input, options);
    } catch (error) {
      throw findServerKeyMismatch(error) ?? error;
    }
  };
}

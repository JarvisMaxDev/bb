import {
  ENCRYPTION_REQUIRED_HEADER,
  serverAddress,
  type ServerAddress,
} from "@bb/config/server-key-pin";
import type { PairedServerKey, PinnedTls } from "./pinned-tls";

export class ServerKeyMismatchError extends Error {
  constructor({ hostname, port }: ServerAddress) {
    super(
      `The server at ${hostname}:${port} is not the bb this phone paired with. Nothing was sent to it.`,
    );
    this.name = "ServerKeyMismatchError";
  }
}

export class PlainHttpRefusedError extends Error {
  constructor({ hostname, port }: ServerAddress) {
    super(`This phone only talks to ${hostname}:${port} encrypted.`);
    this.name = "PlainHttpRefusedError";
  }
}

export interface GuardedServer {
  serverUrl: string;
  serverKey: string | null;
}

export interface ServerKeyGuard {
  setServers(servers: readonly GuardedServer[]): void;
  assertEncrypted(url: string): void;
  refusesPlainHttp(url: string): boolean;
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  isRefused(url: string): boolean;
  needsEncryption(url: string): boolean;
  forgetAnswers(url: string): void;
  subscribe(listener: () => void): () => void;
}

function addressKey({ hostname, port }: ServerAddress): string {
  return `${hostname.replace(/^\[(.*)\]$/u, "$1").toLowerCase()}:${port}`;
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  return input instanceof URL ? input.href : input.url;
}

export function createServerKeyGuard(deps: {
  tls: Pick<PinnedTls, "setServerKeys" | "takeRefusal" | "onRefused">;
  baseFetch: typeof fetch;
}): ServerKeyGuard {
  const listeners = new Set<() => void>();
  let paired = new Map<string, string>();
  const refused = new Set<string>();
  const encryptedOnly = new Set<string>();

  const mark = (addresses: Set<string>, key: string, value: boolean): void => {
    if (addresses.has(key) === value) return;
    if (value) addresses.add(key);
    else addresses.delete(key);
    for (const listener of listeners) listener();
  };

  const isPlainHttp = (url: string): boolean => {
    const { protocol } = new URL(url);
    return protocol !== "https:" && protocol !== "wss:";
  };

  const pairedAddress = (url: string): ServerAddress | null => {
    if (!URL.canParse(url)) return null;
    const address = serverAddress(url);
    return paired.has(addressKey(address)) ? address : null;
  };

  const refusesPlainHttp = (url: string): boolean =>
    pairedAddress(url) !== null && isPlainHttp(url);

  const assertEncrypted = (url: string): void => {
    if (refusesPlainHttp(url)) {
      throw new PlainHttpRefusedError(serverAddress(url));
    }
  };

  deps.tls.onRefused((address) => {
    const key = addressKey(address);
    if (paired.has(key)) mark(refused, key, true);
  });

  return {
    assertEncrypted,
    refusesPlainHttp,
    setServers(servers) {
      const keys = new Map<string, PairedServerKey>();
      for (const { serverKey, serverUrl } of servers) {
        if (serverKey === null) continue;
        const address = serverAddress(serverUrl);
        keys.set(addressKey(address), { ...address, serverKey });
      }
      const previous = paired;
      paired = new Map(
        [...keys].map(([address, { serverKey }]) => [address, serverKey]),
      );
      deps.tls.setServerKeys([...keys.values()]);
      for (const key of refused) {
        if (paired.get(key) !== previous.get(key)) mark(refused, key, false);
      }
    },
    async fetch(input, init) {
      const url = requestUrl(input);
      assertEncrypted(url);
      const address = pairedAddress(url);
      if (address === null) {
        const response = await deps.baseFetch(input, init);
        if (URL.canParse(url) && isPlainHttp(url)) {
          mark(
            encryptedOnly,
            addressKey(serverAddress(url)),
            response.headers.has(ENCRYPTION_REQUIRED_HEADER),
          );
        }
        return response;
      }
      try {
        const response = await deps.baseFetch(input, init);
        mark(refused, addressKey(address), false);
        return response;
      } catch (error) {
        if (!deps.tls.takeRefusal(address)) throw error;
        mark(refused, addressKey(address), true);
        throw new ServerKeyMismatchError(address);
      }
    },
    isRefused(url) {
      return URL.canParse(url) && refused.has(addressKey(serverAddress(url)));
    },
    needsEncryption(url) {
      if (!URL.canParse(url) || !isPlainHttp(url)) return false;
      const key = addressKey(serverAddress(url));
      return paired.has(key) || encryptedOnly.has(key);
    },
    forgetAnswers(url) {
      if (!URL.canParse(url)) return;
      const address = serverAddress(url);
      const key = addressKey(address);
      deps.tls.takeRefusal(address);
      mark(refused, key, false);
      mark(encryptedOnly, key, false);
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

import type { ServerAddress } from "@bb/config/server-key-pin";
import { requireNativeModule, type NativeModule } from "expo";
import {
  createPairingTls,
  createServerKeyGuard,
  type PinnedTls,
  type ServerKeyGuard,
} from "../server-keys";

const HANDSHAKE_TIMEOUT_MS = 10_000;

interface NativeAddress {
  host: string;
  port: number;
}

type ReadIdentity = PinnedTls["readServerIdentity"];

declare class BBPinnedTlsModule extends NativeModule<{
  serverKeyRefused(address: NativeAddress): void;
}> {
  setServerKeys(servers: (NativeAddress & { serverKey: string })[]): void;
  takeRefusal(host: string, port: number): boolean;
  readServerIdentity(
    host: string,
    port: number,
    timeoutMs: number,
  ): ReturnType<ReadIdentity>;
  sendPinnedRequest: PinnedTls["sendPinnedRequest"];
  matchesPairingCodeMac: PinnedTls["matchesPairingCodeMac"];
}

const native = requireNativeModule<BBPinnedTlsModule>("BBPinnedTls");

const toNative = ({ hostname, port }: ServerAddress): NativeAddress => ({
  host: hostname,
  port,
});

const pinnedTls: PinnedTls = {
  setServerKeys(servers) {
    native.setServerKeys(
      servers.map((server) => ({
        ...toNative(server),
        serverKey: server.serverKey,
      })),
    );
  },
  takeRefusal: ({ hostname, port }) => native.takeRefusal(hostname, port),
  onRefused(listener) {
    const subscription = native.addListener(
      "serverKeyRefused",
      ({ host, port }) => listener({ hostname: host, port }),
    );
    return () => subscription.remove();
  },
  readServerIdentity: async ({ hostname, port }) =>
    native.readServerIdentity(hostname, port, HANDSHAKE_TIMEOUT_MS),
  sendPinnedRequest: async (request) => native.sendPinnedRequest(request),
  matchesPairingCodeMac: async (check) => native.matchesPairingCodeMac(check),
};

export const nativePairingTls = createPairingTls(pinnedTls);

let guard: ServerKeyGuard | null = null;

export function getServerKeyGuard(): ServerKeyGuard {
  guard ??= createServerKeyGuard({
    tls: pinnedTls,
    baseFetch: (input, init) => fetch(input, init),
  });
  return guard;
}

export const guardedFetch: typeof fetch = (input, init) =>
  getServerKeyGuard().fetch(input, init);

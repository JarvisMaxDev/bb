import { createHmac, scryptSync } from "node:crypto";
import type { ServerAddress } from "@bb/config/server-key-pin";
import type { PairedServerKey, PinnedRequest, PinnedTls } from "./pinned-tls";

export const PAIRED_KEY = `${"A".repeat(43)}=`;
export const OTHER_KEY = `${"B".repeat(42)}A=`;

export interface FakePinnedTls extends PinnedTls {
  readonly serverKeys: readonly PairedServerKey[];
  readonly requests: PinnedRequest[];
  refuse(address: ServerAddress): void;
}

export function createFakePinnedTls(
  respond: (
    request: PinnedRequest,
  ) => Promise<{ status: number; contentType: string; body: string }>,
  identity: PinnedTls["readServerIdentity"] = async () => ({
    serverKey: PAIRED_KEY,
    certificateTrusted: false,
    identifiesAsBb: true,
  }),
): FakePinnedTls {
  let serverKeys: readonly PairedServerKey[] = [];
  const requests: PinnedRequest[] = [];
  const listeners = new Set<(address: ServerAddress) => void>();
  const pending = new Set<string>();
  const key = ({ hostname, port }: ServerAddress) => `${hostname}:${port}`;
  return {
    get serverKeys() {
      return serverKeys;
    },
    requests,
    refuse(address) {
      pending.add(key(address));
      for (const listener of listeners) listener(address);
    },
    setServerKeys(next) {
      serverKeys = next;
    },
    takeRefusal: (address) => pending.delete(key(address)),
    onRefused(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    readServerIdentity: identity,
    sendPinnedRequest(request) {
      requests.push(request);
      return respond(request);
    },
    async matchesPairingCodeMac({ blockSize, code, cost, mac, message, salt }) {
      const codeKey = scryptSync(code, Buffer.from(salt, "base64"), 32, {
        N: cost,
        r: blockSize,
        p: 1,
        maxmem: 64 * 1024 * 1024,
      });
      return (
        createHmac("sha256", codeKey).update(message).digest("base64") === mac
      );
    },
  };
}

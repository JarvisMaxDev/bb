import {
  normalizePairingCode,
  PAIRING_PROOF_SCRYPT,
  PAIRING_PROOF_VERSION,
  pairingProofMessage,
} from "@bb/config/pairing-proof-message";
import { serverAddress } from "@bb/config/server-key-pin";
import { pairingProofSchema } from "@bb/domain";
import { base64UrlEncode } from "@bb/sdk/dpop";
import type { PinnedTls, ServerIdentity } from "./pinned-tls";

const REQUEST_TIMEOUT_MS = 15_000;
const NONCE_BYTES = 32;
const EXPO_ERROR =
  /^Call to function '[^']*' has been rejected\.\s*→ Caused by: (?:(?:\w+\.)+\w+: )?(.+)$/su;

export class WrongServerError extends Error {
  constructor() {
    super("Another server answers at this address");
    this.name = "WrongServerError";
  }
}

export interface PairingTls {
  readServerIdentity(url: string): Promise<ServerIdentity>;
  fetchWithKey(serverKey: string): typeof fetch;
  serverProvesCode(args: {
    code: string;
    serverKey: string;
    serverUrl: string;
  }): Promise<boolean>;
}

function toBase64(base64url: string): string {
  const base64 = base64url.replace(/-/gu, "+").replace(/_/gu, "/");
  return base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
}

function randomNonce(): string {
  const bytes = new Uint8Array(NONCE_BYTES);
  globalThis.crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function withPlainErrors<T>(answer: Promise<T>): Promise<T> {
  try {
    return await answer;
  } catch (error) {
    const cause =
      error instanceof Error ? EXPO_ERROR.exec(error.message)?.[1] : undefined;
    throw cause === undefined ? error : new Error(cause, { cause: error });
  }
}

async function untilAborted<T>(
  start: () => Promise<T>,
  signal: AbortSignal | null | undefined,
): Promise<T> {
  if (signal === null || signal === undefined) return start();
  if (signal.aborted) throw signal.reason;
  let stop = (): void => {};
  try {
    return await Promise.race([
      start(),
      new Promise<never>((_, reject) => {
        stop = () => reject(signal.reason);
        signal.addEventListener("abort", stop, { once: true });
      }),
    ]);
  } finally {
    signal.removeEventListener("abort", stop);
  }
}

export function createPairingTls(
  tls: Pick<
    PinnedTls,
    "readServerIdentity" | "sendPinnedRequest" | "matchesPairingCodeMac"
  >,
): PairingTls {
  const fetchWithKey =
    (serverKey: string): typeof fetch =>
    async (input, init) => {
      const response = await untilAborted(
        () =>
          withPlainErrors(
            tls.sendPinnedRequest({
              url: String(input),
              method: init?.method ?? "GET",
              headers: Object.fromEntries(new Headers(init?.headers)),
              body: typeof init?.body === "string" ? init.body : null,
              serverKey,
              timeoutMs: REQUEST_TIMEOUT_MS,
            }),
          ),
        init?.signal,
      );
      if (response === null) throw new WrongServerError();
      const { body, contentType, status } = response;
      return new Response(body === "" ? null : body, {
        headers: { "content-type": contentType },
        status,
      });
    };

  return {
    fetchWithKey,
    readServerIdentity: (url) =>
      withPlainErrors(tls.readServerIdentity(serverAddress(url))),
    async serverProvesCode({ code, serverKey, serverUrl }) {
      const clientNonce = randomNonce();
      const response = await fetchWithKey(serverKey)(
        `${serverUrl}/api/v1/access/pairings/proof`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ clientNonce }),
        },
      );
      if (response.status === 429) {
        throw new Error("Too many attempts. Wait a minute, then try again");
      }
      if (!response.ok) return false;
      const proof = pairingProofSchema.safeParse(
        await response.json().catch(() => null),
      );
      if (
        !proof.success ||
        proof.data.version !== PAIRING_PROOF_VERSION ||
        proof.data.serverKey !== serverKey
      ) {
        return false;
      }
      for (const { expiresAt, mac, salt } of proof.data.candidates) {
        const matches = await withPlainErrors(
          tls.matchesPairingCodeMac({
            ...PAIRING_PROOF_SCRYPT,
            code: normalizePairingCode(code),
            mac: toBase64(mac),
            message: pairingProofMessage({
              clientNonce,
              expiresAt,
              salt,
              serverKey,
            }),
            salt: toBase64(salt),
          }),
        );
        if (matches) return true;
      }
      return false;
    },
  };
}

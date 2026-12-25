import { request } from "node:https";
import {
  randomPairingProofValue,
  serverKnowsPairingCode,
} from "@bb/config/pairing-proof";
import {
  connectReadingServerKey,
  createPinnedHttpsAgent,
  type ServerKeyConnection,
} from "@bb/config/pinned-tls";
import {
  encryptedOrigin,
  parsePairingLink,
  serverAddress,
  serverKeyForUrl,
} from "@bb/config/server-key-pin";
import { isLoopbackHostname } from "@bb/config/loopback";
import { pairingProofSchema } from "@bb/domain";
import {
  pairDevice,
  type DeviceCredentialStore,
  type DeviceFetch,
} from "./device-access.js";
import {
  normalizeCustomServerUrl,
  type PinnedServer,
} from "./server-target.js";

const REQUEST_TIMEOUT_MS = 30_000;
const UNPINNED_CHECK_TIMEOUT_MS = 2_000;
const RESPONSE_MAX_BYTES = 64 * 1024;
const MAKE_A_CODE =
  "On the server computer, open Settings → Devices and choose Get a code.";

export type ServerSignInResult =
  | { ok: true; serverKey: string | null; signedIn: boolean; url: string }
  | { ok: false; message: string };

export interface ServerSignInArgs {
  address: string;
  code: string;
  label: string;
  pinnedServers: readonly PinnedServer[];
  signal: AbortSignal;
  store: DeviceCredentialStore;
  windowFetch: DeviceFetch;
}

export type ServerIdentity =
  | { kind: "expected" }
  | { kind: "unknown-key" }
  | { kind: "wrong-key" }
  | { kind: "unreachable"; reason: string };

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function requestSignal(cancelled?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  return cancelled === undefined
    ? timeout
    : AbortSignal.any([cancelled, timeout]);
}

export function createPinnedFetch(
  serverKey: string,
  cancelled?: AbortSignal,
): DeviceFetch {
  return (url, init) =>
    new Promise((resolve, reject) => {
      const agent = createPinnedHttpsAgent(serverKey);
      const outgoing = request(
        url,
        {
          agent,
          headers: Object.fromEntries(new Headers(init?.headers)),
          method: init?.method ?? "GET",
          signal: requestSignal(cancelled),
        },
        (response) => {
          const chunks: Buffer[] = [];
          let size = 0;
          response.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size > RESPONSE_MAX_BYTES) {
              response.destroy(new Error("The server's answer is too long"));
              return;
            }
            chunks.push(chunk);
          });
          response.once("error", reject);
          response.once("end", () => {
            const status = response.statusCode ?? 500;
            const body = Buffer.concat(chunks);
            if (status < 200 || status > 599) {
              reject(new Error(`Unexpected answer (${String(status)})`));
              return;
            }
            try {
              resolve(
                new Response(body.length === 0 ? null : body, {
                  headers: {
                    "content-type": response.headers["content-type"] ?? "",
                  },
                  status,
                }),
              );
            } catch (error) {
              reject(error);
            }
          });
        },
      );
      outgoing.once("error", reject);
      outgoing.once("close", () => agent.destroy());
      outgoing.end(typeof init?.body === "string" ? init.body : undefined);
    });
}

async function readServerKey(
  url: string,
  timeoutMs?: number,
): Promise<ServerKeyConnection> {
  const connection = await connectReadingServerKey(
    serverAddress(url),
    timeoutMs,
  );
  connection.socket.on("error", () => {});
  connection.socket.destroy();
  return connection;
}

export async function identifyServer(
  url: string,
  pinnedServers: readonly PinnedServer[],
): Promise<ServerIdentity> {
  const pinned = serverKeyForUrl(url, pinnedServers);
  if (pinned === undefined && new URL(url).protocol === "http:") {
    return { kind: "expected" };
  }
  let presented: ServerKeyConnection;
  try {
    presented = await readServerKey(
      url,
      pinned === undefined ? UNPINNED_CHECK_TIMEOUT_MS : undefined,
    );
  } catch (error) {
    return { kind: "unreachable", reason: errorMessage(error) };
  }
  if (pinned !== undefined) {
    return { kind: presented.serverKey === pinned ? "expected" : "wrong-key" };
  }
  return {
    kind:
      presented.identifiesAsBb && !presented.certificateTrusted
        ? "unknown-key"
        : "expected",
  };
}

async function serverProvesCode(
  origin: string,
  serverKey: string,
  code: string,
): Promise<boolean> {
  const clientNonce = randomPairingProofValue();
  const response = await createPinnedFetch(serverKey)(
    `${origin}/api/v1/access/pairings/proof`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ clientNonce }),
    },
  );
  if (response.status === 429) {
    throw new Error("Too many attempts. Wait a minute and try again");
  }
  if (!response.ok) return false;
  const proof = pairingProofSchema.safeParse(
    await response.json().catch(() => null),
  );
  return (
    proof.success &&
    serverKnowsPairingCode({
      code,
      clientNonce,
      connectedServerKey: serverKey,
      proof: proof.data,
    })
  );
}

function describePairingFailure(failure: {
  code: string;
  message: string;
}): string {
  return failure.code === "network"
    ? `Could not sign in: ${failure.message}`
    : failure.message;
}

async function pair(
  args: ServerSignInArgs,
  target: { code: string; serverKey: string | null; url: string },
): Promise<ServerSignInResult> {
  const { code, serverKey, url } = target;
  if (args.signal.aborted) return { ok: false, message: "Cancelled." };
  const paired = await pairDevice({
    code,
    fetchImpl:
      serverKey === null
        ? (input, init) =>
            args.windowFetch(input, {
              ...init,
              redirect: "error",
              signal: requestSignal(args.signal),
            })
        : createPinnedFetch(serverKey, args.signal),
    label: args.label,
    origin: url,
    store: args.store,
  });
  if (!paired.ok) {
    return { ok: false, message: describePairingFailure(paired) };
  }
  if (serverKey !== null && !args.signal.aborted) {
    const { hostname, port } = serverAddress(url);
    await args.store.remove(`http://${hostname}:${String(port)}`);
  }
  return { ok: true, serverKey, signedIn: true, url };
}

async function isTrustedByWindow(
  origin: string,
  windowFetch: DeviceFetch,
): Promise<boolean> {
  try {
    const response = await windowFetch(`${origin}/health`, {
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    await response.body?.cancel();
    return true;
  } catch {
    return false;
  }
}

async function signInWithCode(
  args: ServerSignInArgs,
  target: { code: string; url: string },
): Promise<ServerSignInResult> {
  const { code, url } = target;
  const { hostname, protocol } = new URL(url);
  const origin = encryptedOrigin(url);
  const trustedUrl = protocol === "https:" ? url : origin;
  const pinned = serverKeyForUrl(origin, args.pinnedServers);
  if (
    pinned === undefined &&
    protocol === "http:" &&
    isLoopbackHostname(hostname)
  ) {
    return pair(args, { code, serverKey: null, url });
  }
  let presented: ServerKeyConnection;
  try {
    presented = await readServerKey(origin);
  } catch (error) {
    return {
      ok: false,
      message: `Could not open an encrypted connection to ${origin}: ${errorMessage(error)}. The code was not sent.${pinned === undefined ? ` ${protocol === "http:" ? "To use this bb without encryption" : "If this computer needs a proxy to reach it"}, leave the code empty and enter it on the sign-in page.` : ""}`,
    };
  }
  if (pinned === undefined && presented.certificateTrusted) {
    return pair(args, { code, serverKey: null, url: trustedUrl });
  }
  const { identifiesAsBb, serverKey } = presented;
  let proved: boolean;
  try {
    proved = await serverProvesCode(origin, serverKey, code);
  } catch (error) {
    return {
      ok: false,
      message: `Could not check the server at ${origin}: ${errorMessage(error)}. The code was not sent.`,
    };
  }
  if (proved) return pair(args, { code, serverKey, url: origin });
  if (
    pinned === undefined &&
    !identifiesAsBb &&
    (await isTrustedByWindow(origin, args.windowFetch))
  ) {
    return pair(args, { code, serverKey: null, url: trustedUrl });
  }
  return {
    ok: false,
    message: `The server at ${origin} could not prove that it made this code, so the code was not sent. Either the code is wrong, expired or already used, or another computer answers at this address. ${MAKE_A_CODE}`,
  };
}

async function addWithoutCode(
  args: ServerSignInArgs,
  url: string,
): Promise<ServerSignInResult> {
  const pinned = serverKeyForUrl(url, args.pinnedServers);
  if (pinned !== undefined) {
    return {
      ok: true,
      serverKey: pinned,
      signedIn: false,
      url: encryptedOrigin(url),
    };
  }
  const unchecked: ServerSignInResult = {
    ok: true,
    serverKey: null,
    signedIn: false,
    url,
  };
  if (new URL(url).protocol === "http:") return unchecked;
  const presented = await readServerKey(url).catch(() => null);
  if (
    presented === null ||
    presented.certificateTrusted ||
    !presented.identifiesAsBb
  ) {
    return unchecked;
  }
  if (
    args.pinnedServers.some(
      ({ serverKey }) => serverKey === presented.serverKey,
    )
  ) {
    return {
      ok: true,
      serverKey: presented.serverKey,
      signedIn: false,
      url: encryptedOrigin(url),
    };
  }
  return {
    ok: false,
    message: `This app doesn't know the server at ${encryptedOrigin(url)} yet. Enter a code, or paste the sign-in link as the address. ${MAKE_A_CODE}`,
  };
}

export async function signInToServer(
  args: ServerSignInArgs,
): Promise<ServerSignInResult> {
  const link = parsePairingLink(args.address.trim());
  if (!link.ok && link.problem === "invalid-server-key") {
    return {
      ok: false,
      message:
        "The server key in this link is incomplete, so nothing was sent. Copy the whole link again.",
    };
  }
  const url = link.ok
    ? link.link.origin
    : normalizeCustomServerUrl(args.address);
  if (url === null) {
    return { ok: false, message: "Enter a valid http(s) URL." };
  }
  const code = link.ok ? link.link.code : args.code.trim();
  if (link.ok && link.link.serverKey !== null) {
    return pair(args, {
      code,
      serverKey: link.link.serverKey,
      url: encryptedOrigin(url),
    });
  }
  return code === ""
    ? addWithoutCode(args, url)
    : signInWithCode(args, { code, url });
}

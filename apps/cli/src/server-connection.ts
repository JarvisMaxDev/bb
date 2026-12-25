import type { Agent as HttpsAgent } from "node:https";
import {
  connectReadingServerKey,
  createPinnedHttpsAgent,
  pinnedDispatcherConnect,
  ServerKeyMismatchError,
} from "@bb/config/pinned-tls";
import { loadCliConfig, loadCliServerKey } from "@bb/config/cli";
import {
  encryptedOrigin,
  sameServerAddress,
  serverAddress,
} from "@bb/config/server-key-pin";
import { Agent, getGlobalDispatcher, type Dispatcher } from "undici";
import {
  hasPinnedServers,
  pinnedAddressesForKey,
  pinServerKey,
  readPinnedServerKey,
} from "./pinned-servers.js";
import {
  readServerCredential,
  saveServerCredential,
  serverOrigin,
} from "./server-credentials.js";

const SIGN_IN_TIMEOUT_MS = 30_000;
const SIGN_IN_RESPONSE_MAX_BYTES = 64 * 1024;

export type CliRequestInit = RequestInit & {
  dispatcher?: Dispatcher;
  headersTimeoutMs?: number;
};

export class UntrustedServerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UntrustedServerError";
  }
}

function isEncryptedUrl(url: string): boolean {
  return ["https:", "wss:"].includes(new URL(url).protocol);
}

function knownServerKey(url: string): string | null {
  const pinned = readPinnedServerKey(url);
  if (pinned !== null) return pinned;
  const machineServerKey = loadCliServerKey();
  return machineServerKey !== undefined &&
    sameServerAddress(url, loadCliConfig().BB_SERVER_URL)
    ? machineServerKey
    : null;
}

function knowsAnyServerKey(): boolean {
  return hasPinnedServers() || loadCliServerKey() !== undefined;
}

const recognizedServers = new Map<string, Promise<string | null>>();

async function recognizeMovedServer(origin: string): Promise<string | null> {
  if (!hasPinnedServers()) return null;
  let serverKey: string;
  try {
    const connection = await connectReadingServerKey(serverAddress(origin));
    connection.socket.on("error", () => {});
    connection.socket.destroy();
    serverKey = connection.serverKey;
  } catch {
    return null;
  }
  const knownAddresses = pinnedAddressesForKey(serverKey);
  if (knownAddresses.length === 0) return null;
  const [newestCredential] = knownAddresses
    .map((address) => readServerCredential(`https://${address}`))
    .filter((credential) => credential !== null)
    .sort(
      (left, right) => right.accessTokenExpiresAt - left.accessTokenExpiresAt,
    );
  await pinServerKey(origin, serverKey);
  if (newestCredential !== undefined && readServerCredential(origin) === null) {
    await saveServerCredential(origin, newestCredential);
  }
  return serverKey;
}

export async function trustedServerKey(url: string): Promise<string | null> {
  if (!URL.canParse(url)) return null;
  const pinned = knownServerKey(url);
  if (!isEncryptedUrl(url)) {
    if (pinned === null) return null;
    const { host } = new URL(url);
    throw new UntrustedServerError(
      `This computer connected to ${host} over an encrypted connection, so it won't use unencrypted HTTP there. Use ${encryptedOrigin(url)} (for example BB_SERVER_URL=${encryptedOrigin(url)}).`,
    );
  }
  if (pinned !== null) return pinned;
  const origin = serverOrigin(url);
  if (readServerCredential(origin) !== null) return null;
  const recognized =
    recognizedServers.get(origin) ?? recognizeMovedServer(origin);
  recognizedServers.set(origin, recognized);
  return recognized;
}

const pinnedDispatchers = new Map<string, Dispatcher>();

function pinnedDispatcher(serverKey: string): Dispatcher {
  const existing = pinnedDispatchers.get(serverKey);
  if (existing !== undefined) return existing;
  const dispatcher = new Agent({ connect: pinnedDispatcherConnect(serverKey) });
  pinnedDispatchers.set(serverKey, dispatcher);
  return dispatcher;
}

function redirectCheckingDispatcher(url: string): Dispatcher | undefined {
  const encrypted = isEncryptedUrl(url);
  if (!encrypted && !knowsAnyServerKey()) return undefined;
  return getGlobalDispatcher().compose((dispatch) => (options, handler) => {
    const origin = String(options.origin);
    if (encrypted && !isEncryptedUrl(origin)) {
      throw new UntrustedServerError(
        `${serverOrigin(url)} redirected the request to unencrypted HTTP at ${origin}, so it was not sent there.`,
      );
    }
    if (knownServerKey(origin) !== null) {
      throw new UntrustedServerError(
        `The request was redirected to ${origin}, where this CLI accepts only the server key it signed in with, so it was not sent there. Use that bb directly with BB_SERVER_URL=${encryptedOrigin(origin)}.`,
      );
    }
    return dispatch(options, handler);
  });
}

function requestDispatcher(
  url: string,
  serverKey: string | null,
  headersTimeoutMs: number | undefined,
): Dispatcher | undefined {
  const dispatcher =
    serverKey === null
      ? redirectCheckingDispatcher(url)
      : pinnedDispatcher(serverKey);
  if (headersTimeoutMs === undefined) return dispatcher;
  return (dispatcher ?? getGlobalDispatcher()).compose(
    (dispatch) => (options, handler) =>
      dispatch({ ...options, headersTimeout: headersTimeoutMs }, handler),
  );
}

export function explainConnectionError(error: unknown): unknown {
  for (let current = error; current instanceof Error; current = current.cause) {
    if (current instanceof UntrustedServerError) return current;
    if (current instanceof ServerKeyMismatchError) {
      return new UntrustedServerError(
        `${current.message} Another computer may be answering at this address. If bb was reinstalled there, make a new code on the server computer with \`bb access pair\` and sign in again with \`bb access login\`.`,
      );
    }
  }
  return error;
}

function isUnknownServer(error: unknown): boolean {
  for (let current = error; current instanceof Error; current = current.cause) {
    if ("code" in current && current.code === "DEPTH_ZERO_SELF_SIGNED_CERT")
      return true;
  }
  return false;
}

export async function fetchTrustingKey(
  input: RequestInfo | URL,
  init: CliRequestInit | undefined,
  serverKey: string | null,
): Promise<Response> {
  const { headersTimeoutMs, ...request } = init ?? {};
  const url = input instanceof Request ? input.url : String(input);
  const dispatcher = requestDispatcher(url, serverKey, headersTimeoutMs);
  try {
    const options: CliRequestInit = {
      ...request,
      ...(dispatcher === undefined ? {} : { dispatcher }),
    };
    return await fetch(input, options);
  } catch (error) {
    if (serverKey === null && isUnknownServer(error)) {
      throw new UntrustedServerError(
        `This CLI doesn't know the server at ${serverOrigin(url)} yet, so nothing was sent. Make a code on the server computer with \`bb access pair\` and sign in with \`bb access login\`.`,
      );
    }
    throw explainConnectionError(error);
  }
}

async function readLimitedResponse(response: Response): Promise<Response> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = response.body?.getReader();
  while (reader !== undefined) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > SIGN_IN_RESPONSE_MAX_BYTES) {
      await reader.cancel();
      throw new UntrustedServerError(
        "The server's answer to the sign-in is too long for a bb server, so it was ignored.",
      );
    }
    chunks.push(value);
  }
  return new Response(chunks.length === 0 ? null : Buffer.concat(chunks), {
    headers: response.headers,
    status: response.status,
    statusText: response.statusText,
  });
}

export async function fetchForSignIn(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  serverKey: string | null,
): Promise<Response> {
  const response = await fetchTrustingKey(
    input,
    {
      ...init,
      redirect: "manual",
      signal: AbortSignal.timeout(SIGN_IN_TIMEOUT_MS),
    },
    serverKey,
  );
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    const url = input instanceof Request ? input.url : String(input);
    const location = response.headers.get("location") ?? "";
    const target = URL.canParse(location, url)
      ? ` to ${new URL(location, url).origin}`
      : "";
    throw new UntrustedServerError(
      `${serverOrigin(url)} redirected the sign-in${target}. bb doesn't follow redirects with a code or a sign-in. If you trust that address, sign in to it directly.`,
    );
  }
  return readLimitedResponse(response);
}

export async function websocketAgent(
  url: string,
): Promise<HttpsAgent | undefined> {
  const serverKey = await trustedServerKey(url);
  return serverKey === null ? undefined : createPinnedHttpsAgent(serverKey);
}

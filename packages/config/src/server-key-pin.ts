export const ENCRYPTION_REQUIRED_HEADER = "x-bb-encryption-required";
const PIN_BYTES = 32;
const BASE64_PIN_PATTERN = /^[A-Za-z0-9+/]{43}=$/u;
const PAIRING_PATH = "/pair";

export function parseServerKeyPin(value: string): string | null {
  const base64 = value
    .trim()
    .replace(/^sha256\/\//u, "")
    .replace(/-/gu, "+")
    .replace(/_/gu, "/")
    .replace(/=+$/u, "");
  const pin = `${base64}=`;
  if (!BASE64_PIN_PATTERN.test(pin)) return null;
  const bytes = atob(pin);
  return bytes.length === PIN_BYTES && btoa(bytes) === pin ? pin : null;
}

export interface ServerAddress {
  hostname: string;
  port: number;
}

export function serverAddress(url: string): ServerAddress {
  const { hostname, port, protocol } = new URL(url);
  return {
    hostname,
    port:
      port !== ""
        ? Number(port)
        : protocol === "http:" || protocol === "ws:"
          ? 80
          : 443,
  };
}

export function encryptedOrigin(url: string): string {
  const { hostname, port } = serverAddress(url);
  return new URL(`https://${hostname}:${String(port)}`).origin;
}

export function sameServerAddress(left: string, right: string): boolean {
  if (!URL.canParse(left) || !URL.canParse(right)) return false;
  const [a, b] = [serverAddress(left), serverAddress(right)];
  return a.hostname === b.hostname && a.port === b.port;
}

export interface ServerWithKey {
  serverKey?: string | undefined;
  serverUrl?: string | undefined;
}

export function serverKeyForUrl(
  url: string,
  servers: readonly ServerWithKey[],
): string | undefined {
  return servers.find(
    ({ serverKey, serverUrl }) =>
      serverKey !== undefined &&
      serverUrl !== undefined &&
      sameServerAddress(serverUrl, url),
  )?.serverKey;
}

function linkServerKey(serverKey: string): string {
  return serverKey
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
}

export function formatPairingLink(args: {
  origin: string;
  code: string;
  serverKey: string | null;
}): string {
  const key =
    args.serverKey === null ? "" : `&key=${linkServerKey(args.serverKey)}`;
  return `${args.origin}${PAIRING_PATH}#code=${encodeURIComponent(args.code)}${key}`;
}

const APP_PAIRING_URL = "bb://settings/servers/add";

export function formatAppPairingLink(args: {
  origin: string;
  code: string;
  serverKey: string | null;
}): string {
  const params = new URLSearchParams({
    serverUrl:
      args.serverKey === null ? args.origin : encryptedOrigin(args.origin),
    code: args.code,
    ...(args.serverKey === null ? {} : { key: linkServerKey(args.serverKey) }),
  });
  return `${APP_PAIRING_URL}?${params.toString()}`;
}

export interface PairingLink {
  origin: string;
  code: string;
  serverKey: string | null;
}

export type ParsePairingLinkResult =
  | { ok: true; link: PairingLink }
  | { ok: false; problem: "not-a-pairing-link" | "invalid-server-key" };

export function parsePairingLink(value: string): ParsePairingLinkResult {
  if (!URL.canParse(value)) return { ok: false, problem: "not-a-pairing-link" };
  const url = new URL(value);
  const fragment = new URLSearchParams(url.hash.slice(1));
  const code = fragment.get("code");
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.pathname !== PAIRING_PATH ||
    url.username !== "" ||
    url.password !== "" ||
    code === null ||
    code === ""
  ) {
    return { ok: false, problem: "not-a-pairing-link" };
  }
  const key = fragment.get("key");
  if (key === null) {
    return { ok: true, link: { origin: url.origin, code, serverKey: null } };
  }
  const serverKey = parseServerKeyPin(key);
  return serverKey === null
    ? { ok: false, problem: "invalid-server-key" }
    : { ok: true, link: { origin: url.origin, code, serverKey } };
}

export interface PairingLinkTarget {
  origin: string;
  serverKey: string | null;
}

export function pairingLinkTarget(args: {
  connectionTrusted: boolean;
  localNetwork: { encryptedUrls: readonly string[]; serverKey: string | null };
  origin: string | null;
  plainHttpEnabled: boolean;
}): PairingLinkTarget | null {
  const { encryptedUrls, serverKey } = args.localNetwork;
  const wanted = args.origin === null ? null : serverAddress(args.origin);
  const encryptedUrl = encryptedUrls.find((url) => {
    const { hostname, port } = serverAddress(url);
    return (
      wanted === null || (hostname === wanted.hostname && port === wanted.port)
    );
  });
  if (encryptedUrl === undefined) {
    return args.origin === null
      ? null
      : { origin: args.origin, serverKey: null };
  }
  const { hostname, port } = serverAddress(encryptedUrl);
  return {
    origin: args.plainHttpEnabled
      ? (args.origin ?? new URL(`http://${hostname}:${String(port)}`).origin)
      : new URL(encryptedUrl).origin,
    serverKey: args.connectionTrusted ? serverKey : null,
  };
}

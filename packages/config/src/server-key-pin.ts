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

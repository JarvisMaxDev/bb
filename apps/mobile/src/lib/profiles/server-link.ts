import {
  encryptedOrigin,
  parsePairingLink,
  parseServerKeyPin,
  sameServerAddress,
} from "@bb/config/server-key-pin";
import { parseIncomingLink } from "../links/incoming-link";
import { validateDirectServerUrl } from "./direct-url";
import type { DirectServerProfile, ServerProfile } from "./profile";

const ADD_SERVER_PATH = "/settings/servers/add";

export interface ServerLink {
  serverUrl: string;
  code: string;
  serverKey: string | null;
}

export type ServerLinkResult =
  | { ok: true; link: ServerLink }
  | { ok: false; message: string };

const INCOMPLETE_KEY =
  "The server key in this link is incomplete, so nothing was sent. Copy the whole link again.";

function toLink(
  url: string,
  code: string,
  key: string | null,
): ServerLinkResult {
  const validation = validateDirectServerUrl(url);
  if (!validation.ok) return { ok: false, message: validation.message };
  if (key === null) {
    return {
      ok: true,
      link: { serverUrl: validation.serverUrl, code, serverKey: null },
    };
  }
  const serverKey = parseServerKeyPin(key);
  return serverKey === null
    ? { ok: false, message: INCOMPLETE_KEY }
    : {
        ok: true,
        link: {
          serverUrl: encryptedOrigin(validation.serverUrl),
          code,
          serverKey,
        },
      };
}

export function serverLinkFromParams(params: {
  serverUrl?: string;
  code?: string;
  key?: string;
}): ServerLinkResult | null {
  const { code, key, serverUrl } = params;
  if (serverUrl === undefined || code === undefined) return null;
  return toLink(serverUrl, code, key ?? null);
}

export function parseServerLink(raw: string): ServerLinkResult | null {
  const text = raw.trim();
  const page = parsePairingLink(text);
  if (page.ok) {
    return toLink(page.link.origin, page.link.code, page.link.serverKey);
  }
  if (page.problem === "invalid-server-key") {
    return { ok: false, message: INCOMPLETE_KEY };
  }
  const app = parseIncomingLink(text);
  if (app.kind !== "scheme") return null;
  const url = new URL(app.path, "bb://app");
  if (url.pathname !== ADD_SERVER_PATH) return null;
  return serverLinkFromParams(Object.fromEntries(url.searchParams));
}

export type AddServerSource = "typed" | "scanner" | "link";

export interface ServerSavePlan {
  profile: DirectServerProfile | null;
  needsConfirmation: boolean;
}

export function planServerSave(args: {
  profiles: readonly ServerProfile[];
  repairProfileId: string | null;
  serverUrl: string;
  serverKey: string | null;
  source: AddServerSource;
}): ServerSavePlan {
  const { repairProfileId, serverKey, serverUrl, source } = args;
  const direct = args.profiles.filter((profile) => profile.mode === "direct");
  const profile =
    direct.find(({ id }) => id === repairProfileId) ??
    direct.find((saved) => sameServerAddress(saved.serverUrl, serverUrl)) ??
    direct.find(
      (saved) => serverKey !== null && saved.serverKey === serverKey,
    ) ??
    null;
  return { profile, needsConfirmation: profile !== null && source === "link" };
}

export function savedServerKey(
  profiles: readonly ServerProfile[],
  serverUrl: string,
): string | null {
  for (const profile of profiles) {
    if (
      profile.mode === "direct" &&
      profile.serverKey !== null &&
      sameServerAddress(profile.serverUrl, serverUrl)
    ) {
      return profile.serverKey;
    }
  }
  return null;
}

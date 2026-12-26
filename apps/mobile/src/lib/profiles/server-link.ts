import {
  encryptedOrigin,
  parsePairingLink,
  parseServerKeyPin,
  sameServerAddress,
} from "@bb/config/server-key-pin";
import { parseIncomingLink } from "../links/incoming-link";
import { isLocalNetworkHost, validateDirectServerUrl } from "./direct-url";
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
const KEY_OUTSIDE_LOCAL_NETWORK =
  "This link has a server key, but its address is not on a local network, so nothing was sent.";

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
  if (!isLocalNetworkHost(new URL(validation.serverUrl).hostname)) {
    return { ok: false, message: KEY_OUTSIDE_LOCAL_NETWORK };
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

type RouteParams = Readonly<Record<string, string | string[] | undefined>>;

function routeParam(params: RouteParams, name: string): string | null {
  const value = params[name];
  return (Array.isArray(value) ? value[0] : value) ?? null;
}

function serverLinkFromParams(params: RouteParams): ServerLinkResult | null {
  const serverUrl = routeParam(params, "serverUrl");
  const code = routeParam(params, "code");
  const key = routeParam(params, "key");
  if (serverUrl === null || (code === null && key === null)) return null;
  return toLink(serverUrl, code ?? "", key);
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

export interface AddServerStart {
  repair: DirectServerProfile | null;
  link: ServerLink | null;
  source: AddServerSource;
  url: string;
  code: string;
  problem: string | null;
}

export function addServerStart(
  params: RouteParams,
  profiles: readonly ServerProfile[],
): AddServerStart {
  const profileId = routeParam(params, "profileId");
  const repair = profiles.find(({ id }) => id === profileId);
  if (repair?.mode === "direct") {
    return {
      repair,
      link: null,
      source: "typed",
      url: repair.serverUrl,
      code: "",
      problem: null,
    };
  }
  const serverUrl = routeParam(params, "serverUrl");
  const incoming = serverLinkFromParams(params);
  const link = incoming?.ok === true ? incoming.link : null;
  const problem = incoming?.ok === false ? incoming.message : null;
  return {
    repair: null,
    link,
    source: serverUrl === null ? "typed" : "link",
    url: problem === null ? (link?.serverUrl ?? serverUrl ?? "") : "",
    code: link?.code ?? "",
    problem,
  };
}

export interface AddressEdit {
  link: ServerLink | null;
  source: AddServerSource;
  url: string;
  problem: string | null;
}

export function editAddress(text: string): AddressEdit {
  const pasted = parseServerLink(text);
  if (pasted === null) {
    return { link: null, source: "typed", url: text, problem: null };
  }
  return pasted.ok
    ? {
        link: pasted.link,
        source: "link",
        url: pasted.link.serverUrl,
        problem: null,
      }
    : { link: null, source: "typed", url: "", problem: pasted.message };
}

export type ServerChange = "link" | "other-server" | "new-address";

export interface ServerSavePlan {
  profile: DirectServerProfile | null;
  confirm: ServerChange | null;
}

export function sameServerPath(a: string, b: string): boolean {
  const path = (url: string) => new URL(url).pathname.replace(/\/+$/u, "");
  return sameServerAddress(a, b) && path(a) === path(b);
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
  const repaired = direct.filter(({ id }) => id === repairProfileId);
  const hasAddress = (saved: DirectServerProfile) =>
    serverKey === null && saved.serverKey === null
      ? sameServerPath(saved.serverUrl, serverUrl)
      : sameServerAddress(saved.serverUrl, serverUrl);
  const hasKey = (saved: DirectServerProfile) =>
    serverKey !== null && saved.serverKey === serverKey;
  const profile =
    repaired.find(
      (saved) =>
        hasKey(saved) || (saved.serverKey === null && hasAddress(saved)),
    ) ??
    direct.find((saved) => hasKey(saved) && hasAddress(saved)) ??
    direct.find(hasKey) ??
    repaired.find(hasAddress) ??
    direct.find(hasAddress) ??
    repaired.find((saved) => serverKey !== null || saved.serverKey === null) ??
    null;
  if (profile === null) return { profile, confirm: null };
  if (source === "link") return { profile, confirm: "link" };
  const isRepaired = profile.id === repairProfileId;
  if (hasKey(profile)) {
    const moves = !hasAddress(profile) && !isRepaired && source === "typed";
    return { profile, confirm: moves ? "new-address" : null };
  }
  const isKnown =
    hasAddress(profile) &&
    (isRepaired || serverKey === null || profile.serverKey === null);
  return { profile, confirm: isKnown ? null : "other-server" };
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

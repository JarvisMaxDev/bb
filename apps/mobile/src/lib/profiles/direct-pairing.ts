import { encryptedOrigin } from "@bb/config/server-key-pin";
import {
  createDirectDeviceAuth,
  redeemDevicePairing,
  type DeviceAccessRecord,
  type DeviceAccessStore,
  type DeviceCryptoDeps,
} from "../device-auth";
import { createMobileFetch } from "../sdk/mobile-fetch";
import { WrongServerError, type PairingTls } from "../server-keys";
import { isLocalNetworkHost, isLoopbackHost } from "./direct-url";
import { probeServer, type ProbeFetch } from "./probe";

export const DIRECT_SIGN_IN_HELP =
  "This bb needs a sign-in code. On the server machine run “bb access pair”, or open Settings → Devices on a signed-in browser.";
export const PLAIN_HTTP_WARNING =
  "This server answers only without encryption. Either it is an old version of bb, or someone on this network is blocking the encrypted connection. Without encryption, anyone on this network can read your threads and your sign-in.";
const NOT_SENT = "The code was not sent.";
const LOCAL_NETWORK_HELP =
  "If your phone asks to let bb reach devices on your local network, allow it and try again.";

export type DirectServerCheck =
  | {
      kind: "ready";
      serverUrl: string;
      serverKey: string | null;
      device: DeviceAccessRecord | null;
    }
  | {
      kind: "needs-code";
      serverUrl: string;
      encryption: "system" | "server-key";
      message: string;
    }
  | { kind: "needs-plain-http"; serverUrl: string; message: string }
  | { kind: "failed"; message: string };

function errorText(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  return text.replace(/\.$/u, "");
}

function withLocalNetworkHelp(message: string, serverUrl: string): string {
  return isLocalNetworkHost(new URL(serverUrl).hostname)
    ? `${message.replace(/\.$/u, "")}. ${LOCAL_NETWORK_HELP}`
    : message;
}

function probeFailure(
  stage: "health" | "config",
  error: string,
): DirectServerCheck {
  const where =
    stage === "health"
      ? "Could not reach the server"
      : "Reached the server, but it does not look like bb";
  return { kind: "failed", message: `${where}: ${error}` };
}

export async function checkServerAsIs(
  serverUrl: string,
  fetchImpl: ProbeFetch,
): Promise<DirectServerCheck> {
  const probe = await probeServer(serverUrl, fetchImpl);
  if (probe.ok) {
    return {
      kind: "ready",
      serverUrl: probe.serverUrl,
      serverKey: null,
      device: null,
    };
  }
  if (probe.stage === "sign-in") {
    return {
      kind: "needs-code",
      serverUrl: probe.serverUrl,
      encryption: "system",
      message: DIRECT_SIGN_IN_HELP,
    };
  }
  return probeFailure(probe.stage, probe.error);
}

export interface CheckDirectServerArgs {
  serverUrl: string;
  savedKey: string | null;
  fetchImpl: ProbeFetch;
  tls: Pick<PairingTls, "readServerIdentity">;
}

export async function checkDirectServer(
  args: CheckDirectServerArgs,
): Promise<DirectServerCheck> {
  const { fetchImpl, savedKey, serverUrl } = args;
  const { hostname, protocol } = new URL(serverUrl);
  const plainHttp = protocol === "http:";
  if (savedKey === null && plainHttp && isLoopbackHost(hostname)) {
    return checkServerAsIs(serverUrl, fetchImpl);
  }
  let asIs: DirectServerCheck | null = null;
  if (savedKey === null && !plainHttp) {
    asIs = await checkServerAsIs(serverUrl, fetchImpl);
    if (asIs.kind !== "failed" || !isLocalNetworkHost(hostname)) return asIs;
  }
  const origin = encryptedOrigin(serverUrl);
  const readTrust = async () =>
    (await args.tls.readServerIdentity(origin)).certificateTrusted;
  let trusted: boolean;
  try {
    trusted = await readTrust();
  } catch (error) {
    if (savedKey !== null) {
      return {
        kind: "failed",
        message: withLocalNetworkHelp(
          `Could not open an encrypted connection to ${origin}: ${errorText(error)}. This phone paired with this bb encrypted, so it does not connect without encryption`,
          origin,
        ),
      };
    }
    if (asIs !== null) {
      return asIs.kind === "failed"
        ? { ...asIs, message: withLocalNetworkHelp(asIs.message, origin) }
        : asIs;
    }
    const plain = await probeServer(serverUrl, (url, init) =>
      fetchImpl(url, { ...init, credentials: "omit" }),
    );
    if (!plain.ok && plain.stage !== "sign-in") {
      return probeFailure(
        plain.stage,
        plain.stage === "health"
          ? withLocalNetworkHelp(plain.error, serverUrl)
          : plain.error,
      );
    }
    try {
      trusted = await readTrust();
    } catch {
      return {
        kind: "needs-plain-http",
        serverUrl,
        message: PLAIN_HTTP_WARNING,
      };
    }
  }
  if (savedKey === null && trusted) {
    return asIs ?? checkServerAsIs(origin, fetchImpl);
  }
  return {
    kind: "needs-code",
    serverUrl: origin,
    encryption: "server-key",
    message: DIRECT_SIGN_IN_HELP,
  };
}

export interface PairDirectServerArgs {
  serverUrl: string;
  serverKey: string | null;
  code: string;
  label: string;
  crypto: DeviceCryptoDeps;
  fetchImpl: typeof fetch;
  now?: () => number;
}

function discardingStore(): DeviceAccessStore {
  return {
    read: async () => null,
    write: async () => {},
    remove: async () => {},
  };
}

export async function pairDirectServer(
  args: PairDirectServerArgs,
): Promise<DirectServerCheck> {
  const redeemed = await redeemDevicePairing(args);
  const encryption = args.serverKey === null ? "system" : "server-key";
  if (!redeemed.ok) {
    return {
      kind: "needs-code",
      serverUrl: args.serverUrl,
      encryption,
      message: redeemed.error,
    };
  }
  let record = redeemed.record;
  const auth = createDirectDeviceAuth({
    profileId: "pairing",
    serverUrl: args.serverUrl,
    record,
    store: {
      ...discardingStore(),
      write: async (_profileId, next) => {
        record = next;
      },
    },
    crypto: args.crypto,
    baseFetch: args.fetchImpl,
    ...(args.now === undefined ? {} : { now: args.now }),
  });
  const probe = await probeServer(args.serverUrl, (url, init) =>
    auth.fetch(url, init),
  );
  if (probe.ok) {
    return {
      kind: "ready",
      serverUrl: probe.serverUrl,
      serverKey: args.serverKey,
      device: record,
    };
  }
  if (probe.stage === "sign-in") {
    return {
      kind: "needs-code",
      serverUrl: args.serverUrl,
      encryption,
      message: probe.error,
    };
  }
  return probeFailure(probe.stage, probe.error);
}

export async function pairLocalServer(
  args: Omit<PairDirectServerArgs, "fetchImpl" | "serverKey"> & {
    linkKey: string | null;
    savedKey: string | null;
    tls: PairingTls;
  },
): Promise<DirectServerCheck> {
  const { code, linkKey, savedKey, serverUrl, tls } = args;
  const refused = (message: string): DirectServerCheck => ({
    kind: "needs-code",
    serverUrl,
    encryption: "server-key",
    message,
  });
  let serverKey: string | null;
  let proved: boolean;
  try {
    serverKey = linkKey ?? (await tls.readServerIdentity(serverUrl)).serverKey;
    proved =
      serverKey !== null &&
      (await tls.serverProvesCode({ code, serverKey, serverUrl }));
  } catch (error) {
    if (error instanceof WrongServerError) {
      return refused(
        `${error.message}. ${NOT_SENT} Check that you are on the right network, or make a new QR code on the server computer.`,
      );
    }
    return refused(
      withLocalNetworkHelp(
        `Could not check the server at ${serverUrl}: ${errorText(error)}. ${NOT_SENT}`,
        serverUrl,
      ),
    );
  }
  if (serverKey === null || !proved) {
    const reason =
      savedKey !== null && savedKey !== serverKey
        ? "This is not the bb this phone paired with, and it could not prove that it made this code."
        : "This server could not prove that it made this code. Either the code is wrong, expired or already used, or another computer answers at this address.";
    return refused(
      `${reason} ${NOT_SENT} Make a new code on the server computer and try again.`,
    );
  }
  return pairDirectServer({
    ...args,
    serverKey,
    fetchImpl: createMobileFetch(tls.fetchWithKey(serverKey)),
  });
}

export async function adoptDirectDevice(
  args: Omit<PairDirectServerArgs, "serverKey"> & { store: DeviceAccessStore },
): Promise<DeviceAccessRecord | null> {
  const check = await pairDirectServer({ ...args, serverKey: null });
  if (check.kind !== "ready" || check.device === null) return null;
  await args.store.write(check.device.credentialId, check.device);
  return check.device;
}

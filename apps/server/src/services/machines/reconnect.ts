import { getHost, getLatestSessionForHost } from "@bb/db";
import type { HostReconnectResponse } from "@bb/server-contract";
import type { AppDeps } from "../../types.js";
import { ApiError } from "../../errors.js";
import {
  findUnusedEnrollmentCredential,
  type EnrollmentBootstrap,
} from "./enrollments.js";
import { enrollmentCommands } from "./manual-enrollment-command.js";
import {
  serverAccess,
  type MachineServerAccessGrant,
} from "./server-access.js";

type Dependencies = Pick<AppDeps, "db" | "hub" | "logger" | "machineAuth">;

const SERVER_ACCESS_TIMEOUT_MS = 60_000;

export async function prepareReconnect(
  deps: Dependencies,
  hostId: string,
  { encrypting }: { encrypting: boolean },
): Promise<HostReconnectResponse> {
  let grant: MachineServerAccessGrant;
  try {
    grant = await serverAccess.resolve(deps, {
      key: hostId,
      hostId,
      signal: AbortSignal.timeout(SERVER_ACCESS_TIMEOUT_MS),
    });
  } catch (error) {
    throw new ApiError(
      409,
      "machine_reconnect_unavailable",
      error instanceof Error ? error.message : String(error),
    );
  }
  if (encrypting && new URL(grant.serverUrl).protocol !== "https:") {
    throw new ApiError(
      409,
      "machine_reconnect_unavailable",
      `This machine is connected, and its address for this server, ${grant.serverUrl}, is not encrypted, so reconnecting it would not encrypt the connection.`,
    );
  }
  const credential = await deps.machineAuth.issueHostEnrollKey({
    hostId,
    enrollSource: "reconnect",
  });
  const bootstrap = {
    hostId,
    serverUrl: grant.serverUrl,
    ...(grant.serverKey === undefined ? {} : { serverKey: grant.serverKey }),
    credential: credential.key,
    expiresAt: credential.expiresAt,
  };
  return {
    ...enrollmentCommands(bootstrap),
    expiresAt: credential.expiresAt,
    hostId,
  };
}

export async function reconnectBootstrapForCredential(
  deps: Dependencies,
  credential: string,
): Promise<EnrollmentBootstrap | null> {
  const enrollment = await findUnusedEnrollmentCredential(deps.db, credential);
  if (enrollment?.enrollSource !== "reconnect") return null;
  const host = getHost(deps.db, enrollment.hostId);
  if (!host || host.destroyedAt !== null || host.phase !== "active")
    return null;
  const grant = await serverAccess.repair(deps, {
    key: host.id,
    hostId: host.id,
    signal: AbortSignal.timeout(SERVER_ACCESS_TIMEOUT_MS),
  });
  const session = getLatestSessionForHost(deps.db, { hostId: host.id });
  return {
    hostId: host.id,
    serverUrl: grant.serverUrl,
    ...(grant.serverKey === undefined ? {} : { serverKey: grant.serverKey }),
    ...(grant.headers === undefined ? {} : { headers: grant.headers }),
    credential,
    expiresAt: enrollment.expiresAt,
    reconnect: true,
    ...(session === null ? {} : { dataDir: session.dataDir }),
  };
}

import { sameServerAddress } from "@bb/config/server-key-pin";
import type { DeviceAccessRecord } from "../device-auth";
import type { DirectServerCheck } from "./direct-pairing";
import type {
  DirectServerAccess,
  DirectServerProfile,
  ServerProfile,
} from "./profile";
import {
  planServerSave,
  type AddServerSource,
  type ServerChange,
} from "./server-link";

export interface PairTarget {
  serverUrl: string;
  encryption: "system" | "server-key";
}

export interface ServerSave {
  profile: DirectServerProfile | null;
  serverUrl: string;
  serverKey: string | null;
  access: DirectServerAccess | null;
  device: DeviceAccessRecord | null;
  replacedCredentialId: string | null;
}

export interface ServerConnectDeps {
  listProfiles(): readonly ServerProfile[];
  repairProfileId: string | null;
  check(serverUrl: string): Promise<DirectServerCheck>;
  checkPlainHttp(serverUrl: string): Promise<DirectServerCheck>;
  pair(
    target: PairTarget,
    code: string,
    linkKey: string | null,
  ): Promise<DirectServerCheck>;
  confirmChange(
    profile: DirectServerProfile,
    change: ServerChange,
  ): Promise<boolean>;
  save(save: ServerSave): Promise<void>;
}

export interface ServerEntry {
  code: string;
  source: AddServerSource;
}

type Unfinished = Exclude<DirectServerCheck, { kind: "ready" }>;

export type ServerConnectResult =
  | { kind: "saved" }
  | { kind: "cancelled" }
  | (Unfinished & { confirmedId: string | null });

type ReadyServer = Extract<DirectServerCheck, { kind: "ready" }>;

function serverSave(
  profile: DirectServerProfile | null,
  ready: ReadyServer,
): ServerSave {
  const { device, serverKey, serverUrl } = ready;
  const saved = profile?.access ?? null;
  const kept =
    device === null &&
    profile !== null &&
    sameServerAddress(profile.serverUrl, serverUrl)
      ? saved
      : null;
  const access = device === null ? kept : { credentialId: device.credentialId };
  return {
    profile,
    serverUrl,
    serverKey,
    access,
    device,
    replacedCredentialId:
      saved !== null && saved.credentialId !== access?.credentialId
        ? saved.credentialId
        : null,
  };
}

export function createServerConnect(deps: ServerConnectDeps) {
  const agree = async (
    server: { serverUrl: string; serverKey: string | null },
    source: AddServerSource,
    confirmedId: string | null,
  ): Promise<{
    ok: boolean;
    profile: DirectServerProfile | null;
    confirmedId: string | null;
  }> => {
    const { confirm, profile } = planServerSave({
      profiles: deps.listProfiles(),
      repairProfileId: deps.repairProfileId,
      serverUrl: server.serverUrl,
      serverKey: server.serverKey,
      source,
    });
    if (profile === null || confirm === null || profile.id === confirmedId) {
      return { ok: true, profile, confirmedId };
    }
    const ok = await deps.confirmChange(profile, confirm);
    return { ok, profile, confirmedId: ok ? profile.id : null };
  };

  const finish = async (
    result: DirectServerCheck,
    source: AddServerSource,
    confirmedId: string | null,
  ): Promise<ServerConnectResult> => {
    if (result.kind !== "ready") return { ...result, confirmedId };
    const { ok, profile } = await agree(result, source, confirmedId);
    if (!ok) return { kind: "cancelled" };
    await deps.save(serverSave(profile, result));
    return { kind: "saved" };
  };

  const signIn = (
    check: DirectServerCheck,
    code: string,
  ): Promise<DirectServerCheck> => {
    if (code === "") return Promise.resolve(check);
    if (check.kind === "needs-code") return deps.pair(check, code, null);
    return check.kind === "ready"
      ? deps.pair(
          { serverUrl: check.serverUrl, encryption: "system" },
          code,
          null,
        )
      : Promise.resolve(check);
  };

  return {
    async connect(
      server: { serverUrl: string; serverKey: string | null },
      { code, source }: ServerEntry,
    ): Promise<ServerConnectResult> {
      const { serverKey, serverUrl } = server;
      const { confirmedId, ok } = await agree(server, source, null);
      if (!ok) return { kind: "cancelled" };
      if (serverKey === null) {
        const check = await deps.check(serverUrl);
        return finish(await signIn(check, code), source, confirmedId);
      }
      const result = await deps.pair(
        { serverUrl, encryption: "server-key" },
        code,
        serverKey,
      );
      return result.kind === "needs-code"
        ? { kind: "failed", message: result.message, confirmedId }
        : finish(result, source, confirmedId);
    },

    async enterCode(
      target: PairTarget,
      { code, source }: ServerEntry,
      confirmedId: string | null,
    ): Promise<ServerConnectResult> {
      return finish(await deps.pair(target, code, null), source, confirmedId);
    },

    async acceptPlainHttp(
      serverUrl: string,
      { code, source }: ServerEntry,
      confirmedId: string | null,
    ): Promise<ServerConnectResult> {
      const check = await deps.checkPlainHttp(serverUrl);
      return finish(await signIn(check, code), source, confirmedId);
    },
  };
}

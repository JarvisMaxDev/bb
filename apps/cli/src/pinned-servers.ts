import { readFileSync } from "node:fs";
import { join } from "node:path";
import { serverAddress } from "@bb/config/server-key-pin";
import { z } from "zod";
import { resolveCliDataDir } from "./cli-error-log.js";
import {
  withOwnerOnlyJsonLock,
  writeOwnerOnlyJson,
} from "./owner-only-json.js";

const PINNED_SERVERS_FILE_NAME = "pinned-servers.json";

const pinnedServersFileSchema = z
  .object({
    version: z.literal(1),
    servers: z.record(
      z.string(),
      z.object({ serverKey: z.string().min(1) }).strict(),
    ),
  })
  .strict();
type PinnedServersFile = z.infer<typeof pinnedServersFileSchema>;

export function pinnedServersPath(
  env: NodeJS.ProcessEnv = process.env,
): string {
  return join(resolveCliDataDir(env), PINNED_SERVERS_FILE_NAME);
}

function readPinnedServersFile(path: string): PinnedServersFile {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return { version: 1, servers: {} };
    }
    throw error;
  }
  let parsed: z.ZodSafeParseResult<PinnedServersFile> | null;
  try {
    parsed = pinnedServersFileSchema.safeParse(JSON.parse(raw));
  } catch {
    parsed = null;
  }
  if (parsed?.success !== true) {
    throw new Error(
      `${path} is damaged, so this CLI can't check which bb it is talking to. Delete the file and sign in again with \`bb access login\`.`,
    );
  }
  return parsed.data;
}

function addressKey(url: string): string {
  const { hostname, port } = serverAddress(url);
  return `${hostname}:${String(port)}`;
}

export function readPinnedServerKey(
  serverUrl: string,
  path: string = pinnedServersPath(),
): string | null {
  return (
    readPinnedServersFile(path).servers[addressKey(serverUrl)]?.serverKey ??
    null
  );
}

export function pinnedAddressesForKey(
  serverKey: string,
  path: string = pinnedServersPath(),
): string[] {
  return Object.entries(readPinnedServersFile(path).servers)
    .filter(([, server]) => server.serverKey === serverKey)
    .map(([address]) => address);
}

export function hasPinnedServers(path: string = pinnedServersPath()): boolean {
  return Object.keys(readPinnedServersFile(path).servers).length > 0;
}

export function pinServerKey(
  serverUrl: string,
  serverKey: string,
  path: string = pinnedServersPath(),
): Promise<void> {
  return withOwnerOnlyJsonLock(path, () => {
    const { servers } = readPinnedServersFile(path);
    writeOwnerOnlyJson(path, {
      version: 1,
      servers: { ...servers, [addressKey(serverUrl)]: { serverKey } },
    });
  });
}

export async function unpinServer(
  serverUrl: string,
  path: string = pinnedServersPath(),
): Promise<void> {
  if (readPinnedServerKey(serverUrl, path) === null) return;
  await withOwnerOnlyJsonLock(path, () => {
    const servers = { ...readPinnedServersFile(path).servers };
    delete servers[addressKey(serverUrl)];
    writeOwnerOnlyJson(path, { version: 1, servers });
  });
}

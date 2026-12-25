import { readFileSync } from "node:fs";
import { join } from "node:path";
import { dpopPrivateJwkSchema } from "@bb/sdk/node";
import { z } from "zod";
import { resolveCliDataDir } from "./cli-error-log.js";
import {
  withOwnerOnlyJsonLock,
  writeOwnerOnlyJson,
} from "./owner-only-json.js";

const SERVER_CREDENTIALS_FILE_NAME = "server-credentials.json";

const storedServerCredentialSchema = z
  .object({
    privateJwk: dpopPrivateJwkSchema,
    accessToken: z.string().min(1),
    accessTokenExpiresAt: z.number().int(),
    credentialId: z.string().min(1),
    label: z.string(),
  })
  .strict();
export type StoredServerCredential = z.infer<
  typeof storedServerCredentialSchema
>;

const serverCredentialsFileSchema = z
  .object({
    version: z.literal(2),
    servers: z.record(z.string(), storedServerCredentialSchema),
  })
  .strict();
type ServerCredentialsFile = z.infer<typeof serverCredentialsFileSchema>;

export function serverCredentialsPath(
  env: NodeJS.ProcessEnv = process.env,
): string {
  return join(resolveCliDataDir(env), SERVER_CREDENTIALS_FILE_NAME);
}

function readCredentialsFile(path: string): ServerCredentialsFile {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return { version: 2, servers: {} };
    }
    throw error;
  }
  const parsed = serverCredentialsFileSchema.safeParse(JSON.parse(raw));
  if (!parsed.success) {
    throw new Error(
      `${path} is not a bb server credentials file this CLI understands; delete it and sign in again with \`bb access login\``,
    );
  }
  return parsed.data;
}

function writeCredentialsFile(path: string, file: ServerCredentialsFile): void {
  writeOwnerOnlyJson(path, file);
}

export function serverOrigin(serverUrl: string): string {
  return new URL(serverUrl.replace(/^ws(?=s?:)/iu, "http")).origin;
}

export function readServerCredential(
  serverUrl: string,
  path: string = serverCredentialsPath(),
): StoredServerCredential | null {
  return readCredentialsFile(path).servers[serverOrigin(serverUrl)] ?? null;
}

export function saveServerCredential(
  serverUrl: string,
  credential: StoredServerCredential,
  path: string = serverCredentialsPath(),
): Promise<void> {
  return withOwnerOnlyJsonLock(path, () => {
    const file = readCredentialsFile(path);
    writeCredentialsFile(path, {
      version: 2,
      servers: { ...file.servers, [serverOrigin(serverUrl)]: credential },
    });
  });
}

export async function forgetServerCredential(
  serverUrl: string,
  path: string = serverCredentialsPath(),
): Promise<boolean> {
  const origin = serverOrigin(serverUrl);
  if (readServerCredential(serverUrl, path) === null) return false;
  return withOwnerOnlyJsonLock(path, () => {
    const servers = { ...readCredentialsFile(path).servers };
    const forgotten = servers[origin];
    if (forgotten === undefined) return false;
    for (const [address, { credentialId }] of Object.entries(servers)) {
      if (credentialId === forgotten.credentialId) delete servers[address];
    }
    writeCredentialsFile(path, { version: 2, servers });
    return true;
  });
}

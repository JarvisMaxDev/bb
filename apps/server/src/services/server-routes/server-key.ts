import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { chmod, stat } from "node:fs/promises";
import { join } from "node:path";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "@bb/config/self-signed-certificate";
import { readOrCreateSecretFile } from "@bb/secret-storage";

const SERVER_KEY_FILE_NAME = "server-key";
const SERVER_KEY_CURVE = "prime256v1";
const CERTIFICATE_COMMON_NAME = "bb server";
const OTHER_USERS_MODE_BITS = 0o077;

export interface ServerIdentity {
  serverKey: string;
  certificate: string;
  privateKey: string;
}

function generatePrivateKey(): string {
  return generateKeyPairSync("ec", {
    namedCurve: SERVER_KEY_CURVE,
    privateKeyEncoding: { format: "pem", type: "pkcs8" },
    publicKeyEncoding: { format: "pem", type: "spki" },
  }).privateKey;
}

function parsePrivateKey(pem: string) {
  try {
    const key = createPrivateKey(pem);
    return key.asymmetricKeyDetails?.namedCurve === SERVER_KEY_CURVE
      ? key
      : null;
  } catch {
    return null;
  }
}

async function restrictToOwner(path: string): Promise<void> {
  if (process.platform === "win32") return;
  if (((await stat(path)).mode & OTHER_USERS_MODE_BITS) !== 0) {
    await chmod(path, 0o600);
  }
}

export async function readOrCreateServerIdentity(
  dataDir: string,
): Promise<ServerIdentity> {
  const path = join(dataDir, SERVER_KEY_FILE_NAME);
  const privateKey = await readOrCreateSecretFile({
    dataDir,
    fileName: SERVER_KEY_FILE_NAME,
    generate: generatePrivateKey,
  });
  const key = parsePrivateKey(privateKey);
  if (key === null) {
    throw new Error(
      `${path} is damaged, so paired devices can't recognize this bb. Restore the file from a backup. If you have none, delete it: bb makes a new key on the next start, and every device that connects over the encrypted local network has to pair again.`,
    );
  }
  await restrictToOwner(path);
  return {
    serverKey: serverKeyPin(key),
    certificate: createSelfSignedCertificate({
      commonName: CERTIFICATE_COMMON_NAME,
      privateKey: key,
    }),
    privateKey,
  };
}

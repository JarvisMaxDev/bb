import {
  createPrivateKey,
  generateKeyPairSync,
  X509Certificate,
} from "node:crypto";
import { join } from "node:path";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "@bb/config/self-signed-certificate";
import {
  readOrCreateSecretFile,
  restrictSecretFileToOwner,
} from "@bb/secret-storage";

const SERVER_KEY_FILE_NAME = "server-key";
const SERVER_KEY_CURVE = "prime256v1";
const CERTIFICATE_COMMON_NAME = "bb server";

export interface ServerIdentity {
  serverKey: string;
  certificate: string;
  privateKey: string;
}

function generateIdentity(): string {
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: SERVER_KEY_CURVE,
  });
  return [
    privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    createSelfSignedCertificate({
      commonName: CERTIFICATE_COMMON_NAME,
      privateKey,
    }),
  ].join("");
}

function parseIdentity(stored: string): ServerIdentity | null {
  try {
    const privateKey = createPrivateKey(stored);
    const certificate = new X509Certificate(stored);
    if (
      privateKey.asymmetricKeyDetails?.namedCurve !== SERVER_KEY_CURVE ||
      !certificate.checkPrivateKey(privateKey) ||
      !certificate.verify(certificate.publicKey)
    ) {
      return null;
    }
    return {
      serverKey: serverKeyPin(privateKey),
      certificate: certificate.toString(),
      privateKey: privateKey
        .export({ format: "pem", type: "pkcs8" })
        .toString(),
    };
  } catch {
    return null;
  }
}

export async function readOrCreateServerIdentity(
  dataDir: string,
): Promise<ServerIdentity> {
  const path = join(dataDir, SERVER_KEY_FILE_NAME);
  const identity = parseIdentity(
    await readOrCreateSecretFile({
      dataDir,
      fileName: SERVER_KEY_FILE_NAME,
      generate: generateIdentity,
    }),
  );
  if (identity === null) {
    throw new Error(
      `${path} is damaged, so paired devices can't recognize this bb. Restore the file from a backup. If you have none, delete it: bb makes a new key on the next start, and every device that connects over the encrypted local network has to pair again.`,
    );
  }
  await restrictSecretFileToOwner(path);
  return identity;
}

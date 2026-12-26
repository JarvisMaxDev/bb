import { createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { PAIRING_PROOF_MAX_CANDIDATES, type PairingProof } from "@bb/domain";
import {
  normalizePairingCode,
  PAIRING_PROOF_SCRYPT,
  PAIRING_PROOF_VERSION,
  pairingProofMessage,
} from "./pairing-proof-message.js";

const RANDOM_BYTES = 32;
const CODE_KEY_BYTES = 32;
const SCRYPT_OPTIONS = {
  N: PAIRING_PROOF_SCRYPT.cost,
  r: PAIRING_PROOF_SCRYPT.blockSize,
  p: 1,
  maxmem: 64 * 1024 * 1024,
};

export type { PairingProof };

export function randomPairingProofValue(): string {
  return randomBytes(RANDOM_BYTES).toString("base64url");
}

export function derivePairingCodeKey(
  code: string,
  salt: string,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(
      normalizePairingCode(code),
      Buffer.from(salt, "base64url"),
      CODE_KEY_BYTES,
      SCRYPT_OPTIONS,
      (error, key) => {
        if (error === null) resolve(key);
        else reject(error);
      },
    );
  });
}

export function pairingProofMac(
  codeKey: Uint8Array,
  signed: {
    clientNonce: string;
    salt: string;
    serverKey: string;
    expiresAt: number;
  },
): string {
  return createHmac("sha256", codeKey)
    .update(pairingProofMessage(signed))
    .digest("base64url");
}

export async function serverKnowsPairingCode(args: {
  code: string;
  clientNonce: string;
  connectedServerKey: string;
  proof: PairingProof;
}): Promise<boolean> {
  const { clientNonce, code, connectedServerKey, proof } = args;
  if (
    proof.version !== PAIRING_PROOF_VERSION ||
    proof.serverKey !== connectedServerKey ||
    proof.candidates.length > PAIRING_PROOF_MAX_CANDIDATES
  ) {
    return false;
  }
  const matches = await Promise.all(
    proof.candidates.map(async ({ expiresAt, mac, salt }) => {
      const expected = Buffer.from(
        pairingProofMac(await derivePairingCodeKey(code, salt), {
          clientNonce,
          expiresAt,
          salt,
          serverKey: connectedServerKey,
        }),
      );
      const received = Buffer.from(mac);
      return (
        received.length === expected.length &&
        timingSafeEqual(received, expected)
      );
    }),
  );
  return matches.includes(true);
}

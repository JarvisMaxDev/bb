import { createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { PAIRING_PROOF_MAX_CANDIDATES, type PairingProof } from "@bb/domain";

export const PAIRING_PROOF_VERSION = 1;
const PAIRING_PROOF_PURPOSE = "bb-pairing-proof";
const PAIRING_CODE_GROUP_LENGTH = 5;
const RANDOM_BYTES = 32;
const CODE_KEY_BYTES = 32;
const SCRYPT_OPTIONS = {
  N: 2 ** 15,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
};

export type { PairingProof };

export function normalizePairingCode(raw: string): string {
  const compact = raw
    .toUpperCase()
    .replace(/[\s-]/gu, "")
    .replace(/O/gu, "0")
    .replace(/[IL]/gu, "1");
  if (compact.length !== PAIRING_CODE_GROUP_LENGTH * 2) return compact;
  return `${compact.slice(0, PAIRING_CODE_GROUP_LENGTH)}-${compact.slice(PAIRING_CODE_GROUP_LENGTH)}`;
}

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
    .update(
      JSON.stringify([
        PAIRING_PROOF_PURPOSE,
        PAIRING_PROOF_VERSION,
        signed.clientNonce,
        signed.salt,
        signed.serverKey,
        signed.expiresAt,
      ]),
    )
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

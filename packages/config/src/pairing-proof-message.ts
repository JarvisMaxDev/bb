export const PAIRING_PROOF_VERSION = 1;
export const PAIRING_PROOF_SCRYPT = { cost: 2 ** 15, blockSize: 8 };
const PAIRING_PROOF_PURPOSE = "bb-pairing-proof";
const PAIRING_CODE_GROUP_LENGTH = 5;

export function normalizePairingCode(raw: string): string {
  const compact = raw
    .toUpperCase()
    .replace(/[\s-]/gu, "")
    .replace(/O/gu, "0")
    .replace(/[IL]/gu, "1");
  if (compact.length !== PAIRING_CODE_GROUP_LENGTH * 2) return compact;
  return `${compact.slice(0, PAIRING_CODE_GROUP_LENGTH)}-${compact.slice(PAIRING_CODE_GROUP_LENGTH)}`;
}

export function pairingProofMessage(signed: {
  clientNonce: string;
  salt: string;
  serverKey: string;
  expiresAt: number;
}): string {
  return JSON.stringify([
    PAIRING_PROOF_PURPOSE,
    PAIRING_PROOF_VERSION,
    signed.clientNonce,
    signed.salt,
    signed.serverKey,
    signed.expiresAt,
  ]);
}

import { z } from "zod";

export const PAIRING_PROOF_MAX_CANDIDATES = 20;
const RANDOM_VALUE_PATTERN = /^[A-Za-z0-9_-]{43}$/u;
const SERVER_KEY_PATTERN = /^[A-Za-z0-9+/]{43}=$/u;

export const pairingProofValueSchema = z.string().regex(RANDOM_VALUE_PATTERN);

export const pairingProofSchema = z.object({
  version: z.number().int(),
  serverKey: z.string().regex(SERVER_KEY_PATTERN),
  candidates: z
    .array(
      z.object({
        salt: pairingProofValueSchema,
        expiresAt: z.number().int(),
        mac: pairingProofValueSchema,
      }),
    )
    .max(PAIRING_PROOF_MAX_CANDIDATES),
});
export type PairingProof = z.infer<typeof pairingProofSchema>;

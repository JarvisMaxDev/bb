import { randomBytes, randomInt } from "node:crypto";
import {
  derivePairingCodeKey,
  pairingProofMac,
  randomPairingProofValue,
  type PairingProof,
} from "@bb/config/pairing-proof";
import { PAIRING_PROOF_VERSION } from "@bb/config/pairing-proof-message";

const CANDIDATE_BUCKET_SIZE = 4;
const RATE_WINDOW_MS = 60_000;
const MAX_REQUESTS_PER_ADDRESS = 30;
const MAX_REQUESTS = 3_000;

export interface PairingProofSecret {
  salt: string;
  expiresAt: number;
  codeKey: Promise<Buffer>;
}

export type PairingProofResult =
  | { outcome: "proved"; proof: PairingProof }
  | { outcome: "rate-limited"; retryAt: number };

export function createPairingProofSecret(
  code: string,
  expiresAt: number,
): PairingProofSecret {
  const salt = randomPairingProofValue();
  const codeKey = derivePairingCodeKey(code, salt);
  codeKey.catch(() => undefined);
  return { salt, expiresAt, codeKey };
}

export function createPairingProver(args: {
  serverKey: string;
  decoyLifetimeMs: number;
  now: () => number;
}) {
  let decoys: PairingProofSecret[] = [];
  let windowStartedAt = 0;
  let requests = 0;
  const requestsByAddress = new Map<string, number>();

  const allowRequest = (address: string, at: number): boolean => {
    if (at - windowStartedAt >= RATE_WINDOW_MS) {
      windowStartedAt = at;
      requests = 0;
      requestsByAddress.clear();
    }
    const fromAddress = requestsByAddress.get(address) ?? 0;
    if (requests >= MAX_REQUESTS || fromAddress >= MAX_REQUESTS_PER_ADDRESS) {
      return false;
    }
    requests += 1;
    requestsByAddress.set(address, fromAddress + 1);
    return true;
  };

  const padWithDecoys = (
    secrets: readonly PairingProofSecret[],
    at: number,
  ): PairingProofSecret[] => {
    const wanted =
      Math.max(1, Math.ceil(secrets.length / CANDIDATE_BUCKET_SIZE)) *
        CANDIDATE_BUCKET_SIZE -
      secrets.length;
    decoys = decoys.filter((decoy) => decoy.expiresAt > at).slice(0, wanted);
    while (decoys.length < wanted) {
      decoys.push({
        salt: randomPairingProofValue(),
        expiresAt: at + randomInt(args.decoyLifetimeMs) + 1,
        codeKey: Promise.resolve(randomBytes(32)),
      });
    }
    return [...secrets, ...decoys].sort((left, right) =>
      left.salt < right.salt ? -1 : 1,
    );
  };

  return async (request: {
    address: string;
    clientNonce: string;
    secrets: readonly PairingProofSecret[];
  }): Promise<PairingProofResult> => {
    const at = args.now();
    if (!allowRequest(request.address, at)) {
      return {
        outcome: "rate-limited",
        retryAt: windowStartedAt + RATE_WINDOW_MS,
      };
    }
    const { clientNonce } = request;
    const { serverKey } = args;
    const candidates = await Promise.all(
      padWithDecoys(request.secrets, at).map(
        async ({ codeKey, expiresAt, salt }) => ({
          salt,
          expiresAt,
          mac: pairingProofMac(await codeKey, {
            clientNonce,
            expiresAt,
            salt,
            serverKey,
          }),
        }),
      ),
    );
    return {
      outcome: "proved",
      proof: { version: PAIRING_PROOF_VERSION, serverKey, candidates },
    };
  };
}

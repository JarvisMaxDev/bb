import { PAIRING_PROOF_MAX_CANDIDATES } from "@bb/domain";
import { beforeAll, describe, expect, it } from "vitest";
import {
  derivePairingCodeKey,
  pairingProofMac,
  randomPairingProofValue,
  serverKnowsPairingCode,
  type PairingProof,
} from "../src/pairing-proof.js";

const CODE = "ABCDE-12340";
const SERVER_KEY = "server-key";
const clientNonce = randomPairingProofValue();
const salt = randomPairingProofValue();
const expiresAt = 1_000;
let proof: PairingProof;

beforeAll(async () => {
  const codeKey = await derivePairingCodeKey(CODE, salt);
  proof = {
    version: 1,
    serverKey: SERVER_KEY,
    candidates: [
      { salt: randomPairingProofValue(), expiresAt, mac: "other-code" },
      {
        salt,
        expiresAt,
        mac: pairingProofMac(codeKey, {
          clientNonce,
          salt,
          serverKey: SERVER_KEY,
          expiresAt,
        }),
      },
    ],
  };
});

function check(
  change: {
    code?: string;
    clientNonce?: string;
    connectedServerKey?: string;
  } = {},
  shown: PairingProof = proof,
): Promise<boolean> {
  return serverKnowsPairingCode({
    code: CODE,
    clientNonce,
    connectedServerKey: SERVER_KEY,
    proof: shown,
    ...change,
  });
}

describe("pairing proof", () => {
  it("accepts the code however it was typed", async () => {
    expect(await check()).toBe(true);
    expect(await check({ code: " abcde 1234o " })).toBe(true);
  });

  it("refuses another code, a replayed proof and a relayed proof", async () => {
    expect(await check({ code: "ABCDE-12341" })).toBe(false);
    expect(await check({ clientNonce: randomPairingProofValue() })).toBe(false);
    expect(await check({ connectedServerKey: "impostor-key" })).toBe(false);
    expect(
      await check(
        { connectedServerKey: "impostor-key" },
        { ...proof, serverKey: "impostor-key" },
      ),
    ).toBe(false);
  });

  it("refuses a changed expiry, an unknown version and too much work", async () => {
    const [decoy, real] = proof.candidates;
    expect(
      await check(
        {},
        { ...proof, candidates: [{ ...real!, expiresAt: 2_000 }] },
      ),
    ).toBe(false);
    expect(await check({}, { ...proof, version: 2 })).toBe(false);
    expect(
      await check(
        {},
        {
          ...proof,
          candidates: [
            real!,
            ...Array.from(
              { length: PAIRING_PROOF_MAX_CANDIDATES },
              () => decoy!,
            ),
          ],
        },
      ),
    ).toBe(false);
  });
});

import { describe, expect, it } from "vitest";
import {
  PAIRING_PROOF_MAX_CANDIDATES,
  pairingProofSchema,
} from "../src/pairing-proof.js";

const value = "A".repeat(43);
const candidate = { salt: value, expiresAt: 1, mac: value };
const proof = {
  version: 1,
  serverKey: `${value}=`,
  candidates: [candidate],
};

describe("pairingProofSchema", () => {
  it("accepts the most candidates a server sends", () => {
    const candidates = Array.from(
      { length: PAIRING_PROOF_MAX_CANDIDATES },
      () => candidate,
    );
    expect(pairingProofSchema.parse({ ...proof, candidates })).toEqual({
      ...proof,
      candidates,
    });
  });

  it.each([
    [
      "too many candidates",
      {
        candidates: Array.from(
          { length: PAIRING_PROOF_MAX_CANDIDATES + 1 },
          () => candidate,
        ),
      },
    ],
    ["a long salt", { candidates: [{ ...candidate, salt: `${value}A` }] }],
    ["a short mac", { candidates: [{ ...candidate, mac: "A" }] }],
    ["another key format", { serverKey: "key" }],
  ])("refuses %s", (_name, change) => {
    expect(pairingProofSchema.safeParse({ ...proof, ...change }).success).toBe(
      false,
    );
  });
});

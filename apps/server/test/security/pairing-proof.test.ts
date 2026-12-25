import {
  randomPairingProofValue,
  serverKnowsPairingCode,
  type PairingProof,
} from "@bb/config/pairing-proof";
import { getOwnerUserId, setExperiments, setRequireSignIn } from "@bb/db";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createAccessService } from "../../src/services/access/access-service.js";
import {
  createTestAppHarness,
  createTestDb,
  type TestAppHarness,
} from "../helpers/test-app.js";

const MINUTE_MS = 60_000;
const SERVER_KEY = "server-key";

function service() {
  let at = 1_000_000;
  const db = createTestDb();
  const access = createAccessService({
    db,
    localToken: "bbl_test",
    serverKey: SERVER_KEY,
    signingKey: "test-signing-key",
    now: () => at,
  });
  const userId = getOwnerUserId(db);
  return {
    advance: (ms: number) => (at += ms),
    mint: () => access.createPairing({ userId }).code,
    prove: async (clientNonce: string, address = "192.168.1.9") => {
      const result = await access.provePairing({ address, clientNonce });
      return result.outcome === "proved" ? result.proof : null;
    },
    redeem: (code: string) =>
      access.redeemPairing({
        kind: "browser",
        code,
        label: "Browser",
        origin: "https://192.168.1.5:38886",
        secureOnly: true,
      }).outcome,
  };
}

function knows(proof: PairingProof, clientNonce: string, code: string) {
  return serverKnowsPairingCode({
    code,
    clientNonce,
    connectedServerKey: SERVER_KEY,
    proof,
  });
}

describe("pairing proofs", () => {
  it("proves every live code and stops after it is used or expires", async () => {
    const { advance, mint, prove, redeem } = service();
    const [used, expiring] = [mint(), mint()];
    const nonce = randomPairingProofValue();
    const before = (await prove(nonce))!;
    expect(await knows(before, nonce, used)).toBe(true);
    expect(await knows(before, nonce, expiring)).toBe(true);
    expect(await knows(before, nonce, "AAAAA-AAAAA")).toBe(false);

    expect(redeem(used)).toBe("redeemed-browser");
    const afterUse = (await prove(nonce))!;
    expect(await knows(afterUse, nonce, used)).toBe(false);
    expect(await knows(afterUse, nonce, expiring)).toBe(true);
    expect(redeem(used)).toBe("invalid");

    advance(10 * MINUTE_MS);
    expect(await knows((await prove(nonce))!, nonce, expiring)).toBe(false);
    expect(redeem(expiring)).toBe("invalid");
  });

  it("answers the same way whether or not a code is waiting", async () => {
    const { mint, prove } = service();
    const idle = (await prove(randomPairingProofValue()))!;
    const again = (await prove(randomPairingProofValue()))!;
    expect(again.candidates.map(({ salt }) => salt)).toEqual(
      idle.candidates.map(({ salt }) => salt),
    );
    mint();
    const waiting = (await prove(randomPairingProofValue()))!;
    expect(waiting.candidates).toHaveLength(idle.candidates.length);
    for (const candidate of [...idle.candidates, ...waiting.candidates]) {
      expect(candidate.salt).toHaveLength(43);
      expect(candidate.mac).toHaveLength(43);
    }
  });

  it("does not mark decoys by a shared expiry", async () => {
    const { advance, prove } = service();
    const expiries = new Set<number>();
    for (let round = 0; round < 5; round += 1) {
      for (const { expiresAt } of (await prove(randomPairingProofValue()))!
        .candidates) {
        expiries.add(expiresAt);
      }
      advance(10 * MINUTE_MS);
    }
    expect(expiries.size).toBeGreaterThan(15);
  });

  it("covers the most codes that can wait at once", async () => {
    const { mint, prove } = service();
    const codes = Array.from({ length: 20 }, mint);
    const nonce = randomPairingProofValue();
    const proof = (await prove(nonce))!;
    expect(proof.candidates).toHaveLength(20);
    expect(await knows(proof, nonce, codes[0]!)).toBe(true);
    expect(await knows(proof, nonce, codes[19]!)).toBe(true);
  });

  it("limits one address without shutting out the others", async () => {
    const { advance, prove } = service();
    const nonce = randomPairingProofValue();
    for (let count = 0; count < 30; count += 1) {
      expect(await prove(nonce)).not.toBeNull();
    }
    expect(await prove(nonce)).toBeNull();
    expect(await prove(nonce, "192.168.1.10")).not.toBeNull();
    advance(MINUTE_MS);
    expect(await prove(nonce)).not.toBeNull();
  });

  it("caps the work all addresses can ask for together", async () => {
    const { prove } = service();
    const nonce = randomPairingProofValue();
    let proved = 0;
    for (let address = 0; address < 110; address += 1) {
      for (let count = 0; count < 30; count += 1) {
        if ((await prove(nonce, `10.0.0.${String(address)}`)) !== null) {
          proved += 1;
        }
      }
    }
    expect(proved).toBe(3_000);
  });
});

describe("the pairing proof endpoint", () => {
  let harness: TestAppHarness;
  beforeEach(async () => {
    harness = await createTestAppHarness();
    setExperiments(harness.db, { serverRoutes: true });
    setRequireSignIn(harness.db, true);
  });
  afterEach(() => harness.cleanup());

  const post = async (body: string) =>
    harness.app.fetch(
      new Request("http://192.168.1.5:3334/api/v1/access/pairings/proof", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          host: "192.168.1.5:3334",
        },
        body,
      }),
      { incoming: { socket: { remoteAddress: "192.168.1.20" } } },
    );

  it("answers a device that is not signed in", async () => {
    const response = await post(
      JSON.stringify({ clientNonce: randomPairingProofValue() }),
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ version: 1 });
  });

  it("refuses malformed and oversized requests", async () => {
    expect((await post(JSON.stringify({ clientNonce: "short" }))).status).toBe(
      400,
    );
    expect(
      (await post(JSON.stringify({ clientNonce: "A".repeat(5_000) }))).status,
    ).toBe(413);
  });
});

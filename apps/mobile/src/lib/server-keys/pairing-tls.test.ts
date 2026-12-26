import {
  derivePairingCodeKey,
  pairingProofMac,
  randomPairingProofValue,
} from "@bb/config/pairing-proof";
import type { PairingProof } from "@bb/domain";
import { describe, expect, it } from "vitest";
import { createFakePinnedTls, OTHER_KEY, PAIRED_KEY } from "./fake-pinned-tls";
import { createPairingTls } from "./pairing-tls";

const SERVER_URL = "https://192.168.1.20:38886";
const CODE = "ABCDE-FGH1K";

async function proofFor(args: {
  codes: readonly string[];
  body: string | null;
  serverKey?: string;
  version?: number;
}): Promise<PairingProof> {
  const { clientNonce } = JSON.parse(args.body ?? "{}") as {
    clientNonce: string;
  };
  const serverKey = args.serverKey ?? PAIRED_KEY;
  return {
    version: args.version ?? 1,
    serverKey,
    candidates: await Promise.all(
      args.codes.map(async (code) => {
        const signed = {
          clientNonce,
          expiresAt: 1_800_000_000_000,
          salt: randomPairingProofValue(),
          serverKey,
        };
        return {
          salt: signed.salt,
          expiresAt: signed.expiresAt,
          mac: pairingProofMac(
            await derivePairingCodeKey(code, signed.salt),
            signed,
          ),
        };
      }),
    ),
  };
}

function answering(proof: (body: string | null) => Promise<unknown>) {
  const tls = createFakePinnedTls(async ({ body }) => ({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(await proof(body)),
  }));
  return { pairing: createPairingTls(tls), tls };
}

describe("pairing over a server key", () => {
  it("accepts the server that made the code, however the code is typed", async () => {
    const { pairing, tls } = answering((body) =>
      proofFor({ codes: ["ZZZZZ-ZZZZZ", CODE], body }),
    );
    await expect(
      pairing.serverProvesCode({
        code: "abcde fghlk",
        serverKey: PAIRED_KEY,
        serverUrl: SERVER_URL,
      }),
    ).resolves.toBe(true);
    expect(tls.requests).toHaveLength(1);
    expect(tls.requests[0]).toMatchObject({
      serverKey: PAIRED_KEY,
      url: `${SERVER_URL}/api/v1/access/pairings/proof`,
    });
    expect(JSON.stringify(tls.requests)).not.toMatch(/fgh[l1]k/iu);
  });

  it.each<[string, Partial<Parameters<typeof proofFor>[0]>]>([
    ["another code", { codes: ["ZZZZZ-ZZZZZ"] }],
    ["no codes", { codes: [] }],
    ["a relayed proof of another key", { serverKey: OTHER_KEY }],
    ["an unknown proof version", { version: 2 }],
  ])("rejects %s", async (_name, override) => {
    const { pairing } = answering((body) =>
      proofFor({ codes: [CODE], body, ...override }),
    );
    await expect(
      pairing.serverProvesCode({
        code: CODE,
        serverKey: PAIRED_KEY,
        serverUrl: SERVER_URL,
      }),
    ).resolves.toBe(false);
  });

  it("rejects a proof replayed from an earlier request", async () => {
    const recorded = await proofFor({
      codes: [CODE],
      body: JSON.stringify({ clientNonce: randomPairingProofValue() }),
    });
    const { pairing } = answering(async () => recorded);
    await expect(
      pairing.serverProvesCode({
        code: CODE,
        serverKey: PAIRED_KEY,
        serverUrl: SERVER_URL,
      }),
    ).resolves.toBe(false);
  });

  it("asks to wait when the server limits attempts", async () => {
    const pairing = createPairingTls(
      createFakePinnedTls(async () => ({
        status: 429,
        contentType: "text/plain",
        body: "",
      })),
    );
    await expect(
      pairing.serverProvesCode({
        code: CODE,
        serverKey: PAIRED_KEY,
        serverUrl: SERVER_URL,
      }),
    ).rejects.toThrow("Wait a minute");
  });

  it.each([
    [
      "Call to function 'BBPinnedTls.sendPinnedRequest' has been rejected.\n→ Caused by: java.net.SocketException: Connection reset",
      "Connection reset",
    ],
    [
      "Call to function 'BBPinnedTls.sendPinnedRequest' has been rejected.\n→ Caused by: Unexpected line: → Caused by: x",
      "Unexpected line: → Caused by: x",
    ],
    ["The request timed out.", "The request timed out."],
  ])("shows the cause of a native error: %j", async (thrown, shown) => {
    const fail = async (): Promise<never> => {
      throw new Error(thrown);
    };
    const pairing = createPairingTls(createFakePinnedTls(fail, fail));
    for (const call of [
      pairing.fetchWithKey(PAIRED_KEY)(`${SERVER_URL}/health`),
      pairing.readServerIdentity(SERVER_URL),
    ]) {
      await expect(call).rejects.toMatchObject({ message: shown });
    }
  });

  it("stops waiting when the caller gives up", async () => {
    const pairing = createPairingTls(
      createFakePinnedTls(() => new Promise(() => {})),
    );
    await expect(
      pairing.fetchWithKey(PAIRED_KEY)(`${SERVER_URL}/health`, {
        signal: AbortSignal.timeout(5),
      }),
    ).rejects.toMatchObject({ name: "TimeoutError" });
  });

  it("sends nothing when the caller gave up before", async () => {
    let requests = 0;
    const pairing = createPairingTls(
      createFakePinnedTls(async () => {
        requests += 1;
        throw new Error("sent");
      }),
    );
    await expect(
      pairing.fetchWithKey(PAIRED_KEY)(`${SERVER_URL}/health`, {
        signal: AbortSignal.abort(new Error("left the screen")),
      }),
    ).rejects.toThrow("left the screen");
    expect(requests).toBe(0);
  });
});

import { describe, expect, it } from "vitest";
import {
  createFakeDpopServer,
  FAKE_SERVER_URL,
  nodeDeviceCrypto,
} from "../device-auth/fake-dpop-server";
import type { DeviceAccessRecord } from "../device-auth";
import {
  adoptDirectDevice,
  checkDirectServer,
  checkServerAsIs,
  pairDirectServer,
  pairLocalServer,
} from "./direct-pairing";
import {
  createFakePinnedTls,
  OTHER_KEY,
  PAIRED_KEY,
} from "../server-keys/fake-pinned-tls";
import { createPairingTls, type PairingTls } from "../server-keys";

function server() {
  return createFakeDpopServer({ validCode: "ABCDE-FGHJK", now: Date.now });
}

describe("direct server sign-in", () => {
  it("asks for a code when the server refuses an unsigned probe", async () => {
    const fake = server();
    expect(await checkServerAsIs(FAKE_SERVER_URL, fake.fetch)).toMatchObject({
      kind: "needs-code",
      serverUrl: FAKE_SERVER_URL,
    });
  });

  it("pairs with a device key and proves the sign-in with a signed probe", async () => {
    const fake = server();
    const result = await pairDirectServer({
      serverUrl: FAKE_SERVER_URL,
      serverKey: null,
      code: "abcde fghjk".toUpperCase().replace(" ", "-"),
      label: "bb mobile on test",
      crypto: nodeDeviceCrypto,
      fetchImpl: fake.fetch,
    });
    expect(result).toMatchObject({
      kind: "ready",
      device: { credentialId: "acc_phone", privateJwk: { kty: "EC" } },
    });
    expect(fake.calls).toEqual([
      "POST /api/v1/access/pairings/redeem",
      "GET /health",
      "GET /api/v1/system/config",
    ]);
  });

  it("keeps asking for a code after a wrong one", async () => {
    const fake = server();
    expect(
      await pairDirectServer({
        serverUrl: FAKE_SERVER_URL,
        serverKey: null,
        code: "WRONG-CODE0",
        label: "bb mobile on test",
        crypto: nodeDeviceCrypto,
        fetchImpl: fake.fetch,
      }),
    ).toMatchObject({
      kind: "needs-code",
      message: expect.stringContaining("wrong"),
    });
  });

  it("stores the adopted device key only when the code pairs", async () => {
    const written = new Map<string, DeviceAccessRecord>();
    const store = {
      read: async (id: string) => written.get(id) ?? null,
      write: async (id: string, record: DeviceAccessRecord) => {
        written.set(id, record);
      },
      remove: async (id: string) => {
        written.delete(id);
      },
    };
    const args = {
      serverUrl: FAKE_SERVER_URL,
      label: "bb mobile on test",
      crypto: nodeDeviceCrypto,
      store,
    };
    expect(
      await adoptDirectDevice({
        ...args,
        code: "WRONG-CODE0",
        fetchImpl: server().fetch,
      }),
    ).toBeNull();
    expect(written.size).toBe(0);

    const device = await adoptDirectDevice({
      ...args,
      code: "ABCDE-FGHJK",
      fetchImpl: server().fetch,
    });
    expect(device?.credentialId).toBe("acc_phone");
    expect(written.get("acc_phone")).toEqual(device);
  });
});

const ENCRYPTED_URL = FAKE_SERVER_URL.replace("http:", "https:");

function identity(
  over: Partial<Awaited<ReturnType<PairingTls["readServerIdentity"]>>> = {},
): Pick<PairingTls, "readServerIdentity"> {
  return {
    readServerIdentity: async () => ({
      serverKey: PAIRED_KEY,
      certificateTrusted: false,
      ...over,
    }),
  };
}

const blockedTls: Pick<PairingTls, "readServerIdentity"> = {
  readServerIdentity: async () => {
    throw new Error("connection reset");
  },
};

const offline = async (): Promise<Response> => {
  throw new Error("offline");
};

describe("choosing how to reach a direct server", () => {
  const check = (over: Partial<Parameters<typeof checkDirectServer>[0]>) =>
    checkDirectServer({
      serverUrl: FAKE_SERVER_URL,
      savedKey: null,
      fetchImpl: server().fetch,
      tls: identity(),
      ...over,
    });

  it("prefers encryption when the port offers it", async () => {
    const fake = server();
    expect(await check({ fetchImpl: fake.fetch })).toMatchObject({
      kind: "needs-code",
      serverUrl: ENCRYPTED_URL,
      encryption: "server-key",
    });
    expect(fake.calls).toEqual([]);
  });

  it("asks before using a server that answers only without encryption", async () => {
    expect(await check({ tls: blockedTls })).toMatchObject({
      kind: "needs-plain-http",
      serverUrl: FAKE_SERVER_URL,
    });
  });

  it("sends no saved sign-in over plain HTTP before the user agrees", async () => {
    const fake = server();
    const credentials: unknown[] = [];
    await check({
      tls: blockedTls,
      fetchImpl: (url, init) => {
        credentials.push(init.credentials);
        return fake.fetch(url, init);
      },
    });
    expect(credentials).toEqual(["omit", "omit"]);
  });

  it("explains the local network permission only for local addresses", async () => {
    const help = /local network, allow it and try again/u;
    for (const serverUrl of [FAKE_SERVER_URL, ENCRYPTED_URL]) {
      expect(
        await check({ serverUrl, tls: blockedTls, fetchImpl: offline }),
      ).toMatchObject({
        kind: "failed",
        message: expect.stringMatching(help),
      });
    }
    expect(
      await check({ serverUrl: "https://bb.example.com", fetchImpl: offline }),
    ).toMatchObject({
      kind: "failed",
      message: expect.not.stringMatching(help),
    });
  });

  it("tries encryption again before it offers plain HTTP", async () => {
    let attempts = 0;
    const result = await check({
      tls: {
        readServerIdentity: async () => {
          attempts += 1;
          if (attempts === 1) throw new Error("timed out");
          return { serverKey: PAIRED_KEY, certificateTrusted: false };
        },
      },
    });
    expect(result).toMatchObject({
      kind: "needs-code",
      encryption: "server-key",
    });
  });

  it("does not take a name that starts like loopback for this phone", async () => {
    expect(
      await check({ serverUrl: "http://127.example.local:38886" }),
    ).toMatchObject({ kind: "needs-code", encryption: "server-key" });
  });

  it("shows the certificate error of a public address as it is", async () => {
    expect(
      await check({
        serverUrl: "https://bb.example.com",
        fetchImpl: offline,
      }),
    ).toMatchObject({
      kind: "failed",
      message: expect.stringContaining("offline"),
    });
  });

  it("does not offer plain HTTP when nothing answers there", async () => {
    expect(await check({ tls: blockedTls, fetchImpl: offline })).toMatchObject({
      kind: "failed",
    });
  });

  it.each([FAKE_SERVER_URL, ENCRYPTED_URL])(
    "never falls back to plain HTTP for a known key (%s)",
    async (serverUrl) => {
      const fake = server();
      const result = await check({
        serverUrl,
        savedKey: PAIRED_KEY,
        fetchImpl: fake.fetch,
        tls: blockedTls,
      });
      expect(result).toMatchObject({
        kind: "failed",
        message: expect.stringContaining("does not connect without encryption"),
      });
      expect(fake.calls).toEqual([]);
    },
  );

  it("keeps the ordinary path for a certificate the phone trusts", async () => {
    expect(
      await check({
        serverUrl: ENCRYPTED_URL,
        tls: { readServerIdentity: offline as never },
      }),
    ).toMatchObject({ kind: "needs-code", encryption: "system" });
  });
});

describe("pairing over the server's own key", () => {
  function pair(over: {
    proves: boolean;
    linkKey?: string;
    savedKey?: string | null;
    serverKey?: string | null;
  }) {
    const fake = server();
    const keys: string[] = [];
    const proofs: string[] = [];
    const tls: PairingTls = {
      ...identity({
        serverKey: over.serverKey === undefined ? PAIRED_KEY : over.serverKey,
      }),
      fetchWithKey(serverKey) {
        keys.push(serverKey);
        return fake.fetch;
      },
      serverProvesCode: async ({ serverKey }) => {
        proofs.push(serverKey);
        return over.proves;
      },
    };
    const result = pairLocalServer({
      linkKey: over.linkKey ?? null,
      serverUrl: ENCRYPTED_URL,
      savedKey: over.savedKey ?? null,
      code: "ABCDE-FGHJK",
      label: "bb mobile on test",
      crypto: nodeDeviceCrypto,
      tls,
    });
    return { calls: fake.calls, keys, proofs, result };
  }

  it("redeems the code only over the key that proved it", async () => {
    const { calls, keys, result } = pair({ proves: true });
    expect(await result).toMatchObject({
      kind: "ready",
      serverKey: PAIRED_KEY,
      device: { credentialId: "acc_phone" },
    });
    expect(keys).toEqual([PAIRED_KEY]);
    expect(calls[0]).toBe("POST /api/v1/access/pairings/redeem");
  });

  it("asks the server of a link to prove the code under the link's key", async () => {
    const { calls, proofs, result } = pair({
      proves: false,
      linkKey: OTHER_KEY,
    });
    expect(await result).toMatchObject({ kind: "needs-code" });
    expect(proofs).toEqual([OTHER_KEY]);
    expect(calls).toEqual([]);
  });

  it("says when the server of a link has another key", async () => {
    const result = await pairLocalServer({
      serverUrl: ENCRYPTED_URL,
      linkKey: PAIRED_KEY,
      savedKey: null,
      code: "ABCDE-FGHJK",
      label: "bb mobile on test",
      crypto: nodeDeviceCrypto,
      tls: createPairingTls(createFakePinnedTls(async () => null)),
    });
    expect(result).toMatchObject({
      kind: "needs-code",
      message: expect.stringMatching(
        /^Another server answers at this address\. The code was not sent\./u,
      ),
    });
  });

  it.each([
    { proves: false, message: "could not prove" },
    { proves: false, savedKey: OTHER_KEY, message: "not the bb this phone" },
    { proves: true, serverKey: null, message: "could not prove" },
  ])("does not send the code to $message", async ({ message, ...over }) => {
    const { calls, result } = pair(over);
    expect(await result).toMatchObject({
      kind: "needs-code",
      message: expect.stringContaining(message),
    });
    expect((await result) as { message: string }).toMatchObject({
      message: expect.stringContaining("The code was not sent."),
    });
    expect(calls).toEqual([]);
  });
});

import { describe, expect, it } from "vitest";
import type { DeviceAccessRecord } from "../device-auth";
import { OTHER_KEY, PAIRED_KEY } from "../server-keys/fake-pinned-tls";
import type { DirectServerCheck } from "./direct-pairing";
import type { DirectServerProfile } from "./profile";
import { createServerConnect, type ServerSave } from "./server-connect";

const HOME = "https://192.168.1.20:38886";
const OTHER = "https://192.168.1.21:38886";
const CODE = "ABCDE-FGHJK";

const saved: DirectServerProfile = {
  id: "home",
  mode: "direct",
  label: "Home",
  createdAt: 1,
  serverUrl: HOME,
  serverKey: PAIRED_KEY,
  access: { credentialId: "acc_old" },
};

const plain: DirectServerProfile = { ...saved, serverKey: null };

const phone: DeviceAccessRecord = {
  privateJwk: { kty: "EC", crv: "P-256", d: "d", x: "x", y: "y" },
  credentialId: "acc_new",
  accessToken: "token",
  accessTokenExpiresAt: 1,
};

function ready(
  over: Partial<Extract<DirectServerCheck, { kind: "ready" }>> = {},
): DirectServerCheck {
  return {
    kind: "ready",
    serverUrl: HOME,
    serverKey: null,
    device: null,
    ...over,
  };
}

const needsCode: DirectServerCheck = {
  kind: "needs-code",
  serverUrl: HOME,
  encryption: "server-key",
  message: "code",
};

function setup(
  options: {
    profiles?: DirectServerProfile[];
    repairProfileId?: string;
    check?: DirectServerCheck;
    pair?: DirectServerCheck;
    agrees?: boolean;
  } = {},
) {
  const steps: string[] = [];
  const saves: ServerSave[] = [];
  const connect = createServerConnect({
    listProfiles: () => options.profiles ?? [saved],
    repairProfileId: options.repairProfileId ?? null,
    check: async () => {
      steps.push("check");
      return options.check ?? needsCode;
    },
    checkPlainHttp: async () => {
      steps.push("check plain http");
      return options.check ?? needsCode;
    },
    pair: async (target, code, linkKey) => {
      steps.push(`pair ${target.encryption} ${code} ${linkKey}`);
      return options.pair ?? ready({ serverKey: PAIRED_KEY, device: phone });
    },
    confirmChange: async ({ id }, change) => {
      steps.push(`confirm ${change} ${id}`);
      return options.agrees ?? true;
    },
    save: async (save) => {
      steps.push("save");
      saves.push(save);
    },
  });
  return { connect, saves, steps };
}

describe("connecting to a server", () => {
  it("asks before a link sends anything for a saved server", async () => {
    for (const serverKey of [null, OTHER_KEY]) {
      const { connect, steps } = setup({ agrees: false });
      expect(
        await connect.connect(
          { serverUrl: HOME, serverKey },
          { code: CODE, source: "link" },
        ),
      ).toEqual({ kind: "cancelled", signedIn: false });
      expect(steps).toEqual(["confirm link home"]);
    }
  });

  it("asks once about one server, and again when the answer belongs to another", async () => {
    const once = setup();
    await once.connect.connect(
      { serverUrl: HOME, serverKey: PAIRED_KEY },
      { code: CODE, source: "link" },
    );
    expect(once.steps).toEqual([
      "confirm link home",
      `pair server-key ${CODE} ${PAIRED_KEY}`,
      "save",
    ]);

    const other = { ...saved, id: "other", serverUrl: OTHER, serverKey: null };
    const twice = setup({
      profiles: [saved, other],
      pair: ready({ serverUrl: OTHER, device: phone }),
    });
    await twice.connect.connect(
      { serverUrl: HOME, serverKey: null },
      { code: CODE, source: "link" },
    );
    expect(twice.steps).toEqual([
      "confirm link home",
      "check",
      `pair server-key ${CODE} null`,
      "confirm link other",
      "save",
    ]);
  });

  it("asks once when the code comes after the question", async () => {
    const { connect, steps } = setup();
    const asked = await connect.connect(
      { serverUrl: HOME, serverKey: null },
      { code: "", source: "link" },
    );
    expect(asked).toEqual({ ...needsCode, confirmed: expect.any(String) });
    if (asked.kind !== "needs-code") throw new Error("expected a code request");
    await connect.enterCode(
      asked,
      { code: CODE, source: "link" },
      asked.confirmed,
    );
    expect(steps).toEqual([
      "confirm link home",
      "check",
      `pair server-key ${CODE} null`,
      "save",
    ]);
  });

  it("asks before a server with another key replaces a saved one", async () => {
    const { connect, saves, steps } = setup({
      pair: ready({ serverKey: OTHER_KEY, device: phone }),
      agrees: false,
    });
    expect(
      await connect.connect(
        { serverUrl: HOME, serverKey: null },
        { code: CODE, source: "typed" },
      ),
    ).toEqual({ kind: "cancelled", signedIn: true });
    expect(steps).toEqual([
      "check",
      `pair server-key ${CODE} null`,
      "confirm other-server home",
    ]);
    expect(saves).toEqual([]);
  });

  it("asks again when the saved server changed while the question was open", async () => {
    const profiles = [saved];
    const questions: string[] = [];
    const saves: ServerSave[] = [];
    const connect = createServerConnect({
      listProfiles: () => profiles,
      repairProfileId: null,
      check: async () => needsCode,
      checkPlainHttp: async () => needsCode,
      pair: async () => ready({ serverKey: PAIRED_KEY, device: phone }),
      confirmChange: async ({ serverUrl }) => {
        questions.push(serverUrl);
        profiles[0] = { ...saved, serverUrl: OTHER };
        return true;
      },
      save: async (save) => {
        saves.push(save);
      },
    });
    await connect.connect(
      { serverUrl: HOME, serverKey: PAIRED_KEY },
      { code: CODE, source: "link" },
    );
    expect(questions).toEqual([HOME, OTHER]);
    expect(saves[0]?.profile?.serverUrl).toBe(OTHER);
  });

  it("asks for the code of a link that has only a key", async () => {
    const { connect, steps } = setup();
    expect(
      await connect.connect(
        { serverUrl: HOME, serverKey: PAIRED_KEY },
        { code: "", source: "scanner" },
      ),
    ).toMatchObject({ kind: "failed", message: "Enter the sign-in code." });
    expect(steps).toEqual([]);
  });

  it("drops a late plain result for a server that is encrypted by then", async () => {
    const { connect, saves } = setup({ check: ready() });
    expect(
      await connect.acceptPlainHttp(HOME, { code: "", source: "typed" }, null),
    ).toMatchObject({ kind: "failed" });
    expect(saves).toEqual([]);
  });

  it("does not ask when the user scanned or typed the server", async () => {
    for (const source of ["scanner", "typed"] as const) {
      const { connect, steps } = setup();
      await connect.connect(
        { serverUrl: HOME, serverKey: PAIRED_KEY },
        { code: CODE, source },
      );
      expect(steps).toEqual([`pair server-key ${CODE} ${PAIRED_KEY}`, "save"]);
    }
  });

  it("uses an entered code even when the server answers without one", async () => {
    const { connect, saves, steps } = setup({
      profiles: [plain],
      check: ready(),
      pair: ready({ device: phone }),
    });
    await connect.connect(
      { serverUrl: HOME, serverKey: null },
      { code: CODE, source: "typed" },
    );
    expect(steps).toEqual(["check", `pair system ${CODE} null`, "save"]);
    expect(saves[0]).toMatchObject({
      access: { credentialId: "acc_new" },
      replacedCredentialId: "acc_old",
    });
  });

  it("keeps the saved sign-in when the same server is added again", async () => {
    const { connect, saves } = setup({ profiles: [plain], check: ready() });
    await connect.connect(
      { serverUrl: HOME, serverKey: null },
      { code: "", source: "typed" },
    );
    expect(saves[0]).toMatchObject({
      profile: { id: "home" },
      access: { credentialId: "acc_old" },
      replacedCredentialId: null,
    });
  });

  it("drops the saved sign-in when the server moves to another address", async () => {
    const { connect, saves } = setup({
      profiles: [plain],
      repairProfileId: "home",
      check: ready({ serverUrl: OTHER }),
    });
    await connect.connect(
      { serverUrl: OTHER, serverKey: null },
      { code: "", source: "scanner" },
    );
    expect(saves[0]).toMatchObject({
      profile: { id: "home" },
      access: null,
      replacedCredentialId: "acc_old",
    });
  });

  it("does not offer another way in when a link's key was refused", async () => {
    const { connect, saves } = setup({ profiles: [], pair: needsCode });
    expect(
      await connect.connect(
        { serverUrl: HOME, serverKey: PAIRED_KEY },
        { code: CODE, source: "scanner" },
      ),
    ).toEqual({ kind: "failed", message: "code", confirmed: null });
    expect(saves).toEqual([]);
  });

  it("sends no code to a server that needs plain HTTP before the user accepts it", async () => {
    const onlyPlain: DirectServerCheck = {
      kind: "needs-plain-http",
      serverUrl: HOME,
      message: "plain",
    };
    const { connect, steps } = setup({ profiles: [], check: onlyPlain });
    expect(
      await connect.connect(
        { serverUrl: HOME, serverKey: null },
        { code: CODE, source: "typed" },
      ),
    ).toEqual({ ...onlyPlain, confirmed: null });
    expect(steps).toEqual(["check"]);
  });
});

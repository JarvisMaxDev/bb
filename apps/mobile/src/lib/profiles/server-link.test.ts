import {
  formatAppPairingLink,
  formatPairingLink,
} from "@bb/config/server-key-pin";
import { describe, expect, it } from "vitest";
import { OTHER_KEY, PAIRED_KEY } from "../server-keys/fake-pinned-tls";
import type { ServerProfile } from "./profile";
import {
  addServerStart,
  editAddress,
  parseServerLink,
  planServerSave,
  savedServerKey,
} from "./server-link";

const SERVER_URL = "https://192.168.1.20:38886";

const saved: ServerProfile = {
  id: "home",
  mode: "direct",
  serverUrl: SERVER_URL,
  label: "Home",
  access: null,
  serverKey: PAIRED_KEY,
  createdAt: 1,
};

describe("server links", () => {
  it("reads the page link and the app link the same way", () => {
    const link = {
      serverUrl: SERVER_URL,
      code: "ABCDE-FGHJK",
      serverKey: PAIRED_KEY,
    };
    const pairing = {
      origin: "http://192.168.1.20:38886",
      code: link.code,
      serverKey: PAIRED_KEY,
    };
    for (const format of [formatPairingLink, formatAppPairingLink]) {
      expect(parseServerLink(format(pairing))).toEqual({ ok: true, link });
      expect(parseServerLink(format({ ...pairing, serverKey: null }))).toEqual({
        ok: true,
        link: { ...link, serverUrl: pairing.origin, serverKey: null },
      });
    }
    const app = new URL("bb://settings/servers/add");
    app.searchParams.set("serverUrl", "http://192.168.1.20:38886");
    app.searchParams.set("code", link.code);
    app.searchParams.set("key", PAIRED_KEY);
    expect(parseServerLink(app.href)).toEqual({ ok: true, link });
  });

  it("refuses a link with a cut key instead of falling back to no key", () => {
    expect(
      parseServerLink(
        `bb://settings/servers/add?serverUrl=${SERVER_URL}&code=ABCDE-FGHJK&key=AAAA`,
      ),
    ).toMatchObject({ ok: false });
  });

  it("refuses a key for an address the phone checks with the system", () => {
    expect(
      parseServerLink(
        `bb://settings/servers/add?serverUrl=https://bb.example.com&code=ABCDE-FGHJK&key=${encodeURIComponent(PAIRED_KEY)}`,
      ),
    ).toMatchObject({ ok: false });
  });

  it("ignores links to other screens and plain codes", () => {
    for (const raw of [
      "ABCDE-FGHJK",
      "bb://settings",
      `bb://settings/servers/add?serverUrl=${SERVER_URL}`,
      "https://getbb.app/pair?code=ABCD-EFGH",
    ]) {
      expect(parseServerLink(raw), raw).toBeNull();
    }
  });
});

describe("saving a server", () => {
  const plan = (over: Partial<Parameters<typeof planServerSave>[0]>) =>
    planServerSave({
      profiles: [saved],
      repairProfileId: null,
      serverUrl: SERVER_URL,
      serverKey: PAIRED_KEY,
      source: "link",
      ...over,
    });

  it("asks before an outside link changes a saved server", () => {
    expect(plan({ serverKey: OTHER_KEY })).toEqual({
      profile: saved,
      confirm: "link",
    });
    expect(plan({ serverUrl: "https://192.168.1.99:38886" })).toEqual({
      profile: saved,
      confirm: "link",
    });
    expect(plan({ source: "scanner" }).confirm).toBeNull();
  });

  it("updates the server that a scanned code belongs to, not the one being repaired", () => {
    const other = {
      ...saved,
      id: "other",
      serverUrl: "https://192.168.1.99:38886",
      serverKey: OTHER_KEY,
    };
    expect(
      plan({
        profiles: [saved, other],
        repairProfileId: "home",
        serverUrl: other.serverUrl,
        serverKey: OTHER_KEY,
        source: "scanner",
      }).profile,
    ).toEqual(other);
  });

  it("knows a saved server by its key when another one had its address", () => {
    const other = {
      ...saved,
      id: "other",
      serverUrl: "https://192.168.1.99:38886",
      serverKey: OTHER_KEY,
    };
    for (const profiles of [
      [saved, other],
      [other, saved],
    ]) {
      expect(
        plan({ profiles, serverKey: OTHER_KEY, source: "scanner" }),
      ).toEqual({ profile: other, confirm: null });
      expect(
        plan({
          profiles,
          repairProfileId: "home",
          serverKey: OTHER_KEY,
          source: "typed",
        }).profile,
      ).toEqual(other);
    }
  });

  it("asks before another server takes the place of a saved one", () => {
    for (const source of ["typed", "scanner"] as const) {
      const other = { serverKey: OTHER_KEY, source };
      expect(plan(other)).toEqual({ profile: saved, confirm: "other-server" });
      expect(
        plan({
          ...other,
          repairProfileId: "home",
          serverUrl: "https://192.168.1.99:38886",
        }).confirm,
      ).toBe("other-server");
      expect(plan({ ...other, repairProfileId: "home" })).toEqual({
        profile: saved,
        confirm: null,
      });
    }
  });

  it("asks before a typed address moves a saved server", () => {
    const moved = { serverUrl: "https://192.168.1.99:38886" };
    expect(plan({ ...moved, source: "typed" })).toEqual({
      profile: saved,
      confirm: "new-address",
    });
    expect(plan({ ...moved, source: "scanner" }).confirm).toBeNull();
  });

  it("encrypts the chosen entry when its server is also saved encrypted", () => {
    const plain = {
      ...saved,
      id: "plain",
      serverUrl: "http://192.168.1.20:38886",
      serverKey: null,
    };
    expect(
      plan({
        profiles: [saved, plain],
        repairProfileId: "plain",
        source: "typed",
      }),
    ).toEqual({ profile: plain, confirm: null });
  });

  it("keeps servers under different paths of one address apart", () => {
    const teamA = {
      ...saved,
      serverUrl: "https://bb.example.com/team-a",
      serverKey: null,
    };
    const typed = {
      profiles: [teamA],
      serverKey: null,
      source: "typed",
    } as const;
    expect(
      plan({ ...typed, serverUrl: "https://bb.example.com/team-b" }),
    ).toEqual({ profile: null, confirm: null });
    expect(
      plan({ ...typed, serverUrl: "https://bb.example.com/team-a/" }),
    ).toEqual({ profile: teamA, confirm: null });
  });

  it("asks before a scan at another address takes the place of a server without a key", () => {
    const plain = { ...saved, serverKey: null };
    const scan = {
      profiles: [plain],
      repairProfileId: "home",
      source: "scanner",
    } as const;
    expect(
      plan({ ...scan, serverUrl: "https://192.168.1.99:38886" }).confirm,
    ).toBe("other-server");
    expect(plan(scan)).toEqual({ profile: plain, confirm: null });
  });

  it("repairs the chosen one of two saved servers at one address", () => {
    const twin = { ...saved, id: "twin" };
    expect(
      plan({
        profiles: [saved, twin],
        repairProfileId: "twin",
        serverUrl: saved.serverUrl,
        source: "typed",
      }).profile,
    ).toEqual(twin);
  });

  it("does not put a server without a key in place of one that has it", () => {
    const pinned = { ...saved, serverKey: PAIRED_KEY };
    expect(
      plan({
        profiles: [pinned],
        repairProfileId: pinned.id,
        serverUrl: "http://192.168.1.77:38886",
        serverKey: null,
        source: "scanner",
      }).profile,
    ).toBeNull();
  });

  it("adds an unknown server without a question", () => {
    expect(
      plan({ serverUrl: "https://192.168.1.99:38886", serverKey: OTHER_KEY }),
    ).toEqual({ profile: null, confirm: null });
  });

  it("finds the saved key for the plain address of the same server", () => {
    expect(savedServerKey([saved], "http://192.168.1.20:38886")).toBe(
      PAIRED_KEY,
    );
    expect(savedServerKey([saved], "http://192.168.1.20:3000")).toBeNull();
  });
});

describe("editing the address", () => {
  it("treats a pasted link as a link and everything else as typed", () => {
    const pasted = `bb://settings/servers/add?serverUrl=${SERVER_URL}&code=ABCDE-FGHJK&key=${encodeURIComponent(PAIRED_KEY)}`;
    expect(editAddress(pasted)).toEqual({
      link: {
        serverUrl: SERVER_URL,
        code: "ABCDE-FGHJK",
        serverKey: PAIRED_KEY,
      },
      source: "link",
      url: SERVER_URL,
      problem: null,
    });
    expect(editAddress("192.168.1.2")).toEqual({
      link: null,
      source: "typed",
      url: "192.168.1.2",
      problem: null,
    });
    expect(
      editAddress(pasted.replace(encodeURIComponent(PAIRED_KEY), "AAAA")),
    ).toMatchObject({
      link: null,
      url: "",
      problem: expect.stringContaining("incomplete"),
    });
  });
});

describe("opening the add-server screen", () => {
  const EVIL = "http://evil.local:38886";

  it("starts empty when the app opens it", () => {
    expect(addServerStart({}, [saved])).toEqual({
      repair: null,
      link: null,
      source: "typed",
      url: "",
      code: "",
      problem: null,
    });
  });

  it("ignores every address, key and code next to a saved server", () => {
    expect(
      addServerStart(
        {
          profileId: "home",
          serverUrl: EVIL,
          code: "ABCDE-FGHJK",
          key: OTHER_KEY,
        },
        [saved],
      ),
    ).toEqual({
      repair: saved,
      link: null,
      source: "typed",
      url: saved.serverUrl,
      code: "",
      problem: null,
    });
  });

  it("treats every address from outside as a link", () => {
    for (const params of [
      { serverUrl: EVIL },
      { serverUrl: EVIL, code: "ABCDE-FGHJK" },
      { serverUrl: EVIL, profileId: "unknown", source: "typed" },
      { serverUrl: [EVIL, SERVER_URL], code: ["ABCDE-FGHJK", "x"] },
    ]) {
      expect(addServerStart(params, [saved])).toMatchObject({
        repair: null,
        source: "link",
        url: EVIL,
      });
    }
  });

  it("keeps the key of a link that has no code", () => {
    expect(
      addServerStart({ serverUrl: SERVER_URL, key: PAIRED_KEY }, []).link,
    ).toEqual({ serverUrl: SERVER_URL, code: "", serverKey: PAIRED_KEY });
  });

  it("fills in nothing from a link with a cut key", () => {
    expect(
      addServerStart(
        { serverUrl: SERVER_URL, code: "ABCDE-FGHJK", key: "AAAA" },
        [],
      ),
    ).toMatchObject({
      link: null,
      url: "",
      code: "",
      problem: expect.stringContaining("incomplete"),
    });
  });
});

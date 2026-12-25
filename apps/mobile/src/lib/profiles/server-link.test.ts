import { formatPairingLink } from "@bb/config/server-key-pin";
import { describe, expect, it } from "vitest";
import { OTHER_KEY, PAIRED_KEY } from "../server-keys/fake-pinned-tls";
import type { ServerProfile } from "./profile";
import { parseServerLink, planServerSave, savedServerKey } from "./server-link";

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
    const page = formatPairingLink({
      origin: "http://192.168.1.20:38886",
      code: link.code,
      serverKey: PAIRED_KEY,
    });
    expect(parseServerLink(page)).toEqual({ ok: true, link });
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
      needsConfirmation: true,
    });
    expect(plan({ serverUrl: "https://192.168.1.99:38886" })).toEqual({
      profile: saved,
      needsConfirmation: true,
    });
    expect(plan({ source: "scanner" }).needsConfirmation).toBe(false);
  });

  it("adds an unknown server without a question", () => {
    expect(
      plan({ serverUrl: "https://192.168.1.99:38886", serverKey: OTHER_KEY }),
    ).toEqual({ profile: null, needsConfirmation: false });
  });

  it("finds the saved key for the plain address of the same server", () => {
    expect(savedServerKey([saved], "http://192.168.1.20:38886")).toBe(
      PAIRED_KEY,
    );
    expect(savedServerKey([saved], "http://192.168.1.20:3000")).toBeNull();
  });
});

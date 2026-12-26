import { describe, expect, it, vi } from "vitest";
import { createFakePinnedTls, OTHER_KEY, PAIRED_KEY } from "./fake-pinned-tls";
import {
  createServerKeyGuard,
  PlainHttpRefusedError,
  ServerKeyMismatchError,
} from "./server-key-guard";

const PAIRED = {
  serverUrl: "https://192.168.1.20:38886",
  serverKey: PAIRED_KEY,
};
const ADDRESS = { hostname: "192.168.1.20", port: 38886 };

function setup(baseFetch: typeof fetch = async () => new Response("ok")) {
  const tls = createFakePinnedTls(async () => {
    throw new Error("unexpected pairing request");
  });
  const fetchSpy = vi.fn(baseFetch);
  const guard = createServerKeyGuard({ tls, baseFetch: fetchSpy });
  return { fetchSpy, guard, tls };
}

describe("server key guard", () => {
  it("hands only servers with a key to the platform", () => {
    const { guard, tls } = setup();
    guard.setServers([
      PAIRED,
      { serverUrl: "http://192.168.1.21:38886", serverKey: null },
    ]);
    expect(tls.serverKeys).toEqual([{ ...ADDRESS, serverKey: PAIRED_KEY }]);
  });

  it("lets the last server decide for an address that two of them share", () => {
    const { guard, tls } = setup();
    guard.setServers([PAIRED, { ...PAIRED, serverKey: OTHER_KEY }]);
    expect(tls.serverKeys).toEqual([{ ...ADDRESS, serverKey: OTHER_KEY }]);
  });

  it("never sends a paired server anything without encryption", async () => {
    const { fetchSpy, guard } = setup();
    guard.setServers([PAIRED]);
    await expect(
      guard.fetch("http://192.168.1.20:38886/api/v1/system/config"),
    ).rejects.toBeInstanceOf(PlainHttpRefusedError);
    expect(() => guard.assertEncrypted("ws://192.168.1.20:38886/ws")).toThrow(
      PlainHttpRefusedError,
    );
    expect(fetchSpy).not.toHaveBeenCalled();
    guard.assertEncrypted("wss://192.168.1.20:38886/ws");
    await guard.fetch("http://192.168.1.20:3000/other-port");
    expect(fetchSpy).toHaveBeenCalledOnce();
  });

  it("matches an IPv6 address the way the platform writes it", () => {
    const { guard, tls } = setup();
    guard.setServers([
      { serverUrl: "https://[fd00::1]:38886", serverKey: PAIRED_KEY },
    ]);
    expect(guard.refusesPlainHttp("http://[fd00::1]:38886")).toBe(true);
    tls.refuse({ hostname: "fd00::1", port: 38886 });
    expect(guard.isRefused("https://[fd00::1]:38886/")).toBe(true);
  });

  it("names a refused key instead of a network error, until the key matches", async () => {
    let answer: () => Promise<Response> = async () => {
      tls.refuse(ADDRESS);
      throw new Error("cancelled");
    };
    const { guard, tls } = setup(() => answer());
    const changed = vi.fn();
    guard.subscribe(changed);
    guard.setServers([PAIRED]);

    await expect(guard.fetch(`${PAIRED.serverUrl}/health`)).rejects.toThrow(
      ServerKeyMismatchError,
    );
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(true);
    expect(changed).toHaveBeenCalledOnce();

    answer = async () => new Response("ok");
    await guard.fetch(`${PAIRED.serverUrl}/health`);
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(false);
  });

  it("leaves an ordinary network error alone", async () => {
    const offline = new Error("offline");
    const { guard } = setup(async () => {
      throw offline;
    });
    guard.setServers([PAIRED]);
    await expect(guard.fetch(PAIRED.serverUrl)).rejects.toBe(offline);
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(false);
  });

  it("forgets a refusal when the phone pairs again or forgets the server", () => {
    const { guard, tls } = setup();
    guard.setServers([PAIRED]);
    tls.refuse(ADDRESS);
    guard.setServers([PAIRED]);
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(true);
    guard.setServers([{ ...PAIRED, serverKey: OTHER_KEY }]);
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(false);
    tls.refuse(ADDRESS);
    guard.setServers([]);
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(false);
  });

  it("notices that a server without a key now takes only encrypted requests", async () => {
    const plain = "http://192.168.1.21:38886";
    const answers = [
      new Response("", {
        status: 403,
        headers: { "x-bb-encryption-required": "1" },
      }),
      new Response("ok"),
    ];
    const { guard } = setup(async () => answers.shift() ?? new Response("ok"));
    const changed = vi.fn();
    guard.subscribe(changed);
    guard.setServers([{ serverUrl: plain, serverKey: null }]);
    await guard.fetch(`${plain}/health`);
    expect(guard.needsEncryption(plain)).toBe(true);
    expect(guard.needsEncryption("https://192.168.1.21:38886")).toBe(false);
    expect(changed).toHaveBeenCalledOnce();
    await guard.fetch(`${plain}/health`);
    expect(guard.needsEncryption(plain)).toBe(false);
  });

  it("does not blame the server again for a refusal the user retried", async () => {
    const offline = new Error("offline");
    const { guard, tls } = setup(async () => {
      throw offline;
    });
    guard.setServers([PAIRED]);
    tls.refuse(ADDRESS);
    guard.forgetAnswers(PAIRED.serverUrl);
    await expect(guard.fetch(PAIRED.serverUrl)).rejects.toBe(offline);
    expect(guard.isRefused(PAIRED.serverUrl)).toBe(false);
  });
});

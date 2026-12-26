import { describe, expect, it } from "vitest";
import {
  formatAppPairingLink,
  formatPairingLink,
  pairingLinkTarget,
  parsePairingLink,
  parseServerKeyPin,
  serverAddress,
} from "../src/server-key-pin.js";

const KEY = "+/+/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

describe("server key pins", () => {
  it.each([
    KEY,
    `sha256//${KEY}`,
    "-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ` ${KEY}\n`,
  ])("reads %j as the same key", (value) => {
    expect(parseServerKeyPin(value)).toBe(KEY);
  });

  it.each([
    "",
    "AAAA",
    KEY.slice(1),
    `A${KEY}`,
    `${KEY.slice(0, 42)}B=`,
    "!".repeat(43),
  ])("refuses %j", (value) => {
    expect(parseServerKeyPin(value)).toBeNull();
  });
});

describe("pairing links", () => {
  it("carries the server key through a link", () => {
    const link = formatPairingLink({
      origin: "http://192.168.1.5:38886",
      code: "ABCDE-12345",
      serverKey: KEY,
    });
    expect(link).toBe(
      "http://192.168.1.5:38886/pair#code=ABCDE-12345&key=-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    expect(parsePairingLink(link)).toEqual({
      ok: true,
      link: {
        origin: "http://192.168.1.5:38886",
        code: "ABCDE-12345",
        serverKey: KEY,
      },
    });
  });

  it("makes a link for the bb app that starts encrypted when it has the key", () => {
    const pairing = { origin: "http://192.168.1.5:38886", code: "ABCDE-12345" };
    expect(formatAppPairingLink({ ...pairing, serverKey: KEY })).toBe(
      "bb://settings/servers/add?serverUrl=https%3A%2F%2F192.168.1.5%3A38886&code=ABCDE-12345&key=-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    expect(formatAppPairingLink({ ...pairing, serverKey: null })).toBe(
      "bb://settings/servers/add?serverUrl=http%3A%2F%2F192.168.1.5%3A38886&code=ABCDE-12345",
    );
  });

  it("reads a link without a key", () => {
    const link = formatPairingLink({
      origin: "https://box.example",
      code: "ABCDE-12345",
      serverKey: null,
    });
    expect(link).toBe("https://box.example/pair#code=ABCDE-12345");
    expect(parsePairingLink(link)).toMatchObject({
      ok: true,
      link: { serverKey: null },
    });
  });

  it("never treats a damaged key as a link without one", () => {
    expect(
      parsePairingLink("http://192.168.1.5:38886/pair#code=ABCDE-12345&key="),
    ).toEqual({ ok: false, problem: "invalid-server-key" });
  });

  it.each([
    "ABCDE-12345",
    "http://192.168.1.5:38886/",
    "http://192.168.1.5:38886/pair",
    "ftp://192.168.1.5/pair#code=ABCDE-12345",
    "http://user@192.168.1.5/pair#code=ABCDE-12345",
  ])("refuses %j", (value) => {
    expect(parsePairingLink(value)).toEqual({
      ok: false,
      problem: "not-a-pairing-link",
    });
  });
});

describe("server addresses", () => {
  it.each([
    ["http://192.168.1.5:38886/x", "192.168.1.5", 38886],
    ["http://box.example", "box.example", 80],
    ["wss://box.example/ws", "box.example", 443],
    ["https://[::1]:9/", "[::1]", 9],
  ])("reads the address of %s", (url, hostname, port) => {
    expect(serverAddress(url)).toEqual({ hostname, port });
  });
});

describe("the address a pairing link points at", () => {
  const localNetwork = {
    encryptedUrls: ["https://192.168.1.5:38886", "https://10.0.0.2:38886"],
    serverKey: KEY,
  };
  const target = (
    change: Partial<Parameters<typeof pairingLinkTarget>[0]> = {},
  ) =>
    pairingLinkTarget({
      connectionTrusted: true,
      localNetwork,
      origin: null,
      plainHttpEnabled: true,
      ...change,
    });

  it("defaults to the local network with the server key", () => {
    expect(target()).toEqual({
      origin: "http://192.168.1.5:38886",
      serverKey: KEY,
    });
    expect(target({ plainHttpEnabled: false })?.origin).toBe(
      "https://192.168.1.5:38886",
    );
    expect(
      target({ localNetwork: { encryptedUrls: [], serverKey: KEY } }),
    ).toBeNull();
  });

  it("adds the key only for the server's own addresses", () => {
    expect(target({ origin: "http://10.0.0.2:38886" })?.serverKey).toBe(KEY);
    for (const origin of [
      "https://box.example",
      "http://10.0.0.2",
      "http://10.0.0.3:38886",
    ]) {
      expect(target({ origin })).toEqual({ origin, serverKey: null });
    }
  });

  it("keeps the port and the key when bb listens on the default HTTPS port", () => {
    const onDefaultPort = {
      encryptedUrls: ["https://192.168.1.5:443"],
      serverKey: KEY,
    };
    expect(target({ localNetwork: onDefaultPort })).toEqual({
      origin: "http://192.168.1.5:443",
      serverKey: KEY,
    });
    expect(
      target({ localNetwork: onDefaultPort, plainHttpEnabled: false }),
    ).toEqual({ origin: "https://192.168.1.5", serverKey: KEY });
  });

  it("never points at unencrypted HTTP that the server refuses", () => {
    expect(
      target({ origin: "http://10.0.0.2:38886", plainHttpEnabled: false }),
    ).toEqual({ origin: "https://10.0.0.2:38886", serverKey: KEY });
    expect(
      target({ origin: "http://box.example", plainHttpEnabled: false })?.origin,
    ).toBe("http://box.example");
  });

  it("leaves out a key that arrived over an unencrypted connection", () => {
    expect(target({ connectionTrusted: false })?.serverKey).toBeNull();
  });
});

import { describe, expect, it } from "vitest";
import {
  formatPairingLink,
  parsePairingLink,
  parseServerKeyPin,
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

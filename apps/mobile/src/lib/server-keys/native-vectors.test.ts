import { execFileSync, spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  derivePairingCodeKey,
  pairingProofMac,
} from "@bb/config/pairing-proof";
import {
  normalizePairingCode,
  pairingProofMessage,
} from "@bb/config/pairing-proof-message";
import { serverKeyPin } from "@bb/config/self-signed-certificate";
import { describe, expect, it } from "vitest";
import { z } from "zod";

const moduleDir = join(import.meta.dirname, "../../../modules/bb-pinned-tls");

const vectors = z
  .object({
    certificate: z.object({ pem: z.string(), serverKey: z.string() }),
    codes: z.array(
      z.object({
        typed: z.string(),
        code: z.string(),
        clientNonce: z.string(),
        salt: z.string(),
        serverKey: z.string(),
        expiresAt: z.number(),
        mac: z.string(),
      }),
    ),
  })
  .parse(
    JSON.parse(
      readFileSync(join(moduleDir, "test-vectors/pairing.json"), "utf8"),
    ),
  );

const hasSwift =
  process.platform === "darwin" &&
  spawnSync("xcrun", ["--find", "swiftc"]).status === 0;

const jdkTool = (name: string): string =>
  process.env.JAVA_HOME ? join(process.env.JAVA_HOME, "bin", name) : name;

const hasJdk = spawnSync(jdkTool("javac"), ["-version"]).status === 0;

function base64(value: string): string {
  return Buffer.from(value, "base64url").toString("base64");
}

describe("pairing vectors shared by the server and the phones", () => {
  it("match the server", async () => {
    const { pem, serverKey } = vectors.certificate;
    expect(serverKeyPin(new X509Certificate(pem).publicKey)).toBe(serverKey);
    for (const { code, mac, typed, ...signed } of vectors.codes) {
      expect(normalizePairingCode(typed)).toBe(code);
      expect(
        pairingProofMac(await derivePairingCodeKey(code, signed.salt), signed),
      ).toBe(mac);
    }
  });

  it.runIf(hasSwift)(
    "match the iPhone module",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "bb-swift-vectors-"));
      try {
        const binary = join(dir, "vectors");
        execFileSync("xcrun", [
          "swiftc",
          "-O",
          "-module-cache-path",
          join(dir, "modules"),
          "-o",
          binary,
          join(moduleDir, "ios/ServerKeyTable.swift"),
          join(moduleDir, "ios/PairingCodeMac.swift"),
          join(moduleDir, "test-vectors/main.swift"),
        ]);
        const input = {
          certificate: vectors.certificate,
          codes: vectors.codes.map(({ code, mac, typed: _, ...signed }) => ({
            code,
            salt: base64(signed.salt),
            message: pairingProofMessage(signed),
            mac: base64(mac),
          })),
        };
        expect(
          execFileSync(binary, { input: JSON.stringify(input) }).toString(),
        ).toBe("ok\n");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    90_000,
  );

  it.runIf(hasJdk)(
    "match the Android module",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "bb-java-vectors-"));
      try {
        const sources = join(
          moduleDir,
          "android/src/main/java/app/getbb/pinnedtls",
        );
        execFileSync(jdkTool("javac"), [
          "-d",
          dir,
          join(sources, "ServerKeyTable.java"),
          join(sources, "PairingCodeMac.java"),
          join(moduleDir, "test-vectors/java/android/util/Base64.java"),
          join(moduleDir, "test-vectors/java/Main.java"),
        ]);
        const utf8 = (text: string): string =>
          Buffer.from(text).toString("base64");
        expect(
          execFileSync(jdkTool("java"), [
            "-Xmx24m",
            "-cp",
            dir,
            "Main",
            new X509Certificate(vectors.certificate.pem).raw.toString("base64"),
            vectors.certificate.serverKey,
            ...vectors.codes.flatMap(({ code, mac, typed: _, ...signed }) => [
              utf8(code),
              base64(signed.salt),
              utf8(pairingProofMessage(signed)),
              base64(mac),
            ]),
          ]).toString(),
        ).toBe("ok\n");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    90_000,
  );
});

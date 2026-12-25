import { chmod, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import { serverKeyPin } from "@bb/config/self-signed-certificate";
import { makeTempDir } from "@bb/test-helpers";
import { describe, expect, it } from "vitest";
import { readOrCreateServerIdentity } from "../../../src/services/server-routes/server-key.js";

describe("server key", () => {
  it("is made once and survives a restart", async () => {
    const dataDir = await makeTempDir();
    const first = await readOrCreateServerIdentity(dataDir);
    const stored = await readFile(join(dataDir, "server-key"), "utf8");
    const second = await readOrCreateServerIdentity(dataDir);
    expect(second).toEqual(first);
    expect(await readFile(join(dataDir, "server-key"), "utf8")).toBe(stored);
    expect(
      serverKeyPin(new X509Certificate(second.certificate).publicKey),
    ).toBe(first.serverKey);
  });

  it("gives simultaneous starts the same key", async () => {
    const dataDir = await makeTempDir();
    const identities = await Promise.all(
      Array.from({ length: 4 }, () => readOrCreateServerIdentity(dataDir)),
    );
    expect(new Set(identities.map((entry) => entry.serverKey)).size).toBe(1);
    expect(new Set(identities.map((entry) => entry.certificate)).size).toBe(1);
    expect(await readdir(dataDir)).toEqual(["server-key"]);
  });

  it.skipIf(process.platform === "win32")(
    "is readable only by its owner, also after the mode was loosened",
    async () => {
      const dataDir = await makeTempDir();
      const path = join(dataDir, "server-key");
      const mode = async () => (await stat(path)).mode & 0o777;
      await readOrCreateServerIdentity(dataDir);
      expect(await mode()).toBe(0o600);
      await chmod(path, 0o644);
      await readOrCreateServerIdentity(dataDir);
      expect(await mode()).toBe(0o600);
    },
  );

  it("refuses a key whose certificate belongs to another key", async () => {
    const [mine, other] = [
      await readOrCreateServerIdentity(await makeTempDir()),
      await readOrCreateServerIdentity(await makeTempDir()),
    ];
    const dataDir = await makeTempDir();
    await writeFile(
      join(dataDir, "server-key"),
      `${mine.privateKey}${other.certificate}`,
    );
    await expect(readOrCreateServerIdentity(dataDir)).rejects.toThrow(
      /is damaged/u,
    );
  });

  it("refuses a certificate whose signature is damaged", async () => {
    const dataDir = await makeTempDir();
    const path = join(dataDir, "server-key");
    const { certificate, privateKey } =
      await readOrCreateServerIdentity(dataDir);
    const der = Buffer.from(new X509Certificate(certificate).raw);
    der[der.length - 1]! ^= 1;
    await writeFile(
      path,
      `${privateKey}-----BEGIN CERTIFICATE-----\n${der.toString("base64")}\n-----END CERTIFICATE-----\n`,
    );
    await expect(readOrCreateServerIdentity(dataDir)).rejects.toThrow(
      /is damaged/u,
    );
  });

  it.each(["not a key\n", "\n"])(
    "refuses a damaged file (%j) and leaves it in place",
    async (damaged) => {
      const dataDir = await makeTempDir();
      const path = join(dataDir, "server-key");
      await writeFile(path, damaged);
      await expect(readOrCreateServerIdentity(dataDir)).rejects.toThrow(path);
      expect(await readFile(path, "utf8")).toBe(damaged);
    },
  );
});

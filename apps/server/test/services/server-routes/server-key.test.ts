import { chmod, readFile, stat, writeFile } from "node:fs/promises";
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
    expect(second.serverKey).toBe(first.serverKey);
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

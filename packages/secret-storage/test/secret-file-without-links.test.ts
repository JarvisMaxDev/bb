import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { makeTempDir } from "@bb/test-helpers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readOrCreateSecretFile } from "../src/index.js";

const fileSystem = vi.hoisted(() => ({
  linkError: "EISDIR",
  failWrites: false,
  failOpen: false,
}));

vi.mock("node:fs/promises", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs/promises")>();
  const fail = (code: string) =>
    Promise.reject(Object.assign(new Error(code), { code }));
  return {
    ...original,
    link: () => fail(fileSystem.linkError),
    open: async (...args: Parameters<typeof original.open>) => {
      if (fileSystem.failOpen) {
        await original.writeFile(args[0], "from another process");
        return fail("EMFILE");
      }
      const file = await original.open(...args);
      if (fileSystem.failWrites) {
        file.writeFile = async () => {
          await file.write("par");
          return fail("ENOSPC");
        };
      }
      return file;
    },
  };
});

afterEach(() => {
  fileSystem.failWrites = false;
  fileSystem.failOpen = false;
});

describe("secret file on a file system without hard links", () => {
  it.each(["EISDIR", "EPERM", "EOPNOTSUPP", "EACCES"])(
    "still creates the file when a link fails with %s",
    async (code) => {
      fileSystem.linkError = code;
      const dataDir = await makeTempDir();
      const create = () =>
        readOrCreateSecretFile({
          dataDir,
          fileName: "secret",
          generate: () => "value",
        });
      expect(await create()).toBe("value");
      expect(await create()).toBe("value");
      expect(await readdir(dataDir)).toEqual(["secret"]);
      expect(await readFile(path.join(dataDir, "secret"), "utf8")).toBe(
        "value\n",
      );
    },
  );

  it("leaves no partial file behind when the write fails", async () => {
    const dataDir = await makeTempDir();
    fileSystem.failWrites = true;
    await expect(
      readOrCreateSecretFile({
        dataDir,
        fileName: "secret",
        generate: () => "value",
      }),
    ).rejects.toThrow("ENOSPC");
    expect(await readdir(dataDir)).toEqual([]);
  });

  it("does not remove a file that another process made", async () => {
    const dataDir = await makeTempDir();
    fileSystem.failOpen = true;
    await expect(
      readOrCreateSecretFile({
        dataDir,
        fileName: "secret",
        generate: () => "value",
      }),
    ).rejects.toThrow("EMFILE");
    expect(await readFile(path.join(dataDir, "secret"), "utf8")).toBe(
      "from another process",
    );
  });
});

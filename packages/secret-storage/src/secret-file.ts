import { randomBytes } from "node:crypto";
import {
  chmod,
  link,
  mkdir,
  open,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";

interface SecretFileLocation {
  dataDir: string;
  fileName: string;
}

type ReadOrCreateSecretFileArgs = SecretFileLocation &
  ({ bytes: number; encoding: BufferEncoding } | { generate: () => string });

function isExistsError(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "EEXIST";
}

async function createInPlace(path: string, value: string): Promise<void> {
  const file = await open(path, "wx", 0o600);
  try {
    await file.writeFile(value, "utf8");
    await file.sync();
  } catch (error) {
    await rm(path, { force: true });
    throw error;
  } finally {
    await file.close();
  }
}

async function createWholeFile(path: string, value: string): Promise<void> {
  const tempPath = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(tempPath, value, {
      encoding: "utf8",
      flag: "wx",
      flush: true,
      mode: 0o600,
    });
    try {
      await link(tempPath, path);
    } catch (error) {
      if (isExistsError(error)) throw error;
      await createInPlace(path, value);
    }
  } finally {
    await rm(tempPath, { force: true });
  }
}

export async function readOrCreateSecretFile(
  args: ReadOrCreateSecretFileArgs,
): Promise<string> {
  await mkdir(args.dataDir, { recursive: true });
  const secretPath = join(args.dataDir, args.fileName);

  try {
    const existing = (await readFile(secretPath, "utf8")).trim();
    if (existing.length > 0) {
      return existing;
    }
  } catch (error) {
    const errorCode =
      error instanceof Error && "code" in error ? error.code : undefined;
    if (errorCode !== "ENOENT") {
      throw error;
    }
  }

  const generatedSecret =
    "generate" in args
      ? args.generate().trim()
      : randomBytes(args.bytes).toString(args.encoding);
  try {
    await createWholeFile(secretPath, `${generatedSecret}\n`);
    return generatedSecret;
  } catch (error) {
    const errorCode =
      error instanceof Error && "code" in error ? error.code : undefined;
    if (errorCode !== "EEXIST") {
      throw error;
    }
  }

  const racedSecret = (await readFile(secretPath, "utf8")).trim();
  if (racedSecret.length === 0) {
    throw new Error(`Failed to initialize secret at ${secretPath}`);
  }
  return racedSecret;
}

export async function writeSecretFile(
  path: string,
  value: string,
): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const tempPath = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(tempPath, value, { encoding: "utf8", mode: 0o600 });
    await rename(tempPath, path);
  } catch (error) {
    await rm(tempPath, { force: true });
    throw error;
  }
}

export async function restrictSecretFileToOwner(path: string): Promise<void> {
  if (process.platform === "win32") return;
  if (((await stat(path)).mode & 0o077) !== 0) await chmod(path, 0o600);
}

export async function deleteSecretFile(path: string): Promise<void> {
  await rm(path, { force: true });
}

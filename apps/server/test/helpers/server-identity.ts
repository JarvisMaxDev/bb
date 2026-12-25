import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  readOrCreateServerIdentity,
  type ServerIdentity,
} from "../../src/services/server-routes/server-key.js";

export async function createTestServerIdentity(): Promise<ServerIdentity> {
  const dataDir = await mkdtemp(join(tmpdir(), "bb-server-key-"));
  try {
    return await readOrCreateServerIdentity(dataDir);
  } finally {
    await rm(dataDir, { recursive: true, force: true });
  }
}

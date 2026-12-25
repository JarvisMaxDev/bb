import { randomUUID } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { withFileLock } from "@bb/config/file-lock";

const LOCK_TIMEOUT_MS = 10_000;

export function writeOwnerOnlyJson(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  const temporaryPath = `${path}.${randomUUID()}.tmp`;
  writeFileSync(temporaryPath, `${JSON.stringify(value, null, 2)}\n`, {
    mode: 0o600,
  });
  renameSync(temporaryPath, path);
}

export function withOwnerOnlyJsonLock<T>(
  path: string,
  work: () => T,
): Promise<T> {
  return withFileLock({
    path: `${path}.lock`,
    timeoutMs: LOCK_TIMEOUT_MS,
    work: async () => work(),
  });
}

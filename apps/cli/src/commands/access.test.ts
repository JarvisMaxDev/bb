import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BbHttpError } from "@bb/sdk";
import { generateDpopPrivateJwk } from "@bb/sdk/node";
import { Command } from "commander";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createCliBbSdk } from "../client.js";
import { pinServerKey, readPinnedServerKey } from "../pinned-servers.js";
import {
  readServerCredential,
  saveServerCredential,
} from "../server-credentials.js";
import { registerAccessCommands } from "./access.js";

const SERVER_URL = "https://server.example";

let dataDir = "";

async function seedExpiringCredential(): Promise<void> {
  await saveServerCredential(SERVER_URL, {
    privateJwk: generateDpopPrivateJwk(),
    accessToken: "bbt_expired",
    accessTokenExpiresAt: Date.now() + 10_000,
    credentialId: "acc_1",
    label: "bb CLI",
  });
}

async function runAccessCommand(
  args: string[],
  serverUrl = SERVER_URL,
): Promise<void> {
  const program = new Command();
  program.exitOverride();
  registerAccessCommands(program, () => serverUrl);
  await program.parseAsync(["node", "bb", ...args]);
}

describe("bb access logout with renewal 401", () => {
  beforeEach(() => {
    dataDir = mkdtempSync(join(tmpdir(), "bb-cli-access-test-"));
    vi.stubEnv("BB_DATA_DIR", dataDir);
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process, "exit").mockImplementation((code) => {
      throw new Error(`process.exit:${code ?? 0}`);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    if (dataDir) {
      rmSync(dataDir, { recursive: true, force: true });
      dataDir = "";
    }
  });

  it("succeeds and emits JSON when token renewal returns 401 unauthenticated", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ code: "unauthenticated" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
      ),
    );

    await runAccessCommand(["access", "logout", "--json"]);

    expect(readServerCredential(SERVER_URL)).toBeNull();
    expect(console.log).toHaveBeenCalledTimes(1);
    expect(
      JSON.parse(String(vi.mocked(console.log).mock.calls[0]?.[0])),
    ).toEqual({
      signedOut: false,
      forgotten: true,
    });
  });

  it("prints signed out message when token renewal returns 401 unauthenticated", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ code: "unauthenticated" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
      ),
    );

    await runAccessCommand(["access", "logout"]);

    expect(readServerCredential(SERVER_URL)).toBeNull();
    expect(console.log).toHaveBeenCalledWith(`Signed out of ${SERVER_URL}.`);
  });

  it("succeeds and emits JSON when token renewal returns a non-JSON 401 response", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response("<html>Unauthorized</html>", {
            status: 401,
            headers: { "content-type": "text/html" },
          }),
      ),
    );

    await runAccessCommand(["access", "logout", "--json"]);

    expect(readServerCredential(SERVER_URL)).toBeNull();
    expect(console.log).toHaveBeenCalledTimes(1);
    expect(
      JSON.parse(String(vi.mocked(console.log).mock.calls[0]?.[0])),
    ).toEqual({
      signedOut: false,
      forgotten: true,
    });
  });

  it.each([SERVER_URL, "http://server.example:443"])(
    "forgets a pinned server that no longer answers, and says so (%s)",
    async (configuredUrl) => {
      await seedExpiringCredential();
      await saveServerCredential(
        "https://old-address.example",
        readServerCredential(SERVER_URL)!,
      );
      await pinServerKey(SERVER_URL, "key");
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => {
          throw new TypeError("fetch failed");
        }),
      );

      await runAccessCommand(["access", "logout"], configuredUrl);

      expect(readServerCredential(SERVER_URL)).toBeNull();
      expect(readServerCredential("https://old-address.example")).toBeNull();
      expect(readPinnedServerKey(SERVER_URL)).toBeNull();
      expect(console.log).toHaveBeenCalledWith(
        expect.stringMatching(/that bb was not told.*fetch failed/u),
      );
    },
  );

  it("keeps a pinned sign-in when the server answers with an error", async () => {
    await seedExpiringCredential();
    await pinServerKey(SERVER_URL, "key");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("busy", { status: 503 })),
    );

    await expect(runAccessCommand(["access", "logout"])).rejects.toThrow();

    expect(readServerCredential(SERVER_URL)).not.toBeNull();
    expect(readPinnedServerKey(SERVER_URL)).toBe("key");
  });

  it("keeps the sign-in to a server without a pinned key that does not answer", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("fetch failed");
      }),
    );

    await expect(runAccessCommand(["access", "logout"])).rejects.toThrow();

    expect(readServerCredential(SERVER_URL)).not.toBeNull();
  });

  it("preserves user-friendly BbHttpError details for non-logout callers on 401 renewal failure", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ code: "unauthenticated" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
      ),
    );

    await expect(
      createCliBbSdk(SERVER_URL).experimental_access.session(),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof BbHttpError &&
        error.status === 401 &&
        error.code === "unauthenticated" &&
        error.message.includes("was revoked or expired"),
    );
    expect(readServerCredential(SERVER_URL)).toBeNull();
  });

  it("throws BbHttpError without forgetting credential on non-JSON 401 proxy response", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response("Unauthorized", {
            status: 401,
            headers: { "content-type": "text/plain" },
          }),
      ),
    );

    await expect(
      createCliBbSdk(SERVER_URL).experimental_access.session(),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof BbHttpError &&
        error.status === 401 &&
        error.code === null &&
        error.message ===
          `HTTP 401: Could not renew this CLI's sign-in to ${SERVER_URL}.`,
    );
    expect(readServerCredential(SERVER_URL)).not.toBeNull();
  });

  it("explains a server-rejected renewal with the server's message and keeps the credential", async () => {
    await seedExpiringCredential();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              code: "credential_requires_https",
              message:
                "This sign-in was made over HTTPS and is not accepted over plain HTTP.",
            }),
            {
              status: 401,
              headers: { "content-type": "application/json" },
            },
          ),
      ),
    );

    await expect(
      createCliBbSdk(SERVER_URL).experimental_access.session(),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof BbHttpError &&
        error.code === "credential_requires_https" &&
        error.message ===
          `HTTP 401: Could not renew this CLI's sign-in to ${SERVER_URL}: This sign-in was made over HTTPS and is not accepted over plain HTTP.`,
    );
    expect(readServerCredential(SERVER_URL)).not.toBeNull();
  });
});

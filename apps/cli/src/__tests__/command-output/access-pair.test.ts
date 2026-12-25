import { describe, expect, it, vi } from "vitest";
import { defaultAppSettings } from "@bb/domain";
import {
  runCommand,
  setupCommandOutputTestEnvironment,
  stubServerApi,
} from "../helpers/command-output-harness.js";
import { registerAccessCommands } from "../../commands/access.js";

const SERVER_KEY = "+/+/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const LINK_KEY = "&key=-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async function pair(args: {
  serverUrl: string;
  options?: string[];
  plainHttp?: boolean;
  encryptedUrls?: string[];
}): Promise<string | null> {
  stubServerApi({
    "v1.access.pairings.$post": vi.fn(async () => ({
      code: "ABCDE-FGHJK",
      expiresAt: 1,
    })),
    "v1.system.config.$get": vi.fn(async () => ({
      generalSettings: {
        ...defaultAppSettings,
        localNetworkPlainHttpEnabled: args.plainHttp ?? true,
      },
      serverAccess: {
        localNetwork: {
          encryptedUrls: args.encryptedUrls ?? ["https://192.168.1.5:38886"],
          serverKey: SERVER_KEY,
        },
      },
    })),
  });
  await runCommand(
    ["access", "pair", "--json", ...(args.options ?? [])],
    (program) => registerAccessCommands(program, () => args.serverUrl),
  );
  const output = vi.mocked(console.log).mock.calls.at(-1)?.[0];
  return JSON.parse(String(output)).link;
}

describe("bb access pair", () => {
  setupCommandOutputTestEnvironment();

  it("links to the local network address with the server key", async () => {
    const serverUrl = "http://127.0.0.1:38886";
    expect(await pair({ serverUrl })).toBe(
      `http://192.168.1.5:38886/pair#code=ABCDE-FGHJK${LINK_KEY}`,
    );
    expect(await pair({ serverUrl, plainHttp: false })).toBe(
      `https://192.168.1.5:38886/pair#code=ABCDE-FGHJK${LINK_KEY}`,
    );
    expect(await pair({ serverUrl, encryptedUrls: [] })).toBeNull();
  });

  it("prints no link for a server that is too old to report one", async () => {
    stubServerApi({
      "v1.access.pairings.$post": vi.fn(async () => ({
        code: "ABCDE-FGHJK",
        expiresAt: 1,
      })),
      "v1.system.config.$get": vi.fn(async () => ({
        generalSettings: {},
        serverAccess: { localNetwork: { addresses: ["192.168.1.5"] } },
      })),
    });
    await runCommand(["access", "pair", "--json"], (program) =>
      registerAccessCommands(program, () => "http://127.0.0.1:38886"),
    );
    const output = vi.mocked(console.log).mock.calls.at(-1)?.[0];
    expect(JSON.parse(String(output)).link).toBeNull();
  });

  it("leaves the key out for other addresses and over unencrypted HTTP", async () => {
    expect(
      await pair({
        serverUrl: "http://127.0.0.1:38886",
        options: ["--url", "https://box.example/x"],
      }),
    ).toBe("https://box.example/pair#code=ABCDE-FGHJK");
    expect(await pair({ serverUrl: "http://192.168.1.5:38886" })).toBe(
      "http://192.168.1.5:38886/pair#code=ABCDE-FGHJK",
    );
  });
});

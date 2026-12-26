// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { TooltipProvider } from "@bb/shared-ui/tooltip";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { makeSystemConfig } from "@/test/fixtures/system-config";

const SERVER_KEY = "+/+/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const state = vi.hoisted(() => ({
  config: undefined as unknown,
  qrCodes: [] as string[],
}));
vi.mock("qrcode", () => ({
  toDataURL: async (value: string) => {
    state.qrCodes.push(value);
    return "data:image/png;base64,";
  },
}));
vi.mock("@/hooks/queries/system-queries", () => ({
  useSystemConfig: () => ({ data: state.config }),
}));
vi.mock("@/lib/sdk", () => ({
  sdk: {
    experimental_access: {
      createPairing: async () => ({
        code: "ABCDE-FGHJK",
        expiresAt: Date.now() + 600_000,
      }),
      listCredentials: async () => ({ credentials: [] }),
    },
  },
}));

import { DevicesSettingsSection } from "./DevicesSettingsSection";

beforeEach(() => {
  state.qrCodes = [];
  const config = makeSystemConfig();
  state.config = {
    ...config,
    serverUrl: "http://localhost:38886",
    serverAccess: {
      ...config.serverAccess,
      localNetwork: {
        ...config.serverAccess.localNetwork,
        encryptedUrls: ["https://192.168.1.5:38886"],
        serverKey: SERVER_KEY,
      },
    },
  };
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function pairFrom(origin: string) {
  vi.stubGlobal("location", { origin });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <TooltipProvider>
        <DevicesSettingsSection />
      </TooltipProvider>
    </QueryClientProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Get a code" }));
  await screen.findByAltText("QR code to sign another device in");
  return state.qrCodes[0];
}

it("puts the server key in the QR code on the server computer", async () => {
  expect(await pairFrom("http://localhost:38886")).toBe(
    "http://192.168.1.5:38886/pair#code=ABCDE-FGHJK&key=-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  );
  expect(
    screen.getByRole("button", { name: "Copy sign-in link" }),
  ).toBeTruthy();
});

async function appQrCode() {
  fireEvent.click(screen.getByRole("radio", { name: "bb phone app" }));
  await screen.findByAltText("QR code to sign the bb app in");
  return state.qrCodes.at(-1);
}

it("makes a QR code and a link for the bb app", async () => {
  const appLink =
    "bb://settings/servers/add?serverUrl=https%3A%2F%2F192.168.1.5%3A38886&code=ABCDE-FGHJK&key=-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  await pairFrom("http://localhost:38886");
  expect(await appQrCode()).toBe(appLink);
  const writeText = vi.fn(async () => {});
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  fireEvent.click(
    screen.getByRole("button", { name: "Copy link for the bb app" }),
  );
  await vi.waitFor(() => expect(writeText).toHaveBeenCalledWith(appLink));
});

it("leaves the key out of the app's QR code on an unencrypted page", async () => {
  await pairFrom("http://192.168.1.5:38886");
  expect(await appQrCode()).toBe(
    "bb://settings/servers/add?serverUrl=http%3A%2F%2F192.168.1.5%3A38886&code=ABCDE-FGHJK",
  );
});

it("leaves the key out on a page that was loaded over unencrypted HTTP", async () => {
  expect(await pairFrom("http://192.168.1.5:38886")).toBe(
    "http://192.168.1.5:38886/pair#code=ABCDE-FGHJK",
  );
  expect(
    screen.queryByRole("button", { name: "Copy sign-in link" }),
  ).toBeNull();
});

it("offers the local network link with the key next to a public address", async () => {
  expect(await pairFrom("https://bb.example.com")).toBe(
    "https://bb.example.com/pair#code=ABCDE-FGHJK",
  );
  const writeText = vi.fn(async () => {});
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  expect(
    screen.queryByRole("button", { name: "Copy sign-in link" }),
  ).toBeNull();
  fireEvent.click(
    screen.getByRole("button", { name: "Copy local network sign-in link" }),
  );
  await vi.waitFor(() =>
    expect(writeText).toHaveBeenCalledWith(
      "http://192.168.1.5:38886/pair#code=ABCDE-FGHJK&key=-_-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ),
  );
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionCookieSpec } from "../session/cookie-store";

const cookies = vi.hoisted(() => ({
  flush: vi.fn(async () => {}),
  set: vi.fn(async () => true),
  setFromResponse: vi.fn(async () => true),
}));
vi.mock("@react-native-cookies/cookies", () => ({ default: cookies }));
vi.mock("react-native", () => ({ Platform: { OS: "android" } }));

const { nativeCookieStore } = await import("./cookie-store");

const URL = "https://192.168.1.5:38886";
const hostOnly: SessionCookieSpec = {
  name: "__Host-bb_session_38886",
  value: "bbs_child",
  path: "/",
  secure: true,
  httpOnly: true,
  expires: "2026-08-18T11:00:00.000+00:00",
};

describe("the Android cookie store", () => {
  beforeEach(() => vi.clearAllMocks());

  it("writes a host-only cookie without a domain and flushes it", async () => {
    await nativeCookieStore.set(URL, hostOnly, false);
    expect(cookies.setFromResponse).toHaveBeenCalledWith(
      URL,
      "__Host-bb_session_38886=bbs_child; Path=/; Expires=Tue, 18 Aug 2026 11:00:00 GMT; Secure; HttpOnly",
    );
    expect(cookies.set).not.toHaveBeenCalled();
    expect(cookies.flush).toHaveBeenCalledOnce();
  });

  it("reports a cookie that the web view refuses", async () => {
    cookies.setFromResponse.mockResolvedValueOnce(false);
    await expect(nativeCookieStore.set(URL, hostOnly, false)).rejects.toThrow(
      "did not accept",
    );
    cookies.set.mockResolvedValueOnce(false);
    await expect(
      nativeCookieStore.set(URL, { ...hostOnly, domain: ".getbb.app" }, false),
    ).rejects.toThrow("did not accept");
    expect(cookies.flush).not.toHaveBeenCalled();
  });
});

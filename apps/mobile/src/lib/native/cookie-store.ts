import CookieManager from "@react-native-cookies/cookies";
import { Platform } from "react-native";
import { setCookieHeader, type CookieStoreLike } from "../session/cookie-store";

const androidCookieStore: CookieStoreLike = {
  async set(url, cookie) {
    const accepted =
      cookie.domain === undefined
        ? await CookieManager.setFromResponse(url, setCookieHeader(cookie))
        : await CookieManager.set(url, cookie);
    if (!accepted) {
      throw new Error("Android did not accept the sign-in cookie");
    }
    await CookieManager.flush();
  },
};

const iosCookieStore: CookieStoreLike = {
  set: (url, cookie, useWebKit) => CookieManager.set(url, cookie, useWebKit),
};

export const nativeCookieStore: CookieStoreLike =
  Platform.OS === "android" ? androidCookieStore : iosCookieStore;

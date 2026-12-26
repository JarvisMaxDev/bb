import CookieManager from "@react-native-cookies/cookies";
import { Platform } from "react-native";
import { setCookieHeader, type CookieStoreLike } from "../session/cookie-store";

const androidCookieStore: CookieStoreLike = {
  async set(url, cookie) {
    if (cookie.domain !== undefined) {
      await CookieManager.set(url, cookie);
    } else if (
      !(await CookieManager.setFromResponse(url, setCookieHeader(cookie)))
    ) {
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

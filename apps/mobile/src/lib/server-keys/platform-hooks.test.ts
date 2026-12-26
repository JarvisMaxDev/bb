import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { z } from "zod";

const fromApp = createRequire(import.meta.url);

function packageDir(name: string, from: NodeJS.Require = fromApp): string {
  return dirname(from.resolve(`${name}/package.json`));
}

const expoDir = packageDir("expo");
const expoCoreDir = packageDir(
  "expo-modules-core",
  createRequire(join(expoDir, "package.json")),
);
const reactNativeDir = packageDir("react-native");
const webViewDir = packageDir("react-native-webview");
const moduleDir = join(import.meta.dirname, "../../../modules/bb-pinned-tls");

const CHECKED_VERSIONS = {
  expo: "58.1.1",
  "expo-modules-core": "58.2.1",
  "react-native": "0.88.1",
  "react-native-webview": "14.0.1",
};

const manifestSchema = z.object({ name: z.string(), version: z.string() });

function source(dir: string, file: string): string {
  return readFileSync(join(dir, file), "utf8");
}

const PROVE_AGAIN =
  "after a failure here, prove on a built app that a server with another key gets no request";

describe(`the libraries bb adds the server key check to (${PROVE_AGAIN})`, () => {
  it("the versions are the ones the built app was checked with", () => {
    const versions = Object.fromEntries(
      [expoDir, expoCoreDir, reactNativeDir, webViewDir].map((dir) => {
        const { name, version } = manifestSchema.parse(
          JSON.parse(source(dir, "package.json")),
        );
        return [name, version];
      }),
    );
    expect(versions).toEqual(CHECKED_VERSIONS);
  });
});

describe(`iOS classes bb adds the server key check to (${PROVE_AGAIN})`, () => {
  it("Expo's fetch still leaves the server check to bb", () => {
    expect(source(expoDir, "ios/Expo/Fetch/ExpoFetchModule.swift")).toContain(
      "URLSessionSessionDelegateProxy(",
    );
    const proxy = source(
      expoCoreDir,
      "ios/DevTools/URLSessionSessionDelegateProxy.swift",
    );
    expect(proxy).toMatch(
      /public final class URLSessionSessionDelegateProxy: NSObject, URLSessionDataDelegate/u,
    );
    expect(proxy).not.toMatch(
      /_ session: URLSession,\s*didReceive challenge: URLAuthenticationChallenge/u,
    );
  });

  it("React Native's requests still leave the server check to bb", () => {
    expect(
      source(reactNativeDir, "Libraries/Network/RCTHTTPRequestHandler.mm"),
    ).not.toContain("didReceiveChallenge");
  });

  it("React Native still lets bb open the socket", () => {
    expect(
      source(reactNativeDir, "React/CoreModules/RCTWebSocketModule.mm"),
    ).toMatch(/srWebSocketProvider\(request\)/u);
    expect(
      source(reactNativeDir, "React/CoreModules/RCTWebSocketModule.h"),
    ).toContain(
      "RCTSetCustomSRWebSocketProvider(SRWebSocketProvider provider)",
    );
  });

  it("the patched WebView asks bb about pages and downloads", () => {
    const webView = source(webViewDir, "apple/RNCWebViewImpl.m");
    expect(webView.match(/didReceiveAuthenticationChallenge:/gu)).toHaveLength(
      2,
    );
    expect(webView.match(/serverTrustHandler\(challenge,/gu)).toHaveLength(2);
    expect(source(moduleDir, "ios/BBInstallPinnedTls.m")).toContain(
      "[RNCWebViewImpl setServerTrustHandler:",
    );
  });
});

describe(`Android classes bb adds the server key check to (${PROVE_AGAIN})`, () => {
  const network = "ReactAndroid/src/main/java/com/facebook/react/modules";
  const webViewSource = (file: string): string =>
    source(
      webViewDir,
      `android/src/main/java/com/reactnativecommunity/webview/${file}`,
    );

  it("fetch and sockets still take their client from the factory bb sets", () => {
    const provider = source(
      reactNativeDir,
      `${network}/network/OkHttpClientProvider.kt`,
    );
    expect(
      provider.match(
        /return factory\?\.createNewNetworkModuleClient\(\) \?: createClientBuilder\(/gu,
      ),
    ).toHaveLength(2);
    expect(provider).toContain(
      "return client ?: createClient().also { client = it }",
    );
    expect(
      source(reactNativeDir, `${network}/network/NetworkingModule.kt`),
    ).toContain(
      "OkHttpClientProvider.createClient(context.applicationContext)",
    );
    expect(
      source(reactNativeDir, `${network}/websocket/WebSocketModule.kt`),
    ).toContain("OkHttpClientProvider.getOkHttpClient()");
    expect(
      source(
        expoDir,
        "android/src/main/java/expo/modules/fetch/ExpoFetchModule.kt",
      ),
    ).toContain("OkHttpClientProvider.createClient(reactContext)");
  });

  it("the patched WebView asks bb about pages, downloads and copied images", () => {
    expect(webViewSource("RNCWebViewClient.java")).toMatch(
      /onReceivedSslError\([^)]*\) \{\s*RNCWebViewServerTrust serverTrust = RNCWebViewServerTrust\.shared;\s*if \(serverTrust != null && serverTrust\.accepts\(error\)\) \{\s*handler\.proceed\(\);/u,
    );
    expect(webViewSource("RNCWebView.java")).toContain(
      "serverTrust.opened(this)",
    );
    expect(webViewSource("RNCWebViewClipboard.java")).toContain(
      "serverTrust.prepare(http)",
    );
    expect(webViewSource("RNCWebViewManagerImpl.kt")).toContain(
      "RNCWebViewServerTrust.shared?.download(",
    );
    const installer = source(
      moduleDir,
      "android/src/main/java/app/getbb/pinnedtls/BBPinnedTlsPackage.java",
    );
    expect(installer).toContain("RNCWebViewServerTrust.shared = webViews;");
    expect(installer).toContain("OkHttpClientProvider.setOkHttpClientFactory(");
  });
});

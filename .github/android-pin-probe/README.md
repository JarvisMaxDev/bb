# Android pinned TLS probe

A throwaway check for this branch only; it is not part of bb. It answers how Android behaves when
an app accepts one server key and nothing else: WebView pages, fetch and WebSocket, OkHttp,
cookies, downloads and the HTTP cache.

- `java/`: the parts that also run on a desktop JVM.
- `android/`: the WebView checks.
- `server.mjs`: the test servers, with certificates made by bb's own code.
- `run.mjs`: drives the emulator and compares the answers with what must hold.
- `build.sh`: builds the APK with the SDK tools, without Gradle. The signing key is made for each run.

The emulator reaches the test servers at 10.0.2.2. When it runs on another computer, `--host` names
the address of this one that the emulator can reach; the servers then listen there.

# Android app check

Drives the built bb app in an emulator against two real bb servers and checks
the encrypted local network connection the way a user sees it. Temporary, like
the probe next to it: it lives only on this branch.

- `run.mjs` starts both servers, puts a gate in front of each and runs the
  Maestro flows in `flows`.
- `gate.mjs` ends TLS with the server's own key, so it can count what the phone
  sends. Its modes: `real`, `other` (someone in between with another key),
  `no-tls` (TLS is cut) and `old` (a bb without TLS).
- On API 24 and 28 the emulator's web view is too old for the bb interface, so
  the gate serves a small page there. That page sends requests, an upload and a
  WebSocket to the real server through the app's own web view. API 36 uses the
  real interface.
  The app's page script does not reach the page in those web views, so there the
  page asks the app to copy an image itself.

To run it next to other emulators, name one with `ANDROID_SERIAL` and
`--device`, and give each run its own `--port` (it uses the 20 ports from it).

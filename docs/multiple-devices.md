# Using bb on multiple devices

There are two separate ways to use more than one device with bb:

- A browser device is a control surface for one bb server. It can view projects,
  send prompts, and manage threads, but it does not execute them.
- An execution machine runs a host daemon. One bb server can dispatch project
  sources and thread environments across several enrolled machines.

You can use either story independently or combine them.

In both stories one computer runs the bb server. It stores your threads, the
database, and settings, and every browser and execution machine connects to it.
Pick a computer that stays on, such as a desktop, home server, or VM: while the
server machine is asleep or off, nothing can reach bb and running threads may
stop. Settings → Machines badges it `server` once several machines are
connected, `bb machine list` shows `server` in its Role column, and the server
machine cannot be removed.

## Open bb from another browser

The simplest managed route is **bb connect**. Sign the server in to your bb
account from Settings → bb connect (or `bb account login`, or
`bb connect --code ...` with a dashboard code), then open its getbb.app URL.
The server owns the tunnel and reconnects after restart.

For a private tailnet route, keep bb on its loopback default and install the
official Tailscale plugin on the server's machine (Plugins → Browse →
Tailscale), then choose Settings → Tailscale → **Set up**. From the CLI:

```bash
bb plugin install tailscale
bb tailscale setup
```

Setup publishes bb through Tailscale Serve at
`https://<machine>.<tailnet>.ts.net` (on bb's own port, such as `:38886`, when
another service already uses 443), and bb accepts that address without
`BB_APP_URL`. A Serve mapping to bb that you made by hand is adopted unchanged. Tailscale must be installed
and signed in on the server's machine, with MagicDNS and HTTPS certificates on
in the tailnet; `bb tailscale status` says what is missing. **Remove** (or
`bb tailscale teardown`) turns off only the mapping bb created. Tailscale ACLs
are the access boundary for this route; do not expose the server through
Funnel or the public internet. bb connect URLs require the paired account
owner's session.

Existing remote host daemons that target a direct tailnet IP or
`http://<machine>.<tailnet>.ts.net:38886` must migrate before restarting an
upgraded server. Prefer pairing bb connect and re-adding the machine from
Settings → Machines so its installer records the account-gated route. The
private alternative is to set up the Tailscale plugin, drag it to the top of
Settings → Machines → How devices reach this server (or run
`bb server access order tailscale`), and re-run the Add machine installer.

### Local network

With the **Multiple server routes and device sign-in** experiment
(`serverRoutes`, on for early adopters), add **Local network** from
**Add a route** in Settings → Machines → How devices reach this server (or run
`bb server access add local-network`) and bb also listens on this
computer's private LAN addresses, without a restart. Devices and machines on
that network then reach bb at `http://<LAN address>:38886`; the address is
shown in Settings and `bb server access list`. Connected machines learn the
route the next time their session opens and Settings → Machines shows "via
Local network" for those using it.

The route opens only while **Require sign-in** is on (see
[Sign in](#sign-in)); until then its status says to turn it on, and bb does not
listen on the network.

The same port accepts two kinds of connection:

- **Encrypted (TLS).** bb makes one key and certificate on its first start and
  keeps them in `<data dir>/server-key` (mode 0600), so they survive restarts
  and address changes. No certificate authority vouches for it. Instead a
  device remembers the key when it signs in and from then on talks only to a
  server that holds it. The `bb` CLI, macOS and Linux machines, the desktop
  app and the mobile app connect this way.
- **Unencrypted HTTP.** Browsers, Windows machines, and phones, machines,
  desktop apps and CLIs that were added before encryption still use
  `http://<LAN address>:38886`. They sign in, but anyone on the network can read
  that traffic. Add the route only on a network you trust, and never on public
  Wi-Fi.

A machine gets the server's key from its install command, which also checks the
key while it downloads the installer. From then on it never goes back to HTTP on
the local network. Settings → Machines and `bb machine list` mark a machine that
still uses this route unencrypted as "not encrypted". bb does not hand such a machine
the key over that same connection, where it could be replaced: choose
**Reconnect** for it in Settings → Machines (or run `bb machine reconnect`) and
run the command there once. Only a machine that was added through an HTTPS
address, such as Tailscale or bb connect, learns the key over that route by
itself.

Turn off **Allow unencrypted HTTP** on the Local network row (or run
`bb settings general localNetworkPlainHttpEnabled false`) to refuse unencrypted
connections from the network. Open ones close at once. Windows machines can't
use the route until they support encryption, a phone needs a current bb app and
has to [sign in again](#use-the-bb-mobile-app) if it was added before
encryption, and a macOS or Linux machine that was added before encryption has to
be reconnected. A browser can
still open `https://<LAN address>:38886` after a certificate warning. The
server computer itself is never affected. The switch keeps working after you
remove the route, which matters when bb listens on `0.0.0.0`. A device that is itself on
unencrypted HTTP can't turn the setting off, because it would cut itself off.

A new `server-key` file means a new server to every device: they refuse it and
have to pair again. If the file is damaged bb does not start and says so;
restore it from a backup, or delete it to make a new key. Moving bb to another
computer does not carry the key over: the move checklist lists the machines that
use an encrypted local network connection, and each has to be reconnected
afterwards. Until then such a machine stays disconnected and its log names both
keys; it never accepts the new one by itself. Phones that connect this way are
not on that list: each one refuses the new server until you sign it in there
again with a new QR code.

Every route is optional and each keeps its own trust boundary: the local
network trusts the network, the Tailscale route trusts the tailnet's ACLs, a
Manual address trusts whatever fronts it, and bb connect trusts the account
gate.
`bb server access order` sets which one devices try first. Each time a machine
connects it checks every route at once and uses the first that answers,
favoring routes higher in the order. It stays on that route until the
connection drops, then picks again, so a machine whose route stops answering
moves to the next one within seconds, keeping its session if it reconnects
within 30 seconds. Attachments and daemon updates stay on an
encrypted (HTTPS) route while a machine uses the local network unencrypted,
unless the local network is the only route.

`npx bb-app --server-bind-host 0.0.0.0` serves bb on every IPv4 interface, so
other devices on a trusted network can open `http://<lan-ip>:38886`. Turn on
**Require sign-in** first unless everyone on that network should have full
access.

### Sign in

Device sign-in is part of the **Multiple server routes and device sign-in**
experiment (`serverRoutes`), which is on for early adopters. Turn it on in
Settings → Experiments (or `bb settings experiment serverRoutes true`) to add
Settings → Devices. There, **Require sign-in** (or
`bb access require-sign-in on|off`) decides whether other devices must sign in.
Sign-in is enforced only while both are on. Require sign-in is off by default,
and then bb works as it always has: anyone who can reach the server can use it,
and a stale or foreign sign-in is ignored rather than refused. Turning the
experiment off, or on again, also turns Require sign-in off, including when
leaving early adopter changes it, so the experiment alone never starts
enforcing sign-in.

Turn it on before you open bb to a network. While it is on, every request needs
a credential, including requests from the server machine itself. bb never
trusts a request for its address: Tailscale Serve, nginx, socat or an SSH
forward all reach the server from loopback, and some of them hide the real
client. Turning it on never locks you out: the server refuses a caller that
isn't signed in with 409 `sign_in_this_device_first`, so Settings → Devices
signs its browser in with a pairing code before turning it on, the server
machine's CLI uses the local token, and `bb access require-sign-in on` from a
CLI on another computer signs that CLI in first. What stops working while it is on:

- bb mobile app versions without device sign-in cannot add this server, and on
  iPhone their notifications stop re-registering until the app is updated;
  updated apps sign themselves in from their signed-in web view.
- Marketplace plugins that call bb's API directly instead of through the plugin
  SDK are refused until they are updated.

Devices can sign in while it is off; revoking one takes effect once it is on.
What each client uses:

| Client                                                                      | Credential                                                                      | Setup                                                                                                              |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `bb` CLI, agents and scripts on the server machine                          | the local token in `<data dir>/local-access-token` (readable only by your user) | none: the CLI reads it for a loopback `BB_SERVER_URL`; set `BB_DATA_DIR` if the server uses another data directory |
| bb desktop app on the server machine                                        | a browser session it creates from the local token                               | none                                                                                                               |
| A browser on the server machine                                             | an HttpOnly session cookie                                                      | open the sign-in link `npx bb-app` prints at startup, or run `bb access pair --open`                               |
| A browser elsewhere (LAN, Tailscale, reverse proxy)                         | an HttpOnly session cookie                                                      | enter a pairing code                                                                                               |
| bb mobile app, desktop app on a remote server, `bb` CLI on another computer | a token bound to a key that never leaves the device (DPoP)                      | enter a pairing code; `bb access login "<link>"` or `--code <code>` for the CLI                                    |
| Execution machines                                                          | their machine key                                                               | none: the daemon's loopback proxy signs agents' `bb` commands in                                                   |
| A browser bb connect signed in                                              | the bb connect gate's verdict                                                   | bb account sign-in                                                                                                 |

To sign a device in:

1. Make a one-time code on something already trusted: run `bb access pair`
   on the server machine, or open Settings → Devices → **Sign in another
   device** on a signed-in device (QR code, the code, and a countdown). Codes
   last 10 minutes and work once.
2. On the new device, open bb and enter the code, or scan the QR code. For the
   bb mobile app, choose **bb phone app** above the QR code first, or use the
   app link that `bb access pair` prints.
3. Settings → Devices and `bb access list` show every signed-in device;
   **Revoke** or `bb access revoke <id>` signs one out at once and closes its
   open connections.

Browser sessions end after 30 days without use. Device-bound sessions renew
while the device uses them and end after 30 days without use; their access
tokens last an hour, and a token copied off the network is useless without the
device's key. The bb mobile app's and desktop app's web views get a cookie that
lasts at most an hour and is renewed by the app with its key.

To sign a `bb` CLI in over an encrypted local network connection, copy the
sign-in link from Settings → Devices or `bb access pair` on the server computer
and run `bb access login "<link>"`. The link carries the server's key, so the
CLI sends the code only to that server. With just the code, run
`BB_SERVER_URL=http://<LAN address>:38886 bb access login --code <code>`: the
server first proves that it knows the code, without either side sending it, and
the CLI stops if the proof is missing or was made for another key.

There is one gap. If the address has a certificate that the CLI's computer
already trusts and no key is pinned there, the CLI accepts the certificate
instead of asking for a proof. A company proxy that decrypts HTTPS with its own
root certificate can then read a typed code. The link prevents that, because it
carries the key. When a pinned address answers with another key, a trusted
certificate changes nothing: the CLI keeps the old key and sends the code only
after the proof. If you put bb behind a proxy on purpose, forget the old key
with `BB_SERVER_URL=https://<address> bb access logout` and sign in again. That
also works when nothing answers there any more.

Afterwards set `BB_SERVER_URL=https://<LAN address>:38886`. The CLI refuses
`http://` for that address, refuses a server with another key, and recognizes
its server at a new address. `bb access login --allow-http` signs in
unencrypted to a bb that is too old for encryption; it still uses encryption
when the server offers it, and never goes unencrypted to an address with a
pinned key. Settings leaves the key out of links on a page that was itself
opened over unencrypted HTTP, where it could have been replaced.

A sign-in made over HTTPS (Tailscale Serve, a TLS reverse proxy, the encrypted
local network) is never
accepted over plain HTTP: the browser cookie is `Secure`, the server refuses it
on an HTTP request, and the CLI sends a token only to the exact origin it signed
in at. After ten wrong codes within five minutes, bb answers further wrong
codes with "too many wrong codes" for a few minutes; a correct code still
works.

A local MCP client uses the local address `bb mcp status` prints with the
header `Authorization: Bearer bbl_<contents of local-access-token>`.

Inside a container, `0.0.0.0` listens on the container's IPv4 interfaces; the
container runtime must still publish that port to the host (for example,
`docker run -p 3000:3000 ...`). Host firewall and upstream network rules also
remain separate from bb's bind setting.

### Use editors installed on the browser device

Local editor integration is optional. It connects the remote bb page to the
loopback-only helper started by the bb desktop app or `npx bb-app` on the
computer running the browser. The helper discovers installed editors and opens
paths without exposing its API to the network.

If that browser should open work-host files in its local editor, first make
sure bb is running on the browser device. Verify `ssh <work-host>` succeeds
there, then map the server/work-host to that SSH target:

```bash
npx bb-app client ssh-target set <bb-server-origin> <ssh-target> --host-id <work-host-id>
```

Copy the work-host ID from `bb machine list`. `--host-id` may be omitted when
the server has exactly one machine. A browser running on an enrolled execution
machine needs no SSH mapping for that same machine: connected daemons report
their helper ports to the server, and the browser discovers the matching local
helper after you enable integration.

Then open Settings → Files in that browser and enable **Local editor
integration**. The browser may ask once for permission to connect to software
on the computer. bb does not request that permission during normal remote page
loads; it is only needed for discovering and launching local editors.

If Settings reports that it cannot connect to the helper:

1. Confirm the bb desktop app or `npx bb-app` is running on the browser device.
2. Confirm the browser allows local network access for the bb page.
3. A helper enrolled with this exact server trusts its origin automatically.
   For a separate local bb helper serving a custom HTTPS or Tailscale browser,
   configure that exact origin with
   `npx bb-app config set BB_APP_URL <origin>` and restart bb.
4. Return to Settings → Files and choose **Retry**.

Phones and tablets need no helper; editor-launch actions are simply unavailable.

## Use the bb mobile app

The bb mobile app is a client for a bb server; it runs nothing itself. Over
bb connect it pairs the same way the desktop app does: the phone enrolls as a
connect machine with its own credential, which works for every bb on the
account. The getbb.app dashboard lists the phone under Devices, where you
can remove it.

1. Sign the bb server in to your bb account first (Settings → bb account, `bb account login`, or `bb connect --code …`).
2. Mint a pairing code for the phone: Settings → Mobile → **Add mobile device** (QR code plus the code as text, with a countdown), or run
   `bb connect machine-code` (`--json` prints
   `{code, serverUrl, apex, expiresAt}`).
3. In the mobile app, add a server over bb connect and scan the QR code or type
   the code. Codes last 10 minutes and work once.

The phone keeps its credential in the device keychain and mints sessions from
it; it never holds the server's pairing secret. A session lasts seven days and
renews while the phone is in use. To cut a phone off, remove it from the
getbb.app dashboard; its session stops working within about 20 seconds.
Every phone
takes one of the account's machine slots, so a machine-limit error means an
unused device should be removed first. What the phone cannot do is listed in
[platform-support.md](platform-support.md#mobile-app).

The app can also connect to the server directly, over Tailscale Serve or the
[local network](#local-network):

1. On the server computer open Settings → Devices → **Sign in another device**
   and choose **bb phone app**, or run `bb access pair`. The command gives the
   local network address. Settings gives the address it is open at, or the local
   network address on the server computer itself if bb has no public address.
   For Tailscale run `bb access pair --url https://<machine>.<tailnet>.ts.net`.
2. In the app open Add server and scan the QR code. Opening the copied link on
   the phone fills in the same screen; nothing is sent until you confirm there.

On the local network the QR code carries the server's key. The app connects
encrypted, checks that key each time, and refuses any other server at that
address. If you type the address and the code instead, the server first proves
that it knows the code, and the app sends the code only after that. When
the server answers only without encryption, because it is an old bb or because
someone on the network blocks encryption, the app says so and asks before it
goes on. It never does that when the QR code had a key. A server you added before encryption keeps using HTTP until you add it
again with a new QR code.

After the server moves to another computer or gets a new key, the app says that
another server answered and does not connect. Choose **Pair again** on that
screen and scan a new QR code from the server.

On Android the app loads the web interface (about 3 MB) from the server at every
start when the local network connection is encrypted, because Android's web view
keeps no cache for a certificate that no authority vouches for.

The dashboard folds devices that have not been used for 14 days under "Show N
unused"; expanding the fold offers **Remove N unused**. A device paired by a current
bb app that is never used within 14 days of pairing is removed automatically.

### Push notifications on a self-hosted server

The built-in Push notifications plugin sends each notification's thread title
and a short plain-text preview through Expo, so a self-hosted server must reach
`https://exp.host`; it needs no Apple or Google key. An Expo push token can only
send notifications to one app installation, but treat it as private. Device
commands are in the `push-notifications` plugin skill; the relay URL and proxy
settings are in [configuration.md](configuration.md).

## Point the desktop app at another bb

The desktop app's Server menu lists "This Mac", every bb connect server on the
account, and a custom URL. When you select a remote server, the app stops
starting a bb server on this Mac. It starts one again only when you select
"This Mac".

To reach bb connect without a local server, the app enrolls itself once as a
connect machine. That step needs the local server, so the first switch to a
remote server still starts it. The app keeps its own credential, encrypted with
the OS keychain, and never holds the server's pairing secret. The app appears in
the getbb.app dashboard under Devices, named after the computer, where
you can remove it. After a removal, the app drops the
credential and asks the local server again.

To point the desktop app at a direct server (a custom URL such as a LAN or
Tailscale address), enter a pairing code in its window the first time. The app
keeps a device key for that server, encrypted with the OS keychain, and renews
its sign-in while you use it.

For an encrypted connection on the local network, choose **Server → Add
Server…** and paste the sign-in link from Settings → Devices as the address, or
enter the address and the code. The link carries the server's key. With a code,
the app and the server first prove to each other that they know it, and the app
sends it only after that. The app then keeps the key with the server, opens it
only at `https://<LAN address>:38886`, and shows an error page instead of bb
when another key answers there. Every other `https://` address goes through the
usual certificate check. An `http://` address added without a code works as
before and stays unencrypted.

A remote server has no realtime link for keybindings and theme. The app re-reads
them when it starts, when it becomes active, and every five minutes.

## Add an execution machine

Open Settings → Machines and choose Add a machine. Run the generated one-line
installer on the computer that should
execute work. Choose Windows in the dialog for a PowerShell command; a Windows
machine needs Node.js 22.19 or newer and Git for Windows, and its daemon starts
when you sign in to Windows. It installs and enrolls a host daemon; when bb connect is paired,
the installer also configures the machine credential used to reach the server
through the account gate. Without bb connect, set up the Tailscale plugin; the
installer targets the first working route in the Settings → Machines order, so
with Tailscale first it targets `https://<machine>.<tailnet>.ts.net`; the loopback listener
is not directly reachable from another machine. When bb connect is not paired and
the server URL is a loopback or unspecified address, the dialog does not show an
installer. It asks you to set up machine access first by choosing the address
machines should use. Once access is ready, the dialog also names the server
machine the new machine will depend on.

The installer always installs the exact host-only `bb-app` package exposed by
that server at `/install/bb-app.tgz`: the host daemon, provider/plugin workers,
native host dependencies, and bundled `bb` CLI, but no web app or server. A
`bb-app` already on PATH, or the npm registry, is used only when the server
provides no package. The installer verifies the route's SHA-256 digest and
skips reinstalling an identical artifact. Like `/install.sh`, the package route
is public. npm installs the package into the machine's bb data directory, not
its system-wide global prefix, so enrollment needs neither `sudo` nor a PATH
change.

Each joined server gets its own daemon instance, data directory
(`~/.bb-machines/<server-host>`, override with `BB_DATA_DIR` when running the
installer), local API port, and launchd/systemd service. The installer persists
the selected port in that data directory. Subsequent runs reuse it; pass
`--host-daemon-port <port>` to the installer to override the selection. One machine can therefore
serve several bb servers at once, and joining never touches a full local bb
install's `~/.bb`. Each instance keeps its own `bb-app` under that data
directory and self-updates against its own server, so servers running different
bb versions on one machine remain isolated.

On Linux, the installer uses the current user's systemd manager (or a system
unit when run as root on a non-container systemd host). If the user bus is
unavailable on a systemd host, installation fails before enrolling or creating
a unit; rerun it from a systemd user session. In containers and on machines without systemd
as init, the installer runs a detached daemon instead. Set
`BB_INSTALL_SKIP_SERVICE=1` only when a detached daemon is acceptable: no
service starts it after a reboot. The temporary daemon used
for a first join is not supervised. When the installer starts a previously
joined daemon without a service, its launcher restarts it after crashes and
self-updates while the launcher remains running.

The installed launchd/systemd service enables `--auto-update`. If session open
reports a newer server protocol, the daemon downloads the server artifact,
verifies its SHA-256 digest, updates its private install, then exits so the
service manager restarts it. Failed attempts fall back to normal reconnect behavior with a persisted
exponential retry backoff from 5 seconds to 5 minutes. Settings → Machines and
`bb machine retry-update <id-or-name>` can bypass the current backoff. A daemon
never downgrades itself to an older server protocol. To opt out, remove
`--auto-update` from
`~/Library/LaunchAgents/app.getbb.host-daemon.<server>.plist` or
`~/.config/systemd/user/bb-host-daemon-<server>.service`, then reload the
service.

After it connects:

1. To create a project from that machine, choose New project, select the
   machine, and browse to its folder. To map an existing project there instead,
   add its path or clone source in project settings.
2. Select the machine when creating a thread, or use `bb thread spawn --machine
   <id-or-name> ...`.
3. Inspect enrolled machines with `bb machine list`.

Machine names are conveniences and may be duplicated; CLI targeting by name
requires an unambiguous match. IDs are always accepted. Removing a machine from
Settings stops bb from dispatching new work to it; remove a lost machine's bb
connect access from the getbb.app dashboard as well.

Browser access and execution remain independent: opening bb on a laptop does
not enroll that laptop, and enrolling it as a machine does not expose the bb UI.

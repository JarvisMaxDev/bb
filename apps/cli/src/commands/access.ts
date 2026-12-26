import { isLoopbackHostname } from "@bb/config/loopback";
import {
  encryptedOrigin,
  formatAppPairingLink,
  formatPairingLink,
  pairingLinkTarget,
  type PairingLinkTarget,
} from "@bb/config/server-key-pin";
import { BbHttpError, type BbSdk } from "@bb/sdk";
import { ACCESS_SIGN_IN_THIS_DEVICE_FIRST_ERROR_CODE } from "@bb/server-contract";
import { Command } from "commander";
import { action } from "../action.js";
import { createCliBbSdk } from "../client.js";
import { outputJson } from "../command-result.js";
import {
  forgetServerCredential,
  readServerCredential,
  serverOrigin,
} from "../server-credentials.js";
import { readPinnedServerKey, unpinServer } from "../pinned-servers.js";
import { getErrorMessage } from "./helpers.js";
import {
  trustedServerKey,
  UntrustedServerError,
} from "../server-connection.js";
import { signIn, signInOverCurrentConnection } from "../server-sign-in.js";
import { localNetworkEncryption } from "../local-network-encryption.js";
import { openUrlInBrowser } from "../open-url.js";
import { columnWidths, printBorderlessTable } from "../table.js";

interface JsonOptions {
  json?: boolean;
}

interface PairOptions extends JsonOptions {
  url?: string;
  open?: boolean;
}

interface LoginOptions extends JsonOptions {
  allowHttp?: boolean;
  code?: string;
  label?: string;
}

function formatTime(ms: number): string {
  return new Date(ms).toLocaleString();
}

function isTrustedConnection(serverUrl: string): boolean {
  const { hostname, protocol } = new URL(serverUrl);
  return protocol === "https:" || isLoopbackHostname(hostname);
}

async function pairingLinkTargetFor(
  sdk: BbSdk,
  serverUrl: string,
  opts: PairOptions,
): Promise<PairingLinkTarget | null> {
  const origin = opts.url ?? (opts.open ? serverUrl : undefined);
  const encryption = localNetworkEncryption(await sdk.system.config());
  return pairingLinkTarget({
    connectionTrusted: isTrustedConnection(serverUrl),
    localNetwork: encryption,
    origin: origin === undefined ? null : new URL(origin).origin,
    plainHttpEnabled: encryption.plainHttpEnabled,
  });
}

interface SignOutResult {
  signedOut: boolean;
  untoldBecause: string | null;
}

function isUnreachable(error: unknown): boolean {
  for (let current = error; current instanceof Error; current = current.cause) {
    if (current instanceof TypeError || current.name === "TimeoutError") {
      return true;
    }
  }
  return false;
}

async function signOutOfServer(
  serverUrl: string,
  pinned: boolean,
): Promise<SignOutResult> {
  try {
    const { signedOut } =
      await createCliBbSdk(serverUrl).experimental_access.signOut();
    return { signedOut, untoldBecause: null };
  } catch (error) {
    if (error instanceof BbHttpError && error.status === 401) {
      return { signedOut: false, untoldBecause: null };
    }
    if (
      error instanceof UntrustedServerError ||
      (pinned && isUnreachable(error))
    ) {
      return { signedOut: false, untoldBecause: getErrorMessage(error) };
    }
    throw error;
  }
}

function describeRequireSignIn(requireSignIn: boolean): string {
  return requireSignIn
    ? "Sign-in is required: every browser, phone and computer other than the server machine signs in with a pairing code."
    : "Sign-in is not required: anyone who can reach this bb can use it without signing in.";
}

export function registerAccessCommands(
  program: Command,
  getUrl: () => string,
): void {
  const access = program
    .command("access")
    .description(
      "Sign other devices in to this bb, and list or sign out signed-in devices",
    );

  access
    .command("pair")
    .description(
      "Make a one-time code (10 minutes) that signs another browser, phone or CLI in to this bb",
    )
    .option(
      "--url <origin>",
      "Print the sign-in link for this address (for example https://box.tail1234.ts.net) instead of the local network one",
    )
    .option(
      "--open",
      "Open the sign-in link in this computer's browser (signs it in to BB_SERVER_URL, or --url)",
    )
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (opts: PairOptions) => {
        const sdk = createCliBbSdk(getUrl());
        const pairing = await sdk.experimental_access.createPairing();
        const target = await pairingLinkTargetFor(sdk, getUrl(), opts);
        const link =
          target === null
            ? null
            : formatPairingLink({ ...target, code: pairing.code });
        const appLink =
          target === null
            ? null
            : formatAppPairingLink({ ...target, code: pairing.code });
        if (opts.open && link !== null) openUrlInBrowser(link);
        if (outputJson(opts, { ...pairing, link, appLink })) return;
        console.log(`Pairing code: ${pairing.code}`);
        console.log(`Expires: ${formatTime(pairing.expiresAt)}`);
        console.log("Open bb on the other device and enter this code.");
        if (link !== null) console.log(`Sign-in link: ${link}`);
        if (appLink !== null) {
          console.log(`Link for the bb phone app: ${appLink}`);
        }
        if (target !== null && target.serverKey !== null) {
          console.log(
            'For an encrypted connection from another computer\'s CLI, run `bb access login "<sign-in link>"` there. In bb Desktop, paste the link under Server → Add Server.',
          );
        }
      }),
    );

  access
    .command("login [link]")
    .description(
      "Sign this CLI in to another computer's bb with the sign-in link from `bb access pair` or Settings → Devices, or to BB_SERVER_URL with --code. The connection is encrypted, and the CLI remembers the server's key",
    )
    .option("--code <code>", "Pairing code, instead of a link")
    .option("--label <label>", "Name shown in the signed-in devices list")
    .option(
      "--allow-http",
      "Sign in over unencrypted HTTP if the server offers no encryption",
    )
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (link: string | undefined, opts: LoginOptions) => {
        const serverUrl = getUrl();
        const summary = await signIn({
          allowHttp: opts.allowHttp === true,
          code: opts.code,
          label: opts.label,
          link,
          serverUrl,
        });
        if (outputJson(opts, summary)) return;
        console.log(
          `Signed in to ${summary.server} as "${summary.credential.label}" (${summary.credential.id}).`,
        );
        if (summary.serverKey !== null) {
          console.log(
            `The connection is encrypted. This CLI now accepts only server key ${summary.serverKey} there.`,
          );
        }
        console.log(`The sign-in is stored in ${summary.storedIn}.`);
        if (serverOrigin(serverUrl) !== summary.server) {
          console.log(
            `Set BB_SERVER_URL=${summary.server} to use this bb from this computer.`,
          );
        }
      }),
    );

  access
    .command("logout")
    .description(
      "Sign this CLI out of the server at BB_SERVER_URL and forget its sign-in",
    )
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (opts: JsonOptions) => {
        const configuredUrl = getUrl();
        const serverUrl =
          readPinnedServerKey(configuredUrl) === null
            ? configuredUrl
            : encryptedOrigin(configuredUrl);
        await trustedServerKey(serverUrl);
        const hadCredential = readServerCredential(serverUrl) !== null;
        const pinned = readPinnedServerKey(serverUrl) !== null;
        const { signedOut, untoldBecause } = await signOutOfServer(
          serverUrl,
          pinned,
        );
        const forgotten =
          (await forgetServerCredential(serverUrl)) || hadCredential || pinned;
        await unpinServer(serverUrl);
        if (outputJson(opts, { signedOut, forgotten })) return;
        if (!signedOut && !forgotten) {
          console.log(
            `This CLI was not signed in to ${serverOrigin(serverUrl)}.`,
          );
          return;
        }
        console.log(
          untoldBecause === null
            ? `Signed out of ${serverOrigin(serverUrl)}.`
            : `Forgot the sign-in to ${serverOrigin(serverUrl)}${pinned ? " and its server key" : ""}, but that bb was not told, so revoke this CLI in its Settings → Devices. The reason: ${untoldBecause}`,
        );
      }),
    );

  access
    .command("status")
    .description("Show how this CLI is let in to the server at BB_SERVER_URL")
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (opts: JsonOptions) => {
        const session =
          await createCliBbSdk(getUrl()).experimental_access.session();
        if (outputJson(opts, session)) return;
        const via =
          session.via === "local"
            ? "this computer runs the server"
            : session.via === "connect"
              ? "bb connect"
              : session.via === "credential"
                ? `signed-in device ${session.credentialId ?? ""}`.trim()
                : session.via === "machine"
                  ? "an enrolled machine's credential"
                  : session.via === "open"
                    ? "no sign-in needed, because this bb doesn't require one (`bb access require-sign-in on` changes that)"
                    : null;
        console.log(
          via === null
            ? session.problem === "credential_requires_https"
              ? "Not signed in: this sign-in was made over HTTPS and is not accepted over plain HTTP."
              : "Not signed in. Run `bb access pair` on the server machine, then `bb access login --code <code>` here."
            : `Signed in: ${via}.`,
        );
        const serverKey = readPinnedServerKey(getUrl());
        if (serverKey !== null) {
          console.log(
            `Encrypted connection. This CLI accepts only server key ${serverKey}.`,
          );
        }
      }),
    );

  access
    .command("require-sign-in [state]")
    .description(
      "Show, or turn on or off, whether every device other than the server machine must sign in (on|off). Turning it on needs the serverRoutes experiment (bb settings experiment serverRoutes true), and signs a CLI that isn't signed in in first",
    )
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (state: string | undefined, opts: JsonOptions) => {
        const serverUrl = getUrl();
        if (state === undefined) {
          const session =
            await createCliBbSdk(serverUrl).experimental_access.session();
          if (
            outputJson(opts, {
              server: serverOrigin(serverUrl),
              requireSignIn: session.requireSignIn,
            })
          )
            return;
          console.log(describeRequireSignIn(session.requireSignIn));
          return;
        }
        if (state !== "on" && state !== "off") {
          throw new Error(
            `Expected "on" or "off", got "${state}". Run \`bb access require-sign-in\` to see the current setting.`,
          );
        }
        const enabled = state === "on";
        const sdk = createCliBbSdk(serverUrl);
        let signedInThisCli: Awaited<
          ReturnType<typeof signInOverCurrentConnection>
        > | null = null;
        let result: Awaited<
          ReturnType<typeof sdk.experimental_access.setRequireSignIn>
        >;
        try {
          result = await sdk.experimental_access.setRequireSignIn({ enabled });
        } catch (error) {
          if (
            !(error instanceof BbHttpError) ||
            error.code !== ACCESS_SIGN_IN_THIS_DEVICE_FIRST_ERROR_CODE
          ) {
            throw error;
          }
          signedInThisCli = await signInOverCurrentConnection({
            serverUrl,
            code: (await sdk.experimental_access.createPairing()).code,
            label: undefined,
          });
          result = await createCliBbSdk(
            serverUrl,
          ).experimental_access.setRequireSignIn({ enabled });
        }
        if (
          outputJson(opts, {
            server: serverOrigin(serverUrl),
            requireSignIn: result.requireSignIn,
            signedInThisCli: signedInThisCli?.credential ?? null,
          })
        )
          return;
        if (signedInThisCli !== null) {
          console.log(
            `Signed this CLI in as "${signedInThisCli.credential.label}" (${signedInThisCli.credential.id}) so it keeps working; the sign-in is stored in ${signedInThisCli.storedIn}.`,
          );
        }
        console.log(describeRequireSignIn(result.requireSignIn));
      }),
    );

  access
    .command("list")
    .description("List the devices signed in to this bb")
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (opts: JsonOptions) => {
        const { credentials } =
          await createCliBbSdk(getUrl()).experimental_access.listCredentials();
        if (outputJson(opts, { credentials })) return;
        if (credentials.length === 0) {
          console.log(
            "No devices are signed in. The server machine never needs to sign in.",
          );
          return;
        }
        const rows = credentials.map((credential) => [
          credential.current
            ? `${credential.label} (this CLI)`
            : credential.label,
          credential.id,
          credential.kind,
          credential.origin,
          formatTime(credential.lastUsedAt),
        ]);
        printBorderlessTable(
          {
            head: ["Device", "ID", "Kind", "Signed in at", "Last used"],
            colWidths: columnWidths(rows, [6, 2, 4, 12, 9]),
            trimTrailingWhitespace: true,
          },
          rows,
        );
      }),
    );

  access
    .command("revoke <id>")
    .description("Sign a device out of this bb (see `bb access list`)")
    .option("--json", "Print machine-readable JSON output")
    .action(
      action(async (id: string, opts: JsonOptions) => {
        const result = await createCliBbSdk(
          getUrl(),
        ).experimental_access.revokeCredential({ id });
        if (outputJson(opts, { id, ...result })) return;
        console.log(`Signed ${id} out.`);
      }),
    );
}

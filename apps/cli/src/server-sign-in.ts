import { hostname } from "node:os";
import { isLoopbackHostname } from "@bb/config/loopback";
import {
  randomPairingProofValue,
  serverKnowsPairingCode,
  type PairingProof,
} from "@bb/config/pairing-proof";
import {
  connectReadingServerKey,
  type ServerKeyConnection,
} from "@bb/config/pinned-tls";
import {
  encryptedOrigin,
  parsePairingLink,
  serverAddress,
} from "@bb/config/server-key-pin";
import { BbHttpError, type AccessCredential } from "@bb/sdk";
import { createNodeDpopSigner, generateDpopPrivateJwk } from "@bb/sdk/node";
import { ZodError } from "zod";
import { CliUsageError } from "./cli-usage-error.js";
import { createPairingSdk } from "./client.js";
import { getErrorMessage } from "./commands/helpers.js";
import { pinServerKey, readPinnedServerKey } from "./pinned-servers.js";
import {
  forgetServerCredential,
  readServerCredential,
  saveServerCredential,
  serverCredentialsPath,
  serverOrigin,
} from "./server-credentials.js";
import { trustedServerKey, UntrustedServerError } from "./server-connection.js";

export interface SignInSummary {
  server: string;
  serverKey: string | null;
  credential: AccessCredential;
  storedIn: string;
}

interface SignInArgs {
  serverUrl: string;
  code: string;
  label: string | undefined;
}

function assertSignInFilesAreReadable(serverUrl: string): void {
  readPinnedServerKey(serverUrl);
  readServerCredential(serverUrl);
}

async function redeemCode(
  args: SignInArgs & { serverKey: string | null },
): Promise<SignInSummary> {
  const { code, label, serverKey, serverUrl } = args;
  assertSignInFilesAreReadable(serverUrl);
  const privateJwk = generateDpopPrivateJwk();
  const result = await createPairingSdk(
    serverUrl,
    serverKey,
  ).experimental_access.pairDevice({
    code,
    label: label ?? `bb CLI on ${hostname()}`,
    signer: createNodeDpopSigner(privateJwk),
  });
  if (serverKey !== null) await pinServerKey(serverUrl, serverKey);
  await saveServerCredential(serverUrl, {
    privateJwk,
    accessToken: result.accessToken,
    accessTokenExpiresAt: result.accessTokenExpiresAt,
    credentialId: result.credential.id,
    label: result.credential.label,
  });
  if (serverKey !== null) {
    const { hostname: host, port } = serverAddress(serverUrl);
    await forgetServerCredential(`http://${host}:${String(port)}`);
  }
  return {
    server: serverOrigin(serverUrl),
    serverKey,
    credential: result.credential,
    storedIn: serverCredentialsPath(),
  };
}

export async function signInOverCurrentConnection(
  args: SignInArgs,
): Promise<SignInSummary> {
  return redeemCode({
    ...args,
    serverKey: await trustedServerKey(args.serverUrl),
  });
}

async function readPresentedKey(
  serverUrl: string,
): Promise<ServerKeyConnection> {
  const connection = await connectReadingServerKey(serverAddress(serverUrl));
  connection.socket.on("error", () => {});
  connection.socket.destroy();
  return connection;
}

async function requestProof(
  serverUrl: string,
  serverKey: string,
  clientNonce: string,
): Promise<PairingProof | null> {
  try {
    return await createPairingSdk(
      serverUrl,
      serverKey,
    ).experimental_access.provePairing({ clientNonce });
  } catch (error) {
    const answeredWithoutProof =
      error instanceof ZodError ||
      error instanceof SyntaxError ||
      (error instanceof BbHttpError && error.status !== 429);
    if (answeredWithoutProof) return null;
    throw error;
  }
}

async function verifyServerWithCode(args: {
  code: string;
  pinnedKey: string | null;
  serverKey: string;
  serverUrl: string;
}): Promise<void> {
  const { code, pinnedKey, serverKey, serverUrl } = args;
  const clientNonce = randomPairingProofValue();
  const proof = await requestProof(serverUrl, serverKey, clientNonce);
  if (
    proof !== null &&
    (await serverKnowsPairingCode({
      code,
      clientNonce,
      connectedServerKey: serverKey,
      proof,
    }))
  ) {
    return;
  }
  if (pinnedKey !== null && pinnedKey !== serverKey) {
    throw new UntrustedServerError(
      `This CLI trusts server key ${pinnedKey} at ${serverUrl}, but a server with key ${serverKey} answers there now and could not prove that it made this code. The code was not sent. If you moved bb behind a proxy or changed what runs at this address, forget the old key with \`BB_SERVER_URL=${serverUrl} bb access logout\` and sign in again.`,
    );
  }
  throw new UntrustedServerError(
    `The server at ${serverUrl} could not prove that it made this code, so the code was not sent. Either the code is wrong, expired or already used, or another computer is answering at this address. Make a new code with \`bb access pair\` on the server computer and try again.`,
  );
}

async function signInWithCode(
  args: SignInArgs & { allowHttp: boolean },
): Promise<SignInSummary> {
  const url = new URL(args.serverUrl);
  const plainHttp = url.protocol === "http:";
  if (plainHttp && isLoopbackHostname(url.hostname)) {
    return signInOverCurrentConnection(args);
  }
  const serverUrl = encryptedOrigin(args.serverUrl);
  const pinnedKey = readPinnedServerKey(serverUrl);
  let presented: ServerKeyConnection;
  try {
    presented = await readPresentedKey(serverUrl);
  } catch (error) {
    if (pinnedKey === null && (!plainHttp || args.allowHttp)) {
      return redeemCode({ ...args, serverKey: null });
    }
    const hint =
      pinnedKey === null
        ? " If that bb is too old for encryption and you accept that anyone on the network can read the traffic, add --allow-http."
        : "";
    throw new UntrustedServerError(
      `Could not open an encrypted connection to ${serverUrl}: ${getErrorMessage(error)}. The code was not sent.${hint}`,
    );
  }
  if (presented.certificateTrusted && pinnedKey === null) {
    return redeemCode({ ...args, serverUrl, serverKey: null });
  }
  const { serverKey } = presented;
  await verifyServerWithCode({
    code: args.code,
    pinnedKey,
    serverKey,
    serverUrl,
  });
  return redeemCode({ ...args, serverUrl, serverKey });
}

export async function signIn(args: {
  allowHttp: boolean;
  code: string | undefined;
  label: string | undefined;
  link: string | undefined;
  serverUrl: string;
}): Promise<SignInSummary> {
  const { allowHttp, code, label, link, serverUrl } = args;
  if ((code === undefined) === (link === undefined)) {
    throw new CliUsageError({
      code: "invalid_value",
      hint: null,
      message:
        "Give either a sign-in link or --code <code>. `bb access pair` on the server computer prints both.",
    });
  }
  if (code !== undefined) {
    return signInWithCode({ allowHttp, code, label, serverUrl });
  }
  const parsed = parsePairingLink(link ?? "");
  if (!parsed.ok) {
    throw new CliUsageError({
      code: "invalid_value",
      hint: null,
      message:
        parsed.problem === "invalid-server-key"
          ? "The server key in this link is incomplete, so nothing was sent. Copy the whole link again, in quotes."
          : "That is not a bb sign-in link. It looks like http://192.168.1.5:38886/pair#code=…&key=…, and needs quotes in a shell.",
    });
  }
  const { origin, serverKey } = parsed.link;
  return serverKey === null
    ? signInWithCode({
        allowHttp,
        code: parsed.link.code,
        label,
        serverUrl: origin,
      })
    : redeemCode({
        code: parsed.link.code,
        label,
        serverKey,
        serverUrl: encryptedOrigin(origin),
      });
}

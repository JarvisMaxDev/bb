import { Agent as HttpsAgent, type AgentOptions } from "node:https";
import { isIP } from "node:net";
import { connect, type TLSSocket } from "node:tls";
import {
  isBbServerCertificate,
  serverKeyPin,
} from "./self-signed-certificate.js";
import type { ServerAddress } from "./server-key-pin.js";

const HANDSHAKE_TIMEOUT_MS = 10_000;

export class ServerKeyMismatchError extends Error {
  readonly address: ServerAddress;
  readonly expectedKey: string;
  readonly presentedKey: string;

  constructor(args: {
    address: ServerAddress;
    expectedKey: string;
    presentedKey: string;
  }) {
    super(
      `The server at ${args.address.hostname}:${String(args.address.port)} is not the bb this device paired with: it has key ${args.presentedKey}, and this device trusts ${args.expectedKey}. Nothing was sent to it.`,
    );
    this.name = "ServerKeyMismatchError";
    this.address = args.address;
    this.expectedKey = args.expectedKey;
    this.presentedKey = args.presentedKey;
  }
}

export class ServerHandshakeTimeoutError extends Error {
  constructor(host: string) {
    super(`${host} did not answer in time`);
    this.name = "ServerHandshakeTimeoutError";
  }
}

export interface ServerKeyConnection {
  serverKey: string;
  certificateTrusted: boolean;
  identifiesAsBb: boolean;
  socket: TLSSocket;
}

export function connectReadingServerKey(
  address: ServerAddress,
  timeoutMs = HANDSHAKE_TIMEOUT_MS,
): Promise<ServerKeyConnection> {
  const host = address.hostname.replace(/^\[(.*)\]$/u, "$1");
  return new Promise((resolve, reject) => {
    const socket = connect({
      ALPNProtocols: ["http/1.1"],
      host,
      port: address.port,
      rejectUnauthorized: false,
      ...(isIP(host) === 0 ? { servername: host } : {}),
    });
    const fail = (error: Error) => {
      clearTimeout(timer);
      socket.destroy();
      reject(error);
    };
    const closed = () =>
      fail(new Error(`${host} closed the connection before it was encrypted`));
    const timer = setTimeout(
      () => fail(new ServerHandshakeTimeoutError(host)),
      timeoutMs,
    );
    socket.once("error", fail);
    socket.once("close", closed);
    socket.once("secureConnect", () => {
      const certificate = socket.getPeerX509Certificate();
      if (certificate === undefined) {
        fail(new Error(`${host} did not show a certificate`));
        return;
      }
      clearTimeout(timer);
      socket.off("error", fail);
      socket.off("close", closed);
      resolve({
        serverKey: serverKeyPin(certificate.publicKey),
        certificateTrusted: socket.authorized,
        identifiesAsBb: isBbServerCertificate(certificate),
        socket,
      });
    });
  });
}

export async function connectToServerKey(
  address: ServerAddress,
  expectedKey: string,
): Promise<TLSSocket> {
  const { serverKey, socket } = await connectReadingServerKey(address);
  if (serverKey === expectedKey) return socket;
  socket.on("error", () => {});
  socket.destroy();
  throw new ServerKeyMismatchError({
    address,
    expectedKey,
    presentedKey: serverKey,
  });
}

type ConnectCallback = (error: Error | null, socket: TLSSocket | null) => void;

export function connectWithServerKey(
  address: ServerAddress,
  expectedKey: string,
  callback: ConnectCallback,
): void {
  connectToServerKey(address, expectedKey).then(
    (socket) => callback(null, socket),
    (error: unknown) =>
      callback(error instanceof Error ? error : new Error(String(error)), null),
  );
}

type DispatcherConnectCallback = (
  ...args: [error: Error, socket: null] | [error: null, socket: TLSSocket]
) => void;

export function pinnedDispatcherConnect(
  expectedKey: string,
): (
  target: { hostname: string; port: string },
  callback: DispatcherConnectCallback,
) => void {
  return ({ hostname, port }, callback) =>
    connectWithServerKey(
      { hostname, port: Number(port) || 443 },
      expectedKey,
      (error, socket) => {
        if (socket === null) {
          callback(error ?? new Error("The connection failed"), null);
        } else {
          callback(null, socket);
        }
      },
    );
}

export function createPinnedHttpsAgent(
  expectedKey: string,
  options: AgentOptions = {},
): HttpsAgent {
  const agent = new HttpsAgent({ ...options, maxCachedSessions: 0 });
  Object.assign(agent, {
    createConnection(
      target: { host?: string; hostname?: string; port?: number | string },
      callback: ConnectCallback,
    ): void {
      connectWithServerKey(
        {
          hostname: target.hostname ?? target.host ?? "",
          port: Number(target.port ?? 443),
        },
        expectedKey,
        callback,
      );
    },
  });
  return agent;
}

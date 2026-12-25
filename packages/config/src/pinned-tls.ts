import { Agent as HttpsAgent, type AgentOptions } from "node:https";
import { isIP } from "node:net";
import { connect, type TLSSocket } from "node:tls";
import { serverKeyPin } from "./self-signed-certificate.js";

const HANDSHAKE_TIMEOUT_MS = 10_000;

export interface TlsAddress {
  hostname: string;
  port: number;
}

export function tlsAddress(url: string | URL): TlsAddress {
  const { hostname, port, protocol } = new URL(url);
  return {
    hostname,
    port:
      port !== ""
        ? Number(port)
        : protocol === "http:" || protocol === "ws:"
          ? 80
          : 443,
  };
}

export class ServerKeyMismatchError extends Error {
  readonly address: TlsAddress;
  readonly expectedKey: string;
  readonly presentedKey: string;

  constructor(args: {
    address: TlsAddress;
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

export interface ServerKeyConnection {
  serverKey: string;
  certificateTrusted: boolean;
  socket: TLSSocket;
}

export function connectReadingServerKey(
  address: TlsAddress,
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
      () => fail(new Error(`${host} did not answer in time`)),
      HANDSHAKE_TIMEOUT_MS,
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
        socket,
      });
    });
  });
}

export async function connectToServerKey(
  address: TlsAddress,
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
  address: TlsAddress,
  expectedKey: string,
  callback: ConnectCallback,
): void {
  connectToServerKey(address, expectedKey).then(
    (socket) => callback(null, socket),
    (error: unknown) =>
      callback(error instanceof Error ? error : new Error(String(error)), null),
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

import type { Server } from "node:http";
import type { Socket } from "node:net";
import { createServer as createTlsServer } from "node:tls";
import { ENCRYPTION_REQUIRED_HEADER } from "@bb/config/server-key-pin";
import { isLoopbackPeer } from "../../request-access.js";
import type { ServerIdentity } from "./server-key.js";

const TLS_HANDSHAKE_RECORD = 0x16;
const FIRST_BYTE_TIMEOUT_MS = 15_000;
const HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_PENDING_CONNECTIONS = 128;
const REFUSAL_LINGER_MS = 1_000;

const PLAIN_HTTP_REFUSAL_BODY =
  "This bb accepts only encrypted connections on this network. Use a current bb CLI with the sign-in link from Settings > Devices, or open the https:// address in a browser. In the bb phone app, sign in again with a new code from Settings > Devices; if the app doesn't support encryption, update it. A machine that was added over HTTP has to be reconnected: open Settings > Machines on the server computer, choose the machine and then Reconnect. Windows machines still need unencrypted HTTP, which you can turn back on in Settings > Machines.\n";
const PLAIN_HTTP_REFUSAL = [
  "HTTP/1.1 403 Forbidden",
  "Content-Type: text/plain; charset=utf-8",
  `Content-Length: ${String(Buffer.byteLength(PLAIN_HTTP_REFUSAL_BODY))}`,
  `${ENCRYPTION_REQUIRED_HEADER}: 1`,
  "Connection: close",
  "",
  PLAIN_HTTP_REFUSAL_BODY,
].join("\r\n");

export interface AcceptTlsOptions {
  server: Server;
  identity: Pick<ServerIdentity, "certificate" | "privateKey">;
  isPlainHttpAllowed: () => boolean;
  firstByteTimeoutMs?: number;
  handshakeTimeoutMs?: number;
  maxPendingConnections?: number;
}

export interface TlsListener {
  dropPlainConnections(): void;
  close(): void;
}

function peerKey(socket: Socket): string {
  return [socket.localAddress, socket.remoteAddress, socket.remotePort].join(
    " ",
  );
}

export function acceptTlsOnHttpServer(options: AcceptTlsOptions): TlsListener {
  const { server } = options;
  const firstByteTimeoutMs =
    options.firstByteTimeoutMs ?? FIRST_BYTE_TIMEOUT_MS;
  const maxPending = options.maxPendingConnections ?? MAX_PENDING_CONNECTIONS;
  const pending = new Map<string, Socket>();
  const plain = new Set<Socket>();
  const encrypted = new Set<Socket>();
  const httpListeners = server.listeners("connection");
  const serveHttp = (socket: Socket): void => {
    for (const listener of httpListeners) listener.call(server, socket);
  };

  const tlsServer = createTlsServer({
    ALPNProtocols: ["http/1.1"],
    cert: options.identity.certificate,
    handshakeTimeout: options.handshakeTimeoutMs ?? HANDSHAKE_TIMEOUT_MS,
    key: options.identity.privateKey,
  });
  tlsServer.on("secureConnection", (socket) => {
    pending.delete(peerKey(socket));
    serveHttp(socket);
  });
  tlsServer.on("tlsClientError", (_error, socket) => socket.destroy());

  const track = (sockets: Set<Socket>, socket: Socket): void => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  };

  const refuse = (socket: Socket): void => {
    socket.on("error", () => socket.destroy());
    socket.resume();
    socket.end(PLAIN_HTTP_REFUSAL);
    setTimeout(() => socket.destroy(), REFUSAL_LINGER_MS).unref();
  };

  const identify = (socket: Socket): void => {
    const peer = peerKey(socket);
    if (pending.size >= maxPending) {
      const [oldest] = pending;
      if (oldest !== undefined) {
        pending.delete(oldest[0]);
        oldest[1].destroy();
      }
    }
    pending.set(peer, socket);
    const forget = (): void => {
      if (pending.get(peer) === socket) pending.delete(peer);
    };
    socket.once("close", forget);
    const drop = (): void => {
      socket.destroy();
    };
    const timer = setTimeout(drop, firstByteTimeoutMs);
    timer.unref();
    const settle = (): void => {
      clearTimeout(timer);
      socket.off("error", drop);
      socket.off("end", drop);
      socket.off("close", settle);
      socket.off("data", onFirstBytes);
    };
    const onFirstBytes = (bytes: Buffer): void => {
      settle();
      socket.pause();
      socket.unshift(bytes);
      if (bytes[0] === TLS_HANDSHAKE_RECORD) {
        track(encrypted, socket);
        tlsServer.emit("connection", socket);
        return;
      }
      forget();
      if (!isLoopbackPeer(socket.remoteAddress)) {
        if (!options.isPlainHttpAllowed()) {
          refuse(socket);
          return;
        }
        track(plain, socket);
      }
      serveHttp(socket);
      socket.resume();
    };
    socket.once("error", drop);
    socket.once("end", drop);
    socket.once("close", settle);
    socket.once("data", onFirstBytes);
  };

  server.removeAllListeners("connection");
  server.on("connection", identify);

  const destroyAll = (sockets: Iterable<Socket>): void => {
    for (const socket of sockets) socket.destroy();
  };
  return {
    dropPlainConnections: () => destroyAll(plain),
    close: () => {
      server.off("connection", identify);
      server.on("connection", (socket) => socket.destroy());
      destroyAll(pending.values());
      destroyAll(encrypted);
    },
  };
}

import type http from "node:http";
import { constants } from "node:zlib";
import { WebSocket as NodeWebSocket, type PerMessageDeflateOptions } from "ws";

const SERVER_WEB_SOCKET_COMPRESSION: PerMessageDeflateOptions = {
  threshold: 1024,
  zlibDeflateOptions: { level: constants.Z_BEST_SPEED },
};

interface NodeWebSocketConstructor {
  new (address: string | URL, protocols?: string | string[]): object;
}

interface NodeWebSocketConstructorOptions {
  agent: (url: string) => http.Agent;
  headers: (() => Record<string, string>) | undefined;
  onFrameWritten: () => void;
}

export function createNodeWebSocketConstructor(
  options: NodeWebSocketConstructorOptions,
): NodeWebSocketConstructor {
  const { agent, headers, onFrameWritten } = options;
  return class EnvProxyWebSocket extends NodeWebSocket {
    constructor(address: string | URL, protocols?: string | string[]) {
      super(address, protocols, {
        agent: agent(String(address)),
        headers: headers?.(),
        perMessageDeflate: SERVER_WEB_SOCKET_COMPRESSION,
      });
    }

    override send(data: string | Uint8Array): void {
      super.send(data, { compress: typeof data === "string" }, onFrameWritten);
    }
  };
}

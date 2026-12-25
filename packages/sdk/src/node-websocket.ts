import type { Agent } from "node:http";
import { WebSocket as NodeWsWebSocket, type RawData } from "ws";
import {
  createRealtimeSocketAdapter,
  wrapStandardWebsocket,
} from "./realtime-client.js";
import type { BbRealtimeSocket, BbRealtimeSocketFactory } from "./transport.js";

function decodeWsMessageData(data: RawData): string {
  if (typeof data === "string") {
    return data;
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data).toString("utf8");
  }
  if (Buffer.isBuffer(data)) {
    return data.toString("utf8");
  }
  return Buffer.from(new Uint8Array(data)).toString("utf8");
}

export function wrapNodeWsWebsocket(
  url: string,
  headers: Readonly<Record<string, string>> = {},
  agent?: Agent,
): BbRealtimeSocket {
  const socket = new NodeWsWebSocket(url, { agent, headers });
  const adapter = createRealtimeSocketAdapter(socket);
  socket.on("open", () => adapter.onopen?.());
  socket.on("message", (data) =>
    adapter.onmessage?.({ data: decodeWsMessageData(data) }),
  );
  socket.on("close", () => adapter.onclose?.());
  socket.on("error", (error) => adapter.onerror?.(error));
  return adapter;
}

type WebsocketHeaders = Readonly<Record<string, string>>;

export interface CreateNodeWebsocketFactoryArgs {
  agent?: (url: string) => Promise<Agent | undefined>;
  headers?: (url: string) => WebsocketHeaders | Promise<WebsocketHeaders>;
}

const WEBSOCKET_CONNECTING = 0;
const WEBSOCKET_CLOSED = 3;

function deferredNodeWsWebsocket(
  url: string,
  options: Promise<readonly [WebsocketHeaders, Agent | undefined]>,
): BbRealtimeSocket {
  let socket: BbRealtimeSocket | null = null;
  let closed = false;
  const adapter: BbRealtimeSocket = {
    close: () => {
      closed = true;
      socket?.close();
    },
    onclose: null,
    onerror: null,
    onmessage: null,
    onopen: null,
    get readyState() {
      return (
        socket?.readyState ?? (closed ? WEBSOCKET_CLOSED : WEBSOCKET_CONNECTING)
      );
    },
    send: (data) => {
      if (socket === null) throw new Error("websocket is not open yet");
      socket.send(data);
    },
  };
  void options.then(
    ([headers, agent]) => {
      if (closed) return;
      const inner = wrapNodeWsWebsocket(url, headers, agent);
      socket = inner;
      inner.onopen = () => adapter.onopen?.();
      inner.onmessage = (event) => adapter.onmessage?.(event);
      inner.onclose = () => adapter.onclose?.();
      inner.onerror = (error) => adapter.onerror?.(error);
    },
    (error: unknown) => {
      closed = true;
      adapter.onerror?.(
        error instanceof Error ? error : new Error(String(error)),
      );
      adapter.onclose?.();
    },
  );
  return adapter;
}

export function createNodeWebsocketFactory(
  args: CreateNodeWebsocketFactoryArgs = {},
): BbRealtimeSocketFactory {
  return (url) => {
    const headers = args.headers?.(url) ?? {};
    if (headers instanceof Promise || args.agent !== undefined) {
      return deferredNodeWsWebsocket(
        url,
        Promise.all([headers, args.agent?.(url)]),
      );
    }
    if (Object.keys(headers).length > 0) {
      return wrapNodeWsWebsocket(url, headers);
    }
    if (typeof WebSocket !== "undefined") {
      return wrapStandardWebsocket(new WebSocket(url));
    }
    return wrapNodeWsWebsocket(url);
  };
}

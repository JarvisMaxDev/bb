import type { ServerAddress } from "@bb/config/server-key-pin";

export interface ServerIdentity {
  serverKey: string | null;
  certificateTrusted: boolean;
}

export interface PinnedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  serverKey: string;
  timeoutMs: number;
}

export interface PinnedResponse {
  status: number;
  contentType: string;
  body: string;
}

export interface PairingCodeMac {
  code: string;
  salt: string;
  message: string;
  mac: string;
  cost: number;
  blockSize: number;
}

export interface PairedServerKey extends ServerAddress {
  serverKey: string;
}

export interface PinnedTls {
  setServerKeys(servers: readonly PairedServerKey[]): void;
  takeRefusal(address: ServerAddress): boolean;
  onRefused(listener: (address: ServerAddress) => void): () => void;
  readServerIdentity(address: ServerAddress): Promise<ServerIdentity>;
  sendPinnedRequest(request: PinnedRequest): Promise<PinnedResponse | null>;
  matchesPairingCodeMac(check: PairingCodeMac): Promise<boolean>;
}

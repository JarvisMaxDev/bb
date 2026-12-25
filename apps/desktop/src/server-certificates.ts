import { X509Certificate } from "node:crypto";
import {
  isBbServerCertificate,
  serverKeyPin,
} from "@bb/config/self-signed-certificate";
import type { PinnedServer } from "./server-target.js";

const ACCEPT = 0;
const REFUSE = -2;
const USE_CHROMIUM_RESULT = -3;
const CHROMIUM_ACCEPTED = "net::OK";

interface CertificateVerificationRequest {
  certificate: { data: string };
  hostname: string;
  verificationResult: string;
}

export interface RefusedServer {
  hostname: string;
}

export interface ServerCertificateGuard {
  pinsChanged(): void;
  verify(
    request: CertificateVerificationRequest,
    callback: (verificationResult: number) => void,
  ): void;
}

export function sameHostname(left: string, right: string): boolean {
  const [a, b] = [left, right].map((hostname) =>
    hostname.replace(/^\[(.*)\]$/u, "$1").toLowerCase(),
  );
  return a === b;
}

export function createServerCertificateGuard(args: {
  getPinnedServers(): readonly PinnedServer[];
  onRefused(server: RefusedServer): void;
}): ServerCertificateGuard {
  let held: {
    accept: () => void;
    hostname: string;
    serverKey: string;
  }[] = [];

  const pinnedKeys = (hostname: string) =>
    args
      .getPinnedServers()
      .filter(({ serverUrl }) =>
        sameHostname(new URL(serverUrl).hostname, hostname),
      )
      .map(({ serverKey }) => serverKey);

  return {
    pinsChanged() {
      const waiting = held;
      held = [];
      for (const check of waiting) {
        if (pinnedKeys(check.hostname).includes(check.serverKey)) {
          check.accept();
        } else {
          held.push(check);
        }
      }
    },
    verify({ certificate, hostname, verificationResult }, callback) {
      const keys = pinnedKeys(hostname);
      const presented = new X509Certificate(certificate.data);
      const identifiesAsBb = isBbServerCertificate(presented);
      if (
        keys.length === 0 &&
        (verificationResult === CHROMIUM_ACCEPTED || !identifiesAsBb)
      ) {
        callback(USE_CHROMIUM_RESULT);
        return;
      }
      const serverKey = serverKeyPin(presented.publicKey);
      if (keys.includes(serverKey)) {
        callback(ACCEPT);
        return;
      }
      if (identifiesAsBb) {
        held.push({ accept: () => callback(ACCEPT), hostname, serverKey });
      } else {
        callback(REFUSE);
      }
      args.onRefused({ hostname });
    },
  };
}

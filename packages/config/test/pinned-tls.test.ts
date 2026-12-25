import {
  generateKeyPairSync,
  X509Certificate,
  type KeyObject,
} from "node:crypto";
import { createServer, request, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  connectReadingServerKey,
  connectToServerKey,
  createPinnedHttpsAgent,
  ServerKeyMismatchError,
  tlsAddress,
} from "../src/pinned-tls.js";
import {
  createSelfSignedCertificate,
  serverKeyPin,
} from "../src/self-signed-certificate.js";

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        }),
    ),
  );
});

function newKey(): KeyObject {
  return generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
}

async function startServer(
  privateKey: KeyObject,
  port = 0,
): Promise<{ port: number; requests: string[]; server: Server }> {
  const requests: string[] = [];
  const server = createServer(
    {
      cert: createSelfSignedCertificate({
        commonName: "bb server",
        privateKey,
      }),
      key: privateKey.export({ format: "pem", type: "pkcs8" }),
    },
    (incoming, response) => {
      requests.push(incoming.headers.authorization ?? "");
      response.end("hello");
    },
  );
  servers.push(server);
  await new Promise<void>((resolve) =>
    server.listen(port, "127.0.0.1", resolve),
  );
  return { port: (server.address() as AddressInfo).port, requests, server };
}

function get(port: number, serverKey: string): Promise<string> {
  const agent = createPinnedHttpsAgent(serverKey);
  return new Promise((resolve, reject) => {
    request(
      {
        agent,
        headers: { authorization: "Bearer secret" },
        host: "127.0.0.1",
        port,
      },
      (response) => {
        let body = "";
        response.on("data", (chunk: Buffer) => (body += chunk.toString()));
        response.on("end", () => resolve(body));
      },
    )
      .on("error", reject)
      .end();
  });
}

describe("self-signed certificates", () => {
  it("are valid and keep the same pin when issued again", () => {
    const privateKey = newKey();
    const [first, second] = [0, 1].map(
      () =>
        new X509Certificate(
          createSelfSignedCertificate({ commonName: "bb server", privateKey }),
        ),
    );
    expect(first!.verify(first!.publicKey)).toBe(true);
    expect(first!.subject).toBe("CN=bb server");
    expect(first!.serialNumber).not.toBe(second!.serialNumber);
    expect(serverKeyPin(first!.publicKey)).toBe(serverKeyPin(privateKey));
    expect(serverKeyPin(second!.publicKey)).toBe(serverKeyPin(privateKey));
    expect(new Date(first!.validFrom).getTime()).toBeLessThan(Date.now());
    expect(new Date(first!.validTo).getUTCFullYear()).toBe(9999);
  });
});

describe("pinned TLS connections", () => {
  it("reaches the server that holds the pinned key", async () => {
    const privateKey = newKey();
    const { port, requests } = await startServer(privateKey);
    expect(await get(port, serverKeyPin(privateKey))).toBe("hello");
    expect(requests).toEqual(["Bearer secret"]);
  });

  it("sends nothing to a server with another key", async () => {
    const { port, requests } = await startServer(newKey());
    const expectedKey = serverKeyPin(newKey());
    await expect(get(port, expectedKey)).rejects.toBeInstanceOf(
      ServerKeyMismatchError,
    );
    await expect(
      connectToServerKey({ hostname: "127.0.0.1", port }, expectedKey),
    ).rejects.toMatchObject({ expectedKey });
    expect(requests).toEqual([]);
  });

  it("notices when another server takes over the address", async () => {
    const privateKey = newKey();
    const first = await startServer(privateKey);
    const serverKey = serverKeyPin(privateKey);
    await get(first.port, serverKey);
    await new Promise<void>((resolve) => {
      first.server.close(() => resolve());
      first.server.closeAllConnections();
    });
    const impostor = await startServer(newKey(), first.port);
    await expect(get(first.port, serverKey)).rejects.toBeInstanceOf(
      ServerKeyMismatchError,
    );
    expect(impostor.requests).toEqual([]);
  });

  it("reports the key and that no certificate authority vouches for it", async () => {
    const privateKey = newKey();
    const { port } = await startServer(privateKey);
    const connection = await connectReadingServerKey({
      hostname: "127.0.0.1",
      port,
    });
    connection.socket.destroy();
    expect(connection.serverKey).toBe(serverKeyPin(privateKey));
    expect(connection.certificateTrusted).toBe(false);
  });

  it.each([
    ["http://192.168.1.5:38886/x", "192.168.1.5", 38886],
    ["http://box.example", "box.example", 80],
    ["wss://box.example/ws", "box.example", 443],
    ["https://[::1]:9/", "[::1]", 9],
  ])("reads the address of %s", (url, hostname, port) => {
    expect(tlsAddress(url)).toEqual({ hostname, port });
  });
});

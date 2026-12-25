import {
  createHash,
  createPublicKey,
  randomBytes,
  sign,
  type KeyObject,
  type X509Certificate,
} from "node:crypto";

export const SERVER_CERTIFICATE_COMMON_NAME = "bb server";

const DER_INTEGER = 0x02;
const DER_BIT_STRING = 0x03;
const DER_OBJECT_IDENTIFIER = 0x06;
const DER_UTF8_STRING = 0x0c;
const DER_UTC_TIME = 0x17;
const DER_GENERALIZED_TIME = 0x18;
const DER_SEQUENCE = 0x30;
const DER_SET = 0x31;
const DER_CONTEXT_0 = 0xa0;

const ECDSA_WITH_SHA256_OID = "2a8648ce3d040302";
const COMMON_NAME_OID = "550403";
const X509_VERSION_3 = 2;
const SERIAL_BYTES = 16;
const NOT_BEFORE = "250101000000Z";
const NOT_AFTER = "99991231235959Z";

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const length =
    body.length < 0x80
      ? [body.length]
      : body.length < 0x100
        ? [0x81, body.length]
        : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

function objectIdentifier(hex: string): Buffer {
  return der(DER_OBJECT_IDENTIFIER, Buffer.from(hex, "hex"));
}

function serialNumber(): Buffer {
  const serial = randomBytes(SERIAL_BYTES);
  serial[0] = (serial[0]! & 0x7f) | 0x01;
  return der(DER_INTEGER, serial);
}

export function serverKeyPin(key: KeyObject): string {
  const publicKey = key.type === "public" ? key : createPublicKey(key);
  return createHash("sha256")
    .update(publicKey.export({ format: "der", type: "spki" }))
    .digest("base64");
}

export function isBbServerCertificate(certificate: X509Certificate): boolean {
  return (
    certificate.subject === `CN=${SERVER_CERTIFICATE_COMMON_NAME}` &&
    certificate.issuer === certificate.subject
  );
}

export function createSelfSignedCertificate(args: {
  commonName: string;
  privateKey: KeyObject;
}): string {
  const algorithm = der(DER_SEQUENCE, objectIdentifier(ECDSA_WITH_SHA256_OID));
  const name = der(
    DER_SEQUENCE,
    der(
      DER_SET,
      der(
        DER_SEQUENCE,
        objectIdentifier(COMMON_NAME_OID),
        der(DER_UTF8_STRING, Buffer.from(args.commonName, "utf8")),
      ),
    ),
  );
  const body = der(
    DER_SEQUENCE,
    der(DER_CONTEXT_0, der(DER_INTEGER, Buffer.from([X509_VERSION_3]))),
    serialNumber(),
    algorithm,
    name,
    der(
      DER_SEQUENCE,
      der(DER_UTC_TIME, Buffer.from(NOT_BEFORE, "ascii")),
      der(DER_GENERALIZED_TIME, Buffer.from(NOT_AFTER, "ascii")),
    ),
    name,
    createPublicKey(args.privateKey).export({ format: "der", type: "spki" }),
  );
  const certificate = der(
    DER_SEQUENCE,
    body,
    algorithm,
    der(
      DER_BIT_STRING,
      Buffer.from([0]),
      sign("sha256", body, args.privateKey),
    ),
  );
  const lines = certificate.toString("base64").match(/.{1,64}/gu) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

import Foundation
import Security

struct Vectors: Decodable {
  struct Certificate: Decodable {
    let pem: String
    let serverKey: String
  }
  struct Code: Decodable {
    let code: String
    let salt: String
    let message: String
    let mac: String
  }
  let certificate: Certificate
  let codes: [Code]
}

func check(_ passed: Bool, _ name: String) {
  if !passed {
    print("FAILED: \(name)")
    exit(1)
  }
}

let input = FileHandle.standardInput.readDataToEndOfFile()
let vectors = try JSONDecoder().decode(Vectors.self, from: input)

let base64 = vectors.certificate.pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }
let der = Data(base64Encoded: base64.joined())! as CFData
var trust: SecTrust?
SecTrustCreateWithCertificates(
  SecCertificateCreateWithData(nil, der)!, SecPolicyCreateBasicX509(), &trust)
check(
  PresentedCertificate(trust: trust!).serverKey == vectors.certificate.serverKey, "server key")

for vector in vectors.codes {
  func matches(_ code: String, cost: Int = 1 << 15) -> Bool {
    PairingCodeMac.matches(
      code: code, salt: Data(base64Encoded: vector.salt)!, message: vector.message,
      mac: Data(base64Encoded: vector.mac)!, cost: cost, blockSize: 8)
  }
  check(matches(vector.code), "code")
  check(!matches(vector.code + "0"), "another code")
  check(!matches(vector.code, cost: 0), "invalid cost")
}
print("ok")

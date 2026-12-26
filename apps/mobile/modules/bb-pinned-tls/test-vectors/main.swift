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

let table = ServerKeyTable()
let serverKey = vectors.certificate.serverKey
table.replace(with: [ServerKeyTable.address("bb.local", 38886): serverKey])
check(table.accepts(trust!, host: "BB.local", port: 38886), "the paired key")
check(!table.takeRefusal(host: "bb.local", port: 38886), "no refusal")
check(!table.accepts(trust!, host: "bb.local", port: 38887), "another port")
table.replace(with: [ServerKeyTable.address("bb.local", 38886): "another key"])
check(!table.accepts(trust!, host: "bb.local", port: 38886), "another key")
check(table.takeRefusal(host: "bb.local", port: 38886), "a refusal")
check(!table.takeRefusal(host: "bb.local", port: 38886), "a refusal is told once")
print("ok")

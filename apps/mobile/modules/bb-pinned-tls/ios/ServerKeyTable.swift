import CryptoKit
import Foundation
import Security

struct PresentedCertificate {
  let serverKey: String?
  let identifiesAsBb: Bool

  init(trust: SecTrust) {
    let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
    serverKey = leaf.flatMap(Self.pin)
    identifiesAsBb = leaf.map(Self.isBbServer) ?? false
  }

  // The bytes before the point in the SubjectPublicKeyInfo of every P-256 key.
  private static let p256Header = Data([
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ])

  /// bb makes only P-256 keys, so any other key is never a known server.
  private static func pin(_ certificate: SecCertificate) -> String? {
    guard let key = SecCertificateCopyKey(certificate),
      let attributes = SecKeyCopyAttributes(key) as? [CFString: Any],
      attributes[kSecAttrKeyType] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
      attributes[kSecAttrKeySizeInBits] as? Int == 256,
      let point = SecKeyCopyExternalRepresentation(key, nil) as Data?, point.count == 65
    else { return nil }
    return Data(SHA256.hash(data: p256Header + point)).base64EncodedString()
  }

  private static func isBbServer(_ certificate: SecCertificate) -> Bool {
    var name: CFString?
    SecCertificateCopyCommonName(certificate, &name)
    let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate) as Data?
    let subject = SecCertificateCopyNormalizedSubjectSequence(certificate) as Data?
    return name as String? == "bb server" && issuer != nil && issuer == subject
  }
}

/// The servers this phone paired with, by address. An address that is not here gets the system's
/// check, which refuses bb's self-signed certificate: a lost entry never opens a connection.
@objc(BBServerKeyTable)
public final class ServerKeyTable: NSObject {
  @objc public static let shared = ServerKeyTable()

  typealias Refusal = (_ host: String, _ port: Int) -> Void

  private let lock = NSLock()
  private var keys: [String: String] = [:]
  private var refused: Set<String> = []
  private var refusal: Refusal?

  static func address(_ host: String, _ port: Int) -> String {
    "\(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()):\(port)"
  }

  func replace(with keys: [String: String]) {
    lock.withLock {
      self.keys = keys
      refused = []
    }
  }

  /// Tells once whether the last check at this address refused the server.
  func takeRefusal(host: String, port: Int) -> Bool {
    lock.withLock { refused.remove(Self.address(host, port)) != nil }
  }

  func onRefusal(_ refusal: Refusal?) {
    lock.withLock { self.refusal = refusal }
  }

  @objc public func hasKey(host: String, port: Int) -> Bool {
    lock.withLock { keys[Self.address(host, port)] != nil }
  }

  @objc public func accepts(_ trust: SecTrust, host: String, port: Int) -> Bool {
    let address = Self.address(host, port)
    let presented = PresentedCertificate(trust: trust).serverKey
    let (accepted, refusal) = lock.withLock {
      let accepted = presented != nil && presented == keys[address]
      if accepted { refused.remove(address) } else { refused.insert(address) }
      return (accepted, self.refusal)
    }
    if !accepted { refusal?(host, port) }
    return accepted
  }

  /// Returns false when the challenge is not about a paired server; the caller then answers it.
  @objc public func answer(
    _ challenge: URLAuthenticationChallenge,
    completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) -> Bool {
    let space = challenge.protectionSpace
    guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
      hasKey(host: space.host, port: space.port)
    else { return false }
    if let trust = space.serverTrust, accepts(trust, host: space.host, port: space.port) {
      completionHandler(.useCredential, URLCredential(trust: trust))
    } else {
      completionHandler(.cancelAuthenticationChallenge, nil)
    }
    return true
  }
}

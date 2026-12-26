import CommonCrypto
import CryptoKit
import Foundation

/// scrypt (RFC 7914) with one lane. iOS has none, and JavaScript needs seconds for one code.
enum Scrypt {
  static func deriveKey(password: [UInt8], salt: [UInt8], n: Int, r: Int, length: Int) -> [UInt8] {
    let blockWords = 32 * r
    let blockBytes = 128 * r
    var block = pbkdf2(password, salt, blockBytes)
    let table = UnsafeMutablePointer<UInt32>.allocate(capacity: blockWords * n)
    let x = UnsafeMutablePointer<UInt32>.allocate(capacity: blockWords)
    let y = UnsafeMutablePointer<UInt32>.allocate(capacity: blockWords)
    let t = UnsafeMutablePointer<UInt32>.allocate(capacity: 16)
    defer {
      table.deallocate()
      x.deallocate()
      y.deallocate()
      t.deallocate()
    }
    block.withUnsafeBytes { _ = memcpy(x, $0.baseAddress!, blockBytes) }
    func mix() {
      memcpy(t, x + blockWords - 16, 64)
      for i in 0..<(2 * r) {
        for word in 0..<16 { t[word] ^= x[i * 16 + word] }
        salsa8(t)
        memcpy(y + (i / 2 + (i & 1) * r) * 16, t, 64)
      }
      memcpy(x, y, blockBytes)
    }
    for i in 0..<n {
      memcpy(table + i * blockWords, x, blockBytes)
      mix()
    }
    for _ in 0..<n {
      let row = table + (Int(x[blockWords - 16]) & (n - 1)) * blockWords
      for word in 0..<blockWords { x[word] ^= row[word] }
      mix()
    }
    block.withUnsafeMutableBytes { _ = memcpy($0.baseAddress!, x, blockBytes) }
    return pbkdf2(password, block, length)
  }

  private static func pbkdf2(_ password: [UInt8], _ salt: [UInt8], _ length: Int) -> [UInt8] {
    var key = [UInt8](repeating: 0, count: length)
    let status = password.withUnsafeBytes { bytes in
      CCKeyDerivationPBKDF(
        CCPBKDFAlgorithm(kCCPBKDF2), bytes.bindMemory(to: CChar.self).baseAddress, password.count,
        salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 1, &key, length)
    }
    precondition(status == kCCSuccess)
    return key
  }

  @inline(__always)
  private static func rotate(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }

  private static func salsa8(_ b: UnsafeMutablePointer<UInt32>) {
    var (a0, a1, a2, a3, a4, a5, a6, a7) = (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7])
    var (a8, a9, a10, a11) = (b[8], b[9], b[10], b[11])
    var (a12, a13, a14, a15) = (b[12], b[13], b[14], b[15])
    @inline(__always)
    func quarter(_ a: inout UInt32, _ b: inout UInt32, _ c: inout UInt32, _ d: inout UInt32) {
      b ^= rotate(a &+ d, 7)
      c ^= rotate(b &+ a, 9)
      d ^= rotate(c &+ b, 13)
      a ^= rotate(d &+ c, 18)
    }
    for _ in 0..<4 {
      quarter(&a0, &a4, &a8, &a12)
      quarter(&a5, &a9, &a13, &a1)
      quarter(&a10, &a14, &a2, &a6)
      quarter(&a15, &a3, &a7, &a11)
      quarter(&a0, &a1, &a2, &a3)
      quarter(&a5, &a6, &a7, &a4)
      quarter(&a10, &a11, &a8, &a9)
      quarter(&a15, &a12, &a13, &a14)
    }
    b[0] &+= a0; b[1] &+= a1; b[2] &+= a2; b[3] &+= a3
    b[4] &+= a4; b[5] &+= a5; b[6] &+= a6; b[7] &+= a7
    b[8] &+= a8; b[9] &+= a9; b[10] &+= a10; b[11] &+= a11
    b[12] &+= a12; b[13] &+= a13; b[14] &+= a14; b[15] &+= a15
  }
}

enum PairingCodeMac {
  static func matches(
    code: String, salt: Data, message: String, mac: Data, cost: Int, blockSize: Int
  ) -> Bool {
    guard !code.isEmpty, !salt.isEmpty, (1...32).contains(blockSize),
      (2...(1 << 20)).contains(cost), cost & (cost - 1) == 0,
      cost * blockSize <= 1 << 19  // 64 MiB; bb uses 32 MiB
    else { return false }
    let key = Scrypt.deriveKey(
      password: Array(code.utf8), salt: Array(salt), n: cost, r: blockSize, length: 32)
    return HMAC<SHA256>.isValidAuthenticationCode(
      mac, authenticating: Data(message.utf8), using: SymmetricKey(data: key))
  }
}

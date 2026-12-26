import Foundation

enum PinnedConnectionError: LocalizedError {
  case invalidAddress
  case notEncrypted(String)
  case wrongServer
  case answerTooLong
  case unexpectedAnswer

  var errorDescription: String? {
    switch self {
    case .invalidAddress: return "The address is not valid"
    case .notEncrypted(let reason): return reason
    case .wrongServer: return "Another server answers at this address"
    case .answerTooLong: return "The server's answer is too long"
    case .unexpectedAnswer: return "The server's answer is not HTTP"
    }
  }
}

struct ServerIdentity {
  let certificate: PresentedCertificate
  let trustedBySystem: Bool
}

struct PinnedResponse {
  let status: Int
  let contentType: String
  let body: String
}

/// One connection outside the table of paired servers. Pairing uses it, so a key that is not proven
/// yet never applies to what the rest of the app sends.
final class PinnedConnection: NSObject, URLSessionDataDelegate {
  private static let maxBodyBytes = 1024 * 1024

  private let expectedKey: String?
  private var identity: ServerIdentity?
  private var body = Data()
  private var failure: PinnedConnectionError?
  private var completion: ((URLResponse?, Error?) -> Void)?

  private init(expectedKey: String?) {
    self.expectedKey = expectedKey
  }

  static func readIdentity(host: String, port: Int, timeout: TimeInterval) async throws
    -> ServerIdentity
  {
    guard let url = URL(string: "https://\(host):\(port)/") else {
      throw PinnedConnectionError.invalidAddress
    }
    let connection = PinnedConnection(expectedKey: nil)
    let (_, error) = await connection.run(URLRequest(url: url), timeout: timeout)
    if let identity = connection.identity { return identity }
    throw PinnedConnectionError.notEncrypted(
      error?.localizedDescription ?? "The server did not show a certificate")
  }

  static func send(_ request: URLRequest, serverKey: String, timeout: TimeInterval) async throws
    -> PinnedResponse
  {
    let connection = PinnedConnection(expectedKey: serverKey)
    let (response, error) = await connection.run(request, timeout: timeout)
    if let failure = connection.failure { throw failure }
    if let error { throw error }
    guard let response = response as? HTTPURLResponse else {
      throw PinnedConnectionError.unexpectedAnswer
    }
    return PinnedResponse(
      status: response.statusCode,
      contentType: response.value(forHTTPHeaderField: "content-type") ?? "",
      body: String(decoding: connection.body, as: UTF8.self))
  }

  private func run(_ request: URLRequest, timeout: TimeInterval) async -> (URLResponse?, Error?) {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = timeout
    configuration.timeoutIntervalForResource = timeout
    configuration.httpShouldSetCookies = false
    configuration.urlCache = nil
    let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    return await withCheckedContinuation { continuation in
      completion = { continuation.resume(returning: ($0, $1)) }
      session.dataTask(with: request).resume()
    }
  }

  func urlSession(
    _ session: URLSession,
    didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
      let trust = challenge.protectionSpace.serverTrust
    else {
      completionHandler(.performDefaultHandling, nil)
      return
    }
    let certificate = PresentedCertificate(trust: trust)
    guard let expectedKey else {
      identity = ServerIdentity(
        certificate: certificate, trustedBySystem: SecTrustEvaluateWithError(trust, nil))
      completionHandler(.cancelAuthenticationChallenge, nil)
      return
    }
    if certificate.serverKey == expectedKey {
      completionHandler(.useCredential, URLCredential(trust: trust))
    } else {
      failure = .wrongServer
      completionHandler(.cancelAuthenticationChallenge, nil)
    }
  }

  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    body.append(data)
    if body.count > Self.maxBodyBytes {
      failure = .answerTooLong
      dataTask.cancel()
    }
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    completion?(task.response, error)
    completion = nil
  }
}

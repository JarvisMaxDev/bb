import ExpoModulesCore

/// Expo's fetch leaves the session-level challenge to the system. Adding the missing method is
/// enough to check the server; if Expo adds its own, this must go into it instead.
extension URLSessionSessionDelegateProxy {
  @objc(URLSession:didReceiveChallenge:completionHandler:)
  func bbAnswerServerTrust(
    _ session: URLSession,
    didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    if !ServerKeyTable.shared.answer(challenge, completionHandler: completionHandler) {
      completionHandler(.performDefaultHandling, nil)
    }
  }
}

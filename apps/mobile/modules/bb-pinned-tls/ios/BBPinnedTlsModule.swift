import ExpoModulesCore

struct ServerKeyRecord: Record {
  @Field var host: String = ""
  @Field var port: Int = 0
  @Field var serverKey: String = ""
}

struct PinnedRequestRecord: Record {
  @Field var url: String = ""
  @Field var method: String = "GET"
  @Field var headers: [String: String] = [:]
  @Field var body: String?
  @Field var serverKey: String = ""
  @Field var timeoutMs: Double = 0
}

struct PairingCodeMacRecord: Record {
  @Field var code: String = ""
  @Field var salt: String = ""
  @Field var message: String = ""
  @Field var mac: String = ""
  @Field var cost: Int = 0
  @Field var blockSize: Int = 0
}

private let serverKeyRefused = "serverKeyRefused"

public final class BBPinnedTlsModule: Module {
  public func definition() -> ModuleDefinition {
    Name("BBPinnedTls")

    Events(serverKeyRefused)

    OnCreate {
      BBInstallPinnedTls()
      ServerKeyTable.shared.onRefusal { [weak self] host, port in
        self?.sendEvent(serverKeyRefused, ["host": host, "port": port])
      }
    }

    OnDestroy {
      ServerKeyTable.shared.onRefusal(nil)
    }

    Function("setServerKeys") { (servers: [ServerKeyRecord]) in
      var keys: [String: String] = [:]
      for server in servers {
        keys[ServerKeyTable.address(server.host, server.port)] = server.serverKey
      }
      ServerKeyTable.shared.replace(with: keys)
    }

    Function("takeRefusal") { (host: String, port: Int) -> Bool in
      ServerKeyTable.shared.takeRefusal(host: host, port: port)
    }

    AsyncFunction("readServerIdentity") { (host: String, port: Int, timeoutMs: Double) in
      let identity = try await PinnedConnection.readIdentity(
        host: host, port: port, timeout: timeoutMs / 1000)
      return [
        "serverKey": identity.certificate.serverKey as Any,
        "certificateTrusted": identity.trustedBySystem,
      ]
    }

    AsyncFunction("sendPinnedRequest") { (options: PinnedRequestRecord) -> [String: Any]? in
      guard let url = URL(string: options.url), url.scheme == "https" else {
        throw PinnedConnectionError.invalidAddress
      }
      var request = URLRequest(url: url)
      request.httpMethod = options.method
      for (name, value) in options.headers { request.setValue(value, forHTTPHeaderField: name) }
      request.httpBody = options.body.map { Data($0.utf8) }
      do {
        let response = try await PinnedConnection.send(
          request, serverKey: options.serverKey, timeout: options.timeoutMs / 1000)
        return [
          "status": response.status, "contentType": response.contentType, "body": response.body,
        ]
      } catch PinnedConnectionError.wrongServer {
        return nil
      }
    }

    AsyncFunction("matchesPairingCodeMac") { (check: PairingCodeMacRecord) -> Bool in
      guard let salt = Data(base64Encoded: check.salt), let mac = Data(base64Encoded: check.mac)
      else { return false }
      return PairingCodeMac.matches(
        code: check.code, salt: salt, message: check.message, mac: mac, cost: check.cost,
        blockSize: check.blockSize)
    }
  }
}

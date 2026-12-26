package app.getbb.pinnedtls

import android.util.Base64
import expo.modules.kotlin.functions.Coroutine
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.records.Field
import expo.modules.kotlin.records.Record
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private const val SERVER_KEY_REFUSED = "serverKeyRefused"

class ServerKeyRecord : Record {
  @Field val host: String = ""
  @Field val port: Int = 0
  @Field val serverKey: String = ""
}

class PinnedRequestRecord : Record {
  @Field val url: String = ""
  @Field val method: String = "GET"
  @Field val headers: Map<String, String> = emptyMap()
  @Field val body: String? = null
  @Field val serverKey: String = ""
  @Field val timeoutMs: Double = 0.0
}

class PairingCodeMacRecord : Record {
  @Field val code: String = ""
  @Field val salt: String = ""
  @Field val message: String = ""
  @Field val mac: String = ""
  @Field val cost: Int = 0
  @Field val blockSize: Int = 0
}

class BBPinnedTlsModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("BBPinnedTls")

    Events(SERVER_KEY_REFUSED)

    OnCreate {
      ServerKeyTable.shared.onRefusal { host, port ->
        sendEvent(SERVER_KEY_REFUSED, mapOf("host" to host, "port" to port))
      }
    }

    OnDestroy {
      ServerKeyTable.shared.onRefusal(null)
    }

    Function("setServerKeys") { servers: List<ServerKeyRecord> ->
      ServerKeyTable.shared.replace(
        servers.associate { ServerKeyTable.address(it.host, it.port) to it.serverKey }
      )
    }

    Function("takeRefusal") { host: String, port: Int ->
      ServerKeyTable.shared.takeRefusal(host, port)
    }

    AsyncFunction("readServerIdentity") Coroutine { host: String, port: Int, timeoutMs: Double ->
      withContext(Dispatchers.IO) {
        val identity = PinnedConnection.readIdentity(host, port, timeoutMs.toLong())
        mapOf(
          "serverKey" to identity.serverKey,
          "certificateTrusted" to identity.trustedBySystem
        )
      }
    }

    AsyncFunction("sendPinnedRequest") Coroutine { request: PinnedRequestRecord ->
      withContext(Dispatchers.IO) {
        PinnedConnection.request(
          request.url,
          request.method,
          request.headers,
          request.body,
          request.serverKey,
          request.timeoutMs.toLong()
        )?.let {
          mapOf("status" to it.status, "contentType" to it.contentType, "body" to it.body)
        }
      }
    }

    AsyncFunction("matchesPairingCodeMac") Coroutine { check: PairingCodeMacRecord ->
      withContext(Dispatchers.Default) {
        PairingCodeMac.matches(
          check.code,
          Base64.decode(check.salt, Base64.DEFAULT),
          check.message,
          Base64.decode(check.mac, Base64.DEFAULT),
          check.cost,
          check.blockSize
        )
      }
    }
  }
}

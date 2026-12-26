package app.getbb.pinnedtls;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.ConnectionPool;
import okhttp3.Headers;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.internal.http.HttpMethod;
import okio.BufferedSource;

/**
 * One connection outside the table of paired servers. Pairing uses it, so a key that is not proven
 * yet never applies to what the rest of the app sends.
 */
public final class PinnedConnection {
  private static final int MAX_BODY_BYTES = 1024 * 1024;

  public static final class Identity {
    public final String serverKey;
    public final boolean trustedBySystem;

    Identity(String serverKey, boolean trustedBySystem) {
      this.serverKey = serverKey;
      this.trustedBySystem = trustedBySystem;
    }
  }

  public static final class Answer {
    public final int status;
    public final String contentType;
    public final String body;

    Answer(int status, String contentType, String body) {
      this.status = status;
      this.contentType = contentType;
      this.body = body;
    }
  }

  /** Reads the certificate and hangs up inside the handshake: no request is sent. */
  public static Identity readIdentity(String host, int port, long timeoutMs) throws IOException {
    AtomicReference<Identity> seen = new AtomicReference<>();
    PinnedTls.ServerCheck reader =
        new PinnedTls.ServerCheck() {
          @Override
          void check(X509Certificate[] chain, String authType) throws CertificateException {
            seen.set(
                new Identity(
                    ServerKeyTable.serverKey(chain[0]),
                    PinnedTls.shared.trustedBySystem(chain, authType, host)));
            throw new CertificateException("Only the certificate was wanted");
          }
        };
    HttpUrl url = new HttpUrl.Builder().scheme("https").host(host).port(port).build();
    Request request = new Request.Builder().url(url).build();
    try {
      send(request, reader, null, timeoutMs).close();
    } catch (IOException error) {
      if (seen.get() == null) throw error;
    }
    return seen.get();
  }

  /** Returns null when a server with another key answers; it gets nothing of the request. */
  public static Answer request(
      String url,
      String method,
      Map<String, String> headers,
      String body,
      String serverKey,
      long timeoutMs)
      throws IOException {
    HttpUrl address = HttpUrl.get(url);
    if (!address.isHttps()) throw new IllegalArgumentException("The address is not valid");
    AtomicBoolean wrongServer = new AtomicBoolean();
    PinnedTls.ServerCheck expectedKey =
        new PinnedTls.ServerCheck() {
          @Override
          void check(X509Certificate[] chain, String authType) throws CertificateException {
            if (serverKey.equals(ServerKeyTable.serverKey(chain[0]))) return;
            wrongServer.set(true);
            throw new CertificateException("Another server answers at this address");
          }
        };
    byte[] content = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
    boolean hasBody = body != null || HttpMethod.requiresRequestBody(method);
    Request request =
        new Request.Builder()
            .url(address)
            .headers(Headers.of(headers))
            .method(method, hasBody ? RequestBody.create(content, null) : null)
            .build();
    try (Response response = send(request, expectedKey, serverKey, timeoutMs)) {
      BufferedSource source = response.body().source();
      if (source.request(MAX_BODY_BYTES + 1)) {
        throw new IOException("The server's answer is too long");
      }
      return new Answer(
          response.code(), response.header("content-type", ""), source.readUtf8());
    } catch (IOException error) {
      if (wrongServer.get()) return null;
      throw error;
    }
  }

  private static Response send(
      Request request, PinnedTls.ServerCheck check, String serverKey, long timeoutMs)
      throws IOException {
    return new OkHttpClient.Builder()
        .sslSocketFactory(PinnedTls.socketFactory(check), check)
        // The key identifies the server; bb's certificate has no host names.
        .hostnameVerifier(
            (host, session) ->
                serverKey != null && serverKey.equals(PinnedTls.presentedKey(session)))
        .followRedirects(false)
        .followSslRedirects(false)
        .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS))
        .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .callTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .build()
        .newCall(request)
        .execute();
  }
}

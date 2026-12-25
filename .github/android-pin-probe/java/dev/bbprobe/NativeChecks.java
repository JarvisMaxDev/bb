package dev.bbprobe;

import java.io.IOException;
import java.net.URL;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

/** The app's own requests, without a WebView. Also runs on a desktop JVM. */
final class NativeChecks {
  private final Harness harness;
  private final PinnedTls tls;
  private final OkHttpClient client;

  NativeChecks(Harness harness, PinnedTls tls) {
    this.harness = harness;
    this.tls = tls;
    this.client = tls.configure(new OkHttpClient.Builder()).build();
  }

  void run() throws IOException {
    tls.setPins(harness.pins());
    harness.requests("real");
    harness.requests("evil");
    harness.check("okhttp, no pin", () -> fetch("real"));
    harness.check("okhttp websocket, no pin", () -> socket("real"));
    harness.check(
        "key read before any request",
        () -> {
          String key =
              PinnedTls.readServerKey(harness.host(), harness.port("real"), 10_000);
          return (harness.key("real").equals(key) ? "matches" : "differs")
              + ", requests "
              + harness.requests("real");
        });

    tls.setPins(harness.pins("real", "real", "evil", "real", "swap", "real"));
    harness.check("okhttp, own key", () -> fetch("real"));
    harness.check("okhttp websocket, own key", () -> socket("real"));
    harness.check("HttpsURLConnection, own key", () -> urlConnection("real"));
    harness.check("okhttp, other server", () -> fetch("evil"));
    harness.check("okhttp websocket, other server", () -> socket("evil"));
    harness.check("HttpsURLConnection, other server", () -> urlConnection("evil"));

    harness.swap("swap", "real");
    harness.check("okhttp, before the swap", () -> fetch("swap"));
    harness.swap("swap", "evil");
    harness.check("okhttp, after the swap", () -> fetch("swap"));
    harness.check("okhttp websocket, after the swap", () -> socket("swap"));
    harness.check(
        "requests the other server got from native code",
        () -> String.valueOf(harness.requests("evil")));
    harness.check(
        "okhttp, public site with a system certificate",
        () -> {
          Request request = new Request.Builder().url("https://www.google.com/generate_204").build();
          try (Response response = client.newCall(request).execute()) {
            return "status " + response.code();
          }
        });

    byte[] code = "01234-56789".getBytes("UTF-8");
    byte[] salt = new byte[16];
    java.util.Arrays.fill(salt, (byte) 7);
    for (int i = 1; i <= 3; i++) {
      harness.check(
          "scrypt, run " + i,
          () -> {
            long start = System.nanoTime();
            byte[] key = Scrypt.derive(code, salt, 1 << 15, 8, 32);
            return ByteString.of(key).hex().substring(0, 12)
                + ", "
                + (System.nanoTime() - start) / 1_000_000
                + " ms";
          });
    }
  }

  private String fetch(String server) {
    Request request = new Request.Builder().url(harness.url(server, "/data")).build();
    try (Response response = client.newCall(request).execute()) {
      return "ok " + response.body().string();
    } catch (IOException error) {
      return refused(error);
    }
  }

  private String socket(String server) throws InterruptedException {
    BlockingQueue<String> answers = new LinkedBlockingQueue<>();
    WebSocket socket =
        client.newWebSocket(
            new Request.Builder().url(harness.url(server, "/ws")).build(),
            new WebSocketListener() {
              @Override
              public void onOpen(WebSocket socket, Response response) {
                socket.send("hi");
              }

              @Override
              public void onMessage(WebSocket socket, String text) {
                answers.add("ok " + text);
              }

              @Override
              public void onFailure(WebSocket socket, Throwable error, Response response) {
                answers.add(refused(error));
              }
            });
    String answer = answers.poll(15, TimeUnit.SECONDS);
    socket.cancel();
    return answer == null ? "timeout" : answer;
  }

  private String urlConnection(String server) {
    try {
      HttpsURLConnection connection =
          (HttpsURLConnection) new URL(harness.url(server, "/data")).openConnection();
      connection.setSSLSocketFactory(tls.socketFactory);
      connection.setHostnameVerifier(tls.hostnameVerifier);
      return "ok " + Harness.read(connection);
    } catch (IOException error) {
      return refused(error);
    }
  }

  private static String refused(Throwable error) {
    return "refused " + error.getClass().getSimpleName();
  }

  public static void main(String[] args) throws Exception {
    Harness harness = new Harness(args[0]);
    new NativeChecks(harness, new PinnedTls()).run();
    harness.done();
    System.exit(0);
  }
}

package dev.bbprobe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.util.HashMap;
import java.util.Map;

/** Talks to the script on the host: settings, server swaps and results. */
final class Harness {
  interface Check {
    String run() throws Exception;
  }

  private final String control;
  final Map<String, String> config = new HashMap<>();

  Harness(String control) throws IOException {
    this.control = control;
    for (String line : firstAnswer().split("\n")) {
      int at = line.indexOf('=');
      if (at > 0) config.put(line.substring(0, at), line.substring(at + 1));
    }
  }

  /** The emulator can start the app before its network is up. */
  private String firstAnswer() throws IOException {
    long deadline = System.currentTimeMillis() + 60_000;
    while (true) {
      try {
        return get("/config");
      } catch (IOException error) {
        if (System.currentTimeMillis() > deadline) throw error;
      }
      try {
        Thread.sleep(1000);
      } catch (InterruptedException error) {
        throw new IOException(error);
      }
    }
  }

  String host() {
    return config.get("host");
  }

  int port(String server) {
    return Integer.parseInt(config.get(server));
  }

  String url(String server, String path) {
    return "https://" + host() + ":" + port(server) + path;
  }

  String key(String server) {
    return config.get(server + ".key");
  }

  /** Pairs of server names: where the pin applies, whose key it is. */
  Map<String, String> pins(String... pairs) {
    Map<String, String> pins = new HashMap<>();
    for (int i = 0; i < pairs.length; i += 2) {
      pins.put(host() + ":" + port(pairs[i]), key(pairs[i + 1]));
    }
    return pins;
  }

  void swap(String relay, String server) throws IOException {
    get("/swap?relay=" + relay + "&to=" + server);
  }

  /** Requests, including WebSocket upgrades, the server got since the last call. */
  int requests(String server) throws IOException {
    return Integer.parseInt(get("/requests?server=" + server));
  }

  void report(String name, String value) {
    try {
      get("/result?name=" + encode(name) + "&value=" + encode(value));
    } catch (IOException error) {
      throw new IllegalStateException(error);
    }
  }

  void check(String name, Check check) {
    String value;
    try {
      value = check.run();
    } catch (Throwable error) {
      value = "threw " + error;
    }
    report(name, value);
  }

  void done() throws IOException {
    get("/done");
  }

  static String read(HttpURLConnection connection) throws IOException {
    connection.setConnectTimeout(10_000);
    connection.setReadTimeout(20_000);
    try (InputStream input = connection.getInputStream()) {
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      byte[] buffer = new byte[8192];
      for (int count = input.read(buffer); count >= 0; count = input.read(buffer)) {
        output.write(buffer, 0, count);
      }
      return output.toString("UTF-8");
    } finally {
      connection.disconnect();
    }
  }

  private String get(String path) throws IOException {
    return read((HttpURLConnection) new URL(control + path).openConnection());
  }

  private static String encode(String text) throws IOException {
    return URLEncoder.encode(text, "UTF-8");
  }
}

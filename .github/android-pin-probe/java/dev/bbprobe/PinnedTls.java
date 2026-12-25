package dev.bbprobe;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.OkHttpClient;
import okhttp3.internal.tls.OkHostnameVerifier;
import okio.ByteString;

/** Pins by "host:port". An address without a pin gets the system's own checks. */
final class PinnedTls {
  private volatile Map<String, String> pins = Collections.emptyMap();
  final X509TrustManager systemTrust;
  final SSLSocketFactory socketFactory;
  final HostnameVerifier hostnameVerifier;

  PinnedTls() throws GeneralSecurityException {
    TrustManagerFactory factory =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    factory.init((KeyStore) null);
    systemTrust = (X509TrustManager) factory.getTrustManagers()[0];
    socketFactory = new Factory(context(systemTrust).getSocketFactory());
    hostnameVerifier = this::verifyHost;
  }

  void setPins(Map<String, String> next) {
    pins = new HashMap<>(next);
  }

  String pinFor(String host, int port) {
    return pins.get(host + ":" + port);
  }

  /** False when there is no pin: the caller must then refuse a certificate the system refused. */
  boolean matches(String host, int port, X509Certificate certificate) {
    String wanted = pinFor(host, port);
    return wanted != null && certificate != null && wanted.equals(pin(certificate));
  }

  OkHttpClient.Builder configure(OkHttpClient.Builder builder) {
    return builder.sslSocketFactory(socketFactory, systemTrust).hostnameVerifier(hostnameVerifier);
  }

  static String pin(X509Certificate certificate) {
    try {
      byte[] spki = certificate.getPublicKey().getEncoded();
      return ByteString.of(MessageDigest.getInstance("SHA-256").digest(spki)).base64();
    } catch (GeneralSecurityException error) {
      throw new IllegalStateException(error);
    }
  }

  /** Reads the key a server presents and hangs up inside the handshake. */
  static String readServerKey(String host, int port, int timeoutMs) throws Exception {
    AtomicReference<String> seen = new AtomicReference<>();
    SSLContext context =
        context(
            new ChainCheck() {
              @Override
              void check(X509Certificate[] chain) throws CertificateException {
                seen.set(pin(chain[0]));
                throw new CertificateException("only reading the key");
              }
            });
    try (Socket plain = new Socket()) {
      plain.connect(new InetSocketAddress(host, port), timeoutMs);
      plain.setSoTimeout(timeoutMs);
      SSLSocket socket =
          (SSLSocket) context.getSocketFactory().createSocket(plain, host, port, true);
      socket.startHandshake();
    } catch (IOException error) {
      if (seen.get() == null) throw error;
    }
    return seen.get();
  }

  private boolean verifyHost(String host, SSLSession session) {
    // The socket factory has already compared the key for the exact port.
    try {
      Certificate[] chain = session.getPeerCertificates();
      String presented = pin((X509Certificate) chain[0]);
      for (Map.Entry<String, String> entry : pins.entrySet()) {
        if (entry.getKey().startsWith(host + ":") && entry.getValue().equals(presented)) return true;
      }
    } catch (IOException error) {
      return false;
    }
    return OkHostnameVerifier.INSTANCE.verify(host, session);
  }

  private static SSLContext context(TrustManager trust) throws GeneralSecurityException {
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[] {trust}, null);
    return context;
  }

  private abstract static class ChainCheck extends X509ExtendedTrustManager {
    abstract void check(X509Certificate[] chain) throws CertificateException;

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String type)
        throws CertificateException {
      check(chain);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String type, Socket socket)
        throws CertificateException {
      check(chain);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String type, SSLEngine engine)
        throws CertificateException {
      check(chain);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String type)
        throws CertificateException {
      throw new CertificateException("client certificates are not used");
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String type, Socket socket)
        throws CertificateException {
      checkClientTrusted(chain, type);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String type, SSLEngine engine)
        throws CertificateException {
      checkClientTrusted(chain, type);
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }

  /** OkHttp and HttpsURLConnection both pass the real host and port to createSocket. */
  private final class Factory extends SSLSocketFactory {
    private final SSLSocketFactory system;

    Factory(SSLSocketFactory system) {
      this.system = system;
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose)
        throws IOException {
      String wanted = pinFor(host, port);
      if (wanted == null) return system.createSocket(socket, host, port, autoClose);
      try {
        SSLContext context =
            context(
                new ChainCheck() {
                  @Override
                  void check(X509Certificate[] chain) throws CertificateException {
                    if (!wanted.equals(pin(chain[0])))
                      throw new CertificateException("another server key");
                  }
                });
        return context.getSocketFactory().createSocket(socket, host, port, autoClose);
      } catch (GeneralSecurityException error) {
        throw new IOException(error);
      }
    }

    @Override
    public String[] getDefaultCipherSuites() {
      return system.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
      return system.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
      return system.createSocket(host, port);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress local, int localPort)
        throws IOException {
      return system.createSocket(host, port, local, localPort);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
      return system.createSocket(host, port);
    }

    @Override
    public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort)
        throws IOException {
      return system.createSocket(host, port, local, localPort);
    }
  }
}

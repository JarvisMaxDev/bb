package app.getbb.pinnedtls;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.ConnectionPool;
import okhttp3.OkHttpClient;
import okhttp3.internal.tls.OkHostnameVerifier;

/** Connections to paired servers are checked by their key; all others by the system. */
final class PinnedTls {
  static final PinnedTls shared = new PinnedTls(ServerKeyTable.shared);

  private final ServerKeyTable table;
  private final X509TrustManager system;
  private final SSLSocketFactory socketFactory;
  private final ConnectionPool connections = new ConnectionPool();

  PinnedTls(ServerKeyTable table) {
    this.table = table;
    try {
      TrustManagerFactory factory =
          TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      factory.init((KeyStore) null);
      system = (X509TrustManager) factory.getTrustManagers()[0];
      socketFactory = new PairedServerSockets(socketFactory(system));
    } catch (GeneralSecurityException error) {
      throw new IllegalStateException(error);
    }
  }

  OkHttpClient.Builder configure(OkHttpClient.Builder client) {
    return client
        .connectionPool(connections)
        .sslSocketFactory(socketFactory, system)
        .hostnameVerifier(this::verifyHost);
  }

  HttpURLConnection open(URL url) throws IOException {
    HttpURLConnection connection = (HttpURLConnection) url.openConnection();
    prepare(connection);
    return connection;
  }

  void prepare(HttpURLConnection connection) {
    if (!(connection instanceof HttpsURLConnection)) return;
    HttpsURLConnection https = (HttpsURLConnection) connection;
    https.setSSLSocketFactory(socketFactory);
    https.setHostnameVerifier(this::verifyHost);
  }

  /** A server whose key was replaced must not keep serving over a connection it already has. */
  void forgetConnections() {
    connections.evictAll();
  }

  boolean trustedBySystem(X509Certificate[] chain, String authType, String host) {
    try {
      system.checkServerTrusted(chain, authType);
      return OkHostnameVerifier.INSTANCE.verify(host, chain[0]);
    } catch (CertificateException error) {
      return false;
    }
  }

  /** The key was already compared for the exact port; bb's certificate has no host names. */
  private boolean verifyHost(String host, SSLSession session) {
    String presented = presentedKey(session);
    return (presented != null && table.hasKeyOnAnyPort(host, presented))
        || OkHostnameVerifier.INSTANCE.verify(host, session);
  }

  static String presentedKey(SSLSession session) {
    try {
      return ServerKeyTable.serverKey((X509Certificate) session.getPeerCertificates()[0]);
    } catch (SSLPeerUnverifiedException error) {
      return null;
    }
  }

  static SSLSocketFactory socketFactory(X509TrustManager trust) {
    try {
      SSLContext context = SSLContext.getInstance("TLS");
      context.init(null, new TrustManager[] {trust}, null);
      return context.getSocketFactory();
    } catch (GeneralSecurityException error) {
      throw new IllegalStateException(error);
    }
  }

  /** Replaces the system's check, host name included, so every subclass must refuse by itself. */
  abstract static class ServerCheck extends X509ExtendedTrustManager {
    abstract void check(X509Certificate[] chain, String authType) throws CertificateException;

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType)
        throws CertificateException {
      check(chain, authType);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
        throws CertificateException {
      check(chain, authType);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
        throws CertificateException {
      check(chain, authType);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType)
        throws CertificateException {
      throw new CertificateException("Client certificates are not used");
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
        throws CertificateException {
      checkClientTrusted(chain, authType);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
        throws CertificateException {
      checkClientTrusted(chain, authType);
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }

  /**
   * OkHttp and HttpsURLConnection both give createSocket the host and port of the request. Each
   * connection to a paired server gets its own context, so no session skips the check.
   */
  private final class PairedServerSockets extends SSLSocketFactory {
    private final SSLSocketFactory system;

    PairedServerSockets(SSLSocketFactory system) {
      this.system = system;
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose)
        throws IOException {
      if (!table.hasKey(host, port)) return system.createSocket(socket, host, port, autoClose);
      ServerCheck pairedServer =
          new ServerCheck() {
            @Override
            void check(X509Certificate[] chain, String authType) throws CertificateException {
              if (!table.accepts(chain[0], host, port)) {
                throw new CertificateException("Another server answers at this address");
              }
            }
          };
      return socketFactory(pairedServer).createSocket(socket, host, port, autoClose);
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

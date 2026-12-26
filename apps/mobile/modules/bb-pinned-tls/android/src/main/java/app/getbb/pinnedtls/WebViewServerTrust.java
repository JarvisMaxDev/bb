package app.getbb.pinnedtls;

import android.app.Activity;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import com.reactnativecommunity.webview.RNCWebViewServerTrust;
import java.io.ByteArrayInputStream;
import java.net.HttpURLConnection;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Set;
import java.util.WeakHashMap;

/** Answers what the patched WebView asks about paired servers. */
final class WebViewServerTrust extends RNCWebViewServerTrust {
  private final ServerKeyTable table;
  private final Handler main = new Handler(Looper.getMainLooper());
  private final Set<WebView> open = Collections.newSetFromMap(new WeakHashMap<>());

  WebViewServerTrust(ServerKeyTable table) {
    this.table = table;
  }

  /**
   * Android remembers an accepted certificate by host, without the port, so what it remembers must
   * not outlive the servers it was accepted for.
   */
  @Override
  public void opened(WebView webView) {
    webView.clearSslPreferences();
    open.add(webView);
  }

  void forgetAnswers() {
    main.post(
        () -> {
          for (WebView webView : open) webView.clearSslPreferences();
        });
  }

  @Override
  public boolean accepts(SslError error) {
    Uri url = Uri.parse(error.getUrl());
    return hasKey(url)
        && table.accepts(certificate(error.getCertificate()), url.getHost(), port(url));
  }

  /**
   * Chromium asks for the file behind a download link on its own, not for the page. When that takes
   * a new connection it refuses bb's certificate without asking accepts(), and nothing happens. Of
   * all requests only these come without an Accept header. The answer starts the usual download.
   */
  @Override
  public WebResourceResponse answer(WebResourceRequest request) {
    if (!"GET".equals(request.getMethod()) || !isPairedServer(request.getUrl())) return null;
    for (String header : request.getRequestHeaders().keySet()) {
      if ("Accept".equalsIgnoreCase(header)) return null;
    }
    return PinnedDownload.answer(request);
  }

  @Override
  public void prepare(HttpURLConnection connection) {
    PinnedTls.shared.prepare(connection);
  }

  @Override
  public boolean download(
      Activity activity, String url, String userAgent, String fileName) {
    if (activity == null || !isPairedServer(Uri.parse(url))) return false;
    new PinnedDownload(activity, url, userAgent, fileName).start();
    return true;
  }

  private boolean isPairedServer(Uri url) {
    return "https".equals(url.getScheme()) && hasKey(url);
  }

  private boolean hasKey(Uri url) {
    return url.getHost() != null && table.hasKey(url.getHost(), port(url));
  }

  private static int port(Uri url) {
    return url.getPort() == -1 ? 443 : url.getPort();
  }

  private static X509Certificate certificate(SslCertificate certificate) {
    if (Build.VERSION.SDK_INT >= 29) return certificate.getX509Certificate();
    // Android 7-9 keep it only in the saved state. Without it the server is refused.
    Bundle state = SslCertificate.saveState(certificate);
    byte[] der = state == null ? null : state.getByteArray("x509-certificate");
    if (der == null) return null;
    try {
      return (X509Certificate)
          CertificateFactory.getInstance("X.509")
              .generateCertificate(new ByteArrayInputStream(der));
    } catch (CertificateException error) {
      return null;
    }
  }
}

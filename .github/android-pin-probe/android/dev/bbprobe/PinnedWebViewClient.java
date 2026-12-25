package dev.bbprobe;

import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;

/** Answers certificate errors by comparing the server key; records every question it is asked. */
final class PinnedWebViewClient extends WebViewClient {
  private final PinnedTls tls;
  private final BlockingQueue<String> events;
  private final List<String> questions = new ArrayList<>();
  volatile String mainUrl;

  PinnedWebViewClient(PinnedTls tls, BlockingQueue<String> events) {
    this.tls = tls;
    this.events = events;
  }

  synchronized List<String> takeQuestions() {
    List<String> taken = new ArrayList<>(questions);
    questions.clear();
    return taken;
  }

  @Override
  public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
    Uri url = Uri.parse(error.getUrl());
    int port = url.getPort() == -1 ? 443 : url.getPort();
    X509Certificate direct = direct(error.getCertificate());
    X509Certificate saved = fromSavedState(error.getCertificate());
    X509Certificate certificate = direct != null ? direct : saved;
    boolean accept = tls.matches(url.getHost(), port, certificate);
    synchronized (this) {
      questions.add(
          url.getScheme()
              + " "
              + url.getPath()
              + " error="
              + error.getPrimaryError()
              + " getX509Certificate="
              + (direct != null)
              + " saveState="
              + (saved != null)
              + (accept ? " accepted" : " refused"));
    }
    if (accept) {
      handler.proceed();
      return;
    }
    handler.cancel();
    if (error.getUrl().equals(mainUrl)) events.add("refused by the key check");
  }

  @Override
  public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
    if (request.isForMainFrame()) events.add("error " + error.getErrorCode());
  }

  private static X509Certificate direct(SslCertificate certificate) {
    return Build.VERSION.SDK_INT >= 29 ? certificate.getX509Certificate() : null;
  }

  /** The way round for Android 7-9, where getX509Certificate() is not public. */
  private static X509Certificate fromSavedState(SslCertificate certificate) {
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

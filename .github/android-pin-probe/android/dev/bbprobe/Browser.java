package dev.bbprobe;

import android.app.Activity;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/** One WebView, driven from a worker thread. */
final class Browser {
  private final Activity activity;
  private final BlockingQueue<String> events = new LinkedBlockingQueue<>();
  private final PinnedWebViewClient client;
  private WebView view;

  Browser(Activity activity, PinnedTls tls) throws Exception {
    this.activity = activity;
    this.client = new PinnedWebViewClient(tls, events);
    onUi(
        () -> {
          view = new WebView(activity);
          WebSettings settings = view.getSettings();
          settings.setJavaScriptEnabled(true);
          settings.setDomStorageEnabled(true);
          view.addJavascriptInterface(new Bridge(), "bb");
          view.setWebViewClient(client);
          view.setDownloadListener(
              (url, agent, disposition, mime, length) ->
                  events.add("download " + mime + " " + length));
          activity.setContentView(view);
          return null;
        });
  }

  final class Bridge {
    @JavascriptInterface
    public void report(String value) {
      events.add(value);
    }
  }

  <T> T onUi(Callable<T> action) throws Exception {
    FutureTask<T> task = new FutureTask<>(action);
    activity.runOnUiThread(task);
    return task.get(30, TimeUnit.SECONDS);
  }

  void open(String url) throws Exception {
    events.clear();
    client.mainUrl = url;
    onUi(
        () -> {
          view.loadUrl(url);
          return null;
        });
  }

  /** Loads the page and waits for what it reports, or for the refusal. */
  String load(String url) throws Exception {
    open(url);
    return next();
  }

  /** Runs the page's fetch and WebSocket again without loading anything else. */
  String repeatInPage() throws Exception {
    events.clear();
    script("go(report)");
    return next();
  }

  String script(String source) throws Exception {
    BlockingQueue<String> answer = new LinkedBlockingQueue<>();
    onUi(
        () -> {
          view.evaluateJavascript(source, value -> answer.add(String.valueOf(value)));
          return null;
        });
    String value = answer.poll(10, TimeUnit.SECONDS);
    return value == null ? "timeout" : value;
  }

  void clearSslPreferences() throws Exception {
    onUi(
        () -> {
          view.clearSslPreferences();
          return null;
        });
  }

  String userAgent() throws Exception {
    return onUi(() -> view.getSettings().getUserAgentString());
  }

  /** What the key check was asked since the last call. */
  String questions() {
    List<String> questions = client.takeQuestions();
    return questions.size() + (questions.isEmpty() ? "" : ": " + String.join("; ", questions));
  }

  private String next() throws InterruptedException {
    String event = events.poll(20, TimeUnit.SECONDS);
    return event == null ? "timeout" : event;
  }
}

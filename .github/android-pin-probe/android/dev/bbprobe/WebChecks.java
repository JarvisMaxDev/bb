package dev.bbprobe;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.provider.MediaStore;
import android.webkit.CookieManager;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

final class WebChecks {
  private final Activity activity;
  private final Harness harness;
  private final PinnedTls tls;
  private final Browser browser;

  WebChecks(Activity activity, Harness harness, PinnedTls tls) throws Exception {
    this.activity = activity;
    this.harness = harness;
    this.tls = tls;
    this.browser = new Browser(activity, tls);
  }

  void run() throws Exception {
    harness.check("webview version", browser::userAgent);
    pageAndMemory();
    swap();
    twoServersOnOneAddress();
    cookies();
    downloads();
  }

  private void pageAndMemory() throws Exception {
    String page = harness.url("real", "/page");
    tls.setPins(harness.pins());
    harness.requests("real");
    harness.requests("evil");
    harness.check("page, no pin", () -> browser.load(page));
    harness.check("requests without a pin", () -> String.valueOf(harness.requests("real")));
    browser.questions();

    tls.setPins(harness.pins("real", "real", "evil", "real", "swap", "real", "shared", "second"));
    harness.check("page, own key", () -> browser.load(page));
    harness.check("questions, first load", browser::questions);
    harness.check("page, second load", () -> browser.load(page));
    harness.check("questions, second load", browser::questions);

    Browser other = new Browser(activity, tls);
    harness.check("page in a new WebView", () -> other.load(page));
    harness.check("questions, new WebView", other::questions);

    browser.clearSslPreferences();
    harness.check("fetch and websocket after clearSslPreferences", browser::repeatInPage);
    harness.check("questions after clearSslPreferences", browser::questions);

    harness.check("page, other server", () -> browser.load(harness.url("evil", "/page")));
    harness.check(
        "requests the other server got from the page",
        () -> String.valueOf(harness.requests("evil")));
    browser.questions();
  }

  private void swap() throws Exception {
    harness.swap("swap", "real");
    harness.check("page before the swap", () -> browser.load(harness.url("swap", "/live")));
    harness.check("fetch and websocket before the swap", browser::repeatInPage);
    browser.questions();
    harness.swap("swap", "evil");
    harness.check("fetch and websocket after the swap", browser::repeatInPage);
    harness.check("questions after the swap", browser::questions);
    harness.check("page after the swap", () -> browser.load(harness.url("swap", "/page")));
    harness.check(
        "requests the other server got after the swap",
        () -> String.valueOf(harness.requests("evil")));
    browser.questions();
  }

  /** "shared" belongs to the second bb; the first bb, already accepted, then answers there. */
  private void twoServersOnOneAddress() throws Exception {
    String page = harness.url("shared", "/page");
    harness.check("second bb on another port", () -> browser.load(page));
    harness.check("first bb still works", () -> browser.load(harness.url("real", "/page")));
    browser.questions();
    harness.swap("shared", "real");
    harness.check("first bb answers on the port of the second", () -> browser.load(page));
    harness.check("questions about the wrong bb", browser::questions);
    browser.clearSslPreferences();
    harness.check("the same after clearSslPreferences", () -> browser.load(page));
    harness.check("questions about the wrong bb after clearing", browser::questions);
    harness.swap("shared", "second");
  }

  private void cookies() {
    String address = harness.url("real", "/");
    String tail = "; path=/; expires=Fri, 01 Jan 2038 00:00:00 GMT; secure; httponly";
    harness.check(
        "cookie __Host- with domain, as the app's library writes it",
        () -> setCookie(address, "__Host-library=1; domain=" + harness.host() + tail));
    harness.check(
        "cookie __Host- without domain", () -> setCookie(address, "__Host-plain=1" + tail));
    harness.check("cookies the server got", () -> browser.load(harness.url("real", "/cookies")));
    harness.check(
        "cookie __Host- with domain on a .local name",
        () -> setCookie("https://bb.local:8443/", "__Host-library=1; domain=bb.local" + tail));
    harness.check(
        "cookie __Host- without domain on a .local name",
        () -> setCookie("https://bb.local:8443/", "__Host-plain=1" + tail));
  }

  private String setCookie(String url, String cookie) throws Exception {
    CompletableFuture<Boolean> stored = new CompletableFuture<>();
    browser.onUi(
        () -> {
          CookieManager.getInstance().setCookie(url, cookie, stored::complete);
          return null;
        });
    return stored.get(10, TimeUnit.SECONDS) ? "stored" : "rejected";
  }

  private void downloads() {
    harness.check("download listener", () -> browser.load(harness.url("real", "/files")));
    harness.check(
        "DownloadManager over http",
        () ->
            systemDownload("http://" + harness.host() + ":" + harness.port("plain") + "/file"));
    harness.check(
        "DownloadManager over pinned https", () -> systemDownload(harness.url("real", "/file")));
    harness.check("own download", this::ownDownload);
  }

  private String systemDownload(String url) throws Exception {
    DownloadManager manager =
        (DownloadManager) activity.getSystemService(Context.DOWNLOAD_SERVICE);
    DownloadManager.Request request = new DownloadManager.Request(Uri.parse(url));
    request.setDestinationInExternalFilesDir(activity, null, "system-" + System.nanoTime());
    long id = manager.enqueue(request);
    String state = "not found";
    for (int i = 0; i < 30; i++) {
      try (Cursor cursor = manager.query(new DownloadManager.Query().setFilterById(id))) {
        if (cursor.moveToFirst()) {
          int status = cursor.getInt(cursor.getColumnIndex(DownloadManager.COLUMN_STATUS));
          int reason = cursor.getInt(cursor.getColumnIndex(DownloadManager.COLUMN_REASON));
          state = "status " + status + ", reason " + reason;
          if (status == DownloadManager.STATUS_SUCCESSFUL) return "saved";
          if (status == DownloadManager.STATUS_FAILED) return "failed, " + state;
        }
      }
      Thread.sleep(500);
    }
    manager.remove(id);
    return "not finished in 15 s, " + state;
  }

  private String ownDownload() throws Exception {
    OkHttpClient client = tls.configure(new OkHttpClient.Builder()).build();
    String url = harness.url("real", "/file");
    Request request =
        new Request.Builder()
            .url(url)
            .header("Cookie", String.valueOf(CookieManager.getInstance().getCookie(url)))
            .build();
    try (Response response = client.newCall(request).execute();
        InputStream input = response.body().byteStream()) {
      if (Build.VERSION.SDK_INT < 29) {
        File file = new File(activity.getExternalFilesDir(null), "probe.zip");
        try (OutputStream output = new FileOutputStream(file)) {
          return "saved " + copy(input, output) + " bytes in the app folder";
        }
      }
      ContentValues values = new ContentValues();
      values.put(MediaStore.MediaColumns.DISPLAY_NAME, "bb-probe.zip");
      values.put(MediaStore.MediaColumns.MIME_TYPE, "application/zip");
      Uri target =
          activity
              .getContentResolver()
              .insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
      try (OutputStream output = activity.getContentResolver().openOutputStream(target)) {
        return "saved " + copy(input, output) + " bytes in Downloads";
      }
    }
  }

  private static long copy(InputStream input, OutputStream output) throws Exception {
    byte[] buffer = new byte[16384];
    long total = 0;
    for (int count = input.read(buffer); count >= 0; count = input.read(buffer)) {
      output.write(buffer, 0, count);
      total += count;
    }
    return total;
  }
}

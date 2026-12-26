package app.getbb.pinnedtls;

import android.Manifest;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.text.TextUtils;
import android.util.Log;
import android.webkit.CookieManager;
import android.webkit.MimeTypeMap;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.widget.Toast;
import com.facebook.react.modules.core.PermissionAwareActivity;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Saves a file of a paired server to Downloads. Android's DownloadManager runs in another process
 * and refuses bb's certificate.
 */
final class PinnedDownload {
  private static final int PERMISSION_REQUEST = 0xbb;
  private static final int TIMEOUT_MS = 30_000;

  /** Downloads that wait for the answer about storage. Main thread only. */
  private static final List<PinnedDownload> waiting = new ArrayList<>();

  private final Activity activity;
  private final Context context;
  private final String url;
  private final String userAgent;
  private final String fileName;

  PinnedDownload(Activity activity, String url, String userAgent, String fileName) {
    this.activity = activity;
    this.context = activity.getApplicationContext();
    this.url = url;
    this.userAgent = userAgent;
    this.fileName = fileName;
  }

  /** Returns null when the WebView has to ask the server itself, as it does for a redirect. */
  static WebResourceResponse answer(WebResourceRequest request) {
    HttpURLConnection http = null;
    try {
      String url = request.getUrl().toString();
      http = open(url, CookieManager.getInstance().getCookie(url));
      for (Map.Entry<String, String> header : request.getRequestHeaders().entrySet()) {
        http.setRequestProperty(header.getKey(), header.getValue());
      }
      http.setRequestProperty("Accept-Encoding", "identity");
      int status = http.getResponseCode();
      if (status >= 300 && status < 400) {
        http.disconnect();
        return null;
      }
      String reason = http.getResponseMessage();
      String type = http.getContentType();
      return new WebResourceResponse(
          type == null ? null : type.split(";")[0].trim(),
          null,
          status,
          reason == null || reason.isEmpty() ? "Unknown" : reason,
          headers(http),
          body(http, status));
    } catch (IOException | RuntimeException error) {
      Log.w("BBDownload", "Could not ask for the file", error);
      if (http != null) http.disconnect();
      return null;
    }
  }

  private static Map<String, String> headers(HttpURLConnection http) {
    Map<String, String> headers = new HashMap<>();
    for (Map.Entry<String, List<String>> header : http.getHeaderFields().entrySet()) {
      // The status line has no name.
      if (header.getKey() != null) {
        headers.put(header.getKey(), TextUtils.join(", ", header.getValue()));
      }
    }
    return headers;
  }

  private static InputStream body(HttpURLConnection http, int status) throws IOException {
    InputStream body = status < 400 ? http.getInputStream() : http.getErrorStream();
    return new FilterInputStream(body == null ? new ByteArrayInputStream(new byte[0]) : body) {
      @Override
      public void close() throws IOException {
        try {
          super.close();
        } finally {
          http.disconnect();
        }
      }
    };
  }

  private static HttpURLConnection open(String url, String cookie) throws IOException {
    HttpURLConnection http = PinnedTls.shared.open(new URL(url));
    http.setInstanceFollowRedirects(false);
    http.setConnectTimeout(TIMEOUT_MS);
    http.setReadTimeout(TIMEOUT_MS);
    if (cookie != null) http.setRequestProperty("Cookie", cookie);
    return http;
  }

  void start() {
    if (Build.VERSION.SDK_INT >= 29
        || activity.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
            == PackageManager.PERMISSION_GRANTED) {
      run();
      return;
    }
    waiting.add(this);
    ((PermissionAwareActivity) activity)
        .requestPermissions(
            new String[] {Manifest.permission.WRITE_EXTERNAL_STORAGE},
            PERMISSION_REQUEST,
            (code, permissions, results) -> {
              // Android answers a second question with nothing while the first one is open.
              if (code != PERMISSION_REQUEST || results.length == 0) return false;
              List<PinnedDownload> asked = new ArrayList<>(waiting);
              waiting.clear();
              if (results[0] == PackageManager.PERMISSION_GRANTED) {
                for (PinnedDownload download : asked) download.run();
              } else {
                tell("Allow bb to use storage to download files");
              }
              return true;
            });
  }

  private void run() {
    String cookie = CookieManager.getInstance().getCookie(url);
    tell("Downloading " + fileName);
    new Thread(
            () -> {
              try {
                save(cookie);
                tell("Saved " + fileName + " to Downloads");
              } catch (IOException | RuntimeException error) {
                Log.w("BBDownload", "Could not save the file", error);
                tell("Could not download " + fileName);
              }
            },
            "BBDownload")
        .start();
  }

  private void save(String cookie) throws IOException {
    HttpURLConnection http = open(url, cookie);
    try {
      http.setRequestProperty("User-Agent", userAgent);
      if (http.getResponseCode() != 200) {
        throw new IOException("The server answered " + http.getResponseCode());
      }
      try (InputStream input = http.getInputStream()) {
        if (Build.VERSION.SDK_INT >= 29) saveToMediaStore(input);
        else saveToPublicFolder(input);
      }
    } finally {
      http.disconnect();
    }
  }

  private void saveToMediaStore(InputStream input) throws IOException {
    ContentResolver resolver = context.getContentResolver();
    ContentValues pending = new ContentValues();
    pending.put(MediaStore.MediaColumns.DISPLAY_NAME, fileName);
    pending.put(MediaStore.MediaColumns.IS_PENDING, 1);
    Uri file = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, pending);
    if (file == null) throw new IOException("Downloads are not available");
    boolean saved = false;
    try {
      try (OutputStream output = resolver.openOutputStream(file)) {
        if (output == null) throw new IOException("Downloads are not available");
        copy(input, output);
      }
      ContentValues done = new ContentValues();
      done.put(MediaStore.MediaColumns.IS_PENDING, 0);
      saved = resolver.update(file, done, null, null) == 1;
      if (!saved) throw new IOException("Downloads did not take the file");
    } finally {
      if (!saved) resolver.delete(file, null, null);
    }
  }

  private void saveToPublicFolder(InputStream input) throws IOException {
    File folder =
        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
    if (!folder.isDirectory() && !folder.mkdirs()) {
      throw new IOException("Downloads are not available");
    }
    int dot = fileName.lastIndexOf('.');
    String extension = dot > 0 ? fileName.substring(dot) : "";
    String name = fileName.substring(0, fileName.length() - extension.length());
    File file = new File(folder, fileName);
    for (int copy = 1; !file.createNewFile(); copy++) {
      file = new File(folder, name + " (" + copy + ")" + extension);
    }
    boolean saved = false;
    try {
      try (OutputStream output = new FileOutputStream(file)) {
        copy(input, output);
      }
      saved = true;
    } finally {
      if (!saved) file.delete();
    }
    String type =
        extension.isEmpty()
            ? null
            : MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension.substring(1));
    DownloadManager downloads =
        (DownloadManager) context.getSystemService(Context.DOWNLOAD_SERVICE);
    downloads.addCompletedDownload(
        file.getName(),
        file.getName(),
        true,
        type == null ? "application/octet-stream" : type,
        file.getPath(),
        file.length(),
        true);
  }

  private static void copy(InputStream input, OutputStream output) throws IOException {
    byte[] bytes = new byte[16384];
    for (int count = input.read(bytes); count != -1; count = input.read(bytes)) {
      output.write(bytes, 0, count);
    }
  }

  private void tell(String message) {
    new Handler(Looper.getMainLooper())
        .post(() -> Toast.makeText(context, message, Toast.LENGTH_LONG).show());
  }
}

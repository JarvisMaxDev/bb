package dev.bbprobe;

import android.app.Activity;
import android.net.TrafficStats;
import android.net.Uri;
import android.os.Process;
import android.os.SystemClock;
import java.util.Collections;

/** Loads one address in a fresh process and measures time and traffic. */
final class ColdLoad {
  private static final String STATE =
      "(function () {"
          + "var list = performance.getEntriesByType('resource');"
          + "var sum = 0, cached = 0;"
          + "list.forEach(function (e) { sum += e.transferSize || 0; if (e.transferSize === 0) cached++; });"
          + "return [document.body ? document.body.innerText.length : 0, Math.round(sum / 1024), list.length, cached].join(' ');"
          + "})()";

  static void run(Activity activity, Harness harness, String url, String pin, String label) {
    harness.check(label, () -> measure(activity, url, pin));
  }

  private static String measure(Activity activity, String url, String pin) throws Exception {
    PinnedTls tls = new PinnedTls();
    Uri address = Uri.parse(url);
    if (pin != null) {
      tls.setPins(Collections.singletonMap(address.getHost() + ":" + address.getPort(), pin));
    }
    Browser browser = new Browser(activity, tls);
    long received = TrafficStats.getUidRxBytes(Process.myUid());
    long start = SystemClock.elapsedRealtime();
    browser.open(url);
    long shown = -1;
    String[] state = {"0", "0", "0", "0"};
    while (shown < 0 && SystemClock.elapsedRealtime() - start < 60_000) {
      Thread.sleep(50);
      state = browser.script(STATE).replace("\"", "").split(" ");
      if (state.length == 4 && Integer.parseInt(state[0]) > 20) {
        shown = SystemClock.elapsedRealtime() - start;
      }
    }
    Thread.sleep(5000);
    state = browser.script(STATE).replace("\"", "").split(" ");
    long total = TrafficStats.getUidRxBytes(Process.myUid()) - received;
    return "text after "
        + shown
        + " ms, received "
        + total / 1024
        + " KB, page counts "
        + String.join(" ", state)
        + " (text length, KB, resources, of them without traffic)";
  }
}

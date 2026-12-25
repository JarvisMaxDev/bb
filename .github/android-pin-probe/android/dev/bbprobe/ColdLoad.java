package dev.bbprobe;

import android.app.Activity;
import android.net.TrafficStats;
import android.net.Uri;
import android.os.Process;
import android.os.SystemClock;
import android.webkit.CookieManager;
import java.util.Collections;

/** Loads one address in a fresh process and measures time and traffic. */
final class ColdLoad {
  /** The composer means the interface itself; the code field means the sign-in was lost. */
  private static final String STATE =
      "(function () {"
          + "var list = performance.getEntriesByType('resource');"
          + "var sum = 0, cached = 0;"
          + "list.forEach(function (e) { sum += e.transferSize || 0; if (e.transferSize === 0) cached++; });"
          + "var kind = document.querySelector('input[autocomplete=\"one-time-code\"]') ? 'sign-in'"
          + " : document.querySelector('.ProseMirror') ? 'interface'"
          + " : document.body && document.body.innerText.length > 20 ? 'text' : 'empty';"
          + "return [kind, Math.round(sum / 1024), list.length, cached].join(' ');"
          + "})()";

  static void run(
      Activity activity,
      Harness harness,
      String url,
      String pin,
      String label,
      String until,
      boolean flush) {
    harness.check(
        label,
        () -> {
          String result = measure(activity, url, pin, until);
          if (flush) CookieManager.getInstance().flush();
          return result;
        });
  }

  private static String measure(Activity activity, String url, String pin, String until)
      throws Exception {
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
    String[] state = {"empty", "0", "0", "0"};
    while (shown < 0 && SystemClock.elapsedRealtime() - start < 60_000) {
      Thread.sleep(50);
      state = state(browser);
      if (state[0].equals(until)) shown = SystemClock.elapsedRealtime() - start;
      if (state[0].equals("sign-in") && !url.contains("#code=")) break;
    }
    Thread.sleep(5000);
    state = state(browser);
    long total = TrafficStats.getUidRxBytes(Process.myUid()) - received;
    return state[0]
        + " after "
        + shown
        + " ms, received "
        + total / 1024
        + " KB, page counts "
        + String.join(" ", state[1], state[2], state[3])
        + " (KB, resources, of them without traffic)";
  }

  private static String[] state(Browser browser) throws Exception {
    String[] state = browser.script(STATE).replace("\"", "").split(" ");
    return state.length == 4 ? state : new String[] {"empty", "0", "0", "0"};
  }
}

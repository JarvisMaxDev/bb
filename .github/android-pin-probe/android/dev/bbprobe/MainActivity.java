package dev.bbprobe;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

public final class MainActivity extends Activity {
  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    Intent intent = getIntent();
    new Thread(() -> run(intent), "probe").start();
  }

  private void run(Intent intent) {
    try {
      Harness harness = new Harness(intent.getStringExtra("control"));
      String url = intent.getStringExtra("url");
      if (url != null) {
        ColdLoad.run(
            this,
            harness,
            url,
            intent.getStringExtra("pin"),
            intent.getStringExtra("label"),
            intent.getStringExtra("until"),
            intent.getStringExtra("flush") != null);
      } else {
        PinnedTls tls = new PinnedTls();
        new NativeChecks(harness, tls).run();
        new WebChecks(this, harness, tls).run();
      }
      harness.done();
    } catch (Throwable error) {
      Log.e("bbprobe", "the probe stopped", error);
    }
  }
}

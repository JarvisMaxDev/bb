package app.getbb.pinnedtls;

import android.app.Application;
import android.content.Context;
import com.facebook.react.modules.network.OkHttpClientProvider;
import com.reactnativecommunity.webview.RNCWebViewServerTrust;
import expo.modules.core.interfaces.ApplicationLifecycleListener;
import expo.modules.core.interfaces.Package;
import java.io.File;
import java.util.Collections;
import java.util.List;
import okhttp3.Cache;

/** Installs the checks when the app starts, before React Native makes its first client. */
public final class BBPinnedTlsPackage implements Package {
  private static final long CACHE_BYTES = 10 * 1024 * 1024;

  @Override
  public List<? extends ApplicationLifecycleListener> createApplicationLifecycleListeners(
      Context context) {
    return Collections.singletonList(
        new ApplicationLifecycleListener() {
          @Override
          public void onCreate(Application application) {
            install(application);
          }
        });
  }

  private static void install(Context context) {
    // The folder and size React Native uses. Two caches must not share a folder.
    Cache cache = new Cache(new File(context.getCacheDir(), "http-cache"), CACHE_BYTES);
    OkHttpClientProvider.setOkHttpClientFactory(
        () ->
            PinnedTls.shared
                .configure(OkHttpClientProvider.createClientBuilder().cache(cache))
                .build());
    WebViewServerTrust webViews = new WebViewServerTrust(ServerKeyTable.shared);
    RNCWebViewServerTrust.shared = webViews;
    ServerKeyTable.shared.onChange(
        () -> {
          PinnedTls.shared.forgetConnections();
          webViews.forgetAnswers();
        });
  }
}

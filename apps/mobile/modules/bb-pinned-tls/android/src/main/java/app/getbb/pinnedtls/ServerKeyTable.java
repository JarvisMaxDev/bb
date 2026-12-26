package app.getbb.pinnedtls;

import android.util.Base64;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The servers this phone paired with, by address. An address that is not here gets the system's
 * check, which refuses bb's self-signed certificate: a lost entry never opens a connection.
 */
public final class ServerKeyTable {
  public static final ServerKeyTable shared = new ServerKeyTable();

  public interface Refusal {
    void refused(String host, int port);
  }

  // The bytes before the point in the SubjectPublicKeyInfo of every P-256 key.
  private static final byte[] P256_HEADER = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  };
  private static final int P256_LENGTH = P256_HEADER.length + 65;

  private final Set<String> refused = new HashSet<>();
  private Map<String, String> keys = Collections.emptyMap();
  private Refusal refusal;
  private Runnable changed;

  /** bb makes only P-256 keys, so any other key is never a known server. */
  public static String serverKey(X509Certificate certificate) {
    byte[] key = certificate.getPublicKey().getEncoded();
    if (key == null
        || key.length != P256_LENGTH
        || !Arrays.equals(Arrays.copyOf(key, P256_HEADER.length), P256_HEADER)) return null;
    try {
      byte[] hash = MessageDigest.getInstance("SHA-256").digest(key);
      return Base64.encodeToString(hash, Base64.NO_WRAP);
    } catch (GeneralSecurityException error) {
      throw new IllegalStateException(error);
    }
  }

  private static String bareHost(String host) {
    boolean bracketed = host.startsWith("[") && host.endsWith("]");
    return (bracketed ? host.substring(1, host.length() - 1) : host).toLowerCase(Locale.ROOT);
  }

  public static String address(String host, int port) {
    return bareHost(host) + ":" + port;
  }

  public void replace(Map<String, String> next) {
    Runnable changed;
    synchronized (this) {
      refused.clear();
      if (keys.equals(next)) return;
      keys = new HashMap<>(next);
      changed = this.changed;
    }
    if (changed != null) changed.run();
  }

  synchronized void onChange(Runnable changed) {
    this.changed = changed;
  }

  public synchronized void onRefusal(Refusal refusal) {
    this.refusal = refusal;
  }

  /** Tells once whether the last check at this address refused the server. */
  public synchronized boolean takeRefusal(String host, int port) {
    return refused.remove(address(host, port));
  }

  public synchronized boolean hasKey(String host, int port) {
    return keys.containsKey(address(host, port));
  }

  /** For checks that are told the host but not the port. */
  synchronized boolean hasKeyOnAnyPort(String host, String serverKey) {
    for (Map.Entry<String, String> entry : keys.entrySet()) {
      String address = entry.getKey();
      if (address.substring(0, address.lastIndexOf(':')).equals(bareHost(host))
          && entry.getValue().equals(serverKey)) return true;
    }
    return false;
  }

  /** A certificate that could not be read is refused. */
  public boolean accepts(X509Certificate certificate, String host, int port) {
    String presented = certificate == null ? null : serverKey(certificate);
    String address = address(host, port);
    Refusal refusal;
    synchronized (this) {
      if (presented != null && presented.equals(keys.get(address))) {
        refused.remove(address);
        return true;
      }
      refused.add(address);
      refusal = this.refusal;
    }
    if (refusal != null) refusal.refused(host, port);
    return false;
  }
}

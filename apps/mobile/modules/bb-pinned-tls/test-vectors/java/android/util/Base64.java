package android.util;

/** Android's class, for the one call the tested files make. */
public final class Base64 {
  public static final int NO_WRAP = 2;

  public static String encodeToString(byte[] bytes, int flags) {
    return java.util.Base64.getEncoder().encodeToString(bytes);
  }
}

package app.getbb.pinnedtls;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Checks that a server knows the pairing code: HMAC-SHA256 with a key scrypt makes of the code. */
public final class PairingCodeMac {
  private static final int MAX_COST = 1 << 20;
  private static final int MAX_BLOCK_SIZE = 32;
  // The most this accepts is scrypt with 64 MiB; bb always uses 32.
  private static final int MAX_BLOCKS = 1 << 19;
  // Only every fourth block is kept and the others are made again: 8 MiB instead of 32 for about
  // twice the work. An old phone may give the whole app only 48 MiB.
  private static final int KEPT = 4;

  public static boolean matches(
      String code, byte[] salt, String message, byte[] mac, int cost, int blockSize)
      throws GeneralSecurityException {
    if (code.isEmpty()
        || salt.length == 0
        || blockSize < 1
        || blockSize > MAX_BLOCK_SIZE
        || cost < 2
        || cost > MAX_COST
        || (cost & (cost - 1)) != 0
        || cost * blockSize > MAX_BLOCKS) return false;
    byte[] key = scrypt(code.getBytes(StandardCharsets.UTF_8), salt, cost, blockSize, 32);
    return MessageDigest.isEqual(
        hmac(key).doFinal(message.getBytes(StandardCharsets.UTF_8)), mac);
  }

  private static Mac hmac(byte[] key) throws GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    return mac;
  }

  /** scrypt (RFC 7914) with one lane. Android has none, and JavaScript needs seconds for one code. */
  private static byte[] scrypt(byte[] password, byte[] salt, int n, int r, int length)
      throws GeneralSecurityException {
    int words = 32 * r;
    int[] x = toWords(pbkdf2(password, salt, 128 * r));
    int[] y = new int[words];
    int[] block = new int[words];
    int[] t = new int[16];
    int[] v = new int[words * ((n + KEPT - 1) / KEPT)];
    for (int i = 0; i < n; i++) {
      if (i % KEPT == 0) System.arraycopy(x, 0, v, i / KEPT * words, words);
      mix(x, y, t, r);
    }
    for (int i = 0; i < n; i++) {
      int wanted = x[words - 16] & (n - 1);
      System.arraycopy(v, wanted / KEPT * words, block, 0, words);
      for (int k = wanted % KEPT; k > 0; k--) mix(block, y, t, r);
      for (int k = 0; k < words; k++) x[k] ^= block[k];
      mix(x, y, t, r);
    }
    return pbkdf2(password, toBytes(x), length);
  }

  private static void mix(int[] x, int[] y, int[] t, int r) {
    System.arraycopy(x, x.length - 16, t, 0, 16);
    for (int i = 0; i < 2 * r; i++) {
      for (int k = 0; k < 16; k++) t[k] ^= x[i * 16 + k];
      salsa8(t);
      System.arraycopy(t, 0, y, (i / 2 + (i & 1) * r) * 16, 16);
    }
    System.arraycopy(y, 0, x, 0, x.length);
  }

  private static void salsa8(int[] b) {
    int a0 = b[0], a1 = b[1], a2 = b[2], a3 = b[3], a4 = b[4], a5 = b[5], a6 = b[6], a7 = b[7];
    int a8 = b[8], a9 = b[9], a10 = b[10], a11 = b[11];
    int a12 = b[12], a13 = b[13], a14 = b[14], a15 = b[15];
    for (int i = 0; i < 4; i++) {
      a4 ^= Integer.rotateLeft(a0 + a12, 7);
      a8 ^= Integer.rotateLeft(a4 + a0, 9);
      a12 ^= Integer.rotateLeft(a8 + a4, 13);
      a0 ^= Integer.rotateLeft(a12 + a8, 18);
      a9 ^= Integer.rotateLeft(a5 + a1, 7);
      a13 ^= Integer.rotateLeft(a9 + a5, 9);
      a1 ^= Integer.rotateLeft(a13 + a9, 13);
      a5 ^= Integer.rotateLeft(a1 + a13, 18);
      a14 ^= Integer.rotateLeft(a10 + a6, 7);
      a2 ^= Integer.rotateLeft(a14 + a10, 9);
      a6 ^= Integer.rotateLeft(a2 + a14, 13);
      a10 ^= Integer.rotateLeft(a6 + a2, 18);
      a3 ^= Integer.rotateLeft(a15 + a11, 7);
      a7 ^= Integer.rotateLeft(a3 + a15, 9);
      a11 ^= Integer.rotateLeft(a7 + a3, 13);
      a15 ^= Integer.rotateLeft(a11 + a7, 18);
      a1 ^= Integer.rotateLeft(a0 + a3, 7);
      a2 ^= Integer.rotateLeft(a1 + a0, 9);
      a3 ^= Integer.rotateLeft(a2 + a1, 13);
      a0 ^= Integer.rotateLeft(a3 + a2, 18);
      a6 ^= Integer.rotateLeft(a5 + a4, 7);
      a7 ^= Integer.rotateLeft(a6 + a5, 9);
      a4 ^= Integer.rotateLeft(a7 + a6, 13);
      a5 ^= Integer.rotateLeft(a4 + a7, 18);
      a11 ^= Integer.rotateLeft(a10 + a9, 7);
      a8 ^= Integer.rotateLeft(a11 + a10, 9);
      a9 ^= Integer.rotateLeft(a8 + a11, 13);
      a10 ^= Integer.rotateLeft(a9 + a8, 18);
      a12 ^= Integer.rotateLeft(a15 + a14, 7);
      a13 ^= Integer.rotateLeft(a12 + a15, 9);
      a14 ^= Integer.rotateLeft(a13 + a12, 13);
      a15 ^= Integer.rotateLeft(a14 + a13, 18);
    }
    b[0] += a0;
    b[1] += a1;
    b[2] += a2;
    b[3] += a3;
    b[4] += a4;
    b[5] += a5;
    b[6] += a6;
    b[7] += a7;
    b[8] += a8;
    b[9] += a9;
    b[10] += a10;
    b[11] += a11;
    b[12] += a12;
    b[13] += a13;
    b[14] += a14;
    b[15] += a15;
  }

  /** PBKDF2-HMAC-SHA256 with one iteration. */
  private static byte[] pbkdf2(byte[] password, byte[] salt, int length)
      throws GeneralSecurityException {
    Mac mac = hmac(password);
    byte[] out = new byte[length];
    for (int block = 1, done = 0; done < length; block++) {
      mac.update(salt);
      mac.update(
          new byte[] {
            (byte) (block >> 24), (byte) (block >> 16), (byte) (block >> 8), (byte) block
          });
      byte[] part = mac.doFinal();
      int count = Math.min(part.length, length - done);
      System.arraycopy(part, 0, out, done, count);
      done += count;
    }
    return out;
  }

  private static int[] toWords(byte[] bytes) {
    int[] words = new int[bytes.length / 4];
    for (int i = 0; i < words.length; i++) {
      words[i] =
          (bytes[i * 4] & 255)
              | (bytes[i * 4 + 1] & 255) << 8
              | (bytes[i * 4 + 2] & 255) << 16
              | (bytes[i * 4 + 3] & 255) << 24;
    }
    return words;
  }

  private static byte[] toBytes(int[] words) {
    byte[] bytes = new byte[words.length * 4];
    for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) (words[i / 4] >> (i % 4 * 8));
    return bytes;
  }
}

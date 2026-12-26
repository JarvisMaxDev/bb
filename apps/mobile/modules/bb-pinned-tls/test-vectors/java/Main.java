import app.getbb.pinnedtls.PairingCodeMac;
import app.getbb.pinnedtls.ServerKeyTable;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Map;

/** Arguments, all in base64: certificate, server key, then code, salt, message and mac of each code. */
public final class Main {
  public static void main(String[] args) throws Exception {
    X509Certificate certificate =
        (X509Certificate)
            CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(decode(args[0])));
    String serverKey = args[1];
    check(serverKey.equals(ServerKeyTable.serverKey(certificate)), "server key");

    for (int i = 2; i < args.length; i += 4) {
      String code = text(args[i]);
      check(matches(args, i, code, 1 << 15), "code");
      check(!matches(args, i, code + "0", 1 << 15), "another code");
      check(!matches(args, i, code, 0), "invalid cost");
    }

    ServerKeyTable table = new ServerKeyTable();
    table.replace(Map.of(ServerKeyTable.address("bb.local", 38886), serverKey));
    check(table.accepts(certificate, "BB.local", 38886), "the paired key");
    check(!table.takeRefusal("bb.local", 38886), "no refusal");
    check(!table.accepts(certificate, "bb.local", 38887), "another port");
    table.replace(Map.of(ServerKeyTable.address("bb.local", 38886), "another key"));
    check(!table.accepts(certificate, "bb.local", 38886), "another key");
    check(table.takeRefusal("bb.local", 38886), "a refusal");
    check(!table.takeRefusal("bb.local", 38886), "a refusal is told once");
    check(!table.accepts(null, "bb.local", 38886), "a certificate that could not be read");
    table.replace(Map.of(ServerKeyTable.address("[fd00::1]", 38886), serverKey));
    check(table.accepts(certificate, "fd00::1", 38886), "an IPv6 address");
    System.out.println("ok");
  }

  private static boolean matches(String[] args, int at, String code, int cost) throws Exception {
    return PairingCodeMac.matches(
        code, decode(args[at + 1]), text(args[at + 2]), decode(args[at + 3]), cost, 8);
  }

  private static byte[] decode(String base64) {
    return Base64.getDecoder().decode(base64);
  }

  private static String text(String base64) {
    return new String(decode(base64), StandardCharsets.UTF_8);
  }

  private static void check(boolean passed, String name) {
    if (passed) return;
    System.out.println("FAILED: " + name);
    System.exit(1);
  }
}

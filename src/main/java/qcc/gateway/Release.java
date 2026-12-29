package qcc.gateway;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.auth.ssl.QsslCrypto;
import qcc.gateway.link.Stream;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

/**
 * 安装包的发布签名（ML-DSA-87）。
 *   签名文件 <安装包>.sig：{"v":1,"product":"qcc_gateway","version":"0.2.0","file":"…","sha256":"…","key":"…","sig":"…"}
 *   签名原文："QCC-RELEASE/1\n" product "\n" version "\n" file "\n" sha256 "\n"
 * 网关升级时用【正在运行的】版本核对新版本；Qcc_term 部署时在客户端核对。两处都内置 {@link #ADDRESS}。
 *
 * 发布者（离线电脑，密钥文件放 U 盘）：
 *   java -cp qcc_gateway.jar qcc.gateway.Release keygen release.key       生成发布密钥，显示地址
 *   java -cp qcc_gateway.jar qcc.gateway.Release sign release.key 文件…   为安装包签名
 * 平时用 deploy/release.sh 一次完成编译、签名和发布。
 */
public final class Release {
    public static final String PRODUCT = "qcc_gateway", VERSION = "0.8.1";
    /** 发布者地址。自己编译、自己发布时换成自己的；为空时不接受任何签名。 */
    public static final String ADDRESS = "QXwepeSPEVNS4F22QL4xKTMgDyv8cwode8";
    private static final int ITER = 600_000;

    public record Info(String version, String file, String sha256) {}

    private static byte[] text(String version, String file, String sha) {
        return ("QCC-RELEASE/1\n" + PRODUCT + "\n" + version + "\n" + file + "\n" + sha + "\n").getBytes(StandardCharsets.UTF_8);
    }

    /** 核对签名文件本身（不读安装包）。 */
    public static Info verifySig(byte[] sigFile, String address) {
        Map<String, Object> j = StrictJson.parseObject(sigFile);
        String ver = StrictJson.str(j, "version"), file = StrictJson.str(j, "file"), sha = StrictJson.str(j, "sha256");
        byte[] pk = QsslCrypto.unb64(StrictJson.str(j, "key"));
        if (address.isEmpty()) throw new IllegalArgumentException("这个版本没有内置发布者地址");
        if (!PRODUCT.equals(StrictJson.str(j, "product")) || !ver.matches("\\d{1,4}\\.\\d{1,4}\\.\\d{1,4}") || !file.matches("[A-Za-z0-9._-]{1,80}") || !sha.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("签名文件内容无效");
        if (!QccAddress.derive(pk).equals(address)) throw new IllegalArgumentException("不是由发布者 " + address + " 签名");
        if (!MlDsa87.verifyBytes(pk, text(ver, file, sha), QsslCrypto.unb64(StrictJson.str(j, "sig")))) throw new IllegalArgumentException("签名无效");
        return new Info(ver, file, sha);
    }

    public static Info verify(Path pkg) throws IOException {
        Path s = pkg.resolveSibling(pkg.getFileName() + ".sig");
        if (!Files.exists(pkg) || !Files.exists(s)) throw new IOException("找不到 " + (Files.exists(pkg) ? s : pkg));
        Info i = verifySig(Files.readAllBytes(s), ADDRESS);
        if (!sha256(pkg).equals(i.sha256)) throw new IllegalArgumentException("安装包内容与签名不符");
        return i;
    }

    static String sha256(Path p) throws IOException {
        try (InputStream in = Files.newInputStream(p)) {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) >= 0) d.update(b, 0, n);
            return HexFormat.of().formatHex(d.digest());
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    // ═══ 发布工具 ═════════════════════════════════════════════════

    public static void main(String[] a) throws Exception {
        if (a.length >= 2 && a[0].equals("keygen")) {
            char[] p = password("设置密钥密码（至少 12 位）: ");
            if (p.length < 12 || !Arrays.equals(p, password("再输入一次: "))) { System.err.println("密码太短或两次不一致"); System.exit(1); }
            System.out.println("发布者地址：" + keygen(Path.of(a[1]), p) + "\n写入 Release.ADDRESS（网关）和 releaseAddress（Qcc_term）。密钥文件请离线保存并另存一份备份。");
        } else if (a.length >= 3 && a[0].equals("sign")) {
            byte[] k = open(Path.of(a[1]), password("密钥密码: "));
            for (int i = 2; i < a.length; i++) System.out.println("已签名 " + sign(k, Path.of(a[i])));
            Arrays.fill(k, (byte) 0);
        } else if (a.length >= 2 && a[0].equals("verify")) {
            for (int i = 1; i < a.length; i++) try { Info x = verify(Path.of(a[i])); System.out.println("签名有效 " + x.version + "  " + x.file); }
            catch (IOException | RuntimeException e) { System.err.println(a[i] + "：" + e.getMessage()); System.exit(1); }
        } else { System.err.println("用法：Release keygen <密钥文件> | sign <密钥文件> <安装包>… | verify <安装包>…"); System.exit(2); }
    }

    private static char[] password(String prompt) {
        if (System.console() == null) { System.err.println("请在终端里运行"); System.exit(2); }
        return System.console().readPassword(prompt);
    }

    public static String keygen(Path f, char[] pass) throws Exception {
        MlDsa87.Keys k = MlDsa87.generate();
        byte[] plain = Arrays.copyOf(k.pub(), k.pub().length + k.priv().length), salt = new byte[16], iv = new byte[12];
        System.arraycopy(k.priv(), 0, plain, k.pub().length, k.priv().length);
        SecureRandom r = new SecureRandom();
        r.nextBytes(salt); r.nextBytes(iv);
        String addr = QccAddress.derive(k.pub());
        byte[] ct = crypt(Cipher.ENCRYPT_MODE, pass, salt, iv, addr, plain);
        Arrays.fill(plain, (byte) 0);
        Files.writeString(f, Json.write(Stream.map("v", 1L, "address", addr, "kdf", "PBKDF2-SHA512", "iter", (long) ITER, "salt", QsslCrypto.b64(salt), "iv", QsslCrypto.b64(iv), "ct", QsslCrypto.b64(ct))), StandardOpenOption.CREATE_NEW);
        return addr;
    }

    public static byte[] open(Path f, char[] pass) throws Exception {
        Map<String, Object> j = StrictJson.parseObject(Files.readAllBytes(f));
        try { return crypt(Cipher.DECRYPT_MODE, pass, QsslCrypto.unb64(StrictJson.str(j, "salt")), QsslCrypto.unb64(StrictJson.str(j, "iv")), StrictJson.str(j, "address"), QsslCrypto.unb64(StrictJson.str(j, "ct"))); }
        catch (javax.crypto.AEADBadTagException e) { throw new IllegalArgumentException("密码不正确，或密钥文件被改动"); }
    }

    public static Path sign(byte[] key, Path pkg) throws IOException {
        byte[] pk = Arrays.copyOf(key, MlDsa87.PUBKEY_LEN), sk = Arrays.copyOfRange(key, MlDsa87.PUBKEY_LEN, key.length);
        String file = pkg.getFileName().toString(), sha = sha256(pkg);
        byte[] sig = MlDsa87.signRaw(sk, text(VERSION, file, sha));
        Arrays.fill(sk, (byte) 0);
        Path o = pkg.resolveSibling(file + ".sig");
        Files.writeString(o, Json.write(Stream.map("v", 1L, "product", PRODUCT, "version", VERSION, "file", file, "sha256", sha, "key", QsslCrypto.b64(pk), "sig", QsslCrypto.b64(sig))));
        return o;
    }

    private static byte[] crypt(int mode, char[] pass, byte[] salt, byte[] iv, String aad, byte[] in) throws Exception {
        byte[] k = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(new PBEKeySpec(pass, salt, ITER, 256)).getEncoded();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        Arrays.fill(k, (byte) 0);
        return c.doFinal(in);
    }
}

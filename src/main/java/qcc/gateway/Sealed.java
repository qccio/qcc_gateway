package qcc.gateway;

import qcc.auth.crypto.Sha3;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/**
 * 绑定本机 + 碎片化封存（沿用 qccname NodeKeyVault 的做法，泛化为任意字节）。
 *
 *   K   = HKDF-SHA3-256(ikm = 本机标识, salt = 随机 32 字节, info = "QMK1|" + label)
 *   本机标识：Linux /etc/machine-id；Windows MachineGuid；macOS IOPlatformUUID
 *   密文 = AES-256-GCM(K, iv 随机 12 字节, aad = "QMK1|" + label, 明文)
 *   密文切 4 片，每片用独立随机掩码异或，写进 dir 下随机文件名的 .bin；盐和 iv 单独一片。
 *   拷到别的机器上解不开；只拷走部分碎片也还原不了。
 *
 * 边界：这是提高门槛，不是绝对安全 —— 拿到本机 root 并愿意转储内存的攻击者仍能取得明文。
 * 重装系统（本机标识改变）后封存失效，需重新放入导入文件。SSD 上覆写不保证物理擦除。
 */
public final class Sealed {

    private static final int SHARDS = 4;
    private static final byte[] MAGIC = "QMK1".getBytes(StandardCharsets.US_ASCII);
    private static final byte KIND_META = 0, KIND_DATA = 1;
    private static final SecureRandom RND = new SecureRandom();

    private Sealed() {}

    public static boolean exists(Path dir, String label) throws IOException {
        byte[] tag = Sha3.hash(label.getBytes(StandardCharsets.UTF_8));
        for (Path p : list(dir)) { Shard s = read(p); if (s != null && Arrays.equals(s.tag, tag)) return true; }
        return false;
    }

    public static void seal(Path dir, String label, byte[] plain) throws IOException {
        Files.createDirectories(dir);
        restrict(dir, true);
        byte[] salt = random(32), iv = random(12), key = deriveKey(salt, label), ct;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad(label));
            ct = c.doFinal(plain);
        } catch (Exception e) {
            throw new IllegalStateException("封存加密失败", e);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        byte[] tag = Sha3.hash(label.getBytes(StandardCharsets.UTF_8));
        List<Path> old = new ArrayList<>();
        for (Path p : list(dir)) { Shard s = read(p); if (s != null && Arrays.equals(s.tag, tag)) old.add(p); }
        ByteBuffer meta = ByteBuffer.allocate(32 + 12 + 4).put(salt).put(iv).putInt(ct.length);
        write(dir, tag, KIND_META, 0, meta.array());
        int per = (ct.length + SHARDS - 1) / SHARDS;
        for (int i = 0; i < SHARDS; i++) {
            int from = Math.min(ct.length, i * per), to = Math.min(ct.length, from + per);
            write(dir, tag, KIND_DATA, i, Arrays.copyOfRange(ct, from, to));
        }
        for (Path p : old) wipe(p);
    }

    /** 还原；解不开时抛 IllegalStateException（附原因）。调用方负责清零返回值。 */
    public static byte[] unseal(Path dir, String label, String reimportHint) throws IOException {
        byte[] tag = Sha3.hash(label.getBytes(StandardCharsets.UTF_8));
        byte[] meta = null;
        TreeMap<Integer, byte[]> parts = new TreeMap<>();
        for (Path p : list(dir)) {
            Shard s = read(p);
            if (s == null || !Arrays.equals(s.tag, tag)) continue;
            if (s.kind == KIND_META) meta = s.data; else parts.put(s.index, s.data);
        }
        if (meta == null || parts.size() != SHARDS) throw new IllegalStateException("封存不完整（" + dir + "）：" + reimportHint);
        ByteBuffer mb = ByteBuffer.wrap(meta);
        byte[] salt = new byte[32], iv = new byte[12];
        mb.get(salt).get(iv);
        int len = mb.getInt();
        ByteArrayOutputStream ct = new ByteArrayOutputStream();
        for (byte[] d : parts.values()) ct.write(d);
        if (ct.size() != len) throw new IllegalStateException("封存长度不符：" + reimportHint);
        byte[] key = deriveKey(salt, label);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad(label));
            return c.doFinal(ct.toByteArray());
        } catch (javax.crypto.AEADBadTagException e) {
            throw new IllegalStateException("封存无法解开：本机标识已改变（重装系统 / 换机器）或文件被改动。" + reimportHint);
        } catch (Exception e) {
            throw new IllegalStateException("解封失败", e);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    // ── 碎片文件：MAGIC(4) | tag(32) | kind(1) | index(1) | len(4) | mask(32) | data XOR stream(mask) ──

    private record Shard(byte[] tag, byte kind, int index, byte[] data) {}

    private static void write(Path dir, byte[] tag, byte kind, int index, byte[] data) throws IOException {
        byte[] mask = random(32), masked = xorStream(data, mask);
        ByteBuffer b = ByteBuffer.allocate(4 + 32 + 1 + 1 + 4 + 32 + masked.length);
        b.put(MAGIC).put(tag).put(kind).put((byte) index).putInt(masked.length).put(mask).put(masked);
        Path f;
        do { f = dir.resolve(Sha3.toHex(random(8)) + ".bin"); } while (Files.exists(f));
        Files.write(f, b.array(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.SYNC);
        restrict(f, false);
    }

    private static Shard read(Path f) {
        try {
            ByteBuffer b = ByteBuffer.wrap(Files.readAllBytes(f));
            byte[] m = new byte[4];
            b.get(m);
            if (!Arrays.equals(m, MAGIC)) return null;
            byte[] tag = new byte[32];
            b.get(tag);
            byte kind = b.get();
            int index = b.get() & 0xff, len = b.getInt();
            byte[] mask = new byte[32];
            b.get(mask);
            if (len != b.remaining()) return null;
            byte[] masked = new byte[len];
            b.get(masked);
            return new Shard(tag, kind, index, xorStream(masked, mask));
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] xorStream(byte[] in, byte[] mask) {
        byte[] out = new byte[in.length];
        int ctr = 0;
        for (int off = 0; off < in.length; off += 32, ctr++) {
            byte[] ks = Sha3.hash(mask, ByteBuffer.allocate(4).putInt(ctr).array());
            for (int i = 0; i < 32 && off + i < in.length; i++) out[off + i] = (byte) (in[off + i] ^ ks[i]);
        }
        return out;
    }

    private static List<Path> list(Path dir) throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(dir)) return out;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "*.bin")) { for (Path p : ds) out.add(p); }
        return out;
    }

    private static byte[] deriveKey(byte[] salt, String label) {
        byte[] ikm = MachineId.read();
        try {
            byte[] prk = hmac(salt, ikm);
            byte[] t1 = hmac(prk, cat(("QMK1|" + label).getBytes(StandardCharsets.UTF_8), new byte[]{1}));
            Arrays.fill(prk, (byte) 0);
            return t1;
        } finally {
            Arrays.fill(ikm, (byte) 0);
        }
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA3-256");
            m.init(new SecretKeySpec(key, "HmacSHA3-256"));
            return m.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA3-256 不可用", e);
        }
    }

    private static byte[] aad(String label) { return ("QMK1|" + label).getBytes(StandardCharsets.UTF_8); }

    private static byte[] random(int n) { byte[] b = new byte[n]; RND.nextBytes(b); return b; }

    private static byte[] cat(byte[] a, byte[] b) {
        byte[] o = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, o, a.length, b.length);
        return o;
    }

    /** 销毁某个 label 的全部碎片（覆写后删除），返回删除的文件数。防御机制自毁时用。 */
    public static int destroy(Path dir, String label) {
        byte[] tag = Sha3.hash(label.getBytes(StandardCharsets.UTF_8));
        int n = 0;
        try {
            for (Path p : list(dir)) {
                Shard s = read(p);
                if (s != null && Arrays.equals(s.tag, tag)) { wipe(p); n++; }
            }
        } catch (IOException ignored) { }
        return n;
    }

    /** 覆写后删除。 */
    public static void wipe(Path f) {
        try {
            long n = Files.size(f);
            try (RandomAccessFile raf = new RandomAccessFile(f.toFile(), "rw")) {
                byte[] buf = new byte[8192];
                for (long off = 0; off < n; off += buf.length) {
                    RND.nextBytes(buf);
                    raf.write(buf, 0, (int) Math.min(buf.length, n - off));
                }
                raf.getFD().sync();
            }
        } catch (IOException ignored) { }
        try { Files.deleteIfExists(f); } catch (IOException e) {
            System.err.println("⚠ 无法删除 " + f + "，请手工删除：" + e.getMessage());
        }
    }

    private static void restrict(Path p, boolean dir) {
        try { Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(dir ? "rwx------" : "rw-------")); }
        catch (UnsupportedOperationException | IOException ignored) { }
    }

    /** 操作系统的机器标识（重装系统才会改变）。取不到时拒绝封存，不退回到可拷贝的文件。 */
    public static final class MachineId {
        /** 仅自测使用：非空时直接使用。 */
        public static volatile byte[] testOverride;

        static byte[] read() {
            if (testOverride != null) return testOverride.clone();
            String os = System.getProperty("os.name", "").toLowerCase();
            String id = null;
            try {
                if (os.contains("win")) id = grep(run("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"), "MachineGuid");
                else if (os.contains("mac")) id = grep(run("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"), "IOPlatformUUID");
                else for (String f : new String[]{"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
                    Path p = Path.of(f);
                    if (Files.isRegularFile(p)) { id = Files.readString(p).strip(); if (!id.isEmpty()) break; }
                }
            } catch (Exception ignored) { }
            if (id == null || id.isBlank())
                throw new IllegalStateException("读取不到本机标识（Linux /etc/machine-id、Windows MachineGuid、macOS IOPlatformUUID），无法封存");
            return ("qccmainkey-machine|" + id.strip()).getBytes(StandardCharsets.UTF_8);
        }

        private static String run(String... cmd) throws Exception {
            Process pr = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            byte[] out = pr.getInputStream().readAllBytes();
            pr.waitFor(10, TimeUnit.SECONDS);
            return new String(out, StandardCharsets.UTF_8);
        }

        private static String grep(String text, String key) {
            for (String line : text.split("\\R")) {
                if (!line.contains(key)) continue;
                String v = line.substring(line.indexOf(key) + key.length()).replace("\"", "").replace("=", " ").strip();
                String[] parts = v.split("\\s+");
                return parts[parts.length - 1];
            }
            return null;
        }
    }
}

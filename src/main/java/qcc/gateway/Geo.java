package qcc.gateway;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * IP → 国家，离线查询，不把任何 IP 发给第三方。数据是 jar 里的 geo.bin.gz：按起点排序的地址段（IPv6 只取前 64 位）。
 * 数据来源：DB-IP.com（IP to Country Lite，CC BY 4.0）。只供参考：数据中心与 VPN 的 IP 经常登记在别的国家。
 *
 * 更新数据（deploy/geo.sh 会调用）：java Geo.java v4-num.csv v6-num.csv geo.bin.gz     每行：起点,终点,国家代码（数字形式）
 */
public final class Geo {
    private Geo() {}
    private static final int MAGIC = 0x51474531;
    private static int[] s4;
    private static long[] s6;
    private static byte[] c4, c6;
    private static String[] names;

    /** 国家代码，例如 KH；内网或查不到返回空串。 */
    public static String code(String ip) {
        try {
            if (ip == null || !ip.matches("[0-9a-fA-F.:]+")) return "";          // 只接受数字形式，不做域名解析
            InetAddress x = InetAddress.getByName(ip);
            byte[] b = x.getAddress();
            if (x.isSiteLocalAddress() || x.isLoopbackAddress() || x.isLinkLocalAddress() || b.length == 16 && (b[0] & 0xfe) == 0xfc) return "";
            load();
            if (b.length == 4) {
                int i = Arrays.binarySearch(s4, ((b[0] & 0xff) << 24 | (b[1] & 0xff) << 16 | (b[2] & 0xff) << 8 | b[3] & 0xff) ^ Integer.MIN_VALUE);
                if (i < 0) i = -i - 2;
                return i < 0 ? "" : names[c4[i] & 0xff];
            }
            long v = 0;
            for (int i = 0; i < 8; i++) v = v << 8 | b[i] & 0xff;
            int i = Arrays.binarySearch(s6, v ^ Long.MIN_VALUE);
            if (i < 0) i = -i - 2;
            return i < 0 ? "" : names[c6[i] & 0xff];
        } catch (IOException | RuntimeException e) { return ""; }
    }

    /** 中文国家名；查不到返回空串。 */
    public static String country(String ip) {
        String c = code(ip);
        return c.isEmpty() ? "" : Locale.of("", c).getDisplayCountry(Locale.SIMPLIFIED_CHINESE);
    }

    private static synchronized void load() throws IOException {
        if (names != null) return;
        InputStream r = Geo.class.getResourceAsStream("/geo.bin.gz");
        if (r == null) throw new IOException("没有国家数据");
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(new GZIPInputStream(r), 1 << 16))) { read(in); }
    }

    private static void read(DataInputStream in) throws IOException {
        if (in.readInt() != MAGIC) throw new IOException("国家数据格式不对");
        String[] n = new String[in.readUnsignedByte() + 1];
        for (int i = 0; i < n.length; i++) n[i] = in.readUTF();
        int[] a = new int[in.readInt()];
        for (int i = 0; i < a.length; i++) a[i] = in.readInt();
        byte[] ca = in.readNBytes(a.length);
        long[] b = new long[in.readInt()];
        for (int i = 0; i < b.length; i++) b[i] = in.readLong();
        byte[] cb = in.readNBytes(b.length);
        s4 = a; c4 = ca; s6 = b; c6 = cb; names = n;
    }

    // ═══ 生成数据 ═════════════════════════════════════════════════

    public static void main(String[] a) throws Exception {
        if (a.length != 3) { System.err.println("用法：java Geo.java v4-num.csv v6-num.csv geo.bin.gz"); System.exit(2); }
        List<String> cc = new ArrayList<>(List.of(""));
        List<long[]> v4 = ranges(Path.of(a[0]), 0, cc), v6 = ranges(Path.of(a[1]), 64, cc);
        if (v4.size() < 50_000 || v6.size() < 20_000 || cc.size() < 200 || cc.size() > 256) throw new IOException("数据不完整：" + v4.size() + " / " + v6.size() + " / " + cc.size());
        Path tmp = Path.of(a[2] + ".tmp");
        try (DataOutputStream o = new DataOutputStream(new GZIPOutputStream(Files.newOutputStream(tmp), 1 << 16))) {
            o.writeInt(MAGIC);
            o.writeByte(cc.size() - 1);
            for (String c : cc) o.writeUTF(c);
            o.writeInt(v4.size());
            for (long[] r : v4) o.writeInt((int) r[0] ^ Integer.MIN_VALUE);
            for (long[] r : v4) o.writeByte((int) r[1]);
            o.writeInt(v6.size());
            for (long[] r : v6) o.writeLong(r[0] ^ Long.MIN_VALUE);
            for (long[] r : v6) o.writeByte((int) r[1]);
        }
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(new GZIPInputStream(Files.newInputStream(tmp))))) { read(in); }
        // 用几个确定的地址抽查，不对就不替换
        for (String[] t : new String[][]{{"103.197.243.82", "KH"}, {"8.8.8.8", "US"}, {"2001:f40::1", "MY"}, {"2001:fb1::1", "TH"}, {"133.11.0.1", "JP"}}) if (!code(t[0]).equals(t[1])) throw new IOException("抽查不符：" + t[0] + " → " + code(t[0]));
        Files.move(tmp, Path.of(a[2]), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        System.out.println("国家数据：IPv4 " + v4.size() + " 段，IPv6 " + v6.size() + " 段，" + (Files.size(Path.of(a[2])) >> 10) + " KB");
    }

    /** {起点, 国家序号}；段与段之间的空隙写成“未知”，相邻同国合并。 */
    private static List<long[]> ranges(Path f, int shift, List<String> cc) throws IOException {
        List<long[]> r = new ArrayList<>();
        BigInteger next = BigInteger.ZERO, last = BigInteger.valueOf(-1);
        try (BufferedReader in = Files.newBufferedReader(f)) {
            for (String l; (l = in.readLine()) != null; ) {
                String[] p = l.replace("\"", "").split(",");
                if (p.length < 3 || !p[0].matches("\\d+")) continue;
                BigInteger s = new BigInteger(p[0]).shiftRight(shift), e = new BigInteger(p[1]).shiftRight(shift);
                if (s.compareTo(last) < 0) throw new IOException("没有按顺序排列：" + l);
                last = s;
                String c = p[2].strip().toUpperCase(Locale.ROOT);
                if (!c.matches("[A-Z]{2}") || c.equals("ZZ")) c = "";
                if (s.compareTo(next) > 0) add(r, next.longValue(), 0);
                int i = cc.indexOf(c);
                if (i < 0) { i = cc.size(); cc.add(c); }
                add(r, s.longValue(), i);
                next = e.add(BigInteger.ONE);
            }
        }
        add(r, next.longValue(), 0);
        return r;
    }

    private static void add(List<long[]> r, long start, int c) {
        if (!r.isEmpty() && r.getLast()[0] == start) r.removeLast();                                          // 同一个 /64 里的更细划分：后者优先
        if (r.isEmpty() || r.getLast()[1] != c) r.add(new long[]{start, c});
    }
}

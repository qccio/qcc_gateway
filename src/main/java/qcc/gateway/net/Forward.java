package qcc.gateway.net;

import qcc.gateway.GatewayConfig.Target;
import qcc.gateway.link.Err;
import qcc.gateway.link.Stream;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** 把一条流转发到本机应用。http：一条流一个请求，改写来源头；tcp：原样双向转发。 */
final class Forward {
    private Forward() {}

    private static final int MAX_HEAD = 64 * 1024;
    /** 客户端自带的来源类头一律删除：应用信任这些头，不能由外部填写。 */
    private static final Set<String> SPOOF = Set.of("forwarded", "x-real-ip", "x-client-ip", "x-cluster-client-ip", "client-ip", "true-client-ip",
            "cf-connecting-ip", "x-original-forwarded-for", "x-remote-ip", "x-remote-addr", "x-qcc-address");
    private static final Set<String> HOP = Set.of("connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer", "upgrade");

    private static Socket connect(Target t, Stream s) throws Err {
        Socket k = new Socket();
        try {
            k.setTcpNoDelay(true);
            k.connect(new InetSocketAddress(t.host(), t.port()), 5_000);
            s.onReset(() -> close(k));
            return k;
        } catch (IOException e) { close(k); throw new Err(Err.TARGET_UNAVAILABLE, "应用没有响应"); }
    }

    private static void close(Socket k) { try { k.close(); } catch (IOException ignored) { } }

    // ═══ tcp ══════════════════════════════════════════════════════

    static void tcp(Stream s, Target t, java.util.function.LongConsumer bytes) throws Exception {
        try (Socket k = connect(t, s)) {
            s.opened("ok", true);
            Thread up = Thread.ofVirtual().start(() -> {
                try { byte[] b; OutputStream o = k.getOutputStream(); while ((b = s.read()) != null) o.write(b); k.shutdownOutput(); }
                catch (IOException e) { close(k); }
            });
            down(k.getInputStream(), s, bytes);
            s.eof();
            up.join();
        }
    }

    private static void down(InputStream in, Stream s, java.util.function.LongConsumer bytes) throws IOException {
        byte[] b = new byte[16 * 1024];
        int n;
        while ((n = in.read(b)) >= 0) { s.write(b, 0, n); bytes.accept(n); }
    }

    // ═══ http ═════════════════════════════════════════════════════

    /** 服务器太忙：不打扰应用，直接回答 503。浏览器和应用都认识它，知道稍后再来或换一个节点。 */
    static void busy(Stream s) throws Exception {
        s.opened("ok", true);
        byte[] m = ("<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>503</title><body style=\"font-family:sans-serif;text-align:center;padding:15vh 1em\">"
                + "<h1>503</h1><p>The server is busy. Please try again in a moment.</p><p>服务器繁忙，请稍后再试。</p>").getBytes(StandardCharsets.UTF_8);
        s.write(("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\nCache-Control: no-store\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + m.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        s.write(m);
        s.eof();
    }

    static void http(Stream s, Target t, String ip, String addr, String proto, java.util.function.LongConsumer bytes) throws Exception {
        StreamIn in = new StreamIn(s);
        s.opened("ok", true);
        Head h = Head.read(in);
        String req = h.build(ip, addr, proto, t.site());
        try (Socket k = connect(t, s)) {
            OutputStream o = k.getOutputStream();
            o.write(req.getBytes(StandardCharsets.ISO_8859_1));
            o.flush();
            if (h.upgrade != null) { upgrade(s, in, k, bytes); return; }
            Thread.ofVirtual().start(() -> {
                boolean ok = true;
                try { h.body(in, o); o.flush(); } catch (Err e) { s.reset(e.code, e.getMessage()); return; } catch (IOException e) { ok = false; }
                // 请求体之后的多余字节（夹带的第二个请求）直接丢弃，绝不发给应用
                try { while (s.read() != null) { } } catch (IOException ignored) { }
            });
            down(k.getInputStream(), s, bytes);
            s.eof();
        }
    }

    /** 只有应用回应 101 之后，客户端后续字节才会转给应用。 */
    private static void upgrade(Stream s, StreamIn in, Socket k, java.util.function.LongConsumer bytes) throws IOException {
        InputStream r = k.getInputStream();
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int c;
        while (head.size() < 12 && (c = r.read()) >= 0) head.write(c);
        String st = head.toString(StandardCharsets.ISO_8859_1);
        s.write(head.toByteArray());
        if (st.matches("HTTP/1\\.1 101")) Thread.ofVirtual().start(() -> {
            try { byte[] b = new byte[16 * 1024]; int n; OutputStream o = k.getOutputStream(); while ((n = in.read(b)) >= 0) o.write(b, 0, n); k.shutdownOutput(); }
            catch (IOException e) { close(k); }
        });
        down(r, s, bytes);
        s.eof();
    }

    /** 请求头。解析从严：任何含糊的写法都拒绝，避免网关与应用理解不一致（请求走私）。 */
    private static final class Head {
        String line, upgrade;
        final List<String[]> hs = new ArrayList<>();
        long length;
        boolean chunked;

        static Head read(StreamIn in) throws IOException, Err {
            Head h = new Head();
            int[] left = {MAX_HEAD};
            h.line = line(in, left);
            if (!h.line.matches("(?!CONNECT )[A-Z]{1,20} (/[\\x21-\\x7e]*|\\*) HTTP/1\\.1")) throw bad("请求行无效");
            String l;
            int host = 0;
            String cl = null, te = null, conn = "";
            while (!(l = line(in, left)).isEmpty()) {
                int i = l.indexOf(':');
                if (i < 1 || !l.substring(0, i).matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) throw bad("请求头无效");
                String n = l.substring(0, i), v = l.substring(i + 1).strip(), k = n.toLowerCase(Locale.ROOT);
                switch (k) {
                    case "host" -> host++;
                    case "content-length" -> { if (cl != null) throw bad("重复的 Content-Length"); cl = v; }
                    case "transfer-encoding" -> { if (te != null) throw bad("重复的 Transfer-Encoding"); te = v; }
                    case "connection" -> conn += "," + v.toLowerCase(Locale.ROOT);
                    case "upgrade" -> h.upgrade = v;
                    default -> { }
                }
                h.hs.add(new String[]{n, v});
            }
            if (host != 1) throw bad("Host 必须有且只有一个");
            if (cl != null && te != null) throw bad("Content-Length 与 Transfer-Encoding 不能同时出现");
            if (cl != null) { if (!cl.matches("\\d{1,18}")) throw bad("Content-Length 无效"); h.length = Long.parseLong(cl); }
            if (te != null) { if (!te.equalsIgnoreCase("chunked")) throw bad("不支持的 Transfer-Encoding"); h.chunked = true; }
            Set<String> named = new HashSet<>();
            for (String x : conn.split(",")) named.add(x.strip());
            if (!named.contains("upgrade")) h.upgrade = null;
            if (h.upgrade != null && (h.chunked || h.length > 0)) throw bad("升级请求不能带正文");
            // Connection 里点名的头只在本跳有效；但不允许借此删掉影响正文长度的头
            named.removeAll(Set.of("", "close", "keep-alive", "upgrade"));
            if (named.contains("content-length") || named.contains("transfer-encoding") || named.contains("host")) throw bad("Connection 无效");
            h.hs.removeIf(x -> {
                String k = x[0].toLowerCase(Locale.ROOT), d = k.replace('_', '-');       // 部分应用把下划线与连字符视为相同
                return SPOOF.contains(d) || d.startsWith("x-forwarded-") || HOP.contains(k) || named.contains(k);
            });
            return h;
        }

        String build(String ip, String addr, String proto, String site) {
            StringBuilder b = new StringBuilder(line).append("\r\n");
            for (String[] x : hs) b.append(x[0]).append(": ").append(!site.isEmpty() && x[0].equalsIgnoreCase("host") ? site : x[1]).append("\r\n");
            b.append("X-Forwarded-For: ").append(ip).append("\r\nX-Real-IP: ").append(ip).append("\r\nX-Forwarded-Proto: ").append(proto).append("\r\n");
            if (addr != null) b.append("X-QCC-Address: ").append(addr).append("\r\n");
            if (upgrade != null) b.append("Connection: Upgrade\r\nUpgrade: ").append(upgrade).append("\r\n\r\n");
            else b.append("Connection: close\r\n\r\n");
            return b.toString();
        }

        /** 按声明的长度转发正文；分块正文逐块校验后重新编码。 */
        void body(StreamIn in, OutputStream o) throws IOException, Err {
            if (!chunked) { copy(in, o, length); return; }
            while (true) {
                String sz = line(in, new int[]{1024});
                int semi = sz.indexOf(';');
                if (semi >= 0) sz = sz.substring(0, semi).strip();
                if (!sz.matches("[0-9a-fA-F]{1,15}")) throw bad("分块长度无效");
                long n = Long.parseLong(sz, 16);
                o.write((Long.toHexString(n) + "\r\n").getBytes(StandardCharsets.US_ASCII));
                if (n == 0) { int[] left = {8192}; while (!line(in, left).isEmpty()) { } o.write("\r\n".getBytes(StandardCharsets.US_ASCII)); return; }   // 尾部头不转发
                copy(in, o, n);
                if (!line(in, new int[]{8}).isEmpty()) throw bad("分块结尾无效");
                o.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            }
        }

        private static void copy(StreamIn in, OutputStream o, long n) throws IOException, Err {
            byte[] b = new byte[16 * 1024];
            while (n > 0) { int k = in.read(b, 0, (int) Math.min(b.length, n)); if (k < 0) throw bad("请求正文不完整"); o.write(b, 0, k); n -= k; }
        }

        private static String line(StreamIn in, int[] left) throws IOException, Err {
            StringBuilder b = new StringBuilder();
            while (true) {
                int c = in.read();
                if (c < 0) throw bad("请求不完整");
                if (--left[0] < 0) throw bad("请求头过长");
                if (c == '\r') { if (in.read() != '\n') throw bad("换行无效"); return b.toString(); }
                if (c == '\n' || c == 0 || (c < 0x20 && c != '\t') || c == 0x7f) throw bad("请求头含控制字符");
                b.append((char) c);
            }
        }

        private static Err bad(String m) { return new Err(Err.BAD_MESSAGE, "HTTP " + m); }
    }

    /** 把流当作 InputStream 读。 */
    static final class StreamIn extends InputStream {
        private final Stream s;
        private byte[] b = new byte[0];
        private int p;
        StreamIn(Stream s) { this.s = s; }
        private boolean fill() throws IOException { while (p == b.length) { byte[] n = s.read(); if (n == null) return false; b = n; p = 0; } return true; }
        @Override public int read() throws IOException { return fill() ? b[p++] & 0xff : -1; }
        @Override public int read(byte[] o, int off, int len) throws IOException {
            if (len == 0) return 0;
            if (!fill()) return -1;
            int n = Math.min(len, b.length - p);
            System.arraycopy(b, p, o, off, n);
            p += n;
            return n;
        }
    }
}

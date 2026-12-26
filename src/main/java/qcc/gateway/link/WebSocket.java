package qcc.gateway.link;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 浏览器入口：浏览器不能直接使用 TCP，所以用 WebSocket 承载同样的 QCC-SSL 字节流。
 * WebSocket 只负责搬运，不提供任何安全性；身份核对与加密全部由里面的 QCC-SSL 完成。
 */
public final class WebSocket {
    private WebSocket() {}

    /** 请求路径固定，其他路径一律不升级。 */
    public static final String PATH = "/qssl";
    private static final int MAX_HEAD = 8 * 1024, MAX_FRAME = 1 << 20;
    private static final String HELP = "This port speaks QCC-SSL (post-quantum). Open it with Qcc_term or the QCC-SSL browser extension.\n"
            + "这个端口只接受 QCC-SSL 连接，请使用 Qcc_term 或 QCC-SSL 浏览器插件。\n";

    /** first = 已读到的前几个字节（以 "GET " 开头）。返回承载 QCC-SSL 的通道；不是升级请求时回答说明并返回 null。 */
    public static Link accept(Link l, byte[] first) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(first);
        int tail = 0;                                   // 已连续匹配 \r\n\r\n 的字节数
        while (tail < 4) {
            int c = l.in.read();
            if (c < 0) throw new EOFException();
            b.write(c);
            if (b.size() > MAX_HEAD) throw new IOException("请求头过长");
            tail = c == (tail % 2 == 0 ? '\r' : '\n') ? tail + 1 : c == '\r' ? 1 : 0;
        }
        String[] lines = b.toString(StandardCharsets.ISO_8859_1).split("\r\n");
        Map<String, String> h = new HashMap<>();
        for (int i = 1; i < lines.length; i++) { int p = lines[i].indexOf(':'); if (p > 0) h.put(lines[i].substring(0, p).toLowerCase(Locale.ROOT), lines[i].substring(p + 1).strip()); }
        String key = h.getOrDefault("sec-websocket-key", "");
        if (!lines[0].equals("GET " + PATH + " HTTP/1.1") || !"websocket".equalsIgnoreCase(h.get("upgrade")) || !"13".equals(h.get("sec-websocket-version")) || !key.matches("[A-Za-z0-9+/]{22}==")) {
            byte[] m = HELP.getBytes(StandardCharsets.UTF_8);
            l.out.write(("HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " + m.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            l.out.write(m);
            return null;
        }
        String ok;
        try { ok = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII))); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IOException(e); }
        l.out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + ok + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        Out out = new Out(l.out);
        return new Link(l.ch, new DataInputStream(new In(l.in, out)), out, l.ip);
    }

    /** 每次 write 发成一个二进制帧。 */
    private static final class Out extends OutputStream {
        private final OutputStream o;
        Out(OutputStream o) { this.o = o; }
        @Override public void write(int b) throws IOException { frame(2, new byte[]{(byte) b}, 0, 1); }
        @Override public void write(byte[] b, int off, int n) throws IOException { if (n > 0) frame(2, b, off, n); }
        synchronized void frame(int op, byte[] b, int off, int n) throws IOException {
            int h = n < 126 ? 2 : n < 65536 ? 4 : 10;
            byte[] f = new byte[h + n];
            f[0] = (byte) (0x80 | op);
            if (h == 2) f[1] = (byte) n;
            else if (h == 4) { f[1] = 126; f[2] = (byte) (n >> 8); f[3] = (byte) n; }
            else { f[1] = 127; for (int i = 0; i < 4; i++) f[6 + i] = (byte) (n >> (24 - 8 * i)); }
            System.arraycopy(b, off, f, h, n);
            o.write(f);
        }
    }

    /** 去掉帧头与掩码，还原成连续的字节流。 */
    private static final class In extends InputStream {
        private final DataInputStream in;
        private final Out out;
        private final byte[] mask = new byte[4];
        private int left, pos;
        private boolean end;
        In(DataInputStream in, Out out) { this.in = in; this.out = out; }

        /** 准备好下一个数据帧；false = 对方已关闭。 */
        private boolean next() throws IOException {
            while (left == 0) {
                if (end) return false;
                int a = in.read();
                if (a < 0) { end = true; return false; }
                int b = in.readUnsignedByte(), op = a & 0x0f;
                if ((a & 0x70) != 0 || (b & 0x80) == 0) throw new IOException("WebSocket 帧无效");
                long n = b & 0x7f;
                if (n == 126) n = in.readUnsignedShort(); else if (n == 127) n = in.readLong();
                boolean control = op >= 8;
                if (n < 0 || n > (control ? 125 : MAX_FRAME) || (control && (a & 0x80) == 0)) throw new IOException("WebSocket 帧长度无效");
                in.readFully(mask);
                pos = 0;
                if (!control) { if (op != 0 && op != 2) throw new IOException("只接受二进制帧"); left = (int) n; continue; }
                byte[] p = new byte[(int) n];
                in.readFully(p);
                for (int i = 0; i < p.length; i++) p[i] ^= mask[i & 3];
                if (op == 8) { end = true; try { out.frame(8, p, 0, Math.min(2, p.length)); } catch (IOException ignored) { } }
                else if (op == 9) out.frame(10, p, 0, p.length);
                else if (op != 10) throw new IOException("WebSocket 帧类型无效");
            }
            return true;
        }
        @Override public int read() throws IOException { byte[] b = new byte[1]; return read(b, 0, 1) < 0 ? -1 : b[0] & 0xff; }
        @Override public int read(byte[] b, int off, int n) throws IOException {
            if (n == 0) return 0;
            if (!next()) return -1;
            int k = in.read(b, off, Math.min(n, left));
            if (k < 0) { end = true; return -1; }
            for (int i = 0; i < k; i++) b[off + i] ^= mask[pos++ & 3];
            left -= k;
            return k;
        }
    }
}

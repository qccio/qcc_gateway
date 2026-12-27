package qcc.gateway.net;

import qcc.auth.ssl.QsslStream;
import qcc.gateway.GatewayConfig;
import qcc.gateway.Log;
import qcc.gateway.link.Err;
import qcc.gateway.link.Stream;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 中转：替登录的客户端连接另一台服务器的 QCC-SSL 端口（例如只有 IPv4 的电脑访问只有 IPv6 的服务器）。
 * 客户端在这条流里与目标直接握手，本机只经手密文：看不到内容，也冒充不了目标。
 *
 * 防止被当成通用代理或跳板：
 *   必须用证书登录，匿名不行；双向逐帧核对 QCC-SSL 外层格式，目标没有以 QCC-SSL 应答之前最多只发一条握手消息；
 *   不连接本机、内网与 1024 以下的端口；限制每个证书的并发数、频率和带宽。
 */
final class Relay {
    private static final Log log = new Log("中转");
    static final int PER_USER = 16, TOTAL = 512, PER_MINUTE = 60;
    private static final int MAX_HELLO = 16 * 1024, FIRST_MS = 15_000, IDLE_MS = 120_000;

    private static final class User { int open; long free; final ArrayDeque<Long> recent = new ArrayDeque<>(); }

    private final GatewayConfig cfg;
    private final Map<String, User> users = new ConcurrentHashMap<>();
    private final AtomicInteger total = new AtomicInteger();

    Relay(GatewayConfig cfg) { this.cfg = cfg; }

    boolean allowed(String addr) {
        return addr != null && switch (cfg.relayMode) { case "open" -> true; case "list" -> cfg.relayAccess.contains(addr); default -> false; };
    }

    void open(Stream s, String addr, String host, long port) throws Exception {
        if (!allowed(addr)) throw new Err(Err.TARGET_NOT_ALLOWED, "目标不存在或不允许");
        if (host.length() > 253 || !host.matches("[0-9A-Za-z.:-]+") || port < 1024 || port > 65535) throw new Err(Err.BAD_MESSAGE, "中转的地址或端口无效（端口不能小于 1024）");
        User u = enter(addr);
        long t0 = System.currentTimeMillis();
        AtomicLong bytes = new AtomicLong();
        String end = "";
        try (Socket k = connect(host, (int) port)) {
            log.info(addr + " → " + k.getInetAddress().getHostAddress() + ":" + port);
            s.onReset(() -> close(k));
            s.opened("ok", true);
            pump(s, k, n -> { bytes.addAndGet(n); pace(u, n); });
        } catch (Err e) { end = "：" + e.getMessage(); throw e; } finally {
            leave(addr, u);
            if (bytes.get() > 0) log.info(addr + " 结束，" + (System.currentTimeMillis() - t0) / 1000 + " 秒，" + bytes.get() / 1024 + " KB" + end);
        }
    }

    // ═══ 目标地址 ═════════════════════════════════════════════════

    /** 只解析一次，核对与连接用的是同一个 IP，域名中途改指向也绕不过去。 */
    private Socket connect(String host, int port) throws Err {
        InetAddress[] all;
        try { all = InetAddress.getAllByName(host); } catch (java.net.UnknownHostException | SecurityException e) { throw new Err(Err.TARGET_UNAVAILABLE, "中转服务器查不到这个域名"); }
        boolean any = false;
        List<InetAddress> own = NetServer.addresses();
        for (int i = 0; i < Math.min(all.length, 4); i++) {
            InetAddress a = all[i];
            if (a.isLoopbackAddress() || a.isAnyLocalAddress()) continue;
            boolean listed = GatewayConfig.split(cfg.allowTargets).contains((a instanceof Inet4Address ? a.getHostAddress() : "[" + a.getHostAddress() + "]") + ":" + port);
            if (!listed && (!isPublic(a) || own.contains(a))) continue;
            any = true;
            Socket k = new Socket();
            try { k.setTcpNoDelay(true); k.connect(new InetSocketAddress(a, port), 5_000); return k; } catch (IOException e) { close(k); }
        }
        throw any ? new Err(Err.TARGET_UNAVAILABLE, "中转服务器连不上目标") : new Err(Err.TARGET_NOT_ALLOWED, "不能中转到这个地址（本机或内网）");
    }

    static boolean isPublic(InetAddress x) {
        byte[] b = x.getAddress();
        int a = b[0] & 255, c = b[1] & 255;
        if (b.length == 4) return !(a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && c >= 64 && c < 128) || (a == 169 && c == 254) || (a == 172 && c >= 16 && c < 32)
                || (a == 192 && (c == 168 || (c == 0 && (b[2] == 0 || b[2] == 2)))) || (a == 198 && (c == 18 || c == 19 || (c == 51 && b[2] == 100))) || (a == 203 && c == 0 && b[2] == 113));
        if ((a & 0xe0) != 0x20) return false;                                      // 只有 2000::/3 是公网
        if (a == 0x20 && c == 0x02) return false;                                  // 6to4 里可以藏内网 IPv4
        return !(a == 0x20 && c == 0x01 && ((b[2] == 0 && b[3] == 0) || (b[2] == 0x0d && (b[3] & 255) == 0xb8)));   // Teredo、文档用地址
    }

    // ═══ 转发 ═════════════════════════════════════════════════════

    private interface Count { void add(int n); }

    private static void pump(Stream s, Socket k, Count c) throws Exception {
        CompletableFuture<Boolean> answered = new CompletableFuture<>();
        Thread up = Thread.ofVirtual().start(() -> {
            try {
                DataInputStream in = new DataInputStream(new java.io.BufferedInputStream(new Forward.StreamIn(s), 32 * 1024));
                OutputStream o = k.getOutputStream();
                if (!java.util.Arrays.equals(in.readNBytes(QsslStream.PREFACE.length), QsslStream.PREFACE)) throw new IOException("不是 QCC-SSL");
                QsslStream.Outer h = QsslStream.readOuter(in, MAX_HELLO);
                if (h.type() != QsslStream.CLIENT_HELLO && h.type() != QsslStream.RESUME_HELLO) throw new IOException("不是 QCC-SSL");
                o.write(QsslStream.PREFACE);
                o.write(QsslStream.outer(h.type(), h.body()));
                if (!answered.get(FIRST_MS + 5_000, TimeUnit.MILLISECONDS)) return;
                while (true) send(QsslStream.readOuter(in, QsslStream.MAX_OUTER), c, o::write);
            } catch (Exception e) { close(k); }                                     // 含客户端正常结束
        });
        try {
            DataInputStream in = new DataInputStream(new java.io.BufferedInputStream(k.getInputStream(), 64 * 1024));
            k.setSoTimeout(FIRST_MS);
            QsslStream.Outer f;
            try { f = QsslStream.readOuter(in, 1 + 64 * 1024); } catch (SocketTimeoutException e) { throw new Err(Err.TARGET_UNAVAILABLE, "目标没有应答"); }
            catch (IOException e) { throw new Err(Err.TARGET_UNAVAILABLE, "目标没有以 QCC-SSL 应答"); }
            if (f.type() != QsslStream.SERVER_HELLO && f.type() != QsslStream.RESUME_ACCEPT && f.type() != QsslStream.ERROR) throw new Err(Err.TARGET_UNAVAILABLE, "目标没有以 QCC-SSL 应答");
            s.write(QsslStream.outer(f.type(), f.body()));
            answered.complete(true);
            k.setSoTimeout(IDLE_MS);                                               // 正常的连接每 20 秒有一次心跳
            try { while (true) send(QsslStream.readOuter(in, QsslStream.MAX_OUTER), c, s::write); } catch (IOException ignored) { }
            s.eof();
        } finally { answered.complete(false); close(k); up.join(2_000); }
    }

    private interface Out { void write(byte[] b) throws IOException; }

    private static void send(QsslStream.Outer f, Count c, Out o) throws IOException {
        if (f.type() != QsslStream.RECORD && f.type() != QsslStream.ERROR) throw new IOException("不是 QCC-SSL 记录");
        c.add(f.body().length + 5);
        o.write(QsslStream.outer(f.type(), f.body()));
    }

    private static void close(Socket k) { try { k.close(); } catch (IOException ignored) { } }

    // ═══ 限额 ═════════════════════════════════════════════════════

    private User enter(String addr) throws Err {
        if (total.incrementAndGet() > TOTAL) { total.decrementAndGet(); throw new Err(Err.OVERLOADED, "中转服务器繁忙", 5_000); }
        String[] no = {null};
        User r = users.compute(addr, (k, v) -> {
            User u = v == null ? new User() : v;
            long now = System.currentTimeMillis();
            while (!u.recent.isEmpty() && now - u.recent.peek() > 60_000) u.recent.poll();
            if (u.open >= PER_USER) no[0] = "这张证书同时使用的中转连接过多";
            else if (u.recent.size() >= PER_MINUTE) no[0] = "中转请求过于频繁，请稍后再试";
            else { u.open++; u.recent.add(now); }
            return u;
        });
        if (no[0] != null) { total.decrementAndGet(); throw new Err(Err.LIMIT, no[0]); }
        return r;
    }

    private void leave(String addr, User x) {
        total.decrementAndGet();
        users.compute(addr, (k, u) -> { x.open--; return u; });
        long now = System.currentTimeMillis();
        for (String a : users.keySet()) users.computeIfPresent(a, (k, u) -> u.open == 0 && (u.recent.isEmpty() || now - u.recent.peekLast() > 60_000) ? null : u);
    }

    /** 每个证书合计的带宽上限，允许半秒突发。 */
    private void pace(User u, int n) {
        if (cfg.relayMbps == 0) return;
        long wait;
        synchronized (u) {
            long now = System.nanoTime();
            u.free = Math.max(u.free, now - 500_000_000L) + n * 8_000L / cfg.relayMbps;
            wait = u.free - now;
        }
        if (wait > 1_000_000) try { Thread.sleep(wait / 1_000_000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}

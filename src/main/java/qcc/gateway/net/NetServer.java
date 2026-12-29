package qcc.gateway.net;

import qcc.auth.ssl.QsslStream;
import qcc.gateway.GatewayConfig;
import qcc.gateway.GatewayConfig.Target;
import qcc.gateway.Guard;
import qcc.gateway.Log;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;
import qcc.gateway.link.WebSocket;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 网络进程：唯一监听公网的部分，以低权限用户运行，只持有 nodeId 私钥。
 *   nodeId  → 本进程完成握手，按目标名转发到本机应用；
 *   adminId → 原样把密文转给管理进程（本进程看不到内容，也冒充不了 adminId）。
 */
public final class NetServer implements Handshake.Auth {
    private static final Log log = new Log("网络");
    private static final int PENDING_PER_IP = 8, ADMIN_TOTAL = 64, ADMIN_PER_IP = 16;
    /** 还没登录完的管理连接：每个来源 4 条；没有登录成功过的来源合计 32 条，维护者用过的来源不占这个名额。 */
    private static final int LOGIN_PER_IP = 4, LOGIN_STRANGERS = 32;
    /** 每个来源每分钟的握手次数；不在任何名单里的访客每个来源 64 条连接，合计不超过 maxConnections 的一半。 */
    private static final int HELLO_PER_MINUTE = 60, VISITOR_PER_IP = 64;
    /** 访客多久没有打开网页就断开。 */
    public long visitorIdleMs = 300_000;
    private final GatewayConfig cfg;
    private final Handshake.Identity me;
    private final String adminId;
    private final Path adminSock;
    private final Handshake.Resumes resumes;
    private final Relay relay;
    private final Map<String, Integer> pending = new ConcurrentHashMap<>(), admins = new ConcurrentHashMap<>(), logins = new ConcurrentHashMap<>(), visitors = new ConcurrentHashMap<>();
    private final AtomicInteger all = new AtomicInteger(), nodes = new AtomicInteger(), adminCount = new AtomicInteger(), loginCount = new AtomicInteger(), visitorCount = new AtomicInteger();
    public final Guard guard = new Guard(null);
    private final Map<Handshake.Accepted, Boolean> live = new ConcurrentHashMap<>();

    public NetServer(GatewayConfig cfg, Handshake.Identity me, String adminId, Path adminSock) {
        this.cfg = cfg; this.me = me; this.adminId = adminId; this.adminSock = adminSock;
        this.resumes = new Handshake.Resumes(cfg.sessionResume);
        this.relay = new Relay(cfg);
    }

    /** 阻塞。 */
    public void run() throws IOException {
        ServerSocketChannel srv = ServerSocketChannel.open();
        srv.setOption(StandardSocketOptions.SO_REUSEADDR, true);
        srv.bind(new InetSocketAddress(cfg.bind, cfg.port), 512);
        log.info("监听 " + cfg.bind + ":" + cfg.port + "，转发目标：" + (cfg.targets.isEmpty() ? "无" : String.join(", ", cfg.targets.keySet())) + "，中转：" + switch (cfg.relayMode) { case "open" -> "开放"; case "list" -> "名单 " + cfg.relayAccess.size() + " 个"; default -> "关闭"; });
        Thread.ofPlatform().daemon(true).name("expire").start(this::expire);
        if (cfg.targets.values().stream().anyMatch(t -> t.listen() != 0)) Thread.ofPlatform().daemon(true).name("map").start(this::maps);
        Thread.ofPlatform().daemon(true).name("guard").start(this::sync);
        accept(srv, null);
    }

    // ═══ 来源封锁：本进程在最前面拦截，正式名单由管理进程保存 ═══════════

    private void sync() {
        var out = new java.util.concurrent.LinkedBlockingQueue<String>(10_000);
        guard.onChange((k, line) -> { if (k.equals("ban")) out.offer(line); });
        while (true) {
            try (SocketChannel u = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                u.connect(UnixDomainSocketAddress.of(adminSock));
                Link a = new Link(u, "");
                var o = new java.io.DataOutputStream(a.out);
                o.writeUTF("#guard");
                for (String l : guard.lines()) if (l.startsWith("ban ")) out.offer(l);
                stats = out;
                Thread w = Thread.ofVirtual().start(() -> { try { while (true) o.writeUTF(out.take()); } catch (IOException | InterruptedException e) { a.close(); } });
                try {
                    while (true) {
                        String l = a.in.readUTF();
                        if (l.startsWith("busy ")) {
                            boolean b = l.equals("busy 1");
                            if (b != overload) log.info(b ? "负载过高：访客暂时收到 503" : "负载恢复正常");
                            overload = b;
                        } else guard.apply(l, System.currentTimeMillis());
                    }
                } finally { w.interrupt(); overload = false; }
            } catch (IOException | RuntimeException ignored) { }
            try { Thread.sleep(3_000); } catch (InterruptedException e) { return; }
        }
    }

    /** 管理进程判断负载过高：访客收到 503；名单里的证书和管理入口不受影响。 */
    public volatile boolean overload;

    // ═══ 访问统计：每分钟报给管理进程，用于每日报告 ═══════════════════

    private volatile java.util.Queue<String> stats;
    private static final class Visit { long times, bytes, day; final Set<String> from = new java.util.HashSet<>(); }
    private final Map<String, Visit> visits = new ConcurrentHashMap<>();

    private void visit(Target t, String ip) {
        Visit v = visits.computeIfAbsent(t.name(), k -> new Visit());
        long d = System.currentTimeMillis() / 86_400_000;
        synchronized (v) { if (v.day != d) { v.day = d; v.from.clear(); } v.times++; if (v.from.size() < 100_000) v.from.add(Link.ipKey(ip)); }
    }
    private java.util.function.LongConsumer count(Target t) { return n -> { Visit v = visits.get(t.name()); if (v != null) synchronized (v) { v.bytes += n; } }; }

    private void report() {
        var q = stats;
        if (q == null) return;
        visits.forEach((n, v) -> { synchronized (v) { if (v.times + v.bytes > 0 && q.offer("stat " + n + " " + v.times + " " + v.bytes + " " + v.from.size())) v.times = v.bytes = 0; } });
    }

    private record Bucket(double left, long at) {}
    private final Map<String, Bucket> hellos = new ConcurrentHashMap<>();

    /** 握手频率：平均每秒 1 次，最多连续 60 次。每次握手都要做一次签名，不能让一个来源无限触发。 */
    private boolean rate(String key) { return key.equals("127.0.0.1") || rate(key, HELLO_PER_MINUTE, HELLO_PER_MINUTE / 60_000.0); }

    /** 所有陌生来源合计每秒的新握手次数：换很多 IP 一起来时，给维护者和已有连接留出 CPU。 */
    public volatile int strangersPerSecond = 60 * Runtime.getRuntime().availableProcessors();

    private boolean rate(String key, double max, double per) {
        long now = System.currentTimeMillis();
        if (hellos.size() > 50_000) { hellos.values().removeIf(b -> now - b.at > 60_000); if (hellos.size() > 50_000) hellos.clear(); }
        boolean[] ok = {false};
        hellos.compute(key, (k, b) -> {
            double n = b == null ? max : Math.min(max, b.left + (now - b.at) * per);
            ok[0] = n >= 1;
            return new Bucket(ok[0] ? n - 1 : n, now);
        });
        return ok[0];
    }

    /** 不在任何名单里：匿名，或自己随便生成的证书。 */
    private boolean visitor(String addr) {
        return addr == null || (cfg.targets.values().stream().noneMatch(t -> t.access().contains(addr)) && !cfg.relayAccess.contains(addr));
    }

    // ═══ 单独对外的端口 ═══════════════════════════════════════════════

    private final Map<InetSocketAddress, ServerSocketChannel> open = new ConcurrentHashMap<>();
    private final Set<String> warned = ConcurrentHashMap.newKeySet();

    /**
     * 对外端口与本机应用端口相同时，应用已经占用 127.0.0.1 上的这个端口，所以只监听每块网卡自己的地址；地址会变（动态 IPv6），定时重查。
     * 某个端口打不开只影响它自己，主端口不受影响。
     */
    private void maps() {
        while (true) {
            Map<InetSocketAddress, Target> want = new java.util.HashMap<>();
            for (Target t : cfg.targets.values()) if (t.listen() != 0) {
                boolean any = cfg.bind.equals("0.0.0.0") || cfg.bind.equals("::");
                if (!any || t.listen() != t.port()) want.put(new InetSocketAddress(cfg.bind, t.listen()), t);
                else for (InetAddress a : addresses()) want.put(new InetSocketAddress(a, t.listen()), t);
            }
            open.forEach((a, s) -> { if (!want.containsKey(a)) { open.remove(a); try { s.close(); } catch (IOException ignored) { } } });
            want.forEach((a, t) -> {
                if (open.containsKey(a)) return;
                try {
                    ServerSocketChannel s = ServerSocketChannel.open();
                    s.setOption(StandardSocketOptions.SO_REUSEADDR, true);
                    try { s.bind(a, 512); } catch (IOException e) { s.close(); throw e; }
                    open.put(a, s);
                    warned.remove(a.toString());
                    log.info("端口 " + a.getPort() + " → " + t.host() + ":" + t.port() + "（" + t.name() + "）");
                    Thread.ofPlatform().daemon(true).name("map-" + a.getPort()).start(() -> accept(s, t));
                } catch (IOException e) { if (warned.add(a.toString())) log.warn("端口 " + a.getPort() + " 无法监听：" + e.getMessage() + "。本机应用要改为只监听 127.0.0.1"); }
            });
            try { Thread.sleep(15_000); } catch (InterruptedException e) { return; }
        }
    }

    static List<InetAddress> addresses() {
        try {
            return java.net.NetworkInterface.networkInterfaces().filter(n -> { try { return n.isUp() && !n.isLoopback(); } catch (java.net.SocketException e) { return false; } })
                    .flatMap(java.net.NetworkInterface::inetAddresses).filter(a -> !a.isLinkLocalAddress() && !a.isLoopbackAddress()).toList();
        } catch (java.net.SocketException e) { return List.of(); }
    }

    /** only = 这个端口只通向一个目标；null = 主端口。 */
    private void accept(ServerSocketChannel srv, Target only) {
        while (srv.isOpen()) {
            SocketChannel c;
            try { c = srv.accept(); }
            catch (IOException e) { if (!srv.isOpen()) return; log.warn("接受连接失败：" + e.getMessage()); try { Thread.sleep(200); } catch (InterruptedException x) { return; } continue; }
            Thread.ofVirtual().start(() -> serve(c, only));
        }
    }

    private static boolean take(Map<String, Integer> m, String k, int max) {
        boolean[] ok = {false};
        m.compute(k, (x, n) -> { int v = n == null ? 0 : n; if (v < max) { ok[0] = true; v++; } return v == 0 ? null : v; });
        return ok[0];
    }
    private static void give(Map<String, Integer> m, String k) { m.computeIfPresent(k, (x, n) -> n <= 1 ? null : n - 1); }

    private void serve(SocketChannel c, Target only) {
        String key = null;
        boolean held = false;
        all.incrementAndGet();
        Link l = null;
        try {
            c.setOption(StandardSocketOptions.TCP_NODELAY, true);
            InetAddress a = ((InetSocketAddress) c.getRemoteAddress()).getAddress();
            String ip = a.getHostAddress();
            if (ip.indexOf('%') > 0) ip = ip.substring(0, ip.indexOf('%'));
            key = Link.ipKey(ip);
            l = new Link(c, ip);
            long ban = guard.until(key);
            boolean known = guard.known(key);           // 维护者用过的来源：总数占满时仍然放行
            if ((!known && all.get() > cfg.maxConnections + 2 * ADMIN_TOTAL) || !(held = take(pending, key, ban > 0 ? 2 : PENDING_PER_IP))) { l.close(); return; }
            var dl = l.deadline(ban > 0 ? 3_000 : 10_000);
            byte[] pre = l.in.readNBytes(QsslStream.PREFACE.length);
            // 浏览器入口：只在单独开放的网站端口上接受，管理用的主端口不解析 HTTP
            if (only != null && only.http() && pre.length == 8 && new String(pre, java.nio.charset.StandardCharsets.ISO_8859_1).startsWith("GET /")) {
                Link w = WebSocket.accept(l, pre);
                if (w == null) { l.close(); return; }
                l = w;
                pre = l.in.readNBytes(QsslStream.PREFACE.length);
            }
            if (!java.util.Arrays.equals(pre, QsslStream.PREFACE)) { l.close(); return; }
            QsslStream.Outer first = QsslStream.readOuter(l.in, 1 + 64 * 1024);
            dl.cancel(false);
            // 被封锁的来源只能恢复已登录的会话（要出示上次会话的密钥）
            if (ban > 0 && first.type() != QsslStream.RESUME_HELLO) { Handshake.refuse(l, new Err(Err.LIMIT, Guard.text(ban), Math.max(1_000, ban - System.currentTimeMillis()))); return; }
            if (!rate(key)) { busy(l, first, "连接过于频繁，请稍后再试"); return; }
            if (!known && first.type() == QsslStream.CLIENT_HELLO && !rate("*", 2.0 * strangersPerSecond, strangersPerSecond / 1000.0)) { busy(l, first, "节点繁忙"); return; }
            String id;
            try { id = Handshake.helloId(first); } catch (Err e) { Handshake.refuse(l, e); return; }
            if (only == null && id.equals(adminId)) {
                give(pending, key); held = false;
                admin(l, first, key, known);
            } else if (id.equals(me.addr())) {
                if (nodes.incrementAndGet() > cfg.maxConnections && !known) { nodes.decrementAndGet(); Handshake.refuse(l, new Err(Err.OVERLOADED, "节点繁忙", 5_000)); return; }
                boolean mine = false, visitor = false;
                try {
                    Handshake.Accepted ac = Handshake.accept(l, first, me, only == null ? this : new One(only), resumes);
                    give(pending, key); held = false;
                    visitor = visitor(ac.who().addr());
                    if (visitor && (!(mine = take(visitors, key, VISITOR_PER_IP)) | visitorCount.incrementAndGet() > Math.max(1, cfg.maxConnections / 2))) {
                        ac.onClosed().run();
                        ac.conn().goaway(Err.OVERLOADED, mine ? "节点繁忙" : "来自同一网络的连接过多");
                        return;
                    }
                    live.put(ac, true);
                    var struck = new java.util.concurrent.atomic.AtomicBoolean();
                    ac.conn().run((s, req) -> open(s, req, ac.who(), only, struck), () -> { live.remove(ac); ac.onClosed().run(); });
                } finally {
                    nodes.decrementAndGet();
                    if (visitor) visitorCount.decrementAndGet();
                    if (mine) give(visitors, key);
                }
            } else Handshake.refuse(l, new Err(Err.UNKNOWN_ID, "不认识的身份"));
        } catch (IOException | RuntimeException e) {
            if (l != null) l.close(); else try { c.close(); } catch (IOException ignored) { }
        } finally {
            if (held) give(pending, key);
            all.decrementAndGet();
        }
    }

    /**
     * 转给管理进程：先写来源 IP 与已读到的第一帧，之后双向原样转发。
     * 登录完成前只占“登录中”的名额；管理进程送出第一条加密记录（AUTH_OK，或拒绝后立即断开）才算正式的管理连接。
     */
    private void admin(Link l, QsslStream.Outer first, String key, boolean known) throws IOException {
        if (!take(logins, key, LOGIN_PER_IP)) { busy(l, first, "正在登录的连接过多，请稍后再试"); return; }
        boolean login = true, held = false;
        if (!known) loginCount.incrementAndGet();
        try {
            if (!known && loginCount.get() > LOGIN_STRANGERS) { busy(l, first, "正在登录的连接过多，请稍后再试"); return; }
            var dl = l.deadline(12_000);
            try (SocketChannel u = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                u.connect(UnixDomainSocketAddress.of(adminSock));
                Link a = new Link(u, l.ip);
                new java.io.DataOutputStream(a.out).writeUTF(l.ip);
                a.out.write(QsslStream.outer(first.type(), first.body()));
                Thread.ofVirtual().start(() -> { splice(l, a); a.close(); l.close(); });
                QsslStream.Outer o;
                do { o = QsslStream.readOuter(a.in, 1 + 64 * 1024); l.out.write(QsslStream.outer(o.type(), o.body())); } while (o.type() != QsslStream.RECORD);
                dl.cancel(false);
                give(logins, key); login = false;
                if (!known) loginCount.decrementAndGet();
                if (!(held = take(admins, key, ADMIN_PER_IP)) || adminCount.incrementAndGet() > ADMIN_TOTAL) { if (held) adminCount.decrementAndGet(); return; }
                try { splice(a, l); } finally { adminCount.decrementAndGet(); }
            } finally { dl.cancel(false); l.close(); }
        } finally {
            if (login) { give(logins, key); if (!known) loginCount.decrementAndGet(); }
            if (held) give(admins, key);
        }
    }

    /** 临时拒绝。断线恢复时只断开、不说明：客户端把它当成网络问题自动重试；收到错误则会结束会话，要求重新输入密码。 */
    private static void busy(Link l, QsslStream.Outer first, String why) { if (first.type() == QsslStream.RESUME_HELLO) l.close(); else Handshake.refuse(l, new Err(Err.LIMIT, why, 5_000)); }

    private static void splice(Link from, Link to) {
        byte[] b = new byte[32 * 1024];
        int n;
        try { while ((n = from.in.read(b)) >= 0) to.out.write(b, 0, n); } catch (IOException ignored) { }
    }

    private void open(Stream s, Map<String, Object> req, Handshake.Principal p, Target only, java.util.concurrent.atomic.AtomicBoolean struck) throws Exception {
        if (only == null && "relay".equals(req.get("kind"))) {
            Stream.only(req, Set.of("kind", "host", "port"));
            if (!(req.get("host") instanceof String h) || !(req.get("port") instanceof Long port)) throw new Err(Err.BAD_MESSAGE, "缺少中转地址");
            if (!relay.allowed(p.addr())) throw deny(p, struck);
            if (overload && visitor(p.addr())) throw new Err(Err.OVERLOADED, "节点繁忙", 60_000);
            relay.open(s, p.addr(), h, port);
            return;
        }
        Stream.only(req, Set.of("kind", "target"));
        Target t = req.get("target") instanceof String n ? cfg.targets.get(n) : req.get("target") == null ? only : null;
        if (only != null && t != only) t = null;
        // 目标不存在、类型不符、没有权限：对外回答相同
        if (t == null || !(t.http() ? "http" : "tcp").equals(req.get("kind")) || !(t.access().isEmpty() || (p.addr() != null && t.access().contains(p.addr()))))
            throw deny(p, struck);
        if (overload && visitor(p.addr())) {
            if (!t.http()) throw new Err(Err.OVERLOADED, "节点繁忙", 60_000);
            Forward.busy(s);
            return;
        }
        visit(t, p.ip());
        if (t.http()) Forward.http(s, t, p.ip(), p.addr(), cfg.forwardedProto, count(t)); else Forward.tcp(s, t, count(t));
    }

    /** 证书不在这个目标或中转的名单里。一条连接只记一次：一个网页会同时发出很多请求。 */
    private Err deny(Handshake.Principal p, java.util.concurrent.atomic.AtomicBoolean struck) {
        String h = struck.compareAndSet(false, true) ? failed(p.ip(), p.addr(), p.addr() == null ? Guard.Kind.PARTIAL : Guard.Kind.DENIED, "") : null;
        return new Err(Err.TARGET_NOT_ALLOWED, p.addr() == null || h == null ? "目标不存在或不允许" : h);
    }

    @Override public long blockedUntil(String ip) { return guard.until(Link.ipKey(ip)); }
    @Override public String failed(String ip, String addr, Guard.Kind kind, String why) { return Guard.hint(guard.strike("node", ip, kind)); }

    // ═══ 认证：匿名只能访问公开目标 ═══════════════════════════════════

    /** 单独端口的认证：只看这一个目标的名单。 */
    private final class One implements Handshake.Auth {
        final Target t;
        One(Target t) { this.t = t; }
        @Override public Handshake.Principal accept(String addr, String device, long ttl, String ip) { return grant(List.of(t), addr, device, ttl, ip); }
        @Override public boolean still(Handshake.Principal p) { return NetServer.this.still(p); }
        @Override public long blockedUntil(String ip) { return NetServer.this.blockedUntil(ip); }
        @Override public String failed(String ip, String addr, Guard.Kind kind, String why) { return NetServer.this.failed(ip, addr, kind, why); }
    }

    @Override public Handshake.Principal accept(String addr, String device, long ttl, String ip) { return relay.allowed(addr) ? grant(addr, device, ttl, ip) : grant(cfg.targets.values(), addr, device, ttl, ip); }

    private Handshake.Principal grant(java.util.Collection<Target> list, String addr, String device, long ttl, String ip) {
        if (list.stream().noneMatch(t -> t.access().isEmpty() || (addr != null && t.access().contains(addr)))) return null;
        return grant(addr, device, ttl, ip);
    }

    private Handshake.Principal grant(String addr, String device, long ttl, String ip) {
        // 名单里的证书才清除全部
        if (visitor(addr)) guard.forgive("node", Link.ipKey(ip)); else guard.clear("node", Link.ipKey(ip), Guard.Kind.values());
        long min = Math.min(cfg.sessionMaxMinutes, ttl > 0 ? ttl : cfg.sessionMaxMinutes);
        return new Handshake.Principal(addr, "", List.of(), device, ip, System.currentTimeMillis() + min * 60_000);
    }

    @Override public boolean still(Handshake.Principal p) { return System.currentTimeMillis() < p.expiresAt(); }

    private long reported;

    private void expire() {
        while (true) try {
            Thread.sleep(Math.min(15_000, visitorIdleMs));
            if (System.currentTimeMillis() - reported > 60_000) { reported = System.currentTimeMillis(); report(); }
            for (Handshake.Accepted a : live.keySet()) {
                if (!still(a.who())) a.conn().goaway(8, "会话到期，请重新登录");
                else if (visitor(a.who().addr()) && a.conn().idleMs() > visitorIdleMs) a.conn().close("长时间没有打开网页");      // 客户端下次使用时自动重连
            }
        } catch (InterruptedException e) { return; } catch (RuntimeException e) { log.warn("到期检查出错：" + e); }
    }
}

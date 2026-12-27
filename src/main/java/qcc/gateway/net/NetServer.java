package qcc.gateway.net;

import qcc.auth.ssl.QsslStream;
import qcc.gateway.GatewayConfig;
import qcc.gateway.GatewayConfig.Target;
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
    private final GatewayConfig cfg;
    private final Handshake.Identity me;
    private final String adminId;
    private final Path adminSock;
    private final Handshake.Resumes resumes;
    private final Relay relay;
    private final Map<String, Integer> pending = new ConcurrentHashMap<>(), admins = new ConcurrentHashMap<>();
    private final AtomicInteger all = new AtomicInteger(), nodes = new AtomicInteger(), adminCount = new AtomicInteger();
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
        accept(srv, null);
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
            if (all.get() > cfg.maxConnections + 2 * ADMIN_TOTAL || !(held = take(pending, key, PENDING_PER_IP))) { l.close(); return; }
            var dl = l.deadline(10_000);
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
            String id;
            try { id = Handshake.helloId(first); } catch (Err e) { Handshake.refuse(l, e); return; }
            if (only == null && id.equals(adminId)) {
                give(pending, key); held = false;
                admin(l, first, key);
            } else if (id.equals(me.addr())) {
                if (nodes.incrementAndGet() > cfg.maxConnections) { nodes.decrementAndGet(); Handshake.refuse(l, new Err(Err.OVERLOADED, "节点繁忙", 5_000)); return; }
                try {
                    Handshake.Accepted ac = Handshake.accept(l, first, me, only == null ? this : new One(only), resumes);
                    give(pending, key); held = false;
                    live.put(ac, true);
                    ac.conn().run((s, req) -> open(s, req, ac.who(), only), () -> { live.remove(ac); ac.onClosed().run(); });
                } finally { nodes.decrementAndGet(); }
            } else Handshake.refuse(l, new Err(Err.UNKNOWN_ID, "不认识的身份"));
        } catch (IOException | RuntimeException e) {
            if (l != null) l.close(); else try { c.close(); } catch (IOException ignored) { }
        } finally {
            if (held) give(pending, key);
            all.decrementAndGet();
        }
    }

    /** 转给管理进程：先写来源 IP 与已读到的第一帧，之后双向原样转发。 */
    private void admin(Link l, QsslStream.Outer first, String key) throws IOException {
        if (!take(admins, key, ADMIN_PER_IP)) { Handshake.refuse(l, new Err(Err.LIMIT, "管理连接过多")); return; }
        try {
            if (adminCount.incrementAndGet() > ADMIN_TOTAL) { Handshake.refuse(l, new Err(Err.LIMIT, "管理连接过多")); return; }
            try (SocketChannel u = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                u.connect(UnixDomainSocketAddress.of(adminSock));
                Link a = new Link(u, l.ip);
                new java.io.DataOutputStream(a.out).writeUTF(l.ip);
                a.out.write(QsslStream.outer(first.type(), first.body()));
                Thread.ofVirtual().start(() -> { splice(l, a); a.close(); l.close(); });
                splice(a, l);
            } finally { l.close(); }
        } finally { adminCount.decrementAndGet(); give(admins, key); }
    }

    private static void splice(Link from, Link to) {
        byte[] b = new byte[32 * 1024];
        int n;
        try { while ((n = from.in.read(b)) >= 0) to.out.write(b, 0, n); } catch (IOException ignored) { }
    }

    private void open(Stream s, Map<String, Object> req, Handshake.Principal p, Target only) throws Exception {
        if (only == null && "relay".equals(req.get("kind"))) {
            Stream.only(req, Set.of("kind", "host", "port"));
            if (!(req.get("host") instanceof String h) || !(req.get("port") instanceof Long port)) throw new Err(Err.BAD_MESSAGE, "缺少中转地址");
            relay.open(s, p.addr(), h, port);
            return;
        }
        Stream.only(req, Set.of("kind", "target"));
        Target t = req.get("target") instanceof String n ? cfg.targets.get(n) : req.get("target") == null ? only : null;
        if (only != null && t != only) t = null;
        // 目标不存在、类型不符、没有权限：对外回答相同
        if (t == null || !(t.http() ? "http" : "tcp").equals(req.get("kind")) || !(t.access().isEmpty() || (p.addr() != null && t.access().contains(p.addr()))))
            throw new Err(Err.TARGET_NOT_ALLOWED, "目标不存在或不允许");
        if (t.http()) Forward.http(s, t, p.ip(), p.addr(), cfg.forwardedProto); else Forward.tcp(s, t);
    }

    // ═══ 认证：匿名只能访问公开目标 ═══════════════════════════════════

    /** 单独端口的认证：只看这一个目标的名单。 */
    private final class One implements Handshake.Auth {
        final Target t;
        One(Target t) { this.t = t; }
        @Override public Handshake.Principal accept(String addr, String device, long ttl, String ip) { return grant(List.of(t), addr, device, ttl, ip); }
        @Override public boolean still(Handshake.Principal p) { return NetServer.this.still(p); }
    }

    @Override public Handshake.Principal accept(String addr, String device, long ttl, String ip) { return relay.allowed(addr) ? grant(addr, device, ttl, ip) : grant(cfg.targets.values(), addr, device, ttl, ip); }

    private Handshake.Principal grant(java.util.Collection<Target> list, String addr, String device, long ttl, String ip) {
        if (list.stream().noneMatch(t -> t.access().isEmpty() || (addr != null && t.access().contains(addr)))) return null;
        return grant(addr, device, ttl, ip);
    }

    private Handshake.Principal grant(String addr, String device, long ttl, String ip) {
        long min = Math.min(cfg.sessionMaxMinutes, ttl > 0 ? ttl : cfg.sessionMaxMinutes);
        return new Handshake.Principal(addr, "", List.of(), device, ip, System.currentTimeMillis() + min * 60_000);
    }

    @Override public boolean still(Handshake.Principal p) { return System.currentTimeMillis() < p.expiresAt(); }

    private void expire() {
        while (true) try {
            Thread.sleep(15_000);
            for (Handshake.Accepted a : live.keySet()) if (!still(a.who())) a.conn().goaway(8, "会话到期，请重新登录");
        } catch (InterruptedException e) { return; } catch (RuntimeException e) { log.warn("到期检查出错：" + e); }
    }
}

package qcc.gateway.admin;

import qcc.auth.ssl.QsslStream;
import qcc.gateway.Audit;
import qcc.gateway.GatewayConfig;
import qcc.gateway.Guard;
import qcc.gateway.Log;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * 管理端（root 进程）。不监听公网：只在 Unix 套接字上接收网络进程转来的加密连接，adminId 的握手与解密都在这里完成。
 * 网络进程先写一行来源 IP（UTF），之后原样转发密文。
 */
public final class AdminServer {
    private static final Log log = new Log("管理");
    private final GatewayConfig cfg;
    private final Handshake.Identity me;
    private final Access access;
    private final Audit audit;
    private final Shells shells;
    private final FileOps files;
    public final Manage manage;
    public final Watch watch;
    private final Logins logins;
    private final Handshake.Resumes resumes;
    private final Map<Handshake.Accepted, Boolean> live = new ConcurrentHashMap<>();
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "admin-timer"); t.setDaemon(true); return t; });
    private ServerSocketChannel srv;

    public AdminServer(GatewayConfig cfg, Handshake.Identity me, Access access, Audit audit) {
        this.cfg = cfg; this.me = me; this.access = access; this.audit = audit;
        this.shells = new Shells(cfg.sessionResume ? 600_000 : 0, audit);
        this.files = new FileOps(audit);
        Ports ports = new Ports(cfg.path(""), cfg.port);
        this.watch = new Watch(cfg.path(""), audit, ports, b -> { for (var q : peers) q.offer("busy " + (b ? 1 : 0)); });
        this.logins = new Logins(cfg.path("logins.json"));
        this.manage = new Manage(cfg, me.addr(), access, audit, ports, watch);
        this.resumes = new Handshake.Resumes(cfg.sessionResume);
        access.guard.onChange((k, line) -> {
            for (var q : peers) q.offer(line);
            if (k.equals("ban")) { Guard.Ban b = Guard.parse(line); Thread.ofVirtual().start(() -> access.blocked(b)); }
        });
    }

    // ═══ 封锁名单：与网络进程双向同步 ═══════════════════════════════

    private final java.util.Set<java.util.concurrent.LinkedBlockingQueue<String>> peers = ConcurrentHashMap.newKeySet();

    /** 网络进程只能报告新的封锁，不能解除。 */
    private void sync(Link l) throws IOException {
        var q = new java.util.concurrent.LinkedBlockingQueue<String>(200_000);
        peers.add(q);
        q.addAll(access.guard.lines());
        q.add("busy " + (watch.busy() ? 1 : 0));
        var o = new java.io.DataOutputStream(l.out);
        Thread w = Thread.ofVirtual().start(() -> { try { while (true) o.writeUTF(q.take()); } catch (IOException | InterruptedException e) { l.close(); } });
        try {
            while (true) {
                String s = l.in.readUTF();
                if (s.startsWith("stat ")) { watch.visit(s); continue; }
                if (!s.startsWith("ban ")) continue;
                Guard.Ban b = access.guard.apply(s, System.currentTimeMillis());
                if (b != null) access.blocked(b);
            }
        } finally { peers.remove(q); w.interrupt(); l.close(); }
    }

    /** qccgw unblock 写一个文件，这里处理后删除。 */
    private void unblock() {
        try {
            Path f = cfg.path("unblock");
            if (Files.exists(f)) {
                String who = Files.readString(f).strip();
                int n = access.guard.unblock(who);
                audit.write("login.unblocked", "ip", who, "count", (long) n);
                access.guard.save();
                Files.delete(f);
            } else access.guard.save();
        } catch (IOException | RuntimeException e) { log.warn("处理封锁名单出错：" + e.getMessage()); }
    }

    /** sock 所在目录的权限由调用方设置（只有网络进程的组能进入）。 */
    public void start(Path sock) throws IOException {
        Libc.unignoreForChildren();
        Files.deleteIfExists(sock);
        srv = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        srv.bind(UnixDomainSocketAddress.of(sock));
        Thread.ofPlatform().daemon(true).name("admin-accept").start(() -> {
            while (srv.isOpen()) try { SocketChannel c = srv.accept(); Thread.ofVirtual().start(() -> serve(c)); }
                catch (IOException e) { if (srv.isOpen()) log.warn("接受连接失败：" + e.getMessage()); }
        });
        timer.scheduleWithFixedDelay(this::unblock, 1, 1, TimeUnit.SECONDS);
        timer.scheduleWithFixedDelay(this::recheck, cfg.recheckSeconds, cfg.recheckSeconds, TimeUnit.SECONDS);
    }

    /** 先告诉在线的客户端“网关正在停止”（它们立即显示，不再当成网络抖动去重连），再挂断终端。最多约 4 秒。 */
    public void stop() {
        try { srv.close(); } catch (IOException ignored) { }
        timer.shutdownNow();
        for (Handshake.Accepted a : live.keySet()) a.conn().goaway(Err.STOPPING, "服务器正在重启或网关已停止，请稍后重新登录");
        for (int i = 0; i < 20 && !live.isEmpty(); i++) try { Thread.sleep(100); } catch (InterruptedException e) { break; }
        access.guard.save();
        shells.hangupAll();
    }

    /** 每隔一段时间复查授权与到期。 */
    void recheck() {
        try {
            for (Handshake.Accepted a : live.keySet()) {
                Handshake.Principal p = a.who();
                if (System.currentTimeMillis() >= p.expiresAt()) a.conn().goaway(8, "会话到期，请重新登录");
                else if (!access.still(p)) {
                    audit.write("revoked", "addr", p.addr(), "ip", p.ip());
                    shells.kill(p.addr());
                    resumes.revoke(p.addr(), "授权已撤销");
                    a.conn().goaway(Err.REVOKED, "授权已撤销");
                }
            }
            access.reload();
            shells.sweep(access);
        } catch (RuntimeException e) { log.warn("复查出错：" + e); }
    }

    private void serve(SocketChannel c) {
        Link l = null;
        try {
            Link raw = new Link(c, "");
            var dl = raw.deadline(5_000);
            String ip = raw.in.readUTF();
            dl.cancel(false);
            l = new Link(c, raw.in, ip);
            if (ip.equals("#guard")) { sync(l); return; }
            QsslStream.Outer first = QsslStream.readOuter(l.in, 1 + 64 * 1024);
            Handshake.Accepted a = Handshake.accept(l, first, me, access, resumes);
            Handshake.Principal p = a.who();
            long left = Math.round(Math.max(0, p.expiresAt() - System.currentTimeMillis()) / 60_000.0);
            audit.write(a.resumed() ? "login.resume" : "login.ok", "addr", p.addr(), "name", p.name(), "ip", ip, "device", p.device(), "minutes", left, "fresh", logins.fresh(p.addr(), ip));
            live.put(a, true);
            a.conn().run((s, req) -> open(s, req, p), () -> {
                live.remove(a);
                a.onClosed().run();
                audit.write("logout", "addr", p.addr(), "ip", ip, "reason", a.conn().reason());
            });
        } catch (IOException e) {
            if (l != null) { if (!l.ip.equals("#guard")) log.info("来自 " + l.ip + " 的连接未建立：" + e.getMessage()); l.close(); } else try { c.close(); } catch (IOException ignored) { }
        }
    }

    private void open(Stream s, Map<String, Object> req, Handshake.Principal p) throws Exception {
        String kind = String.valueOf(req.get("kind"));
        if (kind.equals("manage")) { Stream.only(req, Set.of("kind", "op", "args")); manage.open(s, req, p); return; }
        if (!kind.equals("shell") && !kind.equals("file")) throw new Err(Err.TARGET_NOT_ALLOWED, "管理端不支持 " + kind);
        Stream.only(req, kind.equals("shell") ? Set.of("kind", "user", "cols", "rows", "term", "attach", "have")
                : Set.of("kind", "user", "op", "path", "to", "offset", "overwrite", "recursive"));
        String user = req.get("user") instanceof String u ? u : p.users().get(0);
        if (!p.users().contains(user)) throw new Err(Err.PERMISSION, "没有使用 Linux 用户 " + user + " 的权限");
        LinuxUser lu = LinuxUser.of(user);
        if (kind.equals("shell")) shells.open(s, req, p, lu); else files.open(s, req, p, lu);
    }
}

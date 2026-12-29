package qcc.gateway.test;

import qcc.auth.crypto.MlDsa87;
import qcc.gateway.Audit;
import qcc.gateway.GatewayConfig;
import qcc.gateway.admin.Access;
import qcc.gateway.client.GwClient;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;
import qcc.gateway.net.NetServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;

/** 进程内自测：连接层、授权名单、转发、审计。只用本机回环和临时目录；不启动终端，不做文件管理，不需要 root，不改动系统。 */
public final class GatewaySelfTest {
    static int pass, fail;
    static final List<String> seen = java.util.Collections.synchronizedList(new ArrayList<>());
    static void ok(String n, boolean b) { if (b) pass++; else fail++; System.out.println((b ? "  ok   " : "  FAIL ") + n); }
    interface Act { void run() throws Exception; }
    static int code(Act a) { try { a.run(); return 0; } catch (Err e) { return e.code; } catch (Stream.Reset e) { return e.code; } catch (Exception e) { return -1; } }

    static String http(GwClient c, String raw) throws Exception {
        Stream s = c.target("http", "web");
        s.write(raw.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1));
        s.eof();
        return new String(GwClient.all(s), StandardCharsets.ISO_8859_1);
    }

    static String until(Stream s, String want) throws IOException {
        StringBuilder b = new StringBuilder();
        while (b.indexOf(want) < 0) { byte[] d = s.read(); if (d == null) break; b.append(new String(d, StandardCharsets.UTF_8)); }
        return b.toString();
    }

    /** 模拟应用：把收到的原始请求写回；/ws 升级后回显。 */
    static void app(ServerSocket ss) {
        while (true) try {
            Socket k = ss.accept();
            Thread.ofVirtual().start(() -> {
                try (k) {
                    InputStream in = k.getInputStream();
                    OutputStream out = k.getOutputStream();
                    ByteArrayOutputStream h = new ByteArrayOutputStream();
                    int c;
                    while (!h.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n") && (c = in.read()) >= 0) h.write(c);
                    if (h.toString().startsWith("GET /ws")) { out.write("HTTP/1.1 101 Switching Protocols\r\n\r\n".getBytes()); in.transferTo(out); return; }
                    k.setSoTimeout(400);
                    try { while ((c = in.read()) >= 0) h.write(c); } catch (java.net.SocketTimeoutException ignored) { }
                    seen.add(h.toString(StandardCharsets.ISO_8859_1));
                    out.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".getBytes());
                    out.write(h.toByteArray());
                } catch (IOException ignored) { }
            });
        } catch (IOException e) { return; }
    }

    static void echo(ServerSocket ss) {
        while (true) try { Socket k = ss.accept(); Thread.ofVirtual().start(() -> { try (k) { k.getInputStream().transferTo(k.getOutputStream()); } catch (IOException ignored) { } }); }
        catch (IOException e) { return; }
    }

    public static void main(String[] a) {
        // 出现意外错误时也要退出，不能因为还有后台线程而一直等待
        try { all(a); } catch (Throwable e) { System.out.println("  FAIL 意外中断"); e.printStackTrace(System.out); System.exit(1); }
    }

    static void all(String[] a) throws Exception {
        Path home = Files.createTempDirectory("gwself");
        InetAddress lo = InetAddress.getByName("127.0.0.1");
        ServerSocket web = new ServerSocket(0, 50, lo), db = new ServerSocket(0, 50, lo);
        Thread.ofPlatform().daemon(true).start(() -> app(web));
        Thread.ofPlatform().daemon(true).start(() -> echo(db));
        MlDsa87.Keys owner = MlDsa87.generate(), other = MlDsa87.generate(), adm = MlDsa87.generate(), node = MlDsa87.generate();
        Handshake.Identity O = GwClient.identity(owner), X = GwClient.identity(other), A = GwClient.identity(adm), N = GwClient.identity(node);
        int port; try (ServerSocket f = new ServerSocket(0, 1, lo)) { port = f.getLocalPort(); }
        GatewayConfig cfg = GatewayConfig.parse("port=" + port + "\nbind=127.0.0.1\nsession.maxMinutes=90\ntarget.web=http://127.0.0.1:" + web.getLocalPort() + "\ntarget.web.access=public\ntarget.db=tcp://127.0.0.1:"
                + db.getLocalPort() + "\ntarget.db.access=" + O.addr() + "\ntarget.dead=tcp://127.0.0.1:1\ntarget.dead.access=public\n", home.toString());

        System.out.println("1. 配置");
        ok("未知键 / 外网目标 / 缺少 access / 超过 360 分钟 都拒绝启动", bad("prot=1") && bad("target.a=tcp://8.8.8.8:53\ntarget.a.access=public") && bad("target.a=tcp://127.0.0.1:53") && bad("session.maxMinutes=361"));

        System.out.println("2. 授权名单、配对、会话时长（管理端握手，不含终端与文件）");
        Audit audit = new Audit(home.resolve("audit.log"));
        Access acc = new Access(cfg, audit);
        Handshake.Resumes res = new Handshake.Resumes(true);
        ServerSocketChannel as = ServerSocketChannel.open().bind(new InetSocketAddress(lo, 0));
        int ap = ((InetSocketAddress) as.getLocalAddress()).getPort();
        List<Handshake.Accepted> live = java.util.Collections.synchronizedList(new ArrayList<>());
        String[] ip = {"10.0.0.1"};
        Thread.ofPlatform().daemon(true).start(() -> { while (true) try { SocketChannel c = as.accept(); Link l = new Link(c, ip[0]); Thread.ofVirtual().start(() -> {
            try {
                l.in.readNBytes(8);
                Handshake.Accepted h = Handshake.accept(l, qcc.auth.ssl.QsslStream.readOuter(l.in, 65537), A, acc, res);
                live.add(h);
                h.conn().run((s, q) -> { s.interactive(); s.opened("ok", true); byte[] b; while ((b = s.read()) != null) s.write(b); s.eof(); }, h.onClosed());
            } catch (IOException ignored) { } }); } catch (IOException e) { return; } });
        ok("没有公钥文件时全部拒绝", code(() -> adminLogin(ap, A, O, 0)) == 4 && code(() -> adminLogin(ap, A, null, 0)) == 4);
        Path upk = home.resolve("wang.dsapublic"), kd = home.resolve("authorized");
        Files.writeString(upk, "# Qcc_term\nname=wang\naddress=" + O.addr() + "\nkey=" + qcc.auth.ssl.QsslCrypto.b64(O.pk()) + "\n");
        ok("放入公钥文件", new Access(cfg, null).add(upk).addr().equals(O.addr()) && Files.exists(kd.resolve("wang.dsapublic")));
        Path b1 = home.resolve("bad.dsapublic");
        Files.writeString(b1, "name=x\naddress=" + X.addr() + "\nkey=" + qcc.auth.ssl.QsslCrypto.b64(O.pk()) + "\n");
        ok("地址与公钥不符的文件被拒绝", code(() -> { try { new Access(cfg, null).add(b1); } catch (IllegalArgumentException e) { throw new Err(99, ""); } }) == 99);
        String xk = "address=" + X.addr() + "\nkey=" + qcc.auth.ssl.QsslCrypto.b64(X.pk()) + "\n";
        Files.writeString(kd.resolve("x.dsapublic"), "user=root\n" + xk);
        ok("写错字段名的文件只忽略它自己", code(() -> adminLogin(ap, A, X, 0)) == 4 && code(() -> adminLogin(ap, A, O, 0)) == 0);
        Files.writeString(kd.resolve("x.dsapublic"), "expires=2020-01-01\n" + xk);
        ok("过期的公钥被拒绝", code(() -> adminLogin(ap, A, X, 0)) == 4);
        Files.writeString(kd.resolve("x.dsapublic"), "expires=2099-01-01\nusers=ops\n" + xk);
        ok("多个维护者，各自的 Linux 用户", adminLogin(ap, A, X, 0).session.info.get("users").equals(List.of("ops")));
        Files.setPosixFilePermissions(kd.resolve("x.dsapublic"), java.nio.file.attribute.PosixFilePermissions.fromString("rw-rw-r--"));
        ok("别人可写的公钥文件不加载", code(() -> adminLogin(ap, A, X, 0)) == 4);
        cfg.authKeys = "x.dsapublic";
        ok("只加载指定的文件", new Access(cfg, null).list().isEmpty());
        cfg.authKeys = "";
        Files.delete(kd.resolve("x.dsapublic"));
        GwClient c = adminLogin(ap, A, O, 30);
        ok("会话按客户端要求 30 分钟", mins(c) == 30);
        ok("要求 300 分钟时按服务器上限 90", mins(adminLogin(ap, A, O, 300)) == 90);
        ok("对方身份不符时客户端拒绝", code(() -> GwClient.login(GwClient.dial("127.0.0.1", ap, null), N.addr(), O, 0, "t")) == Err.UNKNOWN_ID);

        System.out.println("3. 断线恢复");
        Handshake.Session old = c.session;
        c.conn().link.close();
        GwClient r = GwClient.resume(GwClient.dial("127.0.0.1", ap, null), old);
        ok("不用私钥恢复；到期时间不延长", r.session.info.get("expiresAt").equals(old.info.get("expiresAt")));
        ok("旧凭证作废", code(() -> GwClient.resume(GwClient.dial("127.0.0.1", ap, null), old)) == Err.RESUME_INVALID);

        System.out.println("4. 网站转发");
        Thread.ofPlatform().daemon(true).start(() -> { try { new NetServer(cfg, N, A.addr(), home.resolve("none.sock")).run(); } catch (IOException e) { e.printStackTrace(); } });
        Thread.sleep(500);
        GwClient n = nodeLogin(port, N, null), nk = nodeLogin(port, N, O);
        String o = http(n, "GET /a?b=1 HTTP/1.1\nHost: x.com\nX-Forwarded-For: 9.9.9.9\nX_Real_IP: 8.8.8.8\nX-QCC-Address: Qfake\nForwarded: for=7.7.7.7\nCF-Connecting-IP: 6.6.6.6\nCookie: k=v\n\n");
        ok("写入真实来源 IP，删除伪造的来源头", o.contains("X-Forwarded-For: 127.0.0.1") && o.contains("X-Real-IP: 127.0.0.1") && o.contains("Cookie: k=v") && !o.matches("(?s).*(9\\.9\\.9|8\\.8\\.8|7\\.7\\.7|6\\.6\\.6|Qfake).*"));
        ok("匿名不带 X-QCC-Address；登录后带真实地址", !o.contains("X-QCC-Address") && http(nk, "GET / HTTP/1.1\nHost: x\nX-QCC-Address: Qfake\n\n").contains("X-QCC-Address: " + O.addr() + "\r\n"));
        ok("分块正文", http(n, "POST / HTTP/1.1\nHost: x\nTransfer-Encoding: chunked\n\n5;ext=1\nhello\n0\n\n").endsWith("5\r\nhello\r\n0\r\n\r\n"));
        seen.clear();
        http(n, "POST / HTTP/1.1\nHost: x\nContent-Length: 2\n\nhiGET /admin HTTP/1.1\nHost: x\n\n");
        ok("夹带的第二个请求不会到达应用", seen.size() == 1 && seen.get(0).endsWith("\r\n\r\nhi"));
        int bad = 0;
        for (String q : List.of("GET / HTTP/1.1\nHost: x\nContent-Length: 1\nTransfer-Encoding: chunked\n\n", "GET / HTTP/1.1\nHost: x\nContent-Length: 1\nContent-Length: 2\n\n", "GET / HTTP/1.1\nHost : x\n\n",
                "GET / HTTP/1.1\nHost: x\nTransfer-Encoding: xchunked\n\n", "GET / HTTP/1.1\nHost: x\nHost: y\n\n", "CONNECT / HTTP/1.1\nHost: x\n\n", "GET / HTTP/1.1\nHost: x\n X: folded\n\n",
                "GET / HTTP/1.1\nHost: x\nConnection: content-length\nContent-Length: 3\n\nabc")) if (code(() -> http(n, q)) == Err.BAD_MESSAGE) bad++; else System.out.println("    未拒绝：" + q);
        ok("含糊的请求全部拒绝（" + bad + "/8）", bad == 8);
        Stream ws = n.target("http", "web");
        ws.write("GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".getBytes());
        until(ws, "\r\n\r\n");
        ws.write("ping-frame".getBytes());
        ok("WebSocket 升级后双向通信", until(ws, "ping-frame").contains("ping-frame"));

        System.out.println("5. 端口转发与多路");
        ok("匿名不能访问受限目标；不存在的目标回答相同", code(() -> n.target("tcp", "db")) == 12 && code(() -> n.target("tcp", "nope")) == 12);
        ok("应用没启动返回 17", code(() -> n.target("tcp", "dead")) == 17);
        ok("nodeId 上不能打开终端；未知字段返回 5", code(() -> n.shell("root", 80, 24)) == Err.BAD_MESSAGE && code(() -> n.conn().open(Map.of("kind", "shell"))) == 12);
        byte[] big = new byte[50 << 20];
        new Random(1).nextBytes(big);
        Stream t = nk.target("tcp", "db");
        long t0 = System.nanoTime();
        Thread w = Thread.ofPlatform().start(() -> { try { t.write(big); t.eof(); } catch (IOException e) { e.printStackTrace(); } });
        boolean same = Arrays.equals(big, GwClient.all(t));
        w.join();
        ok("50 MB 往返一致（" + (long) (50e9 / (System.nanoTime() - t0)) + " MB/s 双向）", same);
        int slow = relay(port, 100);
        GwClient far = nodeLogin(slow, N, O);
        byte[] part = Arrays.copyOf(big, 20 << 20);
        Stream ft = far.target("tcp", "db");
        long f0 = System.nanoTime();
        Thread fw = Thread.ofPlatform().start(() -> { try { ft.write(part); ft.eof(); } catch (IOException e) { e.printStackTrace(); } });
        boolean fs = Arrays.equals(part, GwClient.all(ft));
        fw.join();
        double rate = 20.97e9 / (System.nanoTime() - f0);
        ok(String.format("往返延迟 200 ms 时 20 MB 往返 %.1f MB/s（固定 256 KiB 窗口时最多 1.3）", rate), fs && rate > 3);
        far.close();
        Stream bulk = r.conn().open(Map.of("kind", "x"));
        Stream key = r.conn().open(Map.of("kind", "x"), true);
        Thread up = Thread.ofPlatform().daemon(true).start(() -> { try { while (true) bulk.write(big); } catch (IOException ignored) { } });
        Thread.ofPlatform().daemon(true).start(() -> { try { while (bulk.read() != null) { } } catch (IOException ignored) { } });
        Thread.sleep(500);
        long[] ms = new long[50];
        for (int i = 0; i < ms.length; i++) { long x = System.nanoTime(); key.write(("k" + i + "z").getBytes()); until(key, "k" + i + "z"); ms[i] = (System.nanoTime() - x) / 1000; }
        Arrays.sort(ms);
        ok("大流量时按键回显中位 " + ms[25] + " µs，最大 " + ms[49] + " µs", up.isAlive() && ms[25] < 100_000);

        System.out.println("6. 撤销与防护");
        ok("按名称删除公钥", new Access(cfg, null).remove("wang") != null);
        Thread.sleep(20);
        ok("复查判定失效；不能再登录", !acc.still(live.get(0).who()) && !acc.allowed(O.addr(), "root") && code(() -> adminLogin(ap, A, O, 0)) == 4);
        r.conn().link.close();
        Thread.sleep(100);
        ok("撤销后不能恢复", code(() -> GwClient.resume(GwClient.dial("127.0.0.1", ap, null), r.session)) == Err.RESUME_INVALID);
        ip[0] = "127.0.0.1";
        boolean probe = true;
        for (int i = 0; i < 8; i++) probe &= GwClient.probe("127.0.0.1", ap, A.addr());
        ok("本机连续自检 8 次不会被封锁", probe);
        ip[0] = "10.0.0.9";
        String[] say = new String[3];
        for (int i = 0; i < 3; i++) try { adminLogin(ap, A, X, 0); } catch (Err e) { say[i] = e.getMessage(); }
        ok("证书未授权：前两次提示剩余次数，第 3 次封锁 1 小时", say[0].equals("证书未授权，再失败 2 次将封锁来源 IP") && say[2].contains("60 分钟后解除") && code(() -> adminLogin(ap, A, X, 0)) == Err.LIMIT);
        List<Socket> idle = new ArrayList<>();
        for (int i = 0; i < 12; i++) idle.add(new Socket(lo, port));
        int closed = 0;
        for (Socket k : idle) { k.setSoTimeout(300); try { if (k.getInputStream().read() < 0) closed++; } catch (java.net.SocketTimeoutException ignored) { } }
        ok("同一来源未完成的握手最多 8 个", closed == 4);

        attack(Files.createTempDirectory(home, "atk"));

        System.out.println("7. 发布签名");
        Path rk = home.resolve("release.key"), pkg = home.resolve("qcc_gateway-x64.tar.gz");
        Files.write(pkg, new byte[5000]);
        String ra = qcc.gateway.Release.keygen(rk, "long password 1".toCharArray());
        ok("密码错误打不开密钥文件", code(() -> { try { qcc.gateway.Release.open(rk, "x".toCharArray()); } catch (IllegalArgumentException e) { throw new Err(99, ""); } }) == 99);
        byte[] sf = Files.readAllBytes(qcc.gateway.Release.sign(qcc.gateway.Release.open(rk, "long password 1".toCharArray()), pkg));
        ok("签名有效", qcc.gateway.Release.verifySig(sf, ra).file().equals("qcc_gateway-x64.tar.gz"));
        ok("改动版本号、或由别人签名，都不接受", refused(new String(sf).replace("\"version\":\"0.", "\"version\":\"9.").getBytes(), ra) && refused(sf, X.addr()) && refused(sf, ""));
        if (a.length > 0) Files.copy(home.resolve("qcc_gateway-x64.tar.gz.sig"), Path.of(a[0]), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        if (a.length > 0) Files.writeString(Path.of(a[0] + ".addr"), ra);

        System.out.println("8. 审计");
        Path log = home.resolve("audit.log"), cp = home.resolve("tamper.log");
        ok("哈希链完整", Audit.verify(log) == 0);
        List<String> ls = new ArrayList<>(Files.readAllLines(log));
        ls.set(3, ls.get(3).replace("\"event\":\"", "\"event\":\"x"));
        Files.write(cp, ls);
        ok("改动第 4 行能被发现", Audit.verify(cp) == 5);

        System.out.println("9. 安全邮件（模拟发信）");
        mail(Files.createTempDirectory(home, "mail"));

        System.out.println("10. 网关设置（真实管理端，经 Unix 套接字）");
        boolean linux = System.getProperty("os.name").startsWith("Linux");
        // 管理端直接调用 Linux 系统功能；在 Mac 上发布时跳过，由 GitHub 的 Linux 环境补测
        if (linux) manage(Files.createTempDirectory(home, "mg")); else System.out.println("  跳过：只能在 Linux 上运行");

        System.out.println("11. 端口映射与国家");
        maps(Files.createTempDirectory(home, "map"));
        System.out.println("12. 中转");
        relays(Files.createTempDirectory(home, "rl"));
        System.out.println("13. 端口识别与监控");
        qcc.gateway.admin.WatchSelfTest.run(Files.createTempDirectory(home, "wt"), GatewaySelfTest::ok);
        System.out.println("14. 负载过高与邮件时段");
        if (linux) busy(Files.createTempDirectory(home, "bz"));
        schedule(Files.createTempDirectory(home, "sc"));
        System.out.println("通过 " + pass + "，失败 " + fail + "（未覆盖：" + (linux ? "" : "管理端设置、") + "双进程启动、终端、文件管理）");
        System.exit(fail == 0 ? 0 : 1);
    }

    /** 只发 ClientHello，读到 ServerHello 后停住（第三方报告 F1 / F3）。返回对方第一帧的类型，-1 = 被直接断开。 */
    static int half(Socket k, String id) throws Exception {
        k.setSoTimeout(4_000);
        k.getOutputStream().write(qcc.auth.ssl.QsslStream.PREFACE);
        qcc.auth.ssl.QsslStream.writeOuter(k.getOutputStream(), 1, Stream.json(Stream.map("v", qcc.auth.ssl.QsslCrypto.MAGIC, "suite", qcc.auth.ssl.QsslCrypto.SUITE, "cr", qcc.auth.ssl.QsslCrypto.b64(new byte[32]),
                "id", id, "idType", "node", "ek", qcc.auth.ssl.QsslCrypto.b64(qcc.auth.crypto.MlKem1024.generate().ek()))));
        try { return qcc.auth.ssl.QsslStream.readOuter(new java.io.DataInputStream(k.getInputStream()), 65537).type(); } catch (IOException e) { return -1; }
    }

    static void attack(Path h) throws Exception {
        System.out.println("6b. 第三方报告中的攻击");
        InetAddress lo = InetAddress.getByName("127.0.0.1");
        ServerSocket web = new ServerSocket(0, 50, lo);
        Thread.ofPlatform().daemon(true).start(() -> app(web));
        Handshake.Identity N = GwClient.identity(MlDsa87.generate()), A = GwClient.identity(MlDsa87.generate()), W = GwClient.identity(MlDsa87.generate()), X = GwClient.identity(MlDsa87.generate());

        // 封锁规则本身（不经网络）
        var g = new qcc.gateway.Guard(h.resolve("g.state"));
        var K = qcc.gateway.Guard.Kind.SIGN;
        g.strike("node", "198.51.100.1", K); g.strike("node", "198.51.100.1", K);
        boolean none = g.until("198.51.100.1") == 0;
        long one = g.strike("node", "198.51.100.1", K).until() - System.currentTimeMillis();
        ok("签名错误 3 次封 1 小时", none && Math.abs(one - 3_600_000) < 1_000);
        g.save();
        var g2 = new qcc.gateway.Guard(h.resolve("g.state"));
        ok("重启后仍然有效", g2.until("198.51.100.1") > 0);
        long now = System.currentTimeMillis();
        g2.unblock("all");
        g2.apply("ban 198.51.100.1 198.51.100.1 " + (now - 1_000) + " 1 SIGN", now);
        for (int i = 0; i < 2; i++) g2.strike("node", "198.51.100.1", K);
        ok("再犯封 24 小时", Math.abs(g2.strike("node", "198.51.100.1", K).until() - now - 86_400_000) < 2_000);
        for (int i = 0; i < 9; i++) g2.strike("node", "2001:db8:1:2::" + i, qcc.gateway.Guard.Kind.PARTIAL);
        ok("握手中断第 10 次才封；IPv6 整个 /64 算一个来源", g2.until(Link.ipKey("2001:db8:1:2::1")) == 0 && g2.strike("node", "2001:db8:1:2:ffff::1", qcc.gateway.Guard.Kind.PARTIAL).until() > 0);
        for (int i = 0; i < 20; i++) g2.strike("node", "127.0.0.1", K);
        ok("本机自检不会被封；解除命令有效", g2.until("127.0.0.1") == 0 && g2.unblock("198.51.100.1") == 1 && g2.until("198.51.100.1") == 0);

        int port; try (ServerSocket f = new ServerSocket(0, 1, lo)) { port = f.getLocalPort(); }
        GatewayConfig cfg = GatewayConfig.parse("port=" + port + "\nbind=0.0.0.0\nmaxConnections=150\ntarget.web=http://127.0.0.1:" + web.getLocalPort() + "\ntarget.web.access=public\ntarget.in=tcp://127.0.0.1:" + web.getLocalPort() + "\ntarget.in.access=" + W.addr() + "\n", h.toString());
        var s = new NetServer(cfg, N, A.addr(), h.resolve("a.sock"));
        s.visitorIdleMs = 1_500;
        boolean linux = System.getProperty("os.name").startsWith("Linux");
        qcc.gateway.admin.AdminServer as = null;
        Access acc = null;
        if (linux) {
            acc = new Access(cfg, new Audit(h.resolve("audit.log")));
            Path k = h.resolve("w.dsapublic");
            Files.writeString(k, "name=w\naddress=" + W.addr() + "\nkey=" + qcc.auth.ssl.QsslCrypto.b64(W.pk()) + "\n");
            acc.add(k);
            as = new qcc.gateway.admin.AdminServer(cfg, A, acc, new Audit(h.resolve("audit2.log")));
            as.start(h.resolve("a.sock"));
        }
        Thread.ofPlatform().daemon(true).start(() -> { try { s.run(); } catch (IOException e) { e.printStackTrace(); } });
        Thread.sleep(500);

        // F4：只发 PING 不读回应
        ok("F4 只发 PING 不读回应：很快断开", flood(port, N.addr(), 0x10, new byte[8]));
        ok("F4 同类：不停打开无效的流、不读拒绝：很快断开", flood(port, N.addr(), 1, Stream.json(Stream.map("kind", "http", "target", "nope"))));

        // F2：匿名连接只发 PING
        GwClient f2 = GwClient.login(GwClient.dial("127.0.0.1", port, null), N.addr(), null, 0, null);
        Thread.sleep(3_500);
        ok("F2 匿名连接长时间不打开网页会断开", dead(f2));
        if (!linux) { System.out.println("  跳过其余：Mac 的回环网卡没有 127.0.0.2"); return; }
        s.visitorIdleMs = 300_000;
        List<GwClient> many = new ArrayList<>();
        int refused = 0;
        for (int i = 0; i < 59; i++) many.add(GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.4"), N.addr(), i % 2 == 0 ? null : X, 0, null));
        Thread.sleep(6_500);
        for (int i = 0; i < 6; i++) { GwClient c = GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.4"), N.addr(), X, 0, null); Thread.sleep(100); if (c.conn().goaway() != null) refused++; }
        ok("F2 同一来源的访客最多 64 条（随便生成的证书也算）", refused == 1 && many.get(0).conn().goaway() == null);
        for (GwClient c : many) c.close();

        // F1：握手频率
        int hello = 0, lim = 0;
        for (int i = 0; i < 70; i++) try { GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.5"), N.addr(), null, 0, null).close(); hello++; } catch (Err e) { if (e.code == Err.LIMIT) lim++; }
        ok("F1 每个来源每分钟约 60 次握手（放行 " + hello + "，拒绝 " + lim + "）", hello >= 60 && hello < 68 && lim > 0);

        // 复测报告：用匿名登录抹掉“握手没有完成”的计数（9 次中断 + 1 次登录，循环）
        int broken = 0;
        for (int i = 0; i < 30 && s.guard.until("127.0.0.6") == 0; i++) {
            try (Socket k = new Socket(lo, port, InetAddress.getByName("127.0.0.6"), 0)) { if (half(k, N.addr()) == 2) broken++; }
            Thread.sleep(60);
            if (i % 9 == 8) code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.6"), N.addr(), null, 0, null).close());
        }
        ok("复测绕过：穿插匿名登录仍会被封（第 " + broken + " 次中断）", s.guard.until("127.0.0.6") > 0 && broken <= 12);
        for (int i = 0; i < 12; i++) {
            try (Socket k = new Socket(lo, port, InetAddress.getByName("127.0.0.7"), 0)) { half(k, N.addr()); }
            Thread.sleep(60);
            code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.7"), N.addr(), null, 0, null).close());
        }
        ok("共用来源：有人中断、有人正常打开，不会误封", s.guard.until("127.0.0.7") == 0);

        // 换很多 IP 一起来
        int full = s.strangersPerSecond, in = 0, out = 0;
        s.strangersPerSecond = 5;
        s.guard.good("127.0.0.9");
        for (int j = 30; j < 60; j++) { String ip = "127.0.0." + j; if (code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, ip), N.addr(), null, 0, null).close()) == 0) in++; else out++; }
        ok("多个 IP 合计限速（放行 " + in + "，拒绝 " + out + "），维护者的来源不受影响", in >= 5 && out > 5 && code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.9"), N.addr(), null, 0, null).close()) == 0);
        s.strangersPerSecond = full;
        Thread.sleep(1_000);

        // F3：占住管理登录名额
        List<Socket> hold = new ArrayList<>();
        int got = 0;
        for (int i = 0; i < 6; i++) { Socket k = new Socket(lo, port, InetAddress.getByName("127.0.0.2"), 0); hold.add(k); if (half(k, A.addr()) == 2) got++; }
        ok("F3 每个来源最多 4 条未完成的管理登录", got == 4);
        acc.guard.good("127.0.0.3");
        until(() -> s.guard.known("127.0.0.3"));
        got = 0;
        for (int j = 10; j < 20; j++) for (int i = 0; i < 4; i++) { Socket k = new Socket(lo, port, InetAddress.getByName("127.0.0." + j), 0); hold.add(k); if (half(k, A.addr()) == 2) got++; }
        GwClient me = GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.3"), A.addr(), W, 0, "t");
        ok("F3 十个来源一起占名额（" + got + "/40）时，维护者用过的来源仍能登录", got <= 28 && me.session.info.get("ok") != null);
        long t0 = System.currentTimeMillis();
        boolean cut = true;
        for (Socket k : hold.subList(0, 4)) { k.setSoTimeout(12_000); try { while (k.getInputStream().read() >= 0) { } } catch (java.net.SocketTimeoutException e) { cut = false; } catch (IOException ignored) { } }
        ok("F3 未完成的登录 10 秒内断开", cut && System.currentTimeMillis() - t0 < 12_000);
        for (Socket k : hold) k.close();
        final Access ac = acc;
        for (int i = 0; i < 6; i++) { Socket k = new Socket(lo, port, InetAddress.getByName("127.0.0.2"), 0); half(k, A.addr()); k.close(); }
        until(() -> s.guard.until("127.0.0.2") > 0);
        ok("F3 握手中断满 10 次：管理端判定，网站端口同时封锁", ac.guard.until("127.0.0.2") > 0 && code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.2"), N.addr(), null, 0, null)) == Err.LIMIT);

        // 封锁不影响已登录会话的恢复；网络进程发现的封锁同步给管理端
        for (int i = 0; i < 3; i++) { GwClient c = GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.3"), N.addr(), X, 0, null); code(() -> c.target("tcp", "in")); code(() -> c.target("tcp", "in")); if (i == 1 && s.guard.until("127.0.0.3") > 0) got = 99; c.close(); }
        until(() -> ac.guard.until("127.0.0.3") > 0);
        ok("证书不在名单里访问受限目标 3 次被封（一条连接只记一次），并同步给管理端", got != 99 && ac.guard.until("127.0.0.3") > 0);
        me.conn().link.close();
        Thread.sleep(200);
        GwClient back = GwClient.resume(GwClient.dial("127.0.0.1", port, "127.0.0.3"), me.session);
        ok("被封锁时：不能新登录，已登录的会话可以恢复", back.session.info.get("ok") != null && code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.3"), A.addr(), W, 0, "t")) == Err.LIMIT);
        Files.writeString(h.resolve("unblock"), "127.0.0.3");
        until(() -> s.guard.until("127.0.0.3") == 0);
        ok("qccgw unblock 后立即可以登录", code(() -> GwClient.login(GwClient.dial("127.0.0.1", port, "127.0.0.3"), A.addr(), W, 0, "t").close()) == 0);
    }

    /** 登录后只发不读，最多 20 秒。返回对方是否主动断开。 */
    static boolean flood(int port, String id, int type, byte[] body) throws Exception {
        var c = Handshake.connect(GwClient.dial("127.0.0.1", port, null), id, null, 0, null).conn;      // 没有启动读循环
        var send = c.getClass().getDeclaredMethod("send", int.class, int.class, byte[].class, int.class, boolean.class);
        send.setAccessible(true);
        var dl = c.link.deadline(20_000);
        try { for (int i = 1; ; i += 2) send.invoke(c, type, type == 1 ? i : 0, body, 0, true); }
        catch (java.lang.reflect.InvocationTargetException e) { return dl.cancel(false); }
    }
    static boolean dead(GwClient c) { try { c.conn().link.out.write(new byte[1]); Thread.sleep(100); c.conn().link.out.write(new byte[1]); return false; } catch (IOException | InterruptedException e) { return true; } }

    static void until(java.util.function.BooleanSupplier c) throws InterruptedException { for (int i = 0; i < 200 && !c.getAsBoolean(); i++) Thread.sleep(50); }

    static void manage(Path h) throws Exception {
        int port;
        try (var t = new java.net.ServerSocket(0)) { port = t.getLocalPort(); }
        GatewayConfig cfg = GatewayConfig.parse("bind=127.0.0.1\nport=" + port + "\n", h.toString());
        Handshake.Identity adm = GwClient.identity(MlDsa87.generate()), w = GwClient.identity(MlDsa87.generate()), ops = GwClient.identity(MlDsa87.generate());
        Files.createDirectories(h.resolve("authorized"));
        for (var x : List.of(w, ops)) {
            Path f = h.resolve((x == w ? "wang" : "ops") + ".dsapublic");
            Files.writeString(f, "name=" + (x == w ? "wang" : "ops") + "\naddress=" + x.addr() + "\nkey=" + qcc.auth.ssl.QsslCrypto.b64(x.pk()) + "\n" + (x == w ? "" : "users=nobody\n"));
            new Access(cfg, null).add(f);
        }
        Audit audit = new Audit(h.resolve("audit.log"));
        qcc.gateway.admin.AdminServer srv = new qcc.gateway.admin.AdminServer(cfg, adm, new Access(cfg, audit), audit);
        List<String> out = java.util.Collections.synchronizedList(new ArrayList<>());
        srv.manage.opener = x -> new qcc.gateway.Notifier.Sender() {
            @Override public List<String> send(List<String> to, String subject, String body) { out.add(String.join(",", to) + "|" + subject + "|" + body); return List.of(); }
            @Override public void keep() { }
        };
        Path sock = h.resolve("s");
        srv.start(sock);
        var net = new qcc.gateway.net.NetServer(cfg, GwClient.identity(MlDsa87.generate()), adm.addr(), sock);
        Thread.ofPlatform().daemon(true).start(() -> { try { net.run(); } catch (Exception e) { e.printStackTrace(); } });
        Thread.sleep(300);
        java.util.function.Function<Handshake.Identity, GwClient> in = who -> {
            try { return GwClient.login(GwClient.dial("127.0.0.1", cfg.port, null), adm.addr(), who, 30, "t");
            } catch (Exception e) { throw new RuntimeException(e); }
        };
        GwClient c = in.apply(w), o = in.apply(ops);
        Map<String, Object> v = c.manage("overview");
        ok("概览", v.get("version").equals(qcc.gateway.Release.VERSION) && (Long) v.get("memTotalMb") > 0 && (Long) v.get("diskTotalMb") > 0 && Boolean.TRUE.equals(v.get("auditOk")) && v.get("ports") instanceof List<?>);
        ok("不能使用 root 的证书看不到设置", code(() -> o.manage("overview")) == Err.PERMISSION);
        ok("没有配置邮件时不能修改", code(() -> c.manage("mail.set", "{\"to\":\"a@b.co\",\"name\":\"x\",\"zone\":\"\"}", w, adm.addr())) == Err.IO);
        qcc.gateway.Notifier.save(h, "gw@qccio.com", "a@b.co", "机器");
        String args = "{\"to\":\"new@b.co\",\"name\":\"r1\",\"zone\":\"UTC+07:00\"}";
        ok("签名不对不能修改", code(() -> c.manage("mail.set", args, new Handshake.Identity(w.addr(), w.pk(), m -> { m[20] ^= 1; return w.signer().apply(m); }), adm.addr())) == Err.PERMISSION
                && code(() -> c.manage("mail.set", args, ops, adm.addr())) == Err.PERMISSION && qcc.gateway.Notifier.settings(h).to().equals(List.of("a@b.co")));
        c.manage("mail.set", args, w, adm.addr());
        ok("修改收件人，并通知原收件人", qcc.gateway.Notifier.settings(h).to().equals(List.of("new@b.co")) && qcc.gateway.Notifier.settings(h).zone().getId().equals("UTC+07:00") && out.size() == 1 && out.get(0).startsWith("a@b.co|") && out.get(0).contains("127.0.0.1"));
        ok("无效的收件人、时区、多余的项", code(() -> c.manage("mail.set", "{\"to\":\"x\\nfrom=evil@b.co\",\"name\":\"r\",\"zone\":\"\"}", w, adm.addr())) == Err.IO && code(() -> c.manage("mail.set", "{\"to\":\"a@b.co\",\"name\":\"r\",\"zone\":\"Mars\"}", w, adm.addr())) == Err.IO
                && code(() -> c.manage("mail.test", "{\"x\":1}", w, adm.addr())) != 0 && qcc.gateway.Notifier.settings(h).to().equals(List.of("new@b.co")));
        c.manage("mail.test", "{}", w, adm.addr());
        ok("测试邮件", out.size() == 2 && out.get(1).contains("测试邮件"));
        ok("安全事件列表", String.valueOf(c.manage("events").get("events")).contains("config.denied") && !String.valueOf(c.manage("events").get("events")).contains("prev"));
        c.manage("mail.off", "{}", w, adm.addr());
        ok("停用前通知收件人", qcc.gateway.Notifier.settings(h) == null && out.size() == 3 && out.get(2).startsWith("new@b.co|"));
        ok("未知操作", code(() -> c.manage("mail.steal")) == Err.TARGET_NOT_ALLOWED);
        int[] reloads = {0};
        Path conf = h.resolve("gateway.properties");
        Files.writeString(conf, "# 我的注释\nport=" + cfg.port + "\n");
        srv.manage.enable(conf, () -> reloads[0]++);
        String m1 = "{\"name\":\"web\",\"http\":true,\"local\":8080,\"port\":9111,\"site\":\"\",\"access\":\"public\",\"create\":true}";
        c.manage("map.set", m1, w, adm.addr());
        until(() -> reloads[0] == 1);
        ok("添加端口映射", reloads[0] == 1 && Files.readString(conf).contains("# 我的注释") && GatewayConfig.load(conf).targets.get("web").listen() == 9111 && String.valueOf(c.manage("maps")).contains("name=web"));
        ok("同名、注入、坏名单被拒绝，配置不变", code(() -> c.manage("map.set", m1, w, adm.addr())) == Err.IO && code(() -> c.manage("map.set", m1.replace("true}", "false}").replace("public", "Qbad"), w, adm.addr())) == Err.IO
                && code(() -> c.manage("map.set", m1.replace("true}", "false}").replace("\"site\":\"\"", "\"site\":\"a\\nport=1\""), w, adm.addr())) == Err.IO && GatewayConfig.load(conf).targets.get("web").access().isEmpty());
        String rl = "{\"mode\":\"list\",\"access\":\"" + w.addr() + "\",\"mbps\":50}";
        c.manage("relay.set", rl, w, adm.addr());
        until(() -> reloads[0] == 2);
        ok("中转设置：保存、读取；空名单与注入被拒绝", c.manage("relay").get("mode").equals("list") && c.manage("overview").get("relay").equals("list") && GatewayConfig.load(conf).relayMbps == 50 && Files.readString(conf).contains("# 我的注释")
                && code(() -> c.manage("relay.set", "{\"mode\":\"list\",\"access\":\"\",\"mbps\":1}", w, adm.addr())) == Err.IO && code(() -> c.manage("relay.set", "{\"mode\":\"open\\nport=1\",\"access\":\"\",\"mbps\":1}", w, adm.addr())) == Err.IO
                && GatewayConfig.load(conf).targets.size() == 1);
        c.manage("map.del", "{\"name\":\"web\"}", w, adm.addr());
        until(() -> reloads[0] == 3);
        ok("删除端口映射", reloads[0] == 3 && GatewayConfig.load(conf).targets.isEmpty());
        String ws = "{\"warn\":70,\"limit\":85,\"recover\":60,\"mem\":96,\"busy\":false,\"disk\":5,\"times\":4,\"mbps\":50,\"ports\":true}";
        c.manage("watch.set", ws, w, adm.addr());
        Map<String, Object> wi = c.manage("watch");
        ok("监控设置：保存、读取，不合理的被拒绝", wi.get("warn").equals(70L) && wi.get("busy").equals(false) && wi.get("mbps").equals(50L) && code(() -> c.manage("watch.set", ws.replace("70", "90"), w, adm.addr())) == Err.IO && code(() -> c.manage("watch.set", ws, ops, adm.addr())) == Err.PERMISSION);
        ok("不能停止或禁止网关端口，写错端口被拒绝", code(() -> c.manage("port.block", "{\"proto\":\"tcp\",\"port\":" + cfg.port + "}", w, adm.addr())) == Err.IO && code(() -> c.manage("port.stop", "{\"proto\":\"tcp\",\"port\":" + cfg.port + ",\"pid\":1,\"start\":1,\"off\":false}", w, adm.addr())) == Err.IO
                && code(() -> c.manage("port.block", "{\"proto\":\"tcp; reboot\",\"port\":80}", w, adm.addr())) == Err.IO && code(() -> c.manage("port.block", "{\"proto\":\"tcp\",\"port\":0}", w, adm.addr())) == Err.IO);
        ok("端口列表标出网关自己", ((List<?>) c.manage("overview").get("ports")).stream().anyMatch(x -> Boolean.TRUE.equals(((Map<?, ?>) x).get("gateway")) && "gateway".equals(((Map<?, ?>) x).get("kind")) || Boolean.TRUE.equals(((Map<?, ?>) x).get("mine"))));
        try (var t = new java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))) {
            ok("端口与程序对应", qcc.gateway.admin.Inspect.ports().stream().anyMatch(p -> p.port() == t.getLocalPort() && p.scope().equals("local") && p.pid() == ProcessHandle.current().pid() && p.program().startsWith("qcc.gateway")));
        }
        srv.stop();
    }

    /** 一个本机能连上自己的非回环 IPv4 地址；VPN 等虚拟网卡可能不行，逐个试。没有 = null，跳过相关检查。 */
    static String nic() throws IOException {
        for (InetAddress a : java.net.NetworkInterface.networkInterfaces().flatMap(java.net.NetworkInterface::inetAddresses).filter(a -> a instanceof java.net.Inet4Address && !a.isLoopbackAddress() && !a.isLinkLocalAddress()).toList())
            try (ServerSocket s = new ServerSocket(0, 1, a); Socket k = new Socket()) { k.connect(s.getLocalSocketAddress(), 1000); return a.getHostAddress(); } catch (IOException ignored) { }
        return null;
    }

    static int free() throws IOException { try (var t = new java.net.ServerSocket(0)) { return t.getLocalPort(); } }

    static void maps(Path h) throws Exception {
        ok("国家：IPv4 / IPv6 / 内网", qcc.gateway.Geo.code("103.197.243.82").equals("KH") && qcc.gateway.Geo.country("103.197.243.82").equals("柬埔寨") && qcc.gateway.Geo.code("2001:f40:978::1").equals("MY")
                && qcc.gateway.Geo.code("192.168.1.1").isEmpty() && qcc.gateway.Geo.code("::1").isEmpty() && qcc.gateway.Geo.code("evil.example.com").isEmpty());
        var web = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        web.createContext("/", x -> { byte[] b = ("host=" + x.getRequestHeaders().getFirst("Host")).getBytes(); x.sendResponseHeaders(200, b.length); x.getResponseBody().write(b); x.close(); });
        web.start();
        int app = web.getAddress().getPort(), main = free(), pub = free();
        Handshake.Identity node = GwClient.identity(MlDsa87.generate()), adm = GwClient.identity(MlDsa87.generate()), w = GwClient.identity(MlDsa87.generate());
        String nic = nic();
        String text = "# 注释\nport=" + main + "\ntarget.site=http://127.0.0.1:" + app + "\ntarget.site.access=public\ntarget.site.port=" + pub + "\ntarget.site.host=safe.qccio.com\n"
                + "target.same=http://127.0.0.1:" + app + "\ntarget.same.access=" + w.addr() + "\ntarget.same.port=" + app + "\n";
        GatewayConfig cfg = GatewayConfig.parse(text, h.toString());
        var net = new qcc.gateway.net.NetServer(cfg, node, adm.addr(), h.resolve("none"));
        Thread.ofPlatform().daemon(true).start(() -> { try { net.run(); } catch (Exception e) { e.printStackTrace(); } });
        Thread.sleep(600);
        java.util.function.BiFunction<String, GwClient, String> get = (target, c) -> {
            try {
                Stream s = c.conn().open(target == null ? Stream.map("kind", "http") : Stream.map("kind", "http", "target", target));
                s.write("GET / HTTP/1.1\r\nHost: 127.0.0.1:5\r\n\r\n".getBytes());
                s.eof();
                String r = new String(GwClient.all(s));
                return r.substring(r.indexOf("\r\n\r\n") + 4);
            } catch (IOException e) { return "拒绝"; }
        };
        GwClient c = GwClient.login(GwClient.dial("127.0.0.1", pub, null), node.addr(), null, 0, null);
        ok("单独端口：不写名称直接到达，并改写域名", get.apply(null, c).equals("host=safe.qccio.com"));
        ok("单独端口不能访问其他目标", get.apply("same", c).equals("拒绝"));
        ok("单独端口不接受管理身份", !GwClient.probe("127.0.0.1", pub, adm.addr()));
        try (Socket k = new Socket("127.0.0.1", pub)) {
            k.getOutputStream().write("GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes());
            ok("普通浏览器打开时回答说明，不转发给应用", new String(k.getInputStream().readAllBytes(), "UTF-8").matches("(?s)HTTP/1.1 426 .*QCC-SSL.*"));
        }
        ok("浏览器入口：WebSocket 承载 QCC-SSL", ws(pub).equals("127"));
        try (Socket k = new Socket("127.0.0.1", main)) {
            k.setSoTimeout(3000);
            k.getOutputStream().write("GET /qssl HTTP/1.1\r\nHost: x\r\n\r\n".getBytes());
            ok("管理用的主端口不回答 HTTP", closed(k));
        }
        ok("主端口仍可按名称访问", get.apply("site", GwClient.login(GwClient.dial("127.0.0.1", main, null), node.addr(), null, 0, null)).equals("host=safe.qccio.com"));
        if (nic != null) {
            ok("对外端口与应用端口相同", get.apply(null, GwClient.login(GwClient.dial(nic, app, null), node.addr(), w, 0, null)).equals("host=127.0.0.1:5"));
            ok("不在名单里的证书和匿名被拒绝", code(() -> GwClient.login(GwClient.dial(nic, app, null), node.addr(), null, 0, null)) == Err.NOT_AUTHORISED && code(() -> GwClient.login(GwClient.dial(nic, app, null), node.addr(), adm, 0, null)) == Err.NOT_AUTHORISED);
        }
        String e = GatewayConfig.edit(text, "site", List.of());
        ok("删除映射只动它自己的几行", e.startsWith("# 注释\nport=") && !e.contains("target.site") && e.contains("target.same.port") && GatewayConfig.parse(e, h.toString()).targets.size() == 1);
        ok("端口冲突、低端口被拒绝", bad("port=9443\ntarget.a=tcp://127.0.0.1:1\ntarget.a.access=public\ntarget.a.port=9443\n") && bad("target.a=tcp://127.0.0.1:1\ntarget.a.access=public\ntarget.a.port=443\n")
                && bad("target.a.port=5000\n"));
        web.stop(0);
    }

    static void relays(Path h) throws Exception {
        String nic = nic();
        ok("配置：默认关闭；名单不能为空；模式写错拒绝启动", GatewayConfig.parse("", h.toString()).relayMode.equals("off") && bad("relay.mode=list") && bad("relay.mode=all") && bad("relay.mode=list\nrelay.access=Qbad"));
        if (nic == null) { System.out.println("  跳过：没有非回环网卡"); return; }
        InetAddress na = InetAddress.getByName(nic);
        Handshake.Identity N = GwClient.identity(MlDsa87.generate()), T = GwClient.identity(MlDsa87.generate()), W = GwClient.identity(MlDsa87.generate()), X = GwClient.identity(MlDsa87.generate());
        ServerSocket db = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), junk = new ServerSocket(0, 50, na), hidden = new ServerSocket(0, 50, na), quiet = new ServerSocket(0, 50, na);
        Thread.ofPlatform().daemon(true).start(() -> echo(db));
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        Thread.ofPlatform().daemon(true).start(() -> { while (true) try { Socket k = junk.accept(); Thread.ofVirtual().start(() -> { try (k) { k.getOutputStream().write("220 smtp ready\r\n".getBytes()); k.setSoTimeout(1500); int c; while ((c = k.getInputStream().read()) >= 0) synchronized (got) { got.write(c); } } catch (IOException ignored) { } }); } catch (IOException e) { return; } });
        int tp = free(), open = free(), list = free(), off = free();
        run(h, "port=" + tp + "\ntarget.db=tcp://127.0.0.1:" + db.getLocalPort() + "\ntarget.db.access=" + W.addr() + "\n", T);
        String allow = "allowTargets=" + nic + ":" + tp + "," + nic + ":" + junk.getLocalPort() + "," + nic + ":" + quiet.getLocalPort() + ",127.0.0.1:" + db.getLocalPort() + "\n";
        run(h, "port=" + open + "\nrelay.mode=open\nrelay.mbps=0\n" + allow, N);
        run(h, "port=" + list + "\nrelay.mode=list\nrelay.mbps=8\nrelay.access=" + W.addr() + "\n" + allow, N);
        run(h, "port=" + off + "\ntarget.db=tcp://127.0.0.1:" + db.getLocalPort() + "\ntarget.db.access=public\n" + allow, N);
        Thread.sleep(500);
        ok("开放模式：匿名不能登录，任何证书可以", code(() -> nodeLogin(open, N, null)) == 4 && code(() -> nodeLogin(open, N, X)) == 0);
        ok("名单模式：不在名单里的证书不能登录", code(() -> nodeLogin(list, N, X)) == 4 && code(() -> nodeLogin(list, N, W)) == 0);
        ok("关闭时拒绝中转", code(() -> hop(nodeLogin(off, N, W), nic, tp)) == 12);
        GwClient r = nodeLogin(open, N, W);
        Socket k = local(hop(r, nic, tp));
        GwClient in = GwClient.login(GwClient.dial("127.0.0.1", k.getLocalPort(), null), T.addr(), W, 0, "t");
        byte[] big = new byte[20 << 20];
        new Random(2).nextBytes(big);
        Stream t = in.target("tcp", "db");
        long t0 = System.nanoTime();
        Thread.ofPlatform().start(() -> { try { t.write(big); t.eof(); } catch (IOException e) { e.printStackTrace(); } });
        boolean eq = Arrays.equals(big, GwClient.all(t));
        ok("经中转与目标直接握手，20 MB 往返一致（" + (long) (20.97e9 / (System.nanoTime() - t0)) + " MB/s）", eq);
        ok("中转服务器冒充不了目标", code(() -> GwClient.login(GwClient.dial("127.0.0.1", local(hop(r, nic, tp)).getLocalPort(), null), N.addr(), W, 0, "t")) == Err.UNKNOWN_ID);
        ok("不能中转到本机、内网、低端口、怪地址", code(() -> hop(r, "127.0.0.1", db.getLocalPort())) == 12 && code(() -> hop(r, "localhost", db.getLocalPort())) == 12 && code(() -> hop(r, "::1", 5000)) == 12
                && code(() -> hop(r, nic, hidden.getLocalPort())) == 12 && code(() -> hop(r, "169.254.169.254", 8080)) == 12 && code(() -> hop(r, "::ffff:127.0.0.1", 5000)) == 12
                && code(() -> hop(r, "2002:7f00:1::1", 5000)) == 12 && code(() -> hop(r, "fd00::1", 5000)) == 12 && code(() -> hop(r, "8.8.8.8", 443)) == 5 && code(() -> hop(r, "a/b", 5000)) == 5);
        Stream j = hop(r, nic, junk.getLocalPort());
        // 对方可能已经先断开，写入报错也属于预期
        code(() -> { j.write("QSSLS/1\n".getBytes()); j.write(qcc.auth.ssl.QsslStream.outer(1, "{}".getBytes())); j.write(qcc.auth.ssl.QsslStream.outer(16, "MAIL FROM:<spam>".getBytes())); });
        int jc = code(() -> GwClient.all(j));
        Stream raw = hop(r, nic, junk.getLocalPort());
        code(() -> raw.write("EHLO spam\r\nMAIL FROM:<x>\r\n".getBytes()));
        code(() -> GwClient.all(raw));
        Thread.sleep(300);
        String g; synchronized (got) { g = got.toString(StandardCharsets.ISO_8859_1); }
        ok("目标不是 QCC-SSL 时断开，除一条握手消息外什么都送不出去", jc == 17 && !g.contains("spam") && !g.contains("EHLO"));
        List<Stream> many = new ArrayList<>();
        GwClient m = nodeLogin(open, N, X);
        int c = 0;
        for (int i = 0; i < 20 && c == 0; i++) c = code(() -> many.add(hop(m, nic, quiet.getLocalPort())));
        ok("同一证书最多 16 条（" + many.size() + "）", c == Err.LIMIT && many.size() == 16);
        GwClient lr = nodeLogin(list, N, W);
        GwClient li = GwClient.login(GwClient.dial("127.0.0.1", local(hop(lr, nic, tp)).getLocalPort(), null), T.addr(), W, 0, "t");
        Stream lt = li.target("tcp", "db");
        byte[] part = Arrays.copyOf(big, 2 << 20);
        long l0 = System.nanoTime();
        Thread.ofPlatform().start(() -> { try { lt.write(part); lt.eof(); } catch (IOException e) { e.printStackTrace(); } });
        boolean same = Arrays.equals(part, GwClient.all(lt));
        double mbps = 2 * part.length * 8 / 1e6 / ((System.nanoTime() - l0) / 1e9);
        ok(String.format("限速 8 Mbps，实测 %.1f", mbps), same && mbps < 11 && mbps > 4);
        r.close();
        ok("中转断开后，里面的连接随之断开", code(() -> { Thread.sleep(500); in.target("tcp", "db"); }) != 0);
    }

    static void run(Path h, String text, Handshake.Identity n) throws IOException {
        var s = new NetServer(GatewayConfig.parse(text, h.toString()), n, "Qnone", h.resolve("none"));
        Thread.ofPlatform().daemon(true).start(() -> { try { s.run(); } catch (IOException e) { e.printStackTrace(); } });
    }

    static Stream hop(GwClient c, String host, int port) throws IOException { return c.conn().open(Stream.map("kind", "relay", "host", host, "port", (long) port)); }

    /** 把中转流接到一个本机端口，让 Java 客户端在里面再握手一次。返回的 Socket 只用来取端口号。 */
    static Socket local(Stream s) throws IOException {
        ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        Thread.ofPlatform().daemon(true).start(() -> { try (Socket k = ss.accept()) {
            Thread.ofVirtual().start(() -> { try { byte[] b = new byte[16384]; int n; while ((n = k.getInputStream().read(b)) >= 0) s.write(b, 0, n); s.eof(); } catch (IOException ignored) { } });
            byte[] b; while ((b = s.read()) != null) k.getOutputStream().write(b);
        } catch (IOException ignored) { } });
        return new Socket() { @Override public int getLocalPort() { return ss.getLocalPort(); } };
    }

    static void mail(Path h) throws Exception {
        List<String> out = java.util.Collections.synchronizedList(new ArrayList<>());
        boolean[] down = {false};
        qcc.gateway.Notifier.Opener op = x -> new qcc.gateway.Notifier.Sender() {
            @Override public List<String> send(List<String> to, String subject, String body) throws IOException { if (down[0]) throw new IOException("断网"); out.add(subject + "\n" + body); return List.of(); }
            @Override public void keep() { }
        };
        java.util.function.Supplier<qcc.gateway.Notifier> mk = () -> { var n = new qcc.gateway.Notifier(h, "Qadmin", op); n.gatherMs = 200; n.laterMs = 1_500; n.retryMs = 300; return n; };
        Path f = h.resolve("audit.log");
        Audit a = new Audit(f);
        mk.get().start(a, f);
        a.write("login.ok", "addr", "Qold", "name", "x", "ip", "1.1.1.1", "device", "d", "minutes", 5L);
        Thread.sleep(400);
        qcc.gateway.Notifier.save(h, "gw@qccio.com", "a@qccio.com,b@qccio.com", "测试机");
        for (int i = 0; i < 2; i++) a.write("login.ok", "addr", "Qw", "name", "wang", "ip", "2001:db8::5", "device", "Mac\nX: 1", "minutes", 120L);
        until(() -> out.size() == 1);
        ok("启用前的事件不发；一次登录的两条连接合成一封", out.size() == 1 && out.get(0).startsWith("[测试机] 登录成功：wang 来自 2001:db8::5\n") && out.get(0).contains("#2、#3") && !out.get(0).contains("Qold"));
        ok("设备名里的换行被去掉", out.get(0).contains("Mac X: 1"));
        a.write("login.resume", "addr", "Qw", "name", "wang", "ip", "2001:db8::9", "device", "Mac\nX: 1", "minutes", 100L);
        a.write("shell.open", "addr", "Qw");
        Thread.sleep(500);
        ok("同一网络断线恢复不发", out.size() == 1);
        a.write("login.resume", "addr", "Qw", "name", "wang", "ip", "9.9.9.9", "device", "Mac\nX: 1", "minutes", 100L);
        until(() -> out.size() == 2);
        ok("会话换了来源 IP 会通报", out.size() == 2 && out.get(1).contains("9.9.9.9"));
        for (int i = 0; i < 30; i++) a.write("login.fail", "addr", null, "ip", "5.5.5." + i % 3, "reason", "没有授权", "count", 1L);
        Thread.sleep(700);
        boolean quiet = out.size() == 2;
        until(() -> out.size() == 3);
        ok("登录失败汇总成一封", quiet && out.size() == 3 && out.get(2).startsWith("[测试机] 登录失败 30 次") && out.get(2).contains("10 次  5.5.5.1"));
        down[0] = true;
        a.write("start");
        Thread.sleep(700);
        String st = qcc.gateway.Notifier.status(h);
        down[0] = false;
        until(() -> out.size() == 4);
        ok("发送失败会重试，状态可见", st.contains("失败") && st.contains("断网") && out.size() == 4 && out.get(3).contains("网关启动") && qcc.gateway.Notifier.status(h).contains("正常"));
        down[0] = true;
        a.write("keys.changed", "added", "eve Qe", "removed", "", "changed", "");
        Thread.sleep(500);
        Audit b = new Audit(f);                                    // 相当于进程重启：新实例从上次发到的序号继续
        List<String> before = List.copyOf(out);
        down[0] = false;
        until(() -> out.size() > before.size());
        Thread.sleep(500);                                         // 先发信、后记录位置：等旧实例写完再改
        Files.writeString(h.resolve("mail.sent"), "0\n");
        out.clear();
        mk.get().start(b, f);
        b.write("start");
        until(() -> !out.isEmpty());
        ok("重启后补发没有发出的事件", !out.isEmpty() && out.get(0).contains("eve Qe") && out.get(0).contains("等 "));
        Files.writeString(h.resolve("mail.properties"), "from=a@b.c\nto=x@y.z\nrcpt=1\n");
        ok("写错配置项会提示", qcc.gateway.Notifier.status(h).contains("rcpt"));
    }

    /** 负载过高：访客 503，名单里的证书照常；统计报给管理进程。 */
    static void busy(Path h) throws Exception {
        var web = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        web.createContext("/", x -> { byte[] b = "hello".getBytes(); x.sendResponseHeaders(200, b.length); x.getResponseBody().write(b); x.close(); });
        web.start();
        int app = web.getAddress().getPort(), main = free();
        Handshake.Identity node = GwClient.identity(MlDsa87.generate()), w = GwClient.identity(MlDsa87.generate());
        GatewayConfig cfg = GatewayConfig.parse("bind=127.0.0.1\nport=" + main + "\ntarget.web=http://127.0.0.1:" + app + "\ntarget.web.access=public\ntarget.raw=tcp://127.0.0.1:" + app + "\ntarget.raw.access=public\ntarget.vip=http://127.0.0.1:" + app + "\ntarget.vip.access=" + w.addr() + "\n", h.toString());
        // 模拟管理进程的套接字
        Path sock = h.resolve("s");
        ServerSocketChannel u = ServerSocketChannel.open(java.net.StandardProtocolFamily.UNIX);
        u.bind(java.net.UnixDomainSocketAddress.of(sock));
        var link = new java.util.concurrent.CompletableFuture<Link>();
        Thread.ofPlatform().daemon(true).start(() -> { try { Link l = new Link(u.accept(), ""); l.in.readUTF(); link.complete(l); } catch (IOException e) { link.completeExceptionally(e); } });
        var net = new NetServer(cfg, node, GwClient.identity(MlDsa87.generate()).addr(), sock);
        Thread.ofPlatform().daemon(true).start(() -> { try { net.run(); } catch (Exception e) { e.printStackTrace(); } });
        Link l = link.get(10, java.util.concurrent.TimeUnit.SECONDS);
        var o = new java.io.DataOutputStream(l.out);
        String get = "GET / HTTP/1.1\nHost: x\n\n";
        GwClient v = nodeLogin(main, node, null), k = nodeLogin(main, node, w);
        boolean before = http(v, get).endsWith("hello");
        o.writeUTF("busy 1");
        until(() -> net.overload);
        String b = http(v, get);
        ok("负载过高：访客收到 503 和 Retry-After，应用没有被打扰", before && b.startsWith("HTTP/1.1 503 ") && b.contains("Retry-After: ") && code(() -> v.target("tcp", "raw")) == Err.OVERLOADED);
        ok("名单里的证书照常访问", http(k, get).endsWith("hello"));
        o.writeUTF("busy 0");
        until(() -> !net.overload);
        ok("恢复后自动放开", http(v, get).endsWith("hello"));
        o.writeUTF("busy 1");
        until(() -> net.overload);
        l.close();
        until(() -> !net.overload);
        ok("与管理进程断开时不会一直停在 503", !net.overload);
    }

    /** 发送时段、每日报告、异地登录。 */
    static void schedule(Path h) throws Exception {
        List<String> out = java.util.Collections.synchronizedList(new ArrayList<>());
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis());
        int hour = java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).getHour(), h1 = (hour + 3) % 24, h2 = (hour + 15) % 24;
        boolean[] down = {false};
        var n = new qcc.gateway.Notifier(h, "Qadmin", x -> new qcc.gateway.Notifier.Sender() {
            @Override public List<String> send(List<String> to, String subject, String body) throws IOException { if (down[0]) throw new IOException("断网"); out.add(subject + "\n" + body); return List.of(); }
            @Override public void keep() { }
        });
        n.gatherMs = 200; n.laterMs = 1_000; n.retryMs = 200; n.clock = now::get;
        int[] asked = {0};
        n.daily = () -> { asked[0]++; return "\n【负载】ok"; };
        qcc.gateway.Notifier.save(h, "gw@qccio.com", "a@qccio.com", "测试机", "UTC");
        qcc.gateway.Notifier.schedule(h, h2 + "," + h1, "" + h1);
        var s = qcc.gateway.Notifier.settings(h);
        ok("保存发送时段", s.digest().equals(List.of(Math.min(h1, h2), Math.max(h1, h2))) && s.report() == h1 && bad(() -> qcc.gateway.Notifier.schedule(h, "24", "")) && bad(() -> qcc.gateway.Notifier.schedule(h, "x", "")) && bad(() -> qcc.gateway.Notifier.schedule(h, "", "1,2")));
        Path f = h.resolve("audit.log");
        Audit a = new Audit(f);
        n.start(a, f);
        a.write("login.ok", "addr", "Q1", "name", "wang", "ip", "8.8.8.8", "device", "d", "minutes", 5L);
        a.write("login.fail", "ip", "5.5.5.5", "reason", "签名错误");
        Thread.sleep(1_600);
        boolean held = out.isEmpty();
        a.write("port.new", "proto", "tcp", "port", 4444L, "scope", "public", "program", "/tmp/x\n假的", "unit", "", "exe", "/tmp/x", "kind", "unknown", "level", "warn");
        until(() -> out.size() == 1);
        ok("一般事件等到时段，新端口立即发，并带上攒着的事件", held && out.size() == 1 && out.get(0).startsWith("[测试机] 出现新的监听端口：tcp 4444 等 ") && out.get(0).contains("wang") && !out.get(0).contains("\n假的") && out.get(0).contains("未识别"));
        a.write("login.ok", "addr", "Q1", "name", "wang", "ip", "103.197.243.82", "device", "d2", "minutes", 5L, "fresh", "country");
        until(() -> out.size() == 2);
        ok("从新的国家登录立即发", out.size() == 2 && out.get(1).startsWith("[测试机] 从新的国家登录：wang") && out.get(1).contains("柬埔寨"));
        a.write("load.busy", "what", "cpu", "value", 97L, "minutes", 5L, "busy", true, "top", "xmrig 390%");
        until(() -> out.size() == 3);
        ok("负载过高的邮件说明原因和处理", out.get(2).startsWith("[测试机] 负载过高：CPU 97%") && out.get(2).contains("xmrig 390%") && out.get(2).contains("503"));
        a.write("start", "version", "x");
        Thread.sleep(600);
        boolean wait = out.size() == 3;
        now.addAndGet(4 * 3_600_000);                              // 过了第一个时段
        down[0] = true;
        a.write("login.fail", "ip", "5.5.5.6", "reason", "签名错误");
        until(() -> asked[0] == 1);
        Thread.sleep(300);
        down[0] = false;
        now.addAndGet(120_000);
        a.write("login.fail", "ip", "5.5.5.7", "reason", "签名错误");
        until(() -> out.size() >= 5);
        String all = String.join("\n\n", out.subList(3, out.size()));
        ok("到时段后发出攒着的事件和每日报告；失败重试时统计不丢", wait && out.size() == 5 && all.contains("每日报告") && all.contains("【负载】ok") && all.contains("网关启动") && asked[0] == 1);
        now.addAndGet(3_600_000);
        a.write("login.fail", "ip", "5.5.5.8", "reason", "签名错误");
        Thread.sleep(700);
        ok("同一天只发一次每日报告", out.stream().filter(x -> x.contains("每日报告")).count() == 1);
        String rep = out.stream().filter(x -> x.contains("每日报告")).findFirst().orElse("");
        ok("每日报告的登录汇总", rep.contains("wang  8.8.8.8（美国）  1 次") && rep.contains("【登录失败】") && rep.contains("出现新的监听端口  1 次"));
    }
    interface Io { void run() throws Exception; }
    static boolean bad(Io a) { try { a.run(); return false; } catch (IllegalArgumentException e) { return true; } catch (Exception e) { return false; } }

    static boolean closed(Socket k) { try { return k.getInputStream().read() < 0; } catch (java.net.SocketTimeoutException e) { return false; } catch (IOException e) { return true; } }

    /** 经 WebSocket 发送前导与一个身份不存在的 ClientHello（拆成零碎的帧），返回对方外层帧的类型。 */
    static String ws(int port) throws Exception {
        var got = new java.util.concurrent.CompletableFuture<String>();
        var http = java.net.http.HttpClient.newHttpClient();
        var w = http.newWebSocketBuilder().buildAsync(java.net.URI.create("ws://127.0.0.1:" + port + "/qssl"), new java.net.http.WebSocket.Listener() {
            @Override public java.util.concurrent.CompletionStage<?> onBinary(java.net.http.WebSocket s, java.nio.ByteBuffer b, boolean last) { if (b.remaining() > 4) got.complete((b.get(4) & 0xff) + ""); s.request(1); return null; }
        }).get();
        w.sendPing(java.nio.ByteBuffer.wrap(new byte[]{1, 2})).get();
        byte[] m = "{\"id\":\"Qnobody\"}".getBytes(), all = new byte[8 + 5 + m.length];
        System.arraycopy("QSSLS/1\n".getBytes(), 0, all, 0, 8);
        all[11] = (byte) (1 + m.length); all[12] = 1;
        System.arraycopy(m, 0, all, 13, m.length);
        for (int i = 0; i < all.length; i += 7) w.sendBinary(java.nio.ByteBuffer.wrap(all, i, Math.min(7, all.length - i)), i + 7 >= all.length).get();
        // 没有引用时 HttpClient 会被内存回收提前关闭，收不到回答
        try { return got.get(5, java.util.concurrent.TimeUnit.SECONDS); }
        finally { java.lang.ref.Reference.reachabilityFence(w); java.lang.ref.Reference.reachabilityFence(http); w.abort(); }
    }

    /** 模拟远距离线路：每个方向延迟 ms 毫秒，不限带宽。 */
    static int relay(int to, int ms) throws IOException {
        ServerSocket ss = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
        Thread.ofPlatform().daemon(true).start(() -> { while (true) try { Socket x = ss.accept(), y = new Socket("127.0.0.1", to); x.setTcpNoDelay(true); y.setTcpNoDelay(true); late(x, y, ms); late(y, x, ms); } catch (IOException e) { return; } });
        return ss.getLocalPort();
    }
    record Late(long at, byte[] b) {}
    static void late(Socket from, Socket to, int ms) {
        var q = new java.util.concurrent.LinkedBlockingQueue<Late>();
        Thread.ofPlatform().daemon(true).start(() -> { try { byte[] b = new byte[65536]; int n; while ((n = from.getInputStream().read(b)) >= 0) q.add(new Late(System.nanoTime() + ms * 1_000_000L, Arrays.copyOf(b, n))); } catch (IOException ignored) { } });
        Thread.ofPlatform().daemon(true).start(() -> { try { while (true) { Late l = q.take(); long w = l.at - System.nanoTime(); if (w > 0) Thread.sleep(w / 1_000_000, (int) (w % 1_000_000)); to.getOutputStream().write(l.b); } } catch (IOException | InterruptedException ignored) { } });
    }

    static boolean refused(byte[] sig, String addr) { try { qcc.gateway.Release.verifySig(sig, addr); return false; } catch (IllegalArgumentException e) { return true; } }
    static boolean bad(String conf) { try { GatewayConfig.parse(conf, "/tmp"); return false; } catch (IllegalArgumentException e) { return true; } catch (IOException e) { return false; } }
    static long mins(GwClient c) { return Math.round(((Long) c.session.info.get("expiresAt") - System.currentTimeMillis()) / 60_000.0); }
    static GwClient adminLogin(int port, Handshake.Identity srv, Handshake.Identity me, int ttl) throws Exception { return GwClient.login(GwClient.dial("127.0.0.1", port, null), srv.addr(), me, ttl, "selftest"); }
    static GwClient nodeLogin(int port, Handshake.Identity srv, Handshake.Identity me) throws Exception { return adminLogin(port, srv, me, 0); }
}

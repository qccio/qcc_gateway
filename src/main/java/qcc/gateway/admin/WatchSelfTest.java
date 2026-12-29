package qcc.gateway.admin;

import com.sun.net.httpserver.HttpServer;
import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.ssl.QsslServer;
import qcc.gateway.Audit;
import qcc.gateway.Notifier;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

/** 端口与监控的自测，由 GatewaySelfTest 调用。只启动并结束自己的子进程，不改防火墙，不碰系统服务。 */
public final class WatchSelfTest {
    private static final List<Process> children = new ArrayList<>();

    /** 子进程：模拟一种应用，输出端口。 */
    public static void main(String[] a) throws Exception {
        InetSocketAddress any = new InetSocketAddress("0.0.0.0", a.length > 1 ? Integer.parseInt(a[1]) : 0);
        switch (a[0]) {
            case "http" -> { HttpServer h = HttpServer.create(any, 0); h.createContext("/", x -> { byte[] b = "{\"ok\":true}".getBytes(); x.sendResponseHeaders(200, b.length); x.getResponseBody().write(b); x.close(); }); h.start(); System.out.println(h.getAddress().getPort() + " -"); }
            case "qssl" -> {
                MlDsa87.Keys k = MlDsa87.generate();
                String id = QccAddress.derive(k.pub());
                QsslServer.Identity me = new QsslServer.Identity(id, k.pub(), m -> MlDsa87.signRaw(k.priv(), m), "");
                HttpServer h = HttpServer.create(any, 0);
                h.createContext("/v1/qssl/hello", new QsslServer((i, t) -> i.equals(id) ? me : null, QsslServer.LogLevel.OFF).helloHandler());
                h.start();
                System.out.println(h.getAddress().getPort() + " " + id);
            }
            case "ssh" -> { ServerSocket s = new ServerSocket(); s.bind(any); System.out.println(s.getLocalPort() + " -"); while (true) { var c = s.accept(); c.getOutputStream().write("SSH-2.0-Test_1\r\n".getBytes()); } }
            default -> { ServerSocket s = new ServerSocket(); s.bind(any); System.out.println(s.getLocalPort() + " -"); while (true) { var c = s.accept(); Thread.ofVirtual().start(() -> { try { c.getInputStream().readAllBytes(); } catch (IOException ignored) { } }); } }
        }
    }

    private record Child(Process p, int port, String id) {}
    private static Child child(String kind, int port) throws IOException {
        Process p = new ProcessBuilder(ProcessHandle.current().info().command().orElse("java"), "-cp", System.getProperty("java.class.path"), WatchSelfTest.class.getName(), kind, "" + port).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        children.add(p);
        String[] f = new BufferedReader(new InputStreamReader(p.getInputStream())).readLine().split(" ");
        return new Child(p, Integer.parseInt(f[0]), f[1]);
    }

    public static void run(Path h, BiConsumer<String, Boolean> ok) throws Exception {
        Files.createDirectories(h);
        gauge(ok);
        watch(h.resolve("w"), ok);
        logins(h, ok);
        if (!Files.exists(Path.of("/proc/net/tcp"))) { System.out.println("  （不是 Linux，跳过端口测试）"); return; }
        long me = ProcessHandle.current().pid();
        Ports.self = pid -> pid == me;
        try { ports(h.resolve("p"), ok); } finally { Ports.self = null; children.forEach(Process::destroyForcibly); }
    }

    private static void gauge(BiConsumer<String, Boolean> ok) {
        long m = 60_000, t = 1_000_000;
        Watch.Gauge g = new Watch.Gauge();
        boolean quiet = true;
        for (int i = 0; i < 4; i++) quiet &= g.feed(t += m, 95, 80, 90, 75) < 0;
        quiet &= g.feed(t += m, 60, 80, 90, 75) < 0;                                      // 不到 5 分钟就降下来
        for (int i = 0; i < 5; i++) quiet &= g.feed(t += m, 95, 80, 90, 75) < 0;
        int over = g.feed(t += m, 95, 80, 90, 75);
        for (int i = 0; i < 20; i++) quiet &= g.feed(t += m, 80, 80, 90, 75) < 0;          // 没有低于恢复线，不来回切换
        for (int i = 0; i < 5; i++) quiet &= g.feed(t += m, 50, 80, 90, 75) < 0;
        int calm = g.feed(t += m, 50, 80, 90, 75);
        for (int i = 0; i < 10; i++) quiet &= g.feed(t += m, 85, 80, 90, 75) < 0;
        ok.accept("负载：持续 5 分钟才算过高，低于恢复线 5 分钟才恢复，持续 10 分钟提醒", quiet && over == 2 && calm == 0 && g.feed(t + m, 85, 80, 90, 75) == 1);
    }

    private static Inspect.Port port(String proto, int port, String who, String scope) { return new Inspect.Port(proto, port, scope, 7, who, "", 1, "/usr/bin/" + who, "127.0.0.1"); }
    private static Ports.Row row(Inspect.Port p) { return new Ports.Row(p, new Ports.Seen("http", "", false), null, false, false, false, "warn"); }

    private static void watch(Path h, BiConsumer<String, Boolean> ok) throws Exception {
        Files.createDirectories(h);
        Path log = h.resolve("audit.log");
        List<Boolean> busy = new ArrayList<>();
        Audit audit = new Audit(log);
        Watch w = new Watch(h, audit, new Ports(h, 9443), busy::add);
        java.util.function.Function<String, Long> n = ev -> { try { return Files.readAllLines(log).stream().filter(l -> l.contains("\"" + ev + "\"")).count(); } catch (IOException e) { return -1L; } };
        long t = 1_000_000_000_000L;
        for (int i = 0; i < 40; i++) w.load(t += 10_000, 99, 50);
        boolean on = w.busy();
        for (int i = 0; i < 45; i++) w.load(t += 10_000, 20, 50);
        ok.accept("负载过高时打开 503，恢复后关闭，各通报一次", on && !w.busy() && busy.equals(List.of(true, false)) && n.apply("load.busy") == 1 && n.apply("load.ok") == 1);
        for (int i = 0; i < 200; i++) w.load(t += 10_000, 20, 88);
        ok.accept("内存平时占得多不误报", n.apply("load.high") == 0 && !w.busy());
        w.save(new Watch.Settings(80, 90, 75, 95, false, 10, 3, 20, true));
        for (int i = 0; i < 40; i++) w.load(t += 10_000, 99, 50);
        ok.accept("关闭 503 后只通报", !w.busy() && n.apply("load.busy") == 2 && w.info().get("busy").equals(false));
        boolean bad = false;
        try { w.save(new Watch.Settings(95, 90, 75, 95, true, 10, 3, 20, true)); } catch (IllegalArgumentException e) { bad = true; }
        ok.accept("不合理的设置被拒绝，原设置不变", bad && Files.readString(h.resolve("watch.properties")).contains("warn=80\n"));

        long r = 0;
        t = 1_700_000_000_000L;
        for (int i = 0; i < 20 * 60; i++) w.traffic(t += 60_000, new long[]{r += 37_500_000, 0});         // 5 Mbps
        for (int i = 0; i < 15; i++) w.traffic(t += 60_000, new long[]{r += 375_000_000, 0});             // 50 Mbps，但历史不到一天
        boolean early = n.apply("traffic.high") == 0;
        for (int i = 0; i < 30 * 60; i++) w.traffic(t += 60_000, new long[]{r += 37_500_000, 0});
        w.traffic(t += 60_000, new long[]{r = 5, 0});                                                      // 计数器重置
        for (int i = 0; i < 20; i++) w.traffic(t += 60_000, new long[]{r += 37_500_000, 0});
        boolean calm = n.apply("traffic.high") == 0;
        for (int i = 0; i < 60; i++) w.traffic(t += 60_000, new long[]{r += 375_000_000, 0});
        ok.accept("流量：历史不足、计数器重置不误报；明显超过平均时通报一次", early && calm && n.apply("traffic.high") == 1);

        w.disk(1_000, 100_000); w.disk(900, 100_000); w.disk(50_000, 100_000); w.disk(1_000, 100_000); w.disk(50_000, 1_000_000);
        ok.accept("磁盘不足只在变化时通报；大硬盘剩余 5% 不算", n.apply("disk.low") == 2);

        var base = List.of(row(port("tcp", 80, "nginx", "public")), row(port("tcp", 5000, "db", "local")));
        w.ports(base); w.ports(base); w.ports(base);
        boolean none = n.apply("port.new") == 0;
        var more = List.of(row(port("tcp", 80, "nginx", "public")), row(port("tcp", 4444, "evil", "public")), row(port("tcp", 5001, "x", "local")));
        w.ports(more);
        boolean wait = n.apply("port.new") == 0;
        w.ports(more); w.ports(more);
        ok.accept("新端口：现有的不报，连续两次看到才报，只报一次，本机端口不报", none && wait && n.apply("port.new") == 1 && Files.readString(log).contains("\"evil\""));
        var swap = List.of(row(port("tcp", 80, "evil", "public")));
        for (int i = 0; i < 6; i++) { w.ports(swap); w.ports(swap); w.ports(base); w.ports(base); }
        ok.accept("端口换了程序会通报，来回切换不刷屏", n.apply("port.changed") == 2);
        for (int i = 0; i < 5; i++) { var x = List.of(row(port("udp", 40_000 + i, "app", "public")), row(port("tcp", 50_000 + i, "nginx", "public"))); w.ports(x); w.ports(x); }
        ok.accept("已知程序的随机端口不报", n.apply("port.new") == 1);
        w.save();
        Watch again = new Watch(h, audit, new Ports(h, 9443), b -> { });
        again.ports(more); again.ports(more);
        ok.accept("重启后记得已知的端口", n.apply("port.new") == 1);
        w.visit("stat web 5 1048576 3"); w.visit("stat web 2 0 4"); w.visit("stat a;b 1 1 1"); w.visit("stat web -1 1 1");
        String rep = w.report();
        ok.accept("每日报告的访问统计", rep.contains("web：7 次，1 MB，约 4 个来源") && !rep.contains("a;b") && !w.report().contains("web："));
        ok.accept("审计日志仍然完整", Audit.verify(log) == 0);
    }

    private static void logins(Path h, BiConsumer<String, Boolean> ok) {
        Logins l = new Logins(h.resolve("logins.json"));
        boolean a = l.fresh("Q1", "103.197.243.82") == null && l.fresh("Q1", "103.197.243.82") == null && "country".equals(l.fresh("Q1", "8.8.8.8")) && l.fresh("Q2", "8.8.8.8") == null;
        Logins m = new Logins(h.resolve("logins.json"));
        ok.accept("异地登录：第一次不算，新国家、新网络分别标出，重启后记得", a && m.fresh("Q1", "8.8.8.8") == null && "ip".equals(m.fresh("Q1", "8.8.4.4")) && m.fresh("Q1", "192.168.1.5").equals("ip"));
    }

    private static Ports.Row at(Ports p, int port) { return p.list(8_000).stream().filter(r -> r.port().port() == port && r.port().proto().equals("tcp")).findFirst().orElse(null); }
    private static String fails(java.util.concurrent.Callable<?> c) { try { c.call(); return ""; } catch (Exception e) { return String.valueOf(e.getMessage()); } }

    private static void ports(Path h, BiConsumer<String, Boolean> ok) throws Exception {
        Files.createDirectories(h);
        Child http = child("http", 0), qssl = child("qssl", 0), ssh = child("ssh", 0), raw = child("raw", 0);
        Ports p = new Ports(h, 9443);
        Ports.Row H = at(p, http.port), Q = at(p, qssl.port), S = at(p, ssh.port), R = at(p, raw.port);
        ok.accept("识别明文 HTTP、QCC-SSL、SSH、未知", H.seen().kind().equals("http") && H.level().equals("warn") && Q.seen().kind().equals("qssl") && Q.level().equals("ok") && !Q.seen().verified()
                && S.seen().kind().equals("ssh") && S.seen().detail().equals("SSH-2.0-Test_1") && R.seen().kind().equals("unknown") && R.level().equals("warn"));
        long t0 = System.currentTimeMillis();
        p.list(8_000);
        ok.accept("已识别的不重复探测", System.currentTimeMillis() - t0 < 1_500);
        Inspect.Port q = Q.port(), x = H.port();
        ok.accept("填写正确的 nodeId 会核对签名", p.mark("tcp", q.port(), q.pid(), q.start(), "qssl", "邮件", qssl.id, "wang").contains("已标记") && at(p, q.port()).seen().verified() && at(p, q.port()).level().equals("ok"));
        String other = QccAddress.derive(MlDsa87.generate().pub());
        ok.accept("别的 nodeId、无效类型、程序已变化都不能标记", fails(() -> p.mark("tcp", q.port(), q.pid(), q.start(), "qssl", "", other, "w")).contains("不能证明") && fails(() -> p.mark("tcp", q.port(), q.pid(), q.start(), "x", "", "", "w")).contains("类型")
                && fails(() -> p.mark("tcp", x.port(), x.pid(), x.start() + 1, "plain", "", "", "w")).contains("已经变化"));
        p.mark("tcp", x.port(), x.pid(), x.start(), "plain", "公链\n明文", "", "wang");
        Ports p2 = new Ports(h, 9443);
        ok.accept("标记后不再提醒，重启后仍有效", at(p2, x.port()).level().equals("ok") && at(p2, x.port()).mark().note().equals("公链 明文"));
        http.p.destroy(); http.p.waitFor();
        Child evil = child("raw", http.port);
        // 命令行不同（参数不同）但主类相同：测试里用服务名区分不了，直接改标记里的程序
        ok.accept("端口已关闭或换了进程时不能停止", fails(() -> p2.stop("tcp", x.port(), x.pid(), x.start(), false)).contains("已经变化"));
        Files.writeString(h.resolve("ports.json"), Files.readString(h.resolve("ports.json")).replace("WatchSelfTest", "OldApp"));
        Ports.Row e = at(new Ports(h, 9443), evil.port);
        ok.accept("换了程序，标记失效并重新提醒", e.stale() && e.level().equals("warn"));
        Inspect.Port v = e.port();
        ok.accept("不是系统服务时，不能设置重启后不启动", fails(() -> p2.stop("tcp", v.port(), v.pid(), v.start(), true)).contains("不是系统服务") && evil.p.isAlive());
        ok.accept("停止程序", p2.stop("tcp", v.port(), v.pid(), v.start(), false).startsWith("已结束") && !evil.p.isAlive() && at(p2, v.port()) == null);
        try (ServerSocket mine = new ServerSocket(0)) {
            int n = mine.getLocalPort();
            Ports.Row m = at(p2, n);
            ok.accept("网关自己的端口：不能停止、不能禁止", m.mine() && m.level().equals("ok") && !Ports.keep(m.port()).isEmpty() && !fails(() -> p2.stop("tcp", n, m.port().pid(), m.port().start(), false)).isEmpty()
                    && fails(() -> p2.block("tcp", n, true)).contains("网关") && fails(() -> p2.block("tcp", 9443, true)).contains("网关"));
        }
        java.util.function.BiFunction<String, String, String> k = (unit, exe) -> Ports.keep(new Inspect.Port("tcp", 1, "public", 999_999, exe, unit, 1, exe, "127.0.0.1"));
        ok.accept("SSH、系统核心服务、容器受保护；普通服务可以停止", k.apply("ssh.service", "/usr/sbin/sshd").contains("SSH") && !k.apply("systemd-resolved.service", "/usr/lib/systemd/systemd-resolved").isEmpty() && k.apply("docker.service", "/usr/bin/docker-proxy").contains("容器")
                && !Ports.keep(new Inspect.Port("tcp", 1, "public", 0, "", "", 0, "", "")).isEmpty() && k.apply("nginx.service", "/usr/sbin/nginx").isEmpty() && k.apply("", "/opt/app/x.jar").isEmpty());
        ok.accept("数据库按程序名识别，不去探测", Ports.identify(port("tcp", 1, "redis-server *:6379", "public"), "").kind().equals("database") && Ports.identify(port("tcp", 1, "/usr/lib/postgresql/16/bin/postgres", "public"), "").kind().equals("database"));
        String rules = Ports.rules(List.of("tcp 8080", "udp 53", "tcp 90"));
        ok.accept("防火墙规则", rules.contains("tcp dport { 8080, 90 } drop") && rules.contains("udp dport { 53 } drop") && rules.contains("iif lo accept") && !Ports.rules(List.of()).contains("chain"));
    }
}

package qcc.gateway;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.gateway.admin.Access;
import qcc.gateway.admin.AdminServer;
import qcc.gateway.client.GwClient;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Stream;
import qcc.gateway.net.NetServer;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Qcc_Gateway 主程序。
 *   java -jar qcc_gateway.jar [命令] [-c gateway.properties]
 *     start [公钥文件…]  启动（必须 root）：本进程 = 管理端，不监听公网；自动拉起低权限的网络进程。
 *                       不带文件名 = 加载 authorized 目录里的全部 *.dsapublic；没有公钥时只等待，不监听端口
 *     keys              列出已加载的公钥
 *     add <公钥文件>     校验并放入 authorized 目录
 *     remove <名称|地址|文件名>  删除公钥
 *     info              输出服务器连接串（不含秘密，在 Qcc_term 里粘贴）
 *     verify <安装包>    核对安装包的发布签名（同目录的 .sig），输出版本号
 *     check          自检：连接本机端口并核对 nodeId / adminId
 *     blocked        列出被封锁的来源 IP
 *     unblock <IP|all>  解除封锁
 *     audit          核对审计日志的哈希链
 *     mail login | test | status | logout   安全事件邮件
 */
public final class GatewayServer {
    private static final Log log = new Log("网关");
    private static final String KEYS = "网关密钥封存已失效；清空 keys 目录会生成新的 nodeId/adminId，需要在 Qcc_term 里重新添加服务器，并更新 nodes 协议";

    public static void main(String[] args) throws Exception {
        String cmd = "start", arg = null;
        Path conf = Path.of("gateway.properties");
        List<String> rest = new ArrayList<>();
        for (int i = 0; i < args.length; i++) if (args[i].equals("-c") && i + 1 < args.length) conf = Path.of(args[++i]); else rest.add(args[i]);
        if (!rest.isEmpty()) cmd = rest.get(0);
        if (rest.size() > 1) arg = rest.get(1);
        if (cmd.equals("net")) { net(); return; }
        if (!"root".equals(System.getProperty("user.name"))) { System.err.println("需要 root 权限"); System.exit(2); }
        GatewayConfig cfg;
        try { cfg = GatewayConfig.load(conf); } catch (IllegalArgumentException e) { System.err.println("配置错误：" + e.getMessage()); System.exit(2); return; }
        if (cmd.equals("start") && rest.size() > 1) cfg.authKeys = String.join(",", rest.subList(1, rest.size()));
        switch (cmd) {
            case "start" -> start(cfg, conf);
            case "info" -> System.out.println(uri(cfg, ids(cfg)));
            case "keys" -> { for (Access.Member m : new Access(cfg, null).list())
                    System.out.println(m.name() + "  " + m.addr() + "  用户：" + String.join(",", m.users()) + (m.expiresAt() > 0 ? "  到期：" + new java.util.Date(m.expiresAt()) : "") + "  " + m.file().getFileName()); }
            case "add" -> {
                try { Access.Member m = new Access(cfg, null).add(Path.of(arg == null ? "" : arg)); System.out.println("已授权 " + m.name() + "  " + m.addr()); }
                catch (IOException | IllegalArgumentException e) { System.err.println("公钥文件无效：" + (e instanceof java.nio.file.NoSuchFileException ? "找不到 " + arg : e.getMessage())); System.exit(1); }
            }
            case "remove" -> {
                Access.Member m = arg == null ? null : new Access(cfg, null).remove(arg);
                System.out.println(m != null ? "已删除 " + m.name() + "；最多 " + cfg.recheckSeconds + " 秒内断开它的连接并结束终端" : "没有找到（或名称重复，请用地址）");
                if (m == null) System.exit(1);
            }
            case "verify" -> {
                try { System.out.println(Release.verify(Path.of(arg == null ? "" : arg)).version()); }
                catch (IOException | IllegalArgumentException e) { System.err.println("发布签名核对失败：" + e.getMessage()); System.exit(1); }
            }
            case "check" -> check(cfg);
            case "blocked" -> {
                List<Guard.Ban> l = new Guard(cfg.path("guard.state")).list();
                if (l.isEmpty()) System.out.println("没有被封锁的来源");
                for (Guard.Ban b : l) System.out.println(b.ip() + (b.key().endsWith("/64") ? "（整个 /64）" : "") + "  " + Geo.country(b.ip()) + "  " + b.kind().text + "  第 " + b.times() + " 次  " + Guard.text(b.until()).replace("来源 IP 已被封锁，", ""));
            }
            case "unblock" -> {
                if (arg == null || !(arg.equals("all") || arg.matches("[0-9a-fA-F.:]+"))) { System.err.println("用法：qccgw unblock <IP 或 all>"); System.exit(2); }
                String who = arg;
                boolean was = new Guard(cfg.path("guard.state")).list().stream().anyMatch(b -> who.equals("all") || b.key().equals(qcc.gateway.link.Link.ipKey(who)));
                Path f = cfg.path("unblock");
                Notifier.write(f, who);
                for (int i = 0; i < 50 && Files.exists(f); i++) Thread.sleep(100);
                if (Files.deleteIfExists(f)) { System.err.println("网关没有运行，没有解除"); System.exit(1); }
                System.out.println(was ? "已解除 " + who : who + " 没有被封锁");
            }
            case "audit" -> {
                long bad = Audit.verify(cfg.path("audit.log"));
                System.out.println(bad == 0 ? "审计日志完整" : "审计日志从第 " + bad + " 行开始不一致");
                if (bad != 0) System.exit(1);
            }
            case "mail" -> System.exit(Notifier.command(cfg.path(""), arg, String.valueOf(ids(cfg).get("adminId"))));
            default -> { System.err.println("未知命令 " + cmd + "（start / keys / add / remove / info / verify / check / blocked / unblock / audit / mail）"); System.exit(2); }
        }
    }

    // ═══ 管理进程 ═════════════════════════════════════════════════

    private static void start(GatewayConfig cfg, Path conf) throws Exception {
        MlKem1024.startupCheck();
        Path home = cfg.path("");
        Files.createDirectories(home);
        for (String u : cfg.adminUsers()) if (run("id", "-u", u) != 0) throw new IllegalStateException("admin.users 里的 Linux 用户不存在：" + u);
        if (run("id", "-u", cfg.netUser) != 0) {
            if (run("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", cfg.netUser) != 0) throw new IllegalStateException("无法创建系统用户 " + cfg.netUser);
            log.info("已创建系统用户 " + cfg.netUser);
        }
        String java = ProcessHandle.current().info().command().orElse("java");
        if (run("setpriv", "--reuid=" + cfg.netUser, "--regid=" + cfg.netUser, "--clear-groups", "test", "-x", java) != 0)
            throw new IllegalStateException("用户 " + cfg.netUser + " 无法执行 " + java + "：JDK 不能装在 /root 下，请放到 /usr/lib/jvm 或 /opt");
        Handshake.Identity[] nodeKey = new Handshake.Identity[1];
        byte[] nodeBlob = key(cfg, "node"), adminBlob = key(cfg, "admin");
        nodeKey[0] = identity(nodeBlob);
        Handshake.Identity admin = identity(adminBlob);
        Arrays.fill(adminBlob, (byte) 0);
        Files.writeString(cfg.path("gateway.json"), Json.write(Stream.map("nodeId", nodeKey[0].addr(), "adminId", admin.addr())));

        Audit audit = new Audit(cfg.path("audit.log"));
        long bad = Audit.verify(cfg.path("audit.log"));
        Notifier mail = new Notifier(cfg.path(""), admin.addr(), null);
        mail.start(audit, cfg.path("audit.log"));
        if (bad != 0) { log.warn("审计日志从第 " + bad + " 行开始不一致：可能被改动过"); audit.write("audit.broken", "line", bad); }
        audit.write("start", "version", Release.VERSION, "nodeId", nodeKey[0].addr(), "adminId", admin.addr());
        Access access = new Access(cfg, audit);

        // 运行目录：root 所有；只有网络进程的组能进入并连接套接字，不能写
        Path runDir = Path.of("/run/qccgw-" + cfg.port);
        Files.createDirectories(runDir);
        Files.setPosixFilePermissions(runDir, PosixFilePermissions.fromString("rwx------"));
        Path sock = runDir.resolve("admin.sock");
        Process[] child = new Process[1];
        AdminServer srv = new AdminServer(cfg, admin, access, audit);
        // 改了端口映射：只重启网络进程。管理会话与终端都在本进程里，客户端几秒内自动恢复，不用密码
        GatewayConfig[] net = {cfg};
        boolean[] again = {false};
        srv.manage.enable(conf, () -> {
            GatewayConfig n = GatewayConfig.load(conf);
            if (n.port != cfg.port || !n.bind.equals(cfg.bind)) throw new IllegalStateException("主端口也改过，需要执行 qccgw restart");
            net[0] = n;
            again[0] = true;
            if (child[0] != null) child[0].destroy();
        });
        srv.start(sock);
        mail.daily = srv.watch::report;
        srv.watch.start();
        if (run("chgrp", cfg.netUser, runDir.toString(), sock.toString()) != 0) throw new IllegalStateException("设置运行目录权限失败");
        Files.setPosixFilePermissions(sock, PosixFilePermissions.fromString("rw-rw----"));
        Files.setPosixFilePermissions(runDir, PosixFilePermissions.fromString("rwxr-x---"));

        Path jar = Path.of(GatewayServer.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        if (!Files.isRegularFile(jar)) throw new IllegalStateException("请从 jar 启动（./gradlew jar）");
        Path lib = Path.of("/var/lib/qccgw-" + cfg.port), copy = lib.resolve("qcc_gateway.jar");
        Files.createDirectories(lib);
        Files.setPosixFilePermissions(lib, PosixFilePermissions.fromString("rwxr-xr-x"));
        Files.copy(jar, copy, StandardCopyOption.REPLACE_EXISTING);
        Files.setPosixFilePermissions(copy, PosixFilePermissions.fromString("rw-r--r--"));

        boolean[] stopping = {false};
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            stopping[0] = true;
            srv.stop();                                        // 通知要经网络进程发出，所以它最后停
            if (child[0] != null) child[0].destroy();
            audit.write("stop");
        }));
        log.info("nodeId  " + nodeKey[0].addr());
        log.info("adminId " + admin.addr());
        if (access.list().isEmpty() && cfg.targets.isEmpty()) {
            log.info("还没有公钥：不监听端口。用 Qcc_term 生成公钥文件，放入 " + cfg.path("authorized") + " 后自动开始");
            while (access.list().isEmpty() && !stopping[0]) { Thread.sleep(3_000); access.reload(); }
        }

        long wait = 1_000;
        while (!stopping[0]) {
            long t0 = System.currentTimeMillis();
            child[0] = spawn(net[0], copy, nodeBlob, admin.addr(), sock);
            int code = child[0].waitFor();
            if (stopping[0]) break;
            if (again[0]) { again[0] = false; wait = 1_000; continue; }
            audit.write("net.exit", "code", (long) code);
            wait = System.currentTimeMillis() - t0 > 60_000 ? 1_000 : Math.min(wait * 2, 30_000);
            log.warn("网络进程退出（" + code + "），" + wait / 1000 + " 秒后重启");
            Thread.sleep(wait);
        }
    }

    /** 以低权限用户启动网络进程；私钥与配置只经管道传入，不出现在命令行、环境变量或磁盘上。 */
    private static Process spawn(GatewayConfig cfg, Path jar, byte[] nodeBlob, String adminId, Path sock) throws IOException {
        List<String> c = new ArrayList<>(List.of("setpriv", "--reuid=" + cfg.netUser, "--regid=" + cfg.netUser, "--clear-groups", "--no-new-privs"));
        c.addAll(cfg.port < 1024 ? List.of("--inh-caps=-all,+net_bind_service", "--ambient-caps=-all,+net_bind_service", "--bounding-set=-all,+net_bind_service")
                : List.of("--inh-caps=-all", "--bounding-set=-all"));
        c.addAll(List.of(ProcessHandle.current().info().command().orElse("java"), "-Xmx" + netHeapMb() + "m", "-XX:+UseSerialGC", "-XX:+ExitOnOutOfMemoryError", "-XX:-UsePerfData", "-XX:+DisableAttachMechanism", "-Dstdout.encoding=UTF-8", "-Dstderr.encoding=UTF-8",
                "-cp", jar.toString(), "qcc.gateway.GatewayServer", "net"));
        ProcessBuilder pb = new ProcessBuilder(c).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT).directory(new java.io.File("/"));
        pb.environment().clear();
        pb.environment().put("PATH", "/usr/bin:/bin");
        Process p = pb.start();
        DataOutputStream o = new DataOutputStream(p.getOutputStream());
        byte[] j = Stream.json(Stream.map("admin", adminId, "sock", sock.toString(), "home", cfg.home, "conf", cfg.text));
        try { o.writeInt(nodeBlob.length); o.write(nodeBlob); o.writeInt(j.length); o.write(j); o.flush(); } catch (IOException e) { log.warn("网络进程启动失败"); }
        return p;                                              // 管道保持打开：本进程一死，网络进程读到 EOF 就退出
    }

    // ═══ 网络进程 ═════════════════════════════════════════════════

    private static void net() throws Exception {
        DataInputStream in = new DataInputStream(System.in);
        byte[] k = in.readNBytes(in.readInt()), j = in.readNBytes(in.readInt());
        Map<String, Object> m = StrictJson.parseObject(j);
        Handshake.Identity me = identity(k);
        Arrays.fill(k, (byte) 0);
        Thread.ofPlatform().daemon(true).start(() -> { try { while (in.read() >= 0) { } } catch (IOException ignored) { } Runtime.getRuntime().halt(0); });
        if ("root".equals(System.getProperty("user.name"))) throw new IllegalStateException("网络进程不能以 root 运行");
        String conf = m.get("conf") instanceof String s ? s : "";
        try { new NetServer(GatewayConfig.parse(conf, StrictJson.str(m, "home")), me, StrictJson.str(m, "admin"), Path.of(StrictJson.str(m, "sock"))).run(); }
        catch (java.net.BindException e) { log.warn("端口被占用或无权监听：" + e.getMessage()); System.exit(3); }
    }

    // ═══ 密钥与配对 ═══════════════════════════════════════════════

    /** 公钥 ‖ 私钥，封存在 keys 目录（绑定本机）。首次自动生成。 */
    private static byte[] key(GatewayConfig cfg, String label) throws IOException {
        Path dir = cfg.path("keys");
        if (!Sealed.exists(dir, label)) {
            MlDsa87.Keys k = MlDsa87.generate();
            byte[] b = cat(k.pub(), k.priv());
            Sealed.seal(dir, label, b);
            Arrays.fill(k.priv(), (byte) 0);
            log.info("已生成 " + label + " 密钥");
            return b;
        }
        return Sealed.unseal(dir, label, KEYS);
    }

    private static byte[] cat(byte[] a, byte[] b) { byte[] r = Arrays.copyOf(a, a.length + b.length); System.arraycopy(b, 0, r, a.length, b.length); return r; }

    private static Handshake.Identity identity(byte[] blob) {
        byte[] pub = Arrays.copyOf(blob, MlDsa87.PUBKEY_LEN), priv = Arrays.copyOfRange(blob, MlDsa87.PUBKEY_LEN, blob.length);
        return new Handshake.Identity(QccAddress.derive(pub), pub, m -> MlDsa87.signRaw(priv, m));
    }

    private static Map<String, Object> ids(GatewayConfig cfg) throws IOException {
        Path f = cfg.path("gateway.json");
        if (!Files.exists(f)) throw new IllegalStateException("网关还没有启动过");
        return StrictJson.parseObject(Files.readAllBytes(f));
    }

    private static String uri(GatewayConfig cfg, Map<String, Object> ids) throws IOException {
        String host = cfg.publicHost;
        // 不发送数据，只查询出口网卡地址；没有 IPv4 时用 IPv6
        for (String to : List.of("1.1.1.1", "2606:4700:4700::1111")) if (host.isEmpty()) try (DatagramSocket s = new DatagramSocket()) {
            s.connect(new InetSocketAddress(to, 53));
            if (!s.getLocalAddress().isAnyLocalAddress()) host = s.getLocalAddress().getHostAddress().replaceAll("%.*", "");
        } catch (IOException | RuntimeException ignored) { }
        if (host.isEmpty()) host = "127.0.0.1";
        return "qccgw://" + (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + cfg.port + "/?admin=" + ids.get("adminId") + "&node=" + ids.get("nodeId");
    }

    private static void check(GatewayConfig cfg) throws Exception {
        if (cfg.targets.isEmpty() && new Access(cfg, null).list().isEmpty()) { ids(cfg); System.out.println("已安装，等待公钥文件（目前不监听端口）"); return; }
        Map<String, Object> ids = ids(cfg);
        String host = cfg.bind.equals("0.0.0.0") || cfg.bind.equals("::") ? "127.0.0.1" : cfg.bind;
        boolean ok = true;
        for (String k : List.of("nodeId", "adminId")) {
            String r;
            try { r = GwClient.probe(host, cfg.port, (String) ids.get(k)) ? "正常" : "异常"; } catch (Exception e) { r = "失败：" + e.getMessage(); }
            ok &= r.equals("正常");
            System.out.println(k + "  " + ids.get(k) + "  " + r);
        }
        System.out.println("邮件通报  " + Notifier.status(cfg.path("")));
        if (!ok) System.exit(1);
    }

    /** 网络进程的堆上限：内存的三分之一，128–512 MB。 */
    private static long netHeapMb() {
        try { for (String l : Files.readAllLines(Path.of("/proc/meminfo"))) if (l.startsWith("MemTotal:")) return Math.clamp(Long.parseLong(l.replaceAll("\\D", "")) / 1024 / 3, 128, 512); }
        catch (IOException | NumberFormatException ignored) { }
        return 256;
    }

    private static int run(String... cmd) throws IOException, InterruptedException {
        Process p = new ProcessBuilder(cmd).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        return p.waitFor(20, TimeUnit.SECONDS) ? p.exitValue() : -1;
    }
}

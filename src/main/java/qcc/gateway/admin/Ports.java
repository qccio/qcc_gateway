package qcc.gateway.admin;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.auth.ssl.QsslCrypto;
import qcc.gateway.Log;
import qcc.gateway.Notifier;
import qcc.gateway.client.GwClient;
import qcc.gateway.link.Err;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * 端口：识别在跑什么、人工标记、停止程序、禁止外部访问。
 *
 * 识别靠主动握手，不看流量：加密流量都像随机数据，特征还可以伪造。每个程序启动后只探测一次，只连接本机。
 * 边界：能按 QCC-SSL 应答，只说明它会说这种协议；填写了 nodeId 才核对签名，证明对方持有这个身份的私钥。
 */
public final class Ports {
    private static final Log log = new Log("端口");
    private static final int REPLY = 32 * 1024;
    private static final String NAMES = "unsupportedVersion|unsupportedSuite|unknownIdentity|identityNotAuthorised|badMessage|overloaded|limitExceeded";
    private static final String DATABASE = "mysqld|mariadbd|postgres|postmaster|redis-server|redis-check-rdb|valkey-server|mongod|memcached|etcd|clickhouse-server|cassandra|influxd";
    private static final Set<Integer> DB_PORTS = Set.of(3306, 5432, 6379, 27017, 11211, 9200, 1433, 1521);
    /** 这些服务下面挂着别人的程序：不能停整个服务，只结束那一个进程。 */
    private static final Set<String> SHARED = Set.of("cron.service", "crond.service", "atd.service", "anacron.service", "qcc-gateway.service", "supervisor.service", "supervisord.service");
    public static final Set<String> KINDS = Set.of("qssl", "plain", "tls", "database", "other");

    /** kind：gateway qssl tls http ssh database mail ftp vnc udp unknown；verified = 已核对 nodeId 的签名。 */
    public record Seen(String kind, String detail, boolean verified) {}
    /** 人工标记。who 与当前程序不同时失效。 */
    public record Mark(String proto, int port, String who, String kind, String note, String node, long at, String by) {}
    /** level：ok / info（知道就好）/ warn / bad。stale = 标记过，但程序换了。 */
    public record Row(Inspect.Port port, Seen seen, Mark mark, boolean stale, boolean mine, boolean blocked, String level) {}

    private final Path file;
    private final int main;
    private final Map<String, Mark> marks = new ConcurrentHashMap<>();
    private final Set<String> blocked = ConcurrentHashMap.newKeySet();
    private final Map<String, Seen> cache = new ConcurrentHashMap<>();
    private final Set<String> busy = ConcurrentHashMap.newKeySet();
    /** 测试时替换。 */
    public static volatile java.util.function.LongPredicate self = null;

    public Ports(Path home, int main) {
        this.file = home.resolve("ports.json");
        this.main = main;
        try {
            if (Files.exists(file)) {
                Map<String, Object> m = StrictJson.parseObject(Files.readAllBytes(file));
                for (Object o : (List<?>) m.getOrDefault("marks", List.of())) {
                    Map<?, ?> x = (Map<?, ?>) o;
                    Mark k = new Mark((String) x.get("proto"), (int) (long) (Long) x.get("port"), (String) x.get("who"), (String) x.get("kind"), (String) x.get("note"), (String) x.get("node"), (Long) x.get("at"), (String) x.get("by"));
                    marks.put(k.proto + " " + k.port, k);
                }
                for (Object o : (List<?>) m.getOrDefault("blocked", List.of())) if (((String) o).matches("(tcp|udp) \\d{1,5}")) blocked.add((String) o);
            }
        } catch (IOException | RuntimeException e) { log.warn("读取端口标记失败：" + e.getMessage()); }
    }

    /** 网关自己的进程：本进程与它拉起的网络进程。不能只看程序名，名字可以随便起。 */
    static boolean mine(long pid) {
        var t = self;
        if (t != null) return t.test(pid);
        long me = ProcessHandle.current().pid();
        return pid == me || (Inspect.program(pid).startsWith("qcc.gateway.") && ProcessHandle.of(pid).flatMap(ProcessHandle::parent).map(p -> p.pid() == me).orElse(false));
    }

    // ═══ 列表 ═════════════════════════════════════════════════════

    /** wait = 最多等多少毫秒让还没识别的端口出结果；没出结果的先显示为空，下次再看。 */
    public List<Row> list(long wait) {
        List<Inspect.Port> ports = Inspect.ports();
        Map<Inspect.Port, String> keys = new LinkedHashMap<>();
        Set<String> live = new java.util.HashSet<>();
        for (Inspect.Port p : ports) {
            Mark m = marks.get(p.proto() + " " + p.port());
            String k = p.proto() + " " + p.port() + " " + p.scope() + " " + p.pid() + ":" + p.start() + " " + (m == null ? "" : m.node);
            keys.put(p, k);
            live.add(k);
            if (p.scope().equals("local") || cache.containsKey(k) || !busy.add(k)) continue;           // 只在本机的端口不探测
            Thread.ofVirtual().start(() -> { try { cache.put(k, identify(p, m == null ? "" : m.node)); } catch (RuntimeException e) { cache.put(k, new Seen("unknown", "", false)); } finally { busy.remove(k); } });
        }
        cache.keySet().retainAll(live);
        for (long end = System.currentTimeMillis() + wait; System.currentTimeMillis() < end && keys.values().stream().anyMatch(busy::contains); ) try { Thread.sleep(30); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
        List<Row> out = new ArrayList<>();
        keys.forEach((p, k) -> {
            Seen s = p.scope().equals("local") ? new Seen("", "", false) : cache.getOrDefault(k, new Seen("", "", false));
            Mark m = marks.get(p.proto() + " " + p.port());
            boolean mine = p.pid() != 0 && mine(p.pid()), stale = m != null && !m.who.equals(p.who()), no = blocked.contains(p.proto() + " " + p.port());
            out.add(new Row(p, s, m, stale, mine, no, level(p, s, stale ? null : m, mine, no)));
        });
        return out;
    }

    private static String level(Inspect.Port p, Seen s, Mark m, boolean mine, boolean blocked) {
        if (mine || blocked || p.scope().equals("local")) return "ok";
        if (m != null) return m.node.isEmpty() || s.verified || s.kind.isEmpty() ? "ok" : "bad";      // 写了 nodeId 却核对不上
        return switch (s.kind) {
            case "qssl" -> "ok";
            case "tls", "ssh", "mail", "" -> "info";
            case "udp" -> p.unit().startsWith("systemd-") || p.program().matches(".*/(chronyd|dhclient|dhcpcd|NetworkManager)") ? "info" : "warn";
            case "database", "vnc" -> p.scope().equals("lan") ? "warn" : "bad";
            default -> p.scope().equals("lan") ? "info" : "warn";
        };
    }

    List<Object> maps(long wait) {
        List<Object> l = new ArrayList<>();
        for (Row r : list(wait)) {
            Inspect.Port p = r.port;
            Map<String, Object> m = Stream.map("proto", p.proto(), "port", (long) p.port(), "scope", p.scope(), "program", p.program(), "unit", p.unit(), "pid", p.pid(), "start", p.start(),
                    "gateway", r.mine && p.proto().equals("tcp") && p.port() == main, "mine", r.mine, "kind", r.seen.kind, "detail", r.seen.detail, "verified", r.seen.verified,
                    "level", r.level, "blocked", r.blocked, "stale", r.stale, "keep", r.mine ? "" : keep(p));
            if (r.mark != null) m.put("mark", Stream.map("kind", r.mark.kind, "note", r.mark.note, "node", r.mark.node, "at", r.mark.at, "by", r.mark.by));
            l.add(m);
        }
        return l;
    }

    // ═══ 识别 ═════════════════════════════════════════════════════

    static Seen identify(Inspect.Port p, String node) {
        if (p.pid() != 0 && mine(p.pid())) return new Seen("gateway", "", true);
        // 有的程序会改写自己的命令行，例如 "redis-server *:6379"、"postgres: main"
        String name = p.program().toLowerCase(Locale.ROOT), cmd = name.split("[ :]", 2)[0], base = cmd.substring(cmd.lastIndexOf('/') + 1), exe = p.exe().substring(p.exe().lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        // 按程序名认出的数据库不去连接：发探测内容会让它们记录攻击警告
        for (String n : List.of(base, exe)) if (n.matches("(" + DATABASE + ")[0-9.]*")) return new Seen("database", n, false);
        if (name.contains("elasticsearch") || name.contains("opensearch")) return new Seen("database", "elasticsearch", false);
        if ((exe.equals("docker-proxy") || p.pid() == 0) && DB_PORTS.contains(p.port())) return new Seen("database", "", false);
        if (p.proto().equals("udp")) return new Seen("udp", "", false);
        return probe(p.addr(), p.port(), node);
    }

    static Seen probe(String host, int port, String node) {
        String id = node.isEmpty() ? QccAddress.derive(new byte[MlDsa87.PUBKEY_LEN]) : node;           // 没有填写时用一个不存在的身份：对方会按协议回答“不认识”
        MlKem1024.ClientKey k = MlKem1024.generate();
        byte[] cr = new byte[32], r;
        new SecureRandom().nextBytes(cr);
        try (Socket s = dial(host, port)) {
            byte[] first = read(s.getInputStream(), s, 500, 256);
            if (first.length > 0) return banner(first);
            byte[] body = Json.write(Stream.map("v", QsslCrypto.MAGIC, "suite", QsslCrypto.SUITE, "cr", QsslCrypto.b64(cr), "id", id, "idType", "node", "ek", QsslCrypto.b64(k.ek()))).getBytes(StandardCharsets.UTF_8);
            s.getOutputStream().write(("POST /v1/qssl/hello HTTP/1.1\r\nHost: " + (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port + "\r\nUser-Agent: qcc-gateway-port-check\r\nContent-Type: application/json\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().write(body);
            r = read(s.getInputStream(), s, 1_500, REPLY);
        } catch (IOException e) { r = new byte[0]; }
        String t = new String(r, StandardCharsets.UTF_8);
        if (t.startsWith("HTTP/")) {
            int a = t.indexOf('{', Math.max(0, t.indexOf("\r\n\r\n"))), b = t.lastIndexOf('}');
            if (a >= 0 && b > a) try {
                Map<String, Object> m = StrictJson.parseObject(t.substring(a, b + 1).getBytes(StandardCharsets.UTF_8));
                if (m.get("error") instanceof Long && m.get("name") instanceof String n && n.matches(NAMES)) return new Seen("qssl", "http", false);
                if (m.containsKey("ct") && m.containsKey("sig")) return new Seen("qssl", "http", signed(m, id, k, cr));
            } catch (RuntimeException ignored) { }
            if (!t.contains("HTTPS")) return new Seen("http", "", false);                               // nginx 会说明“把 HTTP 请求发到了 HTTPS 端口”
        }
        if (r.length == 0 || !(r[0] == 0x15 && r.length > 1 && r[1] == 3)) try {
            Link l = GwClient.dial(host, port, null);
            var dl = l.deadline(1_500);
            try { GwClient.login(l, id, null, 0, null).close(); } finally { dl.cancel(false); l.close(); }
            return new Seen("qssl", "stream", !node.isEmpty());
        } catch (Err e) {
            if (e.code == Err.NOT_AUTHORISED) return new Seen("qssl", "stream", !node.isEmpty());        // 签名已经核对过，只是不接受匿名
            if (e.code == Err.UNKNOWN_ID || e.code == Err.LIMIT || e.code == Err.OVERLOADED) return new Seen("qssl", "stream", false);
        } catch (IOException | RuntimeException ignored) { }
        String tls = tls(host, port);
        if (tls != null) return new Seen("tls", tls, false);
        return t.startsWith("HTTP/") ? new Seen("http", "", false) : new Seen("unknown", "", false);
    }

    private static Seen banner(byte[] b) {
        String t = new String(b, StandardCharsets.ISO_8859_1);
        if (t.startsWith("SSH-")) return new Seen("ssh", clean(t.split("[\r\n]")[0]), false);
        if (t.startsWith("RFB ")) return new Seen("vnc", "", false);
        if (t.startsWith("220")) return new Seen(t.toUpperCase(Locale.ROOT).contains("SMTP") ? "mail" : "ftp", "", false);
        if (t.startsWith("+OK") || t.startsWith("* OK")) return new Seen("mail", "", false);
        if (b.length > 5 && b[3] == 0 && b[4] == 10) return new Seen("database", "mysql", false);
        return new Seen("unknown", "", false);
    }

    /** ServerHello 的签名是否属于 id。 */
    private static boolean signed(Map<String, Object> m, String id, MlKem1024.ClientKey k, byte[] cr) {
        try {
            byte[] pk = QsslCrypto.unb64(StrictJson.str(m, "pk"));
            String addr = StrictJson.str(m, "addr");
            if (!addr.equals(id) || !QccAddress.derive(pk).equals(id)) return false;
            byte[] th = QsslCrypto.transcript(new QsslCrypto.Hello(QsslCrypto.MAGIC, QsslCrypto.SUITE, cr, id, "node", k.ek(), QsslCrypto.unb64(StrictJson.str(m, "sr")), QsslCrypto.unb64(StrictJson.str(m, "sid")),
                    QsslCrypto.unb64(StrictJson.str(m, "ct")), addr, pk, Boolean.TRUE.equals(m.get("public")), m.get("ref") instanceof String x ? x : ""));
            return MlDsa87.verifyBytes(pk, QsslCrypto.sigInput(th), QsslCrypto.unb64(StrictJson.str(m, "sig")));
        } catch (RuntimeException e) { return false; }
    }

    /** 只看协议版本，不核对证书；连接的是本机，不发送任何数据。 */
    private static String tls(String host, int port) {
        try (Socket raw = dial(host, port)) {
            var ctx = javax.net.ssl.SSLContext.getInstance("TLS");
            ctx.init(null, new javax.net.ssl.TrustManager[]{new javax.net.ssl.X509TrustManager() {
                @Override public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
                @Override public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
                @Override public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
            }}, null);
            raw.setSoTimeout(1_500);
            try (var s = (javax.net.ssl.SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true)) { s.startHandshake(); return s.getSession().getProtocol(); }
        } catch (javax.net.ssl.SSLException e) { return String.valueOf(e.getMessage()).contains("fatal alert") ? "TLS" : null; }
        catch (IOException | java.security.GeneralSecurityException e) { return null; }
    }

    private static Socket dial(String host, int port) throws IOException {
        Socket s = new Socket();
        try { s.connect(new InetSocketAddress(host, port), 1_500); return s; } catch (IOException e) { s.close(); throw e; }
    }

    /** 读到对方不再发送、关闭、满 max 字节或总时间用完。 */
    private static byte[] read(InputStream in, Socket s, long ms, int max) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[4096];
        long end = System.currentTimeMillis() + ms;
        try {
            for (long left; o.size() < max && (left = end - System.currentTimeMillis()) > 0; ) {
                s.setSoTimeout((int) (o.size() > 0 ? Math.min(left, 300) : left));
                int n = in.read(b, 0, Math.min(b.length, max - o.size()));
                if (n < 0) break;
                o.write(b, 0, n);
            }
        } catch (java.net.SocketTimeoutException ignored) { } catch (IOException e) { if (o.size() == 0) throw e; }
        return o.toByteArray();
    }

    private static String clean(String s) { s = s.replaceAll("[^\\x20-\\x7e]", " ").strip(); return s.length() > 60 ? s.substring(0, 60) : s; }

    // ═══ 标记 ═════════════════════════════════════════════════════

    private void save() throws IOException {
        List<Object> l = new ArrayList<>();
        for (Mark m : marks.values()) l.add(Stream.map("proto", m.proto, "port", (long) m.port, "who", m.who, "kind", m.kind, "note", m.note, "node", m.node, "at", m.at, "by", m.by));
        Notifier.write(file, Json.write(Stream.map("marks", l, "blocked", new ArrayList<Object>(new TreeSet<>(blocked)))) + "\n");
    }

    private Inspect.Port find(String proto, int port, long pid, long start) {
        List<Inspect.Port> l = Inspect.ports().stream().filter(p -> p.proto().equals(proto) && p.port() == port && !(p.pid() != 0 && mine(p.pid()))).toList();
        for (Inspect.Port p : l) if (p.pid() == pid && p.start() == start) return p;
        throw new IllegalArgumentException(l.isEmpty() ? "端口 " + port + " 已经关闭，请刷新" : "端口 " + port + " 上的程序已经变化，请刷新后再操作");
    }

    synchronized String mark(String proto, int port, long pid, long start, String kind, String note, String node, String by) throws IOException {
        Inspect.Port p = find(proto, port, pid, start);
        if (!KINDS.contains(kind)) throw new IllegalArgumentException("不支持的类型");
        if (!node.isEmpty() && !QccAddress.isValid(node)) throw new IllegalArgumentException("nodeId 不是有效的 QCC 地址");
        if (!node.isEmpty() && !probe(p.addr(), p.port(), node).verified) throw new IllegalArgumentException("端口 " + port + " 不能证明自己是 " + node + "，没有保存");
        note = note.replaceAll("[\\p{Cntrl}\\p{Cf}]", " ").strip();
        marks.put(proto + " " + port, new Mark(proto, port, p.who(), kind, note.length() > 60 ? note.substring(0, 60) : note, node, System.currentTimeMillis(), by));
        save();
        return "已标记端口 " + port;
    }

    synchronized String unmark(String proto, int port) throws IOException {
        if (marks.remove(proto + " " + port) == null) return "没有变化";
        save();
        return "已取消标记";
    }

    // ═══ 停止程序 ═════════════════════════════════════════════════

    /** 不能停止的原因；空 = 可以。 */
    static String keep(Inspect.Port p) {
        String u = p.unit(), b = p.program().substring(p.program().lastIndexOf('/') + 1), exe = p.exe().substring(p.exe().lastIndexOf('/') + 1);
        if (p.pid() == 0) return "查不到占用它的程序（可能是内核或容器）";
        if (mine(p.pid())) return "这是网关自己的端口，关闭后就无法用 Qcc_term 登录";
        if (u.matches("sshd?(@.*)?\\.service") || b.startsWith("sshd") || exe.startsWith("sshd")) return "SSH 请用“SSH 开关”关闭，它会在 10 分钟内没有确认时自动恢复";
        if (exe.equals("docker-proxy") || u.matches("(docker|containerd|podman.*)\\.service")) return "这个端口属于容器，请用 docker stop 停止对应的容器";
        if (p.pid() == 1 || exe.equals("systemd") || u.matches("(systemd-.*|dbus.*|NetworkManager.*|networking|networkd.*|wpa_supplicant|dhcpcd|polkit|firewalld|ufw|cloud-.*|rsyslog|getty.*|qemu-guest-agent)\\.service") || b.matches("dhclient|dhcpcd|NetworkManager"))
            return "这是系统核心服务，停止后服务器可能无法联网或启动";
        return "";
    }

    /** off = 重启服务器后也不启动。 */
    synchronized String stop(String proto, int port, long pid, long start, boolean off) {
        Inspect.Port p = find(proto, port, pid, start);
        String no = keep(p);
        if (!no.isEmpty()) throw new IllegalArgumentException(no);
        String unit = SHARED.contains(p.unit()) ? "" : p.unit(), what = unit.isEmpty() ? p.program() : unit, r;
        if (off && unit.isEmpty()) throw new IllegalArgumentException("它不是系统服务，无法设置重启后不启动。请检查 crontab 或启动脚本");
        if (!unit.isEmpty()) {
            if (off) {
                Inspect.Result d = Inspect.exec(20, null, "systemctl", "disable", unit);
                if (d.code() != 0) throw new IllegalStateException("没有停止：无法取消开机启动 " + unit + "：" + clean(d.text()));
            }
            Inspect.Result d = Inspect.exec(100, null, "systemctl", "stop", unit);
            if (d.code() != 0) throw new IllegalStateException("停止 " + unit + " 没有成功：" + clean(d.text()));
            boolean boot = !off && Inspect.run("systemctl", "is-enabled", unit).strip().startsWith("enabled");
            r = "已停止 " + unit + (off ? "，重启服务器后也不会启动" : boot ? "，重启服务器后会再次启动" : "");
        } else {
            ProcessHandle h = ProcessHandle.of(pid).orElseThrow(() -> new IllegalArgumentException("端口 " + port + " 已经关闭，请刷新"));
            if (Inspect.started(pid) != start) throw new IllegalArgumentException("端口 " + port + " 上的程序已经变化，请刷新后再操作");
            h.destroy();
            try { h.onExit().get(10, TimeUnit.SECONDS); }
            catch (java.util.concurrent.TimeoutException e) {
                if (Inspect.started(pid) == start) h.destroyForcibly();
                try { h.onExit().get(5, TimeUnit.SECONDS); } catch (Exception x) { throw new IllegalStateException("程序没有响应结束请求：" + what); }
            } catch (InterruptedException | java.util.concurrent.ExecutionException e) { throw new IllegalStateException("等待程序结束时出错"); }
            r = "已结束 " + what;
        }
        // 守护程序可能马上又把它拉起来
        try { Thread.sleep(3_000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        for (Inspect.Port x : Inspect.ports()) if (x.proto().equals(proto) && x.port() == port && !(x.pid() != 0 && mine(x.pid())))
            return r + "。但端口 " + port + " 又被占用：" + (x.pid() == 0 ? "未知程序" : x.program()) + "，可能有守护程序在自动启动它";
        return r;
    }

    // ═══ 禁止外部访问 ═════════════════════════════════════════════

    boolean blocked(String proto, int port) { return blocked.contains(proto + " " + port); }

    synchronized String block(String proto, int port, boolean on) throws IOException {
        String k = proto + " " + port;
        if (on == blocked.contains(k)) return "没有变化";
        if (on) {
            if (proto.equals("tcp") && port == main) throw new IllegalArgumentException("这是网关自己的端口，关闭后就无法用 Qcc_term 登录");
            for (Inspect.Port p : Inspect.ports()) if (p.proto().equals(proto) && p.port() == port) {
                if (p.pid() != 0 && mine(p.pid())) throw new IllegalArgumentException("端口 " + port + " 是网关的端口映射，请在“端口映射”里删除");
                if (keep(p).startsWith("SSH")) throw new IllegalArgumentException(keep(p));
            }
            blocked.add(k);
        } else blocked.remove(k);
        String e = apply();
        if (e != null) { if (on) blocked.remove(k); else blocked.add(k); throw new IllegalStateException(e); }
        save();
        return on ? "端口 " + port + " 已禁止外部访问，本机程序仍然可以使用" : "端口 " + port + " 已恢复外部访问";
    }

    static String rules(java.util.Collection<String> blocked) {
        StringBuilder b = new StringBuilder("table inet qccgw\ndelete table inet qccgw\n");              // 先声明再删除：不存在时也不会报错
        if (blocked.isEmpty()) return b.toString();
        // 在目标地址转换之前判断，所以容器映射出来的端口也能拦住；只拦别人发起的连接，不影响本机访问外面
        b.append("table inet qccgw {\n chain in {\n  type filter hook prerouting priority -150; policy accept;\n  iif lo accept\n  fib daddr type != local accept\n");
        for (String proto : List.of("tcp", "udp")) {
            String l = String.join(", ", new TreeSet<>(blocked).stream().filter(x -> x.startsWith(proto + " ")).map(x -> x.substring(4)).toList());
            if (!l.isEmpty()) b.append("  ct direction original ").append(proto).append(" dport { ").append(l).append(" } drop\n");
        }
        return b.append(" }\n}\n").toString();
    }

    /** 写入防火墙。返回失败原因，null = 成功。 */
    private String apply() {
        Inspect.Result r = Inspect.exec(10, rules(blocked), "nft", "-f", "-");
        if (r.code() == 0) return null;
        return r.code() == -1 ? "这台服务器没有 nft 命令。请先安装：apt install nftables（或 dnf install nftables）" : "防火墙规则没有生效：" + clean(r.text());
    }

    /** 启动时恢复；之后定时检查：别的程序可能清空了防火墙。返回 true = 刚刚重新写入。 */
    synchronized boolean restore() {
        if (blocked.isEmpty() || Inspect.exec(8, null, "nft", "list", "table", "inet", "qccgw").code() == 0) return false;
        String e = apply();
        if (e != null) log.warn(e);
        return e == null;
    }
}

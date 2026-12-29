package qcc.gateway.admin;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.auth.ssl.QsslCrypto;
import qcc.gateway.Audit;
import qcc.gateway.GatewayConfig;
import qcc.gateway.Geo;
import qcc.gateway.Notifier;
import qcc.gateway.Release;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Qcc_term 的“网关设置”。只接受固定的操作，不接受配置文件内容；只有能使用 root 的证书可以调用。
 *
 *   读取：OPEN {kind:manage, op}                       → OPENED，正文为一个 JSON
 *   修改：OPEN {kind:manage, op, args:"JSON 文本"}      → OPENED {nonce} → CTRL {pk, sig} → CTRL {ok, …}
 *         sig = 私钥对 text() 的签名。会话被别人占用（例如电脑没锁）时，没有证书密码也改不了设置。
 */
public final class Manage {
    public interface Reload { void run() throws Exception; }
    private Path file;
    private Reload reload = () -> { };

    /** file = 配置文件；reload = 让新的端口映射生效。 */
    public void enable(Path file, Reload reload) { this.file = file; this.reload = reload; }

    static final Set<String> READ = Set.of("overview", "mail", "events", "maps", "relay", "watch"), WRITE = Set.of("port.stop", "port.block", "port.unblock", "port.mark", "port.unmark", "watch.set", "map.set", "map.del", "relay.set", "mail.login", "mail.set", "mail.test", "mail.off");
    private final GatewayConfig cfg;
    private final String adminId;
    private final Access access;
    private final Audit audit;
    private final Ports ports;
    private final Watch watch;
    /** 测试时替换。 */
    public Notifier.Opener opener = Notifier::qmail;

    Manage(GatewayConfig cfg, String adminId, Access access, Audit audit, Ports ports, Watch watch) { this.cfg = cfg; this.adminId = adminId; this.access = access; this.audit = audit; this.ports = ports; this.watch = watch; }

    public static byte[] text(String adminId, String addr, String op, String args, String nonce) {
        try {
            String h = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(args.getBytes(StandardCharsets.UTF_8)));
            return ("QCCGW-MANAGE/1\n" + adminId + "\n" + addr + "\n" + op + "\n" + h + "\n" + nonce + "\n").getBytes(StandardCharsets.UTF_8);
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    void open(Stream s, Map<String, Object> q, Handshake.Principal p) throws Exception {
        if (!access.allowed(p.addr(), "root")) throw new Err(Err.PERMISSION, "只有可以使用 root 的证书才能查看和修改网关设置");
        String op = String.valueOf(q.get("op"));
        if (READ.contains(op)) {
            byte[] b = Json.write(switch (op) { case "overview" -> overview(); case "mail" -> mail(); case "maps" -> maps(); case "relay" -> relay(); case "watch" -> watch.info(); default -> events(); }).getBytes(StandardCharsets.UTF_8);
            s.opened("ok", true);
            s.write(b);
            s.eof();
            return;
        }
        if (!WRITE.contains(op) || !(q.get("args") instanceof String args)) throw new Err(Err.TARGET_NOT_ALLOWED, "这个版本的网关不支持 " + op);
        byte[] r = new byte[32];
        new SecureRandom().nextBytes(r);
        String nonce = HexFormat.of().formatHex(r);
        s.opened("nonce", nonce);
        Map<String, Object> c = s.ctrl(60_000);
        if (c == null) throw new Err(Err.PERMISSION, "没有收到签名");
        byte[] pk, sig;
        try { pk = QsslCrypto.unb64(StrictJson.str(c, "pk")); sig = QsslCrypto.unb64(StrictJson.str(c, "sig")); } catch (RuntimeException e) { throw new Err(Err.BAD_MESSAGE, "签名格式无效"); }
        if (!QccAddress.derive(pk).equals(p.addr()) || !MlDsa87.verifyBytes(pk, text(adminId, p.addr(), op, args, nonce), sig)) {
            audit.write("config.denied", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "op", op);
            throw new Err(Err.PERMISSION, "签名无效，没有修改");
        }
        try {
            String done = change(op, StrictJson.parseObject(args.getBytes(StandardCharsets.UTF_8)), p);
            s.sendCtrl("ok", true, "msg", done);
            s.eof();
            if (op.startsWith("map.") || op.equals("relay.set")) Thread.ofVirtual().start(() -> {               // 先让客户端收到结果
                try { Thread.sleep(500); reload.run(); } catch (Exception e) { audit.write("config.warn", "detail", "新的设置没有生效：" + e.getMessage()); }
            });
        } catch (Err e) { throw e; } catch (Exception e) { throw new Err(Err.IO, e.getMessage() == null ? e.toString() : e.getMessage()); }
    }

    // ═══ 读取 ═════════════════════════════════════════════════════

    private Map<String, Object> overview() throws IOException {
        Path home = cfg.path("");
        Map<String, Object> m = Inspect.system(home);
        m.put("version", Release.VERSION);
        m.put("port", (long) cfg.port);
        m.put("startedAt", java.lang.management.ManagementFactory.getRuntimeMXBean().getStartTime());
        m.put("keys", (long) access.list().size());
        m.put("boot", Inspect.bootEnabled());
        m.put("ssh", Inspect.ssh());
        m.put("relay", (file == null ? cfg : GatewayConfig.load(file)).relayMode);
        m.put("ports", ports.maps(5_000));
        m.put("busy", watch.busy());
        long bad;
        try { bad = Audit.verify(home.resolve("audit.log")); } catch (IOException | RuntimeException e) { bad = -1; }
        m.put("auditOk", bad == 0);
        m.put("mail", mail());
        return m;
    }

    private Map<String, Object> mail() {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        try {
            Notifier.Settings s = Notifier.settings(cfg.path(""));
            m.put("on", s != null);
            if (s != null) { m.put("from", s.from()); m.put("to", String.join(",", s.to())); m.put("name", s.name()); m.put("zone", s.zone().getId()); m.put("digest", String.join(",", s.digest().stream().map(String::valueOf).toList())); m.put("report", s.report() < 0 ? "" : String.valueOf(s.report())); }
            else { m.put("name", Notifier.hostname()); m.put("digest", ""); m.put("report", "8"); }                 // 还没启用时的建议值
            Map<String, Object> st = s == null ? null : Notifier.state(cfg.path(""));
            if (st != null) m.put("state", st);
        } catch (IOException | RuntimeException e) { m.put("on", false); m.put("error", String.valueOf(e.getMessage())); }
        return m;
    }

    /** 最近的安全事件，新的在前。只读文件末尾，日志再大也不慢。 */
    private Map<String, Object> events() throws IOException {
        List<Object> out = new ArrayList<>();
        try (RandomAccessFile f = new RandomAccessFile(cfg.path("audit.log").toFile(), "r")) {
            long from = Math.max(0, f.length() - 256 * 1024);
            f.seek(from);
            byte[] b = new byte[(int) (f.length() - from)];
            f.readFully(b);
            String[] l = new String(b, StandardCharsets.UTF_8).split("\n");
            for (int i = l.length - 1; i >= (from > 0 ? 1 : 0) && out.size() < 200; i--) try {
                Map<String, Object> e = new java.util.LinkedHashMap<>(StrictJson.parseObject(l[i].getBytes(StandardCharsets.UTF_8)));
                String ev = String.valueOf(e.get("event"));
                if (ev.startsWith("login.") || ev.startsWith("keys.") || ev.startsWith("config") || Set.of("revoked", "start", "stop", "net.exit", "audit.broken", "disk.low", "traffic.high", "proc.temp").contains(ev) || ev.startsWith("load.") || ev.startsWith("port.")) {
                    e.remove("prev");
                    if (e.get("ip") instanceof String ip) { e.put("country", Geo.country(ip)); e.put("cc", Geo.code(ip)); }
                    out.add(e);
                }
            } catch (RuntimeException ignored) { }
        }
        return Stream.map("events", out);
    }

    /** 端口映射，以及本机那一端现在是哪个程序。 */
    private Map<String, Object> maps() throws IOException {
        GatewayConfig c = GatewayConfig.load(file);
        List<Inspect.Port> ports = Inspect.ports();
        List<Object> l = new ArrayList<>();
        for (GatewayConfig.Target t : c.targets.values()) {
            Inspect.Port app = ports.stream().filter(p -> p.proto().equals("tcp") && p.port() == t.port() && !p.program().startsWith("qcc.gateway.")).findFirst().orElse(null);
            l.add(Stream.map("name", t.name(), "http", t.http(), "host", t.host(), "local", (long) t.port(), "port", (long) t.listen(), "site", t.site(), "access", String.join(",", t.access()),
                    "app", app == null ? "" : app.unit().isEmpty() ? app.program() : app.unit(), "exposed", app != null && app.scope().equals("public"),
                    "listening", t.listen() == 0 || ports.stream().anyMatch(p -> p.proto().equals("tcp") && p.port() == t.listen() && p.program().startsWith("qcc.gateway."))));
        }
        return Stream.map("maps", l, "port", (long) c.port);
    }

    private String map(String op, Map<String, Object> a, Handshake.Principal p) throws Exception {
        if (file == null) throw new IllegalStateException("现在不能修改端口映射");
        String name = str(a, "name"), text = Files.exists(file) ? Files.readString(file) : "", old = text;
        if (!name.matches("[a-z0-9-]{1,32}")) throw new IllegalArgumentException("名称只能用小写字母、数字和 -，最多 32 个字符");
        GatewayConfig.Target t = null;
        if (op.equals("map.del")) {
            Stream.only(a, Set.of("name"));
            if (!GatewayConfig.parse(text, cfg.home).targets.containsKey(name)) throw new IllegalArgumentException("没有这个映射：" + name);
            text = GatewayConfig.edit(text, name, List.of());
            GatewayConfig.parse(text, cfg.home);
        } else {
            Stream.only(a, Set.of("name", "http", "local", "port", "site", "access", "create"));
            if (Boolean.TRUE.equals(a.get("create")) && GatewayConfig.parse(text, cfg.home).targets.containsKey(name)) throw new IllegalArgumentException("已经有同名的映射：" + name);
            long local = num(a, "local"), port = num(a, "port");
            String site = str(a, "site").strip(), access = str(a, "access").strip();
            if (local < 1 || local > 65535 || port < 0 || port > 65535) throw new IllegalArgumentException("端口必须是 1–65535");
            if (local == cfg.port) throw new IllegalArgumentException("本机端口不能是网关自己的端口");
            for (String v : List.of(site, access)) if (!v.matches("[0-9A-Za-z.,\\- ]*")) throw new IllegalArgumentException("含有不允许的字符");
            List<String> l = new ArrayList<>(List.of("target." + name + "=" + (Boolean.TRUE.equals(a.get("http")) ? "http" : "tcp") + "://127.0.0.1:" + local, "target." + name + ".access=" + access));
            if (port != 0) l.add("target." + name + ".port=" + port);
            if (!site.isEmpty()) l.add("target." + name + ".host=" + site);
            text = GatewayConfig.edit(text, name, l);
            t = GatewayConfig.parse(text, cfg.home).targets.get(name);             // 整份配置核对通过才保存
        }
        if (t != null && t.listen() != 0 && ports.blocked("tcp", t.listen())) throw new IllegalArgumentException("端口 " + t.listen() + " 已设为禁止外部访问，请先解除");
        if (text.equals(old)) return "没有变化";
        Notifier.write(file, text);
        audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", t == null ? "删除端口映射 " + name
                : "端口映射 " + name + "：" + (t.listen() == 0 ? "主端口" : "端口 " + t.listen()) + " → 127.0.0.1:" + t.port() + "，" + (t.access().isEmpty() ? "公开" : "只允许 " + t.access().size() + " 个证书"));
        if (t == null) return "已删除";
        String r = "已保存";
        if (t.listen() != 0) r += firewall(t.listen());
        int local = t.port();
        if (Inspect.ports().stream().noneMatch(x -> x.proto().equals("tcp") && x.port() == local && !x.program().startsWith("qcc.gateway."))) r += "。注意：本机端口 " + local + " 现在没有程序";
        return r;
    }

    // ═══ 中转 ═════════════════════════════════════════════════════

    private Map<String, Object> relay() throws IOException {
        GatewayConfig c = file == null ? cfg : GatewayConfig.load(file);
        return Stream.map("mode", c.relayMode, "access", String.join(",", c.relayAccess), "mbps", (long) c.relayMbps, "port", (long) c.port);
    }

    private String relay(Map<String, Object> a, Handshake.Principal p) throws Exception {
        if (file == null) throw new IllegalStateException("现在不能修改中转设置");
        Stream.only(a, Set.of("mode", "access", "mbps"));
        String mode = str(a, "mode"), acc = str(a, "access").strip(), text = Files.exists(file) ? Files.readString(file) : "", old = text;
        if (!mode.matches("[a-z]{1,8}") || !acc.matches("[0-9A-Za-z, ]*")) throw new IllegalArgumentException("含有不允许的字符");
        List<String> l = new ArrayList<>(List.of("relay.mode=" + mode, "relay.mbps=" + num(a, "mbps")));
        if (!acc.isEmpty()) l.add("relay.access=" + String.join(",", GatewayConfig.split(acc)));
        text = GatewayConfig.replace(text, "relay\\.(mode|access|mbps)", l);
        GatewayConfig c = GatewayConfig.parse(text, cfg.home);
        if (text.equals(old)) return "没有变化";
        Notifier.write(file, text);
        audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", switch (mode) { case "open" -> "中转：对所有证书开放"; case "list" -> "中转：只允许 " + c.relayAccess.size() + " 个证书"; default -> "中转：关闭"; });
        return "已保存";
    }

    // ═══ 端口：停止程序、禁止外部访问、标记 ═════════════════════════

    private String port(String op, Map<String, Object> a, Handshake.Principal p) throws Exception {
        String proto = str(a, "proto");
        long n = num(a, "port");
        if (!proto.matches("tcp|udp") || n < 1 || n > 65535) throw new IllegalArgumentException("端口必须是 1–65535");
        int port = (int) n;
        String r, what = proto + " " + port;
        switch (op) {
            case "port.stop" -> {
                Stream.only(a, Set.of("proto", "port", "pid", "start", "off"));
                String done;
                try { r = ports.stop(proto, port, num(a, "pid"), num(a, "start"), Boolean.TRUE.equals(a.get("off"))); done = "停止端口 " + what + " 上的程序：" + r; }
                catch (RuntimeException e) { audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", "停止端口 " + what + " 上的程序没有成功：" + e.getMessage()); throw e; }
                what = done;
            }
            case "port.block", "port.unblock" -> {
                Stream.only(a, Set.of("proto", "port"));
                r = ports.block(proto, port, op.equals("port.block"));
                what = (op.equals("port.block") ? "禁止外部访问端口 " : "恢复外部访问端口 ") + what;
            }
            case "port.mark" -> {
                Stream.only(a, Set.of("proto", "port", "pid", "start", "kind", "note", "node"));
                r = ports.mark(proto, port, num(a, "pid"), num(a, "start"), str(a, "kind"), str(a, "note"), str(a, "node").strip(), p.name());
                what = "标记端口 " + what + " 为已确认";
            }
            default -> {
                Stream.only(a, Set.of("proto", "port"));
                r = ports.unmark(proto, port);
                what = "取消标记端口 " + what;
            }
        }
        if (!r.equals("没有变化")) audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", what);
        return r;
    }

    /** 本机防火墙开着时放行新端口；服务商后台的防火墙只能由用户处理。 */
    private static String firewall(int port) {
        if (Inspect.run("ufw", "status").contains("Status: active")) { Inspect.run("ufw", "allow", port + "/tcp"); return "，已在 ufw 放行 " + port; }
        if (Inspect.run("firewall-cmd", "--state").strip().equals("running")) {
            Inspect.run("firewall-cmd", "-q", "--permanent", "--add-port=" + port + "/tcp");
            Inspect.run("firewall-cmd", "-q", "--add-port=" + port + "/tcp");
            return "，已在 firewalld 放行 " + port;
        }
        return "";
    }

    private static long num(Map<String, Object> a, String k) { if (a.get(k) instanceof Long v) return v; throw new IllegalArgumentException("缺少 " + k); }

    // ═══ 修改 ═════════════════════════════════════════════════════

    private synchronized String change(String op, Map<String, Object> a, Handshake.Principal p) throws Exception {
        Path home = cfg.path("");
        Notifier.Settings old = null;
        try { old = Notifier.settings(home); } catch (RuntimeException ignored) { }          // 原配置写错时允许重新设置
        switch (op) {
            case "map.set", "map.del" -> { return map(op, a, p); }
            case "relay.set" -> { return relay(a, p); }
            case "port.stop", "port.block", "port.unblock", "port.mark", "port.unmark" -> { return port(op, a, p); }
            case "watch.set" -> {
                Stream.only(a, Set.of("warn", "limit", "recover", "mem", "busy", "disk", "times", "mbps", "ports"));
                watch.save(new Watch.Settings((int) num(a, "warn"), (int) num(a, "limit"), (int) num(a, "recover"), (int) num(a, "mem"), Boolean.TRUE.equals(a.get("busy")), (int) num(a, "disk"), (int) num(a, "times"), (int) num(a, "mbps"), Boolean.TRUE.equals(a.get("ports"))));
                audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", "修改监控设置");
                return "已保存";
            }
            case "mail.test" -> {
                Stream.only(a, Set.of());
                Notifier.test(home, adminId, opener);
                return "测试邮件已发送";
            }
            case "mail.off" -> {
                Stream.only(a, Set.of());
                if (old == null) return "邮件通报没有启用";
                warn(old, "邮件通报被停用", p);
                Notifier.logout(home);
                audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", "停用邮件通报");
                return "已停用";
            }
            case "mail.set", "mail.login" -> {
                boolean login = op.equals("mail.login");
                Stream.only(a, login ? Set.of("code", "password", "to", "name", "zone", "digest", "report") : Set.of("to", "name", "zone", "digest", "report"));
                String to = str(a, "to"), name = str(a, "name"), zone = str(a, "zone");
                Notifier.Settings was = old;
                // 换发件邮箱会替换原来的会话，所以在此之前通知
                Runnable before = () -> { if (was != null) warn(was, "发件邮箱被重新授权，收件人改为 " + to, p); };
                if (login) {
                    char[] pw = str(a, "password").toCharArray();
                    try { Notifier.login(home, str(a, "code").strip(), pw, to, name, zone, before); } finally { java.util.Arrays.fill(pw, '\0'); }
                } else {
                    if (old == null) throw new IllegalArgumentException("还没有授权发件邮箱");
                    Notifier.save(home, old.from(), to, name, zone);
                }
                if (a.containsKey("digest") || a.containsKey("report")) Notifier.schedule(home, str(a, "digest"), str(a, "report"));      // 旧版 Qcc_term 不发送这两项
                Notifier.Settings now = Notifier.settings(home);
                // 有人被移出收件人时，用原来的设置通知他们：否则攻击者登录后第一步就是换掉收件人
                if (old != null && !login && !now.to().containsAll(old.to())) warn(old, "收件人被改为 " + String.join("、", now.to()), p);
                audit.write("config", "addr", p.addr(), "name", p.name(), "ip", p.ip(), "detail", "邮件通报：" + now.from() + " → " + String.join("、", now.to()));
                return login ? "已授权 " + now.from() : "已保存";
            }
            default -> throw new IllegalStateException(op);
        }
    }

    /** 可以是空字符串（例如名称留空 = 使用主机名）。 */
    private static String str(Map<String, Object> a, String k) { if (a.get(k) instanceof String v) return v; throw new IllegalArgumentException("缺少 " + k); }

    private void warn(Notifier.Settings old, String what, Handshake.Principal p) {
        try {
            opener.open(old).send(old.to(), "[" + old.name() + "] 网关设置被修改", "服务器：" + old.name() + "\n修改：" + what + "\n证书：" + p.name() + "  " + p.addr() + "\n来源 IP：" + p.ip()
                    + "\n\n不是你或同事操作时：立即登录服务器检查。之后的通报可能不再发送到这个邮箱。\n");
        } catch (Exception e) { audit.write("config.warn", "detail", "没有通知到原收件人：" + e.getMessage()); }
    }
}

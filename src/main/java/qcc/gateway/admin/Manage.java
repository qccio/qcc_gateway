package qcc.gateway.admin;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.auth.ssl.QsslCrypto;
import qcc.gateway.Audit;
import qcc.gateway.GatewayConfig;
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
    static final Set<String> READ = Set.of("overview", "mail", "events"), WRITE = Set.of("mail.login", "mail.set", "mail.test", "mail.off");
    private final GatewayConfig cfg;
    private final String adminId;
    private final Access access;
    private final Audit audit;
    /** 测试时替换。 */
    public Notifier.Opener opener = Notifier::qmail;

    Manage(GatewayConfig cfg, String adminId, Access access, Audit audit) { this.cfg = cfg; this.adminId = adminId; this.access = access; this.audit = audit; }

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
            byte[] b = Json.write(switch (op) { case "overview" -> overview(); case "mail" -> mail(); default -> events(); }).getBytes(StandardCharsets.UTF_8);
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
        } catch (Err e) { throw e; } catch (Exception e) { throw new Err(Err.IO, e.getMessage() == null ? e.toString() : e.getMessage()); }
    }

    // ═══ 读取 ═════════════════════════════════════════════════════

    private Map<String, Object> overview() {
        Path home = cfg.path("");
        Map<String, Object> m = Inspect.system(home);
        m.put("version", Release.VERSION);
        m.put("port", (long) cfg.port);
        m.put("startedAt", java.lang.management.ManagementFactory.getRuntimeMXBean().getStartTime());
        m.put("keys", (long) access.list().size());
        m.put("boot", Inspect.bootEnabled());
        m.put("ssh", Inspect.ssh());
        m.put("ports", Inspect.portMaps(cfg.port));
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
            if (s != null) { m.put("from", s.from()); m.put("to", String.join(",", s.to())); m.put("name", s.name()); m.put("zone", s.zone().getId()); }
            else m.put("name", Notifier.hostname());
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
                if (ev.startsWith("login.") || ev.startsWith("keys.") || ev.startsWith("config") || Set.of("revoked", "start", "stop", "net.exit", "audit.broken").contains(ev)) { e.remove("prev"); out.add(e); }
            } catch (RuntimeException ignored) { }
        }
        return Stream.map("events", out);
    }

    // ═══ 修改 ═════════════════════════════════════════════════════

    private synchronized String change(String op, Map<String, Object> a, Handshake.Principal p) throws Exception {
        Path home = cfg.path("");
        Notifier.Settings old = null;
        try { old = Notifier.settings(home); } catch (RuntimeException ignored) { }          // 原配置写错时允许重新设置
        switch (op) {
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
                Stream.only(a, login ? Set.of("code", "password", "to", "name", "zone") : Set.of("to", "name", "zone"));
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

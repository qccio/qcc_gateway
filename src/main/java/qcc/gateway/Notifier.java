package qcc.gateway;

import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;
import qcc.qmail.Qmail;
import qcc.qmail.QmailConfig;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 安全事件邮件。事件取自审计日志；发信用 Qmail（QCC-SSL），会话由手机授权（qccgw mail login）。
 *
 *   立即发送：登录成功、会话换了 IP、公钥名单变化、授权撤销、网关启动、审计日志异常
 *   合并发送（10 分钟一封）：登录失败、来源被封锁、网络进程重启 —— 公网扫描很多，逐条发会淹没真正重要的邮件
 *
 * 配置在数据目录的 mail.properties，修改后自动生效，不需要重启。发送失败保留并重试；进程重启后从上次发到的审计序号继续。
 * 边界：拿到 root 的攻击者可以停掉它，所以登录邮件在登录后几秒内发出。
 */
public final class Notifier {
    private static final Log log = new Log("邮件");
    private static final Set<String> NOW = Set.of("login.ok", "login.resume", "keys.changed", "config", "config.denied", "revoked", "start", "audit.broken"), LATER = Set.of("login.fail", "login.blocked", "net.exit");
    /** 主题按这个顺序取最重要的一项。 */
    private static final List<String> RANK = List.of("login.ok", "login.resume", "keys.changed", "config", "config.denied", "audit.broken", "revoked", "start");
    private static final int MAX = 500;

    /** from = 授权的发件邮箱；to = 收件人；name = 邮件里显示的服务器名称；zone = 时间的时区。其余键（chainId chainNodes tag）交给 qccmailclient。 */
    public record Settings(String from, List<String> to, String name, ZoneId zone, Path file, Path vault) {
        QmailConfig qmail() throws IOException { return QmailConfig.load(file).from(from).vault(vault); }
    }

    /** 发信。返回投递失败的收件人；其他问题抛异常。 */
    public interface Sender {
        List<String> send(List<String> to, String subject, String body) throws Exception;
        /** 确认会话并顺延到期。 */
        void keep() throws Exception;
    }
    public interface Opener { Sender open(Settings s) throws Exception; }

    /** 测试时可以缩短。 */
    public long gatherMs = 3_000, laterMs = 600_000, retryMs = 30_000;
    private final Path home;
    private final String adminId;
    private final Opener opener;
    private final ArrayDeque<Map<String, Object>> in = new ArrayDeque<>();
    private final List<Map<String, Object>> pending = new ArrayList<>();
    private final Map<String, Set<String>> seen = new ConcurrentHashMap<>();          // 地址|设备 → 本次运行中用过的来源网络
    private long dropped, laterSince, nextTry, wait, lastUse, sent;
    private String stamp = "";
    private Settings cur;
    private Sender sender;

    public Notifier(Path home, String adminId, Opener opener) {
        this.home = home;
        this.adminId = adminId;
        this.opener = opener != null ? opener : Notifier::qmail;
    }

    public static Sender qmail(Settings s) throws IOException {
        Qmail m = Qmail.open(s.qmail());
        return new Sender() {
            @Override public List<String> send(List<String> to, String subject, String body) { return m.send(to, subject, body); }
            @Override public void keep() { m.me(); }
        };
    }

    // ═══ 配置 ═════════════════════════════════════════════════════

    /** 没有配置返回 null；写错抛 IllegalArgumentException。 */
    public static Settings settings(Path home) throws IOException {
        Path f = home.resolve("mail.properties");
        if (!Files.exists(f)) return null;
        Properties p = new Properties();
        p.load(new StringReader(Files.readString(f)));
        for (String k : p.stringPropertyNames()) if (!Set.of("from", "to", "name", "zone", "chainId", "chainNodes", "tag", "timeoutSeconds").contains(k)) throw new IllegalArgumentException("mail.properties 里有不认识的配置项：" + k);
        String from = p.getProperty("from", "").strip();
        List<String> to = GatewayConfig.split(p.getProperty("to", ""));
        if (from.isEmpty()) return null;
        if (to.isEmpty()) throw new IllegalArgumentException("mail.properties 缺少收件人 to");
        for (String t : to) if (!t.matches("[^@\\s]+@[^@\\s]+\\.[^@\\s]+")) throw new IllegalArgumentException("收件人不是邮箱地址：" + t);
        ZoneId z;
        try { z = p.getProperty("zone", "").isBlank() ? ZoneId.systemDefault() : ZoneId.of(p.getProperty("zone").strip()); }
        catch (java.time.DateTimeException e) { throw new IllegalArgumentException("zone 无效，例如 Asia/Bangkok"); }
        String name = clean(p.getProperty("name", ""), 40);
        return new Settings(from, to, name.isEmpty() ? hostname() : name, z, f, home.resolve("mail").toAbsolutePath().normalize());
    }

    /** 写入 from / to / name，保留其他已有的项。 */
    public static void save(Path home, String from, String to, String name) throws IOException { save(home, from, to, name, ""); }

    /** zone 空 = 保留原来的。先全部核对再写入。 */
    public static void save(Path home, String from, String to, String name, String zone) throws IOException {
        Path f = home.resolve("mail.properties");
        to = recipients(to);
        name = clean(name, 40);
        Map<String, String> m = new LinkedHashMap<>();
        m.put("from", from); m.put("to", to); m.put("name", name);
        if (!zone.isBlank()) { try { ZoneId.of(zone.strip()); } catch (java.time.DateTimeException e) { throw new IllegalArgumentException("时区无效：" + clean(zone, 40)); } m.put("zone", zone.strip()); }
        if (Files.exists(f)) {
            Properties p = new Properties();
            p.load(new StringReader(Files.readString(f)));
            for (String k : new java.util.TreeSet<>(p.stringPropertyNames())) m.putIfAbsent(k, p.getProperty(k));
        }
        StringBuilder b = new StringBuilder("# 安全事件邮件。修改后自动生效。可选：zone=Asia/Bangkok（邮件里的时区）\n");
        m.forEach((k, v) -> b.append(k).append('=').append(v.replace("\\", "\\\\")).append('\n'));
        write(f, b.toString());
    }

    /** 核对收件人，返回规范写法。 */
    static String recipients(String to) {
        List<String> l = GatewayConfig.split(to);
        if (l.isEmpty() || l.size() > 10 || l.stream().anyMatch(t -> t.length() > 200 || !t.matches("[^@\\s\\\\]+@[^@\\s\\\\]+\\.[^@\\s\\\\]+"))) throw new IllegalArgumentException("收件人不是有效的邮箱地址（最多 10 个，用逗号分隔）");
        return String.join(",", l);
    }

    public static String hostname() {
        try { return clean(Files.readString(Path.of("/etc/hostname")), 40); } catch (IOException e) { return "server"; }
    }

    public static void write(Path f, String text) throws IOException {
        Path t = Files.createTempFile(f.toAbsolutePath().getParent(), ".tmp", "", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(t, text);
        Files.move(t, f, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    // ═══ 事件 ═════════════════════════════════════════════════════

    /** 接在审计日志上并开始工作。必须在写第一条事件之前调用。 */
    public void start(Audit audit, Path auditFile) {
        try {
            Path c = home.resolve("mail.sent");
            if (Files.exists(c)) {                                  // 上次没来得及发出的
                long from = Long.parseLong(Files.readString(c).strip());
                sent = from;
                for (String l : Files.readAllLines(auditFile)) {
                    if (l.isBlank()) continue;
                    Map<String, Object> m = StrictJson.parseObject(l.getBytes(StandardCharsets.UTF_8));
                    if (m.get("n") instanceof Long n && n > from) offer(m);
                }
            }
        } catch (IOException | RuntimeException e) { log.warn("读取上次发送位置失败，只通报新的事件：" + e.getMessage()); }
        audit.listen(this::offer);
        Thread.ofPlatform().daemon(true).name("mail").start(this::loop);
    }

    void offer(Map<String, Object> m) {
        String ev = String.valueOf(m.get("event"));
        if (ev.equals("login.ok") || ev.equals("login.resume")) {
            // 断线恢复很频繁，只有换了来源网络才通报
            Set<String> s = seen.computeIfAbsent(m.get("addr") + "|" + m.get("device"), k -> ConcurrentHashMap.newKeySet());
            if (!s.add(Link.ipKey(String.valueOf(m.get("ip")))) && ev.equals("login.resume")) return;
        }
        if (!NOW.contains(ev) && !LATER.contains(ev)) return;
        synchronized (in) { if (in.size() < MAX) in.add(m); else dropped++; in.notifyAll(); }
    }

    private void loop() {
        while (true) try {
            synchronized (in) { if (in.isEmpty()) in.wait(pending.isEmpty() ? 60_000 : Math.min(60_000, Math.max(50, gatherMs))); }
            if (!load()) {
                if (Files.exists(home.resolve("mail.properties"))) { pause(); continue; }          // 配置写错：保留事件，等待改正
                synchronized (in) { in.clear(); dropped = 0; }
                pending.clear();
                Files.deleteIfExists(home.resolve("mail.sent"));
                continue;
            }
            boolean fresh;
            synchronized (in) { fresh = in.stream().anyMatch(m -> NOW.contains(m.get("event"))); }
            if (fresh) Thread.sleep(gatherMs);                       // 一次登录有两条连接，合成一封
            synchronized (in) {
                while (!in.isEmpty()) { Map<String, Object> m = in.poll(); if (pending.size() < MAX) pending.add(m); else dropped++; }
            }
            long now = System.currentTimeMillis();
            if (pending.isEmpty()) laterSince = 0; else if (laterSince == 0) laterSince = now;
            boolean due = !pending.isEmpty() && (pending.stream().anyMatch(m -> NOW.contains(m.get("event"))) || now - laterSince >= laterMs);
            if (due && (fresh || now >= nextTry)) deliver();
            else if (now - lastUse > 20 * 3_600_000L && now >= nextTry) {                  // 长期没有事件也保持会话有效
                try { sender().keep(); used("会话有效"); } catch (Exception e) { failed(e); }
            }
        } catch (InterruptedException e) { return; } catch (IOException | RuntimeException e) { log.warn("" + e); pause(); }
    }

    private static void pause() { try { Thread.sleep(5_000); } catch (InterruptedException ignored) { } }

    /** 配置或会话有变化时重新读取。false = 没有启用。 */
    private boolean load() {
        try {
            StringBuilder st = new StringBuilder();
            for (Path p : List.of(home.resolve("mail.properties"), home.resolve("mail"))) st.append(Files.exists(p) ? Files.readAttributes(p, "unix:ino,ctime,size").toString() : "-").append('|');
            // mail 目录在每次续期封存时也会变，只看配置文件是否变化、目录是否存在
            String key = st.substring(0, st.indexOf("|")) + Files.exists(home.resolve("mail"));
            if (key.equals(stamp)) return cur != null;
            stamp = key;
            sender = null;
            nextTry = wait = 0;
            lastUse = 0;
            cur = settings(home);
            if (cur == null) Files.deleteIfExists(home.resolve("mail.state"));
            else log.info("安全事件发送到 " + String.join("、", cur.to));
        } catch (IOException | RuntimeException e) { cur = null; log.warn("邮件没有启用：" + e.getMessage()); state(false, e.getMessage()); }
        return cur != null;
    }

    private Sender sender() throws Exception { if (sender == null) sender = opener.open(cur); return sender; }

    private void deliver() {
        long lost = dropped;
        String[] m = render(pending, lost, cur, adminId);
        try {
            List<String> bad = sender().send(cur.to, m[0], m[1]);
            if (bad.size() >= cur.to.size()) throw new IOException("没有一个收件人投递成功：" + bad);
            if (!bad.isEmpty()) log.warn("部分收件人投递失败：" + bad);
            for (Map<String, Object> e : pending) if (e.get("n") instanceof Long n) sent = Math.max(sent, n);
            pending.clear();
            synchronized (in) { dropped -= lost; }
            laterSince = 0;
            used("已发送：" + m[0]);
            write(home.resolve("mail.sent"), sent + "\n");
        } catch (Exception e) { failed(e); }
    }

    private void used(String msg) { lastUse = System.currentTimeMillis(); nextTry = wait = 0; log.info(msg); state(true, msg); }

    private void failed(Exception e) {
        sender = null;                                             // 下次重新发现邮件节点
        wait = wait == 0 ? retryMs : Math.min(wait * 2, 3_600_000);
        nextTry = System.currentTimeMillis() + wait;
        String msg = e.getMessage() == null ? e.toString() : e.getMessage();
        log.warn("发送失败，" + wait / 1000 + " 秒后重试（待发 " + pending.size() + " 条）：" + msg);
        state(false, msg);
    }

    private void state(boolean ok, String msg) {
        try { write(home.resolve("mail.state"), Json.write(Stream.map("ok", ok, "at", System.currentTimeMillis(), "msg", msg, "pending", (long) pending.size()))); } catch (IOException ignored) { }
    }

    /** 最近一次发送的结果 {ok, at, msg, pending}；没有发送过返回 null。 */
    public static Map<String, Object> state(Path home) throws IOException {
        Path f = home.resolve("mail.state");
        return Files.exists(f) ? StrictJson.parseObject(Files.readAllBytes(f)) : null;
    }

    /** qccgw status 里的一行。 */
    public static String status(Path home) {
        try {
            Settings s = settings(home);
            if (s == null) return "没有配置（qccgw mail login）";
            Path f = home.resolve("mail.state");
            String r = s.from + " → " + String.join("、", s.to);
            if (!Files.exists(f)) return r + "  还没有发送过";
            Map<String, Object> m = StrictJson.parseObject(Files.readAllBytes(f));
            return r + "  " + (Boolean.TRUE.equals(m.get("ok")) ? "正常" : "失败") + "，" + time(m.get("at"), s.zone) + " " + m.get("msg") + (m.get("pending") instanceof Long n && n > 0 ? "（待发 " + n + " 条）" : "");
        } catch (IOException | RuntimeException e) { return "配置错误：" + e.getMessage(); }
    }

    // ═══ 邮件内容 ═════════════════════════════════════════════════

    static String clean(Object o, int max) {
        String s = o == null ? "" : String.valueOf(o).replaceAll("[\\p{Cntrl}\\p{Cf}\\u2028\\u2029]", " ").strip();
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }
    private static String time(Object at, ZoneId z) { return at instanceof Long t ? DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss xxx").withZone(z).format(Instant.ofEpochMilli(t)) : "?"; }
    private static String place(Object ip) { String c = ip == null ? "" : Geo.country(ip.toString()); return c.isEmpty() ? "" : "（" + c + "）"; }
    private static String title(String ev) {
        return switch (ev) {
            case "login.ok" -> "登录成功"; case "login.resume" -> "会话换了来源 IP"; case "keys.changed" -> "登录证书名单有变化"; case "revoked" -> "授权已撤销，连接已断开";
            case "config" -> "网关设置被修改"; case "config.denied" -> "有人试图修改网关设置，签名无效";
            case "start" -> "网关启动（服务器重启、升级或异常恢复）"; case "audit.broken" -> "审计日志不完整，可能被改动过";
            case "net.exit" -> "网络进程异常退出，已自动重启"; default -> "登录失败";
        };
    }

    /** 返回 {主题, 正文}。来自网络的文字（设备名等）都去掉控制字符并截短。 */
    static String[] render(List<Map<String, Object>> list, long lost, Settings s, String adminId) {
        Map<String, List<Map<String, Object>>> g = new LinkedHashMap<>();          // 同一次登录的两条连接合并
        Map<String, Integer> fails = new TreeMap<>();
        int nf = 0, nb = 0, exits = 0;
        for (Map<String, Object> m : list) {
            String ev = String.valueOf(m.get("event"));
            if (ev.equals("login.fail")) { nf++; fails.merge(clean(m.get("ip"), 60) + place(m.get("ip")) + "  " + clean(m.get("reason"), 60), 1, Integer::sum); continue; }
            if (ev.equals("login.blocked")) { nb++; fails.merge(clean(m.get("ip"), 60) + place(m.get("ip")) + "  已封锁 " + m.get("minutes") + " 分钟" + (m.get("reason") != null ? "（" + clean(m.get("reason"), 40) + "）" : ""), 1, Integer::sum); continue; }
            if (ev.equals("net.exit")) { exits++; continue; }
            g.computeIfAbsent(ev + "|" + (ev.startsWith("login.") ? m.get("addr") + "|" + m.get("ip") + "|" + m.get("device") : m.get("n")), k -> new ArrayList<>()).add(m);
        }
        List<List<Map<String, Object>>> items = new ArrayList<>(g.values());
        items.sort(java.util.Comparator.comparingInt(x -> RANK.indexOf(String.valueOf(x.get(0).get("event")))));
        StringBuilder b = new StringBuilder("服务器：" + s.name + "\n身份：" + adminId + "\n");
        String subject = null;
        boolean advise = false;
        for (List<Map<String, Object>> x : items) {
            Map<String, Object> m = x.get(0);
            String ev = String.valueOf(m.get("event")), who = clean(m.get("name"), 40), ip = clean(m.get("ip"), 60);
            b.append("\n【").append(title(ev)).append("】").append(time(m.get("at"), s.zone)).append('\n');
            if (m.get("addr") != null) b.append("  证书：").append(who.isEmpty() ? "" : who + "  ").append(clean(m.get("addr"), 40)).append('\n');
            if (!ip.isEmpty()) b.append("  来源 IP：").append(ip).append(place(ip)).append('\n');
            if (m.get("device") != null) b.append("  设备：").append(clean(m.get("device"), 60)).append("（由客户端自己填写）\n");
            if (ev.startsWith("login.") && m.get("minutes") != null) b.append("  会话：").append(m.get("minutes")).append(" 分钟\n");
            if (m.get("version") != null) b.append("  版本：").append(clean(m.get("version"), 20)).append('\n');
            for (String k : List.of("added", "removed", "changed", "detail")) if (!clean(m.get(k), 400).isEmpty())
                b.append(k.equals("added") ? "  新增：" : k.equals("removed") ? "  删除：" : k.equals("detail") ? "  内容：" : "  修改：").append(clean(m.get(k), 400)).append('\n');
            b.append("  审计序号：").append(String.join("、", new LinkedHashSet<>(x.stream().map(y -> "#" + y.get("n")).toList()))).append('\n');
            advise |= ev.equals("login.ok") || ev.equals("login.resume") || ev.equals("keys.changed") || ev.startsWith("config");
            if (subject == null) subject = switch (ev) {
                case "login.ok" -> "登录成功：" + who + " 来自 " + ip + place(ip);
                case "login.resume" -> "会话换了来源 IP：" + who + " 来自 " + ip + place(ip);
                case "start" -> "网关启动";
                default -> title(ev);
            };
        }
        if (exits > 0) b.append("\n【").append(title("net.exit")).append("】").append(exits).append(" 次\n");
        if (nf + nb > 0) {
            b.append("\n【登录失败】").append(nf).append(" 次").append(nb > 0 ? "，封锁 " + nb + " 个来源" : "").append('\n');
            fails.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(20).forEach(e -> b.append("  ").append(e.getValue()).append(" 次  ").append(e.getKey()).append('\n'));
            if (fails.size() > 20) b.append("  另有 ").append(fails.size() - 20).append(" 个来源，见 /var/lib/qccgateway/audit.log\n");
        }
        if (lost > 0) b.append("\n另有 ").append(lost).append(" 条事件没有列出，见审计日志。\n");
        if (advise) b.append("\n不是你本人操作时：立即用 Qcc_term 登录，执行 qccgw remove <证书地址>，最多 60 秒内断开对方，然后检查这台服务器。\n");
        if (subject == null) subject = nf + nb > 0 ? "登录失败 " + nf + " 次" + (nb > 0 ? "，封锁 " + nb + " 个来源" : "") : title("net.exit");
        int more = items.size() - 1;
        return new String[]{"[" + s.name + "] " + subject + (more > 0 ? " 等 " + (more + 1) + " 项" : ""), b.toString()};
    }

    // ═══ 命令行：qccgw mail login | test | status | logout ═════════════

    public static int command(Path home, String sub, String serverId) throws IOException {
        switch (sub == null ? "status" : sub) {
            case "status" -> { System.out.println(status(home)); return 0; }
            case "login" -> {
                java.io.Console c = System.console();
                if (c == null || !c.isTerminal()) { System.err.println("请在终端里执行（需要输入密码）"); return 1; }
                System.out.println("在手机 Qmail 里用「授权登录」为发件邮箱生成授权码（10 分钟内有效）。\n请使用专门的发件邮箱：会话保存在这台服务器上，服务器被攻陷时，这个邮箱里的邮件也会被看到。\n");
                String code = line(c.readLine("授权码（QMAILAUTH1:…）：")), from = qcc.qmail.GrantCode.accountOf(code);
                if (from == null) { System.err.println("不是 Qmail 授权码"); return 1; }
                char[] pw = c.readPassword("%s 的登录密码：", from);
                Settings old = null;
                try { old = settings(home); } catch (RuntimeException ignored) { }
                String to = line(c.readLine("通报发送到（多个用逗号分隔）%s：", old == null ? "" : "[" + String.join(",", old.to) + "]"));
                if (to.isEmpty() && old != null) to = String.join(",", old.to);
                String defName = old == null ? hostname() : old.name, name = line(c.readLine("邮件里显示的服务器名称 [%s]：", defName));
                try { login(home, code, pw, to, name.isEmpty() ? defName : name, "", () -> { }); }
                catch (RuntimeException e) { System.err.println("没有成功：" + e.getMessage()); return 1; }
                finally { if (pw != null) java.util.Arrays.fill(pw, '\0'); }
                System.out.println("已授权 " + from + "，正在发送测试邮件…");
                return cliTest(home, serverId);
            }
            case "test" -> { return cliTest(home, serverId); }
            case "logout" -> {
                logout(home);
                System.out.println("已停用邮件并删除本机会话。请同时在手机 Qmail 的「登录设备」里中断它。");
                return 0;
            }
            default -> { System.err.println("用法：qccgw mail login | test | status | logout"); return 2; }
        }
    }

    private static String line(String s) { return s == null ? "" : s.strip(); }

    /** 先核对其他内容，再使用一次性的授权码；会话封存成功后才写配置。before 在替换旧会话之前调用。 */
    public static void login(Path home, String code, char[] pw, String to, String name, String zone, Runnable before) throws IOException {
        to = recipients(to);
        if (!zone.isBlank()) try { ZoneId.of(zone.strip()); } catch (java.time.DateTimeException e) { throw new IllegalArgumentException("时区无效：" + clean(zone, 40)); }
        Path f = home.resolve("mail.properties"), vault = home.resolve("mail").toAbsolutePath().normalize();
        QmailConfig q = Files.exists(f) ? QmailConfig.load(f) : QmailConfig.defaults();
        before.run();
        String from = Qmail.login(q.from("").vault(vault), code, pw).from();
        save(home, from, to, name, zone);
    }

    /** 停用：删除配置与本机会话。 */
    public static void logout(Path home) throws IOException {
        Settings s = null;
        try { s = settings(home); } catch (RuntimeException ignored) { }
        Files.deleteIfExists(home.resolve("mail.properties"));
        if (s != null) Qmail.logout(QmailConfig.defaults().from(s.from).vault(s.vault));
    }

    public static void test(Path home, String serverId, Opener o) throws Exception {
        Settings s = settings(home);
        if (s == null) throw new IllegalArgumentException("没有配置，请先授权发件邮箱（qccgw mail login）");
        List<String> bad = o.open(s).send(s.to, "[" + s.name + "] 测试邮件", "服务器：" + s.name + "\n身份：" + serverId + "\n时间：" + time(System.currentTimeMillis(), s.zone)
                + "\n\n邮件配置正常。以后每次登录、登录证书名单变化、设置被修改和网关启动都会立即通报；登录失败每 10 分钟汇总一次。\n");
        if (!bad.isEmpty()) throw new IOException("这些收件人投递失败：" + String.join("、", bad));
    }

    private static int cliTest(Path home, String serverId) {
        try { test(home, serverId, Notifier::qmail); System.out.println("测试邮件已发送"); return 0; }
        catch (Exception e) { System.err.println("没有发送成功：" + e.getMessage()); return 1; }
    }
}

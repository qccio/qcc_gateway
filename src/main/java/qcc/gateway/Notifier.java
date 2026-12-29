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
 *   立即发送：登录成功、会话换了 IP、公钥名单变化、授权撤销、网关启动、审计日志异常、负载过高、新的端口、可疑程序
 *   合并发送（10 分钟一封）：登录失败、来源被封锁、网络进程重启 —— 公网扫描很多，逐条发会淹没真正重要的邮件
 *   设置了发送时段（digest）时，一般事件攒到指定的整点再发；URGENT 里的仍然立即发送
 *   每日报告（report）：登录、负载、流量、端口，在指定的整点发送
 *
 * 配置在数据目录的 mail.properties，修改后自动生效，不需要重启。发送失败保留并重试；进程重启后从上次发到的审计序号继续。
 * 边界：拿到 root 的攻击者可以停掉它，所以登录邮件在登录后几秒内发出。
 */
public final class Notifier {
    private static final Log log = new Log("邮件");
    private static final Set<String> NOW = Set.of("login.ok", "login.resume", "keys.changed", "config", "config.denied", "revoked", "start", "audit.broken", "load.high", "load.busy", "load.ok", "disk.low", "traffic.high", "port.new", "port.changed", "proc.temp"), LATER = Set.of("login.fail", "login.blocked", "net.exit");
    /** 可能是有人入侵，或服务已经受影响：不等发送时段。从新的国家登录也算。 */
    private static final Set<String> URGENT = Set.of("keys.changed", "config", "config.denied", "revoked", "audit.broken", "load.busy", "disk.low", "traffic.high", "port.new", "port.changed", "proc.temp");
    /** 主题按这个顺序取最重要的一项。 */
    private static final List<String> RANK = List.of("proc.temp", "port.changed", "port.new", "load.busy", "login.ok", "login.resume", "keys.changed", "config", "config.denied", "audit.broken", "revoked", "disk.low", "traffic.high", "load.high", "load.ok", "start");
    private static final int MAX = 500;

    /**
     * from = 授权的发件邮箱；to = 收件人；name = 邮件里显示的服务器名称；zone = 时间的时区。其余键（chainId chainNodes tag）交给 qccmailclient。
     * digest = 一般事件的发送时段（整点，按 zone），空 = 立即；report = 每日报告的整点，-1 = 不发。
     */
    public record Settings(String from, List<String> to, String name, ZoneId zone, Path file, Path vault, List<Integer> digest, int report) {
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
    /** 每日报告里的状态部分。 */
    public volatile java.util.function.Supplier<String> daily = () -> "";
    private Path auditFile;
    private long nextReport, reportWait;
    /** 测试时替换。 */
    public java.util.function.LongSupplier clock = System::currentTimeMillis;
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
        for (String k : p.stringPropertyNames()) if (!Set.of("from", "to", "name", "zone", "chainId", "chainNodes", "tag", "timeoutSeconds", "digest", "report").contains(k)) throw new IllegalArgumentException("mail.properties 里有不认识的配置项：" + k);
        String from = p.getProperty("from", "").strip();
        List<String> to = GatewayConfig.split(p.getProperty("to", ""));
        if (from.isEmpty()) return null;
        if (to.isEmpty()) throw new IllegalArgumentException("mail.properties 缺少收件人 to");
        for (String t : to) if (!t.matches("[^@\\s]+@[^@\\s]+\\.[^@\\s]+")) throw new IllegalArgumentException("收件人不是邮箱地址：" + t);
        ZoneId z;
        try { z = p.getProperty("zone", "").isBlank() ? ZoneId.systemDefault() : ZoneId.of(p.getProperty("zone").strip()); }
        catch (java.time.DateTimeException e) { throw new IllegalArgumentException("zone 无效，例如 Asia/Bangkok"); }
        String name = clean(p.getProperty("name", ""), 40);
        return new Settings(from, to, name.isEmpty() ? hostname() : name, z, f, home.resolve("mail").toAbsolutePath().normalize(),
                hours(p.getProperty("digest", "")), p.getProperty("report", "").isBlank() ? -1 : hours(p.getProperty("report")).get(0));
    }

    static List<Integer> hours(String s) {
        java.util.TreeSet<Integer> r = new java.util.TreeSet<>();
        for (String x : GatewayConfig.split(s)) { if (!x.matches("\\d{1,2}") || Integer.parseInt(x) > 23) throw new IllegalArgumentException("发送时间要写 0–23 的整点：" + clean(x, 20)); r.add(Integer.parseInt(x)); }
        return List.copyOf(r);
    }

    /** 保存发送时段与每日报告时间；空 = 立即 / 不发。 */
    public static void schedule(Path home, String digest, String report) throws IOException {
        List<Integer> d = hours(digest), r = hours(report);
        if (r.size() > 1) throw new IllegalArgumentException("每日报告只能选一个时间");
        Path f = home.resolve("mail.properties");
        List<String> l = new ArrayList<>();
        if (!d.isEmpty()) l.add("digest=" + String.join(",", d.stream().map(String::valueOf).toList()));
        if (!r.isEmpty()) l.add("report=" + r.get(0));
        write(f, GatewayConfig.replace(Files.readString(f), "digest|report", l));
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
        this.auditFile = auditFile;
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
            report();
            boolean fresh;
            synchronized (in) { fresh = in.stream().anyMatch(this::now); }
            if (fresh) Thread.sleep(gatherMs);                       // 一次登录有两条连接，合成一封
            synchronized (in) {
                while (!in.isEmpty()) { Map<String, Object> m = in.poll(); if (pending.size() < MAX) pending.add(m); else dropped++; }
            }
            long now = System.currentTimeMillis();
            if (pending.isEmpty()) laterSince = 0; else if (laterSince == 0) laterSince = now;
            boolean due = !pending.isEmpty() && (pending.stream().anyMatch(this::now) || (cur.digest.isEmpty() ? now - laterSince >= laterMs : clock.getAsLong() >= next(pending.stream().mapToLong(m -> m.get("at") instanceof Long t ? t : 0).min().orElse(0), cur.digest, cur.zone)));
            if (due && (fresh || now >= nextTry)) deliver();
            else if (now - lastUse > 20 * 3_600_000L && now >= nextTry) {                  // 长期没有事件也保持会话有效
                try { sender().keep(); used("会话有效"); } catch (Exception e) { failed(e); }
            }
        } catch (InterruptedException e) { return; } catch (IOException | RuntimeException e) { log.warn("" + e); pause(); }
    }

    /** 需要马上发，不等发送时段。 */
    private boolean now(Map<String, Object> m) {
        String ev = String.valueOf(m.get("event"));
        return NOW.contains(ev) && (cur == null || cur.digest.isEmpty() || URGENT.contains(ev) || "country".equals(m.get("fresh")));
    }

    /** at 之后的第一个整点。 */
    static long next(long at, List<Integer> hours, ZoneId z) {
        java.time.ZonedDateTime t = Instant.ofEpochMilli(at).atZone(z).truncatedTo(java.time.temporal.ChronoUnit.HOURS);
        for (int i = 1; i <= 25; i++) if (hours.contains(t.plusHours(i).getHour())) return t.plusHours(i).toInstant().toEpochMilli();
        return at + 86_400_000;
    }

    /** 到时间就发每日报告。上次发送的时间记在 mail.report。 */
    private void report() throws IOException {
        if (cur.report < 0) return;
        Path f = home.resolve("mail.report");
        long now = clock.getAsLong(), last;
        if (now < nextReport) return;
        try { last = Long.parseLong(Files.readString(f).strip()); } catch (IOException | NumberFormatException e) { last = now; write(f, now + "\n"); }
        nextReport = Math.min(now + 60_000, next(last, List.of(cur.report), cur.zone));
        if (now < next(last, List.of(cur.report), cur.zone)) return;
        try {
            String body = summary(auditFile, now - 86_400_000, cur, adminId);
            if (rest == null) rest = daily.get();                   // 取出就重新开始统计；发送失败时留着下次用
            List<String> bad = sender().send(cur.to, "[" + cur.name + "] 每日报告", body + rest);
            if (bad.size() >= cur.to.size()) throw new IOException("没有一个收件人投递成功：" + bad);
            rest = null;
            write(f, now + "\n");
            reportWait = 0;
            used("已发送每日报告");
        } catch (Exception e) {
            sender = null;
            reportWait = reportWait == 0 ? 60_000 : Math.min(reportWait * 2, 3_600_000);
            nextReport = now + reportWait;
            log.warn("每日报告发送失败，" + reportWait / 1000 + " 秒后重试：" + e.getMessage());
            state(false, e.getMessage());
        }
    }
    private String rest;

    /** 最近一天的登录情况，取自审计日志。 */
    static String summary(Path audit, long since, Settings s, String adminId) throws IOException {
        Map<String, Integer> ok = new TreeMap<>();
        Map<String, Integer> other = new LinkedHashMap<>();
        java.util.Set<String> from = new java.util.HashSet<>();
        int fail = 0, ban = 0;
        try (var lines = Files.lines(audit)) {
            for (String l : (Iterable<String>) lines::iterator) {
                Map<String, Object> m;
                try { m = StrictJson.parseObject(l.getBytes(StandardCharsets.UTF_8)); } catch (RuntimeException e) { continue; }
                if (!(m.get("at") instanceof Long at) || at < since) continue;
                String ev = String.valueOf(m.get("event")), ip = clean(m.get("ip"), 60);
                switch (ev) {
                    case "login.ok" -> ok.merge(clean(m.get("name"), 40) + "  " + ip + place(ip), 1, Integer::sum);
                    case "login.fail" -> { fail++; from.add(ip); }
                    case "login.blocked" -> ban++;
                    default -> { if (NOW.contains(ev) && !ev.equals("login.resume") && !ev.equals("load.ok")) other.merge(title(ev), 1, Integer::sum); }
                }
            }
        }
        StringBuilder b = new StringBuilder("服务器：" + s.name + "\n身份：" + adminId + "\n时间：" + time(since, s.zone) + " 起 24 小时\n\n【登录成功】").append(ok.isEmpty() ? "没有" : "").append('\n');
        ok.entrySet().stream().limit(30).forEach(e -> b.append("  ").append(e.getKey()).append("  ").append(e.getValue()).append(" 次连接\n"));
        if (ok.size() > 30) b.append("  另有 ").append(ok.size() - 30).append(" 个来源\n");
        b.append("\n【登录失败】").append(fail).append(" 次，来自 ").append(from.size()).append(" 个 IP；封锁 ").append(ban).append(" 次\n");
        if (!other.isEmpty()) { b.append("\n【其他事件】\n"); other.forEach((k, v) -> b.append("  ").append(k).append("  ").append(v).append(" 次\n")); }
        return b.toString();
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
            case "net.exit" -> "网络进程异常退出，已自动重启";
            case "load.high" -> "负载偏高"; case "load.busy" -> "负载过高"; case "load.ok" -> "负载恢复正常"; case "disk.low" -> "磁盘空间不足"; case "traffic.high" -> "流量异常";
            case "port.new" -> "出现新的监听端口"; case "port.changed" -> "端口换了程序"; case "proc.temp" -> "有程序从临时目录运行";
            default -> "登录失败";
        };
    }

    /** 监控事件的内容；其他事件返回空。 */
    private static String describe(Map<String, Object> m) {
        String ev = String.valueOf(m.get("event")), what = "mem".equals(m.get("what")) ? "内存" : "CPU", prog = clean(m.get("program"), 100), unit = clean(m.get("unit"), 60);
        return switch (ev) {
            case "load.high", "load.busy" -> what + " " + m.get("value") + "%，已持续 " + m.get("minutes") + " 分钟" + (Boolean.TRUE.equals(m.get("busy")) ? "\n  处理：访客暂时收到 503；管理登录不受影响，恢复后自动放开" : "") + (clean(m.get("top"), 300).isEmpty() ? "" : "\n  占用最多：" + clean(m.get("top"), 300));
            case "load.ok" -> what + " 降到 " + m.get("value") + "%，这次持续了 " + m.get("minutes") + " 分钟";
            case "disk.low" -> "只剩 " + m.get("freeMb") + " MB（" + m.get("value") + "%）。写满后很多程序会停止工作";
            case "traffic.high" -> "最近 10 分钟平均 " + m.get("mbps") + " Mbps（收 " + m.get("in") + "，发 " + m.get("out") + "），最近 7 天平均 " + m.get("average") + " Mbps";
            case "port.new", "port.changed" -> m.get("proto") + " " + m.get("port") + ("lan".equals(m.get("scope")) ? "（只在内网）" : "（可能从外网访问）") + "，类型：" + qcc.gateway.admin.Watch.kind(String.valueOf(m.get("kind")))
                    + "\n  程序：" + (prog.isEmpty() ? "未知" : prog) + (unit.isEmpty() ? "" : "\n  服务：" + unit) + (clean(m.get("exe"), 200).isEmpty() ? "" : "\n  文件：" + clean(m.get("exe"), 200));
            case "proc.temp" -> clean(m.get("exe"), 200) + "（进程 " + m.get("pid") + "）" + (unit.isEmpty() ? "" : "\n  服务：" + unit) + "\n  正常软件很少这样运行，挖矿和后门程序经常这样做";
            default -> "";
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
        boolean advise = false, check = false;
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
            if (!describe(m).isEmpty()) b.append("  内容：").append(describe(m)).append('\n');
            if (m.get("fresh") != null) b.append("country".equals(m.get("fresh")) ? "  注意：这张证书第一次从这个国家登录\n" : "  注意：这张证书第一次从这个网络登录\n");
            b.append("  审计序号：").append(String.join("、", new LinkedHashSet<>(x.stream().map(y -> "#" + y.get("n")).toList()))).append('\n');
            check |= ev.startsWith("port.") || ev.equals("proc.temp");
            advise |= ev.equals("login.ok") || ev.equals("login.resume") || ev.equals("keys.changed") || ev.startsWith("config");
            if (subject == null) subject = switch (ev) {
                case "login.ok" -> ("country".equals(m.get("fresh")) ? "从新的国家登录：" : "登录成功：") + who + " 来自 " + ip + place(ip);
                case "login.resume" -> "会话换了来源 IP：" + who + " 来自 " + ip + place(ip);
                case "start" -> "网关启动";
                case "port.new", "port.changed" -> title(ev) + "：" + m.get("proto") + " " + m.get("port");
                case "load.high", "load.busy" -> title(ev) + "：" + ("mem".equals(m.get("what")) ? "内存 " : "CPU ") + m.get("value") + "%";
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
        if (check) b.append("\n如果是你自己安装或升级的程序，可以忽略，以后不再通报它。不认识时：在 Qcc_term 的“网关设置 → 概览”里禁止外部访问或停止它，然后检查这台服务器。\n");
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

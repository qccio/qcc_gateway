package qcc.gateway.admin;

import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.gateway.Audit;
import qcc.gateway.Log;
import qcc.gateway.Notifier;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * 监控：负载、磁盘、流量、新的监听端口、从临时目录运行的程序。发现异常写入审计日志，由邮件通报。
 *
 *   负载：每 10 秒取样，用 1 分钟平均。超过 warn 持续 10 分钟提醒；CPU 超过 limit（或内存超过 mem）持续 5 分钟，通报并让访客收到 503；低于 recover 持续 5 分钟恢复
 *   端口：第一次运行时把现有端口记为已知；之后出现新的端口，或端口换了程序，通报一次
 *   流量：与最近 7 天的平均比较，至少有 1 天的数据才判断
 *
 * 设置在数据目录的 watch.properties，可以用 Qcc_term 修改，自动生效。
 * 边界：拿到 root 的攻击者可以停掉它，也可以把自己伪装成已有的程序；它的作用是尽早发现，不是阻止。
 */
public final class Watch {
    private static final Log log = new Log("监控");

    /** busy = 负载过高时对访客返回 503；times = 流量超过平均多少倍才通报（0 = 不检查）；mbps = 低于这个流量不通报。 */
    public record Settings(int warn, int limit, int recover, int mem, boolean busy, int disk, int times, int mbps, boolean ports) {
        static final Settings DEFAULT = new Settings(80, 90, 75, 95, true, 10, 3, 20, true);

        static Settings load(Path f) throws IOException {
            if (!Files.exists(f)) return DEFAULT;
            Properties p = new Properties();
            p.load(new StringReader(Files.readString(f)));
            for (String k : p.stringPropertyNames()) if (!Set.of("warn", "limit", "recover", "mem", "busy", "disk", "traffic.times", "traffic.mbps", "ports").contains(k)) throw new IllegalArgumentException("watch.properties 里有不认识的配置项：" + k);
            Settings d = DEFAULT;
            return new Settings(num(p, "warn", d.warn), num(p, "limit", d.limit), num(p, "recover", d.recover), num(p, "mem", d.mem), bool(p, "busy", d.busy), num(p, "disk", d.disk), num(p, "traffic.times", d.times), num(p, "traffic.mbps", d.mbps), bool(p, "ports", d.ports)).check();
        }

        Settings check() {
            if (warn < 10 || warn > 99 || limit < 10 || limit > 100 || recover < 5 || mem < 10 || mem > 100 || warn > limit || recover >= warn) throw new IllegalArgumentException("负载比例应满足：恢复 < 提醒 ≤ 过高，并在 5–100 之间");
            if (disk < 0 || disk > 50) throw new IllegalArgumentException("磁盘剩余比例应在 0–50 之间");
            if (times < 0 || times > 100 || mbps < 1 || mbps > 100_000) throw new IllegalArgumentException("流量设置超出范围");
            return this;
        }

        String text() {
            return "# 监控设置，修改后一分钟内生效\nwarn=" + warn + "\nlimit=" + limit + "\nrecover=" + recover + "\nmem=" + mem + "\nbusy=" + busy + "\ndisk=" + disk + "\ntraffic.times=" + times + "\ntraffic.mbps=" + mbps + "\nports=" + ports + "\n";
        }

        private static int num(Properties p, String k, int d) { try { return p.getProperty(k) == null ? d : Integer.parseInt(p.getProperty(k).strip()); } catch (NumberFormatException e) { throw new IllegalArgumentException("watch.properties 的 " + k + " 不是整数"); } }
        private static boolean bool(Properties p, String k, boolean d) { String v = p.getProperty(k); if (v == null) return d; if (!v.strip().matches("true|false")) throw new IllegalArgumentException("watch.properties 的 " + k + " 必须是 true / false"); return v.strip().equals("true"); }
    }

    /** 一项负载的状态：0 正常，1 偏高，2 过高。 */
    static final class Gauge {
        static final long HIGH = 600_000, OVER = 300_000, CALM = 300_000;
        int state;
        private long high, over, calm, since;
        /** 返回新的状态；没有变化 = -1。 */
        int feed(long now, double v, int warn, int limit, int recover) {
            high = v > warn ? high == 0 ? now : high : 0;
            over = v > limit ? over == 0 ? now : over : 0;
            calm = v < recover ? calm == 0 ? now : calm : 0;
            int to = state;
            if (state < 2 && over > 0 && now - over >= OVER) to = 2;
            else if (state == 0 && high > 0 && now - high >= HIGH) to = 1;
            else if (state > 0 && calm > 0 && now - calm >= CALM) to = 0;
            if (to == state) return -1;
            if (state == 0) since = to == 2 ? over : high;
            state = to;
            return to;
        }
        long minutes(long now) { return Math.max(1, (now - since) / 60_000); }
    }

    private final Path home;
    private final Audit audit;
    private final Ports ports;
    private final Consumer<Boolean> onBusy;
    private volatile Settings set = Settings.DEFAULT;
    private volatile boolean busy;
    private final Gauge cpu = new Gauge(), mem = new Gauge();
    private final ArrayDeque<double[]> recent = new ArrayDeque<>();
    private long[] lastStat;
    private boolean diskLow;

    // 流量：每小时一条 {小时序号, 收, 发}，最多 7 天
    private final ArrayDeque<long[]> hours = new ArrayDeque<>();
    private final ArrayDeque<long[]> net = new ArrayDeque<>();
    private long netAlert;

    // 端口
    private final Map<String, String> known = new TreeMap<>();
    private boolean first = true;
    private final Set<String> once = new HashSet<>();
    private final Map<String, Long> told = new HashMap<>(), temps = new HashMap<>();

    // 每日报告
    private double cpuSum, cpuMax, memMax;
    private long samples, rx, tx, from = System.currentTimeMillis();
    /** 名称 → {访问次数, 字节, 当天来源数}。由网络进程上报。 */
    private final Map<String, long[]> visits = new ConcurrentHashMap<>();

    public Watch(Path home, Audit audit, Ports ports, Consumer<Boolean> onBusy) {
        this.home = home; this.audit = audit; this.ports = ports; this.onBusy = onBusy;
        try {
            Path f = home.resolve("watch.state");
            if (Files.exists(f)) {
                Map<String, Object> m = StrictJson.parseObject(Files.readAllBytes(f));
                for (Object o : (List<?>) m.get("hours")) { List<?> l = (List<?>) o; hours.add(new long[]{(Long) l.get(0), (Long) l.get(1), (Long) l.get(2)}); }
                for (Map.Entry<?, ?> e : ((Map<?, ?>) m.get("known")).entrySet()) known.put((String) e.getKey(), (String) e.getValue());
                first = false;
            }
        } catch (IOException | RuntimeException e) { log.warn("读取监控状态失败，重新开始记录：" + e.getMessage()); hours.clear(); known.clear(); first = true; }
        reload();
    }

    private String wrong = "";
    /** 写错时保留原来的设置。 */
    private void reload() {
        try { set = Settings.load(home.resolve("watch.properties")); wrong = ""; }
        catch (IOException | RuntimeException e) { if (!wrong.equals(e.getMessage())) log.warn("监控设置没有生效：" + e.getMessage()); wrong = String.valueOf(e.getMessage()); }
    }

    public void start() {
        Thread.ofPlatform().daemon(true).name("watch").start(() -> {
            ports.restore();                                         // 服务器重启后防火墙规则会丢失
            for (long n = 0; ; n++) try {
                Thread.sleep(10_000);
                load(System.currentTimeMillis());
                if (n % 6 == 5) minute(System.currentTimeMillis());
                if (n % 60 == 59) save();
            } catch (InterruptedException e) { return; } catch (RuntimeException | IOException e) { log.warn("监控出错：" + e); }
        });
    }

    boolean busy() { return busy; }

    // ═══ 负载 ═════════════════════════════════════════════════════

    private void load(long now) {
        long[] s = Inspect.stat();
        if (lastStat != null && s[0] > lastStat[0]) {
            double c = 100 - 100.0 * (s[1] - lastStat[1]) / (s[0] - lastStat[0]);
            long total = Inspect.meminfo("MemTotal"), free = Inspect.meminfo("MemAvailable");
            load(now, Math.clamp(c, 0, 100), total <= 0 ? 0 : 100.0 * (total - free) / total);
        }
        lastStat = s;
    }

    /** 一次取样。 */
    synchronized void load(long now, double c, double m) {
        recent.add(new double[]{c, m});
        if (recent.size() > 6) recent.poll();
        double ac = recent.stream().mapToDouble(x -> x[0]).average().orElse(0), am = recent.stream().mapToDouble(x -> x[1]).average().orElse(0);
        cpuSum += c; samples++; cpuMax = Math.max(cpuMax, ac); memMax = Math.max(memMax, am);
        Settings s = set;
        change(cpu, "cpu", now, ac, s.warn, s.limit, s.recover);
        change(mem, "mem", now, am, Math.min(s.warn + 10, s.mem), s.mem, Math.min(s.recover + 10, s.mem - 5));      // 内存平时就占得多，标准放宽
        boolean b = s.busy && (cpu.state == 2 || mem.state == 2);
        if (b != busy) { busy = b; onBusy.accept(b); }
    }

    private void change(Gauge g, String what, long now, double v, int warn, int limit, int recover) {
        int to = g.feed(now, v, warn, limit, recover);
        if (to < 0) return;
        if (to == 0) audit.write("load.ok", "what", what, "value", Math.round(v), "minutes", g.minutes(now));
        else audit.write(to == 2 ? "load.busy" : "load.high", "what", what, "value", Math.round(v), "minutes", g.minutes(now), "busy", to == 2 && set.busy, "top", top(what.equals("mem")));
    }

    /** 占用最多的 3 个程序。 */
    static String top(boolean memory) {
        record P(String name, double v) {}
        Map<Long, Long> a = memory ? Map.of() : ticks();
        if (!memory) try { Thread.sleep(1_000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        List<P> l = new ArrayList<>();
        if (memory) { for (long pid : pids()) { String[] f = Inspect.read("/proc/" + pid + "/statm").split(" "); if (f.length > 1 && f[1].matches("\\d+")) l.add(new P(Inspect.program(pid), Long.parseLong(f[1]) * 4 / 1024.0)); } }
        else ticks().forEach((pid, t) -> { if (a.containsKey(pid)) l.add(new P(Inspect.program(pid), t - a.get(pid))); });       // 每秒 100 个滴答 = 一个核的 100%
        l.sort((x, y) -> Double.compare(y.v, x.v));
        StringBuilder b = new StringBuilder();
        for (P p : l.subList(0, Math.min(3, l.size()))) if (p.v >= 5 && !p.name.isEmpty()) b.append(b.isEmpty() ? "" : "; ").append(p.name.replace(';', ' ')).append(' ').append(Math.round(p.v)).append(memory ? " MB" : "%");
        return b.toString();
    }

    private static List<Long> pids() {
        List<Long> l = new ArrayList<>();
        try (DirectoryStream<Path> d = Files.newDirectoryStream(Path.of("/proc"), "[0-9]*")) { for (Path p : d) l.add(Long.parseLong(p.getFileName().toString())); } catch (IOException | RuntimeException ignored) { }
        return l;
    }

    private static Map<Long, Long> ticks() {
        Map<Long, Long> m = new HashMap<>();
        for (long pid : pids()) { String s = Inspect.read("/proc/" + pid + "/stat"); String[] f = s.substring(s.lastIndexOf(')') + 1).trim().split(" "); if (f.length > 13) try { m.put(pid, Long.parseLong(f[11]) + Long.parseLong(f[12])); } catch (NumberFormatException ignored) { } }
        return m;
    }

    // ═══ 每分钟 ═══════════════════════════════════════════════════

    private void minute(long now) throws IOException {
        reload();
        var fs = Files.getFileStore(home);
        disk(fs.getUsableSpace() >> 20, fs.getTotalSpace() >> 20);
        traffic(now, bytes());
        if (ports.restore()) audit.write("config.warn", "detail", "禁止外部访问的规则被别的程序清除，已重新写入");
        List<Ports.Row> l = ports.list(6_000);
        if (set.ports) { ports(l); temps(now); }
    }

    synchronized void disk(long free, long total) {
        double p = total <= 0 ? 100 : 100.0 * free / total;
        if (!diskLow && p < set.disk && free < 20_480) { diskLow = true; audit.write("disk.low", "freeMb", free, "value", Math.round(p)); }
        else if (diskLow && (p > set.disk + 2 || free > 25_600)) diskLow = false;
    }

    /** 物理网卡与隧道之外的收发字节：容器和虚拟网卡会重复计算，不算在内。 */
    static long[] bytes() {
        long r = 0, t = 0;
        for (String l : Inspect.read("/proc/net/dev").split("\n")) {
            int i = l.indexOf(':');
            if (i < 0 || l.substring(0, i).strip().matches("lo|(veth|docker|br-|virbr|tun|tap|wg|ifb|lxc|cni|flannel|cali|dummy).*")) continue;
            String[] f = l.substring(i + 1).trim().split("\\s+");
            if (f.length > 8) { r += Long.parseLong(f[0]); t += Long.parseLong(f[8]); }
        }
        return new long[]{r, t};
    }

    /** 每分钟一次；b = 网卡累计字节。 */
    synchronized void traffic(long now, long[] b) {
        long[] p = net.peekLast();
        if (p != null && (b[0] < p[1] || b[1] < p[2])) { net.clear(); p = null; }                    // 网卡计数器重置
        net.add(new long[]{now, b[0], b[1]});
        while (net.size() > 11) net.poll();
        if (p == null) return;
        long dr = b[0] - p[1], dt = b[1] - p[2], h = now / 3_600_000;
        rx += dr; tx += dt;
        if (hours.isEmpty() || hours.peekLast()[0] != h) { hours.add(new long[]{h, 0, 0}); while (hours.size() > 169 || h - hours.peekFirst()[0] > 168) hours.poll(); }
        hours.peekLast()[1] += dr; hours.peekLast()[2] += dt;
        Settings s = set;
        if (s.times == 0 || net.size() < 11 || hours.size() < 25 || now - netAlert < 6 * 3_600_000L) return;
        long[] a = net.peekFirst();
        double sec = (now - a[0]) / 1000.0, cur = (b[0] - a[1] + b[1] - a[2]) * 8 / sec / 1e6, sum = 0;
        int n = 0;
        for (long[] x : hours) if (x[0] != h) { sum += x[1] + x[2]; n++; }
        double avg = sum / n * 8 / 3600 / 1e6;
        if (cur > s.mbps && cur > avg * s.times) { netAlert = now; audit.write("traffic.high", "mbps", Math.round(cur), "average", String.format(java.util.Locale.ROOT, "%.1f", avg), "in", Math.round((b[0] - a[1]) * 8 / sec / 1e6), "out", Math.round((b[1] - a[2]) * 8 / sec / 1e6)); }
    }

    // ═══ 新端口 ═══════════════════════════════════════════════════

    synchronized void ports(List<Ports.Row> l) {
        Set<String> seen = new HashSet<>();
        for (Ports.Row r : l) {
            Inspect.Port p = r.port();
            if (r.mine() || p.scope().equals("local")) continue;
            String k = p.proto() + " " + p.port(), who = p.who(), old = known.get(k);
            if (who.equals(old)) continue;
            boolean high = p.port() >= 32_768;
            if (first || (high && (p.proto().equals("udp") || known.containsValue(who)))) { if (first || !p.proto().equals("udp")) known.put(k, who); continue; }        // 随机端口
            seen.add(k + who);
            if (!once.contains(k + who)) continue;                                                      // 连续两次看到才算，避开一闪而过的
            known.put(k, who);
            // 同一个端口在两个程序之间来回切换时，每天只通报一次
            long now = System.currentTimeMillis();
            Long t = told.put(k + who, now);
            if (t != null && now - t < 86_400_000) continue;
            audit.write(old == null ? "port.new" : "port.changed", "proto", p.proto(), "port", (long) p.port(), "scope", p.scope(), "program", p.program(), "unit", p.unit(), "exe", p.exe(), "kind", r.seen().kind(), "level", r.level());
        }
        once.clear();
        once.addAll(seen);
        if (first && !l.isEmpty()) { first = false; try { save(); } catch (IOException e) { log.warn("保存监控状态失败：" + e.getMessage()); } }
        while (known.size() > 2_000) known.remove(known.keySet().iterator().next());
    }

    /** 从临时目录或内存文件运行的程序：正常软件很少这样做，挖矿和后门经常这样做。 */
    private void temps(long now) {
        Map<String, Long> cur = new HashMap<>();
        for (long pid : pids()) {
            String e = Inspect.exe(pid);
            if (e.matches("(/tmp|/var/tmp|/dev/shm)/.*|/memfd:.*") && !e.contains("runc") && !Ports.mine(pid)) cur.put(e, pid);
        }
        cur.forEach((e, pid) -> {
            if (!temps.containsKey(e)) return;
            Long t = told.put("exe " + e, now);
            if (t == null || now - t > 86_400_000) audit.write("proc.temp", "exe", e, "program", Inspect.program(pid), "pid", pid, "unit", Inspect.unit(pid));
        });
        temps.clear();
        temps.putAll(cur);
    }

    synchronized void save() throws IOException {
        if (first) return;
        List<Object> h = new ArrayList<>();
        for (long[] x : hours) h.add(List.of(x[0], x[1], x[2]));
        Notifier.write(home.resolve("watch.state"), Json.write(Stream.map("hours", h, "known", new LinkedHashMap<String, Object>(known))) + "\n");
    }

    // ═══ 设置与报告 ═══════════════════════════════════════════════

    Map<String, Object> info() {
        Settings s = set;
        return Stream.map("warn", (long) s.warn, "limit", (long) s.limit, "recover", (long) s.recover, "mem", (long) s.mem, "busy", s.busy, "disk", (long) s.disk, "times", (long) s.times, "mbps", (long) s.mbps, "ports", s.ports,
                "now", busy, "cpuState", (long) cpu.state, "memState", (long) mem.state, "hours", (long) hours.size(), "error", wrong);
    }

    void save(Settings s) throws IOException { Notifier.write(home.resolve("watch.properties"), s.check().text()); reload(); }

    /** 网络进程的访问统计：stat 名称 次数 字节 当天来源数。只接受数字，内容不可信时最多是数字不准。 */
    void visit(String line) {
        String[] f = line.split(" ");
        if (f.length != 5 || !f[1].matches("[a-z0-9-]{1,32}") || !f[2].matches("\\d{1,12}") || !f[3].matches("\\d{1,15}") || !f[4].matches("\\d{1,9}") || (visits.size() > 500 && !visits.containsKey(f[1]))) return;
        visits.merge(f[1], new long[]{Long.parseLong(f[2]), Long.parseLong(f[3]), Long.parseLong(f[4])}, (a, b) -> new long[]{a[0] + b[0], a[1] + b[1], Math.max(a[2], b[2])});
    }

    /** 每日报告里的状态部分，随后重新开始统计。 */
    public synchronized String report() {
        StringBuilder b = new StringBuilder("\n【负载】从 ").append(Math.max(1, (System.currentTimeMillis() - from) / 3_600_000)).append(" 小时前开始统计\n");
        b.append("  CPU：平均 ").append(samples == 0 ? 0 : Math.round(cpuSum / samples)).append("%，最高 ").append(Math.round(cpuMax)).append("%\n  内存：最高 ").append(Math.round(memMax)).append("%\n");
        try { var fs = Files.getFileStore(home); b.append("  磁盘：剩余 ").append(size(fs.getUsableSpace())).append("，共 ").append(size(fs.getTotalSpace())).append('\n'); } catch (IOException ignored) { }
        b.append("  流量：收 ").append(size(rx)).append("，发 ").append(size(tx)).append('\n');
        if (!visits.isEmpty()) {
            b.append("\n【端口映射的访问】\n");
            new TreeMap<>(visits).forEach((n, v) -> b.append("  ").append(n).append("：").append(v[0]).append(" 次，").append(size(v[1])).append("，约 ").append(v[2]).append(" 个来源\n"));
        }
        List<Ports.Row> l = ports.list(6_000).stream().filter(r -> !r.port().scope().equals("local") && Set.of("warn", "bad").contains(r.level())).toList();
        b.append("\n【端口】").append(l.isEmpty() ? "没有需要处理的端口\n" : "这些端口建议检查\n");
        Set<String> lines = new java.util.LinkedHashSet<>();
        for (Ports.Row r : l) lines.add("  " + r.port().proto() + " " + r.port().port() + "  " + kind(r.seen().kind()) + (r.stale() ? "（标记后换了程序）" : "") + "  " + (r.port().unit().isEmpty() ? r.port().program() : r.port().unit()) + "\n");
        lines.forEach(b::append);
        cpuSum = cpuMax = memMax = 0; samples = rx = tx = 0; from = System.currentTimeMillis();
        visits.clear();
        return b.toString();
    }

    public static String kind(String k) {
        return switch (k) { case "qssl" -> "QCC-SSL"; case "tls" -> "TLS"; case "http" -> "明文 HTTP"; case "ssh" -> "SSH"; case "database" -> "数据库"; case "mail" -> "邮件"; case "ftp" -> "FTP"; case "vnc" -> "远程桌面"; case "udp" -> "UDP"; case "gateway" -> "网关"; default -> "未识别"; };
    }

    private static String size(long b) { return b >= 1L << 30 ? String.format(java.util.Locale.ROOT, "%.1f GB", b / 1073741824.0) : (b >> 20) + " MB"; }
}

package qcc.gateway;

import qcc.gateway.link.Link;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;

/**
 * 来源 IP 封锁。10 分钟内：签名错误 3 次、证书未授权 3 次、握手到一半不继续 10 次 → 封 1 小时；7 天内再犯封 24 小时。
 * IPv6 按 /64 归为一个来源；本机 127.0.0.1 / ::1 不封（自检要用）。
 *
 * 管理进程保存正式名单（guard.state，重启后仍有效）；网络进程有一份同步的副本，在最前面拦截。
 * 被封锁时，已登录会话的断线恢复仍然可用：它要出示上次会话的密钥，猜不出来。
 */
public final class Guard {
    public enum Kind {
        SIGN(3, "签名错误"), DENIED(3, "证书未授权"), PARTIAL(10, "握手没有完成");
        public final int max;
        public final String text;
        Kind(int max, String text) { this.max = max; this.text = text; }
    }

    public static final long WINDOW = 600_000, FIRST = 3_600_000, AGAIN = 86_400_000, REPEAT = 7 * AGAIN, KNOWN = 30 * AGAIN;
    private static final int MAX = 50_000;

    /** key = 来源键；ip = 触发时的地址（显示用）；times = 第几次被封。 */
    public record Ban(String key, String ip, long until, int times, Kind kind) {}
    /** left = 还剩几次；until = 封锁到什么时候（0 = 没有封）。 */
    public record Strike(int left, long until) {}
    private record Count(int n, long since) {}

    private static final Log log = new Log("封锁");
    private final Path file;
    private final Map<String, Ban> bans = new ConcurrentHashMap<>();
    private final Map<String, Long> known = new ConcurrentHashMap<>();
    private final Map<String, Count> counts = new ConcurrentHashMap<>();
    private volatile boolean dirty;
    private volatile BiConsumer<String, String> listener = (a, b) -> { };

    /** file = null：只在内存（网络进程）。 */
    public Guard(Path file) {
        this.file = file;
        if (file != null && Files.exists(file)) try {
            long now = System.currentTimeMillis();
            for (String l : Files.readAllLines(file)) apply(l, now);
        } catch (IOException | RuntimeException e) { log.warn("读取封锁名单失败：" + e.getMessage()); }
    }

    static boolean exempt(String key) { return key.equals("127.0.0.1") || key.equals("0000000000000000/64"); }

    /** 从本机自己的对外地址连过来（bind 写了具体 IP 时，自检就是这样）。 */
    private static boolean own(String ip) {
        try { return java.net.NetworkInterface.getByInetAddress(java.net.InetAddress.getByName(ip)) != null; } catch (IOException e) { return false; }
    }

    // ═══ 判断 ═════════════════════════════════════════════════════

    /** 封锁到什么时候；0 = 没有封。 */
    public long until(String key) { Ban b = bans.get(key); return b != null && b.until > System.currentTimeMillis() ? b.until : 0; }

    /** 30 天内有维护者从这个来源登录成功过。 */
    public boolean known(String key) { Long t = known.get(key); return exempt(key) || (t != null && System.currentTimeMillis() - t < KNOWN); }

    public static String text(long until) { return "来源 IP 已被封锁，" + Math.max(1, (until - System.currentTimeMillis() + 59_999) / 60_000) + " 分钟后解除"; }

    /** 给证书持有人的提示：签名已验证，只是没有授权。 */
    public static String hint(Strike s) {
        return s == null ? null : s.until > 0 ? "证书未授权。" + text(s.until) : "证书未授权，再失败 " + s.left + " 次将封锁来源 IP";
    }

    // ═══ 计数 ═════════════════════════════════════════════════════

    /** scope 区分两种身份，互不清零。本机返回 null。 */
    public synchronized Strike strike(String scope, String ip, Kind kind) {
        String key = Link.ipKey(ip);
        if (exempt(key) || own(ip)) return null;
        long now = System.currentTimeMillis(), until = until(key);
        if (until > 0) return new Strike(0, until);
        if (counts.size() > MAX) { counts.values().removeIf(c -> now - c.since > WINDOW); if (counts.size() > MAX) counts.clear(); }
        Count c = counts.merge(scope + kind + key, new Count(1, now), (o, n) -> now - o.since > WINDOW ? n : new Count(o.n + 1, o.since));
        if (c.n < kind.max) return new Strike(kind.max - c.n, 0);
        for (Kind k : Kind.values()) for (String s : List.of("admin", "node")) counts.remove(s + k + key);
        Ban old = bans.get(key);
        int times = old != null && now - old.until < REPEAT ? old.times + 1 : 1;
        Ban b = new Ban(key, ip, now + (times > 1 ? AGAIN : FIRST), times, kind);
        put(b);
        return new Strike(0, b.until);
    }

    /** 登录成功：同一来源之前的失败不再计。 */
    public void clear(String scope, String key, Kind... kinds) { for (Kind k : kinds) counts.remove(scope + k + key); }

    /**
     * 访客登录成功：只抵消一次“握手没有完成”，不清零。谁都能匿名登录，清零就等于随时可以重新计数；
     * 完全不抵消，又会误封很多人共用的来源（手机网络里总有人中途断开）。
     */
    public void forgive(String scope, String key) { counts.computeIfPresent(scope + Kind.PARTIAL + key, (k, c) -> c.n <= 1 ? null : new Count(c.n - 1, c.since)); }

    /** 维护者登录成功过的来源：管理端为它预留名额。 */
    public void good(String key) {
        long now = System.currentTimeMillis();
        Long t = known.put(key, now);
        if (t == null || now - t > 3_600_000) { dirty = true; listener.accept("known", line(key, now)); }
    }

    private void put(Ban b) {
        if (bans.size() >= MAX) {
            long now = System.currentTimeMillis();
            bans.values().removeIf(x -> now - x.until > REPEAT);
            if (bans.size() >= MAX) bans.values().stream().min(java.util.Comparator.comparingLong(Ban::until)).ifPresent(x -> bans.remove(x.key));
        }
        bans.put(b.key, b);
        dirty = true;
        listener.accept("ban", line(b));
    }

    /** 解除。who = IP 或 all；返回解除了几个。 */
    public synchronized int unblock(String who) {
        long now = System.currentTimeMillis();
        List<Ban> l = who.equals("all") ? List.copyOf(bans.values()) : bans.get(Link.ipKey(who)) instanceof Ban b ? List.of(b) : List.of();
        int n = 0;
        for (Ban b : l) { if (b.until > now) n++; bans.remove(b.key); dirty = true; listener.accept("free", "free " + b.key); }
        return n;
    }

    public List<Ban> list() {
        long now = System.currentTimeMillis();
        return bans.values().stream().filter(b -> b.until > now).sorted(java.util.Comparator.comparingLong(Ban::until)).toList();
    }

    // ═══ 保存与同步（每行一条） ═════════════════════════════════════

    /** 名单有变化时回调：类型、可以交给 {@link #apply} 的一行。必须很快返回。 */
    public void onChange(BiConsumer<String, String> l) { listener = l; }

    private static String line(Ban b) { return "ban " + b.key + " " + b.ip + " " + b.until + " " + b.times + " " + b.kind; }
    private static String line(String key, long at) { return "known " + key + " " + at; }

    public List<String> lines() {
        long now = System.currentTimeMillis();
        List<String> l = new ArrayList<>();
        for (Ban b : bans.values()) if (now - b.until < REPEAT) l.add(line(b));
        known.forEach((k, t) -> { if (now - t < KNOWN) l.add(line(k, t)); });
        return l;
    }

    public static Ban parse(String line) { String[] f = line.split(" "); return new Ban(f[1], f[2], Long.parseLong(f[3]), Integer.parseInt(f[4]), Kind.valueOf(f[5])); }

    /** 收到一行。返回新增的封锁（没有新增 = null）。不触发回调。 */
    public synchronized Ban apply(String line, long now) {
        String[] f = line.split(" ");
        switch (f[0]) {
            case "ban" -> {
                Ban b = parse(line), o = bans.get(b.key);
                if (exempt(b.key) || b.until > now + AGAIN + 60_000 || (o != null && o.until >= b.until) || bans.size() >= MAX) return null;
                bans.put(b.key, b);
                dirty = true;
                return b.until > now ? b : null;
            }
            case "known" -> known.merge(f[1], Long.parseLong(f[2]), Math::max);
            case "free" -> bans.remove(f[1]);
            default -> { }
        }
        return null;
    }

    /** 有变化才写。 */
    public void save() {
        if (file == null || !dirty) return;
        dirty = false;
        try { Notifier.write(file, String.join("\n", lines()) + "\n"); } catch (IOException e) { dirty = true; log.warn("保存封锁名单失败：" + e.getMessage()); }
    }
}

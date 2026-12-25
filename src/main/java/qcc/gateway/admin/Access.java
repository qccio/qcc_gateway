package qcc.gateway.admin;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.ssl.QsslCrypto;
import qcc.gateway.Audit;
import qcc.gateway.GatewayConfig;
import qcc.gateway.Log;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 基础鉴权：公钥文件。一个维护者一个文件，放在 authorized 目录（root 所有、别人不能写）：
 *
 *   # wang.dsapublic
 *   name=wang
 *   address=Q…
 *   key=…                 ML-DSA-87 公钥（base64url），地址必须由它推导得出
 *   users=root,ops        可选：可用的 Linux 用户，第一个为默认；不写 = 配置里的 admin.users
 *   expires=2027-01-31    可选：到期日（UTC，当天结束时失效）
 *
 * 放入 / 删除 / 修改文件后自动生效（在线会话按 session.recheckSeconds 复查）。文件无效时只忽略该文件并告警。
 */
public final class Access implements Handshake.Auth {
    private static final Log log = new Log("授权");
    public static final String EXT = ".dsapublic";
    static final long FAIL_WINDOW = 600_000, BLOCK_MS = 1_800_000;
    static final int MAX_FAIL = 5;

    public record Member(String addr, String name, List<String> users, long expiresAt, Path file) {}

    private final Path dir;
    private final GatewayConfig cfg;
    private final Audit audit;
    private volatile Map<String, Member> members = Map.of();
    private String stamp = "";
    private boolean loaded;
    private record Fail(int count, long first, long blockedUntil) {}
    private final Map<String, Fail> fails = new ConcurrentHashMap<>();

    /** audit 可以为 null（命令行查询时）。 */
    public Access(GatewayConfig cfg, Audit audit) throws IOException {
        this.cfg = cfg;
        this.audit = audit;
        this.dir = cfg.path("authorized");
        Files.createDirectories(dir);
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        reload();
    }

    public Collection<Member> list() { return members.values(); }

    /** 该地址现在是否仍可使用这个 Linux 用户（断线保留的终端也按此复查）。 */
    public boolean allowed(String addr, String user) { Member x = valid(addr); return x != null && x.users.contains(user); }

    private List<Path> files() throws IOException {
        if (!cfg.authKeys.isEmpty()) return GatewayConfig.split(cfg.authKeys).stream().map(dir::resolve).toList();      // 只加载指定的文件
        try (var st = Files.list(dir)) { return st.filter(p -> p.getFileName().toString().endsWith(EXT)).sorted().toList(); }
    }

    /** 文件有变化时重新读取。 */
    public synchronized void reload() {
        try {
            List<Path> fs = files();
            StringBuilder st = new StringBuilder();
            for (Path p : fs) st.append(p).append('|').append(Files.exists(p) ? Files.readAttributes(p, "unix:ctime,size,ino").toString() : "-").append('\n');
            if (st.toString().equals(stamp)) return;
            stamp = st.toString();
            Map<String, Member> m = new LinkedHashMap<>();
            for (Path p : fs) try {
                if (!Files.exists(p)) throw new IllegalArgumentException("文件不存在");
                Map<String, Object> a = Files.readAttributes(p, "unix:mode,uid");
                if (!Integer.valueOf(0).equals(a.get("uid")) && !System.getProperty("user.name").equals(Files.getOwner(p).getName()) || ((Integer) a.get("mode") & 022) != 0)
                    throw new IllegalArgumentException("必须属于 root，且其他用户不能写（chown root、chmod 600）");
                Member x = parse(Files.readString(p), p);
                if (m.putIfAbsent(x.addr, x) != null) throw new IllegalArgumentException("与 " + m.get(x.addr).file.getFileName() + " 是同一个公钥");
            } catch (IOException | RuntimeException e) { log.warn("忽略 " + p.getFileName() + "：" + e.getMessage()); }
            Map<String, Member> was = members;
            members = m;
            if (audit != null && loaded) changed(was, m);
            loaded = true;
            if (audit != null) log.info("已加载 " + m.size() + " 个公钥" + (m.isEmpty() ? "" : "：" + String.join("、", m.values().stream().map(x -> x.name + " " + x.addr).toList())));
        } catch (IOException e) { log.warn("读取 " + dir + " 失败，继续使用原来的名单：" + e.getMessage()); }
    }

    /** 名单变化写入审计（并由它触发邮件）。 */
    private void changed(Map<String, Member> was, Map<String, Member> now) {
        List<String> add = now.values().stream().filter(x -> !was.containsKey(x.addr)).map(x -> x.name + " " + x.addr).toList();
        List<String> del = was.values().stream().filter(x -> !now.containsKey(x.addr)).map(x -> x.name + " " + x.addr).toList();
        List<String> mod = now.values().stream().filter(x -> was.get(x.addr) != null && !was.get(x.addr).equals(x)).map(x -> x.name + " " + x.addr + " 用户 " + String.join(",", x.users)).toList();
        if (!add.isEmpty() || !del.isEmpty() || !mod.isEmpty()) audit.write("keys.changed", "added", String.join("；", add), "removed", String.join("；", del), "changed", String.join("；", mod));
    }

    private Member parse(String text, Path file) {
        Map<String, String> k = new LinkedHashMap<>();
        for (String l : text.split("\\R")) {
            l = l.strip();
            if (l.isEmpty() || l.startsWith("#")) continue;
            int i = l.indexOf('=');
            if (i < 1 || k.put(l.substring(0, i).strip(), l.substring(i + 1).strip()) != null) throw new IllegalArgumentException("格式错误：" + (l.length() > 40 ? l.substring(0, 40) + "…" : l));
        }
        for (String n : k.keySet()) if (!Set.of("name", "address", "key", "users", "expires").contains(n)) throw new IllegalArgumentException("不认识的字段 " + n);
        byte[] pk;
        try { pk = QsslCrypto.unb64(k.getOrDefault("key", "")); } catch (RuntimeException e) { throw new IllegalArgumentException("key 不是有效的 base64url"); }
        if (pk.length != MlDsa87.PUBKEY_LEN) throw new IllegalArgumentException("key 不是 ML-DSA-87 公钥");
        String addr = QccAddress.derive(pk);
        if (!addr.equals(k.get("address"))) throw new IllegalArgumentException("address 与 key 不符");
        List<String> users = k.containsKey("users") ? GatewayConfig.split(k.get("users")) : cfg.adminUsers();
        if (users.isEmpty()) throw new IllegalArgumentException("users 不能为空");
        long exp = 0;
        if (!k.getOrDefault("expires", "").isEmpty()) try { exp = LocalDate.parse(k.get("expires")).plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli(); }
            catch (java.time.DateTimeException e) { throw new IllegalArgumentException("expires 格式应为 2027-01-31"); }
        String name = k.getOrDefault("name", "").replaceAll("\\p{Cntrl}", "");
        return new Member(addr, name.isEmpty() ? file.getFileName().toString().replace(EXT, "") : name, users, exp, file);
    }

    /** 校验并放入 authorized 目录。文件名取自来源文件；同一公钥已存在时覆盖它原来的文件。 */
    public synchronized Member add(Path from) throws IOException {
        String text = Files.readString(from);
        Member x = parse(text, from);
        Member old = members.get(x.addr);
        String base = from.getFileName().toString().replaceAll("[^\\p{L}\\p{N}._-]", "_");
        if (!base.endsWith(EXT)) base += EXT;
        Path to = old != null ? old.file : dir.resolve(base);
        if (old == null && Files.exists(to)) throw new IllegalArgumentException(base + " 已存在，且是另一个公钥；请换一个文件名");
        Path t = Files.createTempFile(dir, ".tmp", "", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(t, text);
        Files.move(t, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        reload();
        return x;
    }

    /** 按地址、名称或文件名删除。运行中的网关在下一次复查时断开其连接并结束其终端。 */
    public synchronized Member remove(String who) throws IOException {
        List<Member> l = members.values().stream().filter(x -> x.addr.equals(who) || x.name.equals(who) || x.file.getFileName().toString().equals(who)).toList();
        if (l.size() != 1) return null;
        Files.delete(l.get(0).file);
        reload();
        return l.get(0);
    }

    // ═══ Handshake.Auth ═══════════════════════════════════════════

    @Override public synchronized Handshake.Principal accept(String addr, String device, long ttl, String ip) {
        if (addr == null) return null;
        reload();
        Member x = valid(addr);
        if (x == null) return null;
        fails.remove(Link.ipKey(ip));
        long minutes = Math.min(cfg.sessionMaxMinutes, ttl > 0 ? ttl : cfg.sessionMaxMinutes), until = System.currentTimeMillis() + minutes * 60_000;
        return new Handshake.Principal(addr, x.name, x.users, device, ip, x.expiresAt > 0 ? Math.min(until, x.expiresAt) : until);
    }

    private Member valid(String addr) {
        Member x = members.get(addr);
        return x == null || (x.expiresAt > 0 && System.currentTimeMillis() > x.expiresAt) ? null : x;
    }

    /** 公钥仍在，且可用的 Linux 用户没有被收窄。 */
    @Override public boolean still(Handshake.Principal p) {
        reload();
        Member x = valid(p.addr());
        return x != null && x.users.containsAll(p.users()) && System.currentTimeMillis() < p.expiresAt();
    }

    @Override public boolean blocked(String ip) { Fail f = fails.get(Link.ipKey(ip)); return f != null && System.currentTimeMillis() < f.blockedUntil; }

    @Override public void failed(String ip, String addr, String why) {
        if (addr == null && (ip.startsWith("127.") || ip.equals("::1") || ip.equals("0:0:0:0:0:0:0:1"))) return;      // 本机自检（check / status）是匿名探测，不算登录失败
        long now = System.currentTimeMillis();
        if (fails.size() > 50_000) fails.values().removeIf(f -> now - f.first > FAIL_WINDOW && now > f.blockedUntil);
        Fail f = fails.compute(Link.ipKey(ip), (k, o) -> {
            Fail b = o == null || (now - o.first > FAIL_WINDOW && now > o.blockedUntil) ? new Fail(0, now, 0) : o;
            int c = b.count + 1;
            return new Fail(c, b.first, c >= MAX_FAIL ? now + BLOCK_MS : 0);
        });
        audit.write("login.fail", "addr", addr, "ip", ip, "reason", why, "count", (long) f.count);
        if (f.count == MAX_FAIL) audit.write("login.blocked", "ip", ip, "minutes", BLOCK_MS / 60_000);
    }

    @Override public Map<String, Object> info(Handshake.Principal p) {
        return Stream.map("users", p.users(), "name", p.name(), "maxMinutes", (long) cfg.sessionMaxMinutes);
    }
}

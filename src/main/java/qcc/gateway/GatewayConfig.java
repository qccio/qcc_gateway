package qcc.gateway;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/** 配置：代码默认值即可运行；gateway.properties 存在时覆盖。未知键 = 启动失败（防止写错键名却悄悄用了默认值）。 */
public final class GatewayConfig {
    /** 数据目录：密钥封存、授权名单、日志。相对路径以它为准。 */
    public String home = "";
    String text = "";
    /** QCC-SSL 端口（不占用 443，原有网站端口不动）。 */
    public int port = 9443;
    public String bind = "0.0.0.0";
    /** 连接串里写给客户端的地址；空 = 自动取本机出口 IP。 */
    public String publicHost = "";
    /** 网络进程使用的低权限 Linux 用户；不存在时自动创建。 */
    public String netUser = "qccgw";
    /** 公钥文件没有写 users 时可用的 Linux 用户，第一个为默认。 */
    public String adminUsers = "root";
    /** 只加载 authorized 目录里的这些公钥文件，逗号分隔；空 = 加载全部 *.dsapublic。start 后面带文件名时以命令行为准。 */
    public String authKeys = "";
    /** 会话最长分钟数（上限 360）；客户端可以要求更短。 */
    public int sessionMaxMinutes = 360;
    /** 断线 10 分钟内免密码恢复。 */
    public boolean sessionResume = true;
    /** 多少秒复查一次授权。 */
    public int recheckSeconds = 60;
    /** 转发目标：名称 → 目标。 */
    public final Map<String, Target> targets = new LinkedHashMap<>();
    /** 转发允许的内网目标（本机总是允许）：ip:port，逗号分隔。 */
    public String allowTargets = "";
    public int maxConnections = 2000;
    /** 中转（替别人连接另一台服务器）：off 关闭；list 只允许 relay.access 里的证书；open 任何证书都可以。 */
    public String relayMode = "off";
    public List<String> relayAccess = List.of();
    /** 每个证书的中转带宽上限（Mbps），0 = 不限。 */
    public int relayMbps = 20;
    /** 写给应用的 X-Forwarded-Proto。应用靠它判断“是否安全连接”（安全 Cookie、跳转地址）时改为 https。 */
    public String forwardedProto = "qssl";

    /**
     * http = 改写来源 IP 头；access 空 = 公开，否则为允许的地址。
     * listen = 另外单独对外开放的 QCC-SSL 端口（0 = 只能经主端口按名称访问）；site = 传给应用的 Host（空 = 不改）。
     */
    public record Target(String name, boolean http, String host, int port, List<String> access, int listen, String site) {}

    public List<String> adminUsers() { return split(adminUsers); }
    public Path path(String p) { return Path.of(home).toAbsolutePath().normalize().resolve(p); }

    public static GatewayConfig load(Path file) throws IOException {
        return parse(Files.exists(file) ? Files.readString(file, StandardCharsets.UTF_8) : "", file.toAbsolutePath().getParent().toString());
    }

    /** text = 配置文件内容（网络进程没有权限读文件，由管理进程经管道传入）。 */
    public static GatewayConfig parse(String text, String home) throws IOException {
        GatewayConfig c = new GatewayConfig();
        c.text = text;
        c.home = home;
        {
            Properties p = new Properties();
            p.load(new StringReader(text));
            Map<String, String> url = new java.util.TreeMap<>(), acc = new LinkedHashMap<>(), lis = new LinkedHashMap<>(), site = new LinkedHashMap<>();
            for (String k : p.stringPropertyNames()) {
                String v = p.getProperty(k).strip();
                switch (k) {
                    case "home" -> { if (!v.isEmpty()) c.home = v; }
                    case "port" -> c.port = num(k, v, 1, 65535);
                    case "bind" -> c.bind = v;
                    case "publicHost" -> c.publicHost = v;
                    case "netUser" -> c.netUser = v;
                    case "admin.users" -> c.adminUsers = v;
                    case "auth.keys" -> c.authKeys = v;
                    case "session.maxMinutes" -> c.sessionMaxMinutes = num(k, v, 1, 360);
                    case "session.resume" -> c.sessionResume = bool(k, v);
                    case "session.recheckSeconds" -> c.recheckSeconds = num(k, v, 5, 3600);
                    case "allowTargets" -> c.allowTargets = v;
                    case "http.forwardedProto" -> { if (!v.equals("qssl") && !v.equals("https")) throw new IllegalArgumentException(k + " 只能是 qssl 或 https"); c.forwardedProto = v; }
                    case "relay.mode" -> { if (!List.of("off", "list", "open").contains(v)) throw new IllegalArgumentException(k + " 只能是 off、list 或 open"); c.relayMode = v; }
                    case "relay.access" -> { c.relayAccess = split(v); for (String x : c.relayAccess) if (!qcc.auth.crypto.QccAddress.isValid(x)) throw new IllegalArgumentException(k + " 地址无效：" + x); }
                    case "relay.mbps" -> c.relayMbps = num(k, v, 0, 10_000);
                    case "maxConnections" -> c.maxConnections = num(k, v, 10, 100_000);
                    default -> {
                        if (k.matches("target\\.[a-z0-9-]{1,32}")) url.put(k.substring(7), v);
                        else if (k.matches("target\\.[a-z0-9-]{1,32}\\.access")) acc.put(k.substring(7, k.length() - 7), v);
                        else if (k.matches("target\\.[a-z0-9-]{1,32}\\.port")) lis.put(k.substring(7, k.length() - 5), v);
                        else if (k.matches("target\\.[a-z0-9-]{1,32}\\.host")) site.put(k.substring(7, k.length() - 5), v);
                        else throw new IllegalArgumentException("gateway.properties 里有不认识的配置项：" + k);
                    }
                }
            }
            for (String n : acc.keySet()) if (!url.containsKey(n)) throw new IllegalArgumentException("target." + n + ".access 没有对应的 target." + n);
            for (Map<String, String> m : List.of(lis, site)) for (String n : m.keySet()) if (!url.containsKey(n)) throw new IllegalArgumentException("target." + n + " 没有写目标地址");
            url.forEach((n, v) -> c.targets.put(n, target(c, n, v, acc.get(n), lis.getOrDefault(n, ""), site.getOrDefault(n, ""))));
            if (c.relayMode.equals("list") && c.relayAccess.isEmpty()) throw new IllegalArgumentException("按名单中转时，至少要有一个证书地址");
            java.util.Set<Integer> used = new java.util.HashSet<>(List.of(c.port));
            for (Target t : c.targets.values()) if (t.listen != 0 && !used.add(t.listen)) throw new IllegalArgumentException("对外端口 " + t.listen + " 重复，或与网关端口相同");
        }
        if (!c.netUser.matches("[a-z_][a-z0-9_-]{0,31}") || c.netUser.equals("root")) throw new IllegalArgumentException("netUser 无效（不能是 root）");
        if (c.adminUsers().isEmpty()) throw new IllegalArgumentException("admin.users 不能为空");
        return c;
    }

    /** target.web=http://127.0.0.1:8080   target.db=tcp://127.0.0.1:3306 */
    private static Target target(GatewayConfig c, String n, String v, String access, String listen, String site) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(http|tcp)://(\\d{1,3}(?:\\.\\d{1,3}){3}|\\[[0-9a-fA-F:]+]):(\\d{1,5})").matcher(v);
        if (!m.matches()) throw new IllegalArgumentException("target." + n + " 格式应为 http://127.0.0.1:8080 或 tcp://127.0.0.1:3306（必须写 IP）");
        String host = m.group(2);
        int port = num("target." + n, m.group(3), 1, 65535);
        boolean local = host.startsWith("127.") || host.equals("[::1]");
        if (!local && !split(c.allowTargets).contains(host + ":" + port)) throw new IllegalArgumentException("target." + n + " 不是本机地址，需要先加入 allowTargets=" + host + ":" + port);
        if (access == null) throw new IllegalArgumentException("缺少 target." + n + ".access：public = 任何人可访问，或填写允许的 QCC 地址");
        List<String> a = access.equals("public") ? List.of() : split(access);
        for (String x : a) if (!qcc.auth.crypto.QccAddress.isValid(x)) throw new IllegalArgumentException("target." + n + ".access 地址无效：" + x);
        if (!access.equals("public") && a.isEmpty()) throw new IllegalArgumentException("target." + n + ".access 不能为空");
        if (!site.isEmpty() && (!m.group(1).equals("http") || !site.matches("[0-9A-Za-z](?:[0-9A-Za-z.-]{0,251}[0-9A-Za-z])?"))) throw new IllegalArgumentException("target." + n + ".host 只能是域名，并且只用于网站");
        // 网络进程没有特权，不能监听 1024 以下的端口
        return new Target(n, m.group(1).equals("http"), host.replaceAll("[\\[\\]]", ""), port, a, listen.isEmpty() ? 0 : num("target." + n + ".port", listen, 1024, 65535), site);
    }

    /** 在配置文本里替换（lines 非空）或删除一个转发目标，其余内容与注释不动。 */
    public static String edit(String text, String name, List<String> lines) { return replace(text, "target\\." + java.util.regex.Pattern.quote(name) + "(\\.(access|port|host))?", lines); }

    /** 替换名称匹配 keys 的配置行。 */
    public static String replace(String text, String keys, List<String> lines) {
        StringBuilder b = new StringBuilder();
        for (String l : text.split("\\R", -1)) if (!l.matches("\\s*(?:" + keys + ")\\s*[=:].*")) b.append(l).append('\n');
        String r = b.toString().stripTrailing() + "\n";
        return lines.isEmpty() ? r : r + String.join("\n", lines) + "\n";
    }

    private static int num(String k, String v, int lo, int hi) {
        try { int n = Integer.parseInt(v); if (n >= lo && n <= hi) return n; } catch (NumberFormatException ignored) { }
        throw new IllegalArgumentException(k + " 必须是 " + lo + "–" + hi + " 的整数：" + v);
    }
    private static boolean bool(String k, String v) { if (v.equals("true") || v.equals("false")) return v.equals("true"); throw new IllegalArgumentException(k + " 必须是 true / false"); }
    public static List<String> split(String s) { List<String> o = new ArrayList<>(); for (String x : s.split(",")) if (!x.isBlank()) o.add(x.strip()); return o; }
}

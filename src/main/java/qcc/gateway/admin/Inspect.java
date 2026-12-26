package qcc.gateway.admin;

import qcc.gateway.link.Stream;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 读取这台 Linux 的状态（/proc 与 systemctl）。只读，不修改。 */
public final class Inspect {
    private Inspect() {}

    /** scope：public = 可能从外网访问，lan = 只在内网，local = 只在本机。pid = 0 表示查不到（例如内核或容器占用）。 */
    public record Port(String proto, int port, String scope, long pid, String program, String unit) {}

    static Map<String, Object> system(Path data) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("host", read("/etc/hostname").strip());
        Matcher os = Pattern.compile("(?m)^PRETTY_NAME=\"?([^\"\n]*)").matcher(read("/etc/os-release"));
        m.put("os", os.find() ? os.group(1) : "Linux");
        m.put("cores", (long) Runtime.getRuntime().availableProcessors());
        m.put("upSeconds", (long) num(read("/proc/uptime").split(" ")[0]));
        m.put("cpu", cpu());
        Map<String, Long> mem = new HashMap<>();
        for (String l : read("/proc/meminfo").split("\n")) { String[] p = l.split("[:\\s]+"); if (p.length > 1) mem.put(p[0], (long) num(p[1]) / 1024); }
        m.put("memTotalMb", mem.getOrDefault("MemTotal", 0L));
        m.put("memFreeMb", mem.getOrDefault("MemAvailable", 0L));
        try { var fs = Files.getFileStore(data); m.put("diskTotalMb", fs.getTotalSpace() >> 20); m.put("diskFreeMb", fs.getUsableSpace() >> 20); } catch (IOException ignored) { }
        return m;
    }

    /** 整机 CPU 使用率（%），取 0.5 秒平均。 */
    static long cpu() {
        long[] a = stat();
        try { Thread.sleep(500); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        long[] b = stat();
        long all = b[0] - a[0];
        return all <= 0 ? 0 : Math.clamp(100 - Math.round(100.0 * (b[1] - a[1]) / all), 0, 100);
    }

    /** {总时间, 空闲时间}。user 已包含 guest，所以只加前 8 项。 */
    private static long[] stat() {
        String[] p = read("/proc/stat").split("\n")[0].trim().split("\\s+");
        long all = 0;
        for (int i = 1; i < Math.min(p.length, 9); i++) all += (long) num(p[i]);
        return new long[]{all, p.length > 5 ? (long) (num(p[4]) + num(p[5])) : 0};
    }

    // ═══ 端口 ═════════════════════════════════════════════════════

    public static List<Port> ports() {
        record Raw(String proto, int port, String scope, long inode) {}
        Set<Raw> raw = new HashSet<>();
        for (String f : List.of("tcp", "tcp6", "udp", "udp6")) for (String l : read("/proc/net/" + f).split("\n")) {
            String[] p = l.trim().split("\\s+");
            if (p.length < 10 || !p[1].contains(":")) continue;
            boolean tcp = f.startsWith("tcp");
            if (!(tcp ? p[3].equals("0A") : p[2].endsWith(":0000"))) continue;       // tcp：监听；udp：没有固定对端
            int i = p[1].indexOf(':');
            raw.add(new Raw(tcp ? "tcp" : "udp", Integer.parseInt(p[1].substring(i + 1), 16), scope(address(p[1].substring(0, i))), (long) num(p[9])));
        }
        Map<Long, Long> owner = new HashMap<>();
        try (DirectoryStream<Path> d = Files.newDirectoryStream(Path.of("/proc"), "[0-9]*")) {
            for (Path p : d) try (DirectoryStream<Path> fds = Files.newDirectoryStream(p.resolve("fd"))) {
                for (Path fd : fds) try {
                    String t = Files.readSymbolicLink(fd).toString();
                    if (t.startsWith("socket:[")) owner.putIfAbsent(Long.parseLong(t.substring(8, t.length() - 1)), Long.parseLong(p.getFileName().toString()));
                } catch (IOException | NumberFormatException ignored) { }
            } catch (IOException ignored) { }                       // 进程刚好退出
        } catch (IOException ignored) { }
        Map<String, Port> out = new TreeMap<>();                     // IPv4 与 IPv6 各一条的合并
        for (Raw r : raw) {
            long pid = owner.getOrDefault(r.inode, 0L);
            out.put(String.format("%s %05d %s %d", r.proto, r.port, r.scope, pid), new Port(r.proto, r.port, r.scope, pid, pid == 0 ? "" : program(pid), pid == 0 ? "" : unit(pid)));
        }
        return List.copyOf(out.values());
    }

    /** /proc/net 里的地址：每 4 字节按小端书写。 */
    static byte[] address(String hex) {
        byte[] b = HexFormat.of().parseHex(hex);
        for (int i = 0; i + 3 < b.length; i += 4) { byte t = b[i]; b[i] = b[i + 3]; b[i + 3] = t; t = b[i + 1]; b[i + 1] = b[i + 2]; b[i + 2] = t; }
        return b;
    }

    static String scope(byte[] b) {
        if (b.length == 16) {
            boolean mapped = true, zero = true;
            for (int i = 0; i < 12; i++) { mapped &= b[i] == (i < 10 ? 0 : (byte) 0xff); }
            for (int i = 0; i < 15; i++) zero &= b[i] == 0;
            if (mapped) b = java.util.Arrays.copyOfRange(b, 12, 16);
            else if (zero) return b[15] == 1 ? "local" : "public";
            else return (b[0] & 0xfe) == 0xfc || ((b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0x80) ? "lan" : "public";
        }
        int x = b[0] & 0xff, y = b[1] & 0xff;
        if (x == 127) return "local";
        return x == 10 || (x == 192 && y == 168) || (x == 172 && y >= 16 && y < 32) || (x == 169 && y == 254) || (x == 100 && y >= 64 && y < 128) ? "lan" : "public";
    }

    /** 程序路径；解释器（java、python、sh…）显示它运行的 jar / 主类 / 脚本。 */
    static String program(long pid) {
        String[] a = read("/proc/" + pid + "/cmdline").split("\0");
        String exe = a[0], base = exe.substring(exe.lastIndexOf('/') + 1), r = exe;
        if (base.matches("java|python[0-9.]*|perl|node|bash|dash|sh")) for (int i = 1; i < a.length; i++) {
            if (a[i].equals("-jar") && i + 1 < a.length) { r = a[i + 1]; break; }
            if (Set.of("-cp", "-classpath", "--class-path", "-p").contains(a[i])) { i++; continue; }
            if (!a[i].startsWith("-")) { r = a[i]; break; }
        }
        r = r.replaceAll("\\p{Cntrl}", " ").strip();
        return r.length() > 80 ? r.substring(0, 80) + "…" : r;
    }

    static String unit(long pid) {
        Matcher m = Pattern.compile("/([^/\n]+\\.service)").matcher(read("/proc/" + pid + "/cgroup"));
        String u = "";
        while (m.find()) if (!m.group(1).startsWith("user@")) u = m.group(1);
        return u;
    }

    // ═══ 服务 ═════════════════════════════════════════════════════

    /** open = 正在运行；boot = 开机启动；restoring = 已停止，等待确认（到时间自动恢复）。 */
    static Map<String, Object> ssh() {
        boolean open = false, boot = false;
        for (String u : List.of("ssh.socket", "sshd.socket", "ssh.service", "sshd.service")) {
            String s = run("systemctl", "show", "-p", "LoadState,ActiveState,UnitFileState", u);
            if (!s.contains("LoadState=loaded")) continue;
            open |= s.contains("ActiveState=active");
            boot |= s.contains("UnitFileState=enabled");
        }
        return Stream.map("open", open, "boot", boot, "restoring", run("systemctl", "is-active", "qcc-ssh-restore.timer").strip().equals("active"));
    }

    static boolean bootEnabled() { return run("systemctl", "is-enabled", "qcc-gateway").strip().equals("enabled"); }

    static String run(String... cmd) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null"))).start();
            Thread.ofVirtual().start(() -> { try { if (!p.waitFor(8, TimeUnit.SECONDS)) p.destroyForcibly(); } catch (InterruptedException ignored) { } });
            return new String(p.getInputStream().readNBytes(65536), StandardCharsets.UTF_8);
        } catch (IOException e) { return ""; }
    }

    static String read(String f) { try { return new String(Files.readAllBytes(Path.of(f)), StandardCharsets.UTF_8); } catch (IOException e) { return ""; } }
    private static double num(String s) { try { return Double.parseDouble(s); } catch (NumberFormatException e) { return 0; } }

    /** 传给客户端的端口列表。 */
    static List<Object> portMaps(int gateway) {
        List<Object> l = new ArrayList<>();
        for (Port p : ports()) l.add(Stream.map("proto", p.proto, "port", (long) p.port, "scope", p.scope, "program", p.program, "unit", p.unit,
                "gateway", p.proto.equals("tcp") && p.port == gateway && p.program.startsWith("qcc.gateway.")));
        return l;
    }
}

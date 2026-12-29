package qcc.gateway.admin;

import qcc.gateway.Audit;
import qcc.gateway.Log;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/** 终端：伪终端 + 登录 shell。连接断开后保留进程与最近 256 KiB 输出，可在期限内接回。 */
final class Shells {
    private static final Log log = new Log("终端");
    private static final int RING = 256 * 1024;
    private final long keepMs;
    private final Audit audit;
    private final Map<String, Shell> shells = new ConcurrentHashMap<>();

    Shells(long keepMs, Audit audit) { this.keepMs = keepMs; this.audit = audit; }

    void open(Stream s, Map<String, Object> req, Handshake.Principal who, LinuxUser u) throws Exception {
        s.interactive();
        if (req.get("attach") instanceof String id) {
            Shell sh = shells.get(id);
            if (sh == null || !sh.who.addr().equals(who.addr())) throw new Err(Err.TARGET_UNAVAILABLE, "终端已结束");
            sh.attach(s, req.get("have") instanceof Long n ? n : -1);
            return;
        }
        if (shells.size() >= 64) throw new Err(Err.LIMIT, "终端数量已达上限");
        int cols = dim(req, "cols", 80), rows = dim(req, "rows", 24);
        String term = req.get("term") instanceof String t && t.matches("[A-Za-z0-9._+-]{1,32}") ? t : "xterm-256color";
        Shell sh = new Shell(who, u.name(), cols, rows, term);
        shells.put(sh.id, sh);
        audit.write("shell.open", "addr", who.addr(), "ip", who.ip(), "user", u.name(), "shell", sh.id);
        sh.attach(s, 0);
        Thread.ofPlatform().daemon(true).name("pty-" + sh.id).start(sh::pump);
    }

    /** 授权失效：结束该地址的全部终端。 */
    void kill(String addr) { for (Shell s : shells.values()) if (s.who.addr().equals(addr)) s.kill(); }
    /** 网关停止：挂断全部终端，并等它们收到挂断信号（最多 2 秒）。 */
    void hangupAll() {
        shells.values().forEach(Shell::hangup);
        for (int i = 0; i < 20 && !shells.isEmpty(); i++) try { Thread.sleep(100); } catch (InterruptedException e) { return; }
    }
    int size() { return shells.size(); }

    /** 定期：结束断开过久、或授权已失效的终端。 */
    void sweep(Access access) {
        long now = System.currentTimeMillis();
        for (Shell s : shells.values()) if (!access.allowed(s.who.addr(), s.user)) { log.info("终端 " + s.id + " 授权失效，结束"); s.kill(); }
            else if (s.detachedAt > 0 && now - s.detachedAt > keepMs) { log.info("终端 " + s.id + " 断开超过期限，结束"); s.hangup(); }
    }

    private static int dim(Map<String, Object> m, String k, int def) { return m.get(k) instanceof Long l && l >= 1 && l <= 1000 ? (int) (long) l : def; }

    /**
     * 打开从端并登录。语言与 SSH 登录一致：用系统设置的 LANG；没有设置、没有安装或不是 UTF-8 时用 C.UTF-8。
     * 没有它，从终端启动的 Java 程序会按 ASCII 运行：日志里的中文变成问号，中文文件名打不开。
     */
    static final String LOGIN = """
            umask 022; echo 0 >/proc/self/oom_score_adj; exec <"$0" >"$0" 2>&1
            LANG=
            for f in /etc/default/locale /etc/locale.conf; do
              [ -n "$LANG" ] || LANG=$(sed -n 's/^ *LANG=//p' "$f" 2>/dev/null | tail -n 1 | tr -d "\\"' \\t\\r")
            done
            [ -n "$LANG" ] && [ "$(LC_ALL=$LANG locale charmap 2>/dev/null)" = UTF-8 ] || LANG=C.UTF-8
            export LANG
            if runuser --help 2>/dev/null | grep -q whitelist-environment; then exec runuser -w LANG -l "$1"; fi
            exec runuser -l "$1"
            """;

    private final class Shell {
        final String id = HexFormat.of().formatHex(java.security.SecureRandom.getSeed(8));
        final Handshake.Principal who;
        final String user;
        final int fd;
        final Process proc;
        private final byte[] ring = new byte[RING];
        private long total;                              // 累计输出字节
        private Stream cur;
        private boolean ended;
        private volatile boolean hangup;
        volatile long detachedAt;

        Shell(Handshake.Principal who, String user, int cols, int rows, String term) throws IOException {
            this.who = who; this.user = user;
            fd = Libc.openMaster();
            try {
                Libc.winsize(fd, cols, rows);
                // 由 setsid 后的新会话首进程打开从端：它成为该会话的控制终端。绝不能由本 Java 进程打开（会变成网关自己的控制终端）
                ProcessBuilder pb = new ProcessBuilder("setsid", "sh", "-c", LOGIN, Libc.slaveName(fd), user);
                pb.environment().clear();
                pb.environment().put("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
                pb.environment().put("TERM", term);
                pb.redirectInput(new java.io.File("/dev/null")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
                pb.directory(new java.io.File("/"));
                proc = pb.start();
            } catch (IOException | RuntimeException e) { Libc.close(fd); throw e; }
        }

        /** have = 客户端已收到的输出字节数（-1 = 不知道）：只补发之后的部分；补不齐时从最早保留处重放，由 OPENED.from 告诉客户端。 */
        void attach(Stream s, long have) throws IOException {
            Stream old;
            byte[] replay;
            synchronized (this) {
                if (ended) throw new IOException("终端已结束");
                old = cur;
                long from = Math.max(0, total - RING);
                if (have >= from && have <= total) from = have;
                replay = new byte[(int) (total - from)];
                for (int i = 0; i < replay.length; ) {
                    int at = (int) ((from + i) % RING), k = Math.min(replay.length - i, RING - at);
                    System.arraycopy(ring, at, replay, i, k);
                    i += k;
                }
                s.opened("shellId", id, "user", user, "from", from);
                if (replay.length > 0) s.write(replay);              // 持锁写入：保证重放在新输出之前（不超过一个窗口，不会阻塞）
                cur = s;
                detachedAt = 0;
            }
            if (old != null) old.reset(Err.LIMIT, "终端已在其他连接接回");
            s.onCtrl(m -> { if (m.get("cols") instanceof Long && m.get("rows") instanceof Long) synchronized (proc) { if (!dead()) Libc.winsize(fd, dim(m, "cols", 80), dim(m, "rows", 24)); } });
            s.onReset(() -> detach(s));
            Thread.ofPlatform().daemon(true).name("pty-in-" + id).start(() -> {
                try {
                    byte[] b;
                    while ((b = s.read()) != null) synchronized (proc) { if (dead()) return; Libc.write(fd, b); }
                    hangup();                             // 客户端主动关闭终端窗口
                } catch (IOException e) { detach(s); }
            });
        }

        private synchronized boolean dead() { return ended; }

        private synchronized void detach(Stream s) { if (cur == s) { cur = null; detachedAt = System.currentTimeMillis(); } }

        /** 伪终端 → 客户端。客户端慢时自然阻塞，shell 随之变慢。 */
        void pump() {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate(16 * 1024);
                int n;
                while (!hangup) {
                    // shell 已退出但后台任务仍占着终端：不再等它
                    if (!Libc.readable(fd, 200)) { if (proc.isAlive()) continue; else break; }
                    if ((n = Libc.read(fd, buf)) <= 0) break;
                    byte[] b = buf.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
                    Stream s;
                    synchronized (this) {
                        for (int off = 0; off < n; ) {
                            int at = (int) (total % RING), k = Math.min(n - off, RING - at);
                            System.arraycopy(b, off, ring, at, k);
                            off += k; total += k;
                        }
                        s = cur;
                    }
                    if (s != null) try { s.write(b); } catch (IOException e) { detach(s); }
                }
            }
            // 挂断：关闭伪终端，并通知前台程序和登录 shell（SIGHUP），与 SSH 断开时相同 —— nohup / 后台服务不受影响
            Stream s;
            synchronized (this) { ended = true; s = cur; cur = null; }
            int front = Libc.foreground(fd);
            synchronized (proc) { Libc.close(fd); }
            if (front > 1) Libc.hangup(-front);
            // runuser 屏蔽了 SIGHUP，不会转给登录 shell：直接发给它（shell 会再通知自己的后台任务）
            proc.children().forEach(c -> Libc.hangup((int) c.pid()));
            int code = -1;
            try { if (proc.waitFor(5, TimeUnit.SECONDS)) code = proc.exitValue(); else proc.destroyForcibly(); } catch (InterruptedException ignored) { }
            shells.remove(id);
            audit.write("shell.close", "addr", who.addr(), "user", user, "shell", id, "exit", (long) code);
            if (s != null) try { s.sendCtrl("exit", (long) code); s.eof(); } catch (IOException ignored) { }
        }

        /** 正常结束：挂断。 */
        void hangup() { hangup = true; }

        /** 授权被撤销：结束终端里的全部程序（包括从这个终端启动、仍属于它的后台任务）。 */
        void kill() {
            proc.descendants().forEach(ProcessHandle::destroy);
            proc.destroy();
            Thread.ofVirtual().start(() -> {
                try { if (!proc.waitFor(3, TimeUnit.SECONDS)) { proc.descendants().forEach(ProcessHandle::destroyForcibly); proc.destroyForcibly(); } } catch (InterruptedException ignored) { }
            });
        }
    }
}

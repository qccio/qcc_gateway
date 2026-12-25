package qcc.gateway.admin;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/** 直接调用 Linux libc（JDK 自带的外部函数接口，不依赖第三方库）。只支持 64 位 Linux（x86_64 / aarch64）。 */
final class Libc {
    private Libc() {}

    private static final Linker L = Linker.nativeLinker();

    private static MethodHandle h(String n, FunctionDescriptor d, Linker.Option... o) { return L.downcallHandle(L.defaultLookup().find(n).orElseThrow(() -> new IllegalStateException("libc 缺少 " + n)), d, o); }

    private static final MethodHandle OPENPT = h("posix_openpt", FunctionDescriptor.of(JAVA_INT, JAVA_INT)),
            GRANT = h("grantpt", FunctionDescriptor.of(JAVA_INT, JAVA_INT)), UNLOCK = h("unlockpt", FunctionDescriptor.of(JAVA_INT, JAVA_INT)),
            PTSNAME = h("ptsname_r", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_LONG)),
            IOCTL = h("ioctl", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_LONG, ADDRESS), Linker.Option.firstVariadicArg(2)),
            READ = h("read", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG)),
            WRITE = h("write", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG)),
            POLL = h("poll", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT)),
            CLOSE = h("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT)),
            SETFSUID = h("setfsuid", FunctionDescriptor.of(JAVA_INT, JAVA_INT)), SETFSGID = h("setfsgid", FunctionDescriptor.of(JAVA_INT, JAVA_INT)),
            SYSCALL = h("syscall", FunctionDescriptor.of(JAVA_LONG, JAVA_LONG, JAVA_LONG, ADDRESS), Linker.Option.firstVariadicArg(1));

    private static final int O_RDWR = 2, O_NOCTTY = 0400, O_CLOEXEC = 02000000;
    private static final long TIOCSWINSZ = 0x5414;
    private static final long SYS_SETGROUPS = switch (System.getProperty("os.arch")) { case "amd64", "x86_64" -> 116; case "aarch64" -> 159; default -> -1; };

    private static RuntimeException bad(Throwable t) { return t instanceof RuntimeException r ? r : new IllegalStateException(t); }

    static int openMaster() throws IOException {
        try {
            int fd = (int) OPENPT.invokeExact(O_RDWR | O_NOCTTY | O_CLOEXEC);
            if (fd < 0) throw new IOException("打不开伪终端");
            if ((int) GRANT.invokeExact(fd) != 0 || (int) UNLOCK.invokeExact(fd) != 0) { close(fd); throw new IOException("伪终端授权失败"); }
            return fd;
        } catch (IOException e) { throw e; } catch (Throwable t) { throw bad(t); }
    }

    static String slaveName(int fd) throws IOException {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment b = a.allocate(64);
            if ((int) PTSNAME.invokeExact(fd, b, 64L) != 0) throw new IOException("取不到伪终端名");
            return b.getString(0);
        } catch (IOException e) { throw e; } catch (Throwable t) { throw bad(t); }
    }

    static void winsize(int fd, int cols, int rows) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment b = a.allocate(8, 2);
            b.set(ValueLayout.JAVA_SHORT, 0, (short) rows);
            b.set(ValueLayout.JAVA_SHORT, 2, (short) cols);
            int ignored = (int) IOCTL.invokeExact(fd, TIOCSWINSZ, b);
        } catch (Throwable t) { throw bad(t); }
    }

    /** 阻塞读；-1 = 对端全部关闭。buf 由调用方长期持有，避免每次分配。 */
    static int read(int fd, MemorySegment buf) {
        try { long n = (long) READ.invokeExact(fd, buf, buf.byteSize()); return n <= 0 ? -1 : (int) n; } catch (Throwable t) { throw bad(t); }
    }

    /** ms 内是否可读（或已挂断）。 */
    static boolean readable(int fd, int ms) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocate(8, 4);
            p.set(JAVA_INT, 0, fd);
            p.set(ValueLayout.JAVA_SHORT, 4, (short) 1);      // POLLIN
            return (int) POLL.invokeExact(p, 1L, ms) != 0;
        } catch (Throwable t) { throw bad(t); }
    }

    static void write(int fd, byte[] p) throws IOException {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment b = a.allocateFrom(ValueLayout.JAVA_BYTE, p);
            long off = 0;
            while (off < p.length) {
                long n = (long) WRITE.invokeExact(fd, b.asSlice(off), p.length - off);
                if (n <= 0) throw new IOException("终端已结束");
                off += n;
            }
        } catch (IOException e) { throw e; } catch (Throwable t) { throw bad(t); }
    }

    private static final MethodHandle KILL = h("kill", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT));

    private static final MethodHandle TCGETPGRP = h("tcgetpgrp", FunctionDescriptor.of(JAVA_INT, JAVA_INT));

    /** 伪终端当前的前台进程组；没有 = -1。 */
    static int foreground(int fd) { try { return (int) TCGETPGRP.invokeExact(fd); } catch (Throwable t) { throw bad(t); } }

    /** 发送 SIGHUP。正数 = 进程，负数 = 进程组。 */
    static void hangup(int pid) { try { if (pid > 1 || pid < -1) { int ignored = (int) KILL.invokeExact(pid, 1); } } catch (Throwable t) { throw bad(t); } }

    private static final MethodHandle SIGNAL = h("signal", FunctionDescriptor.of(ADDRESS, JAVA_INT, ADDRESS));

    /**
     * 用 nohup / & 在后台启动时，本进程的 SIGHUP、SIGINT 是“忽略”，而“忽略”会被子进程继承：终端里 Ctrl+C 失效，断开也不结束程序。
     * 把它们改为一个什么都不做的处理函数（借用 libc 的 abs）：本进程仍不受影响，子进程 exec 后恢复为系统默认。
     * 没有被忽略的信号不动（前台运行时 Ctrl+C 照常停止网关）。
     */
    static void unignoreForChildren() throws IOException {
        long ign = 0;
        for (String l : java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/status"))) if (l.startsWith("SigIgn:")) ign = Long.parseUnsignedLong(l.substring(7).strip(), 16);
        MemorySegment noop = L.defaultLookup().find("abs").orElseThrow();
        try {
            for (int sig : new int[]{1, 2, 3}) if ((ign >>> (sig - 1) & 1) != 0) { MemorySegment old = (MemorySegment) SIGNAL.invokeExact(sig, noop); }
        } catch (Throwable t) { throw bad(t); }
    }

    static void close(int fd) { try { int ignored = (int) CLOSE.invokeExact(fd); } catch (Throwable t) { throw bad(t); } }

    /**
     * 把【当前线程】的文件系统身份换成指定用户：之后本线程的文件操作由内核按该用户判断权限（同时失去绕过权限检查的能力）。
     * 只能在专用的平台线程里调用，线程用完即结束，不换回来。其他线程不受影响：setgroups 必须走原始系统调用
     * （glibc 的包装会改整个进程）。
     */
    static void becomeForFiles(int uid, int gid, int[] groups) {
        if (Thread.currentThread().isVirtual()) throw new IllegalStateException("必须在平台线程里");
        if (SYS_SETGROUPS < 0) throw new IllegalStateException("不支持的 CPU 架构 " + System.getProperty("os.arch"));
        try (Arena a = Arena.ofConfined()) {
            MemorySegment g = a.allocateFrom(JAVA_INT, groups);
            if ((long) SYSCALL.invokeExact(SYS_SETGROUPS, (long) groups.length, g) != 0) throw new IllegalStateException("setgroups 失败");
            int x = (int) SETFSGID.invokeExact(gid);
            x = (int) SETFSUID.invokeExact(uid);
            if ((int) SETFSGID.invokeExact(-1) != gid || (int) SETFSUID.invokeExact(-1) != uid) throw new IllegalStateException("切换文件身份失败");
        } catch (Throwable t) { throw bad(t); }
    }
}

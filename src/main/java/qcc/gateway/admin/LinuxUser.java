package qcc.gateway.admin;

import qcc.gateway.link.Err;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

/** 本机 Linux 用户（每次使用时查询，改组 / 删用户立即生效）。 */
record LinuxUser(String name, int uid, int gid, int[] groups, String home) {

    static LinuxUser of(String name) throws Err {
        if (name == null || !name.matches("[a-z_][a-z0-9_-]{0,31}")) throw new Err(Err.PERMISSION, "Linux 用户名无效");
        try {
            String[] p = run("getent", "passwd", name).split(":");
            if (p.length < 6 || !p[0].equals(name)) throw new Err(Err.PERMISSION, "本机没有 Linux 用户 " + name);
            int[] g = Arrays.stream(run("id", "-G", name).trim().split("\\s+")).mapToInt(Integer::parseInt).toArray();
            return new LinuxUser(name, Integer.parseInt(p[2]), Integer.parseInt(p[3]), g, p[5]);
        } catch (IOException | NumberFormatException e) { throw new Err(Err.PERMISSION, "查询 Linux 用户 " + name + " 失败"); }
    }

    private static String run(String... cmd) throws IOException {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        try {
            String s = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            if (!p.waitFor(5, TimeUnit.SECONDS)) p.destroyForcibly();
            return s;
        } catch (InterruptedException e) { throw new IOException("中断"); }
    }

    /** 以该用户的身份执行文件操作：专用平台线程，权限由内核判断。 */
    <T> T files(Callable<T> job) throws Exception {
        CompletableFuture<T> f = new CompletableFuture<>();
        Thread.ofPlatform().daemon(true).name("files-" + name).start(() -> {
            try {
                if (uid != 0) Libc.becomeForFiles(uid, gid, groups);
                f.complete(job.call());
            } catch (Throwable t) { f.completeExceptionally(t); }
        });
        try { return f.get(); }
        catch (ExecutionException e) { if (e.getCause() instanceof Exception x) throw x; throw new IllegalStateException(e.getCause()); }
    }
}

package qcc.gateway.admin;

import qcc.auth.json.Json;
import qcc.gateway.Audit;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;

/** 文件管理。全部在 {@link LinuxUser#files} 的专用线程里执行：能不能读写由内核按该 Linux 用户判断。 */
final class FileOps {
    /** 这些目录本身禁止删除 / 改名。 */
    private static final Set<String> ROOTS = Set.of("/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/libx32", "/media", "/mnt", "/opt", "/proc",
            "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var");
    /** 这些目录之下禁止递归删除。 */
    private static final Set<String> SYSTEM = Set.of("bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "run", "sbin", "sys", "usr");
    private final Audit audit;
    FileOps(Audit audit) { this.audit = audit; }

    void open(Stream s, Map<String, Object> q, Handshake.Principal who, LinuxUser u) throws Exception {
        String op = q.get("op") instanceof String o ? o : "";
        Path p = path(q, "path");
        try {
            u.files(() -> { run(op, s, q, p, who, u); return null; });
        } catch (AccessDeniedException e) { throw new Err(Err.PERMISSION, "用户 " + u.name() + " 没有权限：" + e.getFile());
        } catch (NoSuchFileException e) { throw new Err(Err.IO, "不存在：" + e.getFile());
        } catch (FileAlreadyExistsException e) { throw new Err(Err.IO, "已存在：" + e.getFile());
        } catch (DirectoryNotEmptyException e) { throw new Err(Err.IO, "目录不为空：" + e.getFile());
        } catch (NotDirectoryException e) { throw new Err(Err.IO, "不是目录：" + e.getFile()); }
    }

    private void run(String op, Stream s, Map<String, Object> q, Path p, Handshake.Principal who, LinuxUser u) throws Exception {
        switch (op) {
            case "list" -> list(s, p);
            case "stat" -> { s.opened("stat", stat(p, p.toString())); s.eof(); }
            case "get" -> get(s, p, q.get("offset") instanceof Long l ? l : 0);
            case "put" -> put(s, p, Boolean.TRUE.equals(q.get("overwrite")), who, u);
            case "mkdir" -> { Files.createDirectory(p); done(s, "file.mkdir", who, u, p, null); }
            case "rename" -> {
                Path to = path(q, "to");
                protect(p, false);
                if (Files.exists(to, LinkOption.NOFOLLOW_LINKS)) throw new FileAlreadyExistsException(to.toString());
                Files.move(p, to);
                done(s, "file.rename", who, u, p, to.toString());
            }
            case "delete" -> {
                boolean rec = Boolean.TRUE.equals(q.get("recursive"));
                boolean dir = Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS);
                protect(p, dir && rec);
                if (dir && rec) try (DirectoryStream<Path> parent = Files.newDirectoryStream(p.getParent())) {
                    if (!(parent instanceof SecureDirectoryStream<Path> sec)) throw new Err(Err.IO, "文件系统不支持安全的递归删除");
                    wipe(sec, p.getFileName());
                } else Files.delete(p);
                done(s, "file.delete", who, u, p, rec ? "recursive" : null);
            }
            default -> throw new Err(Err.BAD_MESSAGE, "未知的文件操作");
        }
    }

    private void done(Stream s, String ev, Handshake.Principal who, LinuxUser u, Path p, String extra) throws IOException {
        audit.write(ev, "addr", who.addr(), "ip", who.ip(), "user", u.name(), "path", p.toString(), "extra", extra);
        s.opened("ok", true);
        s.eof();
    }

    private static Path path(Map<String, Object> q, String k) throws Err {
        if (!(q.get(k) instanceof String v) || !v.startsWith("/") || v.indexOf('\0') >= 0 || v.length() > 4096) throw new Err(Err.BAD_MESSAGE, k + " 必须是绝对路径");
        try { return Path.of(v).normalize(); } catch (InvalidPathException e) { throw new Err(Err.BAD_MESSAGE, k + " 无效"); }
    }

    /** 按真实路径判断（上级目录可能是指向 /etc 的符号链接）。 */
    private static void protect(Path p, boolean recursive) throws Err, IOException {
        if (p.getParent() == null) throw new Err(Err.PERMISSION, "禁止操作根目录");
        Path real = p.getParent().toRealPath().resolve(p.getFileName());
        if (ROOTS.contains(real.toString())) throw new Err(Err.PERMISSION, "系统目录禁止删除或改名：" + real);
        if (recursive && SYSTEM.contains(real.getName(0).toString())) throw new Err(Err.PERMISSION, "系统目录下禁止递归删除：" + real);
    }

    // ── 查看 ──

    private static Map<String, Object> stat(Path p, String name) throws IOException {
        Map<String, Object> a = Files.readAttributes(p, "unix:mode,size,lastModifiedTime,owner,group,isDirectory,isSymbolicLink,isRegularFile", LinkOption.NOFOLLOW_LINKS);
        boolean link = (Boolean) a.get("isSymbolicLink");
        String to = null;
        Boolean toDir = null;
        if (link) { try { to = Files.readSymbolicLink(p).toString(); toDir = Files.isDirectory(p); } catch (IOException ignored) { } }
        return Stream.map("n", name, "t", link ? "l" : (Boolean) a.get("isDirectory") ? "d" : (Boolean) a.get("isRegularFile") ? "f" : "o",
                "s", a.get("size"), "m", ((FileTime) a.get("lastModifiedTime")).toMillis(), "p", (long) ((Integer) a.get("mode") & 07777),
                "u", String.valueOf(a.get("owner")), "g", String.valueOf(a.get("group")), "to", to, "toDir", toDir);
    }

    /** 每行一个 JSON。 */
    private static void list(Stream s, Path p) throws IOException {
        try (DirectoryStream<Path> d = Files.newDirectoryStream(p)) {
            s.opened("path", p.toRealPath().toString());
            StringBuilder sb = new StringBuilder();
            for (Path e : d) {
                Map<String, Object> m;
                try { m = stat(e, e.getFileName().toString()); } catch (IOException x) { continue; }        // 列出过程中被删除
                sb.append(Json.write(m)).append('\n');
                if (sb.length() > 12_000) { s.write(sb.toString().getBytes(StandardCharsets.UTF_8)); sb.setLength(0); }
            }
            s.write(sb.toString().getBytes(StandardCharsets.UTF_8));
            s.eof();
        }
    }

    private static void get(Stream s, Path p, long offset) throws Exception {
        if (!Files.isRegularFile(p)) throw new Err(Err.IO, "不是普通文件：" + p);          // 设备 / 管道会一直阻塞
        try (FileChannel c = FileChannel.open(p, StandardOpenOption.READ)) {
            long size = c.size();
            if (offset < 0 || offset > size) throw new Err(Err.BAD_MESSAGE, "offset 超出文件");
            s.opened("size", size, "mtime", Files.getLastModifiedTime(p).toMillis());
            MessageDigest md = MessageDigest.getInstance("SHA3-256");
            c.position(offset);
            ByteBuffer b = ByteBuffer.allocate(64 * 1024);
            while (c.read(b) >= 0) { md.update(b.array(), 0, b.position()); s.write(b.array(), 0, b.position()); b.clear(); }
            s.sendCtrl("sha3", HexFormat.of().formatHex(md.digest()));            // 本次发送部分的哈希
            s.eof();
        }
    }

    // ── 修改 ──

    /** 写入同目录临时文件 → 核对客户端给的 SHA3-256 → 落盘 → 原子替换。中途断开不影响原文件。 */
    private void put(Stream s, Path p, boolean overwrite, Handshake.Principal who, LinuxUser u) throws Exception {
        if (Files.isSymbolicLink(p)) p = p.toRealPath();
        boolean exists = Files.exists(p, LinkOption.NOFOLLOW_LINKS);
        if (exists && !overwrite) throw new FileAlreadyExistsException(p.toString());
        if (exists && !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) throw new Err(Err.IO, "不是普通文件：" + p);
        Set<PosixFilePermission> perms = exists ? Files.getPosixFilePermissions(p) : PosixFilePermissions.fromString("rw-r--r--");
        FileAttribute<?> priv = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
        Path tmp = Files.createTempFile(p.getParent(), ".qccup-", ".tmp", priv);
        try {
            s.opened("ok", true);
            MessageDigest md = MessageDigest.getInstance("SHA3-256");
            long size = 0;
            try (FileChannel c = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
                byte[] b;
                while ((b = s.read()) != null) { md.update(b); size += b.length; ByteBuffer x = ByteBuffer.wrap(b); while (x.hasRemaining()) c.write(x); }
                c.force(true);
            }
            Map<String, Object> end = s.ctrl(1);                                   // CTRL 必须在 EOF 之前到达
            String sha = HexFormat.of().formatHex(md.digest());
            if (end == null || !sha.equals(end.get("sha3"))) throw new Err(Err.IO, "SHA3-256 不一致，文件未改动");
            if (exists && u.uid() == 0) {                                          // root 覆盖别人的文件：保持原属主
                Files.setAttribute(tmp, "unix:uid", Files.getAttribute(p, "unix:uid"));
                Files.setAttribute(tmp, "unix:gid", Files.getAttribute(p, "unix:gid"));
            }
            Files.setPosixFilePermissions(tmp, perms);
            if (overwrite) Files.move(tmp, p, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            else { Files.createLink(p, tmp); Files.delete(tmp); }                  // 期间有人创建了同名文件：失败而不是覆盖
            audit.write("file.put", "addr", who.addr(), "ip", who.ip(), "user", u.name(), "path", p.toString(), "size", size, "sha3", sha, "extra", exists ? "overwrite" : null);
            s.sendCtrl("ok", true, "size", size);
            s.eof();
        } finally { Files.deleteIfExists(tmp); }
    }

    /** 递归删除：始终相对于已打开的目录句柄，不跟随符号链接，删除途中目录被换成链接也不会跑到外面。 */
    private static void wipe(SecureDirectoryStream<Path> parent, Path name) throws IOException {
        try (SecureDirectoryStream<Path> d = parent.newDirectoryStream(name, LinkOption.NOFOLLOW_LINKS)) {
            for (Path e : d) {
                Path n = e.getFileName();
                boolean dir = d.getFileAttributeView(n, java.nio.file.attribute.BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS).readAttributes().isDirectory();
                if (dir) wipe(d, n); else d.deleteFile(n);
            }
        }
        parent.deleteDirectory(name);
    }
}

package qcc.gateway.client;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.StrictJson;
import qcc.gateway.link.Conn;
import qcc.gateway.link.Err;
import qcc.gateway.link.Handshake;
import qcc.gateway.link.Link;
import qcc.gateway.link.Stream;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.net.URI;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Java 客户端：自检、测试与自动化脚本使用；Qcc_term（Dart）按同样的流程实现。私钥只在内存。 */
public final class GwClient implements AutoCloseable {

    /** 服务器连接串（qccgw info 的输出）：qccgw://host:port/?admin=…&node=…  不含秘密。 */
    public record Server(String host, int port, String admin, String node) {
        public static Server parse(String uri) {
            URI u = URI.create(uri.strip());
            if (!"qccgw".equals(u.getScheme()) || u.getPort() < 1 || u.getQuery() == null) throw new IllegalArgumentException("连接串无效");
            Map<String, String> q = new HashMap<>();
            for (String p : u.getQuery().split("&")) { int i = p.indexOf('='); if (i > 0) q.put(p.substring(0, i), p.substring(i + 1)); }
            if (!QccAddress.isValid(q.get("admin")) || !QccAddress.isValid(q.get("node"))) throw new IllegalArgumentException("连接串里的地址无效");
            return new Server(u.getHost().replaceAll("[\\[\\]]", ""), u.getPort(), q.get("admin"), q.get("node"));
        }
    }

    public final Handshake.Session session;

    private GwClient(Handshake.Session s) { session = s; Thread.ofPlatform().daemon(true).name("gw-client").start(() -> s.conn.run(null, null)); }

    public static Handshake.Identity identity(MlDsa87.Keys k) { return new Handshake.Identity(QccAddress.derive(k.pub()), k.pub(), m -> MlDsa87.signRaw(k.priv(), m)); }

    public static Link dial(String host, int port, String localIp) throws IOException {
        SocketChannel c = SocketChannel.open();
        try {
            if (localIp != null) c.bind(new InetSocketAddress(localIp, 0));
            c.socket().connect(new InetSocketAddress(host, port), 10_000);
            c.setOption(StandardSocketOptions.TCP_NODELAY, true);
            return new Link(c, host);
        } catch (IOException e) { c.close(); throw e; }
    }

    /** me = null 匿名；ttl 分钟，0 = 服务器上限。 */
    public static GwClient login(Link l, String id, Handshake.Identity me, int ttl, String device) throws IOException, Err {
        return new GwClient(Handshake.connect(l, id, me, ttl, device));
    }

    public static GwClient resume(Link l, Handshake.Session old) throws IOException, Err { return new GwClient(Handshake.resume(l, old)); }

    /** 对方确实持有该地址的私钥（匿名连接；是否允许匿名不影响结论，因为 ServerHello 的签名先于认证核对）。 */
    public static boolean probe(String host, int port, String id) throws IOException {
        try { login(dial(host, port, null), id, null, 0, null).close(); return true; }
        catch (Err e) { return e.code == Err.NOT_AUTHORISED; }
    }

    public Conn conn() { return session.conn; }

    // ═══ 网关设置 ═════════════════════════════════════════════════

    public Map<String, Object> manage(String op) throws IOException {
        Stream s = conn().open(Stream.map("kind", "manage", "op", op));
        s.eof();
        return StrictJson.parseObject(all(s));
    }

    /** 修改：需要私钥再签名一次。 */
    public Map<String, Object> manage(String op, String args, Handshake.Identity me, String adminId) throws IOException {
        Map<String, Object> q = Stream.map("kind", "manage", "op", op, "args", args);
        Stream s = conn().open(q);
        String nonce = StrictJson.str(Conn.info(s), "nonce");
        s.sendCtrl("pk", qcc.auth.ssl.QsslCrypto.b64(me.pk()), "sig", qcc.auth.ssl.QsslCrypto.b64(me.signer().apply(qcc.gateway.admin.Manage.text(adminId, me.addr(), op, args, nonce))));
        Map<String, Object> r = s.ctrl(120_000);
        s.eof();
        if (r == null) throw new IOException("没有得到结果");
        return r;
    }

    // ═══ 文件 ═════════════════════════════════════════════════════

    private Stream file(String user, String op, String path, Object... more) throws IOException {
        Map<String, Object> m = Stream.map("kind", "file", "user", user, "op", op, "path", path);
        m.putAll(Stream.map(more));
        return conn().open(m);
    }

    public static byte[] all(Stream s) throws IOException { ByteArrayOutputStream o = new ByteArrayOutputStream(); byte[] b; while ((b = s.read()) != null) o.write(b); return o.toByteArray(); }

    public List<Map<String, Object>> list(String user, String dir) throws IOException {
        Stream s = file(user, "list", dir);
        s.eof();
        List<Map<String, Object>> r = new ArrayList<>();
        for (String l : new String(all(s), StandardCharsets.UTF_8).split("\n")) if (!l.isEmpty()) r.add(StrictJson.parseObject(l.getBytes(StandardCharsets.UTF_8)));
        return r;
    }

    public byte[] get(String user, String path, long offset) throws IOException {
        Stream s = file(user, "get", path, "offset", offset);
        s.eof();
        byte[] b = all(s);
        Map<String, Object> c = s.ctrl(1);
        if (c == null || !sha3(b).equals(c.get("sha3"))) throw new IOException("下载内容校验失败");
        return b;
    }

    public void put(String user, String path, byte[] data, boolean overwrite) throws IOException { put(user, path, data, overwrite, sha3(data)); }

    public void put(String user, String path, byte[] data, boolean overwrite, String sha) throws IOException {
        Stream s = file(user, "put", path, "overwrite", overwrite);
        s.write(data);
        s.sendCtrl("sha3", sha);
        s.eof();
        Map<String, Object> r = s.ctrl(60_000);
        if (r == null || !Boolean.TRUE.equals(r.get("ok"))) throw new IOException("上传没有得到确认");
    }

    /** mkdir / delete / rename / stat。 */
    public Map<String, Object> op(String user, String op, String path, Object... more) throws IOException { Stream s = file(user, op, path, more); s.eof(); return Conn.info(s); }

    // ═══ 终端与转发 ═══════════════════════════════════════════════

    public Stream shell(String user, int cols, int rows) throws IOException {
        return conn().open(Stream.map("kind", "shell", "user", user, "cols", (long) cols, "rows", (long) rows, "term", "xterm-256color"), true);
    }

    public Stream attach(String shellId) throws IOException { return conn().open(Stream.map("kind", "shell", "attach", shellId), true); }

    public Stream target(String kind, String name) throws IOException { return conn().open(Stream.map("kind", kind, "target", name)); }

    public static String sha3(byte[] b) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA3-256").digest(b)); } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    @Override public void close() { conn().close(null); }
}

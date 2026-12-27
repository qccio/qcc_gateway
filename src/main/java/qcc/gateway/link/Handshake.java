package qcc.gateway.link;

import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.StrictJson;
import qcc.auth.ssl.QsslCrypto;
import qcc.auth.ssl.QsslStream;
import qcc.gateway.Guard;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.function.Function;

/** qssl-stream/1 握手：完整握手、客户端认证、断线恢复（服务端与客户端）。 */
public final class Handshake {

    private Handshake() {}

    static final SecureRandom RND = new SecureRandom();
    static final long HELLO_MS = 10_000, ACCEPT_MS = 10_000, FINISH_MS = 30_000, RESUME_MS = 600_000;
    private static final int MAX_HELLO = 1 + 64 * 1024;

    /** 本端身份。 */
    public record Identity(String addr, byte[] pk, Function<byte[], byte[]> signer) {}

    /** 已认证的客户端。anonymous 时 addr = null。users = 可用的 Linux 用户（第一个为默认）。 */
    public record Principal(String addr, String name, java.util.List<String> users, String device, String ip, long expiresAt) {}

    /** 服务端的认证规则。 */
    public interface Auth {
        /** 签名已验证（或匿名）。返回 null = 不接受。 */
        Principal accept(String addr, String device, long ttlMinutes, String ip);
        /** 恢复 / 定期复查时是否仍然有效。 */
        boolean still(Principal p);
        /** 该来源封锁到什么时候；0 = 没有封。 */
        default long blockedUntil(String ip) { return 0; }
        /** 记一次失败。返回给证书持有人看的提示（可以为 null）。 */
        default String failed(String ip, String addr, Guard.Kind kind, String why) { return null; }
        /** AUTH_OK 里附带的信息。 */
        default Map<String, Object> info(Principal p) { return Map.of(); }
    }

    public record Accepted(Conn conn, Principal who, boolean resumed, Runnable onClosed) {}

    // ═══ 服务端：断线恢复凭证（只在内存） ═══════════════════════════════

    public static final class Resumes {
        private static final class Saved { byte[] secret, th; Principal who; volatile Conn conn; volatile long closedAt; }
        private final Map<String, Saved> map = new ConcurrentHashMap<>();
        private final boolean enabled;
        public Resumes(boolean enabled) { this.enabled = enabled; }

        private Saved get(String rid) {
            sweep();
            Saved s = map.get(rid);
            return s == null || dead(s, System.currentTimeMillis()) ? null : s;
        }
        private volatile long swept;
        private static boolean dead(Saved s, long now) { return now > s.who.expiresAt() || (s.closedAt > 0 && now - s.closedAt > RESUME_MS); }
        /** 最多每 5 秒清理一次：否则大量无效的恢复请求会反复扫描整张表。 */
        private void sweep() {
            long now = System.currentTimeMillis();
            if (now - swept < 5_000) return;
            swept = now;
            map.values().removeIf(s -> dead(s, now));
        }
        /** 吊销：清除该地址的全部凭证并断开其连接。 */
        public void revoke(String addr, String why) {
            map.values().removeIf(s -> {
                if (!addr.equals(s.who.addr())) return false;
                Conn c = s.conn;
                if (c != null) c.goaway(Err.REVOKED, why);
                return true;
            });
        }
    }

    // ═══ 服务端 ═══════════════════════════════════════════════════

    /** first = 已读到的第一个外层帧。失败时已向对方说明并关闭，抛 IOException。 */
    public static Accepted accept(Link l, QsslStream.Outer first, Identity me, Auth auth, Resumes resumes) throws IOException {
        ScheduledFuture<?> dl = l.deadline(ACCEPT_MS);
        try {
            long until = first.type() == QsslStream.CLIENT_HELLO ? auth.blockedUntil(l.ip) : 0;      // 断线恢复不受封锁影响
            if (until > 0) throw new Err(Err.LIMIT, Guard.text(until), Math.max(1_000, until - System.currentTimeMillis()));
            if (first.type() == QsslStream.CLIENT_HELLO) return full(l, first.body(), me, auth, resumes);
            if (first.type() == QsslStream.RESUME_HELLO) return resume(l, first.body(), auth, resumes);
            throw new Err(Err.BAD_MESSAGE, "第一帧必须是 ClientHello 或 ResumeHello");
        } catch (Err e) {
            refuse(l, e);
            throw new IOException(Err.name(e.code) + "：" + e.getMessage());
        } catch (IOException | RuntimeException e) {
            l.close();
            throw e instanceof IOException io ? io : new IOException("握手失败：" + e.getMessage());
        } finally { dl.cancel(false); }
    }

    /** 握手完成前的明文错误（没有签名，对方只能当作提示）。 */
    public static void refuse(Link l, Err e) {
        ScheduledFuture<?> f = l.deadline(2_000);
        try { QsslStream.writeOuter(l.out, QsslStream.ERROR, Stream.json(Stream.map("error", e.code, "name", Err.name(e.code), "message", e.getMessage(),
                "retryAfter", e.retryAfterMs > 0 ? e.retryAfterMs : null))); } catch (IOException ignored) { }
        f.cancel(false);
        l.close();
    }

    /** ClientHello / ResumeHello 请求的身份（网关据此选择进程）。 */
    public static String helloId(QsslStream.Outer o) throws Err {
        try { return StrictJson.str(StrictJson.parseObject(o.body()), "id"); }
        catch (RuntimeException e) { throw new Err(Err.BAD_MESSAGE, "握手消息格式错误"); }
    }

    private static Accepted full(Link l, byte[] body, Identity me, Auth auth, Resumes resumes) throws IOException, Err {
        String v, suite, id, idType;
        byte[] cr, ek;
        try {
            Map<String, Object> j = StrictJson.parseObject(body);
            StrictJson.rejectUnknown(j, Set.of("v", "suite", "cr", "id", "idType", "ek"), "ClientHello");
            v = StrictJson.str(j, "v"); suite = StrictJson.str(j, "suite"); id = StrictJson.str(j, "id"); idType = StrictJson.str(j, "idType");
            cr = QsslCrypto.unb64(StrictJson.str(j, "cr")); ek = QsslCrypto.unb64(StrictJson.str(j, "ek"));
        } catch (RuntimeException e) { throw new Err(Err.BAD_MESSAGE, "ClientHello 格式错误"); }
        if (!QsslCrypto.MAGIC.equals(v)) throw new Err(Err.VERSION, "不支持的版本");
        if (!QsslCrypto.SUITE.equals(suite)) throw new Err(Err.SUITE, "不支持的套件");
        if (!"node".equals(idType) || !me.addr().equals(id)) throw new Err(Err.UNKNOWN_ID, "不认识的身份");
        if (cr.length != 32 || ek.length != MlKem1024.EK_LEN) throw new Err(Err.BAD_MESSAGE, "ClientHello 字段长度错误");
        MlKem1024.Encapsulated enc;
        try { enc = MlKem1024.encapsulate(ek); } catch (IllegalArgumentException e) { throw new Err(Err.BAD_MESSAGE, "ek 无效"); }
        byte[] sr = random(32), sid = random(16);
        byte[] th = QsslCrypto.transcript(new QsslCrypto.Hello(v, suite, cr, id, idType, ek, sr, sid, enc.ct(), me.addr(), me.pk(), false, ""));
        byte[] sig = me.signer().apply(QsslCrypto.sigInput(th));
        QsslStream.writeOuter(l.out, QsslStream.SERVER_HELLO, Stream.json(Stream.map("sr", QsslCrypto.b64(sr), "sid", QsslCrypto.b64(sid), "ct", QsslCrypto.b64(enc.ct()),
                "addr", me.addr(), "pk", QsslCrypto.b64(me.pk()), "public", false, "ref", "", "sig", QsslCrypto.b64(sig))));
        QsslStream.Secrets s = QsslStream.secrets(enc.ss(), th);
        Arrays.fill(enc.ss(), (byte) 0);
        return finish(l, s, sid, th, auth, resumes, null, null);
    }

    private static Accepted resume(Link l, byte[] body, Auth auth, Resumes resumes) throws IOException, Err {
        byte[] rid, cr, ek, mac;
        try {
            Map<String, Object> j = StrictJson.parseObject(body);
            StrictJson.rejectUnknown(j, Set.of("id", "rid", "cr", "ek", "mac"), "ResumeHello");
            rid = QsslCrypto.unb64(StrictJson.str(j, "rid")); cr = QsslCrypto.unb64(StrictJson.str(j, "cr"));
            ek = QsslCrypto.unb64(StrictJson.str(j, "ek")); mac = QsslCrypto.unb64(StrictJson.str(j, "mac"));
        } catch (RuntimeException e) { throw new Err(Err.BAD_MESSAGE, "ResumeHello 格式错误"); }
        if (rid.length != 16 || cr.length != 32 || ek.length != MlKem1024.EK_LEN) throw new Err(Err.BAD_MESSAGE, "ResumeHello 字段长度错误");
        String key = QsslCrypto.b64(rid);
        Resumes.Saved old = resumes.get(key);
        if (old == null || !QsslCrypto.equal(mac, QsslStream.binder(old.secret, rid, cr, ek)) || !auth.still(old.who))
            throw new Err(Err.RESUME_INVALID, "恢复凭证无效，请重新登录");
        MlKem1024.Encapsulated enc;
        try { enc = MlKem1024.encapsulate(ek); } catch (IllegalArgumentException e) { throw new Err(Err.BAD_MESSAGE, "ek 无效"); }
        byte[] sr = random(32), sid = random(16);
        byte[] th = QsslStream.resumeTranscript(old.th, rid, cr, ek, sr, sid, enc.ct());
        QsslStream.writeOuter(l.out, QsslStream.RESUME_ACCEPT, Stream.json(Stream.map("sr", QsslCrypto.b64(sr), "sid", QsslCrypto.b64(sid), "ct", QsslCrypto.b64(enc.ct()))));
        QsslStream.Secrets s = QsslStream.resumed(enc.ss(), old.secret, th);
        Arrays.fill(enc.ss(), (byte) 0);
        return finish(l, s, sid, th, auth, resumes, old, key);
    }

    /** 读第一条记录（AUTH）→ 认证 → 回第一条记录（AUTH_OK / GOAWAY）。 */
    private static Accepted finish(Link l, QsslStream.Secrets s, byte[] sid, byte[] th, Auth auth, Resumes resumes, Resumes.Saved old, String oldKey) throws IOException, Err {
        QsslStream.Direction rx = new QsslStream.Direction(sid, 0, s.c2s()), tx = new QsslStream.Direction(sid, 1, s.s2c());
        byte[] cfS = QsslStream.finished(s.finS(), th);
        Map<String, Object> m;
        try {
            QsslStream.Outer o = QsslStream.readOuter(l.in, QsslStream.MAX_OUTER);
            if (o.type() != QsslStream.RECORD) throw new QsslStream.ProtocolException("缺少第一条记录");
            QsslStream.Frame f = rx.open(o.body(), QsslStream.finished(s.finC(), th));
            if (f.type() != QsslStream.AUTH || f.stream() != 0) throw new QsslStream.ProtocolException("第一条记录必须是 AUTH");
            m = Stream.parse(f.payload());
        } catch (IOException e) {
            if (old == null) auth.failed(l.ip, null, Guard.Kind.PARTIAL, Guard.Kind.PARTIAL.text);      // 让本机做完签名就不再继续
            throw e;
        }

        Principal who = old != null ? old.who : null;
        String denied = null, say = null;
        Guard.Kind kind = Guard.Kind.SIGN;
        if (old != null) { if (!Boolean.TRUE.equals(m.get("resume"))) denied = "恢复时 AUTH 必须是 resume"; }
        else {
            String addr = null, device = m.get("device") instanceof String d ? d.replaceAll("\\p{Cntrl}", "") : "";
            if (device.length() > 64) device = device.substring(0, 64);
            if (!Boolean.TRUE.equals(m.get("anonymous"))) {
                try {
                    StrictJson.rejectUnknown(m, Set.of("addr", "pk", "sig", "device", "ttl"), "AUTH");
                    addr = StrictJson.str(m, "addr");
                    byte[] pk = QsslCrypto.unb64(StrictJson.str(m, "pk")), sig = QsslCrypto.unb64(StrictJson.str(m, "sig"));
                    if (!QccAddress.derive(pk).equals(addr)) denied = "公钥与地址不符";
                    else if (!MlDsa87.verifyBytes(pk, QsslStream.authInput(th, addr), sig)) denied = "签名验证失败";
                } catch (RuntimeException e) { denied = "AUTH 格式错误"; }
            }
            if (denied == null) {
                who = auth.accept(addr, device, m.get("ttl") instanceof Long t ? t : 0, l.ip);
                if (who == null) { denied = addr == null ? "必须签名登录" : "地址未授权"; kind = addr == null ? Guard.Kind.PARTIAL : Guard.Kind.DENIED; }
            }
            if (denied != null) say = auth.failed(l.ip, addr, kind, denied);
        }
        if (denied != null) {
            // 对外不区分原因，具体原因只进本机日志；签名正确、只是没有授权时，告诉证书持有人还剩几次
            l.out.write(QsslStream.outer(QsslStream.RECORD, tx.seal(new QsslStream.Frame(QsslStream.GOAWAY, 0,
                    Stream.json(Stream.map("error", Err.NOT_AUTHORISED, "message", kind == Guard.Kind.DENIED && say != null ? say : "没有权限"))), 0, cfS)));
            l.close();
            throw new IOException("认证失败：" + denied);
        }

        Resumes.Saved sv = null;
        String rid = null;
        resumes.sweep();
        if (resumes.enabled && who.addr() != null) {
            sv = new Resumes.Saved();
            sv.secret = s.resume(); sv.th = th; sv.who = who;
            rid = QsslCrypto.b64(random(16));
        }
        Map<String, Object> ok = Stream.map("ok", true, "rid", rid, "expiresAt", who.expiresAt());
        ok.putAll(auth.info(who));
        Conn c = new Conn(l, true, tx, rx);
        if (sv != null) { sv.conn = c; resumes.map.put(rid, sv); }
        l.out.write(QsslStream.outer(QsslStream.RECORD, tx.seal(new QsslStream.Frame(QsslStream.AUTH_OK, 0, Stream.json(ok)), 0, cfS)));
        if (old != null) {
            resumes.map.remove(oldKey);
            Conn oc = old.conn;
            if (oc != null) oc.close("已在新连接上恢复");
        }
        Resumes.Saved keep = sv;
        return new Accepted(c, who, old != null, () -> { if (keep != null) { keep.closedAt = System.currentTimeMillis(); keep.conn = null; } });      // 不留住已断开连接的缓冲区
    }

    // ═══ 客户端 ═══════════════════════════════════════════════════

    /** 登录结果。resume 只保存在内存。 */
    public static final class Session {
        public final Conn conn;
        public final Map<String, Object> info;
        final String id;
        final byte[] rid, secret, th;
        Session(Conn c, Map<String, Object> info, String id, byte[] secret, byte[] th) {
            this.conn = c; this.info = info; this.id = id; this.secret = secret; this.th = th;
            this.rid = info.get("rid") instanceof String s ? QsslCrypto.unb64(s) : null;
        }
        public boolean canResume() { return rid != null; }
    }

    /** me = null：匿名。ttlMinutes = 希望的会话时长（0 = 服务器上限）。 */
    public static Session connect(Link l, String id, Identity me, int ttlMinutes, String device) throws IOException, Err {
        ScheduledFuture<?> dl = l.deadline(FINISH_MS);
        try {
            l.out.write(QsslStream.PREFACE);
            MlKem1024.ClientKey k = MlKem1024.generate();
            byte[] cr = random(32);
            QsslStream.writeOuter(l.out, QsslStream.CLIENT_HELLO, Stream.json(Stream.map("v", QsslCrypto.MAGIC, "suite", QsslCrypto.SUITE, "cr", QsslCrypto.b64(cr),
                    "id", id, "idType", "node", "ek", QsslCrypto.b64(k.ek()))));
            Map<String, Object> j = Stream.parse(expect(l, QsslStream.SERVER_HELLO));
            byte[] sr = b(j, "sr", 32), sid = b(j, "sid", 16), ct = b(j, "ct", MlKem1024.CT_LEN), pk = b(j, "pk", MlDsa87.PUBKEY_LEN), sig = b(j, "sig", MlDsa87.SIG_LEN);
            String addr = String.valueOf(j.get("addr")), ref = j.get("ref") instanceof String r ? r : "";
            boolean pub = Boolean.TRUE.equals(j.get("public"));
            if (!addr.equals(id) || !QccAddress.derive(pk).equals(id)) throw new Err(Err.UNKNOWN_ID, "对方不是 " + id);
            byte[] th = QsslCrypto.transcript(new QsslCrypto.Hello(QsslCrypto.MAGIC, QsslCrypto.SUITE, cr, id, "node", k.ek(), sr, sid, ct, addr, pk, pub, ref));
            if (!MlDsa87.verifyBytes(pk, QsslCrypto.sigInput(th), sig)) throw new Err(Err.UNKNOWN_ID, "对方签名验证失败");
            byte[] ss = k.decapsulate(ct);
            QsslStream.Secrets s = QsslStream.secrets(ss, th);
            Arrays.fill(ss, (byte) 0);
            Map<String, Object> a = me == null ? Stream.map("anonymous", true) : Stream.map("addr", me.addr(), "pk", QsslCrypto.b64(me.pk()),
                    "sig", QsslCrypto.b64(me.signer().apply(QsslStream.authInput(th, me.addr()))), "device", device, "ttl", (long) ttlMinutes);
            return clientFinish(l, id, s, sid, th, a);
        } catch (IOException | Err | RuntimeException e) { l.close(); throw e; } finally { dl.cancel(false); }
    }

    /** 断线恢复：不需要私钥。 */
    public static Session resume(Link l, Session old) throws IOException, Err {
        ScheduledFuture<?> dl = l.deadline(FINISH_MS);
        try {
            l.out.write(QsslStream.PREFACE);
            MlKem1024.ClientKey k = MlKem1024.generate();
            byte[] cr = random(32);
            QsslStream.writeOuter(l.out, QsslStream.RESUME_HELLO, Stream.json(Stream.map("id", old.id, "rid", QsslCrypto.b64(old.rid), "cr", QsslCrypto.b64(cr),
                    "ek", QsslCrypto.b64(k.ek()), "mac", QsslCrypto.b64(QsslStream.binder(old.secret, old.rid, cr, k.ek())))));
            Map<String, Object> j = Stream.parse(expect(l, QsslStream.RESUME_ACCEPT));
            byte[] sr = b(j, "sr", 32), sid = b(j, "sid", 16), ct = b(j, "ct", MlKem1024.CT_LEN);
            byte[] th = QsslStream.resumeTranscript(old.th, old.rid, cr, k.ek(), sr, sid, ct);
            byte[] ss = k.decapsulate(ct);
            QsslStream.Secrets s = QsslStream.resumed(ss, old.secret, th);
            Arrays.fill(ss, (byte) 0);
            return clientFinish(l, old.id, s, sid, th, Stream.map("resume", true));
        } catch (IOException | Err | RuntimeException e) { l.close(); throw e; } finally { dl.cancel(false); }
    }

    private static Session clientFinish(Link l, String id, QsslStream.Secrets s, byte[] sid, byte[] th, Map<String, Object> auth) throws IOException, Err {
        QsslStream.Direction tx = new QsslStream.Direction(sid, 0, s.c2s()), rx = new QsslStream.Direction(sid, 1, s.s2c());
        QsslStream.writeOuter(l.out, QsslStream.RECORD, tx.seal(new QsslStream.Frame(QsslStream.AUTH, 0, Stream.json(auth)), 0, QsslStream.finished(s.finC(), th)));
        QsslStream.Frame f = rx.open(expect(l, QsslStream.RECORD), QsslStream.finished(s.finS(), th));
        Map<String, Object> m = Stream.parse(f.payload());
        if (f.type() != QsslStream.AUTH_OK) throw new Err(m.get("error") instanceof Long c ? (int) (long) c : Err.PROTOCOL, String.valueOf(m.get("message")));
        return new Session(new Conn(l, false, tx, rx), m, id, s.resume(), th);
    }

    private static byte[] expect(Link l, int type) throws IOException, Err {
        QsslStream.Outer o = QsslStream.readOuter(l.in, QsslStream.MAX_OUTER);
        if (o.type() == QsslStream.ERROR) {
            Map<String, Object> m = Stream.parse(o.body());
            throw new Err(m.get("error") instanceof Long c ? (int) (long) c : Err.PROTOCOL, String.valueOf(m.get("message")), m.get("retryAfter") instanceof Long r ? r : 0);
        }
        if (o.type() != type) throw new QsslStream.ProtocolException("期望外层帧 " + type + "，收到 " + o.type());
        return o.body();
    }

    private static byte[] b(Map<String, Object> m, String k, int len) throws Err {
        try { byte[] r = QsslCrypto.unb64((String) m.get(k)); if (r.length == len) return r; } catch (RuntimeException ignored) { }
        throw new Err(Err.BAD_MESSAGE, "字段 " + k + " 无效");
    }

    static byte[] random(int n) { byte[] b = new byte[n]; RND.nextBytes(b); return b; }
}

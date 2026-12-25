package qcc.gateway.link;

import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.auth.ssl.QsslStream;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;

/**
 * 一条流。读写都可以阻塞。接收窗口从 256 KiB 开始；接收方处理得过来时逐步放大到 4 MiB（高延迟线路的速度 = 窗口 ÷ 往返时间）。
 * 状态都由 this 监视器保护；向连接发送时不持有监视器（避免与读线程互锁）。
 */
public final class Stream {

    /** 对方（或连接断开）中止了这条流。 */
    public static final class Reset extends IOException { public final int code; Reset(int code, String m) { super(m); this.code = code; } }

    private static final int CHUNK = 16 * 1024;      // 每条记录 16 KiB：大文件传输时终端按键最多等一条记录

    /** 单条流的窗口上限：发送方额度超过它 = 协议错误。 */
    static final int MAX_WINDOW = 4 << 20;

    public final int id;
    final Conn conn;
    /** 终端：发送优先，按键补齐到 32 字节。 */
    volatile boolean interactive;

    private final ArrayDeque<byte[]> q = new ArrayDeque<>();
    private final ArrayDeque<Map<String, Object>> ctrls = new ArrayDeque<>();
    private int window = QsslStream.INITIAL_WINDOW, recvLeft = window, consumed;
    private long sendLeft = QsslStream.INITIAL_WINDOW;
    private boolean eofIn, eofOut, opened;
    private Map<String, Object> openedInfo;
    private Reset reset;
    private Consumer<Map<String, Object>> onCtrl;
    private Runnable onReset;

    Stream(Conn conn, int id) { this.conn = conn; this.id = id; }

    synchronized int extra() { return window - QsslStream.INITIAL_WINDOW; }

    public Stream interactive() { interactive = true; return this; }

    // ═══ 读 ═══════════════════════════════════════════════════════

    /** 下一块数据；null = 对方已发完（EOF）。 */
    public byte[] read() throws IOException {
        byte[] b;
        int give = 0;
        synchronized (this) {
            while (q.isEmpty() && !eofIn && reset == null) await(0);
            b = q.poll();
            if (b == null) { if (reset != null) throw reset; return null; }
            consumed += b.length;
            if (consumed >= window / 4 && !eofIn) {
                give = consumed; consumed = 0;
                // 队列已读空 = 瓶颈在线路而不在本端：放大窗口
                if (q.isEmpty() && !interactive && window < MAX_WINDOW && conn.grow(window)) { give += window; window *= 2; }
                recvLeft += give;
            }
        }
        if (give > 0) conn.send(QsslStream.WINDOW, id, ByteBuffer.allocate(4).putInt(give).array(), 0, true);
        return b;
    }

    /** 下一个 CTRL（未设置监听时）；对方结束或超时返回 null。 */
    public synchronized Map<String, Object> ctrl(long timeoutMs) throws IOException {
        long end = System.currentTimeMillis() + timeoutMs;
        while (ctrls.isEmpty()) {
            if (reset != null) throw reset;
            long left = end - System.currentTimeMillis();
            if (left <= 0) return null;
            await(left);
        }
        return ctrls.poll();
    }

    /** 收到 CTRL 时立即回调（在连接读线程里：必须很快返回）。 */
    public synchronized void onCtrl(Consumer<Map<String, Object>> c) { onCtrl = c; while (!ctrls.isEmpty()) c.accept(ctrls.poll()); }

    /** 流被中止 / 连接断开时回调一次（必须很快返回）。 */
    public void onReset(Runnable r) {
        synchronized (this) { if (reset == null) { onReset = r; return; } }
        r.run();
    }

    // ═══ 写 ═══════════════════════════════════════════════════════

    public void write(byte[] b, int off, int len) throws IOException {
        while (len > 0) {
            int n;
            synchronized (this) {
                while (sendLeft <= 0 && reset == null && !eofOut) await(0);
                if (reset != null) throw reset;
                if (eofOut) throw new IOException("本方向已结束");
                n = (int) Math.min(Math.min(len, CHUNK), sendLeft);
                sendLeft -= n;
            }
            byte[] p = new byte[n];
            System.arraycopy(b, off, p, 0, n);
            conn.send(QsslStream.DATA, id, p, interactive ? QsslStream.shellPad(n) : 0, interactive);
            off += n; len -= n;
        }
    }

    public void write(byte[] b) throws IOException { write(b, 0, b.length); }

    public void sendCtrl(Map<String, ?> m) throws IOException { check(); conn.send(QsslStream.CTRL, id, json(m), 0, interactive); }

    public void sendCtrl(Object... kv) throws IOException { sendCtrl(map(kv)); }

    /** 服务端接受这条流。 */
    public void opened(Object... kv) throws IOException { check(); conn.send(QsslStream.OPENED, id, json(map(kv)), 0, true); }

    /** 本方向发送完毕。 */
    public void eof() throws IOException {
        synchronized (this) { if (eofOut || reset != null) return; eofOut = true; notifyAll(); }
        conn.send(QsslStream.EOF, id, new byte[0], 0, interactive);
        done();
    }

    /** 中止两个方向。 */
    public void reset(int code, String msg) {
        if (!mark(new Reset(code, msg))) return;
        conn.remove(this);
        try { conn.send(QsslStream.RESET, id, json(map("error", code, "message", msg)), 0, true); } catch (IOException ignored) { }
    }

    private synchronized void check() throws IOException { if (reset != null) throw reset; }

    // ═══ 连接读线程调用 ═════════════════════════════════════════════

    void onData(byte[] p) throws QsslStream.ProtocolException {
        synchronized (this) {
            if (eofIn) throw new QsslStream.ProtocolException("EOF 之后又收到 DATA");
            if (reset != null) return;
            recvLeft -= p.length;
            if (recvLeft < 0) throw new QsslStream.ProtocolException("超出接收窗口");
            if (p.length > 0) q.add(p);
            notifyAll();
        }
    }

    void onWindow(byte[] p) throws QsslStream.ProtocolException {
        if (p.length != 4) throw new QsslStream.ProtocolException("WINDOW 长度错误");
        synchronized (this) {
            int n = ByteBuffer.wrap(p).getInt();
            sendLeft += n;
            if (n <= 0 || sendLeft > MAX_WINDOW) throw new QsslStream.ProtocolException("WINDOW 数值错误");
            notifyAll();
        }
    }

    void onEof() throws QsslStream.ProtocolException {
        synchronized (this) {
            if (eofIn) throw new QsslStream.ProtocolException("重复的 EOF");
            eofIn = true;
            notifyAll();
        }
        done();
    }

    void onCtrlFrame(Map<String, Object> m) throws QsslStream.ProtocolException {
        Consumer<Map<String, Object>> c;
        synchronized (this) {
            c = onCtrl;
            if (c == null) {
                if (ctrls.size() >= 64) throw new QsslStream.ProtocolException("CTRL 过多");
                ctrls.add(m);
                notifyAll();
            }
        }
        if (c != null) c.accept(m);
    }

    synchronized void onOpened(Map<String, Object> m) { opened = true; openedInfo = m; notifyAll(); }

    void onResetFrame(int code, String msg) { if (mark(new Reset(code, msg))) conn.remove(this); }

    /** 客户端：等待 OPENED。 */
    synchronized Map<String, Object> awaitOpened(long ms) throws IOException {
        long end = System.currentTimeMillis() + ms;
        while (!opened) {
            if (reset != null) throw reset;
            long left = end - System.currentTimeMillis();
            if (left <= 0) throw new IOException("对方没有响应");
            await(left);
        }
        return openedInfo;
    }

    private boolean mark(Reset r) {
        Runnable cb;
        synchronized (this) {
            if (reset != null) return false;
            reset = r;
            q.clear();
            cb = onReset; onReset = null;
            notifyAll();
        }
        if (cb != null) cb.run();
        return true;
    }

    private void done() { boolean d; synchronized (this) { d = eofIn && eofOut; } if (d) conn.remove(this); }

    private void await(long ms) throws IOException {
        try { wait(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("线程被中断"); }
    }

    // ═══ JSON ═════════════════════════════════════════════════════

    public static byte[] json(Map<String, ?> m) { return Json.write(m).getBytes(StandardCharsets.UTF_8); }

    public static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) if (kv[i + 1] != null) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    /** OPEN 里出现未知字段：拒绝这条流。 */
    public static void only(Map<String, Object> m, java.util.Set<String> keys) throws Err {
        for (String k : m.keySet()) if (!keys.contains(k)) throw new Err(Err.BAD_MESSAGE, "未知字段 " + (k.length() > 32 ? k.substring(0, 32) : k));
    }

    static Map<String, Object> parse(byte[] p) throws QsslStream.ProtocolException {
        try { return StrictJson.parseObject(p); } catch (RuntimeException e) { throw new QsslStream.ProtocolException("JSON 格式错误：" + e.getMessage()); }
    }
}

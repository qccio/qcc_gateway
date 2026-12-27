package qcc.gateway.link;

import qcc.auth.ssl.QsslStream;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/** 握手完成后的一条加密连接：多路流、心跳、自动换钥。由 {@link Handshake} 创建；调用 {@link #run} 进入读循环。 */
public final class Conn {

    /** 服务端：对方打开了一条流（在独立虚拟线程里调用）。抛 {@link Err} = 拒绝。 */
    public interface Opener { void open(Stream s, Map<String, Object> req) throws Exception; }

    static final long PING_AFTER = 20_000, DEAD_AFTER = 60_000;
    static final int MAX_STREAMS = 64;
    /** 对方不读取时，最多替它排队多少条回应；处理流的线程最多多少个；一次发送最多卡多久。超过就断开。 */
    static final int MAX_REPLIES = 32, MAX_HANDLERS = 2 * MAX_STREAMS;
    static final long STALL_AFTER = 60_000;

    public final Link link;
    private final boolean server;
    private final QsslStream.Direction tx, rx;
    private final ReentrantLock sendLock = new ReentrantLock(true);
    private final AtomicInteger urgent = new AtomicInteger();
    private final Map<Integer, Stream> streams = new ConcurrentHashMap<>();
    private final AtomicInteger nextId;
    private int lastPeer;                       // 只在读线程使用
    private volatile Opener opener;
    private volatile long lastRx = System.currentTimeMillis(), lastTx = lastRx;
    private final AtomicInteger replies = new AtomicInteger(), handlers = new AtomicInteger();
    private volatile long sending, lastStream = System.currentTimeMillis();      // sending = 正在进行的发送从何时开始，0 = 没有
    private volatile String reason;
    private volatile Err goaway;
    private volatile Runnable onClose;
    private boolean closed;

    Conn(Link link, boolean server, QsslStream.Direction tx, QsslStream.Direction rx) {
        this.link = link; this.server = server; this.tx = tx; this.rx = rx;
        this.nextId = new AtomicInteger(server ? 2 : 1);
    }

    /** 为什么断开（正常关闭 = null）。 */
    public String reason() { return reason; }
    /** 对方发来的 GOAWAY（没有 = null）。 */
    public Err goaway() { return goaway; }
    public int openStreams() { return streams.size(); }
    /** 多久没有打开过流（PING 不算）。 */
    public long idleMs() { return streams.isEmpty() ? System.currentTimeMillis() - lastStream : 0; }

    // ═══ 发送 ═════════════════════════════════════════════════════

    void send(int type, int stream, byte[] payload, int pad, boolean first) throws IOException {
        if (first) urgent.incrementAndGet();
        else for (int i = 0; i < 50 && urgent.get() > 0; i++) Thread.onSpinWait();      // 有终端 / 控制帧在排队：让它先拿锁
        sendLock.lock();
        try {
            sending = System.currentTimeMillis();
            if (tx.needRekey()) link.out.write(QsslStream.outer(QsslStream.RECORD, tx.seal(new QsslStream.Frame(QsslStream.REKEY, 0, new byte[0]), 0, null)));
            link.out.write(QsslStream.outer(QsslStream.RECORD, tx.seal(new QsslStream.Frame(type, stream, payload), pad, null)));
            lastTx = System.currentTimeMillis();
        } catch (IOException e) {
            close("发送失败：" + e.getMessage());
            throw e;
        } finally {
            sending = 0;
            sendLock.unlock();
            if (first) urgent.decrementAndGet();
        }
    }

    /** 读线程与心跳不直接发送（双方都卡在发送时会互相等待），交给新线程；对方一直不读取时不能无限排队。 */
    private void reply(int type, byte[] payload) {
        if (replies.incrementAndGet() > MAX_REPLIES) { replies.decrementAndGet(); close("对方不读取回应"); return; }
        Thread.ofVirtual().start(() -> { try { send(type, 0, payload, 0, true); } catch (IOException ignored) { } finally { replies.decrementAndGet(); } });
    }

    /** 通知对方后断开。 */
    public void goaway(int code, String msg) {
        ScheduledFuture<?> f = link.deadline(3_000);
        Thread.ofVirtual().start(() -> {
            try { send(QsslStream.GOAWAY, 0, Stream.json(Stream.map("error", code, "message", msg)), 0, true); } catch (IOException ignored) { }
            f.cancel(false);
            close(Err.name(code) + "：" + msg);
        });
    }

    // ═══ 流 ═══════════════════════════════════════════════════════

    /** 客户端：打开一条流并等待接受。 */
    public Stream open(Map<String, Object> req) throws IOException { return open(req, false); }

    public Stream open(Map<String, Object> req, boolean interactive) throws IOException {
        Stream s;
        synchronized (nextId) {                 // 流号必须按发送顺序递增
            s = new Stream(this, nextId.getAndAdd(2));
            s.interactive = interactive;
            streams.put(s.id, s);
            send(QsslStream.OPEN, s.id, Stream.json(req), 0, true);
        }
        s.awaitOpened(20_000);
        return s;
    }

    /** OPENED 携带的信息。 */
    public static Map<String, Object> info(Stream s) throws IOException { return s.awaitOpened(1); }

    /** 本连接全部流放大窗口的总额度，防止对方用很多流占满内存。 */
    private static final int GROW_TOTAL = 16 << 20;
    private final AtomicInteger grown = new AtomicInteger();

    /** 是否允许再放大 n 字节。连接上开着终端时不放大：线路里排队的数据越多，按键越慢（大文件请用单独的连接）。 */
    boolean grow(int n) {
        for (Stream s : streams.values()) if (s.interactive) return false;
        if (grown.addAndGet(n) <= GROW_TOTAL) return true;
        grown.addAndGet(-n);
        return false;
    }

    void shrink(int n) { grown.addAndGet(-n); }

    void remove(Stream s) { if (streams.remove(s.id, s)) { lastStream = System.currentTimeMillis(); shrink(s.extra()); } }

    // ═══ 读循环 ═══════════════════════════════════════════════════

    /** 阻塞直到连接断开。opener = null 时拒绝对方打开流。 */
    public void run(Opener opener, Runnable onClose) {
        this.opener = opener;
        this.onClose = onClose;
        ScheduledFuture<?> beat = Link.TIMER.scheduleWithFixedDelay(this::heartbeat, 5, 5, TimeUnit.SECONDS);
        try {
            while (true) {
                QsslStream.Outer o = QsslStream.readOuter(link.in, QsslStream.MAX_OUTER);
                if (o.type() != QsslStream.RECORD) throw new QsslStream.ProtocolException("握手后收到类型 " + o.type() + " 的外层帧");
                QsslStream.Frame f = rx.open(o.body(), null);
                lastRx = System.currentTimeMillis();
                handle(f);
                if (goaway != null) { close("对方关闭：" + Err.name(goaway.code) + " " + goaway.getMessage()); return; }
            }
        } catch (QsslStream.ProtocolException e) {
            close("协议错误：" + e.getMessage());
        } catch (java.io.EOFException e) {
            close(null);
        } catch (IOException e) {
            close(reason != null ? reason : "连接中断");
        } catch (RuntimeException e) {
            close("内部错误：" + e);
        } finally {
            beat.cancel(false);
            close(null);
        }
    }

    private void handle(QsslStream.Frame f) throws IOException {
        int id = f.stream();
        switch (f.type()) {
            case QsslStream.PING -> {
                if (f.payload().length != 8) throw new QsslStream.ProtocolException("PING 长度错误");
                reply(QsslStream.PONG, f.payload());
            }
            case QsslStream.PONG, QsslStream.REKEY -> { }
            case QsslStream.GOAWAY -> {
                Map<String, Object> m = Stream.parse(f.payload());
                goaway = new Err(num(m, "error"), String.valueOf(m.get("message")), num(m, "retryAfter"));
            }
            case QsslStream.OPEN -> onOpen(id, Stream.parse(f.payload()));
            case QsslStream.OPENED, QsslStream.RESET, QsslStream.DATA, QsslStream.EOF, QsslStream.WINDOW, QsslStream.CTRL -> {
                Stream s = streams.get(id);
                if (s == null) {
                    boolean peers = (id & 1) == (server ? 1 : 0);
                    if (id <= 0 || (peers ? id > lastPeer : id >= nextId.get())) throw new QsslStream.ProtocolException("流 " + id + " 不存在");
                    return;                                  // 刚结束的流上还在途的帧：忽略
                }
                switch (f.type()) {
                    case QsslStream.DATA -> s.onData(f.payload());
                    case QsslStream.EOF -> s.onEof();
                    case QsslStream.WINDOW -> s.onWindow(f.payload());
                    case QsslStream.CTRL -> s.onCtrlFrame(Stream.parse(f.payload()));
                    case QsslStream.OPENED -> { if (server) throw new QsslStream.ProtocolException("服务端收到 OPENED"); s.onOpened(Stream.parse(f.payload())); }
                    default -> { Map<String, Object> m = Stream.parse(f.payload()); s.onResetFrame(num(m, "error"), String.valueOf(m.get("message"))); }
                }
            }
            default -> throw new QsslStream.ProtocolException("未知的内层帧类型 " + f.type());
        }
    }

    private void onOpen(int id, Map<String, Object> req) throws IOException {
        if (opener == null || (id & 1) != (server ? 1 : 0) || id <= lastPeer) throw new QsslStream.ProtocolException("OPEN 的流号 " + id + " 无效");
        lastPeer = id;
        Stream s = new Stream(this, id);
        // 流结束后线程可能还卡在发送拒绝的回应：线程数单独限制
        if (handlers.incrementAndGet() > MAX_HANDLERS) { handlers.decrementAndGet(); close("对方不读取回应"); return; }
        boolean full = streams.size() >= MAX_STREAMS;
        if (!full) streams.put(id, s);
        Thread.ofVirtual().name("stream-" + id).start(() -> {
            try { if (full) throw new Err(Err.LIMIT, "并发流超过 " + MAX_STREAMS); opener.open(s, req); }
            catch (Err e) { s.reset(e.code, e.getMessage()); }
            catch (IllegalArgumentException e) { s.reset(Err.BAD_MESSAGE, e.getMessage()); }
            catch (Stream.Reset e) { /* 对方已中止 */ }
            catch (IOException e) { s.reset(Err.IO, e.getMessage()); }
            catch (Throwable e) { s.reset(Err.IO, "内部错误"); new qcc.gateway.Log("连接").warn("流处理异常：" + e); }
            finally { handlers.decrementAndGet(); }
        });
    }

    private static int num(Map<String, Object> m, String k) { return m.get(k) instanceof Long l ? (int) (long) l : 0; }

    // ═══ 心跳与关闭 ═══════════════════════════════════════════════

    private void heartbeat() {
        long now = System.currentTimeMillis();
        long since = sending;
        if (now - lastRx > DEAD_AFTER) close(DEAD_AFTER / 1000 + " 秒没有收到数据");
        else if (since > 0 && now - since > STALL_AFTER) close(STALL_AFTER / 1000 + " 秒没有发出数据，对方不读取");
        else if (now - Math.min(lastTx, lastRx) > PING_AFTER)
            reply(QsslStream.PING, new byte[8]);
    }

    public void close(String why) {
        synchronized (this) { if (closed) return; closed = true; reason = why; }
        link.close();
        for (Stream s : streams.values()) s.onResetFrame(Err.IO, "连接已断开");
        streams.clear();
        Runnable r = onClose;
        if (r != null) r.run();
    }
}

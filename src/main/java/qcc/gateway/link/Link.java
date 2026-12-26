package qcc.gateway.link;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/** 一条双向字节通道（TCP 或 Unix 套接字）。没有逐次读超时：用 {@link #deadline} 到点关闭。 */
public final class Link implements Closeable {
    static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "timer"); t.setDaemon(true); return t; });

    public final SocketChannel ch;
    public final DataInputStream in;
    public final OutputStream out;
    /** 真实来源 IP。 */
    public final String ip;

    public Link(SocketChannel ch, String ip) {
        this.ch = ch;
        this.ip = ip;
        this.in = new DataInputStream(new java.io.BufferedInputStream(Channels.newInputStream(ch), 64 * 1024));
        this.out = Channels.newOutputStream(ch);
    }

    /** 同一通道换上已知的来源 IP（沿用已缓冲的输入）。 */
    public Link(SocketChannel ch, DataInputStream in, String ip) { this.ch = ch; this.ip = ip; this.in = in; this.out = Channels.newOutputStream(ch); }

    /** 在同一通道上换一层承载（WebSocket）。 */
    Link(SocketChannel ch, DataInputStream in, OutputStream out, String ip) { this.ch = ch; this.in = in; this.out = out; this.ip = ip; }

    /** ms 之后关闭本通道；完成后对返回值 cancel(false)。 */
    public ScheduledFuture<?> deadline(long ms) { return TIMER.schedule(this::close, ms, TimeUnit.MILLISECONDS); }

    /** 限速用的来源键：IPv6 按 /64 归为一个来源。 */
    public static String ipKey(String ip) {
        if (ip.indexOf(':') < 0) return ip;
        try { byte[] b = java.net.InetAddress.getByName(ip).getAddress(); return java.util.HexFormat.of().formatHex(b, 0, Math.min(8, b.length)) + "/64"; }
        catch (java.net.UnknownHostException e) { return ip; }
    }

    @Override public void close() { try { ch.close(); } catch (IOException ignored) { } }
}

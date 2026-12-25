package qcc.gateway;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public final class Log {
    private static final DateTimeFormatter F = DateTimeFormatter.ofPattern("MM-dd HH:mm:ss.SSS");
    private final String tag;
    public Log(String tag) { this.tag = tag; }
    public void info(String s) { out(" ", s); }
    public void warn(String s) { out("!", s); }
    /** 来自网络的内容可能含控制字符：一律替换，防止伪造日志行。 */
    private void out(String lv, String s) {
        String line = F.format(LocalDateTime.now()) + " " + lv + " [" + tag + "] " + s.replaceAll("\\p{Cntrl}", "?");
        synchronized (System.out) { System.out.println(line); }
    }
}

package qcc.gateway;

import qcc.auth.crypto.Sha3;
import qcc.auth.json.Json;
import qcc.gateway.link.Stream;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;

/** 审计日志：每行一个 JSON，带序号 n 与前一行的哈希 prev —— 删改中间任何一行都能发现。安全邮件（Notifier）从这里取事件。 */
public final class Audit {
    private static final Log log = new Log("审计");
    private final Path file;
    private long n;
    private String prev = "";
    private java.util.function.Consumer<Map<String, Object>> listener;

    public Audit(Path file) throws IOException {
        this.file = file;
        Files.createDirectories(file.getParent());
        if (!Files.exists(file)) Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        List<String> all = Files.readAllLines(file);
        for (String l : all) if (!l.isBlank()) { n++; prev = Sha3.hashUtf8Hex(l); }
    }

    synchronized void listen(java.util.function.Consumer<Map<String, Object>> l) { listener = l; }

    public synchronized void write(String event, Object... kv) {
        Map<String, Object> m = Stream.map("n", ++n, "at", System.currentTimeMillis(), "event", event);
        m.putAll(Stream.map(kv));
        m.put("prev", prev);
        String line = Json.write(m);
        prev = Sha3.hashUtf8Hex(line);
        try { Files.write(file, (line + "\n").getBytes(StandardCharsets.UTF_8), StandardOpenOption.APPEND); }
        catch (IOException e) { log.warn("写审计日志失败：" + e.getMessage()); }
        if (listener != null) listener.accept(m);
        log.info(event + " " + Json.write(Stream.map(kv)));
    }

    /** 核对整条链；返回第一处不一致的行号，0 = 完整。 */
    public static long verify(Path file) throws IOException {
        String p = "";
        long i = 0;
        for (String l : Files.readAllLines(file)) {
            i++;
            Map<String, Object> m = qcc.auth.json.StrictJson.parseObject(l.getBytes(StandardCharsets.UTF_8));
            if (!Long.valueOf(i).equals(m.get("n")) || !p.equals(m.get("prev"))) return i;
            p = Sha3.hashUtf8Hex(l);
        }
        return 0;
    }
}

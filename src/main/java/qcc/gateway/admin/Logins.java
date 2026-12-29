package qcc.gateway.admin;

import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;
import qcc.gateway.Geo;
import qcc.gateway.Log;
import qcc.gateway.Notifier;
import qcc.gateway.link.Link;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 每张证书登录过的国家和网络，用来发现异地登录。只提醒，不拦截。 */
final class Logins {
    private static final Log log = new Log("登录");
    private static final int KEEP = 50;
    private final Path file;
    private final Map<String, List<String>> seen = new LinkedHashMap<>();

    Logins(Path file) {
        this.file = file;
        try { if (Files.exists(file)) StrictJson.parseObject(Files.readAllBytes(file)).forEach((k, v) -> { List<String> l = new ArrayList<>(); for (Object o : (List<?>) v) l.add((String) o); seen.put(k, l); }); }
        catch (IOException | RuntimeException e) { log.warn("读取登录来源失败，重新开始记录：" + e.getMessage()); }
    }

    /** country = 从没登录过的国家；ip = 国家见过，网络是新的；null = 见过，或这张证书第一次登录。 */
    synchronized String fresh(String addr, String ip) {
        String cc = Geo.code(ip), net = "ip:" + Link.ipKey(ip), c = "cc:" + cc;
        List<String> l = seen.computeIfAbsent(addr, k -> new ArrayList<>());
        boolean first = l.isEmpty(), newC = !cc.isEmpty() && !l.contains(c) && l.stream().anyMatch(x -> x.startsWith("cc:")), newN = !l.contains(net);
        if (newN || (!cc.isEmpty() && !l.contains(c))) {
            if (newN) l.add(net);
            if (!cc.isEmpty() && !l.contains(c)) l.add(c);
            // 国家一直保留，网络只留最近的
            while (l.size() > KEEP) { int i = 0; while (i < l.size() && l.get(i).startsWith("cc:")) i++; if (i == l.size()) break; l.remove(i); }
            Map<String, Object> m = new LinkedHashMap<>(seen);
            try { Notifier.write(file, Json.write(m) + "\n"); } catch (IOException e) { log.warn("保存登录来源失败：" + e.getMessage()); }
        }
        return first ? null : newC ? "country" : newN ? "ip" : null;
    }
}

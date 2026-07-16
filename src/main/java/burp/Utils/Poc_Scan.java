package burp.Utils;

import burp.PersistentHttpMessage;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import burp.Utils.analyzer.*;

public class Poc_Scan {
    /** 从配置加载的禁用 POC 类型集合（Finding 枚举名称）。为空 = 全部启用。 */
    private static volatile Set<String> disabledPocTypes = Collections.emptySet();

    /** 扩展总开关：false 时不进行任何探测和请求。 */
    private static volatile boolean masterEnabled = true;

    public static boolean isMasterEnabled() {
        return masterEnabled;
    }

    public static void setMasterEnabled(boolean enabled) {
        masterEnabled = enabled;
        DebugLog.debug("Poc_Scan: masterEnabled updated=" + enabled);
    }

    /** 主动扫描模式标记（ThreadLocal），主动扫描时不应用 POC 类型过滤。 */
    private static final ThreadLocal<Boolean> activeScanMode = ThreadLocal.withInitial(() -> false);

    /** 由 BurpExtender 注入配置，UI 或文件变更后调用。 */
    public static void setDisabledPocTypes(Set<String> types) {
        disabledPocTypes = types == null ? Collections.emptySet() : types;
        DebugLog.debug("Poc_Scan: disabledPocTypes updated=" + disabledPocTypes);
    }

    /** 检查指定 Finding 类型是否被配置禁用（发送请求前过滤）。主动扫描模式下始终返回 false。 */
    private static boolean isFindingDisabled(Poc_Scan.Finding finding) {
        if (activeScanMode.get()) return false;
        return finding != null && disabledPocTypes.contains(finding.name());
    }

    /**
     * 根据请求方法和路径推断对应的 Finding 类型，若被配置禁用则返回 true。
     * 用于在发送 POC 请求前提前跳过，减少不必要的请求。
     * 主动扫描模式下始终返回 false。
     */
    private static boolean isPocDisabledByConfig(String method, String originalPath) {
        if (activeScanMode.get()) return false;
        if (disabledPocTypes.isEmpty()) return false;
        String normPath = normalizeRequestPath(originalPath);
        if ("PUT".equals(method)) return disabledPocTypes.contains(Finding.BUCKET_PUT_UPLOAD.name());
        if (normPath.startsWith("/?acl")) return disabledPocTypes.contains(Finding.BUCKET_ACL.name());
        if (normPath.startsWith("/?policy")) return disabledPocTypes.contains(Finding.BUCKET_POLICY.name());
        if ("GET".equals(method) && ("/".equals(normPath) || normPath.contains("list-type")))
            return disabledPocTypes.contains(Finding.BUCKET_LIST.name());
        return false;
    }

    // 去重：使用统一的 ScanDedup 工具类管理多个 TTL 缓存
    private static final ScanDedup scannedTargets = new ScanDedup(6L * 60L * 60L * 1000L);
    private static final ScanDedup pocAttempts = new ScanDedup(6L * 60L * 60L * 1000L);
    private static final ScanDedup parseAttempts = new ScanDedup(6L * 60L * 60L * 1000L);
    private static final ScanDedup putUploadAttempts = new ScanDedup(6L * 60L * 60L * 1000L);
    private static final ScanDedup putUploadFindings = new ScanDedup(6L * 60L * 60L * 1000L);
    /** 根目录(/)已确认可上传的 host 集合，跨扫描复用，避免重复 PUT 探测。 */
    private static final Set<String> putRootConfirmed = ConcurrentHashMap.newKeySet();

    // ====== Parent-skip logic: 同一父目录下 N 个子目录 PUT 均失败，则跳过该父目录 ======
    /** 同一父目录下允许多少个子目录失败后跳过父目录。 */
    private static final int PUT_PARENT_SKIP_THRESHOLD = 3;
    /** parentHostKey -> child prefixes that have been tested and failed. */
    private static final Map<String, Set<String>> putFailedChildren = new ConcurrentHashMap<>();
    /** parentHostKey -> skip parent. */
    private static final Set<String> putParentSkipped = ConcurrentHashMap.newKeySet();

    // ====== POC parent-skip: 同一一级目录下 N 个不同二级子目录均已发送 POC，则跳过该一级目录 ======
    /** 同一一级目录下允许多少个不同二级子目录后跳过父级。 */
    private static final int POC_PARENT_SKIP_THRESHOLD = 3;
    /** parentKey (level1+pocType) -> level2 child dirs that have been attempted. */
    private static final Map<String, Set<String>> pocAttemptedChildren = new ConcurrentHashMap<>();
    /** parentKey -> skip all children of this parent for this POC type. */
    private static final Set<String> pocParentSkipped = ConcurrentHashMap.newKeySet();

    // ====== Dirty file probe: 脏路径清理后探测 404，多次 404 则跳过该父目录 ======
    /** 同一父目录下允许多少个脏文件清理后 404 后跳过父级。 */
    private static final int DIRTY_FILE_404_THRESHOLD = 3;
    /** parentKey -> clean file paths that were probed and got 404. */
    private static final Map<String, Set<String>> dirtyFileProbed404 = new ConcurrentHashMap<>();
    /** parentKey -> skip parent for dirty file probes. */
    private static final Set<String> dirtyFileParentSkipped = ConcurrentHashMap.newKeySet();

    /** 获取前缀的父目录。例: /a/b/c/ -> /a/b/  , /a/ -> /  , / -> null */
    private static String parentDirPrefix(String prefix) {
        String p = normalizePutPrefix(prefix);
        if (p == null || "/".equals(p)) return null;
        String trimmed = p.substring(0, p.length() - 1);
        int idx = trimmed.lastIndexOf('/');
        if (idx < 0) return null;
        if (idx == 0) return "/";
        return trimmed.substring(0, idx + 1);
    }

    /** 记录一次 PUT 失败（子目录不可写），若同父目录下失败数 >= 阈值则标记跳过父目录。 */
    private static void recordPutFailure(String host, int port, StorageProvider provider, String prefix) {
        String parent = parentDirPrefix(prefix);
        if (parent == null) return;
        String hostKey = buildPutUploadKey(host, port, provider, parent);
        String childKey = normalizePutPrefix(prefix);
        Set<String> children = putFailedChildren.computeIfAbsent(hostKey, k -> ConcurrentHashMap.newKeySet());
        children.add(childKey);
        if (children.size() >= PUT_PARENT_SKIP_THRESHOLD) {
            putParentSkipped.add(hostKey);
            DebugLog.debug("PUT(parent skip): parent=" + parent + " host=" + host +
                    " skipped (" + children.size() + " failed children)");
        }
    }

    /** 检查此前缀的父目录是否已被标记跳过。 */
    private static boolean shouldSkipParentPrefix(String host, int port, StorageProvider provider, String prefix) {
        String parent = parentDirPrefix(prefix);
        if (parent == null) return false;
        String hostKey = buildPutUploadKey(host, port, provider, parent);
        return putParentSkipped.contains(hostKey);
    }

    /**
     * PUT 返回 2xx 但无 ETag 证据时，用 GET 确认文件是否真实存在。
     * GET 返回 200/206 说明文件已存储，可确认上传成功。
     */
    private static boolean verifyPutByGet(
            MontoyaApi api,
            String hostName, int targetPort, boolean useHttps,
            String requestPath, String originalRefererOrNull,
            String expectedBodyContent) {
        String getRequestStr = "GET " + requestPath + " HTTP/1.1";
        String getRequestString;
        if (originalRefererOrNull != null) {
            getRequestString = buildRequestString(getRequestStr, hostName, originalRefererOrNull);
        } else {
            getRequestString = buildRequestString(getRequestStr, hostName);
        }
        HttpRequestResponse getResponse = sendHttpRequest(api, hostName, targetPort, useHttps, getRequestString, "");
        if (getResponse != null && getResponse.response() != null) {
            int getCode = getResponse.response().statusCode();
            if (getCode != 200 && getCode != 206) return false;
            // 进一步验证：GET 响应体必须包含我们 PUT 上传的内容
            // 避免 ESA 等边缘网关对所有路径统一返回 200 的误报
            if (expectedBodyContent != null && !expectedBodyContent.isEmpty()) {
                String fullResponse = getResponse.response().toString();
                return fullResponse.contains(expectedBodyContent);
            }
            return true;
        }
        return false;
    }

    // When extracting a bucket prefix from a URL path, use up to N path segments
    private static final int BUCKET_PREFIX_SEGMENTS = 2; // e.g. /resource/icon -> resource/icon

    private static boolean shouldSkipScannedTarget(String key) {
        return !scannedTargets.trySubmit(key);
    }

    private static boolean shouldSkipPocAttempt(String host, int port, StorageProvider provider, String method, String path) {
        String key = buildPocAttemptKey(host, port, provider, method, normalizeRequestPath(path));
        return !pocAttempts.trySubmit(key);
    }

    private static boolean shouldSkipParseAttempt(String host, int port, StorageProvider provider, String filePath) {
        String key = buildParseAttemptKey(host, port, provider, filePath);
        return !parseAttempts.trySubmit(key);
    }

    private static boolean shouldSkipPutUploadAttempt(String host, int port, StorageProvider provider, String prefix) {
        String key = buildPutUploadKey(host, port, provider, prefix);
        return !putUploadAttempts.trySubmit(key);
    }

    private static boolean shouldSkipPutUploadFinding(String host, int port, StorageProvider provider, String prefix) {
        String key = buildPutUploadKey(host, port, provider, prefix);
        return !putUploadFindings.trySubmit(key);
    }

    private static String buildPutUploadKey(String host, int port, StorageProvider provider, String prefix) {
        String normalizedPrefix = normalizePutPrefix(prefix);
        return String.valueOf(host).toLowerCase(Locale.ROOT) + ":" + port + ":" + provider + ":PUT:" + normalizedPrefix;
    }

    private static String buildPocAttemptKey(String host, int port, StorageProvider provider, String method, String path) {
        String pocType = "/";
        int queryIdx = path.indexOf('?');
        if (queryIdx >= 0) {
            pocType = path.substring(queryIdx); // 包含 ? 及后续 query
        }
        // 提取二级目录（前 2 个路径段）作为 key 的一部分
        // 同一 host 下不同二级目录（如 teams/2026 vs teams/2025）分别测试
        String pathOnly = queryIdx >= 0 ? path.substring(0, queryIdx) : path;
        String level2Dir = extractLevel2Dir(pathOnly);
        return String.valueOf(host).toLowerCase(Locale.ROOT) + ":" + port + ":" + provider + ":" +
                String.valueOf(method).toUpperCase(Locale.ROOT) + ":" + level2Dir + ":" + pocType;
    }

    private static String buildParseAttemptKey(String host, int port, StorageProvider provider, String filePath) {
        String normalizedPath = normalizeRequestPath(filePath);
        int queryIndex = normalizedPath.indexOf('?');
        if (queryIndex >= 0) {
            normalizedPath = normalizedPath.substring(0, queryIndex);
        }
        // 解析漏洞是 bucket 级别配置，同一父目录下所有文件结果一致。
        // 用第一级目录名做 key，而非扩展名，避免同一目录不同扩展名重复发送。
        String parentDir = extractParentDir(normalizedPath);
        if (parentDir == null || parentDir.isEmpty()) {
            parentDir = "/";
        }
        return String.valueOf(host).toLowerCase(Locale.ROOT) + ":" + port + ":" + provider + ":PARSE:" + parentDir;
    }

    private static String normalizeRequestPath(String path) {
        String p = path == null || path.trim().isEmpty() ? "/" : path.trim();
        if (!p.startsWith("/")) p = "/" + p;
        return p;
    }

    /** 清理候选 host 字符串：去除数据分隔符（^）、路径等非 host 内容，仅保留纯 host:port。 */
    private static String sanitizeHostString(String raw) {
        if (raw == null || raw.trim().isEmpty()) return null;
        String s = raw.trim();
        // 去除 ^ 及之后的内容（数据字段分隔符残留）
        int caret = s.indexOf('^');
        if (caret >= 0) {
            s = s.substring(0, caret).trim();
        }
        if (s.isEmpty()) return null;
        // 尝试解析为 URL，提取 host
        try {
            URL u = new URL(s);
            String host = u.getHost();
            int p = u.getPort();
            if (host != null && !host.isEmpty()) {
                return p > 0 ? host + ":" + p : host;
            }
        } catch (MalformedURLException e) {
            // 不是完整 URL，继续向下处理
        }
        // 不是完整 URL，可能是 host:port/path?query#fragment 格式
        // 依次去掉路径、query、fragment
        int slash = s.indexOf('/');
        if (slash >= 0) {
            s = s.substring(0, slash).trim();
        } else {
            // 无斜杠时仍可能有 ? 或 #（如 host:port?x 或 host#x）
            int qm = s.indexOf('?');
            if (qm >= 0) s = s.substring(0, qm).trim();
            int hash = s.indexOf('#');
            if (hash >= 0) s = s.substring(0, hash).trim();
        }
        if (s.isEmpty()) return null;
        // 验证 host[:port] 格式：无空格/tab 等非法字符
        if (s.contains(" ") || s.contains("\t")) return null;
        // 验证 port 部分（如有）必须是有效数字
        int colon = s.lastIndexOf(':');
        if (colon >= 0) {
            String portStr = s.substring(colon + 1);
            if (portStr.isEmpty()) return null;
            try {
                Integer.parseInt(portStr);
            } catch (NumberFormatException e) {
                return null; // port 不是有效数字，拒绝
            }
        }
        return s;
    }

    /** 清理路径中的垃圾字符（^、空格、Tab 等），仅保留纯路径。清理失败返回 null。 */
    private static String sanitizePath(String path) {
        if (path == null || path.trim().isEmpty()) return null;
        String s = path.trim();
        int caret = s.indexOf('^');
        if (caret >= 0) {
            s = s.substring(0, caret).trim();
        }
        return s.isEmpty() ? null : s;
    }

    /** 验证文件扩展名合法性：1~10 位字母数字。不合法则跳过解析漏洞等文件相关检测。 */
    private static boolean isValidExtension(String ext) {
        if (ext == null || ext.isEmpty() || ext.length() > 10) return false;
        for (int i = 0; i < ext.length(); i++) {
            char c = ext.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
                return false;
            }
        }
        return true;
    }

    /** 检测路径末段是否包含 .。若包含则视为文件路径（如 .gif、.svga、.png 等），否则视为目录。 */
    private static boolean isFilePath(String path) {
        if (path == null || path.isEmpty() || "/".equals(path)) return false;
        String trimmed = path;
        if (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        int lastSlash = trimmed.lastIndexOf('/');
        String lastSegment = lastSlash >= 0 ? trimmed.substring(lastSlash + 1) : trimmed;
        return lastSegment.contains(".");
    }

    // ====== POC 父目录跳过辅助方法 ======

    /** 从路径中提取前 2 个非空路径段。例 /teams/2026/xxx -> teams/2026 */
    private static String extractLevel2Dir(String pathOnly) {
        if (pathOnly == null || pathOnly.isEmpty() || "/".equals(pathOnly)) return "/";
        String[] segments = pathOnly.split("/");
        java.util.List<String> nonEmpty = new java.util.ArrayList<>();
        for (String s : segments) {
            if (!s.isEmpty()) nonEmpty.add(s);
        }
        if (nonEmpty.isEmpty()) return "/";
        int take = Math.min(nonEmpty.size(), 2);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < take; i++) {
            if (sb.length() > 0) sb.append('/');
            sb.append(nonEmpty.get(i));
        }
        return sb.toString();
    }

    /** 从路径中提取第一级目录（第一个非空路径段）。例 /teams/2026/xxx -> teams。无目录返回 null。 */
    private static String extractParentDir(String pathOnly) {
        if (pathOnly == null || pathOnly.isEmpty() || "/".equals(pathOnly)) return null;
        String[] segments = pathOnly.split("/");
        for (String s : segments) {
            if (!s.isEmpty()) return s;
        }
        return null;
    }

    /** 构建 POC 父级 skey（level1 + pocType）。 */
    private static String buildPocParentKey(String host, int port, StorageProvider provider, String method, String level1Dir, String pocType) {
        return String.valueOf(host).toLowerCase(Locale.ROOT) + ":" + port + ":" + provider + ":" +
                String.valueOf(method).toUpperCase(Locale.ROOT) + ":" + level1Dir + ":" + pocType;
    }

    /** 检查一级目录是否已被跳过（其下已有 N 个不同二级子目录扫描过）。 */
    private static boolean shouldSkipPocByParent(String host, int port, StorageProvider provider, String method, String requestPath) {
        int queryIdx = requestPath.indexOf('?');
        String pathOnly = queryIdx >= 0 ? requestPath.substring(0, queryIdx) : requestPath;
        String pocType = queryIdx >= 0 ? requestPath.substring(queryIdx) : "/";
        String level1Dir = extractParentDir(pathOnly);
        if (level1Dir == null) return false;
        String parentKey = buildPocParentKey(host, port, provider, method, level1Dir, pocType);
        return pocParentSkipped.contains(parentKey);
    }

    /** 记录一次 POC 尝试到父级计数器。同一父级下达到阈值后标记该父级跳过。 */
    private static void recordPocAttempt(String host, int port, StorageProvider provider, String method, String requestPath) {
        int queryIdx = requestPath.indexOf('?');
        String pathOnly = queryIdx >= 0 ? requestPath.substring(0, queryIdx) : requestPath;
        String pocType = queryIdx >= 0 ? requestPath.substring(queryIdx) : "/";
        String level1Dir = extractParentDir(pathOnly);
        if (level1Dir == null) return;
        String level2Dir = extractLevel2Dir(pathOnly);
        String parentKey = buildPocParentKey(host, port, provider, method, level1Dir, pocType);
        Set<String> children = pocAttemptedChildren.computeIfAbsent(parentKey, k -> ConcurrentHashMap.newKeySet());
        children.add(level2Dir);
        if (children.size() >= POC_PARENT_SKIP_THRESHOLD) {
            pocParentSkipped.add(parentKey);
            DebugLog.debug("POC(parent skip): parent=" + level1Dir + " host=" + host +
                    " skipped (" + children.size() + " children for " + pocType + ")");
        }
    }

    private static String normalizePutPrefix(String prefix) {
        String p = prefix == null || prefix.trim().isEmpty() ? "/" : prefix.trim();
        if (!p.startsWith("/")) p = "/" + p;
        if (!p.endsWith("/")) p = p + "/";
        return p;
    }

    // ====== 脏文件清理探测辅助方法 ======

    /** 构建脏文件探测的父目录 key，用于 404 跟踪。 */
    private static String buildDirtyFile404Key(String host, int port, String parentDir) {
        return String.valueOf(host).toLowerCase(Locale.ROOT) + ":" + port + ":DIRTY404:" + parentDir;
    }

    /** 检查父目录是否因脏文件探测多次 404 已被跳过。 */
    private static boolean shouldSkipDirtyFileParent(String host, int port, String parentDir) {
        if (parentDir == null) return false;
        return dirtyFileParentSkipped.contains(buildDirtyFile404Key(host, port, parentDir));
    }

    /** 记录一次脏文件清理后的 404 探测，达到阈值则跳过父目录。 */
    private static void recordDirtyFile404(String host, int port, String parentDir, String cleanPath) {
        if (parentDir == null) return;
        String key = buildDirtyFile404Key(host, port, parentDir);
        Set<String> children = dirtyFileProbed404.computeIfAbsent(key, k -> ConcurrentHashMap.newKeySet());
        children.add(cleanPath);
        if (children.size() >= DIRTY_FILE_404_THRESHOLD) {
            dirtyFileParentSkipped.add(key);
            DebugLog.debug("DIRTY404(skip parent): parent=" + parentDir + " host=" + host +
                    " skipped (" + children.size() + " dirty file 404s)");
        }
    }

    /** 对清理后的路径发送一次轻量 GET（Range: 0-0），探测文件是否存在。 */
    private static boolean probeCleanFilePath(
            MontoyaApi api,
            String host, int port, boolean useHttps, String cleanPath) {
        try {
            if (isHostUnreachableBlocked(host)) return false;
            if (!allowHostRequest(host)) return false;
            HttpService svc = HttpService.httpService(host, port, useHttps);
            String req = "GET " + cleanPath + " HTTP/1.1\r\n" +
                    "Host: " + host + "\r\n" +
                    "Range: bytes=0-0\r\n" +
                    "Content-Type: text/html\r\n" +
                    "Connection: close\r\n\r\n";
            HttpRequest httpRequest = HttpRequest.httpRequest(svc, ByteArray.byteArray(req.getBytes(StandardCharsets.ISO_8859_1)));
            HttpRequestResponse rr = api.http().sendRequest(httpRequest);
            if (rr == null || rr.response() == null) {
                recordReachability(host, false);
                return false;
            }
            recordReachability(host, true);
            int code = rr.response().statusCode();
            return code >= 200 && code < 400;
        } catch (Throwable t) {
            recordReachability(host, false);
            return false;
        }
    }

    /** Cache for host -> detected storage profile (evidence-driven). */
    private static final long PROFILE_CACHE_TTL_MS = 6L * 60L * 60L * 1000L; // 6 hours
    private static final Map<String, TimedProfile> profileCache = new ConcurrentHashMap<>();

    private static final int UNREACHABLE_SKIP_THRESHOLD = 3;
    private static final long UNREACHABLE_FAILURE_TTL_MS = 30L * 60L * 1000L; // 30 minutes
    private static final Map<String, ReachabilityState> unreachableCounts = new ConcurrentHashMap<>();

    // ====== Per-host request rate limiting (sliding window) ======
    /** 每个 host 在时间窗口内允许的最大 POC 请求数。 */
    private static final int MAX_REQUESTS_PER_HOST = 540;
    /** 滑动窗口大小（毫秒）。 */
    private static final long RATE_WINDOW_MS = 60_000L; // 1 minute

    private static final class HostRequestCounter {
        final AtomicInteger count = new AtomicInteger(0);
        final AtomicLong windowStart = new AtomicLong(System.currentTimeMillis());
    }

    private static final Map<String, HostRequestCounter> hostRateCounters = new ConcurrentHashMap<>();

    /**
     * 检查并递增指定 host 的请求计数。
     * 若在滑动窗口内未超过上限则允许通过，否则返回 false。
     */
    private static boolean allowHostRequest(String hostName) {
        if (hostName == null || hostName.trim().isEmpty()) return false;
        String key = hostName.trim().toLowerCase(Locale.ROOT);
        long now = System.currentTimeMillis();
        HostRequestCounter c = hostRateCounters.computeIfAbsent(key, k -> new HostRequestCounter());
        long start = c.windowStart.get();
        if ((now - start) > RATE_WINDOW_MS) {
            if (c.windowStart.compareAndSet(start, now)) {
                c.count.set(0);
            }
        }
        return c.count.incrementAndGet() <= MAX_REQUESTS_PER_HOST;
    }

    private static final class TimedProfile {
        final StorageProfile profile;
        final long cachedAt;

        TimedProfile(StorageProfile profile, long cachedAt) {
            this.profile = profile;
            this.cachedAt = cachedAt;
        }
    }

    private static final class ReachabilityState {
        final int failures;
        final long lastFailureAt;

        ReachabilityState(int failures, long lastFailureAt) {
            this.failures = failures;
            this.lastFailureAt = lastFailureAt;
        }
    }

    private static String normalizeProfileKey(String hostName) {
        if (hostName == null) return null;
        String key = hostName.trim().toLowerCase(Locale.ROOT);
        return key.isEmpty() ? null : key;
    }

    private static String extractBucketPrefixFromUrl(String fullUrl, int segments) {
        if (fullUrl == null || fullUrl.isEmpty() || segments <= 0) return null;
        try {
            URL u = new URL(fullUrl);
            String path = u.getPath();
            if (path == null || path.isEmpty() || "/".equals(path)) return null;
            // trim leading/trailing slashes
            if (path.startsWith("/")) path = path.substring(1);
            while (path.endsWith("/")) path = path.substring(0, path.length() - 1);
            if (path.isEmpty()) return null;
            String[] parts = path.split("/");
            int use = Math.min(parts.length, segments);
            if (use <= 0) return null;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < use; i++) {
                if (parts[i] == null || parts[i].isEmpty()) break;
                if (sb.length() > 0) sb.append('/');
                sb.append(parts[i]);
            }
            String prefix = sb.toString().trim();
            return prefix.isEmpty() ? null : prefix;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static StorageProfile getCachedProfile(String hostName) {
        String key = normalizeProfileKey(hostName);
        if (key == null) {
            return null;
        }
        TimedProfile entry = profileCache.get(key);
        if (entry == null) {
            return null;
        }
        long now = System.currentTimeMillis();
        if ((now - entry.cachedAt) >= PROFILE_CACHE_TTL_MS) {
            profileCache.remove(key);
            return null;
        }
        return entry.profile;
    }

    private static void putCachedProfile(String hostName, StorageProfile profile) {
        String key = normalizeProfileKey(hostName);
        if (key == null) {
            return;
        }
        profileCache.put(key, new TimedProfile(profile, System.currentTimeMillis()));
    }

    /** Analyzer registry for multi-cloud detection. */
    private static final AnalyzerRegistry ANALYZERS = new AnalyzerRegistry();

    private static final String HOST_HEADER = "\r\nHost: ";
    private static final String USER_AGENT_HEADER = "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.70 Safari/537.36";
    private static final String SEC_CH_UA_PLATFORM_HEADER = "\r\nSec-Ch-Ua-Platform: \"Windows\"";
    private static final String CONTENT_TYPE_HEADER = "\r\nContent-Type: text/html";
    private static final String CACHE_CONTROL_HEADER = "\r\nCache-Control: no-cache";
    private static final String CONNECTION_HEADER = "\r\nConnection: keep-alive";
    private static final String REFERER_HEADER_PREFIX = "\r\nReferer: ";

    private static final ThreadLocal<List<String>> pathsHolder = new ThreadLocal<List<String>>() {
        @Override
        protected List<String> initialValue() {
            return new ArrayList<>();
        }
    };

    
    // 扫描命中状态：同一类漏洞命中一次即可停止同类后续探测
    /** Standardized findings across analyzers. */
    public static enum Finding {
        BUCKET_LIST,         // Bucket遍历
        BUCKET_ACL,          // Bucket ACL可读
        BUCKET_POLICY,       // Bucket 权限策略为允许
        BUCKET_TAKEOVER,     // Bucket可接管
        BUCKET_PARSE,        // 存储桶解析漏洞（文件URL）
        BUCKET_PUT_UPLOAD    // Bucket文件上传
    }

    private static boolean shouldSkipByFinding(String method, String originalPath, EnumSet<Finding> found) {
        // 优先检查配置禁用
        if (isPocDisabledByConfig(method, originalPath)) {
            DebugLog.debug("POC disabled by config: method=" + method + ", path=" + originalPath);
            return true;
        }
        if (found == null) return false;
        if ("GET".equals(method) && "/".equals(originalPath) && (found.contains(Finding.BUCKET_LIST) || found.contains(Finding.BUCKET_TAKEOVER))) {
            return true;
        }
        if ("GET".equals(method) && originalPath.startsWith("/?acl") && found.contains(Finding.BUCKET_ACL)) {
            return true;
        }
        if ("GET".equals(method) && originalPath.startsWith("/?policy") && found.contains(Finding.BUCKET_POLICY)) {
            return true;
        }
        if ("PUT".equals(method) && found.contains(Finding.BUCKET_PUT_UPLOAD)) {
            return true;
        }
        return false;
    }


/** Map Date_tidy Cloud_* key to StorageProfile (provider/kind). */
private static StorageProfile profileFromCloudKey(String cloudKey) {
    if (cloudKey == null) return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "cloudKey null");
    switch (cloudKey) {
        case Date_tidy.Cloud_Alibaba:
            return new StorageProfile(StorageProvider.ALIBABA_OSS, StorageKind.OSS, "date_tidy key");
        case Date_tidy.Cloud_TengXun:
            return new StorageProfile(StorageProvider.TENCENT_COS, StorageKind.S3, "date_tidy key");
        case Date_tidy.Cloud_HuaWei:
            return new StorageProfile(StorageProvider.HUAWEI_OBS, StorageKind.S3, "date_tidy key");
        case Date_tidy.Cloud_AWS:
            return new StorageProfile(StorageProvider.AWS_S3, StorageKind.S3, "date_tidy key");
        case Date_tidy.Cloud_CTYUN:
            return new StorageProfile(StorageProvider.CTYUN_ZOS, StorageKind.S3, "date_tidy key");
        case Date_tidy.Cloud_JDCloud:
            return new StorageProfile(StorageProvider.JDCLOUD_OSS, StorageKind.S3, "date_tidy key");
        case Date_tidy.Cloud_Qnm:
            return new StorageProfile(StorageProvider.QINIU, StorageKind.UNKNOWN, "date_tidy key");
        default:
            return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "unknown cloudKey");
    }
}


/**
     * 被动扫描方法，基于代理流量进行漏洞检测
     */
    public static List<RequestResponseWrapper> buildHttpServiceFromUrl(
            MontoyaApi api,
            HashMap<String, ArrayList<String>> couldHashMap,
            HttpRequestResponse messageInfo,
            String fullUrl) {

        List<RequestResponseWrapper> results = new ArrayList<>();
        if (!masterEnabled) {
            DebugLog.debug("buildHttpServiceFromUrl: master disabled, skip url=" + fullUrl);
            return results;
        }

        // --- Scan summary (for explainable findings=0 cases) ---
        int candidatesTotal = 0;
        int storageSupported = 0;
        int skippedNotStorage = 0;
        int skippedNoAnalyzer = 0;
        int skippedDedupe = 0;
        int pocsSent = 0;
        int responsesOk = 0;
        int vulnFindings = 0;
        List<String> currentPocList = new ArrayList<>();
        final String scanId = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        DebugLog.setContext("scan:" + scanId);
        DebugLog.debug("buildHttpServiceFromUrl: sourceFullUrl=" + fullUrl);
        try {
            DebugLog.debug("buildHttpServiceFromUrl: messageInfo.url=" + (messageInfo != null && messageInfo.request() != null ? messageInfo.request().url() : null));
        } catch (Exception ignore) {}
        String modifiedUrl = null;
        String fileProbePath = null; // when fullUrl points to a file, probe this path to collect headers
        List<String> pathsAll = pathsHolder.get();
        pathsAll.clear(); // 清空之前的数据
        String putSeedPath = null; // PUT 前缀策略的“已发现路径种子”（目录优先）
        String originalReferer = extractOriginalReferer(messageInfo);
        if (originalReferer != null && !originalReferer.isEmpty()) {
            DebugLog.debug("buildHttpServiceFromUrl: originalReferer=" + originalReferer);
        }

        // 解析完整URL
        String basePath = "/"; // 默认基础路径
        boolean isTargetFileUrl = false; // 标记是否为文件URL
        String hostName = "";
        int port = 443;
        boolean useHttps = true;
        
        try {
            if (fullUrl != null && !fullUrl.isEmpty()) {
                URL urlObj = new URL(fullUrl);
                basePath = urlObj.getPath();
                hostName = urlObj.getHost();
                port = urlObj.getPort();
                port = (port == -1) ? urlObj.getDefaultPort() : port;
                useHttps = "https".equalsIgnoreCase(urlObj.getProtocol());
                
                // 检查是否为文件URL（末段路径包含 . 视为文件）
                isTargetFileUrl = isFilePath(basePath);

                // 保存原始路径，检测是否需要脏文件清理探测
                String rawBasePath = basePath;

                // 目录路径也需要消毒（去掉 ^ 等垃圾字符）
                String cleanBase = sanitizePath(basePath);
                if (cleanBase == null) cleanBase = "/";
                basePath = cleanBase;

                // 脏文件探测：原始路径经消毒后变化，且是文件路径
                boolean skipParseVuln = false;
                if (isTargetFileUrl && !rawBasePath.equals(basePath) && !"/".equals(rawBasePath)) {
                    // 先检查父目录是否已被跳过
                    int lastSlashIdx = basePath.lastIndexOf('/');
                    String parentDir = lastSlashIdx > 0 ? basePath.substring(0, lastSlashIdx + 1) : "/";
                    if (shouldSkipDirtyFileParent(hostName, port, parentDir)) {
                        DebugLog.debug("DirtyFile(parent skip): dir=" + parentDir + " host=" + hostName);
                        skipParseVuln = true;
                    } else {
                        // 探测清理后的路径
                        DebugLog.debug("DirtyFile(probe): clean path=" + basePath + " host=" + hostName);
                        boolean fileFound = probeCleanFilePath(api, hostName, port, useHttps, basePath);
                        if (!fileFound) {
                            skipParseVuln = true;
                            recordDirtyFile404(hostName, port, parentDir, basePath);
                            DebugLog.debug("DirtyFile(404): clean path=" + basePath + " host=" + hostName);
                        } else {
                            DebugLog.debug("DirtyFile(200): clean path=" + basePath + " host=" + hostName + " -> proceed");
                        }
                    }
                }

                if (isTargetFileUrl && !skipParseVuln) {
                    // 定义poc (存储桶解析漏洞专用)
                    String newParam = "response-content-type=text/html";

                    // ⚠️ 重要：不要只用 basePath 拼接。basePath 不包含原始 query，
                    // 否则会出现 "/path.png&response-content-type=..." 这种错误请求。
                    // 这里使用 urlObj.getFile()（包含 path + query）来保持一致性。
                    String filePart = urlObj.getFile(); // "/path" or "/path?a=b"
                    if (filePart == null || filePart.isEmpty()) {
                        filePart = basePath;
                    }
                    String sep;
                    if (filePart.contains("?")) {
                        sep = (filePart.endsWith("?") || filePart.endsWith("&")) ? "" : "&";
                    } else {
                        sep = "?";
                    }
                    modifiedUrl = filePart + sep + newParam;
                    fileProbePath = filePart; // include path+query for targeted probe
                    // 对于文件URL，提取目录路径用于其他测试
                    int lastSlashIndex = basePath.lastIndexOf('/');
                    if (lastSlashIndex > 0) {
                        // 提取目录路径
                        String directoryPath = basePath.substring(0, lastSlashIndex + 1);
                        pathsAll.addAll(extractPaths(directoryPath, true));
                        putSeedPath = directoryPath;
                    } else {
                        pathsAll.add("/");
                        putSeedPath = "/";
                    }
                } else if (isTargetFileUrl) {
                    // 脏文件路径（消毒后探测404）：取父目录用于其他POC，不走解析漏洞
                    int lastSlashIndex = basePath.lastIndexOf('/');
                    if (lastSlashIndex > 0) {
                        String directoryPath = basePath.substring(0, lastSlashIndex + 1);
                        pathsAll.addAll(extractPaths(directoryPath, true));
                        putSeedPath = directoryPath;
                    } else {
                        pathsAll.add("/");
                        putSeedPath = "/";
                    }
                } else {
                    //将路径进行全量组合
                    if (!basePath.equals("/") && !basePath.isEmpty()){
                        pathsAll.addAll(extractPaths(basePath, true));
                        putSeedPath = basePath;
                    } else {
                        putSeedPath = "/";
                    }
                }
            }
        } catch (MalformedURLException e) {
            // URL解析失败，使用默认值
        }

        // === 早期去重：URL 解析后立即检查，避免并发时重复发送探测请求 ===
        if (hostName != null && !hostName.isEmpty() && port > 0) {
            String earlyKey = hostName + ":" + port;
            if (!scannedTargets.trySubmit(earlyKey)) {
                DebugLog.debug("buildHttpServiceFromUrl: early dedupe on " + earlyKey + " (url=" + fullUrl + ")");
                return results;
            }
        }

        // 为本次扫描生成随机 PUT 文件名（避免覆盖）。前缀由策略决定。
        PutPlan putPlan = PutPlan.newRandom();
        currentPocList.add("PUT /" + putPlan.fileName + " HTTP/1.1");

        // PUT 前缀列表：复用已发现目录，倒序向上，包含根目录。
        DebugLog.debug("PUT strategy: seedPath=" + putSeedPath + ", randomFile=" + putPlan.fileName);
        final List<String> putPrefixes = PutPrefixStrategy.build(putSeedPath, true);
        // 改为根目录优先探测（快速失败），避免对不可写桶逐层浪费请求
        java.util.Collections.reverse(putPrefixes);
        DebugLog.debug("PUT strategy: prefixes(count)=" + putPrefixes.size() + " top=" + (putPrefixes.isEmpty() ? "" : putPrefixes.get(0)));

        // 仅当 modifiedUrl 有效时添加
        if (modifiedUrl != null && !modifiedUrl.trim().isEmpty()) {
            currentPocList.add("GET " + modifiedUrl + " HTTP/1.1");
        }

        // --- Evidence-driven scanning pipeline ---
        // Step A: collect unique candidate hosts (flatten all extracted provider keys)
        LinkedHashSet<String> candidateHosts = new LinkedHashSet<>();
        if (couldHashMap != null) {
            for (Map.Entry<String, ArrayList<String>> e : couldHashMap.entrySet()) {
                ArrayList<String> hosts = e.getValue();
                if (hosts == null) continue;
                for (String h : hosts) {
                    if (h == null || h.trim().isEmpty()) continue;
                    String clean = sanitizeHostString(h);
                    if (clean != null) {
                        candidateHosts.add(clean);
                    } else {
                        DebugLog.debug("Gate(sanitize): discarded dirty host string=" + h);
                    }
                }
            }
        }

        // Step B: always consider the source host itself (prefer proxy response headers; otherwise pre-probe for evidence)
        List<String> sourceRespHeaders = Collections.emptyList();
        String sourceEvidence = "none";
        try {
            if (messageInfo != null && messageInfo.response() != null) {
                var respHeaders = messageInfo.response().headers();
                if (respHeaders != null) {
                    sourceRespHeaders = respHeaders.stream()
                            .map(h -> h.name() + ": " + h.value())
                            .collect(Collectors.toList());
                    sourceEvidence = "proxy-response";
                }
            }
        } catch (Throwable ignored) {}

        // If we don't have proxy response headers (e.g., request-phase), do a lightweight pre-probe to obtain headers evidence.
        if (hostName != null && !hostName.isEmpty() && isHostUnreachableBlocked(hostName)) {
            DebugLog.debug("PreProbe(storage@source): skip unreachable host=" + hostName + ", failures=" + getUnreachableCount(hostName));
        } else if ((sourceRespHeaders == null || sourceRespHeaders.isEmpty()) && hostName != null && !hostName.isEmpty()) {
                // If we have a file URL, prefer probing the modifiedUrl (path+query + response-content-type)
                // because some providers expose identifying headers only when special params are present.
                if (isTargetFileUrl && modifiedUrl != null && !modifiedUrl.isEmpty()) {
                    DebugLog.debug("PreProbe(storage@source): no proxy headers; probing modified file URL for evidence. host=" + hostName + " path=" + modifiedUrl);
                    List<String> probed = probeResponseHeaders(api, hostName, port, useHttps, modifiedUrl);
                    if (probed != null && !probed.isEmpty()) {
                        sourceRespHeaders = probed;
                        sourceEvidence = "pre-probe-file-modified";
                        DebugLog.debug("PreProbe(storage@source): headers.count=" + sourceRespHeaders.size());
                    } else {
                        DebugLog.debug("PreProbe(storage@source): modified file probe failed, falling back to file path probe");
                        List<String> probedFile = probeResponseHeaders(api, hostName, port, useHttps, fileProbePath == null ? "/" : fileProbePath);
                        if (probedFile != null && !probedFile.isEmpty()) {
                            sourceRespHeaders = probedFile;
                            sourceEvidence = "pre-probe-file";
                            DebugLog.debug("PreProbe(storage@source): headers.count=" + sourceRespHeaders.size());
                        } else {
                            DebugLog.debug("PreProbe(storage@source): file probe failed, falling back to root probe");
                            List<String> probedRoot = probeResponseHeaders(api, hostName, port, useHttps);
                            if (probedRoot != null && !probedRoot.isEmpty()) {
                                sourceRespHeaders = probedRoot;
                                sourceEvidence = "pre-probe-root";
                                DebugLog.debug("PreProbe(storage@source): headers.count=" + sourceRespHeaders.size());
                            } else {
                                DebugLog.debug("PreProbe(storage@source): failed (no headers)");
                            }
                        }
                    }
                } else {
                    DebugLog.debug("PreProbe(storage@source): no proxy headers; probing GET / for evidence. host=" + hostName);
                    List<String> probed = probeResponseHeaders(api, hostName, port, useHttps);
                    if (probed != null && !probed.isEmpty()) {
                        sourceRespHeaders = probed;
                        sourceEvidence = "pre-probe";
                        DebugLog.debug("PreProbe(storage@source): headers.count=" + sourceRespHeaders.size());
                    } else {
                        DebugLog.debug("PreProbe(storage@source): failed (no headers)");
                    }
                }
            }

        if (hostName != null && !hostName.isEmpty()) {
            StorageProfile sourceProfile = StorageDetector.detect(hostName, fullUrl, sourceRespHeaders);
            DebugLog.debug("Gate(storage@source): host=" + hostName + ", evidence=" + sourceEvidence + ", headers.count=" +
                    (sourceRespHeaders == null ? 0 : sourceRespHeaders.size()) + ", profile=" + sourceProfile);

            // Always add source host as a candidate if it looks like supported object storage.
            // Only cache the profile when we have header evidence; otherwise allow per-host stage to re-probe and avoid locking in weak heuristics (e.g., date_tidy).
            if (sourceProfile != null && sourceProfile.isSupported()) {
                candidateHosts.add(hostName);
                if (sourceRespHeaders != null && !sourceRespHeaders.isEmpty()) {
                    putCachedProfile(hostName, sourceProfile);
                } else {
                    DebugLog.debug("Gate(storage@source): not caching profile (no header evidence); will re-probe per-host");
                }
            } else if (isTargetFileUrl) {
                // 文件 URL 情况：即便源头探测未返回明确支持特征，也将其作为弱候选继续后续检测。
                DebugLog.debug("Gate(storage@source): file URL weak-candidate added (detect returned " + (sourceProfile == null ? "null" : sourceProfile) + ")");
                candidateHosts.add(hostName);
            }
        }

        candidatesTotal = candidateHosts.size();
        DebugLog.debug("Gate(candidates-flat): hosts.count=" + candidatesTotal);

        // Step C: per-host: confirm object storage by evidence (probe), then pick analyzer
        for (String host : candidateHosts) {
            if (host == null || host.isEmpty()) continue;

            // normalize host[:port]
            String candidateHost = host;
            int candidatePort = 443;
            boolean candidateHttps = true;
            try {
                String[] hostParts = host.split(":");
                candidateHost = hostParts[0];
                if (hostParts.length > 1) {
                    candidatePort = Integer.parseInt(hostParts[1]);
                }
                candidateHttps = candidatePort == 443 || candidatePort == 8443;
            } catch (Throwable ignored) {}

            if (isHostUnreachableBlocked(candidateHost)) {
                DebugLog.debug("Gate(unreachable): skip host=" + candidateHost + ", failures=" + getUnreachableCount(candidateHost));
                continue;
            }

            // detect profile (cache + probe headers)
            StorageProfile profile = getCachedProfile(candidateHost);
            List<String> probeHeaders = Collections.emptyList();
            if (profile == null || profile.provider() == StorageProvider.UNKNOWN || "date_tidy".equals(profile.reason())) {
                probeHeaders = probeResponseHeaders(api, candidateHost, candidatePort, candidateHttps);
                profile = StorageDetector.detect(candidateHost, "https://" + candidateHost + "/", probeHeaders);
                putCachedProfile(candidateHost, profile);
            }
            if ((profile == null || !profile.isSupported()) && isTargetFileUrl) {
                DebugLog.info("Gate(storage): weak file URL detected; forcing S3-compatible scan for host=" + candidateHost + ", url=" + fullUrl);
                profile = new StorageProfile(StorageProvider.AWS_S3, StorageKind.S3, "weak-file-url");
            }
            DebugLog.debug("Gate(storage): host=" + candidateHost + ", port=" + candidatePort + ", https=" + candidateHttps + ", profile=" + profile);
            if (profile == null || !profile.isSupported()) {
                DebugLog.debug("Gate(storage): skip (not supported / not object-storage). host=" + candidateHost);
                skippedNotStorage++;
                continue;
            }

            storageSupported++;

            CloudAnalyzer analyzer = ANALYZERS.pick(profile);
            DebugLog.debug("Gate(analyzer): picked=" + (analyzer == null ? null : analyzer.getClass().getSimpleName()) + ", reason=profile(" + profile + ")");
            if (analyzer == null) {
                DebugLog.debug("Gate(analyzer): skip (no analyzer)");
                skippedNoAnalyzer++;
                continue;
            }

            // Keep dedupe at host/provider level (with optional bucket-prefix), not per full file URL.
            // This avoids scanning the same storage host repeatedly for different file names, while still
            // allowing separating different buckets/dirs when useful (bucketPrefix up to N segments).
            String bucketPrefix = extractBucketPrefixFromUrl(fullUrl, BUCKET_PREFIX_SEGMENTS);
            if ((bucketPrefix == null || bucketPrefix.isEmpty()) && modifiedUrl != null) {
                bucketPrefix = extractBucketPrefixFromUrl(modifiedUrl, BUCKET_PREFIX_SEGMENTS);
            }
            String hostIdentifier = candidateHost + ":" + candidatePort + ":" + profile.provider();
            if (bucketPrefix != null && !bucketPrefix.isEmpty()) {
                hostIdentifier = hostIdentifier + ":" + bucketPrefix;
            }
            if (shouldSkipScannedTarget(hostIdentifier)) {
                DebugLog.debug("Gate(dedupe): skip already-scanned=" + hostIdentifier);
                skippedDedupe++;
                continue;
            }

            // For this host build POCs (base + PUT marker + optional parse)
            currentPocList.clear();
            currentPocList.addAll(analyzer.basePocs());
            currentPocList.add("PUT /" + putPlan.fileName + " HTTP/1.1");
            if (modifiedUrl != null && !modifiedUrl.trim().isEmpty()) {
                currentPocList.add("GET " + modifiedUrl + " HTTP/1.1");
            }

            EnumSet<Finding> found = EnumSet.noneOf(Finding.class);

            // 发送请求并分析响应
            for (String poc : currentPocList) {
                        if (isHostUnreachableBlocked(candidateHost)) {
                            DebugLog.debug("Gate(unreachable): stop current host=" + candidateHost + ", failures=" + getUnreachableCount(candidateHost));
                            break;
                        }
                        String[] parts = poc.split(" ", 3);
                        if (parts.length < 3) continue;
                        String method = parts[0];
                        String originalPath = parts[1];
                        String protocol = parts[2];

                        // 按漏洞类型去重：同一类命中一次即可，不重复打后续同类 POC
                        if (shouldSkipByFinding(method, originalPath, found)) {
                            continue;
                        }
                        
                        // 存储桶解析漏洞只针对文件URL进行测试，且只测试modifiedUrl
                        if (poc.equals("GET " + modifiedUrl + " HTTP/1.1")) {
                            if (found.contains(Finding.BUCKET_PARSE)) {
                                continue;
                            }
                            // 只有文件URL才进行存储桶解析漏洞测试
                            if (isTargetFileUrl && modifiedUrl != null) {
                                if (shouldSkipParseAttempt(candidateHost, candidatePort, profile.provider(), originalPath)) {
                                    DebugLog.debug("Dedup(parse attempt): skip sampled dir/ext host=" + candidateHost + ", path=" + originalPath);
                                    continue;
                                }
                                pocsSent++;
                                var parseResult = checkParseVulnerabilityWithCompare(
                                        api,
                                        candidateHost, candidatePort, candidateHttps,
                                        modifiedUrl, originalReferer);
                                String message = parseResult.message();
                                HttpRequestResponse pocResponse = parseResult.response();
                                if (pocResponse != null && pocResponse.response() != null) {
                                    responsesOk++;
                                }
                                if (message != null) {
                                    if (!isFindingDisabled(Finding.BUCKET_PARSE)) {
                                        found.add(Finding.BUCKET_PARSE);
                                        vulnFindings++;
                                        // Use the original request string for logging
                                        String logReqStr = "GET " + originalPath + " HTTP/1.1";
                                        String logReqString = buildRequestString(logReqStr, candidateHost, originalReferer);
                                        VulnLogger.logVulnerability(message, candidateHost, logReqString, "");
                                        results.add(new RequestResponseWrapper(pocResponse, message, candidateHost));
                                    } else {
                                        results.add(new RequestResponseWrapper(pocResponse, "未发现漏洞", candidateHost));
                                    }
                                } else {
                                    results.add(new RequestResponseWrapper(pocResponse, "未发现漏洞", candidateHost));
                                }
                            }
                        } else {
                            // 其他漏洞测试
                            if (method.equals("PUT")) {
                                // PUT：使用“倒序复用已发现目录”策略（默认不包含根目录）
                                if (putPrefixes.isEmpty()) {
                                    continue;
                                }
                                // 根目录(/)已确认可上传，跳过所有 PUT（跨扫描复用）
                                String rootKey = buildPutUploadKey(candidateHost, candidatePort, profile.provider(), "/");
                                if (putRootConfirmed.contains(rootKey)) {
                                    DebugLog.debug("PUT(root skip): root already confirmed writable for host=" + candidateHost + ", skip all prefixes");
                                    continue;
                                }
                                for (String prefix : putPrefixes) {
                                    if (isHostUnreachableBlocked(candidateHost)) {
                                        break;
                                    }
                                    // 父目录已因子目录失败过多被跳过
                                    if (shouldSkipParentPrefix(candidateHost, candidatePort, profile.provider(), prefix)) {
                                        DebugLog.debug("PUT(parent skip): skip prefix=" + normalizePutPrefix(prefix) + " host=" + candidateHost);
                                        continue;
                                    }
                                    if (shouldSkipPutUploadAttempt(candidateHost, candidatePort, profile.provider(), prefix)) {
                                        DebugLog.debug("Dedup(PUT attempt): skip already-attempted prefix host=" + candidateHost + ", prefix=" + normalizePutPrefix(prefix));
                                        continue;
                                    }
                                    String requestPath = joinDirAndFile(prefix, putPlan.fileName);
                                    String requestStr = method + " " + requestPath + " " + protocol;
                                    String requestString = buildRequestString(requestStr, candidateHost, originalReferer);
                                    pocsSent++;
                                    HttpRequestResponse response = sendHttpRequest(api, candidateHost, candidatePort, candidateHttps, requestString, putPlan.body);
                                    String message = null;
                                    if (response != null && response.response() != null) {
                                        responsesOk++;
                                        AnalyzerResult ar = analyzer.analyze(response, profile, "PUT " + requestPath + " HTTP/1.1");
                                        if (ar.finding() != null) {
                                            if (!isFindingDisabled(ar.finding())) {
                                                found.add(ar.finding());
                                            }
                                        }
                                        message = ar.message();
                                        if (message != null) {
                                            boolean isPutUpload = ar.finding() == Finding.BUCKET_PUT_UPLOAD;
                                            // 记录失败：有响应但不可上传（父目录跳过策略）
                                            if (!isPutUpload) {
                                                recordPutFailure(candidateHost, candidatePort, profile.provider(), prefix);
                                            }
                                            boolean duplicatePutUpload = isPutUpload && shouldSkipPutUploadFinding(candidateHost, candidatePort, profile.provider(), prefix);
                                            if (!duplicatePutUpload && !"未发现漏洞".equals(message)) {
                                                vulnFindings++;
                                                VulnLogger.logVulnerability(message, candidateHost, requestString, putPlan.body);
                                            }
                                            if (!duplicatePutUpload) {
                                                results.add(new RequestResponseWrapper(response, message, candidateHost));
                                            }
                                            // 命中一次可上传 => 停止后续 PUT
                                            if (isPutUpload) {
                                                // 记录根目录成功，后续扫描不再重复探测
                                                if ("/".equals(normalizePutPrefix(prefix))) {
                                                    putRootConfirmed.add(buildPutUploadKey(candidateHost, candidatePort, profile.provider(), "/"));
                                                }
                                                break;
                                            }
                                        } else {
                                            // 有响应但无ETag证据 → GET验证文件是否存在
                                            int statusCode = response.response().statusCode();
                                            if (statusCode >= 200 && statusCode < 300
                                                    && verifyPutByGet(api, candidateHost, candidatePort, candidateHttps, requestPath, originalReferer, putPlan.body)) {
                                                // GET确认文件存在，上传成功
                                                found.add(Finding.BUCKET_PUT_UPLOAD);
                                                if ("/".equals(normalizePutPrefix(prefix))) {
                                                    putRootConfirmed.add(buildPutUploadKey(candidateHost, candidatePort, profile.provider(), "/"));
                                                }
                                                DebugLog.debug("PUT: GET verified upload for " + requestPath);
                                                results.add(new RequestResponseWrapper(response, "Bucket文件上传", candidateHost));
                                                break;
                                            }
                                            // 有响应但无分析结果，也算失败
                                            recordPutFailure(candidateHost, candidatePort, profile.provider(), prefix);
                                            results.add(new RequestResponseWrapper(response, "未发现漏洞", candidateHost));
                                        }
                                    } else {
                                        results.add(new RequestResponseWrapper(null, "目标网络不可达", candidateHost));
                                    }
                                }
                            } else {
                                // 非 PUT：按路径组合进行探测（包含根目录）
                                if (!pathsAll.isEmpty()) {
                                    for (String prefix : pathsAll) {
                                        if (isHostUnreachableBlocked(candidateHost)) {
                                            break;
                                        }
                                        String requestPath = joinPath(prefix, originalPath);
                                        // 父级阈值跳过：同一一级目录下已有 N 个二级子目录测试过该 POC 类型
                                        if (shouldSkipPocByParent(candidateHost, candidatePort, profile.provider(), method, requestPath)) {
                                            DebugLog.debug("Dedup(POC parent skip): skip parent for host=" + candidateHost + ", method=" + method + ", path=" + requestPath);
                                            continue;
                                        }
                                        if (shouldSkipPocAttempt(candidateHost, candidatePort, profile.provider(), method, requestPath)) {
                                            DebugLog.debug("Dedup(POC attempt): skip already-attempted host=" + candidateHost + ", method=" + method + ", path=" + requestPath);
                                            continue;
                                        }
                                        recordPocAttempt(candidateHost, candidatePort, profile.provider(), method, requestPath);
                                        String requestStr = method + " " + requestPath + " " + protocol;
                                        String requestString = buildRequestString(requestStr, candidateHost, originalReferer);
                                        pocsSent++;
                                        HttpRequestResponse response = sendHttpRequest(api, candidateHost, candidatePort, candidateHttps, requestString, "");
                                        String message = null;
                                        if (response != null && response.response() != null) {
                                            responsesOk++;
                                            AnalyzerResult ar = analyzer.analyze(response, profile, "GET " + requestPath + " HTTP/1.1");
                                            if (ar.finding() != null) {
                                                if (!isFindingDisabled(ar.finding())) {
                                                    found.add(ar.finding());
                                                }
                                            }
                                            message = ar.message();
                                            if (message != null) {
                                                if (!"未发现漏洞".equals(message)) {
                                                    vulnFindings++;
                                                    VulnLogger.logVulnerability(message, candidateHost, requestString, "");
                                                }
                                                results.add(new RequestResponseWrapper(response, message, candidateHost));
                                                if (message.equals("Bucket遍历") || message.equals("Bucket ACL可读") || message.equals("Bucket 权限策略为允许") || message.equals("Bucket可接管")) {
                                                    break;
                                                }
                                            } else {
                                                results.add(new RequestResponseWrapper(response, "未发现漏洞", candidateHost));
                                            }
                                        } else {
                                            results.add(new RequestResponseWrapper(null, "目标网络不可达", candidateHost));
                                        }
                                    }
                                }
                            }
                        }
                    }
            }

        // Keep the existing total result count, but add a detailed summary so findings=0 is explainable.
        DebugLog.debug(
                "buildHttpServiceFromUrl: done. results=" + results.size() +
                        ", vulnFindings=" + vulnFindings +
                        ", candidatesTotal=" + candidatesTotal +
                        ", storageSupported=" + storageSupported +
                        ", skippedNotStorage=" + skippedNotStorage +
                        ", skippedNoAnalyzer=" + skippedNoAnalyzer +
                        ", skippedDedupe=" + skippedDedupe +
                        ", pocsSent=" + pocsSent +
                        ", responsesOk=" + responsesOk
        );

        if (vulnFindings == 0) {
            // Provide the most likely root cause as a single-line explanation.
            String reason;
            if (candidatesTotal == 0) {
                reason = "NO_CANDIDATES (no cloud/storage candidates extracted)";
            } else if (storageSupported == 0 && skippedNotStorage > 0) {
                reason = "NOT_OBJECT_STORAGE (candidates exist but none supported by detector)";
            } else if (storageSupported > 0 && (storageSupported == skippedNoAnalyzer)) {
                reason = "NO_ANALYZER (storage detected but no analyzer registered for profile)";
            } else if (storageSupported > 0 && skippedDedupe > 0 && pocsSent == 0) {
                reason = "DEDUPED (all supported targets skipped by dedupe)";
            } else if (pocsSent > 0 && responsesOk == 0) {
                reason = "UNREACHABLE (requests sent but no responses)";
            } else {
                reason = "NO_VULN_FOUND (scan executed but analyzers found nothing)";
            }
            DebugLog.debug("buildHttpServiceFromUrl: findings=0 reason=" + reason);
        }
        DebugLog.clearContext();
        return results;
    }

    /**
     * Montoya API主动扫描方法
     */
    public static List<RequestResponseWrapper> hostScan(
            MontoyaApi api,
            String host,
            boolean forceScan) {

        if (!masterEnabled) {
            DebugLog.debug("hostScan: master disabled, skip host=" + host);
            return new ArrayList<>();
        }

        // 主动扫描模式：不应用 POC 类型过滤，全部 POC 均执行
        activeScanMode.set(true);
        try {
            return hostScanInternal(api, host, forceScan);
        } finally {
            activeScanMode.remove();
        }
    }

    private static List<RequestResponseWrapper> hostScanInternal(
            MontoyaApi api,
            String host,
            boolean forceScan) {

        List<RequestResponseWrapper> results = new ArrayList<>();
        final String scanId = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        DebugLog.setContext("scan:" + scanId);
        DebugLog.debug("hostScan: start host=" + host);
        String modifiedUrl = null;
        String hostName = host;  // 原始URL
        int port = 443; // 默认HTTPS端口
        boolean useHttps = true; // 默认使用HTTPS
        List<String> pathsAll = pathsHolder.get();
        pathsAll.clear(); // 清空之前的数据
        String putSeedPath = null;
        
        // 构建POC列表
        List<String> currentPocList = new ArrayList<>();
        String basePath = "/"; // 默认基础路径
        String probePath = "/"; // PreProbe 使用：优先探测原始资源 path(+query)
        boolean isTargetFileUrl = false; // 标记是否为文件URL
        
        // 解析URL和构建modifiedUrl
        try {
            URL urlObj = new URL(host);
            // PreProbe：优先使用原始资源路径（path + query），避免根目录 / 403 误判
            try {
                probePath = urlObj.getFile(); // path + query
                if (probePath == null || probePath.trim().isEmpty()) {
                    probePath = urlObj.getPath();
                }
            } catch (Throwable ignore) {}
            basePath = urlObj.getPath();
            // 检查是否为文件URL（末段路径包含 . 视为文件）
            isTargetFileUrl = isFilePath(basePath);

            // 保存原始路径，检测是否需要脏文件清理探测
            String rawBasePath = basePath;

            // 目录路径也需要消毒
            String cleanBase = sanitizePath(basePath);
            if (cleanBase == null) cleanBase = "/";
            basePath = cleanBase;

            // 脏文件探测（主动扫描同样处理）
            boolean skipParseVuln = false;
            if (isTargetFileUrl && !rawBasePath.equals(basePath) && !"/".equals(rawBasePath)) {
                int lastSlashIdx = basePath.lastIndexOf('/');
                String parentDir = lastSlashIdx > 0 ? basePath.substring(0, lastSlashIdx + 1) : "/";
                if (shouldSkipDirtyFileParent(hostName, port, parentDir)) {
                    DebugLog.debug("DirtyFile(parent skip): dir=" + parentDir + " host=" + hostName);
                    skipParseVuln = true;
                } else {
                    DebugLog.debug("DirtyFile(probe): clean path=" + basePath + " host=" + hostName);
                    boolean fileFound = probeCleanFilePath(api, hostName, port, useHttps, basePath);
                    if (!fileFound) {
                        skipParseVuln = true;
                        recordDirtyFile404(hostName, port, parentDir, basePath);
                        DebugLog.debug("DirtyFile(404): clean path=" + basePath + " host=" + hostName);
                    } else {
                        DebugLog.debug("DirtyFile(200): clean path=" + basePath + " host=" + hostName + " -> proceed");
                    }
                }
            }

            if (isTargetFileUrl && !skipParseVuln) {
                // 定义poc (存储桶解析漏洞专用)
                String newParam = "response-content-type=text/html";

                // ⚠️ 重要：不要只用 basePath 拼接。basePath 不包含原始 query，
                // 否则会出现 "/path.png&response-content-type=..." 这种错误请求。
                // 这里使用 urlObj.getFile()（包含 path + query）来保持一致性。
                String filePart = urlObj.getFile(); // "/path" or "/path?a=b"
                if (filePart == null || filePart.isEmpty()) {
                    filePart = basePath;
                }
                String sep;
                if (filePart.contains("?")) {
                    sep = (filePart.endsWith("?") || filePart.endsWith("&")) ? "" : "&";
                } else {
                    sep = "?";
                }
                modifiedUrl = filePart + sep + newParam;
                // 对于文件URL，提取目录路径用于其他测试
                int lastSlashIndex = basePath.lastIndexOf('/');
                if (lastSlashIndex > 0) {
                    // 提取目录路径
                    String directoryPath = basePath.substring(0, lastSlashIndex + 1);
                    pathsAll.addAll(extractPaths(directoryPath, true));
                    putSeedPath = directoryPath;
                } else {
                    pathsAll.add("/");
                    putSeedPath = "/";
                }
            } else if (isTargetFileUrl) {
                // 脏文件路径：取父目录用于其他POC，不走解析漏洞
                int lastSlashIndex = basePath.lastIndexOf('/');
                if (lastSlashIndex > 0) {
                    String directoryPath = basePath.substring(0, lastSlashIndex + 1);
                    pathsAll.addAll(extractPaths(directoryPath, true));
                    putSeedPath = directoryPath;
                } else {
                    pathsAll.add("/");
                    putSeedPath = "/";
                }
            } else {
                //将路径进行全量组合
                if (!basePath.equals("/") && !basePath.isEmpty()){
                    pathsAll.addAll(extractPaths(basePath, true));
                    putSeedPath = basePath;
                } else {
                    putSeedPath = "/";
                }
            }

            hostName = urlObj.getHost(); // 提取纯主机名
            port = urlObj.getPort();
            port = (port == -1) ? urlObj.getDefaultPort() : port; // 如果端口为-1，使用默认端口
            useHttps = "https".equalsIgnoreCase(urlObj.getProtocol());
        } catch (MalformedURLException e) {
            // 处理非URL格式的输入
            int firstSlashIndex = host.indexOf('/');
            if (firstSlashIndex == -1) {
                firstSlashIndex = host.length(); // 没有路径
            }
            String hostAndPort = host.substring(0, firstSlashIndex);
            // PreProbe：尽量从原始输入中提取 path(+query)
            try {
                if (firstSlashIndex >= 0 && firstSlashIndex < host.length()) {
                    probePath = host.substring(firstSlashIndex);
                }
            } catch (Throwable ignore) {}
            String[] parts = hostAndPort.split(":", 2);
            if (parts.length > 1) {
                try {
                    hostName = parts[0];
                    port = Integer.parseInt(parts[1]);
                    useHttps = port == 443; // 如果端口是443，我们认为它是HTTPS
                } catch (NumberFormatException ex) {
                    throw new RuntimeException("Invalid port format in host: " + host, ex);
                }
            } else {
                // 如果输入没有协议或端口，假设是HTTPS
                hostName = host;
            }
        }

        // 去掉可能存在的路径部分
        int pathIndex = hostName.indexOf("/");
        if (pathIndex != -1) {
            hostName = hostName.substring(0, pathIndex);
        }

        // 构建带端口的显示用 host 字符串（非默认端口时追加 :port）
        String displayHost = hostName;
        int defaultPort = useHttps ? 443 : 80;
        if (port != defaultPort && port > 0) {
            displayHost = hostName + ":" + port;
        }

        // === 早期去重：避免主动扫描并发时重复发送探测请求 ===
        if (!forceScan) {
            String earlyKey = hostName + ":" + port;
            if (!scannedTargets.trySubmit(earlyKey)) {
                DebugLog.debug("hostScan: early dedupe on " + earlyKey);
                return results;
            }
        }

        
// ===== Scan Gate: 1) 资源类型过滤 2) 识别对象存储类型 3) 再进行后续检测 =====
// Active UI scan always probes response headers for the given URL, regardless of suffix.
DebugLog.debug("hostScan(): suffix filter disabled for active scan. path=" + basePath);

// 2) 轻量探测：优先探测“原始资源路径”(path+query)，避免根目录 / 被 403 拦截导致误判；失败再回落到 /
        if (isHostUnreachableBlocked(hostName)) {
            DebugLog.debug("hostScan(): skip unreachable host=" + hostName + ", failures=" + getUnreachableCount(hostName));
            return results;
        }
List<String> probeHeaders = probeResponseHeaders(api, hostName, port, useHttps, probePath);
        if (probeHeaders == null || probeHeaders.isEmpty()) {
            probeHeaders = probeResponseHeaders(api, hostName, port, useHttps, "/");
        }

StorageProfile profile = StorageDetector.detect(hostName, host, probeHeaders);
String providerDispName = providerDisplayName(profile.provider());

// 仅支持：阿里 OSS / S3 兼容（AWS/COS/OBS/MinIO/等）。GCS/Qiniu 等先跳过避免误报。
if (!profile.isSupported()) {
            DebugLog.debug("hostScan(): not supported, skip. profile=" + profile);
    if (!forceScan) {
        results.add(new RequestResponseWrapper(null, "未发现OSS响应头特征", displayHost, providerDispName));
        return results;
    }
    DebugLog.debug("hostScan(): force scan enabled; using OSS analyzer for host=" + hostName);
    profile = new StorageProfile(StorageProvider.ALIBABA_OSS, StorageKind.OSS, "force-scan");
    providerDispName = providerDisplayName(profile.provider());
}

        if (isHostUnreachableBlocked(hostName)) {
            DebugLog.debug("hostScan(): skip unreachable host=" + hostName + ", failures=" + getUnreachableCount(hostName));
            return results;
        }

// 3) 根据 API 家族选择 Analyzer，并使用其基础 POC
CloudAnalyzer analyzer = ANALYZERS.pick(profile);
        DebugLog.info("hostScan(): analyzer=" + (analyzer==null?"null":analyzer.getClass().getSimpleName()));
if (analyzer == null) {
    return results;
}
currentPocList.addAll(analyzer.basePocs());

if (modifiedUrl != null && !modifiedUrl.trim().isEmpty()) {
            currentPocList.add("GET " + modifiedUrl + " HTTP/1.1");
        }

        // 为本次扫描生成随机 PUT 文件名（避免覆盖）。前缀由策略决定。
        PutPlan putPlan = PutPlan.newRandom();
        currentPocList.add("PUT /" + putPlan.fileName + " HTTP/1.1");

        // PUT 前缀列表：复用已发现目录，倒序向上，包含根目录。
        DebugLog.debug("PUT strategy: seedPath=" + putSeedPath + ", randomFile=" + putPlan.fileName);
        final List<String> putPrefixes = PutPrefixStrategy.build(putSeedPath, true);
        // 改为根目录优先探测（快速失败），避免对不可写桶逐层浪费请求
        java.util.Collections.reverse(putPrefixes);
        DebugLog.debug("PUT strategy: prefixes(count)=" + putPrefixes.size() + " top=" + (putPrefixes.isEmpty() ? "" : putPrefixes.get(0)));

        EnumSet<Finding> found = EnumSet.noneOf(Finding.class);


        // 发送请求并分析响应
        for (String poc : currentPocList) {
            if (isHostUnreachableBlocked(hostName)) {
                DebugLog.debug("hostScan(): stop unreachable host=" + hostName + ", failures=" + getUnreachableCount(hostName));
                break;
            }
            String[] parts = poc.split(" ", 3);
            if (parts.length < 3) continue;
            String method = parts[0];
            String originalPath = parts[1];
            String protocol = parts[2];

            if (shouldSkipByFinding(method, originalPath, found)) {
                continue;
            }
            
            // 如果是PUT请求，且已经发现可上传，则跳过
            if (method.equals("PUT") && found.contains(Finding.BUCKET_PUT_UPLOAD)) {
                continue;
            }
            
            if (modifiedUrl != null && poc.equals("GET " + modifiedUrl + " HTTP/1.1")) {
                if (shouldSkipParseAttempt(hostName, port, profile.provider(), originalPath)) {
                    DebugLog.debug("Dedup(parse attempt): skip sampled dir/ext host=" + hostName + ", path=" + originalPath);
                    continue;
                }
                var parseResult = checkParseVulnerabilityWithCompare(
                        api,
                        hostName, port, useHttps,
                        modifiedUrl, null);
                String message = parseResult.message();
                HttpRequestResponse pocResponse = parseResult.response();
                if (message != null) {
                    if (!isFindingDisabled(Finding.BUCKET_PARSE)) {
                        String logReqStr = "GET " + originalPath + " HTTP/1.1";
                        String logReqString = buildRequestString(logReqStr, hostName);
                        VulnLogger.logVulnerability(message, hostName, logReqString, "");
                        results.add(new RequestResponseWrapper(pocResponse, message, displayHost, providerDispName));
                    } else {
                        results.add(new RequestResponseWrapper(pocResponse, "未发现漏洞", displayHost, providerDispName));
                    }
                } else {
                    results.add(new RequestResponseWrapper(pocResponse, "未发现漏洞", displayHost, providerDispName));
                }
            } else {
                if (method.equals("PUT")) {
                    // PUT：使用“倒序复用已发现目录”策略（默认不包含根目录）
                    if (putPrefixes.isEmpty()) {
                        continue;
                    }
                    // 根目录(/)已确认可上传，跳过所有 PUT（跨扫描复用）
                    String rootKey = buildPutUploadKey(hostName, port, profile.provider(), "/");
                    if (putRootConfirmed.contains(rootKey)) {
                        DebugLog.debug("PUT(root skip): root already confirmed writable for host=" + hostName + ", skip all prefixes");
                        continue;
                    }
                    for (String prefix : putPrefixes) {
                        if (isHostUnreachableBlocked(hostName)) {
                            break;
                        }
                        // 父目录已因子目录失败过多被跳过
                        if (shouldSkipParentPrefix(hostName, port, profile.provider(), prefix)) {
                            DebugLog.debug("PUT(parent skip): skip prefix=" + normalizePutPrefix(prefix) + " host=" + hostName);
                            continue;
                        }
                        if (shouldSkipPutUploadAttempt(hostName, port, profile.provider(), prefix)) {
                            DebugLog.debug("Dedup(PUT attempt): skip already-attempted prefix host=" + hostName + ", prefix=" + normalizePutPrefix(prefix));
                            continue;
                        }
                        String requestPath = joinDirAndFile(prefix, putPlan.fileName);
                        String requestStr = method + " " + requestPath + " " + protocol;
                        String requestString = buildRequestString(requestStr, hostName);
                        HttpRequestResponse response = sendHttpRequest(api, hostName, port, useHttps, requestString, putPlan.body);
                        String message = null;
                        if (response != null && response.response() != null) {
                            AnalyzerResult ar = analyzer.analyze(response, profile, "PUT " + requestPath + " HTTP/1.1");
                            if (ar.finding() != null) {
                                if (!isFindingDisabled(ar.finding())) {
                                    found.add(ar.finding());
                                }
                            }
                            message = ar.message();
                            if (message != null) {
                                boolean isPutUpload = ar.finding() == Finding.BUCKET_PUT_UPLOAD;
                                // 记录失败：有响应但不可上传（父目录跳过策略）
                                if (!isPutUpload) {
                                    recordPutFailure(hostName, port, profile.provider(), prefix);
                                }
                                boolean duplicatePutUpload = isPutUpload && shouldSkipPutUploadFinding(hostName, port, profile.provider(), prefix);
                                if (!duplicatePutUpload && !"未发现漏洞".equals(message)) {
                                    VulnLogger.logVulnerability(message, hostName, requestString, putPlan.body);
                                }
                                if (!duplicatePutUpload) {
                                    results.add(new RequestResponseWrapper(response, message, displayHost, providerDispName));
                                }
                                if (isPutUpload) {
                                    // 记录根目录成功，后续扫描不再重复探测
                                    if ("/".equals(normalizePutPrefix(prefix))) {
                                        putRootConfirmed.add(buildPutUploadKey(hostName, port, profile.provider(), "/"));
                                    }
                                    break;
                                }
                            } else {
                                // 有响应但无ETag证据 → GET验证文件是否存在
                                int statusCode = response.response().statusCode();
                                if (statusCode >= 200 && statusCode < 300
                                        && verifyPutByGet(api, hostName, port, useHttps, requestPath, null, putPlan.body)) {
                                    // GET确认文件存在，上传成功
                                    found.add(Finding.BUCKET_PUT_UPLOAD);
                                    if ("/".equals(normalizePutPrefix(prefix))) {
                                        putRootConfirmed.add(buildPutUploadKey(hostName, port, profile.provider(), "/"));
                                    }
                                    DebugLog.debug("PUT: GET verified upload for " + requestPath);
                                    results.add(new RequestResponseWrapper(response, "Bucket文件上传", displayHost, providerDispName));
                                    break;
                                }
                                // 有响应但无分析结果，也算失败
                                recordPutFailure(hostName, port, profile.provider(), prefix);
                                results.add(new RequestResponseWrapper(response, "未发现漏洞", displayHost, providerDispName));
                            }
                        } else {
                            results.add(new RequestResponseWrapper(null, "目标网络不可达", displayHost, providerDispName));
                        }
                    }
                } else {
                    // 非 PUT：按路径组合探测（包含根目录）
                    List<String> prefixes = pathsAll.isEmpty() ? Collections.singletonList("/") : pathsAll;
                    for (String prefix : prefixes) {
                        if (isHostUnreachableBlocked(hostName)) {
                            break;
                        }
                        String requestPath = joinPath(prefix, originalPath);
                        // 父级阈值跳过：同一一级目录下已有 N 个二级子目录测试过该 POC 类型
                        if (shouldSkipPocByParent(hostName, port, profile.provider(), method, requestPath)) {
                            DebugLog.debug("Dedup(POC parent skip): skip parent for host=" + hostName + ", method=" + method + ", path=" + requestPath);
                            continue;
                        }
                        if (shouldSkipPocAttempt(hostName, port, profile.provider(), method, requestPath)) {
                            DebugLog.debug("Dedup(POC attempt): skip already-attempted host=" + hostName + ", method=" + method + ", path=" + requestPath);
                            continue;
                        }
                        recordPocAttempt(hostName, port, profile.provider(), method, requestPath);
                        String requestStr = method + " " + requestPath + " " + protocol;
                        String requestString = buildRequestString(requestStr, hostName);
                        HttpRequestResponse response = sendHttpRequest(api, hostName, port, useHttps, requestString, "");
                        String message = null;
                        if (response != null && response.response() != null) {
                            AnalyzerResult ar = analyzer.analyze(response, profile, "GET " + requestPath + " HTTP/1.1");
                            if (ar.finding() != null) {
                                if (!isFindingDisabled(ar.finding())) {
                                    found.add(ar.finding());
                                }
                            }
                            message = ar.message();
                            if (message != null) {
                                if (!"未发现漏洞".equals(message)) {
                                    VulnLogger.logVulnerability(message, hostName, requestString, "");
                                }
                                results.add(new RequestResponseWrapper(response, message, displayHost, providerDispName));
                                // 主动扫描：一旦发现可接管，直接返回
                                if (message.equals("Bucket可接管")) {
                                    return results;
                                }
                                // 同类命中一次后停止该类继续尝试
                                if (message.equals("Bucket遍历") || message.equals("Bucket ACL可读") || message.equals("Bucket 权限策略为允许")) {
                                    break;
                                }
                            } else {
                                results.add(new RequestResponseWrapper(response, "未发现漏洞", displayHost, providerDispName));
                            }
                        } else {
                            results.add(new RequestResponseWrapper(null, "目标网络不可达", displayHost, providerDispName));
                        }
                    }
                }
            }
        }
        return results;
    }

    /**
     * 构建HTTP请求字符串
     */
    private static String buildRequestString(String poc, String host, String referer) {
        StringBuilder requestBuilder = new StringBuilder(poc);
        requestBuilder.append(HOST_HEADER).append(host);
        if (referer != null && !referer.trim().isEmpty()) {
            requestBuilder.append(REFERER_HEADER_PREFIX).append(referer.trim());
        }
        requestBuilder.append(SEC_CH_UA_PLATFORM_HEADER);
        requestBuilder.append(USER_AGENT_HEADER);
        requestBuilder.append(CONTENT_TYPE_HEADER);
        requestBuilder.append(CACHE_CONTROL_HEADER);
        requestBuilder.append(CONNECTION_HEADER);
        return requestBuilder.toString();
    }

    private static String buildRequestString(String poc, String host) {
        return buildRequestString(poc, host, null);
    }

    private static String extractOriginalReferer(HttpRequestResponse messageInfo) {
        if (messageInfo == null || messageInfo.request() == null) {
            return null;
        }
        try {
            for (var header : messageInfo.request().headers()) {
                if (header.name().toLowerCase(Locale.ROOT).equals("referer")) {
                    return header.value();
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static boolean isHostUnreachableBlocked(String hostName) {
        return getUnreachableCount(hostName) >= UNREACHABLE_SKIP_THRESHOLD;
    }

    private static int getUnreachableCount(String hostName) {
        String key = normalizeReachabilityKey(hostName);
        if (key == null) {
            return 0;
        }
        ReachabilityState state = unreachableCounts.get(key);
        if (state == null) {
            return 0;
        }
        long now = System.currentTimeMillis();
        if ((now - state.lastFailureAt) >= UNREACHABLE_FAILURE_TTL_MS) {
            unreachableCounts.remove(key);
            return 0;
        }
        return state.failures;
    }

    private static void recordReachability(String hostName, boolean reachable) {
        String key = normalizeReachabilityKey(hostName);
        if (key == null) {
            return;
        }
        if (reachable) {
            unreachableCounts.remove(key);
            return;
        }
        long now = System.currentTimeMillis();
        ReachabilityState state = unreachableCounts.compute(key, (k, oldState) -> {
            if (oldState == null || (now - oldState.lastFailureAt) >= UNREACHABLE_FAILURE_TTL_MS) {
                return new ReachabilityState(1, now);
            }
            return new ReachabilityState(oldState.failures + 1, now);
        });
        if (state.failures >= UNREACHABLE_SKIP_THRESHOLD) {
            DebugLog.debug("Reachability: mark unreachable host=" + key + ", failures=" + state.failures);
        }
    }

    private static String normalizeReachabilityKey(String hostName) {
        if (hostName == null) {
            return null;
        }
        String key = hostName.trim().toLowerCase(Locale.ROOT);
        return key.isEmpty() ? null : key;
    }

    /**
     * 发送HTTP请求
     */
    private static HttpRequestResponse sendHttpRequest(
            MontoyaApi api,
            String hostName,
            int targetPort,
            boolean useHttps,
            String requestString,
            String requestBody) {

        try {
            if (isHostUnreachableBlocked(hostName)) {
                DebugLog.debug("sendHttpRequest: skip unreachable host=" + hostName + ", failures=" + getUnreachableCount(hostName));
                return null;
            }
            // 限流检查：滑动窗口内请求数超过上限则丢弃
            if (!allowHostRequest(hostName)) {
                DebugLog.debug("sendHttpRequest: rate limit exceeded for host=" + hostName + ", drop request");
                return null;
            }
            // Debug: log request line (first line)
            if (DebugLog.isDebug()) {
                String firstLine = requestString;
                int nl = requestString.indexOf("\n");
                if (nl > 0) firstLine = requestString.substring(0, nl).trim();
                String proto = (useHttps ? "https" : "http");
                String path = null;
                try {
                    String[] parts = firstLine.split(" ");
                    if (parts.length >= 2) path = parts[1];
                } catch (Exception ignore) {}
                DebugLog.debug("sendHttpRequest: url=" + formatFullUrl(proto, hostName, targetPort, path) + " -> " + firstLine);
            }

            // 构建 HTTP 请求: requestString (headers) + body
            HttpService httpService = HttpService.httpService(hostName, targetPort, useHttps);
            byte[] bodyBytes = requestBody.getBytes(StandardCharsets.UTF_8);
            String fullRequestStr = requestString + "\r\nContent-Length: " + bodyBytes.length + "\r\n\r\n" + requestBody;
            byte[] fullRequestBytes = fullRequestStr.getBytes(StandardCharsets.UTF_8);
            HttpRequest httpRequest = HttpRequest.httpRequest(httpService, ByteArray.byteArray(fullRequestBytes));

            // 发送请求并获取响应
            HttpRequestResponse response = api.http().sendRequest(httpRequest);
            recordReachability(hostName, response != null && response.response() != null);
            return response;
        } catch (Exception e) {
            recordReachability(hostName, false);
            return null;
        }
    }

    /**
     * 检查是否为“浏览器可正常打开/渲染”的 HTML 响应（用于检测解析漏洞）
     *
     * 规则（可按需调）：
     *  - modifiedUrl 为空：false
     *  - 仅对解析漏洞对应的 POC 检查（保留你现有 gate）
     *  - HTTP 状态码：允许 2xx / 3xx（排除 401/403/404/5xx 等）
     *  - 排除强制下载：Content-Disposition: attachment
     *  - 必须是 HTML 类型：text/html 或 application/xhtml+xml（允许带 charset）
     */
    /**
     * 增强版解析漏洞检测：两次请求 + body hash 比对，消除 WAF/404 误报。
     *
     * 流程：
     * 1) 请求原始 URL（不带 ?response-content-type 参数），Range: bytes=0-199
     *    记录原始 Content-Type 和 body hash
     * 2) 请求 POC URL（带 ?response-content-type=text/html），Range: bytes=0-199
     * 3) 仅当 POC 返回 text/html、非强制下载（无 Content-Disposition: attachment）
     *    且 body hash 与原始一致时判定为真实漏洞
     */
    private static ParseCheckResult checkParseVulnerabilityWithCompare(
            MontoyaApi api,
            String hostName, int port, boolean useHttps,
            String modifiedUrl, String originalRefererOrNull) {

        String originalUrl = stripParseParam(modifiedUrl);
        if (originalUrl == null || originalUrl.equals(modifiedUrl)) {
            DebugLog.debug("ParseVuln(compare): cannot strip parse param, skip");
            return new ParseCheckResult(null, null);
        }

        // --- Step 1: 原始请求（无 response-content-type）---
        String origReqStr = "GET " + originalUrl + " HTTP/1.1";
        String origReqString = buildRequestString(origReqStr, hostName, originalRefererOrNull)
                + "\r\nRange: bytes=0-199";
        HttpRequestResponse origResp = sendHttpRequest(api, hostName, port, useHttps, origReqString, "");
        if (origResp == null || origResp.response() == null) {
            return new ParseCheckResult(null, null);
        }
        int origStatusCode = origResp.response().statusCode();
        if (origStatusCode < 200 || origStatusCode >= 400) {
            return new ParseCheckResult(null, null);
        }
        List<String> origHeaderStrings = origResp.response().headers().stream().map(h -> h.name() + ": " + h.value()).collect(java.util.stream.Collectors.toList());
        String origCT = extractContentType(origHeaderStrings);
        if (origCT == null || origCT.contains("text/html")) {
            return new ParseCheckResult(null, null);
        }
        byte[] origRespBytes = origResp.response().toByteArray().getBytes();
        byte[] origBody = java.util.Arrays.copyOfRange(origRespBytes, origResp.response().bodyOffset(), origRespBytes.length);
        int origHash = java.util.Arrays.hashCode(origBody);
        DebugLog.debug("ParseVuln(compare): orig status=" + origStatusCode
                + " ct=" + origCT + " hash=" + origHash);

        // --- Step 2: POC 请求（带 ?response-content-type=text/html）---
        String pocReqStr = "GET " + modifiedUrl + " HTTP/1.1";
        String pocReqString = buildRequestString(pocReqStr, hostName, originalRefererOrNull)
                + "\r\nRange: bytes=0-199";
        HttpRequestResponse pocResp = sendHttpRequest(api, hostName, port, useHttps, pocReqString, "");
        if (pocResp == null || pocResp.response() == null) {
            return new ParseCheckResult(null, null);
        }
        int pocStatusCode = pocResp.response().statusCode();
        if (pocStatusCode < 200 || pocStatusCode >= 400) {
            return new ParseCheckResult(null, pocResp);
        }
        List<String> pocHeaderStrings = pocResp.response().headers().stream().map(h -> h.name() + ": " + h.value()).collect(java.util.stream.Collectors.toList());
        String pocCT = extractContentType(pocHeaderStrings);
        if (pocCT == null || !pocCT.contains("text/html")) {
            return new ParseCheckResult(null, pocResp);
        }
        // 排除强制下载：Content-Disposition: attachment
        // 某些 CDN/云存储即使返回 text/html，也会强制下载而非渲染，不应视为解析漏洞
        if (hasHeaderValue(pocHeaderStrings, "content-disposition:", "attachment")) {
            DebugLog.debug("ParseVuln(compare): poc has Content-Disposition: attachment, skip (forced download)");
            return new ParseCheckResult(null, pocResp);
        }
        byte[] pocRespBytes = pocResp.response().toByteArray().getBytes();
        byte[] pocBody = java.util.Arrays.copyOfRange(pocRespBytes, pocResp.response().bodyOffset(), pocRespBytes.length);
        int pocHash = java.util.Arrays.hashCode(pocBody);
        DebugLog.debug("ParseVuln(compare): poc  status=" + pocStatusCode
                + " ct=" + pocCT + " hash=" + pocHash);

        // --- Step 3: hash 比对 ---
        if (origHash == pocHash) {
            DebugLog.debug("ParseVuln(compare): hash matched \u2192 real parse vulnerability");
            return new ParseCheckResult("存储桶解析漏洞", pocResp);
        }
        DebugLog.debug("ParseVuln(compare): body hash mismatch (orig=" + origHash + ", poc=" + pocHash
                + "), likely WAF/error page \u2192 skipped");
        return new ParseCheckResult(null, pocResp);
    }

    /** 解析漏洞检测结果。message 非 null 表示漏洞存在，response 为 POC 响应。 */
    private record ParseCheckResult(String message, HttpRequestResponse response) {}

    /** 从响应头中提取 Content-Type 行（小写）。 */
    private static String extractContentType(List<String> headers) {
        if (headers == null) return null;
        for (String h : headers) {
            if (h != null && h.toLowerCase(java.util.Locale.ROOT).startsWith("content-type:")) {
                return h.toLowerCase(java.util.Locale.ROOT);
            }
        }
        return null;
    }

    /** 检查响应头中是否存在指定 header 且包含指定值。headerNamePrefix 应为小写 + ':' 前缀。 */
    private static boolean hasHeaderValue(List<String> headers, String headerNamePrefix, String valueSubstring) {
        if (headers == null || headerNamePrefix == null) return false;
        String lowerVal = (valueSubstring == null) ? "" : valueSubstring.toLowerCase(Locale.ROOT);
        for (String h : headers) {
            if (h != null && h.toLowerCase(Locale.ROOT).startsWith(headerNamePrefix)) {
                if (lowerVal.isEmpty() || h.toLowerCase(Locale.ROOT).contains(lowerVal)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** 从 modifiedUrl 中剥离 ?response-content-type=text/html 参数，还原原始 URL。 */
    private static String stripParseParam(String modifiedUrl) {
        if (modifiedUrl == null) return null;
        String suffix = "response-content-type=text/html";
        int idx = modifiedUrl.indexOf("?" + suffix);
        if (idx >= 0) return modifiedUrl.substring(0, idx);
        idx = modifiedUrl.indexOf("&" + suffix);
        if (idx >= 0) return modifiedUrl.substring(0, idx);
        return modifiedUrl;
    }

    /**
     * 提取路径层级
     */
    
    /** 发送一次轻量 GET 用于判定目标是否为对象存储（通过响应头特征）。失败则返回空列表。 */
private static List<String> probeResponseHeaders(
        MontoyaApi api,
        String host,
        int port,
        boolean useHttps) {
    return probeResponseHeaders(api, host, port, useHttps, "/");
}

/**
 * 发送一次轻量 GET <path> 用于判定目标是否为对象存储（通过响应头特征）。
 * @param pathAndQueryOrNull 例如 "/a/b.jpg" 或 "/a/b.jpg?x=1"。为空则使用 "/"
 */
private static List<String> probeResponseHeaders(
        MontoyaApi api,
        String host,
        int port,
        boolean useHttps,
        String pathAndQueryOrNull) {
    try {
        if (api == null || host == null || host.isEmpty()) {
            return Collections.emptyList();
        }
        if (isHostUnreachableBlocked(host)) {
            DebugLog.debug("PreProbe(storage): skip unreachable host=" + host + ", failures=" + getUnreachableCount(host));
            return Collections.emptyList();
        }
        // 限流检查：滑动窗口内请求数超过上限则跳过探测
        if (!allowHostRequest(host)) {
            DebugLog.debug("PreProbe(storage): rate limit exceeded for host=" + host + ", skip probe");
            return Collections.emptyList();
        }
        HttpService service = HttpService.httpService(host, port, useHttps);

        String path = (pathAndQueryOrNull == null || pathAndQueryOrNull.trim().isEmpty()) ? "/" : pathAndQueryOrNull.trim();
        if (!path.startsWith("/")) {
            path = "/" + path;
        }

        // Range 避免下载大对象；多数 COS/S3 会返回 206，但响应头特征仍然存在
        String req = "GET " + path + " HTTP/1.1\r\n" +
                    "Host: " + host + "\r\n" +
                    "Range: bytes=0-0\r\n" +
                    "Content-Type: text/html\r\n" +
                    "Cache-Control: no-cache\r\n" +
                    "Connection: close\r\n\r\n";

        HttpRequest httpRequest = HttpRequest.httpRequest(service, ByteArray.byteArray(req.getBytes(StandardCharsets.ISO_8859_1)));
        HttpRequestResponse rr = api.http().sendRequest(httpRequest);
        if (rr == null || rr.response() == null) {
            recordReachability(host, false);
            return Collections.emptyList();
        }
        recordReachability(host, true);
        List<String> headers = rr.response().headers().stream()
                .map(h -> h.name() + ": " + h.value())
                .collect(Collectors.toList());
        try {
            DebugLog.debug("PreProbe(storage): host=" + host +
                    ", path=" + path +
                    ", status=" + rr.response().statusCode() +
                    ", headers.count=" + (headers == null ? 0 : headers.size()));
        } catch (Throwable ignore) {}

        return headers != null ? headers : Collections.emptyList();
    } catch (Throwable t) {
        recordReachability(host, false);
        return Collections.emptyList();
    }
}

    public static List<String> extractPaths(String uri) {
        return extractPaths(uri, true);
    }

    /**
     * 提取路径层级
     * @param uri 形如 /a/b/c/ 或 /a/b/c
     * @param includeRoot 是否包含根路径 "/"。用于避免 PUT 误打根目录。
     */
    public static List<String> extractPaths(String uri, boolean includeRoot) {
        List<String> paths = new ArrayList<>();
        StringBuilder basePathBuilder = new StringBuilder();

        if (uri == null){
            return paths;
        }
        // 去除末尾斜杠
        if (uri.endsWith("/")) {
            uri = uri.substring(0, uri.length() - 1);
        }
        // 拆分路径段
        String[] segments = uri.split("/");
        // 遍历路径段，构建路径
        for (int i = 1; i < segments.length; i++) { // 从1开始，跳过第一个空字符串
            String segment = segments[i];
            if (!segment.isEmpty()) {
                basePathBuilder.append('/').append(segment);
                paths.add(basePathBuilder.toString() + "/");
            }
        }
        // 添加根路径（可选）
        if (includeRoot) {
            paths.add("/");
        }

        // 反转列表：优先尝试更具体的目录（更符合真实对象前缀授权），避免先打到根目录
        Collections.reverse(paths);

        return paths;
    }

    /**
     * 安全拼接路径：prefix 期望为目录（如 /a/b/ 或 /），suffix 为请求路径（如 /123.txt 或 123.txt 或 /?acl）。
     */
    private static String joinPath(String prefix, String suffix) {
        if (prefix == null || prefix.isEmpty()) {
            return suffix == null ? "/" : suffix;
        }
        if (suffix == null || suffix.isEmpty()) {
            return prefix;
        }

        // 处理 query-only 的场景（/?acl、/?policy）
        if (suffix.startsWith("/?")) {
            // prefix=/a/b/ + /?acl => /a/b/?acl
            String base = prefix.endsWith("/") ? prefix : (prefix + "/");
            return base + suffix.substring(1); // 去掉开头的 '/'
        }

        String p = prefix;
        String s = suffix;
        if (!p.startsWith("/")) p = "/" + p;
        if (!p.endsWith("/")) p = p + "/";
        if (s.startsWith("/")) s = s.substring(1);
        return p + s;
    }

    /**
     * 拼接目录前缀与文件名：
     * prefix 形如 /a/b/ 或 /a/b
     * fileName 形如 oss_scan_xxx.txt
     */
    private static String joinDirAndFile(String prefix, String fileName) {
        String p = (prefix == null || prefix.isEmpty()) ? "/" : prefix;
        if (!p.startsWith("/")) p = "/" + p;
        if (!p.endsWith("/")) p = p + "/";
        String f = (fileName == null) ? "" : fileName;
        if (f.startsWith("/")) f = f.substring(1);
        return p + f;
    }

    /**
     * 一次扫描内使用同一个随机对象名，避免覆盖，同时便于判断“PUT 是否真的成功”。
     */
    private static final class PutPlan {
        final String fileName;
        final String body;

        private PutPlan(String fileName, String body) {
            this.fileName = fileName;
            this.body = body;
        }

        static PutPlan newRandom() {
            long now = System.currentTimeMillis();
            int random = ThreadLocalRandom.current().nextInt(36 * 36 * 36 * 36);

            String key = "S_" +
                    Long.toString(now, 36) +
                    "_" +
                    String.format("%4s", Integer.toString(random, 36)).replace(' ', '0') ;

            String content = "probe\n" +
                    "ts=" + now + "\n" +
                    "nonce=" + key + "\n";
            return new PutPlan(key, content);
        }
    }

    /**
     * 请求响应包装类 - stores raw bytes extracted from Montoya API types.
     */
    public static class RequestResponseWrapper {
        private final byte[] requestBytes;
        private final byte[] responseBytes;
        private final String message;
        private final String hosts;
        private final String provider;
        // 保存 HttpService 信息，用于重建完整 URL
        private final String serviceHost;
        private final int servicePort;
        private final boolean serviceSecure;

        public RequestResponseWrapper(byte[] requestBytes, byte[] responseBytes, String message, String hosts) {
            this(requestBytes, responseBytes, message, hosts, "", null, 443, true);
        }

        public RequestResponseWrapper(byte[] requestBytes, byte[] responseBytes, String message, String hosts, String provider) {
            this(requestBytes, responseBytes, message, hosts, provider, null, 443, true);
        }

        private RequestResponseWrapper(byte[] requestBytes, byte[] responseBytes, String message, String hosts, String provider,
                                       String serviceHost, int servicePort, boolean serviceSecure) {
            this.requestBytes = requestBytes;
            this.responseBytes = responseBytes;
            this.message = message;
            this.hosts = hosts;
            this.provider = provider;
            this.serviceHost = serviceHost;
            this.servicePort = servicePort;
            this.serviceSecure = serviceSecure;
        }

        /** Construct from Montoya HttpRequestResponse + result message. */
        public RequestResponseWrapper(HttpRequestResponse response, String message, String hosts) {
            this(response, message, hosts, "");
        }

        /** Construct from Montoya HttpRequestResponse + result message + provider. */
        public RequestResponseWrapper(HttpRequestResponse response, String message, String hosts, String provider) {
            this.requestBytes = response != null && response.request() != null ? response.request().toByteArray().getBytes() : null;
            this.responseBytes = response != null && response.response() != null ? response.response().toByteArray().getBytes() : null;
            this.message = message;
            this.hosts = hosts;
            this.provider = provider;
            // 提取 HttpService 信息
            if (response != null && response.httpService() != null) {
                this.serviceHost = response.httpService().host();
                this.servicePort = response.httpService().port();
                this.serviceSecure = response.httpService().secure();
            } else {
                this.serviceHost = null;
                this.servicePort = 443;
                this.serviceSecure = true;
            }
        }

        public byte[] getRequestBytes() {
            return requestBytes;
        }

        public byte[] getResponseBytes() {
            return responseBytes;
        }

        public String getMessage() {
            return message;
        }

        public String getHosts(){
            return hosts;
        }

        public String getProvider(){
            return provider;
        }

        /**
         * Reconstruct a Montoya HttpRequestResponse from the stored bytes, including HttpService.
         */
        public HttpRequestResponse getRequestResponse() {
            HttpRequest req = null;
            if (requestBytes != null) {
                if (serviceHost != null) {
                    HttpService svc = HttpService.httpService(serviceHost, servicePort, serviceSecure);
                    req = HttpRequest.httpRequest(svc, ByteArray.byteArray(requestBytes));
                } else {
                    req = HttpRequest.httpRequest(ByteArray.byteArray(requestBytes));
                }
            }
            HttpResponse res = responseBytes != null ? HttpResponse.httpResponse(ByteArray.byteArray(responseBytes)) : null;
            return HttpRequestResponse.httpRequestResponse(req, res);
        }

        /**
         * Convert this wrapper's data into a PersistentHttpMessage for use with Montoya API.
         */
        public PersistentHttpMessage toPersistentHttpMessage() {
            return new PersistentHttpMessage(requestBytes, responseBytes,
                    serviceHost != null ? HttpService.httpService(serviceHost, servicePort, serviceSecure) : null);
        }
    }

    /** Convert StorageProvider enum to a user-friendly display name. */
    public static String providerDisplayName(StorageProvider provider) {
        if (provider == null) return "";
        return switch (provider) {
            case ALIBABA_OSS -> "阿里云OSS";
            case AWS_S3 -> "AWS S3";
            case TENCENT_COS -> "腾讯云COS";
            case HUAWEI_OBS -> "华为云OBS";
            case CTYUN_ZOS -> "天翼云ZOS";
            case JDCLOUD_OSS -> "京东云OSS";
            case QINIU -> "七牛云";
            case MINIO -> "MinIO";
            case GCS -> "GCS";
            default -> "未知";
        };
    }
    private static String formatFullUrl(String protocol, String host, int port, String pathAndQuery) {
        String p = (protocol == null || protocol.isEmpty()) ? "http" : protocol;
        String h = (host == null) ? "" : host;
        String pq = (pathAndQuery == null || pathAndQuery.isEmpty()) ? "/" : pathAndQuery;
        if (!pq.startsWith("/")) pq = "/" + pq;
        boolean defaultPort = ("http".equalsIgnoreCase(p) && port == 80) || ("https".equalsIgnoreCase(p) && port == 443) || port <= 0;
        return p + "://" + h + (defaultPort ? "" : (":" + port)) + pq;
    }

}

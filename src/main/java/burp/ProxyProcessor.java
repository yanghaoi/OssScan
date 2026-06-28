package burp;

import burp.Utils.Date_tidy;
import burp.Utils.DebugLog;
import burp.Utils.Poc_Scan;
import burp.Utils.ScanDedup;
import burp.Utils.VulnLogger;

import javax.swing.*;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.regex.Pattern;

import static burp.Utils.Date_tidy.mergeMaps;

/**
 * Extracted proxy message processor from {@link BurpExtender}.
 * <p>
 * Handles the core scanning pipeline: suffix gating → cloud host extraction →
 * dedup → async POC scanning → UI update.
 */
public class ProxyProcessor implements IProxyListener {

    @FunctionalInterface
    public interface UIUpdateCallback {
        void addResult(String sourceUrl, String hosts, String message, String cloudProvider, IHttpRequestResponse requestResponse);
    }

    /** Mutable scan configuration shared with the UI. */
    public static final class Config {
        public boolean scanOfficialDomains = false;
        public boolean scanResponseBodyForNonFileRequests = false;
    }

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;
    private final ExecutorService scanExecutor;
    private final ScanDedup scanDedup;
    private final ScanDedup urlScanDedup;
    private final Config config;
    private final UIUpdateCallback uiCallback;
    private final long scanTtlMs;
    private final Set<String> officialDomainsBlocklist;

    // Pre-compiled pattern for extracting absolute URLs from response bodies
    private static final Pattern ABS_URL_PATTERN = Pattern.compile(
            "https?://[^\\s\"'<>]+", Pattern.CASE_INSENSITIVE
    );

    // Max response body size to extract URLs from (200 KB)
    private static final int MAX_RESPONSE_BODY_BYTES = 200 * 1024;

    public ProxyProcessor(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers,
                          ExecutorService scanExecutor, ScanDedup scanDedup, ScanDedup urlScanDedup,
                          Config config, UIUpdateCallback uiCallback, long scanTtlMs,
                          Set<String> officialDomainsBlocklist) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.scanExecutor = scanExecutor;
        this.scanDedup = scanDedup;
        this.urlScanDedup = urlScanDedup;
        this.config = config;
        this.uiCallback = uiCallback;
        this.scanTtlMs = scanTtlMs;
        this.officialDomainsBlocklist = officialDomainsBlocklist == null
                ? Set.of("alicdn.com", "alibabausercontent.com", "qq.com", "qcloud.la")
                : Collections.unmodifiableSet(new HashSet<>(officialDomainsBlocklist));
    }

    @Override
    public void processProxyMessage(boolean messageIsRequest, IInterceptedProxyMessage message) {
        if (!Poc_Scan.isMasterEnabled()) {
            return;
        }
        var messageInfo = message.getMessageInfo();
        if (messageInfo == null) return;

        var analyzeRequest = helpers.analyzeRequest(messageInfo);
        if (analyzeRequest == null || analyzeRequest.getUrl() == null) return;

        String sourceUrl = analyzeRequest.getUrl().toString();
        var httpService = messageInfo.getHttpService();
        if (httpService == null) return;

        String hostName = httpService.getHost();
        URL url = analyzeRequest.getUrl();
        String path = url.getPath();

        int lastDotIndex = path.lastIndexOf('.');
        boolean isTargetFile = (lastDotIndex != -1 && lastDotIndex < path.length() - 1);
        String stage = messageIsRequest ? "request" : "response";
        boolean allowResponseScanForNonFile = (!isTargetFile && !messageIsRequest && config.scanResponseBodyForNonFileRequests);

        // Step-1: 后缀门控
        if (!isTargetFile && !allowResponseScanForNonFile) {
            DebugLog.debug("Gate(ext): skip (NO_EXTENSION) stage=" + stage + " path=" + path);
            return;
        }

        // Step-2: 提取候选云存储地址
        var requestData = new HashMap<String, ArrayList<String>>();
        var headersData = new HashMap<String, ArrayList<String>>();
        var responseData = new HashMap<String, ArrayList<String>>();
        String responseString = null;

        if (messageIsRequest) {
            requestData = Date_tidy.extractCloudHosts(hostName);
        } else {
            var extractResult = extractFromResponse(messageInfo, hostName, isTargetFile);
            headersData = extractResult.headers;
            responseString = extractResult.bodyString;
            responseData = extractResult.bodyHosts;
        }

        // 合并
        var couldHashMap = new HashMap<String, ArrayList<String>>();
        mergeMaps(couldHashMap, requestData);
        mergeMaps(couldHashMap, headersData);
        mergeMaps(couldHashMap, responseData);

        // 响应体 URL 提取
        if (!messageIsRequest && responseString != null && config.scanResponseBodyForNonFileRequests) {
            extractResponseUrls(responseString, hostName, sourceUrl, messageInfo, shouldExtractResponseBody(isTargetFile));
        }

        // 官方域名过滤
        if (!config.scanOfficialDomains) {
            filterOfficialDomains(couldHashMap);
            if (couldHashMap.isEmpty()) {
                DebugLog.debug("Gate(candidates): all filtered (official domains blocked)");
                return;
            }
        }

        if (couldHashMap.isEmpty()) return;

        // 解析云存储厂商展示名称
        String cloudProvider = resolveCloudProvider(couldHashMap);

        String fullUrl = url.toString();
        String dedupKey = buildDedupKey(couldHashMap);
        if (!scanDedup.trySubmit(dedupKey)) {
            DebugLog.debug("Dedup: skip (TTL " + (scanTtlMs / 1000) + "s) key=" + dedupKey);
            return;
        }

        // 异步扫描
        scanExecutor.submit(() -> {
            var wrappers = Poc_Scan.buildHttpServiceFromUrl(callbacks, helpers, couldHashMap, messageInfo, fullUrl);
            SwingUtilities.invokeLater(() -> {
                for (var rr : wrappers) {
                    String msg = rr.getMessage();
                    String hosts = rr.getHosts();
                    if (msg != null && !msg.isEmpty()) {
                        // 使用扫描结果的 host 重新检测厂商（更准确，Poc_Scan 内部已预探测过）
                        String provider = resolveProviderFromScan(hosts, cloudProvider, rr.getRequestResponse());
                        if (provider.isEmpty()) provider = cloudProvider; // fallback
                        uiCallback.addResult(sourceUrl, hosts, msg, provider, rr.getRequestResponse());
                    }
                }
            });
        });
    }

    /** Extract cloud storage hints from response headers and body. */
    private ResponseExtractResult extractFromResponse(IHttpRequestResponse messageInfo, String hostName, boolean isTargetFile) {
        var headersData = new HashMap<String, ArrayList<String>>();
        var responseData = new HashMap<String, ArrayList<String>>();
        String responseString = null;

        try {
            var analyzeResponse = helpers.analyzeResponse(messageInfo.getResponse());
            var headers = analyzeResponse.getHeaders();
            headersData = Date_tidy.extractHeaders(headers, hostName);

            boolean shouldExtractBody = shouldExtractResponseBody(isTargetFile);
            if (shouldExtractBody && messageInfo.getResponse() != null) {
                responseString = new String(messageInfo.getResponse(), "UTF-8");
                responseString = responseString.replace("\\/", "/");
                responseData = Date_tidy.extractCloudHosts(responseString);
            }
        } catch (Exception ignored) {
            // ignore parse errors
        }

        return new ResponseExtractResult(headersData, responseString, responseData);
    }

    private record ResponseExtractResult(
            HashMap<String, ArrayList<String>> headers,
            String bodyString,
            HashMap<String, ArrayList<String>> bodyHosts
    ) {}

    /** Determine whether to scan the response body for URLs. */
    private boolean shouldExtractResponseBody(boolean isTargetFile) {
        return !isTargetFile && config.scanResponseBodyForNonFileRequests;
    }

    /** Extract file URLs from response body and submit for scanning. */
    private void extractResponseUrls(String responseString, String hostName, String sourceUrl,
                                     IHttpRequestResponse messageInfo, boolean shouldExtractBody) {
        try {
            String normalizedBody = responseString.replace("\\/", "/");
            var matcher = ABS_URL_PATTERN.matcher(normalizedBody);
            int extractedCount = 0;
            while (matcher.find()) {
                String urlStr = matcher.group();
                try {
                    URL parsed = new URL(urlStr);
                    String p = parsed.getPath();
                    if (p == null) continue;
                    int dot = p.lastIndexOf('.');
                    if (dot == -1 || dot == p.length() - 1) continue;
                    extractedCount++;

                    String urlDedupKey = "URL|" + urlStr;
                    if (!urlScanDedup.trySubmit(urlDedupKey)) {
                        DebugLog.debug("Dedup(URL): skip " + urlStr);
                        continue;
                    }

                    var single = new HashMap<String, ArrayList<String>>();
                    var list = new ArrayList<String>();
                    list.add(parsed.getHost());
                    single.put("Generic", list);

                    scanExecutor.submit(() -> {
                        var wrappers = Poc_Scan.buildHttpServiceFromUrl(callbacks, helpers, single, messageInfo, urlStr);
                        SwingUtilities.invokeLater(() -> {
                            for (var rr : wrappers) {
                                var rrResponse = rr.getRequestResponse();
                                String msg = rr.getMessage();
                                String hosts = rr.getHosts();
                                if (msg != null && !msg.isEmpty()) {
                                    String provider = resolveProviderFromScan(hosts, "", rrResponse);
                                    uiCallback.addResult(sourceUrl, hosts, msg, provider, rrResponse);
                                }
                            }
                        });
                    });
                } catch (MalformedURLException ignored) { }
            }
            DebugLog.debug("ExtractResponseUrls: host=" + hostName + ", urls=" + extractedCount + ", bodyScanned=" + shouldExtractBody);
        } catch (Throwable ignored) { }
    }

    /** Determine cloud provider from the scan result's response headers, host, or fallback. */
    private String resolveProviderFromScan(String hosts, String fallbackProvider, IHttpRequestResponse response) {
        if (hosts == null || hosts.isEmpty()) return fallbackProvider;

        // 1) Try from scan response headers (most reliable for CNAME domains)
        if (response != null && response.getResponse() != null) {
            try {
                var info = helpers.analyzeResponse(response.getResponse());
                if (info != null && info.getHeaders() != null) {
                    var fromHeaders = Date_tidy.extractHeaders(info.getHeaders(), hosts);
                    if (fromHeaders != null && !fromHeaders.isEmpty()) {
                        String key = fromHeaders.keySet().iterator().next();
                        if (key != null) {
                            String name = providerKeyToName(key);
                            if (!name.isEmpty()) return name;
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }

        // 2) Fallback: domain pattern matching
        var fromHost = Date_tidy.extractCloudHosts(hosts);
        if (fromHost != null && !fromHost.isEmpty()) {
            String key = fromHost.keySet().iterator().next();
            if (key != null) {
                String name = providerKeyToName(key);
                if (!name.isEmpty()) return name;
            }
        }

        // 3) Last resort: use whatever we had before scan
        return fallbackProvider;
    }

    private static String providerKeyToName(String key) {
        return switch (key) {
            case Date_tidy.Cloud_Alibaba -> "阿里云";
            case Date_tidy.Cloud_TengXun -> "腾讯云";
            case Date_tidy.Cloud_HuaWei -> "华为云";
            case Date_tidy.Cloud_AWS -> "AWS";
            case Date_tidy.Cloud_CTYUN -> "天翼云";
            case Date_tidy.Cloud_JDCloud -> "京东云";
            case Date_tidy.Cloud_Qnm -> "七牛云";
            default -> "";
        };
    }

    /** Filter out official cloud provider domains. */
    private void filterOfficialDomains(HashMap<String, ArrayList<String>> map) {
        var it = map.entrySet().iterator();
        while (it.hasNext()) {
            var entry = it.next();
            var hosts = entry.getValue();
            if (hosts == null) { it.remove(); continue; }
            hosts.removeIf(h -> {
                boolean blocked = isOfficialCloudDomain(h);
                if (blocked) DebugLog.debug("Filter(official): skip -> " + h);
                return blocked;
            });
            if (hosts.isEmpty()) it.remove();
        }
    }
    /** Map couldHashMap provider keys to human-readable cloud names for the UI. */
    private static String resolveCloudProvider(HashMap<String, ArrayList<String>> couldHashMap) {
        if (couldHashMap == null || couldHashMap.isEmpty()) return "";
        String key = couldHashMap.keySet().iterator().next();
        if (key == null) return "";
        return providerKeyToName(key);
    }
    private boolean isOfficialCloudDomain(String hostOrUrl) {
        String h = normalizeHost(hostOrUrl);
        if (h.isEmpty()) return false;
        return officialDomainsBlocklist.stream().anyMatch(suf ->
                h.equals(suf) || h.endsWith("." + suf));
    }

    private static String normalizeHost(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase();
        if (h.startsWith("http://")) h = h.substring(7);
        if (h.startsWith("https://")) h = h.substring(8);
        int slash = h.indexOf('/');
        if (slash > 0) h = h.substring(0, slash);
        int colon = h.indexOf(':');
        if (colon > 0) h = h.substring(0, colon);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        return h;
    }

    public static String buildDedupKey(HashMap<String, ArrayList<String>> couldHashMap) {
        var all = new ArrayList<String>();
        for (var entry : couldHashMap.entrySet()) {
            String provider = entry.getKey() == null ? "" : entry.getKey();
            var hosts = entry.getValue();
            if (hosts == null) continue;
            for (String h : hosts) {
                all.add(provider + "|" + normalizeHost(h));
            }
        }
        Collections.sort(all);
        return String.join(",", all);
    }
}
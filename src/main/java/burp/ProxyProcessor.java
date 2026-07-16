package burp;

import burp.Utils.Date_tidy;
import burp.Utils.DebugLog;
import burp.Utils.Poc_Scan;
import burp.Utils.ScanDedup;
import burp.Utils.VulnLogger;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import javax.swing.*;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.regex.Pattern;

import static burp.Utils.Date_tidy.mergeMaps;

/**
 * Montoya API proxy processor for OSS Scan.
 * <p>
 * Handles the core scanning pipeline: suffix gating -> cloud host extraction ->
 * dedup -> async POC scanning -> UI update.
 * <p>
 * Implements both {@link ProxyRequestHandler} and {@link ProxyResponseHandler}
 * to cover request-hostname and response-header/body extraction paths.
 */
public class ProxyProcessor implements ProxyRequestHandler, ProxyResponseHandler {

    @FunctionalInterface
    public interface UIUpdateCallback {
        void addResult(String sourceUrl, String hosts, String message, String cloudProvider, HttpRequestResponse requestResponse);
    }

    /** Mutable scan configuration shared with the UI. */
    public static final class Config {
        public boolean scanOfficialDomains = false;
        public boolean scanResponseBodyForNonFileRequests = false;
    }

    private final MontoyaApi api;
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

    public ProxyProcessor(MontoyaApi api,
                          ExecutorService scanExecutor, ScanDedup scanDedup, ScanDedup urlScanDedup,
                          Config config, UIUpdateCallback uiCallback, long scanTtlMs,
                          Set<String> officialDomainsBlocklist) {
        this.api = api;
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

    // ========================================================================
    // ProxyRequestHandler
    // ========================================================================

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest interceptedRequest) {
        if (!Poc_Scan.isMasterEnabled()) {
            return ProxyRequestReceivedAction.continueWith(interceptedRequest);
        }

        HttpRequest request = interceptedRequest;
        HttpService httpService = request.httpService();
        if (httpService == null) {
            return ProxyRequestReceivedAction.continueWith(request);
        }

        String hostName = httpService.host();
        String path = request.path();
        String sourceUrl = request.url();

        int lastDotIndex = path.lastIndexOf('.');
        boolean isTargetFile = (lastDotIndex != -1 && lastDotIndex < path.length() - 1);

        // Step-1: suffix gate -- request path must have a file extension
        if (!isTargetFile) {
            DebugLog.debug("Gate(ext): skip (NO_EXTENSION) stage=request path=" + path);
            return ProxyRequestReceivedAction.continueWith(request);
        }

        // Step-2: extract candidate cloud storage addresses from hostname
        var requestData = Date_tidy.extractCloudHosts(hostName);
        if (requestData.isEmpty()) {
            return ProxyRequestReceivedAction.continueWith(request);
        }

        // Filter official domains
        if (!config.scanOfficialDomains) {
            filterOfficialDomains(requestData);
            if (requestData.isEmpty()) {
                DebugLog.debug("Gate(candidates): all filtered (official domains blocked)");
                return ProxyRequestReceivedAction.continueWith(request);
            }
        }

        if (requestData.isEmpty()) {
            return ProxyRequestReceivedAction.continueWith(request);
        }

        // Resolve cloud provider display name
        String cloudProvider = resolveCloudProvider(requestData);
        String dedupKey = buildDedupKey(requestData);
        if (!scanDedup.trySubmit(dedupKey)) {
            DebugLog.debug("Dedup: skip (TTL " + (scanTtlMs / 1000) + "s) key=" + dedupKey);
            return ProxyRequestReceivedAction.continueWith(request);
        }

        // Async scan
        HttpRequestResponse requestResponse = HttpRequestResponse.httpRequestResponse(request, null);
        scanExecutor.submit(() -> {
            // NOTE: Poc_Scan.buildHttpServiceFromUrl will need to be updated to
            // accept MontoyaApi + HttpRequestResponse instead of old API types.
            var wrappers = Poc_Scan.buildHttpServiceFromUrl(
                    api,
                    requestData,
                    requestResponse,
                    sourceUrl
            );
            SwingUtilities.invokeLater(() -> {
                for (var rr : wrappers) {
                    String msg = rr.getMessage();
                    String hosts = rr.getHosts();
                    if (msg != null && !msg.isEmpty()) {
                        String provider = resolveProviderFromScan(hosts, cloudProvider, rr.getRequestResponse());
                        if (provider.isEmpty()) provider = cloudProvider;
                        uiCallback.addResult(sourceUrl, hosts, msg, provider, rr.getRequestResponse());
                    }
                }
            });
        });

        return ProxyRequestReceivedAction.continueWith(request);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest interceptedRequest) {
        return ProxyRequestToBeSentAction.continueWith(interceptedRequest);
    }

    // ========================================================================
    // ProxyResponseHandler
    // ========================================================================

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse interceptedResponse) {
        if (!Poc_Scan.isMasterEnabled()) {
            return ProxyResponseReceivedAction.continueWith(interceptedResponse);
        }

        HttpRequest request = interceptedResponse.request();
        HttpResponse response = interceptedResponse;
        HttpService httpService = request.httpService();
        if (httpService == null) {
            return ProxyResponseReceivedAction.continueWith(response);
        }

        String hostName = httpService.host();
        String path = request.path();
        String sourceUrl = request.url();

        int lastDotIndex = path.lastIndexOf('.');
        boolean isTargetFile = (lastDotIndex != -1 && lastDotIndex < path.length() - 1);
        boolean allowResponseScanForNonFile = (!isTargetFile && config.scanResponseBodyForNonFileRequests);

        // Step-1: suffix gate
        if (!isTargetFile && !allowResponseScanForNonFile) {
            DebugLog.debug("Gate(ext): skip (NO_EXTENSION) stage=response path=" + path);
            return ProxyResponseReceivedAction.continueWith(response);
        }

        // Step-2: extract candidate cloud storage addresses from response
        var extractResult = extractFromResponse(response, hostName, isTargetFile);

        // Step-3: merge
        var couldHashMap = new HashMap<String, ArrayList<String>>();
        mergeMaps(couldHashMap, extractResult.headers);
        mergeMaps(couldHashMap, extractResult.bodyHosts);

        // Response body URL extraction (for non-file requests)
        if (extractResult.bodyString != null && config.scanResponseBodyForNonFileRequests) {
            HttpRequestResponse reqResp = HttpRequestResponse.httpRequestResponse(request, response);
            extractResponseUrls(extractResult.bodyString, hostName, sourceUrl, reqResp, shouldExtractResponseBody(isTargetFile));
        }

        // Official domain filtering
        if (!config.scanOfficialDomains) {
            filterOfficialDomains(couldHashMap);
            if (couldHashMap.isEmpty()) {
                DebugLog.debug("Gate(candidates): all filtered (official domains blocked)");
                return ProxyResponseReceivedAction.continueWith(response);
            }
        }

        if (couldHashMap.isEmpty()) {
            return ProxyResponseReceivedAction.continueWith(response);
        }

        // Resolve cloud provider display name
        String cloudProvider = resolveCloudProvider(couldHashMap);
        String dedupKey = buildDedupKey(couldHashMap);
        if (!scanDedup.trySubmit(dedupKey)) {
            DebugLog.debug("Dedup: skip (TTL " + (scanTtlMs / 1000) + "s) key=" + dedupKey);
            return ProxyResponseReceivedAction.continueWith(response);
        }

        // Async scan
        HttpRequestResponse requestResponse = HttpRequestResponse.httpRequestResponse(request, response);
        scanExecutor.submit(() -> {
            var wrappers = Poc_Scan.buildHttpServiceFromUrl(
                    api,
                    couldHashMap,
                    requestResponse,
                    sourceUrl
            );
            SwingUtilities.invokeLater(() -> {
                for (var rr : wrappers) {
                    String msg = rr.getMessage();
                    String hosts = rr.getHosts();
                    if (msg != null && !msg.isEmpty()) {
                        String provider = resolveProviderFromScan(hosts, cloudProvider, rr.getRequestResponse());
                        if (provider.isEmpty()) provider = cloudProvider;
                        uiCallback.addResult(sourceUrl, hosts, msg, provider, rr.getRequestResponse());
                    }
                }
            });
        });

        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse interceptedResponse) {
        return ProxyResponseToBeSentAction.continueWith(interceptedResponse);
    }

    // ========================================================================
    // Internal helpers
    // ========================================================================

    /** Extract cloud storage hints from response headers and body. */
    private ResponseExtractResult extractFromResponse(HttpResponse response, String hostName, boolean isTargetFile) {
        var headersData = new HashMap<String, ArrayList<String>>();
        var bodyHosts = new HashMap<String, ArrayList<String>>();
        String responseString = null;

        try {
            // Convert Montoya HttpHeader list to header strings for Date_tidy
            List<String> headerStrings = new ArrayList<>();
            for (var header : response.headers()) {
                headerStrings.add(header.name() + ": " + header.value());
            }
            headersData = Date_tidy.extractHeaders(headerStrings, hostName);

            boolean shouldExtractBody = shouldExtractResponseBody(isTargetFile);
            if (shouldExtractBody) {
                byte[] raw = response.toByteArray().getBytes();
                if (raw != null && raw.length > 0 && raw.length <= MAX_RESPONSE_BODY_BYTES) {
                    responseString = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
                    responseString = responseString.replace("\\/", "/");
                    bodyHosts = Date_tidy.extractCloudHosts(responseString);
                }
            }
        } catch (Exception ignored) {
            // ignore parse errors
        }

        return new ResponseExtractResult(headersData, responseString, bodyHosts);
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
                                     HttpRequestResponse requestResponse, boolean shouldExtractBody) {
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
                        var wrappers = Poc_Scan.buildHttpServiceFromUrl(
                                api,
                                single,
                                requestResponse,
                                urlStr
                        );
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
    private String resolveProviderFromScan(String hosts, String fallbackProvider, HttpRequestResponse response) {
        if (hosts == null || hosts.isEmpty()) return fallbackProvider;

        // 1) Try from scan response headers (most reliable for CNAME domains)
        if (response != null && response.response() != null) {
            try {
                List<String> headerStrings = new ArrayList<>();
                for (var header : response.response().headers()) {
                    headerStrings.add(header.name() + ": " + header.value());
                }
                if (!headerStrings.isEmpty()) {
                    var fromHeaders = Date_tidy.extractHeaders(headerStrings, hosts);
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
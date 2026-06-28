package burp.Utils;

import burp.Utils.DebugLog;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Detect whether a target is (likely) an object storage service and which provider/API family it belongs to.
 *
 * This is used as a scan gate to avoid running OSS/S3 probes against non-object-storage assets
 * (e.g., JS/CSS files, ordinary web servers).
 */
public final class StorageDetector {

    private static final Set<String> WEB_ASSET_EXT = new HashSet<>(Arrays.asList(
            "js","mjs","css","html","htm","svg","map",
            "woff","woff2","ttf","otf","eot","ico"
    ));

    // Host hint patterns
    private static final Pattern ALIBABA_HOST_HINT = Pattern.compile("(^|\\.)aliyuncs\\.com$", Pattern.CASE_INSENSITIVE);
    private static final Pattern TENCENT_HOST_HINT = Pattern.compile("(^|\\.)myqcloud\\.com$", Pattern.CASE_INSENSITIVE);
    private static final Pattern AWS_HOST_HINT = Pattern.compile("(^|\\.)amazonaws\\.com$", Pattern.CASE_INSENSITIVE);
    private static final Pattern HUAWEI_HOST_HINT = Pattern.compile("(^|\\.)myhuaweicloud\\.com$", Pattern.CASE_INSENSITIVE);
    private static final Pattern CTYUN_HOST_HINT = Pattern.compile("(^|\\.)ctyun\\.cn$", Pattern.CASE_INSENSITIVE);
    private static final Pattern JDCLOUD_HOST_HINT = Pattern.compile("(^|\\.)jcloud\\.com$", Pattern.CASE_INSENSITIVE);
    private static final Pattern QINIU_HOST_HINT = Pattern.compile("(^|\\.)qnssl\\.com$", Pattern.CASE_INSENSITIVE);
    private static final Pattern GCS_HOST_HINT = Pattern.compile("(^|\\.)googleapis\\.com$|(^|\\.)storage\\.googleapis\\.com$", Pattern.CASE_INSENSITIVE);

    private StorageDetector() {}

    /** Whether path looks like a typical front-end web asset (default: skip for object-storage scanning). */
    public static boolean isWebAssetPath(String path) {
        String ext = getExtension(path);
        return ext != null && WEB_ASSET_EXT.contains(ext);
    }

    /**
     * Detect provider/kind from host + optional response headers.
     * Prefer headers (CNAME-friendly), then Date_tidy regex, then host hints.
     */
    public static StorageProfile detect(String host, String urlTextOrNull, List<String> responseHeadersOrNull) {
        
        DebugLog.debug("StorageDetector.detect: host=" + host + ", url=" + urlTextOrNull + ", headers.count=" +
                (responseHeadersOrNull == null ? 0 : responseHeadersOrNull.size()));
        if (responseHeadersOrNull != null && !responseHeadersOrNull.isEmpty()) {
            DebugLog.debug("StorageDetector.detect: headers=" + responseHeadersOrNull);
        }
        // 1) by headers (best for CNAME)
        StorageProfile byHeaders = detectByHeaders(host, responseHeadersOrNull);
        DebugLog.debug("StorageDetector.detect: byHeaders=" + byHeaders + (byHeaders.reason() != null ? (" (" + byHeaders.reason() + ")") : ""));
        if (byHeaders.provider() != StorageProvider.UNKNOWN) {
            DebugLog.debug("StorageDetector.detect: decide=byHeaders");
            return byHeaders;
        }

        // 2) by Date_tidy regex (supports full URL string or host)
        StorageProfile byDateTidy = detectByDateTidy(host, urlTextOrNull);
        DebugLog.debug("StorageDetector.detect: byDateTidy=" + byDateTidy + (byDateTidy.reason() != null ? (" (" + byDateTidy.reason() + ")") : ""));
        if (byDateTidy.provider() != StorageProvider.UNKNOWN) {
            DebugLog.debug("StorageDetector.detect: decide=byDateTidy");
            return byDateTidy;
        }

        // 3) by host hint patterns
        StorageProfile byHost = detectByHostHint(host);
        if (byHost.provider() != StorageProvider.UNKNOWN) return byHost;

        return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "no storage traits");
    }

    /** Alibaba-only header confirmation kept for backward compatibility.
     * @deprecated 不再被调用，保留仅用于手动调试 */
    @Deprecated
    public static boolean confirmAlibabaByHeaders(List<String> headers) {
        return detectByHeaders(null, headers).provider() == StorageProvider.ALIBABA_OSS;
    }

    private static StorageProfile detectByHostHint(String host) {
        DebugLog.debug("StorageDetector.detectByHostHint: host=" + host);
        if (host == null) host = "";
        if (ALIBABA_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.ALIBABA_OSS, StorageKind.OSS, "host-hint");
        }
        if (TENCENT_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.TENCENT_COS, StorageKind.S3, "host-hint");
        }
        if (AWS_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.AWS_S3, StorageKind.S3, "host-hint");
        }
        if (HUAWEI_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.HUAWEI_OBS, StorageKind.S3, "host-hint");
        }
        if (CTYUN_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.CTYUN_ZOS, StorageKind.S3, "host-hint");
        }
        if (JDCLOUD_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.JDCLOUD_OSS, StorageKind.S3, "host-hint");
        }
        if (QINIU_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.QINIU, StorageKind.UNKNOWN, "host-hint");
        }
        if (GCS_HOST_HINT.matcher(host).find()) {
            return new StorageProfile(StorageProvider.GCS, StorageKind.GCS, "host-hint");
        }
        DebugLog.debug("StorageDetector.detectByHostHint: no host hint matched");
        return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "no host-hint");
    }

    private static StorageProfile detectByDateTidy(String host, String urlTextOrNull) {
        String text = (urlTextOrNull != null && !urlTextOrNull.isEmpty()) ? urlTextOrNull : host;
        if (text == null) text = "";
        DebugLog.debug("StorageDetector.detectByDateTidy: text=" + text);
        try {
            Map<String, ArrayList<String>> m = Date_tidy.extractCloudHosts(text);
            DebugLog.debug("StorageDetector.detectByDateTidy: extracted host traits=" + m);
            if (m != null) {
                if (m.containsKey(Date_tidy.Cloud_Alibaba)) return new StorageProfile(StorageProvider.ALIBABA_OSS, StorageKind.OSS, "date_tidy");
                if (m.containsKey(Date_tidy.Cloud_TengXun)) return new StorageProfile(StorageProvider.TENCENT_COS, StorageKind.S3, "date_tidy");
                if (m.containsKey(Date_tidy.Cloud_HuaWei)) return new StorageProfile(StorageProvider.HUAWEI_OBS, StorageKind.S3, "date_tidy");
                if (m.containsKey(Date_tidy.Cloud_AWS)) return new StorageProfile(StorageProvider.AWS_S3, StorageKind.S3, "date_tidy");
                if (m.containsKey(Date_tidy.Cloud_CTYUN)) return new StorageProfile(StorageProvider.CTYUN_ZOS, StorageKind.S3, "date_tidy");
                if (m.containsKey(Date_tidy.Cloud_JDCloud)) return new StorageProfile(StorageProvider.JDCLOUD_OSS, StorageKind.S3, "date_tidy");
                if (m.containsKey(Date_tidy.Cloud_Qnm)) return new StorageProfile(StorageProvider.QINIU, StorageKind.UNKNOWN, "date_tidy");
            }
        } catch (Throwable t) {
            DebugLog.debug("StorageDetector.detectByDateTidy: extractCloudHosts threw " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
        return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "date_tidy: none");
    }

    private static StorageProfile detectByHeaders(String host, List<String> headers) {
        if (headers == null || headers.isEmpty()) return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "no headers");

        // Prefer Date_tidy's header extraction (already supports x-oss/x-amz/x-cos/x-obs)
        try {
            Map<String, ArrayList<String>> m = Date_tidy.extractHeaders(headers, host == null ? "" : host);
            DebugLog.debug("StorageDetector.detectByHeaders: extracted header cloud traits=" + m);
            if (m != null) {
                if (m.containsKey(Date_tidy.Cloud_Alibaba)) return new StorageProfile(StorageProvider.ALIBABA_OSS, StorageKind.OSS, "header: x-oss");
                if (m.containsKey(Date_tidy.Cloud_TengXun)) return new StorageProfile(StorageProvider.TENCENT_COS, StorageKind.S3, "header: x-cos");
                if (m.containsKey(Date_tidy.Cloud_HuaWei)) return new StorageProfile(StorageProvider.HUAWEI_OBS, StorageKind.S3, "header: x-obs");
                if (m.containsKey(Date_tidy.Cloud_AWS)) return new StorageProfile(StorageProvider.AWS_S3, StorageKind.S3, "header: x-amz");
            }
        } catch (Throwable t) {
            DebugLog.debug("StorageDetector.detectByHeaders: ExtractHeaders threw " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }

        // Additional lightweight server header hints (CNAME)
        for (String h : headers) {
            if (h == null) continue;
            String hl = h.toLowerCase(Locale.ROOT);
            if (hl.contains("x-oss-") || hl.contains("aliyunoss") || hl.contains("server: aliyunoss")) {
                return new StorageProfile(StorageProvider.ALIBABA_OSS, StorageKind.OSS, "header-hint");
            }
            if (hl.contains("x-cos-") || hl.contains("tencent-cos") || hl.contains("server: tencent")) {
                return new StorageProfile(StorageProvider.TENCENT_COS, StorageKind.S3, "header-hint");
            }
            if (hl.contains("x-amz-") || hl.contains("amazons3") || hl.contains("server: amazons3")) {
                return new StorageProfile(StorageProvider.AWS_S3, StorageKind.S3, "header-hint");
            }
            if (hl.contains("x-obs-") || hl.contains("huaweicloud") || hl.contains("server: obs")) {
                return new StorageProfile(StorageProvider.HUAWEI_OBS, StorageKind.S3, "header-hint");
            }
            if (hl.contains("server: minio") || hl.contains("x-minio")) {
                return new StorageProfile(StorageProvider.MINIO, StorageKind.S3, "header-hint");
            }
            if (hl.contains("x-goog-") || hl.contains("server: uploadserver") || hl.contains("server: gse")) {
                return new StorageProfile(StorageProvider.GCS, StorageKind.GCS, "header-hint");
            }
        }

        return new StorageProfile(StorageProvider.UNKNOWN, StorageKind.UNKNOWN, "no header trait");
    }

    private static String getExtension(String path) {
        if (path == null) return null;
        int q = path.indexOf('?');
        if (q >= 0) path = path.substring(0, q);
        int slash = path.lastIndexOf('/');
        int dot = path.lastIndexOf('.');
        if (dot >= 0 && (slash < 0 || dot > slash) && dot + 1 < path.length()) {
            String ext = path.substring(dot + 1).toLowerCase(Locale.ROOT);
            if (ext.length() <= 10) return ext;
        }
        return null;
    }
}
package burp.Utils.analyzer;

import burp.Utils.DebugLog;
import burp.Utils.Poc_Scan;
import burp.Utils.StorageKind;
import burp.Utils.StorageProfile;
import burp.api.montoya.http.message.HttpRequestResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Alibaba OSS-style analyzer.
 *
 * Notes:
 * - Uses OSS-style XML markers for list/acl
 * - Policy is typically JSON with Effect Allow
 */
public final class OssXmlAnalyzer implements CloudAnalyzer {

    private static final List<String> BASE = List.of(
            "GET / HTTP/1.1",
            "GET /?acl HTTP/1.1",
            "GET /?policy HTTP/1.1"
    );

    @Override
    public boolean supports(StorageProfile profile) {
        return profile != null && profile.kind() == StorageKind.OSS;
    }

    @Override
    public List<String> basePocs() {
        return BASE;
    }

    @Override
    public AnalyzerResult analyze(HttpRequestResponse response, StorageProfile profile, String poc) {
        if (response == null || response.response() == null || poc == null) {
            return AnalyzerResult.none();
        }
        try {
            var resp = response.response();
            int code = resp.statusCode();
            var body = new String(resp.toByteArray().getBytes(), StandardCharsets.UTF_8);

            if (code == 200 || code == 201 || code == 204) {
                if (body.contains("</ListBucketResult>") || body.contains("<ListBucketResult")) {
                    DebugLog.debug("Analyzer: match -> Bucket遍历");
                    return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_LIST, "Bucket遍历");
                }
                if (body.contains("<AccessControlPolicy>") || body.contains("<AccessControlPolicy")) {
                    DebugLog.debug("Analyzer: match -> Bucket ACL可读");
                    return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_ACL, "Bucket ACL可读");
                }
                // policy is usually JSON
                if (body.contains("\"Effect\": \"Allow\"") || body.contains("\"Effect\":\"Allow\"")) {
                    DebugLog.debug("Analyzer: match -> Bucket 权限策略为允许");
                    return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_POLICY, "Bucket 权限策略为允许");
                }
                if (poc.startsWith("PUT ")) {
                    // PUT 不在此判定，统一由调用方 verifyPutByGet 二次验证，避免 nginx 等误报
                    DebugLog.debug("Analyzer: PUT 200/201/204, deferring to GET verification");
                }
            }

            // takeover heuristic: OSS often returns this string when bucket not exist
            if (code == 404 && poc.equals("GET / HTTP/1.1") && body.contains("The specified bucket does not exist")) {
                DebugLog.debug("Analyzer: match -> Bucket可接管");
                return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_TAKEOVER, "Bucket可接管");
            }

        } catch (Throwable ignored) {
            // ignore
        }
        return AnalyzerResult.none();
    }
}
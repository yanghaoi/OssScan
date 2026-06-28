package burp.Utils.analyzer;

import burp.Utils.DebugLog;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IResponseInfo;
import burp.Utils.Poc_Scan;
import burp.Utils.StorageKind;
import burp.Utils.StorageProfile;
import burp.Utils.StorageProvider;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Analyzer for S3-compatible APIs (AWS S3, Tencent COS, Huawei OBS, MinIO, etc.).
 *
 * We use list-type=2 for list, which is broadly supported.
 */
public final class S3CompatibleAnalyzer implements CloudAnalyzer {

    private static final List<String> BASE = List.of(
            "GET /?list-type=2&max-keys=10 HTTP/1.1",
            "GET /?acl HTTP/1.1",
            "GET /?policy HTTP/1.1"
    );

    @Override
    public boolean supports(StorageProfile profile) {
        return profile != null && profile.kind() == StorageKind.S3;
    }

    @Override
    public List<String> basePocs() {
        return BASE;
    }

    @Override
    public AnalyzerResult analyze(IExtensionHelpers helpers, IHttpRequestResponse response, StorageProfile profile, String poc) {
        if (helpers == null || response == null || response.getResponse() == null || poc == null) {
            return AnalyzerResult.none();
        }
        try {
            var responseBytes = response.getResponse();
            var info = helpers.analyzeResponse(responseBytes);
            int code = info.getStatusCode();
            var body = new String(responseBytes, StandardCharsets.UTF_8);

            if (code == 200 || code == 201 || code == 204) {
                if (body.contains("</ListBucketResult>") || body.contains("<ListBucketResult")) {
                    DebugLog.debug("Analyzer: match -> Bucket遍历");
                    return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_LIST, "Bucket遍历");
                }
                if (body.contains("<AccessControlPolicy>") || body.contains("<AccessControlPolicy")) {
                    DebugLog.debug("Analyzer: match -> Bucket ACL可读");
                    return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_ACL, "Bucket ACL可读");
                }
                // S3 bucket policy JSON may contain Effect Allow
                if (body.contains("\"Effect\": \"Allow\"") || body.contains("\"Effect\":\"Allow\"")) {
                    DebugLog.debug("Analyzer: match -> Bucket 权限策略为允许");
                    return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_POLICY, "Bucket 权限策略为允许");
                }
                if (poc.startsWith("PUT ")) {
                    // PUT 不在此判定，统一由调用方 verifyPutByGet 二次验证，避免 nginx 等误报
                    DebugLog.debug("Analyzer: PUT 200/201/204, deferring to GET verification");
                }
            }

            // takeover heuristic for S3-compatible differs by provider; keep conservative
            if (code == 404 && (poc.equals("GET /?list-type=2") || poc.equals("GET / HTTP/1.1"))) {
                // AWS/MinIO commonly includes NoSuchBucket
                if (body.contains("NoSuchBucket") || body.contains("The specified bucket does not exist")) {
                    // Tencent COS sometimes returns different pages; keep it opt-out like older logic
                    if (profile != null && profile.provider() != StorageProvider.TENCENT_COS) {
                        DebugLog.debug("Analyzer: match -> Bucket可接管");
                        return AnalyzerResult.of(Poc_Scan.Finding.BUCKET_TAKEOVER, "Bucket可接管");
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return AnalyzerResult.none();
    }
}
package burp.Utils.analyzer;

import burp.Utils.StorageProfile;
import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.List;

/**
 * Analyzer for a specific object-storage API family / provider.
 *
 * Responsibilities:
 * - Provide base POCs to run for a target profile
 * - Analyze responses to produce standardized findings
 */
public interface CloudAnalyzer {

    /** Whether this analyzer supports the detected profile. */
    boolean supports(StorageProfile profile);

    /** Base POCs (without dynamic PUT/file-specific POCs). */
    List<String> basePocs();

    /**
     * Analyze one response and return a finding (or none).
     *
     * @param response request/response (Montoya API)
     * @param profile detected storage profile
     * @param poc the POC line, e.g. "GET /?acl HTTP/1.1"
     */
    AnalyzerResult analyze(HttpRequestResponse response, StorageProfile profile, String poc);
}

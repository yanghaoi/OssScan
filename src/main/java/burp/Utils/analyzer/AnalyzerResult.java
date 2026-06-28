package burp.Utils.analyzer;

import burp.Utils.Poc_Scan;

/**
 * Result of analyzing one request/response pair for a specific POC.
 *
 * @param finding nullable finding
 * @param message nullable human-readable message
 */
public record AnalyzerResult(Poc_Scan.Finding finding, String message) {

    public static AnalyzerResult none() {
        return new AnalyzerResult(null, null);
    }

    public static AnalyzerResult of(Poc_Scan.Finding finding, String message) {
        return new AnalyzerResult(finding, message);
    }
}

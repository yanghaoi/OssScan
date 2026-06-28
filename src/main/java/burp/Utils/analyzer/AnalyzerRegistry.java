package burp.Utils.analyzer;

import burp.Utils.DebugLog;

import burp.Utils.StorageKind;
import burp.Utils.StorageProfile;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Simple registry to pick the best analyzer for a detected target profile. */
public final class AnalyzerRegistry {
    private final List<CloudAnalyzer> analyzers;

    public AnalyzerRegistry() {
        List<CloudAnalyzer> list = new ArrayList<>();
        list.add(new OssXmlAnalyzer());
        list.add(new S3CompatibleAnalyzer());
        this.analyzers = Collections.unmodifiableList(list);
    }

    public CloudAnalyzer pick(StorageProfile profile) {
        
        DebugLog.debug("AnalyzerRegistry.pick(): profile=" + profile);
if (profile == null) return null;
        // Prefer a kind-specific analyzer
        for (CloudAnalyzer a : analyzers) {
            if (a.supports(profile)) return a;
        }
        // Fallback: for UNKNOWN kind, try by kind if set
        if (profile.kind() == StorageKind.OSS) return new OssXmlAnalyzer();
        if (profile.kind() == StorageKind.S3) return new S3CompatibleAnalyzer();
        return null;
    }
}
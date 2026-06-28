package burp.Utils;

/**
 * Detection result for a target.
 *
 * @param provider the detected cloud storage provider
 * @param kind     the API family (OSS, S3, GCS, etc.)
 * @param reason   short human-readable detection reason
 */
public record StorageProfile(StorageProvider provider, StorageKind kind, String reason) {

    public StorageProfile {
        provider = provider == null ? StorageProvider.UNKNOWN : provider;
        kind = kind == null ? StorageKind.UNKNOWN : kind;
        reason = reason == null ? "" : reason;
    }

    public boolean isSupported() {
        return provider != StorageProvider.UNKNOWN && (kind == StorageKind.OSS || kind == StorageKind.S3);
    }

    @Override
    public String toString() {
        return provider + "/" + kind + (reason.isEmpty() ? "" : " (" + reason + ")");
    }
}

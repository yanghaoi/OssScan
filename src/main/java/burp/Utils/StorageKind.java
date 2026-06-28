package burp.Utils;

/** High-level API family. */
public enum StorageKind {
    OSS,        // Alibaba OSS XML/headers
    S3,         // S3-compatible API family
    GCS,        // Google Cloud Storage
    UNKNOWN
}

package burp.Utils;

/**
 * Cloud/Object storage provider detected for a target host.
 */
public enum StorageProvider {
    ALIBABA_OSS,
    AWS_S3,
    TENCENT_COS,
    HUAWEI_OBS,
    CTYUN_ZOS,
    JDCLOUD_OSS,
    QINIU,
    MINIO,
    GCS,
    UNKNOWN;

    /** Whether the provider is broadly S3-compatible for common bucket APIs. */
    public boolean isS3Compatible() {
        switch (this) {
            case AWS_S3:
            case TENCENT_COS:
            case HUAWEI_OBS:
            case CTYUN_ZOS:
            case JDCLOUD_OSS:
            case MINIO:
                return true;
            default:
                return false;
        }
    }
}

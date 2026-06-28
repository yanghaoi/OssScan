package burp.Utils;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Reusable TTL-based dedup utility with automatic cleanup.
 * <p>
 * Replaces the duplicated dedup logic previously scattered across
 * {@link burp.BurpExtender} and {@link burp.Utils.Poc_Scan} with a single,
 * thread-safe implementation.
 */
public final class ScanDedup {

    private final ConcurrentHashMap<String, Long> store = new ConcurrentHashMap<>();
    private final long ttlMs;
    private final int cleanupThreshold;
    private static final int DEFAULT_CLEANUP_THRESHOLD = 2048;

    /**
     * @param ttlMs time-to-live in milliseconds for each entry
     */
    public ScanDedup(long ttlMs) {
        this(ttlMs, DEFAULT_CLEANUP_THRESHOLD);
    }

    /**
     * @param ttlMs            time-to-live in milliseconds
     * @param cleanupThreshold max entries before a cleanup sweep is triggered
     */
    public ScanDedup(long ttlMs, int cleanupThreshold) {
        this.ttlMs = ttlMs;
        this.cleanupThreshold = cleanupThreshold;
    }

    /**
     * Try to submit a key for processing.
     * <p>
     * 使用 putIfAbsent 保证原子性，避免多线程竞态导致同一 key 被多次接受。
     *
     * @param key the dedup key (host, URL, or composite)
     * @return {@code true} if the key should be processed (not seen within TTL),
     *         {@code false} if it was already submitted recently
     */
    public boolean trySubmit(String key) {
        if (key == null) return false;
        long now = System.currentTimeMillis();
        // 原子写入：仅当 key 不存在时写入当前时间
        Long old = store.putIfAbsent(key, now);
        if (old == null) {
            // 首次提交，接受
            if (store.size() > cleanupThreshold) {
                cleanup(now);
            }
            return true;
        }
        // key 已存在，检查 TTL
        if ((now - old) >= ttlMs) {
            // 已过期，尝试 CAS 替换（只允许一个线程成功）
            if (store.replace(key, old, now)) {
                if (store.size() > cleanupThreshold) {
                    cleanup(now);
                }
                return true;
            }
            // 另一个线程抢赢了替换或已清除
        }
        return false;
    }

    /**
     * Remove all entries whose TTL has expired.
     */
    public void cleanup() {
        cleanup(System.currentTimeMillis());
    }

    private void cleanup(long now) {
        try {
            store.keySet().removeIf(key -> {
                Long value = store.get(key);
                return value == null || (now - value) >= ttlMs;
            });
        } catch (Throwable ignored) {
            // best-effort cleanup
        }
    }

    /** Current number of tracked entries. */
    public int size() {
        return store.size();
    }

    /** Remove a specific key from the cache. */
    public void remove(String key) {
        if (key != null) store.remove(key);
    }

    /** Clear all entries. */
    public void clear() {
        store.clear();
    }
}

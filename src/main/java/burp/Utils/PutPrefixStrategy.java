package burp.Utils;

import burp.Utils.DebugLog;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * PUT 前缀策略：复用“已发现对象路径”的目录层级，从最深目录开始倒序向上尝试。
 *
 * 例：/upload/gym/200/SUB_VENUE/2025/09/04/SUBVENUExxx.png
 *  -> [/upload/gym/200/SUB_VENUE/2025/09/04/, /upload/gym/200/SUB_VENUE/2025/09/, ...]
 */
public final class PutPrefixStrategy {

    private PutPrefixStrategy() {}

    /**
     * 根据任意 URL path（文件或目录）生成 PUT 目录前缀列表。
     *
     * @param anyPath 以“/”开头的路径，可能是文件路径或目录路径
     * @param includeRoot 是否包含根目录“/”（默认建议 false）
     */
    public static List<String> build(String anyPath, boolean includeRoot) {
        
        DebugLog.debug("PutPrefixStrategy.build(): anyPath=" + anyPath + ", includeRoot=" + includeRoot);
        String dir = toDirectoryPath(anyPath);
        if (dir == null) {
            return includeRoot ? Collections.singletonList("/") : Collections.emptyList();
        }

        // 标准化：必须以 / 开头、以 / 结尾
        if (!dir.startsWith("/")) dir = "/" + dir;
        if (!dir.endsWith("/")) dir = dir + "/";

        // 根目录特殊处理
        if ("/".equals(dir)) {
            return includeRoot ? Collections.singletonList("/") : Collections.emptyList();
        }

        List<String> out = new ArrayList<>();
        String cur = dir;
        while (cur.length() > 1) {
            out.add(cur);
            cur = parentDir(cur);
            if (cur == null) break;
            if ("/".equals(cur)) {
                if (includeRoot) out.add("/");
                break;
            }
        }
        return out;
    }

    /**
     * 将 path 转为目录：
     * - 若是文件路径，取到最后一个“/”为止（包含“/”）
     * - 若已是目录路径（以 / 结尾），保持
     */
    private static String toDirectoryPath(String anyPath) {
        if (anyPath == null) return null;
        String p = anyPath.trim();
        if (p.isEmpty()) return null;
        if (!p.startsWith("/")) {
            // 允许传入不带 / 的情况
            p = "/" + p;
        }
        // 仅 query 的情况（/?acl）不适合作为目录
        if (p.startsWith("/?")) return null;
        if (p.endsWith("/")) return p;
        String pathOnly = p;
        int queryIndex = pathOnly.indexOf('?');
        if (queryIndex >= 0) {
            pathOnly = pathOnly.substring(0, queryIndex);
        }
        int lastSlash = pathOnly.lastIndexOf('/');
        String lastSegment = lastSlash >= 0 ? pathOnly.substring(lastSlash + 1) : pathOnly;
        if (!lastSegment.contains(".")) {
            return pathOnly + "/";
        }
        int idx = p.lastIndexOf('/');
        if (idx <= 0) return "/";
        return p.substring(0, idx + 1);
    }

    /**
     * 求父目录（输入必须以 / 结尾且以 / 开头，且不是根目录）
     */
    private static String parentDir(String dir) {
        if (dir == null) return null;
        String d = dir;
        if (!d.endsWith("/")) d = d + "/";
        // 去掉末尾 /
        String trimmed = d.substring(0, d.length() - 1);
        int idx = trimmed.lastIndexOf('/');
        if (idx < 0) return null;
        if (idx == 0) return "/";
        return trimmed.substring(0, idx + 1);
    }
}

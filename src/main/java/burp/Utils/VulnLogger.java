package burp.Utils;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.text.SimpleDateFormat;
import java.util.Date;
import burp.Utils.ConfigManager;

public final class VulnLogger {
    private static final String LOG_FILE_PREFIX = "OssScan_vuln-";
    private static final String LOG_FILE_SUFFIX = ".log";
    private static final SimpleDateFormat FILE_TS = new SimpleDateFormat("yyyy-MM-dd");
    private static final SimpleDateFormat TS = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");

    private VulnLogger() {}

    public static Path getLogPath() {
        return getDailyLogPath();
    }

    public static void logVulnerability(String finding, String host, String request, String requestBody) {
        Path logPath = getDailyLogPath();
        if (finding == null || finding.trim().isEmpty()) {
            return;
        }
        String timestamp = TS.format(new Date());
        StringBuilder sb = new StringBuilder();
        sb.append("=== OssScan Vulnerability Detected ===\n");
        sb.append("Timestamp: ").append(timestamp).append("\n");
        sb.append("Host: ").append(host == null ? "" : host).append("\n");
        sb.append("Finding: ").append(finding).append("\n");
        sb.append("Request:\n");
        sb.append(request == null ? "" : request).append("\n");
        if (requestBody != null && !requestBody.isEmpty()) {
            sb.append("\nRequest Body:\n");
            sb.append(requestBody).append("\n");
        }
        sb.append("------------------------------------------------------------\n");

        try {
            Files.createDirectories(logPath.getParent());
            Files.write(logPath, sb.toString().getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            DebugLog.error("VulnLogger failed to write log", e);
        }
    }

    private static Path getDailyLogPath() {
        return computeLogPath(FILE_TS.format(new Date()));
    }

    private static Path computeLogPath(String dateSuffix) {
        String fileName = LOG_FILE_PREFIX + dateSuffix + LOG_FILE_SUFFIX;
        try {
            Path configPath = ConfigManager.getDefaultConfigPath();
            ConfigManager.Config config = ConfigManager.load(configPath, false);
            if (config != null && config.logDirectory != null && !config.logDirectory.trim().isEmpty()) {
                String logDir = config.logDirectory.trim();
                Path logPath = Paths.get(logDir);
                if (!logPath.isAbsolute()) {
                    String userDir = System.getProperty("user.dir");
                    if (userDir != null && !userDir.isEmpty()) {
                        logPath = Paths.get(userDir).resolve(logPath);
                    }
                }
                return logPath.resolve(fileName);
            }

            // Prefer JVM working directory (plugin directory / user.dir) when available
            String userDir = System.getProperty("user.dir");
            if (userDir != null && !userDir.isEmpty()) {
                return Paths.get(userDir, fileName);
            }

            URL location = VulnLogger.class.getProtectionDomain().getCodeSource().getLocation();
            if (location != null) {
                URI uri = location.toURI();
                Path locationPath = Paths.get(uri);
                if (Files.isDirectory(locationPath)) {
                    return locationPath.resolve(fileName);
                }
                Path parent = locationPath.getParent();
                if (parent != null) {
                    return parent.resolve(fileName);
                }
            }
        } catch (Exception ignored) {
            // ignore and fall back
        }
        return Paths.get(System.getProperty("user.home"), ".OssScan", fileName);
    }
}

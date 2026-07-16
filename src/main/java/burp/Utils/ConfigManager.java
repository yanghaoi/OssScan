package burp.Utils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class ConfigManager {
    public static final String CONFIG_FILE_NAME = "OssScan_config.json";
    public static final String FIELD_MASTER_ENABLED = "master_enabled";
    public static final String FIELD_DEBUG_ENABLED = "debug_enabled";
    public static final String FIELD_SCAN_OFFICIAL_DOMAINS = "scan_official_domains";
    public static final String FIELD_SCAN_RESPONSE_BODY = "scan_response_body_for_non_file_requests";
    public static final String FIELD_LOG_DIRECTORY = "log_directory";
    public static final String FIELD_OFFICIAL_DOMAINS_BLOCKLIST = "official_domains_blocklist";
    public static final String FIELD_DISABLED_POC_TYPES = "disabled_poc_types";

    private ConfigManager() {}

    public static final class Config {
        public boolean masterEnabled = true;
        public boolean debugEnabled;
        public boolean scanOfficialDomains;
        public boolean scanResponseBodyForNonFileRequests;
        public String logDirectory;
        public Set<String> officialDomainsBlocklist;
        public Set<String> disabledPocTypes;

        public Config() {
            this.scanOfficialDomains = false;
            this.scanResponseBodyForNonFileRequests = false;
            this.logDirectory = null;
            this.officialDomainsBlocklist = new HashSet<>(Arrays.asList(
                    "alicdn.com",
                    "alibabausercontent.com",
                    "qq.com",
                    "qcloud.la"
            ));
            this.disabledPocTypes = new HashSet<>();
        }
    }

    public static Path getDefaultConfigPath() {
        String userDir = System.getProperty("user.dir");
        if (userDir != null && !userDir.isEmpty()) {
            return Paths.get(userDir, CONFIG_FILE_NAME);
        }
        return Paths.get(System.getProperty("user.home"), ".OssScan", CONFIG_FILE_NAME);
    }

    public static Config loadOrCreate(Path path, boolean defaultScanOfficial) {
        Config config = load(path, defaultScanOfficial);
        try {
            save(path, config);
        } catch (IOException ignored) {
            // ignore save failure; we still return loaded config
        }
        return config;
    }

    public static Config load(Path path, boolean defaultScanOfficial) {
        Config config = new Config();
        config.scanOfficialDomains = defaultScanOfficial;
        config.scanResponseBodyForNonFileRequests = false;
        config.debugEnabled = Boolean.parseBoolean(System.getProperty("ossscan.debug", "false"));
        config.logDirectory = null;

        if (path == null) {
            return config;
        }

        try {
            if (!Files.exists(path)) {
                return config;
            }
            String content = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
            if (content.trim().isEmpty()) {
                return config;
            }

            Boolean loadedMasterEnabled = parseBoolean(content, FIELD_MASTER_ENABLED);
            if (loadedMasterEnabled != null) {
                config.masterEnabled = loadedMasterEnabled;
            }

            Boolean loadedDebugEnabled = parseBoolean(content, FIELD_DEBUG_ENABLED);
            if (loadedDebugEnabled != null) {
                config.debugEnabled = loadedDebugEnabled;
            }

            Boolean loadedScanOfficial = parseBoolean(content, FIELD_SCAN_OFFICIAL_DOMAINS);
            if (loadedScanOfficial != null) {
                config.scanOfficialDomains = loadedScanOfficial;
            }

            Boolean loadedScanResponseBody = parseBoolean(content, FIELD_SCAN_RESPONSE_BODY);
            if (loadedScanResponseBody != null) {
                config.scanResponseBodyForNonFileRequests = loadedScanResponseBody;
            }

            String loadedLogDirectory = parseString(content, FIELD_LOG_DIRECTORY);
            if (loadedLogDirectory != null && !loadedLogDirectory.trim().isEmpty()) {
                config.logDirectory = loadedLogDirectory.trim();
            }

            Set<String> loadedBlocklist = parseStringArray(content, FIELD_OFFICIAL_DOMAINS_BLOCKLIST);
            if (!loadedBlocklist.isEmpty()) {
                config.officialDomainsBlocklist = loadedBlocklist;
            }

            Set<String> loadedDisabledPoc = parseStringArray(content, FIELD_DISABLED_POC_TYPES);
            if (!loadedDisabledPoc.isEmpty()) {
                config.disabledPocTypes = loadedDisabledPoc;
            }
        } catch (IOException ignored) {
            // ignore parse failures and continue with defaults
        }

        return config;
    }

    public static void save(Path path, Config config) throws IOException {
        if (path == null || config == null) {
            return;
        }

        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"").append(FIELD_MASTER_ENABLED).append("\": ")
                .append(config.masterEnabled).append(",\n");
        sb.append("  \"").append(FIELD_DEBUG_ENABLED).append("\": ")
                .append(config.debugEnabled).append(",\n");
        sb.append("  \"").append(FIELD_SCAN_OFFICIAL_DOMAINS).append("\": ")
                .append(config.scanOfficialDomains).append(",\n");
        sb.append("  \"").append(FIELD_SCAN_RESPONSE_BODY).append("\": ")
            .append(config.scanResponseBodyForNonFileRequests);

        // Write official domains blocklist
        sb.append(",\n  \"").append(FIELD_OFFICIAL_DOMAINS_BLOCKLIST).append("\": [\n");
        List<String> sortedBlocklist = new ArrayList<>(
                config.officialDomainsBlocklist == null ? Collections.emptySet() : config.officialDomainsBlocklist);
        Collections.sort(sortedBlocklist);
        for (int i = 0; i < sortedBlocklist.size(); i++) {
            sb.append("    \"").append(jsonEscape(sortedBlocklist.get(i))).append("\"");
            if (i < sortedBlocklist.size() - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }
        sb.append("  ]");

        if (config.logDirectory != null && !config.logDirectory.trim().isEmpty()) {
            sb.append(",\n  \"").append(FIELD_LOG_DIRECTORY).append("\": \"")
                    .append(jsonEscape(config.logDirectory.trim())).append("\"\n");
        }

        // Write disabled POC types
        sb.append(",\n  \"").append(FIELD_DISABLED_POC_TYPES).append("\": [\n");
        List<String> sortedDisabledPoc = new ArrayList<>(
                config.disabledPocTypes == null ? Collections.emptySet() : config.disabledPocTypes);
        Collections.sort(sortedDisabledPoc);
        for (int i = 0; i < sortedDisabledPoc.size(); i++) {
            sb.append("    \"").append(jsonEscape(sortedDisabledPoc.get(i))).append("\"");
            if (i < sortedDisabledPoc.size() - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }
        sb.append("  ]\n");

        sb.append("}\n");
        Files.write(path, sb.toString().getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    private static String jsonEscape(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static Set<String> parseStringArray(String json, String key) {
        Pattern pattern = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL | Pattern.CASE_INSENSITIVE);
        Matcher matcher = pattern.matcher(json);
        if (!matcher.find()) {
            return Collections.emptySet();
        }
        String arrayBody = matcher.group(1);
        Pattern itemPattern = Pattern.compile("\"([^\"]*)\"");
        Matcher itemMatcher = itemPattern.matcher(arrayBody);
        Set<String> values = new HashSet<>();
        while (itemMatcher.find()) {
            String value = itemMatcher.group(1).trim();
            if (value.startsWith(".")) {
                value = value.substring(1);
            }
            if (!value.isEmpty()) {
                values.add(value);
            }
        }
        return values;
    }

    private static Boolean parseBoolean(String json, String key) {
        Pattern pattern = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(true|false)", Pattern.CASE_INSENSITIVE);
        Matcher matcher = pattern.matcher(json);
        if (!matcher.find()) {
            return null;
        }
        return Boolean.valueOf(matcher.group(1).toLowerCase());
    }

    private static String parseString(String json, String key) {
        Pattern pattern = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
        Matcher matcher = pattern.matcher(json);
        if (!matcher.find()) {
            return null;
        }
        return matcher.group(1);
    }
}

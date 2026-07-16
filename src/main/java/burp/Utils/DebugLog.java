package burp.Utils;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;

import java.io.PrintWriter;
import java.text.SimpleDateFormat;
import javax.swing.*;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Date;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Lightweight logger for debugging inside Burp.
 *
 * Enable debug logs by:
 *  - setting JVM property: -Dossscan.debug=true
 *  - or calling DebugLog.setDebug(true) from code
 */
public final class DebugLog {
    private static volatile boolean DEBUG = Boolean.parseBoolean(System.getProperty("ossscan.debug", "false"));
    private static volatile PrintWriter out = new PrintWriter(System.out, true);
    private static volatile PrintWriter err = new PrintWriter(System.err, true);
    
    // Runtime-mode logging: when enabled, general DEBUG logs are suppressed
    // and only calls to DebugLog.runtime(tag, msg) (optionally filtered by tags)
    // will be emitted. This reduces noise for focused troubleshooting.
    private static volatile boolean RUNTIME_MODE = false;
    // preserve previous DEBUG state so we can restore when exiting runtime mode
    private static volatile boolean PREV_DEBUG = DEBUG;
    // optional allow-list of runtime tags; if empty, all runtime logs are allowed
    private static final Set<String> RUNTIME_TAGS = ConcurrentHashMap.newKeySet();

    // Optional per-thread context (e.g., scanId / host / path) for easier debugging
    private static final ThreadLocal<String> CTX = new ThreadLocal<>();

    public static void setContext(String ctx) {
        if (ctx == null || ctx.trim().isEmpty()) {
            CTX.remove();
        } else {
            CTX.set(ctx.trim());
        }
    }

    public static void clearContext() {
        CTX.remove();
    }

    private static String ctxPrefix() {
        String c = CTX.get();
        return (c == null || c.isEmpty()) ? "" : ("[" + c + "]");
    }


    // Bound UI toggles (optional)
    private static final List<JCheckBox> BOUND_TOGGLES = new ArrayList<>();

    private static final SimpleDateFormat TS = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");

    private DebugLog() {}

    private static Logging logging;

    public static void init(MontoyaApi api) {
        if (api == null) return;
        try {
            logging = api.logging();
            out = new PrintWriter(logging.output(), true);
            err = new PrintWriter(logging.error(), true);
        } catch (Throwable ignored) {
            // Fallback to System.out/err
        }
    }

    public static void setDebug(boolean enabled) {
        DEBUG = enabled;
        // keep any bound UI toggles in sync
        synchronized (BOUND_TOGGLES) {
            for (Iterator<JCheckBox> it = BOUND_TOGGLES.iterator(); it.hasNext(); ) {
                JCheckBox cb = it.next();
                if (cb == null) {
                    it.remove();
                    continue;
                }
                try {
                    if (cb.isSelected() != enabled) {
                        cb.setSelected(enabled);
                    }
                } catch (Throwable ignored) {
                    // ignore UI issues
                }
            }
        }
    }

    public static boolean isDebug() {
        return DEBUG;
    }

    /**
     * Enable or disable runtime-mode logging. When enabled, general DEBUG logs are
     * suppressed and only `runtime(...)` logs are emitted (subject to tag filters).
     * Previous debug state is restored when runtime mode is disabled.
     */
    public static void setRuntimeMode(boolean enabled) {
        if (enabled == RUNTIME_MODE) return;
        RUNTIME_MODE = enabled;
        if (enabled) {
            PREV_DEBUG = DEBUG;
            DEBUG = false;
        } else {
            DEBUG = PREV_DEBUG;
        }
    }

    public static boolean isRuntimeMode() {
        return RUNTIME_MODE;
    }

    /**
     * Add a runtime tag to the allow-list. If the allow-list is empty, all runtime tags are allowed.
     */
    public static void addRuntimeTag(String tag) {
        if (tag == null) return;
        RUNTIME_TAGS.add(tag.trim());
    }

    public static void clearRuntimeTags() {
        RUNTIME_TAGS.clear();
    }

    /**
     * Emit a runtime-level log for a specific tag. Only prints when runtime mode is enabled
     * and the tag passes the allow-list (if non-empty).
     */
    public static void runtime(String tag, String msg) {
        if (!RUNTIME_MODE) return;
        if (tag == null) tag = "";
        if (!RUNTIME_TAGS.isEmpty() && !RUNTIME_TAGS.contains(tag)) return;
        out.println(prefix("RUNTIME") + (tag.isEmpty() ? "" : ("[" + tag + "] ")) + msg);
    }

    /**
     * Bind a JCheckBox as a Debug toggle. Selecting it will enable/disable debug logs.
     * Multiple toggles can be bound; state will be kept in sync.
     */
    public static void bind(JCheckBox toggle) {
        if (toggle == null) return;
        // initial state
        toggle.setSelected(isDebug());
        synchronized (BOUND_TOGGLES) {
            BOUND_TOGGLES.add(toggle);
        }
        toggle.addActionListener(e -> {
            boolean enabled = toggle.isSelected();
            setDebug(enabled);
            info("Debug set to " + enabled);
        });
    }

    public static void debug(String msg) {
        if (!DEBUG) return;
        out.println(prefix("DEBUG") + msg);
    }

    public static void info(String msg) {
        out.println(prefix("INFO ") + msg);
    }

    public static void warn(String msg) {
        err.println(prefix("WARN ") + msg);
    }

    public static void error(String msg, Throwable t) {
        err.println(prefix("ERROR") + msg);
        if (t != null) {
            t.printStackTrace(err);
        }
    }

    private static String prefix(String level) {
        return "[" + TS.format(new Date()) + "][" + level + "][OssScan]" + ctxPrefix() + " ";
    }
}

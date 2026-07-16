package burp.ui;

import burp.Utils.Poc_Scan;
import burp.Utils.DebugLog;
import burp.Utils.VulnLogger;
import burp.Utils.ConfigManager;
import burp.ProxyProcessor;

import javax.swing.*;
import java.awt.*;

/**
 * 配置 Tab 面板，集中管理所有插件设置：
 * 调试开关、被动扫描参数、POC 类型过滤、日志/配置文件路径。
 */
public final class ConfigTab {

    private ConfigTab() {}

    public static JComponent build(
            ProxyProcessor.Config proxyConfig,
            ConfigManager.Config extensionConfig,
            Runnable saveConfigCallback,
            String configPath) {

        JPanel configPanel = new JPanel();
        configPanel.setLayout(new BoxLayout(configPanel, BoxLayout.PAGE_AXIS));

        // --- 总开关 ---
        JCheckBox masterToggle = new JCheckBox("启用扩展");
        masterToggle.setToolTipText("关闭后扩展不进行任何探测、POC 发送和检测");
        masterToggle.setSelected(extensionConfig == null || extensionConfig.masterEnabled);
        masterToggle.addActionListener(e -> {
            boolean enabled = masterToggle.isSelected();
            Poc_Scan.setMasterEnabled(enabled);
            if (extensionConfig != null) {
                extensionConfig.masterEnabled = enabled;
                saveConfigCallback.run();
            }
            DebugLog.info("masterEnabled updated: " + enabled);
        });

        JPanel masterRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        masterRow.setBorder(BorderFactory.createTitledBorder("总开关"));
        masterRow.add(masterToggle);
        configPanel.add(masterRow);

        // --- 调试 ---
        JCheckBox debugToggle = new JCheckBox("Debug");
        DebugLog.bind(debugToggle);
        // 调试开关状态持久化到配置文件
        debugToggle.addActionListener(e -> {
            if (extensionConfig != null) {
                extensionConfig.debugEnabled = debugToggle.isSelected();
                saveConfigCallback.run();
            }
        });

        JCheckBox runtimeToggle = new JCheckBox("Runtime");
        runtimeToggle.setToolTipText("Enable runtime logs in addition to debug logs.");
        runtimeToggle.addActionListener(e -> {
            boolean enabled = runtimeToggle.isSelected();
            DebugLog.setRuntimeMode(enabled);
            DebugLog.info("Runtime logging " + (enabled ? "enabled" : "disabled"));
        });

        JPanel debugRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        debugRow.setBorder(BorderFactory.createTitledBorder("调试"));
        debugRow.add(debugToggle);
        debugRow.add(Box.createHorizontalStrut(8));
        debugRow.add(runtimeToggle);
        configPanel.add(debugRow);

        // --- 被动扫描 ---
        JCheckBox officialToggle = new JCheckBox("扫描官方域名");
        officialToggle.setToolTipText("开启后将包含阿里巴巴、腾讯等官方 OSS 域名扫描（默认关闭）");
        officialToggle.setSelected(proxyConfig.scanOfficialDomains);
        officialToggle.addActionListener(e -> {
            boolean enabled = officialToggle.isSelected();
            proxyConfig.scanOfficialDomains = enabled;
            if (extensionConfig != null) {
                extensionConfig.scanOfficialDomains = enabled;
                saveConfigCallback.run();
            }
            DebugLog.info("scanOfficialDomains updated: " + enabled);
        });

        JCheckBox responseBodyToggle = new JCheckBox("扫描响应体 URL");
        responseBodyToggle.setToolTipText("针对非文件请求，解析响应体中的URL，默认开启");
        responseBodyToggle.setSelected(proxyConfig.scanResponseBodyForNonFileRequests);
        responseBodyToggle.addActionListener(e -> {
            boolean enabled = responseBodyToggle.isSelected();
            proxyConfig.scanResponseBodyForNonFileRequests = enabled;
            if (extensionConfig != null) {
                extensionConfig.scanResponseBodyForNonFileRequests = enabled;
                saveConfigCallback.run();
            }
            DebugLog.info("scanResponseBodyForNonFileRequests updated: " + enabled);
        });

        JPanel passiveCfgRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        passiveCfgRow.setBorder(BorderFactory.createTitledBorder("被动扫描"));
        passiveCfgRow.add(officialToggle);
        passiveCfgRow.add(Box.createHorizontalStrut(8));
        passiveCfgRow.add(responseBodyToggle);
        configPanel.add(passiveCfgRow);

        // --- POC 类型开关（仅对被动扫描生效） ---
        JPanel pocTypePanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        pocTypePanel.setBorder(BorderFactory.createTitledBorder("POC 类型开关（仅被动扫描）"));
        for (Poc_Scan.Finding finding : Poc_Scan.Finding.values()) {
            JCheckBox cb = new JCheckBox(findingDisplayName(finding));
            cb.setSelected(extensionConfig == null || !extensionConfig.disabledPocTypes.contains(finding.name()));
            cb.addActionListener(e -> {
                if (extensionConfig != null) {
                    if (cb.isSelected()) {
                        extensionConfig.disabledPocTypes.remove(finding.name());
                    } else {
                        extensionConfig.disabledPocTypes.add(finding.name());
                    }
                    Poc_Scan.setDisabledPocTypes(extensionConfig.disabledPocTypes);
                    saveConfigCallback.run();
                }
            });
            pocTypePanel.add(cb);
        }
        configPanel.add(pocTypePanel);

        // --- 路径 ---
        JLabel logPathLabel = new JLabel("日志文件:");
        JTextField logPathField = new JTextField(VulnLogger.getLogPath().toString(), 36);
        logPathField.setEditable(false);
        logPathField.setBackground(UIManager.getColor("TextField.background"));
        logPathField.setToolTipText("漏洞日志文件路径，每天一个日志文件");

        JLabel configPathLabel = new JLabel("配置文件:");
        JTextField configPathField = new JTextField(configPath, 36);
        configPathField.setEditable(false);
        configPathField.setBackground(UIManager.getColor("TextField.background"));
        configPathField.setToolTipText("当前插件使用的统一配置文件（OssScan_config.json）所在路径");

        JPanel pathRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        pathRow.setBorder(BorderFactory.createTitledBorder("路径"));
        pathRow.add(logPathLabel);
        pathRow.add(logPathField);
        pathRow.add(Box.createHorizontalStrut(8));
        pathRow.add(configPathLabel);
        pathRow.add(configPathField);
        configPanel.add(pathRow);

        JPanel configWrapper = new JPanel(new BorderLayout());
        configWrapper.add(configPanel, BorderLayout.NORTH);
        return new JScrollPane(configWrapper);
    }

    private static String findingDisplayName(Poc_Scan.Finding f) {
        if (f == null) return "";
        switch (f) {
            case BUCKET_LIST: return "Bucket遍历";
            case BUCKET_ACL: return "ACL可读";
            case BUCKET_POLICY: return "权限策略";
            case BUCKET_TAKEOVER: return "Bucket接管";
            case BUCKET_PARSE: return "解析漏洞";
            case BUCKET_PUT_UPLOAD: return "文件上传";
            default: return f.name();
        }
    }
}

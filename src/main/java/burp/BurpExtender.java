package burp;

import burp.Utils.Poc_Scan;
import burp.Utils.DebugLog;
import burp.Utils.VulnLogger;
import burp.Utils.ScanDedup;
import burp.ui.InitiativeScan;

import javax.swing.*;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;

import java.awt.*;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.List;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import burp.Utils.ConfigManager;

public class BurpExtender extends AbstractTableModel implements IBurpExtender, ITab, IMessageEditorController {

    private IExtensionHelpers helpers;
    private static IBurpExtenderCallbacks callbacks;
    private PrintWriter stdout;
    private IMessageEditor HRequestTextEditor;
    private IMessageEditor HResponseTextEditor;
    private IHttpRequestResponse currentlyDisplayedItem;

    // Always return a non-null UI component for ITab (avoid tab missing on init crash)
    private Component mainUi;

    private JTabbedPane M_JTabbedPane;
    private JSplitPane TopAndDown_SplitPane;

    private ArrayList<TablesData> Udatas = new ArrayList();

    private URLTable Utable;
    private IProxyListener proxyListener;
    private final ExecutorService scanExecutor = Executors.newFixedThreadPool(3);

    // 统一配置文件路径：使用 JVM 工作目录并固定为 OssScan_config.json
    public static final String OSS_SCAN_CONFIG_PATH = System.getProperty("user.dir") + File.separator + "OssScan_config.json";

    // Burp 项目级持久化 key（随 .burp 项目文件保存/加载）
    private static final String EXT_SETTING_PASSIVE = "oss_scan_passive";

    // Local config file support
    private Path configFilePath;
    private ConfigManager.Config extensionConfig;

    // Dedup: avoid repeatedly scanning same targets within a TTL window.
    private static final long SCAN_TTL_MS = 6L * 60L * 60L * 1000L; // 6 hours
    private static final long URL_SCAN_TTL_MS = 6L * 60L * 60L * 1000L; // 6 hours
    private final ScanDedup scanDedup = new ScanDedup(SCAN_TTL_MS, 4096);
    private final ScanDedup urlScanDedup = new ScanDedup(URL_SCAN_TTL_MS, 4096);

    // Proxy processor config, shared with UI toggle components
    final ProxyProcessor.Config proxyConfig = new ProxyProcessor.Config();

    private static String getBuildVersion() {
        try {
            Package p = BurpExtender.class.getPackage();
            String v = (p != null) ? p.getImplementationVersion() : null;
            if (v != null && !v.trim().isEmpty()) return v.trim();
        } catch (Throwable ignored) {}
        return "dev";
    }

private void saveConfigFile() {
    if (extensionConfig == null || configFilePath == null) {
        return;
    }
    try {
        ConfigManager.save(configFilePath, extensionConfig);
    } catch (Throwable ignored) {
        DebugLog.debug("Failed to persist OssScan_config.json: " + ignored);
    }
}

/** Callback from {@link ProxyProcessor} to add scan results to the UI table. */
private void addScanResult(String sourceUrl, String hosts, String message, String cloudProvider, IHttpRequestResponse requestResponse) {
    Udatas.add(new TablesData(Udatas.size() + 1, sourceUrl, hosts, cloudProvider, message, requestResponse));
    ((URLTableModel) Utable.getModel()).fireTableDataChanged();
    savePassiveResults();
}

    // Allow-ext persistence removed.


    public void registerExtenderCallbacks(IBurpExtenderCallbacks iBurpExtenderCallbacks) {
        callbacks = iBurpExtenderCallbacks;

        this.helpers = callbacks.getHelpers();

        String buildVer = getBuildVersion();

        callbacks.setExtensionName("OssScan_" + buildVer);

        this.stdout = new PrintWriter(callbacks.getStdout(), true);
        DebugLog.init(callbacks);
        DebugLog.info("Extension loaded. Debug=" + DebugLog.isDebug());

        // Load shared plugin configuration before building UI
        configFilePath = Paths.get(OSS_SCAN_CONFIG_PATH);
        extensionConfig = ConfigManager.loadOrCreate(configFilePath, false);
        proxyConfig.scanOfficialDomains = extensionConfig.scanOfficialDomains;
        proxyConfig.scanResponseBodyForNonFileRequests = extensionConfig.scanResponseBodyForNonFileRequests;
        // 总开关 & 禁用 POC 类型注入 Poc_Scan
        Poc_Scan.setMasterEnabled(extensionConfig.masterEnabled);
        Poc_Scan.setDisabledPocTypes(extensionConfig.disabledPocTypes);

        // Prefer using JVM working directory like other plugins: System.getProperty("user.dir")
        String pluginDir = System.getProperty("user.dir");
        String configPath = OSS_SCAN_CONFIG_PATH;
        stdout.println("插件目录: " + pluginDir);
        stdout.println("配置文件路径: " + configPath);
        stdout.println("日志路径: " + VulnLogger.getLogPath());

        try {
        M_JTabbedPane = new JTabbedPane();
        TopAndDown_SplitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        Utable = new URLTable(new URLTableModel(Udatas));
        Utable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        JScrollPane urlJScrollPane = new JScrollPane(Utable);
        TopAndDown_SplitPane.setTopComponent(urlJScrollPane);
        HRequestTextEditor = callbacks.createMessageEditor(BurpExtender.this, false);
        HResponseTextEditor = callbacks.createMessageEditor(BurpExtender.this, false);
        JSplitPane RqAndRp_SplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        RqAndRp_SplitPane.setResizeWeight(0.5);
        JTabbedPane Ltable = new JTabbedPane();
        JTabbedPane Rtable = new JTabbedPane();
        Ltable.addTab("Request", HRequestTextEditor.getComponent());
        Rtable.addTab("Response", HResponseTextEditor.getComponent());
        RqAndRp_SplitPane.setLeftComponent(Ltable);
        RqAndRp_SplitPane.setRightComponent(Rtable);
        TopAndDown_SplitPane.setBottomComponent(RqAndRp_SplitPane);

        JCheckBox showFindingsOnlyToggle = new JCheckBox("仅显示问题项");
        showFindingsOnlyToggle.setToolTipText("启用后仅显示已确认存在风险的记录行");

        showFindingsOnlyToggle.addActionListener(e -> {
            boolean onlyFindings = showFindingsOnlyToggle.isSelected();
            if (Utable.getRowSorter() instanceof TableRowSorter) {
                @SuppressWarnings("unchecked")
                TableRowSorter<URLTableModel> sorter = (TableRowSorter<URLTableModel>) Utable.getRowSorter();
                if (onlyFindings) {
                    sorter.setRowFilter(new RowFilter<URLTableModel, Integer>() {
                        @Override
                        public boolean include(Entry<? extends URLTableModel, ? extends Integer> entry) {
                            Object value = entry.getValue(4);
                            if (!(value instanceof String)) {
                                return false;
                            }
                            String issue = ((String) value).trim();
                            return switch (issue) {
                                case "未发现漏洞", "目标网络不可达", "网络不可达", "未发现OSS响应头特征" -> false;
                                default -> !issue.isEmpty();
                            };
                        }
                    });
                } else {
                    sorter.setRowFilter(null);
                }
            }
        });

        // 被动扫描 Tab：仅保留表格 + Show findings only 过滤器
        JPanel passiveTopBar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        passiveTopBar.add(showFindingsOnlyToggle);

        JPanel passiveContainer = new JPanel(new BorderLayout());
        passiveContainer.add(passiveTopBar, BorderLayout.NORTH);
        passiveContainer.add(TopAndDown_SplitPane, BorderLayout.CENTER);

        M_JTabbedPane.add("被动扫描", passiveContainer);

        // ===== 主动扫描 Tab =====
        InitiativeScan initiativeScan = new InitiativeScan();
        JSplitPane jSplitPane = initiativeScan.InitiativeUI();
        M_JTabbedPane.add("主动扫描", jSplitPane);

        // ===== 配置 Tab =====
        M_JTabbedPane.add("配置", burp.ui.ConfigTab.build(proxyConfig, extensionConfig, this::saveConfigFile, configPath));

        // UI ready for ITab
        mainUi = M_JTabbedPane;

        // 注册代理监听器（使用 ProxyProcessor 解耦）
        proxyListener = new ProxyProcessor(callbacks, helpers, scanExecutor, scanDedup, urlScanDedup,
                proxyConfig, this::addScanResult, SCAN_TTL_MS,
                extensionConfig.officialDomainsBlocklist);
        callbacks.registerProxyListener(proxyListener);

        // 加载项目级持久化的扫描结果
        loadPassiveResults();

            // Ensure Suite tab is registered after successful init
            try {
                callbacks.addSuiteTab(this);
            } catch (Throwable ignored) {}

        } catch (Throwable t) {
            t.printStackTrace(stdout);

            JTextArea ta = new JTextArea();
            ta.setEditable(false);
            ta.setText("OssScan init failed:\n\n" + t + "\n\nSee Extender -> Extensions -> Errors/Output for full stack trace.");
            mainUi = new JScrollPane(ta);

            try {
                callbacks.addSuiteTab(this);
            } catch (Throwable ignored) {}
        }
    }

    @Override
    public int getRowCount() {
        return 0;
    }

    @Override
    public int getColumnCount() {
        return 0;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        return null;
    }


    // 定义了一个继承自 AbstractTableModel 的 URLTableModel 类
    class URLTableModel extends AbstractTableModel {
        // 定义了一个字符串数组，用于存储表格的列名
        private final String[] columnNames = {"ID","SourceURL", "ScanHost", "Cloud", "Issue"};

        // 定义了一个 ArrayList，用于存储表格数据，类型为 BurpExtender.TablesData
        private final ArrayList<BurpExtender.TablesData> Udatas;

        // 构造函数，接收一个包含表格数据的 ArrayList
        public URLTableModel(ArrayList<BurpExtender.TablesData> Udatas) {
            this.Udatas = Udatas;
        }

        // 实现 getRowCount 方法，返回表格的行数，即数据列表的大小
        @Override
        public int getRowCount() {
            return Udatas.size();
        }

        // 实现 getColumnCount 方法，返回表格的列数，即列名数组的长度
        @Override
        public int getColumnCount() {
            return columnNames.length;
        }

        // 实现 getColumnName 方法，根据给定的列索引返回相应的列名
        @Override
        public String getColumnName(int columnIndex) {
            return columnNames[columnIndex];
        }

        // 返回列类型，使 TableRowSorter 能正确按数据类型排序
        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return switch (columnIndex) {
                case 0 -> Integer.class;  // ID 列按数字排序
                default -> String.class;
            };
        }

        // 实现 getValueAt 方法，根据给定的行和列索引返回单元格的值
        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            // 获取指定行的数据对象
            TablesData datas = Udatas.get(rowIndex);
            // 根据列索引返回相应的值
            switch (columnIndex) {
                case 0: // ID 列
                    return datas.id;
                case 1: // URL 列
                    return datas.source;
                case 2: // URL 列
                    return datas.url;
                case 3: // Cloud 列
                    return datas.cloud;
                case 4: // Issue 列
                    return datas.issue;
                default:
                    return null; // 如果列索引无效，则返回 null
            }
        }
        // 清除表格数据的方法
        public void clearData() {
            Udatas.clear();
            fireTableDataChanged();
        }

        // 删除特定行的方法
        public void removeRow(int row) {
            if (row >= 0 && row < Udatas.size()) {
                Udatas.remove(row);
                fireTableRowsDeleted(row, row); // 通知表格已删除一行
            }
        }
        //复制所有行的 url 请求
        public void copyUrl(int row) {
            copyUrl(new int[]{row});
        }

        public void copyUrl(int[] rows) {
            if (rows == null || rows.length == 0) {
                return;
            }

            StringBuilder builder = new StringBuilder();
            for (int row : rows) {
                if (row >= 0 && row < Udatas.size()) {
                    TablesData dataEntry = Udatas.get(row);
                    if (dataEntry != null && dataEntry.requestResponse != null) {
                        try {
                            String fullUrl = buildFullRequestUrl(dataEntry.requestResponse);
                            if (fullUrl == null || fullUrl.trim().isEmpty()) {
                                continue;
                            }
                            if (builder.length() > 0) {
                                builder.append('\n');
                            }
                            builder.append(fullUrl);
                        } catch (Exception e) {
                            stdout.println("Error copying URL: " + e.getMessage());
                        }
                    }
                }
            }

            String selectionText = builder.toString().trim();
            if (selectionText.isEmpty()) {
                return;
            }

            StringSelection selection = new StringSelection(selectionText);
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            clipboard.setContents(selection, null);
        }

        public void copySourceUrl(int[] rows) {
            if (rows == null || rows.length == 0) {
                return;
            }

            StringBuilder builder = new StringBuilder();
            for (int row : rows) {
                if (row >= 0 && row < Udatas.size()) {
                    TablesData dataEntry = Udatas.get(row);
                    if (dataEntry != null && dataEntry.source != null) {
                        if (builder.length() > 0) {
                            builder.append('\n');
                        }
                        builder.append(dataEntry.source);
                    }
                }
            }

            String selectionText = builder.toString().trim();
            if (selectionText.isEmpty()) {
                return;
            }

            StringSelection selection = new StringSelection(selectionText);
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            clipboard.setContents(selection, null);
        }

        private String buildFullRequestUrl(IHttpRequestResponse requestResponse) {
            if (requestResponse == null) {
                return null;
            }

            try {
                IRequestInfo requestInfo = helpers.analyzeRequest(requestResponse);
                if (requestInfo != null && requestInfo.getUrl() != null) {
                    java.net.URL url = requestInfo.getUrl();
                    if (url.getProtocol() != null && url.getHost() != null) {
                        return url.toString();
                    }
                }
            } catch (Exception ignored) {
            }

            IHttpService httpService = requestResponse.getHttpService();
            if (httpService == null) {
                return null;
            }

            try {
                byte[] request = requestResponse.getRequest();
                String requestString = new String(request, "UTF-8");
                String[] lines = requestString.split("\r\n");
                if (lines.length == 0) {
                    return null;
                }
                String[] parts = lines[0].split(" ");
                if (parts.length < 2) {
                    return null;
                }
                String path = parts[1];
                String protocol = httpService.getProtocol();
                if (protocol == null || protocol.trim().isEmpty()) {
                    protocol = (httpService.getPort() == 443 || httpService.getPort() == 8443) ? "https" : "http";
                }
                int port = httpService.getPort();
                boolean defaultPort = ("https".equalsIgnoreCase(protocol) && port == 443) || ("http".equalsIgnoreCase(protocol) && port == 80);
                String hostPort = defaultPort ? httpService.getHost() : (httpService.getHost() + ":" + port);
                if (!path.startsWith("/")) {
                    path = "/" + path;
                }
                return protocol + "://" + hostPort + path;
            } catch (Exception ignored) {
                return null;
            }
        }
    }
    @Override
    public IHttpService getHttpService() {
        return currentlyDisplayedItem == null ? null : currentlyDisplayedItem.getHttpService();
    }

    @Override
    public byte[] getRequest() {
        return currentlyDisplayedItem == null ? null : currentlyDisplayedItem.getRequest();
    }

    @Override
    public byte[] getResponse() {
        return currentlyDisplayedItem == null ? null : currentlyDisplayedItem.getResponse();
    }

    //存储每行数据
    public static class TablesData {
        final int id;
        final String source;
        final String url;
        final String cloud;
        final String issue;
        final IHttpRequestResponse requestResponse;

        public TablesData(int id, String source, String url, String cloud, String issue, IHttpRequestResponse requestResponse) {
            this.id = id;
            this.source = source;
            this.url = url;
            this.cloud = cloud;
            this.issue = issue;
            this.requestResponse = requestResponse;
        }
    }
    //用于显示TablesData列表中的数据，并处理表格选择事件
    public class URLTable extends JTable {
        public URLTable(TableModel tableModel) {
            super(tableModel);
            setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
            setFillsViewportHeight(true);
            setRowSorter(new TableRowSorter<>((URLTableModel) tableModel));

            DefaultTableCellRenderer centerRenderer = new DefaultTableCellRenderer();
            centerRenderer.setHorizontalAlignment(SwingConstants.CENTER);
            if (getColumnModel().getColumnCount() >= 5) {
                getColumnModel().getColumn(0).setCellRenderer(centerRenderer);
            }

            addComponentListener(new java.awt.event.ComponentAdapter() {
                @Override
                public void componentResized(java.awt.event.ComponentEvent e) {
                    adjustColumnWidths();
                }
            });
            SwingUtilities.invokeLater(this::adjustColumnWidths);
            setupPopupMenu(); // 在构造函数中调用
        }

        private void adjustColumnWidths() {
            if (getColumnModel().getColumnCount() < 5) {
                return;
            }

            int totalWidth = getWidth();
            if (totalWidth <= 0) {
                return;
            }

            int idWidth = Math.max(40, (int) (totalWidth * 0.15));
            int sourceWidth = Math.max(100, (int) (totalWidth * 0.35));
            int hostWidth = Math.max(100, (int) (totalWidth * 0.20));
            int cloudWidth = Math.max(60, (int) (totalWidth * 0.15));
            int issueWidth = Math.max(80, totalWidth - idWidth - sourceWidth - hostWidth - cloudWidth);
            if (issueWidth < 80) {
                issueWidth = 80;
            }

            getColumnModel().getColumn(0).setMinWidth(40);
            getColumnModel().getColumn(0).setPreferredWidth(idWidth);
            getColumnModel().getColumn(0).setMaxWidth(90);

            getColumnModel().getColumn(1).setMinWidth(100);
            getColumnModel().getColumn(1).setPreferredWidth(sourceWidth);

            getColumnModel().getColumn(2).setMinWidth(100);
            getColumnModel().getColumn(2).setPreferredWidth(hostWidth);

            getColumnModel().getColumn(3).setMinWidth(60);
            getColumnModel().getColumn(3).setPreferredWidth(cloudWidth);

            getColumnModel().getColumn(4).setMinWidth(80);
            getColumnModel().getColumn(4).setPreferredWidth(issueWidth);

            revalidate();
            repaint();
        }

        private void setupPopupMenu() {
            JPopupMenu popupMenu = new JPopupMenu();

            JMenuItem clearAll = new JMenuItem("Clear All");
            clearAll.addActionListener(e -> {
                ((URLTableModel) getModel()).clearData();
                savePassiveResults();
            });

            JMenuItem deleteRow = new JMenuItem("Delete Selected Row(s)");
            deleteRow.addActionListener(e -> {
                int[] selectedRows = getSelectedRows();
                if (selectedRows == null || selectedRows.length == 0) return;
                // runtime log the selection count and each selected ID
                DebugLog.runtime("UI", "SelectedRows count=" + selectedRows.length);
                // collect model indices and their IDs
                java.util.List<Integer> modelIndices = new java.util.ArrayList<>();
                BurpExtender.URLTableModel model = (BurpExtender.URLTableModel) getModel();
                for (int v : selectedRows) {
                    int modelRow = convertRowIndexToModel(v);
                    if (modelRow >= 0 && modelRow < model.Udatas.size()) {
                        BurpExtender.TablesData d = model.Udatas.get(modelRow);
                        DebugLog.runtime("UI", "SelectedRow -> viewIndex=" + v + ", modelIndex=" + modelRow + ", Id=" + d.id + ", URL=" + d.url);
                        modelIndices.add(modelRow);
                    }
                }
                // sort descending to remove without shifting earlier indices
                modelIndices.sort(java.util.Collections.reverseOrder());
                for (int mi : modelIndices) {
                    model.removeRow(mi);
                }
                savePassiveResults();
            });

            JMenuItem copyScanHost = new JMenuItem("Copy PayloadURL(s)");
            copyScanHost.addActionListener(e -> {
                int[] selectedRows = getSelectedRows();
                if (selectedRows == null || selectedRows.length == 0) return;
                ((URLTableModel) getModel()).copyUrl(Arrays.stream(selectedRows).map(this::convertRowIndexToModel).toArray());
            });

            JMenuItem copySourceUrl = new JMenuItem("Copy SourceURL(s)");
            copySourceUrl.addActionListener(e -> {
                int[] selectedRows = getSelectedRows();
                if (selectedRows == null || selectedRows.length == 0) return;
                ((URLTableModel) getModel()).copySourceUrl(Arrays.stream(selectedRows).map(this::convertRowIndexToModel).toArray());
            });

            popupMenu.add(clearAll);
            popupMenu.add(deleteRow);
            popupMenu.add(copyScanHost);
            popupMenu.add(copySourceUrl);

            popupMenu.addPopupMenuListener(new PopupMenuListener() {
                @Override
                public void popupMenuWillBecomeVisible(PopupMenuEvent e) {
                    int[] selectedRows = getSelectedRows();
                    boolean hasSelection = selectedRows != null && selectedRows.length > 0;
                    copyScanHost.setVisible(hasSelection);
                    copySourceUrl.setVisible(hasSelection);
                }

                @Override
                public void popupMenuWillBecomeInvisible(PopupMenuEvent e) {
                }

                @Override
                public void popupMenuCanceled(PopupMenuEvent e) {
                }
            });

            this.setComponentPopupMenu(popupMenu);
        }

        //选中表格中的某一行
        public void changeSelection(int row, int col, boolean toggle, boolean extend) {
            super.changeSelection(row, col, toggle, extend);
            // 从模型中获取当前行的数据
            BurpExtender.URLTableModel model = (BurpExtender.URLTableModel) getModel();
            BurpExtender.TablesData dataEntry = model.Udatas.get(convertRowIndexToModel(row));

            if (dataEntry != null && dataEntry.requestResponse != null) {
                HRequestTextEditor.setMessage(dataEntry.requestResponse.getRequest(), true);
                HResponseTextEditor.setMessage(dataEntry.requestResponse.getResponse(), false);
                currentlyDisplayedItem = dataEntry.requestResponse;
            }
        }
    }
    public static IBurpExtenderCallbacks getCallbacks() {
        return callbacks;
    }

    public static IExtensionHelpers getHelpers() {
        return callbacks.getHelpers();
    }

    // 返回 Tab 的名字
    public String getTabCaption() {
        return "OssScan";
    }

    // 返回 UI 的主界面变量
    public Component getUiComponent() {
        return mainUi;
    }

    // ========== 项目级扫描结果持久化（被动扫描） ==========

    private void savePassiveResults() {
        try {
            if (callbacks == null) return;
            StringBuilder sb = new StringBuilder();
            sb.append("[\n");
            for (int i = 0; i < Udatas.size(); i++) {
                TablesData d = Udatas.get(i);
                sb.append("  {\n");
                sb.append("    \"source\": ").append(jsonEscape(d.source)).append(",\n");
                sb.append("    \"url\": ").append(jsonEscape(d.url)).append(",\n");
                sb.append("    \"cloud\": ").append(jsonEscape(d.cloud)).append(",\n");
                sb.append("    \"issue\": ").append(jsonEscape(d.issue)).append("\n");
                if (d.requestResponse != null && d.requestResponse.getHttpService() != null) {
                    IHttpService svc = d.requestResponse.getHttpService();
                    byte[] req = d.requestResponse.getRequest();
                    byte[] resp = d.requestResponse.getResponse();
                    sb.append(",\n");
                    sb.append("    \"host\": ").append(jsonEscape(svc.getHost())).append(",\n");
                    sb.append("    \"port\": ").append(svc.getPort()).append(",\n");
                    sb.append("    \"protocol\": ").append(jsonEscape(svc.getProtocol())).append(",\n");
                    sb.append("    \"request\": \"").append(req != null ? Base64.getEncoder().encodeToString(req) : "").append("\",\n");
                    sb.append("    \"response\": \"").append(resp != null ? Base64.getEncoder().encodeToString(resp) : "").append("\"\n");
                }
                sb.append("  }");
                if (i < Udatas.size() - 1) sb.append(",");
                sb.append("\n");
            }
            sb.append("]\n");
            callbacks.saveExtensionSetting(EXT_SETTING_PASSIVE, sb.toString());
        } catch (Throwable t) {
            DebugLog.debug("savePassiveResults failed: " + t.getMessage());
        }
    }

    private void loadPassiveResults() {
        try {
            if (callbacks == null) return;
            String json = callbacks.loadExtensionSetting(EXT_SETTING_PASSIVE);
            if (json == null || json.trim().isEmpty() || json.trim().equals("[]")) return;

            Udatas.clear();
            Pattern objPattern = Pattern.compile("\\{[^}]+\\}", Pattern.DOTALL);
            Matcher matcher = objPattern.matcher(json);

            while (matcher.find()) {
                String obj = matcher.group();
                String source = extractJsonStr(obj, "source");
                String url = extractJsonStr(obj, "url");
                String cloud = extractJsonStr(obj, "cloud");
                String issue = extractJsonStr(obj, "issue");
                String host = extractJsonStr(obj, "host");
                int port = extractJsonInt(obj, "port", 443);
                String protocol = extractJsonStr(obj, "protocol");
                String reqB64 = extractJsonStr(obj, "request");
                String respB64 = extractJsonStr(obj, "response");

                byte[] request = (reqB64 == null || reqB64.isEmpty()) ? null : Base64.getDecoder().decode(reqB64);
                byte[] response = (respB64 == null || respB64.isEmpty()) ? null : Base64.getDecoder().decode(respB64);

                IHttpService httpService = null;
                if (host != null && !host.isEmpty()) {
                    httpService = new PersistentHttpMessage.Service(host, port, protocol != null ? protocol : "http");
                }

                IHttpRequestResponse rr = new PersistentHttpMessage(request, response, httpService);
                Udatas.add(new TablesData(Udatas.size() + 1,
                        source != null ? source : "",
                        url != null ? url : "",
                        cloud != null ? cloud : "",
                        issue != null ? issue : "",
                        rr));
            }

            SwingUtilities.invokeLater(() -> ((URLTableModel) Utable.getModel()).fireTableDataChanged());
        } catch (Throwable t) {
            DebugLog.debug("loadPassiveResults failed: " + t.getMessage());
        }
    }

    private static String extractJsonStr(String json, String key) {
        try {
            Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
            Matcher m = p.matcher(json);
            return m.find() ? m.group(1) : "";
        } catch (Throwable t) {
            return "";
        }
    }

    private static int extractJsonInt(String json, String key, int defaultVal) {
        try {
            Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(\\d+)", Pattern.CASE_INSENSITIVE);
            Matcher m = p.matcher(json);
            return m.find() ? Integer.parseInt(m.group(1)) : defaultVal;
        } catch (Throwable t) {
            return defaultVal;
        }
    }

    private static String jsonEscape(String s) {
        if (s == null) return "\"\"";
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + "\"";
    }

}

package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import burp.Utils.ConfigManager;

public class BurpExtender extends AbstractTableModel implements BurpExtension {

    private static MontoyaApi api;
    private Logging logging;
    private UserInterface userInterface;
    private PrintWriter stdout;
    private HttpRequestEditor HRequestTextEditor;
    private HttpResponseEditor HResponseTextEditor;
    private HttpRequestResponse currentlyDisplayedItem;

    // Always return a non-null UI component for ITab (avoid tab missing on init crash)
    private Component mainUi;

    private JTabbedPane M_JTabbedPane;
    private JSplitPane TopAndDown_SplitPane;

    private ArrayList<TablesData> Udatas = new ArrayList();

    private URLTable Utable;
    private final ExecutorService scanExecutor = Executors.newFixedThreadPool(3);
    private InitiativeScan initiativeScan;

    // 统一配置文件路径：使用 JVM 工作目录并固定为 OssScan_config.json
    public static final String OSS_SCAN_CONFIG_PATH = System.getProperty("user.dir") + File.separator + "OssScan_config.json";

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
private void addScanResult(String sourceUrl, String hosts, String message, String cloudProvider, HttpRequestResponse requestResponse) {
    Udatas.add(new TablesData(Udatas.size() + 1, sourceUrl, hosts, cloudProvider, message, requestResponse));
    ((URLTableModel) Utable.getModel()).fireTableDataChanged();
    savePassiveResults();
}

    // Allow-ext persistence removed.


    public void initialize(MontoyaApi montoyaApi) {
        api = montoyaApi;
        logging = api.logging();
        userInterface = api.userInterface();

        String buildVer = getBuildVersion();

        api.extension().setName("OssScan_" + buildVer);

        this.stdout = new PrintWriter(logging.output(), true);
        DebugLog.init(api);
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
        HRequestTextEditor = userInterface.createHttpRequestEditor();
        HResponseTextEditor = userInterface.createHttpResponseEditor();
        JSplitPane RqAndRp_SplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        RqAndRp_SplitPane.setResizeWeight(0.5);
        JTabbedPane Ltable = new JTabbedPane();
        JTabbedPane Rtable = new JTabbedPane();
        Ltable.addTab("Request", HRequestTextEditor.uiComponent());
        Rtable.addTab("Response", HResponseTextEditor.uiComponent());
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
        initiativeScan = new InitiativeScan();
        JSplitPane jSplitPane = initiativeScan.InitiativeUI();
        M_JTabbedPane.add("主动扫描", jSplitPane);

        // ===== 配置 Tab =====
        M_JTabbedPane.add("配置", burp.ui.ConfigTab.build(proxyConfig, extensionConfig, this::saveConfigFile, configPath));

        // UI ready for ITab
        mainUi = M_JTabbedPane;

        // 注册代理监听器（使用 ProxyProcessor 解耦）
        var proxyProcessor = new ProxyProcessor(api, scanExecutor, scanDedup, urlScanDedup,
                proxyConfig, this::addScanResult, SCAN_TTL_MS,
                extensionConfig.officialDomainsBlocklist);
        api.proxy().registerRequestHandler(proxyProcessor);
        api.proxy().registerResponseHandler(proxyProcessor);

        // 注册扩展卸载处理器：扩展卸载时保存数据
        api.extension().registerUnloadingHandler(() -> {
            savePassiveResults();
            if (initiativeScan != null) {
                initiativeScan.saveActiveResults();
            }
        });

        // 加载项目级持久化的扫描结果（从 companion 文件恢复）
        loadPassiveResults();

            // Ensure Suite tab is registered after successful init
            try {
                userInterface.registerSuiteTab("OssScan", mainUi);
            } catch (Throwable ignored) {}

        } catch (Throwable t) {
            t.printStackTrace(stdout);

            JTextArea ta = new JTextArea();
            ta.setEditable(false);
            ta.setText("OssScan init failed:\n\n" + t + "\n\nSee Extender -> Extensions -> Errors/Output for full stack trace.");
            mainUi = new JScrollPane(ta);

            try {
                userInterface.registerSuiteTab("OssScan", mainUi);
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

        private String buildFullRequestUrl(HttpRequestResponse requestResponse) {
            if (requestResponse == null || requestResponse.request() == null) {
                stdout.println("[buildFullRequestUrl] null request");
                return null;
            }

            // 优先尝试从 request.url() 获取完整 URL
            try {
                String url = requestResponse.request().url();
                stdout.println("[buildFullRequestUrl] url() returned: " + url);
                // url() 可能只返回路径（没有 HttpService 时），需要判断是否是完整 URL
                if (url != null && (url.startsWith("http://") || url.startsWith("https://"))) {
                    return url;
                }
                stdout.println("[buildFullRequestUrl] url() returned path only, will try to construct full URL");
            } catch (Exception e) {
                stdout.println("[buildFullRequestUrl] url() failed: " + e.getMessage());
            }

            // 从请求行 + HttpService/Host 头拼接完整 URL
            try {
                ByteArray requestBytes = requestResponse.request().toByteArray();
                String requestString = requestBytes.toString();
                String[] lines = requestString.split("\r\n");
                if (lines.length == 0) {
                    stdout.println("[buildFullRequestUrl] empty request lines");
                    return null;
                }
                String[] parts = lines[0].split(" ");
                if (parts.length < 2) {
                    stdout.println("[buildFullRequestUrl] invalid first line: " + lines[0]);
                    return null;
                }
                String path = parts[1];
                if (!path.startsWith("/")) path = "/" + path;
                stdout.println("[buildFullRequestUrl] path=" + path + ", firstLine=" + lines[0]);

                // 优先使用 HttpService
                String host;
                int port;
                boolean secure;
                HttpService httpService = requestResponse.httpService();
                if (httpService != null) {
                    host = httpService.host();
                    port = httpService.port();
                    secure = httpService.secure();
                    stdout.println("[buildFullRequestUrl] using httpService: host=" + host + ", port=" + port + ", secure=" + secure);
                } else {
                    // 回退：从 Host 请求头解析主机名
                    String hostHeader = parseHostHeader(lines);
                    stdout.println("[buildFullRequestUrl] httpService=null, hostHeader=" + (hostHeader != null ? hostHeader : "null"));
                    if (hostHeader == null) {
                        stdout.println("[buildFullRequestUrl] no host header, returning path only: " + path);
                        return path;
                    }
                    host = hostHeader;
                    port = 443;
                    secure = true;
                }

                String protocol = secure ? "https" : "http";
                boolean defaultPort = (secure && port == 443) || (!secure && port == 80);
                String hostPort = defaultPort ? host : (host + ":" + port);
                String result = protocol + "://" + hostPort + path;
                stdout.println("[buildFullRequestUrl] result=" + result);
                return result;
            } catch (Exception e) {
                stdout.println("[buildFullRequestUrl] exception: " + e.getMessage());
                return null;
            }
        }

        /** 从 HTTP 请求头中提取 Host 值（不含端口权威判断，只取原始值） */
        private String parseHostHeader(String[] lines) {
            for (String line : lines) {
                if (line == null) continue;
                String lower = line.toLowerCase(Locale.ROOT).trim();
                if (lower.startsWith("host:")) {
                    String val = line.substring(line.indexOf(':') + 1).trim();
                    stdout.println("[parseHostHeader] found host=" + val);
                    return val;
                }
            }
            stdout.println("[parseHostHeader] no host header found");
            return null;
        }
    }
    //存储每行数据
    public static class TablesData {
        final int id;
        final String source;
        final String url;
        final String cloud;
        final String issue;
        final HttpRequestResponse requestResponse;

        public TablesData(int id, String source, String url, String cloud, String issue, HttpRequestResponse requestResponse) {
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
                HttpRequestResponse rr = dataEntry.requestResponse;
                if (rr.request() != null) {
                    HRequestTextEditor.setRequest(rr.request());
                }
                if (rr.response() != null) {
                    HResponseTextEditor.setResponse(rr.response());
                }
                currentlyDisplayedItem = rr;
            }
        }
    }
    public static MontoyaApi getApi() {
        return api;
    }

    // ========== 项目级扫描结果持久化（被动扫描） ==========
    // 使用 Montoya API 原生 PersistedObject API，
    // 通过 setHttpRequestResponse / setChildObject / PersistedList 存储，
    // 数据自动跟随 .burp 项目文件保存/加载，实现项目级隔离。

    private PersistedObject extensionData() {
        return api.persistence().extensionData();
    }

    private void savePassiveResults() {
        try {
            if (api == null) return;
            // 清理旧数据
            PersistedList<String> oldIndex = extensionData().getStringList("passive_index");
            if (oldIndex != null) {
                for (String key : oldIndex) {
                    extensionData().deleteChildObject(key);
                }
                extensionData().deleteStringList("passive_index");
            }

            // 写入新数据
            PersistedList<String> indexList = PersistedList.persistedStringList();
            for (int i = 0; i < Udatas.size(); i++) {
                TablesData d = Udatas.get(i);
                String key = "passive_" + i;

                PersistedObject obj = PersistedObject.persistedObject();
                obj.setString("source", d.source);
                obj.setString("url", d.url);
                obj.setString("cloud", d.cloud);
                obj.setString("issue", d.issue);
                if (d.requestResponse != null) {
                    obj.setHttpRequestResponse("http", d.requestResponse);
                }

                extensionData().setChildObject(key, obj);
                indexList.add(key);
            }
            extensionData().setStringList("passive_index", indexList);
        } catch (Throwable t) {
            DebugLog.debug("savePassiveResults failed: " + t.getMessage());
        }
    }

    private void loadPassiveResults() {
        try {
            if (api == null) return;
            PersistedList<String> indexList = extensionData().getStringList("passive_index");
            if (indexList == null || indexList.isEmpty()) return;

            Udatas.clear();
            for (String key : indexList) {
                PersistedObject obj = extensionData().getChildObject(key);
                if (obj == null) continue;

                String source = obj.getString("source");
                String url = obj.getString("url");
                String cloud = obj.getString("cloud");
                String issue = obj.getString("issue");
                HttpRequestResponse rr = obj.getHttpRequestResponse("http");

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

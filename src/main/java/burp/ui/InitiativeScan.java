package burp.ui;

import burp.BurpExtender;
import burp.PersistentHttpMessage;
import burp.Utils.Poc_Scan;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.File;
import java.io.PrintWriter;
import java.nio.file.Paths;
import java.util.*;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static burp.Utils.Poc_Scan.hostScan;

public class InitiativeScan extends AbstractTableModel {
    private final MontoyaApi api;
    ArrayList<InitiativeScan.TablesData> Udatas = new ArrayList();
    private HttpRequestEditor HRequestTextEditor;
    private HttpResponseEditor HResponseTextEditor;
    private HttpRequestResponse currentlyDisplayedItem;
    private InitiativeScan.URLTable Utable;
    private final PrintWriter stdout = new PrintWriter(System.out, true);

    public InitiativeScan() {
        this.api = BurpExtender.getApi();
    }

    public JSplitPane InitiativeUI() {
        JSplitPane TopAndDown_SplitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT);

        // 操作行（输入框 + 按钮 + 开关）
        JPanel topRow = new JPanel();
        topRow.setLayout(new FlowLayout(FlowLayout.LEFT));

        // 输入提示标签
        JLabel urlLabel = new JLabel("请输入URL：");
        topRow.add(urlLabel);

        // 创建文本框
        final JTextField textField = new JTextField(30);
        topRow.add(textField);

        JCheckBox forceScanToggle = new JCheckBox("强制扫描");
        forceScanToggle.setToolTipText("开启后跳过存储类型识别，直接使用OSS分析器强制扫描");
        topRow.add(forceScanToggle);

        // 创建按钮
        JButton addBtn = new JButton("开始扫描");
        addBtn.setToolTipText("对输入的URL执行主动漏洞扫描");
        addBtn.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                String host = textField.getText();
                if (host == null || host.trim().isEmpty()) {
                    JOptionPane.showMessageDialog(TopAndDown_SplitPane, "输入不能为空！", "警告", JOptionPane.WARNING_MESSAGE);
                } else {
                    // 使用SwingWorker来异步执行HTTP请求
                    boolean forceScan = forceScanToggle.isSelected();
                    new SwingWorker<List<Poc_Scan.RequestResponseWrapper>, Void>() {
                        @Override
                        protected List<Poc_Scan.RequestResponseWrapper> doInBackground() throws Exception {
                            // hostScan 目前仍使用旧版 API 参数，需在 Poc_Scan 迁移完成后更新此处调用方式
                            List<Poc_Scan.RequestResponseWrapper> requestResponseWrappers = hostScan(api, host, forceScan);
                            if (requestResponseWrappers == null || requestResponseWrappers.isEmpty()) {
                                throw new Exception("未获取到扫描结果");
                            }
                            return requestResponseWrappers;
                        }
                        @Override
                        protected void done() {
                            try {
                                List<Poc_Scan.RequestResponseWrapper> responseWrapper = get();
                                if (responseWrapper != null) {
                                    for (Poc_Scan.RequestResponseWrapper wrapper : responseWrapper) {
                                        String message1 = wrapper.getMessage();
                                        String hosts = wrapper.getHosts();
                                        String ossType = wrapper.getProvider();
                                        if (message1 != null && !message1.isEmpty()) {
                                            SwingUtilities.invokeLater(() -> {
                                                Udatas.add(new TablesData(Udatas.size() + 1, hosts, ossType, message1, wrapper));
                                                ((URLTableModel) Utable.getModel()).fireTableDataChanged();
                                            });
                                        }
                                    }
                                    // 等所有数据添加完毕后再统一保存
                                    SwingUtilities.invokeLater(() -> saveActiveResults());
                                }
                            } catch (Exception ex) {
                                SwingUtilities.invokeLater(() -> {
                                    JOptionPane.showMessageDialog(TopAndDown_SplitPane, "扫描过程中发生错误: " + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
                                });
                            }
                        }
                    }.execute();
                }
            }
        });
        topRow.add(addBtn);

        //url 表格
        Utable = new URLTable(new URLTableModel(Udatas));
        JScrollPane urlJScrollPane = new JScrollPane(Utable);
        // 加载项目级持久化的主动扫描结果（从 companion 文件恢复）
        loadActiveResults();
        // 初始化请求和响应编辑器
        HRequestTextEditor = api.userInterface().createHttpRequestEditor();
        HResponseTextEditor = api.userInterface().createHttpResponseEditor();
        // 构建请求、响应分割线
        JSplitPane RqAndRp_SplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        //请求和响应各自占领的比例，一人一半
        RqAndRp_SplitPane.setResizeWeight(0.5);
        // 初始化请求/响应ui
        JTabbedPane Ltable = new JTabbedPane();
        JTabbedPane Rtable = new JTabbedPane();
        // 构建请求/响应 UI
        Ltable.addTab("Request", HRequestTextEditor.uiComponent());
        Rtable.addTab("Response", HResponseTextEditor.uiComponent());
        RqAndRp_SplitPane.setLeftComponent(Ltable);
        RqAndRp_SplitPane.setRightComponent(Rtable);

        // 创建一个新的水平分割的 JSplitPane 来容纳 urlJScrollPane 和 RqAndRp_SplitPane
        JSplitPane bottomSplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        bottomSplitPane.setLeftComponent(urlJScrollPane);
        bottomSplitPane.setRightComponent(RqAndRp_SplitPane);
        bottomSplitPane.setResizeWeight(0.5);  // 设置初始分割比例
        // 设置顶部面板
        TopAndDown_SplitPane.setTopComponent(topRow);
        // 设置底部面板为新的水平分割面板
        TopAndDown_SplitPane.setBottomComponent(bottomSplitPane);
        return TopAndDown_SplitPane;
    }
    class URLTableModel extends AbstractTableModel {
        // 定义了一个字符串数组，用于存储表格的列名
        private final String[] columnNames = {"ID","ScanHost","Cloud","Issue"};

        // 定义了一个 ArrayList，用于存储表格数据，类型为 InitiativeScan.TablesData
        private final ArrayList<InitiativeScan.TablesData> Udatas;

        // 构造函数，接收一个包含表格数据的 ArrayList
        public URLTableModel(ArrayList<InitiativeScan.TablesData> Udatas) {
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

        // 返回列类型，使排序时 ID 列按数字排序
        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return columnIndex == 0 ? Integer.class : String.class;
        }

        // 实现 getValueAt 方法，根据给定的行和列索引返回单元格的值
        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            // 获取指定行的数据对象
            TablesData datas = Udatas.get(rowIndex);
            // 根据列索引返回相应的值
            switch (columnIndex) {
                case 0: // ID 列
                    return datas.Id;
                case 1: // URL 列
                    return datas.URL;
                case 2: // Cloud 列
                    return datas.ossType;
                case 3: // Issue 列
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
            if (row >= 0 && row < Udatas.size()) {
                InitiativeScan.TablesData dataEntry = Udatas.get(row);
                if (dataEntry != null && dataEntry.requestResponse != null) {
                    try {
                        String fullUrl = buildFullRequestUrl(dataEntry.requestResponse);
                        if (fullUrl == null || fullUrl.trim().isEmpty()) {
                            throw new IllegalStateException("无法构建完整 URL");
                        }

                        StringSelection selection = new StringSelection(fullUrl);
                        Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
                        clipboard.setContents(selection, null);
                    } catch (Exception e) {
                        stdout.println("Error copying URL: " + e.getMessage());
                    }
                }
            }
        }

        private String buildFullRequestUrl(PersistentHttpMessage msg) {
            if (msg == null) {
                stdout.println("[buildFullRequestUrl] null msg");
                return null;
            }

            byte[] request = msg.getRequest();
            if (request == null) {
                stdout.println("[buildFullRequestUrl] null request bytes");
                return null;
            }

            try {
                String requestString = new String(request, "UTF-8");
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
                HttpService httpService = msg.getHttpService();
                if (httpService != null) {
                    String protocol = httpService.secure() ? "https" : "http";
                    int port = httpService.port();
                    boolean defaultPort = (httpService.secure() && port == 443) || (!httpService.secure() && port == 80);
                    String hostPort = defaultPort ? httpService.host() : (httpService.host() + ":" + port);
                    String result = protocol + "://" + hostPort + path;
                    stdout.println("[buildFullRequestUrl] using httpService, result=" + result);
                    return result;
                }

                // 回退：从 Host 请求头解析主机名
                String host = parseHostHeader(lines);
                stdout.println("[buildFullRequestUrl] httpService=null, hostHeader=" + (host != null ? host : "null"));
                if (host == null) {
                    stdout.println("[buildFullRequestUrl] no host header, returning path only: " + path);
                    return path;
                }
                String result = "https://" + host + path;
                stdout.println("[buildFullRequestUrl] result=" + result);
                return result;
            } catch (Exception e) {
                stdout.println("[buildFullRequestUrl] exception: " + e.getMessage());
                return null;
            }
        }

        /** 从 HTTP 请求头中提取 Host 值 */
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
    public static class TablesData {
        final int Id;
        final String URL;
        final String ossType;
        final String issue;
        final PersistentHttpMessage requestResponse;

        public TablesData(int id, String url, String ossType, String vul, PersistentHttpMessage requestResponse) {
            this.Id = id;
            this.URL = url;
            this.ossType = ossType;
            this.issue = vul;
            this.requestResponse = requestResponse;
        }

        /** Construct from a Poc_Scan.RequestResponseWrapper, extracting raw bytes for persistence. */
        TablesData(int id, String url, String ossType, String vul, Poc_Scan.RequestResponseWrapper wrapper) {
            this.Id = id;
            this.URL = url;
            this.ossType = ossType;
            this.issue = vul;
            this.requestResponse = wrapper != null ? wrapper.toPersistentHttpMessage() : null;
        }
    }
    //用于显示TablesData列表中的数据，并处理表格选择事件
    public  class URLTable extends JTable {

        public URLTable(TableModel tableModel) {
            super(tableModel);
            setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
            setFillsViewportHeight(true);

            // ID 列数字居中显示
            DefaultTableCellRenderer centerRenderer = new DefaultTableCellRenderer();
            centerRenderer.setHorizontalAlignment(SwingConstants.CENTER);
            if (getColumnModel().getColumnCount() >= 4) {
                getColumnModel().getColumn(0).setCellRenderer(centerRenderer);
            }

            addComponentListener(new java.awt.event.ComponentAdapter() {
                @Override
                public void componentResized(java.awt.event.ComponentEvent e) {
                    adjustColumnWidths();
                }
            });
            SwingUtilities.invokeLater(this::adjustColumnWidths);
            setupPopupMenu();
        }

        private void adjustColumnWidths() {
            if (getColumnModel().getColumnCount() < 4) return;

            int totalWidth = getWidth();
            if (totalWidth <= 0) return;

            int idWidth = Math.max(40, (int) (totalWidth * 0.10));
            int hostWidth = Math.max(100, (int) (totalWidth * 0.35));
            int cloudWidth = Math.max(60, (int) (totalWidth * 0.20));
            int issueWidth = Math.max(80, totalWidth - idWidth - hostWidth - cloudWidth);
            if (issueWidth < 80) issueWidth = 80;

            getColumnModel().getColumn(0).setMinWidth(40);
            getColumnModel().getColumn(0).setPreferredWidth(idWidth);
            getColumnModel().getColumn(0).setMaxWidth(90);

            getColumnModel().getColumn(1).setMinWidth(100);
            getColumnModel().getColumn(1).setPreferredWidth(hostWidth);

            getColumnModel().getColumn(2).setMinWidth(60);
            getColumnModel().getColumn(2).setPreferredWidth(cloudWidth);

            getColumnModel().getColumn(3).setMinWidth(80);
            getColumnModel().getColumn(3).setPreferredWidth(issueWidth);

            revalidate();
            repaint();
        }
        private void setupPopupMenu() {
            JPopupMenu popupMenu = new JPopupMenu();

            JMenuItem clearAll = new JMenuItem("Clear All");
            clearAll.addActionListener(e -> {
                ((InitiativeScan.URLTableModel) getModel()).clearData();
                saveActiveResults();
            });

            JMenuItem deleteRow = new JMenuItem("Delete Selected Row");
            deleteRow.addActionListener(e -> {
                int selectedRow = getSelectedRow();
                if (selectedRow != -1) {
                    ((InitiativeScan.URLTableModel) getModel()).removeRow(selectedRow);
                    saveActiveResults();
                }
            });
            //复制请求url
            JMenuItem CopyUrl = new JMenuItem("Copy url");
            CopyUrl.addActionListener(e -> {
                int selectedRow = getSelectedRow();
                if (selectedRow != -1){
                    ((InitiativeScan.URLTableModel) getModel()).copyUrl(selectedRow);
                }
            });

            popupMenu.add(clearAll);
            popupMenu.add(deleteRow);
            popupMenu.add(CopyUrl);
            this.setComponentPopupMenu(popupMenu);
        }

        //选中表格中的某一行
        public void changeSelection(int row, int col, boolean toggle, boolean extend) {
            super.changeSelection(row, col, toggle, extend);
            // 从模型中获取当前行的数据
            URLTableModel model = (URLTableModel) getModel();
            TablesData dataEntry = model.Udatas.get(convertRowIndexToModel(row));

            if (dataEntry != null && dataEntry.requestResponse != null) {
                PersistentHttpMessage msg = dataEntry.requestResponse;
                HttpRequest httpRequest = msg.toHttpRequest();
                HttpResponse httpResponse = msg.toHttpResponse();
                if (httpRequest != null) {
                    HRequestTextEditor.setRequest(httpRequest);
                }
                if (httpResponse != null) {
                    HResponseTextEditor.setResponse(httpResponse);
                }
                currentlyDisplayedItem = msg.toHttpRequestResponse();
            }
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

    // ========== 项目级扫描结果持久化（主动扫描） ==========
    // 使用 Montoya API 原生 PersistedObject API，
    // 通过 setHttpRequestResponse / setChildObject / PersistedList 存储，
    // 数据自动跟随 .burp 项目文件保存/加载，实现项目级隔离。

    public void saveActiveResults() {
        try {
            PersistedObject extData = BurpExtender.getApi().persistence().extensionData();
            // 清理旧数据
            PersistedList<String> oldIndex = extData.getStringList("active_index");
            if (oldIndex != null) {
                for (String key : oldIndex) {
                    extData.deleteChildObject(key);
                }
                extData.deleteStringList("active_index");
            }

            // 写入新数据
            PersistedList<String> indexList = PersistedList.persistedStringList();
            for (int i = 0; i < Udatas.size(); i++) {
                TablesData d = Udatas.get(i);
                String key = "active_" + i;

                PersistedObject obj = PersistedObject.persistedObject();
                obj.setString("url", d.URL);
                obj.setString("cloud", d.ossType);
                obj.setString("issue", d.issue);
                if (d.requestResponse != null) {
                    // 将 PersistentHttpMessage 转为 HttpRequest + HttpResponse
                    byte[] reqBytes = d.requestResponse.getRequest();
                    byte[] respBytes = d.requestResponse.getResponse();
                    HttpService svc = d.requestResponse.getHttpService();
                    HttpRequest httpReq = null;
                    HttpResponse httpResp = null;
                    if (reqBytes != null) {
                        if (svc != null) {
                            httpReq = HttpRequest.httpRequest(svc, ByteArray.byteArray(reqBytes));
                        } else {
                            httpReq = HttpRequest.httpRequest(ByteArray.byteArray(reqBytes));
                        }
                    }
                    if (respBytes != null) {
                        httpResp = HttpResponse.httpResponse(ByteArray.byteArray(respBytes));
                    }
                    if (httpReq != null) {
                        HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(httpReq, httpResp);
                        obj.setHttpRequestResponse("http", rr);
                    }
                }

                extData.setChildObject(key, obj);
                indexList.add(key);
            }
            extData.setStringList("active_index", indexList);
        } catch (Throwable t) {
            System.err.println("saveActiveResults failed: " + t.getMessage());
        }
    }

    public void loadActiveResults() {
        try {
            PersistedObject extData = BurpExtender.getApi().persistence().extensionData();
            PersistedList<String> indexList = extData.getStringList("active_index");
            if (indexList == null || indexList.isEmpty()) return;

            Udatas.clear();
            for (String key : indexList) {
                PersistedObject obj = extData.getChildObject(key);
                if (obj == null) continue;

                String url = obj.getString("url");
                String cloud = obj.getString("cloud");
                String issue = obj.getString("issue");
                HttpRequestResponse rr = obj.getHttpRequestResponse("http");

                PersistentHttpMessage msg = null;
                if (rr != null) {
                    byte[] reqBytes = rr.request() != null ? rr.request().toByteArray().getBytes() : null;
                    byte[] respBytes = rr.response() != null ? rr.response().toByteArray().getBytes() : null;
                    HttpService svc = rr.httpService();
                    msg = new PersistentHttpMessage(reqBytes, respBytes, svc);
                }

                Udatas.add(new TablesData(Udatas.size() + 1,
                        url != null ? url : "",
                        cloud != null ? cloud : "",
                        issue != null ? issue : "",
                        msg));
            }

            SwingUtilities.invokeLater(() -> ((URLTableModel) Utable.getModel()).fireTableDataChanged());
        } catch (Throwable t) {
            System.err.println("loadActiveResults failed: " + t.getMessage());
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
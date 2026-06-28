package burp;

/**
 * 可持久化的 IHttpRequestResponse 实现。
 * 用于在加载 Burp 项目时，从保存的字节数据重建 HTTP 请求/响应对象。
 */
public class PersistentHttpMessage implements IHttpRequestResponse {
    private byte[] request;
    private byte[] response;
    private IHttpService httpService;
    private String comment;
    private String highlight;

    public PersistentHttpMessage(byte[] request, byte[] response, IHttpService httpService) {
        this.request = request;
        this.response = response;
        this.httpService = httpService;
    }

    @Override
    public byte[] getRequest() { return request; }

    @Override
    public void setRequest(byte[] message) { this.request = message; }

    @Override
    public byte[] getResponse() { return response; }

    @Override
    public void setResponse(byte[] message) { this.response = message; }

    @Override
    public String getComment() { return comment; }

    @Override
    public void setComment(String comment) { this.comment = comment; }

    @Override
    public String getHighlight() { return highlight; }

    @Override
    public void setHighlight(String color) { this.highlight = color; }

    @Override
    public IHttpService getHttpService() { return httpService; }

    @Override
    public void setHttpService(IHttpService httpService) { this.httpService = httpService; }

    /** 可持久化的 IHttpService 实现。 */
    public static class Service implements IHttpService {
        private final String host;
        private final int port;
        private final String protocol;

        public Service(String host, int port, String protocol) {
            this.host = host;
            this.port = port;
            this.protocol = protocol;
        }

        @Override
        public String getHost() { return host; }

        @Override
        public int getPort() { return port; }

        @Override
        public String getProtocol() { return protocol; }
    }
}
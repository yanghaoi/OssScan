package burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * 可持久化的 HTTP 消息数据容器，不依赖旧版 Burp Extender API。
 * 用于在扩展加载时从保存的字节数据重建 HTTP 请求/响应对象。
 * <p>
 * Migration note: This replaces the old IHttpRequestResponse / IHttpService
 * implementation with a Montoya API compatible POJO.
 */
public class PersistentHttpMessage {
    private final byte[] request;
    private final byte[] response;
    private final HttpService httpService;

    public PersistentHttpMessage(byte[] request, byte[] response, HttpService httpService) {
        this.request = request;
        this.response = response;
        this.httpService = httpService;
    }

    public byte[] getRequest() { return request; }

    public byte[] getResponse() { return response; }

    public HttpService getHttpService() { return httpService; }

    /**
     * Convert the raw request bytes into a Montoya HttpRequest.
     */
    public HttpRequest toHttpRequest() {
        if (request == null) return null;
        if (httpService != null) {
            return HttpRequest.httpRequest(httpService, ByteArray.byteArray(request));
        }
        return HttpRequest.httpRequest(ByteArray.byteArray(request));
    }

    /**
     * Convert the raw response bytes into a Montoya HttpResponse.
     */
    public HttpResponse toHttpResponse() {
        if (response == null) return null;
        return HttpResponse.httpResponse(ByteArray.byteArray(response));
    }

    /**
     * Build a Montoya HttpRequestResponse from the stored data.
     */
    public HttpRequestResponse toHttpRequestResponse() {
        return HttpRequestResponse.httpRequestResponse(toHttpRequest(), toHttpResponse());
    }
}
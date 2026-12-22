package ptassistant;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import ptassistant.engine.HiddenParamMiner;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tiện ích tạo giả lập nhẹ cho các đối tượng Montoya API và vận chuyển HTTP thật tới localhost HttpServer
 * phục vụ kiểm thử tự động JUnit 5 mà không cần khởi động Burp Suite.
 */
public final class MontoyaTestSupport {

    private static volatile boolean factoryInstalled = false;

    private MontoyaTestSupport() {
    }

    public static synchronized void ensureMockFactoryInstalled() {
        if (factoryInstalled) {
            return;
        }
        try {
            Class<?> locatorClass = Class.forName("burp.api.montoya.internal.ObjectFactoryLocator");
            Class<?> factoryIface = Class.forName("burp.api.montoya.internal.MontoyaObjectFactory");

            RequestOptions[] roRef = new RequestOptions[1];
            roRef[0] = (RequestOptions) Proxy.newProxyInstance(
                    MontoyaTestSupport.class.getClassLoader(),
                    new Class<?>[]{RequestOptions.class},
                    (p, m, a) -> roRef[0]
            );

            Object factoryProxy = Proxy.newProxyInstance(
                    MontoyaTestSupport.class.getClassLoader(),
                    new Class<?>[]{factoryIface},
                    (p, m, a) -> switch (m.getName()) {
                        case "httpRequest" -> mockRequest("127.0.0.1", 80, false, "GET", "/", List.of(), Map.of());
                        case "httpResponse" -> mockResponse(200, "text/plain", "");
                        case "parameter", "httpParameter" ->
                                mockHttpParam(String.valueOf(a[0]), String.valueOf(a[1]), (HttpParameterType) a[2]);
                        case "urlParameter" ->
                                mockHttpParam(String.valueOf(a[0]), String.valueOf(a[1]), HttpParameterType.URL);
                        case "bodyParameter" ->
                                mockHttpParam(String.valueOf(a[0]), String.valueOf(a[1]), HttpParameterType.BODY);
                        case "requestOptions" -> roRef[0];
                        default -> null;
                    }
            );
            Field field = locatorClass.getDeclaredField("FACTORY");
            field.setAccessible(true);
            field.set(null, factoryProxy);
            factoryInstalled = true;
        } catch (Exception ex) {
            throw new IllegalStateException("Không thể cài đặt mock MontoyaObjectFactory cho unit test", ex);
        }
    }

    public static HttpService mockService(String host, int port, boolean secure) {
        return (HttpService) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{HttpService.class},
                (p, m, a) -> switch (m.getName()) {
                    case "host" -> host;
                    case "port" -> port;
                    case "secure" -> secure;
                    default -> null;
                }
        );
    }

    public static HttpHeader mockHeader(String name, String value) {
        return (HttpHeader) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{HttpHeader.class},
                (p, m, a) -> switch (m.getName()) {
                    case "name" -> name;
                    case "value" -> value;
                    case "toString" -> name + ": " + value;
                    default -> null;
                }
        );
    }

    public static ParsedHttpParameter mockParsedParam(String name, String value, HttpParameterType type) {
        return (ParsedHttpParameter) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{ParsedHttpParameter.class},
                (p, m, a) -> switch (m.getName()) {
                    case "name" -> name;
                    case "value" -> value;
                    case "type" -> type;
                    default -> null;
                }
        );
    }

    public static HttpParameter mockHttpParam(String name, String value, HttpParameterType type) {
        return (HttpParameter) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{HttpParameter.class},
                (p, m, a) -> switch (m.getName()) {
                    case "name" -> name;
                    case "value" -> value;
                    case "type" -> type;
                    default -> null;
                }
        );
    }

    public static HttpRequest mockRequest(String host,
                                          int port,
                                          boolean secure,
                                          String method,
                                          String cleanPath,
                                          List<ParsedHttpParameter> params,
                                          Map<String, String> headers) {
        HttpService svc = (host == null) ? null : mockService(host, port, secure);
        List<ParsedHttpParameter> safeParams = List.copyOf(params);
        Map<String, String> safeHeaders = new LinkedHashMap<>(headers);

        StringBuilder pathBuilder = new StringBuilder(cleanPath);
        boolean firstUrl = !cleanPath.contains("?");
        StringBuilder bodyBuilder = new StringBuilder();
        for (ParsedHttpParameter p : safeParams) {
            if (p.type() == HttpParameterType.URL) {
                pathBuilder.append(firstUrl ? "?" : "&").append(p.name()).append("=").append(p.value());
                firstUrl = false;
            } else if (p.type() == HttpParameterType.BODY) {
                if (!bodyBuilder.isEmpty()) {
                    bodyBuilder.append("&");
                }
                bodyBuilder.append(p.name()).append("=").append(p.value());
            }
        }
        String fullPath = pathBuilder.toString();
        String bodyStr = bodyBuilder.toString();
        String scheme = secure ? "https" : "http";
        String fullUrl = scheme + "://" + host + ":" + port + fullPath;

        return (HttpRequest) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{HttpRequest.class},
                (proxy, m, a) -> switch (m.getName()) {
                    case "httpService" -> svc;
                    case "method" -> method;
                    case "path" -> fullPath;
                    case "pathWithoutQuery" -> cleanPath;
                    case "url" -> fullUrl;
                    case "bodyToString" -> bodyStr;
                    case "body" -> mockBytes(bodyStr.getBytes(StandardCharsets.UTF_8));
                    case "parameters" -> {
                        if (a != null && a.length == 1 && a[0] instanceof HttpParameterType filterType) {
                            yield safeParams.stream().filter(pp -> pp.type() == filterType).toList();
                        }
                        yield safeParams;
                    }
                    case "hasParameter" -> {
                        if (a != null && a.length == 2 && a[0] instanceof String pName && a[1] instanceof HttpParameterType pType) {
                            yield safeParams.stream().anyMatch(pp -> pp.name().equals(pName) && pp.type() == pType);
                        }
                        if (a != null && a.length == 1 && a[0] instanceof HttpParameter hp) {
                            yield safeParams.stream().anyMatch(pp -> pp.name().equals(hp.name()) && pp.type() == hp.type());
                        }
                        yield false;
                    }
                    case "hasHeader" -> {
                        if (a != null && a.length == 1 && a[0] instanceof String hName) {
                            yield safeHeaders.keySet().stream().anyMatch(k -> k.equalsIgnoreCase(hName));
                        }
                        yield false;
                    }
                    case "headerValue" -> {
                        String key = (a != null && a.length == 1) ? String.valueOf(a[0]) : "";
                        yield safeHeaders.getOrDefault(key, null);
                    }
                    case "headers" -> {
                        List<HttpHeader> list = new ArrayList<>();
                        for (Map.Entry<String, String> entry : safeHeaders.entrySet()) {
                            list.add(mockHeader(entry.getKey(), entry.getValue()));
                        }
                        yield list;
                    }
                    case "withRemovedHeader" -> {
                        if (a != null && a.length == 1 && a[0] instanceof String hName) {
                            Map<String, String> nextHeaders = new LinkedHashMap<>(safeHeaders);
                            nextHeaders.remove(hName);
                            yield mockRequest(host, port, secure, method, cleanPath, safeParams, nextHeaders);
                        }
                        yield proxy;
                    }
                    case "withHeader" -> {
                        if (a != null && a.length == 2) {
                            Map<String, String> nextHeaders = new LinkedHashMap<>(safeHeaders);
                            nextHeaders.put(String.valueOf(a[0]), String.valueOf(a[1]));
                            yield mockRequest(host, port, secure, method, cleanPath, safeParams, nextHeaders);
                        }
                        yield proxy;
                    }
                    case "withUpdatedParameters" -> {
                        // Đúng chuẩn Montoya: chỉ cập nhật các tham số ĐÃ TỒN TẠI
                        List<ParsedHttpParameter> next = new ArrayList<>(safeParams);
                        for (HttpParameter hp : extractParamsArg(a)) {
                            for (int i = 0; i < next.size(); i++) {
                                ParsedHttpParameter cur = next.get(i);
                                if (cur.name().equals(hp.name()) && cur.type() == hp.type()) {
                                    next.set(i, mockParsedParam(hp.name(), hp.value(), hp.type()));
                                }
                            }
                        }
                        yield mockRequest(host, port, secure, method, cleanPath, next, safeHeaders);
                    }
                    case "withAddedParameters" -> {
                        List<ParsedHttpParameter> next = new ArrayList<>(safeParams);
                        for (HttpParameter hp : extractParamsArg(a)) {
                            next.add(mockParsedParam(hp.name(), hp.value(), hp.type()));
                        }
                        yield mockRequest(host, port, secure, method, cleanPath, next, safeHeaders);
                    }
                    case "toString" -> method + " " + fullPath;
                    default -> null;
                }
        );
    }

    private static List<HttpParameter> extractParamsArg(Object[] args) {
        List<HttpParameter> out = new ArrayList<>();
        if (args == null || args.length != 1) {
            return out;
        }
        if (args[0] instanceof HttpParameter[] arr) {
            out.addAll(Arrays.asList(arr));
        } else if (args[0] instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof HttpParameter hp) {
                    out.add(hp);
                }
            }
        }
        return out;
    }

    public static ByteArray mockBytes(byte[] data) {
        return (ByteArray) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{ByteArray.class},
                (p, m, a) -> switch (m.getName()) {
                    case "length" -> data.length;
                    case "getBytes" -> data;
                    default -> null;
                }
        );
    }

    public static HttpResponse mockResponse(int status, String contentType, String body) {
        byte[] bytes = (body != null ? body : "").getBytes(StandardCharsets.UTF_8);
        return (HttpResponse) Proxy.newProxyInstance(
                MontoyaTestSupport.class.getClassLoader(),
                new Class<?>[]{HttpResponse.class},
                (p, m, a) -> switch (m.getName()) {
                    case "statusCode" -> (short) status;
                    case "headerValue" -> ("Content-Type".equalsIgnoreCase(String.valueOf(a[0]))) ? contentType : null;
                    case "body" -> mockBytes(bytes);
                    case "bodyToString" -> (body != null ? body : "");
                    default -> null;
                }
        );
    }

    /**
     * Tạo ProbeTransport thực tế sử dụng java.net.http.HttpClient gửi request tới localhost HttpServer.
     */
    public static HiddenParamMiner.ProbeTransport createJdkHttpTransport() {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        return (req, timeoutMs) -> {
            try {
                java.net.http.HttpRequest.Builder builder = java.net.http.HttpRequest.newBuilder()
                        .uri(URI.create(req.url()))
                        .timeout(Duration.ofMillis(Math.max(1000L, timeoutMs)));

                String ct = req.headerValue("Content-Type");
                if (ct == null) {
                    ct = req.headerValue("content-type");
                }
                if (ct != null && !ct.isBlank()) {
                    builder.header("Content-Type", ct);
                }

                String method = req.method();
                String body = (req.bodyToString() != null) ? req.bodyToString() : "";
                if ("POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method)) {
                    builder.method(method.toUpperCase(), java.net.http.HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
                } else {
                    builder.method(method.toUpperCase(), java.net.http.HttpRequest.BodyPublishers.noBody());
                }

                java.net.http.HttpResponse<byte[]> resp = client.send(
                        builder.build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray()
                );
                String respCt = resp.headers().firstValue("Content-Type").orElse("text/plain");
                byte[] respBytes = resp.body() != null ? resp.body() : new byte[0];
                String respBody = new String(respBytes, StandardCharsets.UTF_8);
                HttpResponse mockResp = mockResponse(resp.statusCode(), respCt, respBody);
                return new HiddenParamMiner.ProbeResponse(
                        resp.statusCode(),
                        respCt,
                        respBody,
                        respBytes.length,
                        req,
                        mockResp,
                        false
                );
            } catch (Exception ex) {
                return new HiddenParamMiner.ProbeResponse(-1, "", "", 0, req, null, true);
            }
        };
    }
}

package ptassistant.engine;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import ptassistant.model.AuthHeaders;
import ptassistant.model.TargetParameter;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Bộ biến đổi tham số HTTP Request bất biến (immutable).
 * Tạo ra HttpRequest mới với giá trị tham số được cập nhật (hoặc gắn mới nếu tham số chưa tồn tại),
 * áp dụng Auth override nếu có và đã gỡ bỏ các header gây cache 304.
 */
public class RequestMutator {

    private RequestMutator() {
        // Utility class
    }

    /**
     * Áp dụng đè Cookie và/hoặc Authorization mới (nếu khác rỗng) lên bản sao HttpRequest.
     */
    public static HttpRequest applyAuthOverride(HttpRequest request, AuthHeaders authOverride) {
        if (request == null || authOverride == null || !authOverride.hasAny()) {
            return request;
        }
        HttpRequest updated = request;
        if (authOverride.hasCookie()) {
            updated = updated
                    .withRemovedHeader("Cookie")
                    .withRemovedHeader("cookie")
                    .withHeader("Cookie", authOverride.cookie());
        }
        if (authOverride.hasAuthorization()) {
            updated = updated
                    .withRemovedHeader("Authorization")
                    .withRemovedHeader("authorization")
                    .withHeader("Authorization", authOverride.authorization());
        }
        return updated;
    }

    /**
     * Phiên bản mặc định không ghi đè AuthHeaders.
     */
    public static HttpRequest mutateParameter(HttpRequest baseRequest, TargetParameter param, String newValue) {
        return mutateParameter(baseRequest, param, newValue, null);
    }

    /**
     * Thay thế (hoặc gắn mới nếu chưa tồn tại) giá trị của tham số mục tiêu (URL hoặc BODY) bằng giá trị kiểm thử mới,
     * áp dụng AuthHeaders override nếu có, đồng thời gỡ bỏ If-Modified-Since và If-None-Match để tránh 304 Not Modified.
     */
    public static HttpRequest mutateParameter(HttpRequest baseRequest,
                                            TargetParameter param,
                                            String newValue,
                                            AuthHeaders authOverride) {
        Objects.requireNonNull(baseRequest, "baseRequest không được null");
        Objects.requireNonNull(param, "param không được null");

        String safeValue = (newValue != null) ? newValue : "";

        HttpRequest authedRequest = applyAuthOverride(baseRequest, authOverride);

        // Gỡ bỏ các header cache điều kiện để tránh nhận phản hồi 304 rỗng
        HttpRequest cleanRequest = authedRequest
                .withRemovedHeader("If-Modified-Since")
                .withRemovedHeader("If-None-Match")
                .withRemovedHeader("if-modified-since")
                .withRemovedHeader("if-none-match");

        if (param.getType() == HttpParameterType.URL) {
            HttpParameter urlParam = HttpParameter.urlParameter(param.getName(), safeValue);
            if (cleanRequest.hasParameter(param.getName(), HttpParameterType.URL)) {
                return cleanRequest.withUpdatedParameters(urlParam);
            }
            return cleanRequest.withAddedParameters(urlParam);
        }

        if (param.getType() == HttpParameterType.BODY) {
            // Tránh làm gãy cấu trúc x-www-form-urlencoded khi chuỗi đầu vào chứa '&' hoặc '=' thô,
            // tuyệt đối không chạm vào dấu '%' để bảo toàn các chuỗi đã mã hóa sẵn
            String bodySafeValue = safeValue
                    .replace("&", "%26")
                    .replace("=", "%3D");
            HttpParameter bodyParam = HttpParameter.bodyParameter(param.getName(), bodySafeValue);
            if (cleanRequest.hasParameter(param.getName(), HttpParameterType.BODY)) {
                return cleanRequest.withUpdatedParameters(bodyParam);
            }
            if (!hasHeaderIgnoreCase(cleanRequest, "Content-Type")) {
                cleanRequest = cleanRequest.withHeader("Content-Type", "application/x-www-form-urlencoded");
            }
            return cleanRequest.withAddedParameters(bodyParam);
        }

        throw new IllegalArgumentException("Không hỗ trợ biến đổi loại tham số: " + param.getType());
    }

    /**
     * Phiên bản mặc định gắn hàng loạt tham số không ghi đè AuthHeaders.
     */
    public static HttpRequest attachParametersBatch(HttpRequest baseRequest,
                                                    HttpParameterType type,
                                                    Map<String, String> params) {
        return attachParametersBatch(baseRequest, type, params, null);
    }

    /**
     * Gắn cùng lúc nhiều tham số URL hoặc BODY theo đúng thứ tự duyệt của Map (khuyến nghị LinkedHashMap),
     * áp dụng AuthHeaders override nếu có, gỡ bỏ các header cache điều kiện 304 và tự bổ sung
     * Content-Type: application/x-www-form-urlencoded nếu loại là BODY và request gốc chưa có Content-Type.
     */
    public static HttpRequest attachParametersBatch(HttpRequest baseRequest,
                                                    HttpParameterType type,
                                                    Map<String, String> params,
                                                    AuthHeaders authOverride) {
        Objects.requireNonNull(baseRequest, "baseRequest không được null");
        Objects.requireNonNull(type, "type không được null");
        if (type != HttpParameterType.URL && type != HttpParameterType.BODY) {
            throw new IllegalArgumentException("Không hỗ trợ gắn lô cho loại tham số: " + type);
        }

        HttpRequest authedRequest = applyAuthOverride(baseRequest, authOverride);
        HttpRequest cleanRequest = authedRequest
                .withRemovedHeader("If-Modified-Since")
                .withRemovedHeader("If-None-Match")
                .withRemovedHeader("if-modified-since")
                .withRemovedHeader("if-none-match");

        if (params == null || params.isEmpty()) {
            return cleanRequest;
        }

        List<HttpParameter> toUpdate = new ArrayList<>();
        List<HttpParameter> toAdd = new ArrayList<>();

        for (Map.Entry<String, String> entry : params.entrySet()) {
            String paramName = entry.getKey();
            if (paramName == null || paramName.isBlank()) {
                continue;
            }
            String safeVal = (entry.getValue() != null) ? entry.getValue() : "";

            HttpParameter httpParam;
            if (type == HttpParameterType.URL) {
                httpParam = HttpParameter.urlParameter(paramName, safeVal);
            } else {
                String bodySafeVal = safeVal
                        .replace("&", "%26")
                        .replace("=", "%3D");
                httpParam = HttpParameter.bodyParameter(paramName, bodySafeVal);
            }

            if (cleanRequest.hasParameter(paramName, type)) {
                toUpdate.add(httpParam);
            } else {
                toAdd.add(httpParam);
            }
        }

        if (type == HttpParameterType.BODY && !toAdd.isEmpty() && !hasHeaderIgnoreCase(cleanRequest, "Content-Type")) {
            cleanRequest = cleanRequest.withHeader("Content-Type", "application/x-www-form-urlencoded");
        }
        if (!toUpdate.isEmpty()) {
            cleanRequest = cleanRequest.withUpdatedParameters(toUpdate);
        }
        if (!toAdd.isEmpty()) {
            cleanRequest = cleanRequest.withAddedParameters(toAdd);
        }
        return cleanRequest;
    }

    private static boolean hasHeaderIgnoreCase(HttpRequest request, String headerName) {
        if (request == null || headerName == null || headerName.isBlank()) {
            return false;
        }
        String direct = request.headerValue(headerName);
        if (direct != null && !direct.isBlank()) {
            return true;
        }
        String lower = request.headerValue(headerName.toLowerCase(Locale.ROOT));
        if (lower != null && !lower.isBlank()) {
            return true;
        }
        List<HttpHeader> headers = request.headers();
        if (headers != null) {
            for (HttpHeader header : headers) {
                if (header != null
                        && headerName.equalsIgnoreCase(header.name())
                        && header.value() != null
                        && !header.value().isBlank()) {
                    return true;
                }
            }
        }
        return false;
    }
}

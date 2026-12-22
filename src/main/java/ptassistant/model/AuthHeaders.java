package ptassistant.model;

/**
 * Lưu trữ thông tin xác thực mới nhất (Cookie / Authorization) trích xuất từ Proxy History
 * để áp dụng đè cho từng Host sau khi phiên đăng nhập cũ bị hết hạn.
 */
public record AuthHeaders(String cookie, String authorization, String sourceLabel) {

    public AuthHeaders {
        cookie = (cookie != null) ? cookie : "";
        authorization = (authorization != null) ? authorization : "";
        sourceLabel = (sourceLabel != null) ? sourceLabel : "";
    }

    public boolean hasCookie() {
        return cookie != null && !cookie.isBlank();
    }

    public boolean hasAuthorization() {
        return authorization != null && !authorization.isBlank();
    }

    public boolean hasAny() {
        return hasCookie() || hasAuthorization();
    }
}

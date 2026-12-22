package ptassistant.engine;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import ptassistant.model.AuthHeaders;
import ptassistant.model.BaselineProfile;
import ptassistant.model.TargetParameter;

import java.util.Locale;
import java.util.Random;

/**
 * Engine chịu trách nhiệm gửi lại Request gốc (đã gỡ header cache) để thiết lập Fresh Baseline
 * và thu thập Error Baseline cho từng tham số mục tiêu, kèm cơ chế Timeout + 1 Retry tự động.
 */
public class BaselineEngine {

    public static final long DEFAULT_BASELINE_TIMEOUT_MS = 15_000L;
    private static final int MAX_ATTEMPTS = 2;

    private record TimedResponse(HttpResponse response, long elapsedMs) {
    }

    public BaselineEngine() {
    }

    /**
     * Phiên bản mặc định sử dụng DEFAULT_BASELINE_TIMEOUT_MS (15 giây).
     */
    public BaselineProfile captureFreshBaseline(MontoyaApi api, HttpRequest originalRequest) {
        return captureFreshBaseline(api, originalRequest, DEFAULT_BASELINE_TIMEOUT_MS, null);
    }

    /**
     * Phiên bản có timeoutMs, không ghi đè AuthHeaders.
     */
    public BaselineProfile captureFreshBaseline(MontoyaApi api, HttpRequest originalRequest, long timeoutMs) {
        return captureFreshBaseline(api, originalRequest, timeoutMs, null);
    }

    /**
     * Gỡ bỏ các header điều kiện cache để buộc server trả về nội dung đầy đủ (tránh 304 Not Modified),
     * áp dụng AuthHeaders override (nếu có) và timeout cấu hình cùng 1 lần retry.
     */
    public BaselineProfile captureFreshBaseline(MontoyaApi api,
                                                HttpRequest originalRequest,
                                                long timeoutMs,
                                                AuthHeaders authOverride) {
        if (api == null || originalRequest == null) {
            return null;
        }

        HttpRequest authedRequest = RequestMutator.applyAuthOverride(originalRequest, authOverride);

        // Gỡ bỏ các header điều kiện cache để buộc server trả về nội dung đầy đủ thay vì 304 Not Modified.
        HttpRequest cleanRequest = authedRequest
                .withRemovedHeader("If-Modified-Since")
                .withRemovedHeader("If-None-Match")
                .withRemovedHeader("if-modified-since")
                .withRemovedHeader("if-none-match");

        TimedResponse timed = sendWithRetry(api, cleanRequest, timeoutMs, "Fresh Baseline (" + cleanRequest.url() + ")");
        if (timed == null) {
            return null;
        }
        return new BaselineProfile(timed.response(), timed.elapsedMs());
    }

    /**
     * Phiên bản mặc định sử dụng DEFAULT_BASELINE_TIMEOUT_MS (15 giây).
     */
    public BaselineProfile captureErrorBaseline(MontoyaApi api, HttpRequest baseRequest, TargetParameter param) {
        return captureErrorBaseline(api, baseRequest, param, DEFAULT_BASELINE_TIMEOUT_MS);
    }

    /**
     * Thu thập Error Baseline cho một tham số cụ thể bằng chuỗi thăm dò không tồn tại chỉ gồm chữ và số an toàn,
     * áp dụng timeout cấu hình và thử lại đúng 1 lần nếu lần đầu lỗi/timeout.
     */
    public BaselineProfile captureErrorBaseline(MontoyaApi api, HttpRequest baseRequest, TargetParameter param, long timeoutMs) {
        if (api == null || baseRequest == null || param == null) {
            return null;
        }

        String probeValue = "pt_nonexistent_ref_" + (100000 + new Random().nextInt(900000));
        HttpRequest probeRequest = RequestMutator.mutateParameter(baseRequest, param, probeValue);

        TimedResponse timed = sendWithRetry(
                api,
                probeRequest,
                timeoutMs,
                "Error Baseline param='" + param.getName() + "' (" + baseRequest.url() + ")"
        );
        if (timed == null) {
            return null;
        }
        return new BaselineProfile(timed.response(), timed.elapsedMs(), probeValue);
    }

    private TimedResponse sendWithRetry(MontoyaApi api, HttpRequest request, long timeoutMs, String contextLabel) {
        long clampedTimeout = Math.max(1000L, timeoutMs);
        RequestOptions opts = RequestOptions.requestOptions().withResponseTimeout(clampedTimeout);

        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            if (Thread.currentThread().isInterrupted()) {
                return null;
            }

            String failureReason = null;
            try {
                long startTimeMs = System.currentTimeMillis();
                HttpRequestResponse requestResponse = api.http().sendRequest(request, opts);
                long elapsedMs = System.currentTimeMillis() - startTimeMs;

                if (requestResponse != null && requestResponse.hasResponse() && requestResponse.response() != null) {
                    return new TimedResponse(requestResponse.response(), elapsedMs);
                }
                failureReason = "Không nhận được HTTP Response (timeout hoặc kết nối bị ngắt)";
            } catch (Exception ex) {
                failureReason = ex.getClass().getSimpleName() + ": " + ex.getMessage();
            }

            if (attempt < MAX_ATTEMPTS && !Thread.currentThread().isInterrupted()) {
                String warnMsg = String.format(
                        "[!] BaselineEngine: Lần %d/%d thất bại cho %s (%s) -> Thử lại lần cuối...",
                        attempt, MAX_ATTEMPTS, contextLabel, failureReason
                );
                api.logging().logToOutput(warnMsg);
                api.logging().logToError(warnMsg);
            } else {
                api.logging().logToError(String.format(
                        "[-] BaselineEngine: Bỏ cuộc sau %d lần thử cho %s (%s)",
                        attempt, contextLabel, failureReason
                ));
            }
        }
        return null;
    }

    /**
     * Định dạng tóm tắt trạng thái Baseline gọn để hiển thị trên cột Base Status.
     */
    public static String formatBaseStatus(BaselineProfile profile) {
        if (profile == null) {
            return "TIMEOUT / ERR";
        }
        int len = profile.getContentLength();
        if (len >= 1024) {
            return String.format(Locale.US, "%d (%.1fKB)", profile.getStatusCode(), len / 1024.0);
        }
        return profile.getStatusCode() + " (" + len + "B)";
    }
}

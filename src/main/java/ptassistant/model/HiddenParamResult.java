package ptassistant.model;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import ptassistant.collector.HistoryCollector;

import java.util.Locale;
import java.util.Objects;

/**
 * Kết quả phát hiện và sàng lọc 1 tham số ẩn (PBI-004 / PBI-005),
 * lưu đầy đủ bằng chứng HTTP (Probe Request, Candidate Response, Dummy Baseline Response)
 * để Tester đối chiếu và chọn chuyển sang bảng 1B. Injectable Inputs.
 */
public class HiddenParamResult {

    public enum Confidence {
        LIKELY,
        LOW
    }

    private final String host;
    private final EndpointTarget endpointTarget;
    private final String endpointLabel;
    private final String paramName;
    private final HttpParameterType paramType;
    private final String probeValue;
    private final Confidence confidence;
    private final int statusCode;
    private final int baselineStatusCode;
    private final int contentLength;
    private final int lengthDelta;
    private final String reason;
    private final HttpRequest probeRequest;
    private final HttpResponse probeResponse;
    private final HttpResponse dummyBaselineResponse;
    private volatile boolean selected;

    public HiddenParamResult(String host,
                             EndpointTarget endpointTarget,
                             String endpointLabel,
                             String paramName,
                             HttpParameterType paramType,
                             String probeValue,
                             Confidence confidence,
                             int statusCode,
                             int baselineStatusCode,
                             int contentLength,
                             int lengthDelta,
                             String reason,
                             HttpRequest probeRequest,
                             HttpResponse probeResponse,
                             HttpResponse dummyBaselineResponse) {
        this.endpointTarget = Objects.requireNonNull(endpointTarget, "endpointTarget không được null");
        this.host = (host != null && !host.isBlank()) ? host : endpointTarget.getHost();
        this.endpointLabel = (endpointLabel != null && !endpointLabel.isBlank())
                ? endpointLabel
                : endpointTarget.getBaseRequest().method() + " "
                + HistoryCollector.extractCleanPath(endpointTarget.getBaseRequest());
        this.paramName = Objects.requireNonNull(paramName, "paramName không được null");
        this.paramType = Objects.requireNonNull(paramType, "paramType không được null");
        this.probeValue = (probeValue != null && !probeValue.isEmpty()) ? probeValue : "pt_probe_value";
        this.confidence = Objects.requireNonNull(confidence, "confidence không được null");
        this.statusCode = statusCode;
        this.baselineStatusCode = baselineStatusCode;
        this.contentLength = Math.max(0, contentLength);
        this.lengthDelta = lengthDelta;
        this.reason = (reason != null) ? reason : "";
        this.probeRequest = probeRequest;
        this.probeResponse = probeResponse;
        this.dummyBaselineResponse = dummyBaselineResponse;
        this.selected = (confidence == Confidence.LIKELY);
    }

    public String getHost() {
        return host;
    }

    public EndpointTarget getEndpointTarget() {
        return endpointTarget;
    }

    public String getEndpointLabel() {
        return endpointLabel;
    }

    public String getParamName() {
        return paramName;
    }

    public HttpParameterType getParamType() {
        return paramType;
    }

    public String getProbeValue() {
        return probeValue;
    }

    public Confidence getConfidence() {
        return confidence;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public int getBaselineStatusCode() {
        return baselineStatusCode;
    }

    public int getContentLength() {
        return contentLength;
    }

    public int getLengthDelta() {
        return lengthDelta;
    }

    public String getReason() {
        return reason;
    }

    public HttpRequest getProbeRequest() {
        return probeRequest;
    }

    public HttpResponse getProbeResponse() {
        return probeResponse;
    }

    public HttpResponse getDummyBaselineResponse() {
        return dummyBaselineResponse;
    }

    public boolean isSelected() {
        return selected;
    }

    public void setSelected(boolean selected) {
        this.selected = selected;
    }

    /**
     * Khóa khử trùng lặp chuẩn cho bước chuyển sang bảng 1B. Injectable Inputs:
     * host|METHOD|cleanPath|paramName|paramType
     */
    public String getDedupeKey() {
        HttpRequest req = endpointTarget.getBaseRequest();
        String method = (req != null && req.method() != null)
                ? req.method().toUpperCase(Locale.ROOT)
                : "";
        String cleanPath = (req != null) ? HistoryCollector.extractCleanPath(req) : "";
        return host.toLowerCase(Locale.ROOT) + "|" + method + "|" + cleanPath
                + "|" + paramName + "|" + paramType.name();
    }
}

package ptassistant.model;

import burp.api.montoya.http.message.requests.HttpRequest;
import ptassistant.collector.HistoryCollector;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Đại diện cho một Endpoint mục tiêu cần kiểm thử Path Traversal,
 * bao gồm Host, Request gốc, danh sách tham số bóc tách được, hồ sơ Valid Baseline và Error Baseline theo từng tham số.
 */
public class EndpointTarget {

    public enum HealthState {
        PENDING,
        READY,
        UNREACHABLE,
        DEAD
    }

    private final HttpRequest baseRequest;
    private final String host;
    private final List<TargetParameter> parameters;
    private volatile BaselineProfile baseline;
    private final Map<TargetParameter, BaselineProfile> errorBaselines = new ConcurrentHashMap<>();
    private volatile HealthState healthState = HealthState.PENDING;
    private volatile String baseStatusText = "-";

    public EndpointTarget(HttpRequest baseRequest, List<TargetParameter> parameters) {
        this.baseRequest = Objects.requireNonNull(baseRequest, "baseRequest không được null");
        this.host = HistoryCollector.extractHost(this.baseRequest);
        this.parameters = (parameters != null)
                ? new ArrayList<>(parameters)
                : new ArrayList<>();
    }

    public HttpRequest getBaseRequest() {
        return baseRequest;
    }

    public String getHost() {
        return host;
    }

    public List<TargetParameter> getParameters() {
        return Collections.unmodifiableList(parameters);
    }

    public BaselineProfile getBaseline() {
        return baseline;
    }

    public void setBaseline(BaselineProfile baseline) {
        this.baseline = baseline;
    }

    public void setErrorBaseline(TargetParameter param, BaselineProfile profile) {
        if (param == null) {
            return;
        }
        if (profile != null) {
            errorBaselines.put(param, profile);
        } else {
            errorBaselines.remove(param);
        }
    }

    public BaselineProfile getErrorBaseline(TargetParameter param) {
        if (param == null) {
            return null;
        }
        return errorBaselines.get(param);
    }

    public HealthState getHealthState() {
        return healthState;
    }

    public void setHealthState(HealthState healthState) {
        this.healthState = healthState != null ? healthState : HealthState.PENDING;
    }

    public String getBaseStatusText() {
        return baseStatusText;
    }

    public void setBaseStatusText(String baseStatusText) {
        this.baseStatusText = (baseStatusText != null && !baseStatusText.isEmpty()) ? baseStatusText : "-";
    }

    /**
     * Kiểm tra Endpoint đã có Baseline hợp lệ và đang ở trạng thái READY để tái sử dụng hay chưa.
     */
    public boolean hasValidBaseline() {
        return baseline != null && healthState == HealthState.READY;
    }

    /**
     * Trả về định danh ổn định của Endpoint dùng làm khóa cặp Endpoint + Parameter.
     */
    public String getEndpointKey() {
        return host + "|" + baseRequest.method() + "|" + HistoryCollector.extractCleanPath(baseRequest);
    }

    /**
     * Kiểm tra Endpoint có chứa ít nhất 1 tham số hiển thị (URL hoặc BODY) hay không.
     */
    public boolean hasVisibleParams() {
        return !parameters.isEmpty();
    }

    @Override
    public String toString() {
        return String.format("%s %s (Params: %d)",
                baseRequest.method(),
                baseRequest.url(),
                parameters.size());
    }
}

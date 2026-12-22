package ptassistant.ui;

import burp.api.montoya.http.message.requests.HttpRequest;
import ptassistant.collector.HistoryCollector;
import ptassistant.engine.RequestMutator;
import ptassistant.model.BaselineProfile;
import ptassistant.model.EndpointTarget;
import ptassistant.model.HiddenParamResult;
import ptassistant.model.TargetParameter;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Mô hình bảng dữ liệu cho phép người dùng tick chọn trực tiếp (Checkbox) từng tham số
 * muốn đưa vào phiên kiểm thử trước khi bấm Start Scan.
 * Mọi thao tác đọc/ghi trên TableModel này được thực hiện trên luồng Swing EDT.
 */
public class SelectableInputTableModel extends AbstractTableModel {

    private static final String[] COLUMN_NAMES = {
            "Inject?",
            "#",
            "Host / Source",
            "Method",
            "Endpoint Path",
            "Parameter",
            "Location",
            "Current Value",
            "Base Status",
            "Health"
    };

    private static final Class<?>[] COLUMN_TYPES = {
            Boolean.class,
            Integer.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class
    };

    private static class InputRow {
        boolean selected;
        final EndpointTarget endpoint;
        final TargetParameter parameter;

        InputRow(boolean selected, EndpointTarget endpoint, TargetParameter parameter) {
            this.selected = selected;
            this.endpoint = endpoint;
            this.parameter = parameter;
        }
    }

    private final List<InputRow> rows = new ArrayList<>();
    private int zeroParamEndpointCount = 0;
    private boolean editable = true;
    private Runnable selectionChangeListener;

    public void setSelectionChangeListener(Runnable selectionChangeListener) {
        this.selectionChangeListener = selectionChangeListener;
    }

    /**
     * Nạp danh sách EndpointTarget vào bảng: tách từng TargetParameter thành 1 dòng với selected = true mặc định,
     * đồng thời thống kê số lượng endpoint có 0 tham số hiển thị.
     */
    public void setTargets(List<EndpointTarget> endpoints) {
        rows.clear();
        zeroParamEndpointCount = 0;

        if (endpoints != null) {
            for (EndpointTarget endpoint : endpoints) {
                if (endpoint == null) {
                    continue;
                }
                if (!endpoint.hasVisibleParams()) {
                    zeroParamEndpointCount++;
                    continue;
                }
                for (TargetParameter param : endpoint.getParameters()) {
                    rows.add(new InputRow(true, endpoint, param));
                }
            }
        }

        fireTableDataChanged();
        notifySelectionChanged();
    }

    /**
     * Bổ sung các tham số ẩn đã được chọn từ Tab 2 vào bảng 1B mà không ghi đè dòng hiện có.
     * Tự động khử trùng lặp theo khóa (host, method, cleanPath, paramName, paramType)
     * và gắn sẵn tham số vào bản sao HttpRequest qua RequestMutator để sẵn sàng Baseline & Scan.
     *
     * @return số lượng tham số mới thực sự được thêm vào bảng
     */
    public int appendDiscoveredParameters(List<HiddenParamResult> selectedResults) {
        if (selectedResults == null || selectedResults.isEmpty()) {
            return 0;
        }

        Set<String> existingKeys = new HashSet<>();
        for (InputRow existing : rows) {
            existingKeys.add(buildRowDedupeKey(existing.endpoint, existing.parameter));
        }

        int addedCount = 0;
        for (HiddenParamResult result : selectedResults) {
            if (result == null || result.getEndpointTarget() == null) {
                continue;
            }
            String key = result.getDedupeKey();
            if (!existingKeys.add(key)) {
                continue;
            }

            String initialValue = (result.getProbeValue() != null && !result.getProbeValue().isEmpty())
                    ? result.getProbeValue()
                    : "pt_probe_value";
            TargetParameter newParam = new TargetParameter(
                    result.getParamName(),
                    initialValue,
                    result.getParamType()
            );

            HttpRequest enrichedRequest = RequestMutator.mutateParameter(
                    result.getEndpointTarget().getBaseRequest(),
                    newParam,
                    initialValue
            );
            EndpointTarget newEndpoint = new EndpointTarget(enrichedRequest, List.of(newParam));
            rows.add(new InputRow(true, newEndpoint, newParam));
            addedCount++;
        }

        if (addedCount > 0) {
            fireTableDataChanged();
            notifySelectionChanged();
        }
        return addedCount;
    }

    private static String buildRowDedupeKey(EndpointTarget endpoint, TargetParameter param) {
        HttpRequest req = endpoint.getBaseRequest();
        String host = endpoint.getHost().toLowerCase(Locale.ROOT);
        String method = (req != null && req.method() != null) ? req.method().toUpperCase(Locale.ROOT) : "";
        String cleanPath = (req != null) ? HistoryCollector.extractCleanPath(req) : "";
        return host + "|" + method + "|" + cleanPath + "|" + param.getName() + "|" + param.getType().name();
    }

    /**
     * Đánh dấu chọn hoặc bỏ chọn toàn bộ các dòng trên bảng.
     */
    public void selectAll(boolean selected) {
        if (rows.isEmpty()) {
            return;
        }
        for (InputRow row : rows) {
            row.selected = selected;
        }
        fireTableDataChanged();
        notifySelectionChanged();
    }

    /**
     * Khóa hoặc mở quyền sửa cột Checkbox "Inject?" (khóa khi đang chạy quét).
     */
    public void setEditable(boolean editable) {
        this.editable = editable;
    }

    public int getTotalRowCount() {
        return rows.size();
    }

    public int getSelectedRowCount() {
        int count = 0;
        for (InputRow row : rows) {
            if (row.selected) {
                count++;
            }
        }
        return count;
    }

    public int getZeroParamEndpointCount() {
        return zeroParamEndpointCount;
    }

    /**
     * Gom tất cả các dòng đang được tick (selected == true) theo từng EndpointTarget gốc (giữ đúng thứ tự)
     * và tạo danh sách EndpointTarget mới chỉ chứa đúng các TargetParameter đã chọn.
     */
    public List<EndpointTarget> buildSelectedEndpointTargets() {
        Map<EndpointTarget, List<TargetParameter>> grouped = new LinkedHashMap<>();
        for (InputRow row : rows) {
            if (row.selected) {
                grouped.computeIfAbsent(row.endpoint, k -> new ArrayList<>()).add(row.parameter);
            }
        }

        List<EndpointTarget> selectedTargets = new ArrayList<>(grouped.size());
        for (Map.Entry<EndpointTarget, List<TargetParameter>> entry : grouped.entrySet()) {
            EndpointTarget original = entry.getKey();
            List<TargetParameter> selectedParams = entry.getValue();
            EndpointTarget filtered = new EndpointTarget(original.getBaseRequest(), selectedParams);
            filtered.setBaseline(original.getBaseline());
            filtered.setHealthState(original.getHealthState());
            filtered.setBaseStatusText(original.getBaseStatusText());
            for (TargetParameter param : selectedParams) {
                BaselineProfile errBaseline = original.getErrorBaseline(param);
                if (errBaseline != null) {
                    filtered.setErrorBaseline(param, errBaseline);
                }
            }
            selectedTargets.add(filtered);
        }
        return selectedTargets;
    }

    /**
     * Trả về danh sách EndpointTarget gốc duy nhất đang có ít nhất 1 dòng được tick (giữ nguyên tham chiếu gốc).
     */
    public List<EndpointTarget> getAllSelectedUniqueEndpoints() {
        Set<EndpointTarget> unique = new LinkedHashSet<>();
        for (InputRow row : rows) {
            if (row.selected) {
                unique.add(row.endpoint);
            }
        }
        return new ArrayList<>(unique);
    }

    /**
     * Cập nhật hiển thị sau khi capture baseline cho một Endpoint (đồng bộ ngược về bản gốc nếu cần)
     * và tự động bỏ tick Inject? nếu Endpoint UNREACHABLE.
     */
    public void applyEndpointBaselineResult(EndpointTarget endpoint, boolean autoUncheckIfUnreachable) {
        if (endpoint == null) {
            return;
        }
        for (InputRow row : rows) {
            boolean matches = (row.endpoint == endpoint)
                    || (row.endpoint.getBaseRequest() == endpoint.getBaseRequest());
            if (!matches) {
                continue;
            }
            if (row.endpoint != endpoint) {
                row.endpoint.setBaseline(endpoint.getBaseline());
                row.endpoint.setHealthState(endpoint.getHealthState());
                row.endpoint.setBaseStatusText(endpoint.getBaseStatusText());
                BaselineProfile err = endpoint.getErrorBaseline(row.parameter);
                if (err != null) {
                    row.endpoint.setErrorBaseline(row.parameter, err);
                }
            }
            if (autoUncheckIfUnreachable && endpoint.getHealthState() == EndpointTarget.HealthState.UNREACHABLE) {
                row.selected = false;
            }
        }
        fireTableDataChanged();
        notifySelectionChanged();
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMN_NAMES.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMN_NAMES[column];
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        return COLUMN_TYPES[columnIndex];
    }

    @Override
    public boolean isCellEditable(int rowIndex, int columnIndex) {
        return editable && columnIndex == 0;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        InputRow row = rows.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> row.selected;
            case 1 -> rowIndex + 1;
            case 2 -> row.endpoint.getHost();
            case 3 -> row.endpoint.getBaseRequest().method();
            case 4 -> HistoryCollector.extractCleanPath(row.endpoint.getBaseRequest());
            case 5 -> row.parameter.getName();
            case 6 -> row.parameter.getType().name();
            case 7 -> row.parameter.getOriginalValue();
            case 8 -> row.endpoint.getBaseStatusText();
            case 9 -> row.endpoint.getHealthState().name();
            default -> "";
        };
    }

    @Override
    public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
        if (!editable || columnIndex != 0 || rowIndex < 0 || rowIndex >= rows.size()) {
            return;
        }
        if (aValue instanceof Boolean boolVal) {
            rows.get(rowIndex).selected = boolVal;
            fireTableCellUpdated(rowIndex, columnIndex);
            notifySelectionChanged();
        }
    }

    private void notifySelectionChanged() {
        if (selectionChangeListener != null) {
            selectionChangeListener.run();
        }
    }
}

package ptassistant.ui;

import ptassistant.model.EndpointTarget;
import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Mô hình bảng dữ liệu cho "2. Scan Results" lưu trữ theo Cụm đại diện (ResultCluster)
 * gồm 16 cột có kiểu dữ liệu tường minh cho TableRowSorter và hỗ trợ phân tầng 4 Tier.
 * Mọi thao tác trên Model này được thực hiện trên luồng Swing EDT.
 */
public class ResultsTableModel extends AbstractTableModel {

    private static final String[] COLUMN_NAMES = {
            "#",
            "Count",
            "Tier",
            "Worker",
            "Host / Source",
            "Endpoint",
            "Param",
            "Location",
            "Test Input",
            "Status",
            "Length (B)",
            "Diff %",
            "Lines",
            "Words",
            "Time (ms)",
            "Observation"
    };

    private static final Class<?>[] COLUMN_TYPES = {
            Integer.class,
            Integer.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            Integer.class,
            Integer.class,
            Double.class,
            Integer.class,
            Integer.class,
            Long.class,
            String.class
    };

    private final List<ResultCluster> clusters = new ArrayList<>();
    private final Map<String, Integer> clusterIndexByKey = new LinkedHashMap<>();

    /**
     * Thêm 1 kết quả mới vào bảng theo ClusterKey (gọi trên luồng Swing EDT):
     * gộp vào cụm có sẵn nếu trùng ClusterKey hoặc tạo cụm đại diện mới.
     */
    public ResultCluster addResult(ScanResultItem item) {
        if (item == null) {
            return null;
        }

        String key = item.getClusterKey();
        if (key == null || key.isBlank()) {
            key = UUID.randomUUID().toString();
        }

        Integer existingIdx = clusterIndexByKey.get(key);
        if (existingIdx != null && existingIdx >= 0 && existingIdx < clusters.size()) {
            ResultCluster cluster = clusters.get(existingIdx);
            cluster.addMember(item);
            fireTableRowsUpdated(existingIdx, existingIdx);
            return cluster;
        } else {
            int newIdx = clusters.size();
            ResultCluster cluster = new ResultCluster(item);
            cluster.setRowIndex(newIdx + 1);
            clusters.add(cluster);
            clusterIndexByKey.put(key, newIdx);
            fireTableRowsInserted(newIdx, newIdx);
            return cluster;
        }
    }

    /**
     * Xóa toàn bộ dữ liệu cụm trên bảng (gọi trên luồng Swing EDT).
     */
    public void clear() {
        if (clusters.isEmpty()) {
            return;
        }
        clusters.clear();
        clusterIndexByKey.clear();
        fireTableDataChanged();
    }

    /**
     * Lấy bản sao danh sách các cụm hiện có trong bảng (gọi trên luồng Swing EDT).
     */
    public List<ResultCluster> getClustersSnapshot() {
        return List.copyOf(clusters);
    }

    /**
     * Lấy ResultCluster theo chỉ số dòng trong Model (sau khi đã convertRowIndexToModel).
     */
    public ResultCluster getClusterAt(int modelRow) {
        if (modelRow < 0 || modelRow >= clusters.size()) {
            return null;
        }
        return clusters.get(modelRow);
    }

    /**
     * Lấy ScanResultItem đại diện của cụm tại chỉ số dòng trong Model.
     */
    public ScanResultItem getResultAt(int modelRow) {
        ResultCluster cluster = getClusterAt(modelRow);
        return (cluster != null) ? cluster.getRepresentativeItem() : null;
    }

    /**
     * Tính tổng số gói tin thô (Raw Requests) đã gộp trong toàn bộ các cụm.
     */
    public int getTotalRawRequestsCount() {
        int total = 0;
        for (ResultCluster cluster : clusters) {
            total += cluster.getCount();
        }
        return total;
    }

    /**
     * Đếm số lượng cụm thuộc một Tier chỉ định (CONFIRMED / NOTABLE / LOW / NORMAL).
     */
    public int getCountByTier(String tier) {
        if (tier == null || tier.isBlank()) {
            return 0;
        }
        String normalizedTarget = ScanResultItem.normalizeTier(tier);
        int count = 0;
        for (ResultCluster cluster : clusters) {
            if (normalizedTarget.equalsIgnoreCase(cluster.getTier())) {
                count++;
            }
        }
        return count;
    }

    /**
     * Đếm số lượng cụm đáng chú ý (CONFIRMED + NOTABLE) để tương thích các bộ gọi cũ.
     */
    public int getNotableCount() {
        return getCountByTier(ScanResultItem.TIER_CONFIRMED)
                + getCountByTier(ScanResultItem.TIER_NOTABLE);
    }

    /**
     * Hạ bậc các cụm phản hồi HTTP 5xx của một Endpoint sang Tier LOW khi phát hiện lỗi hạ tầng (dùng cho Task 8.3).
     */
    public int demoteEndpoint5xxToInfraError(EndpointTarget endpoint, String infraReason) {
        if (endpoint == null) {
            return 0;
        }

        int demoted = 0;
        for (ResultCluster cluster : clusters) {
            ScanResultItem rep = cluster.getRepresentativeItem();
            if (rep != null
                    && cluster.getEndpoint() == endpoint
                    && rep.getStatusCode() >= 500
                    && !ScanResultItem.TIER_CONFIRMED.equalsIgnoreCase(cluster.getTier())
                    && !ScanResultItem.TIER_LOW.equalsIgnoreCase(cluster.getTier())) {
                cluster.demoteToInfraError(infraReason);
                demoted++;
            }
        }

        if (demoted > 0) {
            fireTableDataChanged();
        }
        return demoted;
    }

    @Override
    public int getRowCount() {
        return clusters.size();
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
        return false;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        ResultCluster cluster = clusters.get(rowIndex);
        ScanResultItem rep = cluster.getRepresentativeItem();
        return switch (columnIndex) {
            case 0 -> cluster.getRowIndex();
            case 1 -> cluster.getCount();
            case 2 -> cluster.getTier();
            case 3 -> rep.getWorkerName();
            case 4 -> rep.getHost();
            case 5 -> rep.getEndpointLabel();
            case 6 -> rep.getParameter().getName();
            case 7 -> rep.getParameter().getType().name();
            case 8 -> rep.getTestInput();
            case 9 -> rep.getStatusCode();
            case 10 -> rep.getContentLength();
            case 11 -> Math.round(rep.getLengthDiffPercent() * 10.0) / 10.0;
            case 12 -> rep.getLineCount();
            case 13 -> rep.getWordCount();
            case 14 -> rep.getResponseTimeMs();
            case 15 -> cluster.getReason();
            default -> "";
        };
    }
}

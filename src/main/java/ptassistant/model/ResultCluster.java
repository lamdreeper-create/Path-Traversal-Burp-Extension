package ptassistant.model;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Đại diện cho 1 Cụm kết quả kiểm thử có chung ClusterKey sau khi tiền xử lý xóa chuỗi phản xạ.
 * Cho phép thu gọn hàng trăm gói tin trùng cấu trúc phản hồi về 1 dòng đại diện trên bảng UI
 * đồng thời giữ nguyên toàn bộ danh sách thành viên để kiểm tra chi tiết khi cần.
 */
public class ResultCluster {

    private int rowIndex;
    private final String clusterKey;
    private volatile String tier;
    private volatile String reason;
    private ScanResultItem representativeItem;
    private final List<ScanResultItem> memberItems = new ArrayList<>();

    public ResultCluster(ScanResultItem firstItem) {
        this.representativeItem = Objects.requireNonNull(firstItem, "firstItem không được null");
        this.clusterKey = (firstItem.getClusterKey() != null) ? firstItem.getClusterKey() : "";
        this.tier = ScanResultItem.normalizeTier(firstItem.getFlag());
        this.reason = (firstItem.getReason() != null) ? firstItem.getReason() : "";
        this.memberItems.add(firstItem);
    }

    /**
     * Bổ sung 1 thành viên mới cùng ClusterKey vào cụm, tự động nâng bậc Tier nếu thành viên mới
     * có mức độ cao hơn và chọn lại gói tin đại diện có chuỗi Test Input ngắn gọn hơn khi đồng hạng.
     */
    public synchronized void addMember(ScanResultItem item) {
        if (item == null) {
            return;
        }

        memberItems.add(item);

        int itemRank = ScanResultItem.tierRank(item.getFlag());
        int clusterRank = ScanResultItem.tierRank(this.tier);
        int repRank = ScanResultItem.tierRank(this.representativeItem.getFlag());

        boolean upgradedClusterTier = false;
        if (itemRank > clusterRank) {
            this.tier = ScanResultItem.normalizeTier(item.getFlag());
            upgradedClusterTier = true;
        }

        boolean higherThanRep = itemRank > repRank;
        boolean sameRankShorterInput = (itemRank == repRank)
                && (item.getTestInput().length() < this.representativeItem.getTestInput().length());

        if (higherThanRep || sameRankShorterInput) {
            this.representativeItem = item;
            this.reason = (item.getReason() != null) ? item.getReason() : "";
        } else if (upgradedClusterTier) {
            this.reason = (item.getReason() != null) ? item.getReason() : "";
        }
    }

    /**
     * Hạ bậc cụm xuống LOW khi phát hiện lỗi hạ tầng phía Endpoint (dùng cho Task 8.3).
     */
    public synchronized void demoteToInfraError(String infraReason) {
        String safeReason = (infraReason != null) ? infraReason : "";
        this.tier = ScanResultItem.TIER_LOW;
        this.reason = safeReason;
        if (this.representativeItem != null) {
            this.representativeItem.setFlag(ScanResultItem.TIER_LOW);
            this.representativeItem.setReason(safeReason);
        }
    }

    public synchronized int getRowIndex() {
        return rowIndex;
    }

    public synchronized void setRowIndex(int rowIndex) {
        this.rowIndex = rowIndex;
    }

    public String getClusterKey() {
        return clusterKey;
    }

    public String getTier() {
        return tier;
    }

    public String getReason() {
        return reason;
    }

    public synchronized int getCount() {
        return memberItems.size();
    }

    public synchronized ScanResultItem getRepresentativeItem() {
        return representativeItem;
    }

    public synchronized List<ScanResultItem> getMemberItems() {
        return List.copyOf(memberItems);
    }

    public synchronized EndpointTarget getEndpoint() {
        return (representativeItem != null) ? representativeItem.getEndpoint() : null;
    }
}

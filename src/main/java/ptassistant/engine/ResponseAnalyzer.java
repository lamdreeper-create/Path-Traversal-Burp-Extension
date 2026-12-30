package ptassistant.engine;

import burp.api.montoya.http.message.responses.HttpResponse;
import ptassistant.model.BaselineProfile;
import ptassistant.model.ScanResultItem;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Bộ phân tích đối chiếu sơ bộ (Preliminary Differential Analyzer) khoanh vùng các phản hồi
 * có dấu hiệu bất thường để Tester tự xác minh (PBI-010 / PBI-011).
 * Tích hợp tiền xử lý xóa chuỗi phản xạ (Reflection Scrubbing), sinh ClusterKey và phân tầng 4 Tier
 * (CONFIRMED, NOTABLE, LOW, NORMAL). Không tự kết luận lỗ hổng nếu thiếu chữ ký đích.
 */
public final class ResponseAnalyzer {

    private static final String[] NULL_BYTE_REPRESENTATIONS = {
            "\\\\x00",
            "\\x00",
            "\\\\u0000",
            "\\u0000"
    };

    /**
     * Mẫu nhận diện dòng bản ghi phân tách bằng dấu hai chấm chuẩn POSIX (hỗ trợ đa dòng).
     */
    private static final Pattern POSIX_COLON_RECORD_PATTERN = Pattern.compile(
            "^[a-z_][a-z0-9_-]*:[^:\\r\\n]+:\\d+:\\d+:.*",
            Pattern.MULTILINE
    );

    /**
     * Mẫu nhận diện tiêu đề phân đoạn tệp cấu hình INI hệ thống (hỗ trợ đa dòng, không phân biệt hoa thường).
     */
    private static final Pattern SYSTEM_INI_SECTION_PATTERN = Pattern.compile(
            "^\\[(extensions|fonts|boot loader|operating systems)\\]\\s*$",
            Pattern.MULTILINE | Pattern.CASE_INSENSITIVE
    );

    private ResponseAnalyzer() {
        // Utility class
    }

    /**
     * Tiền xử lý xóa chuỗi phản xạ trên bản sao bodyText để chuẩn hóa thông báo lỗi giống nhau
     * (chỉ khác chuỗi payload bị echo lại) về cùng một hình dạng cấu trúc khi băm ClusterKey.
     * Tuyệt đối KHÔNG thay đổi HttpResponse gốc dùng để hiển thị cho Tester.
     */
    public static String scrubReflectedInput(String bodyText, String testInput) {
        if (bodyText == null || bodyText.isEmpty()) {
            return "";
        }
        if (testInput == null || testInput.isEmpty()) {
            return bodyText;
        }

        Set<String> rawVariants = new LinkedHashSet<>();

        // Dạng 1: testInput nguyên bản
        rawVariants.add(testInput);
        addEscapedVariants(rawVariants, testInput);

        // Dạng 2: Giải mã %XX an toàn (giữ nguyên '+', bỏ qua '%' lỗi, không dùng URLDecoder)
        String decodedOnce = safeUrlDecode(testInput);
        if (!decodedOnce.equals(testInput)) {
            rawVariants.add(decodedOnce);
            addEscapedVariants(rawVariants, decodedOnce);
        }

        // Hỗ trợ thêm trường hợp double URL encoding (ví dụ %252f -> %2f -> /)
        String decodedTwice = safeUrlDecode(decodedOnce);
        if (!decodedTwice.equals(decodedOnce)) {
            rawVariants.add(decodedTwice);
            addEscapedVariants(rawVariants, decodedTwice);
        }

        // Dạng 3: Loại bỏ dấu '%' (trường hợp parser cắt ký tự '%' như '..%2f' -> '..2f')
        String strippedPercent = testInput.replace("%", "");
        if (!strippedPercent.isEmpty()) {
            rawVariants.add(strippedPercent);
        }

        // Lọc bỏ các biến thể ngắn hơn 3 ký tự để tránh xóa nhầm ký tự đơn lẻ trong HTML/JSON
        List<String> sortedVariants = new ArrayList<>();
        for (String variant : rawVariants) {
            if (variant != null && variant.length() >= 3) {
                sortedVariants.add(variant);
            }
        }

        // Sắp xếp theo độ dài GIẢM DẦN để thay thế chuỗi dài đầy đủ trước khi thay chuỗi con
        sortedVariants.sort(Comparator.comparingInt(String::length).reversed());

        String scrubbed = bodyText;
        for (String variant : sortedVariants) {
            scrubbed = scrubbed.replace(variant, "<IN>");
        }
        return scrubbed;
    }

    private static void addEscapedVariants(Set<String> variants, String base) {
        if (base == null || base.isEmpty()) {
            return;
        }

        String backslashOnly = base.replace("\\", "\\\\");
        String jsonEscaped = backslashOnly.replace("/", "\\/");

        String[] slashForms = {base, backslashOnly, jsonEscaped};
        for (String form : slashForms) {
            variants.add(form);
            if (form.contains("%00") || form.contains("\0")) {
                for (String nullRep : NULL_BYTE_REPRESENTATIONS) {
                    variants.add(form.replace("%00", nullRep).replace("\0", nullRep));
                }
            }
        }
    }

    /**
     * Giải mã %XX theo chuẩn hex an toàn từng ký tự, giữ nguyên dấu '+' và bỏ qua chuỗi '%' không hợp lệ.
     */
    private static String safeUrlDecode(String input) {
        if (input == null || input.isEmpty() || input.indexOf('%') < 0) {
            return (input != null) ? input : "";
        }

        int len = input.length();
        StringBuilder out = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            char ch = input.charAt(i);
            if (ch == '%' && i + 2 < len) {
                int hi = Character.digit(input.charAt(i + 1), 16);
                int lo = Character.digit(input.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.append((char) ((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            out.append(ch);
        }
        return out.toString();
    }

    /**
     * Sinh ClusterKey định danh cho nhóm phản hồi đồng nhất cấu trúc:
     * host|endpointLabel|paramName|paramLocation|statusCode|mimeGroup|sha256Prefix16(scrubbedBody)
     */
    public static String buildClusterKey(ScanResultItem item, String scrubbedBody) {
        if (item == null) {
            return "";
        }

        String bodyHash = sha256HexPrefix16(scrubbedBody);
        return item.getHost() + "|"
                + item.getEndpointLabel() + "|"
                + item.getParameter().getName() + "|"
                + item.getParameter().getType().name() + "|"
                + item.getStatusCode() + "|"
                + normalizeMimeGroup(item.getContentType()) + "|"
                + bodyHash;
    }

    private static String sha256HexPrefix16(String text) {
        String safeText = (text != null) ? text : "";
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(safeText.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(16);
            // Lấy 8 byte đầu = 16 ký tự hex cho gọn bộ nhớ
            for (int i = 0; i < 8 && i < hashBytes.length; i++) {
                hex.append(String.format(Locale.ROOT, "%02x", hashBytes[i] & 0xFF));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException ex) {
            return String.format(Locale.ROOT, "%08x", safeText.hashCode());
        }
    }

    /**
     * Đánh giá khách quan phản hồi thu được qua 2 lớp, gán ClusterKey và phân tầng 4 Tier:
     * - Lớp 1 (Bước A): Khớp dấu hiệu mục tiêu (Target Signature Match) -> CONFIRMED.
     * - Lớp 2 (Bước B, C, D): Lọc Error/Valid Baseline -> NORMAL; phân tách từ chối giao thức -> LOW;
     *   bất thường hành vi rõ rệt -> NOTABLE.
     * Phương thức hoàn toàn stateless và an toàn đa luồng.
     */
    public static void evaluate(ScanResultItem item,
                                BaselineProfile validBaseline,
                                BaselineProfile errorBaseline) {
        if (item == null) {
            return;
        }

        HttpResponse response = item.getReceivedResponse();
        String bodyText = (response != null && response.bodyToString() != null)
                ? response.bodyToString()
                : "";

        int status = item.getStatusCode();
        int len = item.getContentLength();
        int lines = item.getLineCount();
        int words = item.getWordCount();
        String contentType = item.getContentType();
        String testInput = item.getTestInput() != null ? item.getTestInput() : "";

        // Luôn tính ClusterKey trên bản sao đã xóa phản xạ trước mọi lệnh return
        // (KHÔNG đụng vào HttpResponse gốc và KHÔNG tự gán NORMAL chỉ vì có phản xạ)
        String scrubbedBody = scrubReflectedInput(bodyText, testInput);
        item.setClusterKey(buildClusterKey(item, scrubbedBody));
        if (status <= 0) {
            item.setFlag(ScanResultItem.TIER_LOW);
            item.setReason("Connection dropped / No HTTP response (HTTP " + status + ")");
            return;
        }

        // =====================================================================
        // LỚP 1 — BƯỚC A: Khớp dấu hiệu mục tiêu (Target Signature Match) -> CONFIRMED
        // =====================================================================
        if (!bodyText.isEmpty() && matchesStructuredSystemConfigPattern(bodyText)) {
            item.setFlag(ScanResultItem.TIER_CONFIRMED);
            item.setReason("Signature Match: Structured system/config file pattern");
            return;
        }

        // =====================================================================
        // LỚP 2 — BƯỚC B: Lọc nhiễu theo Error Baseline (có bù độ dài chuỗi phản xạ)
        // =====================================================================
        if (errorBaseline != null) {
            int reflectionDelta = errorBaseline.getReflectionCount()
                    * (testInput.length() - errorBaseline.getProbeLength());
            int expectedErrLen = Math.max(0, errorBaseline.getContentLength() + reflectionDelta);
            int errLenDiff = Math.abs(len - expectedErrLen);
            int errTol = Math.max(30, (int) Math.round(expectedErrLen * 0.05));

            if (status == errorBaseline.getStatusCode()
                    && errLenDiff <= errTol
                    && isSameContentTypeGroup(contentType, errorBaseline.getContentType())) {
                item.setFlag(ScanResultItem.TIER_NORMAL);
                item.setReason("Matches parameter error baseline");
                return;
            }
        }

        // =====================================================================
        // LỚP 2 — BƯỚC C: Lọc trùng với Valid Baseline gốc
        // =====================================================================
        if (validBaseline != null) {
            int validTol = Math.max(20, (int) Math.round(validBaseline.getContentLength() * 0.02));
            if (status == validBaseline.getStatusCode()
                    && Math.abs(len - validBaseline.getContentLength()) <= validTol
                    && isSameContentTypeGroup(contentType, validBaseline.getContentType())) {
                item.setFlag(ScanResultItem.TIER_NORMAL);
                item.setReason("Matches original valid baseline");
                return;
            }
        }

        // =====================================================================
        // LỚP 2 — BƯỚC D: Phân tầng LOW vs NORMAL vs NOTABLE khi khác cả 2 Baseline
        // =====================================================================
        if (status == 400 || status == 405 || status == 414) {
            item.setFlag(ScanResultItem.TIER_LOW);
            item.setReason("Protocol/Syntax rejection HTTP " + status);
            return;
        }

        if (errorBaseline == null && (status == 403 || status == 404)) {
            item.setFlag(ScanResultItem.TIER_NORMAL);
            item.setReason("Standard client rejection HTTP " + status);
            return;
        }

        List<String> notes = new ArrayList<>();

        if (errorBaseline != null && status != errorBaseline.getStatusCode()) {
            notes.add("Status " + status + " (Error baseline=" + errorBaseline.getStatusCode() + ")");
        } else if (validBaseline != null && status != validBaseline.getStatusCode()) {
            notes.add("Status " + status + " (Valid baseline=" + validBaseline.getStatusCode() + ")");
        }

        if (validBaseline != null && !isSameContentTypeGroup(contentType, validBaseline.getContentType())) {
            String baseMime = validBaseline.getContentType().isEmpty() ? "(none)" : validBaseline.getContentType();
            String curMime = contentType.isEmpty() ? "(none)" : contentType;
            notes.add("Content-Type changed (" + baseMime + " -> " + curMime + ")");
        }

        if (validBaseline != null && len != validBaseline.getContentLength()) {
            notes.add(String.format(
                    Locale.US,
                    "Length=%dB (%+.1f%% vs Valid)",
                    len,
                    item.getLengthDiffPercent()
            ));
        }

        if (validBaseline != null && (lines != validBaseline.getLineCount() || words != validBaseline.getWordCount())) {
            notes.add(String.format(
                    "Lines=%d, Words=%d (Valid: %dL/%dW)",
                    lines, words, validBaseline.getLineCount(), validBaseline.getWordCount()
            ));
        }

        if (status >= 500) {
            notes.add("Server error HTTP " + status);
        }

        item.setFlag(ScanResultItem.TIER_NOTABLE);
        if (!notes.isEmpty()) {
            item.setReason("Behavioral Anomaly: " + String.join("; ", notes));
        } else {
            item.setReason("Behavioral Anomaly: Deviates from both Valid and Error baselines");
        }
    }

    private static boolean matchesStructuredSystemConfigPattern(String bodyText) {
        return POSIX_COLON_RECORD_PATTERN.matcher(bodyText).find()
                || SYSTEM_INI_SECTION_PATTERN.matcher(bodyText).find();
    }

    private static boolean isSameContentTypeGroup(String ct1, String ct2) {
        String norm1 = normalizeMimeGroup(ct1);
        String norm2 = normalizeMimeGroup(ct2);
        return norm1.equals(norm2);
    }

    private static String normalizeMimeGroup(String rawContentType) {
        if (rawContentType == null || rawContentType.isBlank()) {
            return "";
        }
        String mime = rawContentType.split(";")[0].trim().toLowerCase(Locale.ROOT);
        int slashIdx = mime.indexOf('/');
        if (slashIdx > 0) {
            return mime.substring(0, slashIdx);
        }
        return mime;
    }
}

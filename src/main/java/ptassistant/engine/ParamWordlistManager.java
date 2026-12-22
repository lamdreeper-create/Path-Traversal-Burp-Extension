package ptassistant.engine;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Quản lý danh sách tên tham số ẩn (wordlist) nạp từ tệp .txt bên ngoài (UTF-8).
 * Chuẩn hóa từng dòng (trim, bỏ dòng rỗng/comment '#', gỡ '?'/'&' đầu và '=value' cuối)
 * và khử trùng lặp giữ nguyên thứ tự gốc. An toàn đa luồng.
 */
public class ParamWordlistManager {

    private static final String DEFAULT_NO_SOURCE = "No wordlist loaded";

    private List<String> paramNames = List.of();
    private String sourceName = DEFAULT_NO_SOURCE;
    private File lastFile = null;

    public ParamWordlistManager() {
    }

    /**
     * Đọc danh sách tên tham số từ tệp .txt mã hóa UTF-8.
     *
     * @param file tệp .txt đầu vào
     * @return số lượng tên tham số hợp lệ, duy nhất đã nạp
     * @throws IOException nếu tệp không tồn tại hoặc không thể đọc
     */
    public synchronized int loadFromFile(File file) throws IOException {
        if (file == null || !file.exists() || !file.isFile()) {
            throw new IOException("File wordlist không tồn tại hoặc không hợp lệ: "
                    + (file != null ? file.getAbsolutePath() : "null"));
        }

        List<String> rawLines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
        List<String> parsed = parseLines(rawLines);
        this.paramNames = parsed;
        this.lastFile = file;
        this.sourceName = file.getName();
        return this.paramNames.size();
    }

    /**
     * Phân tích và chuẩn hóa danh sách dòng thô thành danh sách tên tham số duy nhất giữ nguyên thứ tự.
     */
    public static List<String> parseLines(List<String> rawLines) {
        if (rawLines == null || rawLines.isEmpty()) {
            return List.of();
        }

        Set<String> uniqueNames = new LinkedHashSet<>();
        for (int i = 0; i < rawLines.size(); i++) {
            String line = rawLines.get(i);
            if (line == null) {
                continue;
            }
            if (i == 0 && line.startsWith("\uFEFF")) {
                line = line.substring(1);
            }

            String cleaned = line.trim();
            if (cleaned.isEmpty() || cleaned.startsWith("#")) {
                continue;
            }

            // Gỡ bỏ '?' hoặc '&' ở đầu nếu dòng wordlist có dính định dạng query URL
            while (!cleaned.isEmpty() && (cleaned.charAt(0) == '?' || cleaned.charAt(0) == '&')) {
                cleaned = cleaned.substring(1).trim();
            }

            // Loại bỏ phần '=value' nếu dòng chứa cặp key=value
            int eqIndex = cleaned.indexOf('=');
            if (eqIndex >= 0) {
                cleaned = cleaned.substring(0, eqIndex).trim();
            }

            if (cleaned.isEmpty() || cleaned.startsWith("#")) {
                continue;
            }

            uniqueNames.add(cleaned);
        }

        return List.copyOf(uniqueNames);
    }

    public synchronized List<String> getParamNames() {
        return paramNames;
    }

    public synchronized int getWordCount() {
        return paramNames.size();
    }

    public synchronized boolean hasWordlist() {
        return !paramNames.isEmpty();
    }

    public synchronized String getSourceName() {
        return sourceName;
    }

    public synchronized File getLastFile() {
        return lastFile;
    }

    public synchronized String getLastFilePath() {
        return (lastFile != null) ? lastFile.getAbsolutePath() : "";
    }

    public synchronized String getSourceSummary() {
        if (paramNames.isEmpty() && lastFile == null) {
            return DEFAULT_NO_SOURCE;
        }
        return sourceName + " (" + paramNames.size() + " params)";
    }

    public synchronized void clear() {
        this.paramNames = List.of();
        this.sourceName = DEFAULT_NO_SOURCE;
        this.lastFile = null;
    }
}

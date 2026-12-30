package ptassistant.engine;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Quản lý danh sách chuỗi đầu vào kiểm thử (nạp từ bộ SecLists LFI-Jhaddix.txt tích hợp sẵn hoặc từ file .txt bên ngoài).
 * Đảm bảo an toàn đa luồng khi các Worker đọc danh sách trong lúc quét.
 */
public class TestInputManager {

    private static final String BUILTIN_RESOURCE_PATH = "/wordlists/LFI-Jhaddix.txt";
    private static final String BUILTIN_FILE_NAME = "LFI-Jhaddix.txt";

    private List<String> currentInputs;
    private String sourceDescription;

    public TestInputManager() {
        resetToDefault();
    }

    /**
     * Khôi phục về danh sách payload LFI-Jhaddix.txt tích hợp sẵn trong Extension (fallback về Desktop/SecLists-master nếu cần).
     */
    public synchronized void resetToDefault() {
        List<String> loaded = loadBuiltinLines();
        this.currentInputs = List.copyOf(loaded);
        this.sourceDescription = "Built-in: " + BUILTIN_FILE_NAME + " (" + this.currentInputs.size() + " items)";
    }

    private static List<String> loadBuiltinLines() {
        try (InputStream is = TestInputManager.class.getResourceAsStream(BUILTIN_RESOURCE_PATH)) {
            if (is != null) {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                    List<String> rawLines = new ArrayList<>();
                    String line;
                    while ((line = reader.readLine()) != null) {
                        rawLines.add(line);
                    }
                    return parseLines(rawLines);
                }
            }
        } catch (IOException ignored) {
            // Fall through to Desktop fallback
        }

        Path fallback = Path.of(
                System.getProperty("user.home", "."),
                "Desktop", "SecLists-master", "Fuzzing", "LFI", BUILTIN_FILE_NAME
        );
        if (Files.isRegularFile(fallback)) {
            try {
                return parseLines(Files.readAllLines(fallback, StandardCharsets.UTF_8));
            } catch (IOException ignored) {
                // Fall through to empty list
            }
        }
        return List.of();
    }

    /**
     * Đọc danh sách chuỗi kiểm thử từ file .txt mã hóa UTF-8.
     * Tự động trim khoảng trắng 2 đầu, bỏ qua dòng rỗng và dòng comment bắt đầu bằng '#'.
     *
     * @param file File .txt nguồn
     * @return Số lượng dòng hợp lệ đã nạp
     * @throws IOException Nếu file không tồn tại hoặc lỗi đọc I/O
     */
    public synchronized int loadFromFile(File file) throws IOException {
        if (file == null || !file.exists() || !file.isFile()) {
            throw new IOException("File không tồn tại hoặc không hợp lệ: " + (file != null ? file.getAbsolutePath() : "null"));
        }

        List<String> rawLines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
        this.currentInputs = parseLines(rawLines);
        int count = this.currentInputs.size();
        this.sourceDescription = file.getName() + " (" + count + " items)";
        return count;
    }

    public static List<String> parseLines(List<String> rawLines) {
        if (rawLines == null || rawLines.isEmpty()) {
            return List.of();
        }
        List<String> validInputs = new ArrayList<>();
        for (int i = 0; i < rawLines.size(); i++) {
            String line = rawLines.get(i);
            if (line == null) {
                continue;
            }
            if (i == 0 && line.startsWith("\uFEFF")) {
                line = line.substring(1);
            }
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            validInputs.add(trimmed);
        }
        return List.copyOf(validInputs);
    }

    /**
     * Trả về bản sao bất biến của danh sách hiện tại để an toàn tuyệt đối khi chạy đa luồng.
     */
    public synchronized List<String> getInputs() {
        return List.copyOf(currentInputs);
    }

    public synchronized String getSourceDescription() {
        return sourceDescription;
    }

    public synchronized int getInputCount() {
        return currentInputs.size();
    }
}

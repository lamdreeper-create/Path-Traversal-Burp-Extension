package ptassistant.engine;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Kiểm thử ParamWordlistManager: nạp .txt UTF-8, lọc dòng rỗng/comment '#',
 * gỡ '?' / '&' đầu, cắt '=value' cuối và khử trùng lặp giữ nguyên thứ tự gốc.
 */
class ParamWordlistManagerTest {

    @TempDir
    Path tempDir;

    @Test
    void loadsNormalizesDeduplicatesAndTracksMetadata() throws IOException {
        Path wordlistFile = tempDir.resolve("burp-parameter-names.txt");
        String content = "\uFEFF"
                + "# Burp param names sample\n"
                + "   \n"
                + "  view  \n"
                + "?file=1.png\n"
                + "&page=10\n"
                + "&&template = home\n"
                + "view\n"
                + "?page=other\n"
                + "# trailing comment\n"
                + "debug=1\n"
                + "=emptyKey\n"
                + "???\n"
                + "?&lang\n";
        Files.writeString(wordlistFile, content, StandardCharsets.UTF_8);

        ParamWordlistManager manager = new ParamWordlistManager();
        assertTrue(manager.hasWordlist());
        assertTrue(manager.getWordCount() > 1000);
        assertEquals("Built-in: burp-parameter-names.txt", manager.getSourceName());

        manager.clear();
        assertFalse(manager.hasWordlist());
        assertEquals(0, manager.getWordCount());
        assertEquals("No wordlist loaded", manager.getSourceSummary());

        int loaded = manager.loadFromFile(wordlistFile.toFile());

        assertEquals(6, loaded);
        assertTrue(manager.hasWordlist());
        assertEquals(6, manager.getWordCount());
        assertEquals(List.of("view", "file", "page", "template", "debug", "lang"), manager.getParamNames());
        assertEquals("burp-parameter-names.txt", manager.getSourceName());
        assertEquals(wordlistFile.toFile().getAbsolutePath(), manager.getLastFilePath());
        assertEquals("burp-parameter-names.txt (6 params)", manager.getSourceSummary());

        manager.clear();
        assertFalse(manager.hasWordlist());
        assertEquals(0, manager.getWordCount());

        int restored = manager.resetToDefault();
        assertTrue(restored > 1000);
        assertEquals("Built-in: burp-parameter-names.txt", manager.getSourceName());
    }

    @Test
    void testInputManagerLoadsBuiltinLfiJhaddix() {
        TestInputManager inputManager = new TestInputManager();
        assertTrue(inputManager.getInputCount() > 500);
        assertTrue(inputManager.getSourceDescription().startsWith("Built-in: LFI-Jhaddix.txt ("));
        assertTrue(inputManager.getInputs().stream().anyMatch(s -> s.contains("etc/passwd")));
    }

    @Test
    void throwsIoExceptionWhenFileDoesNotExist() {
        ParamWordlistManager manager = new ParamWordlistManager();
        File missing = tempDir.resolve("nonexistent.txt").toFile();
        assertThrows(IOException.class, () -> manager.loadFromFile(missing));
    }
}

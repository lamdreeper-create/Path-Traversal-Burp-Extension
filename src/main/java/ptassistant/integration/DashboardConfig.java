package ptassistant.integration;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Properties;

/**
 * Lưu, đọc và tự động phát hiện thay đổi cấu hình kết nối tới PT Assistant Web Dashboard
 * tại ~/.pt-assistant/dashboard.properties.
 */
public class DashboardConfig {

    public static final String DEFAULT_DASHBOARD_URL = "http://127.0.0.1:8787";
    public static final String DEFAULT_PROJECT_SLUG = "staging-portal";
    public static final String DEFAULT_ENVIRONMENT = "Staging";
    public static final String DEFAULT_BUILD_VERSION = "v1.0";

    private static final String KEY_URL = "dashboardUrl";
    private static final String KEY_API_KEY = "apiKey";
    private static final String KEY_PROJECT_SLUG = "projectSlug";
    private static final String KEY_ENVIRONMENT = "environment";
    private static final String KEY_BUILD_VERSION = "buildVersion";
    private static final String KEY_ALLOWED_HOSTS = "allowedHosts";
    private static final String KEY_INCLUDE_LOW = "includeLowTier";
    private static final String KEY_LIVE_SYNC = "liveSyncEnabled";

    private final Path configFile;
    private String dashboardUrl = DEFAULT_DASHBOARD_URL;
    private String apiKey = "";
    private String projectSlug = DEFAULT_PROJECT_SLUG;
    private String environment = DEFAULT_ENVIRONMENT;
    private String buildVersion = DEFAULT_BUILD_VERSION;
    private String allowedHosts = "";
    private boolean includeLowTier = false;
    private boolean liveSyncEnabled = true;
    private long lastKnownModifiedMs = -1L;

    public DashboardConfig() {
        this(defaultConfigPath());
    }

    public DashboardConfig(Path configFile) {
        this.configFile = Objects.requireNonNull(configFile, "configFile không được null");
        loadQuietly();
    }

    public static Path defaultConfigPath() {
        String userHome = System.getProperty("user.home", ".");
        String override = System.getenv("PT_ASSISTANT_CONFIG_PATH");
        if (override != null && !override.isBlank()) return Path.of(override.trim());
        return Path.of(userHome, ".pt-assistant", "dashboard.properties");
    }

    public Path getConfigFile() {
        return configFile;
    }

    public synchronized void loadQuietly() {
        if (!Files.isRegularFile(configFile)) {
            return;
        }
        try {
            long mtime = Files.getLastModifiedTime(configFile).toMillis();
            readPropertiesFromFileLocked();
            this.lastKnownModifiedMs = mtime;
        } catch (IOException ignored) {
            // Giữ giá trị mặc định an toàn nếu không đọc được tệp cấu hình
        }
    }

    /**
     * Kiểm tra nếu tệp cấu hình trên đĩa đã được cập nhật (ví dụ từ nút "Mở / Kết nối Burp" trên Dashboard)
     * và nạp lại ngay vào bộ nhớ. Trả về true nếu có ít nhất 1 trường cấu hình thay đổi.
     */
    public synchronized boolean reloadIfFileChanged() {
        if (!Files.isRegularFile(configFile)) {
            return false;
        }
        try {
            long mtime = Files.getLastModifiedTime(configFile).toMillis();
            if (mtime == this.lastKnownModifiedMs) {
                return false;
            }
            String prevSig = getFullStateSignatureLocked();
            readPropertiesFromFileLocked();
            this.lastKnownModifiedMs = mtime;
            return !prevSig.equals(getFullStateSignatureLocked());
        } catch (IOException ignored) {
            return false;
        }
    }

    private void readPropertiesFromFileLocked() throws IOException {
        Properties props = new Properties();
        try (Reader reader = Files.newBufferedReader(configFile, StandardCharsets.UTF_8)) {
            props.load(reader);
            setDashboardUrl(props.getProperty(KEY_URL, DEFAULT_DASHBOARD_URL));
            setApiKey(props.getProperty(KEY_API_KEY, ""));
            setProjectSlug(props.getProperty(KEY_PROJECT_SLUG, DEFAULT_PROJECT_SLUG));
            setEnvironment(props.getProperty(KEY_ENVIRONMENT, DEFAULT_ENVIRONMENT));
            setBuildVersion(props.getProperty(KEY_BUILD_VERSION, DEFAULT_BUILD_VERSION));
            setAllowedHosts(props.getProperty(KEY_ALLOWED_HOSTS, ""));
            setIncludeLowTier(Boolean.parseBoolean(props.getProperty(KEY_INCLUDE_LOW, "false")));
            // Live Sync luôn mặc định bật khi có đủ URL + X-API-Key hợp lệ
            this.liveSyncEnabled = true;
        }
    }

    public synchronized void save() throws IOException {
        Path parent = configFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Properties props = new Properties();
        if (Files.isRegularFile(configFile)) {
            try (Reader reader = Files.newBufferedReader(configFile, StandardCharsets.UTF_8)) {
                props.load(reader);
            }
        }
        props.setProperty(KEY_URL, dashboardUrl);
        props.setProperty(KEY_API_KEY, apiKey);
        props.setProperty(KEY_PROJECT_SLUG, projectSlug);
        props.setProperty(KEY_ENVIRONMENT, environment);
        props.setProperty(KEY_BUILD_VERSION, buildVersion);
        props.setProperty(KEY_ALLOWED_HOSTS, allowedHosts);
        props.setProperty(KEY_INCLUDE_LOW, Boolean.toString(includeLowTier));
        props.setProperty(KEY_LIVE_SYNC, "true");
        try (Writer writer = Files.newBufferedWriter(configFile, StandardCharsets.UTF_8)) {
            props.store(writer, "PT Assistant Dashboard Integration Config");
        }
        try {
            this.lastKnownModifiedMs = Files.getLastModifiedTime(configFile).toMillis();
        } catch (IOException ignored) {
            // ignore
        }
    }

    public synchronized String getDashboardUrl() {
        return dashboardUrl;
    }

    public synchronized void setDashboardUrl(String dashboardUrl) {
        String val = (dashboardUrl != null) ? dashboardUrl.trim() : "";
        while (val.endsWith("/")) {
            val = val.substring(0, val.length() - 1);
        }
        this.dashboardUrl = val.isEmpty() ? DEFAULT_DASHBOARD_URL : val;
    }

    public synchronized String getApiKey() {
        return apiKey;
    }

    public synchronized void setApiKey(String apiKey) {
        this.apiKey = (apiKey != null) ? apiKey.trim() : "";
    }

    public synchronized String getProjectSlug() {
        return projectSlug;
    }

    public synchronized void setProjectSlug(String projectSlug) {
        String val = (projectSlug != null) ? projectSlug.trim() : "";
        this.projectSlug = val.isEmpty() ? DEFAULT_PROJECT_SLUG : val;
    }

    public synchronized String getEnvironment() {
        return environment;
    }

    public synchronized void setEnvironment(String environment) {
        String val = (environment != null) ? environment.trim() : "";
        this.environment = val.isEmpty() ? DEFAULT_ENVIRONMENT : val;
    }

    public synchronized String getAllowedHosts() {
        return allowedHosts;
    }

    public synchronized void setAllowedHosts(String allowedHosts) {
        this.allowedHosts = (allowedHosts != null) ? allowedHosts.trim() : "";
    }

    public synchronized boolean isIncludeLowTier() {
        return includeLowTier;
    }

    public synchronized void setIncludeLowTier(boolean includeLowTier) {
        this.includeLowTier = includeLowTier;
    }

    public synchronized String getBuildVersion() {
        return buildVersion;
    }

    public synchronized void setBuildVersion(String buildVersion) {
        String val = (buildVersion != null) ? buildVersion.trim() : "";
        this.buildVersion = val.isEmpty() ? DEFAULT_BUILD_VERSION : val;
    }

    public synchronized boolean isLiveSyncEnabled() {
        return liveSyncEnabled;
    }

    public synchronized void setLiveSyncEnabled(boolean liveSyncEnabled) {
        this.liveSyncEnabled = liveSyncEnabled;
    }

    public synchronized boolean isLiveSyncReady() {
        return apiKey != null && !apiKey.isBlank()
                && dashboardUrl != null && !dashboardUrl.isBlank();
    }

    public synchronized String getConnectionSignature() {
        return dashboardUrl + "|" + projectSlug + "|" + apiKey + "|" + environment + "|" + buildVersion + "|" + liveSyncEnabled;
    }

    private String getFullStateSignatureLocked() {
        return getConnectionSignature() + "|" + allowedHosts + "|" + includeLowTier;
    }
}

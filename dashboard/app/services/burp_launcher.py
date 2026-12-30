import json
import os
import shutil
import tempfile
import re
import subprocess
from pathlib import Path
from typing import Any


def get_burp_config_path() -> Path:
    override = os.environ.get("PT_ASSISTANT_CONFIG_PATH", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".pt-assistant" / "dashboard.properties"


def _escape_prop_value(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace(":", "\\:")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
    )


def _read_existing_properties(path: Path) -> dict[str, str]:
    props: dict[str, str] = {}
    if not path.is_file():
        return props
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            idx = line.find("=")
            key = line[:idx].strip()
            val = line[idx + 1 :].strip()
            val = (
                val.replace("\\:", ":")
                .replace("\\=", "=")
                .replace("\\\\", "\\")
            )
            props[key] = val
    except OSError:
        return {}
    return props


def _extract_allowed_hosts(project: dict[str, Any]) -> list[str]:
    if isinstance(project.get("allowed_hosts"), list):
        return [str(h).strip() for h in project["allowed_hosts"] if str(h).strip()]
    raw = project.get("allowed_hosts_json") or "[]"
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(h).strip() for h in parsed if str(h).strip()]
    except Exception:
        pass
    return []


def write_burp_dashboard_config(dashboard_url: str, project: dict[str, Any]) -> Path:
    config_path = get_burp_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)

    if config_path.is_symlink():
        raise ValueError("Không ghi API key qua liên kết tượng trưng.")
    original = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    # Giữ nguyên chú thích, thuộc tính riêng và các dòng nối tiếp của Java Properties.
    preserved = []
    continuation = False
    managed = False
    for line in original.splitlines():
        if not continuation:
            managed = bool(re.match(r"^\s*(dashboardUrl|apiKey|projectSlug|environment|buildVersion|allowedHosts|liveSyncEnabled)(?:[\s=:]|$)", line))
        if not managed:
            preserved.append(line)
        continuation = (len(line) - len(line.rstrip("\\"))) % 2 == 1 and not line.lstrip().startswith(("#", "!"))
    if continuation:
        preserved.append("")
    allowed_hosts = _extract_allowed_hosts(project)

    clean_url = (dashboard_url or "http://127.0.0.1:8787").strip().rstrip("/")
    env_val = (project.get("default_environment") or "Staging").strip() or "Staging"
    build_val = (project.get("default_build_version") or "v1.0").strip() or "v1.0"
    api_key = (project.get("api_key_value") or project.get("api_key") or "").strip()

    lines = [
        *preserved,
        f"dashboardUrl={_escape_prop_value(clean_url)}",
        f"apiKey={_escape_prop_value(api_key)}",
        f"projectSlug={_escape_prop_value(str(project['slug']).strip())}",
        f"environment={_escape_prop_value(env_val)}",
        f"buildVersion={_escape_prop_value(build_val)}",
        f"allowedHosts={_escape_prop_value(','.join(allowed_hosts))}",

        "liveSyncEnabled=true",
        "",
    ]

    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=config_path.parent, delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        tmp_path.write_text("\n".join(lines), encoding="utf-8")
        os.replace(tmp_path, config_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    return config_path


def sync_if_active_project(dashboard_url: str, project: dict[str, Any]) -> bool:
    config_path = get_burp_config_path()
    existing = _read_existing_properties(config_path)
    if existing.get("projectSlug") != str(project.get("slug", "")).strip():
        return False
    write_burp_dashboard_config(dashboard_url, project)
    return True


def find_burp_executable() -> str | None:
    env_exe = os.environ.get("BURP_EXECUTABLE", "").strip()
    if env_exe and Path(env_exe).is_file():
        return env_exe

    home = Path.home()
    candidates = [
        home / "BurpSuiteCommunity" / "BurpSuite",
        home / "BurpSuitePro" / "BurpSuite",
        Path("/opt/BurpSuiteCommunity/BurpSuite"),
        Path("/opt/BurpSuitePro/BurpSuite"),
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    for cmd in ("burpsuite", "BurpSuite"):
        found = shutil.which(cmd)
        if found:
            return found
    return None


def is_burp_running() -> bool:
    try:
        proc = subprocess.run(
            ["pgrep", "-f", r"burpsuite\.jar|BurpSuiteCommunity/BurpSuite|BurpSuitePro/BurpSuite"],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0
    except OSError:
        return False


def launch_or_sync_burp(dashboard_url: str, project: dict[str, Any]) -> dict[str, Any]:
    config_path = write_burp_dashboard_config(dashboard_url, project)
    allowed_hosts = _extract_allowed_hosts(project)
    env_val = (project.get("default_environment") or "Staging").strip() or "Staging"
    build_val = (project.get("default_build_version") or "v1.0").strip() or "v1.0"

    base_info: dict[str, Any] = {
        "ok": True,
        "synced": True,
        "launched": False,
        "already_running": False,
        "executable_missing": False,
        "project_slug": project["slug"],
        "project_name": project["name"],
        "environment": env_val,
        "build_version": build_val,
        "allowed_hosts": allowed_hosts,
        "config_path": str(config_path),
    }

    if os.environ.get("BURP_LAUNCH_DISABLED") == "1":
        base_info["message"] = (
            f"Đã đồng bộ cấu hình dự án '{project['name']}' ({build_val}) vào {config_path}."
        )
        return base_info

    if is_burp_running():
        base_info["already_running"] = True
        base_info["message"] = (
            f"Đã đồng bộ dự án '{project['name']}' ({build_val}) sang Burp Suite đang chạy — bật quét là tự stream Live!"
        )
        return base_info

    exe = find_burp_executable()
    if exe:
        subprocess.Popen(
            [exe],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        base_info["launched"] = True
        base_info["message"] = (
            f"Đang khởi chạy Burp Suite với cấu hình dự án '{project['name']}' ({build_val})..."
        )
        return base_info

    base_info["executable_missing"] = True
    base_info["message"] = (
        f"Đã ghi cấu hình tự động vào {config_path}, nhưng không tìm thấy file chạy Burp Suite "
        "(hãy mở Burp thủ công hoặc đặt biến BURP_EXECUTABLE)."
    )
    return base_info

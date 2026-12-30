import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .config import get_db_path


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def hash_password(password: str, salt: str | None = None) -> str:
    actual_salt = salt or secrets.token_hex(16)
    iterations = 200_000
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        actual_salt.encode("utf-8"),
        iterations,
    )
    return f"pbkdf2_sha256${iterations}${actual_salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iter_str, salt, hex_digest = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), hex_digest)
    except Exception:
        return False


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def generate_api_key() -> str:
    return f"pta_{secrets.token_hex(16)}"


def open_connection(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or get_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def get_db() -> Iterator[sqlite3.Connection]:
    conn = open_connection()
    try:
        yield conn
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN_LEAD', 'PENTESTER', 'DEVELOPER')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
    api_key_hash TEXT NOT NULL,
    api_key_prefix TEXT NOT NULL,
    api_key_value TEXT NOT NULL,
    notify_realtime_enabled INTEGER NOT NULL DEFAULT 1,
    notify_periodic_enabled INTEGER NOT NULL DEFAULT 1,
    notify_interval_minutes INTEGER NOT NULL DEFAULT 60,
    default_environment TEXT NOT NULL DEFAULT 'Staging',
    default_build_version TEXT NOT NULL DEFAULT 'v1.0',
    webhook_url TEXT,
    last_digest_at TEXT,
    last_digest_gate_status TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_members (
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    PRIMARY KEY (project_id, user_id),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    environment TEXT NOT NULL DEFAULT 'Staging',
    build_version TEXT NOT NULL,
    source_label TEXT NOT NULL DEFAULT '',
    hosts_json TEXT NOT NULL DEFAULT '[]',
    scanned_targets_json TEXT NOT NULL DEFAULT '[]',
    total_raw_requests INTEGER NOT NULL DEFAULT 0,
    confirmed_clusters INTEGER NOT NULL DEFAULT 0,
    notable_clusters INTEGER NOT NULL DEFAULT 0,
    low_clusters INTEGER NOT NULL DEFAULT 0,
    hidden_params_found INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    pushed_by TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'COMPLETED',
    progress_completed INTEGER NOT NULL DEFAULT 0,
    progress_total INTEGER NOT NULL DEFAULT 0,
    active_workers INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    finding_key TEXT NOT NULL,
    latest_cluster_key TEXT NOT NULL,
    title TEXT NOT NULL,
    host TEXT NOT NULL,
    endpoint_label TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    param_name TEXT NOT NULL,
    param_location TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'Staging',
    first_seen_build TEXT NOT NULL,
    last_seen_build TEXT NOT NULL,
    first_seen_run_id INTEGER NOT NULL,
    last_seen_run_id INTEGER NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('BLOCKER', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    cvss_score REAL,
    status_changed_at TEXT,
    status TEXT NOT NULL CHECK(status IN (
        'NEW_TRIAGE', 'OPEN', 'ASSIGNED', 'FIXED_PENDING_RETEST',
        'VERIFIED_FIXED', 'REOPENED', 'DEFERRED', 'FALSE_POSITIVE'
    )),
    assignee_user_id INTEGER,
    triaged_by TEXT,
    triage_note TEXT NOT NULL DEFAULT '',
    fix_note TEXT NOT NULL DEFAULT '',
    steps_to_reproduce TEXT NOT NULL DEFAULT '',
    expected_behavior TEXT NOT NULL DEFAULT '',
    actual_behavior TEXT NOT NULL DEFAULT '',
    sample_input TEXT NOT NULL DEFAULT '',
    raw_request TEXT NOT NULL DEFAULT '',
    raw_response TEXT NOT NULL DEFAULT '',
    baseline_response TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(project_id, finding_key),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (assignee_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS run_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    ticket_id INTEGER,
    cluster_key TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    host TEXT NOT NULL,
    endpoint_label TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    param_name TEXT NOT NULL,
    param_location TEXT NOT NULL,
    tier TEXT NOT NULL CHECK(tier IN ('CONFIRMED', 'NOTABLE', 'LOW')),
    count_in_cluster INTEGER NOT NULL DEFAULT 1,
    sample_input TEXT NOT NULL DEFAULT '',
    status_code INTEGER NOT NULL DEFAULT 0,
    content_length INTEGER NOT NULL DEFAULT 0,
    length_diff_percent REAL NOT NULL DEFAULT 0.0,
    observation TEXT NOT NULL DEFAULT '',
    raw_request TEXT NOT NULL DEFAULT '',
    raw_response TEXT NOT NULL DEFAULT '',
    baseline_response TEXT NOT NULL DEFAULT '',
    suppressed_by_fp INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS suppression_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    cluster_key TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT 'FALSE_POSITIVE' CHECK(reason IN ('FALSE_POSITIVE', 'DEFERRED_ACCEPTED')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(project_id, cluster_key),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    target_role TEXT NOT NULL CHECK(target_role IN ('ADMIN_LEAD', 'PENTESTER', 'DEVELOPER')),
    target_user_id INTEGER,
    kind TEXT NOT NULL CHECK(kind IN ('REALTIME', 'PERIODIC_DIGEST', 'TICKET_EVENT', 'OPERATIONAL')),
    severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'WARNING', 'INFO')),
    title TEXT NOT NULL,
    summary_markdown TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    is_read INTEGER NOT NULL DEFAULT 0,
    webhook_status TEXT NOT NULL DEFAULT 'NONE',
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TRIGGER IF NOT EXISTS track_ticket_status AFTER UPDATE OF status ON tickets
WHEN NEW.status != OLD.status
BEGIN
    UPDATE tickets SET status_changed_at = NEW.updated_at WHERE id = NEW.id;
END;

CREATE INDEX IF NOT EXISTS idx_runs_project ON scan_runs(project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_run ON run_findings(run_id);
CREATE INDEX IF NOT EXISTS idx_tickets_project ON tickets(project_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_project ON notifications(project_id, created_at DESC);
"""


def _migrate_schema(conn: sqlite3.Connection) -> None:
    proj_cols = {row[1] for row in conn.execute("PRAGMA table_info(projects)").fetchall()}
    proj_migrations = [
        ("default_environment", "TEXT NOT NULL DEFAULT 'Staging'"),
        ("default_build_version", "TEXT NOT NULL DEFAULT 'v1.0'"),
    ]
    for col_name, col_def in proj_migrations:
        if col_name not in proj_cols:
            conn.execute(f"ALTER TABLE projects ADD COLUMN {col_name} {col_def}")

    run_cols = {row[1] for row in conn.execute("PRAGMA table_info(scan_runs)").fetchall()}
    migrations = [
        ("status", "TEXT NOT NULL DEFAULT 'COMPLETED'"),
        ("progress_completed", "INTEGER NOT NULL DEFAULT 0"),
        ("progress_total", "INTEGER NOT NULL DEFAULT 0"),
        ("active_workers", "INTEGER NOT NULL DEFAULT 0"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ]
    for col_name, col_def in migrations:
        if col_name not in run_cols:
            conn.execute(f"ALTER TABLE scan_runs ADD COLUMN {col_name} {col_def}")

    ticket_cols = {row[1] for row in conn.execute("PRAGMA table_info(tickets)").fetchall()}
    if "status_changed_at" not in ticket_cols:
        conn.execute("ALTER TABLE tickets ADD COLUMN status_changed_at TEXT")
        conn.execute("UPDATE tickets SET status_changed_at = updated_at")
    if "cvss_score" not in ticket_cols:
        conn.execute("ALTER TABLE tickets ADD COLUMN cvss_score REAL")

    notif_meta = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='notifications'"
    ).fetchone()
    notif_sql = notif_meta[0] if notif_meta and notif_meta[0] else ""
    if "'OPERATIONAL'" not in notif_sql or "'WARNING'" not in notif_sql:
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.executescript(
            """
            CREATE TABLE notifications_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                target_role TEXT NOT NULL CHECK(target_role IN ('ADMIN_LEAD', 'PENTESTER', 'DEVELOPER')),
                target_user_id INTEGER,
                kind TEXT NOT NULL CHECK(kind IN ('REALTIME', 'PERIODIC_DIGEST', 'TICKET_EVENT', 'OPERATIONAL')),
                severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'WARNING', 'INFO')),
                title TEXT NOT NULL,
                summary_markdown TEXT NOT NULL,
                payload_json TEXT NOT NULL DEFAULT '{}',
                is_read INTEGER NOT NULL DEFAULT 0,
                webhook_status TEXT NOT NULL DEFAULT 'NONE',
                created_at TEXT NOT NULL,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            INSERT INTO notifications_new (
                id, project_id, target_role, target_user_id, kind, severity,
                title, summary_markdown, payload_json, is_read, webhook_status, created_at
            )
            SELECT
                id, project_id, target_role, target_user_id, kind, severity,
                title, summary_markdown, payload_json, is_read, webhook_status, created_at
            FROM notifications;
            DROP TABLE notifications;
            ALTER TABLE notifications_new RENAME TO notifications;
            CREATE INDEX IF NOT EXISTS idx_notifications_project ON notifications(project_id, created_at DESC);
            """
        )
        conn.execute("PRAGMA foreign_keys = ON;")


def init_db(db_path: Path | None = None) -> None:
    conn = open_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        _migrate_schema(conn)
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            seed_initial_data(conn)
        conn.commit()
    finally:
        conn.close()


def seed_initial_data(conn: sqlite3.Connection) -> None:
    now = utc_now_iso()
    seed_users = [
        ("admin", "admin123", "Security Lead / Admin", "ADMIN_LEAD"),
        ("tester", "tester123", "AppSec Pentester", "PENTESTER"),
        ("dev1", "dev123", "Developer A (Staging Portal)", "DEVELOPER"),
        ("dev2", "dev123", "Developer B (Partner Shop)", "DEVELOPER"),
    ]
    user_ids: dict[str, int] = {}
    for username, raw_pw, display_name, role in seed_users:
        cur = conn.execute(
            """
            INSERT INTO users (username, password_hash, display_name, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, hash_password(raw_pw), display_name, role, now),
        )
        user_ids[username] = int(cur.lastrowid)

    key_a = generate_api_key()
    cur_a = conn.execute(
        """
        INSERT INTO projects (
            slug, name, description, allowed_hosts_json,
            api_key_hash, api_key_prefix, api_key_value,
            notify_realtime_enabled, notify_periodic_enabled, notify_interval_minutes,
            webhook_url, last_digest_at, last_digest_gate_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 60, NULL, NULL, NULL, ?)
        """,
        (
            "staging-portal",
            "Staging Portal App",
            "Ứng dụng Staging nội bộ phục vụ kiểm thử & demo quy trình DevSecOps (Docker Port 8090).",
            json.dumps(["127.0.0.1:8090"]),
            hash_api_key(key_a),
            key_a[:12],
            key_a,
            now,
        ),
    )
    proj_a_id = int(cur_a.lastrowid)

    key_b = generate_api_key()
    cur_b = conn.execute(
        """
        INSERT INTO projects (
            slug, name, description, allowed_hosts_json,
            api_key_hash, api_key_prefix, api_key_value,
            notify_realtime_enabled, notify_periodic_enabled, notify_interval_minutes,
            webhook_url, last_digest_at, last_digest_gate_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 60, NULL, NULL, NULL, ?)
        """,
        (
            "partner-shop",
            "Partner Shop Portal",
            "Dự án đối tác tách biệt dữ liệu (chứng minh cô lập dự án RBAC FT-5.1).",
            json.dumps(["127.0.0.1:4280"]),
            hash_api_key(key_b),
            key_b[:12],
            key_b,
            now,
        ),
    )
    proj_b_id = int(cur_b.lastrowid)

    # Gán thành viên cô lập theo dự án
    memberships = [
        (proj_a_id, user_ids["admin"]),
        (proj_a_id, user_ids["tester"]),
        (proj_a_id, user_ids["dev1"]),
        (proj_b_id, user_ids["admin"]),
        (proj_b_id, user_ids["dev2"]),
    ]
    conn.executemany(
        "INSERT OR IGNORE INTO project_members (project_id, user_id) VALUES (?, ?)",
        memberships,
    )

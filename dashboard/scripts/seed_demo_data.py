#!/usr/bin/env python3
"""
Tự động sinh dữ liệu mẫu hoàn chỉnh cho PT Assistant DevSecOps Dashboard (mã C.3.1).

Mô phỏng trọn vẹn 1 vòng đời DevSecOps trên dự án `staging-portal`:
  1. Run #1 (v1.0): 1 cụm CONFIRMED (/viewer.php?doc=), 1 cụm NOTABLE (/notice.php?lang=),
     1 cụm LOW nghi dương tính giả (/health.php?debug=).
  2. Admin triage Ticket CONFIRMED -> CRITICAL, gán cho `dev1`; tạo quy tắc FALSE_POSITIVE cho cụm LOW
     (tạo quy tắc trong `suppression_rules`).
  3. Developer `dev1` cập nhật Ticket sang `FIXED_PENDING_RETEST` kèm ghi chú bản vá.
  4. Run #2 (v1.1): quét lại cùng tập mục tiêu, `/viewer.php?doc=` đã được vá -> `VERIFIED_FIXED`,
     Release Gate chuyển `READY`, cụm LOW bị suppress tự động.
  5. Kích hoạt Periodic Digest để sinh bản tin tổng hợp biến động mới (`PERIODIC_DIGEST`).

Cách chạy:
  .venv/bin/python scripts/seed_demo_data.py --db ./dashboard_demo.db --reset
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

DASHBOARD_ROOT = Path(__file__).resolve().parent.parent
if str(DASHBOARD_ROOT) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_ROOT))

from app.database import init_db, open_connection, utc_now_iso
from app.schemas import ClusterPayload, RunPushRequest
from app.services.diff_engine import compute_release_gate
from app.services.ingestion import ingest_run
from app.services.notifier import create_notification, trigger_periodic_digest

TABLE_NAMES = [
    "users",
    "projects",
    "project_members",
    "scan_runs",
    "tickets",
    "run_findings",
    "suppression_rules",
    "notifications",
]


def seed_demo_lifecycle(db_path: Path, reset: bool = False) -> dict[str, int]:
    if reset:
        for suffix in ("", "-wal", "-shm"):
            target = Path(f"{db_path}{suffix}")
            if target.exists():
                target.unlink()

    init_db(db_path)
    conn = open_connection(db_path)
    try:
        proj_row = conn.execute(
            "SELECT * FROM projects WHERE slug = ?", ("staging-portal",)
        ).fetchone()
        if proj_row is None:
            raise RuntimeError("Không tìm thấy project mặc định 'staging-portal' sau init_db().")
        project = dict(proj_row)
        project_id = int(project["id"])

        dev1_row = conn.execute(
            "SELECT id FROM users WHERE username = ?", ("dev1",)
        ).fetchone()
        dev1_id = int(dev1_row["id"]) if dev1_row else None

        # Tránh seed trùng nếu DB đã có scan_runs
        existing_runs = conn.execute(
            "SELECT COUNT(*) FROM scan_runs WHERE project_id = ?", (project_id,)
        ).fetchone()[0]
        if existing_runs > 0 and not reset:
            print(f"[i] DB đã có {existing_runs} scan_runs. Dùng --reset để tạo lại từ đầu.")
            return {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in TABLE_NAMES}

        scanned_targets = [
            "127.0.0.1:8090|GET /viewer.php|doc|URL",
            "127.0.0.1:8090|GET /notice.php|lang|URL",
            "127.0.0.1:8090|GET /health.php|debug|URL",
        ]

        # 1. Run #1 (v1.0)
        run1_payload = RunPushRequest(
            project_slug="staging-portal",
            environment="Staging",
            build_version="v1.0",
            source_label="burp-pt-assistant-v2.0",
            duration_ms=4820,
            total_raw_requests=48,
            hidden_params_found=1,
            hosts=["127.0.0.1:8090"],
            scanned_targets=scanned_targets,
            clusters=[
                ClusterPayload(
                    cluster_key="127.0.0.1:8090|GET /viewer.php|doc|URL|200|text|passwd",
                    host="127.0.0.1:8090",
                    endpoint_label="GET /viewer.php",
                    method="GET",
                    path="/viewer.php",
                    param_name="doc",
                    param_location="URL",
                    tier="CONFIRMED",
                    count=12,
                    sample_input="../../../../etc/passwd",
                    status_code=200,
                    content_length=1428,
                    length_diff_percent=342.5,
                    observation="Khớp chữ ký hệ thống Linux /etc/passwd (root:x:0:0:root)",
                    raw_request=(
                        "GET /viewer.php?doc=../../../../etc/passwd HTTP/1.1\r\n"
                        "Host: 127.0.0.1:8090\r\nUser-Agent: PT-Assistant/2.0\r\n\r\n"
                    ),
                    raw_response=(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
                        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
                    ),
                    baseline_response=(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
                        "Welcome to Staging Portal v1.0 documentation."
                    ),
                ),
                ClusterPayload(
                    cluster_key="127.0.0.1:8090|GET /notice.php|lang|URL|200|text|delta",
                    host="127.0.0.1:8090",
                    endpoint_label="GET /notice.php",
                    method="GET",
                    path="/notice.php",
                    param_name="lang",
                    param_location="URL",
                    tier="NOTABLE",
                    count=5,
                    sample_input="../notices/default",
                    status_code=200,
                    content_length=640,
                    length_diff_percent=42.8,
                    observation="Lệch cả Valid Baseline và Error Baseline (42.8% length diff) trên tham số ẩn `lang`.",
                    raw_request=(
                        "GET /notice.php?lang=../notices/default HTTP/1.1\r\n"
                        "Host: 127.0.0.1:8090\r\n\r\n"
                    ),
                    raw_response="HTTP/1.1 200 OK\r\n\r\nNotice content changed for lang=../notices/default",
                    baseline_response="HTTP/1.1 200 OK\r\n\r\nNo notice selected.",
                ),
                ClusterPayload(
                    cluster_key="127.0.0.1:8090|GET /health.php|debug|URL|200|text|noise",
                    host="127.0.0.1:8090",
                    endpoint_label="GET /health.php",
                    method="GET",
                    path="/health.php",
                    param_name="debug",
                    param_location="URL",
                    tier="LOW",
                    count=2,
                    sample_input="../status",
                    status_code=200,
                    content_length=58,
                    length_diff_percent=6.1,
                    observation="Dao động nhẹ do timestamp trong JSON health response.",
                    raw_request="GET /health.php?debug=../status HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n",
                    raw_response='HTTP/1.1 200 OK\r\n\r\n{"status":"ok","version":"v1.0"}',
                    baseline_response='HTTP/1.1 200 OK\r\n\r\n{"status":"ok","version":"v1.0"}',
                ),
            ],
        )
        ingest_run(conn, project, run1_payload, pushed_by="burp-demo")

        # 2. Triage ticket CONFIRMED -> ASSIGNED cho dev1; đánh dấu LOW -> FALSE_POSITIVE
        now = utc_now_iso()
        confirmed_ticket = conn.execute(
            "SELECT id, finding_key FROM tickets WHERE project_id = ? AND param_name = 'doc'",
            (project_id,),
        ).fetchone()
        if confirmed_ticket:
            conn.execute(
                """
                UPDATE tickets
                SET severity = 'CRITICAL',
                    cvss_score = 9.1,
                    status = 'FIXED_PENDING_RETEST',
                    assignee_user_id = ?,
                    triaged_by = 'admin',
                    triage_note = 'Xác nhận đọc được /etc/passwd trên Staging v1.0. Yêu cầu whitelist + basename() + realpath().',
                    fix_note = 'Đã áp dụng whitelist tài liệu hợp lệ và kiểm tra realpath() nằm trong /app/docs ở bản v1.1.',
                    updated_at = ?
                WHERE id = ?
                """,
                (dev1_id, now, int(confirmed_ticket["id"])),
            )
            create_notification(
                conn,
                project_id=project_id,
                target_role="DEVELOPER",
                target_user_id=dev1_id,
                kind="TICKET_EVENT",
                severity="CRITICAL",
                title="[Ticket Assigned] Path Traversal tại GET /viewer.php",
                summary_markdown="Admin đã gán ticket `CRITICAL` (CVSS 9.1) cho `dev1` trên `staging-portal` (v1.0).",
                payload_dict={"ticket_id": int(confirmed_ticket["id"]), "status": "FIXED_PENDING_RETEST"},
            )

        # Tạo suppression rule cho cụm LOW false positive
        fp_key = "127.0.0.1:8090|GET /health.php|debug|URL|200|text|noise"
        fp_finding_key = scanned_targets[2]
        conn.execute(
            """
            INSERT OR IGNORE INTO suppression_rules (
                project_id, cluster_key, finding_key, reason, created_by, created_at
            ) VALUES (?, ?, ?, 'FALSE_POSITIVE', 'admin', ?)
            """,
            (project_id, fp_key, fp_finding_key, now),
        )
        conn.commit()

        def check_retest(expected_status: str, expected_gate: str) -> None:
            row = conn.execute(
                "SELECT status FROM tickets WHERE project_id = ? AND finding_key = ?",
                (project_id, scanned_targets[0]),
            ).fetchone()
            gate = compute_release_gate(conn, project_id)["status"]
            if not row or row["status"] != expected_status or gate != expected_gate:
                raise RuntimeError(f"Demo lifecycle mismatch: expected {expected_status}, {expected_gate}")
            print(f"doc: {expected_status}, gate: {gate}")

        check_retest("FIXED_PENDING_RETEST", "BLOCKED")
        # 3. Run #2 (v1.1) - /viewer.php?doc= đã vá, /health.php?debug= bị suppress
        run2_payload = RunPushRequest(
            project_slug="staging-portal",
            environment="Staging",
            build_version="v1.1",
            source_label="burp-pt-assistant-v2.0",
            duration_ms=4150,
            total_raw_requests=48,
            hidden_params_found=1,
            hosts=["127.0.0.1:8090"],
            scanned_targets=scanned_targets,
            clusters=[
                ClusterPayload(
                    cluster_key="127.0.0.1:8090|GET /notice.php|lang|URL|200|text|delta",
                    host="127.0.0.1:8090",
                    endpoint_label="GET /notice.php",
                    method="GET",
                    path="/notice.php",
                    param_name="lang",
                    param_location="URL",
                    tier="NOTABLE",
                    count=5,
                    sample_input="../notices/default",
                    status_code=200,
                    content_length=640,
                    length_diff_percent=42.8,
                    observation="Vẫn ghi nhận lệch 42.8% trên tham số ẩn `lang` (chờ xác minh thủ công).",
                    raw_request="GET /notice.php?lang=../notices/default HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n",
                    raw_response="HTTP/1.1 200 OK\r\n\r\nNotice content changed for lang=../notices/default",
                    baseline_response="HTTP/1.1 200 OK\r\n\r\nNo notice selected.",
                ),
                ClusterPayload(
                    cluster_key=fp_key,
                    host="127.0.0.1:8090",
                    endpoint_label="GET /health.php",
                    method="GET",
                    path="/health.php",
                    param_name="debug",
                    param_location="URL",
                    tier="LOW",
                    count=2,
                    sample_input="../status",
                    status_code=200,
                    content_length=58,
                    length_diff_percent=6.1,
                    observation="Dao động nhẹ do timestamp (đã suppress FP).",
                    raw_request="GET /health.php?debug=../status HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n",
                    raw_response='HTTP/1.1 200 OK\r\n\r\n{"status":"ok","version":"v1.1"}',
                    baseline_response='HTTP/1.1 200 OK\r\n\r\n{"status":"ok","version":"v1.1"}',
                ),
            ],
        )
        ingest_run(conn, project, run2_payload, pushed_by="burp-demo")

        # 4. Trigger periodic delta digest
        check_retest("VERIFIED_FIXED", "READY")
        first = trigger_periodic_digest(conn, project_id)
        before = conn.execute("SELECT count(*) FROM notifications").fetchone()[0]
        second = trigger_periodic_digest(conn, project_id)
        after = conn.execute("SELECT count(*) FROM notifications").fetchone()[0]
        if not first["triggered"] or not second["skipped"] or after != before:
            raise RuntimeError("Expected one digest followed by a silent cycle")
        print(f"Digest 1 sent, digest 2 skipped ({before} -> {after} notifications)")
        conn.commit()

        counts = {
            t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
            for t in TABLE_NAMES
        }
        return counts
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed dữ liệu mẫu cho PT Assistant Dashboard")
    parser.add_argument(
        "--db",
        default=str(DASHBOARD_ROOT / "dashboard_demo.db"),
        help="Đường dẫn file SQLite đích",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Xóa DB cũ và tạo lại dữ liệu mẫu sạch từ đầu",
    )
    args = parser.parse_args()
    db_path = Path(args.db).expanduser().resolve()
    counts = seed_demo_lifecycle(db_path, reset=args.reset)
    print(f"[+] Đã seed thành công: {db_path}")
    for table, count in counts.items():
        print(f"    - {table:<18}: {count}")


if __name__ == "__main__":
    main()

import json
import sqlite3
from typing import Any

from fastapi import HTTPException, status

ACTIVE_FINDING_TIERS = ("CONFIRMED", "NOTABLE")
GATE_BLOCKING_SEVERITIES = ("BLOCKER", "CRITICAL", "HIGH")
GATE_BLOCKING_STATUSES = (
    "NEW_TRIAGE",
    "OPEN",
    "ASSIGNED",
    "FIXED_PENDING_RETEST",
    "REOPENED",
)


def compute_release_gate(conn: sqlite3.Connection, project_id: int) -> dict[str, Any]:
    latest_run = conn.execute(
        """
        SELECT id, build_version, environment, created_at
        FROM scan_runs
        WHERE project_id = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (project_id,),
    ).fetchone()

    blocking_rows = conn.execute(
        """
        SELECT t.id, t.title, t.severity, t.status, t.host, t.endpoint_label,
               t.param_name, t.param_location, t.last_seen_build, t.assignee_user_id,
               u.username AS assignee_username
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assignee_user_id
        WHERE t.project_id = ?
          AND t.severity IN ('BLOCKER', 'CRITICAL', 'HIGH')
          AND t.status IN ('NEW_TRIAGE', 'OPEN', 'ASSIGNED', 'FIXED_PENDING_RETEST', 'REOPENED')
        ORDER BY
          CASE t.severity
            WHEN 'BLOCKER' THEN 1
            WHEN 'CRITICAL' THEN 2
            WHEN 'HIGH' THEN 3
            ELSE 4
          END,
          t.id ASC
        """,
        (project_id,),
    ).fetchall()

    blocking_tickets = [dict(r) for r in blocking_rows]
    gate_status = "BLOCKED" if blocking_tickets else "READY"

    severity_rows = conn.execute(
        """
        SELECT severity, COUNT(*) AS cnt
        FROM tickets
        WHERE project_id = ?
          AND status NOT IN ('VERIFIED_FIXED', 'FALSE_POSITIVE')
        GROUP BY severity
        """,
        (project_id,),
    ).fetchall()
    open_by_severity = {r["severity"]: int(r["cnt"]) for r in severity_rows}

    summary = (
        f"BLOCKED: còn {len(blocking_tickets)} lỗi BLOCKER/CRITICAL/HIGH chưa được xác nhận vá."
        if gate_status == "BLOCKED"
        else "READY: không còn lỗi BLOCKER/CRITICAL/HIGH mở; đủ điều kiện phát hành Production."
    )

    return {
        "project_id": project_id,
        "status": gate_status,
        "blocking_count": len(blocking_tickets),
        "blocking_tickets": blocking_tickets,
        "open_by_severity": open_by_severity,
        "latest_run_id": int(latest_run["id"]) if latest_run else None,
        "latest_build": latest_run["build_version"] if latest_run else None,
        "latest_environment": latest_run["environment"] if latest_run else None,
        "latest_run_at": latest_run["created_at"] if latest_run else None,
        "summary": summary,
    }


def _was_resolved_before_run(
    conn: sqlite3.Connection,
    project_id: int,
    finding_key: str,
    run_b_id: int,
    first_confirmed: int | None,
) -> bool:
    prior_findings = conn.execute(
        """
        SELECT rf.run_id
        FROM run_findings rf
        JOIN scan_runs sr ON sr.id = rf.run_id
        WHERE sr.project_id = ?
          AND rf.finding_key = ?
          AND rf.run_id < ?
          AND rf.tier IN ('CONFIRMED', 'NOTABLE')
          AND rf.status_code > 0
          AND (rf.tier = 'CONFIRMED' OR ? IS NULL OR rf.run_id < ?)
          AND rf.suppressed_by_fp = 0
        ORDER BY rf.run_id ASC
        """,
        (project_id, finding_key, run_b_id, first_confirmed, first_confirmed),
    ).fetchall()
    if not prior_findings:
        return False

    last_seen_before_b = int(prior_findings[-1]["run_id"])
    prior_finding_run_ids = {int(r["run_id"]) for r in prior_findings}

    # Kiểm tra có run trung gian nào nằm sau lần xuất hiện trước đó và < run_b_id
    # đã quét target này nhưng không còn phát hiện lỗi (tức từng được vá/RESOLVED)
    intervening_runs = conn.execute(
        """
        SELECT id, scanned_targets_json
        FROM scan_runs
        WHERE project_id = ?
          AND status = 'COMPLETED'
          AND id > ?
          AND id < ?
        ORDER BY id ASC
        """,
        (project_id, last_seen_before_b, run_b_id),
    ).fetchall()
    for r in intervening_runs:
        if int(r["id"]) in prior_finding_run_ids:
            continue
        try:
            scanned = set(json.loads(r["scanned_targets_json"] or "[]"))
        except Exception:
            scanned = set()
        if finding_key in scanned:
            return True

    return False


def _serialize_diff_item(row: sqlite3.Row, ticket_map: dict[str, dict[str, Any]], diff_type: str) -> dict[str, Any]:
    fk = row["finding_key"]
    ticket = ticket_map.get(fk)
    return {
        "diff_type": diff_type,
        "finding_key": fk,
        "cluster_key": row["cluster_key"],
        "host": row["host"],
        "endpoint_label": row["endpoint_label"],
        "method": row["method"],
        "path": row["path"],
        "param_name": row["param_name"],
        "param_location": row["param_location"],
        "tier": row["tier"],
        "sample_input": row["sample_input"],
        "status_code": row["status_code"],
        "observation": row["observation"],
        "ticket_id": ticket["id"] if ticket else row["ticket_id"],
        "ticket_status": ticket["status"] if ticket else None,
        "ticket_severity": ticket["severity"] if ticket else None,
    }


def compute_run_diff(
    conn: sqlite3.Connection,
    project_id: int,
    run_a_id: int,
    run_b_id: int,
) -> dict[str, Any]:
    run_a = conn.execute(
        "SELECT * FROM scan_runs WHERE id = ? AND project_id = ?",
        (run_a_id, project_id),
    ).fetchone()
    run_b = conn.execute(
        "SELECT * FROM scan_runs WHERE id = ? AND project_id = ?",
        (run_b_id, project_id),
    ).fetchone()
    if run_a is None or run_b is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy Run A hoặc Run B trong dự án này.",
        )

    findings_a_rows = conn.execute(
        """
        SELECT * FROM run_findings
        WHERE run_id = ? AND status_code > 0 AND tier IN ('CONFIRMED', 'NOTABLE') AND suppressed_by_fp = 0
        """,
        (run_a_id,),
    ).fetchall()
    findings_b_rows = conn.execute(
        """
        SELECT * FROM run_findings
        WHERE run_id = ? AND status_code > 0 AND tier IN ('CONFIRMED', 'NOTABLE')
        """,
        (run_b_id,),
    ).fetchall()

    tickets_rows = conn.execute(
        "SELECT id, finding_key, severity, status FROM tickets WHERE project_id = ?",
        (project_id,),
    ).fetchall()
    ticket_map = {r["finding_key"]: dict(r) for r in tickets_rows}

    # Use the tier established at the time of each run, never a future upgrade.
    first_confirmed = dict(conn.execute(
        """
        SELECT rf.finding_key, MIN(rf.run_id)
        FROM run_findings rf JOIN scan_runs sr ON sr.id = rf.run_id
        WHERE sr.project_id = ? AND rf.run_id <= ? AND rf.status_code > 0
          AND rf.tier = 'CONFIRMED' AND rf.suppressed_by_fp = 0
        GROUP BY rf.finding_key
        """,
        (project_id, max(run_a_id, run_b_id)),
    ))

    fa: dict[str, sqlite3.Row] = {}
    for row in findings_a_rows:
        fk = row["finding_key"]
        if row["tier"] == "NOTABLE" and fk in first_confirmed and first_confirmed[fk] <= run_a_id:
            continue
        existing = fa.get(fk)
        if existing is None or (row["tier"] == "CONFIRMED" and existing["tier"] != "CONFIRMED"):
            fa[fk] = row

    fb: dict[str, sqlite3.Row] = {}
    suppressed_fp: list[dict[str, Any]] = []
    for row in findings_b_rows:
        if int(row["suppressed_by_fp"]) == 1:
            suppressed_fp.append(_serialize_diff_item(row, ticket_map, "SUPPRESSED_FP"))
            continue
        fk = row["finding_key"]
        if row["tier"] == "NOTABLE" and fk in first_confirmed and first_confirmed[fk] <= run_b_id:
            continue
        existing = fb.get(fk)
        if existing is None or (row["tier"] == "CONFIRMED" and existing["tier"] != "CONFIRMED"):
            fb[fk] = row

    try:
        scanned_b = set(json.loads(run_b["scanned_targets_json"] or "[]"))
    except Exception:
        scanned_b = set()

    new_items: list[dict[str, Any]] = []
    reopened_items: list[dict[str, Any]] = []
    persistent_items: list[dict[str, Any]] = []
    resolved_items: list[dict[str, Any]] = []
    not_tested_items: list[dict[str, Any]] = []

    for fk, row_b in fb.items():
        if fk in fa:
            persistent_items.append(_serialize_diff_item(row_b, ticket_map, "PERSISTENT"))
        else:
            if _was_resolved_before_run(conn, project_id, fk, run_b_id, first_confirmed.get(fk)):
                reopened_items.append(_serialize_diff_item(row_b, ticket_map, "REOPENED"))
            else:
                new_items.append(_serialize_diff_item(row_b, ticket_map, "NEW"))

    for fk, row_a in fa.items():
        if fk not in fb:
            if run_b["status"] == "COMPLETED" and fk in scanned_b:
                resolved_items.append(_serialize_diff_item(row_a, ticket_map, "RESOLVED"))
            else:
                not_tested_items.append(_serialize_diff_item(row_a, ticket_map, "NOT_TESTED"))

    return {
        "project_id": project_id,
        "run_a": {
            "id": int(run_a["id"]),
            "build_version": run_a["build_version"],
            "environment": run_a["environment"],
            "created_at": run_a["created_at"],
        },
        "run_b": {
            "id": int(run_b["id"]),
            "build_version": run_b["build_version"],
            "environment": run_b["environment"],
            "created_at": run_b["created_at"],
        },
        "counts": {
            "new": len(new_items),
            "reopened": len(reopened_items),
            "persistent": len(persistent_items),
            "resolved": len(resolved_items),
            "not_tested": len(not_tested_items),
            "suppressed_fp": len(suppressed_fp),
        },
        "new": new_items,
        "reopened": reopened_items,
        "persistent": persistent_items,
        "resolved": resolved_items,
        "not_tested": not_tested_items,
        "suppressed_fp": suppressed_fp,
    }

import json
import sqlite3
import urllib.error
import urllib.request
from typing import Any

from ..database import utc_now_iso
from .diff_engine import compute_release_gate


def send_webhook_safe(webhook_url: str | None, payload: dict[str, Any]) -> str:
    if not webhook_url or not str(webhook_url).strip():
        return "NONE"
    url = str(webhook_url).strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        return "FAILED: invalid URL scheme"
    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "PT-Assistant-Dashboard/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            code = getattr(resp, "status", 200)
            if 200 <= int(code) < 300:
                return "OK"
            return f"FAILED: HTTP {code}"
    except Exception as ex:
        return f"FAILED: {str(ex)[:160]}"


def create_notification(
    conn: sqlite3.Connection,
    project_id: int,
    target_role: str,
    kind: str,
    severity: str,
    title: str,
    summary_markdown: str,
    payload_dict: dict[str, Any],
    target_user_id: int | None = None,
    webhook_url: str | None = None,
) -> dict[str, Any]:
    now = utc_now_iso()
    webhook_payload = {
        "event": kind,
        "severity": severity,
        "project_id": project_id,
        "target_role": target_role,
        "title": title,
        "summary": summary_markdown,
        "details": payload_dict,
        "created_at": now,
    }
    webhook_status = send_webhook_safe(webhook_url, webhook_payload) if webhook_url else "NONE"
    cur = conn.execute(
        """
        INSERT INTO notifications (
            project_id, target_role, target_user_id, kind, severity,
            title, summary_markdown, payload_json, is_read, webhook_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            project_id,
            target_role,
            target_user_id,
            kind,
            severity,
            title,
            summary_markdown,
            json.dumps(payload_dict, ensure_ascii=False),
            webhook_status,
            now,
        ),
    )
    row = conn.execute(
        "SELECT * FROM notifications WHERE id = ?",
        (int(cur.lastrowid),),
    ).fetchone()
    result = dict(row)
    result["is_read"] = bool(result["is_read"])
    result["payload"] = payload_dict
    return result


def trigger_periodic_digest(conn: sqlite3.Connection, project_id: int) -> dict[str, Any]:
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    proj_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if proj_row is None:
        conn.rollback()
        return {"triggered": False, "skipped": True, "reason": "Project not found"}
    project = dict(proj_row)

    last_digest_at = project.get("last_digest_at")
    last_gate_status = project.get("last_digest_gate_status")
    now = utc_now_iso()

    if last_digest_at:
        runs_rows = conn.execute(
            """
            SELECT * FROM scan_runs
            WHERE project_id = ? AND created_at > ?
            ORDER BY id ASC
            """,
            (project_id, last_digest_at),
        ).fetchall()
    else:
        runs_rows = conn.execute(
            """
            SELECT * FROM scan_runs
            WHERE project_id = ?
            ORDER BY id ASC
            """,
            (project_id,),
        ).fetchall()

    runs = [dict(r) for r in runs_rows]
    run_ids = [int(r["id"]) for r in runs]

    hosts_summary: dict[str, list[str]] = {}
    for r in runs:
        try:
            hosts = json.loads(r.get("hosts_json") or "[]")
        except Exception:
            hosts = []
        if not hosts:
            hosts = ["default"]
        for h in hosts:
            hosts_summary.setdefault(h, [])
            if r["build_version"] not in hosts_summary[h]:
                hosts_summary[h].append(r["build_version"])

    suppressed_count = 0
    if run_ids:
        placeholders = ",".join("?" for _ in run_ids)
        sup_row = conn.execute(
            f"SELECT COUNT(*) FROM run_findings WHERE run_id IN ({placeholders}) AND suppressed_by_fp = 1",
            tuple(run_ids),
        ).fetchone()
        suppressed_count = int(sup_row[0]) if sup_row else 0

    if last_digest_at:
        new_confirmed_rows = conn.execute(
            """
            SELECT t.* FROM tickets t
            WHERE t.project_id = ?
              AND t.created_at > ?
              AND t.status != 'FALSE_POSITIVE'
              AND t.severity IN ('BLOCKER', 'CRITICAL', 'HIGH')
            ORDER BY t.id DESC
            """,
            (project_id, last_digest_at),
        ).fetchall()
        new_notable_rows = conn.execute(
            """
            SELECT t.* FROM tickets t
            WHERE t.project_id = ?
              AND t.created_at > ?
              AND t.status != 'FALSE_POSITIVE'
              AND t.severity IN ('MEDIUM', 'LOW')
            ORDER BY t.id DESC
            """,
            (project_id, last_digest_at),
        ).fetchall()
        reopened_rows = conn.execute(
            """
            SELECT t.* FROM tickets t
            WHERE t.project_id = ?
              AND t.status_changed_at > ?
              AND t.status = 'REOPENED'
            ORDER BY t.updated_at DESC
            """,
            (project_id, last_digest_at),
        ).fetchall()
        verified_fixed_rows = conn.execute(
            """
            SELECT t.* FROM tickets t
            WHERE t.project_id = ?
              AND t.status_changed_at > ?
              AND t.status = 'VERIFIED_FIXED'
            ORDER BY t.updated_at DESC
            """,
            (project_id, last_digest_at),
        ).fetchall()
    else:
        new_confirmed_rows = conn.execute(
            """
            SELECT * FROM tickets
            WHERE project_id = ? AND status != 'FALSE_POSITIVE'
              AND severity IN ('BLOCKER', 'CRITICAL', 'HIGH')
            ORDER BY id DESC
            """,
            (project_id,),
        ).fetchall()
        new_notable_rows = conn.execute(
            """
            SELECT * FROM tickets
            WHERE project_id = ? AND status != 'FALSE_POSITIVE'
              AND severity IN ('MEDIUM', 'LOW')
            ORDER BY id DESC
            """,
            (project_id,),
        ).fetchall()
        reopened_rows = conn.execute(
            """
            SELECT * FROM tickets
            WHERE project_id = ? AND status = 'REOPENED'
            ORDER BY updated_at DESC
            """,
            (project_id,),
        ).fetchall()
        verified_fixed_rows = conn.execute(
            """
            SELECT * FROM tickets
            WHERE project_id = ? AND status = 'VERIFIED_FIXED'
            ORDER BY updated_at DESC
            """,
            (project_id,),
        ).fetchall()

    gate = compute_release_gate(conn, project_id)
    gate_changed = last_gate_status is not None and gate["status"] != last_gate_status

    has_delta = (
        len(new_confirmed_rows) > 0
        or len(new_notable_rows) > 0
        or len(reopened_rows) > 0
        or len(verified_fixed_rows) > 0
        or gate_changed
    )

    if not has_delta:
        conn.execute(
            "UPDATE projects SET last_digest_at = ?, last_digest_gate_status = ? WHERE id = ?",
            (now, gate["status"], project_id),
        )
        conn.commit()
        return {
            "triggered": False,
            "skipped": True,
            "reason": "No new changes since last digest — skipped to avoid alert fatigue",
            "project_id": project_id,
            "project_slug": project["slug"],
            "release_gate": gate["status"],
        }

    top_priority = [
        {
            "id": int(r["id"]),
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "host": r["host"],
            "endpoint_label": r["endpoint_label"],
            "param_name": r["param_name"],
        }
        for r in gate["blocking_tickets"][:5]
    ]

    host_lines = [f"- `{h}`: {', '.join(builds)}" for h, builds in hosts_summary.items()] or ["- Không có đợt quét mới"]
    top_lines = [
        f"- [#{item['id']}] **{item['severity']}** `{item['endpoint_label']}` (`{item['param_name']}`) — {item['status']}"
        for item in top_priority
    ] or ["- Không còn lỗi mức Critical/High đang mở"]

    summary_md = "\n".join(
        [
            f"### Periodic Delta Digest — {project['name']} (`{project['slug']}`)",
            f"- **Cửa sổ tổng hợp:** `{last_digest_at or 'Khởi tạo ban đầu'}` -> `{now}`",
            f"- **Đợt quét (Runs):** {len(runs)} | **Release Gate:** **{gate['status']}**",
            f"- **Biến động Delta:** New Confirmed={len(new_confirmed_rows)} | Re-opened={len(reopened_rows)} | New Notable={len(new_notable_rows)} | Verified Fixed={len(verified_fixed_rows)} | Suppressed FP={suppressed_count}",
            "",
            "**Host & Build vừa kiểm thử:**",
            *host_lines,
            "",
            "**Top ưu tiên cần xử lý:**",
            *top_lines,
        ]
    )

    digest_sev = "CRITICAL" if gate["status"] == "BLOCKED" else "INFO"
    title = (
        f"[Digest] {project['name']}: Gate={gate['status']} | "
        f"+{len(new_confirmed_rows)} Confirmed, {len(reopened_rows)} Re-opened, "
        f"{len(verified_fixed_rows)} Fixed (Suppressed FP: {suppressed_count})"
    )

    payload_dict = {
        "project_slug": project["slug"],
        "window_start": last_digest_at,
        "window_end": now,
        "runs_count": len(runs),
        "hosts_builds": hosts_summary,
        "delta": {
            "new_confirmed": len(new_confirmed_rows),
            "reopened": len(reopened_rows),
            "new_notable": len(new_notable_rows),
            "verified_fixed": len(verified_fixed_rows),
            "suppressed_fp": suppressed_count,
            "gate_changed": gate_changed,
        },
        "release_gate": gate["status"],
        "top_priority": top_priority,
    }

    notif = create_notification(
        conn=conn,
        project_id=project_id,
        target_role="ADMIN_LEAD",
        kind="PERIODIC_DIGEST",
        severity=digest_sev,
        title=title,
        summary_markdown=summary_md,
        payload_dict=payload_dict,
        webhook_url=project.get("webhook_url"),
    )

    conn.execute(
        "UPDATE projects SET last_digest_at = ?, last_digest_gate_status = ? WHERE id = ?",
        (now, gate["status"], project_id),
    )
    conn.commit()

    return {
        "triggered": True,
        "skipped": False,
        "reason": f"Đã gửi Digest với biến động mới (Confirmed={len(new_confirmed_rows)}, Re-opened={len(reopened_rows)}, Notable={len(new_notable_rows)}, Fixed={len(verified_fixed_rows)}).",
        "notification": notif,
    }

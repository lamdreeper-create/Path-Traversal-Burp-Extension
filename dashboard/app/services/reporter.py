import html
import json
import sqlite3
from typing import Any

from .diff_engine import compute_release_gate, compute_run_diff


def filter_tickets_for_user(
    conn: sqlite3.Connection,
    project_id: int,
    user: dict[str, Any],
) -> list[dict[str, Any]]:
    if user["role"] == "DEVELOPER":
        rows = conn.execute(
            """
            SELECT t.*, u.username AS assignee_username, u.display_name AS assignee_display_name
            FROM tickets t
            LEFT JOIN users u ON u.id = t.assignee_user_id
            WHERE t.project_id = ?
              AND t.assignee_user_id IS NOT NULL
              AND t.status NOT IN ('NEW_TRIAGE', 'OPEN', 'FALSE_POSITIVE')
            ORDER BY
              CASE WHEN t.assignee_user_id = ? THEN 0 ELSE 1 END,
              t.updated_at DESC,
              t.id DESC
            """,
            (project_id, int(user["id"])),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT t.*, u.username AS assignee_username, u.display_name AS assignee_display_name
            FROM tickets t
            LEFT JOIN users u ON u.id = t.assignee_user_id
            WHERE t.project_id = ?
            ORDER BY t.updated_at DESC, t.id DESC
            """,
            (project_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def render_ticket_report(
    project: dict[str, Any],
    ticket: dict[str, Any],
    fmt: str,
) -> tuple[str, str]:
    normalized_fmt = fmt.lower().strip()
    if normalized_fmt == "md":
        md = "\n".join(
            [
                f"# Ticket #{ticket['id']}: {ticket['title']}",
                "",
                f"- **Dự án:** {project['name']} (`{project['slug']}`)",
                f"- **Môi trường:** {ticket['environment']}",
                f"- **First Seen Build:** `{ticket['first_seen_build']}` | **Last Seen Build:** `{ticket['last_seen_build']}`",
                f"- **Severity:** `{ticket['severity']}`"
                + (f" (CVSS `{ticket['cvss_score']:.1f}`)" if ticket.get("cvss_score") is not None else "")
                + f" | **Status:** `{ticket['status']}`",
                f"- **Host:** `{ticket['host']}` | **Endpoint:** `{ticket['endpoint_label']}` | **Parameter:** `{ticket['param_name']}` ({ticket['param_location']})",
                f"- **Triage Note:** {ticket.get('triage_note') or '(Chưa có)'}",
                f"- **Fix Note:** {ticket.get('fix_note') or '(Chưa có)'}",
                "",
                "## Các bước tái hiện (Steps to Reproduce)",
                ticket.get("steps_to_reproduce") or "",
                "",
                "## Hành vi kỳ vọng vs Thực tế",
                f"- **Kỳ vọng:** {ticket.get('expected_behavior') or ''}",
                f"- **Thực tế:** {ticket.get('actual_behavior') or ''}",
                "",
                "## HTTP Request mẫu",
                "```http",
                ticket.get("raw_request") or "",
                "```",
                "",
                "## HTTP Response (Bằng chứng)",
                "```http",
                ticket.get("raw_response") or "",
                "```",
                "",
                "## Baseline Response gốc",
                "```http",
                ticket.get("baseline_response") or "",
                "```",
            ]
        )
        return md, "text/markdown; charset=utf-8"

    if normalized_fmt == "json":
        return json.dumps({"project": project["slug"], "ticket": ticket}, ensure_ascii=False, indent=2), "application/json; charset=utf-8"

    esc = html.escape
    ticket_cvss_txt = f" (CVSS {ticket['cvss_score']:.1f})" if ticket.get("cvss_score") is not None else ""
    html_doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <title>Ticket #{ticket['id']} - {esc(ticket['title'])}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 980px; margin: 28px auto; padding: 0 20px; line-height: 1.55; }}
    .header {{ border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; margin-right: 6px; }}
    .sev-CRITICAL, .sev-BLOCKER {{ background: #fee2e2; color: #991b1b; }}
    .sev-HIGH {{ background: #ffedd5; color: #9a3412; }}
    .sev-MEDIUM {{ background: #fef9c3; color: #854d0e; }}
    .sev-LOW {{ background: #e0f2fe; color: #075985; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; margin-bottom: 18px; }}
    h2 {{ font-size: 16px; border-left: 4px solid #2563eb; padding-left: 10px; margin-top: 22px; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
    .box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }}
  </style>
</head>
<body>
  <div class="header">
    <h1>Ticket #{ticket['id']}: {esc(ticket['title'])}</h1>
    <span class="badge sev-{esc(ticket['severity'])}">{esc(ticket['severity'])}{esc(ticket_cvss_txt)}</span>
    <span class="badge" style="background:#e2e8f0;color:#0f172a;">{esc(ticket['status'])}</span>
    <span class="badge" style="background:#dbeafe;color:#1e40af;">{esc(project['name'])} ({esc(ticket['environment'])})</span>
  </div>
  <div class="meta-grid">
    <div><strong>Host:</strong> {esc(ticket['host'])}</div>
    <div><strong>Endpoint:</strong> {esc(ticket['endpoint_label'])}</div>
    <div><strong>Parameter:</strong> {esc(ticket['param_name'])} ({esc(ticket['param_location'])})</div>
    <div><strong>Build:</strong> First={esc(ticket['first_seen_build'])} | Last={esc(ticket['last_seen_build'])}</div>
    <div><strong>Triage Note:</strong> {esc(ticket.get('triage_note') or '-')}</div>
    <div><strong>Fix Note:</strong> {esc(ticket.get('fix_note') or '-')}</div>
  </div>
  <h2>Steps to Reproduce</h2>
  <pre>{esc(ticket.get('steps_to_reproduce') or '')}</pre>
  <h2>Hành vi kỳ vọng vs Thực tế</h2>
  <div class="box">
    <p><strong>Kỳ vọng:</strong> {esc(ticket.get('expected_behavior') or '')}</p>
    <p><strong>Thực tế:</strong> {esc(ticket.get('actual_behavior') or '')}</p>
  </div>
  <h2>HTTP Request mẫu</h2>
  <pre>{esc(ticket.get('raw_request') or '')}</pre>
  <h2>HTTP Response (Bằng chứng)</h2>
  <pre>{esc(ticket.get('raw_response') or '')}</pre>
  <h2>Baseline Response gốc</h2>
  <pre>{esc(ticket.get('baseline_response') or '')}</pre>
</body>
</html>"""
    return html_doc, "text/html; charset=utf-8"


def render_project_report(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    user: dict[str, Any],
    fmt: str,
    run_id: int | None = None,
) -> tuple[str, str]:
    project_id = int(project["id"])
    gate = compute_release_gate(conn, project_id)
    tickets = filter_tickets_for_user(conn, project_id, user)

    selected_run = None
    if run_id is not None:
        r = conn.execute(
            "SELECT * FROM scan_runs WHERE id = ? AND project_id = ?",
            (run_id, project_id),
        ).fetchone()
        if r is not None:
            selected_run = dict(r)
    else:
        r = conn.execute(
            "SELECT * FROM scan_runs WHERE project_id = ? ORDER BY id DESC LIMIT 1",
            (project_id,),
        ).fetchone()
        if r is not None:
            selected_run = dict(r)

    prev_run = None
    diff_data = None
    if user["role"] == "DEVELOPER":
        gate["blocking_tickets"] = [t for t in gate["blocking_tickets"] if t["assignee_user_id"] is not None and t["status"] not in ("NEW_TRIAGE", "OPEN")]
        if selected_run:
            selected_run.pop("scanned_targets_json", None)
            selected_run["low_clusters"] = 0
    elif selected_run is not None:
        pr = conn.execute(
            "SELECT * FROM scan_runs WHERE project_id = ? AND id < ? ORDER BY id DESC LIMIT 1",
            (project_id, int(selected_run["id"])),
        ).fetchone()
        if pr is not None:
            prev_run = dict(pr)
            diff_data = compute_run_diff(conn, project_id, int(prev_run["id"]), int(selected_run["id"]))

    normalized_fmt = fmt.lower().strip()
    if normalized_fmt == "json":
        payload = {
            "project": {
                "id": project_id,
                "slug": project["slug"],
                "name": project["name"],
            },
            "release_gate": gate,
            "selected_run": selected_run,
            "diff_with_previous": diff_data,
            "tickets": tickets,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2), "application/json; charset=utf-8"

    if normalized_fmt == "md":
        lines = [
            f"# Báo cáo Bảo mật Path Traversal — {project['name']} (`{project['slug']}`)",
            "",
            f"- **Release Gate:** `{gate['status']}`",
            f"- **Lỗi nghiêm trọng đang mở:** {gate['blocking_count']} (Blocker / Critical / High)",
            f"- **Phiên bản mới nhất:** `{gate.get('latest_build') or 'Chưa có'}`",
        ]
        if selected_run:
            lines.append(
                f"- **Phiên quét #{selected_run['id']}:** `{selected_run['build_version']}` ({selected_run['environment']}) — "
                f"Confirmed={selected_run['confirmed_clusters']}, Notable={selected_run['notable_clusters']}, Low={selected_run['low_clusters']}"
            )
        if diff_data:
            c = diff_data["counts"]
            lines.append(
                f"- **Run Diff (`{diff_data['run_a']['build_version']}` vs `{diff_data['run_b']['build_version']}`):** "
                f"NEW={c['new']}, RE-OPENED={c['reopened']}, PERSISTENT={c['persistent']}, RESOLVED={c['resolved']}, NOT_TESTED={c['not_tested']}, SUPPRESSED_FP={c['suppressed_fp']}"
            )
        lines.extend(["", "## Danh sách Ticket"])
        if not tickets:
            lines.append("- Không có Ticket hiển thị trong phạm vi quyền hiện tại.")
        else:
            for t in tickets:
                cvss_txt = f" (CVSS {t['cvss_score']:.1f})" if t.get("cvss_score") is not None else ""
                lines.append(
                    f"- **#{t['id']} [{t['severity']}{cvss_txt}] [{t['status']}]** `{t['endpoint_label']}` (`{t['param_name']}`) — Build `{t['last_seen_build']}`"
                )
        return "\n".join(lines), "text/markdown; charset=utf-8"

    esc = html.escape
    rows_html = []
    for t in tickets:
        cvss_txt = f" (CVSS {t['cvss_score']:.1f})" if t.get("cvss_score") is not None else ""
        rows_html.append(
            f"<tr>"
            f"<td>#{t['id']}</td>"
            f"<td><strong>{esc(t['severity'])}{esc(cvss_txt)}</strong></td>"
            f"<td>{esc(t['status'])}</td>"
            f"<td>{esc(t['host'])}</td>"
            f"<td><code>{esc(t['endpoint_label'])}</code></td>"
            f"<td><code>{esc(t['param_name'])}</code></td>"
            f"<td>{esc(t['last_seen_build'])}</td>"
            f"<td>{esc(t.get('assignee_username') or '-')}</td>"
            f"</tr>"
        )
    table_body = "\n".join(rows_html) if rows_html else '<tr><td colspan="8">Không có Ticket nào.</td></tr>'
    gate_color = "#dc2626" if gate["status"] == "BLOCKED" else "#16a34a"

    diff_html = ""
    if diff_data:
        dc = diff_data["counts"]
        diff_html = (
            f"<p><strong>Run Diff ({esc(diff_data['run_a']['build_version'])} &rarr; {esc(diff_data['run_b']['build_version'])}):</strong> "
            f"NEW: {dc['new']} | RE-OPENED: {dc['reopened']} | PERSISTENT: {dc['persistent']} | "
            f"RESOLVED: {dc['resolved']} | NOT_TESTED: {dc['not_tested']} | SUPPRESSED_FP: {dc['suppressed_fp']}</p>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <title>Security Report - {esc(project['name'])}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 1080px; margin: 28px auto; padding: 0 20px; }}
    .summary {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 20px; }}
    .gate {{ display: inline-block; padding: 4px 12px; border-radius: 999px; color: #fff; font-weight: 700; background: {gate_color}; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
    th {{ background: #e2e8f0; }}
  </style>
</head>
<body>
  <h1>Báo cáo Đánh giá An toàn Path Traversal — {esc(project['name'])}</h1>
  <div class="summary">
    <span class="gate">Release Gate: {esc(gate['status'])}</span>
    <p><strong>Lỗi nghiêm trọng đang mở:</strong> <strong>{gate['blocking_count']}</strong> (Blocker / Critical / High)</p>
    <p><strong>Phiên bản mới nhất:</strong> {esc(gate.get('latest_build') or 'Chưa có')} | <strong>Người xuất:</strong> {esc(user['username'])} ({esc(user['role'])})</p>
    {diff_html}
  </div>
  <h2>Danh sách Ticket ({len(tickets)})</h2>
  <table>
    <thead>
      <tr><th>ID</th><th>Severity</th><th>Status</th><th>Host</th><th>Endpoint</th><th>Param</th><th>Last Build</th><th>Assignee</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>"""
    return html_doc, "text/html; charset=utf-8"

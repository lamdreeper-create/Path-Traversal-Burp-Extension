import json
import shlex
import sqlite3
from typing import Any

from fastapi import HTTPException, status

from ..database import utc_now_iso
from ..schemas import (
    ClusterPayload,
    OperationalAlertPayload,
    RunEventsRequest,
    RunFinishRequest,
    RunPushRequest,
    RunStartRequest,
)
from .diff_engine import compute_release_gate, compute_run_diff
from .live_bus import live_bus
from .notifier import create_notification

SYSTEM_FILE_MARKERS = (
    "root:x:",
    "daemon:x:",
    "/bin/bash",
    "/bin/sh",
    "[extensions]",
    "[fonts]",
    "[boot loader]",
    "[operating systems]",
    "/etc/passwd",
    "win.ini",
)


def _infer_confirmed_severity(cluster: ClusterPayload) -> str:
    haystack = "\n".join(
        [
            cluster.sample_input or "",
            cluster.observation or "",
            (cluster.raw_response or "")[:4096],
        ]
    ).lower()
    if any(marker in haystack for marker in SYSTEM_FILE_MARKERS):
        return "CRITICAL"
    return "HIGH"


def _is_confirmed_ticket(row: sqlite3.Row | dict[str, Any]) -> bool:
    return str(row["title"] or "").startswith(("[CONFIRMED]", "[Path Traversal]"))


def _build_steps_to_reproduce(environment: str, build_version: str, cluster: ClusterPayload) -> str:
    del environment, build_version
    scheme = "http"
    host = cluster.host or "target-host"
    path = cluster.path or "/"
    sample = cluster.sample_input or ""
    if cluster.param_location.upper() == "BODY":
        cmd = (
            f"curl -i -X {shlex.quote(cluster.method.upper())} "
            f"{shlex.quote(f'{scheme}://{host}{path}')} "
            f"--data-urlencode {shlex.quote(f'{cluster.param_name}={sample}')}"
        )
    else:
        sep = "&" if "?" in path else "?"
        cmd = (
            f"curl -i -G {shlex.quote(f'{scheme}://{host}{path}')} "
            f"--data-urlencode {shlex.quote(f'{cluster.param_name}={sample}')}"
        )
        if sep == "&":
            cmd += " # (giữ nguyên query gốc)"
    return "\n".join(
        [
            f"1. Mục tiêu kiểm thử: {scheme}://{host}",
            f"2. Gửi request `{cluster.method.upper()} {path}` với tham số `{cluster.param_name}` ({cluster.param_location}) mang chuỗi kiểm thử `{sample}`.",
            "3. Quan sát HTTP Response (bằng chứng đính kèm) và đối chiếu với Baseline gốc.",
            "",
            "Lệnh tái hiện nhanh:",
            cmd,
        ]
    )


def _host_matches_allowed(allowed_hosts: list[str], actual_hosts: list[str]) -> bool:
    allowed = {h.strip().lower() for h in allowed_hosts}
    for raw in actual_hosts:
        host = raw.strip().lower()
        if host in allowed:
            continue
        name, sep, port = host.rpartition(":")
        if not (sep and name in allowed and port.isascii() and port.isdigit()
                and len(port) <= 5 and 0 < int(port) <= 65535):
            return False
    return True


def _target_hosts(targets: list[str]) -> list[str]:
    hosts = [t.strip().partition("|")[0] for t in targets if t.strip()]
    if any(not h.strip() for h in hosts):
        raise HTTPException(422, "Thiếu host trong khóa mục tiêu.")
    return hosts


def validate_project_slug_and_hosts(
    project: dict[str, Any],
    project_slug: str | None,
    hosts: list[str] | None,
) -> list[str]:
    del project_slug  # X-API-Key là khóa định danh duy nhất cho Project
    try:
        allowed_hosts = json.loads(project.get("allowed_hosts_json") or "[]")
    except ValueError:
        raise HTTPException(500, "Cấu hình allowed_hosts không hợp lệ.")

    if not isinstance(allowed_hosts, list) or any(not isinstance(h, str) or not h.strip() for h in allowed_hosts):
        raise HTTPException(500, "Cấu hình allowed_hosts không hợp lệ.")
    hosts_list = list(dict.fromkeys(h.strip() for h in (hosts or []) if h and h.strip()))
    if allowed_hosts and hosts_list and not _host_matches_allowed(allowed_hosts, hosts_list):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Host {hosts_list} không nằm trong danh sách allowed_hosts của dự án '{project['slug']}'.",
        )
    return hosts_list


def _merge_hosts(existing_hosts: list[str], extra_hosts: list[str]) -> list[str]:
    return list(dict.fromkeys([*(existing_hosts or []), *(h.strip() for h in (extra_hosts or []) if h and h.strip())]))


def _load_json_list(raw: str | None) -> list[str]:
    try:
        val = json.loads(raw or "[]")
        return [str(x).strip() for x in val if x and str(x).strip()] if isinstance(val, list) else []
    except Exception:
        return []


def _upsert_clusters_into_run(
    conn: sqlite3.Connection,
    project_id: int,
    run_id: int,
    environment: str,
    build_version: str,
    clusters: list[ClusterPayload],
    now: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, set[str], set[str]]:
    suppression_rows = conn.execute(
        "SELECT cluster_key FROM suppression_rules WHERE project_id = ?",
        (project_id,),
    ).fetchall()
    suppressed_cluster_keys = {r["cluster_key"] for r in suppression_rows}

    newly_created_confirmed: list[dict[str, Any]] = []
    reopened_tickets: list[dict[str, Any]] = []
    suppressed_count = 0
    seen_confirmed_finding_keys: set[str] = set()
    seen_notable_finding_keys: set[str] = set()

    for cluster in clusters:
        if not cluster.host.strip():
            raise HTTPException(422, "Host của cụm không được để trống.")
        finding_key = f"{cluster.host}|{cluster.endpoint_label}|{cluster.param_name}|{cluster.param_location}"
        is_suppressed = cluster.cluster_key in suppressed_cluster_keys
        if is_suppressed:
            suppressed_count += 1

        ticket_id: int | None = None

        if cluster.tier in ("CONFIRMED", "NOTABLE") and not is_suppressed:
            if cluster.tier == "CONFIRMED":
                seen_confirmed_finding_keys.add(finding_key)
            else:
                seen_notable_finding_keys.add(finding_key)
            existing_ticket = conn.execute(
                "SELECT * FROM tickets WHERE project_id = ? AND finding_key = ?",
                (project_id, finding_key),
            ).fetchone()

            steps_md = _build_steps_to_reproduce(environment, build_version, cluster)
            expected_txt = (
                "Ứng dụng phải kiểm tra whitelist / chuẩn hóa và chặn đường dẫn vượt thư mục ngoài phạm vi cho phép "
                "(trả HTTP 400/403/404 và không rò rỉ tệp hệ thống hoặc nội dung bất thường)."
            )
            actual_txt = (
                f"Khi gửi tham số `{cluster.param_name}={cluster.sample_input}`, máy chủ trả HTTP {cluster.status_code} "
                f"({cluster.content_length}B, Δ {cluster.length_diff_percent:+.1f}%): {cluster.observation}"
            )

            if existing_ticket is None:
                default_sev = (
                    _infer_confirmed_severity(cluster)
                    if cluster.tier == "CONFIRMED"
                    else "MEDIUM"
                )
                title = (
                    f"[CONFIRMED] {cluster.endpoint_label} — param `{cluster.param_name}`"
                    if cluster.tier == "CONFIRMED"
                    else f"[NOTABLE] {cluster.endpoint_label} — param `{cluster.param_name}`"
                )
                t_cur = conn.execute(
                    """
                    INSERT INTO tickets (
                        project_id, finding_key, latest_cluster_key, title,
                        host, endpoint_label, method, path, param_name, param_location,
                        environment, first_seen_build, last_seen_build,
                        first_seen_run_id, last_seen_run_id,
                        severity, status, assignee_user_id, triaged_by, triage_note, fix_note,
                        steps_to_reproduce, expected_behavior, actual_behavior, sample_input,
                        raw_request, raw_response, baseline_response, updated_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NEW_TRIAGE', NULL, NULL, '', '', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project_id,
                        finding_key,
                        cluster.cluster_key,
                        title,
                        cluster.host,
                        cluster.endpoint_label,
                        cluster.method,
                        cluster.path,
                        cluster.param_name,
                        cluster.param_location,
                        environment,
                        build_version,
                        build_version,
                        run_id,
                        run_id,
                        default_sev,
                        steps_md,
                        expected_txt,
                        actual_txt,
                        cluster.sample_input,
                        cluster.raw_request,
                        cluster.raw_response,
                        cluster.baseline_response,
                        now,
                        now,
                    ),
                )
                ticket_id = int(t_cur.lastrowid)
                if cluster.tier == "CONFIRMED":
                    newly_created_confirmed.append(
                        {
                            "id": ticket_id,
                            "title": title,
                            "severity": default_sev,
                            "host": cluster.host,
                            "endpoint_label": cluster.endpoint_label,
                            "param_name": cluster.param_name,
                        }
                    )
            else:
                ticket_id = int(existing_ticket["id"])
                prev_status = existing_ticket["status"]
                new_status = prev_status
                new_severity = existing_ticket["severity"]
                existing_is_confirmed = _is_confirmed_ticket(existing_ticket)

                # Keep weaker observations and stale live events in run history only.
                weaker = existing_is_confirmed and cluster.tier != "CONFIRMED"
                if not weaker and existing_ticket["last_seen_run_id"] <= run_id:
                    if prev_status in ("VERIFIED_FIXED", "FIXED_PENDING_RETEST"):
                        new_status = "REOPENED"
                        reopened_tickets.append(
                            {
                                "id": ticket_id,
                                "title": existing_ticket["title"],
                                "severity": existing_ticket["severity"],
                                "host": cluster.host,
                                "endpoint_label": cluster.endpoint_label,
                                "param_name": cluster.param_name,
                                "assignee_user_id": existing_ticket["assignee_user_id"],
                            }
                        )
                    elif prev_status == "FALSE_POSITIVE":
                        new_status = "NEW_TRIAGE"

                    if not existing_is_confirmed and cluster.tier == "CONFIRMED":
                        # Case B: Upgrade NOTABLE -> CONFIRMED and trigger REALTIME alert
                        upgraded_title = f"[CONFIRMED] {cluster.endpoint_label} — param `{cluster.param_name}`"
                        if existing_ticket["cvss_score"] is None:
                            new_severity = _infer_confirmed_severity(cluster)
                        conn.execute(
                            """
                            UPDATE tickets
                            SET latest_cluster_key = ?,
                                title = ?,
                                environment = ?,
                                last_seen_build = ?,
                                last_seen_run_id = ?,
                                severity = ?,
                                status = ?,
                                steps_to_reproduce = ?,
                                actual_behavior = ?,
                                sample_input = ?,
                                raw_request = ?,
                                raw_response = ?,
                                baseline_response = ?,
                                updated_at = ?
                            WHERE id = ?
                            """,
                            (
                                cluster.cluster_key,
                                upgraded_title,
                                environment,
                                build_version,
                                run_id,
                                new_severity,
                                new_status,
                                steps_md,
                                actual_txt,
                                cluster.sample_input,
                                cluster.raw_request,
                                cluster.raw_response,
                                cluster.baseline_response,
                                now,
                                ticket_id,
                            ),
                        )
                        newly_created_confirmed.append(
                            {
                                "id": ticket_id,
                                "title": upgraded_title,
                                "severity": new_severity,
                                "host": cluster.host,
                                "endpoint_label": cluster.endpoint_label,
                                "param_name": cluster.param_name,
                            }
                        )
                    else:
                        # Case C: Same tier — preserve better/shorter CONFIRMED evidence and triaged PoC notes
                        existing_sample = existing_ticket["sample_input"] or ""
                        should_replace_evidence = True
                        if existing_is_confirmed and cluster.tier == "CONFIRMED":
                            should_replace_evidence = (
                                not existing_ticket["raw_response"]
                                or len(cluster.sample_input or "") <= len(existing_sample)
                            )
                        keep_steps = bool(existing_ticket["triaged_by"])
                        final_steps = existing_ticket["steps_to_reproduce"] if keep_steps else steps_md
                        if should_replace_evidence:
                            conn.execute(
                                """
                                UPDATE tickets
                                SET latest_cluster_key = ?,
                                    environment = ?,
                                    last_seen_build = ?,
                                    last_seen_run_id = ?,
                                    severity = ?,
                                    status = ?,
                                    steps_to_reproduce = ?,
                                    actual_behavior = ?,
                                    sample_input = ?,
                                    raw_request = ?,
                                    raw_response = ?,
                                    baseline_response = ?,
                                    updated_at = ?
                                WHERE id = ?
                                """,
                                (
                                    cluster.cluster_key,
                                    environment,
                                    build_version,
                                    run_id,
                                    new_severity,
                                    new_status,
                                    final_steps,
                                    actual_txt,
                                    cluster.sample_input,
                                    cluster.raw_request,
                                    cluster.raw_response,
                                    cluster.baseline_response,
                                    now,
                                    ticket_id,
                                ),
                            )
                        else:
                            conn.execute(
                                """
                                UPDATE tickets
                                SET environment = ?,
                                    last_seen_build = ?,
                                    last_seen_run_id = ?,
                                    status = ?,
                                    updated_at = ?
                                WHERE id = ?
                                """,
                                (environment, build_version, run_id, new_status, now, ticket_id),
                            )

        if cluster.tier in ("CONFIRMED", "NOTABLE", "LOW"):
            existing_finding = conn.execute(
                "SELECT id FROM run_findings WHERE run_id = ? AND cluster_key = ?",
                (run_id, cluster.cluster_key),
            ).fetchone()
            if existing_finding is not None:
                conn.execute(
                    """
                    UPDATE run_findings
                    SET ticket_id = COALESCE(?, ticket_id),
                        tier = ?,
                        count_in_cluster = ?,
                        sample_input = ?,
                        status_code = ?,
                        content_length = ?,
                        length_diff_percent = ?,
                        observation = ?,
                        raw_request = ?,
                        raw_response = ?,
                        baseline_response = ?,
                        suppressed_by_fp = ?
                    WHERE id = ?
                    """,
                    (
                        ticket_id,
                        cluster.tier,
                        cluster.count,
                        cluster.sample_input,
                        cluster.status_code,
                        cluster.content_length,
                        cluster.length_diff_percent,
                        cluster.observation,
                        cluster.raw_request,
                        cluster.raw_response,
                        cluster.baseline_response,
                        1 if is_suppressed else 0,
                        int(existing_finding["id"]),
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO run_findings (
                        run_id, ticket_id, cluster_key, finding_key,
                        host, endpoint_label, method, path, param_name, param_location,
                        tier, count_in_cluster, sample_input, status_code,
                        content_length, length_diff_percent, observation,
                        raw_request, raw_response, baseline_response, suppressed_by_fp
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        ticket_id,
                        cluster.cluster_key,
                        finding_key,
                        cluster.host,
                        cluster.endpoint_label,
                        cluster.method,
                        cluster.path,
                        cluster.param_name,
                        cluster.param_location,
                        cluster.tier,
                        cluster.count,
                        cluster.sample_input,
                        cluster.status_code,
                        cluster.content_length,
                        cluster.length_diff_percent,
                        cluster.observation,
                        cluster.raw_request,
                        cluster.raw_response,
                        cluster.baseline_response,
                        1 if is_suppressed else 0,
                    ),
                )

    return newly_created_confirmed, reopened_tickets, suppressed_count, seen_confirmed_finding_keys, seen_notable_finding_keys


def _dispatch_security_notifications(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    run_id: int,
    build_version: str,
    prev_gate: dict[str, Any],
    new_gate: dict[str, Any],
    newly_created_confirmed: list[dict[str, Any]],
    reopened_tickets: list[dict[str, Any]],
) -> tuple[int, list[tuple[str, dict[str, Any], tuple[str, ...] | None, int | None]]]:
    realtime_alerts_created = 0
    pending_sse: list[tuple[str, dict[str, Any], tuple[str, ...] | None, int | None]] = []
    project_id = int(project["id"])

    if int(project.get("notify_realtime_enabled", 1)) != 1:
        return 0, pending_sse

    has_new_confirmed = len(newly_created_confirmed) > 0
    has_reopened = len(reopened_tickets) > 0

    if has_new_confirmed or has_reopened:
        reasons: list[str] = []
        if has_new_confirmed:
            reasons.append(f"{len(newly_created_confirmed)} NEW CONFIRMED")
        if has_reopened:
            reasons.append(f"{len(reopened_tickets)} RE-OPENED")

        alert_title = f"[REAL-TIME] {project['name']} ({build_version}): " + " | ".join(reasons)
        lines = [
            f"### Real-time Security Alert — {project['name']} (`{build_version}`)",
            f"- **Sự kiện kích hoạt:** {', '.join(reasons)}",
        ]
        if newly_created_confirmed:
            lines.append("- **NEW CONFIRMED:** " + ", ".join(f"`{c['endpoint_label']} ({c['param_name']})`" for c in newly_created_confirmed))
        if reopened_tickets:
            lines.append("- **RE-OPENED:** " + ", ".join(f"#{r['id']} `{r['param_name']}`" for r in reopened_tickets))

        notif = create_notification(
            conn=conn,
            project_id=project_id,
            target_role="ADMIN_LEAD",
            kind="REALTIME",
            severity="CRITICAL",
            title=alert_title,
            summary_markdown="\n".join(lines),
            payload_dict={
                "run_id": run_id,
                "build_version": build_version,
                "reasons": reasons,
                "release_gate": new_gate["status"],
                "new_confirmed": newly_created_confirmed,
                "reopened": reopened_tickets,
            },
            webhook_url=project.get("webhook_url"),
        )
        realtime_alerts_created += 1
        pending_sse.append(("security_alert", notif, ("ADMIN_LEAD", "PENTESTER"), None))

    for rt in reopened_tickets:
        assignee_id = rt.get("assignee_user_id")
        if assignee_id:
            dev_notif = create_notification(
                conn=conn,
                project_id=project_id,
                target_role="DEVELOPER",
                target_user_id=int(assignee_id),
                kind="TICKET_EVENT",
                severity="HIGH",
                title=f"[RE-OPENED] Ticket #{rt['id']}: {rt['endpoint_label']} ({rt['param_name']})",
                summary_markdown=(
                    f"Bản kiểm thử lại trên build `{build_version}` phát hiện lỗi ở `{rt['endpoint_label']}` "
                    f"(tham số `{rt['param_name']}`) vẫn tái phát. Ticket #{rt['id']} đã chuyển sang trạng thái `REOPENED`."
                ),
                payload_dict={"ticket_id": rt["id"], "build_version": build_version, "event": "REOPENED"},
                webhook_url=None,
            )
            pending_sse.append(("ticket_updated", {"ticket_id": rt["id"], "status": "REOPENED", "notification": dev_notif}, ("DEVELOPER",), int(assignee_id)))

    return realtime_alerts_created, pending_sse


def _recalculate_run_tier_counts(conn: sqlite3.Connection, run_id: int) -> tuple[int, int, int]:
    rows = conn.execute(
        "SELECT tier, COUNT(*) AS cnt FROM run_findings WHERE run_id = ? GROUP BY tier",
        (run_id,),
    ).fetchall()
    counts = {r["tier"]: int(r["cnt"]) for r in rows}
    return counts.get("CONFIRMED", 0), counts.get("NOTABLE", 0), counts.get("LOW", 0)


def _auto_resolve_scanned_tickets(
    conn: sqlite3.Connection,
    project_id: int,
    run_id: int,
    build_version: str,
    scanned_targets: set[str],
    seen_confirmed_finding_keys: set[str],
    seen_notable_finding_keys: set[str],
    now: str,
) -> list[dict[str, Any]]:
    auto_resolved_tickets: list[dict[str, Any]] = []
    open_tickets = conn.execute(
        """
        SELECT * FROM tickets
        WHERE project_id = ?
          AND status IN ('NEW_TRIAGE', 'OPEN', 'ASSIGNED', 'FIXED_PENDING_RETEST', 'REOPENED')
        """,
        (project_id,),
    ).fetchall()
    for t in open_tickets:
        fk = t["finding_key"]
        if t["last_seen_run_id"] > run_id or fk not in scanned_targets:
            continue
        if fk in seen_confirmed_finding_keys or (not _is_confirmed_ticket(t) and fk in seen_notable_finding_keys):
            continue
        conn.execute(
            """
            UPDATE tickets
            SET status = 'VERIFIED_FIXED',
                last_seen_build = ?,
                last_seen_run_id = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (build_version, run_id, now, int(t["id"])),
        )
        auto_resolved_tickets.append({"id": int(t["id"]), "assignee_user_id": t["assignee_user_id"]})
    return auto_resolved_tickets


def _flush_sse(project_id: int, events: list[tuple[str, dict[str, Any], tuple[str, ...] | None, int | None]]) -> None:
    for event_type, data, target_roles, target_user_id in events:
        live_bus.publish(
            project_id=project_id,
            event_type=event_type,
            data=data,
            target_roles=target_roles,
            target_user_id=target_user_id,
        )


def create_operational_alert_row(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    alert: OperationalAlertPayload,
    run_id: int | None = None,
) -> dict[str, Any]:
    project_id = int(project["id"])
    alert_type = alert.alert_type.strip().upper()
    host = alert.host.strip()
    endpoint = alert.endpoint.strip()
    message = alert.message.strip()
    short_msg = message if len(message) <= 110 else (message[:107] + "...")
    target_label = host or project["slug"]
    title = f"[{alert_type}] {target_label}: {short_msg}"

    lines = [
        f"### Burp Operational Alert — `{alert_type}`",
        f"- **Nguồn:** `{alert.source}` | **Mức độ:** **{alert.severity}**",
    ]
    if host:
        lines.append(f"- **Host:** `{host}`")
    if endpoint:
        lines.append(f"- **Endpoint:** `{endpoint}`")
    if alert.status_code is not None:
        lines.append(f"- **HTTP Status:** `{alert.status_code}`")
    if run_id is not None:
        lines.append(f"- **Scan Run:** `#{run_id}`")
    lines.append("")
    lines.append(message)

    should_webhook = int(project.get("notify_realtime_enabled", 1)) == 1 and alert.severity in ("CRITICAL", "HIGH")
    webhook_url = project.get("webhook_url") if should_webhook else None

    notif = create_notification(
        conn=conn,
        project_id=project_id,
        target_role="PENTESTER",
        kind="OPERATIONAL",
        severity=alert.severity,
        title=title,
        summary_markdown="\n".join(lines),
        payload_dict={
            "alert_type": alert_type,
            "severity": alert.severity,
            "host": host,
            "endpoint": endpoint,
            "status_code": alert.status_code,
            "source": alert.source,
            "run_id": run_id,
            "message": message,
        },
        webhook_url=webhook_url,
    )
    return notif


def record_standalone_alert(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    project_slug: str | None,
    alert: OperationalAlertPayload,
) -> dict[str, Any]:
    hosts = [alert.host] if alert.host and alert.host.strip() else []
    validate_project_slug_and_hosts(project, project_slug, hosts)
    notif = create_operational_alert_row(conn=conn, project=project, alert=alert, run_id=None)
    conn.commit()
    live_bus.publish(
        project_id=int(project["id"]),
        event_type="operational_alert",
        data=notif,
        target_roles=("PENTESTER",),
    )
    return notif


def start_live_run(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    payload: RunStartRequest,
    pushed_by: str = "burp-extension-live",
) -> dict[str, Any]:
    hosts_list = validate_project_slug_and_hosts(project, payload.project_slug, payload.hosts + _target_hosts(payload.planned_targets))
    project_id = int(project["id"])
    now = utc_now_iso()

    # Đóng các phiên live cũ bị treo (nếu có) trước khi mở phiên mới
    conn.execute(
        """
        UPDATE scan_runs
        SET status = 'STOPPED', active_workers = 0, updated_at = ?
        WHERE project_id = ? AND status IN ('RUNNING', 'PAUSED')
        """,
        (now, project_id),
    )

    planned_targets = list(dict.fromkeys(t.strip() for t in payload.planned_targets if t and t.strip()))
    cur = conn.execute(
        """
        INSERT INTO scan_runs (
            project_id, environment, build_version, source_label,
            hosts_json, scanned_targets_json, total_raw_requests,
            confirmed_clusters, notable_clusters, low_clusters,
            hidden_params_found, duration_ms, pushed_by,
            status, progress_completed, progress_total, active_workers, updated_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, ?, 'RUNNING', 0, ?, 0, ?, ?)
        """,
        (
            project_id,
            payload.environment or "Staging",
            payload.build_version,
            payload.source_label or "",
            json.dumps(hosts_list, ensure_ascii=False),
            json.dumps(planned_targets, ensure_ascii=False),
            pushed_by,
            int(payload.total_planned_requests),
            now,
            now,
        ),
    )
    run_id = int(cur.lastrowid)
    conn.commit()

    run_summary = {
        "run_id": run_id,
        "id": run_id,
        "project_id": project_id,
        "project_slug": project["slug"],
        "environment": payload.environment or "Staging",
        "build_version": payload.build_version,
        "source_label": payload.source_label or "",
        "hosts": hosts_list,
        "status": "RUNNING",
        "progress_completed": 0,
        "progress_total": int(payload.total_planned_requests),
        "active_workers": 0,
        "confirmed_clusters": 0,
        "notable_clusters": 0,
        "low_clusters": 0,
    }
    live_bus.publish(
        project_id=project_id,
        event_type="run_started",
        data=run_summary,
        target_roles=("PENTESTER",),
    )
    return run_summary


def ingest_run_events(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    run_id: int,
    payload: RunEventsRequest,
) -> dict[str, Any]:
    project_id = int(project["id"])
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    run_row = conn.execute(
        "SELECT * FROM scan_runs WHERE id = ? AND project_id = ?",
        (run_id, project_id),
    ).fetchone()
    if run_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy phiên quét #{run_id} thuộc dự án '{project['slug']}'.",
        )
    run = dict(run_row)
    if run["status"] not in ("RUNNING", "PAUSED"):
        raise HTTPException(409, "Phiên quét đã kết thúc.")
    cluster_hosts = [c.host.strip() for c in payload.clusters if c.host and c.host.strip()]
    alert_hosts = [a.host.strip() for a in payload.operational_alerts if a.host and a.host.strip()]
    validate_project_slug_and_hosts(project, None, [*cluster_hosts, *alert_hosts])

    now = utc_now_iso()
    prev_gate = compute_release_gate(conn, project_id)

    newly_created_confirmed: list[dict[str, Any]] = []
    reopened_tickets: list[dict[str, Any]] = []
    suppressed_count = 0
    if payload.clusters:
        newly_created_confirmed, reopened_tickets, suppressed_count, _, _ = _upsert_clusters_into_run(
            conn=conn,
            project_id=project_id,
            run_id=run_id,
            environment=run["environment"],
            build_version=run["build_version"],
            clusters=payload.clusters,
            now=now,
        )

    existing_hosts = _load_json_list(run.get("hosts_json"))
    merged_hosts = _merge_hosts(existing_hosts, [*cluster_hosts, *alert_hosts])
    existing_targets = _load_json_list(run.get("scanned_targets_json"))
    for c in payload.clusters:
        fk = f"{c.host}|{c.endpoint_label}|{c.param_name}|{c.param_location}"
        if fk not in existing_targets:
            existing_targets.append(fk)

    confirmed_cnt, notable_cnt, low_cnt = _recalculate_run_tier_counts(conn, run_id)

    run_status = run.get("status") or "RUNNING"
    prog_completed = int(run.get("progress_completed") or 0)
    prog_total = int(run.get("progress_total") or 0)
    active_workers = int(run.get("active_workers") or 0)
    status_message = ""
    if payload.progress is not None:
        prog_completed = int(payload.progress.completed)
        if payload.progress.total > 0:
            prog_total = int(payload.progress.total)
        active_workers = int(payload.progress.active_workers)
        run_status = payload.progress.state
        status_message = payload.progress.status_message

    conn.execute(
        """
        UPDATE scan_runs
        SET hosts_json = ?,
            scanned_targets_json = ?,
            confirmed_clusters = ?,
            notable_clusters = ?,
            low_clusters = ?,
            status = ?,
            progress_completed = ?,
            progress_total = ?,
            active_workers = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            json.dumps(merged_hosts, ensure_ascii=False),
            json.dumps(existing_targets, ensure_ascii=False),
            confirmed_cnt,
            notable_cnt,
            low_cnt,
            run_status,
            prog_completed,
            prog_total,
            active_workers,
            now,
            run_id,
        ),
    )

    new_gate = compute_release_gate(conn, project_id)
    realtime_alerts_created, pending_sse = _dispatch_security_notifications(
        conn=conn,
        project=project,
        run_id=run_id,
        build_version=run["build_version"],
        prev_gate=prev_gate,
        new_gate=new_gate,
        newly_created_confirmed=newly_created_confirmed,
        reopened_tickets=reopened_tickets,
    )

    created_ops: list[dict[str, Any]] = []
    for alert in payload.operational_alerts:
        op_notif = create_operational_alert_row(conn=conn, project=project, alert=alert, run_id=run_id)
        created_ops.append(op_notif)
        pending_sse.append(("operational_alert", op_notif, ("PENTESTER",), None))

    conn.commit()

    progress_payload = {
        "run_id": run_id,
        "build_version": run["build_version"],
        "environment": run["environment"],
        "status": run_status,
        "progress_completed": prog_completed,
        "progress_total": prog_total,
        "active_workers": active_workers,
        "status_message": status_message,
        "confirmed_clusters": confirmed_cnt,
        "notable_clusters": notable_cnt,
        "low_clusters": low_cnt,
        "release_gate": {
            "status": new_gate["status"],
            "blocking_count": new_gate["blocking_count"],
        },
    }
    if payload.clusters:
        pending_sse.append(
            (
                "finding_ingested",
                {
                    **progress_payload,
                    "ingested_clusters": len(payload.clusters),
                    "new_confirmed_count": len(newly_created_confirmed),
                    "reopened_count": len(reopened_tickets),
                    "suppressed_fp_count": suppressed_count,
                },
                ("PENTESTER",),
                None,
            )
        )
    elif payload.progress is not None:
        pending_sse.append(("run_progress", progress_payload, ("PENTESTER",), None))

    _flush_sse(project_id, pending_sse)

    return {
        "ok": True,
        "run_id": run_id,
        "status": run_status,
        "ingested_clusters": len(payload.clusters),
        "operational_alerts_created": len(created_ops),
        "realtime_alerts_created": realtime_alerts_created,
        "suppressed_fp_count": suppressed_count,
        "release_gate": {
            "status": new_gate["status"],
            "blocking_count": new_gate["blocking_count"],
        },
    }


def finish_live_run(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    run_id: int,
    payload: RunFinishRequest,
) -> dict[str, Any]:
    project_id = int(project["id"])
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    run_row = conn.execute(
        "SELECT * FROM scan_runs WHERE id = ? AND project_id = ?",
        (run_id, project_id),
    ).fetchone()
    if run_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy phiên quét #{run_id} thuộc dự án '{project['slug']}'.",
        )
    run = dict(run_row)
    if run["status"] not in ("RUNNING", "PAUSED"):
        raise HTTPException(409, "Phiên quét đã kết thúc.")
    validate_project_slug_and_hosts(project, None, payload.hosts + [c.host for c in payload.clusters] + _target_hosts(payload.scanned_targets))

    now = utc_now_iso()
    prev_gate = compute_release_gate(conn, project_id)
    prev_run_row = conn.execute(
        "SELECT id, build_version FROM scan_runs WHERE project_id = ? AND id < ? ORDER BY id DESC LIMIT 1",
        (project_id, run_id),
    ).fetchone()
    prev_run_id = int(prev_run_row["id"]) if prev_run_row else None

    newly_created_confirmed: list[dict[str, Any]] = []
    reopened_tickets: list[dict[str, Any]] = []
    suppressed_count = 0
    if payload.clusters:
        newly_created_confirmed, reopened_tickets, suppressed_count, _, _ = _upsert_clusters_into_run(
            conn=conn,
            project_id=project_id,
            run_id=run_id,
            environment=run["environment"],
            build_version=run["build_version"],
            clusters=payload.clusters,
            now=now,
        )

    existing_hosts = _load_json_list(run.get("hosts_json"))
    cluster_hosts = [c.host.strip() for c in payload.clusters if c.host and c.host.strip()]
    merged_hosts = _merge_hosts(existing_hosts, [*payload.hosts, *cluster_hosts])

    scanned_targets = list(dict.fromkeys(t.strip() for t in payload.scanned_targets if t and t.strip()))
    run_findings_rows = conn.execute(
        "SELECT finding_key, tier, status_code, suppressed_by_fp FROM run_findings WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    seen_confirmed_finding_keys: set[str] = set()
    seen_notable_finding_keys: set[str] = set()
    for rf in run_findings_rows:
        fk = rf["finding_key"]
        if fk not in scanned_targets:
            scanned_targets.append(fk)
        if rf["status_code"] <= 0 or rf["suppressed_by_fp"]:
            continue
        if rf["tier"] == "CONFIRMED":
            seen_confirmed_finding_keys.add(fk)
        elif rf["tier"] == "NOTABLE":
            seen_notable_finding_keys.add(fk)

    auto_resolved_tickets: list[dict[str, Any]] = []
    if not payload.stopped_by_user:
        auto_resolved_tickets = _auto_resolve_scanned_tickets(
            conn=conn,
            project_id=project_id,
            run_id=run_id,
            build_version=run["build_version"],
            scanned_targets=set(scanned_targets),
            seen_confirmed_finding_keys=seen_confirmed_finding_keys,
            seen_notable_finding_keys=seen_notable_finding_keys,
            now=now,
        )

    confirmed_cnt, notable_cnt, low_cnt = _recalculate_run_tier_counts(conn, run_id)
    final_status = "STOPPED" if payload.stopped_by_user else "COMPLETED"
    total_raw = max(int(payload.total_raw_requests), int(run.get("progress_completed") or 0))
    prog_total = max(int(run.get("progress_total") or 0), total_raw)

    conn.execute(
        """
        UPDATE scan_runs
        SET hosts_json = ?,
            scanned_targets_json = ?,
            total_raw_requests = ?,
            confirmed_clusters = ?,
            notable_clusters = ?,
            low_clusters = ?,
            hidden_params_found = ?,
            duration_ms = ?,
            status = ?,
            progress_completed = ?,
            progress_total = ?,
            active_workers = 0,
            updated_at = ?
        WHERE id = ?
        """,
        (
            json.dumps(merged_hosts, ensure_ascii=False),
            json.dumps(scanned_targets, ensure_ascii=False),
            int(payload.total_raw_requests),
            confirmed_cnt,
            notable_cnt,
            low_cnt,
            int(payload.hidden_params_found),
            int(payload.duration_ms),
            final_status,
            int(payload.total_raw_requests) if not payload.stopped_by_user else int(run.get("progress_completed") or 0),
            prog_total,
            now,
            run_id,
        ),
    )

    new_gate = compute_release_gate(conn, project_id)
    diff_summary = (
        compute_run_diff(conn, project_id, prev_run_id, run_id)
        if prev_run_id is not None
        else None
    )

    realtime_alerts_created, pending_sse = _dispatch_security_notifications(
        conn=conn,
        project=project,
        run_id=run_id,
        build_version=run["build_version"],
        prev_gate=prev_gate,
        new_gate=new_gate,
        newly_created_confirmed=newly_created_confirmed,
        reopened_tickets=reopened_tickets,
    )

    conn.commit()

    finish_payload = {
        "run_id": run_id,
        "project_id": project_id,
        "project_slug": project["slug"],
        "environment": run["environment"],
        "build_version": run["build_version"],
        "status": final_status,
        "stopped_by_user": payload.stopped_by_user,
        "auto_resolved_count": len(auto_resolved_tickets),
        "new_confirmed_count": len(newly_created_confirmed),
        "reopened_count": len(reopened_tickets),
        "release_gate": {
            "status": new_gate["status"],
            "blocking_count": new_gate["blocking_count"],
        },
    }
    pending_sse.append(("run_finished", finish_payload, ("ADMIN_LEAD", "PENTESTER"), None))
    for ticket in auto_resolved_tickets:
        if ticket["assignee_user_id"] is not None:
            pending_sse.append((
                "ticket_updated", {"ticket_id": ticket["id"], "status": "VERIFIED_FIXED"},
                ("DEVELOPER",), ticket["assignee_user_id"],
            ))
    _flush_sse(project_id, pending_sse)

    return {
        "run_id": run_id,
        "project_id": project_id,
        "project_slug": project["slug"],
        "environment": run["environment"],
        "build_version": run["build_version"],
        "status": final_status,
        "suppressed_fp_count": suppressed_count,
        "new_confirmed_count": len(newly_created_confirmed),
        "reopened_count": len(reopened_tickets),
        "auto_resolved_count": len(auto_resolved_tickets),
        "diff_summary": diff_summary["counts"] if diff_summary else {
            "new": len(seen_confirmed_finding_keys | seen_notable_finding_keys),
            "reopened": len(reopened_tickets),
            "persistent": 0,
            "resolved": len(auto_resolved_tickets),
            "not_tested": 0,
            "suppressed_fp": suppressed_count,
        },
        "release_gate": {
            "status": new_gate["status"],
            "blocking_count": new_gate["blocking_count"],
        },
        "realtime_alerts_created": realtime_alerts_created,
    }


def ingest_run(
    conn: sqlite3.Connection,
    project: dict[str, Any],
    payload: RunPushRequest,
    pushed_by: str = "burp-extension",
) -> dict[str, Any]:
    hosts_list = [h.strip() for h in payload.hosts if h and h.strip()]
    hosts_list.extend(c.host for c in payload.clusters)
    hosts_list.extend(_target_hosts(payload.scanned_targets))
    hosts_list = validate_project_slug_and_hosts(project, payload.project_slug, hosts_list)

    project_id = int(project["id"])
    now = utc_now_iso()

    prev_gate = compute_release_gate(conn, project_id)
    prev_run_row = conn.execute(
        "SELECT id, build_version FROM scan_runs WHERE project_id = ? ORDER BY id DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    prev_run_id = int(prev_run_row["id"]) if prev_run_row else None

    scanned_targets = list(dict.fromkeys(t.strip() for t in payload.scanned_targets if t and t.strip()))
    for c in payload.clusters:
        fk = f"{c.host}|{c.endpoint_label}|{c.param_name}|{c.param_location}"
        if fk not in scanned_targets:
            scanned_targets.append(fk)

    confirmed_clusters = sum(1 for c in payload.clusters if c.tier == "CONFIRMED")
    notable_clusters = sum(1 for c in payload.clusters if c.tier == "NOTABLE")
    low_clusters = sum(1 for c in payload.clusters if c.tier == "LOW")

    run_cur = conn.execute(
        """
        INSERT INTO scan_runs (
            project_id, environment, build_version, source_label,
            hosts_json, scanned_targets_json, total_raw_requests,
            confirmed_clusters, notable_clusters, low_clusters,
            hidden_params_found, duration_ms, pushed_by,
            status, progress_completed, progress_total, active_workers, updated_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?, 0, ?, ?)
        """,
        (
            project_id,
            payload.environment or "Staging",
            payload.build_version,
            payload.source_label or "",
            json.dumps(hosts_list, ensure_ascii=False),
            json.dumps(scanned_targets, ensure_ascii=False),
            payload.total_raw_requests,
            confirmed_clusters,
            notable_clusters,
            low_clusters,
            payload.hidden_params_found,
            payload.duration_ms,
            pushed_by,
            payload.total_raw_requests,
            payload.total_raw_requests,
            now,
            now,
        ),
    )
    run_id = int(run_cur.lastrowid)

    newly_created_confirmed, reopened_tickets, suppressed_count, seen_confirmed_finding_keys, seen_notable_finding_keys = (
        _upsert_clusters_into_run(
            conn=conn,
            project_id=project_id,
            run_id=run_id,
            environment=payload.environment,
            build_version=payload.build_version,
            clusters=payload.clusters,
            now=now,
        )
    )

    auto_resolved_tickets = _auto_resolve_scanned_tickets(
        conn=conn,
        project_id=project_id,
        run_id=run_id,
        build_version=payload.build_version,
        scanned_targets=set(scanned_targets),
        seen_confirmed_finding_keys=seen_confirmed_finding_keys,
        seen_notable_finding_keys=seen_notable_finding_keys,
        now=now,
    )

    new_gate = compute_release_gate(conn, project_id)
    diff_summary = (
        compute_run_diff(conn, project_id, prev_run_id, run_id)
        if prev_run_id is not None
        else None
    )

    realtime_alerts_created, pending_sse = _dispatch_security_notifications(
        conn=conn,
        project=project,
        run_id=run_id,
        build_version=payload.build_version,
        prev_gate=prev_gate,
        new_gate=new_gate,
        newly_created_confirmed=newly_created_confirmed,
        reopened_tickets=reopened_tickets,
    )

    conn.commit()
    pending_sse.append(
        (
            "run_finished",
            {
                "run_id": run_id,
                "project_id": project_id,
                "project_slug": project["slug"],
                "build_version": payload.build_version,
                "status": "COMPLETED",
                "release_gate": {
                    "status": new_gate["status"],
                    "blocking_count": new_gate["blocking_count"],
                },
            },
            ("ADMIN_LEAD", "PENTESTER"),
            None,
        )
    )
    for ticket in auto_resolved_tickets:
        if ticket["assignee_user_id"] is not None:
            pending_sse.append((
                "ticket_updated", {"ticket_id": ticket["id"], "status": "VERIFIED_FIXED"},
                ("DEVELOPER",), ticket["assignee_user_id"],
            ))
    _flush_sse(project_id, pending_sse)

    return {
        "run_id": run_id,
        "project_id": project_id,
        "project_slug": project["slug"],
        "environment": payload.environment,
        "build_version": payload.build_version,
        "suppressed_fp_count": suppressed_count,
        "new_confirmed_count": len(newly_created_confirmed),
        "reopened_count": len(reopened_tickets),
        "auto_resolved_count": len(auto_resolved_tickets),
        "diff_summary": diff_summary["counts"] if diff_summary else {
            "new": len(seen_confirmed_finding_keys | seen_notable_finding_keys),
            "reopened": len(reopened_tickets),
            "persistent": 0,
            "resolved": len(auto_resolved_tickets),
            "not_tested": 0,
            "suppressed_fp": suppressed_count,
        },
        "release_gate": {
            "status": new_gate["status"],
            "blocking_count": new_gate["blocking_count"],
        },
        "realtime_alerts_created": realtime_alerts_created,
    }

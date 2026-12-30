import asyncio
import os
import json
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .auth import (
    SESSION_COOKIE_NAME,
    authenticate_project_api_key,
    get_current_user,
    require_admin_lead,
    require_project_access,
    sign_session_token,
    verify_session_token,
    user_has_project_access,
)
from .config import STATIC_DIR, get_digest_poll_seconds, is_scheduler_enabled
from .database import (
    generate_api_key,
    get_db,
    hash_api_key,
    init_db,
    open_connection,
    utc_now_iso,
    verify_password,
)
from .schemas import (
    DevStatusUpdateRequest,
    LoginRequest,
    ProjectCreateRequest,
    ProjectMembersRequest,
    ProjectUpdateRequest,
    RunEventsRequest,
    RunFinishRequest,
    RunPushRequest,
    RunStartRequest,
    StandaloneAlertRequest,
    TriageUpdateRequest,
)
from .services.burp_launcher import launch_or_sync_burp, sync_if_active_project
from .services.diff_engine import compute_release_gate, compute_run_diff
from .services.ingestion import (
    finish_live_run,
    ingest_run,
    ingest_run_events,
    record_standalone_alert,
    start_live_run,
)
from .services.live_bus import live_bus
from .services.notifier import create_notification, trigger_periodic_digest
from .services.reporter import filter_tickets_for_user, render_project_report, render_ticket_report


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except Exception:
        return None


async def _periodic_digest_loop() -> None:
    poll_sec = get_digest_poll_seconds()
    while True:
        await asyncio.sleep(poll_sec)
        try:
            conn = open_connection()
            try:
                projects = conn.execute(
                    "SELECT id, notify_interval_minutes, last_digest_at, created_at FROM projects WHERE notify_periodic_enabled = 1"
                ).fetchall()
                now_dt = datetime.now(timezone.utc)
                for p in projects:
                    interval_min = max(1, int(p["notify_interval_minutes"]))
                    anchor = _parse_iso_utc(p["last_digest_at"]) or _parse_iso_utc(p["created_at"])
                    if anchor is not None:
                        elapsed_min = (now_dt - anchor).total_seconds() / 60.0
                        if elapsed_min >= interval_min:
                            await asyncio.to_thread(trigger_periodic_digest, conn, int(p["id"]))
            finally:
                conn.close()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    scheduler_task = None
    if is_scheduler_enabled():
        scheduler_task = asyncio.create_task(_periodic_digest_loop())
    try:
        yield
    finally:
        if scheduler_task is not None:
            scheduler_task.cancel()
            try:
                await scheduler_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="PT Assistant DevSecOps Dashboard & Notify",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def protect_browser_writes(request: Request, call_next):
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        if (origin and origin != str(request.base_url).rstrip("/")) or request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}:
            return Response("Origin không hợp lệ.", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def _burp_url(request: Request) -> str:
    # Không dùng Host do trình khách gửi làm địa chỉ nhận API key.
    port = (request.scope.get("server") or (None, 8787))[1] or 8787
    return os.getenv("DASHBOARD_PUBLIC_URL") or f"http://127.0.0.1:{port}"


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _serialize_project(
    conn: sqlite3.Connection,
    row: sqlite3.Row | dict[str, Any],
    viewer: dict[str, Any],
) -> dict[str, Any]:
    proj = dict(row)
    pid = int(proj["id"])
    try:
        allowed_hosts = json.loads(proj.get("allowed_hosts_json") or "[]")
    except Exception:
        allowed_hosts = []

    members_rows = conn.execute(
        """
        SELECT u.id, u.username, u.display_name, u.role
        FROM project_members pm
        JOIN users u ON u.id = pm.user_id
        WHERE pm.project_id = ?
        ORDER BY u.id ASC
        """,
        (pid,),
    ).fetchall()
    members = [dict(m) for m in members_rows]

    gate = compute_release_gate(conn, pid)
    runs_count = conn.execute(
        "SELECT COUNT(*) FROM scan_runs WHERE project_id = ?", (pid,)
    ).fetchone()[0]

    visible_tickets = filter_tickets_for_user(conn, pid, viewer)
    open_tickets = [t for t in visible_tickets if t["status"] not in ("VERIFIED_FIXED", "FALSE_POSITIVE")]

    data = {
        "id": pid,
        "slug": proj["slug"],
        "name": proj["name"],
        "description": proj["description"],
        "allowed_hosts": allowed_hosts,
        "notify_realtime_enabled": bool(proj["notify_realtime_enabled"]),
        "notify_periodic_enabled": bool(proj["notify_periodic_enabled"]),
        "notify_interval_minutes": int(proj["notify_interval_minutes"]),
        "default_environment": proj.get("default_environment") or "Staging",
        "default_build_version": proj.get("default_build_version") or "v1.0",
        "webhook_url": proj["webhook_url"] if viewer["role"] == "ADMIN_LEAD" else None,
        "last_digest_at": proj["last_digest_at"],
        "created_at": proj["created_at"],
        "members": members,
        "runs_count": int(runs_count),
        "open_tickets_count": len(open_tickets),
        "release_gate": {
            "status": gate["status"],
            "blocking_count": gate["blocking_count"],
            "latest_build": gate["latest_build"],
            "latest_run_at": gate["latest_run_at"],
        },
    }
    if viewer["role"] in ("ADMIN_LEAD", "PENTESTER"):
        data["api_key_prefix"] = proj["api_key_prefix"]
        data["api_key"] = proj["api_key_value"]
    return data


@app.get("/")
def serve_index():
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path), headers={"Cache-Control": "no-store"})
    return {"status": "ok", "message": "PT Assistant Dashboard API running"}


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "pt-assistant-dashboard"}


@app.post("/api/auth/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
):
    user_row = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (body.username.strip(),),
    ).fetchone()
    if user_row is None or not verify_password(body.password, user_row["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tên đăng nhập hoặc mật khẩu.",
        )

    token = sign_session_token(int(user_row["id"]), user_row["username"], user_row["role"])
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",
        path="/",
        max_age=86400 * 7,
    )
    return {
        "user": {
            "id": int(user_row["id"]),
            "username": user_row["username"],
            "display_name": user_row["display_name"],
            "role": user_row["role"],
        }
    }


@app.post("/api/auth/logout")
def logout(response: Response):
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def get_me(user: dict[str, Any] = Depends(get_current_user)):
    return {"user": user}


@app.get("/api/users")
def list_users(
    _admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    rows = conn.execute(
        "SELECT id, username, display_name, role, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    return {"users": [dict(r) for r in rows]}


@app.get("/api/projects")
def list_projects(
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if user["role"] == "ADMIN_LEAD":
        rows = conn.execute("SELECT * FROM projects ORDER BY id ASC").fetchall()
    else:
        rows = conn.execute(
            """
            SELECT p.* FROM projects p
            JOIN project_members pm ON pm.project_id = p.id
            WHERE pm.user_id = ?
            ORDER BY p.id ASC
            """,
            (int(user["id"]),),
        ).fetchall()
    return {"projects": [_serialize_project(conn, r, user) for r in rows]}


@app.post("/api/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    body: ProjectCreateRequest,
    admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    existing = conn.execute(
        "SELECT id FROM projects WHERE slug = ?",
        (body.slug.strip(),),
    ).fetchone()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Slug dự án '{body.slug}' đã tồn tại.",
        )

    raw_key = generate_api_key()
    now = utc_now_iso()
    cleaned_hosts = [h.strip().lower() for h in body.allowed_hosts if h and h.strip()]
    cur = conn.execute(
        """
        INSERT INTO projects (
            slug, name, description, allowed_hosts_json,
            api_key_hash, api_key_prefix, api_key_value,
            notify_realtime_enabled, notify_periodic_enabled, notify_interval_minutes,
            default_environment, default_build_version,
            webhook_url, last_digest_at, last_digest_gate_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
        """,
        (
            body.slug.strip(),
            body.name.strip(),
            body.description.strip(),
            json.dumps(cleaned_hosts, ensure_ascii=False),
            hash_api_key(raw_key),
            raw_key[:12],
            raw_key,
            1 if body.notify_realtime_enabled else 0,
            1 if body.notify_periodic_enabled else 0,
            int(body.notify_interval_minutes),
            body.default_environment.strip() or "Staging",
            body.default_build_version.strip() or "v1.0",
            body.webhook_url.strip() if body.webhook_url and body.webhook_url.strip() else None,
            now,
        ),
    )
    pid = int(cur.lastrowid)
    conn.execute(
        "INSERT OR IGNORE INTO project_members (project_id, user_id) VALUES (?, ?)",
        (pid, int(admin["id"])),
    )
    conn.commit()
    live_bus.sync_project_members(pid, {int(admin["id"])})
    live_bus.publish(
        project_id=pid,
        event_type="projects_updated",
        data={"project_id": pid, "action": "created"},
        target_roles=("ADMIN_LEAD",),
    )
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (pid,)).fetchone()
    return {"project": _serialize_project(conn, row, admin), "api_key": raw_key}


@app.put("/api/projects/{project_id}")
def update_project(
    project_id: int,
    body: ProjectUpdateRequest,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dự án.")

    cur_data = dict(row)
    name = body.name.strip() if body.name is not None else cur_data["name"]
    description = body.description.strip() if body.description is not None else cur_data["description"]
    allowed_hosts_json = (
        json.dumps([h.strip().lower() for h in body.allowed_hosts if h and h.strip()], ensure_ascii=False)
        if body.allowed_hosts is not None
        else cur_data["allowed_hosts_json"]
    )
    rt = (
        (1 if body.notify_realtime_enabled else 0)
        if body.notify_realtime_enabled is not None
        else cur_data["notify_realtime_enabled"]
    )
    per = (
        (1 if body.notify_periodic_enabled else 0)
        if body.notify_periodic_enabled is not None
        else cur_data["notify_periodic_enabled"]
    )
    interval = (
        int(body.notify_interval_minutes)
        if body.notify_interval_minutes is not None
        else cur_data["notify_interval_minutes"]
    )
    default_env = (
        (body.default_environment.strip() or "Staging")
        if body.default_environment is not None
        else (cur_data.get("default_environment") or "Staging")
    )
    default_build = (
        (body.default_build_version.strip() or "v1.0")
        if body.default_build_version is not None
        else (cur_data.get("default_build_version") or "v1.0")
    )
    if body.webhook_url is not None:
        webhook = body.webhook_url.strip() if body.webhook_url.strip() else None
    else:
        webhook = cur_data["webhook_url"]

    conn.execute(
        """
        UPDATE projects
        SET name = ?, description = ?, allowed_hosts_json = ?,
            notify_realtime_enabled = ?, notify_periodic_enabled = ?,
            notify_interval_minutes = ?, default_environment = ?, default_build_version = ?,
            webhook_url = ?
        WHERE id = ?
        """,
        (name, description, allowed_hosts_json, rt, per, interval, default_env, default_build, webhook, project_id),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    sync_if_active_project(_burp_url(request), dict(updated))
    return {"project": _serialize_project(conn, updated, admin)}


@app.delete("/api/projects/{project_id}")
def delete_project(
    project_id: int,
    _admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT id FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dự án.")
    conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    conn.commit()
    live_bus.remove_project(project_id)
    live_bus.publish(
        project_id=project_id,
        event_type="projects_updated",
        data={"project_id": project_id, "action": "deleted"},
        target_roles=("ADMIN_LEAD", "PENTESTER", "DEVELOPER"),
    )
    return {"deleted": True, "project_id": project_id}


@app.post("/api/projects/{project_id}/rotate-key")
def rotate_project_key(
    project_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT id FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dự án.")
    new_key = generate_api_key()
    conn.execute(
        """
        UPDATE projects
        SET api_key_hash = ?, api_key_prefix = ?, api_key_value = ?
        WHERE id = ?
        """,
        (hash_api_key(new_key), new_key[:12], new_key, project_id),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    sync_if_active_project(_burp_url(request), dict(updated))
    return {"project": _serialize_project(conn, updated, admin), "api_key": new_key}


@app.put("/api/projects/{project_id}/members")
def update_project_members(
    project_id: int,
    body: ProjectMembersRequest,
    admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT id FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dự án.")

    valid_user_ids = {
        int(r["id"]) for r in conn.execute("SELECT id FROM users").fetchall()
    }
    target_ids = [uid for uid in dict.fromkeys(body.user_ids) if uid in valid_user_ids]

    conn.execute("DELETE FROM project_members WHERE project_id = ?", (project_id,))
    conn.executemany(
        "INSERT INTO project_members (project_id, user_id) VALUES (?, ?)",
        [(project_id, uid) for uid in target_ids],
    )
    conn.commit()
    live_bus.sync_project_members(project_id, set(target_ids))
    live_bus.publish(
        project_id=project_id,
        event_type="projects_updated",
        data={"project_id": project_id, "action": "members_updated"},
        target_roles=("ADMIN_LEAD", "PENTESTER", "DEVELOPER"),
    )
    updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    return {"project": _serialize_project(conn, updated, admin)}


@app.post("/api/projects/{project_id}/launch-burp")
def launch_burp_for_project(
    project_id: int,
    request: Request,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if user["role"] == "DEVELOPER":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không có quyền kết nối hoặc khởi chạy Burp Suite.",
        )
    proj = require_project_access(conn, project_id, user)
    dashboard_url = _burp_url(request)
    return launch_or_sync_burp(dashboard_url, proj)


@app.get("/api/projects/{project_id}/release-gate")
def get_release_gate(
    project_id: int,
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    conn: sqlite3.Connection = Depends(get_db),
):
    if x_api_key:
        key_project = authenticate_project_api_key(x_api_key=x_api_key, conn=conn)
        if int(key_project["id"]) != project_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="X-API-Key không thuộc dự án đang truy vấn.",
            )
        return compute_release_gate(conn, project_id)

    user = get_current_user(request=request, conn=conn)
    require_project_access(conn, project_id, user)
    gate = compute_release_gate(conn, project_id)
    if user["role"] == "DEVELOPER":
        gate["blocking_tickets"] = [
            t for t in gate["blocking_tickets"] if t["assignee_user_id"] is not None and t["status"] not in ("NEW_TRIAGE", "OPEN")
        ]
    return gate


@app.get("/api/projects/{project_id}/overview")
def get_project_overview(
    project_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    proj = require_project_access(conn, project_id, user)
    gate = compute_release_gate(conn, project_id)
    runs_rows = conn.execute(
        """
        SELECT id, environment, build_version, source_label, hosts_json,
               total_raw_requests, confirmed_clusters, notable_clusters, low_clusters,
               hidden_params_found, duration_ms, pushed_by,
               status, progress_completed, progress_total, active_workers, updated_at, created_at
        FROM scan_runs
        WHERE project_id = ?
        ORDER BY id DESC
        LIMIT 20
        """,
        (project_id,),
    ).fetchall()
    runs = []
    for r in reversed(runs_rows):
        d = dict(r)
        try:
            d["hosts"] = json.loads(d.pop("hosts_json") or "[]")
        except Exception:
            d["hosts"] = []
        if user["role"] == "DEVELOPER":
            d["low_clusters"] = 0
        runs.append(d)

    active_run: dict[str, Any] | None = None
    recent_operational_alerts: list[dict[str, Any]] = []
    if user["role"] == "PENTESTER":
        active_row = conn.execute(
            """
            SELECT id, project_id, environment, build_version, source_label, hosts_json,
                   confirmed_clusters, notable_clusters, low_clusters,
                   status, progress_completed, progress_total, active_workers, updated_at, created_at
            FROM scan_runs
            WHERE project_id = ? AND status IN ('RUNNING', 'PAUSED')
            ORDER BY id DESC
            LIMIT 1
            """,
            (project_id,),
        ).fetchone()
        if active_row is not None:
            active_run = dict(active_row)
            try:
                active_run["hosts"] = json.loads(active_run.pop("hosts_json") or "[]")
            except Exception:
                active_run["hosts"] = []

        op_rows = conn.execute(
            """
            SELECT id, project_id, kind, severity, title, summary_markdown,
                   payload_json, is_read, webhook_status, created_at
            FROM notifications
            WHERE project_id = ? AND kind = 'OPERATIONAL'
            ORDER BY id DESC
            LIMIT 8
            """,
            (project_id,),
        ).fetchall()
        for op in op_rows:
            od = dict(op)
            od["is_read"] = bool(od["is_read"])
            try:
                od["payload"] = json.loads(od.pop("payload_json") or "{}")
            except Exception:
                od["payload"] = {}
            recent_operational_alerts.append(od)

    visible_tickets = filter_tickets_for_user(conn, project_id, user)
    severity_counts: dict[str, int] = {"BLOCKER": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    status_counts: dict[str, int] = {}
    for t in visible_tickets:
        status_counts[t["status"]] = status_counts.get(t["status"], 0) + 1
        if t["status"] not in ("VERIFIED_FIXED", "FALSE_POSITIVE"):
            sev = t["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    suppressed_total = conn.execute(
        "SELECT COUNT(*) FROM suppression_rules WHERE project_id = ?",
        (project_id,),
    ).fetchone()[0]

    return {
        "project": _serialize_project(conn, proj, user),
        "release_gate": gate if user["role"] != "DEVELOPER" else {
            **gate,
            "blocking_tickets": [t for t in gate["blocking_tickets"] if t["assignee_user_id"] is not None and t["status"] not in ("NEW_TRIAGE", "OPEN")],
        },
        "active_run": active_run,
        "recent_operational_alerts": recent_operational_alerts,
        "build_trend": runs,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "suppressed_rules_count": int(suppressed_total) if user["role"] != "DEVELOPER" else 0,
    }


@app.post("/api/runs")
def push_run(
    payload: RunPushRequest,
    project: dict[str, Any] = Depends(authenticate_project_api_key),
    conn: sqlite3.Connection = Depends(get_db),
):
    return ingest_run(conn=conn, project=project, payload=payload, pushed_by="burp-extension")


@app.post("/api/runs/start")
def start_run_live(
    payload: RunStartRequest,
    project: dict[str, Any] = Depends(authenticate_project_api_key),
    conn: sqlite3.Connection = Depends(get_db),
):
    return start_live_run(conn=conn, project=project, payload=payload, pushed_by="burp-extension-live")


@app.post("/api/runs/{run_id}/events")
def push_run_events_live(
    run_id: int,
    payload: RunEventsRequest,
    project: dict[str, Any] = Depends(authenticate_project_api_key),
    conn: sqlite3.Connection = Depends(get_db),
):
    return ingest_run_events(conn=conn, project=project, run_id=run_id, payload=payload)


@app.post("/api/runs/{run_id}/finish")
def finish_run_live(
    run_id: int,
    payload: RunFinishRequest,
    project: dict[str, Any] = Depends(authenticate_project_api_key),
    conn: sqlite3.Connection = Depends(get_db),
):
    return finish_live_run(conn=conn, project=project, run_id=run_id, payload=payload)


@app.post("/api/alerts")
def push_standalone_alert(
    payload: StandaloneAlertRequest,
    project: dict[str, Any] = Depends(authenticate_project_api_key),
    conn: sqlite3.Connection = Depends(get_db),
):
    notif = record_standalone_alert(
        conn=conn,
        project=project,
        project_slug=payload.project_slug,
        alert=payload.alert,
    )
    return {"ok": True, "notification": notif}


@app.get("/api/projects/{project_id}/runs")
def list_project_runs(
    project_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    require_project_access(conn, project_id, user)
    rows = conn.execute(
        """
        SELECT id, project_id, environment, build_version, source_label,
               hosts_json, scanned_targets_json, total_raw_requests,
               confirmed_clusters, notable_clusters, low_clusters,
               hidden_params_found, duration_ms, pushed_by,
               status, progress_completed, progress_total, active_workers, updated_at, created_at
        FROM scan_runs
        WHERE project_id = ?
        ORDER BY id DESC
        """,
        (project_id,),
    ).fetchall()
    runs = []
    for r in rows:
        d = dict(r)
        try:
            d["hosts"] = json.loads(d.pop("hosts_json") or "[]")
        except Exception:
            d["hosts"] = []
        try:
            d["scanned_targets_count"] = len(json.loads(d.pop("scanned_targets_json") or "[]"))
        except Exception:
            d["scanned_targets_count"] = 0
        if user["role"] == "DEVELOPER":
            d["low_clusters"] = 0
        runs.append(d)
    return {"runs": runs}


@app.get("/api/projects/{project_id}/runs/{run_id}/findings")
def list_run_findings(
    project_id: int,
    run_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if user["role"] == "DEVELOPER":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không được phép xem danh sách cụm thô (NOTABLE chưa triage / LOW).",
        )
    require_project_access(conn, project_id, user)
    run_row = conn.execute(
        "SELECT id FROM scan_runs WHERE id = ? AND project_id = ?",
        (run_id, project_id),
    ).fetchone()
    if run_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy phiên quét.")
    rows = conn.execute(
        "SELECT * FROM run_findings WHERE run_id = ? ORDER BY id ASC",
        (run_id,),
    ).fetchall()
    findings = []
    for r in rows:
        d = dict(r)
        d["suppressed_by_fp"] = bool(d["suppressed_by_fp"])
        findings.append(d)
    return {"findings": findings}


@app.get("/api/projects/{project_id}/diff")
def diff_runs(
    project_id: int,
    run_a: int = Query(...),
    run_b: int = Query(...),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    require_project_access(conn, project_id, user)
    diff = compute_run_diff(conn, project_id, run_a, run_b)
    if user["role"] == "DEVELOPER":
        visible_ids = {t["id"] for t in filter_tickets_for_user(conn, project_id, user)}
        for bucket in ("new", "reopened", "persistent", "resolved", "not_tested"):
            diff[bucket] = [
                item for item in diff[bucket]
                if item["ticket_id"] in visible_ids
            ]
            diff["counts"][bucket] = len(diff[bucket])
        diff["suppressed_fp"] = []
        diff["counts"]["suppressed_fp"] = 0
    return diff


@app.get("/api/projects/{project_id}/tickets")
def list_tickets(
    project_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    require_project_access(conn, project_id, user)
    tickets = filter_tickets_for_user(conn, project_id, user)
    return {"tickets": tickets}


@app.get("/api/tickets/{ticket_id}")
def get_ticket_detail(
    ticket_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute(
        """
        SELECT t.*, u.username AS assignee_username, u.display_name AS assignee_display_name
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assignee_user_id
        WHERE t.id = ?
        """,
        (ticket_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy Ticket.")
    ticket = dict(row)
    require_project_access(conn, int(ticket["project_id"]), user)

    if user["role"] == "DEVELOPER" and (
        ticket["assignee_user_id"] is None or ticket["status"] in ("NEW_TRIAGE", "OPEN", "FALSE_POSITIVE")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không thể xem cụm chưa qua Triage hoặc đã đánh dấu False Positive.",
        )

    return {"ticket": ticket}


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


@app.patch("/api/tickets/{ticket_id}/triage")
def triage_ticket(
    ticket_id: int,
    body: TriageUpdateRequest,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if user["role"] == "DEVELOPER":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không có quyền Triage Ticket.",
        )

    row = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy Ticket.")
    ticket = dict(row)
    project_id = int(ticket["project_id"])
    require_project_access(conn, project_id, user)

    if body.status == "FIXED_PENDING_RETEST":
        raise HTTPException(403, "Chỉ Developer được giao Ticket mới có thể báo đã vá.")
    if body.clear_assignee and body.assignee_user_id is not None:
        raise HTTPException(422, "Không thể vừa giao vừa bỏ phân công.")
    if user["role"] == "PENTESTER":
        if body.assignee_user_id is not None or (body.clear_assignee and ticket["assignee_user_id"] is not None):
            raise HTTPException(403, "Chỉ Admin được phân công Developer.")
        if body.cvss_score is not None or (body.severity and ticket["cvss_score"] is not None):
            raise HTTPException(403, "Chỉ Admin được chấm điểm CVSS.")
        transitions = {
            "NEW_TRIAGE": {"OPEN", "FALSE_POSITIVE"},
            "OPEN": {"NEW_TRIAGE", "FALSE_POSITIVE"},
            "FIXED_PENDING_RETEST": {"VERIFIED_FIXED", "REOPENED"},
            "REOPENED": {"OPEN", "FALSE_POSITIVE"} if ticket["assignee_user_id"] is None else set(),
            "FALSE_POSITIVE": {"NEW_TRIAGE"},
        }
        if body.status and body.status != ticket["status"] and body.status not in transitions.get(ticket["status"], set()):
            raise HTTPException(403, "Pentester không thể chuyển Ticket sang trạng thái này.")

    new_cvss_score = (
        round(float(body.cvss_score), 1)
        if body.cvss_score is not None
        else ticket.get("cvss_score")
    )
    new_severity = body.severity or ticket["severity"]
    if new_cvss_score is not None:
        new_severity = _cvss_to_severity(float(new_cvss_score))
    new_status = body.status or ticket["status"]
    new_triage_note = body.triage_note if body.triage_note is not None else ticket["triage_note"]
    new_steps = body.steps_to_reproduce if body.steps_to_reproduce is not None else ticket["steps_to_reproduce"]

    new_assignee_id = ticket["assignee_user_id"]
    assignee_changed = False
    if body.clear_assignee:
        new_assignee_id = None
    elif body.assignee_user_id is not None:
        assignee_row = conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (int(body.assignee_user_id),),
        ).fetchone()
        if assignee_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy người được phân công.")
        if assignee_row["role"] != "DEVELOPER" or not user_has_project_access(conn, project_id, dict(assignee_row)):
            raise HTTPException(422, "Chọn Developer thuộc dự án.")
        if int(body.assignee_user_id) != ticket["assignee_user_id"]:
            assignee_changed = True
        new_assignee_id = int(body.assignee_user_id)
        if body.status is None and new_status in ("NEW_TRIAGE", "OPEN"):
            new_status = "ASSIGNED"

    if new_status in ("NEW_TRIAGE", "OPEN", "FALSE_POSITIVE", "DEFERRED"):
        if body.assignee_user_id is not None:
            raise HTTPException(422, "Trạng thái này không cho phép giao Developer.")
        new_assignee_id = None
    if new_status == "ASSIGNED" and new_assignee_id is None:
        raise HTTPException(422, "Cần chọn Developer để giao việc.")
    now = utc_now_iso()
    conn.execute(
        """
        UPDATE tickets
        SET severity = ?, cvss_score = ?, status = ?, assignee_user_id = ?,
            triaged_by = ?, triage_note = ?, steps_to_reproduce = ?, updated_at = ?
        WHERE id = ?
        """,
        (new_severity, new_cvss_score, new_status, new_assignee_id, user["username"], new_triage_note, new_steps, now, ticket_id),
    )

    if new_status == "FALSE_POSITIVE":
        conn.execute(
            """
            INSERT OR IGNORE INTO suppression_rules (
                project_id, cluster_key, finding_key, reason, created_by, created_at
            ) VALUES (?, ?, ?, 'FALSE_POSITIVE', ?, ?)
            """,
            (project_id, ticket["latest_cluster_key"], ticket["finding_key"], user["username"], now),
        )
        conn.execute(
            """
            UPDATE run_findings SET suppressed_by_fp = 1
            WHERE run_id = ? AND cluster_key = ?
            """,
            (int(ticket["last_seen_run_id"]), ticket["latest_cluster_key"]),
        )
    elif ticket["status"] == "FALSE_POSITIVE" and new_status != "FALSE_POSITIVE":
        conn.execute(
            """
            DELETE FROM suppression_rules
            WHERE project_id = ? AND (cluster_key = ? OR finding_key = ?)
            """,
            (project_id, ticket["latest_cluster_key"], ticket["finding_key"]),
        )
        conn.execute(
            """
            UPDATE run_findings SET suppressed_by_fp = 0
            WHERE run_id = ? AND cluster_key = ?
            """,
            (int(ticket["last_seen_run_id"]), ticket["latest_cluster_key"]),
        )

    if assignee_changed and new_status in ("ASSIGNED", "REOPENED"):
        create_notification(
            conn=conn,
            project_id=project_id,
            target_role="DEVELOPER",
            target_user_id=new_assignee_id,
            kind="TICKET_EVENT",
            severity="HIGH" if new_severity in ("BLOCKER", "CRITICAL", "HIGH") else "INFO",
            title=f"[Assigned] Ticket #{ticket_id} ({new_severity}): {ticket['endpoint_label']} ({ticket['param_name']})",
            summary_markdown=(
                f"Bạn vừa được `{user['username']}` giao xử lý Ticket **#{ticket_id}** "
                f"(mức **{new_severity}**) trên build `{ticket['last_seen_build']}`."
            ),
            payload_dict={"ticket_id": ticket_id, "severity": new_severity, "event": "ASSIGNED"},
            webhook_url=None,
        )

    if user["role"] == "PENTESTER" and new_status == "OPEN" and ticket["status"] != "OPEN":
        create_notification(
            conn=conn,
            project_id=project_id,
            target_role="ADMIN_LEAD",
            target_user_id=None,
            kind="TICKET_EVENT",
            severity="HIGH" if new_severity in ("BLOCKER", "CRITICAL", "HIGH") else "INFO",
            title=f"[Chờ duyệt] Ticket #{ticket_id} ({new_severity}): {ticket['endpoint_label']} ({ticket['param_name']})",
            summary_markdown=(
                f"Pentester `{user['username']}` đã xác minh và gửi Ticket **#{ticket_id}** "
                f"(mức **{new_severity}**) lên chờ Admin duyệt & giao Dev."
            ),
            payload_dict={"ticket_id": ticket_id, "severity": new_severity, "event": "SUBMITTED_TO_ADMIN"},
            webhook_url=None,
        )

    conn.commit()
    live_bus.publish(
        project_id=project_id,
        event_type="ticket_updated",
        data={"ticket_id": ticket_id, "status": new_status, "severity": new_severity},
        target_roles=("ADMIN_LEAD", "PENTESTER"),
    )
    if new_assignee_id is not None and new_status not in ("NEW_TRIAGE", "OPEN", "FALSE_POSITIVE"):
        live_bus.publish(
            project_id=project_id,
            event_type="ticket_updated",
            data={"ticket_id": ticket_id, "status": new_status, "severity": new_severity},
            target_roles=("DEVELOPER",),
            target_user_id=int(new_assignee_id),
        )
    updated = conn.execute(
        """
        SELECT t.*, u.username AS assignee_username, u.display_name AS assignee_display_name
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assignee_user_id
        WHERE t.id = ?
        """,
        (ticket_id,),
    ).fetchone()
    return {"ticket": dict(updated), "release_gate": compute_release_gate(conn, project_id)}


@app.patch("/api/tickets/{ticket_id}/dev-status")
def update_dev_status(
    ticket_id: int,
    body: DevStatusUpdateRequest,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy Ticket.")
    ticket = dict(row)
    project_id = int(ticket["project_id"])
    require_project_access(conn, project_id, user)

    if user["role"] != "DEVELOPER" or ticket["assignee_user_id"] != int(user["id"]):
        raise HTTPException(403, "Chỉ Developer được giao Ticket mới có thể báo đã vá.")
    if ticket["status"] not in ("ASSIGNED", "REOPENED"):
        raise HTTPException(409, "Ticket không còn ở trạng thái cần vá.")

    now = utc_now_iso()
    changed = conn.execute(
        """
        UPDATE tickets
        SET status = ?, fix_note = ?, updated_at = ?
        WHERE id = ? AND assignee_user_id = ? AND status IN ('ASSIGNED', 'REOPENED')
        """,
        (body.status, body.fix_note.strip(), now, ticket_id, user["id"]),
    )
    if not changed.rowcount:
        raise HTTPException(409, "Ticket đã thay đổi. Vui lòng tải lại.")
    conn.commit()
    live_bus.publish(
        project_id=project_id,
        event_type="ticket_updated",
        data={"ticket_id": ticket_id, "status": body.status},
    )

    updated = conn.execute(
        """
        SELECT t.*, u.username AS assignee_username, u.display_name AS assignee_display_name
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assignee_user_id
        WHERE t.id = ?
        """,
        (ticket_id,),
    ).fetchone()
    return {"ticket": dict(updated)}


@app.get("/api/projects/{project_id}/suppressions")
def list_suppressions(
    project_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if user["role"] == "DEVELOPER":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không có quyền quản lý Suppression Rules.",
        )
    require_project_access(conn, project_id, user)
    rows = conn.execute(
        "SELECT * FROM suppression_rules WHERE project_id = ? ORDER BY id DESC",
        (project_id,),
    ).fetchall()
    return {"suppressions": [dict(r) for r in rows]}


@app.delete("/api/suppressions/{rule_id}")
def delete_suppression(
    rule_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if user["role"] == "DEVELOPER":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không có quyền gỡ bỏ Suppression Rules.",
        )
    row = conn.execute("SELECT * FROM suppression_rules WHERE id = ?", (rule_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy Suppression Rule.")
    rule = dict(row)
    require_project_access(conn, int(rule["project_id"]), user)

    conn.execute("DELETE FROM suppression_rules WHERE id = ?", (rule_id,))
    conn.execute("""
        UPDATE run_findings SET suppressed_by_fp = 0
        WHERE cluster_key = ? AND run_id IN (SELECT id FROM scan_runs WHERE project_id = ?)
    """, (rule["cluster_key"], rule["project_id"]))
    conn.execute(
        """
        UPDATE tickets
        SET status = 'NEW_TRIAGE', updated_at = ?
        WHERE project_id = ? AND latest_cluster_key = ? AND status = 'FALSE_POSITIVE'
        """,
        (utc_now_iso(), int(rule["project_id"]), rule["cluster_key"]),
    )
    conn.commit()
    return {"deleted": True, "id": rule_id}


@app.get("/api/projects/{project_id}/report")
def export_project_report(
    project_id: int,
    format: str = Query(default="html", pattern="^(html|md|json)$"),
    run_id: int | None = Query(default=None),
    download: bool = Query(default=False),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    project = require_project_access(conn, project_id, user)
    content, media_type = render_project_report(conn, project, user, format, run_id=run_id)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{project["slug"]}-report.{format}"'
    return Response(content=content, media_type=media_type, headers=headers)


@app.get("/api/tickets/{ticket_id}/report")
def export_ticket_report(
    ticket_id: int,
    format: str = Query(default="html", pattern="^(html|md|json)$"),
    download: bool = Query(default=False),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute(
        """
        SELECT t.*, u.username AS assignee_username, u.display_name AS assignee_display_name
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assignee_user_id
        WHERE t.id = ?
        """,
        (ticket_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy Ticket.")
    ticket = dict(row)
    project = require_project_access(conn, int(ticket["project_id"]), user)
    if user["role"] == "DEVELOPER" and (
        ticket["assignee_user_id"] is None or ticket["status"] in ("NEW_TRIAGE", "OPEN", "FALSE_POSITIVE")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developer không có quyền xuất báo cáo Ticket chưa Triage hoặc False Positive.",
        )
    content, media_type = render_ticket_report(project, ticket, format)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="ticket-{ticket_id}.{format}"'
    return Response(content=content, media_type=media_type, headers=headers)


def _notification_scope(user):
    params: list[Any] = []
    clauses: list[str] = []

    if user["role"] == "ADMIN_LEAD":
        clauses.append("target_role = 'ADMIN_LEAD' AND kind IN ('REALTIME', 'PERIODIC_DIGEST', 'TICKET_EVENT')")
    elif user["role"] == "PENTESTER":
        clauses.append(
            "project_id IN (SELECT project_id FROM project_members WHERE user_id = ?) "
            "AND ((kind = 'OPERATIONAL' AND target_role = 'PENTESTER') "
            "OR kind = 'REALTIME' "
            "OR (kind = 'TICKET_EVENT' AND target_role = 'PENTESTER'))"
        )
        params.append(int(user["id"]))
    else:
        clauses.append("target_role = 'DEVELOPER' AND kind = 'TICKET_EVENT' AND target_user_id = ? "
                       "AND project_id IN (SELECT project_id FROM project_members WHERE user_id = ?)")
        params.append(int(user["id"]))
        params.append(int(user["id"]))

    return clauses, params


def _check_notification(conn, notif_id, user):
    clauses, params = _notification_scope(user)
    where = " AND ".join(clauses)
    if not conn.execute(f"SELECT 1 FROM notifications WHERE id = ? AND {where}", (notif_id, *params)).fetchone():
        raise HTTPException(403, "Không có quyền truy cập thông báo này.")


@app.get("/api/notifications")
def list_notifications(
    project_id: int | None = Query(default=None),
    kind: str | None = Query(default=None),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if project_id is not None:
        require_project_access(conn, project_id, user)

    clauses, params = _notification_scope(user)
    if project_id is not None:
        clauses.append("n.project_id = ?")
        params.append(project_id)
    if kind:
        clauses.append("n.kind = ?")
        params.append(kind)

    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT n.*, p.name AS project_name, p.slug AS project_slug
        FROM notifications n
        JOIN projects p ON p.id = n.project_id
        WHERE {where_sql}
        ORDER BY n.id DESC
        LIMIT 100
        """,
        tuple(params),
    ).fetchall()

    notifications = []
    unread_count = 0
    for r in rows:
        d = dict(r)
        d["is_read"] = bool(d["is_read"])
        if not d["is_read"]:
            unread_count += 1
        try:
            d["payload"] = json.loads(d.pop("payload_json") or "{}")
        except Exception:
            d["payload"] = {}
        notifications.append(d)

    return {"notifications": notifications, "unread_count": unread_count}


@app.patch("/api/notifications/{notif_id}/read")
def mark_notification_read(
    notif_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT * FROM notifications WHERE id = ?", (notif_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy thông báo.")
    _check_notification(conn, notif_id, user)
    conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (notif_id,))
    conn.commit()
    return {"id": notif_id, "is_read": True}


@app.post("/api/notifications/read-all")
def mark_all_notifications_read(
    project_id: int | None = Query(default=None),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if project_id is not None:
        require_project_access(conn, project_id, user)

    clauses, params = _notification_scope(user)
    clauses.append("is_read = 0")
    if project_id is not None:
        clauses.append("project_id = ?")
        params.append(project_id)

    where_sql = " AND ".join(clauses)
    cur = conn.execute(f"UPDATE notifications SET is_read = 1 WHERE {where_sql}", tuple(params))
    conn.commit()
    return {"marked_read": int(cur.rowcount)}


@app.delete("/api/notifications/{notif_id}")
def delete_notification(
    notif_id: int,
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT * FROM notifications WHERE id = ?", (notif_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy thông báo.")
    _check_notification(conn, notif_id, user)
    conn.execute("DELETE FROM notifications WHERE id = ?", (notif_id,))
    conn.commit()
    return {"deleted": True, "id": notif_id}


@app.delete("/api/notifications")
def clear_notifications(
    project_id: int | None = Query(default=None),
    kind: str | None = Query(default=None),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    if project_id is not None:
        require_project_access(conn, project_id, user)

    clauses, params = _notification_scope(user)
    if project_id is not None:
        clauses.append("project_id = ?")
        params.append(project_id)
    if kind:
        clauses.append("kind = ?")
        params.append(kind)

    where_sql = " AND ".join(clauses)
    cur = conn.execute(f"DELETE FROM notifications WHERE {where_sql}", tuple(params))
    conn.commit()
    return {"deleted_count": int(cur.rowcount)}


@app.get("/api/events/stream")
async def stream_events(
    request: Request,
    once: bool = Query(default=False),
    user: dict[str, Any] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    allowed_project_ids: set[int] | None = None
    if user["role"] != "ADMIN_LEAD":
        rows = conn.execute(
            "SELECT project_id FROM project_members WHERE user_id = ?",
            (int(user["id"]),),
        ).fetchall()
        allowed_project_ids = {int(r["project_id"]) for r in rows}

    sub = live_bus.subscribe(
        role=user["role"],
        user_id=int(user["id"]),
        allowed_project_ids=allowed_project_ids,
    )

    async def event_generator():
        try:
            hello = json.dumps({"ok": True, "role": user["role"], "user_id": int(user["id"])})
            yield f"event: connected\ndata: {hello}\n\n"
            if once:
                return
            while True:
                if not verify_session_token(request.cookies.get(SESSION_COOKIE_NAME)) or await request.is_disconnected():
                    break
                try:
                    evt = await asyncio.wait_for(sub.queue.get(), timeout=15.0)
                    with closing(open_connection()) as check:
                        if not verify_session_token(request.cookies.get(SESSION_COOKIE_NAME)):
                            break
                        if not user_has_project_access(check, evt["project_id"], user):
                            continue
                    yield f"event: {evt['type']}\ndata: {json.dumps(evt, ensure_ascii=False)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            live_bus.unsubscribe(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/projects/{project_id}/digest/trigger")
def trigger_digest_now(
    project_id: int,
    _admin: dict[str, Any] = Depends(require_admin_lead),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute("SELECT id FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dự án.")
    return trigger_periodic_digest(conn, project_id)

import http.server
import json
import os
import socketserver
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

DASHBOARD_ROOT = Path(__file__).resolve().parent.parent
if str(DASHBOARD_ROOT) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_ROOT))


@pytest.fixture()
def client_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_dashboard.db"
    monkeypatch.setenv("DASHBOARD_DB_PATH", str(db_file))
    monkeypatch.setenv("DIGEST_SCHEDULER_ENABLED", "0")
    monkeypatch.setenv("DASHBOARD_SECRET", "unit-test-hmac-secret")
    monkeypatch.setenv("PT_ASSISTANT_CONFIG_PATH", str(tmp_path / "dashboard.properties"))
    monkeypatch.setenv("BURP_LAUNCH_DISABLED", "1")

    from app.main import app

    with TestClient(app) as client:
        yield client


def login_as(client: TestClient, username: str, password: str):
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["user"]


def make_cluster(
    endpoint_label: str = "GET /viewer.php",
    param_name: str = "doc",
    tier: str = "CONFIRMED",
    cluster_suffix: str = "aaa111",
    sample_input: str = "../../../../etc/passwd",
    status_code: int = 200,
    observation: str = "Signature Match: Structured system/config file pattern",
    raw_response: str = "HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/bash",
    host: str = "127.0.0.1:8090",
):
    method, path = endpoint_label.split(" ", 1)
    return {
        "cluster_key": f"{host}|{endpoint_label}|{param_name}|URL|{status_code}|text|{cluster_suffix}",
        "host": host,
        "endpoint_label": endpoint_label,
        "method": method,
        "path": path,
        "param_name": param_name,
        "param_location": "URL",
        "tier": tier,
        "count": 3,
        "sample_input": sample_input,
        "status_code": status_code,
        "content_length": len(raw_response),
        "length_diff_percent": 150.0,
        "observation": observation,
        "raw_request": f"{method} {path}?{param_name}={sample_input} HTTP/1.1\r\nHost: {host}",
        "raw_response": raw_response,
        "baseline_response": "HTTP/1.1 200 OK\r\n\r\nNormal welcome document",
    }


def get_seed_project(client: TestClient, slug: str = "staging-portal"):
    resp = client.get("/api/projects")
    assert resp.status_code == 200
    for p in resp.json()["projects"]:
        if p["slug"] == slug:
            return p
    raise AssertionError(f"Seed project '{slug}' not found")


def test_create_project_rotate_key_and_reject_invalid_api_key(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")

    create_resp = client_ctx.post(
        "/api/projects",
        json={
            "slug": "custom-app",
            "name": "Custom App",
            "description": "Test project",
            "allowed_hosts": ["127.0.0.1:9999"],
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    pid = created["project"]["id"]
    old_key = created["api_key"]
    assert old_key.startswith("pta_")

    # Thiếu hoặc sai X-API-Key -> 401
    no_key = client_ctx.post("/api/runs", json={"build_version": "v1.0", "clusters": []})
    assert no_key.status_code == 401

    bad_key = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": "pta_invalid_key"},
        json={"build_version": "v1.0", "clusters": []},
    )
    assert bad_key.status_code == 401

    # Xoay key -> key cũ bị 401, key mới 200; lệch project_slug vẫn chấp nhận theo X-API-Key
    rot = client_ctx.post(f"/api/projects/{pid}/rotate-key")
    assert rot.status_code == 200
    new_key = rot.json()["api_key"]
    assert new_key != old_key

    old_try = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": old_key},
        json={"project_slug": "custom-app", "build_version": "v1.0", "clusters": []},
    )
    assert old_try.status_code == 401

    wrong_slug = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": new_key},
        json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": []},
    )
    assert wrong_slug.status_code == 200
    assert wrong_slug.json()["project_slug"] == "custom-app"

    ok_try = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": new_key},
        json={"project_slug": "custom-app", "build_version": "v1.0", "clusters": []},
    )
    assert ok_try.status_code == 200


def test_ingest_run_creates_tickets_and_realtime_only_for_confirmed(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")
    proj_b = get_seed_project(client_ctx, "partner-shop")

    # Đẩy chỉ NOTABLE + LOW lên Project B -> KHÔNG bắn Real-time alert, Gate vẫn READY
    res_b = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_b["api_key"]},
        json={
            "project_slug": "partner-shop",
            "build_version": "v1.0",
            "hosts": ["127.0.0.1:4280"],
            "scanned_targets": ["127.0.0.1:4280|GET /notice.php|lang|URL"],
            "clusters": [
                make_cluster(
                    endpoint_label="GET /notice.php",
                    param_name="lang",
                    tier="NOTABLE",
                    cluster_suffix="n1",
                    sample_input="en_us",
                    observation="Length diff +42%",
                    raw_response="<html>Notice changed</html>",
                    host="127.0.0.1:4280",
                ),
                make_cluster(
                    endpoint_label="GET /notice.php",
                    param_name="debug",
                    tier="LOW",
                    cluster_suffix="l1",
                    status_code=400,
                    observation="Client error 400",
                    raw_response="Bad Request",
                    host="127.0.0.1:4280",
                ),
            ],
        },
    )
    assert res_b.status_code == 200
    data_b = res_b.json()
    assert data_b["realtime_alerts_created"] == 0
    assert data_b["release_gate"]["status"] == "READY"

    tickets_b = client_ctx.get(f"/api/projects/{proj_b['id']}/tickets").json()["tickets"]
    assert len(tickets_b) == 1  # LOW không tự đẻ Ticket
    assert tickets_b[0]["severity"] == "MEDIUM"

    # Đẩy 1 CONFIRMED + 1 NOTABLE + 1 LOW lên Project A -> 2 Ticket, bắn đúng 1 Real-time Alert, Gate=BLOCKED
    res_a = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "hosts": ["127.0.0.1:8090"],
            "scanned_targets": [
                "127.0.0.1:8090|GET /viewer.php|doc|URL",
                "127.0.0.1:8090|GET /notice.php|lang|URL",
            ],
            "clusters": [
                make_cluster(tier="CONFIRMED"),
                make_cluster(
                    endpoint_label="GET /notice.php",
                    param_name="lang",
                    tier="NOTABLE",
                    cluster_suffix="notable1",
                    sample_input="en",
                    observation="Length diff +35%",
                    raw_response="<html>Language notice</html>",
                ),
                make_cluster(
                    endpoint_label="GET /err.php",
                    param_name="id",
                    tier="LOW",
                    cluster_suffix="low1",
                    status_code=404,
                    observation="Not Found",
                    raw_response="404",
                ),
            ],
        },
    )
    assert res_a.status_code == 200
    data_a = res_a.json()
    assert data_a["new_confirmed_count"] == 1
    assert data_a["realtime_alerts_created"] == 1
    assert data_a["release_gate"]["status"] == "BLOCKED"

    tickets_a = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(tickets_a) == 2
    confirmed_t = next(t for t in tickets_a if "viewer.php" in t["endpoint_label"])
    assert confirmed_t["severity"] == "CRITICAL"


def test_rbac_and_project_isolation(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")
    proj_b = get_seed_project(client_ctx, "partner-shop")

    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "clusters": [
                make_cluster(tier="CONFIRMED", cluster_suffix="c1"),
                make_cluster(
                    endpoint_label="GET /notice.php",
                    param_name="lang",
                    tier="NOTABLE",
                    cluster_suffix="n1",
                    observation="Minor anomaly",
                    raw_response="<html>Notice</html>",
                ),
            ],
        },
    )
    tickets_a = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    confirmed_ticket = next(t for t in tickets_a if t["severity"] == "CRITICAL")
    notable_ticket = next(t for t in tickets_a if t["severity"] == "MEDIUM")

    # Triage CONFIRMED để giao cho dev1; giữ NOTABLE ở trạng thái NEW_TRIAGE
    users = client_ctx.get("/api/users").json()["users"]
    dev1_id = next(u["id"] for u in users if u["username"] == "dev1")
    client_ctx.patch(
        f"/api/tickets/{confirmed_ticket['id']}/triage",
        json={"status": "ASSIGNED", "assignee_user_id": dev1_id, "triage_note": "Fix viewer.php"},
    )

    # Đăng nhập dev1 (thuộc Project A): chỉ thấy ticket đã triage, KHÔNG thấy NEW_TRIAGE NOTABLE, gọi Triage/Admin trả 403
    login_as(client_ctx, "dev1", "dev123")
    dev1_projects = client_ctx.get("/api/projects").json()["projects"]
    assert len(dev1_projects) == 1
    assert dev1_projects[0]["slug"] == "staging-portal"
    assert "api_key" not in dev1_projects[0]

    dev1_tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(dev1_tickets) == 1
    assert dev1_tickets[0]["id"] == confirmed_ticket["id"]

    assert client_ctx.get(f"/api/tickets/{notable_ticket['id']}").status_code == 403
    assert client_ctx.get(f"/api/projects/{proj_a['id']}/runs/1/findings").status_code == 403
    assert client_ctx.patch(f"/api/tickets/{confirmed_ticket['id']}/triage", json={"severity": "LOW"}).status_code == 403
    assert client_ctx.get(f"/api/projects/{proj_a['id']}/suppressions").status_code == 403
    assert client_ctx.post(f"/api/projects/{proj_a['id']}/digest/trigger").status_code == 403
    assert client_ctx.post("/api/projects", json={"slug": "x", "name": "XX"}).status_code == 403

    # Đăng nhập dev2 (thuộc Project B): truy cập mọi API của Project A trả 403
    login_as(client_ctx, "dev2", "dev123")
    assert client_ctx.get(f"/api/projects/{proj_a['id']}/overview").status_code == 403
    assert client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").status_code == 403
    assert client_ctx.get(f"/api/tickets/{confirmed_ticket['id']}").status_code == 403
    assert client_ctx.get(f"/api/projects/{proj_a['id']}/release-gate").status_code == 403

    # Đăng nhập tester (Pentester thuộc Project A): xem được API Key Project A, nhưng bị 403 ở Project B & CRUD Project
    login_as(client_ctx, "tester", "tester123")
    tester_projects = client_ctx.get("/api/projects").json()["projects"]
    assert len(tester_projects) == 1
    assert tester_projects[0]["api_key"] == proj_a["api_key"]
    assert client_ctx.get(f"/api/projects/{proj_b['id']}/overview").status_code == 403
    assert client_ctx.post("/api/projects", json={"slug": "nope", "name": "Nope"}).status_code == 403
    assert client_ctx.patch(f"/api/tickets/{confirmed_ticket['id']}/triage", json={"status": "DEFERRED"}).status_code == 403


def test_false_positive_suppression_across_runs(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    notable_cluster = make_cluster(
        endpoint_label="GET /notice.php",
        param_name="lang",
        tier="NOTABLE",
        cluster_suffix="fp999",
        sample_input="en",
        observation="Dynamic notice banner",
        raw_response="<html>Banner EN</html>",
    )

    r1 = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": [notable_cluster]},
    ).json()
    tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(tickets) == 1
    tid = tickets[0]["id"]

    # Đánh dấu FALSE_POSITIVE -> sinh suppression_rule
    tr = client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={"status": "FALSE_POSITIVE", "triage_note": "Expected localized text"},
    )
    assert tr.status_code == 200
    sups = client_ctx.get(f"/api/projects/{proj_a['id']}/suppressions").json()["suppressions"]
    assert len(sups) == 1
    assert sups[0]["cluster_key"] == notable_cluster["cluster_key"]

    # Đẩy lại cụm y hệt cluster_key ở v1.1 -> phải bị suppress hoàn toàn
    r2 = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={"project_slug": "staging-portal", "build_version": "v1.1", "clusters": [notable_cluster]},
    ).json()
    assert r2["suppressed_fp_count"] == 1
    assert r2["realtime_alerts_created"] == 0

    tickets_after = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(tickets_after) == 1
    assert tickets_after[0]["status"] == "FALSE_POSITIVE"

    diff = client_ctx.get(
        f"/api/projects/{proj_a['id']}/diff?run_a={r1['run_id']}&run_b={r2['run_id']}"
    ).json()
    assert diff["counts"]["suppressed_fp"] == 1
    assert diff["counts"]["new"] == 0

    # Gỡ FALSE_POSITIVE (mở lại sang NEW_TRIAGE) -> tự động xóa suppression_rule
    reopen = client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={"status": "NEW_TRIAGE", "triage_note": "Re-checking"},
    )
    assert reopen.status_code == 200
    sups_after = client_ctx.get(f"/api/projects/{proj_a['id']}/suppressions").json()["suppressions"]
    assert sups_after == []


def test_run_diff_all_five_states(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    c_resolved = make_cluster("GET /viewer.php", "doc", "CONFIRMED", "res1")
    c_persist = make_cluster("GET /download.php", "file", "CONFIRMED", "per1")
    c_not_tested = make_cluster("GET /legacy.php", "path", "NOTABLE", "nt1", observation="Diff +30%", raw_response="legacy")

    # Run 1 (v1.0): có 3 lỗi
    run1 = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "scanned_targets": [
                "127.0.0.1:8090|GET /viewer.php|doc|URL",
                "127.0.0.1:8090|GET /download.php|file|URL",
                "127.0.0.1:8090|GET /legacy.php|path|URL",
            ],
            "clusters": [c_resolved, c_persist, c_not_tested],
        },
    ).json()

    # Run 2 (v1.1): quét lại viewer.php (đã vá -> biến mất khỏi clusters), quét download.php (còn lỗi),
    # KHÔNG quét legacy.php (vắng mặt ở scanned_targets -> NOT_TESTED), và phát hiện lỗi mới ở /new.php (NEW)
    c_new = make_cluster("GET /new.php", "tpl", "CONFIRMED", "new1")
    run2 = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.1",
            "scanned_targets": [
                "127.0.0.1:8090|GET /viewer.php|doc|URL",
                "127.0.0.1:8090|GET /download.php|file|URL",
                "127.0.0.1:8090|GET /new.php|tpl|URL",
            ],
            "clusters": [c_persist, c_new],
        },
    ).json()

    diff_1_2 = client_ctx.get(
        f"/api/projects/{proj_a['id']}/diff?run_a={run1['run_id']}&run_b={run2['run_id']}"
    ).json()
    assert diff_1_2["counts"]["new"] == 1
    assert diff_1_2["counts"]["persistent"] == 1
    assert diff_1_2["counts"]["resolved"] == 1
    assert diff_1_2["counts"]["not_tested"] == 1
    assert diff_1_2["counts"]["reopened"] == 0
    assert diff_1_2["resolved"][0]["param_name"] == "doc"
    assert diff_1_2["not_tested"][0]["param_name"] == "path"

    tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    t_doc = next(t for t in tickets if t["param_name"] == "doc")
    t_path = next(t for t in tickets if t["param_name"] == "path")
    assert t_doc["status"] == "VERIFIED_FIXED"
    assert t_path["status"] == "NEW_TRIAGE"  # không bị đóng nhầm thành VERIFIED_FIXED

    # Run 3 (v1.2): lỗi /viewer.php?doc tái phát -> RE-OPENED
    run3 = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.2",
            "scanned_targets": [
                "127.0.0.1:8090|GET /viewer.php|doc|URL",
                "127.0.0.1:8090|GET /download.php|file|URL",
            ],
            "clusters": [c_resolved, c_persist],
        },
    ).json()
    assert run3["reopened_count"] == 1
    assert run3["realtime_alerts_created"] == 1

    diff_2_3 = client_ctx.get(
        f"/api/projects/{proj_a['id']}/diff?run_a={run2['run_id']}&run_b={run3['run_id']}"
    ).json()
    assert diff_2_3["counts"]["reopened"] == 1
    assert diff_2_3["reopened"][0]["param_name"] == "doc"

    t_doc_after = client_ctx.get(f"/api/tickets/{t_doc['id']}").json()["ticket"]
    assert t_doc_after["status"] == "REOPENED"


def test_developer_workflow_html_export_and_mark_fixed(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": [make_cluster()]},
    )
    tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    tid = tickets[0]["id"]

    users = client_ctx.get("/api/users").json()["users"]
    dev1_id = next(u["id"] for u in users if u["username"] == "dev1")
    client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={"severity": "CRITICAL", "status": "ASSIGNED", "assignee_user_id": dev1_id},
    )

    # Developer đăng nhập thấy thông báo được giao Ticket, xem Steps to Reproduce, xuất HTML, báo Fixed
    login_as(client_ctx, "dev1", "dev123")
    notifs = client_ctx.get("/api/notifications").json()["notifications"]
    assert len(notifs) == 1
    assert notifs[0]["kind"] == "TICKET_EVENT"

    detail = client_ctx.get(f"/api/tickets/{tid}").json()["ticket"]
    assert "Steps" in detail["steps_to_reproduce"] or "curl" in detail["steps_to_reproduce"]

    html_resp = client_ctx.get(f"/api/tickets/{tid}/report?format=html")
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    assert "viewer.php" in html_resp.text

    fix_resp = client_ctx.patch(
        f"/api/tickets/{tid}/dev-status",
        json={"status": "FIXED_PENDING_RETEST", "fix_note": "Added basename() whitelist in v1.1"},
    )
    assert fix_resp.status_code == 200
    assert fix_resp.json()["ticket"]["status"] == "FIXED_PENDING_RETEST"
    assert "basename" in fix_resp.json()["ticket"]["fix_note"]


def test_release_gate_blocked_to_ready_and_ignores_deferred_low(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    c_high = make_cluster("GET /viewer.php", "doc", "CONFIRMED", "high1")
    c_med = make_cluster("GET /notice.php", "lang", "NOTABLE", "med1", observation="Notice anomaly", raw_response="abc")
    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "scanned_targets": [
                "127.0.0.1:8090|GET /viewer.php|doc|URL",
                "127.0.0.1:8090|GET /notice.php|lang|URL",
            ],
            "clusters": [c_high, c_med],
        },
    )

    gate1 = client_ctx.get(
        f"/api/projects/{proj_a['id']}/release-gate",
        headers={"X-API-Key": proj_a["api_key"]},
    ).json()
    assert gate1["status"] == "BLOCKED"
    assert gate1["blocking_count"] == 1

    # Defer lỗi MEDIUM -> không ảnh hưởng Release Gate; lỗi CRITICAL vẫn chặn
    tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    t_med = next(t for t in tickets if t["param_name"] == "lang")
    client_ctx.patch(f"/api/tickets/{t_med['id']}/triage", json={"severity": "LOW", "status": "DEFERRED"})

    # Đẩy v1.1 đã vá viewer.php -> CRITICAL chuyển VERIFIED_FIXED -> Gate chuyển READY dù còn LOW DEFERRED
    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.1",
            "scanned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "clusters": [],
        },
    )

    gate2 = client_ctx.get(
        f"/api/projects/{proj_a['id']}/release-gate",
        headers={"X-API-Key": proj_a["api_key"]},
    ).json()
    assert gate2["status"] == "READY"
    assert gate2["blocking_count"] == 0


def test_periodic_digest_anti_alert_fatigue_silent_no_delta(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    # Chưa có dữ liệu -> skipped (0 biến động)
    d0 = client_ctx.post(f"/api/projects/{proj_a['id']}/digest/trigger").json()
    assert d0["skipped"] is True

    # Đẩy Run v1.0 -> gọi Digest lần 1 phải sinh thông báo Periodic Digest
    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "scanned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "clusters": [make_cluster()],
        },
    )
    d1 = client_ctx.post(f"/api/projects/{proj_a['id']}/digest/trigger").json()
    assert d1["triggered"] is True
    assert d1["skipped"] is False
    assert d1["notification"]["kind"] == "PERIODIC_DIGEST"

    # Gọi lại ngay khi chưa có biến động mới -> phải im lặng (skipped=True)
    d2 = client_ctx.post(f"/api/projects/{proj_a['id']}/digest/trigger").json()
    assert d2["triggered"] is False
    assert d2["skipped"] is True
    assert "alert fatigue" in d2["reason"].lower()

    digests = client_ctx.get(
        f"/api/notifications?project_id={proj_a['id']}&kind=PERIODIC_DIGEST"
    ).json()["notifications"]
    assert len(digests) == 1

    # Đẩy v1.1 đã vá -> có biến động mới (VERIFIED_FIXED + Gate READY) -> Digest lần 3 chạy bình thường
    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.1",
            "scanned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "clusters": [],
        },
    )
    d3 = client_ctx.post(f"/api/projects/{proj_a['id']}/digest/trigger").json()
    assert d3["triggered"] is True
    assert d3["notification"]["payload"]["delta"]["verified_fixed"] == 1
    assert d3["notification"]["payload"]["release_gate"] == "READY"


def test_webhook_delivery_and_resilience_when_webhook_down(client_ctx: TestClient, monkeypatch):
    received_hooks = []

    class HookHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received_hooks.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):
            pass

    try:
        server = socketserver.TCPServer(("127.0.0.1", 0), HookHandler)
    except PermissionError:
        # Socket-restricted CI can still exercise serialization and delivery status.
        from io import BytesIO

        server = None
        port = 8080

        def receive(request, timeout):
            assert request.get_method() == "POST"
            received_hooks.append(json.loads(request.data))
            response = BytesIO(b"ok")
            response.status = 200
            return response

        monkeypatch.setattr("urllib.request.urlopen", receive)
    else:
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        login_as(client_ctx, "admin", "admin123")
        proj_a = get_seed_project(client_ctx, "staging-portal")

        # 1. Webhook hoạt động -> webhook_status == "OK"
        client_ctx.put(
            f"/api/projects/{proj_a['id']}",
            json={"webhook_url": f"http://127.0.0.1:{port}/webhook"},
        )
        res_ok = client_ctx.post(
            "/api/runs",
            headers={"X-API-Key": proj_a["api_key"]},
            json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": [make_cluster()]},
        )
        assert res_ok.status_code == 200
        assert len(received_hooks) == 1
        assert received_hooks[0]["event"] == "REALTIME"

        notifs = client_ctx.get(f"/api/notifications?project_id={proj_a['id']}&kind=REALTIME").json()["notifications"]
        assert notifs[0]["webhook_status"] == "OK"
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        else:
            def unavailable(request, timeout):
                raise ConnectionRefusedError("Webhook unavailable")

            monkeypatch.setattr("urllib.request.urlopen", unavailable)

    # 2. Webhook chết / cổng đóng -> đẩy Run mới vẫn trả 200 OK và ghi FAILED
    res_down = client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.1",
            "clusters": [make_cluster(endpoint_label="GET /other.php", param_name="f", cluster_suffix="wdown")],
        },
    )
    assert res_down.status_code == 200
    notifs_after = client_ctx.get(f"/api/notifications?project_id={proj_a['id']}&kind=REALTIME").json()["notifications"]
    assert notifs_after[0]["webhook_status"].startswith("FAILED:")


def test_project_reports_html_md_json_respect_rbac(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "clusters": [make_cluster(tier="CONFIRMED")],
        },
    )

    for fmt, expected_ct, marker in [
        ("html", "text/html", "Staging Portal App"),
        ("md", "text/markdown", "# Báo cáo Bảo mật Path Traversal"),
        ("json", "application/json", "staging-portal"),
    ]:
        resp = client_ctx.get(f"/api/projects/{proj_a['id']}/report?format={fmt}")
        assert resp.status_code == 200
        assert expected_ct in resp.headers["content-type"]
        assert marker in resp.text

    # dev1 chưa được gán Ticket -> báo cáo JSON chỉ chứa 0 ticket (ẩn NEW_TRIAGE)
    login_as(client_ctx, "dev1", "dev123")
    dev_json = client_ctx.get(f"/api/projects/{proj_a['id']}/report?format=json").json()
    assert dev_json["tickets"] == []


def test_realtime_run_lifecycle_and_operational_alerts(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    # 1. Start live run -> active_run appears in overview with RUNNING status
    start_res = client_ctx.post(
        "/api/runs/start",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "environment": "Staging",
            "build_version": "v1.0-live",
            "source_label": "Hosts (1 selected)",
            "hosts": ["127.0.0.1:8090"],
            "planned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "total_planned_requests": 40,
        },
    )
    assert start_res.status_code == 200, start_res.text
    run1_id = start_res.json()["run_id"]
    assert start_res.json()["status"] == "RUNNING"

    # ADMIN_LEAD không thấy active_run (Live Scan Banner chỉ dành cho PENTESTER)
    ov_admin_mid = client_ctx.get(f"/api/projects/{proj_a['id']}/overview").json()
    assert ov_admin_mid["active_run"] is None
    assert ov_admin_mid["recent_operational_alerts"] == []

    # PENTESTER thấy active_run với trạng thái RUNNING
    login_as(client_ctx, "tester", "tester123")
    ov_mid = client_ctx.get(f"/api/projects/{proj_a['id']}/overview").json()
    assert ov_mid["active_run"] is not None
    assert ov_mid["active_run"]["id"] == run1_id
    assert ov_mid["active_run"]["status"] == "RUNNING"
    login_as(client_ctx, "admin", "admin123")

    # 2. Push incremental events: 1 CONFIRMED cluster + progress PAUSED + RATE_LIMIT/DEAD/AUTH alerts
    evt_res = client_ctx.post(
        f"/api/runs/{run1_id}/events",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "clusters": [make_cluster(tier="CONFIRMED")],
            "progress": {
                "completed": 15,
                "total": 40,
                "active_workers": 0,
                "state": "PAUSED",
                "status_message": "Paused on RATE_LIMIT",
            },
            "operational_alerts": [
                {
                    "alert_type": "RATE_LIMIT",
                    "severity": "HIGH",
                    "host": "127.0.0.1:8090",
                    "endpoint": "GET /viewer.php",
                    "message": "Host gặp 10 lỗi 429 liên tiếp -> Auto-Pause",
                    "status_code": 429,
                    "source": "scanner",
                },
                {
                    "alert_type": "ENDPOINT_DEAD",
                    "severity": "CRITICAL",
                    "host": "127.0.0.1:8090",
                    "endpoint": "GET /crash.php",
                    "message": "Re-probe 500 -> Endpoint died",
                    "status_code": 500,
                    "source": "scanner",
                },
                {
                    "alert_type": "AUTH_EXPIRED",
                    "severity": "CRITICAL",
                    "host": "127.0.0.1:8090",
                    "endpoint": "GET /viewer.php",
                    "message": "HTTP 401 -> Cần Refresh Auth",
                    "status_code": 401,
                    "source": "scanner",
                },
            ],
        },
    )
    assert evt_res.status_code == 200, evt_res.text
    evt_data = evt_res.json()
    assert evt_data["status"] == "PAUSED"
    assert evt_data["ingested_clusters"] == 1
    assert evt_data["operational_alerts_created"] == 3
    assert evt_data["realtime_alerts_created"] == 1
    assert evt_data["release_gate"]["status"] == "BLOCKED"

    # ADMIN_LEAD KHÔNG bị bắn thông báo OPERATIONAL; chỉ PENTESTER thấy
    admin_ops = client_ctx.get(
        f"/api/notifications?project_id={proj_a['id']}&kind=OPERATIONAL"
    ).json()["notifications"]
    assert admin_ops == []

    login_as(client_ctx, "tester", "tester123")
    tester_ops = client_ctx.get(
        f"/api/notifications?project_id={proj_a['id']}&kind=OPERATIONAL"
    ).json()["notifications"]
    assert len(tester_ops) == 3

    # Developer không được phép thấy OPERATIONAL alerts hay active_run
    login_as(client_ctx, "dev1", "dev123")
    dev_ops = client_ctx.get(
        f"/api/notifications?project_id={proj_a['id']}&kind=OPERATIONAL"
    ).json()["notifications"]
    assert dev_ops == []
    dev_ov = client_ctx.get(f"/api/projects/{proj_a['id']}/overview").json()
    assert dev_ov["active_run"] is None
    assert dev_ov["recent_operational_alerts"] == []

    # 3. Finish Run 1 with stopped_by_user=True -> status=STOPPED, không đóng nhầm ticket
    fin1 = client_ctx.post(
        f"/api/runs/{run1_id}/finish",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "hosts": ["127.0.0.1:8090"],
            "scanned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "clusters": [],
            "total_raw_requests": 15,
            "hidden_params_found": 0,
            "duration_ms": 950,
            "stopped_by_user": True,
        },
    )
    assert fin1.status_code == 200, fin1.text
    assert fin1.json()["status"] == "STOPPED"
    assert fin1.json()["auto_resolved_count"] == 0

    # 4. Run 2 hoàn tất sạch sau khi vá -> auto-resolve Ticket sang VERIFIED_FIXED và Release Gate READY
    start2 = client_ctx.post(
        "/api/runs/start",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "environment": "Staging",
            "build_version": "v1.1-live",
            "hosts": ["127.0.0.1:8090"],
            "planned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "total_planned_requests": 10,
        },
    ).json()
    fin2 = client_ctx.post(
        f"/api/runs/{start2['run_id']}/finish",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "hosts": ["127.0.0.1:8090"],
            "scanned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"],
            "clusters": [],
            "total_raw_requests": 10,
            "hidden_params_found": 0,
            "duration_ms": 500,
            "stopped_by_user": False,
        },
    )
    assert fin2.status_code == 200
    fin2_data = fin2.json()
    assert fin2_data["status"] == "COMPLETED"
    assert fin2_data["auto_resolved_count"] == 1
    assert fin2_data["diff_summary"]["resolved"] == 1
    assert fin2_data["release_gate"]["status"] == "READY"


def test_standalone_operational_alert_and_read_all(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    res = client_ctx.post(
        "/api/alerts",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "alert": {
                "alert_type": "HIDDEN_PARAM_FOUND",
                "severity": "INFO",
                "host": "127.0.0.1:8090",
                "endpoint": "GET /notice.php",
                "message": "Phát hiện tham số ẩn lang (URL)",
                "status_code": 200,
                "source": "hidden-param",
            },
        },
    )
    assert res.status_code == 200, res.text
    assert res.json()["notification"]["kind"] == "OPERATIONAL"

    # ADMIN_LEAD không thấy OPERATIONAL alert
    admin_ops = client_ctx.get(
        f"/api/notifications?project_id={proj_a['id']}&kind=OPERATIONAL"
    ).json()["notifications"]
    assert admin_ops == []

    # PENTESTER thấy OPERATIONAL alert và đánh dấu đã đọc tất cả theo đúng RBAC
    login_as(client_ctx, "tester", "tester123")
    notifs_before = client_ctx.get(
        f"/api/notifications?project_id={proj_a['id']}&kind=OPERATIONAL"
    ).json()
    assert len(notifs_before["notifications"]) == 1
    assert notifs_before["unread_count"] >= 1

    read_res = client_ctx.post(f"/api/notifications/read-all?project_id={proj_a['id']}")
    assert read_res.status_code == 200
    assert read_res.json()["marked_read"] >= 1

    notifs_after = client_ctx.get(f"/api/notifications?project_id={proj_a['id']}").json()
    assert notifs_after["unread_count"] == 0


def test_cvss_scoring_and_editable_poc(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")
    users = client_ctx.get("/api/users").json()["users"]
    dev1_id = next(u["id"] for u in users if u["username"] == "dev1")

    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": [make_cluster()]},
    )
    tid = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"][0]["id"]

    # Pentester không được chấm CVSS (403), nhưng sửa được PoC & Ghi chú rồi gửi Admin
    login_as(client_ctx, "tester", "tester123")
    deny = client_ctx.patch(f"/api/tickets/{tid}/triage", json={"cvss_score": 8.5})
    assert deny.status_code == 403

    send_res = client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={"status": "OPEN", "steps_to_reproduce": "curl http://lab/test?file=../../etc/passwd\nGhi chú tester"},
    )
    assert send_res.status_code == 200
    assert "Ghi chú tester" in send_res.json()["ticket"]["steps_to_reproduce"]

    # Admin chấm điểm CVSS 8.6 -> tự map sang HIGH, sửa PoC và giao cho dev1
    login_as(client_ctx, "admin", "admin123")
    assign_res = client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={
            "cvss_score": 8.6,
            "status": "ASSIGNED",
            "assignee_user_id": dev1_id,
            "steps_to_reproduce": "PoC cập nhật bởi Admin",
        },
    )
    assert assign_res.status_code == 200
    t_assigned = assign_res.json()["ticket"]
    assert t_assigned["cvss_score"] == 8.6
    assert t_assigned["severity"] == "HIGH"
    assert t_assigned["steps_to_reproduce"] == "PoC cập nhật bởi Admin"

    # Developer xem được CVSS và PoC đã cập nhật
    login_as(client_ctx, "dev1", "dev123")
    dev_ticket = client_ctx.get(f"/api/tickets/{tid}").json()["ticket"]
    assert dev_ticket["cvss_score"] == 8.6
    assert dev_ticket["steps_to_reproduce"] == "PoC cập nhật bởi Admin"


def test_confirmed_ticket_not_downgraded_by_notable_cluster(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    start_res = client_ctx.post(
        "/api/runs/start",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "build_version": "v1.0",
            "hosts": ["127.0.0.1:8090"],
            "total_planned_requests": 3,
        },
    )
    assert start_res.status_code == 200
    run_id = start_res.json()["run_id"]

    # 1. NOTABLE arrives first
    r1 = client_ctx.post(
        f"/api/runs/{run_id}/events",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "clusters": [
                make_cluster(
                    endpoint_label="GET /viewer.php",
                    param_name="doc",
                    tier="NOTABLE",
                    cluster_suffix="n_first",
                    sample_input="notable_1",
                    observation="Length changed",
                    raw_response="<html>notable</html>",
                )
            ]
        },
    )
    assert r1.status_code == 200
    assert r1.json()["realtime_alerts_created"] == 0

    # 2. CONFIRMED arrives second -> must upgrade ticket to [CONFIRMED] and fire REALTIME alert
    r2 = client_ctx.post(
        f"/api/runs/{run_id}/events",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "clusters": [
                make_cluster(
                    endpoint_label="GET /viewer.php",
                    param_name="doc",
                    tier="CONFIRMED",
                    cluster_suffix="c_passwd",
                    sample_input="../../../../etc/passwd",
                    observation="Signature Match: POSIX /etc/passwd",
                    raw_response="root:x:0:0:root:/root:/bin/bash",
                )
            ]
        },
    )
    assert r2.status_code == 200
    assert r2.json()["realtime_alerts_created"] == 1

    # 3. Another NOTABLE arrives later -> must NOT downgrade ticket or overwrite /etc/passwd evidence
    r3 = client_ctx.post(
        f"/api/runs/{run_id}/events",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "clusters": [
                make_cluster(
                    endpoint_label="GET /viewer.php",
                    param_name="doc",
                    tier="NOTABLE",
                    cluster_suffix="n_later",
                    sample_input="../../etc/hosts",
                    observation="Later notable anomaly",
                    raw_response="127.0.0.1 localhost",
                )
            ]
        },
    )
    assert r3.status_code == 200
    tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(tickets) == 1
    assert tickets[0]["title"].startswith("[CONFIRMED]")
    assert tickets[0]["sample_input"] == "../../../../etc/passwd"
    assert "root:x:0:0" in tickets[0]["raw_response"]


def test_delete_and_clear_notifications_rbac(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")

    # Tạo 1 OPERATIONAL alert (chỉ PENTESTER thấy)
    r_op = client_ctx.post(
        "/api/alerts",
        headers={"X-API-Key": proj_a["api_key"]},
        json={
            "project_slug": "staging-portal",
            "alert": {
                "alert_type": "RATE_LIMIT",
                "severity": "HIGH",
                "host": "127.0.0.1:8090",
                "endpoint": "GET /viewer.php",
                "message": "HTTP 429 test",
                "status_code": 429,
                "source": "scanner",
            },
        },
    )
    assert r_op.status_code == 200
    op_id = r_op.json()["notification"]["id"]

    # Tạo 1 REALTIME alert (ADMIN_LEAD & PENTESTER thấy)
    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": [make_cluster()]},
    )

    # Developer không được xóa OPERATIONAL alert
    login_as(client_ctx, "dev1", "dev123")
    dev_del = client_ctx.delete(f"/api/notifications/{op_id}")
    assert dev_del.status_code == 403

    # Pentester xóa lẻ 1 OPERATIONAL alert thành công
    login_as(client_ctx, "tester", "tester123")
    tester_del = client_ctx.delete(f"/api/notifications/{op_id}")
    assert tester_del.status_code == 200
    assert tester_del.json() == {"deleted": True, "id": op_id}

    # Admin xóa tất cả chỉ xóa phạm vi của Admin, không xóa nhầm thông báo của role khác nếu có
    login_as(client_ctx, "admin", "admin123")
    admin_before = client_ctx.get("/api/notifications").json()["notifications"]
    assert len(admin_before) >= 1
    clear_res = client_ctx.delete("/api/notifications")
    assert clear_res.status_code == 200
    assert clear_res.json()["deleted_count"] == len(admin_before)
    assert client_ctx.get("/api/notifications").json()["notifications"] == []


def test_sse_live_bus_rbac_and_stream_endpoint(client_ctx: TestClient):
    import asyncio
    from app.services.live_bus import LiveEventBus

    # Unauthenticated request -> 401
    assert client_ctx.get("/api/events/stream?once=1").status_code == 401

    login_as(client_ctx, "tester", "tester123")
    stream_resp = client_ctx.get("/api/events/stream?once=1")
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]
    assert "event: connected" in stream_resp.text

    # Verify RBAC isolation inside LiveEventBus
    async def check_bus():
        bus = LiveEventBus()
        sub_admin = bus.subscribe("ADMIN_LEAD", 1, None)
        sub_tester = bus.subscribe("PENTESTER", 2, {1})
        sub_dev1 = bus.subscribe("DEVELOPER", 3, {1})
        sub_dev2 = bus.subscribe("DEVELOPER", 4, {2})

        bus.publish(1, "operational_alert", {"title": "Rate limit 429"}, target_roles=("ADMIN_LEAD", "PENTESTER"))
        bus.publish(2, "operational_alert", {"title": "Proj B dead"}, target_roles=("ADMIN_LEAD", "PENTESTER"))
        bus.publish(1, "run_progress", {"completed": 10}, target_roles=("ADMIN_LEAD", "PENTESTER"))
        bus.publish(1, "operational_alert", {"title": "Leak test"})  # Even without target_roles, only PENTESTER gets it
        bus.publish(1, "security_alert", {"title": "Confirmed LFI"}, target_roles=("ADMIN_LEAD", "PENTESTER"))
        bus.publish(1, "run_finished", {"run_id": 1}, target_roles=("ADMIN_LEAD", "PENTESTER"))
        bus.publish(1, "ticket_updated", {"ticket_id": 10}, target_roles=("DEVELOPER",), target_user_id=3)
        bus.publish(1, "ticket_updated", {"ticket_id": 11}, target_user_id=3)
        await asyncio.sleep(0.02)

        assert sub_admin.queue.qsize() == 2   # Chỉ security_alert + run_finished (chặn operational_alert & run_progress)
        assert sub_tester.queue.qsize() == 5  # 2 operational_alerts + run_progress + security_alert + run_finished (chỉ project 1)
        assert sub_dev1.queue.qsize() == 2    # Chỉ nhận ticket_updated cho mình, KHÔNG nhận operational_alert
        assert sub_dev2.queue.qsize() == 0

    asyncio.run(check_bus())


def test_pentester_to_admin_to_dev_approval_pipeline(client_ctx: TestClient):
    login_as(client_ctx, "admin", "admin123")
    proj_a = get_seed_project(client_ctx, "staging-portal")
    users = client_ctx.get("/api/users").json()["users"]
    dev1_id = next(u["id"] for u in users if u["username"] == "dev1")

    client_ctx.post(
        "/api/runs",
        headers={"X-API-Key": proj_a["api_key"]},
        json={"project_slug": "staging-portal", "build_version": "v1.0", "clusters": [make_cluster()]},
    )
    tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(tickets) == 1
    tid = tickets[0]["id"]
    assert tickets[0]["status"] == "NEW_TRIAGE"

    # Pentester lọc lỗi -> gửi lên Admin duyệt (OPEN, clear_assignee=True)
    login_as(client_ctx, "tester", "tester123")
    sent_res = client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={
            "severity": "CRITICAL",
            "status": "OPEN",
            "clear_assignee": True,
            "triage_note": "Confirmed LFI /etc/passwd",
        },
    )
    assert sent_res.status_code == 200
    assert sent_res.json()["ticket"]["status"] == "OPEN"
    assert sent_res.json()["ticket"]["assignee_user_id"] is None

    # Dev chưa thấy Ticket khi đang chờ Admin duyệt (OPEN)
    login_as(client_ctx, "dev1", "dev123")
    assert client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"] == []
    assert client_ctx.get(f"/api/tickets/{tid}").status_code == 403

    # Admin thấy thông báo [Chờ duyệt], duyệt và giao cho dev1
    login_as(client_ctx, "admin", "admin123")
    admin_notifs = client_ctx.get(f"/api/notifications?project_id={proj_a['id']}&kind=TICKET_EVENT").json()["notifications"]
    assert any("[Chờ duyệt]" in n["title"] for n in admin_notifs)

    approve_res = client_ctx.patch(
        f"/api/tickets/{tid}/triage",
        json={
            "severity": "CRITICAL",
            "status": "ASSIGNED",
            "assignee_user_id": dev1_id,
            "triage_note": "Approved for immediate fix",
        },
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["ticket"]["status"] == "ASSIGNED"
    assert approve_res.json()["ticket"]["assignee_user_id"] == dev1_id

    # Dev lúc này thấy Ticket và nhận thông báo [Assigned]
    login_as(client_ctx, "dev1", "dev123")
    dev_tickets = client_ctx.get(f"/api/projects/{proj_a['id']}/tickets").json()["tickets"]
    assert len(dev_tickets) == 1
    assert dev_tickets[0]["id"] == tid
    dev_notifs = client_ctx.get("/api/notifications").json()["notifications"]
    assert any("[Assigned]" in n["title"] for n in dev_notifs)

    # Admin và Pentester KHÔNG được nhận nhầm thông báo [Assigned] của Developer
    login_as(client_ctx, "admin", "admin123")
    admin_notifs_after = client_ctx.get(f"/api/notifications?project_id={proj_a['id']}").json()["notifications"]
    assert not any("[Assigned]" in n["title"] for n in admin_notifs_after)

    login_as(client_ctx, "tester", "tester123")
    tester_notifs_after = client_ctx.get(f"/api/notifications?project_id={proj_a['id']}").json()["notifications"]
    assert not any("[Assigned]" in n["title"] for n in tester_notifs_after)


def test_launch_burp_config_sync_and_dynamic_sse_membership(client_ctx: TestClient):
    import asyncio
    from app.services.live_bus import live_bus

    login_as(client_ctx, "admin", "admin123")
    users = client_ctx.get("/api/users").json()["users"]
    tester_id = next(u["id"] for u in users if u["username"] == "tester")
    dev1_id = next(u["id"] for u in users if u["username"] == "dev1")

    # Simulate tester already connected to SSE before Admin creates new project
    async def subscribe_tester():
        return live_bus.subscribe("PENTESTER", tester_id, {1})

    sub_tester = None

    async def run_check():
        nonlocal sub_tester
        sub_tester = live_bus.subscribe("PENTESTER", tester_id, {1})

    asyncio.run(run_check())
    try:
        create_res = client_ctx.post(
            "/api/projects",
            json={
                "slug": "htb-demo",
                "name": "HTB Demo Project",
                "description": "Auto-sync Burp target",
                "allowed_hosts": ["10.10.10.10:8080"],
                "default_environment": "Local",
                "default_build_version": "v2.0",
            },
        )
        assert create_res.status_code == 201, create_res.text
        proj = create_res.json()["project"]
        pid = proj["id"]
        assert proj["default_environment"] == "Local"
        assert proj["default_build_version"] == "v2.0"

        mem_res = client_ctx.put(
            f"/api/projects/{pid}/members",
            json={"user_ids": [tester_id, dev1_id]},
        )
        assert mem_res.status_code == 200
        assert pid in (sub_tester.allowed_project_ids or set())

        # Tester calls launch-burp without manual config
        login_as(client_ctx, "tester", "tester123")
        launch_res = client_ctx.post(f"/api/projects/{pid}/launch-burp")
        assert launch_res.status_code == 200, launch_res.text
        ldata = launch_res.json()
        assert ldata["ok"] is True
        assert ldata["synced"] is True
        assert ldata["project_slug"] == "htb-demo"
        assert ldata["environment"] == "Local"
        assert ldata["build_version"] == "v2.0"

        cfg_text = Path(os.environ["PT_ASSISTANT_CONFIG_PATH"]).read_text(encoding="utf-8")
        assert "projectSlug=htb-demo" in cfg_text
        assert f"apiKey={create_res.json()['api_key']}" in cfg_text
        assert "environment=Local" in cfg_text
        assert "buildVersion=v2.0" in cfg_text
        assert "liveSyncEnabled=true" in cfg_text

        # Developer cannot invoke launch-burp
        login_as(client_ctx, "dev1", "dev123")
        assert client_ctx.post(f"/api/projects/{pid}/launch-burp").status_code == 403
    finally:
        if sub_tester is not None:
            live_bus.unsubscribe(sub_tester)


@pytest.fixture()
def project_api(client_ctx):
    login_as(client_ctx, "admin", "admin123")
    project = get_seed_project(client_ctx)
    return project["id"], {"X-API-Key": project["api_key"]}


def test_host_scope_all_payload_sources(client_ctx, project_api):
    _, headers = project_api
    api = lambda path, data: client_ctx.post("/api/runs" + path, headers=headers, json=data)
    good, outside = "127.0.0.1:8090", "other.invalid"
    body = {"build_version": "1", "hosts": [good]}
    for update in ({"hosts": [good, outside]}, {"clusters": [make_cluster(host=outside)]},
                   {"scanned_targets": [outside + "|GET /|id|URL"]}):
        assert api("", {**body, **update}).status_code == 403
    assert api("/start", {**body, "planned_targets": [outside + "|GET /|id|URL"]}).status_code == 403
    rid = api("/start", body).json()["run_id"]
    for action in ("events", "finish"):
        assert api(f"/{rid}/{action}", {"clusters": [make_cluster(host=outside)]}).status_code == 403


def test_stopped_diff_and_terminal_run(client_ctx, project_api):
    _, headers = project_api
    client_ctx.post("/api/runs", headers=headers, json={"build_version": "1", "clusters": [make_cluster()]})
    rid = client_ctx.post("/api/runs/start", headers=headers, json={"build_version": "2"}).json()["run_id"]
    base = f"/api/runs/{rid}"
    result = client_ctx.post(base + "/finish", headers=headers, json={
        "stopped_by_user": True, "scanned_targets": ["127.0.0.1:8090|GET /viewer.php|doc|URL"]
    }).json()
    assert result["diff_summary"]["not_tested"] == 1 and result["auto_resolved_count"] == 0
    assert result["release_gate"]["status"] == "BLOCKED"
    for action in ("/finish", "/events"):
        assert client_ctx.post(base + action, headers=headers, json={}).status_code == 409


def test_developer_report_excludes_private_diff_and_blockers(client_ctx, project_api):
    pid, headers = project_api
    for build in ("1", "2"):
        client_ctx.post("/api/runs", headers=headers, json={"build_version": build, "clusters": [make_cluster()]})
    login_as(client_ctx, "dev1", "dev123")
    report = client_ctx.get(f"/api/projects/{pid}/report?format=json").json()
    assert report["diff_with_previous"] is None
    assert "scanned_targets_json" not in report["selected_run"]
    assert report["release_gate"]["blocking_tickets"] == []
    assert "viewer.php" not in json.dumps(report)


def test_assignment_and_revoked_notification_access(client_ctx, project_api):
    pid, headers = project_api
    client_ctx.post("/api/runs", headers=headers, json={"build_version": "1", "clusters": [make_cluster()]})
    url = "/api/tickets/1/triage"
    users = {u["username"]: u["id"] for u in client_ctx.get("/api/users").json()["users"]}
    assign = {"status": "ASSIGNED", "assignee_user_id": users["dev1"]}
    assert client_ctx.patch(url, json={**assign, "assignee_user_id": users["tester"]}).status_code == 422
    login_as(client_ctx, "tester", "tester123")
    assert client_ctx.patch(url, json=assign).status_code == 403
    login_as(client_ctx, "admin", "admin123")
    assert client_ctx.patch(url, json=assign).status_code == 200
    login_as(client_ctx, "dev1", "dev123")
    nid = client_ctx.get("/api/notifications").json()["notifications"][0]["id"]
    login_as(client_ctx, "admin", "admin123")
    client_ctx.put(f"/api/projects/{pid}/members", json={"user_ids": []})
    login_as(client_ctx, "dev1", "dev123")
    assert client_ctx.get("/api/notifications").json()["notifications"] == []
    assert client_ctx.delete(f"/api/notifications/{nid}").status_code == 403
    assert client_ctx.delete("/api/notifications").json()["deleted_count"] == 0


def test_session_origin_and_properties(client_ctx, project_api):
    pid, _ = project_api
    assert client_ctx.post("/api/auth/logout", headers={"Origin": "http://other.invalid"}).status_code == 403
    cfg = Path(os.environ["PT_ASSISTANT_CONFIG_PATH"])
    cfg.write_text("includeLowTier=true\ncustom=giữ lại\nprojectSlug=old\n", encoding="utf-8")
    res = client_ctx.post(f"/api/projects/{pid}/launch-burp", headers={"Host": "other.invalid"})
    assert res.status_code == 200
    content = cfg.read_text(encoding="utf-8")
    assert "other.invalid" not in content and "custom=giữ lại" in content
    assert "includeLowTier=true" in content and content.count("projectSlug=") == 1
    assert cfg.stat().st_mode & 0o077 == 0


def test_ticket_html_encodes_raw_evidence(client_ctx, project_api):
    _, headers = project_api
    raw = "</pre><i>raw & evidence</i>"
    client_ctx.post("/api/runs", headers=headers, json={"build_version": "1", "clusters": [make_cluster(raw_response=raw)]})
    html = client_ctx.get("/api/tickets/1/report?format=html").text
    assert raw not in html and "&lt;/pre&gt;&lt;i&gt;raw &amp; evidence" in html


def test_remove_rule_restores_findings(client_ctx, project_api):
    pid, headers = project_api
    client_ctx.post("/api/runs", headers=headers, json={"build_version": "1", "clusters": [make_cluster()]})
    client_ctx.patch("/api/tickets/1/triage", json={"status": "FALSE_POSITIVE"})
    assert client_ctx.delete("/api/suppressions/1").status_code == 200
    assert client_ctx.get("/api/tickets/1").json()["ticket"]["status"] == "NEW_TRIAGE"
    assert not client_ctx.get(f"/api/projects/{pid}/runs/1/findings").json()["findings"][0]["suppressed_by_fp"]
    assert client_ctx.get(f"/api/projects/{pid}/release-gate").json()["status"] == "BLOCKED"


def test_digest_single_delivery_and_no_repeat_on_edit(client_ctx, project_api):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import closing
    from app.database import open_connection
    from app.services.notifier import trigger_periodic_digest

    pid, headers = project_api
    client_ctx.post("/api/runs", headers=headers, json={"build_version": "1", "clusters": [make_cluster()]})
    client_ctx.patch("/api/tickets/1/triage", json={"status": "VERIFIED_FIXED"})

    def digest(_):
        with closing(open_connection()) as conn:
            return trigger_periodic_digest(conn, pid)["triggered"]

    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(digest, range(2))) == 1
    client_ctx.patch("/api/tickets/1/triage", json={"triage_note": "Đã xem"})
    assert not digest(0)


@pytest.mark.parametrize("live", [False, True])
def test_confirmed_retest_ignores_notable_noise(client_ctx, project_api, live):
    pid, headers = project_api
    users = client_ctx.get("/api/users").json()["users"]
    dev = next(u["id"] for u in users if u["username"] == "dev1")
    target = "127.0.0.1:8090|GET /viewer.php|doc|URL"

    def push(build, clusters):
        response = client_ctx.post("/api/runs", headers=headers, json={
            "build_version": build, "scanned_targets": [target], "clusters": clusters,
        })
        assert response.status_code == 200, response.text
        return response.json()

    push("1", [make_cluster()])
    login_as(client_ctx, "tester", "tester123")
    ticket, = client_ctx.get(f"/api/projects/{pid}/tickets").json()["tickets"]
    assert ticket["sample_input"].endswith("/etc/passwd")
    url = f"/api/tickets/{ticket['id']}"
    assert client_ctx.patch(url + "/triage", json={"status": "OPEN", "clear_assignee": True}).status_code == 200
    assert client_ctx.patch(url + "/dev-status", json={}).status_code == 403
    login_as(client_ctx, "admin", "admin123")
    assigned = client_ctx.patch(url + "/triage", json={
        "cvss_score": 9.8, "assignee_user_id": dev, "status": "ASSIGNED",
    }).json()["ticket"]
    assert assigned["severity"] == "CRITICAL"
    login_as(client_ctx, "dev1", "dev123")
    assert client_ctx.patch(url + "/dev-status", json={}).json()["ticket"]["status"] == "FIXED_PENDING_RETEST"

    noise = [make_cluster(tier="NOTABLE", status_code=code, sample_input="noise",
                          observation="Anomaly", raw_response="") for code in (0, 503)]
    if live:
        rid = client_ctx.post("/api/runs/start", headers=headers, json={"build_version": "2"}).json()["run_id"]
        events = client_ctx.post(f"/api/runs/{rid}/events", headers=headers, json={"clusters": noise})
        assert events.json()["realtime_alerts_created"] == 0
        assert client_ctx.get(url).json()["ticket"]["status"] == "FIXED_PENDING_RETEST"
        result = client_ctx.post(f"/api/runs/{rid}/finish", headers=headers,
                                 json={"scanned_targets": [target]}).json()
    else:
        result = push("2", noise)
    assert result["auto_resolved_count"] == result["diff_summary"]["resolved"] == 1
    assert result["reopened_count"] == result["diff_summary"]["reopened"] == 0
    assert result["diff_summary"]["persistent"] == 0
    assert push("3", noise)["reopened_count"] == 0
    fixed = client_ctx.get(url).json()["ticket"]
    assert fixed["status"] == "VERIFIED_FIXED"
    assert fixed["sample_input"] == ticket["sample_input"]
    assert client_ctx.patch(url + "/dev-status", json={}).status_code == 409
    assert "[RE-OPENED]" not in client_ctx.get("/api/notifications").text
    real = push("4", [make_cluster()])
    assert real["reopened_count"] == real["diff_summary"]["reopened"] == 1
    assert "[RE-OPENED]" in client_ctx.get("/api/notifications").text


def test_transport_failures_do_not_create_or_keep_tickets(client_ctx, project_api):
    pid, headers = project_api
    def push(build, clusters):
        return client_ctx.post("/api/runs", headers=headers,
                               json={"build_version": build, "clusters": clusters}).json()

    noise = [make_cluster(status_code=0), make_cluster(tier="NOTABLE", status_code=-1)]
    assert push("1", noise)["diff_summary"]["new"] == 0
    assert client_ctx.get(f"/api/projects/{pid}/tickets").json()["tickets"] == []
    notable = [make_cluster(tier="NOTABLE")]
    push("2", notable)
    assert push("3", notable)["diff_summary"]["persistent"] == 1
    assert push("4", noise)["auto_resolved_count"] == 1
    assert push("5", noise)["reopened_count"] == 0
    assert push("6", notable)["reopened_count"] == 1


def test_unassigned_retest_history_stays_private(client_ctx, project_api):
    pid, headers = project_api
    target = "127.0.0.1:8090|GET /viewer.php|doc|URL"
    runs = []
    for build, clusters in enumerate(([make_cluster()], [], [make_cluster()])):
        result = client_ctx.post("/api/runs", headers=headers, json={
            "build_version": str(build), "scanned_targets": [target], "clusters": clusters,
        }).json()
        runs.append(result["run_id"])
    login_as(client_ctx, "tester", "tester123")
    ticket, = client_ctx.get(f"/api/projects/{pid}/tickets").json()["tickets"]
    assert ticket["status"] == "REOPENED"
    url = f"/api/tickets/{ticket['id']}"
    assert client_ctx.patch(url + "/triage", json={"status": "FIXED_PENDING_RETEST"}).status_code == 403
    login_as(client_ctx, "dev1", "dev123")
    assert client_ctx.get(url).status_code == client_ctx.get(url + "/report").status_code == 403
    assert client_ctx.get(f"/api/projects/{pid}/tickets").json()["tickets"] == []
    assert "viewer.php" not in client_ctx.get(f"/api/projects/{pid}/report?format=json").text
    diff = client_ctx.get(f"/api/projects/{pid}/diff?run_a={runs[1]}&run_b={runs[2]}").json()
    assert diff["counts"]["reopened"] == 0

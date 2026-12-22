import base64
import hashlib
import hmac
import json
import sqlite3
import time
from typing import Any

from fastapi import Depends, Header, HTTPException, Request, status

from .config import get_secret_key
from .database import get_db, hash_api_key

SESSION_COOKIE_NAME = "pt_session"
SESSION_TTL_SECONDS = 86400 * 7  # 7 ngày


def sign_session_token(user_id: int, username: str, role: str) -> str:
    payload = {
        "uid": user_id,
        "sub": username,
        "role": role,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(
        get_secret_key().encode("utf-8"),
        b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{b64}.{sig}"


def verify_session_token(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            get_secret_key().encode("utf-8"),
            b64.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def get_current_user(
    request: Request,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Vui lòng đăng nhập để tiếp tục.",
        )
    row = conn.execute(
        "SELECT id, username, display_name, role, created_at FROM users WHERE id = ?",
        (int(payload["uid"]),),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Phiên đăng nhập không còn hợp lệ.",
        )
    return dict(row)


def require_admin_lead(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user["role"] != "ADMIN_LEAD":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ Tech Lead / Security Lead (ADMIN_LEAD) mới có quyền thực hiện thao tác này.",
        )
    return user


def user_has_project_access(conn: sqlite3.Connection, project_id: int, user: dict[str, Any]) -> bool:
    if user["role"] == "ADMIN_LEAD":
        return True
    row = conn.execute(
        "SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?",
        (project_id, user["id"]),
    ).fetchone()
    return row is not None


def require_project_access(
    conn: sqlite3.Connection,
    project_id: int,
    user: dict[str, Any],
) -> dict[str, Any]:
    proj = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if proj is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dự án.")
    if not user_has_project_access(conn, project_id, user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không được phân quyền truy cập dự án này.",
        )
    return dict(proj)


def authenticate_project_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    if not x_api_key or not x_api_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiếu header X-API-Key của dự án.",
        )
    candidate_hash = hash_api_key(x_api_key.strip())
    rows = conn.execute("SELECT * FROM projects").fetchall()
    for row in rows:
        if hmac.compare_digest(row["api_key_hash"], candidate_hash):
            return dict(row)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="X-API-Key không hợp lệ hoặc đã bị thu hồi.",
    )

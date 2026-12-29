"""Authentication (Argon2 + optional Google OAuth + optional CF Access) and RBAC engine."""

import json
from typing import Any

from authlib.integrations.starlette_client import OAuth
from fastapi import HTTPException, Request

from app.config import (
    DEFAULT_PERMS,
    GOOGLE_AUTH_ENABLED,
    GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET,
    TRUST_CF_ACCESS_HEADER,
)
from app.db import get_conn, password_hasher

oauth = OAuth()
if GOOGLE_AUTH_ENABLED:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def verify_password(plain: str, hashed: str | None) -> bool:
    if not hashed or not plain:
        return False
    try:
        return password_hasher.verify(plain, hashed)
    except Exception:
        return False


def get_effective_perms(conn, user_id: int, group_perms_json: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (effective_perms, overrides_dict).

    Precedence: user_overrides -> groups.permissions_json -> DEFAULT_PERMS -> False
    """
    group_perms = dict(DEFAULT_PERMS)
    if group_perms_json:
        group_perms.update(json.loads(group_perms_json))

    effective = dict(group_perms)
    overrides: dict[str, Any] = {}

    rows = conn.execute(
        "SELECT perm_key, value_json FROM user_overrides WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    for r in rows:
        val = json.loads(r["value_json"])
        effective[r["perm_key"]] = val
        if group_perms.get(r["perm_key"]) != val:
            overrides[r["perm_key"]] = val

    return effective, overrides


def has_perm(user: dict[str, Any] | None, perm_key: str) -> Any:
    """Single guard used by every route and Jinja2 navigation check."""
    if not user:
        return False
    return user.get("perms", {}).get(perm_key, DEFAULT_PERMS.get(perm_key, False))


def _load_user_by_id(conn, user_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT u.id, u.email, u.display_name, u.group_id, u.is_active,
               g.name AS group_name, g.permissions_json
        FROM users u
        JOIN groups g ON g.id = u.group_id
        WHERE u.id = ? AND u.is_active = 1
        """,
        (user_id,),
    ).fetchone()
    if not row:
        return None
    user = dict(row)
    perms, overrides = get_effective_perms(conn, user["id"], user["permissions_json"])
    user["perms"] = perms
    user["overrides"] = overrides
    return user


def _load_user_by_email(conn, email: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT u.id, u.email, u.display_name, u.group_id, u.is_active,
               g.name AS group_name, g.permissions_json
        FROM users u
        JOIN groups g ON g.id = u.group_id
        WHERE u.email = ? AND u.is_active = 1
        """,
        (email.strip().lower(),),
    ).fetchone()
    if not row:
        return None
    user = dict(row)
    perms, overrides = get_effective_perms(conn, user["id"], user["permissions_json"])
    user["perms"] = perms
    user["overrides"] = overrides
    return user


def get_current_user(request: Request) -> dict[str, Any] | None:
    conn = get_conn()
    try:
        user_id = request.session.get("user_id")
        if user_id:
            user = _load_user_by_id(conn, int(user_id))
            if user:
                return user
            request.session.clear()

        if TRUST_CF_ACCESS_HEADER:
            cf_email = request.headers.get("Cf-Access-Authenticated-User-Email", "").strip().lower()
            if cf_email:
                user = _load_user_by_email(conn, cf_email)
                if user:
                    return user
        return None
    finally:
        conn.close()


def require_user(request: Request) -> dict[str, Any]:
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


def require_perm(request: Request, perm_key: str) -> dict[str, Any]:
    user = require_user(request)
    if not has_perm(user, perm_key):
        raise HTTPException(status_code=403, detail=f"Access denied: missing permission '{perm_key}'.")
    return user

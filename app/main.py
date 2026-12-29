"""FastAPI application — routes for all 5 pages, HTMX partials, and JSON APIs."""

import json
import re
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from app.ai_parser import parse_task_text, simplify_digest_for_founder
from app.auth import (
    get_current_user,
    get_effective_perms,
    has_perm,
    oauth,
    require_perm,
    require_user,
    verify_password,
)
from app.config import (
    AI_CONFIGURED,
    BUCKET_BADGE_CLASSES,
    DEFAULT_PERMS,
    FIELD_TYPES,
    GOOGLE_AUTH_ENABLED,
    HTTPS_ONLY,
    PERM_BUCKETS,
    SECRET_KEY,
    SMTP_CONFIGURED,
    STATUS_BADGE_CLASSES,
    STATUS_LABELS,
    STATUS_ORDER,
)
from app.db import get_conn, init_db, log_activity, password_hasher, utc_now
from app.digest import build_daily_digest, get_digest_config, save_digest_config, send_digest_email
from app.richtext import html_to_plain_text, sanitize_rich_html
from app.standup import parse_standup_notes
from app.rules import (
    RuleViolation,
    check_self_lockout,
    compute_days_late,
    compute_scorecard,
    count_urgent_tasks,
    find_duplicate_titles,
    get_workload_data,
    get_workload_task_detail,
    is_overdue,
    update_task_due_date,
    update_task_status,
)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Register template globals for clean Jinja2 rendering
templates.env.globals.update(
    STATUS_LABELS=STATUS_LABELS,
    STATUS_ORDER=STATUS_ORDER,
    STATUS_BADGE_CLASSES=STATUS_BADGE_CLASSES,
    BUCKET_BADGE_CLASSES=BUCKET_BADGE_CLASSES,
    FIELD_TYPES=FIELD_TYPES,
    PERM_BUCKETS=PERM_BUCKETS,
    has_perm=has_perm,
)
templates.env.filters["plain_note"] = html_to_plain_text


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Task Tracker", lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=HTTPS_ONLY,
)


def _load_lobs_tree(conn) -> list[dict[str, Any]]:
    lobs_rows = conn.execute(
        "SELECT id, name FROM lobs WHERE is_active = 1 ORDER BY sort_order ASC, name ASC"
    ).fetchall()
    sub_rows = conn.execute(
        "SELECT id, lob_id, name FROM sub_lobs WHERE is_active = 1 ORDER BY sort_order ASC, name ASC"
    ).fetchall()
    subs_by_lob: dict[int, list[dict[str, Any]]] = {}
    for s in sub_rows:
        subs_by_lob.setdefault(s["lob_id"], []).append(dict(s))
    return [{**dict(l), "sub_lobs": subs_by_lob.get(l["id"], [])} for l in lobs_rows]


def _load_active_fields(conn, quick_add_only: bool = False) -> list[dict[str, Any]]:
    sql = "SELECT * FROM field_definitions WHERE is_active = 1"
    if quick_add_only:
        sql += " AND show_on_quick_add = 1"
    sql += " ORDER BY sort_order ASC, id ASC"
    rows = conn.execute(sql).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        try:
            item["options"] = json.loads(item["options_json"] or "[]")
        except json.JSONDecodeError:
            item["options"] = []
        result.append(item)
    return result


def _parse_custom_fields(raw_json: str | None) -> dict[str, str]:
    if not raw_json:
        return {}
    try:
        data = json.loads(raw_json)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def _toast_html(message: str, kind: str = "success", status_code: int = 200, headers: dict | None = None) -> HTMLResponse:
    palette = {
        "success": "text-emerald-800 bg-emerald-50 border-emerald-200",
        "error": "text-rose-800 bg-rose-50 border-rose-200",
        "info": "text-indigo-800 bg-indigo-50 border-indigo-200",
    }
    cls = palette.get(kind, palette["info"])
    safe_msg = (
        message.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return HTMLResponse(
        f'<div class="text-xs font-medium rounded-xl border px-3.5 py-2.5 text-center shadow-sm {cls}">{safe_msg}</div>',
        status_code=status_code,
        headers=headers,
    )


def _slugify_key(label: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", label.strip().lower()).strip("_")
    return slug or "field"


def _wants_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request", "").lower() == "true"


# ---------------------------------------------------------------------------
# Auth Routes
# ---------------------------------------------------------------------------

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = ""):
    if get_current_user(request):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(
        request,
        "login.html",
        {"error": error, "google_enabled": GOOGLE_AUTH_ENABLED},
    )


@app.post("/login")
def login_submit(request: Request, email: str = Form(...), password: str = Form(...)):
    conn = get_conn()
    try:
        user = conn.execute(
            "SELECT id, email, password_hash, is_active FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
        if not user or not user["is_active"] or not verify_password(password, user["password_hash"]):
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": "Invalid email or password.", "google_enabled": GOOGLE_AUTH_ENABLED},
                status_code=401,
            )
        request.session["user_id"] = user["id"]
        # Redirect to first permitted page if home is disabled
        return RedirectResponse("/", status_code=303)
    finally:
        conn.close()


@app.get("/auth/google")
async def auth_google(request: Request):
    if not GOOGLE_AUTH_ENABLED:
        raise HTTPException(status_code=404, detail="Google Auth is not configured.")
    redirect_uri = request.url_for("auth_google_callback")
    return await oauth.google.authorize_redirect(request, redirect_uri)


@app.get("/auth/google/callback", name="auth_google_callback")
async def auth_google_callback(request: Request):
    if not GOOGLE_AUTH_ENABLED:
        raise HTTPException(status_code=404, detail="Google Auth is not configured.")
    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo")
    if not userinfo or not userinfo.get("email"):
        return RedirectResponse("/login?error=Google+login+failed", status_code=303)
    email = userinfo["email"].strip().lower()
    conn = get_conn()
    try:
        user = conn.execute(
            "SELECT id, is_active FROM users WHERE email = ?", (email,)
        ).fetchone()
        if not user or not user["is_active"]:
            return RedirectResponse(
                "/login?error=Account+not+invited+or+disabled.+Ask+your+admin.",
                status_code=303,
            )
        request.session["user_id"] = user["id"]
        return RedirectResponse("/", status_code=303)
    finally:
        conn.close()


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------------------------------------------------------------------------
# Page 1: / (Home — Minimal Expense-Tracker Task Input)
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def home_page(request: Request):
    user = require_perm(request, "page_home")
    conn = get_conn()
    try:
        users = conn.execute(
            "SELECT id, display_name FROM users WHERE is_active = 1 ORDER BY display_name"
        ).fetchall()
        custom_fields = _load_active_fields(conn, quick_add_only=True)
        lobs = [
            dict(l)
            for l in conn.execute(
                "SELECT id, name FROM lobs WHERE is_active = 1 ORDER BY sort_order ASC, name ASC"
            ).fetchall()
        ]
        urgent_count = count_urgent_tasks(conn, user["id"])
        return templates.TemplateResponse(
            request,
            "home.html",
            {
                "user": user,
                "perms": user["perms"],
                "users": [dict(u) for u in users],
                "custom_fields": custom_fields,
                "lobs": lobs,
                "urgent_count": urgent_count,
                "ai_ready": bool(AI_CONFIGURED and has_perm(user, "feature_ai_parse")),
                "active_nav": "home",
            },
        )
    finally:
        conn.close()


@app.get("/partials/urgent-badge", response_class=HTMLResponse)
def urgent_badge_partial(request: Request):
    user = require_user(request)
    conn = get_conn()
    try:
        urgent_count = count_urgent_tasks(conn, user["id"])
    finally:
        conn.close()
    if urgent_count <= 0:
        return HTMLResponse("")
    return HTMLResponse(
        f'<span class="px-1.5 min-w-[16px] h-4 inline-flex items-center justify-center text-[10px] font-bold bg-rose-500 text-white rounded-full ring-2 ring-white shadow-sm">{urgent_count}</span>'
    )


@app.get("/partials/sub-lobs", response_class=HTMLResponse)
def sub_lobs_partial(request: Request, lob_id: str = Query(default="")):
    require_user(request)
    if not lob_id:
        for k, v in request.query_params.items():
            if k.startswith("lob_id_") and v.isdigit():
                lob_id = v
                break
    sub_lobs: list[dict[str, Any]] = []
    if lob_id.isdigit():
        conn = get_conn()
        try:
            sub_lobs = [
                dict(s)
                for s in conn.execute(
                    """
                    SELECT id, name FROM sub_lobs
                    WHERE lob_id = ? AND is_active = 1
                    ORDER BY sort_order ASC, name ASC
                    """,
                    (int(lob_id),),
                ).fetchall()
            ]
        finally:
            conn.close()
    return templates.TemplateResponse(
        request,
        "partials/sub_lob_options.html",
        {"sub_lobs": sub_lobs, "has_lob": lob_id.isdigit()},
    )


@app.get("/partials/subtask-row", response_class=HTMLResponse)
def subtask_row_partial(request: Request):
    user = require_perm(request, "can_assign_others")
    conn = get_conn()
    try:
        users = [
            dict(u)
            for u in conn.execute(
                "SELECT id, display_name FROM users WHERE is_active = 1 ORDER BY display_name"
            ).fetchall()
        ]
    finally:
        conn.close()
    return templates.TemplateResponse(
        request,
        "partials/subtask_row.html",
        {"users": users, "current_user_id": user["id"]},
    )


@app.post("/tasks", response_class=HTMLResponse)
async def create_task(request: Request):
    user = require_perm(request, "page_home")
    form = await request.form()

    title = " ".join(str(form.get("title", "")).split())
    if not title:
        return _toast_html("Task title is required.", "error", status_code=400)

    due_date = str(form.get("due_date", "")).strip()
    if not due_date:
        return _toast_html("Due date is required.", "error", status_code=400)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_date):
        return _toast_html("Invalid due date format.", "error", status_code=400)

    status = str(form.get("status", "")).strip()
    if not status or status not in STATUS_LABELS:
        return _toast_html("Please select a status.", "error", status_code=400)
    if status == "done" and not has_perm(user, "can_approve_done"):
        status = "ready_for_review"

    note = str(form.get("note", "")).strip()
    link_url = str(form.get("link_url", "")).strip()
    if status == "blocked" and not note:
        return _toast_html("Add a short note explaining why the task is Blocked.", "error", status_code=400)

    # Owner assignment (only allowed with can_assign_others)
    owner_id = user["id"]
    if has_perm(user, "can_assign_others") and form.get("owner_id"):
        try:
            owner_id = int(str(form.get("owner_id")))
        except ValueError:
            owner_id = user["id"]

    # Optional LOB / Sub-LOB
    raw_lob = str(form.get("lob_id", "")).strip()
    raw_sub_lob = str(form.get("sub_lob_id", "")).strip()
    lob_id: int | None = int(raw_lob) if raw_lob.isdigit() else None
    sub_lob_id: int | None = int(raw_sub_lob) if raw_sub_lob.isdigit() else None

    # Collect quick-add custom fields
    custom_values: dict[str, str] = {}
    for k, v in form.items():
        if k.startswith("cf_"):
            val = str(v).strip()
            if val:
                custom_values[k[3:]] = val

    now = utc_now()
    submitted_at = now if status == "ready_for_review" else None
    completed_at = now if status == "done" else None

    conn = get_conn()
    try:
        # Validate owner exists
        owner_row = conn.execute("SELECT id FROM users WHERE id = ?", (owner_id,)).fetchone()
        if not owner_row:
            return _toast_html("Selected owner does not exist.", "error", status_code=400)

        # Enforce mandatory LOB when active LOBs exist
        active_lob_count = conn.execute("SELECT COUNT(*) AS c FROM lobs WHERE is_active = 1").fetchone()["c"]
        if active_lob_count > 0:
            if lob_id is None:
                return _toast_html("Please select a LOB.", "error", status_code=400)
            lob_row = conn.execute("SELECT id FROM lobs WHERE id = ? AND is_active = 1", (lob_id,)).fetchone()
            if not lob_row:
                return _toast_html("Please select a valid active LOB.", "error", status_code=400)

        if sub_lob_id is not None:
            sub_row = conn.execute(
                "SELECT id, lob_id FROM sub_lobs WHERE id = ? AND is_active = 1", (sub_lob_id,)
            ).fetchone()
            if not sub_row:
                sub_lob_id = None
            elif lob_id is not None and sub_row["lob_id"] != lob_id:
                sub_lob_id = None
            elif lob_id is None:
                lob_id = sub_row["lob_id"]

        cur = conn.execute(
            """
            INSERT INTO tasks (
                parent_id, title, owner_id, lob_id, sub_lob_id, status,
                original_due_date, current_due_date,
                note, link_url, custom_fields_json,
                submitted_for_review_at, completed_at,
                created_by, created_at, updated_at
            )
            VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                title,
                owner_id,
                lob_id,
                sub_lob_id,
                status,
                due_date,
                due_date,
                note,
                link_url,
                json.dumps(custom_values),
                submitted_at,
                completed_at,
                user["id"],
                now,
                now,
            ),
        )
        parent_id = cur.lastrowid
        log_activity(conn, parent_id, user["id"], "created", {"title": title, "due_date": due_date})

        # Optional multi-person subtasks
        sub_titles = form.getlist("sub_title")
        sub_owners = form.getlist("sub_owner_id")
        sub_dates = form.getlist("sub_due_date")
        sub_created = 0
        for s_title, s_owner, s_date in zip(sub_titles, sub_owners, sub_dates):
            clean_title = str(s_title).strip()
            if not clean_title:
                continue
            s_owner_id = user["id"]
            if s_owner and has_perm(user, "can_assign_others"):
                try:
                    s_owner_id = int(str(s_owner))
                except ValueError:
                    s_owner_id = user["id"]
            s_due = str(s_date).strip() or None
            if s_due and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s_due):
                s_due = None
            s_cur = conn.execute(
                """
                INSERT INTO tasks (
                    parent_id, title, owner_id, lob_id, sub_lob_id, status,
                    original_due_date, current_due_date,
                    note, link_url, custom_fields_json,
                    created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'todo', ?, ?, '', '', '{}', ?, ?, ?)
                """,
                (parent_id, clean_title, s_owner_id, lob_id, sub_lob_id, s_due, s_due, user["id"], now, now),
            )
            log_activity(conn, s_cur.lastrowid, user["id"], "created_subtask", {"parent_id": parent_id})
            sub_created += 1

        conn.commit()
    finally:
        conn.close()

    extra = f" (+{sub_created} subtask{'s' if sub_created != 1 else ''})" if sub_created else ""
    return _toast_html(
        f"Saved ✓{extra}",
        "success",
        headers={"HX-Trigger": "taskCreated"},
    )


# ---------------------------------------------------------------------------
# Duplicate Fuzzy Search (STRICT: title + generic status bucket only)
# ---------------------------------------------------------------------------

@app.get("/api/duplicates")
def duplicate_search(
    request: Request,
    title: str = Query(default=""),
    q: str = Query(default=""),
    format: str = Query(default="html"),
):
    user = require_user(request)
    if not has_perm(user, "feature_duplicate_search"):
        return JSONResponse([]) if format == "json" else HTMLResponse("")

    query_text = (title or q).strip()
    conn = get_conn()
    try:
        matches = find_duplicate_titles(conn, query_text, limit=6)
    finally:
        conn.close()

    if format == "json":
        return JSONResponse(matches)

    if not matches:
        return HTMLResponse("")
    return templates.TemplateResponse(
        request,
        "partials/duplicates.html",
        {"matches": matches},
    )


# ---------------------------------------------------------------------------
# Optional AI Quick-Input Parser (pre-fills form only)
# ---------------------------------------------------------------------------

@app.post("/api/ai-fill")
async def ai_fill(request: Request):
    require_perm(request, "feature_ai_parse")
    payload = await request.json()
    raw_text = str(payload.get("text", "")).strip()
    try:
        parsed = await parse_task_text(raw_text)
        return JSONResponse(parsed)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({"error": f"AI parse failed: {exc}"}, status_code=500)


# ---------------------------------------------------------------------------
# Page 2: /workload (My Tasks — Strictly Isolated + Shared Parent Siblings)
# ---------------------------------------------------------------------------

@app.get("/partials/workload-task/{task_id}", response_class=HTMLResponse)
def workload_task_modal(request: Request, task_id: int):
    user = require_perm(request, "page_workload")
    conn = get_conn()
    try:
        task = get_workload_task_detail(conn, user, task_id)
        if not task:
            raise HTTPException(status_code=404, detail="Task not found in your queue.")
        task["note"] = sanitize_rich_html(task.get("note"))
        task["custom_fields"] = _parse_custom_fields(task.get("custom_fields_json"))
        fields = _load_active_fields(conn)
        lobs_tree = _load_lobs_tree(conn)
        subs_by_lob = {l["id"]: l["sub_lobs"] for l in lobs_tree}
        users_list = [
            dict(u)
            for u in conn.execute(
                "SELECT id, display_name FROM users WHERE is_active = 1 ORDER BY display_name"
            ).fetchall()
        ]
        return templates.TemplateResponse(
            request,
            "partials/workload_task_modal.html",
            {
                "user": user,
                "perms": user["perms"],
                "t": task,
                "fields": fields,
                "lobs_list": lobs_tree,
                "subs_by_lob": subs_by_lob,
                "users_list": users_list,
            },
        )
    finally:
        conn.close()


@app.post("/workload/tasks/{task_id}/save", response_class=HTMLResponse)
async def workload_task_save(request: Request, task_id: int):
    user = require_perm(request, "page_workload")
    form = await request.form()
    conn = get_conn()
    try:
        _apply_full_task_edit(conn, user, task_id, form, require_owner_only=True)
        conn.commit()
    except RuleViolation as exc:
        conn.rollback()
        return _toast_html(exc.message, "error", status_code=exc.status_code)
    finally:
        conn.close()

    return _toast_html("Task saved ✓", "success", headers={"HX-Refresh": "true"})


@app.get("/workload", response_class=HTMLResponse)
def workload_page(request: Request):
    user = require_perm(request, "page_workload")
    conn = get_conn()
    try:
        groups = get_workload_data(conn, user)
        urgent_count = count_urgent_tasks(conn, user["id"])
        fields = _load_active_fields(conn)
        for items in groups.values():
            for item in items:
                item["custom_fields"] = _parse_custom_fields(item.get("custom_fields_json"))
        return templates.TemplateResponse(
            request,
            "workload.html",
            {
                "user": user,
                "perms": user["perms"],
                "groups": groups,
                "urgent_count": urgent_count,
                "fields": fields,
                "today_str": date.today().isoformat(),
                "active_nav": "workload",
            },
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Task Inline Updates (Status, One-Way Due Date Lock, Note/Link, Add Subtask)
# ---------------------------------------------------------------------------

@app.post("/tasks/{task_id}/status")
def task_status_update(
    request: Request,
    task_id: int,
    status: str = Form(...),
    note: str | None = Form(default=None),
    redirect_to: str = Form(default="/workload"),
):
    user = require_user(request)
    conn = get_conn()
    try:
        update_task_status(conn, user, task_id, status, note=note)
        conn.commit()
    except RuleViolation as exc:
        conn.rollback()
        if _wants_htmx(request):
            return _toast_html(exc.message, "error", status_code=exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    finally:
        conn.close()

    if _wants_htmx(request):
        return _toast_html(
            f"Updated → {STATUS_LABELS.get(status, status)}",
            "success",
            headers={"HX-Refresh": "true"},
        )
    return RedirectResponse(redirect_to or "/workload", status_code=303)


@app.post("/tasks/{task_id}/due-date")
def task_due_date_update(
    request: Request,
    task_id: int,
    due_date: str = Form(default=""),
    reason: str = Form(default=""),
    redirect_to: str = Form(default="/workload"),
):
    user = require_user(request)
    conn = get_conn()
    try:
        update_task_due_date(conn, user, task_id, due_date, reason=reason)
        conn.commit()
    except RuleViolation as exc:
        conn.rollback()
        if _wants_htmx(request):
            return _toast_html(exc.message, "error", status_code=exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    finally:
        conn.close()

    if _wants_htmx(request):
        return _toast_html("Due date saved ✓", "success", headers={"HX-Refresh": "true"})
    return RedirectResponse(redirect_to or "/workload", status_code=303)


@app.post("/tasks/{task_id}/note")
def task_note_update(
    request: Request,
    task_id: int,
    note: str = Form(default=""),
    link_url: str = Form(default=""),
    redirect_to: str = Form(default="/workload"),
):
    user = require_user(request)
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Task not found.")
        task = dict(row)
        is_owner = task["owner_id"] == user["id"]
        can_edit_any = has_perm(user, "scope_tasks") == "all" or has_perm(user, "can_approve_done")
        if not is_owner and not can_edit_any:
            raise HTTPException(status_code=403, detail="You can only edit your own tasks.")
        clean_note = sanitize_rich_html(note)
        if task["status"] == "blocked" and not html_to_plain_text(clean_note):
            raise HTTPException(status_code=400, detail="Blocked tasks require a note.")
        conn.execute(
            "UPDATE tasks SET note = ?, link_url = ?, updated_at = ? WHERE id = ?",
            (clean_note, link_url.strip(), utc_now(), task_id),
        )
        log_activity(conn, task_id, user["id"], "note_updated", {"note": clean_note[:100]})
        conn.commit()
    finally:
        conn.close()

    return RedirectResponse(redirect_to or "/workload", status_code=303)


@app.post("/tasks/{parent_id}/subtasks")
def add_subtask_to_parent(
    request: Request,
    parent_id: int,
    title: str = Form(...),
    owner_id: int = Form(...),
    due_date: str = Form(default=""),
    redirect_to: str = Form(default="/master"),
):
    user = require_perm(request, "can_assign_others")
    clean_title = title.strip()
    if not clean_title:
        raise HTTPException(status_code=400, detail="Subtask title required.")
    clean_due = due_date.strip() or None
    now = utc_now()
    conn = get_conn()
    try:
        parent = conn.execute("SELECT id, lob_id, sub_lob_id FROM tasks WHERE id = ?", (parent_id,)).fetchone()
        if not parent:
            raise HTTPException(status_code=404, detail="Parent task not found.")
        cur = conn.execute(
            """
            INSERT INTO tasks (
                parent_id, title, owner_id, lob_id, sub_lob_id, status,
                original_due_date, current_due_date,
                note, link_url, custom_fields_json,
                created_by, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, 'todo', ?, ?, '', '', '{}', ?, ?, ?)
            """,
            (parent_id, clean_title, owner_id, parent["lob_id"], parent["sub_lob_id"], clean_due, clean_due, user["id"], now, now),
        )
        log_activity(conn, cur.lastrowid, user["id"], "created_subtask", {"parent_id": parent_id})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse(redirect_to or "/master", status_code=303)


def _apply_full_task_edit(
    conn,
    user: dict[str, Any],
    task_id: int,
    form,
    *,
    require_owner_only: bool = False,
) -> None:
    row = conn.execute(
        """
        SELECT t.*, u.group_id AS owner_group_id
        FROM tasks t
        JOIN users u ON u.id = t.owner_id
        WHERE t.id = ?
        """,
        (task_id,),
    ).fetchone()
    if not row:
        raise RuleViolation("Task not found.", 404)
    task = dict(row)

    if require_owner_only:
        if task["owner_id"] != user["id"]:
            raise RuleViolation("You can only edit your own tasks.", 403)
    else:
        scope = has_perm(user, "scope_tasks")
        if scope == "own" and task["owner_id"] != user["id"]:
            raise RuleViolation("Out of your task scope.", 403)
        if scope == "group" and task["owner_group_id"] != user["group_id"]:
            raise RuleViolation("Out of your group scope.", 403)

    clean_title = " ".join(str(form.get("title", "")).split())
    if not clean_title:
        raise RuleViolation("Task title is required.", 400)

    new_owner_id = task["owner_id"]
    raw_owner = str(form.get("owner_id", "")).strip()
    if raw_owner.isdigit() and has_perm(user, "can_assign_others"):
        if conn.execute("SELECT 1 FROM users WHERE id = ?", (int(raw_owner),)).fetchone():
            new_owner_id = int(raw_owner)

    raw_lob = str(form.get("lob_id", "")).strip()
    raw_sub_lob = str(form.get("sub_lob_id", "")).strip()
    new_lob_id = int(raw_lob) if raw_lob.isdigit() else None
    new_sub_lob_id = int(raw_sub_lob) if raw_sub_lob.isdigit() else None
    active_lob_count = conn.execute("SELECT COUNT(*) AS c FROM lobs WHERE is_active = 1").fetchone()["c"]
    if active_lob_count > 0 and new_lob_id is None:
        raise RuleViolation("Please select a LOB.", 400)
    if new_sub_lob_id is not None:
        sub_row = conn.execute("SELECT lob_id FROM sub_lobs WHERE id = ?", (new_sub_lob_id,)).fetchone()
        if not sub_row or (new_lob_id is not None and sub_row["lob_id"] != new_lob_id):
            new_sub_lob_id = None

    raw_due = str(form.get("due_date", "")).strip() or None
    reason = str(form.get("reason", "")).strip()
    if raw_due != task["current_due_date"]:
        update_task_due_date(conn, user, task_id, raw_due, reason=reason)

    clean_note = sanitize_rich_html(str(form.get("note", "")))
    new_status = str(form.get("status", task["status"])).strip()
    if new_status != task["status"] or (new_status == "blocked" and not html_to_plain_text(clean_note)):
        update_task_status(conn, user, task_id, new_status, note=clean_note)

    # Merge custom fields if present in form
    existing_cf = _parse_custom_fields(task.get("custom_fields_json"))
    if form.get("has_custom_fields") == "1":
        active_fields = _load_active_fields(conn)
        updated_cf: dict[str, str] = {}
        for f in active_fields:
            k = f["key"]
            if f["field_type"] == "checkbox":
                if form.get(f"cf_{k}"):
                    updated_cf[k] = "yes"
            else:
                val = str(form.get(f"cf_{k}", "")).strip()
                if val:
                    updated_cf[k] = val
        existing_cf = updated_cf

    link_url = str(form.get("link_url", "")).strip()
    conn.execute(
        """
        UPDATE tasks
        SET title = ?, owner_id = ?, lob_id = ?, sub_lob_id = ?,
            note = ?, link_url = ?, custom_fields_json = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            clean_title,
            new_owner_id,
            new_lob_id,
            new_sub_lob_id,
            clean_note,
            link_url,
            json.dumps(existing_cf),
            utc_now(),
            task_id,
        ),
    )
    log_activity(conn, task_id, user["id"], "task_edited", {"title": clean_title[:80]})


@app.post("/tasks/{task_id}/edit")
async def task_full_edit(
    request: Request,
    task_id: int,
):
    user = require_perm(request, "page_master")
    form = await request.form()
    redirect_to = str(form.get("redirect_to", "/master")).strip() or "/master"
    conn = get_conn()
    try:
        _apply_full_task_edit(conn, user, task_id, form, require_owner_only=False)
        conn.commit()
    except RuleViolation as exc:
        conn.rollback()
        if _wants_htmx(request):
            return _toast_html(exc.message, "error", status_code=exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    finally:
        conn.close()

    if _wants_htmx(request):
        return _toast_html("Task updated ✓", "success", headers={"HX-Refresh": "true"})
    return RedirectResponse(redirect_to, status_code=303)


# ---------------------------------------------------------------------------
# Page 3: /master (Master Workspace with Sub-Pages)
# ---------------------------------------------------------------------------

@app.get("/master", response_class=HTMLResponse)
def master_page(
    request: Request,
    view: str = Query(default="all"),
    owner_id: str = Query(default=""),
    group_id: str = Query(default=""),
    lob_id: str = Query(default=""),
    status: str = Query(default=""),
    flag: str = Query(default=""),
    q: str = Query(default=""),
):
    user = require_perm(request, "page_master")
    if view not in ("all", "approvals", "late", "standup"):
        view = "all"
    if view == "standup" and not has_perm(user, "can_assign_others"):
        raise HTTPException(status_code=403, detail="Missing permission: can_assign_others")

    scope = has_perm(user, "scope_tasks")
    today = date.today()
    today_str = today.isoformat()

    conn = get_conn()
    try:
        scope_where = ["1=1"]
        scope_params: list[Any] = []
        if scope == "own":
            scope_where.append("t.owner_id = ?")
            scope_params.append(user["id"])
        elif scope == "group":
            scope_where.append("u.group_id = ?")
            scope_params.append(user["group_id"])

        # Sub-page tab badge counts across user's scope
        approvals_count = conn.execute(
            f"SELECT COUNT(*) AS c FROM tasks t JOIN users u ON u.id = t.owner_id WHERE {' AND '.join(scope_where)} AND t.status = 'ready_for_review'",
            scope_params,
        ).fetchone()["c"]
        late_count = conn.execute(
            f"""
            SELECT COUNT(*) AS c FROM tasks t
            JOIN users u ON u.id = t.owner_id
            WHERE {' AND '.join(scope_where)}
              AND (
                t.status = 'blocked'
                OR (t.status NOT IN ('done', 'ready_for_review') AND t.current_due_date IS NOT NULL AND t.current_due_date < ?)
              )
            """,
            [*scope_params, today_str],
        ).fetchone()["c"]

        where = list(scope_where)
        params = list(scope_params)

        if view == "approvals":
            where.append("t.status = 'ready_for_review'")
        elif view == "late":
            where.append(
                "(t.status = 'blocked' OR (t.status NOT IN ('done', 'ready_for_review') AND t.current_due_date IS NOT NULL AND t.current_due_date < ?))"
            )
            params.append(today_str)

        if owner_id.isdigit():
            where.append("t.owner_id = ?")
            params.append(int(owner_id))
        if group_id.isdigit():
            where.append("u.group_id = ?")
            params.append(int(group_id))
        if lob_id.isdigit():
            where.append("t.lob_id = ?")
            params.append(int(lob_id))
        if status and status in STATUS_LABELS:
            where.append("t.status = ?")
            params.append(status)
        if q.strip():
            where.append("t.title LIKE ?")
            params.append(f"%{q.strip()}%")
        if flag == "overdue":
            where.append("t.status NOT IN ('done', 'ready_for_review') AND t.current_due_date IS NOT NULL AND t.current_due_date < ?")
            params.append(today_str)
        elif flag == "no_date":
            where.append("t.current_due_date IS NULL AND t.status != 'done'")
        elif flag == "review":
            where.append("t.status = 'ready_for_review'")
        elif flag == "blocked":
            where.append("t.status = 'blocked'")
        elif flag == "extended":
            where.append("t.original_due_date IS NOT NULL AND t.current_due_date IS NOT NULL AND t.original_due_date != t.current_due_date")

        rows = conn.execute(
            f"""
            SELECT t.*, u.display_name AS owner_name, g.name AS owner_group,
                   p.title AS parent_title,
                   l.name AS lob_name, sl.name AS sub_lob_name
            FROM tasks t
            JOIN users u ON u.id = t.owner_id
            JOIN groups g ON g.id = u.group_id
            LEFT JOIN tasks p ON p.id = t.parent_id
            LEFT JOIN lobs l ON l.id = t.lob_id
            LEFT JOIN sub_lobs sl ON sl.id = t.sub_lob_id
            WHERE {' AND '.join(where)}
            ORDER BY
                CASE t.status
                    WHEN 'blocked' THEN 0
                    WHEN 'ready_for_review' THEN 1
                    WHEN 'in_progress' THEN 2
                    WHEN 'todo' THEN 3
                    WHEN 'done' THEN 4
                    ELSE 5
                END,
                CASE WHEN t.current_due_date IS NULL THEN 1 ELSE 0 END,
                t.current_due_date ASC,
                t.id DESC
            """,
            params,
        ).fetchall()

        # Fetch recent deadline changes per task
        dc_rows = conn.execute(
            """
            SELECT dc.*, u.display_name AS changed_by_name
            FROM deadline_changes dc
            JOIN users u ON u.id = dc.changed_by
            ORDER BY dc.id DESC
            """
        ).fetchall()
        dc_by_task: dict[int, list[dict[str, Any]]] = {}
        for dc in dc_rows:
            dc_by_task.setdefault(dc["task_id"], []).append(dict(dc))

        tasks = []
        subtasks_by_parent: dict[int, list[dict[str, Any]]] = {}
        task_ids = set()
        for r in rows:
            item = dict(r)
            item["days_late"] = compute_days_late(item, as_of=today)
            item["is_overdue"] = is_overdue(item, as_of=today)
            item["was_extended"] = bool(
                item["original_due_date"]
                and item["current_due_date"]
                and item["original_due_date"] != item["current_due_date"]
            )
            item["custom_fields"] = _parse_custom_fields(item.get("custom_fields_json"))
            item["deadline_history"] = dc_by_task.get(item["id"], [])
            tasks.append(item)
            task_ids.add(item["id"])

        # In Approvals / Late views show flat actionable list; in All view nest subtasks under parents
        if view == "all":
            top_tasks = []
            for item in tasks:
                if item["parent_id"] and item["parent_id"] in task_ids:
                    subtasks_by_parent.setdefault(item["parent_id"], []).append(item)
                else:
                    top_tasks.append(item)
            if flag == "shared":
                top_tasks = [t for t in top_tasks if t["id"] in subtasks_by_parent]
        else:
            top_tasks = tasks
            if view == "late":
                top_tasks.sort(key=lambda x: (-x["days_late"], 0 if x["status"] == "blocked" else 1))

        users_list = [
            dict(u)
            for u in conn.execute(
                """
                SELECT u.id, u.display_name, u.is_active, g.name AS group_name
                FROM users u JOIN groups g ON g.id = u.group_id
                ORDER BY u.is_active DESC, u.display_name
                """
            ).fetchall()
        ]
        groups_list = [
            dict(g)
            for g in conn.execute("SELECT id, name FROM groups ORDER BY name").fetchall()
        ]
        lobs_tree = _load_lobs_tree(conn)
        subs_by_lob = {l["id"]: l["sub_lobs"] for l in lobs_tree}
        fields = _load_active_fields(conn)
        urgent_count = count_urgent_tasks(conn, user["id"])

        summary = {
            "total": len(tasks),
            "overdue": sum(1 for t in tasks if t["is_overdue"]),
            "blocked": sum(1 for t in tasks if t["status"] == "blocked"),
            "review": sum(1 for t in tasks if t["status"] == "ready_for_review"),
            "no_date": sum(1 for t in tasks if not t["current_due_date"] and t["status"] != "done"),
        }

        return templates.TemplateResponse(
            request,
            "master.html",
            {
                "user": user,
                "perms": user["perms"],
                "scope": scope,
                "view": view,
                "badge_counts": {"approvals": approvals_count, "late": late_count},
                "tasks": top_tasks,
                "subtasks_by_parent": subtasks_by_parent,
                "users_list": users_list,
                "groups_list": groups_list,
                "lobs_list": lobs_tree,
                "subs_by_lob": subs_by_lob,
                "fields": fields,
                "summary": summary,
                "urgent_count": urgent_count,
                "ai_ready": bool(AI_CONFIGURED and has_perm(user, "feature_ai_parse")),
                "filters": {
                    "owner_id": owner_id,
                    "group_id": group_id,
                    "lob_id": lob_id,
                    "status": status,
                    "flag": flag,
                    "q": q,
                },
                "active_nav": "master",
            },
        )
    finally:
        conn.close()


@app.post("/master/standup/parse", response_class=HTMLResponse)
async def standup_parse_route(request: Request):
    user = require_perm(request, "page_master")
    if not has_perm(user, "can_assign_others"):
        raise HTTPException(status_code=403, detail="Missing permission: can_assign_others")
    form = await request.form()
    raw_notes = str(form.get("notes", "")).strip()
    if not raw_notes:
        return _toast_html("Paste or type your standup notes first.", "error", status_code=400)

    conn = get_conn()
    try:
        active_users = [
            dict(u)
            for u in conn.execute(
                """
                SELECT u.id, u.display_name, g.name AS group_name
                FROM users u JOIN groups g ON g.id = u.group_id
                WHERE u.is_active = 1
                ORDER BY u.display_name
                """
            ).fetchall()
        ]
        lobs_tree = _load_lobs_tree(conn)
        subs_by_lob = {l["id"]: l["sub_lobs"] for l in lobs_tree}
    finally:
        conn.close()

    drafts, mode = await parse_standup_notes(raw_notes, active_users, lobs_tree, default_owner_id=user["id"])
    if not drafts:
        return _toast_html("No tasks found in those notes. Try one action item per line.", "error", status_code=400)

    return templates.TemplateResponse(
        request,
        "partials/standup_drafts.html",
        {
            "drafts": drafts,
            "mode": mode,
            "users_list": active_users,
            "lobs_list": lobs_tree,
            "subs_by_lob": subs_by_lob,
            "perms": user["perms"],
        },
    )


@app.post("/master/standup/commit", response_class=HTMLResponse)
async def standup_commit_route(request: Request):
    user = require_perm(request, "page_master")
    if not has_perm(user, "can_assign_others"):
        raise HTTPException(status_code=403, detail="Missing permission: can_assign_others")
    form = await request.form()
    try:
        row_count = int(str(form.get("row_count", "0")))
    except ValueError:
        row_count = 0

    conn = get_conn()
    created_items: list[tuple[int, str]] = []
    now = utc_now()
    try:
        active_lob_count = conn.execute("SELECT COUNT(*) AS c FROM lobs WHERE is_active = 1").fetchone()["c"]
        for i in range(row_count):
            if not form.get(f"include_{i}"):
                continue
            title = " ".join(str(form.get(f"title_{i}", "")).split())
            if not title:
                continue

            raw_owner = str(form.get(f"owner_id_{i}", "")).strip()
            owner_id = int(raw_owner) if raw_owner.isdigit() else user["id"]
            if not conn.execute("SELECT 1 FROM users WHERE id = ?", (owner_id,)).fetchone():
                owner_id = user["id"]

            raw_lob = str(form.get(f"lob_id_{i}", "")).strip()
            raw_sub = str(form.get(f"sub_lob_id_{i}", "")).strip()
            lob_id = int(raw_lob) if raw_lob.isdigit() else None
            sub_lob_id = int(raw_sub) if raw_sub.isdigit() else None

            if active_lob_count > 0 and (lob_id is None or not conn.execute("SELECT 1 FROM lobs WHERE id = ? AND is_active = 1", (lob_id,)).fetchone()):
                conn.rollback()
                return _toast_html(f"Task '{title}' requires a valid LOB.", "error", status_code=400)

            if sub_lob_id is not None:
                sr = conn.execute("SELECT lob_id FROM sub_lobs WHERE id = ? AND is_active = 1", (sub_lob_id,)).fetchone()
                if not sr or (lob_id is not None and sr["lob_id"] != lob_id):
                    sub_lob_id = None

            status = str(form.get(f"status_{i}", "todo")).strip()
            if status not in STATUS_LABELS:
                status = "todo"
            if status == "done" and not has_perm(user, "can_approve_done"):
                status = "ready_for_review"

            note = str(form.get(f"note_{i}", "")).strip()
            if status == "blocked" and not note:
                note = "Blocked — see standup notes"

            due_date = str(form.get(f"due_date_{i}", "")).strip() or None
            if due_date and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_date):
                due_date = None

            link_url = str(form.get(f"link_url_{i}", "")).strip()
            submitted_at = now if status == "ready_for_review" else None
            completed_at = now if status == "done" else None

            cur = conn.execute(
                """
                INSERT INTO tasks (
                    parent_id, title, owner_id, lob_id, sub_lob_id, status,
                    original_due_date, current_due_date,
                    note, link_url, custom_fields_json,
                    submitted_for_review_at, completed_at,
                    created_by, created_at, updated_at
                )
                VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?, ?, ?)
                """,
                (title, owner_id, lob_id, sub_lob_id, status, due_date, due_date, note, link_url, submitted_at, completed_at, user["id"], now, now),
            )
            tid = cur.lastrowid
            log_activity(conn, tid, user["id"], "standup_delegated", {"title": title[:80], "owner_id": owner_id})
            created_items.append((tid, title))

        if not created_items:
            conn.rollback()
            return _toast_html("Select at least one task to create.", "error", status_code=400)
        conn.commit()
    finally:
        conn.close()

    count = len(created_items)
    return HTMLResponse(
        f'<div class="rounded-2xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs font-medium text-emerald-800 flex flex-wrap items-center justify-between gap-2">'
        f'<span>Created &amp; delegated <strong>{count}</strong> standup task{"s" if count != 1 else ""} ✓</span>'
        f'<a href="/master?view=all" class="font-semibold underline text-emerald-900">View on All Tasks →</a>'
        f'</div>'
    )


# ---------------------------------------------------------------------------
# Page 4: /scorecard (People & Accountability Metrics)
# ---------------------------------------------------------------------------

@app.get("/scorecard", response_class=HTMLResponse)
def scorecard_page(request: Request):
    user = require_perm(request, "page_scorecard")
    conn = get_conn()
    try:
        rows = compute_scorecard(conn)
        urgent_count = count_urgent_tasks(conn, user["id"])
        totals = {
            "assigned": sum(r["total"] for r in rows),
            "completed": sum(r["completed"] for r in rows),
            "overdue_now": sum(r["overdue_now"] for r in rows),
            "missed": sum(r["missed"] for r in rows),
            "days_late": sum(r["total_days_late"] for r in rows),
            "extensions": sum(r["extensions"] for r in rows),
        }
        return templates.TemplateResponse(
            request,
            "scorecard.html",
            {
                "user": user,
                "perms": user["perms"],
                "rows": rows,
                "totals": totals,
                "urgent_count": urgent_count,
                "active_nav": "scorecard",
            },
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Page 5: /admin (Settings & Control — Users Switchboard, Groups, Fields, Log)
# ---------------------------------------------------------------------------

@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request, tab: str = Query(default="users"), msg: str = Query(default=""), err: str = Query(default="")):
    user = require_perm(request, "page_admin")
    conn = get_conn()
    try:
        groups = []
        for g in conn.execute("SELECT * FROM groups ORDER BY id ASC").fetchall():
            gd = dict(g)
            gd["perms"] = {**DEFAULT_PERMS, **json.loads(g["permissions_json"] or "{}")}
            groups.append(gd)

        users_rows = conn.execute(
            """
            SELECT u.id, u.email, u.display_name, u.group_id, u.is_active, u.created_at,
                   g.name AS group_name, g.permissions_json
            FROM users u
            JOIN groups g ON g.id = u.group_id
            ORDER BY u.is_active DESC, u.display_name ASC
            """
        ).fetchall()
        users = []
        for r in users_rows:
            ud = dict(r)
            eff, ovr = get_effective_perms(conn, ud["id"], ud["permissions_json"])
            ud["perms"] = eff
            ud["override_count"] = len(ovr)
            users.append(ud)

        fields = []
        for f in conn.execute("SELECT * FROM field_definitions ORDER BY sort_order ASC, id ASC").fetchall():
            fd = dict(f)
            fd["options"] = json.loads(f["options_json"] or "[]")
            fields.append(fd)

        lobs_rows = conn.execute("SELECT * FROM lobs ORDER BY sort_order ASC, name ASC").fetchall()
        sub_rows = conn.execute("SELECT * FROM sub_lobs ORDER BY sort_order ASC, name ASC").fetchall()
        subs_by_lob: dict[int, list[dict[str, Any]]] = {}
        for s in sub_rows:
            subs_by_lob.setdefault(s["lob_id"], []).append(dict(s))
        lobs = [{**dict(l), "sub_lobs": subs_by_lob.get(l["id"], [])} for l in lobs_rows]

        logs = [
            dict(l)
            for l in conn.execute(
                """
                SELECT a.*, u.display_name AS actor_name, t.title AS task_title
                FROM activity_log a
                LEFT JOIN users u ON u.id = a.user_id
                LEFT JOIN tasks t ON t.id = a.task_id
                ORDER BY a.id DESC
                LIMIT 60
                """
            ).fetchall()
        ]

        urgent_count = count_urgent_tasks(conn, user["id"])
        digest_config = get_digest_config(conn)
        return templates.TemplateResponse(
            request,
            "admin.html",
            {
                "user": user,
                "perms": user["perms"],
                "tab": tab,
                "msg": msg,
                "err": err,
                "groups": groups,
                "users": users,
                "fields": fields,
                "lobs": lobs,
                "logs": logs,
                "digest_config": digest_config,
                "smtp_configured": SMTP_CONFIGURED,
                "urgent_count": urgent_count,
                "active_nav": "admin",
            },
        )
    finally:
        conn.close()


@app.post("/admin/users")
def admin_create_user(
    request: Request,
    display_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    group_id: int = Form(...),
):
    admin = require_perm(request, "page_admin")
    clean_email = email.strip().lower()
    clean_name = display_name.strip()
    if not clean_email or not clean_name or len(password) < 4:
        return RedirectResponse("/admin?tab=users&err=Name,+email,+and+4%2B+char+password+required.", status_code=303)
    conn = get_conn()
    try:
        exists = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
        if exists:
            return RedirectResponse("/admin?tab=users&err=Email+already+exists.", status_code=303)
        conn.execute(
            """
            INSERT INTO users (email, display_name, password_hash, group_id, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (clean_email, clean_name, password_hasher.hash(password), group_id, utc_now()),
        )
        log_activity(conn, None, admin["id"], "user_created", {"email": clean_email, "group_id": group_id})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=users&msg=User+added.", status_code=303)


@app.post("/admin/users/{target_id}/toggle-active")
def admin_toggle_user_active(request: Request, target_id: int):
    admin = require_perm(request, "page_admin")
    conn = get_conn()
    try:
        row = conn.execute("SELECT id, is_active, display_name FROM users WHERE id = ?", (target_id,)).fetchone()
        if not row:
            return RedirectResponse("/admin?tab=users&err=User+not+found.", status_code=303)
        new_active = not bool(row["is_active"])
        try:
            check_self_lockout(admin["id"], target_id, new_is_active=new_active)
        except RuleViolation as exc:
            return RedirectResponse(f"/admin?tab=users&err={exc.message.replace(' ', '+')}", status_code=303)
        conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if new_active else 0, target_id))
        log_activity(conn, None, admin["id"], "user_active_toggled", {"target": row["display_name"], "active": new_active})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=users&msg=Account+status+updated.", status_code=303)


@app.post("/admin/users/{target_id}/group")
def admin_change_user_group(request: Request, target_id: int, group_id: int = Form(...)):
    admin = require_perm(request, "page_admin")
    conn = get_conn()
    try:
        grp = conn.execute("SELECT id, name, permissions_json FROM groups WHERE id = ?", (group_id,)).fetchone()
        if not grp:
            return RedirectResponse("/admin?tab=users&err=Group+not+found.", status_code=303)
        if admin["id"] == target_id:
            grp_perms = {**DEFAULT_PERMS, **json.loads(grp["permissions_json"] or "{}")}
            eff_after, _ = get_effective_perms(conn, target_id, grp["permissions_json"])
            if not eff_after.get("page_admin", grp_perms.get("page_admin")):
                return RedirectResponse("/admin?tab=users&err=Cannot+move+yourself+to+a+group+without+/admin+access.", status_code=303)
        conn.execute("UPDATE users SET group_id = ? WHERE id = ?", (group_id, target_id))
        log_activity(conn, None, admin["id"], "user_group_changed", {"user_id": target_id, "group": grp["name"]})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=users&msg=Group+preset+updated.", status_code=303)


@app.get("/admin/users/{target_id}/switchboard", response_class=HTMLResponse)
def admin_user_switchboard(request: Request, target_id: int):
    require_perm(request, "page_admin")
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT u.id, u.email, u.display_name, u.group_id, u.is_active,
                   g.name AS group_name, g.permissions_json
            FROM users u
            JOIN groups g ON g.id = u.group_id
            WHERE u.id = ?
            """,
            (target_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        target = dict(row)
        group_perms = {**DEFAULT_PERMS, **json.loads(target["permissions_json"] or "{}")}
        eff, overrides = get_effective_perms(conn, target_id, target["permissions_json"])
        groups = [dict(g) for g in conn.execute("SELECT id, name FROM groups ORDER BY name").fetchall()]
        return templates.TemplateResponse(
            request,
            "partials/user_switchboard.html",
            {
                "target": target,
                "group_perms": group_perms,
                "eff": eff,
                "overrides": overrides,
                "groups": groups,
            },
        )
    finally:
        conn.close()


@app.post("/admin/users/{target_id}/overrides")
async def admin_save_user_overrides(request: Request, target_id: int):
    admin = require_perm(request, "page_admin")
    form = await request.form()
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT u.id, g.permissions_json, g.name AS group_name
            FROM users u
            JOIN groups g ON g.id = u.group_id
            WHERE u.id = ?
            """,
            (target_id,),
        ).fetchone()
        if not row:
            return RedirectResponse("/admin?tab=users&err=User+not+found.", status_code=303)

        group_perms = {**DEFAULT_PERMS, **json.loads(row["permissions_json"] or "{}")}
        new_overrides: list[tuple[str, Any]] = []

        for bucket in PERM_BUCKETS:
            for item in bucket["items"]:
                key = item["key"]
                if item["type"] == "bool":
                    val: Any = str(form.get(f"perm_{key}", "")).lower() in ("1", "true", "on", "yes")
                else:
                    val = str(form.get(f"perm_{key}", group_perms.get(key, DEFAULT_PERMS.get(key))))
                if key == "page_admin":
                    try:
                        check_self_lockout(admin["id"], target_id, new_page_admin=bool(val))
                    except RuleViolation as exc:
                        return RedirectResponse(f"/admin?tab=users&err={exc.message.replace(' ', '+')}", status_code=303)
                if val != group_perms.get(key):
                    new_overrides.append((key, val))

        conn.execute("DELETE FROM user_overrides WHERE user_id = ?", (target_id,))
        for key, val in new_overrides:
            conn.execute(
                "INSERT INTO user_overrides (user_id, perm_key, value_json) VALUES (?, ?, ?)",
                (target_id, key, json.dumps(val)),
            )
        log_activity(
            conn,
            None,
            admin["id"],
            "user_overrides_saved",
            {"target_id": target_id, "override_count": len(new_overrides)},
        )
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=users&msg=Permissions+updated.", status_code=303)


@app.post("/admin/users/{target_id}/overrides/reset")
def admin_reset_user_overrides(request: Request, target_id: int):
    admin = require_perm(request, "page_admin")
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT u.id, g.permissions_json
            FROM users u JOIN groups g ON g.id = u.group_id
            WHERE u.id = ?
            """,
            (target_id,),
        ).fetchone()
        if not row:
            return RedirectResponse("/admin?tab=users&err=User+not+found.", status_code=303)
        group_perms = {**DEFAULT_PERMS, **json.loads(row["permissions_json"] or "{}")}
        try:
            check_self_lockout(admin["id"], target_id, new_page_admin=bool(group_perms.get("page_admin")))
        except RuleViolation as exc:
            return RedirectResponse(f"/admin?tab=users&err={exc.message.replace(' ', '+')}", status_code=303)

        conn.execute("DELETE FROM user_overrides WHERE user_id = ?", (target_id,))
        log_activity(conn, None, admin["id"], "user_overrides_reset", {"target_id": target_id})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=users&msg=Reset+to+group+default.", status_code=303)


@app.post("/admin/groups")
def admin_create_group(request: Request, name: str = Form(...)):
    admin = require_perm(request, "page_admin")
    clean = name.strip()
    if not clean:
        return RedirectResponse("/admin?tab=groups&err=Group+name+required.", status_code=303)
    conn = get_conn()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO groups (name, permissions_json) VALUES (?, ?)",
            (clean, json.dumps(DEFAULT_PERMS)),
        )
        log_activity(conn, None, admin["id"], "group_created", {"name": clean})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=groups&msg=Group+created.", status_code=303)


@app.post("/admin/groups/{group_id}")
async def admin_update_group(request: Request, group_id: int):
    admin = require_perm(request, "page_admin")
    form = await request.form()
    new_perms: dict[str, Any] = {}
    for bucket in PERM_BUCKETS:
        for item in bucket["items"]:
            key = item["key"]
            if item["type"] == "bool":
                new_perms[key] = str(form.get(f"perm_{key}", "")).lower() in ("1", "true", "on", "yes")
            else:
                new_perms[key] = str(form.get(f"perm_{key}", DEFAULT_PERMS.get(key)))

    conn = get_conn()
    try:
        if admin["group_id"] == group_id and not new_perms.get("page_admin"):
            return RedirectResponse(
                "/admin?tab=groups&err=Safety+lock:+cannot+revoke+/admin+from+your+own+group.",
                status_code=303,
            )
        conn.execute(
            "UPDATE groups SET permissions_json = ? WHERE id = ?",
            (json.dumps(new_perms), group_id),
        )
        log_activity(conn, None, admin["id"], "group_updated", {"group_id": group_id})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=groups&msg=Group+preset+saved.", status_code=303)


@app.post("/admin/fields")
def admin_create_field(
    request: Request,
    label: str = Form(...),
    field_type: str = Form("text"),
    options_csv: str = Form(""),
    show_on_quick_add: str = Form(""),
):
    admin = require_perm(request, "page_admin")
    if not has_perm(admin, "can_manage_fields"):
        raise HTTPException(status_code=403, detail="Missing permission: can_manage_fields")
    clean_label = label.strip()
    if not clean_label:
        return RedirectResponse("/admin?tab=fields&err=Field+label+is+required.", status_code=303)
    if field_type not in FIELD_TYPES:
        field_type = "text"
    opts = [o.strip() for o in options_csv.split(",") if o.strip()] if field_type == "dropdown" else []
    key = _slugify_key(clean_label)
    quick = 1 if show_on_quick_add.lower() in ("1", "true", "on", "yes") else 0

    conn = get_conn()
    try:
        base_key = key
        idx = 2
        while conn.execute("SELECT 1 FROM field_definitions WHERE key = ?", (key,)).fetchone():
            key = f"{base_key}_{idx}"
            idx += 1
        max_order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM field_definitions").fetchone()["m"]
        conn.execute(
            """
            INSERT INTO field_definitions (key, label, field_type, options_json, show_on_quick_add, is_active, sort_order)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (key, clean_label, field_type, json.dumps(opts), quick, max_order + 10),
        )
        log_activity(conn, None, admin["id"], "field_created", {"key": key, "label": clean_label})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=fields&msg=Custom+field+added.", status_code=303)


@app.post("/admin/fields/{field_id}/toggle")
def admin_toggle_field(
    request: Request,
    field_id: int,
    which: str = Form(...),
):
    admin = require_perm(request, "page_admin")
    if not has_perm(admin, "can_manage_fields"):
        raise HTTPException(status_code=403, detail="Missing permission: can_manage_fields")
    col = "is_active" if which == "active" else "show_on_quick_add"
    conn = get_conn()
    try:
        row = conn.execute(f"SELECT {col} FROM field_definitions WHERE id = ?", (field_id,)).fetchone()
        if not row:
            return RedirectResponse("/admin?tab=fields&err=Field+not+found.", status_code=303)
        new_val = 0 if row[col] else 1
        conn.execute(f"UPDATE field_definitions SET {col} = ? WHERE id = ?", (new_val, field_id))
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=fields&msg=Field+updated.", status_code=303)


@app.post("/admin/lobs")
def admin_create_lob(request: Request, name: str = Form(...)):
    admin = require_perm(request, "page_admin")
    clean = name.strip()
    if not clean:
        return RedirectResponse("/admin?tab=lobs&err=LOB+name+is+required.", status_code=303)
    conn = get_conn()
    try:
        exists = conn.execute("SELECT id FROM lobs WHERE LOWER(name) = LOWER(?)", (clean,)).fetchone()
        if exists:
            return RedirectResponse("/admin?tab=lobs&err=LOB+already+exists.", status_code=303)
        max_order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM lobs").fetchone()["m"]
        conn.execute(
            "INSERT INTO lobs (name, is_active, sort_order) VALUES (?, 1, ?)",
            (clean, max_order + 10),
        )
        log_activity(conn, None, admin["id"], "lob_created", {"name": clean})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=lobs&msg=LOB+added.", status_code=303)


@app.post("/admin/lobs/{lob_id}/toggle")
def admin_toggle_lob(request: Request, lob_id: int):
    require_perm(request, "page_admin")
    conn = get_conn()
    try:
        row = conn.execute("SELECT is_active FROM lobs WHERE id = ?", (lob_id,)).fetchone()
        if not row:
            return RedirectResponse("/admin?tab=lobs&err=LOB+not+found.", status_code=303)
        conn.execute("UPDATE lobs SET is_active = ? WHERE id = ?", (0 if row["is_active"] else 1, lob_id))
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=lobs&msg=LOB+updated.", status_code=303)


@app.post("/admin/lobs/{lob_id}/sub-lobs")
def admin_create_sub_lob(request: Request, lob_id: int, name: str = Form(...)):
    admin = require_perm(request, "page_admin")
    clean = name.strip()
    if not clean:
        return RedirectResponse("/admin?tab=lobs&err=Sub-LOB+name+is+required.", status_code=303)
    conn = get_conn()
    try:
        parent = conn.execute("SELECT id FROM lobs WHERE id = ?", (lob_id,)).fetchone()
        if not parent:
            return RedirectResponse("/admin?tab=lobs&err=LOB+not+found.", status_code=303)
        exists = conn.execute(
            "SELECT id FROM sub_lobs WHERE lob_id = ? AND LOWER(name) = LOWER(?)",
            (lob_id, clean),
        ).fetchone()
        if exists:
            return RedirectResponse("/admin?tab=lobs&err=Sub-LOB+already+exists+under+this+LOB.", status_code=303)
        max_order = conn.execute(
            "SELECT COALESCE(MAX(sort_order), 0) AS m FROM sub_lobs WHERE lob_id = ?", (lob_id,)
        ).fetchone()["m"]
        conn.execute(
            "INSERT INTO sub_lobs (lob_id, name, is_active, sort_order) VALUES (?, ?, 1, ?)",
            (lob_id, clean, max_order + 10),
        )
        log_activity(conn, None, admin["id"], "sub_lob_created", {"lob_id": lob_id, "name": clean})
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=lobs&msg=Sub-LOB+added.", status_code=303)


@app.post("/admin/sub-lobs/{sub_lob_id}/toggle")
def admin_toggle_sub_lob(request: Request, sub_lob_id: int):
    require_perm(request, "page_admin")
    conn = get_conn()
    try:
        row = conn.execute("SELECT is_active FROM sub_lobs WHERE id = ?", (sub_lob_id,)).fetchone()
        if not row:
            return RedirectResponse("/admin?tab=lobs&err=Sub-LOB+not+found.", status_code=303)
        conn.execute("UPDATE sub_lobs SET is_active = ? WHERE id = ?", (0 if row["is_active"] else 1, sub_lob_id))
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/admin?tab=lobs&msg=Sub-LOB+updated.", status_code=303)


# ---------------------------------------------------------------------------
# Page 6: /digest (Configurable Founder Daily Digest)
# ---------------------------------------------------------------------------

def _parse_digest_form_config(form) -> dict[str, Any]:
    def _b(key: str) -> bool:
        return str(form.get(key, "")).lower() in ("1", "true", "on", "yes")

    return {
        "recipient_email": str(form.get("recipient_email", "")).strip(),
        "subject_template": str(form.get("subject_template", "Daily Team Update — {date}")).strip() or "Daily Team Update — {date}",
        "include_done": _b("include_done"),
        "include_ready_for_review": _b("include_ready_for_review"),
        "include_in_progress": _b("include_in_progress"),
        "include_todo_due_today": _b("include_todo_due_today"),
        "include_blocked": _b("include_blocked"),
        "include_overdue": _b("include_overdue"),
        "group_by": str(form.get("group_by", "person")) if form.get("group_by") in ("person", "lob", "section") else "person",
        "format_style": str(form.get("format_style", "simple")) if form.get("format_style") in ("simple", "detailed") else "simple",
        "include_group_ids": [int(x) for x in form.getlist("include_group_ids") if str(x).isdigit()],
        "include_lob_ids": [int(x) for x in form.getlist("include_lob_ids") if str(x).isdigit()],
        "exclude_inactive_users": _b("exclude_inactive_users"),
        "show_lob": _b("show_lob"),
        "show_due_date": _b("show_due_date"),
        "show_notes": _b("show_notes"),
    }


def _parse_target_date(raw_date: str | None) -> date:
    if raw_date:
        try:
            return date.fromisoformat(raw_date.strip()[:10])
        except ValueError:
            pass
    return date.today()


@app.get("/digest", response_class=HTMLResponse)
def digest_page(request: Request, report_date: str = Query(default=""), msg: str = Query(default=""), err: str = Query(default="")):
    user = require_perm(request, "page_digest")
    ref_date = _parse_target_date(report_date)
    conn = get_conn()
    try:
        digest = build_daily_digest(conn, user, target_date=ref_date)
        groups_list = [dict(g) for g in conn.execute("SELECT id, name FROM groups ORDER BY name").fetchall()]
        lobs_list = [dict(l) for l in conn.execute("SELECT id, name FROM lobs WHERE is_active = 1 ORDER BY sort_order, name").fetchall()]
        urgent_count = count_urgent_tasks(conn, user["id"])
        return templates.TemplateResponse(
            request,
            "digest.html",
            {
                "user": user,
                "perms": user["perms"],
                "digest": digest,
                "cfg": digest["config"],
                "groups_list": groups_list,
                "lobs_list": lobs_list,
                "smtp_configured": SMTP_CONFIGURED,
                "ai_ready": bool(AI_CONFIGURED and has_perm(user, "feature_ai_parse")),
                "msg": msg,
                "err": err,
                "urgent_count": urgent_count,
                "active_nav": "digest",
            },
        )
    finally:
        conn.close()


@app.post("/digest/preview", response_class=HTMLResponse)
async def digest_preview(request: Request):
    user = require_perm(request, "page_digest")
    form = await request.form()
    ref_date = _parse_target_date(str(form.get("report_date", "")))
    cfg_override = _parse_digest_form_config(form)
    conn = get_conn()
    try:
        digest = build_daily_digest(conn, user, target_date=ref_date, config_override=cfg_override)
        return templates.TemplateResponse(
            request,
            "partials/digest_preview.html",
            {
                "digest": digest,
                "cfg": digest["config"],
                "smtp_configured": SMTP_CONFIGURED,
                "ai_ready": bool(AI_CONFIGURED and has_perm(user, "feature_ai_parse")),
            },
        )
    finally:
        conn.close()


@app.post("/digest/config")
async def digest_save_config(request: Request):
    user = require_perm(request, "page_digest")
    form = await request.form()
    cfg = _parse_digest_form_config(form)
    redirect_to = str(form.get("redirect_to", "/digest")).strip() or "/digest"
    report_date = str(form.get("report_date", "")).strip()

    conn = get_conn()
    try:
        save_digest_config(conn, cfg)
        log_activity(conn, None, user["id"], "digest_config_saved", {"group_by": cfg["group_by"]})
        conn.commit()
    finally:
        conn.close()

    if _wants_htmx(request):
        return _toast_html("Digest defaults saved ✓", "success")
    if redirect_to == "/admin":
        return RedirectResponse("/admin?tab=digest&msg=Digest+settings+saved.", status_code=303)
    suffix = f"&report_date={report_date}" if report_date else ""
    return RedirectResponse(f"/digest?msg=Digest+defaults+saved.{suffix}", status_code=303)


@app.post("/digest/ai-simplify")
async def digest_ai_simplify(request: Request):
    user = require_perm(request, "page_digest")
    if not has_perm(user, "feature_ai_parse"):
        return JSONResponse({"error": "AI permission is disabled for your account."}, status_code=403)
    form = await request.form()
    ref_date = _parse_target_date(str(form.get("report_date", "")))
    cfg_override = _parse_digest_form_config(form)

    conn = get_conn()
    try:
        digest = build_daily_digest(conn, user, target_date=ref_date, config_override=cfg_override)
    finally:
        conn.close()

    try:
        summary = await simplify_digest_for_founder(digest["ai_context"], digest["target_date_pretty"])
        return JSONResponse({"summary": summary, "subject": digest["subject"]})
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({"error": f"AI simplify failed: {exc}"}, status_code=500)


@app.post("/digest/send")
async def digest_send(request: Request):
    user = require_perm(request, "page_digest")
    form = await request.form()
    ref_date = _parse_target_date(str(form.get("report_date", "")))
    cfg_override = _parse_digest_form_config(form)
    recipient = str(form.get("recipient_email", "")).strip()
    custom_body = str(form.get("custom_body", "")).strip()

    conn = get_conn()
    try:
        digest = build_daily_digest(conn, user, target_date=ref_date, config_override=cfg_override)
        target_recipient = recipient or digest["config"].get("recipient_email", "")
        body_text = custom_body or digest["plain_text"]
        body_html = digest["html_body"]
        if custom_body:
            from html import escape
            body_html = (
                "<div style=\"font-family:Inter,-apple-system,sans-serif;max-width:640px;color:#18181b;line-height:1.5;\">"
                "<pre style=\"white-space:pre-wrap;font-family:inherit;font-size:14px;\">"
                + escape(custom_body)
                + "</pre></div>"
            )
        try:
            sent_to = send_digest_email(
                target_recipient,
                digest["subject"],
                body_text,
                body_html,
            )
            log_activity(conn, None, user["id"], "digest_sent", {"to": sent_to, "date": digest["target_date"]})
            conn.commit()
        except Exception as exc:
            if _wants_htmx(request):
                return _toast_html(str(exc), "error", status_code=400)
            return RedirectResponse(f"/digest?report_date={digest['target_date']}&err={str(exc).replace(' ', '+')}", status_code=303)
    finally:
        conn.close()

    msg_text = f"Sent digest to {', '.join(sent_to)} ✓"
    if _wants_htmx(request):
        return _toast_html(msg_text, "success")
    return RedirectResponse(f"/digest?report_date={digest['target_date']}&msg={msg_text.replace(' ', '+')}", status_code=303)

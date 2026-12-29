"""Configurable Founder Daily Digest generator and optional stdlib SMTP emailer."""

import json
import smtplib
from datetime import date, datetime
from email.message import EmailMessage
from html import escape
from typing import Any

from app.auth import has_perm
from app.config import (
    DEFAULT_DIGEST_CONFIG,
    SMTP_CONFIGURED,
    SMTP_FROM,
    SMTP_HOST,
    SMTP_PASS,
    SMTP_PORT,
    SMTP_USE_TLS,
    STATUS_LABELS,
)
from app.db import utc_now
from app.richtext import html_to_plain_text
from app.rules import compute_days_late, is_overdue


def _local_date_from_ts(ts: str | None) -> date | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is not None:
            return dt.astimezone().date()
        return dt.date()
    except ValueError:
        try:
            return date.fromisoformat(ts[:10])
        except ValueError:
            return None


def get_digest_config(conn) -> dict[str, Any]:
    row = conn.execute("SELECT value_json FROM app_settings WHERE key = 'digest_config'").fetchone()
    cfg = dict(DEFAULT_DIGEST_CONFIG)
    if row and row["value_json"]:
        try:
            saved = json.loads(row["value_json"])
            if isinstance(saved, dict):
                cfg.update(saved)
        except json.JSONDecodeError:
            pass
    return cfg


def save_digest_config(conn, cfg: dict[str, Any]) -> dict[str, Any]:
    merged = {**DEFAULT_DIGEST_CONFIG, **cfg}
    conn.execute(
        """
        INSERT INTO app_settings (key, value_json, updated_at)
        VALUES ('digest_config', ?, ?)
        ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
        """,
        (json.dumps(merged), utc_now()),
    )
    return merged


def _format_task_line(task: dict[str, Any], cfg: dict[str, Any], include_owner: bool = False) -> str:
    parts = [task["title"]]
    tags: list[str] = []

    if include_owner:
        tags.append(task["owner_name"])
    if cfg.get("show_lob") and task.get("lob_name"):
        lob_label = task["lob_name"]
        if task.get("sub_lob_name"):
            lob_label += f" / {task['sub_lob_name']}"
        tags.append(lob_label)
    if cfg.get("format_style") == "detailed":
        if task.get("status") == "ready_for_review":
            tags.append("Ready for Review")
        elif task.get("status") == "todo":
            tags.append("To Do")
    if cfg.get("show_due_date") and task.get("current_due_date"):
        tags.append(f"due {task['current_due_date']}")
    if task.get("is_overdue_flag") and cfg.get("format_style") == "detailed":
        tags.append(f"{task['days_late']}d late")

    if tags:
        parts.append(f"({', '.join(tags)})")

    line = " ".join(parts)
    plain_note = html_to_plain_text(task.get("note"))
    if cfg.get("show_notes") and plain_note:
        line += f" — {plain_note}"
    if cfg.get("show_notes") and task.get("link_url") and cfg.get("format_style") == "detailed":
        line += f" ({task['link_url']})"
    return line


def build_daily_digest(
    conn,
    viewer: dict[str, Any],
    target_date: date | None = None,
    config_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build structured & formatted daily digest according to config and viewer scope."""
    ref_date = target_date or date.today()
    ref_str = ref_date.isoformat()
    cfg = get_digest_config(conn)
    if config_override:
        cfg.update(config_override)

    scope = has_perm(viewer, "scope_tasks")
    where = ["1=1"]
    params: list[Any] = []

    if scope == "own":
        where.append("t.owner_id = ?")
        params.append(viewer["id"])
    elif scope == "group":
        where.append("u.group_id = ?")
        params.append(viewer["group_id"])

    if cfg.get("exclude_inactive_users", True):
        where.append("u.is_active = 1")

    group_ids = [int(g) for g in cfg.get("include_group_ids", []) if str(g).isdigit()]
    if group_ids:
        placeholders = ",".join("?" for _ in group_ids)
        where.append(f"u.group_id IN ({placeholders})")
        params.extend(group_ids)

    lob_ids = [int(l) for l in cfg.get("include_lob_ids", []) if str(l).isdigit()]
    if lob_ids:
        placeholders = ",".join("?" for _ in lob_ids)
        where.append(f"t.lob_id IN ({placeholders})")
        params.extend(lob_ids)

    rows = conn.execute(
        f"""
        SELECT t.*, u.display_name AS owner_name, u.group_id AS owner_group_id,
               g.name AS owner_group, l.name AS lob_name, sl.name AS sub_lob_name
        FROM tasks t
        JOIN users u ON u.id = t.owner_id
        JOIN groups g ON g.id = u.group_id
        LEFT JOIN lobs l ON l.id = t.lob_id
        LEFT JOIN sub_lobs sl ON sl.id = t.sub_lob_id
        WHERE {' AND '.join(where)}
        ORDER BY u.display_name ASC, t.current_due_date IS NULL, t.current_due_date ASC, t.id DESC
        """,
        params,
    ).fetchall()

    done_items: list[dict[str, Any]] = []
    working_items: list[dict[str, Any]] = []
    blocked_items: list[dict[str, Any]] = []
    overdue_items: list[dict[str, Any]] = []

    for r in rows:
        t = dict(r)
        t["days_late"] = compute_days_late(t, as_of=ref_date)
        t["is_overdue_flag"] = is_overdue(t, as_of=ref_date)
        t["status_label"] = STATUS_LABELS.get(t["status"], t["status"])

        st = t["status"]
        comp_d = _local_date_from_ts(t.get("completed_at")) or _local_date_from_ts(t.get("updated_at"))
        sub_d = _local_date_from_ts(t.get("submitted_for_review_at")) or _local_date_from_ts(t.get("updated_at"))

        if st == "done" and cfg.get("include_done") and comp_d == ref_date:
            t["digest_bucket"] = "done"
            done_items.append(t)
        elif st == "ready_for_review" and cfg.get("include_ready_for_review") and sub_d == ref_date:
            t["digest_bucket"] = "done"
            done_items.append(t)
        elif st == "in_progress" and cfg.get("include_in_progress"):
            t["digest_bucket"] = "working"
            working_items.append(t)
        elif st == "todo" and cfg.get("include_todo_due_today") and t.get("current_due_date") and t["current_due_date"] <= ref_str:
            t["digest_bucket"] = "working"
            working_items.append(t)
        elif st == "blocked" and cfg.get("include_blocked"):
            t["digest_bucket"] = "blocked"
            blocked_items.append(t)

        if cfg.get("include_overdue") and t["is_overdue_flag"]:
            # Track overdue list cleanly (may overlap blocked/working intentionally if overdue section enabled)
            overdue_items.append(t)

    group_by = cfg.get("group_by", "person")
    grouped: list[dict[str, Any]] = []

    if group_by == "lob":
        buckets: dict[str, dict[str, Any]] = {}
        for bucket_name, items in (("done", done_items), ("working", working_items), ("blocked", blocked_items)):
            for t in items:
                key = t.get("lob_name") or "Unassigned LOB"
                entry = buckets.setdefault(key, {"heading": key, "subtitle": "", "done": [], "working": [], "blocked": []})
                entry[bucket_name].append(t)
        grouped = [buckets[k] for k in sorted(buckets.keys(), key=lambda x: (x == "Unassigned LOB", x.lower()))]
    elif group_by == "person":
        buckets = {}
        for bucket_name, items in (("done", done_items), ("working", working_items), ("blocked", blocked_items)):
            for t in items:
                key = str(t["owner_id"])
                entry = buckets.setdefault(
                    key,
                    {
                        "heading": t["owner_name"],
                        "subtitle": t["owner_group"],
                        "done": [],
                        "working": [],
                        "blocked": [],
                    },
                )
                entry[bucket_name].append(t)
        grouped = sorted(buckets.values(), key=lambda x: x["heading"].lower())
    else:
        # "section" — single unified card grouped by Got Done / Working On / Blocked
        if done_items or working_items or blocked_items:
            grouped = [
                {
                    "heading": "Company Summary",
                    "subtitle": "",
                    "done": done_items,
                    "working": working_items,
                    "blocked": blocked_items,
                }
            ]

    subject_tpl = cfg.get("subject_template") or "Team Update — {date}"
    subject = subject_tpl.replace("{date}", ref_str)

    # Render ultra-clean, founder-friendly plain text (zero clutter by default)
    lines: list[str] = [
        f"Team Update — {ref_date.strftime('%a, %b %d')}",
        "",
    ]
    ai_context_lines: list[str] = [f"Date: {ref_date.strftime('%a, %b %d, %Y')}"]

    if not grouped and not overdue_items:
        lines.append("No updates logged for this day.")
    else:
        show_owner_in_line = group_by != "person"
        for grp in grouped:
            if group_by != "section":
                lines.append(grp["heading"])
            ai_context_lines.append(f"Person/Group: {grp['heading']}")

            if grp["done"]:
                done_strs = [_format_task_line(t, cfg, include_owner=show_owner_in_line) for t in grp["done"]]
                if group_by == "section":
                    lines.append("Done:")
                    for s in done_strs:
                        lines.append(f"  - {s}")
                elif len(done_strs) == 1:
                    lines.append(f"  Done: {done_strs[0]}")
                else:
                    lines.append("  Done:")
                    for s in done_strs:
                        lines.append(f"    - {s}")
                for t in grp["done"]:
                    p_note = html_to_plain_text(t.get("note"))
                    ai_context_lines.append(f"  [DONE] {t['owner_name']}: {t['title']}" + (f" (note: {p_note})" if p_note else ""))

            if grp["working"]:
                work_strs = [_format_task_line(t, cfg, include_owner=show_owner_in_line) for t in grp["working"]]
                if group_by == "section":
                    lines.append("Working on:")
                    for s in work_strs:
                        lines.append(f"  - {s}")
                elif len(work_strs) == 1:
                    lines.append(f"  Working on: {work_strs[0]}")
                else:
                    lines.append("  Working on:")
                    for s in work_strs:
                        lines.append(f"    - {s}")
                for t in grp["working"]:
                    p_note = html_to_plain_text(t.get("note"))
                    ai_context_lines.append(f"  [WORKING ON] {t['owner_name']}: {t['title']}" + (f" (note: {p_note})" if p_note else ""))

            if grp["blocked"]:
                blk_strs = [_format_task_line(t, cfg, include_owner=show_owner_in_line) for t in grp["blocked"]]
                if group_by == "section":
                    lines.append("Stuck:")
                    for s in blk_strs:
                        lines.append(f"  - {s}")
                elif len(blk_strs) == 1:
                    lines.append(f"  Stuck: {blk_strs[0]}")
                else:
                    lines.append("  Stuck:")
                    for s in blk_strs:
                        lines.append(f"    - {s}")
                for t in grp["blocked"]:
                    p_note = html_to_plain_text(t.get("note"))
                    ai_context_lines.append(f"  [BLOCKED] {t['owner_name']}: {t['title']}" + (f" (reason: {p_note})" if p_note else ""))

            lines.append("")

        if cfg.get("include_overdue") and overdue_items:
            lines.append("Overdue:")
            for t in overdue_items:
                lines.append(f"  - {_format_task_line(t, cfg, include_owner=True)}")
                ai_context_lines.append(f"  [OVERDUE] {t['owner_name']}: {t['title']} ({t['days_late']}d late)")
            lines.append("")

    plain_text = "\n".join(lines).strip()
    ai_context = "\n".join(ai_context_lines).strip()
    html_body = (
        "<div style=\"font-family:Inter,-apple-system,sans-serif;max-width:640px;color:#18181b;line-height:1.5;\">"
        + "<pre style=\"white-space:pre-wrap;font-family:inherit;font-size:14px;\">"
        + escape(plain_text)
        + "</pre></div>"
    )

    return {
        "target_date": ref_str,
        "target_date_pretty": ref_date.strftime("%a, %b %d, %Y"),
        "config": cfg,
        "subject": subject,
        "grouped": grouped,
        "overdue_items": overdue_items,
        "counts": {
            "done": len(done_items),
            "working": len(working_items),
            "blocked": len(blocked_items),
            "overdue": len(overdue_items),
            "groups": len(grouped),
        },
        "plain_text": plain_text,
        "ai_context": ai_context,
        "html_body": html_body,
    }


def send_digest_email(recipient_raw: str, subject: str, plain_text: str, html_body: str) -> list[str]:
    """Send digest email via configured SMTP server. Returns recipient list."""
    if not SMTP_CONFIGURED:
        raise ValueError("SMTP is not configured. Set SMTP_HOST and SMTP_FROM (plus SMTP_USER/SMTP_PASS) in .env.")

    recipients = [e.strip() for e in recipient_raw.replace(";", ",").split(",") if e.strip()]
    if not recipients:
        raise ValueError("Enter at least one recipient email address.")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_FROM
    msg["To"] = ", ".join(recipients)
    msg.set_content(plain_text)
    msg.add_alternative(html_body, subtype="html")

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as server:
        if SMTP_USE_TLS:
            server.starttls()
        if SMTP_USER and SMTP_PASS:
            server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg)

    return recipients

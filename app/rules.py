"""Core business rules enforced server-side:

- Hard visibility isolation + shared parent sibling visibility
- One-way due date lock + immutable original_due_date + deadline_changes audit log
- Review gate (blocked requires note; non-approvers capped at ready_for_review)
- Title-only RapidFuzz duplicate search (zero owner/date/note leaks)
- Per-person accountability scorecard math (days late freezes on submitted_for_review_at)
"""

from datetime import date, datetime
from typing import Any

from rapidfuzz import fuzz

from app.auth import has_perm
from app.config import GENERIC_BUCKETS, STATUS_LABELS
from app.db import log_activity, utc_now
from app.richtext import html_to_plain_text


class RuleViolation(Exception):
    """Raised when an action violates a hard business rule."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _parse_iso_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def compute_days_late(task_row: dict[str, Any], as_of: date | None = None) -> int:
    """Calculate calendar days late against original_due_date.

    Freezes at submitted_for_review_at (when submitted for review) or completed_at
    so an employee isn't penalized for admin review delay.
    """
    orig = _parse_iso_date(task_row.get("original_due_date"))
    if not orig:
        return 0

    freeze_date = (
        _parse_iso_date(task_row.get("submitted_for_review_at"))
        or _parse_iso_date(task_row.get("completed_at"))
        or as_of
        or date.today()
    )
    delta = (freeze_date - orig).days
    return max(0, delta)


def is_overdue(task_row: dict[str, Any], as_of: date | None = None) -> bool:
    if task_row.get("status") in ("done", "ready_for_review"):
        return False
    due = _parse_iso_date(task_row.get("current_due_date"))
    if not due:
        return False
    ref = as_of or date.today()
    return due < ref


def count_urgent_tasks(conn, user_id: int, as_of: date | None = None) -> int:
    today_str = (as_of or date.today()).isoformat()
    row = conn.execute(
        """
        SELECT COUNT(*) AS c FROM tasks
        WHERE owner_id = ?
          AND status NOT IN ('done', 'ready_for_review')
          AND current_due_date IS NOT NULL
          AND current_due_date <= ?
        """,
        (user_id, today_str),
    ).fetchone()
    return int(row["c"])


def find_duplicate_titles(conn, query: str, limit: int = 6, threshold: int = 56) -> list[dict[str, str]]:
    """Scan ALL tasks (active + completed) and return strictly title + generic bucket.

    Never returns owner, due date, notes, links, or IDs.
    Active/Blocked/In Review items rank above Completed items.
    """
    q = query.strip()
    if len(q) < 3:
        return []

    rows = conn.execute("SELECT title, status FROM tasks").fetchall()
    q_low = q.lower()
    matches: list[tuple[int, float, str, str]] = []
    seen_titles: set[str] = set()

    for r in rows:
        title = r["title"]
        title_low = title.lower()
        score = max(fuzz.WRatio(q_low, title_low), fuzz.token_set_ratio(q_low, title_low))
        if q_low in title_low:
            score = max(score, 95.0)
        if score >= threshold:
            bucket = GENERIC_BUCKETS.get(r["status"], "Active")
            is_completed = 1 if bucket == "Completed" else 0
            dedup_key = f"{title_low}::{bucket}"
            if dedup_key in seen_titles:
                continue
            seen_titles.add(dedup_key)
            matches.append((is_completed, -score, title, bucket))

    matches.sort(key=lambda item: (item[0], item[1], item[2].lower()))
    return [{"title": t, "bucket": b} for _, _, t, b in matches[:limit]]


def can_view_task(conn, user: dict[str, Any], task: dict[str, Any]) -> bool:
    """Enforce scope_tasks + shared_parent_view rules."""
    scope = has_perm(user, "scope_tasks")
    if scope == "all":
        return True
    if task["owner_id"] == user["id"]:
        return True
    if scope == "group":
        owner = conn.execute("SELECT group_id FROM users WHERE id = ?", (task["owner_id"],)).fetchone()
        if owner and owner["group_id"] == user["group_id"]:
            return True

    # Shared parent sibling rule
    if has_perm(user, "shared_parent_view") == "siblings":
        root_id = task["parent_id"] if task.get("parent_id") else task["id"]
        owns_in_tree = conn.execute(
            """
            SELECT 1 FROM tasks
            WHERE (id = ? OR parent_id = ?) AND owner_id = ?
            LIMIT 1
            """,
            (root_id, root_id, user["id"]),
        ).fetchone()
        if owns_in_tree:
            return True

    return False


_WORKLOAD_SELECT = """
        SELECT t.*, u.display_name AS owner_name, g.name AS owner_group,
               p.title AS parent_title, p.link_url AS parent_link_url, p.note AS parent_note,
               l.name AS lob_name, sl.name AS sub_lob_name
        FROM tasks t
        JOIN users u ON u.id = t.owner_id
        JOIN groups g ON g.id = u.group_id
        LEFT JOIN tasks p ON p.id = t.parent_id
        LEFT JOIN lobs l ON l.id = t.lob_id
        LEFT JOIN sub_lobs sl ON sl.id = t.sub_lob_id
"""


def _enrich_workload_items(conn, user: dict[str, Any], rows: list[Any], today: date) -> list[dict[str, Any]]:
    show_siblings = has_perm(user, "shared_parent_view") == "siblings"
    siblings_by_parent: dict[int, list[dict[str, Any]]] = {}
    if show_siblings and rows:
        candidate_roots = {r["parent_id"] for r in rows if r["parent_id"] is not None}
        own_ids = [r["id"] for r in rows]
        placeholders = ",".join("?" for _ in own_ids)
        has_kids = conn.execute(
            f"SELECT DISTINCT parent_id FROM tasks WHERE parent_id IN ({placeholders})",
            own_ids,
        ).fetchall()
        candidate_roots.update(k["parent_id"] for k in has_kids)

        if candidate_roots:
            root_ph = ",".join("?" for _ in candidate_roots)
            sib_rows = conn.execute(
                f"""
                SELECT t.id, t.parent_id, t.title, t.status, t.current_due_date,
                       t.original_due_date, t.note, t.link_url, t.owner_id,
                       u.display_name AS owner_name
                FROM tasks t
                JOIN users u ON u.id = t.owner_id
                WHERE t.parent_id IN ({root_ph})
                ORDER BY t.current_due_date IS NULL, t.current_due_date ASC, t.id ASC
                """,
                list(candidate_roots),
            ).fetchall()
            for s in sib_rows:
                siblings_by_parent.setdefault(s["parent_id"], []).append(dict(s))

    items: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["days_late"] = compute_days_late(item, as_of=today)
        item["is_overdue"] = is_overdue(item, as_of=today)
        item["was_extended"] = bool(
            item["original_due_date"]
            and item["current_due_date"]
            and item["original_due_date"] != item["current_due_date"]
        )
        root_key = item["parent_id"] if item["parent_id"] is not None else item["id"]
        item["siblings"] = [
            s for s in siblings_by_parent.get(root_key, []) if s["id"] != item["id"]
        ]
        items.append(item)
    return items


def get_workload_task_detail(conn, user: dict[str, Any], task_id: int, as_of: date | None = None) -> dict[str, Any] | None:
    """Return a single isolated task + shared parent siblings for the logged-in user."""
    today = as_of or date.today()
    rows = conn.execute(
        f"{_WORKLOAD_SELECT} WHERE t.id = ? AND t.owner_id = ?",
        (task_id, user["id"]),
    ).fetchall()
    if not rows:
        return None
    return _enrich_workload_items(conn, user, rows, today)[0]


def get_workload_data(conn, user: dict[str, Any], as_of: date | None = None) -> dict[str, Any]:
    """Return user's isolated tasks grouped by urgency + shared parent context."""
    today = as_of or date.today()
    today_str = today.isoformat()

    rows = conn.execute(
        f"""
        {_WORKLOAD_SELECT}
        WHERE t.owner_id = ?
        ORDER BY
            CASE WHEN t.current_due_date IS NULL THEN 1 ELSE 0 END,
            t.current_due_date ASC,
            t.id DESC
        """,
        (user["id"],),
    ).fetchall()

    items = _enrich_workload_items(conn, user, rows, today)
    groups: dict[str, list[dict[str, Any]]] = {
        "overdue": [],
        "due_today": [],
        "upcoming": [],
        "no_date": [],
        "ready_for_review": [],
        "completed": [],
    }

    for item in items:
        st = item["status"]
        due = item["current_due_date"]
        if st == "done":
            groups["completed"].append(item)
        elif st == "ready_for_review":
            groups["ready_for_review"].append(item)
        elif not due:
            groups["no_date"].append(item)
        elif due < today_str:
            groups["overdue"].append(item)
        elif due == today_str:
            groups["due_today"].append(item)
        else:
            groups["upcoming"].append(item)

    return groups


def update_task_status(
    conn,
    user: dict[str, Any],
    task_id: int,
    new_status: str,
    note: str | None = None,
) -> dict[str, Any]:
    """Apply status transition with review-gate & blocker-note enforcement."""
    row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not row:
        raise RuleViolation("Task not found.", 404)

    task = dict(row)
    is_owner = task["owner_id"] == user["id"]
    can_approve = bool(has_perm(user, "can_approve_done"))
    scope = has_perm(user, "scope_tasks")
    can_edit_any = scope == "all" or can_approve

    if not is_owner and not can_edit_any:
        raise RuleViolation("You can only update your own tasks.", 403)

    if new_status not in STATUS_LABELS:
        raise RuleViolation(f"Invalid status: {new_status}", 400)

    if new_status == "done" and not can_approve:
        raise RuleViolation("Only an approver/Admin can mark tasks Done. Use 'Ready for Review'.", 403)

    final_note = task["note"] if note is None else note.strip()
    if new_status == "blocked" and not html_to_plain_text(final_note):
        raise RuleViolation("Marking a task Blocked requires a short note explaining why.", 400)

    now = utc_now()
    submitted_at = task["submitted_for_review_at"]
    completed_at = task["completed_at"]

    if new_status == "ready_for_review":
        if not submitted_at:
            submitted_at = now
    elif new_status == "done":
        if not submitted_at:
            submitted_at = now
        completed_at = now
    elif new_status in ("todo", "in_progress", "blocked"):
        # Re-opening / kicking back clears completed_at
        completed_at = None
        if task["status"] == "ready_for_review" and new_status == "in_progress":
            # Keep previous submission cleared only if kicked back
            submitted_at = None

    conn.execute(
        """
        UPDATE tasks
        SET status = ?, note = ?, submitted_for_review_at = ?, completed_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (new_status, final_note, submitted_at, completed_at, now, task_id),
    )

    action = "status_changed"
    if task["status"] == "ready_for_review" and new_status == "in_progress":
        action = "review_kicked_back"
    elif new_status == "done":
        action = "review_approved"
    elif new_status == "ready_for_review":
        action = "submitted_for_review"

    log_activity(
        conn,
        task_id,
        user["id"],
        action,
        {"old_status": task["status"], "new_status": new_status, "note": final_note[:120]},
    )

    updated = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return dict(updated)


def update_task_due_date(
    conn,
    user: dict[str, Any],
    task_id: int,
    new_due_date: str | None,
    reason: str = "",
) -> dict[str, Any]:
    """Enforce the One-Way Due Date Lock.

    - If current_due_date is NULL: assigned owner (or admin) may set it once.
      Both original_due_date and current_due_date are written.
    - Once non-NULL: only users with can_edit_locked_dates may change it.
      Every change logs to deadline_changes and NEVER overwrites original_due_date.
    """
    row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not row:
        raise RuleViolation("Task not found.", 404)

    task = dict(row)
    clean_date = (new_due_date or "").strip() or None
    if clean_date and _parse_iso_date(clean_date) is None:
        raise RuleViolation("Invalid date format. Use YYYY-MM-DD.", 400)

    is_owner = task["owner_id"] == user["id"]
    can_override = bool(has_perm(user, "can_edit_locked_dates"))

    current = task["current_due_date"]
    original = task["original_due_date"]

    # No-op check
    if clean_date == current:
        return task

    if current is None:
        # Blank -> initial set
        if not is_owner and not can_override:
            raise RuleViolation("You can only set an initial due date on your own task.", 403)
        if clean_date is None:
            return task
        now = utc_now()
        conn.execute(
            """
            UPDATE tasks
            SET original_due_date = ?, current_due_date = ?, updated_at = ?
            WHERE id = ?
            """,
            (clean_date, clean_date, now, task_id),
        )
        log_activity(conn, task_id, user["id"], "due_date_locked", {"date": clean_date})
    else:
        # Locked date -> hard 403 for non-admins!
        if not can_override:
            raise RuleViolation(
                "This due date is locked. Only an Admin can change or extend it.",
                403,
            )
        now = utc_now()
        conn.execute(
            """
            UPDATE tasks
            SET current_due_date = ?, updated_at = ?
            WHERE id = ?
            """,
            (clean_date, now, task_id),
        )
        conn.execute(
            """
            INSERT INTO deadline_changes (task_id, old_date, new_date, changed_by, reason, changed_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (task_id, current, clean_date, user["id"], reason.strip(), now),
        )
        log_activity(
            conn,
            task_id,
            user["id"],
            "deadline_extended",
            {
                "original_due_date": original,
                "old_date": current,
                "new_date": clean_date,
                "reason": reason.strip()[:120],
            },
        )

    updated = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return dict(updated)


def compute_scorecard(conn, as_of: date | None = None) -> list[dict[str, Any]]:
    """Calculate per-person accountability metrics from tasks & deadline_changes."""
    today = as_of or date.today()
    users = conn.execute(
        """
        SELECT u.id, u.display_name, u.email, u.is_active, g.name AS group_name
        FROM users u
        JOIN groups g ON g.id = u.group_id
        ORDER BY u.is_active DESC, u.display_name ASC
        """
    ).fetchall()

    ext_counts = {
        r["owner_id"]: r["cnt"]
        for r in conn.execute(
            """
            SELECT t.owner_id, COUNT(dc.id) AS cnt
            FROM deadline_changes dc
            JOIN tasks t ON t.id = dc.task_id
            GROUP BY t.owner_id
            """
        ).fetchall()
    }

    scorecard: list[dict[str, Any]] = []
    for u in users:
        tasks = conn.execute(
            "SELECT * FROM tasks WHERE owner_id = ?",
            (u["id"],),
        ).fetchall()

        total = len(tasks)
        active = 0
        in_review = 0
        completed = 0
        missed = 0
        total_days_late = 0
        overdue_now = 0
        no_date = 0

        for row in tasks:
            t = dict(row)
            st = t["status"]
            if st == "done":
                completed += 1
            elif st == "ready_for_review":
                in_review += 1
            else:
                active += 1
                if not t["current_due_date"]:
                    no_date += 1

            if is_overdue(t, as_of=today):
                overdue_now += 1

            days_late = compute_days_late(t, as_of=today)
            was_pushed = bool(
                t["original_due_date"]
                and t["current_due_date"]
                and t["current_due_date"] > t["original_due_date"]
            )
            if days_late > 0 or was_pushed:
                missed += 1
                total_days_late += days_late

        avg_days_late = round(total_days_late / missed, 1) if missed > 0 else 0.0
        on_time_rate = round(((total - missed) / total) * 100) if total > 0 else 100

        scorecard.append(
            {
                "user_id": u["id"],
                "display_name": u["display_name"],
                "email": u["email"],
                "group_name": u["group_name"],
                "is_active": bool(u["is_active"]),
                "total": total,
                "active": active,
                "in_review": in_review,
                "completed": completed,
                "overdue_now": overdue_now,
                "no_date": no_date,
                "missed": missed,
                "total_days_late": total_days_late,
                "avg_days_late": avg_days_late,
                "extensions": ext_counts.get(u["id"], 0),
                "on_time_rate": on_time_rate,
            }
        )

    return scorecard


def check_self_lockout(
    actor_user_id: int,
    target_user_id: int,
    new_is_active: bool | None = None,
    new_page_admin: bool | None = None,
) -> None:
    """Prevent an admin from disabling themselves or revoking their own /admin access."""
    if actor_user_id != target_user_id:
        return
    if new_is_active is False:
        raise RuleViolation("Safety lock: you cannot deactivate your own account.", 400)
    if new_page_admin is False:
        raise RuleViolation("Safety lock: you cannot revoke your own /admin access.", 400)

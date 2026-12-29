"""Automated tests verifying every hard business rule."""

import json
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.auth import get_effective_perms
from app.db import get_conn, init_db, password_hasher, utc_now
from app.rules import (
    RuleViolation,
    check_self_lockout,
    compute_days_late,
    compute_scorecard,
    find_duplicate_titles,
    get_workload_data,
    update_task_due_date,
    update_task_status,
)


@pytest.fixture()
def ctx(tmp_path):
    db_file = tmp_path / "test_tasks.db"
    init_db(db_path=db_file, seed_demo=False)
    conn = get_conn(db_file)

    groups = {r["name"]: dict(r) for r in conn.execute("SELECT * FROM groups").fetchall()}
    admin_row = conn.execute("SELECT * FROM users WHERE email = 'admin@yourcompany.com'").fetchone()

    def make_user(email: str, name: str, group_name: str) -> dict:
        cur = conn.execute(
            """
            INSERT INTO users (email, display_name, password_hash, group_id, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (email, name, password_hasher.hash("pw1234"), groups[group_name]["id"], utc_now()),
        )
        u = dict(conn.execute("SELECT u.*, g.name AS group_name, g.permissions_json FROM users u JOIN groups g ON g.id = u.group_id WHERE u.id = ?", (cur.lastrowid,)).fetchone())
        u["perms"], u["overrides"] = get_effective_perms(conn, u["id"], u["permissions_json"])
        return u

    admin = dict(conn.execute("SELECT u.*, g.name AS group_name, g.permissions_json FROM users u JOIN groups g ON g.id = u.group_id WHERE u.id = ?", (admin_row["id"],)).fetchone())
    admin["perms"], admin["overrides"] = get_effective_perms(conn, admin["id"], admin["permissions_json"])

    maya = make_user("maya@test.com", "Maya", "Design")
    leo = make_user("leo@test.com", "Leo", "Marketing")
    conn.commit()

    yield conn, admin, maya, leo
    conn.close()


def _insert_task(conn, title: str, owner_id: int, created_by: int, due: str | None = None, parent_id: int | None = None, status: str = "todo", note: str = "") -> int:
    now = utc_now()
    cur = conn.execute(
        """
        INSERT INTO tasks (
            parent_id, title, owner_id, status,
            original_due_date, current_due_date,
            note, link_url, custom_fields_json,
            created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, '', '{}', ?, ?, ?)
        """,
        (parent_id, title, owner_id, status, due, due, note, created_by, now, now),
    )
    conn.commit()
    return cur.lastrowid


def test_one_way_date_lock_and_immutable_original(ctx):
    conn, admin, maya, _ = ctx
    tid = _insert_task(conn, "Resize hero image", maya["id"], admin["id"], due=None)

    # Blank -> owner can set once
    updated = update_task_due_date(conn, maya, tid, "2026-12-30")
    assert updated["original_due_date"] == "2026-12-30"
    assert updated["current_due_date"] == "2026-12-30"

    # Once set -> non-admin gets 403
    with pytest.raises(RuleViolation) as exc:
        update_task_due_date(conn, maya, tid, "2027-01-05")
    assert exc.value.status_code == 403

    # Admin can extend, logging deadline_changes while keeping original_due_date immutable
    extended = update_task_due_date(conn, admin, tid, "2027-01-04", reason="Waiting on photoshoot")
    assert extended["original_due_date"] == "2026-12-30"
    assert extended["current_due_date"] == "2027-01-04"

    changes = conn.execute("SELECT * FROM deadline_changes WHERE task_id = ?", (tid,)).fetchall()
    assert len(changes) == 1
    assert changes[0]["old_date"] == "2026-12-30"
    assert changes[0]["new_date"] == "2027-01-04"
    assert changes[0]["reason"] == "Waiting on photoshoot"


def test_review_gate_and_blocker_note(ctx):
    conn, admin, maya, _ = ctx
    tid = _insert_task(conn, "Finalize packaging art", maya["id"], admin["id"], due="2026-12-20")

    # Blocked requires a non-empty note
    with pytest.raises(RuleViolation) as exc:
        update_task_status(conn, maya, tid, "blocked", note="")
    assert exc.value.status_code == 400

    # Blocked succeeds with a note
    t_blocked = update_task_status(conn, maya, tid, "blocked", note="Missing printer dieline")
    assert t_blocked["status"] == "blocked"

    # Non-approver cannot mark Done directly
    with pytest.raises(RuleViolation) as exc:
        update_task_status(conn, maya, tid, "done")
    assert exc.value.status_code == 403

    # Submitting for review freezes submitted_for_review_at
    t_rev = update_task_status(conn, maya, tid, "ready_for_review")
    assert t_rev["status"] == "ready_for_review"
    assert t_rev["submitted_for_review_at"] is not None

    # Admin can approve Done
    t_done = update_task_status(conn, admin, tid, "done")
    assert t_done["status"] == "done"
    assert t_done["completed_at"] is not None


def test_days_late_freezes_on_review_submission(ctx):
    conn, admin, maya, _ = ctx
    orig_due = "2026-12-10"
    submitted = "2026-12-12T15:00:00+00:00"  # 2 days late
    completed = "2026-12-18T15:00:00+00:00"  # Admin reviewed 6 days later
    task = {
        "original_due_date": orig_due,
        "submitted_for_review_at": submitted,
        "completed_at": completed,
    }
    assert compute_days_late(task, as_of=date(2026, 12, 28)) == 2


def test_visibility_isolation_and_shared_parent_siblings(ctx):
    conn, admin, maya, leo = ctx
    # Standalone task for Leo — must NOT appear in Maya's workload
    _insert_task(conn, "Leo secret campaign", leo["id"], admin["id"], due="2026-12-29")

    # Shared parent with subtasks for both Maya and Leo
    parent_id = _insert_task(conn, "Summer Launch", admin["id"], admin["id"], due="2027-01-05")
    _insert_task(conn, "Maya design asset", maya["id"], admin["id"], due="2026-12-30", parent_id=parent_id)
    _insert_task(conn, "Leo ad copy", leo["id"], admin["id"], due="2027-01-02", parent_id=parent_id)

    maya_workload = get_workload_data(conn, maya, as_of=date(2026, 12, 28))
    all_maya_titles = [t["title"] for items in maya_workload.values() for t in items]
    assert "Maya design asset" in all_maya_titles
    assert "Leo secret campaign" not in all_maya_titles

    # Maya sees Leo's sibling subtask under the shared parent
    maya_task = next(t for items in maya_workload.values() for t in items if t["title"] == "Maya design asset")
    sibling_titles = [s["title"] for s in maya_task["siblings"]]
    assert "Leo ad copy" in sibling_titles


def test_duplicate_search_never_leaks_private_fields(ctx):
    conn, admin, maya, leo = ctx
    _insert_task(conn, "Resize hero banner for SKU-402", maya["id"], admin["id"], due="2026-12-29", status="in_progress", note="private note")
    _insert_task(conn, "Resize hero banner for SKU-401", leo["id"], admin["id"], due="2026-12-10", status="done", note="done note")

    matches = find_duplicate_titles(conn, "resize hero baner")
    assert len(matches) >= 1
    # Active must rank above completed
    assert matches[0]["bucket"] == "Active"
    # Strictly only title and bucket keys
    for m in matches:
        assert set(m.keys()) == {"title", "bucket"}


def test_scorecard_and_self_lockout_guard(ctx):
    conn, admin, maya, _ = ctx
    past_due = (date.today() - timedelta(days=3)).isoformat()
    _insert_task(conn, "Overdue design proof", maya["id"], admin["id"], due=past_due)

    rows = compute_scorecard(conn)
    maya_row = next(r for r in rows if r["user_id"] == maya["id"])
    assert maya_row["total"] == 1
    assert maya_row["missed"] == 1
    assert maya_row["total_days_late"] == 3

    with pytest.raises(RuleViolation):
        check_self_lockout(admin["id"], admin["id"], new_is_active=False)
    with pytest.raises(RuleViolation):
        check_self_lockout(admin["id"], admin["id"], new_page_admin=False)
    # Disabling someone else is allowed
    check_self_lockout(admin["id"], maya["id"], new_is_active=False)


def test_founder_digest_and_config(ctx):
    from app.digest import build_daily_digest, get_digest_config, save_digest_config

    conn, admin, maya, leo = ctx
    today = date.today()
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    yesterday_iso = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(timespec="seconds")

    # Maya completed one task today, has one in progress
    t_done = _insert_task(conn, "Maya finished hero crop", maya["id"], admin["id"], status="done")
    conn.execute("UPDATE tasks SET completed_at = ? WHERE id = ?", (now_iso, t_done))
    _insert_task(conn, "Maya designing labels", maya["id"], admin["id"], status="in_progress")

    # Task done 2 days ago should NOT appear in today's "Got Done"
    t_old = _insert_task(conn, "Old task from 2 days ago", leo["id"], admin["id"], status="done")
    conn.execute("UPDATE tasks SET completed_at = ? WHERE id = ?", (yesterday_iso, t_old))

    # Leo submitted one for review today
    t_rev = _insert_task(conn, "Leo ad copy ready", leo["id"], admin["id"], status="ready_for_review")
    conn.execute("UPDATE tasks SET submitted_for_review_at = ? WHERE id = ?", (now_iso, t_rev))
    conn.commit()

    digest = build_daily_digest(conn, admin, target_date=today)
    assert digest["counts"]["done"] == 2
    assert digest["counts"]["working"] == 1
    assert "Maya finished hero crop" in digest["plain_text"]
    assert "Maya designing labels" in digest["plain_text"]
    assert "Leo ad copy ready" in digest["plain_text"]
    assert "Old task from 2 days ago" not in digest["plain_text"]

    # Configurable: persist disabling in_progress and grouping by section
    save_digest_config(conn, {"include_in_progress": False, "group_by": "section", "recipient_email": "founder@co.com"})
    conn.commit()
    cfg = get_digest_config(conn)
    assert cfg["include_in_progress"] is False
    assert cfg["recipient_email"] == "founder@co.com"

    digest2 = build_daily_digest(conn, admin, target_date=today)
    assert digest2["counts"]["working"] == 0
    assert "Maya designing labels" not in digest2["plain_text"]


def test_standup_deterministic_parser(ctx):
    from app.standup import parse_standup_notes_deterministic

    conn, admin, maya, leo = ctx
    users = [
        {"id": admin["id"], "display_name": "Admin", "group_name": "Admin"},
        {"id": maya["id"], "display_name": "Maya", "group_name": "Design"},
        {"id": leo["id"], "display_name": "Leo", "group_name": "Marketing"},
    ]
    lobs = [
        {"id": 1, "name": "Design", "sub_lobs": [{"id": 10, "name": "Packaging"}]},
        {"id": 2, "name": "Marketing", "sub_lobs": [{"id": 20, "name": "TikTok Shop"}]},
    ]
    notes = (
        "Maya: update packaging dieline by tomorrow\n"
        "- Leo - write TikTok Shop hooks, blocked waiting on product photos\n"
    )
    drafts = parse_standup_notes_deterministic(notes, users, lobs, default_owner_id=admin["id"], today=date(2026, 12, 28))
    assert len(drafts) == 2

    assert drafts[0]["owner_id"] == maya["id"]
    assert drafts[0]["lob_id"] == 1 and drafts[0]["sub_lob_id"] == 10
    assert drafts[0]["due_date"] == "2026-12-29"

    assert drafts[1]["owner_id"] == leo["id"]
    assert drafts[1]["lob_id"] == 2 and drafts[1]["sub_lob_id"] == 20
    assert drafts[1]["status"] == "blocked"
    assert drafts[1]["note"]


def test_rich_notes_sanitizer_and_plain_text():
    from app.richtext import html_to_plain_text, sanitize_rich_html

    dirty = '<h3>Plan</h3><ul><li><b>Gold</b> foil</li><li><i>Check</i> bleed</li></ul><script>alert(1)</script><p onclick="bad()">Next step</p>'
    clean = sanitize_rich_html(dirty)
    assert "<script>" not in clean and "alert(1)" not in clean
    assert "onclick" not in clean
    assert "<ul><li><b>Gold</b> foil</li><li><i>Check</i> bleed</li></ul>" in clean

    plain = html_to_plain_text(clean)
    assert "Plan" in plain
    assert "- Gold foil" in plain
    assert "- Check bleed" in plain
    assert "Next step" in plain

    assert sanitize_rich_html("<p><br></p>") == ""

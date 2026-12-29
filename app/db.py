"""SQLite database connection, schema initialization, seeding, and audit logging."""

import json
import os
import sqlite3
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pwdlib import PasswordHash

from app.config import DB_PATH, DEFAULT_DIGEST_CONFIG, DEFAULT_GROUPS, SEED_DEMO_DATA

password_hasher = PasswordHash.recommended()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_conn(db_path: Path | str | None = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path else DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def log_activity(
    conn: sqlite3.Connection,
    task_id: int | None,
    user_id: int | None,
    action: str,
    details: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO activity_log (task_id, user_id, action, details_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (task_id, user_id, action, json.dumps(details or {}), utc_now()),
    )


def init_db(db_path: Path | str | None = None, seed_demo: bool | None = None) -> None:
    conn = get_conn(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                permissions_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name TEXT NOT NULL,
                password_hash TEXT,
                group_id INTEGER NOT NULL REFERENCES groups(id),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_overrides (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                perm_key TEXT NOT NULL,
                value_json TEXT NOT NULL,
                PRIMARY KEY (user_id, perm_key)
            );

            CREATE TABLE IF NOT EXISTS lobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                is_active INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sub_lobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lob_id INTEGER NOT NULL REFERENCES lobs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 0,
                UNIQUE(lob_id, name)
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                lob_id INTEGER REFERENCES lobs(id),
                sub_lob_id INTEGER REFERENCES sub_lobs(id),
                status TEXT NOT NULL DEFAULT 'todo',
                original_due_date TEXT,
                current_due_date TEXT,
                note TEXT NOT NULL DEFAULT '',
                link_url TEXT NOT NULL DEFAULT '',
                custom_fields_json TEXT NOT NULL DEFAULT '{}',
                submitted_for_review_at TEXT,
                completed_at TEXT,
                created_by INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_tasks_owner ON tasks(owner_id);
            CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks(parent_id);
            CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
            CREATE INDEX IF NOT EXISTS idx_tasks_due ON tasks(current_due_date);

            CREATE TABLE IF NOT EXISTS deadline_changes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                old_date TEXT,
                new_date TEXT,
                changed_by INTEGER NOT NULL REFERENCES users(id),
                reason TEXT NOT NULL DEFAULT '',
                changed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS field_definitions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL,
                field_type TEXT NOT NULL,
                options_json TEXT NOT NULL DEFAULT '[]',
                show_on_quick_add INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS activity_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                action TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

        # Safe migration for existing databases missing lob_id / sub_lob_id
        task_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(tasks)").fetchall()
        }
        if "lob_id" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN lob_id INTEGER REFERENCES lobs(id)")
        if "sub_lob_id" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN sub_lob_id INTEGER REFERENCES sub_lobs(id)")

        # Seed default groups
        for group_name, perms in DEFAULT_GROUPS.items():
            conn.execute(
                "INSERT OR IGNORE INTO groups (name, permissions_json) VALUES (?, ?)",
                (group_name, json.dumps(perms)),
            )

        # Ensure Admin group gets page_digest if DB already existed
        admin_grp = conn.execute("SELECT id, permissions_json FROM groups WHERE name = 'Admin'").fetchone()
        if admin_grp:
            ap = json.loads(admin_grp["permissions_json"] or "{}")
            if "page_digest" not in ap:
                ap["page_digest"] = True
                conn.execute("UPDATE groups SET permissions_json = ? WHERE id = ?", (json.dumps(ap), admin_grp["id"]))

        # Seed default digest settings if missing
        conn.execute(
            "INSERT OR IGNORE INTO app_settings (key, value_json, updated_at) VALUES ('digest_config', ?, ?)",
            (json.dumps(DEFAULT_DIGEST_CONFIG), utc_now()),
        )

        # Seed initial Admin if no users exist yet
        user_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if user_count == 0:
            admin_group_id = conn.execute(
                "SELECT id FROM groups WHERE name = 'Admin'"
            ).fetchone()["id"]
            admin_email = os.getenv("ADMIN_EMAIL", "admin@yourcompany.com").strip().lower()
            admin_pw = os.getenv("ADMIN_PASSWORD", "changeme123")
            admin_name = os.getenv("ADMIN_NAME", "Admin").strip()
            conn.execute(
                """
                INSERT INTO users (email, display_name, password_hash, group_id, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (admin_email, admin_name, password_hasher.hash(admin_pw), admin_group_id, utc_now()),
            )

        # Seed starter custom field definitions if empty
        field_count = conn.execute("SELECT COUNT(*) AS c FROM field_definitions").fetchone()["c"]
        if field_count == 0:
            starter_fields = [
                ("channel", "Sales Channel", "dropdown", ["Shopify", "Amazon", "TikTok Shop", "Walmart"], 0, 1, 10),
                ("sku", "SKU / Product", "text", [], 0, 1, 20),
                ("priority", "Priority", "dropdown", ["Normal", "High", "Urgent"], 0, 1, 30),
            ]
            for key, label, ftype, opts, quick_add, active, sort_order in starter_fields:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO field_definitions
                        (key, label, field_type, options_json, show_on_quick_add, is_active, sort_order)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (key, label, ftype, json.dumps(opts), quick_add, active, sort_order),
                )

        # Seed starter LOBs & Sub-LOBs if empty
        lob_count = conn.execute("SELECT COUNT(*) AS c FROM lobs").fetchone()["c"]
        if lob_count == 0:
            starter_lobs = [
                ("Design", ["Packaging", "Ad Creative", "Product Listing"]),
                ("Marketing", ["TikTok Shop", "Amazon", "Email / Retention"]),
                ("Warehouse", ["FBA Prep", "Inventory Count", "Shipping"]),
            ]
            for idx, (lob_name, subs) in enumerate(starter_lobs, start=1):
                cur = conn.execute(
                    "INSERT OR IGNORE INTO lobs (name, is_active, sort_order) VALUES (?, 1, ?)",
                    (lob_name, idx * 10),
                )
                lob_id = cur.lastrowid or conn.execute(
                    "SELECT id FROM lobs WHERE name = ?", (lob_name,)
                ).fetchone()["id"]
                for s_idx, sub_name in enumerate(subs, start=1):
                    conn.execute(
                        "INSERT OR IGNORE INTO sub_lobs (lob_id, name, is_active, sort_order) VALUES (?, ?, 1, ?)",
                        (lob_id, sub_name, s_idx * 10),
                    )

        should_seed_demo = SEED_DEMO_DATA if seed_demo is None else seed_demo
        if should_seed_demo:
            _seed_demo_data(conn)

        conn.commit()
    finally:
        conn.close()


def _seed_demo_data(conn: sqlite3.Connection) -> None:
    """Seed a small realistic e-commerce team & sample tasks once."""
    task_count = conn.execute("SELECT COUNT(*) AS c FROM tasks").fetchone()["c"]
    user_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    if task_count > 0 or user_count > 1:
        return

    now = utc_now()
    today = date.today()
    d = lambda offset: (today + timedelta(days=offset)).isoformat()
    ts = lambda offset: (datetime.now(timezone.utc) + timedelta(days=offset)).isoformat(timespec="seconds")

    groups = {
        r["name"]: r["id"]
        for r in conn.execute("SELECT id, name FROM groups").fetchall()
    }
    admin = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
    admin_id = admin["id"]

    demo_pw = password_hasher.hash("demo123")
    demo_users = [
        ("maya@yourcompany.com", "Maya Chen", "Design"),
        ("leo@yourcompany.com", "Leo Patel", "Marketing"),
        ("sam@yourcompany.com", "Sam Rivera", "Warehouse"),
    ]
    ids: dict[str, int] = {"admin": admin_id}
    for email, name, gname in demo_users:
        cur = conn.execute(
            """
            INSERT INTO users (email, display_name, password_hash, group_id, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (email, name, demo_pw, groups[gname], now),
        )
        ids[name.split()[0].lower()] = cur.lastrowid

    def add_task(
        title: str,
        owner: str,
        status: str,
        orig_due: str | None,
        curr_due: str | None,
        note: str = "",
        link_url: str = "",
        parent_id: int | None = None,
        custom: dict | None = None,
        submitted_at: str | None = None,
        completed_at: str | None = None,
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO tasks (
                parent_id, title, owner_id, status,
                original_due_date, current_due_date,
                note, link_url, custom_fields_json,
                submitted_for_review_at, completed_at,
                created_by, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parent_id,
                title,
                ids[owner],
                status,
                orig_due,
                curr_due,
                note,
                link_url,
                json.dumps(custom or {}),
                submitted_at,
                completed_at,
                admin_id,
                now,
                now,
            ),
        )
        return cur.lastrowid

    # Shared parent task with multi-person subtasks (visible to siblings!)
    parent_id = add_task(
        "Summer Mango Bundle Launch",
        "admin",
        "in_progress",
        d(3),
        d(3),
        note="Coordinate creative assets, ad copy, and FBA carton prep.",
        link_url="https://drive.google.com",
        custom={"channel": "Amazon", "sku": "SKU-402", "priority": "High"},
    )
    add_task(
        "Resize hero banner for SKU-402",
        "maya",
        "in_progress",
        d(-2),
        d(-2),
        note="Working on mobile crop variant.",
        parent_id=parent_id,
        custom={"channel": "Shopify", "sku": "SKU-402"},
    )
    add_task(
        "Write TikTok launch ad hooks",
        "leo",
        "todo",
        d(1),
        d(1),
        note="Waiting on final hero crop to match color theme.",
        parent_id=parent_id,
        custom={"channel": "TikTok Shop", "sku": "SKU-402"},
    )
    add_task(
        "Prep 40-carton FBA shipment",
        "sam",
        "blocked",
        d(0),
        d(0),
        note="Short 6 master carton labels — printer out of ribbon.",
        parent_id=parent_id,
        custom={"channel": "Amazon", "sku": "SKU-402"},
    )

    # Standalone tasks
    t_ext = add_task(
        "Finalize packaging dieline v3",
        "maya",
        "ready_for_review",
        d(-4),
        d(-1),
        note="Uploaded updated bleed lines to Drive.",
        link_url="https://figma.com",
        custom={"sku": "SKU-118", "priority": "High"},
        submitted_at=ts(-1),
    )
    conn.execute(
        """
        INSERT INTO deadline_changes (task_id, old_date, new_date, changed_by, reason, changed_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (t_ext, d(-4), d(-1), admin_id, "Vendor sent revised barcode spec.", now),
    )

    add_task(
        "Cycle count aisle B2 inventory",
        "sam",
        "done",
        d(-3),
        d(-3),
        note="Count matched system within 0.2%.",
        custom={"channel": "Shopify"},
        submitted_at=ts(-3),
        completed_at=ts(-2),
    )
    add_task(
        "Audit Q1 abandoned cart emails",
        "leo",
        "done",
        d(-5),
        d(-5),
        note="Updated subject lines for step 2.",
        custom={"channel": "Shopify"},
        submitted_at=ts(-3),
        completed_at=ts(-3),
    )
    add_task(
        "Draft influencer unboxing brief",
        "leo",
        "todo",
        None,
        None,
        note="No date set yet — owner can lock initial target date.",
        custom={"channel": "TikTok Shop"},
    )
    add_task(
        "Organize winter clearance pallet",
        "sam",
        "todo",
        d(0),
        d(0),
        note="Move to front dock bay 3.",
        custom={"priority": "Normal"},
    )
    add_task(
        "Approve retail shelf display proof",
        "admin",
        "todo",
        d(0),
        d(0),
        note="Check gold foil swatch before print run.",
        custom={"channel": "Walmart", "priority": "Urgent"},
    )

    log_activity(conn, parent_id, admin_id, "created", {"title": "Summer Mango Bundle Launch", "demo": True})

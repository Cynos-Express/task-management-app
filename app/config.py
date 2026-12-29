"""Central configuration, constants, status definitions, and permission schema."""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY", "dev-insecure-secret-change-me")
DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "tasks.db")))
if not DB_PATH.is_absolute():
    DB_PATH = BASE_DIR / DB_PATH

HTTPS_ONLY = os.getenv("HTTPS_ONLY", "false").lower() == "true"
TRUST_CF_ACCESS_HEADER = os.getenv("TRUST_CF_ACCESS_HEADER", "false").lower() == "true"
SEED_DEMO_DATA = os.getenv("SEED_DEMO_DATA", "true").lower() == "true"

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_AUTH_ENABLED = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

AI_PROVIDER = os.getenv("AI_PROVIDER", "none").strip().lower()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash-lite").strip()
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "").strip()
ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5").strip()
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b").strip()

AI_CONFIGURED = (
    (AI_PROVIDER == "gemini" and bool(GEMINI_API_KEY))
    or (AI_PROVIDER == "anthropic" and bool(ANTHROPIC_API_KEY))
    or (AI_PROVIDER == "ollama" and bool(OLLAMA_BASE_URL))
)

SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASS = os.getenv("SMTP_PASS", "").strip()
SMTP_FROM = os.getenv("SMTP_FROM", "").strip() or SMTP_USER
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
SMTP_CONFIGURED = bool(SMTP_HOST and SMTP_FROM)

DEFAULT_DIGEST_CONFIG = {
    "recipient_email": "",
    "subject_template": "Team Update — {date}",
    "include_done": True,
    "include_ready_for_review": True,
    "include_in_progress": True,
    "include_todo_due_today": False,
    "include_blocked": True,
    "include_overdue": False,
    "group_by": "person",          # "person" | "lob" | "section"
    "format_style": "simple",      # "simple" | "detailed"
    "include_group_ids": [],       # empty = all groups
    "include_lob_ids": [],         # empty = all LOBs
    "exclude_inactive_users": True,
    "show_lob": False,
    "show_due_date": False,
    "show_notes": False,
}

STATUS_ORDER = ["todo", "in_progress", "blocked", "ready_for_review", "done"]

STATUS_LABELS = {
    "todo": "To Do",
    "in_progress": "In Progress",
    "blocked": "Blocked",
    "ready_for_review": "Ready for Review",
    "done": "Done",
}

STATUS_BADGE_CLASSES = {
    "todo": "bg-zinc-100 text-zinc-700 ring-1 ring-inset ring-zinc-300/80",
    "in_progress": "bg-indigo-50 text-indigo-700 ring-1 ring-inset ring-indigo-600/20",
    "blocked": "bg-rose-50 text-rose-700 ring-1 ring-inset ring-rose-600/20",
    "ready_for_review": "bg-amber-50 text-amber-700 ring-1 ring-inset ring-amber-600/25",
    "done": "bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-600/20",
}

GENERIC_BUCKETS = {
    "todo": "Active",
    "in_progress": "Active",
    "blocked": "Blocked",
    "ready_for_review": "In Review",
    "done": "Completed",
}

BUCKET_BADGE_CLASSES = {
    "Active": "bg-indigo-50 text-indigo-700 ring-1 ring-inset ring-indigo-600/20",
    "Blocked": "bg-rose-50 text-rose-700 ring-1 ring-inset ring-rose-600/20",
    "In Review": "bg-amber-50 text-amber-700 ring-1 ring-inset ring-amber-600/25",
    "Completed": "bg-zinc-100 text-zinc-600 ring-1 ring-inset ring-zinc-300/80",
}

FIELD_TYPES = ("text", "dropdown", "url", "checkbox")

# Most restrictive defaults for every permission key.
# Resolution order: user_override -> group_default -> DEFAULT_PERMS[key] -> False
DEFAULT_PERMS = {
    "page_home": True,
    "page_workload": True,
    "page_master": False,
    "page_scorecard": False,
    "page_digest": False,
    "page_admin": False,
    "feature_ai_parse": True,
    "feature_duplicate_search": True,
    "scope_tasks": "own",             # "own" | "group" | "all"
    "shared_parent_view": "siblings", # "siblings" | "own_only"
    "can_edit_locked_dates": False,
    "can_approve_done": False,
    "can_assign_others": False,
    "can_manage_fields": False,
}

# Metadata driving the /admin Switchboard & Group Editor UI directly from Python
PERM_BUCKETS = [
    {
        "title": "App Pages (Nav Tabs & Route Gates)",
        "items": [
            {"key": "page_home", "label": "Home / Task Input (/)", "type": "bool", "desc": "Quick task logging screen."},
            {"key": "page_workload", "label": "My Tasks (/workload)", "type": "bool", "desc": "Personal task queue."},
            {"key": "page_master", "label": "Master Board (/master)", "type": "bool", "desc": "Bird's-eye table across scope."},
            {"key": "page_scorecard", "label": "Scorecard (/scorecard)", "type": "bool", "desc": "Per-person missed deadline metrics."},
            {"key": "page_digest", "label": "Founder Digest (/digest)", "type": "bool", "desc": "Daily completed & working-on summary report."},
            {"key": "page_admin", "label": "Admin (/admin)", "type": "bool", "desc": "Users, groups, permissions & fields."},
            {"key": "feature_ai_parse", "label": "AI Quick-Input", "type": "bool", "desc": "Allows smart text parsing to pre-fill form."},
        ],
    },
    {
        "title": "Visibility & Scope",
        "items": [
            {
                "key": "scope_tasks",
                "label": "Task View Scope",
                "type": "enum",
                "options": [("own", "Own Only"), ("group", "Group"), ("all", "All Company")],
                "desc": "Controls whose tasks appear in Master Board & queries.",
            },
            {
                "key": "shared_parent_view",
                "label": "Shared Parent Visibility",
                "type": "enum",
                "options": [("siblings", "All Siblings"), ("own_only", "Own Subtask Only")],
                "desc": "See coworker subtasks under a shared parent task.",
            },
            {
                "key": "feature_duplicate_search",
                "label": "Duplicate Title Search",
                "type": "bool",
                "desc": "Title-only fuzzy match dropdown while typing.",
            },
        ],
    },
    {
        "title": "Action Locks",
        "items": [
            {"key": "can_edit_locked_dates", "label": "Edit Locked Due Dates", "type": "bool", "desc": "Override due dates after they lock."},
            {"key": "can_approve_done", "label": "Approve Done (Close Review)", "type": "bool", "desc": "Mark tasks Done or kick back to In Progress."},
            {"key": "can_assign_others", "label": "Assign Tasks to Others", "type": "bool", "desc": "Choose task owner & split shared subtasks."},
            {"key": "can_manage_fields", "label": "Manage Custom Fields", "type": "bool", "desc": "Create, edit, or hide custom fields."},
        ],
    },
]

DEFAULT_GROUPS = {
    "Admin": {
        **DEFAULT_PERMS,
        "page_master": True,
        "page_scorecard": True,
        "page_digest": True,
        "page_admin": True,
        "scope_tasks": "all",
        "shared_parent_view": "siblings",
        "can_edit_locked_dates": True,
        "can_approve_done": True,
        "can_assign_others": True,
        "can_manage_fields": True,
    },
    "Lead": {
        **DEFAULT_PERMS,
        "page_master": True,
        "scope_tasks": "group",
        "shared_parent_view": "siblings",
        "can_assign_others": True,
    },
    "Design": {**DEFAULT_PERMS},
    "Marketing": {**DEFAULT_PERMS},
    "Warehouse": {**DEFAULT_PERMS},
}

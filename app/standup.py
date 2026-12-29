"""Daily Standup Notes parser (AI-enhanced when configured, deterministic Python always)."""

import json
import re
from datetime import date, timedelta
from typing import Any

from app.ai_parser import _call_text_llm
from app.config import AI_CONFIGURED, STATUS_LABELS

WEEKDAYS = {
    "monday": 0, "mon": 0,
    "tuesday": 1, "tue": 1, "tues": 1,
    "wednesday": 2, "wed": 2,
    "thursday": 3, "thu": 3, "thur": 3, "thurs": 3,
    "friday": 4, "fri": 4,
    "saturday": 5, "sat": 5,
    "sunday": 6, "sun": 6,
}


def _next_weekday(ref: date, target_wd: int, force_next: bool = False) -> date:
    days_ahead = (target_wd - ref.weekday()) % 7
    if days_ahead == 0 and force_next:
        days_ahead = 7
    return ref + timedelta(days=days_ahead)


def _extract_due_date(text: str, ref: date) -> tuple[str, str]:
    """Extract a due date from natural text and return (iso_date, cleaned_text)."""
    cleaned = text

    # YYYY-MM-DD
    m = re.search(r"\b(?:by|due|on)?\s*(\d{4}-\d{2}-\d{2})\b", cleaned, flags=re.IGNORECASE)
    if m:
        try:
            d = date.fromisoformat(m.group(1))
            cleaned = (cleaned[:m.start()] + cleaned[m.end():]).strip()
            return d.isoformat(), cleaned
        except ValueError:
            pass

    # M/D or MM/DD (optional /YYYY)
    m = re.search(r"\b(?:by|due|on)?\s*(\d{1,2})/(\d{1,2})(?:/(\d{2,4}))?\b", cleaned, flags=re.IGNORECASE)
    if m:
        mo, dy = int(m.group(1)), int(m.group(2))
        yr_raw = m.group(3)
        yr = ref.year if not yr_raw else (2000 + int(yr_raw) if len(yr_raw) == 2 else int(yr_raw))
        try:
            d = date(yr, mo, dy)
            if not yr_raw and d < ref - timedelta(days=30):
                d = date(yr + 1, mo, dy)
            cleaned = (cleaned[:m.start()] + cleaned[m.end():]).strip()
            return d.isoformat(), cleaned
        except ValueError:
            pass

    # today / tomorrow / tmrw
    m = re.search(r"\b(?:by|due|for)?\s*(today|tomorrow|tmrw)\b", cleaned, flags=re.IGNORECASE)
    if m:
        word = m.group(1).lower()
        d = ref if word == "today" else ref + timedelta(days=1)
        cleaned = (cleaned[:m.start()] + cleaned[m.end():]).strip()
        return d.isoformat(), cleaned

    # (next) weekday
    wd_pattern = "|".join(WEEKDAYS.keys())
    m = re.search(
        rf"\b(?:by|due|on)?\s*(next\s+)?({wd_pattern})\b",
        cleaned,
        flags=re.IGNORECASE,
    )
    if m:
        force_next = bool(m.group(1))
        wd = WEEKDAYS[m.group(2).lower()]
        d = _next_weekday(ref, wd, force_next=force_next)
        cleaned = (cleaned[:m.start()] + cleaned[m.end():]).strip()
        return d.isoformat(), cleaned

    return "", cleaned


def _match_owner(
    text: str,
    users: list[dict[str, Any]],
    fallback_owner_id: int,
) -> tuple[int, str, bool]:
    """Find owner referenced in text. Returns (owner_id, remaining_text, explicitly_matched)."""
    # Build candidate tokens sorted longest first
    candidates: list[tuple[str, dict[str, Any]]] = []
    for u in users:
        full = u["display_name"].strip()
        first = full.split()[0] if full else ""
        if full:
            candidates.append((full.lower(), u))
        if first and len(first) >= 2 and first.lower() != full.lower():
            candidates.append((first.lower(), u))
    candidates.sort(key=lambda item: len(item[0]), reverse=True)

    low = text.lower()
    # 1. Leading prefix: "Maya: ...", "Maya - ...", "@Maya ..."
    for token, u in candidates:
        esc = re.escape(token)
        m = re.match(rf"^@?{esc}\s*(?:[:\-–—]|needs\s+to|should|will|to)\s+(.+)$", text, flags=re.IGNORECASE)
        if m:
            return u["id"], m.group(1).strip(), True
        m2 = re.match(rf"^@?{esc}\s+(.+)$", text, flags=re.IGNORECASE)
        if m2:
            return u["id"], m2.group(1).strip(), True

    # 2. Inline "@name" or "assign to name" / "for name"
    for token, u in candidates:
        esc = re.escape(token)
        if re.search(rf"(?:@|\b(?:for|assign(?:\s+to)?)\s+){esc}\b", low):
            cleaned = re.sub(
                rf"\s*(?:@|\b(?:for|assign(?:\s+to)?)\s+){esc}\b",
                "",
                text,
                count=1,
                flags=re.IGNORECASE,
            ).strip()
            return u["id"], cleaned, True

    return fallback_owner_id, text, False


def _match_lob(
    text: str,
    owner: dict[str, Any] | None,
    lobs: list[dict[str, Any]],
) -> tuple[int | None, int | None]:
    """Match Sub-LOB or LOB mentioned in text, or fall back to owner's group name."""
    low = text.lower()

    # Check Sub-LOBs first (most specific)
    for lob in lobs:
        for sub in lob.get("sub_lobs", []):
            if re.search(rf"\b{re.escape(sub['name'].lower())}\b", low):
                return lob["id"], sub["id"]

    # Check LOB names
    for lob in lobs:
        if re.search(rf"\b{re.escape(lob['name'].lower())}\b", low):
            return lob["id"], None

    # Fall back to owner's group name if a LOB has the same name (e.g. Design/Marketing/Warehouse)
    if owner and owner.get("group_name"):
        g_low = owner["group_name"].strip().lower()
        for lob in lobs:
            if lob["name"].strip().lower() == g_low:
                return lob["id"], None

    # Default to first active LOB if available
    if lobs:
        return lobs[0]["id"], None
    return None, None


def parse_standup_notes_deterministic(
    raw_notes: str,
    users: list[dict[str, Any]],
    lobs: list[dict[str, Any]],
    default_owner_id: int,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """Parse multi-line standup notes into structured task drafts without external AI."""
    ref = today or date.today()
    users_by_id = {u["id"]: u for u in users}
    drafts: list[dict[str, Any]] = []
    current_speaker_id = default_owner_id

    for raw_line in raw_notes.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Strip common bullet/number prefixes
        line = re.sub(r"^(?:[-*•]+|\d+[.)])\s*", "", line).strip()
        if not line:
            continue

        # Check if this line is just a speaker section header like "Maya:" or "Sam -"
        header_match = re.match(r"^@?([A-Za-z][A-Za-z\s]{1,30})[:\-]\s*$", line)
        if header_match:
            speaker_name = header_match.group(1).strip().lower()
            for u in users:
                full = u["display_name"].lower()
                first = full.split()[0]
                if speaker_name in (full, first):
                    current_speaker_id = u["id"]
                    break
            continue

        owner_id, remainder, explicit_owner = _match_owner(line, users, current_speaker_id)
        if explicit_owner and not raw_line.startswith((" ", "\t", "-", "*", "•")):
            current_speaker_id = owner_id

        # Extract URL if present
        link_url = ""
        url_m = re.search(r"(https?://\S+)", remainder)
        if url_m:
            link_url = url_m.group(1).rstrip(".,);")
            remainder = (remainder[:url_m.start()] + remainder[url_m.end():]).strip()

        # Detect status & blocker note
        status = "todo"
        note = ""
        blk_m = re.search(r"\b(?:blocked|stuck)\s*(?:on|because|:|-)?\s*(.+)$", remainder, flags=re.IGNORECASE)
        if blk_m:
            status = "blocked"
            note = blk_m.group(1).strip(" ,.-")
            # Remove trailing blocker clause if it's after a comma/dash
            pre = remainder[:blk_m.start()].strip(" ,.-")
            if len(pre) >= 4:
                remainder = pre
        elif re.search(r"\bwaiting\s+on\b", remainder, flags=re.IGNORECASE):
            status = "blocked"
            note = remainder.strip()
        elif re.search(r"\b(?:ready\s+for\s+review|needs\s+review)\b", remainder, flags=re.IGNORECASE):
            status = "ready_for_review"
            remainder = re.sub(r"\b(?:ready\s+for\s+review|needs\s+review)\b", "", remainder, flags=re.IGNORECASE).strip()
        elif re.search(r"\b(?:in\s+progress|working\s+on)\b", remainder, flags=re.IGNORECASE):
            status = "in_progress"
            remainder = re.sub(r"\b(?:in\s+progress|working\s+on)\b", "", remainder, flags=re.IGNORECASE).strip()

        due_date, title_clean = _extract_due_date(remainder, ref)
        if status == "blocked" and not note:
            note = "Blocked — see standup notes"

        # Clean stray trailing/leading punctuation
        title_clean = re.sub(r"\s{2,}", " ", title_clean).strip(" ,;:-")
        if not title_clean:
            title_clean = remainder.strip(" ,;:-") or line

        lob_id, sub_lob_id = _match_lob(line, users_by_id.get(owner_id), lobs)

        drafts.append(
            {
                "title": title_clean,
                "owner_id": owner_id,
                "lob_id": lob_id,
                "sub_lob_id": sub_lob_id,
                "due_date": due_date,
                "status": status if status in STATUS_LABELS and status != "done" else "todo",
                "note": note,
                "link_url": link_url,
            }
        )

    return drafts


async def parse_standup_notes(
    raw_notes: str,
    users: list[dict[str, Any]],
    lobs: list[dict[str, Any]],
    default_owner_id: int,
    today: date | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Parse standup notes using AI if configured, falling back to deterministic Python."""
    ref = today or date.today()
    clean = raw_notes.strip()
    if not clean:
        return [], "empty"

    if AI_CONFIGURED:
        try:
            roster = [{"id": u["id"], "name": u["display_name"], "group": u.get("group_name", "")} for u in users]
            lob_catalog = [
                {
                    "id": l["id"],
                    "name": l["name"],
                    "sub_lobs": [{"id": s["id"], "name": s["name"]} for s in l.get("sub_lobs", [])],
                }
                for l in lobs
            ]
            system_prompt = (
                f"Today is {ref.isoformat()}. Parse daily standup meeting notes into a JSON array of tasks.\n"
                f"Team members: {json.dumps(roster)}\n"
                f"LOB catalog: {json.dumps(lob_catalog)}\n"
                "For each task return an object with keys:\n"
                "- title: concise actionable task title\n"
                f"- owner_id: matching team member id (default {default_owner_id})\n"
                "- lob_id: matching LOB id from catalog (required if catalog non-empty)\n"
                "- sub_lob_id: matching sub_lob id or null\n"
                "- due_date: YYYY-MM-DD resolving relative dates, or empty string\n"
                "- status: one of todo, in_progress, blocked, ready_for_review\n"
                "- note: blocker reason or brief note if mentioned, else empty string\n"
                "- link_url: URL if mentioned, else empty string\n"
                "Return ONLY a JSON array."
            )
            raw_out = await _call_text_llm(system_prompt, clean)
            raw_out = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_out.strip(), flags=re.IGNORECASE | re.DOTALL).strip()
            parsed = json.loads(raw_out)
            if isinstance(parsed, list) and parsed:
                valid_user_ids = {u["id"] for u in users}
                valid_lob_ids = {l["id"] for l in lobs}
                sub_to_lob = {s["id"]: l["id"] for l in lobs for s in l.get("sub_lobs", [])}
                results: list[dict[str, Any]] = []
                for item in parsed:
                    if not isinstance(item, dict) or not str(item.get("title", "")).strip():
                        continue
                    oid = item.get("owner_id")
                    oid = oid if oid in valid_user_ids else default_owner_id
                    lid = item.get("lob_id")
                    sid = item.get("sub_lob_id")
                    if sid in sub_to_lob:
                        lid = sub_to_lob[sid]
                    elif lid not in valid_lob_ids:
                        sid = None
                        lid = lobs[0]["id"] if lobs else None
                    st = str(item.get("status") or "todo").strip().lower()
                    if st not in STATUS_LABELS or st == "done":
                        st = "todo"
                    due = str(item.get("due_date") or "").strip()
                    if due and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due):
                        due = ""
                    note = str(item.get("note") or "").strip()
                    if st == "blocked" and not note:
                        note = "Blocked — see standup notes"
                    results.append(
                        {
                            "title": " ".join(str(item["title"]).split()),
                            "owner_id": oid,
                            "lob_id": lid,
                            "sub_lob_id": sid,
                            "due_date": due,
                            "status": st,
                            "note": note,
                            "link_url": str(item.get("link_url") or "").strip(),
                        }
                    )
                if results:
                    return results, "ai"
        except Exception:
            pass

    return parse_standup_notes_deterministic(clean, users, lobs, default_owner_id, today=ref), "rules"

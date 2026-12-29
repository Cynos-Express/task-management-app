"""Optional AI Quick-Input parser (strictly pre-fills form fields, never writes to DB).

Supports:
- Gemini API (AI_PROVIDER=gemini)
- Anthropic Claude API (AI_PROVIDER=anthropic)
- Local Ollama on Apple Silicon / desktop (AI_PROVIDER=ollama)
"""

import json
import re
from datetime import date
from typing import Any

import httpx

from app.config import (
    AI_PROVIDER,
    ANTHROPIC_API_KEY,
    ANTHROPIC_MODEL,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    STATUS_LABELS,
)


def _system_prompt() -> str:
    today = date.today().isoformat()
    return (
        f"Today is {today}. Extract task fields from the employee's short note as a JSON object "
        "with exact keys: title, due_date, status, note, link_url.\n"
        "- title: concise actionable task title.\n"
        "- due_date: resolve relative dates like 'tomorrow' or 'Friday' to YYYY-MM-DD, else empty string.\n"
        "- status: one of todo, in_progress, blocked, ready_for_review (default todo).\n"
        "- note: short context or blocker reason if mentioned, else empty string.\n"
        "- link_url: URL if mentioned, else empty string.\n"
        "Return ONLY valid JSON."
    )


def _sanitize_result(raw: dict[str, Any]) -> dict[str, str]:
    status = str(raw.get("status") or "todo").strip().lower()
    if status not in STATUS_LABELS or status == "done":
        status = "todo"
    due = str(raw.get("due_date") or "").strip()
    if due and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due):
        due = ""
    return {
        "title": str(raw.get("title") or "").strip(),
        "due_date": due,
        "status": status,
        "note": str(raw.get("note") or "").strip(),
        "link_url": str(raw.get("link_url") or "").strip(),
    }


def _extract_json_object(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            raise ValueError("AI response did not contain valid JSON.")
        return json.loads(match.group(0))


async def parse_task_text(raw_text: str) -> dict[str, str]:
    text = raw_text.strip()
    if not text:
        raise ValueError("Please enter a short description to parse.")

    prompt = _system_prompt()

    if AI_PROVIDER == "gemini":
        if not GEMINI_API_KEY:
            raise ValueError("GEMINI_API_KEY is not configured in .env.")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
        payload = {
            "systemInstruction": {"parts": [{"text": prompt}]},
            "contents": [{"parts": [{"text": text}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, params={"key": GEMINI_API_KEY}, json=payload)
            resp.raise_for_status()
            body = resp.json()
        out_text = body["candidates"][0]["content"]["parts"][0]["text"]
        return _sanitize_result(_extract_json_object(out_text))

    if AI_PROVIDER == "anthropic":
        if not ANTHROPIC_API_KEY:
            raise ValueError("ANTHROPIC_API_KEY is not configured in .env.")
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": ANTHROPIC_MODEL,
            "max_tokens": 300,
            "system": prompt,
            "messages": [{"role": "user", "content": text}],
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            body = resp.json()
        out_text = body["content"][0]["text"]
        return _sanitize_result(_extract_json_object(out_text))

    if AI_PROVIDER == "ollama":
        url = f"{OLLAMA_BASE_URL}/api/chat"
        payload = {
            "model": OLLAMA_MODEL,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": prompt},
                {"role": "user", "content": text},
            ],
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            body = resp.json()
        out_text = body["message"]["content"]
        return _sanitize_result(_extract_json_object(out_text))

    raise ValueError("AI Quick-Input is disabled. Set AI_PROVIDER in .env to enable it.")


async def _call_text_llm(system_prompt: str, user_text: str) -> str:
    """Call the configured AI provider and return plain text."""
    if AI_PROVIDER == "gemini":
        if not GEMINI_API_KEY:
            raise ValueError("GEMINI_API_KEY is not configured in .env.")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"parts": [{"text": user_text}]}],
        }
        async with httpx.AsyncClient(timeout=25.0) as client:
            resp = await client.post(url, params={"key": GEMINI_API_KEY}, json=payload)
            resp.raise_for_status()
            body = resp.json()
        return str(body["candidates"][0]["content"]["parts"][0]["text"]).strip()

    if AI_PROVIDER == "anthropic":
        if not ANTHROPIC_API_KEY:
            raise ValueError("ANTHROPIC_API_KEY is not configured in .env.")
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": ANTHROPIC_MODEL,
            "max_tokens": 500,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_text}],
        }
        async with httpx.AsyncClient(timeout=25.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            body = resp.json()
        return str(body["content"][0]["text"]).strip()

    if AI_PROVIDER == "ollama":
        url = f"{OLLAMA_BASE_URL}/api/chat"
        payload = {
            "model": OLLAMA_MODEL,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_text},
            ],
        }
        async with httpx.AsyncClient(timeout=35.0) as client:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            body = resp.json()
        return str(body["message"]["content"]).strip()

    raise ValueError("AI is not enabled. Set AI_PROVIDER (gemini, anthropic, or ollama) in .env.")


async def simplify_digest_for_founder(raw_context: str, date_label: str) -> str:
    """Rewrite team task data into an ultra-short, plain-English founder summary."""
    if not raw_context.strip():
        return f"Team Update — {date_label}\n\nNo updates logged today."

    system_prompt = (
        f"You are writing a super short daily update for a busy company founder ({date_label}). "
        "Keep it as simple and human-readable as possible.\n"
        "Rules:\n"
        "- Only cover what each person got done today and what they are working on next (plus blockers only if critical).\n"
        "- Plain text only (NO markdown bold **, NO URLs, NO dates, NO status brackets, NO corporate fluff).\n"
        "- Combine or shorten awkward task titles into natural 4-8 word phrases.\n"
        "- Use this clean format:\n"
        "Name\n"
        "  Done: ...\n"
        "  Working on: ...\n"
        "  Stuck: ... (only if blocked)\n"
        "- Keep the entire message scannable in 10 seconds."
    )
    return await _call_text_llm(system_prompt, raw_context)

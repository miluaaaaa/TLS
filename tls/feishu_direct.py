#!/usr/bin/env python3
"""Durable local state for direct Feishu-to-Codex conversations."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import string
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from session_policy import (
    excluded_session_ids,
    included_session_ids,
    included_sessions_file,
    monitor_all_sessions,
    session_label,
)


STATE_DIR = Path.home() / ".local/state/tls/feishu-direct"
PAIRING_CODE_FILE = Path.home() / ".config/tls/feishu-pairing-code"
STATE_VERSION = 1
REPLY_CARD_REVISION = "native-composer-v1"


def state_dir() -> Path:
    return Path(os.environ.get("TLS_FEISHU_STATE_DIR", str(STATE_DIR)))


def pairing_code_file() -> Path:
    return Path(os.environ.get("TLS_FEISHU_PAIRING_CODE_FILE", str(PAIRING_CODE_FILE)))


def ensure_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def atomic_json(path: Path, payload: object) -> None:
    ensure_directory(path.parent)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def empty_state() -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "users": {},
        "seen": {},
        "inbox": [],
        "turns": [],
        "pairings": {},
        "notifications": [],
        "dashboards": {},
        "reply_cards": {},
        "message_routes": {},
        "reply_card_upgrades": {},
        "dashboard_requests": [],
        "dashboard_pickers": {},
        "workspaces": {},
        "session_model_overrides": {},
        "question_freeform_sessions": {},
        "qyp_group_sessions": {},
        "qyp_statuses": {},
        "delivery_attempts": [],
        "automl_access": {},
    }


def load_state() -> dict[str, Any]:
    try:
        payload = json.loads((state_dir() / "state.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_state()
    if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
        return empty_state()
    for key, expected in (("users", dict), ("seen", dict), ("inbox", list), ("turns", list)):
        if not isinstance(payload.get(key), expected):
            return empty_state()
    payload.setdefault("pairings", {})
    payload.setdefault("notifications", [])
    payload.setdefault("dashboards", {})
    payload.setdefault("reply_cards", {})
    payload.setdefault("message_routes", {})
    payload.setdefault("reply_card_upgrades", {})
    payload.setdefault("dashboard_requests", [])
    payload.setdefault("dashboard_pickers", {})
    payload.setdefault("workspaces", {})
    payload.setdefault("session_model_overrides", {})
    payload.setdefault("question_freeform_sessions", {})
    payload.setdefault("qyp_group_sessions", {})
    payload.setdefault("qyp_statuses", {})
    payload.setdefault("delivery_attempts", [])
    payload.setdefault("automl_access", {})
    if (
        not isinstance(payload["pairings"], dict)
        or not isinstance(payload["notifications"], list)
        or not isinstance(payload["dashboards"], dict)
        or not isinstance(payload["reply_cards"], dict)
        or not isinstance(payload["message_routes"], dict)
        or not isinstance(payload["reply_card_upgrades"], dict)
        or not isinstance(payload["dashboard_requests"], list)
        or not isinstance(payload["dashboard_pickers"], dict)
        or not isinstance(payload["workspaces"], dict)
        or not isinstance(payload["session_model_overrides"], dict)
        or not isinstance(payload["question_freeform_sessions"], dict)
        or not isinstance(payload["qyp_group_sessions"], dict)
        or not isinstance(payload["qyp_statuses"], dict)
        or not isinstance(payload["delivery_attempts"], list)
        or not isinstance(payload["automl_access"], dict)
    ):
        return empty_state()
    return payload


class locked_state:
    def __enter__(self) -> dict[str, Any]:
        ensure_directory(state_dir())
        self.handle = (state_dir() / "lock").open("a+", encoding="utf-8")
        os.chmod(state_dir() / "lock", 0o600)
        fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
        self.payload = load_state()
        return self.payload

    def __exit__(self, exc_type: object, _exc: object, _tb: object) -> None:
        if exc_type is None:
            atomic_json(state_dir() / "state.json", self.payload)
        fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        self.handle.close()


def claim_automl_access(
    limit: int,
    window_seconds: int,
    *,
    now: int | None = None,
) -> tuple[bool, int, int]:
    """Atomically reserve one server-wide AutoML request.

    The bucket is intentionally global to this TLS ingress, so a second
    process cannot bypass the limit by using a separate in-memory counter.
    Returns ``(allowed, remaining, retry_after_seconds)``.
    """

    limit = max(1, int(limit))
    window_seconds = max(1, int(window_seconds))
    now = int(time.time()) if now is None else int(now)
    cutoff = now - window_seconds
    with locked_state() as state:
        buckets = state["automl_access"]
        assert isinstance(buckets, dict)
        raw_values = buckets.get("global", [])
        values = sorted(
            int(value)
            for value in raw_values
            if isinstance(value, (int, float, str)) and str(value).lstrip("-").isdigit()
        ) if isinstance(raw_values, list) else []
        values = [value for value in values if value > cutoff]
        if len(values) >= limit:
            retry_after = max(1, values[0] + window_seconds - now)
            buckets["global"] = values[-max(limit, 1) :]
            return False, 0, retry_after
        values.append(now)
        buckets["global"] = values[-max(limit, 1) :]
        return True, limit - len(values), 0


def pairing_code() -> str:
    path = pairing_code_file()
    try:
        value = path.read_text(encoding="ascii").strip()
    except OSError:
        value = ""
    if len(value) == 8 and value.isalnum():
        return value
    alphabet = string.ascii_uppercase + string.digits
    value = "".join(secrets.choice(alphabet) for _ in range(8))
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(value + "\n")
    return value


def enqueue_message(item: dict[str, object], now: int | None = None) -> bool:
    message_id = str(item.get("message_id", ""))[:128]
    open_id = str(item.get("open_id", ""))[:128]
    if not message_id or not open_id:
        return False
    now = int(time.time()) if now is None else now
    record = {
        "message_id": message_id,
        "open_id": open_id,
        "chat_id": str(item.get("chat_id", ""))[:128],
        "chat_type": str(item.get("chat_type", ""))[:32],
        "root_id": str(item.get("root_id", ""))[:128],
        "parent_id": str(item.get("parent_id", ""))[:128],
        "thread_id": str(item.get("thread_id", ""))[:128],
        "message_type": str(item.get("message_type", ""))[:32],
        "text": str(item.get("text", ""))[:4000],
        "resource_type": str(item.get("resource_type", ""))[:32],
        "resource_key": str(item.get("resource_key", ""))[:256],
        "target_session_id": str(item.get("target_session_id", ""))[:128],
        "source": str(item.get("source", ""))[:32],
        "route_source": str(item.get("route_source", ""))[:32],
        "created_at": now,
    }
    with locked_state() as state:
        seen = state["seen"]
        inbox = state["inbox"]
        turns = state["turns"]
        assert isinstance(seen, dict) and isinstance(inbox, list) and isinstance(turns, list)
        cutoff = now - 7 * 86400
        state["seen"] = {key: value for key, value in seen.items() if int(value or 0) >= cutoff}
        if message_id in state["seen"] or _private_delivery_receipt(message_id) or any(
            isinstance(candidate, dict) and candidate.get("message_id") == message_id
            for candidate in inbox + turns
        ):
            return False
        private = record["source"] in {"workspace", "card_reply"} or record["chat_type"] == "p2p"
        if private:
            binding = state["users"].get(open_id, {})
            record["route_frozen"] = True
            if record["target_session_id"]:
                record["route_source"] = record["route_source"] or "explicit"
            elif record["parent_id"] or record["root_id"]:
                record["route_error"] = "unresolved_reply"
            elif binding.get("route_selection_required"):
                record["route_error"] = "selection_pending"
            else:
                record["target_session_id"] = str(binding.get("session_id", ""))
                record["route_source"] = "active_at_enqueue"
            if not record["target_session_id"]:
                record.setdefault("route_error", "missing_target")
        if record["source"] == "card_reply":
            duplicate_inbox = any(
                isinstance(candidate, dict)
                and candidate.get("source") == "card_reply"
                and candidate.get("chat_id") == record["chat_id"]
                and candidate.get("text") == record["text"]
                for candidate in inbox
            )
            duplicate_turn = any(
                isinstance(candidate, dict)
                and candidate.get("source") == "card_reply"
                and candidate.get("chat_id") == record["chat_id"]
                and candidate.get("user_message") == record["text"]
                and candidate.get("status") in {"inflight", "reply_pending"}
                for candidate in turns
            )
            if duplicate_inbox or duplicate_turn:
                state["seen"][message_id] = now
                return False
        state["seen"][message_id] = now
        inbox.append(record)
        del inbox[:-1000]
    return True


def next_inbox() -> dict[str, Any] | None:
    with locked_state() as state:
        inbox = state["inbox"]
        assert isinstance(inbox, list)
        return dict(inbox[0]) if inbox and isinstance(inbox[0], dict) else None


def freeze_legacy_private_inbox() -> None:
    with locked_state() as state:
        for item in state["inbox"]:
            if not isinstance(item, dict) or item.get("route_frozen"):
                continue
            if item.get("source") not in {"workspace", "card_reply"} and item.get("chat_type") != "p2p":
                continue
            item["route_frozen"] = True
            item["route_source"] = "legacy_explicit"
            if not item.get("target_session_id"):
                item["route_error"] = "legacy_target_unknown"


def claim_private_delivery(item: dict[str, Any], session_id: str) -> bool:
    with locked_state() as state:
        if any(turn.get("message_id") == item["message_id"] for turn in state["turns"]):
            return False
        if item.get("route_frozen") and item.get("target_session_id") != session_id:
            raise ValueError("Private delivery target differs from its queued route")
        with closing(_private_delivery_connection()) as database, database:
            inserted = database.execute(
                "INSERT OR IGNORE INTO deliveries(message_id, session_id, delivery_state, updated_at) VALUES (?, ?, 'dispatching', ?)",
                (item["message_id"], session_id, int(time.time())),
            ).rowcount
        if not inserted:
            return False
        state["turns"].append({
            "message_id": item["message_id"], "open_id": item["open_id"],
            "chat_id": item.get("chat_id", ""), "chat_type": item.get("chat_type", ""),
            "source": item.get("source", ""), "session_id": session_id,
            "route_source": item.get("route_source", ""), "user_message": item.get("text", ""),
            "status": "inflight", "delivery_state": "dispatching", "created_at": int(time.time()),
        })
        return True


def private_delivery_for_message(message_id: str) -> dict[str, Any]:
    receipt = _private_delivery_receipt(message_id)
    if receipt:
        return receipt
    with locked_state() as state:
        return next((dict(turn) for turn in state["turns"] if turn.get("message_id") == message_id), {})


def update_private_delivery(message_id: str, delivery_state: str) -> None:
    with locked_state() as state:
        with closing(_private_delivery_connection()) as database, database:
            database.execute(
                "UPDATE deliveries SET delivery_state = ?, updated_at = ? WHERE message_id = ?",
                (delivery_state, int(time.time()), message_id),
            )
        for turn in state["turns"]:
            if turn.get("message_id") == message_id:
                turn["delivery_state"] = delivery_state


def _private_delivery_connection() -> sqlite3.Connection:
    ensure_directory(state_dir())
    path = state_dir() / "private-deliveries.sqlite3"
    database = sqlite3.connect(path, timeout=5)
    os.chmod(path, 0o600)
    database.execute("PRAGMA synchronous=FULL")
    database.execute(
        "CREATE TABLE IF NOT EXISTS deliveries (message_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, delivery_state TEXT NOT NULL, updated_at INTEGER NOT NULL)"
    )
    return database


def _private_delivery_receipt(message_id: str) -> dict[str, Any]:
    if not (state_dir() / "private-deliveries.sqlite3").exists():
        return {}
    with closing(_private_delivery_connection()) as database:
        row = database.execute(
            "SELECT session_id, delivery_state FROM deliveries WHERE message_id = ?", (message_id,)
        ).fetchone()
    return {"message_id": message_id, "session_id": row[0], "delivery_state": row[1]} if row else {}


def remove_inbox(message_id: str) -> None:
    with locked_state() as state:
        inbox = state["inbox"]
        assert isinstance(inbox, list)
        state["inbox"] = [item for item in inbox if not isinstance(item, dict) or item.get("message_id") != message_id]


def binding_for(open_id: str) -> dict[str, Any] | None:
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if isinstance(binding, dict):
            normalize_binding(binding)
        return dict(binding) if isinstance(binding, dict) else None


def normalize_binding(binding: dict[str, Any]) -> None:
    current = str(binding.get("session_id", ""))
    sessions = binding.get("session_ids")
    if not isinstance(sessions, list):
        sessions = [current] if current else []
    binding["session_ids"] = list(dict.fromkeys(str(item) for item in sessions if item))
    if current and current not in binding["session_ids"]:
        binding["session_ids"].append(current)
    if not isinstance(binding.get("group_sessions"), dict):
        binding["group_sessions"] = {}
    manual = binding.get("manual_session_ids")
    if not isinstance(manual, list):
        manual = []
    binding["manual_session_ids"] = list(
        dict.fromkeys(str(item) for item in manual if item and str(item) in binding["session_ids"])
    )


def owned_session_ids(open_id: str) -> set[str]:
    binding = binding_for(open_id)
    return {str(item) for item in binding.get("session_ids", [])} if binding else set()


def bound_user_ids() -> list[str]:
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        return [str(open_id) for open_id, binding in users.items() if isinstance(binding, dict)]


def workspace_for(open_id: str) -> dict[str, Any]:
    with locked_state() as state:
        workspaces = state["workspaces"]
        assert isinstance(workspaces, dict)
        workspace = workspaces.get(open_id)
        return dict(workspace) if isinstance(workspace, dict) else {}


def session_model_override(session_id: str) -> dict[str, Any]:
    """Return a pending native Codex model/effort override for one session."""
    if not session_id:
        return {}
    with locked_state() as state:
        overrides = state["session_model_overrides"]
        assert isinstance(overrides, dict)
        value = overrides.get(session_id)
        return dict(value) if isinstance(value, dict) else {}


def save_session_model_override(
    session_id: str,
    model: str,
    effort: str,
    now: int | None = None,
) -> None:
    if not session_id or not model or not effort:
        raise ValueError("session model override requires session, model, and effort")
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        overrides = state["session_model_overrides"]
        assert isinstance(overrides, dict)
        overrides[session_id[:128]] = {
            "model": model[:128],
            "effort": effort[:32],
            "updated_at": now,
        }


def clear_session_model_override(session_id: str) -> None:
    if not session_id:
        return
    with locked_state() as state:
        overrides = state["session_model_overrides"]
        assert isinstance(overrides, dict)
        overrides.pop(session_id, None)


def save_question_freeform_session(
    open_id: str,
    session_id: str,
    prepared: bool,
    now: int | None = None,
) -> None:
    """Remember that a native question session is ready for mobile free text."""
    if not open_id or not session_id:
        return
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        sessions = state["question_freeform_sessions"]
        assert isinstance(sessions, dict)
        cutoff = now - 14 * 86400
        state["question_freeform_sessions"] = {
            key: value
            for key, value in sessions.items()
            if isinstance(value, dict) and int(value.get("updated_at", 0) or 0) >= cutoff
        }
        state["question_freeform_sessions"][session_id[:128]] = {
            "open_id": open_id[:128],
            "prepared": bool(prepared),
            "updated_at": now,
        }


def question_freeform_session(open_id: str, session_id: str) -> dict[str, Any]:
    if not open_id or not session_id:
        return {}
    with locked_state() as state:
        sessions = state["question_freeform_sessions"]
        assert isinstance(sessions, dict)
        value = sessions.get(session_id)
        if not isinstance(value, dict) or str(value.get("open_id", "")) != open_id:
            return {}
        return dict(value)


def clear_question_freeform_session(session_id: str) -> None:
    if not session_id:
        return
    with locked_state() as state:
        sessions = state["question_freeform_sessions"]
        assert isinstance(sessions, dict)
        sessions.pop(session_id, None)


def workspace_owner_for_chat(chat_id: str) -> str:
    if not chat_id:
        return ""
    with locked_state() as state:
        workspaces = state["workspaces"]
        assert isinstance(workspaces, dict)
        for open_id, workspace in workspaces.items():
            if isinstance(workspace, dict) and workspace.get("chat_id") == chat_id:
                return str(open_id)
    return ""


def dashboard_picker_for(open_id: str) -> dict[str, Any]:
    with locked_state() as state:
        pickers = state["dashboard_pickers"]
        assert isinstance(pickers, dict)
        picker = pickers.get(open_id)
        return dict(picker) if isinstance(picker, dict) else {}


def save_dashboard_picker(open_id: str, mode: str, terminal_token: str = "", now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        pickers = state["dashboard_pickers"]
        assert isinstance(pickers, dict)
        pickers[open_id] = {
            "mode": mode[:24],
            "terminal_token": terminal_token[:32],
            "updated_at": now,
        }


def clear_dashboard_picker(open_id: str) -> None:
    with locked_state() as state:
        pickers = state["dashboard_pickers"]
        assert isinstance(pickers, dict)
        pickers.pop(open_id, None)


def save_workspace(open_id: str, now: int | None = None, **updates: object) -> dict[str, Any]:
    now = int(time.time()) if now is None else now
    allowed = {
        "chat_id": 128,
        "root_message_id": 128,
        "thread_id": 128,
        "content_hash": 128,
        "card_schema": 16,
        "message_mode": 16,
        "dashboard_mode": 16,
        "topic_hash": 128,
        "topic_message_id": 128,
        "last_error": 240,
    }
    with locked_state() as state:
        workspaces = state["workspaces"]
        assert isinstance(workspaces, dict)
        current = workspaces.get(open_id)
        workspace = dict(current) if isinstance(current, dict) else {"created_at": now}
        for key, limit in allowed.items():
            if key in updates:
                workspace[key] = str(updates[key] or "")[:limit]
        for key in ("pinned",):
            if key in updates:
                workspace[key] = bool(updates[key])
        workspace["updated_at"] = now
        if updates.get("last_error"):
            workspace["last_attempt_at"] = now
        elif any(key in updates for key in ("chat_id", "root_message_id", "thread_id")):
            workspace["last_error"] = ""
            workspace["last_attempt_at"] = now
        workspaces[open_id] = workspace
        return dict(workspace)


def workspace_creation_due(open_id: str, now: int | None = None, retry_after: int = 300) -> bool:
    now = int(time.time()) if now is None else now
    workspace = workspace_for(open_id)
    if workspace.get("chat_id") and workspace.get("root_message_id"):
        return False
    last_attempt = int(workspace.get("last_attempt_at", 0) or 0)
    return not last_attempt or now - last_attempt >= retry_after


def mark_workspace_attempt(open_id: str, error: str = "", now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        workspaces = state["workspaces"]
        assert isinstance(workspaces, dict)
        current = workspaces.get(open_id)
        workspace = dict(current) if isinstance(current, dict) else {"created_at": now}
        workspace["last_attempt_at"] = now
        workspace["last_error"] = error[:240]
        workspace["updated_at"] = now
        workspaces[open_id] = workspace


def clear_workspace(open_id: str) -> None:
    with locked_state() as state:
        workspaces = state["workspaces"]
        assert isinstance(workspaces, dict)
        workspaces.pop(open_id, None)


def invalidate_workspace_for_chat(open_id: str, chat_id: str, error: str = "") -> bool:
    """Forget a workspace chat after Feishu says the bot is no longer a member."""

    with locked_state() as state:
        workspaces = state["workspaces"]
        assert isinstance(workspaces, dict)
        current = workspaces.get(open_id)
        if not isinstance(current, dict) or str(current.get("chat_id", "")) != str(chat_id):
            return False
        now = int(time.time())
        workspace = dict(current)
        for key in ("chat_id", "root_message_id", "thread_id", "content_hash", "topic_hash", "topic_message_id"):
            workspace.pop(key, None)
        workspace["message_mode"] = ""
        workspace["dashboard_mode"] = ""
        workspace["pinned"] = False
        workspace["last_attempt_at"] = now
        workspace["last_error"] = str(error or "workspace chat is no longer available")[:240]
        workspace["updated_at"] = now
        workspaces[open_id] = workspace
        return True


def owner_for_session(session_id: str) -> str:
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        bound_users: list[str] = []
        admin_users: list[str] = []
        for open_id, binding in users.items():
            if not isinstance(binding, dict):
                continue
            open_id = str(open_id)
            bound_users.append(open_id)
            normalize_binding(binding)
            if session_id in binding["session_ids"]:
                return open_id
            if str(binding.get("role", "")) == "admin":
                admin_users.append(open_id)
        # Private single-user mode intentionally treats every local user
        # session as owned by the sole paired Feishu user. Do not infer this
        # when multiple users are bound, where it would cross privacy lines.
        if monitor_all_sessions() and len(bound_users) == 1:
            return bound_users[0]
        # Full local monitoring must not silently drop a session merely
        # because it has not been explicitly selected yet. A single admin is
        # the only safe fallback when other member bindings also exist.
        if monitor_all_sessions() and len(admin_users) == 1:
            return admin_users[0]
    return ""


def claim_sessions_for_user(open_id: str, session_ids: list[str]) -> tuple[bool, str]:
    requested = list(dict.fromkeys(str(session_id) for session_id in session_ids if session_id))
    if not requested:
        return False, "至少需要一个 Session。"
    if set(requested) & excluded_session_ids():
        return False, "选中的 Session 包含本机排除项。"
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return False, "TLS 尚未绑定。"
        for user_id, candidate in users.items():
            if user_id == open_id or not isinstance(candidate, dict):
                continue
            normalize_binding(candidate)
            if set(requested) & set(candidate["session_ids"]):
                return False, "选中的 Session 已属于其他用户。"
        normalize_binding(binding)
        binding["session_ids"] = requested
        binding["manual_session_ids"] = [
            session_id for session_id in binding["manual_session_ids"] if session_id in requested
        ]
        if str(binding.get("session_id", "")) not in requested:
            binding["session_id"] = requested[0]
        binding["group_sessions"] = {
            chat_id: session_id
            for chat_id, session_id in binding["group_sessions"].items()
            if session_id in requested
        }
    for session_id in requested:
        update_session_sharing(session_id, True)
    return True, f"已绑定 {len(requested)} 个 Session。"


def sync_admin_sessions(open_id: str, session_ids: list[str]) -> bool:
    requested = list(dict.fromkeys(str(session_id) for session_id in session_ids if session_id))
    requested = [session_id for session_id in requested if session_id not in excluded_session_ids()]
    if not requested:
        return False
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict) or binding.get("role") != "admin":
            return False
        owned_elsewhere: set[str] = set()
        for user_id, candidate in users.items():
            if user_id == open_id or not isinstance(candidate, dict):
                continue
            normalize_binding(candidate)
            owned_elsewhere.update(str(value) for value in candidate["session_ids"])
        requested = [session_id for session_id in requested if session_id not in owned_elsewhere]
        if not requested:
            return False
        normalize_binding(binding)
        requested = list(dict.fromkeys(requested + list(binding["manual_session_ids"])))
        if binding["session_ids"] == requested:
            return False
        binding["session_ids"] = requested
        if str(binding.get("session_id", "")) not in requested:
            binding["session_id"] = requested[0]
        binding["group_sessions"] = {
            chat_id: session_id
            for chat_id, session_id in binding["group_sessions"].items()
            if session_id in requested
        }
    for session_id in requested:
        update_session_sharing(session_id, True)
    return True


def add_session_for_user(open_id: str, session_id: str, manual: bool = True) -> tuple[bool, str]:
    session_id = str(session_id).strip().lower()
    if not session_id or session_id in excluded_session_ids():
        return False, "该 Session 不可添加。"
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return False, "TLS 尚未绑定。"
        for user_id, candidate in users.items():
            if user_id == open_id or not isinstance(candidate, dict):
                continue
            normalize_binding(candidate)
            if session_id in candidate["session_ids"]:
                return False, "该 Session 已属于其他用户。"
        normalize_binding(binding)
        if session_id not in binding["session_ids"]:
            binding["session_ids"].append(session_id)
        if manual and session_id not in binding["manual_session_ids"]:
            binding["manual_session_ids"].append(session_id)
        binding["session_id"] = session_id
    ok, detail = update_session_sharing(session_id, True)
    return (True, "会话已添加并设为当前。") if ok else (False, detail)


def activate_session_for_user(
    open_id: str,
    session_id: str,
    *,
    clear_selection_lock: bool = True,
) -> bool:
    """Activate an owned Session, registering monitor-all discoveries once.

    ``owner_for_session`` intentionally recognizes a newly discovered Session
    in monitor-all mode before it is present in the explicit binding.  Keep
    that discovery fallback separate from ``set_active_session`` so the
    latter remains a strict state/ownership check for other callers.
    """

    session_id = str(session_id).strip().lower()
    if set_active_session(open_id, session_id, clear_selection_lock=clear_selection_lock):
        return True
    if not monitor_all_sessions() or session_id in excluded_session_ids():
        return False
    if owner_for_session(session_id) != open_id:
        return False
    added, _detail = add_session_for_user(open_id, session_id, manual=False)
    return added and set_active_session(open_id, session_id, clear_selection_lock=clear_selection_lock)


def dashboard_for(open_id: str) -> dict[str, Any]:
    with locked_state() as state:
        dashboards = state["dashboards"]
        assert isinstance(dashboards, dict)
        dashboard = dashboards.get(open_id)
        return dict(dashboard) if isinstance(dashboard, dict) else {}


def save_dashboard(
    open_id: str,
    message_id: str,
    content_hash: str,
    now: int | None = None,
    card_schema: str = "",
) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        dashboards = state["dashboards"]
        assert isinstance(dashboards, dict)
        dashboards[open_id] = {
            "message_id": message_id[:128],
            "content_hash": content_hash[:128],
            "card_schema": card_schema[:16],
            "updated_at": now,
        }


def clear_dashboard(open_id: str, message_id: str = "") -> None:
    with locked_state() as state:
        dashboards = state["dashboards"]
        assert isinstance(dashboards, dict)
        current = dashboards.get(open_id)
        if not message_id or not isinstance(current, dict) or current.get("message_id") == message_id:
            dashboards.pop(open_id, None)


def save_reply_card(
    message_id: str,
    open_id: str,
    session_id: str,
    event_key: str,
    now: int | None = None,
    label: str = "",
    user_message: str = "",
    answer: str = "",
    chat_id: str = "",
    source: str = "",
    kind: str = "completion",
    questions: list[dict[str, Any]] | None = None,
) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        cards = state["reply_cards"]
        assert isinstance(cards, dict)
        cutoff = now - 14 * 86400
        state["reply_cards"] = {
            key: value
            for key, value in cards.items()
            if isinstance(value, dict) and int(value.get("created_at", 0) or 0) >= cutoff
        }
        card = {
            "open_id": open_id[:128],
            "session_id": session_id[:128],
            "event_key": event_key[:512],
            "label": label[:80],
            "user_message": user_message[:4000],
            "answer": answer[:6000],
            "chat_id": chat_id[:128],
            "source": source[:32],
            "kind": kind[:32] or "completion",
            "created_at": now,
        }
        if questions:
            card["questions"] = questions[:10]
        state["reply_cards"][message_id[:128]] = card


def reply_card_for(message_id: str) -> dict[str, Any]:
    # Atomic replacement guarantees a complete snapshot without a write lock.
    cards = load_state()["reply_cards"]
    assert isinstance(cards, dict)
    card = cards.get(message_id)
    return dict(card) if isinstance(card, dict) else {}


def save_message_route(
    message_id: str,
    open_id: str,
    session_id: str,
    now: int | None = None,
) -> None:
    now = int(time.time()) if now is None else now
    if not message_id or not open_id or not session_id:
        return
    with locked_state() as state:
        routes = state["message_routes"]
        assert isinstance(routes, dict)
        cutoff = now - 14 * 86400
        state["message_routes"] = {
            key: value
            for key, value in routes.items()
            if isinstance(value, dict) and int(value.get("created_at", 0) or 0) >= cutoff
        }
        state["message_routes"][message_id[:128]] = {
            "open_id": open_id[:128],
            "session_id": session_id[:128],
            "created_at": now,
        }


def message_route_for(message_id: str) -> dict[str, Any]:
    with locked_state() as state:
        routes = state["message_routes"]
        assert isinstance(routes, dict)
        route = routes.get(message_id)
        return dict(route) if isinstance(route, dict) else {}


def record_delivery_attempt(
    kind: str,
    success: bool,
    *,
    target: str = "",
    target_type: str = "",
    message_id: str = "",
    code: str = "",
    api_message: str = "",
    error: str = "",
    now: int | None = None,
) -> None:
    """Persist only delivery metadata needed to diagnose a missing message."""

    timestamp = int(time.time()) if now is None else now
    record = {
        "kind": str(kind or "unknown")[:32],
        "success": bool(success),
        "target": str(target or "")[:128],
        "target_type": str(target_type or "")[:32],
        "message_id": str(message_id or "")[:128],
        "code": str(code or "")[:64],
        "api_message": str(api_message or "")[:240],
        "error": str(error or "")[:160],
        "created_at": timestamp,
    }
    with locked_state() as state:
        attempts = state.setdefault("delivery_attempts", [])
        if not isinstance(attempts, list):
            attempts = []
            state["delivery_attempts"] = attempts
        attempts.append(record)
        del attempts[:-200]


def latest_delivery_attempt() -> dict[str, Any]:
    """Return the most recent Feishu API attempt without exposing message text."""

    with locked_state() as state:
        attempts = state.get("delivery_attempts", [])
        if not isinstance(attempts, list):
            return {}
        for item in reversed(attempts):
            if isinstance(item, dict):
                return dict(item)
    return {}


def next_reply_card_upgrade(now: int | None = None) -> dict[str, Any] | None:
    """Return the newest completion card that still needs the inline reply form."""
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        cards = state["reply_cards"]
        upgrades = state["reply_card_upgrades"]
        assert isinstance(cards, dict) and isinstance(upgrades, dict)
        candidates: list[dict[str, Any]] = []
        for message_id, value in cards.items():
            if (
                not isinstance(value, dict)
                or str(value.get("event_key", "")).startswith("dashboard:")
                or str(value.get("source", "")) == "qyp_multi"
                or str(value.get("kind", "")) == "question"
            ):
                continue
            upgrade = upgrades.get(message_id)
            if isinstance(upgrade, dict):
                if upgrade.get("revision") == REPLY_CARD_REVISION and upgrade.get("success") is True:
                    continue
                if now - int(upgrade.get("attempted_at", 0) or 0) < 300:
                    continue
            candidate = dict(value)
            candidate["message_id"] = str(message_id)
            candidates.append(candidate)
        return max(candidates, key=lambda item: int(item.get("created_at", 0) or 0), default=None)


def reply_card_completion_payload(event_key: str) -> dict[str, Any]:
    """Recover completion-card content from durable local state without reading Feishu."""
    with locked_state() as state:
        notifications = state["notifications"]
        turns = state["turns"]
        cards = state["reply_cards"]
        assert isinstance(notifications, list) and isinstance(turns, list) and isinstance(cards, dict)
        notification = next(
            (
                item
                for item in notifications
                if isinstance(item, dict) and str(item.get("event_key", "")) == event_key
            ),
            None,
        )
        if notification is not None:
            return {
                "open_id": str(notification.get("open_id", "")),
                "session_id": str(notification.get("session_id", "")),
                "conversation": str(notification.get("conversation", "")),
                "user_message": str(notification.get("user_message", "")),
                "answer": str(notification.get("answer", "")),
            }
        if event_key.startswith("turn:"):
            original_message_id = event_key.removeprefix("turn:")
            turn = next(
                (
                    item
                    for item in turns
                    if isinstance(item, dict) and str(item.get("message_id", "")) == original_message_id
                ),
                None,
            )
            if turn is not None:
                session_id = str(turn.get("session_id", ""))
                return {
                    "open_id": str(turn.get("open_id", "")),
                    "session_id": session_id,
                    "conversation": session_label(session_id) or "Codex 对话",
                    "user_message": str(turn.get("user_message", "")),
                    "answer": str(turn.get("answer", "")),
                }
        card = next(
            (
                item
                for item in cards.values()
                if isinstance(item, dict) and str(item.get("event_key", "")) == event_key
            ),
            None,
        )
        if isinstance(card, dict) and (card.get("user_message") or card.get("answer")):
            session_id = str(card.get("session_id", ""))
            return {
                "open_id": str(card.get("open_id", "")),
                "session_id": session_id,
                "conversation": str(card.get("label", "")) or session_label(session_id) or "Codex 对话",
                "user_message": str(card.get("user_message", "")),
                "answer": str(card.get("answer", "")),
            }
    return {}


def mark_reply_card_upgrade(message_id: str, success: bool, now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        upgrades = state["reply_card_upgrades"]
        assert isinstance(upgrades, dict)
        upgrades[message_id[:128]] = {
            "revision": REPLY_CARD_REVISION,
            "success": bool(success),
            "attempted_at": now,
        }


def enqueue_dashboard_request(
    event_id: str,
    open_id: str,
    kind: str,
    session_id: str = "",
    now: int | None = None,
) -> bool:
    now = int(time.time()) if now is None else now
    request_id = f"dashboard:{event_id}"[:256]
    with locked_state() as state:
        requests = state["dashboard_requests"]
        assert isinstance(requests, list)
        if any(isinstance(item, dict) and item.get("request_id") == request_id for item in requests):
            return False
        requests.append(
            {
                "request_id": request_id,
                "open_id": open_id[:128],
                "kind": kind[:32],
                "session_id": session_id[:128],
                "created_at": now,
            }
        )
    return True


def next_dashboard_request() -> dict[str, Any] | None:
    with locked_state() as state:
        requests = state["dashboard_requests"]
        assert isinstance(requests, list)
        return dict(requests[0]) if requests and isinstance(requests[0], dict) else None


def remove_dashboard_request(request_id: str) -> None:
    with locked_state() as state:
        requests = state["dashboard_requests"]
        assert isinstance(requests, list)
        state["dashboard_requests"] = [
            item for item in requests if not isinstance(item, dict) or item.get("request_id") != request_id
        ]


def enqueue_card_reply(event_id: str, card_message_id: str, open_id: str, session_id: str, text: str) -> bool:
    return enqueue_message(
        {
            "message_id": f"card:{event_id}",
            "open_id": open_id,
            "chat_type": "p2p",
            "message_type": "text",
            "text": text,
            "target_session_id": session_id,
            "source": "card_reply",
            "chat_id": card_message_id,
        }
    )


def bind_admin(open_id: str, code: str, chat_type: str, now: int | None = None) -> tuple[bool, str]:
    if chat_type != "p2p":
        return False, "请私聊机器人完成绑定。"
    if not hmac.compare_digest(code.strip().upper(), pairing_code().upper()):
        return False, "配对码不正确。"
    sessions = sorted(included_session_ids())
    if not sessions:
        return False, "当前没有可用 SID。"
    session_id = sessions[0]
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        existing_admins = [key for key, value in users.items() if isinstance(value, dict) and value.get("role") == "admin"]
        if existing_admins and open_id not in existing_admins:
            return False, "管理员已经绑定。"
        users[open_id] = {
            "role": "admin",
            "session_id": session_id,
            "session_ids": [session_id],
            "group_sessions": {},
            "bound_at": now,
        }
    return True, session_label(session_id) or "Codex 对话"


def pairing_digest(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode("ascii", errors="ignore")).hexdigest()


def create_session_pairing(session_id: str, label: str = "", now: int | None = None, ttl: int = 600) -> tuple[bool, str]:
    if session_id in excluded_session_ids():
        return False, "该 Session 在本机排除列表中。"
    if owner_for_session(session_id):
        return False, "该 Session 已经绑定飞书用户。"
    now = int(time.time()) if now is None else now
    alphabet = string.ascii_uppercase + string.digits
    code = "".join(secrets.choice(alphabet) for _ in range(8))
    with locked_state() as state:
        pairings = state["pairings"]
        assert isinstance(pairings, dict)
        pairings = {
            key: value
            for key, value in pairings.items()
            if isinstance(value, dict) and int(value.get("expires_at", 0) or 0) >= now
        }
        pairings[pairing_digest(code)] = {
            "session_id": session_id,
            "label": label[:80],
            "created_at": now,
            "expires_at": now + ttl,
        }
        state["pairings"] = pairings
    return True, code


def bind_user(open_id: str, code: str, chat_type: str, now: int | None = None) -> tuple[bool, str]:
    if chat_type != "p2p":
        return False, "请私聊机器人完成绑定。"
    if hmac.compare_digest(code.strip().upper(), pairing_code().upper()):
        return bind_admin(open_id, code, chat_type, now)
    now = int(time.time()) if now is None else now
    digest = pairing_digest(code)
    with locked_state() as state:
        pairings = state["pairings"]
        users = state["users"]
        assert isinstance(pairings, dict) and isinstance(users, dict)
        pairing = pairings.get(digest)
        if not isinstance(pairing, dict) or int(pairing.get("expires_at", 0) or 0) < now:
            pairings.pop(digest, None)
            return False, "配对码不正确或已过期。"
        session_id = str(pairing.get("session_id", ""))
        owner = next(
            (
                str(user_id)
                for user_id, candidate in users.items()
                if isinstance(candidate, dict)
                and session_id
                in ({str(item) for item in candidate.get("session_ids", [])} | {str(candidate.get("session_id", ""))})
            ),
            "",
        )
        if owner and owner != open_id:
            pairings.pop(digest, None)
            return False, "该 Session 已经绑定其他用户。"
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            binding = {"role": "member", "bound_at": now}
            users[open_id] = binding
        normalize_binding(binding)
        if session_id not in binding["session_ids"]:
            binding["session_ids"].append(session_id)
        binding["session_id"] = session_id
        pairings.pop(digest, None)
        label = str(pairing.get("label", "")) or session_label(session_id) or "Codex 对话"
    ok, detail = update_session_sharing(session_id, True)
    return (True, label) if ok else (False, detail)


def set_active_session(
    open_id: str,
    session_id: str,
    *,
    clear_selection_lock: bool = True,
) -> bool:
    if session_id not in included_session_ids() or session_id in excluded_session_ids():
        return False
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return False
        normalize_binding(binding)
        if session_id not in binding["session_ids"]:
            return False
        binding["session_id"] = session_id
        if clear_selection_lock:
            binding.pop("route_selection_required", None)
    return True


def confirm_explicit_session_selection(open_id: str, session_id: str, source_message_id: str = "") -> bool:
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict) or str(binding.get("session_id", "")) != session_id:
            return False
        lock = binding.get("route_selection_required")
        if not isinstance(lock, dict):
            return True
        if source_message_id and str(lock.get("source_message_id", "")) != source_message_id:
            return False
        binding.pop("route_selection_required", None)
        return True


def rollback_explicit_session_selection(open_id: str, source_message_id: str = "") -> bool:
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return False
        lock = binding.get("route_selection_required")
        if not isinstance(lock, dict):
            return False
        if source_message_id and str(lock.get("source_message_id", "")) != source_message_id:
            return False
        previous = str(lock.get("previous_session_id", ""))
        normalize_binding(binding)
        if previous and previous in binding["session_ids"]:
            binding["session_id"] = previous
        return True


def require_explicit_session_selection(
    open_id: str,
    *,
    source_message_id: str = "",
    reason: str = "unresolved",
    now: int | None = None,
) -> None:
    """Block implicit workspace routing until the user confirms a target."""
    if not open_id:
        return
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return
        existing = binding.get("route_selection_required")
        previous_session_id = (
            str(existing.get("previous_session_id", ""))
            if isinstance(existing, dict)
            else str(binding.get("session_id", ""))
        )
        binding["route_selection_required"] = {
            "source_message_id": source_message_id[:128],
            "reason": reason[:64],
            "previous_session_id": previous_session_id[:128],
            "updated_at": now,
        }


def explicit_session_selection_required(open_id: str) -> bool:
    binding = binding_for(open_id)
    return bool(binding and isinstance(binding.get("route_selection_required"), dict))


def session_selection_lock_for_user(open_id: str) -> dict[str, Any]:
    binding = binding_for(open_id) or {}
    value = binding.get("route_selection_required")
    return dict(value) if isinstance(value, dict) else {}


def group_session(open_id: str, chat_id: str) -> str:
    binding = binding_for(open_id)
    if not binding:
        return ""
    groups = binding.get("group_sessions", {})
    return str(groups.get(chat_id, "")) if isinstance(groups, dict) else ""


def set_group_session(open_id: str, chat_id: str, session_id: str) -> bool:
    """Select an authorized Session for this user in one Feishu group.

    The multi-user registry authorizes the caller before this state is
    written. Do not require the legacy private-chat binding here: a remote
    Agent user can be registered in the multi-user registry without having a
    local single-user pairing record.
    """

    if not chat_id or not session_id:
        return False
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            binding = {"role": "member", "bound_at": int(time.time())}
            users[open_id] = binding
        normalize_binding(binding)
        binding["group_sessions"][chat_id] = session_id
    return True


def qyp_group_session(open_id: str, chat_id: str) -> str:
    """Return the explicitly selected qyp multi-group target, if any.

    This is intentionally separate from the legacy ``group_sessions`` map.
    The latter is used by the old ``/join`` flow; qyp groups must only accept
    bottom-composer messages after the user explicitly selects a reply card.
    """

    if not open_id or not chat_id:
        return ""
    with locked_state() as state:
        selections = state.get("qyp_group_sessions", {})
        if not isinstance(selections, dict):
            return ""
        user_selections = selections.get(open_id, {})
        if not isinstance(user_selections, dict):
            return ""
        return str(user_selections.get(chat_id, ""))


def set_qyp_group_session(open_id: str, chat_id: str, session_id: str) -> bool:
    """Persist an explicit qyp card selection for direct follow-up messages."""

    if not open_id or not chat_id or not session_id:
        return False
    with locked_state() as state:
        selections = state.setdefault("qyp_group_sessions", {})
        if not isinstance(selections, dict):
            selections = {}
            state["qyp_group_sessions"] = selections
        user_selections = selections.setdefault(open_id, {})
        if not isinstance(user_selections, dict):
            user_selections = {}
            selections[open_id] = user_selections
        user_selections[chat_id] = session_id
    return True


def qyp_status_for(chat_id: str) -> dict[str, Any]:
    """Return the durable status-card identity for one shared group."""

    if not chat_id:
        return {}
    with locked_state() as state:
        statuses = state.get("qyp_statuses", {})
        if not isinstance(statuses, dict):
            return {}
        status = statuses.get(chat_id)
        return dict(status) if isinstance(status, dict) else {}


def save_qyp_status(
    chat_id: str,
    root_message_id: str,
    message_id: str,
    thread_id: str = "",
    now: int | None = None,
) -> dict[str, Any]:
    """Persist the single status card and its topic root for one group."""

    if not chat_id or not root_message_id or not message_id:
        return {}
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        statuses = state.setdefault("qyp_statuses", {})
        if not isinstance(statuses, dict):
            statuses = {}
            state["qyp_statuses"] = statuses
        current = statuses.get(chat_id)
        status = dict(current) if isinstance(current, dict) else {"created_at": now}
        status.update(
            {
                "root_message_id": str(root_message_id)[:128],
                "message_id": str(message_id)[:128],
                "thread_id": str(thread_id)[:128],
                "updated_at": now,
            }
        )
        statuses[str(chat_id)[:128]] = status
        return dict(status)


def join_group(open_id: str, chat_id: str) -> tuple[bool, str]:
    if not chat_id:
        return False, "无法识别当前飞书群。"
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return False, "TLS 尚未绑定。"
        normalize_binding(binding)
        session_id = str(binding.get("session_id", ""))
        if not session_id or session_id not in binding["session_ids"]:
            return False, "请先在私聊中选择 Codex 会话。"
        binding["group_sessions"][chat_id] = session_id
    return True, "已将你当前的 Codex 会话加入本群。"


def leave_group(open_id: str, chat_id: str) -> tuple[bool, str]:
    with locked_state() as state:
        users = state["users"]
        assert isinstance(users, dict)
        binding = users.get(open_id)
        if not isinstance(binding, dict):
            return False, "TLS 尚未绑定。"
        normalize_binding(binding)
        if not binding["group_sessions"].pop(chat_id, None):
            return False, "你还没有在本群加入 Codex 会话。"
    return True, "已退出本群，私聊会话不受影响。"


def update_session_sharing(session_id: str, shared: bool) -> tuple[bool, str]:
    if session_id in excluded_session_ids():
        return False, "该 Session 在本机排除列表中。"
    path = included_sessions_file()
    ensure_directory(path.parent)
    lock_path = path.with_name(path.name + ".lock")
    with lock_path.open("a+", encoding="utf-8") as handle:
        os.chmod(lock_path, 0o600)
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        sessions = included_session_ids(path)
        if shared:
            sessions.add(session_id)
        else:
            sessions.discard(session_id)
            if not sessions:
                return False, "必须至少保留一个共享 Session。"
        descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                output.write("# TLS only observes and routes sessions explicitly shared below.\n")
                for value in sorted(sessions):
                    output.write(value + "\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, path)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    if not shared:
        fallback = sorted(sessions)[0]
        with locked_state() as state:
            users = state["users"]
            assert isinstance(users, dict)
            for binding in users.values():
                if isinstance(binding, dict) and binding.get("session_id") == session_id:
                    binding["session_id"] = fallback
    return True, "已共享" if shared else "已设为私有"


def has_inflight(session_id: str) -> bool:
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        return any(isinstance(item, dict) and item.get("session_id") == session_id and item.get("status") == "inflight" for item in turns)


def inflight_for_message(message_id: str) -> dict[str, Any] | None:
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        target = next(
            (
                item
                for item in turns
                if isinstance(item, dict)
                and item.get("message_id") == message_id
                and item.get("status") == "inflight"
            ),
            None,
        )
        return dict(target) if isinstance(target, dict) else None


def mark_inflight(item: dict[str, Any], session_id: str, now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        turns.append(
            {
                "message_id": item["message_id"],
                "open_id": item["open_id"],
                "chat_id": item.get("chat_id", ""),
                "chat_type": item.get("chat_type", ""),
                "source": item.get("source", ""),
                "session_id": session_id,
                "user_message": item.get("text", ""),
                "status": "inflight",
                "created_at": now,
            }
        )
        del turns[:-500]


def rollback_inflight(message_id: str) -> None:
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        state["turns"] = [item for item in turns if not isinstance(item, dict) or item.get("message_id") != message_id]


def route_completion(session_id: str, user_message: str, answer: str, now: int | None = None) -> bool:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        candidates = [
            item
            for item in turns
            if isinstance(item, dict) and item.get("session_id") == session_id and item.get("status") == "inflight"
        ]
        exact = [item for item in candidates if str(item.get("user_message", "")).strip() == user_message.strip()]
        target = (exact or candidates)[0] if (exact or candidates) else None
        if target is None:
            return False
        target.update({"status": "reply_pending", "answer": answer[:4000], "completed_at": now})
        return True


def next_reply() -> dict[str, Any] | None:
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        target = next((item for item in turns if isinstance(item, dict) and item.get("status") == "reply_pending"), None)
        return dict(target) if target else None


def mark_replied(message_id: str, now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        turns = state["turns"]
        assert isinstance(turns, list)
        for item in turns:
            if isinstance(item, dict) and item.get("message_id") == message_id:
                item.update({"status": "replied", "replied_at": now})
        state["turns"] = [
            item for item in turns if not isinstance(item, dict) or item.get("status") != "replied" or int(item.get("replied_at", 0)) >= now - 86400
        ]


def queue_owner_notification(
    session_id: str,
    conversation: str,
    user_message: str,
    answer: str,
    event_key: str,
    now: int | None = None,
) -> bool:
    open_id = owner_for_session(session_id)
    if not open_id:
        return False
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        notifications = state["notifications"]
        assert isinstance(notifications, list)
        existing = next(
            (item for item in notifications if isinstance(item, dict) and item.get("event_key") == event_key),
            None,
        )
        if existing is not None:
            if existing.get("status") in {"pending", "sent"}:
                return True
            existing.update(
                {
                    "open_id": open_id,
                    "session_id": session_id,
                    "conversation": conversation[:80],
                    "user_message": user_message[:1500],
                    "answer": answer[:2500],
                    "kind": "completion",
                    "status": "pending",
                    "created_at": now,
                }
            )
            return True
        notifications.append(
            {
                "event_key": event_key[:512],
                "open_id": open_id,
                "session_id": session_id,
                "conversation": conversation[:80],
                "user_message": user_message[:1500],
                "answer": answer[:2500],
                "kind": "completion",
                "status": "pending",
                "created_at": now,
            }
        )
        del notifications[:-500]
    return True


def queue_owner_question(
    session_id: str,
    conversation: str,
    plan: str,
    questions: list[dict[str, Any]],
    event_key: str,
    now: int | None = None,
) -> bool:
    """Persist a native Codex input request for the session owner."""
    open_id = owner_for_session(session_id)
    if not open_id or not questions:
        return False
    now = int(time.time()) if now is None else now
    normalized = [item for item in questions[:10] if isinstance(item, dict)]
    if not normalized:
        return False
    first_question = str(normalized[0].get("question", "")).strip()
    payload = {
        "open_id": open_id,
        "session_id": session_id,
        "conversation": conversation[:80],
        "user_message": first_question[:1500],
        "answer": plan[:6000],
        "plan": plan[:6000],
        "questions": normalized,
        "kind": "question",
        "status": "pending",
        "created_at": now,
    }
    with locked_state() as state:
        notifications = state["notifications"]
        assert isinstance(notifications, list)
        existing = next(
            (item for item in notifications if isinstance(item, dict) and item.get("event_key") == event_key),
            None,
        )
        if existing is not None:
            if existing.get("status") in {"pending", "sent"}:
                return True
            existing.update(payload)
            existing["event_key"] = event_key[:512]
            return True
        notifications.append({"event_key": event_key[:512], **payload})
        del notifications[:-500]
    return True


def queue_gpu_notification(
    open_id: str,
    summary: str,
    jobs: list[dict[str, Any]],
    event_key: str,
    now: int | None = None,
) -> bool:
    """GPU monitoring remains local; TLS no longer publishes GPU cards."""
    return False


def clear_pending_gpu_notifications() -> int:
    """Discard undelivered GPU cards so a repaired compact snapshot can replace them."""
    with locked_state() as state:
        notifications = state["notifications"]
        assert isinstance(notifications, list)
        kept = [
            item
            for item in notifications
            if not (isinstance(item, dict) and item.get("kind") == "gpu" and item.get("status") == "pending")
        ]
        removed = len(notifications) - len(kept)
        state["notifications"] = kept
    return removed


def next_notification() -> dict[str, Any] | None:
    try:
        max_age = max(0, int(os.environ.get("TLS_NOTIFICATION_MAX_PENDING_AGE_SECONDS", "0") or 0))
    except ValueError:
        max_age = 0
    cutoff = int(time.time()) - max_age if max_age else 0
    with locked_state() as state:
        notifications = state["notifications"]
        assert isinstance(notifications, list)
        if cutoff:
            now = int(time.time())
            for item in notifications:
                if (
                    isinstance(item, dict)
                    and item.get("status") == "pending"
                    and int(item.get("created_at", now) or now) < cutoff
                ):
                    item.update({"status": "expired", "expired_at": now})
        target = next((item for item in notifications if isinstance(item, dict) and item.get("status") == "pending"), None)
        return dict(target) if target else None


def mark_notification_sent(event_key: str, now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    with locked_state() as state:
        notifications = state["notifications"]
        assert isinstance(notifications, list)
        for item in notifications:
            if isinstance(item, dict) and item.get("event_key") == event_key:
                item.update({"status": "sent", "sent_at": now})
        state["notifications"] = [
            item
            for item in notifications
            if not isinstance(item, dict) or item.get("status") != "sent" or int(item.get("sent_at", 0)) >= now - 86400
        ]

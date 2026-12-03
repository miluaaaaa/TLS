#!/usr/bin/env python3
"""Pure routing helpers for the shared qN/ad Feishu interface.

The Feishu ingress still owns authorization, transport, and Codex delivery.
This module only parses explicit slot commands and renders the small shared
dashboard, so the public command surface has one unambiguous implementation.
"""

from __future__ import annotations

import re
from typing import Any, Callable


SESSION_SLOT_COMMAND = re.compile(
    r"^/(?P<slot>q[1-9][0-9]*|[a-z][a-z0-9_-]{1,31})(?:\s+(?P<content>.+?))?\s*$",
    re.IGNORECASE | re.DOTALL,
)
AD_COMMAND = re.compile(r"^/ad(?:\s+(.+?))?\s*$", re.IGNORECASE | re.DOTALL)
SLOT_NAMES = ("q1", "q2", "ad")
RESERVED_SLOT_NAMES = {
    "add",
    "bind",
    "console",
    "dashboard",
    "help",
    "join",
    "leave",
    "session",
    "sessions",
    "status",
    "task",
    "tasks",
}
SlotResolver = Callable[[dict[str, Any], str], dict[str, Any] | None]


def parse_slot_command(text: str) -> tuple[str, str] | None:
    """Return ``(slot, content)`` for one explicit shared-slot command."""

    normalized = str(text or "").strip()
    match = SESSION_SLOT_COMMAND.fullmatch(normalized)
    if match is not None:
        slot = str(match.group("slot") or "q1").casefold()
        if slot in RESERVED_SLOT_NAMES:
            return None
        return (
            slot,
            str(match.group("content") or "").strip(),
        )
    match = AD_COMMAND.fullmatch(normalized)
    if match is not None:
        return ("ad", str(match.group(1) or "").strip())
    return None


def resolve_slot_session(
    dashboard: dict[str, Any],
    slot: str,
    local_session_ids: Callable[[str], list[str]],
) -> dict[str, Any] | None:
    """Resolve one slot without guessing from unassigned historical sessions."""

    sessions = dashboard.get("sessions", []) if isinstance(dashboard, dict) else []
    if not isinstance(sessions, list) or not all(isinstance(item, dict) for item in sessions):
        return None
    normalized_slot = str(slot or "").strip().casefold()
    if normalized_slot.startswith("q") and normalized_slot[1:].isdigit():
        configured = {str(value).strip().lower() for value in local_session_ids(normalized_slot)}
        matches = [
            dict(session)
            for session in sessions
            if (
                str(session.get("session_id", "")).strip().lower() in configured
                or str(session.get("slot", "")).strip().casefold() == normalized_slot
            )
        ]
        return matches[0] if len(matches) == 1 else None
    if normalized_slot != "ad":
        matches = [
            dict(session)
            for session in sessions
            if str(session.get("slot", "")).strip().casefold() == normalized_slot
        ]
        return matches[0] if len(matches) == 1 else None

    def is_automl_admin(session: dict[str, Any]) -> bool:
        metadata = " ".join(
            str(session.get(key, "")).strip().casefold()
            for key in ("label", "installation_id", "installation_name", "hostname", "workspace")
        )
        workspace = str(session.get("workspace", "")).strip().casefold()
        return (
            workspace.startswith("ssh://automl/")
            or "automl" in metadata
            or "管理员" in metadata
            or "admin" in metadata
        )

    matches = [dict(session) for session in sessions if is_automl_admin(session)]
    return matches[0] if len(matches) == 1 else None


def render_dashboard(dashboard: dict[str, Any], resolver: SlotResolver) -> str:
    """Render the explicit-slot dashboard used by both ingress deployments."""

    group = dashboard.get("group", {}) if isinstance(dashboard, dict) else {}
    raw_sessions = dashboard.get("sessions", []) if isinstance(dashboard, dict) else []
    members = dashboard.get("members", []) if isinstance(dashboard, dict) else []
    dynamic_slots = sorted(
        {
            str(session.get("slot", "")).strip().casefold()
            for session in raw_sessions
            if isinstance(session, dict)
            and re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", str(session.get("slot", "")).strip().casefold())
            and str(session.get("slot", "")).strip().casefold() not in SLOT_NAMES
            and str(session.get("slot", "")).strip().casefold() not in RESERVED_SLOT_NAMES
        },
        key=lambda value: (0, int(value[1:])) if value.startswith("q") and value[1:].isdigit() else (1, value),
    )
    slot_names = (*SLOT_NAMES, *dynamic_slots)
    slot_targets = {slot: resolver(dashboard, slot) for slot in slot_names}
    assigned_session_ids = {
        str(target.get("session_id", "")).strip().lower()
        for target in slot_targets.values()
        if isinstance(target, dict) and str(target.get("session_id", "")).strip()
    }
    # Historical or unassigned sessions are deliberately not imported into
    # the group console. They have no explicit user-approved control slot.
    sessions = [
        session
        for session in raw_sessions
        if isinstance(session, dict)
        and str(session.get("session_id", "")).strip().lower() in assigned_session_ids
    ]
    lines = [
        "TLS 多人控制台",
        f"群组：{group.get('name', '未命名群组')}",
        f"共享会话：{len(sessions)} · 群成员：{len(members)}",
    ]
    if not sessions:
        lines.append("当前没有共享的 Codex Session。")
        return "\n".join(lines)

    state_labels = {"running": "运行中", "idle": "空闲", "offline": "离线", "unknown": "未知"}
    access_labels = {"read": "只读", "write": "可指导"}
    for index, session in enumerate(sessions, 1):
        label = str(session.get("label", "未命名 Session")) or "未命名 Session"
        status = state_labels.get(str(session.get("status", "unknown")), "未知")
        access = access_labels.get(str(session.get("access", "read")), "只读")
        session_id = str(session.get("session_id", "")).strip().lower() or "未知"
        slot = next(
            (
                name
                for name, target in slot_targets.items()
                if isinstance(target, dict)
                and str(target.get("session_id", "")).strip().lower() == session_id
            ),
            "",
        )
        slot_text = f"/{slot}" if slot else "未分配槽位"
        if slot in {"q1", "q2"}:
            owner_name = "邱义棚"
            owner_id = str(session.get("owner_user_id", "")).strip() or "user-qyp-owner"
        elif slot == "ad":
            owner_name = "automl"
            owner_id = str(session.get("installation_id", "")).strip() or "inst-automl-qyp"
        else:
            owner_name = str(session.get("owner_name", "")).strip() or "未标注用户"
            if owner_name.casefold() == "qyp":
                owner_name = "邱义棚"
            owner_id = str(session.get("owner_user_id", "")).strip() or "未知"
        lines.extend(
            [
                f"{index}. {slot_text} · {label}",
                f"   Session ID：{session_id}",
                f"   发起人：{owner_name} · 用户标识：{owner_id}",
                f"   状态：{status} · 权限：{access}",
            ]
        )

    if members:
        lines.extend(["", "群成员："])
        role_labels = {"owner": "群主", "admin": "管理员", "member": "成员"}
        for member in members:
            display_name = str(member.get("display_name", "")).strip() or "未命名成员"
            if display_name.casefold() == "qyp":
                display_name = "邱义棚"
            user_id = str(member.get("user_id", "")).strip() or "未知"
            role = role_labels.get(str(member.get("role", "member")), "成员")
            lines.append(f"- {display_name} · 用户标识：{user_id} · {role}")

    commands = []
    for slot in slot_names:
        target = slot_targets.get(slot)
        if isinstance(target, dict):
            target_id = str(target.get("session_id", "")).strip().lower() or "未知"
            commands.append(f"/{slot} <内容> → {target_id}")
    if commands:
        lines.extend(["", "指令：", *commands])
    return "\n".join(lines)

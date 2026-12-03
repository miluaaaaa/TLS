#!/usr/bin/env python3
"""Receive Feishu messages over the official long connection and route them to Codex."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import lark_oapi as lark
from lark_oapi.api.im.v1 import P2ImMessageReceiveV1
from lark_oapi.api.im.v1.model.create_chat_request import CreateChatRequest
from lark_oapi.api.im.v1.model.create_chat_request_body import CreateChatRequestBody
from lark_oapi.api.im.v1.model.create_image_request import CreateImageRequest
from lark_oapi.api.im.v1.model.create_image_request_body import CreateImageRequestBody
from lark_oapi.api.im.v1.model.create_message_request import CreateMessageRequest
from lark_oapi.api.im.v1.model.create_message_request_body import CreateMessageRequestBody
from lark_oapi.api.im.v1.model.create_pin_request import CreatePinRequest
from lark_oapi.api.im.v1.model.create_pin_request_body import CreatePinRequestBody
from lark_oapi.api.im.v1.model.delete_pin_request import DeletePinRequest
from lark_oapi.api.im.v1.model.delete_message_request import DeleteMessageRequest
from lark_oapi.api.im.v1.model.get_message_resource_request import GetMessageResourceRequest
from lark_oapi.api.im.v1.model.get_message_request import GetMessageRequest
from lark_oapi.api.im.v1.model.patch_message_request import PatchMessageRequest
from lark_oapi.api.im.v1.model.patch_message_request_body import PatchMessageRequestBody
from lark_oapi.api.im.v1.model.update_chat_request import UpdateChatRequest
from lark_oapi.api.im.v1.model.update_chat_request_body import UpdateChatRequestBody
from lark_oapi.event.callback.model.p2_card_action_trigger import P2CardActionTrigger, P2CardActionTriggerResponse
from lark_oapi.api.im.v1.model.reply_message_request import ReplyMessageRequest
from lark_oapi.api.im.v1.model.reply_message_request_body import ReplyMessageRequestBody
from lark_oapi.event.dispatcher_handler import EventDispatcherHandler

import feishu_direct
from ingress_deployment import ingress_guard
from card_callback_queue import CallbackQueue
from notification_title import notification_summary, notification_title
from supervision_notification_policy import supervised_delivery
import terminal_snapshot
from feishu_slot_router import (
    AD_COMMAND,
    SESSION_SLOT_COMMAND,
    parse_slot_command,
    render_dashboard,
    resolve_slot_session,
)
from codex_session_watch import (
    active_session_files,
    active_session_ids,
    active_session_terminals,
    bind_terminal_session,
    request_user_input_pending,
    session_roots,
    unresolved_terminal_records,
)
from mobile_reply import (
    AppServerClient,
    cursor_terminal_runtime,
    deliver_cursor_turn,
    deliver_tmux_session_turn,
    deliver_turn,
    latest_conversation_event,
    prepare_question_freeform,
    resolve_runtime,
    switch_cursor_model,
    tmux_pane_for_socket,
)
from session_policy import excluded_session_ids, included_session_ids, is_session_excluded, session_label
import multi_agent_adapter


QYP_MULTI_ROOT = Path(
    os.environ.get(
        "TLS_MULTI_ROOT",
        str(Path.home() / "omx_engineering" / "qyp_tls_multi_person_20260815"),
    )
)
if QYP_MULTI_ROOT.is_dir() and str(QYP_MULTI_ROOT) not in sys.path:
    sys.path.insert(0, str(QYP_MULTI_ROOT))
try:
    import qyp_multi_feishu
except Exception:  # The private path must remain usable if the optional branch is unavailable.
    qyp_multi_feishu = None  # type: ignore[assignment]
try:
    import qyp_multi_transport
except Exception:  # The private single-user path must remain usable without transport.
    qyp_multi_transport = None  # type: ignore[assignment]
try:
    import qyp_remote
except Exception:  # Remote sessions are optional; local and private paths stay usable.
    qyp_remote = None  # type: ignore[assignment]


CONFIG_FILE = Path(
    os.environ.get("TLS_FEISHU_CONFIG_FILE", str(Path.home() / ".config/tls/feishu.env"))
)
AGENT_CONFIG_FILE = Path(
    os.environ.get("TLS_AGENT_CONFIG_FILE", str(Path.home() / ".config/tls/agent.env"))
)
CODEX_STATE_DIR = Path(
    os.environ.get("TLS_CODEX_HOME", os.environ.get("CODEX_HOME", str(Path.home() / ".codex")))
)
MAX_IMAGE_BYTES = 20 * 1024 * 1024
MAX_FILE_BYTES = 200 * 1024 * 1024
MEDIA_RETENTION_SECONDS = 7 * 86400
MODEL_CHOICES = ("gpt-5.6-luna", "gpt-5.6-terra", "gpt-6.1-sol", "gpt-6.2-sol")
MODEL_EFFORT_CHOICES = {
    "gpt-5.6-luna": ("low", "medium", "high", "xhigh", "max"),
    "gpt-5.6-terra": ("low", "medium", "high", "xhigh", "max", "ultra"),
    "gpt-5.6-sol": ("low", "medium", "high", "xhigh", "max", "ultra"),
    "gpt-6.1-sol": ("low", "medium", "high", "xhigh", "max"),
    "gpt-6.2-sol": ("low", "medium", "high", "xhigh", "max"),
}
EXPLICIT_SESSION_TARGET = re.compile(
    r"^\s*session\s*[:：]\s*"
    r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})[ \t]*"
    r"(?:[ \t]+|\r?\n|$)(.*)$",
    re.IGNORECASE | re.DOTALL,
)
# Some Feishu clients render schema 2.0 cards as a non-interactive fallback
# image. The service can use the older card wire format without changing the
# internal card builders or callback values.
FEISHU_CARD_SCHEMA = os.environ.get("TLS_FEISHU_CARD_SCHEMA", "2.0").strip()
FEISHU_BOT_NAMES = {
    name.casefold()
    for name in re.split(r"[,;]", os.environ.get("TLS_FEISHU_BOT_NAMES", "TLS"))
    if name.strip()
}
CONTROL_RUNTIME_RETRIES = 3
CONTROL_RUNTIME_RETRY_DELAY_SECONDS = 0.15
COMMAND = re.compile(r"^/bind\s+([A-Za-z0-9]{8})\s*$", re.IGNORECASE)
SESSION_ID = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$", re.IGNORECASE)
SESSION_LIST_COMMAND = re.compile(r"^/sessions?\s*$", re.IGNORECASE)
SESSION_ACTION_COMMAND = re.compile(r"^/use\s+(.+?)\s*$", re.IGNORECASE)
SESSION_ADD_COMMAND = re.compile(
    r"^/add\s+([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\s*$",
    re.IGNORECASE,
)
GROUP_ADD_COMMAND = re.compile(
    r"^/add\s+([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"
    r"(?:\s+(?:(read|write)(?:\s+([a-z][a-z0-9_-]{1,31}))?|([a-z][a-z0-9_-]{1,31})))?\s*$",
    re.IGNORECASE,
)
TASK_LIST_COMMAND = re.compile(r"^/tasks?\s*$", re.IGNORECASE)
TASK_COMMAND = re.compile(
    r"^/task\s+([A-Za-z0-9_.:-]{1,160})(?:\s+--session\s+([^\s]+))?\s+(.+?)\s*$",
    re.IGNORECASE | re.DOTALL,
)
GROUP_JOIN_COMMAND = re.compile(r"^/join\s*$", re.IGNORECASE)
GROUP_LEAVE_COMMAND = re.compile(r"^/leave\s*$", re.IGNORECASE)
TERMINAL_SNAPSHOT_COMMAND = re.compile(
    r"^(?:/sta|/snapshot|/terminal-snapshot|/终端快照|终端快照机制)(?:\s+([1-5]))?\s*$",
    re.IGNORECASE,
)
DASHBOARD_COMMAND = re.compile(r"^(?:/console|/dashboard|控制台|状态面板)\s*$", re.IGNORECASE)
OPEN_WORKSPACE_COMMAND = re.compile(r"^/open\s*$", re.IGNORECASE)
QYP_MULTI_HELP_COMMAND = re.compile(r"^/help\s*$", re.IGNORECASE)
QYP_MULTI_STATUS_COMMAND = re.compile(r"^/status\s*$", re.IGNORECASE)
GPU_STATUS_COMMAND = re.compile(r"^(?:/gpu|GPU任务|GPU 任务)\s*$", re.IGNORECASE)
TITLE_LENGTH = 14
WORKSPACE_NAME = "TLS 私人工作台"
MODEL_SWITCH_LOCK = threading.Lock()
MODEL_SWITCH_INFLIGHT: set[str] = set()
REMOTE_RESULT_QUEUE: queue.Queue[dict[str, Any]] = queue.Queue()
REMOTE_INFLIGHT_SESSIONS: set[str] = set()
REMOTE_INFLIGHT_LOCK = threading.Lock()


def _positive_env_int(name: str, default: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        value = default
    return max(1, min(value, maximum))


AUTOML_ACCESS_LIMIT = _positive_env_int("TLS_AUTOML_ACCESS_LIMIT", 5, 1000)
AUTOML_ACCESS_WINDOW_SECONDS = _positive_env_int("TLS_AUTOML_ACCESS_WINDOW_SECONDS", 600, 7 * 86400)


def qyp_agent_session_ids(slot: str = "q1") -> list[str]:
    """Read an explicitly configured local Agent Session for a named slot."""

    normalized_slot = str(slot or "q1").strip().casefold()
    explicit_key = "TLS_QYP_Q2_SESSION_ID" if normalized_slot == "q2" else "TLS_QYP_Q1_SESSION_ID"
    raw = str(os.environ.get(explicit_key, "") or "").strip()
    config_values: dict[str, str] = {}
    if not raw:
        try:
            for line in AGENT_CONFIG_FILE.read_text(encoding="utf-8").splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    config_values[key.strip()] = value.strip().strip('"').strip("'")
        except OSError:
            config_values = {}
        raw = config_values.get(explicit_key, "")
    if not raw and normalized_slot == "q1":
        raw = str(os.environ.get("TLS_AGENT_SESSION_IDS", "") or "").strip()
        if not raw:
            raw = config_values.get("TLS_AGENT_SESSION_IDS", "")
    return [
        candidate.lower()
        for candidate in re.split(r"[;,\s]+", raw)
        if re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", candidate, re.IGNORECASE)
    ]


def qyp_multi_remote_control_enabled() -> bool:
    return (
        qyp_multi_transport is not None
        and os.environ.get("TLS_QYP_REMOTE_CONTROL", "").strip().lower()
        in {"1", "true", "yes", "on"}
    )


def qyp_multi_session_online(session_id: str) -> bool | None:
    """Check the owning Agent heartbeat before placing a remote command.

    ``None`` means the session is not present in this ingress' local test
    database; the queue operation remains the final authority in that case.
    """

    if qyp_multi_transport is None:
        return None
    try:
        state = qyp_multi_transport.TransportStore().session_availability(session_id)
    except Exception:
        return None
    return bool(state.get("online"))


def qyp_multi_group(chat_id: str) -> dict[str, Any] | None:
    if qyp_multi_feishu is None:
        return None
    try:
        return qyp_multi_feishu.registered_group(chat_id)
    except Exception:
        return None


def qyp_multi_member(chat_id: str, open_id: str) -> bool:
    if qyp_multi_feishu is None:
        return False
    try:
        return qyp_multi_feishu.group_is_member(chat_id, open_id)
    except Exception:
        return False


def load_config(path: Path = CONFIG_FILE) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() in {"FEISHU_APP_ID", "FEISHU_APP_SECRET"}:
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def workspace_reply_session(open_id: str, parent_id: str, root_id: str) -> str:
    for message_id in (parent_id, root_id):
        if not message_id:
            continue
        route = feishu_direct.reply_card_for(message_id) or feishu_direct.message_route_for(message_id)
        session_id = str(route.get("session_id", ""))
        if (
            route.get("open_id") == open_id
            and session_id
            and feishu_direct.owner_for_session(session_id) == open_id
            and not is_session_excluded(session_id)
        ):
            return session_id
    return ""


def qyp_reply_session(parent_id: str, root_id: str) -> str:
    """Resolve a shared Session from a message quoted in a qyp group.

    Unlike the private workspace, a shared Session is authorized again by the
    qyp registry for the current group member.  The route only supplies the
    target; it is never an access grant by itself.
    """

    for message_id in (parent_id, root_id):
        if not message_id:
            continue
        route = feishu_direct.reply_card_for(message_id) or feishu_direct.message_route_for(message_id)
        session_id = str(route.get("session_id", ""))
        if session_id and not is_session_excluded(session_id):
            return session_id
    return ""


def _feishu_message_text(message: Any) -> str:
    """Extract plain text from a Feishu message returned by the message API."""

    body = getattr(message, "body", None)
    content = getattr(body, "content", "") if body is not None else ""
    try:
        payload = json.loads(str(content or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        return ""
    if not isinstance(payload, dict):
        return ""
    text = str(payload.get("text", "") or "")
    return re.sub(r"\s+", " ", text).strip()


def qyp_reply_session_from_feishu(client: Any, item: dict[str, Any]) -> str:
    """Recover a shared Session from an older TLS reply chain.

    Some TLS messages were sent before their local route was persisted.  The
    Feishu message graph still preserves the original ``/q1``, ``/q2`` or
    ``/ad`` command, so recover that explicit slot instead of dropping a
    legitimate reply.  This path is only used for a registered qyp group and
    never guesses from an unlabelled historical Session.
    """

    chat_id = str(item.get("chat_id", "")).strip()
    open_id = str(item.get("open_id", "")).strip()
    if not chat_id or not open_id:
        return ""
    pending = [
        str(item.get("parent_id", "")).strip(),
        str(item.get("root_id", "")).strip(),
    ]
    visited: set[str] = set()
    for _ in range(8):
        message_id = next((candidate for candidate in pending if candidate and candidate not in visited), "")
        if not message_id:
            break
        visited.add(message_id)
        route = feishu_direct.reply_card_for(message_id) or feishu_direct.message_route_for(message_id)
        session_id = str(route.get("session_id", ""))
        if session_id and not is_session_excluded(session_id):
            return session_id
        try:
            response = client.im.v1.message.get(
                GetMessageRequest.builder()
                .message_id(message_id)
                .card_msg_content_type("raw")
                .build()
            )
            if not response.success():
                continue
            data = getattr(response, "data", None)
            items = getattr(data, "items", None) if data is not None else None
            message = items[0] if isinstance(items, list) and items else None
            if message is None:
                continue
        except Exception:
            continue
        text = _feishu_message_text(message)
        slot_request = parse_slot_command(text)
        if slot_request is not None:
            slot_name, _ = slot_request
            try:
                dashboard = qyp_multi_feishu.member_dashboard(chat_id, open_id) if qyp_multi_feishu is not None else {}
                selected = qyp_multi_slot_session(dashboard, slot_name)
            except Exception:
                selected = None
            if isinstance(selected, dict):
                session_id = str(selected.get("session_id", ""))
                if session_id and not is_session_excluded(session_id):
                    return session_id
        for ancestor in (
            str(getattr(message, "parent_id", "") or "").strip(),
            str(getattr(message, "root_id", "") or "").strip(),
        ):
            if ancestor and ancestor not in visited:
                pending.append(ancestor)
    return ""


def event_message(data: P2ImMessageReceiveV1) -> dict[str, object] | None:
    event = getattr(data, "event", None)
    sender = getattr(event, "sender", None)
    message = getattr(event, "message", None)
    sender_id = getattr(sender, "sender_id", None)
    if getattr(sender, "sender_type", "") != "user" or message is None:
        return None
    open_id = str(getattr(sender_id, "open_id", "") or "")
    message_id = str(getattr(message, "message_id", "") or "")
    message_type = str(getattr(message, "message_type", "") or "")
    chat_type = str(getattr(message, "chat_type", "") or "")
    chat_id = str(getattr(message, "chat_id", "") or "")
    root_id = str(getattr(message, "root_id", "") or "")
    parent_id = str(getattr(message, "parent_id", "") or "")
    thread_id = str(getattr(message, "thread_id", "") or "")
    mentions = getattr(message, "mentions", None) or []
    workspace_owner = feishu_direct.workspace_owner_for_chat(chat_id) if chat_type == "group" else ""
    multi_group = qyp_multi_group(chat_id) if chat_type == "group" else None
    multi_member = qyp_multi_member(chat_id, open_id) if multi_group is not None else False
    # Feishu may omit the sender from our local member cache on the first
    # reply event. A reply to a known TLS message is still unambiguous: the
    # persisted parent/root route supplies the target, and normal group
    # authorization is performed again by handle_qyp_multi_inbox.
    qyp_reply_target = qyp_reply_session(parent_id, root_id) if multi_group is not None else ""
    # A Feishu client may send the follow-up through the bottom composer
    # without preserving the card's parent/root IDs.  Only a prior explicit
    # qyp card selection enables this fallback; ordinary group messages stay
    # private and are ignored.
    qyp_selected_target = (
        feishu_direct.qyp_group_session(open_id, chat_id)
        if multi_group is not None and multi_member and not qyp_reply_target
        else ""
    )
    mentions_tls = any(
        str(getattr(mention, "name", "") or "").strip().casefold() in FEISHU_BOT_NAMES
        for mention in mentions
    )
    if chat_type == "group" and mentions and not mentions_tls and workspace_owner != open_id:
        return None
    if (
        chat_type == "group"
        and not mentions
        and workspace_owner != open_id
        and not multi_member
        and not qyp_reply_target
        and not qyp_selected_target
    ):
        return None
    text = ""
    resource_key = ""
    resource_type = ""
    if message_type == "text":
        try:
            text = str(json.loads(str(getattr(message, "content", "") or "{}")).get("text", ""))
        except (ValueError, TypeError, json.JSONDecodeError):
            text = ""
        for mention in mentions:
            key = str(getattr(mention, "key", "") or "")
            if key:
                text = text.replace(key, "")
        text = re.sub(r"\s+", " ", text).strip()
    elif message_type == "image":
        try:
            resource_key = str(json.loads(str(getattr(message, "content", "") or "{}")).get("image_key", ""))
        except (ValueError, TypeError, json.JSONDecodeError):
            resource_key = ""
        resource_type = "image"
    elif message_type == "file":
        try:
            file_content = json.loads(str(getattr(message, "content", "") or "{}"))
            resource_key = str(file_content.get("file_key", ""))
            resource_name = str(file_content.get("file_name", ""))
        except (ValueError, TypeError, json.JSONDecodeError):
            resource_key = ""
            resource_name = ""
        resource_type = "file"
    else:
        resource_name = ""
    if not open_id or not message_id:
        return None
    result: dict[str, object] = {
        "message_id": message_id,
        "open_id": open_id,
        "chat_id": chat_id,
        "chat_type": chat_type,
        "message_type": message_type,
        "text": text,
    }
    for key, value in (("root_id", root_id), ("parent_id", parent_id), ("thread_id", thread_id)):
        if value:
            result[key] = value
    if resource_key:
        result["resource_key"] = resource_key
        result["resource_type"] = resource_type
    if message_type == "file" and resource_name:
        result["resource_name"] = resource_name
    if workspace_owner == open_id:
        result["source"] = "workspace"
        explicit_target = EXPLICIT_SESSION_TARGET.match(text)
        if explicit_target:
            target_session_id = explicit_target.group(1).lower()
            text = explicit_target.group(2).strip()
            result["text"] = text
            result["route_source"] = "session_prefix"
            lark.logger.info(
                "TLS explicit workspace route: message_id=%s session_id=%s",
                message_id,
                target_session_id,
            )
        else:
            target_session_id = workspace_reply_session(open_id, parent_id, root_id)
            if target_session_id:
                result["route_source"] = "reply"
        if target_session_id:
            result["target_session_id"] = target_session_id
            feishu_direct.save_message_route(message_id, open_id, target_session_id)
    elif multi_group is not None:
        result["source"] = "qyp_multi"
        target_session_id = qyp_reply_target or qyp_selected_target
        if target_session_id:
            result["target_session_id"] = target_session_id
            result["qyp_reply"] = True
            if qyp_selected_target and not qyp_reply_target:
                result["qyp_selected_reply"] = True
    return result


def _reply_response_message_id(response: Any) -> str:
    """Extract the Feishu-created message ID across SDK response shapes."""

    data = getattr(response, "data", None)
    candidates: list[Any] = []
    if isinstance(data, dict):
        candidates.extend((data.get("message_id"), data.get("messageId"), data.get("id")))
    else:
        candidates.extend(
            (
                getattr(data, "message_id", None),
                getattr(data, "messageId", None),
                getattr(data, "id", None),
            )
        )
    raw = getattr(response, "raw", None)
    if isinstance(raw, dict):
        candidates.append(raw.get("data"))
    raw_content = getattr(raw, "content", None)
    if isinstance(raw_content, bytes):
        raw_content = raw_content.decode("utf-8", errors="ignore")
    if isinstance(raw_content, str) and raw_content:
        try:
            payload = json.loads(raw_content)
        except (TypeError, ValueError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            raw_data = payload.get("data")
            if isinstance(raw_data, dict):
                candidates.extend((raw_data.get("message_id"), raw_data.get("messageId"), raw_data.get("id")))
    for candidate in candidates:
        if isinstance(candidate, dict):
            candidates.extend((candidate.get("message_id"), candidate.get("messageId"), candidate.get("id")))
            continue
        value = str(candidate or "").strip()
        if value:
            return value[:128]
    return ""


def card_for_transport(card: dict[str, Any]) -> dict[str, Any]:
    """Convert schema 2.0 cards to the broadly compatible legacy wire format."""

    if FEISHU_CARD_SCHEMA != "1.0" or str(card.get("schema", "")) != "2.0":
        return card
    header = dict(card.get("header") or {})
    body = card.get("body") if isinstance(card.get("body"), dict) else {}
    elements = body.get("elements") if isinstance(body.get("elements"), list) else []
    legacy_elements: list[dict[str, Any]] = []
    pending_buttons: list[dict[str, Any]] = []

    def flush_buttons() -> None:
        if pending_buttons:
            legacy_elements.append({"tag": "action", "actions": list(pending_buttons)})
            pending_buttons.clear()

    def legacy_button(element: dict[str, Any]) -> dict[str, Any] | None:
        value: dict[str, Any] | None = None
        for behavior in element.get("behaviors", []) or []:
            if isinstance(behavior, dict) and isinstance(behavior.get("value"), dict):
                value = dict(behavior["value"])
                break
        if value is None:
            return None
        label = element.get("text")
        if isinstance(label, dict):
            label = label.get("content", "")
        return {
            "tag": "button",
            "text": {"tag": "lark_md", "content": str(label or "按钮")[:80]},
            "type": str(element.get("type", "default")),
            "value": value,
        }

    for element in elements:
        if not isinstance(element, dict):
            continue
        tag = str(element.get("tag", ""))
        if tag == "button":
            button = legacy_button(element)
            if button is not None:
                pending_buttons.append(button)
                if len(pending_buttons) >= 3:
                    flush_buttons()
            continue
        flush_buttons()
        if tag == "markdown":
            legacy_elements.append(
                {"tag": "div", "text": {"tag": "lark_md", "content": str(element.get("content", ""))}}
            )
        elif tag == "collapsible_panel":
            panel_header = element.get("header") if isinstance(element.get("header"), dict) else {}
            title = panel_header.get("title") if isinstance(panel_header.get("title"), dict) else {}
            detail_parts = [f"**{str(title.get('content', '详细内容'))[:80]}**"]
            nested = element.get("elements") if isinstance(element.get("elements"), list) else []
            for child in nested:
                if isinstance(child, dict) and child.get("tag") == "markdown":
                    detail_parts.append(str(child.get("content", "")))
            legacy_elements.append(
                {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(detail_parts)}}
            )
        elif tag == "column_set":
            columns = element.get("columns") if isinstance(element.get("columns"), list) else []
            for column in columns:
                if not isinstance(column, dict):
                    continue
                parts = []
                children = column.get("elements") if isinstance(column.get("elements"), list) else []
                for child in children:
                    if isinstance(child, dict) and child.get("tag") == "markdown":
                        parts.append(str(child.get("content", "")))
                if parts:
                    legacy_elements.append(
                        {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(parts)}}
                    )
        elif tag in {"hr", "divider"}:
            legacy_elements.append({"tag": "hr"})
        else:
            content = element.get("content")
            if content:
                legacy_elements.append({"tag": "div", "text": {"tag": "lark_md", "content": str(content)}})
    flush_buttons()
    return {
        "config": {"wide_screen_mode": True},
        **({"header": header} if header else {}),
        "elements": legacy_elements,
    }


def reply_message(
    client: Any,
    message_id: str,
    text: str,
    dedupe_key: str,
    *,
    route_open_id: str = "",
    route_session_id: str = "",
) -> bool:
    body = (
        ReplyMessageRequestBody.builder()
        .content(json.dumps({"text": text[:4000]}, ensure_ascii=False))
        .msg_type("text")
        .reply_in_thread(False)
        .uuid(hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:48])
        .build()
    )
    request = ReplyMessageRequest.builder().message_id(message_id).request_body(body).build()
    try:
        response = client.im.v1.message.reply(request)
        sent = bool(response.success())
        reply_id = _reply_response_message_id(response)
        feishu_direct.record_delivery_attempt(
            "reply",
            sent,
            target=message_id,
            target_type="message_id",
            message_id=reply_id,
            code=str(getattr(response, "code", "") or ""),
            api_message=str(getattr(response, "msg", "") or ""),
        )
    except Exception as error:
        feishu_direct.record_delivery_attempt(
            "reply",
            False,
            target=message_id,
            target_type="message_id",
            error=type(error).__name__,
        )
        raise
    if sent and route_open_id and route_session_id:
        if reply_id:
            try:
                feishu_direct.save_message_route(reply_id, route_open_id, route_session_id)
            except Exception:
                # A route is an ergonomic enhancement; it must not turn a
                # successful Feishu reply into a failed command.
                pass
    return sent


def qyp_reply_message(
    client: Any,
    item: dict[str, Any],
    text: str,
    dedupe_key: str,
    session_id: str,
) -> bool:
    """Reply and make the new TLS message continue the same shared Session."""

    return reply_message(
        client,
        str(item.get("message_id", "")),
        text,
        dedupe_key,
        route_open_id=str(item.get("open_id", "")),
        route_session_id=session_id,
    )


def send_direct_message(client: Any, open_id: str, message: str, dedupe_key: str) -> bool:
    body = (
        CreateMessageRequestBody.builder()
        .content(json.dumps({"text": message[:4000]}, ensure_ascii=False))
        .msg_type("text")
        .uuid(hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:48])
        .receive_id(open_id)
        .build()
    )
    request = CreateMessageRequest.builder().receive_id_type("open_id").request_body(body).build()
    try:
        response = client.im.v1.message.create(request)
        sent = bool(response.success())
        message_id = _reply_response_message_id(response)
        feishu_direct.record_delivery_attempt(
            "create_text",
            sent,
            target=open_id,
            target_type="open_id",
            message_id=message_id,
            code=str(getattr(response, "code", "") or ""),
            api_message=str(getattr(response, "msg", "") or ""),
        )
        return sent
    except Exception as error:
        feishu_direct.record_delivery_attempt(
            "create_text",
            False,
            target=open_id,
            target_type="open_id",
            error=type(error).__name__,
        )
        raise


def upload_message_image(client: Any, path: Path) -> str:
    if not path.is_file() or path.is_symlink():
        raise ValueError("snapshot image is unavailable")
    with path.open("rb") as image:
        body = CreateImageRequestBody.builder().image_type("message").image(image).build()
        request = CreateImageRequest.builder().request_body(body).build()
        response = client.im.v1.image.create(request)
    data = getattr(response, "data", None)
    image_key = str(getattr(data, "image_key", "") or "") if data is not None else ""
    sent = bool(response.success()) and bool(image_key)
    feishu_direct.record_delivery_attempt(
        "upload_image",
        sent,
        target=path.name,
        target_type="media",
        code=str(getattr(response, "code", "") or ""),
        api_message=str(getattr(response, "msg", "") or ""),
    )
    if not sent:
        raise RuntimeError(
            f"upload image failed ({str(getattr(response, 'code', '') or 'unknown')})"
        )
    return image_key[:256]


def reply_image(
    client: Any,
    message_id: str,
    path: Path,
    dedupe_key: str,
    *,
    route_open_id: str = "",
    route_session_id: str = "",
) -> bool:
    image_key = upload_message_image(client, path)
    body = (
        ReplyMessageRequestBody.builder()
        .content(json.dumps({"image_key": image_key}, ensure_ascii=False))
        .msg_type("image")
        .reply_in_thread(False)
        .uuid(hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:48])
        .build()
    )
    request = ReplyMessageRequest.builder().message_id(message_id).request_body(body).build()
    try:
        response = client.im.v1.message.reply(request)
        sent = bool(response.success())
        reply_id = _reply_response_message_id(response)
        feishu_direct.record_delivery_attempt(
            "reply_image",
            sent,
            target=message_id,
            target_type="message_id",
            message_id=reply_id,
            code=str(getattr(response, "code", "") or ""),
            api_message=str(getattr(response, "msg", "") or ""),
        )
    except Exception as error:
        feishu_direct.record_delivery_attempt(
            "reply_image",
            False,
            target=message_id,
            target_type="message_id",
            error=type(error).__name__,
        )
        raise
    if sent and route_open_id and route_session_id and reply_id:
        try:
            feishu_direct.save_message_route(reply_id, route_open_id, route_session_id)
        except Exception:
            pass
    return sent


def image_extension(payload: bytes) -> str:
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if payload.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if payload.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP":
        return ".webp"
    if payload.startswith(b"BM"):
        return ".bmp"
    return ""


def cleanup_media_cache(directory: Path, now: float | None = None) -> None:
    cutoff = (time.time() if now is None else now) - MEDIA_RETENTION_SECONDS
    try:
        entries = list(directory.iterdir())
    except OSError:
        return
    for path in entries:
        try:
            if path.is_file() and not path.is_symlink() and path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            continue


def download_message_image(client: Any, message_id: str, image_key: str) -> Path:
    if not message_id or not image_key:
        raise ValueError("missing image resource key")
    directory = feishu_direct.state_dir() / "media"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    cleanup_media_cache(directory)
    digest = hashlib.sha256(f"{message_id}:{image_key}".encode("utf-8")).hexdigest()
    existing = next(
        (path for path in directory.glob(f"{digest}.*") if path.is_file() and not path.is_symlink()),
        None,
    )
    if existing is not None:
        return existing
    request = (
        GetMessageResourceRequest.builder()
        .message_id(message_id)
        .file_key(image_key)
        .type("image")
        .build()
    )
    response = client.im.v1.message_resource.get(request)
    stream = getattr(response, "file", None)
    if not response.success() or stream is None:
        code = str(getattr(response, "code", "") or "")
        raise RuntimeError(f"download image failed ({code or 'unknown'})")
    payload = stream.read(MAX_IMAGE_BYTES + 1)
    if not isinstance(payload, bytes) or not payload:
        raise RuntimeError("downloaded image is empty")
    if len(payload) > MAX_IMAGE_BYTES:
        raise RuntimeError("image exceeds 20 MiB")
    extension = image_extension(payload)
    if not extension:
        raise RuntimeError("unsupported image format")
    destination = directory / f"{digest}{extension}"
    temporary = directory / f".{digest}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        os.chmod(destination, 0o600)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return destination


def download_message_file(client: Any, message_id: str, file_key: str, original_name: str) -> tuple[Path, str]:
    if not message_id or not file_key:
        raise ValueError("missing file resource key")
    directory = Path(
        os.environ.get(
            "TLS_FILE_COLLECTOR_INBOX",
            str(Path.home() / "Archive/incoming"),
        )
    )
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    request = (
        GetMessageResourceRequest.builder()
        .message_id(message_id)
        .file_key(file_key)
        .type("file")
        .build()
    )
    response = client.im.v1.message_resource.get(request)
    stream = getattr(response, "file", None)
    if not response.success() or stream is None:
        raise RuntimeError(f"download file failed ({getattr(response, 'code', 'unknown')})")
    payload = stream.read(MAX_FILE_BYTES + 1)
    if not isinstance(payload, bytes) or not payload:
        raise RuntimeError("downloaded file is empty")
    if len(payload) > MAX_FILE_BYTES:
        raise RuntimeError("file exceeds 200 MiB")
    safe_name = str(original_name or "file").replace("\\", "/").split("/")[-1]
    safe_name = re.sub(r"[\x00-\x1f<>:\"/\\|?*]+", "_", safe_name).strip(" .")[:120] or "file"
    digest = hashlib.sha256(payload).hexdigest()
    message_tag = hashlib.sha256(message_id.encode("utf-8")).hexdigest()[:10]
    destination = directory / f"{message_tag}_{safe_name}"
    if destination.is_file() and hashlib.sha256(destination.read_bytes()).hexdigest() == digest:
        return destination, digest
    temporary = directory / f".{message_tag}.{digest}.part"
    metadata = {
        "source": "TLS Feishu file attachment",
        "message_id": message_id,
        "original_filename": str(original_name or "file"),
        "stored_filename": destination.name,
        "sha256": digest,
        "size_bytes": len(payload),
    }
    temporary.write_bytes(payload)
    os.chmod(temporary, 0o600)
    os.replace(temporary, destination)
    sidecar = destination.with_name(destination.name + ".metadata.json")
    sidecar_tmp = sidecar.with_name(f".{sidecar.name}.tmp")
    sidecar_tmp.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(sidecar_tmp, 0o600)
    os.replace(sidecar_tmp, sidecar)
    return destination, digest


def handle_file_attachment(client: Any, item: dict[str, Any]) -> bool:
    message_id = str(item.get("message_id", ""))
    open_id = str(item.get("open_id", ""))
    if not open_id or feishu_direct.binding_for(open_id) is None:
        response = "文件收件仅对已绑定的 TLS 私聊账号开放。"
        sent = reply_message(client, message_id, response, f"file-unbound:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    try:
        path, digest = download_message_file(
            client,
            message_id,
            str(item.get("resource_key", "")),
            str(item.get("resource_name", "")),
        )
        response = f"附件已保存到本机：{path}\nSHA-256：{digest}"
    except (OSError, RuntimeError, ValueError) as error:
        response = f"文件接收失败：{type(error).__name__}。请重发该文件。"
    if str(item.get("chat_type", "")) == "group":
        sent = send_direct_message(client, open_id, response, f"file-saved:{message_id}")
    else:
        sent = reply_message(client, message_id, response, f"file-saved:{message_id}")
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def image_prompt(path: Path) -> str:
    return (
        "用户从飞书发送了一张图片。请先使用图像查看能力读取下面的本地图片，再根据图片内容直接回应用户；"
        f"不要仅复述路径。\n图片路径：{path}"
    )


def create_interactive_message_details(
    client: Any,
    receive_id: str,
    card: dict[str, Any],
    dedupe_key: str = "",
    receive_id_type: str = "open_id",
) -> dict[str, str]:
    unique = dedupe_key or f"interactive:{receive_id}:{time.time_ns()}"
    transport_card = card_for_transport(card)
    body = (
        CreateMessageRequestBody.builder()
        .content(json.dumps(transport_card, ensure_ascii=False, separators=(",", ":")))
        .msg_type("interactive")
        .uuid(hashlib.sha256(unique.encode("utf-8")).hexdigest()[:48])
        .receive_id(receive_id)
        .build()
    )
    request = CreateMessageRequest.builder().receive_id_type(receive_id_type).request_body(body).build()
    try:
        response = client.im.v1.message.create(request)
        message_id = _reply_response_message_id(response)
        sent = bool(response.success()) and response.data is not None
        feishu_direct.record_delivery_attempt(
            "create_interactive",
            sent,
            target=receive_id,
            target_type=receive_id_type,
            message_id=message_id,
            code=str(getattr(response, "code", "") or ""),
            api_message=str(getattr(response, "msg", "") or ""),
        )
    except Exception as error:
        feishu_direct.record_delivery_attempt(
            "create_interactive",
            False,
            target=receive_id,
            target_type=receive_id_type,
            error=type(error).__name__,
        )
        raise
    if not sent:
        code = str(getattr(response, "code", "") or "")
        api_message = str(getattr(response, "msg", "") or "")
        if code == "230002" and receive_id_type == "chat_id":
            owner = feishu_direct.workspace_owner_for_chat(receive_id)
            if owner:
                feishu_direct.invalidate_workspace_for_chat(
                    owner, receive_id, f"Feishu {code}: {api_message}"
                )
        lark.logger.error(
            "TLS interactive message create failed: receive_id_type=%s code=%s msg=%s",
            receive_id_type,
            code,
            api_message[:240],
        )
        return {}
    return {
        "message_id": message_id,
        "thread_id": str(getattr(response.data, "thread_id", "") or ""),
        "chat_id": str(getattr(response.data, "chat_id", "") or ""),
    }


def create_interactive_message(client: Any, open_id: str, card: dict[str, Any], dedupe_key: str = "") -> str:
    return create_interactive_message_details(client, open_id, card, dedupe_key).get("message_id", "")


def reply_interactive_in_thread(client: Any, root_message_id: str, card: dict[str, Any], dedupe_key: str) -> str:
    body = (
        ReplyMessageRequestBody.builder()
        .content(json.dumps(card, ensure_ascii=False, separators=(",", ":")))
        .msg_type("interactive")
        .reply_in_thread(True)
        .uuid(hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:48])
        .build()
    )
    request = ReplyMessageRequest.builder().message_id(root_message_id).request_body(body).build()
    try:
        response = client.im.v1.message.reply(request)
        message_id = _reply_response_message_id(response)
        sent = bool(response.success()) and response.data is not None
        feishu_direct.record_delivery_attempt(
            "reply_interactive",
            sent,
            target=root_message_id,
            target_type="message_id",
            message_id=message_id,
            code=str(getattr(response, "code", "") or ""),
            api_message=str(getattr(response, "msg", "") or ""),
        )
    except Exception as error:
        feishu_direct.record_delivery_attempt(
            "reply_interactive",
            False,
            target=root_message_id,
            target_type="message_id",
            error=type(error).__name__,
        )
        raise
    if not sent:
        return ""
    return message_id


def delete_message(client: Any, message_id: str) -> bool:
    """Delete one bot-owned Feishu message when a status card is replaced."""

    if not message_id:
        return False
    try:
        request = DeleteMessageRequest.builder().message_id(message_id).build()
        return bool(client.im.v1.message.delete(request).success())
    except Exception as error:
        lark.logger.warning(
            "TLS Feishu message delete failed: message_id=%s error=%s",
            message_id,
            type(error).__name__,
        )
        return False


def patch_interactive_message(client: Any, message_id: str, card: dict[str, Any]) -> bool:
    transport_card = card_for_transport(card)
    body = (
        PatchMessageRequestBody.builder()
        .content(json.dumps(transport_card, ensure_ascii=False, separators=(",", ":")))
        .build()
    )
    request = PatchMessageRequest.builder().message_id(message_id).request_body(body).build()
    try:
        response = client.im.v1.message.patch(request)
        sent = bool(response.success())
        feishu_direct.record_delivery_attempt(
            "patch_interactive",
            sent,
            target=message_id,
            target_type="message_id",
            message_id=message_id if sent else "",
            code=str(getattr(response, "code", "") or ""),
            api_message=str(getattr(response, "msg", "") or ""),
        )
        return sent
    except Exception as error:
        feishu_direct.record_delivery_attempt(
            "patch_interactive",
            False,
            target=message_id,
            target_type="message_id",
            error=type(error).__name__,
        )
        raise


def pin_message(client: Any, message_id: str) -> bool:
    body = CreatePinRequestBody.builder().message_id(message_id).build()
    request = CreatePinRequest.builder().request_body(body).build()
    return bool(client.im.v1.pin.create(request).success())


def unpin_message(client: Any, message_id: str) -> bool:
    request = DeletePinRequest.builder().message_id(message_id).build()
    return bool(client.im.v1.pin.delete(request).success())


def transcript_for(session_id: str) -> Path | None:
    for root in session_roots():
        try:
            path = next((candidate for candidate in root.glob(f"**/rollout-*{session_id}*.jsonl") if candidate.is_file()), None)
        except OSError:
            path = None
        if path is not None:
            return path
    return multi_agent_adapter.extra_transcript_for(session_id)


def control_transcript_for(session_id: str) -> Path | None:
    """Use the live scan first, then recover from the durable transcript path."""
    active = active_session_files().get(session_id)
    return active if isinstance(active, Path) else transcript_for(session_id)


def session_model_details(transcript: Path, tail_bytes: int = 8 * 1024 * 1024) -> tuple[str, str]:
    agent = multi_agent_adapter.detect_transcript_agent(transcript)
    if agent != "codex":
        return multi_agent_adapter.session_model_details_extra(transcript, agent=agent)
    try:
        with transcript.open("rb") as handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - tail_bytes))
            payload = handle.read()
    except OSError:
        return "unknown", "unknown"
    latest_model = ""
    latest_effort = ""
    for raw_line in reversed(payload.splitlines()):
        try:
            item = json.loads(raw_line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        payload_data = item.get("payload")
        if not isinstance(payload_data, dict):
            continue
        model = ""
        effort = ""
        if item.get("type") == "turn_context":
            collaboration = payload_data.get("collaboration_mode") or payload_data.get("collaborationMode")
            settings = collaboration.get("settings") if isinstance(collaboration, dict) else None
            model = str(
                payload_data.get("model")
                or (settings.get("model") if isinstance(settings, dict) else "")
                or ""
            )
            effort = str(
                payload_data.get("effort")
                or payload_data.get("reasoning_effort")
                or payload_data.get("reasoningEffort")
                or (settings.get("reasoning_effort") if isinstance(settings, dict) else "")
                or (settings.get("reasoningEffort") if isinstance(settings, dict) else "")
                or ""
            )
        elif item.get("type") == "event_msg" and payload_data.get("type") == "thread_settings_applied":
            settings = payload_data.get("thread_settings") or payload_data.get("threadSettings")
            if isinstance(settings, dict):
                model = str(settings.get("model") or "")
                effort = str(
                    settings.get("reasoning_effort")
                    or settings.get("reasoningEffort")
                    or settings.get("effort")
                    or ""
                )
        if model and not latest_model:
            latest_model = model
        if effort and not latest_effort:
            latest_effort = effort
        if latest_model and latest_effort:
            break
    return latest_model or "unknown", latest_effort or "unknown"


def model_display(model: object, effort: object) -> str:
    names = {
        "gpt-5.6-luna": "Luna",
        "gpt-5.6-terra": "Terra",
        "gpt-5.6-sol": "Sol",
        "gpt-6.1-sol": "Sol",
        "gpt-6.2-sol": "Sol",
    }
    model_text = str(model or "unknown")
    effort_text = str(effort or "unknown")
    label = names.get(model_text)
    model_label = f"{model_text} ({label})" if label else model_text
    return f"{model_label} · {effort_text}"


MODEL_TAG_COLORS = {
    "gpt-5.6-luna": "blue",
    "gpt-5.6-terra": "orange",
    "gpt-5.6-sol": "purple",
    "gpt-6.2-sol": "purple",
}


def model_tag_markdown(model: object, effort: object, label: str = "当前模型") -> str:
    """Render a compact, colored model marker for Feishu markdown cards."""

    model_text = str(model or "unknown").strip() or "unknown"
    effort_text = str(effort or "unknown").strip() or "unknown"
    color = MODEL_TAG_COLORS.get(model_text, "grey")
    display = html.escape(model_display(model_text, effort_text))
    return (
        f"<text_tag color='{color}'>{html.escape(label)}</text_tag> "
        f"<font color='{color}'>{display}</font>"
    )


def concise_session_title(value: object) -> str:
    text = str(value or "")
    text = re.sub(r"https?://\S+", " ", text)
    text = re.sub(r"[─━═]{4,}", "\n", text)
    text = re.sub(r"\s+", " ", text).strip(" \t\r\n'\"•›-_")
    lowered = text.casefold()

    if "tls" in lowered or "飞书" in text:
        if re.search(r"多用户|其他用户|通知|只通知|隐私", text):
            return "TLS 多用户通知"
        if "测试" in text:
            return "TLS 飞书测试"
        return "TLS 飞书控制台"
    if "asr" in lowered:
        if re.search(r"不训练|零训练|zero-shot|公开权重", text, re.IGNORECASE):
            return "ASR 零训练纠错"
        return "ASR 实验管理"
    if "omni" in lowered:
        return "Omni 实验接管"
    if "rl_leak" in lowered or ("强化学习" in text and "数据泄露" in text):
        return "强化学习泄露实验"
    if re.search(r"整理(?:成|为)?.{0,8}表格|表格.{0,8}(?:整理|看看)", text):
        return "整理实验结果表格"
    filename = re.match(
        r"['\"]?(?:/[^'\"\s]+/)*([^/\\'\"\s]+\.(?:md|pdf|tex|py|json|csv))['\"]?\s*(?:看看|查看|打开|读|分析)",
        text,
        re.IGNORECASE,
    )
    if filename:
        return f"查看 {filename.group(1)}"[:TITLE_LENGTH]

    candidates = re.split(r"[。！？!?;；]|\n", text)
    useful = [
        item.strip()
        for item in candidates
        if item.strip() and not re.search(r"(?:UserPromptSubmit|hook context|ctrl \+ t|Running|Ran |status.json)", item)
    ]
    candidate = next(
        (item for item in reversed(useful) if re.search(r"请|帮我|我想|你看看|任务|整理|分析|实现|修复", item)),
        useful[0] if useful else "本地 Codex 会话",
    )
    candidate = re.sub(r"^(?:你看看|请(?:你)?|帮我|麻烦|我想(?:要)?|你是新的|你现在是新的)+", "", candidate).strip()
    candidate = re.sub(r"(?:你看看|看看这个|看看|一下)$", "", candidate).strip()
    candidate = re.sub(r"^[：:，,\s]+|[：:，,\s]+$", "", candidate)
    return (candidate or "本地 Codex 会话")[:TITLE_LENGTH]


def codex_title(session_id: str) -> str:
    try:
        databases = sorted(CODEX_STATE_DIR.glob("state_*.sqlite"), key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError:
        return ""
    for database in databases:
        try:
            with sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=1) as connection:
                row = connection.execute(
                    "SELECT name, first_user_message, title FROM threads WHERE id = ?",
                    (session_id,),
                ).fetchone()
        except (OSError, sqlite3.Error):
            continue
        if row is None:
            continue
        value = next((str(item) for item in (row[2], row[1], row[0]) if item and str(item).strip()), "")
        if value:
            return concise_session_title(value)
    return ""


def recent_local_sessions(limit: int = 8, session_id: str = "") -> list[dict[str, Any]]:
    try:
        databases = sorted(CODEX_STATE_DIR.glob("state_*.sqlite"), key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError:
        return []
    records: dict[str, dict[str, Any]] = {}
    for database in databases:
        try:
            if database.stat().st_uid != os.getuid():
                continue
            with sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=1) as connection:
                if session_id:
                    rows = connection.execute(
                        "SELECT id, cwd, name, title, recency_at, updated_at FROM threads "
                        "WHERE id = ? AND source = 'cli' AND thread_source = 'user' AND archived = 0",
                        (session_id,),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        "SELECT id, cwd, name, title, recency_at, updated_at FROM threads "
                        "WHERE source = 'cli' AND thread_source = 'user' AND archived = 0 "
                        "ORDER BY recency_at DESC, updated_at DESC LIMIT ?",
                        (max(1, min(limit, 20)),),
                    ).fetchall()
        except (OSError, sqlite3.Error):
            continue
        for row in rows:
            sid = str(row[0] or "").lower()
            if not sid or sid in records:
                continue
            raw_title = next((str(value) for value in (row[3], row[2]) if value and str(value).strip()), "本地 Codex 会话")
            cwd = str(row[1] or "")
            records[sid] = {
                "session_id": sid,
                "label": concise_session_title(raw_title),
                "cwd": Path(cwd).name if cwd else "",
                "updated_at": int(row[4] or row[5] or 0),
            }
    values = list(records.values())
    values.sort(key=lambda item: int(item["updated_at"]), reverse=True)
    return values[:limit]


def tmux_label(session_id: str, transcript: Path, runtime: dict[str, object] | None = None) -> str:
    agent = multi_agent_adapter.detect_transcript_agent(transcript)
    configured = session_label(session_id)
    if configured:
        return multi_agent_adapter.format_conversation_label(configured, agent) if agent != "codex" else configured
    runtime = runtime if runtime is not None else resolve_runtime(session_id, transcript)
    if agent != "codex":
        if isinstance(runtime, dict) and runtime.get("tmux_session"):
            return multi_agent_adapter.format_conversation_label(str(runtime["tmux_session"])[:40], agent)
        return multi_agent_adapter.session_title_extra(transcript, session_id=session_id, agent=agent)
    pane_id = tmux_pane_for_socket(str(runtime.get("socket", ""))) if runtime else ""
    if pane_id:
        try:
            result = subprocess.run(
                ["tmux", "display-message", "-p", "-t", pane_id, "#{session_name}"],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.stdout.strip():
                return result.stdout.strip()[:40]
        except (OSError, subprocess.SubprocessError):
            pass
    return codex_title(session_id) or "本地 Codex 会话"


def session_registry(extra_session_ids: set[str] | None = None) -> list[dict[str, Any]]:
    shared = included_session_ids()
    excluded = excluded_session_ids()
    records = []
    terminals = active_session_terminals()
    session_ids = (set(terminals) | set(extra_session_ids or set())) - excluded
    for session_id in sorted(session_ids):
        transcript = transcript_for(session_id)
        if transcript is None:
            continue
        runtime = control_runtime(session_id, transcript, terminals)
        model, effort = session_model_details(transcript)
        override = feishu_direct.session_model_override(session_id)
        if override:
            model = str(override.get("model") or model)
            effort = str(override.get("effort") or effort)
        records.append(
            {
                "session_id": session_id,
                "label": tmux_label(session_id, transcript, runtime),
                "shared": session_id in shared,
                "state": latest_conversation_event(transcript),
                "controllable": runtime is not None,
                "active": session_id in terminals,
                "transcript": transcript,
                "model": model,
                "effort": effort,
            }
        )
    records.sort(key=lambda item: (str(item["label"]).casefold(), str(item["session_id"])))
    return records


def control_runtime(
    session_id: str,
    transcript: Path,
    terminals: dict[str, dict[str, object]] | None = None,
) -> dict[str, object] | None:
    runtime = resolve_runtime(session_id, transcript)
    if runtime is not None:
        return runtime
    target = (active_session_terminals() if terminals is None else terminals).get(session_id)
    if not isinstance(target, dict):
        return None
    if target.get("backend") == "tmux" and target.get("terminal_name"):
        return {
            "tmux_session": str(target["terminal_name"]),
            "codex_pid": int(target.get("codex_pid", 0) or 0),
        }
    return cursor_terminal_runtime(
        int(target.get("shell_pid", 0) or 0),
        codex_pid=int(target.get("codex_pid", 0) or 0),
    )


def control_runtime_with_retry(session_id: str, transcript: Path) -> dict[str, object] | None:
    """Tolerate a short terminal/socket registration race during card callbacks."""

    for attempt in range(CONTROL_RUNTIME_RETRIES):
        runtime = control_runtime(session_id, transcript)
        if runtime is not None:
            return runtime
        if attempt + 1 < CONTROL_RUNTIME_RETRIES:
            time.sleep(CONTROL_RUNTIME_RETRY_DELAY_SECONDS)
    return None


def deliver_controlled_turn(runtime: dict[str, object], session_id: str, text: str) -> None:
    override = feishu_direct.session_model_override(session_id)
    if runtime.get("tmux_session"):
        if override:
            raise RuntimeError("tmux GPU 监督窗口暂不支持从 TLS 覆盖模型，请在窗口内使用 /model。")
        deliver_tmux_session_turn(str(runtime["tmux_session"]), text)
    elif runtime.get("cursor_socket"):
        if override:
            switch_cursor_model(
                runtime,
                session_id,
                str(override.get("model") or ""),
                str(override.get("effort") or ""),
            )
            feishu_direct.clear_session_model_override(session_id)
        deliver_cursor_turn(runtime, text)
    else:
        if override:
            deliver_turn(
                str(runtime["socket"]),
                session_id,
                text,
                model=str(override.get("model") or "") or None,
                effort=str(override.get("effort") or "") or None,
            )
            feishu_direct.clear_session_model_override(session_id)
        else:
            deliver_turn(str(runtime["socket"]), session_id, text)


def set_session_model_for_next_turn(session_id: str, model: str, effort: str, *, catalog=None) -> tuple[bool, str]:
    """Stage the same per-turn override used by native Codex /model."""
    catalog = catalog or MODEL_EFFORT_CHOICES
    if model not in catalog:
        return False, "不允许使用该模型。"
    if effort not in catalog[model]:
        return False, f"{model_display(model, '')} 不支持推理强度 {effort}。"
    try:
        feishu_direct.save_session_model_override(session_id, model, effort)
    except (OSError, ValueError):
        return False, "无法保存这次模型选择。"
    return True, f"已设置为 {model_display(model, effort)}，下一轮对话生效。"


def session_token(session_id: str) -> str:
    return hashlib.sha256(f"tls-dashboard:{session_id}".encode("utf-8")).hexdigest()[:12]


def personal_session_records(open_id: str) -> list[dict[str, Any]]:
    binding = feishu_direct.binding_for(open_id) or {}
    manual = {str(value) for value in binding.get("manual_session_ids", [])}
    records = session_registry(manual)
    feishu_direct.sync_admin_sessions(open_id, [str(record["session_id"]) for record in records])
    owned = feishu_direct.owned_session_ids(open_id)
    return [record for record in records if record["session_id"] in owned]


def personal_session_for_token(open_id: str, token: str) -> dict[str, Any]:
    """Recover one owned Session when a card's durable message route is missing."""

    token = str(token or "").strip()
    if not open_id or not token:
        return {}
    matches = [
        record
        for record in personal_session_records(open_id)
        if hmac.compare_digest(session_token(str(record.get("session_id", ""))), token)
    ]
    return dict(matches[0]) if len(matches) == 1 else {}


def completion_card_route(open_id: str, message_id: str, value: object) -> dict[str, Any]:
    """Resolve a private completion card from state, route history, or its signed token."""

    card = feishu_direct.reply_card_for(message_id)
    if card:
        return card
    route = feishu_direct.message_route_for(message_id)
    if route:
        return route
    if isinstance(value, dict):
        record = personal_session_for_token(open_id, str(value.get("session", "")))
        if record:
            session_id = str(record.get("session_id", ""))
            feishu_direct.save_message_route(message_id, open_id, session_id)
            return {
                "open_id": open_id,
                "session_id": session_id,
                "label": str(record.get("label", "")),
            }
    return {}


def selection_status_card(message: str) -> dict[str, Any]:
    return {
        "schema": "2.0",
        "header": {
            "template": "orange",
            "title": {"tag": "plain_text", "content": "TLS 会话切换状态"},
        },
        "body": {
            "direction": "vertical",
            "elements": [
                {"tag": "markdown", "content": message[:1200]},
                {
                    "tag": "markdown",
                    "content": "请先发送 `/sessions` 查看窗口，再发送 `/use 序号` 明确选择。选择确认前，普通消息不会发给任何 Codex。",
                },
            ],
        },
    }


def _snapshot_pane_for_session(session_id: str, runtime: dict[str, object]) -> str:
    for key in ("socket", "cursor_socket"):
        socket_path = str(runtime.get(key, "") or "")
        if socket_path:
            pane_id = tmux_pane_for_socket(socket_path)
            if pane_id:
                return pane_id
    terminal = active_session_terminals().get(session_id, {})
    if not isinstance(terminal, dict) or terminal.get("backend") != "tmux":
        return ""
    terminal_name = str(terminal.get("terminal_name", "") or "")
    if not terminal_name:
        return ""
    try:
        result = subprocess.run(
            ["tmux", "list-panes", "-t", terminal_name, "-F", "#{pane_id}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    panes = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return panes[0] if len(panes) == 1 else ""


def terminal_snapshot_targets(
    open_id: str,
    current_session_id: str,
    limit: int,
) -> tuple[list[terminal_snapshot.TerminalTarget], list[str]]:
    records = [record for record in personal_session_records(open_id) if record.get("active")]
    records.sort(
        key=lambda record: (
            str(record.get("session_id", "")) != current_session_id,
            str(record.get("label", "")).casefold(),
            str(record.get("session_id", "")),
        )
    )
    targets: list[terminal_snapshot.TerminalTarget] = []
    unavailable: list[str] = []
    for record in records:
        if len(targets) >= max(1, limit):
            break
        session_id = str(record.get("session_id", ""))
        transcript = record.get("transcript")
        if not session_id or not isinstance(transcript, Path):
            continue
        runtime = control_runtime(session_id, transcript)
        pane_id = _snapshot_pane_for_session(session_id, runtime or {}) if runtime else ""
        label = str(record.get("label", "")) or session_id[:12]
        if not pane_id and not Path(transcript).is_file():
            unavailable.append(label)
            continue
        targets.append(terminal_snapshot.TerminalTarget(session_id, label, pane_id, Path(transcript)))
    return targets, unavailable


def handle_terminal_snapshot(
    client: Any,
    item: dict[str, Any],
    current_session_id: str,
    limit: int,
) -> bool:
    message_id = str(item.get("message_id", ""))
    open_id = str(item.get("open_id", ""))
    targets, unavailable = terminal_snapshot_targets(open_id, current_session_id, limit)
    if not targets:
        sent = reply_message(
            client,
            message_id,
            "没有找到当前账号可访问的在线 tmux Codex 终端。终端快照不会调用 AutoML。",
            f"terminal-snapshot-empty:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    media_dir = feishu_direct.state_dir() / "media"
    cleanup_media_cache(media_dir)
    missing = len(unavailable)
    title = f"TLS 终端快照 · 已抓取 {len(targets)}/{max(1, limit)}"
    if missing:
        title += f" · {missing} 个终端暂不可用"
    try:
        artifact = terminal_snapshot.build_snapshot(
            targets,
            media_dir,
            title=title,
        )
    except (OSError, RuntimeError, ValueError) as error:
        sent = reply_message(
            client,
            message_id,
            f"终端快照生成失败：{type(error).__name__}。请稍后重试。",
            f"terminal-snapshot-error:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    try:
        sent = reply_image(
            client,
            message_id,
            artifact.path,
            f"terminal-snapshot:{message_id}",
            route_open_id=open_id,
            route_session_id=current_session_id,
        )
    except Exception as error:
        sent = reply_message(
            client,
            message_id,
            f"终端快照已生成，但图片发送失败：{type(error).__name__}。请稍后重试。",
            f"terminal-snapshot-delivery-error:{message_id}",
        )
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def card_text(value: object) -> str:
    return re.sub(r"[*_`~\[\]<>]", "", re.sub(r"\s+", " ", str(value or ""))).strip()


def session_state_label(state: object) -> str:
    if state == "working":
        return "运行中"
    if state == "idle":
        return "空闲"
    return "检测中"


def terminal_display(record: dict[str, object]) -> str:
    if record.get("backend") == "tmux":
        return f"tmux · {card_text(record.get('terminal_name', ''))}"[:32]
    return f"Codex 窗口 · {card_text(record.get('tty', ''))}"[:32]


def picker_recent_sessions(open_id: str, records: list[dict[str, Any]], limit: int = 8) -> list[dict[str, Any]]:
    visible = {str(record["session_id"]) for record in records if record.get("active", True)}
    excluded = excluded_session_ids()
    result = []
    for candidate in recent_local_sessions(limit=20):
        session_id = str(candidate["session_id"])
        owner = feishu_direct.owner_for_session(session_id)
        if session_id in visible or (owner and owner != open_id) or session_id in excluded:
            continue
        result.append(candidate)
        if len(result) >= limit:
            break
    return result


def personal_dashboard_card(
    open_id: str,
    records: list[dict[str, Any]] | None = None,
    pending: list[dict[str, object]] | None = None,
) -> tuple[dict[str, Any], str]:
    binding = feishu_direct.binding_for(open_id) or {}
    current = str(binding.get("session_id", ""))
    if records is None:
        records = personal_session_records(open_id)
        pending = unresolved_terminal_records() if pending is None else pending
    else:
        pending = [] if pending is None else pending
    running = sum(record["state"] == "working" for record in records)
    idle = sum(record["state"] == "idle" for record in records)
    checking = len(records) - running - idle
    summary = f"**{len(records)} 个会话**　运行中 **{running}**　空闲 **{idle}**"
    if checking:
        summary += f"　检测中 **{checking}**"
    active_count = sum(bool(record.get("active", True)) for record in records)
    if pending:
        summary += f"\n终端窗口 **{active_count + len(pending)}**　已识别 **{active_count}**　待识别 **{len(pending)}**"
    elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "element_id": "summary",
            "content": summary,
        }
    ]
    for index, record in enumerate(records, 1):
        session_id = str(record["session_id"])
        is_current = session_id == current
        controllable = bool(record.get("controllable", True))
        status = session_state_label(record["state"])
        marker = "当前 · " if is_current else ""
        capability = "可控制" if controllable else "仅监测"
        elements.append(
            {
                "tag": "markdown",
                "element_id": f"session_{index}",
                "content": (
                    f"**{index}. {card_text(record['label'])}**　{marker}{status} · {capability}\n"
                    f"{model_tag_markdown(record.get('model', 'unknown'), record.get('effort', 'unknown'))}"
                ),
            }
        )
        elements.append(
            {
                "tag": "button",
                "element_id": f"select_{index}",
                "text": {"tag": "plain_text", "content": "已选中" if is_current else "选择此会话"},
                "type": "primary" if is_current and controllable else "default",
                "width": "fill",
                "behaviors": [
                    {
                        "type": "callback",
                        "value": {"action": "dashboard_select", "session": session_token(session_id)},
                    }
                ],
            }
        )
    picker = feishu_direct.dashboard_picker_for(open_id)
    picker_mode = str(picker.get("mode", ""))
    # Model selection is scoped to each completion card; ignore stale dashboard picker state.
    if picker_mode in {"model", "model_pending"}:
        picker_mode = ""
    if picker_mode == "terminals":
        elements.append({"tag": "markdown", "element_id": "picker_title", "content": "**选择需要关联的 Codex 窗口**"})
        if pending:
            for index, terminal in enumerate(pending, 1):
                elements.append(
                    {
                        "tag": "button",
                        "element_id": f"pending_{index}",
                        "text": {"tag": "plain_text", "content": terminal_display(terminal)},
                        "width": "fill",
                        "behaviors": [
                            {
                                "type": "callback",
                                "value": {"action": "dashboard_pick_terminal", "terminal": str(terminal.get("token", ""))},
                            }
                        ],
                    }
                )
        else:
            elements.append({"tag": "markdown", "element_id": "no_pending", "content": "当前没有待识别窗口，可从最近会话中添加。"})
        elements.append(
            {
                "tag": "button",
                "element_id": "pick_recent",
                "text": {"tag": "plain_text", "content": "从最近会话添加"},
                "width": "fill",
                "behaviors": [{"type": "callback", "value": {"action": "dashboard_pick_recent"}}],
            }
        )
    elif picker_mode == "recent":
        terminal_token_value = str(picker.get("terminal_token", ""))
        elements.append(
            {
                "tag": "markdown",
                "element_id": "picker_title",
                "content": "**选择对应的最近会话**" if terminal_token_value else "**添加最近的本机会话**",
            }
        )
        recent = picker_recent_sessions(open_id, records)
        if not recent:
            elements.append({"tag": "markdown", "element_id": "no_recent", "content": "没有可添加的最近会话。"})
        for index, candidate in enumerate(recent, 1):
            detail = f" · {card_text(candidate.get('cwd', ''))}" if candidate.get("cwd") else ""
            elements.append(
                {
                    "tag": "button",
                    "element_id": f"recent_{index}",
                    "text": {"tag": "plain_text", "content": f"{card_text(candidate['label'])}{detail}"[:40]},
                    "width": "fill",
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": {"action": "dashboard_bind_session", "session": session_token(str(candidate["session_id"]))},
                        }
                    ],
                }
            )
    elements.append(
        {
            "tag": "button",
            "element_id": "add_session",
            "text": {"tag": "plain_text", "content": "关闭添加" if picker_mode else "添加会话"},
            "width": "fill",
            "behaviors": [
                {"type": "callback", "value": {"action": "dashboard_picker_close" if picker_mode else "dashboard_add"}}
            ],
        }
    )
    card = {
        "schema": "2.0",
        "config": {"update_multi": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "TLS 控制台"},
            "padding": "8px 10px 8px 10px",
        },
        "body": {
            "direction": "vertical",
            "vertical_spacing": "4px",
            "padding": "8px 10px 8px 10px",
            "elements": elements,
        },
    }
    fingerprint = hashlib.sha256(json.dumps(card, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    return card, fingerprint


def create_personal_workspace_chat(client: Any, open_id: str, recreate: bool = False) -> str:
    body = (
        CreateChatRequestBody.builder()
        .name(WORKSPACE_NAME)
        .description("TLS Codex 会话状态与远程指导")
        .owner_id(open_id)
        .user_id_list([open_id])
        .group_message_type("chat")
        .chat_mode("group")
        .chat_type("private")
        .join_message_visibility("not_anyone")
        .leave_message_visibility("not_anyone")
        .edit_permission("only_owner")
        .pin_manage_setting("only_owner")
        .build()
    )
    seed = f"tls-personal-workspace:{open_id}"
    if recreate:
        seed = f"{seed}:recreate:{time.time_ns()}"
    unique = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:48]
    request = (
        CreateChatRequest.builder()
        .user_id_type("open_id")
        .set_bot_manager(True)
        .uuid(unique)
        .request_body(body)
        .build()
    )
    response = client.im.v1.chat.create(request)
    if not response.success() or response.data is None:
        code = str(getattr(response, "code", "") or "")
        message = str(getattr(response, "msg", "") or "")
        raise RuntimeError(f"create_chat {code} {message}".strip())
    return str(getattr(response.data, "chat_id", "") or "")


def update_workspace_chat_mode(client: Any, chat_id: str) -> tuple[bool, str]:
    body = UpdateChatRequestBody.builder().group_message_type("chat").build()
    request = UpdateChatRequest.builder().chat_id(chat_id).request_body(body).build()
    response = client.im.v1.chat.update(request)
    if response.success():
        return True, ""
    code = str(getattr(response, "code", "") or "")
    message = str(getattr(response, "msg", "") or "")
    return False, f"update_chat_mode {code} {message}".strip()


def ensure_workspace_chat_mode(
    client: Any,
    open_id: str,
    now: int | None = None,
    retry_after: int = 300,
) -> bool:
    now = int(time.time()) if now is None else now
    workspace = feishu_direct.workspace_for(open_id)
    chat_id = str(workspace.get("chat_id", ""))
    if not chat_id or workspace.get("message_mode") == "chat":
        return False
    last_attempt = int(workspace.get("last_attempt_at", 0) or 0)
    if str(workspace.get("last_error", "")).startswith("update_chat_mode") and now - last_attempt < retry_after:
        return False
    updated, error = update_workspace_chat_mode(client, chat_id)
    if not updated:
        feishu_direct.save_workspace(open_id, last_error=error, now=now)
        return False
    feishu_direct.save_workspace(open_id, message_mode="chat", last_error="", now=now)
    return True


def ensure_personal_workspace(client: Any, open_id: str, force: bool = False) -> bool:
    if not force and not feishu_direct.workspace_creation_due(open_id):
        return False
    feishu_direct.mark_workspace_attempt(open_id)
    workspace = feishu_direct.workspace_for(open_id)
    try:
        chat_id = str(workspace.get("chat_id", ""))
        if not chat_id:
            chat_id = create_personal_workspace_chat(client, open_id, recreate=bool(workspace.get("last_error")))
            if not chat_id:
                raise RuntimeError("create_chat returned no chat_id")
            workspace = feishu_direct.save_workspace(open_id, chat_id=chat_id, message_mode="chat")
        records = personal_session_records(open_id)
        if not records:
            raise RuntimeError("no terminal Codex sessions")
        card, fingerprint = personal_dashboard_card(open_id, records, unresolved_terminal_records())
        details = create_interactive_message_details(
            client,
            chat_id,
            card,
            f"workspace-dashboard:{open_id}",
            receive_id_type="chat_id",
        )
        message_id = details.get("message_id", "")
        if not message_id:
            raise RuntimeError("create workspace dashboard returned no message_id")
        pinned = pin_message(client, message_id)
        feishu_direct.save_workspace(
            open_id,
            root_message_id=message_id,
            thread_id=details.get("thread_id", ""),
            content_hash=fingerprint,
            card_schema=FEISHU_CARD_SCHEMA,
            dashboard_mode="chat",
            pinned=pinned,
        )
        return True
    except Exception as error:
        feishu_direct.mark_workspace_attempt(open_id, f"{type(error).__name__}: {error}")
        return False


def publish_personal_dashboard(client: Any, open_id: str) -> bool:
    workspace = feishu_direct.workspace_for(open_id)
    chat_id = str(workspace.get("chat_id", ""))
    if not chat_id or workspace.get("message_mode") != "chat":
        return False
    records = personal_session_records(open_id)
    if not records:
        return False
    card, fingerprint = personal_dashboard_card(open_id, records, unresolved_terminal_records())
    details = create_interactive_message_details(
        client,
        chat_id,
        card,
        f"workspace-dashboard-chat:{open_id}:{time.time_ns()}",
        receive_id_type="chat_id",
    )
    message_id = details.get("message_id", "")
    if not message_id:
        return False
    pinned = pin_message(client, message_id)
    previous_id = str(workspace.get("root_message_id", ""))
    feishu_direct.save_workspace(
        open_id,
        root_message_id=message_id,
        thread_id="",
        content_hash=fingerprint,
        card_schema=FEISHU_CARD_SCHEMA,
        dashboard_mode="chat",
        pinned=pinned,
    )
    if previous_id and previous_id != message_id:
        unpin_message(client, previous_id)
    return True


def ensure_workspace_dashboard_mode(client: Any, open_id: str) -> bool:
    workspace = feishu_direct.workspace_for(open_id)
    if workspace.get("dashboard_mode") == "chat":
        return False
    return publish_personal_dashboard(client, open_id)


def append_dashboard_topic_update(
    client: Any,
    open_id: str,
    card: dict[str, Any],
    fingerprint: str,
    force: bool = False,
    request_id: str = "",
) -> bool:
    """Create one deduplicated topic reply so a patched board is visible at the bottom."""
    workspace = feishu_direct.workspace_for(open_id)
    root_message_id = str(workspace.get("root_message_id", ""))
    if not root_message_id or (not force and workspace.get("topic_hash") == fingerprint):
        return False
    dedupe_token = request_id[:256] or (fingerprint if not force else str(time.time_ns()))
    message_id = reply_interactive_in_thread(
        client,
        root_message_id,
        card,
        f"workspace-dashboard-topic:{open_id}:{dedupe_token}",
    )
    if not message_id:
        return False
    feishu_direct.save_workspace(
        open_id,
        topic_hash=fingerprint,
        topic_message_id=message_id,
    )
    return True


def refresh_personal_dashboard(
    client: Any,
    open_id: str,
    force: bool = False,
    topic_update: bool = False,
    topic_force: bool = False,
    topic_request_id: str = "",
    relocate: bool = False,
) -> bool:
    records = personal_session_records(open_id)
    if not records:
        return False
    card, fingerprint = personal_dashboard_card(open_id, records, unresolved_terminal_records())
    workspace = feishu_direct.workspace_for(open_id)
    workspace_message_id = str(workspace.get("root_message_id", ""))
    if workspace_message_id:
        if not force and workspace.get("content_hash") == fingerprint:
            return False
        if relocate and workspace.get("message_mode") == "chat":
            return publish_personal_dashboard(client, open_id)
        if patch_interactive_message(client, workspace_message_id, card):
            feishu_direct.save_workspace(
                open_id,
                content_hash=fingerprint,
                card_schema=FEISHU_CARD_SCHEMA,
                pinned=bool(workspace.get("pinned")),
            )
            if topic_update:
                append_dashboard_topic_update(
                    client,
                    open_id,
                    card,
                    fingerprint,
                    force=topic_force,
                    request_id=topic_request_id,
                )
            return True
        chat_id = str(workspace.get("chat_id", ""))
        if not chat_id:
            return False
        details = create_interactive_message_details(
            client,
            chat_id,
            card,
            f"workspace-dashboard-replace:{open_id}:{time.time_ns()}",
            receive_id_type="chat_id",
        )
        replacement_id = details.get("message_id", "")
        if not replacement_id:
            return False
        pinned = pin_message(client, replacement_id)
        feishu_direct.save_workspace(
            open_id,
            root_message_id=replacement_id,
            thread_id=details.get("thread_id", ""),
            content_hash=fingerprint,
            card_schema=FEISHU_CARD_SCHEMA,
            pinned=pinned,
        )
        if topic_update:
            append_dashboard_topic_update(
                client,
                open_id,
                card,
                fingerprint,
                force=topic_force,
                request_id=topic_request_id,
            )
        return True
    dashboard = feishu_direct.dashboard_for(open_id)
    previous_id = str(dashboard.get("message_id", ""))
    if not force and dashboard.get("content_hash") == fingerprint:
        return False
    if previous_id and patch_interactive_message(client, previous_id, card):
        feishu_direct.save_dashboard(open_id, previous_id, fingerprint, card_schema=FEISHU_CARD_SCHEMA)
        return True
    message_id = create_interactive_message(client, open_id, card)
    if not message_id:
        return False
    feishu_direct.save_dashboard(open_id, message_id, fingerprint, card_schema=FEISHU_CARD_SCHEMA)
    if pin_message(client, message_id) and previous_id and previous_id != message_id:
        unpin_message(client, previous_id)
    return True


def present_personal_dashboard(client: Any, open_id: str, force_open: bool = False) -> tuple[bool, bool]:
    workspace = feishu_direct.workspace_for(open_id)
    if workspace.get("root_message_id"):
        refresh_personal_dashboard(client, open_id, force=True)
        current = feishu_direct.workspace_for(open_id)
        return True, bool(current.get("pinned"))
    if ensure_personal_workspace(client, open_id, force=force_open):
        current = feishu_direct.workspace_for(open_id)
        return bool(current.get("root_message_id")), bool(current.get("pinned"))
    records = personal_session_records(open_id)
    if not records:
        return False, False
    card, fingerprint = personal_dashboard_card(open_id, records, unresolved_terminal_records())
    previous_id = str(feishu_direct.dashboard_for(open_id).get("message_id", ""))
    message_id = create_interactive_message(client, open_id, card)
    if not message_id:
        return False, False
    feishu_direct.save_dashboard(open_id, message_id, fingerprint, card_schema=FEISHU_CARD_SCHEMA)
    pinned = pin_message(client, message_id)
    if pinned and previous_id and previous_id != message_id:
        unpin_message(client, previous_id)
    return True, pinned


def refresh_all_dashboards(client: Any) -> bool:
    changed = False
    for open_id in feishu_direct.bound_user_ids():
        changed = ensure_personal_workspace(client, open_id) or changed
        changed = ensure_workspace_chat_mode(client, open_id) or changed
        changed = ensure_workspace_dashboard_mode(client, open_id) or changed
        changed = refresh_personal_dashboard(client, open_id) or changed
    return changed


def card_action_response(
    kind: str = "success",
    message: str = "",
    card: dict[str, Any] | None = None,
) -> P2CardActionTriggerResponse:
    """Return a bounded callback response without doing network work."""
    payload: dict[str, Any] = {}
    if kind in {"error", "success"} and message:
        payload["toast"] = {"type": kind, "content": message}
    if card is not None:
        payload["card"] = {"type": "raw", "data": card_for_transport(card)}
    return P2CardActionTriggerResponse(payload)


def is_current_dashboard_message(open_id: str, message_id: str) -> bool:
    workspace = feishu_direct.workspace_for(open_id)
    dashboard = feishu_direct.dashboard_for(open_id)
    return bool(
        message_id
        and message_id
        in {
            str(workspace.get("root_message_id", "")),
            str(dashboard.get("message_id", "")),
        }
    )


def completion_selection_style(card: dict[str, Any], action_status: str) -> dict[str, Any]:
    if FEISHU_CARD_SCHEMA == "1.0" or not re.match(r"^已(?:选用|选中|进入)「", action_status):
        return card
    card.pop("header", None)
    colors = card.setdefault("config", {}).setdefault("style", {}).setdefault("color", {})
    colors.update({
        "cus-0": {"light_mode": "#F2C04B", "dark_mode": "#F2C04B"},
        "cus-1": {"light_mode": "#7040C4", "dark_mode": "#7040C4"},
    })
    body = card["body"]
    body["elements"] = [element for element in body["elements"]
                        if element.get("element_id") not in {"action_status", "qyp_action_status", "question_action_status", "selection_banner"}]
    body["elements"].insert(0, {
        "tag": "interactive_container",
        "element_id": "selection_banner",
        "background_style": "cus-0",
        "has_border": False,
        "padding": "7px 0px 7px 0px",
        "margin": "-10px -12px 8px -12px",
        "elements": [{
            "tag": "interactive_container",
            "background_style": "cus-1",
            "has_border": False,
            "corner_radius": "0px",
            "padding": "8px 16px 8px 16px",
            "elements": [{
                "tag": "markdown",
                "element_id": "selection_label",
                "content": "### <font color='white'>✓ 已选中此对话</font>",
                "text_align": "center",
                "margin": "0px",
            }],
        }],
    })
    for element in card_controls(body["elements"]):
        if element.get("element_id") in {"continue_session", "qyp_continue_session"}:
            element["text"]["content"] = "✓ 当前已选中"
    return card


def completion_model_catalog(runtime: dict[str, object]) -> dict[str, tuple[str, ...]]:
    standard = ("low", "medium", "high", "xhigh", "max")
    catalog = {
        "gpt-6.2-sol": standard,
        "gpt-6.2-astra": (*standard, "ultra"),
        "gpt-6.1-sol": standard,
        "gpt-6.1-terra": (*standard, "ultra"),
        "gpt-5.6-sol": MODEL_EFFORT_CHOICES["gpt-5.6-sol"],
        "gpt-5.6-terra": MODEL_EFFORT_CHOICES["gpt-5.6-terra"],
        "gpt-6-astra": (*standard, "ultra"),
        "gpt-6-sol": standard,
    }
    if not runtime.get("socket"):
        return catalog
    try:
        client = AppServerClient(str(runtime["socket"]), timeout=0.4)
        try:
            client.request("initialize", {"clientInfo": {"name": "tls-model-picker", "version": "1"}})
            client.send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
            result = client.request("model/list", {"limit": 100, "includeHidden": False})
        finally:
            client.close()
    except (OSError, RuntimeError, ValueError):
        return catalog
    for entry in result.get("data", []):
        model = entry.get("model")
        efforts = tuple(item["reasoningEffort"] for item in entry.get("supportedReasoningEfforts", [])
                        if item.get("reasoningEffort"))
        if model and efforts:
            catalog[model] = MODEL_EFFORT_CHOICES.get(model, efforts) if model in {"gpt-6.1-sol", "gpt-6.2-sol"} else efforts
    return catalog


def completion_card(
    conversation: str,
    user_message: str,
    answer: str,
    replyable: bool = True,
    action_status: str = "",
    model: object = "unknown",
    effort: object = "unknown",
    model_picker: bool = False,
    effort_picker_model: str = "",
    expanded: bool = False,
    catalog: dict[str, tuple[str, ...]] | None = None,
    more_reasoning: bool = False,
) -> dict[str, Any]:
    # Local image paths are not Feishu image keys.
    answer = re.sub(r"!\[([^\]]*)\]\((?:/|file://)[^)]*\)", r"\1", answer)
    has_detail = qyp_answer_has_detail(answer, 100)
    result = (
        qyp_answer_preview(answer, 100)
        if has_detail and not expanded
        else qyp_answer_text(answer)
    ) or "本轮已结束，但没有提取到可读回复。"
    elements: list[dict[str, Any]] = []
    title = card_text(conversation)
    if title.casefold() in {"codex", "codex 对话", "tls", "当前任务"}:
        title = ""
    model_name = str(model or "unknown")
    model_label = model_name.rsplit("-", 1)[-1].title() if model_name in MODEL_CHOICES else model_name
    model_label = f"{model_label} · {effort}" if model_name != "unknown" else "Model"
    model_control = {
        "tag": "button",
        "element_id": "model_settings",
        "text": {"tag": "plain_text", "content": f"{model_label} ▾"},
        "type": "default",
        "behaviors": [{"type": "callback", "value": {"action": "completion_model"}}],
    }
    if FEISHU_CARD_SCHEMA == "1.0":
        if title:
            elements.append({"tag": "markdown", "content": html.escape(title[:40])})
        if replyable:
            elements.append(model_control)
    elif title or replyable or model_name != "unknown":
        elements.append({
            "tag": "column_set",
            "columns": [
                {"tag": "column", "width": "weighted", "weight": 1, "elements": (
                    [{"tag": "markdown", "content": html.escape(title[:40])}] if title else []
                )},
                {"tag": "column", "width": "auto", "elements": (
                    [model_control] if replyable else [{"tag": "markdown", "content": html.escape(model_label)}]
                )},
            ],
        })
    if action_status:
        status = card_text(action_status)[:160]
        elements.append({
            "tag": "markdown",
            "element_id": "action_status",
            "content": f"<text_tag color='green'>状态</text_tag> <font color='green'>{status}</font>",
        })
    elements.append({"tag": "markdown", "element_id": "turn_content", "content": result})
    actions = []
    config = {"update_multi": True, "summary": {"content": notification_summary(answer, user_message, conversation)}}
    if has_detail and FEISHU_CARD_SCHEMA != "1.0" and not expanded:
        config["style"] = {"color": {"cus-2": {"light_mode": "#D8CDEA", "dark_mode": "#493C5C"}}}
        elements.append({
            "tag": "collapsible_panel",
            "element_id": "answer_details",
            "expanded": False,
            "header": {
                "background_color": "cus-2",
                "icon": {"tag": "standard_icon", "token": "down-small-ccm_outlined", "size": "10px 10px"},
                "icon_position": "right",
                "icon_expanded_angle": -180,
            },
            "elements": [{"tag": "markdown", "content": qyp_answer_text(answer)}],
        })
    elif has_detail:
        actions.append({
            "tag": "button",
            "element_id": "answer_details",
            "text": {"tag": "plain_text", "content": "收起" if expanded else "展开"},
            "type": "default",
            "behaviors": [{"type": "callback", "value": {"action": "completion_answer", "expanded": not expanded}}],
        })
    catalog = catalog or MODEL_EFFORT_CHOICES
    if model_picker:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "model_picker_title",
                "content": "**Select Model**",
            }
        )
        for index, choice in enumerate(catalog if catalog is not MODEL_EFFORT_CHOICES else MODEL_CHOICES, 1):
            elements.append(
                {
                    "tag": "button",
                    "element_id": f"model_choice_{index}",
                    "text": {"tag": "plain_text", "content": model_display(choice, '').split(' · ')[0] + (' (current)' if choice == model else '')},
                    "width": "fill",
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": {"action": "completion_model_set", "model": choice, "picker": "effort"},
                        }
                    ],
                }
            )
        elements.append(
            {
                "tag": "button",
                "element_id": "model_picker_cancel",
                "text": {"tag": "plain_text", "content": "Cancel"},
                "width": "fill",
                "behaviors": [{"type": "callback", "value": {"action": "completion_model_cancel"}}],
            }
        )
    if effort_picker_model:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "effort_picker_title",
                "content": f"**Select Reasoning Level for {model_display(effort_picker_model, '').split(' · ')[0]}**",
            }
        )
        efforts = catalog.get(effort_picker_model, ())
        advanced = tuple(level for level in efforts if level in {"max", "ultra"})
        visible = advanced if more_reasoning else tuple(level for level in efforts if level not in advanced)
        labels = {"none": "None", "low": "Low", "medium": "Medium", "high": "High", "xhigh": "Extra high",
                  "max": "Max", "ultra": "Ultra"}
        for index, choice in enumerate(visible, 1):
            label = labels.get(choice, choice)
            if choice == "low" and effort_picker_model == "gpt-6.2-sol":
                label += " (default)"
            if choice == effort and effort_picker_model == model:
                label += " (current)"
            elements.append(
                {
                    "tag": "button",
                    "element_id": f"effort_choice_{index}",
                    "text": {"tag": "plain_text", "content": label},
                    "width": "fill",
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": {
                                "action": "completion_effort_set",
                                "model": effort_picker_model,
                                "effort": choice,
                            },
                        }
                    ],
                }
            )
        if advanced:
            elements.append({
                "tag": "button",
                "element_id": "effort_picker_more",
                "text": {"tag": "plain_text", "content": "Back to Reasoning Levels" if more_reasoning else "More reasoning…"},
                "behaviors": [{"type": "callback", "value": {
                    "action": "completion_model_set", "model": effort_picker_model, "more": not more_reasoning,
                }}],
            })
        elements.append(
            {
                "tag": "button",
                "element_id": "effort_picker_cancel",
                "text": {"tag": "plain_text", "content": "Back to Models"},
                "width": "fill",
                "behaviors": [{"type": "callback", "value": {"action": "completion_model", "picker": "model"}}],
            }
        )
    if replyable:
        actions.append(
            {
                "tag": "button",
                "element_id": "continue_session",
                "text": {"tag": "plain_text", "content": "对话"},
                "type": "primary",
                "behaviors": [
                    {
                        "type": "callback",
                        "value": {"action": "notification_select"},
                    }
                ],
            }
        )
    else:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "monitor_only",
                "content": "该旧窗口目前仅支持状态监测；使用新版 `codex` 启动器重新进入后即可远程回复。",
            }
        )
    if FEISHU_CARD_SCHEMA == "1.0" or len(actions) < 2:
        elements.extend(actions)
    else:
        elements.append({
            "tag": "column_set",
            "horizontal_spacing": "8px",
            "columns": [
                {"tag": "column", "width": "weighted", "weight": 1, "elements": [button]}
                for button in actions
            ],
        })
    return completion_selection_style({
        "schema": "2.0",
        "config": config,
        "body": {
            "direction": "vertical",
            "vertical_spacing": "6px",
            "padding": "10px 12px 10px 12px",
            "elements": elements,
        },
    }, action_status)


def question_card_section(question: dict[str, Any], index: int) -> str:
    """Render one native Codex input request while preserving its choices."""
    header = str(question.get("header", "")).strip() or f"问题 {index}"
    prompt = str(question.get("question", "")).replace("\r\n", "\n").replace("\r", "\n").strip()
    lines = [f"**{index}. {header[:120]}**"]
    if prompt:
        lines.append(prompt[:1800])
    options = question.get("options")
    if isinstance(options, list):
        for option_index, option in enumerate(options, 1):
            if not isinstance(option, dict):
                continue
            label = str(option.get("label", "")).strip()
            description = str(option.get("description", "")).strip()
            if label:
                lines.append(f"{option_index}. **{label[:180]}**")
            if description:
                lines.append(f"   {description[:500]}")
    return "\n".join(lines)


def question_card(
    conversation: str,
    plan: str,
    questions: list[dict[str, Any]],
    replyable: bool = True,
    action_status: str = "",
    model: object = "unknown",
    effort: object = "unknown",
    freeform_ready: bool = False,
) -> dict[str, Any]:
    """Build a compact card for a native Codex ``request_user_input`` call."""
    title = card_text(conversation) or "Codex 对话"
    plan_text = qyp_answer_text(plan)
    plan_preview = qyp_answer_preview(plan_text, 900) or "Codex 未写入可见的计划摘要。"
    elements: list[dict[str, Any]] = []
    if action_status:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "question_action_status",
                "content": f"<text_tag color='blue'>状态</text_tag> <font color='blue'>{card_text(action_status)[:160]}</font>",
            }
        )
    elements.append(
        {
            "tag": "markdown",
            "element_id": "question_plan",
            "content": f"**计划**\n{plan_preview}",
        }
    )
    if qyp_answer_has_detail(plan_text, limit=900):
        elements.append(
            {
                "tag": "collapsible_panel",
                "element_id": "question_plan_details",
                "expanded": False,
                "header": {
                    "title": {"tag": "plain_text", "content": "查看完整计划"},
                    "icon": {"tag": "standard_icon", "token": "down-small-ccm_outlined", "size": "16px 16px"},
                    "icon_position": "right",
                    "icon_expanded_angle": -180,
                },
                "vertical_spacing": "8px",
                "padding": "8px",
                "elements": [{"tag": "markdown", "content": qyp_answer_detail(plan_text, 6000)}],
            }
        )
    if questions:
        current = questions[0]
        elements.append(
            {
                "tag": "markdown",
                "element_id": "question_current",
                "content": f"**等待确认 · 1/{len(questions)}**\n{question_card_section(current, 1)}",
            }
        )
        if len(questions) > 1:
            remaining = "\n\n".join(
                question_card_section(question, index)
                for index, question in enumerate(questions[1:], 2)
            )
            elements.append(
                {
                    "tag": "collapsible_panel",
                    "element_id": "question_remaining_details",
                    "expanded": False,
                    "header": {
                        "title": {"tag": "plain_text", "content": f"查看其余问题（{len(questions) - 1}）"},
                        "icon": {"tag": "standard_icon", "token": "down-small-ccm_outlined", "size": "16px 16px"},
                        "icon_position": "right",
                        "icon_expanded_angle": -180,
                    },
                    "vertical_spacing": "8px",
                    "padding": "8px",
                    "elements": [{"tag": "markdown", "content": remaining}],
                }
            )
    elements.append(
        {
            "tag": "markdown",
            "element_id": "question_hint",
            "content": "直接回复选项编号或补充说明，TLS 会继续发送到这个 Codex 窗口。",
        }
    )
    model_text = str(model or "").strip()
    effort_text = str(effort or "").strip()
    if model_text not in {"", "unknown"} and effort_text not in {"", "unknown"}:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "question_model_status",
                "content": model_tag_markdown(model_text, effort_text),
            }
        )
    if replyable and not freeform_ready:
        elements.append(
            {
                "tag": "button",
                "element_id": "question_continue_session",
                "text": {"tag": "plain_text", "content": "对话"},
                "type": "primary",
                "behaviors": [{"type": "callback", "value": {"action": "question_freeform"}}],
            }
        )
    elif replyable and freeform_ready:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "question_freeform_hint",
                "content": "已进入自由输入模式，直接发送文字即可回答当前问题。",
            }
        )
    subtitle = title[:32]
    if model_text not in {"", "unknown"} and effort_text not in {"", "unknown"}:
        subtitle = f"{subtitle} · {model_display(model_text, effort_text)}"
    return completion_selection_style({
        "schema": "2.0",
        "header": {
            "template": "orange",
            "title": {"tag": "plain_text", "content": "Codex 等待确认"},
            "subtitle": {"tag": "plain_text", "content": subtitle[:80]},
        },
        "body": {
            "direction": "vertical",
            "vertical_spacing": "6px",
            "padding": "10px 12px 10px 12px",
            "elements": elements,
        },
    }, action_status)


def card_controls(elements: list[dict[str, Any]]):
    for element in elements:
        if not isinstance(element, dict):
            continue
        yield element
        for column in element.get("columns", []):
            yield from card_controls(column.get("elements", []))


def bind_completion_card_session(card: dict[str, Any], session_id: str) -> dict[str, Any]:
    """Bind private completion controls to the owned Session they operate on."""

    token = session_token(session_id)
    if not token:
        return card
    body = card.get("body") if isinstance(card.get("body"), dict) else {}
    elements = body.get("elements") if isinstance(body.get("elements"), list) else []
    bound_actions = {
        "notification_select",
        "question_freeform",
        "completion_model",
        "completion_model_set",
        "completion_effort_set",
        "completion_model_cancel",
        "completion_answer",
    }
    for element in card_controls(elements):
        if not isinstance(element, dict):
            continue
        behaviors = element.get("behaviors")
        if not isinstance(behaviors, list):
            continue
        for behavior in behaviors:
            if not isinstance(behavior, dict) or not isinstance(behavior.get("value"), dict):
                continue
            value = behavior["value"]
            if str(value.get("action", "")) in bound_actions:
                value["session"] = token
    return card


def completion_card_action_update(
    message_id: str,
    status: str,
    model_picker: bool = False,
    effort_picker_model: str = "",
    question_freeform: bool = False,
    expanded: bool = False,
    catalog: dict[str, tuple[str, ...]] | None = None,
    more_reasoning: bool = False,
) -> dict[str, Any] | None:
    """Rebuild a completion card with an inline action marker for callback responses."""
    saved = feishu_direct.reply_card_for(message_id)
    if str(saved.get("kind", "")) == "question":
        session_id = str(saved.get("session_id", ""))
        transcript = control_transcript_for(session_id)
        replyable = transcript is not None and control_runtime(session_id, transcript) is not None
        model, effort = session_model_details(transcript) if isinstance(transcript, Path) else ("unknown", "unknown")
        return bind_completion_card_session(
            question_card(
                str(saved.get("label", "")),
                str(saved.get("plan", "") or saved.get("answer", "")),
                saved.get("questions", []) if isinstance(saved.get("questions"), list) else [],
                replyable=replyable,
                action_status=status,
                model=model,
                effort=effort,
                freeform_ready=question_freeform,
            ),
            session_id,
        )
    event_key = str(saved.get("event_key", ""))
    payload = feishu_direct.reply_card_completion_payload(event_key) if event_key else {}
    if not payload:
        return None
    session_id = str(payload.get("session_id", ""))
    transcript = control_transcript_for(session_id)
    replyable = transcript is not None and control_runtime(session_id, transcript) is not None
    model, effort = session_model_details(transcript) if isinstance(transcript, Path) else ("unknown", "unknown")
    override = feishu_direct.session_model_override(session_id)
    if override:
        model = str(override.get("model") or model)
        effort = str(override.get("effort") or effort)
    return bind_completion_card_session(
        completion_card(
            str(payload.get("conversation", "")) or str(saved.get("label", "")),
            str(payload.get("user_message", "")),
            str(payload.get("answer", "")),
            replyable=replyable,
            action_status=status,
            model=model,
            effort=effort,
            model_picker=model_picker,
            effort_picker_model=effort_picker_model,
            expanded=expanded,
            catalog=catalog,
            more_reasoning=more_reasoning,
        ),
        session_id,
    )


def handle_dashboard_requests(client: Any) -> bool:
    request = feishu_direct.next_dashboard_request()
    if request is None:
        return False
    request_id = str(request.get("request_id", ""))
    open_id = str(request.get("open_id", ""))
    kind = str(request.get("kind", ""))
    completed = False
    if kind == "latest":
        # Update the existing dashboard in place. Publishing on every request
        # leaves one persistent Feishu message per refresh.
        completed = refresh_personal_dashboard(client, open_id, force=True)
        if not completed:
            completed = publish_personal_dashboard(client, open_id)
    elif kind == "guide":
        completed = True
    else:
        completed = True
    if completed:
        feishu_direct.remove_dashboard_request(request_id)
    return completed


@supervised_delivery
def send_completion_card(
    client: Any,
    open_id: str,
    session_id: str,
    conversation: str,
    user_message: str,
    answer: str,
    event_key: str,
) -> bool:
    transcript = control_transcript_for(session_id)
    replyable = transcript is not None and control_runtime(session_id, transcript) is not None
    model, effort = session_model_details(transcript) if isinstance(transcript, Path) else ("unknown", "unknown")
    card = bind_completion_card_session(
        completion_card(
            conversation,
            user_message,
            answer,
            replyable=replyable,
            model=model,
            effort=effort,
        ),
        session_id,
    )
    workspace = feishu_direct.workspace_for(open_id)
    chat_id = str(workspace.get("chat_id", ""))
    if chat_id:
        message_id = create_interactive_message_details(
            client,
            chat_id,
            card,
            f"workspace-completion-card:{event_key}",
            receive_id_type="chat_id",
        ).get("message_id", "")
    else:
        message_id = create_interactive_message(client, open_id, card, f"completion-card:{event_key}")
    if not message_id:
        return False
    feishu_direct.save_reply_card(
        message_id,
        open_id,
        session_id,
        event_key,
        label=conversation,
        user_message=user_message,
        answer=answer,
    )
    feishu_direct.save_message_route(message_id, open_id, session_id)
    return True


def send_question_card(
    client: Any,
    open_id: str,
    session_id: str,
    conversation: str,
    plan: str,
    questions: list[dict[str, Any]],
    event_key: str,
) -> bool:
    """Post a native Codex input request with its plan visible to the owner."""
    transcript = control_transcript_for(session_id)
    replyable = transcript is not None and control_runtime(session_id, transcript) is not None
    model, effort = session_model_details(transcript) if isinstance(transcript, Path) else ("unknown", "unknown")
    card = bind_completion_card_session(
        question_card(
            conversation,
            plan,
            questions,
            replyable=replyable,
            model=model,
            effort=effort,
        ),
        session_id,
    )
    workspace = feishu_direct.workspace_for(open_id)
    chat_id = str(workspace.get("chat_id", ""))
    if chat_id:
        message_id = create_interactive_message_details(
            client,
            chat_id,
            card,
            f"workspace-question-card:{event_key}",
            receive_id_type="chat_id",
        ).get("message_id", "")
    else:
        message_id = create_interactive_message(client, open_id, card, f"question-card:{event_key}")
    if not message_id:
        return False
    first_question = str(questions[0].get("question", "")) if questions else "需要确认"
    feishu_direct.save_reply_card(
        message_id,
        open_id,
        session_id,
        event_key,
        label=conversation,
        user_message=first_question,
        answer=plan,
        kind="question",
        questions=questions,
    )
    return True


def gpu_status_card(summary: str, jobs: list[dict[str, Any]]) -> dict[str, Any]:
    """Render a compact, non-conversational GPU monitoring card."""
    severity = "blue"
    states = {str(item.get("health", "")) for item in jobs if isinstance(item, dict)}
    scheduler_states = {str(item.get("state", "")) for item in jobs if isinstance(item, dict)}
    if states & {"no_gpu_process", "unverified", "idle"} or scheduler_states & {
        "FAILED", "OUT_OF_MEMORY", "TIMEOUT", "NODE_FAIL", "CANCELLED"
    }:
        severity = "red"
    elif scheduler_states and scheduler_states <= {"COMPLETED"}:
        severity = "green"
    elements: list[dict[str, Any]] = [
        {"tag": "markdown", "content": summary[:1800] or "GPU 作业状态已更新。"}
    ]
    if jobs:
        elements.append({"tag": "hr"})
    for item in jobs[:12]:
        job_id = str(item.get("job_id", "?"))
        name = str(item.get("name", "GPU job"))[:52]
        state = str(item.get("state", "UNKNOWN"))
        health = str(item.get("health_label", ""))
        node = str(item.get("node", ""))
        elapsed = str(item.get("elapsed", ""))
        detail = str(item.get("detail", ""))[:240]
        supervisor = str(item.get("supervisor", ""))
        middle = " · ".join(
            part for part in (state, health, node, elapsed, f"监督 {supervisor}" if supervisor else "") if part
        )
        content = f"**{job_id} · {name}**\n{middle}"
        if detail:
            content += f"\n{detail}"
        elements.append({"tag": "markdown", "content": content})
    elements.append(
        {
            "tag": "markdown",
            "content": "_GPU 活跃要求同一 Slurm 作业内的模型级显存 PID 出现非零 SM 活动。_",
        }
    )
    return {
        "schema": "2.0",
        "config": {"update_multi": True},
        "header": {
            "template": severity,
            "title": {"tag": "plain_text", "content": "GPU 任务监测"},
            "subtitle": {"tag": "plain_text", "content": "Slurm · same-PID GPU activity"},
        },
        "body": {
            "direction": "vertical",
            "vertical_spacing": "6px",
            "padding": "10px 12px 10px 12px",
            "elements": elements,
        },
    }


def send_gpu_status_card(
    client: Any,
    open_id: str,
    summary: str,
    jobs: list[dict[str, Any]],
    event_key: str,
) -> bool:
    return False


def current_gpu_status() -> tuple[str, list[dict[str, Any]]]:
    path = Path(os.environ.get("TLS_GPU_WATCH_STATE_DIR", str(Path.home() / ".local/state/tls/gpu-job-watch"))) / "state.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "GPU 任务监测尚未产生状态，请确认监测服务正在运行。", []
    raw_jobs = payload.get("jobs") if isinstance(payload, dict) else None
    jobs = [dict(item) for item in raw_jobs.values() if isinstance(item, dict)] if isinstance(raw_jobs, dict) else []
    jobs.sort(key=lambda item: int(str(item.get("job_id", "0"))) if str(item.get("job_id", "")).isdigit() else 0, reverse=True)
    running = sum(1 for item in jobs if item.get("state") == "RUNNING")
    active = sum(1 for item in jobs if item.get("health") == "active")
    checked_at = int(payload.get("checked_at", 0) or 0) if isinstance(payload, dict) else 0
    age = max(0, int(time.time()) - checked_at) if checked_at else 0
    return f"当前 {running} 个 Slurm 作业运行中，{active} 个已采到 same-PID GPU 活动；状态更新于 {age} 秒前。", jobs


def qyp_session_model_details(chat_id: str, open_id: str, session_id: str) -> tuple[str, str]:
    """Resolve the displayed model without making card rendering depend on it."""

    model, effort = "unknown", "unknown"
    transcript = control_transcript_for(session_id)
    if isinstance(transcript, Path):
        model, effort = session_model_details(transcript)
    elif qyp_multi_feishu is not None and qyp_remote is not None:
        try:
            selected = qyp_multi_feishu.shared_session(chat_id, open_id, session_id)
            model = str(selected.get("model") or selected.get("model_id") or model)
            effort = str(
                selected.get("effort")
                or selected.get("reasoning_effort")
                or selected.get("reasoningEffort")
                or effort
            )
            runtime = qyp_remote.runtime_for_session(selected)
            if runtime is not None:
                inspected = qyp_remote.inspect(runtime)
                thread = inspected.get("thread", {}) if isinstance(inspected, dict) else {}
                if isinstance(thread, dict):
                    model = str(thread.get("model") or thread.get("model_id") or model)
                    effort = str(
                        thread.get("effort")
                        or thread.get("reasoning_effort")
                        or thread.get("reasoningEffort")
                        or effort
                    )
        except Exception:
            # A transient SSH or registry failure must not suppress the result card.
            pass
    override = feishu_direct.session_model_override(session_id)
    if override:
        model = str(override.get("model") or model)
        effort = str(override.get("effort") or effort)
    return model or "unknown", effort or "unknown"


QYP_COMPACT_ANSWER_LIMIT = 320
QYP_DETAIL_ANSWER_LIMIT = 6000
QYP_CODE_BLOCK_RE = re.compile(r"```[^\n]*\n.*?```", re.DOTALL)
QYP_INLINE_CODE_MAX_LINES = 5
SUBAGENT_NOTIFICATION_RE = re.compile(r"^\s*subagentnotification\s+(\{.*\})\s*$", re.IGNORECASE | re.DOTALL)


def subagent_notification_markdown(answer: object) -> str | None:
    """Turn a raw subagent notification envelope into compact Markdown."""
    text = str(answer or "").strip()
    match = SUBAGENT_NOTIFICATION_RE.match(text)
    if match is None:
        return None
    try:
        payload = json.loads(match.group(1))
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    agent_path = str(payload.get("agentpath", "")).strip()
    agent_id = agent_path.rsplit("/", 1)[-1] if agent_path else "unknown"
    status = payload.get("status")
    status_name = "unknown"
    status_value = ""
    if isinstance(status, dict):
        for key in ("completed", "failed", "blocked", "running", "partial"):
            if key in status:
                status_name = key
                status_value = str(status.get(key) or "").strip()
                break
        if not status_value and status:
            status_value = json.dumps(status, ensure_ascii=False, separators=(",", ":"))
    elif status is not None:
        status_value = str(status).strip()
    if not agent_path and status_value == "" and status_name == "unknown":
        return None
    first_line, separator, remainder = status_value.partition("\n")
    if first_line.strip().casefold() in {"complete", "completed", "partial", "blocked", "failed", "running"}:
        status_value = remainder.strip() if separator else ""
        status_display = first_line.strip()
    else:
        status_display = status_name
    header = f"**子代理 {status_display}** · `{agent_id[:16]}`"
    return f"{header}\n\n{status_value}".strip()


def qyp_answer_text(answer: object) -> str:
    """Keep answer paragraphs and Markdown intact for card rendering."""

    text = str(answer or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    return subagent_notification_markdown(text) or text


def qyp_answer_has_detail(answer: object, limit: int = QYP_COMPACT_ANSWER_LIMIT) -> bool:
    text = qyp_answer_text(answer)
    return len(text) > limit or any(
        len(match.group(0).splitlines()[1:-1]) > QYP_INLINE_CODE_MAX_LINES
        for match in QYP_CODE_BLOCK_RE.finditer(text)
    )


def qyp_answer_detail(answer: object, limit: int = QYP_DETAIL_ANSWER_LIMIT) -> str:
    text = qyp_answer_text(answer)
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)].rstrip() + "…"


def qyp_answer_preview(
    answer: object,
    limit: int = QYP_COMPACT_ANSWER_LIMIT,
    *,
    collapse_code: bool = True,
) -> str:
    text = qyp_answer_text(answer)
    if collapse_code:
        text = QYP_CODE_BLOCK_RE.sub(
            lambda match: (
                "代码块已折叠"
                if len(match.group(0).splitlines()[1:-1]) > QYP_INLINE_CODE_MAX_LINES
                else match.group(0)
            ),
            text,
        )
    if len(text) <= limit:
        return text
    cut = max(1, limit - 1)
    preview = text[:cut].rstrip()
    line_break = preview.rfind("\n")
    if line_break >= int(cut * 0.55):
        preview = preview[:line_break].rstrip()
    return preview + "…"


def qyp_completion_fallback_text(
    conversation: str,
    answer: str,
    chat_id: str,
    open_id: str,
    session_id: str,
) -> str:
    """Keep a failed interactive-card fallback readable and replyable."""

    model, effort = qyp_session_model_details(chat_id, open_id, session_id)
    title = card_text(conversation) or "Codex 对话"
    return (
        f"{notification_title(answer, conversation=conversation)} · {title}\n"
        f"模型：{model_display(model, effort)}\n\n"
        f"{qyp_answer_preview(answer)}\n\n"
        "卡片暂时不可用；直接回复这条消息即可继续当前 Session。"
    )


def qyp_multi_route_info(
    chat_id: str,
    open_id: str,
    session_id: str,
    fallback_label: str = "",
) -> dict[str, str]:
    """Return compact, human-readable routing metadata for a group card."""

    info = {
        "slot": "",
        "actor": "群成员",
        "label": card_text(fallback_label) or "目标 Codex",
        "short_id": str(session_id or "").strip()[:8],
    }
    if qyp_multi_feishu is None:
        return info
    try:
        dashboard = qyp_multi_feishu.registered_group(chat_id)
    except Exception:
        return info
    if not isinstance(dashboard, dict):
        return info
    members = dashboard.get("members", [])
    if isinstance(members, list):
        for member in members:
            if not isinstance(member, dict) or str(member.get("feishu_open_id", "")) != str(open_id):
                continue
            actor = card_text(member.get("display_name", ""))
            if actor:
                info["actor"] = "邱义棚" if actor.casefold() == "qyp" else actor[:32]
            break
    normalized_session_id = str(session_id or "").strip().casefold()
    for slot in ("q1", "q2", "ad"):
        try:
            target = qyp_multi_slot_session(dashboard, slot)
        except Exception:
            target = None
        if isinstance(target, dict) and str(target.get("session_id", "")).casefold() == normalized_session_id:
            info["slot"] = slot
            info["label"] = card_text(target.get("label", "")) or info["label"]
            break
    if not info["slot"] and isinstance(dashboard.get("sessions"), list):
        for session in dashboard["sessions"]:
            if isinstance(session, dict) and str(session.get("session_id", "")).casefold() == normalized_session_id:
                info["slot"] = card_text(session.get("slot", "")).casefold()
                info["label"] = card_text(session.get("label", "")) or info["label"]
                break
    return info


def qyp_multi_route_context(chat_id: str, open_id: str, session_id: str, label: str = "") -> str:
    info = qyp_multi_route_info(chat_id, open_id, session_id, label)
    target = f"`/{info['slot']}`" if info["slot"] else "共享 Session"
    label_text = info["label"][:40]
    short_id = info["short_id"]
    if short_id and short_id.casefold() in label_text.casefold():
        short_id = ""
    short_id_text = f" · `{short_id}`" if short_id else ""
    return f"**目标** {target} · {label_text}{short_id_text} · **发起人** {info['actor']}"


def qyp_completion_card(
    conversation: str,
    user_message: str,
    answer: str,
    action_status: str = "",
    model: object = "unknown",
    effort: object = "unknown",
    model_picker: bool = False,
    effort_picker_model: str = "",
    route_context: str = "",
) -> dict[str, Any]:
    """Build the interactive completion card used by multi-user group replies."""

    title = card_text(conversation) or "Codex 对话"
    result = qyp_answer_preview(answer) or "本轮已结束，但没有提取到可读回复。"
    elements: list[dict[str, Any]] = []
    if action_status:
        status = card_text(action_status)[:160]
        elements.append(
            {
                "tag": "markdown",
                "element_id": "qyp_action_status",
                "content": f"<text_tag color='green'>状态</text_tag> <font color='green'>{status}</font>",
            }
        )
    if route_context:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "qyp_route_context",
                "content": card_text(route_context)[:240],
            }
        )
    elements.append(
        {
            "tag": "markdown",
            "element_id": "qyp_turn_content",
            "content": f"**回复**\n{result}",
        }
    )
    elements.append(
        {
            "tag": "markdown",
            "element_id": "qyp_model_status",
            "content": model_tag_markdown(model, effort),
        }
    )
    if qyp_answer_has_detail(answer):
        elements.append(
            {
                "tag": "collapsible_panel",
                "element_id": "qyp_answer_details",
                "expanded": False,
                "header": {
                    "title": {"tag": "plain_text", "content": "查看完整回复"},
                    "icon": {
                        "tag": "standard_icon",
                        "token": "down-small-ccm_outlined",
                        "size": "16px 16px",
                    },
                    "icon_position": "right",
                    "icon_expanded_angle": -180,
                },
                "vertical_spacing": "8px",
                "padding": "8px",
                "elements": [
                    {
                        "tag": "markdown",
                        "content": qyp_answer_detail(answer) or "本轮没有可展开的详细内容。",
                    }
                ],
            }
        )
    picker_open = model_picker or bool(effort_picker_model)
    if not picker_open:
        elements.append(
            {
                "tag": "button",
                "element_id": "qyp_model_settings",
                "text": {"tag": "plain_text", "content": "修改模型"},
                "type": "default",
                "behaviors": [{"type": "callback", "value": {"action": "qyp_completion_model"}}],
            }
        )
    if model_picker:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "qyp_model_picker_title",
                "content": "**选择下一轮模型**",
            }
        )
        for index, choice in enumerate(MODEL_CHOICES, 1):
            elements.append(
                {
                    "tag": "button",
                    "element_id": f"qyp_model_choice_{index}",
                    "text": {"tag": "plain_text", "content": model_display(choice, '').split(' · ')[0]},
                    "width": "fill",
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": {"action": "qyp_completion_model_set", "model": choice},
                        }
                    ],
                }
            )
        elements.append(
            {
                "tag": "button",
                "element_id": "qyp_model_picker_cancel",
                "text": {"tag": "plain_text", "content": "取消模型选择"},
                "width": "fill",
                "behaviors": [{"type": "callback", "value": {"action": "qyp_completion_model_cancel"}}],
            }
        )
    if effort_picker_model:
        elements.append(
            {
                "tag": "markdown",
                "element_id": "qyp_effort_picker_title",
                "content": f"**选择 {model_display(effort_picker_model, '').split(' · ')[0]} 的推理强度**",
            }
        )
        for index, choice in enumerate(MODEL_EFFORT_CHOICES.get(effort_picker_model, ()), 1):
            elements.append(
                {
                    "tag": "button",
                    "element_id": f"qyp_effort_choice_{index}",
                    "text": {"tag": "plain_text", "content": choice},
                    "width": "fill",
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": {
                                "action": "qyp_completion_effort_set",
                                "model": effort_picker_model,
                                "effort": choice,
                            },
                        }
                    ],
                }
            )
        elements.append(
            {
                "tag": "button",
                "element_id": "qyp_effort_picker_cancel",
                "text": {"tag": "plain_text", "content": "返回模型选择"},
                "width": "fill",
                "behaviors": [{"type": "callback", "value": {"action": "qyp_completion_model"}}],
            }
        )
    elements.append(
        {
            "tag": "button",
            "element_id": "qyp_continue_session",
            "text": {"tag": "plain_text", "content": "对话"},
            "type": "primary",
            "behaviors": [{"type": "callback", "value": {"action": "qyp_notification_select"}}],
        }
    )
    subtitle = title[:32]
    if str(model or "").strip() not in {"", "unknown"} and str(effort or "").strip() not in {"", "unknown"}:
        subtitle = f"{subtitle} · {model_display(model, effort)}"
    return completion_selection_style({
        "schema": "2.0",
        # Feishu requires update_multi=true when creating an interactive card
        # in a group. The selected route is still persisted per user below.
        "config": {"update_multi": True, "summary": {"content": notification_summary(answer, user_message, conversation)}},
        "header": {
            "template": "green",
            "title": {"tag": "plain_text", "content": notification_title(answer, user_message, conversation)},
            "subtitle": {"tag": "plain_text", "content": subtitle[:80]},
        },
        "body": {
            "direction": "vertical",
            "vertical_spacing": "6px",
            "padding": "10px 12px 10px 12px",
            "elements": elements,
        },
    }, action_status)


def qyp_completion_card_action_update(
    message_id: str,
    status: str,
    model_picker: bool = False,
    effort_picker_model: str = "",
) -> dict[str, Any] | None:
    """Rebuild one group card while preserving its shared-session route."""

    saved = feishu_direct.reply_card_for(message_id)
    if not saved or str(saved.get("source", "")) != "qyp_multi":
        return None
    chat_id = str(saved.get("chat_id", ""))
    open_id = str(saved.get("open_id", ""))
    session_id = str(saved.get("session_id", ""))
    model, effort = qyp_session_model_details(chat_id, open_id, session_id)
    return qyp_completion_card(
        str(saved.get("label", "")),
        str(saved.get("user_message", "")),
        str(saved.get("answer", "")),
        action_status=status,
        model=model,
        effort=effort,
        route_context=qyp_multi_route_context(chat_id, open_id, session_id, str(saved.get("label", ""))),
        model_picker=model_picker,
        effort_picker_model=effort_picker_model,
    )


@supervised_delivery
def send_qyp_completion_card(
    client: Any,
    chat_id: str,
    open_id: str,
    session_id: str,
    conversation: str,
    user_message: str,
    answer: str,
    event_key: str,
    model: object = "",
    effort: object = "",
) -> bool:
    """Post a compact group card and persist its shared-session reply route."""

    chat_id = str(chat_id or "").strip()
    if not chat_id or not session_id:
        return False
    supplied_model = str(model or "").strip()
    supplied_effort = str(effort or "").strip()
    if not supplied_model or supplied_model == "unknown":
        supplied_model, supplied_effort = qyp_session_model_details(chat_id, open_id, session_id)
    card = qyp_completion_card(
        conversation,
        user_message,
        answer,
        model=supplied_model,
        effort=supplied_effort,
        route_context=qyp_multi_route_context(chat_id, open_id, session_id, conversation),
    )
    details = create_interactive_message_details(
        client,
        chat_id,
        card,
        f"qyp-completion-card:{event_key}",
        receive_id_type="chat_id",
    )
    message_id = str(details.get("message_id", ""))
    if not message_id:
        return False
    feishu_direct.save_reply_card(
        message_id,
        open_id,
        session_id,
        event_key,
        label=conversation,
        user_message=user_message,
        answer=answer,
        chat_id=chat_id,
        source="qyp_multi",
    )
    return True


def upgrade_legacy_reply_card(client: Any) -> bool:
    """Patch one existing completion card after a control runtime becomes available."""
    candidate = feishu_direct.next_reply_card_upgrade()
    if candidate is None:
        return False
    if FEISHU_CARD_SCHEMA == "1.0":
        # Existing schema-2.0 cards cannot be patched to schema 1.0. New
        # completion cards are emitted in the compatible format instead.
        return False
    message_id = str(candidate.get("message_id", ""))
    event_key = str(candidate.get("event_key", ""))
    payload = feishu_direct.reply_card_completion_payload(event_key)
    session_id = str(candidate.get("session_id", ""))
    transcript = control_transcript_for(session_id)
    if (
        not message_id
        or not payload
        or str(payload.get("open_id", "")) != str(candidate.get("open_id", ""))
        or str(payload.get("session_id", "")) != session_id
        or transcript is None
        or control_runtime(session_id, transcript) is None
    ):
        feishu_direct.mark_reply_card_upgrade(message_id, False)
        return False
    model, effort = session_model_details(transcript)
    card = bind_completion_card_session(
        completion_card(
            str(payload.get("conversation", "")) or str(candidate.get("label", "")),
            str(payload.get("user_message", "")),
            str(payload.get("answer", "")),
            replyable=True,
            model=model,
            effort=effort,
        ),
        session_id,
    )
    upgraded = patch_interactive_message(client, message_id, card)
    feishu_direct.mark_reply_card_upgrade(message_id, upgraded)
    return upgraded


def _cursor_model_switch_worker(
    client: Any,
    message_id: str,
    session_id: str,
    runtime: dict[str, object],
    model: str,
    effort: str,
) -> None:
    try:
        switch_cursor_model(runtime, session_id, model, effort)
        if not wait_for_cursor_model_switch(session_id, int(runtime.get("codex_pid", 0) or 0)):
            raise RuntimeError("新 Codex 进程未能重新绑定原终端。")
        status = f"已切换为 {model_display(model, effort)}，后续对话立即生效。"
    except (OSError, RuntimeError, ValueError) as exception:
        status = f"模型切换失败：{str(exception)[:140]}"
    finally:
        with MODEL_SWITCH_LOCK:
            MODEL_SWITCH_INFLIGHT.discard(session_id)
    try:
        updated_card = completion_card_action_update(message_id, status)
        if updated_card is not None:
            patch_interactive_message(client, message_id, updated_card)
    except Exception as exception:
        lark.logger.error("TLS model switch card update failed: %s", type(exception).__name__)


def wait_for_cursor_model_switch(session_id: str, previous_pid: int, timeout: float = 10.0) -> bool:
    """Wait until the resumed TUI owns the original terminal and its bridge is ready."""

    deadline = time.monotonic() + max(0.0, timeout)
    stable_since = 0.0
    while True:
        binding = active_session_terminals().get(session_id)
        current_pid = int(binding.get("codex_pid", 0) or 0) if isinstance(binding, dict) else 0
        shell_pid = int(binding.get("shell_pid", 0) or 0) if isinstance(binding, dict) else 0
        ready = (
            current_pid > 1
            and current_pid != previous_pid
            and shell_pid > 1
            and cursor_terminal_runtime(shell_pid, codex_pid=current_pid) is not None
        )
        now = time.monotonic()
        if ready:
            stable_since = stable_since or now
            if now - stable_since >= 1.0:
                return True
        else:
            stable_since = 0.0
        if now >= deadline:
            return False
        time.sleep(0.1)


def cursor_model_switch_inflight(session_id: str) -> bool:
    with MODEL_SWITCH_LOCK:
        return session_id in MODEL_SWITCH_INFLIGHT


def queue_cursor_model_switch(
    client: Any,
    message_id: str,
    session_id: str,
    runtime: dict[str, object],
    model: str,
    effort: str,
) -> tuple[bool, str]:
    with MODEL_SWITCH_LOCK:
        if session_id in MODEL_SWITCH_INFLIGHT:
            return False, "该会话已有模型切换任务，请等待卡片更新。"
        MODEL_SWITCH_INFLIGHT.add(session_id)
    try:
        threading.Thread(
            target=_cursor_model_switch_worker,
            args=(client, message_id, session_id, runtime, model, effort),
            name=f"tls-model-switch-{session_id[:8]}",
            daemon=True,
        ).start()
    except Exception:
        with MODEL_SWITCH_LOCK:
            MODEL_SWITCH_INFLIGHT.discard(session_id)
        return False, "模型切换任务启动失败，请重试。"
    return True, "模型切换已提交，完成后会更新这张卡片。"


def handle_card_action(client: Any, data: P2CardActionTrigger) -> P2CardActionTriggerResponse:
    event = getattr(data, "event", None)
    operator = getattr(event, "operator", None)
    action = getattr(event, "action", None)
    context = getattr(event, "context", None)
    open_id = str(getattr(operator, "open_id", "") or "")
    value = getattr(action, "value", None)
    message_id = str(getattr(context, "open_message_id", "") or "")
    command = str(value.get("action", "")) if isinstance(value, dict) else ""
    if getattr(action, "name", "") == "reply_send":
        command = "notification_reply"
    if getattr(action, "name", "") == "dashboard_reply_send":
        command = "dashboard_reply"
    if command in {
        "qyp_completion_model",
        "qyp_completion_model_set",
        "qyp_completion_effort_set",
        "qyp_completion_model_cancel",
    }:
        card = feishu_direct.reply_card_for(message_id)
        session_id = str(card.get("session_id", ""))
        chat_id = str(card.get("chat_id", ""))
        if (
            not open_id
            or not session_id
            or not chat_id
            or str(card.get("source", "")) != "qyp_multi"
            or qyp_multi_feishu is None
        ):
            return card_action_response("error", "这张多人回复卡片无效或已过期。")
        try:
            selected = qyp_multi_feishu.shared_session(chat_id, open_id, session_id)
        except (ValueError, RuntimeError):
            return card_action_response("error", "你无权操作这条共享 Session。")
        if str(selected.get("access", "read")) != "write":
            return card_action_response("error", "当前 Session 仅共享为只读，不能修改模型。")
        if command == "qyp_completion_model_cancel":
            updated_card = qyp_completion_card_action_update(message_id, "")
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
        if command == "qyp_completion_model":
            updated_card = qyp_completion_card_action_update(message_id, "请选择下一轮模型。", model_picker=True)
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
        requested_model = str(value.get("model", "")) if isinstance(value, dict) else ""
        if command == "qyp_completion_model_set":
            if requested_model not in MODEL_EFFORT_CHOICES:
                return card_action_response("error", "不允许使用该模型。")
            updated_card = qyp_completion_card_action_update(
                message_id,
                f"请选择 {model_display(requested_model, '').split(' · ')[0]} 的推理强度。",
                effort_picker_model=requested_model,
            )
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
        requested_effort = str(value.get("effort", "")) if isinstance(value, dict) else ""
        changed, detail = set_session_model_for_next_turn(session_id, requested_model, requested_effort)
        if not changed:
            return card_action_response("error", detail)
        updated_card = qyp_completion_card_action_update(message_id, detail)
        return (
            card_action_response(card=updated_card)
            if updated_card is not None
            else card_action_response("success", f"已切换到「{label}」。后续消息会发往此窗口。")
        )
    if command == "qyp_notification_select":
        card = feishu_direct.reply_card_for(message_id)
        session_id = str(card.get("session_id", ""))
        chat_id = str(card.get("chat_id", ""))
        if (
            not open_id
            or not session_id
            or not chat_id
            or str(card.get("source", "")) != "qyp_multi"
            or qyp_multi_feishu is None
        ):
            return card_action_response("error", "这张多人回复卡片无效或已过期。")
        try:
            selected = qyp_multi_feishu.shared_session(chat_id, open_id, session_id)
        except (ValueError, RuntimeError):
            return card_action_response("error", "你无权操作这条共享 Session。")
        if str(selected.get("access", "read")) != "write":
            return card_action_response("error", "当前 Session 仅共享为只读，不能指导 Codex。")
        if not feishu_direct.set_qyp_group_session(open_id, chat_id, session_id):
            return card_action_response("error", "无法保存当前会话，请重新点击“对话”。")
        label = card_text(card.get("label", "")) or "目标 Codex"
        actor = qyp_multi_route_info(chat_id, open_id, session_id, label)["actor"]
        updated_card = qyp_completion_card_action_update(
            message_id,
            f"已选择「{label}」；{actor} 的后续普通消息将发送到这个目标。",
        )
        return card_action_response(card=updated_card)
    if command in {"notification_select", "question_freeform"}:
        card = completion_card_route(open_id, message_id, value)
        session_id = str(card.get("session_id", ""))
        question_mode = str(card.get("kind", "")) == "question"
        if command == "question_freeform" and not question_mode:
            return card_action_response("error", "这张问题卡片已过期，请点击最新的完成卡片。")
        if not open_id or (card.get("open_id") and card.get("open_id") != open_id):
            return card_action_response("error", "这张卡片已过期或不属于你，请点击最新的完成卡片。")
        selection_lock = feishu_direct.session_selection_lock_for_user(open_id)
        if not selection_lock or str(selection_lock.get("source_message_id", "")) != message_id:
            return card_action_response(
                "error",
                "这次窗口选择请求已过期或已被新选择取代；未切换会话。请重新点击或用 /sessions、/use 序号选择。",
            )
        if not session_id:
            feishu_direct.require_explicit_session_selection(
                open_id, source_message_id=message_id, reason="card_route_missing"
            )
            lark.logger.error(
                "TLS selection blocked: session route missing open_id=%s message_id=%s",
                open_id,
                message_id,
            )
            return card_action_response(
                "error",
                "这张卡片没有可验证的窗口信息；没有切换会话。为避免发错窗口，请先发送 /sessions，再发送 /use 序号选择。",
            )
        transcript = control_transcript_for(session_id)
        owner_ok = feishu_direct.owner_for_session(session_id) == open_id
        excluded = is_session_excluded(session_id)
        runtime = control_runtime_with_retry(session_id, transcript) if transcript is not None else None
        active = (
            feishu_direct.activate_session_for_user(open_id, session_id, clear_selection_lock=False)
            if owner_ok and not excluded and transcript is not None and runtime is not None
            else False
        )
        if not owner_ok or excluded or transcript is None or runtime is None or not active:
            feishu_direct.require_explicit_session_selection(
                open_id, source_message_id=message_id, reason="card_route_rejected"
            )
            if not owner_ok:
                reason = "owner_mismatch"
                message = "该 Codex 会话已不属于当前用户。"
            elif excluded:
                reason = "session_excluded"
                message = "该 Codex 会话当前被 TLS 排除，无法继续对话。"
            elif transcript is None:
                reason = "transcript_missing"
                message = "找不到该 Codex 会话的转录文件，请重新打开对应窗口。"
            elif runtime is None:
                reason = "control_runtime_missing"
                message = "该 Codex 窗口的控制桥接暂时未就绪，请保持窗口打开后再点一次。"
            else:
                reason = "active_session_rejected"
                message = "该 Codex 对话暂时无法进入自由输入，请保持窗口打开后重试。"
            lark.logger.warning(
                "TLS completion selection rejected: session_id=%s reason=%s",
                session_id,
                reason,
            )
            return card_action_response("error", message)
        label = card_text(card.get("label", "")) or "目标 Codex"
        if question_mode:
            if request_user_input_pending(transcript):
                if not prepare_question_freeform(runtime):
                    lark.logger.warning(
                        "TLS question freeform preparation failed: session_id=%s",
                        session_id,
                    )
                    return card_action_response("error", "该 Codex 窗口暂时无法进入文字输入，请保持窗口打开后重试。")
                feishu_direct.save_question_freeform_session(open_id, session_id, prepared=True)
                updated_card = completion_card_action_update(
                    message_id,
                    f"已进入「{label}」自由输入模式，直接发送文字即可回答当前问题。",
                    question_freeform=True,
                )
                return card_action_response(card=updated_card) if updated_card is not None else card_action_response(
                    "success", f"已选用「{label}」并进入自由输入模式。"
                )
        if FEISHU_CARD_SCHEMA == "1.0":
            updated_card = completion_card_action_update(
                message_id,
                f"已选用「{label}」，后续消息将发送到这个 Codex。",
            )
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response(
                "success", f"已选用「{label}」，后续消息将发送到这个 Codex。"
            )
        updated_card = completion_card_action_update(
            message_id,
            f"已选用「{label}」，后续消息将发送到这个 Codex。",
        )
        return card_action_response(card=updated_card) if updated_card is not None else card_action_response(
            "success", f"已选用「{label}」，后续消息将发送到这个 Codex。"
        )
    if command in {
        "completion_model",
        "completion_model_set",
        "completion_effort_set",
        "completion_model_cancel",
        "completion_answer",
    }:
        card = completion_card_route(open_id, message_id, value)
        session_id = str(card.get("session_id", ""))
        if not open_id or card.get("open_id") != open_id or not session_id:
            return card_action_response("error", "这张卡片已过期或不属于你，请点击最新的完成卡片。")
        if feishu_direct.owner_for_session(session_id) != open_id or is_session_excluded(session_id):
            return card_action_response("error", "该 Codex 会话已不属于当前用户。")
        if command == "completion_answer":
            binding = feishu_direct.binding_for(open_id) or {}
            selected = binding.get("session_id") == session_id and not feishu_direct.session_selection_lock_for_user(open_id)
            status = f"已选用「{card.get('label') or 'Codex 对话'}」" if selected else ""
            updated_card = completion_card_action_update(message_id, status, expanded=value.get("expanded") is True)
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("error", "这张卡片的回复已过期。")
        if command == "completion_model_cancel":
            updated_card = completion_card_action_update(message_id, "")
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
        transcript = control_transcript_for(session_id)
        runtime = control_runtime(session_id, transcript) if isinstance(transcript, Path) else None
        if transcript is None or runtime is None:
            return card_action_response("error", "该 Codex 窗口目前不可切换模型。")
        if latest_conversation_event(transcript) == "working":
            return card_action_response("error", "Codex 本轮仍在运行，请等待完成后再修改模型。")
        catalog = completion_model_catalog(runtime)
        if command == "completion_model":
            updated_card = completion_card_action_update(
                message_id, "", model_picker=True, effort_picker_model="", catalog=catalog,
            )
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
        requested_model = str(value.get("model", ""))
        if requested_model not in catalog:
            return card_action_response("error", "不允许使用该模型。")
        if command == "completion_model_set":
            updated_card = completion_card_action_update(message_id, "", effort_picker_model=requested_model, catalog=catalog, more_reasoning=value.get("more") is True)
            return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
        requested_effort = str(value.get("effort", ""))
        if requested_effort not in catalog[requested_model]:
            return card_action_response("error", "该模型不支持所选推理强度。")
        if runtime.get("cursor_socket"):
            queued, detail = queue_cursor_model_switch(
                client,
                message_id,
                session_id,
                runtime,
                requested_model,
                requested_effort,
            )
            if not queued:
                return card_action_response("error", detail)
        else:
            changed, detail = set_session_model_for_next_turn(session_id, requested_model, requested_effort, catalog=catalog)
            if not changed:
                return card_action_response("error", detail)
        updated_card = completion_card_action_update(message_id, detail)
        return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
    if command == "notification_reply":
        card = completion_card_route(open_id, message_id, value)
        form_value = getattr(action, "form_value", None)
        text = str(form_value.get("reply_text", "")).strip() if isinstance(form_value, dict) else ""
        header = getattr(data, "header", None)
        event_id = str(getattr(header, "event_id", "") or "")
        session_id = str(card.get("session_id", ""))
        if not open_id or not event_id or card.get("open_id") != open_id:
            return card_action_response("error", "这张卡片已过期或不属于你，请点击最新的完成卡片。")
        if not text:
            return card_action_response("error", "请先输入回复内容。")
        if feishu_direct.owner_for_session(session_id) != open_id or is_session_excluded(session_id):
            return card_action_response("error", "该 Codex 会话已不属于当前用户。")
        transcript = control_transcript_for(session_id)
        if transcript is None or control_runtime(session_id, transcript) is None:
            return card_action_response("error", "该窗口目前仅可监测，尚未启用 TLS 反向控制。")
        queued = feishu_direct.enqueue_card_reply(event_id, message_id, open_id, session_id, text[:4000])
        if not queued:
            status = "回复已提交。"
        else:
            label = card_text(card.get("label", "")) or "目标 Codex"
            status = f"已提交到「{label}」，等待 Codex 处理。"
        return card_action_response("success", status)
    if command == "dashboard_reply":
        form_value = getattr(action, "form_value", None)
        text = str(form_value.get("dashboard_reply_text", "")).strip() if isinstance(form_value, dict) else ""
        header = getattr(data, "header", None)
        event_id = str(getattr(header, "event_id", "") or "")
        dashboard = feishu_direct.dashboard_for(open_id)
        token = str(value.get("session", "")) if isinstance(value, dict) else ""
        matches = [
            record
            for record in personal_session_records(open_id)
            if hmac.compare_digest(session_token(str(record["session_id"])), token)
        ]
        if not open_id or not event_id or str(dashboard.get("message_id", "")) != message_id or len(matches) != 1:
            return card_action_response("error", "该控制台无效或不属于你。")
        if not text:
            return card_action_response("error", "请先输入指导内容。")
        session_id = str(matches[0]["session_id"])
        if feishu_direct.owner_for_session(session_id) != open_id or is_session_excluded(session_id):
            return card_action_response("error", "该 Codex 窗口当前不可控制。")
        feishu_direct.set_active_session(open_id, session_id)
        queued = feishu_direct.enqueue_card_reply(event_id, message_id, open_id, session_id, text[:4000])
        label = card_text(matches[0].get("label", "")) or "目标 Codex"
        status = "指导已提交。" if not queued else f"已提交到「{label}」，等待 Codex 处理。"
        return card_action_response("success", status)
    if not open_id or not isinstance(value, dict) or not message_id:
        return card_action_response("error", "无法识别本次操作，请重试。")
    command = str(value.get("action", ""))
    header = getattr(data, "header", None)
    event_id = str(getattr(header, "event_id", "") or f"{message_id}:{command}:{time.time_ns()}")
    if command == "dashboard_latest":
        feishu_direct.enqueue_dashboard_request(event_id, open_id, "latest")
        updated_card = completion_card_action_update(message_id, "已请求最新状态，状态板将出现在工作台底部。")
        return card_action_response(card=updated_card) if updated_card is not None else card_action_response("success")
    if command == "dashboard_refresh":
        return card_action_response("success")
    if command in {"dashboard_model", "dashboard_model_set"}:
        return card_action_response("error", "请在对应的 Codex 返回卡片上修改模型。")
    if command in {
        "dashboard_add",
        "dashboard_pick_terminal",
        "dashboard_pick_recent",
        "dashboard_bind_session",
        "dashboard_picker_close",
    }:
        if not is_current_dashboard_message(open_id, message_id):
            return card_action_response("error", "该控制台已经失效，请打开最新状态。")
        if command == "dashboard_picker_close":
            feishu_direct.clear_dashboard_picker(open_id)
            refresh_personal_dashboard(client, open_id, force=True)
            return card_action_response("success")
        if command == "dashboard_add":
            mode = "terminals" if unresolved_terminal_records() else "recent"
            feishu_direct.save_dashboard_picker(open_id, mode)
            refresh_personal_dashboard(client, open_id, force=True)
            return card_action_response("success")
        if command == "dashboard_pick_recent":
            feishu_direct.save_dashboard_picker(open_id, "recent")
            refresh_personal_dashboard(client, open_id, force=True)
            return card_action_response("success")
        if command == "dashboard_pick_terminal":
            token = str(value.get("terminal", ""))
            matches = [record for record in unresolved_terminal_records() if hmac.compare_digest(str(record.get("token", "")), token)]
            if len(matches) != 1:
                return card_action_response("error", "该窗口已经变化，请重新打开添加会话。")
            feishu_direct.save_dashboard_picker(open_id, "recent", token)
            refresh_personal_dashboard(client, open_id, force=True)
            return card_action_response("success")
        picker = feishu_direct.dashboard_picker_for(open_id)
        if picker.get("mode") != "recent":
            return card_action_response("error", "添加会话状态已过期，请重新操作。")
        records = personal_session_records(open_id)
        token = str(value.get("session", ""))
        matches = [
            candidate
            for candidate in picker_recent_sessions(open_id, records, limit=8)
            if hmac.compare_digest(session_token(str(candidate["session_id"])), token)
        ]
        if len(matches) != 1:
            return card_action_response("error", "该最近会话已经变化，请重新选择。")
        session_id = str(matches[0]["session_id"])
        owner = feishu_direct.owner_for_session(session_id)
        if owner and owner != open_id:
            return card_action_response("error", "该 Session 已属于其他用户。")
        terminal_token_value = str(picker.get("terminal_token", ""))
        if terminal_token_value and not bind_terminal_session(terminal_token_value, session_id):
            return card_action_response("error", "窗口关联失败，请确认该窗口仍然在线。")
        added, detail = feishu_direct.add_session_for_user(open_id, session_id, manual=True)
        if not added:
            return card_action_response("error", detail)
        feishu_direct.clear_dashboard_picker(open_id)
        refresh_personal_dashboard(client, open_id, force=True)
        return card_action_response("success")
    if command in {"dashboard_use", "dashboard_guide", "dashboard_select"}:
        token = str(value.get("session", ""))
        matches = [
            record
            for record in personal_session_records(open_id)
            if hmac.compare_digest(session_token(str(record["session_id"])), token)
        ]
        if len(matches) != 1 or not feishu_direct.set_active_session(open_id, str(matches[0]["session_id"])):
            return card_action_response("error", "该会话不属于当前用户。")
        if command in {"dashboard_guide", "dashboard_select"} and not bool(matches[0].get("controllable", True)):
            return card_action_response("error", "已切换，但该旧窗口目前仅可监测；重新进入后才能指导。")
        if command in {"dashboard_guide", "dashboard_select"}:
            return card_action_response("success")
        return card_action_response("success")
    return card_action_response("error", "未知操作。")


def select_session(records: list[dict[str, Any]], selector: str) -> dict[str, Any] | None:
    selector = selector.strip()
    if selector.isdigit():
        index = int(selector) - 1
        return records[index] if 0 <= index < len(records) else None
    matches = [
        item
        for item in records
        if str(item["session_id"]).endswith(selector.lower()) or str(item["label"]).casefold() == selector.casefold()
    ]
    return matches[0] if len(matches) == 1 else None


def session_list_text(records: list[dict[str, Any]], active_session_id: str) -> str:
    if not records:
        return "没有发现本机正在运行且可管理的 Codex Session。"
    lines = ["本机 Codex Sessions："]
    for index, item in enumerate(records, 1):
        flags = ["处理中" if item["state"] == "working" else session_state_label(item["state"])]
        if item["session_id"] == active_session_id:
            flags.insert(0, "当前")
        lines.append(f"{index}. [{']['.join(flags)}] {item['label']}")
    lines.extend(["", "命令：/use 序号"])
    return "\n".join(lines)


def handle_session_command(client: Any, item: dict[str, Any], binding: dict[str, Any]) -> bool | None:
    text = str(item.get("text", ""))
    list_match = SESSION_LIST_COMMAND.fullmatch(text)
    action_match = SESSION_ACTION_COMMAND.fullmatch(text)
    add_match = SESSION_ADD_COMMAND.fullmatch(text)
    if not list_match and not action_match and not add_match:
        return None
    open_id = str(item["open_id"])
    records = personal_session_records(open_id)
    message_id = str(item["message_id"])
    if list_match:
        response = session_list_text(records, str(binding.get("session_id", "")))
    elif add_match:
        session_id = add_match.group(1).lower()
        local = recent_local_sessions(limit=1, session_id=session_id)
        if not local or transcript_for(session_id) is None:
            response = "没有找到这个本机用户 Codex Session。"
        else:
            ok, detail = feishu_direct.add_session_for_user(open_id, session_id, manual=True)
            response = f"已添加：{local[0]['label']}" if ok else detail
    else:
        assert action_match is not None
        selector = action_match.group(1)
        target = select_session(records, selector)
        if target is None:
            response = "没有找到唯一匹配的 Session，请先发送 /sessions。"
        elif feishu_direct.set_active_session(open_id, str(target["session_id"])):
            response = f"当前目标已切换为：{target['label']}"
        else:
            response = "切换失败，该 Session 不属于当前用户。"
    sent = reply_message(client, message_id, response, f"session-command:{message_id}:{response}")
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def qyp_multi_dashboard_text(dashboard: dict[str, Any]) -> str:
    """Render the shared dashboard through the standalone slot router."""

    return render_dashboard(dashboard, qyp_multi_slot_session)


def qyp_multi_slot_session(dashboard: dict[str, Any], slot: str) -> dict[str, Any] | None:
    """Resolve a named slot using explicit local IDs and automl metadata."""

    return resolve_slot_session(dashboard, slot, qyp_agent_session_ids)


def claim_automl_access(client: Any, item: dict[str, Any], session_id: str) -> bool:
    allowed, _remaining, retry_after = feishu_direct.claim_automl_access(
        AUTOML_ACCESS_LIMIT,
        AUTOML_ACCESS_WINDOW_SECONDS,
    )
    if allowed:
        return True
    sent = qyp_reply_message(
        client,
        item,
        (
            f"AutoML 访问限额已到：TLS 服务器最近 {AUTOML_ACCESS_WINDOW_SECONDS // 60} 分钟最多 "
            f"{AUTOML_ACCESS_LIMIT} 次。请约 {retry_after} 秒后重试；终端快照不会消耗这个额度。"
        ),
        f"automl-rate-limit:{item.get('message_id', '')}",
        session_id,
    )
    if sent:
        feishu_direct.remove_inbox(str(item.get("message_id", "")))
    return False


def is_automl_target(selected: dict[str, Any], slot_name: str = "") -> bool:
    if str(slot_name).strip().casefold() == "ad":
        return True
    metadata = " ".join(
        str(selected.get(key, "") or "").strip().casefold()
        for key in ("slot", "label", "installation_id", "installation_name", "hostname", "workspace")
    )
    workspace = str(selected.get("workspace", "") or "").strip().casefold()
    return (
        str(selected.get("slot", "")).strip().casefold() == "ad"
        or workspace.startswith("ssh://automl/")
        or "automl" in metadata
        or "管理员" in metadata
        or "admin" in metadata
    )


def qyp_multi_command_row(
    command: str,
    description: str,
    index: int,
    prefix: str = "qyp_multi_help_row",
) -> dict[str, Any]:
    """Keep command labels and descriptions aligned on narrow cards."""

    return {
        "tag": "column_set",
        "element_id": f"{prefix}_{index}",
        "horizontal_spacing": "8px",
        "columns": [
            {
                "tag": "column",
                "width": "weighted",
                "weight": 2,
                "elements": [{"tag": "markdown", "content": f"**{html.escape(command)}**"}],
            },
            {
                "tag": "column",
                "width": "weighted",
                "weight": 3,
                "elements": [{"tag": "markdown", "content": description}],
            },
        ],
    }


def qyp_multi_help_card() -> dict[str, Any]:
    commands = (
        ("/q1 <内容>", "指导用户端 Codex"),
        ("/ad <内容>", "指导管理员端 Codex"),
        ("/status", "查看当前状态"),
        ("/help", "查看可用命令"),
    )
    elements: list[dict[str, Any]] = [
        {"tag": "markdown", "element_id": "qyp_multi_help_title", "content": "**可用命令**"},
    ]
    elements.extend(
        qyp_multi_command_row(command, description, index)
        for index, (command, description) in enumerate(commands, 1)
    )
    elements.append({
        "tag": "hr",
        "element_id": "qyp_multi_help_separator",
    })
    elements.append({
        "tag": "markdown",
        "element_id": "qyp_multi_help_hint",
        "content": "普通群聊不会转发给 Codex。",
    })
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "TLS 帮助"},
            "subtitle": {"tag": "plain_text", "content": "多人控制台"},
        },
        "body": {
            "direction": "vertical",
            "vertical_spacing": "8px",
            "padding": "10px 12px 10px 12px",
            "elements": elements,
        },
    }


def qyp_multi_status_label(target: dict[str, Any] | None) -> str:
    if not isinstance(target, dict):
        return "未绑定"
    session_id = str(target.get("session_id", "")).strip()
    if session_id and feishu_direct.has_inflight(session_id):
        return "处理中"
    labels = {"running": "运行中", "idle": "空闲", "offline": "离线", "unknown": "未知"}
    return labels.get(str(target.get("status", "unknown")).casefold(), "未知")


def qyp_multi_status_targets(dashboard: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    sessions = dashboard.get("sessions", []) if isinstance(dashboard, dict) else []
    if not isinstance(sessions, list):
        sessions = []
    targets: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    for slot, title in (("q1", "用户端 q1"), ("q2", "用户端 q2"), ("ad", "管理员端 ad")):
        target = qyp_multi_slot_session(dashboard, slot)
        session_id = str(target.get("session_id", "")).strip().lower() if isinstance(target, dict) else ""
        if isinstance(target, dict) and session_id and session_id not in seen:
            targets.append((title, target))
            seen.add(session_id)
    for session in sessions:
        if not isinstance(session, dict):
            continue
        session_id = str(session.get("session_id", "")).strip().lower()
        if not session_id or session_id in seen:
            continue
        slot = card_text(session.get("slot", ""))
        title = f"共享 {slot}" if slot else "共享 Session"
        targets.append((title, dict(session)))
        seen.add(session_id)
    return targets


def qyp_multi_delivery_snapshot(dashboard: dict[str, Any]) -> dict[str, Any]:
    """Read the transport queue without changing it.

    A status card must distinguish an agent result that reached the public
    queue from a local-only completion that never had a Feishu route.
    """

    session_ids = [
        str(target.get("session_id", "")).strip().lower()
        for _title, target in qyp_multi_status_targets(dashboard)
        if isinstance(target, dict) and str(target.get("session_id", "")).strip()
    ]
    if not session_ids:
        return {"available": True, "pending_commands": 0, "pending_events": 0, "failed_events": 0}
    transport_path = Path(
        os.environ.get(
            "QYP_TLS_MULTI_TRANSPORT_DB",
            str(Path.home() / ".local/state/qyp-tls-multi/agent.sqlite3"),
        )
    )
    if not transport_path.is_file():
        return {"available": False, "reason": "transport-db-missing"}
    placeholders = ",".join("?" for _ in session_ids)
    try:
        connection = sqlite3.connect(
            f"file:{transport_path}?mode=ro",
            uri=True,
            timeout=1,
        )
        connection.row_factory = sqlite3.Row
        command_counts = {
            str(row["status"]): int(row["count"] or 0)
            for row in connection.execute(
                f"SELECT status, COUNT(*) AS count FROM agent_commands WHERE session_id IN ({placeholders}) GROUP BY status",
                session_ids,
            )
        }
        event_counts = {
            str(row["status"]): int(row["count"] or 0)
            for row in connection.execute(
                f"SELECT status, COUNT(*) AS count FROM agent_events WHERE session_id IN ({placeholders}) GROUP BY status",
                session_ids,
            )
        }
        latest_event = connection.execute(
            f"SELECT event_id, session_id, status, attempts, updated_at, last_error "
            f"FROM agent_events WHERE session_id IN ({placeholders}) "
            "ORDER BY updated_at DESC, event_id DESC LIMIT 1",
            session_ids,
        ).fetchone()
        latest_command = connection.execute(
            f"SELECT command_id, session_id, status, attempts, updated_at, last_error "
            f"FROM agent_commands WHERE session_id IN ({placeholders}) "
            "ORDER BY updated_at DESC, command_id DESC LIMIT 1",
            session_ids,
        ).fetchone()
        connection.close()
    except (OSError, sqlite3.Error):
        return {"available": False, "reason": "transport-db-unreadable"}
    return {
        "available": True,
        "pending_commands": command_counts.get("queued", 0) + command_counts.get("inflight", 0),
        "pending_events": event_counts.get("pending", 0) + event_counts.get("claimed", 0),
        "failed_events": event_counts.get("failed", 0),
        "latest_event": dict(latest_event) if latest_event is not None else {},
        "latest_command": dict(latest_command) if latest_command is not None else {},
    }


def _qyp_status_time(timestamp: object) -> str:
    try:
        value = int(timestamp or 0)
    except (TypeError, ValueError):
        value = 0
    return time.strftime("%H:%M", time.localtime(value)) if value else "--:--"


def qyp_multi_status_delivery_block(dashboard: dict[str, Any]) -> dict[str, Any]:
    snapshot = qyp_multi_delivery_snapshot(dashboard)
    if not snapshot.get("available"):
        queue_text = "不可用"
        event_text = "不可用"
    else:
        queue_text = (
            f"{int(snapshot.get('pending_commands', 0))} 条命令待处理 · "
            f"{int(snapshot.get('pending_events', 0))} 条消息待发送"
        )
        if int(snapshot.get("failed_events", 0)):
            queue_text += f" · {int(snapshot['failed_events'])} 条失败待重试"
        event = snapshot.get("latest_event") if isinstance(snapshot.get("latest_event"), dict) else {}
        command = snapshot.get("latest_command") if isinstance(snapshot.get("latest_command"), dict) else {}
        if event:
            labels = {"sent": "已发送", "failed": "发送失败", "claimed": "发送中", "pending": "待发送"}
            event_text = f"{labels.get(str(event.get('status', '')), '未知')} · {_qyp_status_time(event.get('updated_at'))}"
            if str(event.get("last_error", "")).strip():
                event_text += f" · {str(event['last_error']).strip()[:80]}"
        elif command:
            labels = {"completed": "已完成", "failed": "命令失败", "inflight": "执行中", "queued": "已入队"}
            event_text = f"命令{labels.get(str(command.get('status', '')), '未知')} · {_qyp_status_time(command.get('updated_at'))}"
        else:
            event_text = "无事件（无事件 = 未入队）"
    attempt = feishu_direct.latest_delivery_attempt()
    if attempt:
        api_state = "成功" if attempt.get("success") else "失败"
        detail = str(attempt.get("code") or attempt.get("error") or attempt.get("api_message") or "").strip()
        api_text = f"{api_state} · {_qyp_status_time(attempt.get('created_at'))}"
        if detail and api_state == "失败":
            api_text += f" · {detail[:80]}"
    else:
        api_text = "暂无记录"
    return {
        "tag": "markdown",
        "element_id": "qyp_multi_status_delivery",
        "content": "\n".join(
            (
                "**消息投递**",
                f"队列：{html.escape(queue_text)}",
                f"最近事件：{html.escape(event_text)}",
                f"最近 API：{html.escape(api_text)}",
            )
        ),
    }


def qyp_multi_status_color(state: str) -> str:
    return {
        "空闲": "green",
        "运行中": "blue",
        "处理中": "blue",
        "离线": "red",
        "未知": "grey",
        "未绑定": "grey",
    }.get(state, "grey")


def qyp_multi_status_block(title: str, target: dict[str, Any], index: int) -> dict[str, Any]:
    state = qyp_multi_status_label(target)
    summary = card_text(target.get("label", "")) or "未命名 Session"
    color = qyp_multi_status_color(state)
    return {
        "tag": "markdown",
        "element_id": f"qyp_multi_status_session_{index}",
        "content": "\n".join(
            (
                f"**{html.escape(title)}**",
                html.escape(summary),
                f"<text_tag color='{color}'>{html.escape(state)}</text_tag>",
            )
        ),
    }


def qyp_multi_status_card(dashboard: dict[str, Any]) -> dict[str, Any]:
    group = dashboard.get("group", {}) if isinstance(dashboard, dict) else {}
    sessions = dashboard.get("sessions", []) if isinstance(dashboard, dict) else []
    group_name = card_text(group.get("name", "")) if isinstance(group, dict) else ""
    group_name = group_name or "多人群组"
    targets = qyp_multi_status_targets(dashboard)
    elements: list[dict[str, Any]] = [
        {"tag": "markdown", "element_id": "qyp_multi_status_title", "content": "**当前状态**"},
    ]
    for index, (title, target) in enumerate(targets, 1):
        if index > 1:
            elements.append({"tag": "hr", "element_id": f"qyp_multi_status_separator_{index}"})
        elements.append(qyp_multi_status_block(title, target, index))
    if not targets:
        elements.append({
            "tag": "markdown",
            "element_id": "qyp_multi_status_empty",
            "content": "当前没有共享 Session。",
        })
    elements.append({
        "tag": "hr",
        "element_id": "qyp_multi_status_summary_separator",
    })
    elements.append({
        "tag": "markdown",
        "element_id": "qyp_multi_status_summary",
        "content": f"**共享会话**\n{len(sessions) if isinstance(sessions, list) else 0} 个",
    })
    elements.append({
        "tag": "hr",
        "element_id": "qyp_multi_status_delivery_separator",
    })
    elements.append(qyp_multi_status_delivery_block(dashboard))
    elements.append({
        "tag": "markdown",
        "element_id": "qyp_multi_status_hint",
        "content": "使用 `/q1 &lt;内容&gt;` 或 `/ad &lt;内容&gt;` 指导对应端。",
    })
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "green",
            "title": {"tag": "plain_text", "content": "TLS 状态"},
            "subtitle": {"tag": "plain_text", "content": group_name[:80]},
        },
        "body": {
            "direction": "vertical",
            "vertical_spacing": "8px",
            "padding": "10px 12px 10px 12px",
            "elements": elements,
        },
    }


def reply_qyp_multi_card(client: Any, item: dict[str, Any], card: dict[str, Any], dedupe_key: str) -> bool:
    message_id = str(item.get("message_id", "")).strip()
    if not message_id:
        return False
    return bool(reply_interactive_in_thread(client, message_id, card, dedupe_key))


def publish_qyp_multi_status(
    client: Any,
    item: dict[str, Any],
    card: dict[str, Any],
    dedupe_key: str,
) -> bool:
    """Keep one editable status card per qyp group and one topic root.

    The first status command establishes the topic. Later commands patch the
    existing card, so they do not create another topic or another visible
    status message. If the card was deleted or can no longer be patched, a
    replacement is posted to the old root (or the current command's topic)
    and the old card is removed best-effort.
    """

    chat_id = str(item.get("chat_id", "")).strip()
    command_message_id = str(item.get("message_id", "")).strip()
    if not chat_id or not command_message_id:
        return False
    saved = feishu_direct.qyp_status_for(chat_id)
    previous_message_id = str(saved.get("message_id", "")).strip()
    saved_root_id = str(saved.get("root_message_id", "")).strip()
    current_root_id = str(item.get("root_id", "")).strip()
    root_ids: list[str] = []
    for candidate in (saved_root_id, current_root_id, command_message_id):
        if candidate and candidate not in root_ids:
            root_ids.append(candidate)

    if previous_message_id:
        try:
            if patch_interactive_message(client, previous_message_id, card):
                feishu_direct.save_qyp_status(
                    chat_id,
                    saved_root_id or root_ids[0],
                    previous_message_id,
                )
                return True
        except Exception as error:
            lark.logger.warning(
                "TLS qyp status patch failed: message_id=%s error=%s",
                previous_message_id,
                type(error).__name__,
            )

    replacement_id = ""
    replacement_root_id = ""
    for root_id in root_ids:
        try:
            replacement_id = reply_interactive_in_thread(client, root_id, card, dedupe_key)
        except Exception as error:
            lark.logger.warning(
                "TLS qyp status reply failed: root_message_id=%s error=%s",
                root_id,
                type(error).__name__,
            )
            replacement_id = ""
        if replacement_id:
            replacement_root_id = root_id
            break
    if not replacement_id:
        return False

    if previous_message_id and previous_message_id != replacement_id:
        delete_message(client, previous_message_id)
    feishu_direct.save_qyp_status(chat_id, replacement_root_id, replacement_id)
    return True


def qyp_multi_task_text(dashboard: dict[str, Any]) -> str:
    tasks = dashboard.get("tasks", []) if isinstance(dashboard, dict) else []
    if not tasks:
        return "当前群组没有共享 task。"
    lines = ["TLS 共享任务"]
    for index, task in enumerate(tasks, 1):
        sessions = task.get("sessions", []) if isinstance(task, dict) else []
        session_text = ", ".join(
            str(item.get("label", "未命名 Session")) or "未命名 Session" for item in sessions
        ) or "未绑定 Session"
        lines.append(
            f"{index}. {task.get('task_id', '')} · {task.get('name', '未命名任务')} · "
            f"{task.get('status', 'unknown')} · Session: {session_text}"
        )
    lines.extend(["", "指导格式：/task <task_id> [--session <session_id>] <内容>"])
    return "\n".join(lines)


def handle_qyp_remote_command(
    client: Any,
    item: dict[str, Any],
    session_id: str,
    text: str,
    task_id: str | None,
    *,
    automl_access: bool = False,
) -> bool:
    """Queue a group command for the user's local Agent.

    The public Feishu process has no Codex transcript or local socket.  It
    authorizes and persists the command, while the Agent later executes it on
    the user's own machine.
    """

    if qyp_multi_transport is None:
        return False
    message_id = str(item.get("message_id", ""))
    if qyp_multi_session_online(session_id) is False:
        sent = qyp_reply_message(
            client,
            item,
            "目标用户端 Codex 当前离线或心跳已过期，请先在本机打开该 Session，等状态变为运行中后再重试。",
            f"qyp-remote-offline:{message_id}",
            session_id,
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if automl_access and not claim_automl_access(client, item, session_id):
        return True
    try:
        result = qyp_multi_transport.TransportStore().enqueue(
            message_id=message_id,
            open_id=str(item.get("open_id", "")),
            chat_id=str(item.get("chat_id", "")),
            session_id=session_id,
            text=text,
            action="write",
            task_id=task_id,
            extra={
                "message_type": str(item.get("message_type", "text")),
                "label": session_label(session_id) or "用户端 Codex",
            },
        )
    except Exception as error:
        sent = qyp_reply_message(
            client,
            item,
            f"命令入队失败：{str(error)[:180]}",
            f"qyp-remote-error:{message_id}",
            session_id,
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if result.get("duplicate"):
        feishu_direct.remove_inbox(message_id)
        return True
    label = session_label(session_id) or "用户端 Codex"
    response = (
        f"已发送到用户端：{label}\n"
        "Agent 完成后会在本群回复原消息；之后直接回复这条 TLS 消息即可继续，"
        "无需 @tls、/ad 或 /q1。"
    )
    sent = qyp_reply_message(client, item, response, f"qyp-remote-queued:{message_id}", session_id)
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def _remote_worker(
    runtime: dict[str, str],
    message_id: str,
    session_id: str,
    text: str,
    open_id: str,
    chat_id: str,
    label: str,
    model: str = "",
    effort: str = "",
) -> None:
    """Wait off the Feishu event loop, then let the loop post the answer."""

    try:
        result = qyp_remote.submit_and_wait(runtime, text, model=model, effort=effort) if qyp_remote is not None else {
            "ok": False,
            "error": "远程 Agent 未加载",
        }
    except Exception as error:  # The result is converted to a user-visible failure below.
        result = {"ok": False, "error": str(error)[:400]}
    if bool(result.get("ok")) and bool(result.get("completed")):
        feishu_direct.clear_session_model_override(session_id)
    REMOTE_RESULT_QUEUE.put(
        {
            "message_id": message_id,
            "session_id": session_id,
            "open_id": open_id,
            "chat_id": chat_id,
            "label": label,
            "user_message": text,
            "result": result,
        }
    )


def handle_qyp_remote_session(
    client: Any,
    item: dict[str, Any],
    selected: dict[str, Any],
    text: str,
    task_id: str | None,
    *,
    automl_access: bool = False,
) -> bool:
    """Submit one explicitly shared remote Session without changing private TLS."""

    if qyp_remote is None or qyp_multi_feishu is None:
        return handle_qyp_remote_command(
            client,
            item,
            str(selected.get("session_id", "")),
            text,
            task_id,
            automl_access=automl_access,
        )
    message_id = str(item.get("message_id", ""))
    session_id = str(selected.get("session_id", "")).lower()
    runtime = qyp_remote.runtime_for_session(selected)
    if runtime is None:
        return handle_qyp_remote_command(
            client,
            item,
            session_id,
            text,
            task_id,
            automl_access=automl_access,
        )
    with REMOTE_INFLIGHT_LOCK:
        # The remote Agent is the transport, not a completion gate.  A native
        # Codex window accepts follow-up input while a turn is running; send
        # every authorized message immediately and let the Agent report a
        # genuine protocol error if that target cannot accept it.
        REMOTE_INFLIGHT_SESSIONS.add(session_id)
    try:
        _, claimed = qyp_multi_feishu.claim_group_event(item, session_id, action="write", task_id=task_id)
    except ValueError:
        with REMOTE_INFLIGHT_LOCK:
            REMOTE_INFLIGHT_SESSIONS.discard(session_id)
        access = str(selected.get("access", "read"))
        response = "当前 Session 仅共享为只读，只能查看状态，不能指导 Codex。" if access == "read" else "当前用户没有指导权限。"
        sent = qyp_reply_message(client, item, response, f"qyp-remote-readonly:{message_id}", session_id)
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if not claimed:
        with REMOTE_INFLIGHT_LOCK:
            REMOTE_INFLIGHT_SESSIONS.discard(session_id)
        feishu_direct.remove_inbox(message_id)
        return True
    if automl_access and not claim_automl_access(client, item, session_id):
        try:
            qyp_multi_feishu.complete_group_event(message_id, status="failed")
        except Exception:
            pass
        with REMOTE_INFLIGHT_LOCK:
            REMOTE_INFLIGHT_SESSIONS.discard(session_id)
        return True
    override = feishu_direct.session_model_override(session_id)
    thread = threading.Thread(
        target=_remote_worker,
        args=(
            runtime,
            message_id,
            session_id,
            text,
            str(item.get("open_id", "")),
            str(item.get("chat_id", "")),
            str(selected.get("label", "远程 Codex")) or "远程 Codex",
            str(override.get("model", "")),
            str(override.get("effort", "")),
        ),
        name=f"tls-remote-{session_id[:8]}",
        daemon=True,
    )
    thread.start()
    label = str(selected.get("label", "远程 Codex")) or "远程 Codex"
    sent = qyp_reply_message(
        client,
        item,
        f"已发送到「{label}」，Codex 完成后会在本群回复；之后直接回复这条 TLS 消息即可继续，"
        "无需 @tls、/ad 或 /q1。",
        f"qyp-remote-accepted:{message_id}",
        session_id,
    )
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def handle_qyp_agent_events(client: Any) -> bool:
    """Deliver one completed local-Agent event back to its Feishu message."""

    try:
        remote = REMOTE_RESULT_QUEUE.get_nowait()
    except queue.Empty:
        remote = None
    if remote is not None:
        message_id = str(remote.get("message_id", ""))
        session_id = str(remote.get("session_id", ""))
        open_id = str(remote.get("open_id", ""))
        chat_id = str(remote.get("chat_id", ""))
        label = str(remote.get("label", "")) or "远程 Codex"
        user_message = str(remote.get("user_message", ""))
        result = remote.get("result", {}) if isinstance(remote.get("result"), dict) else {}
        ok = bool(result.get("ok")) and bool(result.get("completed"))
        answer = str(result.get("answer", "") or "").strip()
        if not ok:
            answer = "远程 Codex 执行失败：" + str(result.get("error", "未知错误"))[:300]
        try:
            qyp_multi_feishu.complete_group_event(message_id, status="completed" if ok else "failed")
        except Exception:
            pass
        try:
            sent = send_qyp_completion_card(
                client,
                chat_id,
                open_id,
                session_id,
                label,
                user_message,
                answer,
                f"remote:{message_id}",
                model=result.get("model", ""),
                effort=result.get("effort", ""),
            )
            if not sent:
                sent = bool(
                    reply_message(
                        client,
                        message_id,
                        qyp_completion_fallback_text(label, answer, chat_id, open_id, session_id),
                        f"qyp-remote-result:{message_id}",
                        route_open_id=open_id,
                        route_session_id=session_id,
                    )
                )
        except Exception:
            sent = False
        with REMOTE_INFLIGHT_LOCK:
            REMOTE_INFLIGHT_SESSIONS.discard(session_id)
        return sent

    if not qyp_multi_remote_control_enabled() or qyp_multi_transport is None:
        return False
    pending = qyp_multi_transport.TransportStore().next_event()
    if pending is None:
        return False
    event_id = int(pending["event_id"])
    claimed = qyp_multi_transport.TransportStore().claim_event(event_id, lease_seconds=120)
    if claimed is None:
        return False
    payload = claimed.get("payload", {}) if isinstance(claimed.get("payload"), dict) else {}
    result = payload.get("result", {}) if isinstance(payload.get("result"), dict) else {}
    message_id = str(payload.get("message_id", ""))
    open_id = str(payload.get("open_id", ""))
    session_id = str(payload.get("session_id", ""))
    chat_id = str(payload.get("chat_id", ""))
    request = payload.get("request", {}) if isinstance(payload.get("request"), dict) else {}
    label = str(request.get("label", "")) or session_label(session_id) or "用户端 Codex"
    user_message = str(request.get("text", ""))
    answer = str(result.get("answer", "") or "").strip()
    if not answer:
        status = str(payload.get("status", "failed"))
        error = str(payload.get("error", "") or "").strip()
        if not error and isinstance(result, dict):
            error = str(result.get("error", "") or "").strip()
        if error == "codex-turn-timeout":
            answer = "用户端 Codex 等待超时：本轮没有及时提取到最终回复。"
        else:
            answer = "用户端 Codex 执行失败" + (f"：{error[:180]}" if error else "") if status != "completed" else "用户端 Codex 已完成，但没有提取到可读回复。"
    try:
        sent = send_qyp_completion_card(
            client,
            chat_id,
            open_id,
            session_id,
            label,
            user_message,
            answer,
            f"transport:{payload.get('command_id', event_id)}",
            model=result.get("model", ""),
            effort=result.get("effort", ""),
        )
        if not sent:
            sent = bool(
                reply_message(
                    client,
                    message_id,
                    qyp_completion_fallback_text(label, answer, chat_id, open_id, session_id),
                    f"qyp-remote-result:{payload.get('command_id', event_id)}",
                    route_open_id=open_id,
                    route_session_id=session_id,
                )
            )
    except Exception:
        sent = False
    store = qyp_multi_transport.TransportStore()
    if sent:
        store.complete_event(event_id, status="sent")
    else:
        store.complete_event(event_id, status="failed", error="feishu-reply-failed", retry_after=60)
    return True


def handle_qyp_multi_inbox(client: Any, item: dict[str, Any]) -> bool:
    """Handle one event from a registered multi-user Feishu group."""

    if qyp_multi_feishu is None:
        return False
    message_id = str(item.get("message_id", ""))
    chat_id = str(item.get("chat_id", ""))
    open_id = str(item.get("open_id", ""))
    text = str(item.get("text", "")).strip()
    try:
        dashboard = qyp_multi_feishu.member_dashboard(chat_id, open_id)
    except ValueError:
        sent = reply_message(
            client,
            message_id,
            "你还没有加入这个多人群的白名单，请让管理员登记你的飞书账号。",
            f"qyp-multi-member:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    if str(item.get("message_type", "")) == "file":
        return handle_file_attachment(client, item)

    add_match = GROUP_ADD_COMMAND.fullmatch(text)
    if add_match is not None:
        session_id = str(add_match.group(1)).lower()
        access = str(add_match.group(2) or "write").casefold()
        slot_alias = str(add_match.group(3) or add_match.group(4) or "").casefold() or None
        try:
            explicit_slot = ""
            explicit_target: dict[str, Any] | None = None
            for candidate in ("q1", "q2", "ad"):
                target = qyp_multi_slot_session(dashboard, candidate)
                if isinstance(target, dict) and str(target.get("session_id", "")).casefold() == session_id:
                    explicit_slot = candidate
                    explicit_target = target
                    break
            if explicit_slot:
                imported = {
                    "session_id": session_id,
                    "slot": explicit_slot,
                    "label": str((explicit_target or {}).get("label", "")),
                    "status": str((explicit_target or {}).get("status", "unknown")),
                    "access": str((explicit_target or {}).get("access", "write")),
                    "existing": True,
                }
            else:
                imported = qyp_multi_feishu.add_member_session(
                    chat_id,
                    open_id,
                    session_id,
                    access=access,
                    slot_alias=slot_alias,
                )
            status_labels = {"running": "运行中", "idle": "空闲", "offline": "离线", "unknown": "未知"}
            access_labels = {"read": "只读", "write": "可指导"}
            if imported.get("existing"):
                prefix = "这个 Session 已在群组中，已保持原槽位并更新权限。"
            else:
                prefix = "已将 Session 加入群组。"
            response = (
                f"{prefix}\n"
                f"槽位：/{imported.get('slot', 'q3')}\n"
                f"Session ID：{imported.get('session_id', session_id)}\n"
                f"名称：{imported.get('label') or '未命名 Session'}\n"
                f"状态：{status_labels.get(str(imported.get('status', 'unknown')), '未知')} · "
                f"权限：{access_labels.get(str(imported.get('access', access)), '只读')}\n"
                f"之后发送 /{imported.get('slot', 'q3')} <内容> 即可指导这个 Codex。"
            )
        except ValueError as error:
            response = f"无法加入这个 Session：{error}"
        sent = reply_message(client, message_id, response, f"qyp-multi-add:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    if DASHBOARD_COMMAND.fullmatch(text) or SESSION_LIST_COMMAND.fullmatch(text):
        response = qyp_multi_dashboard_text(dashboard)
        sent = reply_message(client, message_id, response, f"qyp-multi-dashboard:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    if QYP_MULTI_HELP_COMMAND.fullmatch(text):
        sent = reply_qyp_multi_card(
            client,
            item,
            qyp_multi_help_card(),
            f"qyp-multi-help:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    if QYP_MULTI_STATUS_COMMAND.fullmatch(text):
        sent = publish_qyp_multi_status(
            client,
            item,
            qyp_multi_status_card(dashboard),
            f"qyp-multi-status-card:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    # A selected Session is only a target, never an authorization grant.  In
    # remote mode every write must be explicit on the current message so a
    # normal group conversation can never leak into a user's Codex window.
    # Replying to a TLS message is the one ergonomic exception: its persisted
    # route is an explicit target and therefore acts as an implicit /ad.
    remote_control = qyp_multi_remote_control_enabled()
    reply_session_id = str(item.get("target_session_id", "")).strip()
    if not reply_session_id:
        parent_id = str(item.get("parent_id", "")).strip()
        root_id = str(item.get("root_id", "")).strip()
        if parent_id or root_id:
            # The callback and the card-route write can race. Resolve the
            # persisted parent/root route once more at consumption time so a
            # valid Feishu reply is not discarded during that short window.
            reply_session_id = qyp_reply_session(parent_id, root_id)
            if not reply_session_id:
                # Older TLS result messages may predate local route
                # persistence. Recover only an explicit /q1, /q2, or /ad
                # command from the Feishu ancestor chain; never infer from a
                # free-form group message or an unassigned Session.
                reply_session_id = qyp_reply_session_from_feishu(client, item)
    implicit_session_reply = bool(item.get("qyp_reply")) and bool(reply_session_id)
    if reply_session_id and not implicit_session_reply:
        implicit_session_reply = bool(item.get("parent_id") or item.get("root_id"))
    slot_request = parse_slot_command(text)
    remote_write_command = bool(slot_request or TASK_COMMAND.fullmatch(text) or implicit_session_reply)
    if remote_control and not remote_write_command and text.casefold() != "/status":
        if item.get("parent_id") or item.get("root_id"):
            sent = reply_message(
                client,
                message_id,
                "这条回复暂时没有识别到对应的 Codex 会话。请点击完成卡片的“对话”，或使用 /q1、/ad 明确选择目标。",
                f"qyp-multi-unresolved-reply:{message_id}",
            )
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        feishu_direct.remove_inbox(message_id)
        return True

    requested_session: str | None = reply_session_id or None
    slot_control = bool(requested_session)
    slot_name = ""
    if slot_request is not None:
        slot_name, slot_text = slot_request
        slot_target = qyp_multi_slot_session(dashboard, slot_name)
        if slot_target is None:
            sent = reply_message(
                client,
                message_id,
                f"槽位 /{slot_name} 当前没有唯一绑定的共享 Session。",
                f"qyp-multi-slot-missing:{message_id}",
            )
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        slot_session_id = str(slot_target.get("session_id", ""))
        if not slot_text:
            if slot_name == "ad":
                response = (
                    f"/ad 已识别为：{slot_target.get('label', 'automl 管理员 Session')}。\n"
                    "请使用 /ad <内容> 发送给 automl 管理员 Codex。"
                )
            else:
                response = (
                    f"/{slot_name} 已识别为：{slot_target.get('label', '共享 Session')}。\n"
                    f"请使用 /{slot_name} <内容> 发送；不带 /{slot_name} 的普通群消息不会转发。"
                )
            sent = reply_message(client, message_id, response, f"qyp-multi-slot-usage:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        requested_session = slot_session_id
        text = slot_text
        slot_control = True

    if TASK_LIST_COMMAND.fullmatch(text):
        try:
            response = qyp_multi_task_text(qyp_multi_feishu.task_dashboard(chat_id, open_id))
        except ValueError as error:
            response = str(error)
        sent = reply_message(client, message_id, response, f"qyp-multi-tasks:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    task_id: str | None = None
    task_match = TASK_COMMAND.fullmatch(text)
    if task_match:
        task_id = task_match.group(1)
        task_requested_session = task_match.group(2)
        text = task_match.group(3).strip()
        try:
            task = qyp_multi_feishu.shared_task(chat_id, open_id, task_id)
        except ValueError as error:
            sent = reply_message(client, message_id, str(error), f"qyp-multi-task:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent

        task_sessions = list(task.get("sessions", []))
        if task_requested_session:
            requested = task_requested_session.lower()
            matches = [
                session for session in task_sessions
                if str(session.get("session_id", "")).lower() == requested
                or str(session.get("session_id", "")).lower().endswith(requested)
            ]
            if len(matches) != 1:
                sent = reply_message(client, message_id, "该 task 中没有唯一匹配的 Session。", f"qyp-multi-task-session:{message_id}")
                if sent:
                    feishu_direct.remove_inbox(message_id)
                return sent
            requested_session = str(matches[0]["session_id"])
        elif len(task_sessions) == 1:
            requested_session = str(task_sessions[0]["session_id"])
        elif not task_sessions:
            sent = reply_message(client, message_id, "该 task 尚未绑定可共享的 Session。", f"qyp-multi-task-empty:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        else:
            sent = reply_message(client, message_id, "该 task 包含多个 Session，请使用 /task <task_id> --session <session_id> <内容>。", f"qyp-multi-task-select:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
    message_type = str(item.get("message_type", ""))
    if message_type == "file":
        return handle_file_attachment(client, item)
    if message_type not in {"text", "image"} or (message_type == "text" and not text):
        sent = reply_message(client, message_id, "暂不支持这种消息类型，请发送文本、图片或普通文件。", f"qyp-multi-unsupported:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if message_type == "image" and not str(item.get("resource_key", "")):
        sent = reply_message(client, message_id, "没有读取到图片资源，请重新发送原图。", f"qyp-multi-image:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    try:
        selected = qyp_multi_feishu.shared_session(chat_id, open_id, requested_session)
    except ValueError as error:
        sent = reply_message(client, message_id, str(error), f"qyp-multi-session:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    session_id = str(selected.get("session_id", ""))
    automl_request = is_automl_target(selected, slot_name)
    if requested_session and (slot_control or implicit_session_reply or task_id):
        # Save the user's command itself as a route as well as every TLS reply.
        # Feishu clients differ in whether a later quote exposes parent_id or
        # only root_id; either form must resolve to the same Session.
        feishu_direct.save_message_route(message_id, open_id, session_id)
    if text == "/status":
        state = "处理中" if feishu_direct.has_inflight(session_id) else str(selected.get("status", "unknown"))
        remote_runtime = qyp_remote.runtime_for_session(selected) if qyp_remote is not None else None
        if remote_runtime is not None:
            try:
                inspected = qyp_remote.inspect(remote_runtime)
                thread = inspected.get("thread", {}) if isinstance(inspected, dict) else {}
                status = thread.get("status", {}) if isinstance(thread, dict) else {}
                state = str(status.get("type", state)) if isinstance(status, dict) else str(status or state)
            except Exception:
                state = "远程状态不可用"
        sent = qyp_reply_message(
            client,
            item,
            f"{selected.get('label', 'Codex')}：{state}",
            f"qyp-multi-status:{message_id}",
            session_id,
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent

    local_transcript = control_transcript_for(session_id)
    local_runtime = (
        control_runtime(session_id, local_transcript)
        if isinstance(local_transcript, Path)
        else None
    )
    local_window_present = local_transcript is not None and local_runtime is not None
    if remote_control:
        if not remote_write_command:
            feishu_direct.remove_inbox(message_id)
            return True
        if not text:
            usage = "用法：/q1 <发送给 Codex 的内容>。"
            if slot_name == "ad":
                usage = "用法：/ad <发送给 Codex 的内容>，或使用 /q1 <内容>。"
            sent = qyp_reply_message(client, item, usage, f"qyp-ad-usage:{message_id}", session_id)
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if message_type != "text":
            sent = qyp_reply_message(
                client,
                item,
                "公网 Agent 当前先支持文本消息。",
                f"qyp-remote-type:{message_id}",
                session_id,
            )
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        remote_runtime = qyp_remote.runtime_for_session(selected) if qyp_remote is not None else None
        if remote_runtime is not None:
            return handle_qyp_remote_session(
                client,
                item,
                selected,
                text,
                task_id,
                automl_access=automl_request,
            )
        selected_status = str(selected.get("status", "unknown"))
        agent_online = qyp_multi_session_online(session_id)
        if slot_name in {"q1", "q2"} and not local_window_present and agent_online is False:
            response = f"/{slot_name} 对应的本机 Codex 当前未打开，请先在本机打开该 Session，再发送指令。"
            sent = qyp_reply_message(client, item, response, f"qyp-remote-offline:{message_id}", session_id)
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if selected_status not in {"idle", "running"} and not local_window_present and agent_online is False:
            response = "目标用户端 Codex 当前离线，请先在本机打开该 Session，再发送指令。"
            sent = qyp_reply_message(client, item, response, f"qyp-remote-offline:{message_id}", session_id)
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if not local_window_present:
            return handle_qyp_remote_command(
                client,
                item,
                session_id,
                text,
                task_id,
                automl_access=automl_request,
            )

    if is_session_excluded(session_id):
        return False
    transcript = local_transcript or control_transcript_for(session_id)
    if transcript is None:
        sent = qyp_reply_message(
            client,
            item,
            "共享的 Codex 窗口当前不在线。",
            f"qyp-multi-offline:{message_id}",
            session_id,
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    runtime = control_runtime(session_id, transcript)
    if runtime is None:
        sent = qyp_reply_message(
            client,
            item,
            "无法定位共享的 Codex 窗口。",
            f"qyp-multi-route:{message_id}",
            session_id,
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    turn_item = dict(item)
    if message_type == "image":
        try:
            text = image_prompt(download_message_image(client, message_id, str(item.get("resource_key", ""))))
        except (OSError, RuntimeError, ValueError) as error:
            sent = qyp_reply_message(
                client,
                item,
                f"图片读取失败：{error}",
                f"qyp-multi-image-error:{message_id}",
                session_id,
            )
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        turn_item["text"] = text
    try:
        _, claimed = qyp_multi_feishu.claim_group_event(item, session_id, action="write", task_id=task_id)
    except ValueError:
        access = str(selected.get("access", "read"))
        response = "当前 Session 仅共享为只读，只能查看状态，不能指导 Codex。" if access == "read" else "当前用户没有指导权限。"
        sent = qyp_reply_message(client, item, response, f"qyp-multi-readonly:{message_id}", session_id)
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if not claimed:
        feishu_direct.remove_inbox(message_id)
        return True
    if automl_request and not claim_automl_access(client, item, session_id):
        try:
            qyp_multi_feishu.complete_group_event(message_id, status="failed")
        except Exception:
            pass
        return True
    feishu_direct.mark_inflight(turn_item, session_id)
    try:
        deliver_controlled_turn(runtime, session_id, text)
        qyp_multi_feishu.complete_group_event(message_id)
    except Exception:
        try:
            qyp_multi_feishu.complete_group_event(message_id, status="failed")
        except Exception:
            pass
        feishu_direct.rollback_inflight(message_id)
        return False
    label = str(selected.get("label", "共享 Codex")) or "共享 Codex"
    sent = qyp_reply_message(
        client,
        item,
        f"已发送到「{label}」，Codex 完成后会在本群回复；之后直接回复这条 TLS 消息即可继续，"
        "无需 @tls、/ad 或 /q1。",
        f"qyp-multi-accepted:{message_id}",
        session_id,
    )
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def acknowledge_private_delivery(client: Any, message_id: str, label: str) -> bool:
    """Acknowledge an accepted private turn before removing its inbox record."""
    agent_display = "AGY" if "[AGY]" in label else "Claude" if "[Claude]" in label else "Codex"
    try:
        sent = reply_message(
            client,
            message_id,
            f"已发送到「{label}」，{agent_display} 完成后会在这里回复；直接发送下一条消息即可继续。",
            f"private-accepted:{message_id}",
        )
    except Exception as error:
        lark.logger.error(
            "TLS private acceptance reply failed: message_id=%s error=%s",
            message_id,
            type(error).__name__,
        )
        return False
    if sent:
        feishu_direct.remove_inbox(message_id)
    return sent


def handle_inbox(client: Any) -> bool:
    item = feishu_direct.next_inbox()
    if item is None:
        return False
    message_id = str(item["message_id"])
    text = str(item.get("text", ""))
    chat_type = str(item.get("chat_type", ""))
    chat_id = str(item.get("chat_id", ""))
    open_id = str(item["open_id"])
    source = str(item.get("source", ""))
    workspace_message = (
        chat_type == "group"
        and str(item.get("source", "")) == "workspace"
        and feishu_direct.workspace_owner_for_chat(chat_id) == open_id
    )
    if chat_type == "group" and not workspace_message and qyp_multi_group(chat_id) is not None:
        return handle_qyp_multi_inbox(client, item)
    binding = feishu_direct.binding_for(open_id)
    if binding is None:
        if str(item.get("chat_type", "")) == "group":
            feishu_direct.remove_inbox(message_id)
            return True
        match = COMMAND.fullmatch(text)
        if match:
            ok, detail = feishu_direct.bind_user(str(item["open_id"]), match.group(1), str(item.get("chat_type", "")))
            sent = reply_message(client, message_id, f"TLS 已绑定：{detail}" if ok else detail, f"bind:{message_id}:{ok}")
        else:
            sent = reply_message(client, message_id, "TLS 尚未绑定。请私聊机器人发送 /bind <本机配对码>。", f"unbound:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if GPU_STATUS_COMMAND.fullmatch(text):
        summary, jobs = current_gpu_status()
        sent = send_gpu_status_card(client, open_id, summary, jobs, f"gpu-status:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if (chat_type == "p2p" or workspace_message) and AD_COMMAND.fullmatch(text):
        sent = reply_message(
            client,
            message_id,
            "/ad 仅用于 TLS 多人测试群。私人工作台请直接发送指导内容，避免误投到当前本地 Codex。",
            f"private-ad-guard:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if chat_type == "group" and not workspace_message:
        if GROUP_JOIN_COMMAND.fullmatch(text):
            ok, detail = feishu_direct.join_group(str(item["open_id"]), chat_id)
            sent = reply_message(client, message_id, detail, f"group-join:{message_id}:{ok}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if GROUP_LEAVE_COMMAND.fullmatch(text):
            ok, detail = feishu_direct.leave_group(str(item["open_id"]), chat_id)
            sent = reply_message(client, message_id, detail, f"group-leave:{message_id}:{ok}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if SESSION_LIST_COMMAND.fullmatch(text) or SESSION_ACTION_COMMAND.fullmatch(text) or SESSION_ADD_COMMAND.fullmatch(text):
            sent = reply_message(client, message_id, "请私聊 TLS 查看和切换自己的 Codex 会话。", f"private-command:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        session_id = feishu_direct.group_session(str(item["open_id"]), chat_id)
        if not session_id:
            sent = reply_message(client, message_id, "请先发送 @tls /join，将你私聊中的当前会话加入本群。", f"group-unjoined:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
    else:
        target_session_id = str(item.get("target_session_id", ""))
        session_id = target_session_id if item.get("route_frozen") else target_session_id or str(binding.get("session_id", ""))
        if target_session_id and feishu_direct.owner_for_session(target_session_id) != str(item["open_id"]):
            feishu_direct.remove_inbox(message_id)
            send_direct_message(client, str(item["open_id"]), "回复失败：该 Codex 会话已不属于你。", f"lost-owner:{message_id}")
            return True
        if target_session_id and item.get("route_source") != "active_at_enqueue" and not feishu_direct.activate_session_for_user(open_id, target_session_id):
            feishu_direct.remove_inbox(message_id)
            send_direct_message(client, open_id, "回复失败：该 Codex 会话当前不可用。", f"lost-session:{message_id}")
            return True
        previous_delivery = feishu_direct.private_delivery_for_message(message_id)
        if previous_delivery.get("delivery_state") in {"dispatching", "uncertain"}:
            feishu_direct.update_private_delivery(message_id, "uncertain")
            sent = reply_message(client, message_id, "这条消息的投递结果待核对，已暂停自动重发，避免重复执行。", f"private-uncertain:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if previous_delivery:
            prev_transcript = control_transcript_for(session_id)
            if prev_transcript is not None and multi_agent_adapter.detect_transcript_agent(prev_transcript) != "codex":
                label = tmux_label(session_id, prev_transcript)
            else:
                label = session_label(session_id) or "Codex 对话"
            return acknowledge_private_delivery(client, message_id, label)
        if source != "card_reply" and DASHBOARD_COMMAND.fullmatch(text):
            shown, pinned = present_personal_dashboard(client, open_id)
            if shown and pinned:
                response = "TLS 控制台已显示并置顶，状态会自动更新。"
            elif shown:
                response = "TLS 控制台已显示，但自动置顶权限尚未生效。请开通 Pin 写入权限并发布应用版本。"
            else:
                response = "当前没有可显示的终端 Codex 会话。"
            sent = reply_message(client, message_id, response, f"dashboard:{message_id}:{shown}:{pinned}")
            if shown or sent:
                feishu_direct.remove_inbox(message_id)
            return shown or sent
        if source != "card_reply" and OPEN_WORKSPACE_COMMAND.fullmatch(text):
            # Explicitly opening the private workspace bypasses the periodic
            # creation throttle, while present_personal_dashboard remains
            # idempotent for an already-created workspace.
            shown, pinned = present_personal_dashboard(client, open_id, force_open=True)
            workspace = feishu_direct.workspace_for(open_id)
            records = personal_session_records(open_id)
            if shown and pinned:
                response = "TLS 私聊工作台已重新打开并置顶，直接发送内容即可继续当前 Codex。"
            elif shown:
                response = "TLS 私聊工作台已重新打开，但暂时无法自动置顶；直接发送内容即可继续当前 Codex。"
            elif workspace.get("chat_id") and not records:
                response = "TLS 私聊工作台已存在，但当前没有发现在线 Codex Session；请重新打开本机 Codex 窗口后再发送 /open。"
            else:
                response = "TLS 私聊工作台暂时无法打开；请确认本机 Agent 和 Codex 窗口在线后再发送 /open。"
            sent = reply_message(client, message_id, response, f"open-workspace:{message_id}:{shown}:{pinned}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        snapshot_match = TERMINAL_SNAPSHOT_COMMAND.fullmatch(text)
        if snapshot_match is not None:
            requested_limit = int(snapshot_match.group(1) or "5")
            return handle_terminal_snapshot(client, item, session_id, requested_limit)
        if source != "card_reply":
            command_result = handle_session_command(client, item, binding)
            if command_result is not None:
                return command_result
        if item.get("route_frozen") and (item.get("route_error") or not target_session_id):
            sent = reply_message(client, message_id, "这条消息入队时没有确认目标窗口，因此没有投递。请选择目标窗口后重新发送。", f"private-unresolved:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        if (
            source == "workspace"
            and not target_session_id
            and text != "/status"
            and feishu_direct.explicit_session_selection_required(open_id)
        ):
            sent = reply_message(
                client,
                message_id,
                "为避免消息误发到其他 Codex，当前路由已暂停。请先发送 /sessions，再发送 /use 序号确认窗口。",
                f"workspace-route-locked:{message_id}",
            )
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
    if str(item.get("source", "")) != "card_reply" and text == "/status":
        label = "TLS" if chat_type == "group" else session_label(session_id) or "Codex 对话"
        state = "处理中" if feishu_direct.has_inflight(session_id) else "空闲"
        sent = reply_message(client, message_id, f"{label}：{state}", f"status:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    message_type = str(item.get("message_type", ""))
    if message_type == "file":
        return handle_file_attachment(client, item)
    if message_type not in {"text", "image"} or (message_type == "text" and not text):
        sent = reply_message(client, message_id, "暂不支持这种消息类型，请发送文本、图片或普通文件。", f"unsupported:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if message_type == "image" and not str(item.get("resource_key", "")):
        sent = reply_message(client, message_id, "没有读取到图片资源，请重新发送原图。", f"missing-image:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    label = session_label(session_id) or "Codex 对话"
    if is_session_excluded(session_id):
        sent = reply_message(
            client,
            message_id,
            f"「{label}」当前不可控制，请先重新打开该 Codex 窗口。",
            f"private-excluded:{message_id}",
        )
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    transcript = control_transcript_for(session_id)
    if transcript is None:
        sent = reply_message(client, message_id, "绑定的 Codex 窗口当前不在线。", f"offline:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    runtime = control_runtime(session_id, transcript)
    if runtime is None:
        sent = reply_message(client, message_id, "无法定位绑定的 Codex 窗口。", f"route:{message_id}")
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    if multi_agent_adapter.detect_transcript_agent(transcript) != "codex":
        label = tmux_label(session_id, transcript, runtime)
    if runtime.get("cursor_socket") and cursor_model_switch_inflight(session_id):
        # Keep the durable inbox item untouched. The processor loop retries it
        # after the resumed TUI has rebound to the original terminal.
        return False
    turn_item = dict(item)
    if message_type == "image":
        try:
            text = image_prompt(download_message_image(client, message_id, str(item.get("resource_key", ""))))
        except (OSError, RuntimeError, ValueError) as error:
            sent = reply_message(client, message_id, f"图片读取失败：{error}", f"image-error:{message_id}")
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        turn_item["text"] = text
    freeform_mode = feishu_direct.question_freeform_session(open_id, session_id)
    question_pending = source != "card_reply" and bool(freeform_mode) and request_user_input_pending(transcript)
    if freeform_mode and not question_pending:
        feishu_direct.clear_question_freeform_session(session_id)
        freeform_mode = {}
    if question_pending and not bool(freeform_mode.get("prepared")):
        if not prepare_question_freeform(runtime):
            sent = reply_message(
                client,
                message_id,
                f"发送失败：无法把「{label}」切换到文字输入，请保持 Codex 问题窗口打开后重试。",
                f"private-question-input-failed:{message_id}",
            )
            if sent:
                feishu_direct.remove_inbox(message_id)
            return sent
        feishu_direct.save_question_freeform_session(open_id, session_id, prepared=True)
    if not feishu_direct.claim_private_delivery(turn_item, session_id):
        return False
    try:
        deliver_controlled_turn(runtime, session_id, text)
    except Exception:
        feishu_direct.update_private_delivery(message_id, "uncertain")
        try:
            sent = reply_message(
                client,
                message_id,
                f"向「{label}」投递时连接异常，结果待核对；已暂停自动重发，避免重复执行。",
                f"private-send-failed:{message_id}",
            )
        except Exception:
            return False
        if sent:
            feishu_direct.remove_inbox(message_id)
        return sent
    feishu_direct.update_private_delivery(message_id, "sent")
    if question_pending:
        feishu_direct.save_question_freeform_session(open_id, session_id, prepared=False)
    return acknowledge_private_delivery(client, message_id, label)


def handle_replies(client: Any) -> bool:
    pending = feishu_direct.next_reply()
    if pending is None:
        return False
    message_id = str(pending["message_id"])
    answer = str(pending.get("answer", "")) or "Codex 已完成，但没有提取到可读回复。"
    if str(pending.get("chat_type", "")) == "p2p" or str(pending.get("source", "")) == "workspace":
        event_key = f"turn:{message_id}"
        if not send_completion_card(
            client,
            str(pending["open_id"]),
            str(pending["session_id"]),
            session_label(str(pending["session_id"])) or "Codex 对话",
            str(pending.get("user_message", "")),
            answer,
            event_key,
        ):
            return False
    elif str(pending.get("source", "")) == "qyp_multi":
        event_key = f"qyp-turn:{message_id}"
        sent = send_qyp_completion_card(
            client,
            str(pending.get("chat_id", "")),
            str(pending.get("open_id", "")),
            str(pending.get("session_id", "")),
            session_label(str(pending.get("session_id", ""))) or "Codex 对话",
            str(pending.get("user_message", "")),
            answer,
            event_key,
        )
        if not sent:
            sent = reply_message(
                client,
                message_id,
                qyp_completion_fallback_text(
                    session_label(str(pending.get("session_id", ""))) or "Codex 对话",
                    answer,
                    str(pending.get("chat_id", "")),
                    str(pending.get("open_id", "")),
                    str(pending.get("session_id", "")),
                ),
                f"qyp-answer:{message_id}",
                route_open_id=str(pending.get("open_id", "")),
                route_session_id=str(pending.get("session_id", "")),
            )
        if not sent:
            return False
    elif not reply_message(client, message_id, answer, f"answer:{message_id}:{answer}"):
        return False
    feishu_direct.mark_replied(message_id)
    return True


def handle_notifications(client: Any) -> bool:
    pending = feishu_direct.next_notification()
    if pending is None:
        return False
    event_key = str(pending["event_key"])
    conversation = str(pending.get("conversation", "")) or "Codex 对话"
    user_message = str(pending.get("user_message", "")) or "未提取到本轮原始消息。"
    answer = str(pending.get("answer", "")) or "本轮已经结束，但没有提取到可读回复。"
    kind = str(pending.get("kind", "completion"))
    if kind == "question":
        questions = pending.get("questions")
        sent = isinstance(questions, list) and send_question_card(
            client,
            str(pending["open_id"]),
            str(pending["session_id"]),
            conversation,
            str(pending.get("plan", "")) or answer,
            questions,
            event_key,
        )
    elif kind == "gpu":
        jobs = pending.get("jobs")
        sent = send_gpu_status_card(
            client,
            str(pending["open_id"]),
            answer,
            jobs if isinstance(jobs, list) else [],
            event_key,
        )
    else:
        sent = send_completion_card(
            client,
            str(pending["open_id"]),
            str(pending["session_id"]),
            conversation,
            user_message,
            answer,
            event_key,
        )
    if not sent:
        return False
    feishu_direct.mark_notification_sent(event_key)
    return True


def handle_qyp_task_deliveries(client: Any) -> bool:
    """Deliver one durable qyp task event to its subscribed Feishu user."""

    if qyp_multi_feishu is None:
        return False
    pending = qyp_multi_feishu.next_task_event_delivery()
    if pending is None:
        return False
    delivery_id = int(pending["delivery_id"])
    claimed = qyp_multi_feishu.claim_task_event_delivery(delivery_id, lease_seconds=120)
    if claimed is None:
        return False
    detail = qyp_multi_feishu.task_event_delivery(delivery_id)
    payload = detail.get("payload", {}) if isinstance(detail.get("payload"), dict) else {}
    summary = str(payload.get("summary") or payload.get("reason") or payload.get("status") or "事件已记录")
    message = (
        "TLS 任务通知\n"
        f"任务：{detail.get('task_name') or detail.get('task_id')}\n"
        f"事件：{detail.get('event_type', 'unknown')}\n"
        f"会话：{detail.get('session_label') or '未命名 Session'}\n"
        f"摘要：{summary[:1200]}"
    )
    recipient = str(detail.get("recipient_open_id", ""))
    try:
        sent = bool(send_direct_message(client, recipient, message, f"qyp-task-delivery:{delivery_id}"))
    except Exception as error:
        sent = False
        error_text = type(error).__name__
    else:
        error_text = "Feishu API 返回失败"
    if sent:
        qyp_multi_feishu.complete_task_event_delivery(delivery_id, status="sent")
    else:
        qyp_multi_feishu.complete_task_event_delivery(
            delivery_id,
            status="failed",
            error=error_text,
            retry_after=60,
        )
    return True


def processor_loop(client: Any, stop: threading.Event) -> None:
    next_card_upgrade = 0.0
    while not stop.is_set():
        try:
            progressed = (
                handle_dashboard_requests(client)
                or handle_qyp_agent_events(client)
                or handle_qyp_task_deliveries(client)
                or handle_notifications(client)
                or handle_replies(client)
                or handle_inbox(client)
            )
            if time.monotonic() >= next_card_upgrade:
                if FEISHU_CARD_SCHEMA != "1.0":
                    progressed = upgrade_legacy_reply_card(client) or progressed
                next_card_upgrade = time.monotonic() + 1.0
        except Exception as error:
            lark.logger.error("TLS Feishu processing failed: %s", type(error).__name__)
            progressed = False
        stop.wait(0.1 if progressed else 0.5)


def selection_callback_payload(data: P2CardActionTrigger) -> dict[str, Any] | None:
    """Retain routing identifiers only, never SDK tokens or submitted text."""
    event = getattr(data, 'event', None)
    action = getattr(event, 'action', None)
    value = getattr(action, 'value', None)
    if not isinstance(value, dict) or value.get('action') not in {
        'notification_select', 'question_freeform', 'qyp_notification_select'
    }:
        return None
    route_value = {'action': value['action']}
    session = value.get('session')
    if isinstance(session, str) and re.fullmatch(r'[0-9a-f]{12}', session):
        route_value['session'] = session
    return {'header': {'event_id': str(getattr(getattr(data, 'header', None), 'event_id', '') or '')},
            'event': {'operator': {'open_id': str(getattr(getattr(event, 'operator', None), 'open_id', '') or '')},
                      'context': {'open_message_id': str(getattr(getattr(event, 'context', None), 'open_message_id', '') or '')},
                      'action': {'value': route_value}}}


def dispatch_card_callback(client: Any, data: P2CardActionTrigger, callbacks: Any) -> P2CardActionTriggerResponse:
    payload = selection_callback_payload(data)
    if payload is None:
        return handle_card_action(client, data)
    action = payload["event"]["action"]["value"]["action"]
    if action in {"notification_select", "question_freeform"}:
        open_id = payload["event"]["operator"]["open_id"]
        message_id = payload["event"]["context"]["open_message_id"]
        value = payload["event"]["action"]["value"]
        route = feishu_direct.reply_card_for(message_id) or feishu_direct.message_route_for(message_id)
        session_token = str(value.get("session", ""))
        has_token = bool(re.fullmatch(r"[0-9a-f]{12}", session_token))
        session_id = str(route.get("session_id", ""))
        if (
            (not session_id and not has_token)
            or (session_id and route.get("open_id") != open_id)
            or (session_id and feishu_direct.owner_for_session(session_id) != open_id)
            or (session_id and is_session_excluded(session_id))
        ):
            feishu_direct.require_explicit_session_selection(
                open_id, source_message_id=message_id, reason="card_route_unresolved"
            )
            return card_action_response(
                "error",
                "无法验证这张卡片对应的 Codex 窗口；没有切换会话。工作台路由已暂停，请发送 /sessions 后用 /use 序号明确选择。",
            )
        feishu_direct.require_explicit_session_selection(
            open_id, source_message_id=message_id, reason="card_selection_pending"
        )
    started = time.monotonic()
    try:
        callbacks.enqueue(payload)
    except Exception as error:
        lark.logger.error('TLS selection enqueue failed: error=%s', type(error).__name__)
        if action == "notification_select":
            return card_action_response(
                "error",
                "窗口切换未能提交；路由仍处于暂停状态。请发送 /sessions 后用 /use 序号选择。",
            )
        return card_action_response()  # Shared-session callbacks never emit a popup.
    lark.logger.info('TLS selection persisted: event_id=%s ack_ms=%.1f',
                     payload['header']['event_id'], 1000 * (time.monotonic() - started))
    return card_action_response()  # Status is rendered only on the original card.


def selection_callback_worker(client: Any, callbacks: Any, stop: threading.Event) -> None:
    def apply(payload):
        response = handle_card_action(client, P2CardActionTrigger(payload))
        result = json.loads(lark.JSON.marshal(response))
        message_id = payload['event']['context']['open_message_id']
        action = str(payload['event']['action']['value'].get('action', ''))
        if action in {"notification_select", "question_freeform"}:
            open_id = payload['event']['operator']['open_id']
            route = completion_card_route(open_id, message_id, payload['event']['action']['value'])
            result["_tls_route_session_id"] = str(route.get("session_id", ""))
            result["_tls_route_open_id"] = open_id
        if not result.get('card'):
            saved = feishu_direct.reply_card_for(message_id)
            # Rebuild only the original card, never send a new chat message.
            status = str(result.get('toast', {}).get('content', '') or '已选择，可继续发送消息。')
            if saved.get('source') == 'qyp_multi' and result.get('toast', {}).get('type') != 'error':
                card = qyp_completion_card_action_update(message_id, status)
            elif saved.get('open_id') == payload['event']['operator']['open_id']:
                card = completion_card_action_update(message_id, status)
            else:
                card = None
            if card is not None:
                result['card'] = {'type': 'raw', 'data': card}
        return result

    def publish(payload, result):
        card = result.get('card', {}).get('data')
        message_id = payload['event']['context']['open_message_id']
        action = str(payload['event']['action']['value'].get('action', ''))
        owner = payload['event']['operator']['open_id']
        session_id = str(result.get("_tls_route_session_id", ""))
        success = str(result.get("toast", {}).get("type", "success")) != "error"
        published = False
        if isinstance(card, dict):
            try:
                published = patch_interactive_message(client, message_id, card)
            except Exception:
                published = False
        if not published and action in {"notification_select", "question_freeform"}:
            text = str(result.get("toast", {}).get("content", "") or "会话选择未完成，请检查当前路由状态。")
            try:
                published = reply_message(
                    client,
                    message_id,
                    text,
                    f"tls-selection-result:{payload['header']['event_id']}",
                    route_open_id=owner if success else "",
                    route_session_id=session_id if success else "",
                )
            except Exception:
                published = False
        if action in {"notification_select", "question_freeform"}:
            if published and success and session_id:
                if feishu_direct.confirm_explicit_session_selection(owner, session_id, message_id):
                    return True
            feishu_direct.rollback_explicit_session_selection(owner, message_id)
            if not published:
                lark.logger.warning('TLS selection result could not be delivered: event_id=%s', payload['header']['event_id'])
            return published
        if not published:
            lark.logger.warning('TLS selection produced no card update: event_id=%s', payload['header']['event_id'])
        return published

    while not stop.is_set():
        try:
            worked = callbacks.process_one(apply, publish)
        except Exception as error:
            lark.logger.error('TLS selection worker failed: error=%s', type(error).__name__)
            worked = False
        if not worked:
            callbacks.ready.wait(0.25)
            callbacks.ready.clear()


def run_ingress(config: dict[str, str]) -> int:
    if not config.get("FEISHU_APP_ID") or not config.get("FEISHU_APP_SECRET"):
        raise SystemExit("FEISHU_APP_ID/FEISHU_APP_SECRET are required")
    feishu_direct.pairing_code()
    feishu_direct.freeze_legacy_private_inbox()
    api_client = lark.Client.builder().app_id(config["FEISHU_APP_ID"]).app_secret(config["FEISHU_APP_SECRET"]).build()

    callbacks = CallbackQueue(feishu_direct.state_dir() / "card_callbacks.sqlite3")

    def receive(data: P2ImMessageReceiveV1) -> None:
        event = getattr(data, "event", None)
        sender = getattr(event, "sender", None)
        message = getattr(event, "message", None)
        sender_type = str(getattr(sender, "sender_type", "") or "")
        message_id = str(getattr(message, "message_id", "") or "")
        chat_type = str(getattr(message, "chat_type", "") or "")
        message_type = str(getattr(message, "message_type", "") or "")
        if os.environ.get("TLS_FILE_COLLECTOR_ONLY", "0").strip() == "1" and message_type != "file":
            return
        try:
            item = event_message(data)
            if item is None:
                if sender_type == "user" and chat_type in {"p2p", "private"}:
                    lark.logger.warning(
                        "TLS Feishu private event ignored: message_id=%s chat_type=%s message_type=%s",
                        message_id,
                        chat_type,
                        message_type,
                    )
                return
            if not feishu_direct.enqueue_message(item):
                lark.logger.warning(
                    "TLS Feishu event not queued: message_id=%s chat_type=%s message_type=%s",
                    message_id,
                    chat_type,
                    message_type,
                )
        except Exception as error:
            lark.logger.error(
                "TLS Feishu event rejected: message_id=%s chat_type=%s message_type=%s error=%s",
                message_id,
                chat_type,
                message_type,
                type(error).__name__,
            )

    def card_action(data: P2CardActionTrigger) -> P2CardActionTriggerResponse:
        if selection_callback_payload(data) is not None:
            return dispatch_card_callback(api_client, data, callbacks)
        event = getattr(data, "event", None)
        action = getattr(event, "action", None)
        context = getattr(event, "context", None)
        header = getattr(data, "header", None)
        action_value = getattr(action, "value", None)
        command = str(action_value.get("action", "")) if isinstance(action_value, dict) else ""
        if getattr(action, "name", "") in {"reply_send", "dashboard_reply_send"}:
            command = str(getattr(action, "name", ""))
        message_id = str(getattr(context, "open_message_id", "") or "")
        event_id = str(getattr(header, "event_id", "") or "")
        try:
            response = handle_card_action(api_client, data)
            toast = getattr(response, "toast", None)
            toast_type = str(getattr(toast, "type", "") or "")
            feishu_direct.record_delivery_attempt(
                "card_action",
                toast_type != "error",
                target=message_id,
                target_type="card_message",
                message_id=event_id,
                api_message=f"{command}:{toast_type or 'ok'}",
            )
            return response
        except Exception as error:
            feishu_direct.record_delivery_attempt(
                "card_action",
                False,
                target=message_id,
                target_type="card_message",
                message_id=event_id,
                api_message=command,
                error=type(error).__name__,
            )
            lark.logger.error(
                "TLS Feishu card action failed: command=%s message_id=%s event_id=%s error=%s",
                command or "unknown",
                message_id or "unknown",
                event_id or "unknown",
                type(error).__name__,
            )
            return card_action_response("error", "操作失败，请稍后重试。")

    handler = (
        EventDispatcherHandler.builder("", "")
        .register_p2_im_message_receive_v1(receive)
        .register_p2_card_action_trigger(card_action)
        .build()
    )
    stop = threading.Event()
    processor = threading.Thread(target=processor_loop, args=(api_client, stop), daemon=True)
    processor.start()
    threading.Thread(target=selection_callback_worker, args=(api_client, callbacks, stop),
                     name="tls-selection-callbacks", daemon=True).start()
    ws_client = lark.ws.Client(config["FEISHU_APP_ID"], config["FEISHU_APP_SECRET"], event_handler=handler)
    ws_client.start()
    return 0


def main() -> int:
    config = load_config()
    if not config.get("FEISHU_APP_ID") or not config.get("FEISHU_APP_SECRET"):
        raise SystemExit("FEISHU_APP_ID/FEISHU_APP_SECRET are required")
    with ingress_guard(config["FEISHU_APP_ID"], feishu_direct.state_dir()):
        return run_ingress(config)


if __name__ == "__main__":
    raise SystemExit(main())

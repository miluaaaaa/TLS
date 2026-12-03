#!/usr/bin/env python3
"""Antigravity (agy) PreToolUse/PostToolUse hook to alert Feishu when waiting on user choice/approval."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

STATE_DIR = Path("/tmp/agy_approval_watch")
CMD_WAIT_SECONDS = int(os.environ.get("AGY_APPROVAL_ALERT_SECONDS", "60"))
ASK_WAIT_SECONDS = int(os.environ.get("AGY_QUESTION_ALERT_SECONDS", "15"))


def _safe(val: str) -> str:
    return "".join(ch for ch in val if ch.isalnum() or ch in "-_") or "default"


def _state_file(conv_id: str, call_id: str) -> Path:
    return STATE_DIR / f"{_safe(conv_id)}__{_safe(call_id)}.json"


def _extract_tool_info(payload: dict) -> tuple[str, str, dict]:
    tool_call = payload.get("toolCall") or payload.get("tool_call") or {}
    if not isinstance(tool_call, dict):
        tool_call = {}
    tool_name = str(
        tool_call.get("name")
        or payload.get("toolName")
        or payload.get("tool_name")
        or "run_command"
    ).strip()
    call_id = str(
        tool_call.get("id")
        or payload.get("toolCallId")
        or payload.get("tool_call_id")
        or "single"
    ).strip()
    tool_input = (
        tool_call.get("args")
        or tool_call.get("arguments")
        or tool_call.get("input")
        or payload.get("toolInput")
        or payload.get("tool_input")
        or {}
    )
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except Exception:
            tool_input = {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    return tool_name, call_id, tool_input


def _build_preview(tool_name: str, tool_input: dict) -> str:
    if tool_name == "ask_question":
        questions = tool_input.get("questions") or []
        if isinstance(questions, list) and questions and isinstance(questions[0], dict):
            q = str(questions[0].get("question") or "").strip()
            if q:
                return " ".join(q.split())[:120]
        return "待回答选择题"
    cmd = str(
        tool_input.get("CommandLine")
        or tool_input.get("command")
        or tool_input.get("toolSummary")
        or tool_name
    ).strip()
    return " ".join(cmd.split())[:120]


def _run_watcher(conv_id: str, call_id: str, token: str, wait_sec: int, tool_name: str, preview: str) -> int:
    time.sleep(wait_sec)
    sf = _state_file(conv_id, call_id)
    if not sf.exists():
        return 0
    try:
        data = json.loads(sf.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if data.get("token") != token:
        return 0

    short_id = conv_id[:8] if conv_id else "session"
    if tool_name == "ask_question":
        title = "等待回答选择题"
        reason = f"⚠️ agy 有待确认的选择题（已停留 {wait_sec}s），请回终端选择：\n{preview}"
    else:
        title = "等待命令审批"
        reason = f"⚠️ agy 等待命令审批或执行已超 {wait_sec}s，请回终端确认：\n`{preview}`"

    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import feishu_direct  # type: ignore

        event_key = f"agy-approval:{short_id}:{token[:12]}"
        ok = feishu_direct.queue_owner_notification(
            session_id=conv_id,
            conversation=f"agy:{short_id}",
            user_message=title,
            answer=reason,
            event_key=event_key,
        )
        if not ok:
            with feishu_direct.locked_state() as state:
                users = state.get("users") or {}
                owner_id = next(iter(users.keys()), "") if isinstance(users, dict) else ""
                if owner_id:
                    notifications = state.setdefault("notifications", [])
                    notifications.append(
                        {
                            "event_key": event_key[:512],
                            "open_id": owner_id,
                            "session_id": conv_id,
                            "conversation": f"agy:{short_id}"[:80],
                            "user_message": title,
                            "answer": reason[:2500],
                            "kind": "completion",
                            "status": "pending",
                            "created_at": int(time.time()),
                        }
                    )
                    del notifications[:-500]
    except Exception:
        pass
    return 0


def main() -> int:
    if len(sys.argv) >= 8 and sys.argv[1] == "--watch":
        return _run_watcher(
            sys.argv[2],
            sys.argv[3],
            sys.argv[4],
            int(sys.argv[5]),
            sys.argv[6],
            sys.argv[7],
        )

    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}

    event = str(payload.get("hookEventName") or payload.get("event") or "").strip()
    conv_id = str(
        payload.get("conversationId")
        or payload.get("session_id")
        or payload.get("sessionId")
        or "default"
    ).strip()
    tool_name, call_id, tool_input = _extract_tool_info(payload)

    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        if event == "PreToolUse":
            preview = _build_preview(tool_name, tool_input)
            wait_sec = ASK_WAIT_SECONDS if tool_name == "ask_question" else CMD_WAIT_SECONDS
            token = uuid.uuid4().hex
            sf = _state_file(conv_id, call_id)
            sf.write_text(
                json.dumps({"token": token, "tool": tool_name, "preview": preview, "ts": time.time()}),
                encoding="utf-8",
            )
            subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--watch",
                    conv_id,
                    call_id,
                    token,
                    str(wait_sec),
                    tool_name,
                    preview,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        elif event == "PostToolUse":
            _state_file(conv_id, call_id).unlink(missing_ok=True)
        elif event == "Stop":
            prefix = f"{_safe(conv_id)}__"
            for f in STATE_DIR.glob(f"{prefix}*.json"):
                f.unlink(missing_ok=True)
    except Exception:
        pass

    if event in {"PreToolUse", "PostToolUse", "Stop"}:
        print(json.dumps({"decision": "allow"}))
    else:
        print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

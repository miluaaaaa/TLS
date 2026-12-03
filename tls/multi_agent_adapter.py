#!/usr/bin/env python3
"""Multi-agent (Antigravity / Claude Code) adapters for TLS session watching and Feishu routing."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any


SESSION_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
AGY_FD_RE = re.compile(r"antigravity(?:-cli|-ide)?/brain/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)", re.IGNORECASE)
CLAUDE_FD_RE = re.compile(r"\.claude/projects/[^/]+/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl$", re.IGNORECASE)
USER_REQUEST_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
CONTROLLER_TMUX = re.compile(r"(?:^|[-_])(?:TCX|OMX)[A-Za-z0-9]*$", re.IGNORECASE)
SHELL_NAMES = {"bash", "dash", "fish", "nu", "pwsh", "sh", "zsh"}

DEFAULT_STATE_DIR = Path.home() / ".local/state/tls/codex-session-watch"
REGISTRY_FILENAME = "agent-sessions.json"
REGISTRY_VERSION = 1
STALE_SECONDS = 7 * 86400

AGENT_PREFIXES = {
    "agy": "[AGY]",
    "claude": "[Claude]",
}


def state_dir() -> Path:
    return Path(os.environ.get("TLS_CODEX_SESSION_STATE_DIR", str(DEFAULT_STATE_DIR)))


def agy_brain_root() -> Path:
    return Path(os.environ.get("TLS_AGY_BRAIN_ROOT", str(Path.home() / ".gemini/antigravity-cli/brain")))


def claude_projects_root() -> Path:
    return Path(os.environ.get("TLS_CLAUDE_PROJECTS_ROOT", str(Path.home() / ".claude/projects")))


def registry_path() -> Path:
    return state_dir() / REGISTRY_FILENAME


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _atomic_json(path: Path, payload: object) -> None:
    _ensure_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_agent_sessions() -> dict[str, dict[str, Any]]:
    path = registry_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict) or payload.get("version") != REGISTRY_VERSION:
        return {}
    sessions = payload.get("sessions")
    if not isinstance(sessions, dict):
        return {}
    return {str(k).lower(): dict(v) for k, v in sessions.items() if isinstance(v, dict)}


def register_agent_session(
    *,
    agent: str,
    session_id: str,
    transcript: str = "",
    pid: int = 0,
    start_time: str = "",
    tty: str = "",
    shell_pid: int = 0,
    backend: str = "terminal",
    terminal_name: str = "",
    cwd: str = "",
    model: str = "",
) -> bool:
    agent = agent.strip().lower()
    session_id = session_id.strip().lower()
    if agent not in {"agy", "claude"} or not session_id:
        return False
    directory = state_dir()
    _ensure_dir(directory)
    lock_path = directory / "agent-sessions.lock"
    now = int(time.time())
    with lock_path.open("a+", encoding="utf-8") as lock_handle:
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        try:
            sessions = load_agent_sessions()
            cutoff = now - STALE_SECONDS
            sessions = {
                sid: rec
                for sid, rec in sessions.items()
                if int(rec.get("updated_at", 0) or 0) >= cutoff
            }
            existing = sessions.get(session_id, {})
            updated = {
                "agent": agent,
                "session_id": session_id,
                "transcript": transcript or str(existing.get("transcript", "")),
                "pid": int(pid or existing.get("pid", 0) or 0),
                "start_time": start_time or str(existing.get("start_time", "")),
                "tty": tty or str(existing.get("tty", "")),
                "shell_pid": int(shell_pid or existing.get("shell_pid", 0) or 0),
                "backend": backend or str(existing.get("backend", "terminal")),
                "terminal_name": terminal_name or str(existing.get("terminal_name", "")),
                "cwd": cwd or str(existing.get("cwd", "")),
                "model": model or str(existing.get("model", "")),
                "updated_at": now,
            }
            sessions[session_id] = updated
            _atomic_json(registry_path(), {"version": REGISTRY_VERSION, "sessions": sessions})
            return True
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def agent_prefix(agent: str) -> str:
    return AGENT_PREFIXES.get(str(agent or "").strip().lower(), "")


def format_conversation_label(base: str, agent: str) -> str:
    prefix = agent_prefix(agent)
    text = str(base or "").strip()
    if not prefix:
        return text
    if text.casefold().startswith(prefix.casefold()):
        return text
    return f"{prefix} {text}" if text else prefix


def detect_transcript_agent(path: Path | str | None) -> str:
    if path is None:
        return "codex"
    text = str(path)
    if "/antigravity" in text and Path(text).name in {"transcript.jsonl", "transcript_full.jsonl"}:
        return "agy"
    if "/.claude/projects/" in text and text.endswith(".jsonl"):
        return "claude"
    if "rollout-" in Path(text).name:
        return "codex"
    # Fallback: sniff first few JSON lines if path is in a temp/test directory.
    try:
        p = Path(text)
        if not p.is_file():
            return "codex"
        with p.open("rb") as handle:
            for _ in range(10):
                raw = handle.readline()
                if not raw:
                    break
                try:
                    rec = json.loads(raw.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                if "step_index" in rec and rec.get("type") in {
                    "USER_INPUT",
                    "PLANNER_RESPONSE",
                    "SYSTEM_MESSAGE",
                    "GENERIC",
                }:
                    return "agy"
                if "sessionId" in rec and rec.get("type") in {
                    "queue-operation",
                    "user",
                    "assistant",
                    "attachment",
                    "api-request",
                }:
                    return "claude"
                if rec.get("type") in {"session_meta", "event_msg", "response_item", "turn_context"}:
                    return "codex"
    except OSError:
        pass
    return "codex"


def extra_transcript_for(session_id: str) -> Path | None:
    sid = str(session_id or "").strip().lower()
    if not sid:
        return None
    sessions = load_agent_sessions()
    rec = sessions.get(sid)
    if isinstance(rec, dict):
        raw_path = str(rec.get("transcript", ""))
        if raw_path:
            candidate = Path(raw_path)
            if candidate.is_file():
                return candidate
    agy_path = agy_brain_root() / sid / ".system_generated" / "logs" / "transcript.jsonl"
    if agy_path.is_file():
        return agy_path
    claude_root = claude_projects_root()
    if claude_root.is_dir():
        try:
            for candidate in claude_root.glob(f"*/{sid}.jsonl"):
                if candidate.is_file():
                    return candidate
        except OSError:
            pass
    return None


def _proc_value(pid: int, name: str) -> bytes:
    try:
        return (Path("/proc") / str(pid) / name).read_bytes()
    except OSError:
        return b""


def _owned_process(pid: int) -> bool:
    try:
        return (Path("/proc") / str(pid)).stat().st_uid == os.getuid()
    except OSError:
        return False


def _process_start_time(pid: int) -> str:
    try:
        suffix = (Path("/proc") / str(pid) / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return ""
    return suffix[19] if len(suffix) > 19 else ""


def _terminal_shell_pid(pid: int, parents: dict[int, int]) -> int:
    current = pid
    fallback = 0
    for _ in range(12):
        parent = parents.get(current, 0)
        if parent <= 1:
            return fallback
        if b"--type=ptyHost" in _proc_value(parent, "cmdline"):
            return current
        arguments = [item for item in _proc_value(parent, "cmdline").split(b"\0") if item]
        if arguments and Path(arguments[0].decode("utf-8", errors="ignore")).name in SHELL_NAMES:
            fallback = parent
        current = parent
    return fallback


def _classify_process(comm: str, cmdline_args: list[str]) -> str:
    if comm == "agy":
        return "agy"
    if cmdline_args and Path(cmdline_args[0]).name == "agy":
        return "agy"
    if comm == "claude":
        return "claude"
    if comm in {"node", "nodejs"} and cmdline_args:
        for arg in cmdline_args[:3]:
            base = Path(arg).name
            if base == "claude" or "claude-code" in arg:
                return "claude"
    return ""


def _discover_agent_session_id(
    agent: str,
    pid: int,
    tty: str,
    start_time: str,
    cmdline_args: list[str],
    registered: dict[str, dict[str, Any]],
) -> tuple[str, str]:
    """Return (session_id, transcript_path) for a live agy/claude process."""
    # 1. Explicit CLI flag
    for idx, arg in enumerate(cmdline_args):
        if agent == "agy":
            if arg.startswith("--conversation="):
                val = arg.split("=", 1)[1].strip().lower()
                if SESSION_UUID.fullmatch(val):
                    p = extra_transcript_for(val)
                    return val, str(p) if p else ""
            if arg == "--conversation" and idx + 1 < len(cmdline_args):
                val = cmdline_args[idx + 1].strip().lower()
                if SESSION_UUID.fullmatch(val):
                    p = extra_transcript_for(val)
                    return val, str(p) if p else ""
        elif agent == "claude":
            if arg in {"--resume", "-r", "--session-id"} and idx + 1 < len(cmdline_args):
                val = cmdline_args[idx + 1].strip().lower()
                if SESSION_UUID.fullmatch(val):
                    p = extra_transcript_for(val)
                    return val, str(p) if p else ""
            if arg.startswith("--resume=") or arg.startswith("--session-id="):
                val = arg.split("=", 1)[1].strip().lower()
                if SESSION_UUID.fullmatch(val):
                    p = extra_transcript_for(val)
                    return val, str(p) if p else ""

    # 2. Exact PID (+ start_time) match from hook registry (most recent wins)
    pid_matches: list[dict[str, Any]] = []
    tty_matches: list[dict[str, Any]] = []
    for rec in registered.values():
        if rec.get("agent") != agent:
            continue
        rec_pid = int(rec.get("pid", 0) or 0)
        rec_start = str(rec.get("start_time", ""))
        if rec_pid == pid and (not start_time or not rec_start or rec_start == start_time):
            pid_matches.append(rec)
        elif tty and str(rec.get("tty", "")) == tty:
            tty_matches.append(rec)
    if pid_matches:
        best = max(pid_matches, key=lambda r: int(r.get("updated_at", 0) or 0))
        sid = str(best.get("session_id", "")).lower()
        tpath = str(best.get("transcript", ""))
        if not tpath:
            p = extra_transcript_for(sid)
            tpath = str(p) if p else ""
        return sid, tpath

    # 3. Open file descriptors
    fd_re = AGY_FD_RE if agent == "agy" else CLAUDE_FD_RE
    try:
        for desc in (Path("/proc") / str(pid) / "fd").iterdir():
            try:
                target = os.readlink(desc)
            except OSError:
                continue
            m = fd_re.search(target)
            if m:
                sid = m.group(1).lower()
                p = extra_transcript_for(sid)
                return sid, str(p) if p else ""
    except OSError:
        pass

    # 4. Fallback: most recent hook registration on the same TTY
    if tty_matches:
        best = max(tty_matches, key=lambda r: int(r.get("updated_at", 0) or 0))
        sid = str(best.get("session_id", "")).lower()
        tpath = str(best.get("transcript", ""))
        if not tpath:
            p = extra_transcript_for(sid)
            tpath = str(p) if p else ""
        return sid, tpath

    return "", ""


def scan_extra_terminal_records(
    rows: list[dict[str, object]],
    parents: dict[int, int],
    tmux_panes: dict[str, tuple[str, bool]],
    allowed_detached: set[str],
    monitor_detached: bool,
) -> list[dict[str, object]]:
    if os.environ.get("TLS_MULTI_AGENT_WATCH", "1").strip().lower() not in {"1", "true", "yes", "on"}:
        return []
    registered = load_agent_sessions()
    records: list[dict[str, object]] = []
    seen_sessions: set[str] = set()
    for row in rows:
        tty_raw = str(row.get("tty", "?"))
        if tty_raw == "?" or "Z" in str(row.get("stat", "")):
            continue
        comm = str(row.get("comm", ""))
        if comm not in {"agy", "claude", "node", "nodejs"}:
            continue
        pid = int(row["pid"])
        if not _owned_process(pid):
            continue
        cmdline_args = [
            item.decode("utf-8", errors="ignore")
            for item in _proc_value(pid, "cmdline").split(b"\0")
            if item
        ]
        agent = _classify_process(comm, cmdline_args)
        if not agent:
            continue
        tty = tty_raw.removeprefix("/dev/")
        tmux = tmux_panes.get(tty)
        start_time = _process_start_time(pid)
        session_id, transcript_path = _discover_agent_session_id(
            agent, pid, tty, start_time, cmdline_args, registered
        )
        if tmux is not None:
            session_name, attached = tmux
            if CONTROLLER_TMUX.search(session_name) or (
                not attached
                and not monitor_detached
                and session_id not in allowed_detached
            ):
                continue
        shell_pid = _terminal_shell_pid(pid, parents)
        if not shell_pid and tmux is None:
            continue
        if session_id and session_id in seen_sessions:
            continue
        if session_id:
            seen_sessions.add(session_id)
        backend = f"tmux:{tmux[0]}" if tmux is not None else "terminal"
        identity = f"v1|{agent}|{backend}|{tty}|{pid}|{start_time}"
        records.append(
            {
                "identity": identity,
                "token": hashlib.sha256(f"tls-terminal:{identity}".encode("utf-8")).hexdigest()[:16],
                "session_id": session_id,
                "codex_pid": pid,
                "shell_pid": shell_pid,
                "tty": tty,
                "backend": "tmux" if tmux is not None else "terminal",
                "terminal_name": tmux[0] if tmux is not None else tty,
                "binding_source": "automatic" if session_id else "unresolved",
                "agent": agent,
                "transcript": transcript_path,
            }
        )
    return records


# ---------------------------------------------------------------------------
# AGY (Antigravity CLI) transcript parsing
# ---------------------------------------------------------------------------

def _clean_agy_user_input(content: str) -> str:
    text = str(content or "")
    match = USER_REQUEST_RE.search(text)
    if match:
        return match.group(1).strip()
    return text.strip()


def _parse_agy_questions(tool_call: dict[str, Any], step_index: int) -> dict[str, object] | None:
    if str(tool_call.get("name", "")) != "ask_question":
        return None
    args = tool_call.get("args", {})
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except json.JSONDecodeError:
            return None
    if not isinstance(args, dict):
        return None
    raw_questions = args.get("questions")
    if isinstance(raw_questions, str):
        try:
            raw_questions = json.loads(raw_questions)
        except json.JSONDecodeError:
            return None
    if not isinstance(raw_questions, list):
        return None
    questions: list[dict[str, object]] = []
    for idx, rq in enumerate(raw_questions[:10]):
        if not isinstance(rq, dict):
            continue
        q_text = str(rq.get("question", "")).strip()
        opts: list[dict[str, str]] = []
        raw_opts = rq.get("options")
        if isinstance(raw_opts, list):
            for opt in raw_opts[:8]:
                if isinstance(opt, str) and opt.strip():
                    opts.append({"label": opt.strip()[:180], "description": ""})
                elif isinstance(opt, dict):
                    label = str(opt.get("label", "")).strip()
                    desc = str(opt.get("description", "")).strip()
                    if label or desc:
                        opts.append({"label": label[:180], "description": desc[:500]})
        if q_text or opts:
            questions.append(
                {
                    "header": str(rq.get("header", "")).strip()[:120],
                    "id": str(rq.get("id", f"q{idx}")).strip()[:120],
                    "question": q_text[:1800],
                    "options": opts,
                }
            )
    if not questions:
        return None
    return {
        "call_id": f"agy-step-{step_index}",
        "questions": questions,
    }


def read_new_events_agy(path: Path, offset: int) -> tuple[int, list[dict[str, object]]]:
    try:
        size = path.stat().st_size
        if size < offset:
            offset = 0
        events: list[dict[str, object]] = []
        pending_questions: list[tuple[int, dict[str, object]]] = []
        max_non_planner_step = -1
        with path.open("rb") as handle:
            handle.seek(offset)
            for raw_line in handle:
                try:
                    rec = json.loads(raw_line.decode("utf-8", errors="replace"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if not isinstance(rec, dict):
                    continue
                event_offset = handle.tell()
                rec_type = str(rec.get("type", ""))
                step_index = int(rec.get("step_index", -1) or -1)
                if rec_type in {"GENERIC", "USER_INPUT"} and step_index > max_non_planner_step:
                    max_non_planner_step = step_index
                if rec_type == "PLANNER_RESPONSE" and rec.get("source") == "MODEL" and rec.get("status") == "DONE":
                    tool_calls = rec.get("tool_calls")
                    if isinstance(tool_calls, list) and tool_calls:
                        for tc in tool_calls:
                            if isinstance(tc, dict):
                                interaction = _parse_agy_questions(tc, step_index)
                                if interaction is not None:
                                    interaction["offset"] = event_offset
                                    pending_questions.append((step_index, interaction))
                    else:
                        content = str(rec.get("content", "")).strip()
                        if content:
                            events.append({"kind": "completion", "offset": event_offset})
            for q_step, interaction in pending_questions:
                if max_non_planner_step <= q_step:
                    events.append({"kind": "question", **interaction})
            events.sort(key=lambda item: int(item.get("offset", 0) or 0))
            return handle.tell(), events
    except OSError:
        return offset, []


def _read_lines_up_to(path: Path, event_offset: int | None, max_bytes: int = 1_000_000) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        size = path.stat().st_size
        end = min(size, int(event_offset)) if event_offset is not None else size
        start = max(0, end - max_bytes)
        with path.open("rb") as handle:
            handle.seek(start)
            if start:
                handle.readline()
            data = handle.read(max(0, end - handle.tell()))
        for raw_line in data.splitlines():
            try:
                rec = json.loads(raw_line.decode("utf-8", errors="replace"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(rec, dict):
                records.append(rec)
    except OSError:
        pass
    return records


def _session_cwd_from_registry(session_id: str) -> str:
    rec = load_agent_sessions().get(session_id.strip().lower(), {})
    return str(rec.get("cwd", ""))


def _project_label_from_cwd(cwd: str, fallback: str) -> str:
    if not cwd:
        return fallback
    name = Path(cwd).name
    if name and name not in {"home", "qyp", "/"}:
        return name
    return fallback


def completion_context_agy(path: Path, event_offset: int | None, session_id: str = "") -> dict[str, str] | None:
    records = _read_lines_up_to(path, event_offset)
    if not records:
        return None
    latest_answer = ""
    user_request = ""
    for rec in reversed(records):
        rec_type = str(rec.get("type", ""))
        if not latest_answer and rec_type == "PLANNER_RESPONSE" and rec.get("source") == "MODEL":
            content = str(rec.get("content", "")).strip()
            if content:
                latest_answer = content
        if rec_type == "USER_INPUT" and rec.get("source") == "USER_EXPLICIT":
            user_request = _clean_agy_user_input(str(rec.get("content", "")))
            if user_request:
                break
    if not latest_answer and not user_request:
        return None
    cwd = _session_cwd_from_registry(session_id)
    proj = _project_label_from_cwd(cwd, "对话")
    return {
        "user_request": user_request[:1500],
        "latest_answer": latest_answer[:4000],
        "project_label": format_conversation_label(proj, "agy"),
    }


def completion_timestamp_agy(path: Path, event_offset: int | None) -> str:
    records = _read_lines_up_to(path, event_offset, max_bytes=256_000)
    for rec in reversed(records):
        if rec.get("type") == "PLANNER_RESPONSE" and rec.get("source") == "MODEL":
            ts = rec.get("created_at")
            if isinstance(ts, str) and ts:
                return ts
    return ""


def question_answered_agy(path: Path, end_offset: int, call_id: str) -> bool:
    try:
        with path.open("rb") as handle:
            handle.seek(max(0, int(end_offset)))
            for raw_line in handle:
                try:
                    rec = json.loads(raw_line.decode("utf-8", errors="replace"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(rec, dict) and rec.get("type") in {"GENERIC", "USER_INPUT"}:
                    return True
    except OSError:
        pass
    return False


def latest_state_agy(path: Path) -> str:
    records = _read_lines_up_to(path, None, max_bytes=512_000)
    for rec in reversed(records):
        rec_type = str(rec.get("type", ""))
        if rec_type == "PLANNER_RESPONSE" and rec.get("source") == "MODEL":
            tool_calls = rec.get("tool_calls")
            if isinstance(tool_calls, list) and tool_calls:
                return "working"
            if rec.get("status") == "DONE":
                return "idle"
            return "working"
        if rec_type in {"USER_INPUT", "GENERIC"}:
            return "working"
    return "unknown"


def model_details_agy(path: Path) -> tuple[str, str]:
    records = _read_lines_up_to(path, None, max_bytes=512_000)
    for rec in reversed(records):
        if rec.get("type") == "PLANNER_RESPONSE" and rec.get("model"):
            return str(rec["model"]), "default"
    return "unknown", "unknown"


# ---------------------------------------------------------------------------
# Claude Code transcript parsing
# ---------------------------------------------------------------------------

def _claude_extract_text(content: object) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if isinstance(item, str) and item.strip():
            parts.append(item.strip())
        elif isinstance(item, dict) and item.get("type") == "text":
            text = str(item.get("text", "")).strip()
            if text:
                parts.append(text)
    return "\n".join(parts).strip()


def _claude_is_real_user_message(rec: dict[str, Any]) -> bool:
    if rec.get("type") != "user" or rec.get("isSidechain") is True:
        return False
    msg = rec.get("message")
    if not isinstance(msg, dict) or msg.get("role") != "user":
        return False
    content = msg.get("content")
    if isinstance(content, str):
        return bool(content.strip())
    if isinstance(content, list):
        has_tool_result = any(isinstance(x, dict) and x.get("type") == "tool_result" for x in content)
        if has_tool_result:
            return False
        return bool(_claude_extract_text(content))
    return False


def _parse_claude_questions(block: dict[str, Any]) -> dict[str, object] | None:
    if block.get("type") != "tool_use":
        return None
    if str(block.get("name", "")) not in {"AskUserQuestion", "ask_user_question"}:
        return None
    inp = block.get("input")
    if not isinstance(inp, dict):
        return None
    raw_questions = inp.get("questions")
    if not isinstance(raw_questions, list):
        return None
    questions: list[dict[str, object]] = []
    for idx, rq in enumerate(raw_questions[:10]):
        if not isinstance(rq, dict):
            continue
        q_text = str(rq.get("question", "")).strip()
        opts: list[dict[str, str]] = []
        raw_opts = rq.get("options")
        if isinstance(raw_opts, list):
            for opt in raw_opts[:8]:
                if isinstance(opt, str) and opt.strip():
                    opts.append({"label": opt.strip()[:180], "description": ""})
                elif isinstance(opt, dict):
                    label = str(opt.get("label", "")).strip()
                    desc = str(opt.get("description", "")).strip()
                    if label or desc:
                        opts.append({"label": label[:180], "description": desc[:500]})
        if q_text or opts:
            questions.append(
                {
                    "header": str(rq.get("header", "")).strip()[:120],
                    "id": str(rq.get("id", f"q{idx}")).strip()[:120],
                    "question": q_text[:1800],
                    "options": opts,
                }
            )
    if not questions:
        return None
    return {
        "call_id": str(block.get("id", ""))[:256],
        "questions": questions,
    }


def read_new_events_claude(path: Path, offset: int) -> tuple[int, list[dict[str, object]]]:
    try:
        size = path.stat().st_size
        if size < offset:
            offset = 0
        events: list[dict[str, object]] = []
        input_requests: list[dict[str, object]] = []
        answered_ids: set[str] = set()
        with path.open("rb") as handle:
            handle.seek(offset)
            for raw_line in handle:
                try:
                    rec = json.loads(raw_line.decode("utf-8", errors="replace"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if not isinstance(rec, dict) or rec.get("isSidechain") is True:
                    continue
                event_offset = handle.tell()
                rec_type = rec.get("type")
                msg = rec.get("message")
                if not isinstance(msg, dict):
                    continue
                if rec_type == "assistant" and msg.get("role") == "assistant":
                    content = msg.get("content")
                    if isinstance(content, list):
                        for block in content:
                            if isinstance(block, dict):
                                interaction = _parse_claude_questions(block)
                                if interaction is not None:
                                    interaction["offset"] = event_offset
                                    input_requests.append(interaction)
                    if msg.get("stop_reason") == "end_turn" and _claude_extract_text(content):
                        events.append({"kind": "completion", "offset": event_offset})
                elif rec_type == "user" and isinstance(msg.get("content"), list):
                    for block in msg["content"]:
                        if isinstance(block, dict) and block.get("type") == "tool_result":
                            tid = str(block.get("tool_use_id", ""))
                            if tid:
                                answered_ids.add(tid)
            for interaction in input_requests:
                if not interaction.get("call_id") or str(interaction["call_id"]) not in answered_ids:
                    events.append({"kind": "question", **interaction})
            events.sort(key=lambda item: int(item.get("offset", 0) or 0))
            return handle.tell(), events
    except OSError:
        return offset, []


def completion_context_claude(path: Path, event_offset: int | None, session_id: str = "") -> dict[str, str] | None:
    records = _read_lines_up_to(path, event_offset)
    if not records:
        return None
    latest_answer = ""
    user_request = ""
    cwd = ""
    for rec in reversed(records):
        if rec.get("isSidechain") is True:
            continue
        if not cwd and rec.get("cwd"):
            cwd = str(rec["cwd"])
        msg = rec.get("message")
        if not isinstance(msg, dict):
            continue
        if not latest_answer and rec.get("type") == "assistant" and msg.get("role") == "assistant":
            text = _claude_extract_text(msg.get("content"))
            if text:
                latest_answer = text
        if _claude_is_real_user_message(rec):
            user_request = _claude_extract_text(msg.get("content"))
            if user_request:
                break
    if not latest_answer and not user_request:
        return None
    if not cwd:
        cwd = _session_cwd_from_registry(session_id)
    proj = _project_label_from_cwd(cwd, "对话")
    return {
        "user_request": user_request[:1500],
        "latest_answer": latest_answer[:4000],
        "project_label": format_conversation_label(proj, "claude"),
    }


def completion_timestamp_claude(path: Path, event_offset: int | None) -> str:
    records = _read_lines_up_to(path, event_offset, max_bytes=256_000)
    for rec in reversed(records):
        if rec.get("type") == "assistant" and isinstance(rec.get("timestamp"), str):
            return str(rec["timestamp"])
    return ""


def question_answered_claude(path: Path, end_offset: int, call_id: str) -> bool:
    if not call_id:
        return False
    try:
        with path.open("rb") as handle:
            handle.seek(max(0, int(end_offset)))
            for raw_line in handle:
                try:
                    rec = json.loads(raw_line.decode("utf-8", errors="replace"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if not isinstance(rec, dict) or rec.get("type") != "user":
                    continue
                msg = rec.get("message")
                if not isinstance(msg, dict) or not isinstance(msg.get("content"), list):
                    continue
                for block in msg["content"]:
                    if isinstance(block, dict) and block.get("type") == "tool_result":
                        if str(block.get("tool_use_id", "")) == call_id:
                            return True
    except OSError:
        pass
    return False


def latest_state_claude(path: Path) -> str:
    records = _read_lines_up_to(path, None, max_bytes=512_000)
    for rec in reversed(records):
        if rec.get("isSidechain") is True:
            continue
        rec_type = rec.get("type")
        msg = rec.get("message")
        if rec_type == "assistant" and isinstance(msg, dict):
            return "idle" if msg.get("stop_reason") == "end_turn" else "working"
        if rec_type == "user":
            return "working"
    return "unknown"


def model_details_claude(path: Path) -> tuple[str, str]:
    records = _read_lines_up_to(path, None, max_bytes=512_000)
    for rec in reversed(records):
        if rec.get("type") == "assistant" and isinstance(rec.get("message"), dict):
            model = rec["message"].get("model")
            if model:
                return str(model), "default"
    return "unknown", "unknown"


# ---------------------------------------------------------------------------
# Unified dispatch helpers for non-Codex agents
# ---------------------------------------------------------------------------

def read_new_events_extra(path: Path, offset: int, agent: str = "") -> tuple[int, list[dict[str, object]]]:
    agent = agent or detect_transcript_agent(path)
    if agent == "agy":
        return read_new_events_agy(path, offset)
    if agent == "claude":
        return read_new_events_claude(path, offset)
    return offset, []


def completion_context_extra(
    path: Path,
    event_offset: int | None,
    session_id: str = "",
    agent: str = "",
) -> dict[str, str] | None:
    agent = agent or detect_transcript_agent(path)
    if agent == "agy":
        return completion_context_agy(path, event_offset, session_id=session_id)
    if agent == "claude":
        return completion_context_claude(path, event_offset, session_id=session_id)
    return None


def completion_timestamp_extra(path: Path, event_offset: int | None, agent: str = "") -> str:
    agent = agent or detect_transcript_agent(path)
    if agent == "agy":
        return completion_timestamp_agy(path, event_offset)
    if agent == "claude":
        return completion_timestamp_claude(path, event_offset)
    return ""


def question_answered_extra(path: Path, end_offset: int, call_id: str, agent: str = "") -> bool:
    agent = agent or detect_transcript_agent(path)
    if agent == "agy":
        return question_answered_agy(path, end_offset, call_id)
    if agent == "claude":
        return question_answered_claude(path, end_offset, call_id)
    return False


def latest_conversation_event_extra(path: Path, agent: str = "") -> str:
    agent = agent or detect_transcript_agent(path)
    if agent == "agy":
        return latest_state_agy(path)
    if agent == "claude":
        return latest_state_claude(path)
    return "unknown"


def session_model_details_extra(path: Path, agent: str = "") -> tuple[str, str]:
    agent = agent or detect_transcript_agent(path)
    if agent == "agy":
        return model_details_agy(path)
    if agent == "claude":
        return model_details_claude(path)
    return "unknown", "unknown"


def session_title_extra(path: Path, session_id: str = "", agent: str = "") -> str:
    agent = agent or detect_transcript_agent(path)
    ctx = completion_context_extra(path, None, session_id=session_id, agent=agent)
    if ctx:
        return ctx.get("project_label", "") or format_conversation_label("会话", agent)
    return format_conversation_label("会话", agent)

#!/usr/bin/env python3
"""Lightweight lifecycle hook for Antigravity (agy) and Claude Code to register live sessions with TLS."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import multi_agent_adapter  # noqa: E402


SHELL_NAMES = {"bash", "dash", "fish", "nu", "pwsh", "sh", "zsh"}


def _process_table() -> dict[int, tuple[int, str, str]]:
    """Return {pid: (ppid, tty, comm)}."""
    try:
        output = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,tty=,comm="],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    table: dict[int, tuple[int, str, str]] = {}
    for line in output.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        try:
            table[int(parts[0])] = (int(parts[1]), parts[2], parts[3])
        except ValueError:
            continue
    return table


def _tmux_panes() -> dict[str, str]:
    try:
        output = subprocess.run(
            ["tmux", "list-panes", "-a", "-F", "#{pane_tty}\t#{session_name}"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    panes: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) == 2:
            panes[parts[0].removeprefix("/dev/")] = parts[1]
    return panes


def _find_agent_ancestor(agent: str, table: dict[int, tuple[int, str, str]]) -> tuple[int, str]:
    pid = os.getppid()
    fallback_pid = 0
    fallback_tty = ""
    for _ in range(16):
        row = table.get(pid)
        if row is None or pid <= 1:
            break
        ppid, tty, comm = row
        if tty != "?" and not fallback_pid:
            fallback_pid, fallback_tty = pid, tty
        cmdline = [
            item.decode("utf-8", errors="ignore")
            for item in multi_agent_adapter._proc_value(pid, "cmdline").split(b"\0")
            if item
        ]
        if multi_agent_adapter._classify_process(comm, cmdline) == agent and tty != "?":
            return pid, tty.removeprefix("/dev/")
        pid = ppid
    return fallback_pid, fallback_tty.removeprefix("/dev/")


def _find_shell_pid(pid: int, table: dict[int, tuple[int, str, str]]) -> int:
    parents = {p: row[0] for p, row in table.items()}
    return multi_agent_adapter._terminal_shell_pid(pid, parents) if pid else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=("agy", "claude"), required=True)
    args = parser.parse_args()

    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}

    try:
        session_id = str(
            payload.get("conversationId")
            or payload.get("session_id")
            or payload.get("sessionId")
            or ""
        ).strip().lower()
        transcript = str(
            payload.get("transcriptPath")
            or payload.get("transcript_path")
            or ""
        ).strip()
        cwd = str(payload.get("cwd") or "").strip()
        if not cwd:
            ws = payload.get("workspacePaths")
            if isinstance(ws, list) and ws:
                cwd = str(ws[0])
        model = str(payload.get("modelName") or payload.get("model") or "").strip()

        if session_id:
            table = _process_table()
            agent_pid, tty = _find_agent_ancestor(args.agent, table)
            start_time = multi_agent_adapter._process_start_time(agent_pid) if agent_pid else ""
            shell_pid = _find_shell_pid(agent_pid, table) if agent_pid else 0
            panes = _tmux_panes() if tty else {}
            tmux_session = panes.get(tty, "")
            backend = "tmux" if tmux_session else "terminal"
            terminal_name = tmux_session or tty
            multi_agent_adapter.register_agent_session(
                agent=args.agent,
                session_id=session_id,
                transcript=transcript,
                pid=agent_pid,
                start_time=start_time,
                tty=tty,
                shell_pid=shell_pid,
                backend=backend,
                terminal_name=terminal_name,
                cwd=cwd,
                model=model,
            )
    except Exception:
        pass

    # Always return a valid non-blocking hook response.
    if args.agent == "agy":
        event_name = str(payload.get("hookEventName") or "")
        if event_name == "Stop":
            print(json.dumps({"decision": "allow"}))
        else:
            print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

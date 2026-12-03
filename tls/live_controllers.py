#!/usr/bin/env python3
"""Emit live OMX tmux controllers as tab-separated records.

The monitor must not infer activity from a tmux name or a historical `.omx`
directory. A controller is live only when its pane process tree contains the
OMX wrapper or a Codex process carrying OMX-managed instructions.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path


OMX_CLI = re.compile(r"(?:^|\s)\S*/bin/omx(?:\s|$)")
CLAUDE_CLI = re.compile(r"(?:^|\s)(?:\S*/)?claude(?:\s|$)")
MANAGED_INSTRUCTIONS = re.compile(
    r"model_instructions_file=[\"']?([^\s\"']+)/\.omx/state/(?:sessions|team)/"
)
WORKSPACE_NUMBER = re.compile(r"(?:^|[_/])omx(\d+)(?:[_-]|$)")
SESSION_NUMBER = re.compile(r"(?:^|[_-])omx(\d+)(?:[_-]|$)")


def command(*args: str) -> str:
    try:
        return subprocess.run(
            args,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def workspace_from_path(raw_path: str, allow_plain: bool = False) -> str:
    if not raw_path or raw_path == "-":
        return ""
    path = Path(raw_path)
    try:
        path = path.resolve()
    except OSError:
        return ""
    runtime_root = Path.home() / ".omx"
    if path == runtime_root or runtime_root in path.parents:
        return ""
    for candidate in (path, *path.parents):
        # ~/.omx is Codex/OMX runtime state, not a project workspace.
        if candidate == Path.home():
            break
        if (candidate / ".omx").is_dir():
            return str(candidate)
    if allow_plain and path.is_dir() and path not in {Path("/"), Path.home()}:
        return str(path)
    return ""


def workspace_from_args(args: str) -> str:
    match = MANAGED_INSTRUCTIONS.search(args)
    return workspace_from_path(match.group(1)) if match else ""


def process_table() -> tuple[dict[int, str], dict[int, list[int]]]:
    args_by_pid: dict[int, str] = {}
    children: dict[int, list[int]] = defaultdict(list)
    for line in command("ps", "-eo", "pid=,ppid=,args=").splitlines():
        fields = line.strip().split(maxsplit=2)
        if len(fields) < 3 or not fields[0].isdigit() or not fields[1].isdigit():
            continue
        pid, parent = int(fields[0]), int(fields[1])
        args_by_pid[pid] = fields[2]
        children[parent].append(pid)
    return args_by_pid, children


def descendants(root: int, children: dict[int, list[int]]) -> list[int]:
    result: list[int] = []
    pending = [root]
    seen: set[int] = set()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        result.append(pid)
        pending.extend(children.get(pid, ()))
    return result


def controller_rank(args: str) -> int:
    if OMX_CLI.search(args):
        return 3
    if CLAUDE_CLI.search(args):
        return 2
    return 1 if MANAGED_INSTRUCTIONS.search(args) else 0


def omx_number(session: str, workspace: str) -> str:
    match = WORKSPACE_NUMBER.search(workspace)
    if match:
        return match.group(1)
    match = SESSION_NUMBER.search(session)
    return match.group(1) if match else "?"


def main() -> int:
    args_by_pid, children = process_table()
    rows: dict[tuple[str, str], tuple[int, str, str, str, str]] = {}
    pane_format = "#{session_name}\t#{session_created}\t#{pane_id}\t#{pane_current_path}\t#{pane_pid}"
    for line in command("tmux", "list-panes", "-a", "-F", pane_format).splitlines():
        fields = line.split("\t")
        if len(fields) != 5 or not fields[4].isdigit():
            continue
        session, created, pane, pane_path, pane_pid_text = fields
        pane_pid = int(pane_pid_text)
        best_rank = 0
        best_pid = pane_pid
        best_args = ""
        for pid in descendants(pane_pid, children):
            args = args_by_pid.get(pid, "")
            rank = controller_rank(args)
            if rank > best_rank:
                best_rank, best_pid, best_args = rank, pid, args
        if not best_rank:
            continue
        workspace = workspace_from_path(f"/proc/{best_pid}/cwd", allow_plain=best_rank == 2)
        workspace = workspace or workspace_from_path(pane_path, allow_plain=best_rank == 2) or workspace_from_args(best_args) or "-"
        key = (session, workspace)
        candidate = (best_rank, created, pane, workspace, omx_number(session, workspace))
        if key not in rows or candidate[0] > rows[key][0]:
            rows[key] = candidate

    for (session, _workspace), (_rank, created, pane, workspace, number) in sorted(rows.items()):
        print("\t".join((session, created, pane, workspace, number)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

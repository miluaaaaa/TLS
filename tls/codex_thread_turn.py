#!/usr/bin/env python3
"""Run one turn on an existing Codex thread through the app-server protocol."""

from __future__ import annotations
import shutil

import argparse
import json
import subprocess
import time
from pathlib import Path
from typing import Any


CODEX_BIN = Path(os.environ.get("CODEX_BIN") or shutil.which("codex") or "codex")


def run_turn(thread_id: str, message: str) -> str:
    process = subprocess.Popen(
        [str(CODEX_BIN), "app-server", "--stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )
    if process.stdin is None or process.stdout is None:
        raise RuntimeError("failed to open Codex app-server pipes")

    def send(payload: dict[str, Any]) -> None:
        process.stdin.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
        process.stdin.flush()

    def response(request_id: int) -> dict[str, Any]:
        while True:
            line = process.stdout.readline()
            if not line:
                raise RuntimeError("Codex app-server closed before responding")
            payload = json.loads(line)
            if payload.get("id") != request_id:
                continue
            if "error" in payload:
                raise RuntimeError(str(payload["error"]))
            return payload

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"clientInfo": {"name": "tls-gpu-supervisor", "version": "1"}},
            }
        )
        response(1)
        send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
        send(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "thread/resume",
                "params": {"threadId": thread_id, "approvalPolicy": "never", "sandbox": "danger-full-access"},
            }
        )
        response(2)
        send(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "turn/start",
                "params": {"threadId": thread_id, "input": [{"type": "text", "text": message}]},
            }
        )
        started = response(3)
        turn_id = str(started.get("result", {}).get("turn", {}).get("id", ""))
        if not turn_id:
            raise RuntimeError("turn/start returned no turn id")
        while True:
            line = process.stdout.readline()
            if not line:
                raise RuntimeError("Codex app-server closed during turn")
            payload = json.loads(line)
            turn = payload.get("params", {}).get("turn", {}) if isinstance(payload.get("params"), dict) else {}
            if payload.get("method") == "turn/completed" and str(turn.get("id", "")) == turn_id:
                return turn_id
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--thread", required=True)
    parser.add_argument("--message-file", type=Path, required=True)
    parser.add_argument("--status-file", type=Path, required=True)
    args = parser.parse_args()
    try:
        turn_id = run_turn(args.thread, args.message_file.read_text(encoding="utf-8"))
        payload = {"status": "completed", "thread_id": args.thread, "turn_id": turn_id, "finished_at": int(time.time())}
    except Exception as error:
        payload = {"status": "error", "thread_id": args.thread, "error": str(error)[:1000], "finished_at": int(time.time())}
    args.status_file.parent.mkdir(parents=True, exist_ok=True)
    args.status_file.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if payload["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

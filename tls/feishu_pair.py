#!/usr/bin/env python3
"""Create a short-lived Feishu pairing code for one local Codex session."""

from __future__ import annotations

import sys

import feishu_direct
from feishu_ingress import session_registry


def available_sessions() -> list[dict[str, object]]:
    return [record for record in session_registry() if not feishu_direct.owner_for_session(str(record["session_id"]))]


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in {"-h", "--help"}:
        print("Usage: tls pair [NUMBER]")
        print("为一个未绑定的本机 Codex 会话生成一次性飞书配对码。")
        return 0
    if len(argv) > 1 or (argv and not argv[0].isdigit()):
        print("tls pair: NUMBER must be a positive list number", file=sys.stderr)
        return 2
    records = available_sessions()
    if not records:
        print("没有可配对的本机 Codex 会话。")
        return 1
    print("可配对的 Codex 会话：")
    for index, record in enumerate(records, 1):
        state = "处理中" if record["state"] == "working" else "空闲"
        print(f"{index}. [{state}] {record['label']}")
    if argv:
        selected = int(argv[0])
    elif sys.stdin.isatty():
        try:
            selected = int(input("请选择序号: ").strip())
        except (EOFError, ValueError):
            print("无效序号。", file=sys.stderr)
            return 2
    else:
        print("非交互模式请使用 tls pair <序号>。", file=sys.stderr)
        return 2
    if selected < 1 or selected > len(records):
        print("无效序号。", file=sys.stderr)
        return 2
    record = records[selected - 1]
    ok, result = feishu_direct.create_session_pairing(str(record["session_id"]), str(record["label"]))
    if not ok:
        print(result, file=sys.stderr)
        return 1
    print(f"\n飞书私聊 TLS 发送：/bind {result}")
    print("配对码 10 分钟内有效，使用后立即失效。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

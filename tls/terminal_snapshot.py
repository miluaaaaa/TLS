#!/usr/bin/env python3
"""Capture a small, readable composite image from tmux terminal panes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


ANSI_ESCAPE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)
DEFAULT_LINES = 45
DEFAULT_COLUMNS = 2
DEFAULT_FONT_SIZE = 15
DEFAULT_FONT = "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"
FALLBACK_FONTS = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
)


@dataclass(frozen=True)
class TerminalTarget:
    session_id: str
    label: str
    pane_id: str
    transcript_path: Path | None = None


@dataclass(frozen=True)
class CapturedPane:
    target: TerminalTarget
    text: str


@dataclass(frozen=True)
class SnapshotArtifact:
    path: Path
    captured: tuple[CapturedPane, ...]
    failures: tuple[str, ...]


def clean_screen(text: str) -> str:
    text = ANSI_ESCAPE.sub("", text).replace("\x00", "").replace("\r", "")
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def capture_pane(pane_id: str, lines: int = DEFAULT_LINES) -> str:
    pane_id = str(pane_id or "").strip()
    if not pane_id:
        raise ValueError("empty tmux pane id")
    result = subprocess.run(
        ["tmux", "capture-pane", "-p", "-J", "-S", f"-{max(1, int(lines))}", "-t", pane_id],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return clean_screen(result.stdout)


def _message_text(payload: dict[str, object]) -> str:
    content = payload.get("content", "")
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    pieces: list[str] = []
    for item in content:
        if isinstance(item, str):
            pieces.append(item)
        elif isinstance(item, dict) and item.get("type") in {"input_text", "output_text", "text"}:
            pieces.append(str(item.get("text", "")))
    return "\n".join(piece for piece in pieces if piece)


def capture_transcript(path: Path, lines: int = DEFAULT_LINES) -> str:
    """Render the latest persisted conversation when no pane buffer exists."""

    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(max(0, size - 2 * 1024 * 1024))
            if handle.tell():
                handle.readline()
            records = handle.read().decode("utf-8", errors="replace").splitlines()
    except OSError as error:
        raise RuntimeError("transcript is unavailable") from error
    rendered: list[str] = []
    for raw_line in records:
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict) or not isinstance(record.get("payload"), dict):
            continue
        payload = record["payload"]
        text = ""
        prefix = ""
        if record.get("type") == "response_item":
            item_type = str(payload.get("type", ""))
            if item_type == "message":
                text = _message_text(payload)
                prefix = "> " if payload.get("role") == "user" else "assistant> "
            elif item_type in {"function_call", "custom_tool_call"}:
                text = str(payload.get("arguments", "") or payload.get("input", ""))
                prefix = "$ "
            elif item_type in {"function_call_output", "custom_tool_call_output"}:
                text = str(payload.get("output", "") or payload.get("content", ""))
                prefix = "output> "
        elif record.get("type") == "event_msg":
            event_type = str(payload.get("type", ""))
            if event_type == "user_message":
                text, prefix = str(payload.get("message", "")), "> "
            elif event_type == "agent_message":
                text, prefix = str(payload.get("message", "")), "assistant> "
            elif event_type == "task_complete":
                text, prefix = str(payload.get("last_agent_message", "")), "assistant> "
        if not text:
            continue
        try:
            from tmux_analyzer import redact

            text = redact(text)
        except Exception:
            pass
        text = clean_screen(text)
        if text:
            rendered.extend((prefix + text).splitlines())
    return "\n".join(rendered[-max(1, int(lines)) :])


def _font(size: int):
    from PIL import ImageFont

    candidates = [os.environ.get("TLS_TERMINAL_SNAPSHOT_FONT", ""), DEFAULT_FONT, *FALLBACK_FONTS]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            return ImageFont.truetype(candidate, size=size)
        except OSError:
            continue
    return ImageFont.load_default()


def _fit_lines(text: str, max_lines: int = DEFAULT_LINES, max_columns: int = 120) -> list[str]:
    lines = text.splitlines()[-max_lines:]
    fitted: list[str] = []
    for line in lines:
        if len(line) <= max_columns:
            fitted.append(line)
        else:
            fitted.append(line[: max_columns - 3] + "...")
    return fitted or [""]


def render_snapshot(
    captures: list[CapturedPane],
    output_path: Path,
    *,
    title: str,
    columns: int = DEFAULT_COLUMNS,
    font_size: int = DEFAULT_FONT_SIZE,
) -> Path:
    if not captures:
        raise ValueError("no terminal panes were captured")
    try:
        from PIL import Image, ImageDraw
    except ImportError as error:
        raise RuntimeError("Pillow is required for terminal snapshots") from error

    font = _font(max(10, int(font_size)))
    bold = _font(max(10, int(font_size) + 1))
    line_height = max(18, int(font_size * 1.45))
    horizontal_padding = 18
    vertical_padding = 14
    header_height = line_height + 22
    gutter = 14
    columns = max(1, min(int(columns), len(captures)))
    panels: list[tuple[CapturedPane, list[str]]] = [
        (capture, _fit_lines(capture.text)) for capture in captures
    ]
    char_width = max(font.getlength("M"), font.getlength("中"))
    panel_width = max(520, min(1120, int(char_width * 120 + horizontal_padding * 2)))
    row_heights: list[int] = []
    for start in range(0, len(panels), columns):
        row = panels[start : start + columns]
        body_lines = max(len(lines) for _capture, lines in row)
        row_heights.append(header_height + vertical_padding * 2 + body_lines * line_height)
    image_width = columns * panel_width + (columns + 1) * gutter
    image_height = 18 + sum(row_heights) + max(0, len(row_heights) - 1) * gutter
    image = Image.new("RGB", (image_width, image_height), "#171820")
    draw = ImageDraw.Draw(image)
    draw.text((gutter, 4), title[:160], fill="#f0f1f5", font=bold)
    y = 18
    for row_index, start in enumerate(range(0, len(panels), columns)):
        row = panels[start : start + columns]
        row_height = row_heights[row_index]
        for column_index, (capture, lines) in enumerate(row):
            x = gutter + column_index * (panel_width + gutter)
            draw.rectangle((x, y, x + panel_width, y + row_height), fill="#232530", outline="#4a4d5b")
            label = capture.target.label or capture.target.session_id[:12] or capture.target.pane_id
            draw.rectangle((x, y, x + panel_width, y + header_height), fill="#303342")
            draw.text((x + horizontal_padding, y + 10), label[:100], fill="#b8f2c8", font=bold)
            body_y = y + header_height + vertical_padding
            for line_index, line in enumerate(lines):
                draw.text(
                    (x + horizontal_padding, body_y + line_index * line_height),
                    line,
                    fill="#e8e9ee",
                    font=font,
                )
        y += row_height + gutter

    output_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(output_path.parent, 0o700)
    image.save(output_path, format="PNG", optimize=True)
    os.chmod(output_path, 0o600)
    return output_path


def build_snapshot(
    targets: list[TerminalTarget],
    output_dir: Path,
    *,
    title: str,
    lines: int = DEFAULT_LINES,
    columns: int = DEFAULT_COLUMNS,
) -> SnapshotArtifact:
    captures: list[CapturedPane] = []
    failures: list[str] = []
    seen_panes: set[str] = set()
    for target in targets:
        target_key = target.pane_id or target.session_id
        if target_key in seen_panes:
            continue
        seen_panes.add(target_key)
        try:
            text = (
                capture_pane(target.pane_id, lines)
                if target.pane_id
                else capture_transcript(target.transcript_path, lines)
                if target.transcript_path is not None
                else ""
            )
            if not text and not target.pane_id:
                raise RuntimeError("terminal has no readable transcript")
            captures.append(CapturedPane(target, text))
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
            failures.append(f"{target.label or target.pane_id}: {type(error).__name__}")
    if not captures:
        detail = ", ".join(failures) or "no panes"
        raise RuntimeError(f"terminal snapshot failed: {detail}")
    digest = hashlib.sha256(
        (str(time.time_ns()) + "|" + "|".join(target.pane_id for target in targets)).encode("utf-8")
    ).hexdigest()[:20]
    path = output_dir / f"terminal-snapshot-{digest}.png"
    render_snapshot(
        captures,
        path,
        title=title,
        columns=columns,
        font_size=int(os.environ.get("TLS_TERMINAL_SNAPSHOT_FONT_SIZE", DEFAULT_FONT_SIZE)),
    )
    return SnapshotArtifact(path, tuple(captures), tuple(failures))

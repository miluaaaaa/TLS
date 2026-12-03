# TLS (Private Edition)

Personal self-hosted bridge connecting **Feishu (Lark)** with local AI coding agents (**Codex CLI** and **Antigravity CLI `agy`**).

## Features

- **Feishu Bidirectional Control**: Send instructions from Feishu to local terminal agent sessions and receive completion summaries & interactive cards (`feishu_ingress.py`, `feishu_direct.py`, `mobile_reply.py`).
- **Multi-Agent Support**: Unified session tracking and routing for both Codex and Antigravity (`agy`) (`multi_agent_adapter.py`, `multi_agent_hook.py`).
- **Approval & Choice Alerts (`agy`)**: Sends a Feishu reminder when `agy` waits on a multiple-choice prompt (`ask_question`, 15s) or command approval (`run_command`, 60s) (`agy_approval_watch.py`).
- **Session & Terminal Watchers**: Real-time session monitoring, completion summary generation, and tmux snapshot analysis (`codex_session_watch.py`, `codex_completion_watch.py`, `tmux_analyzer.py`).

## Quick Start (One-Click Install)

1. Create a Feishu custom app (Bot enabled, WebSocket / long-connection event subscription) and obtain its `App ID` and `App Secret`.
2. Clone this repository and run the installer:

```bash
git clone https://github.com/miluaaaaa/TLS.git
cd TLS
chmod +x install.sh
./install.sh
```

The installer automatically:
1. Copies the TLS runtime to `~/.local/lib/tls/`.
2. Installs Python dependencies (`lark-oapi`).
3. Prompts for `FEISHU_APP_ID` / `FEISHU_APP_SECRET` and saves them to `~/.config/tls/feishu.env` (`chmod 600`).
4. Registers `agy` hooks in `~/.gemini/config/hooks.json`.
5. Installs and starts the `systemd --user` service `tls-feishu-ingress.service`.

## Non-Interactive Install

```bash
FEISHU_APP_ID="cli_xxx" FEISHU_APP_SECRET="xxx" ./install.sh
```

## Service Management

```bash
systemctl --user status tls-feishu-ingress.service
journalctl --user -u tls-feishu-ingress.service -f
```

#!/usr/bin/env bash
set -euo pipefail

# TLS Private Edition - One-Click Installer
# Installs local Feishu <-> Codex/Antigravity (agy) bidirectional bridge,
# multi-agent hooks, agy approval/question alerts, and systemd user service.

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TLS_LIB_DIR="${TLS_LIB_DIR:-$HOME/.local/lib/tls}"
TLS_CONF_DIR="${TLS_CONF_DIR:-$HOME/.config/tls}"
TLS_ENV_FILE="$TLS_CONF_DIR/feishu.env"
AGY_HOOKS_FILE="$HOME/.gemini/config/hooks.json"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

if [ -z "$PYTHON_BIN" ]; then
  echo "[ERROR] python3 not found. Please install Python 3.10+ first." >&2
  exit 1
fi

echo "=== [1/5] Deploying TLS runtime to $TLS_LIB_DIR ==="
mkdir -p "$TLS_LIB_DIR" "$TLS_CONF_DIR"
cp -f "$REPO_DIR"/tls/* "$TLS_LIB_DIR/"
chmod +x "$TLS_LIB_DIR/multi_agent_hook.py" "$TLS_LIB_DIR/agy_approval_watch.py"

echo "=== [2/5] Installing Python dependencies ==="
if [ -f "$TLS_LIB_DIR/requirements-feishu.txt" ]; then
  "$PYTHON_BIN" -m pip install --user -r "$TLS_LIB_DIR/requirements-feishu.txt" || \
    echo "[WARN] pip install failed; please ensure lark-oapi is installed in $PYTHON_BIN"
fi

echo "=== [3/5] Configuring Feishu credentials ($TLS_ENV_FILE) ==="
if [ -f "$TLS_ENV_FILE" ]; then
  echo "[INFO] Existing $TLS_ENV_FILE found, keeping it unchanged."
else
  APP_ID="${FEISHU_APP_ID:-}"
  APP_SECRET="${FEISHU_APP_SECRET:-}"
  if [ -t 0 ]; then
    [ -z "$APP_ID" ] && read -r -p "Enter FEISHU_APP_ID (cli_...): " APP_ID
    [ -z "$APP_SECRET" ] && read -r -s -p "Enter FEISHU_APP_SECRET: " APP_SECRET && echo ""
  fi
  cat > "$TLS_ENV_FILE" <<EOF
FEISHU_APP_ID=${APP_ID}
FEISHU_APP_SECRET=${APP_SECRET}
EOF
  chmod 600 "$TLS_ENV_FILE"
  echo "[OK] Wrote $TLS_ENV_FILE (mode 600)."
fi

echo "=== [4/5] Registering Antigravity (agy) hooks ($AGY_HOOKS_FILE) ==="
"$PYTHON_BIN" - "$AGY_HOOKS_FILE" "$TLS_LIB_DIR" "$PYTHON_BIN" <<'PY'
import json
import sys
from pathlib import Path

hooks_path = Path(sys.argv[1])
tls_dir = sys.argv[2]
py_bin = sys.argv[3]

hooks_path.parent.mkdir(parents=True, exist_ok=True)
data = {}
if hooks_path.exists():
    try:
        data = json.loads(hooks_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}

multi_cmd = f"{py_bin} {tls_dir}/multi_agent_hook.py --agent agy"
watch_cmd = f"{py_bin} {tls_dir}/agy_approval_watch.py"

data["tls-session-watch"] = {
    "SessionStart": [{"type": "command", "command": multi_cmd, "timeout": 5}],
    "PreInvocation": [{"type": "command", "command": multi_cmd, "timeout": 5}],
    "Stop": [
        {"type": "command", "command": multi_cmd, "timeout": 5},
        {"type": "command", "command": watch_cmd, "timeout": 5},
    ],
    "PreToolUse": [
        {
            "matcher": "run_command|ask_question",
            "hooks": [{"type": "command", "command": watch_cmd, "timeout": 5}],
        }
    ],
    "PostToolUse": [
        {
            "matcher": "run_command|ask_question",
            "hooks": [{"type": "command", "command": watch_cmd, "timeout": 5}],
        }
    ],
}

hooks_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"[OK] Updated {hooks_path}")
PY

echo "=== [5/5] Installing systemd --user service ==="
if command -v systemctl >/dev/null 2>&1; then
  mkdir -p "$SYSTEMD_USER_DIR"
  cat > "$SYSTEMD_USER_DIR/tls-feishu-ingress.service" <<EOF
[Unit]
Description=TLS Private Edition - Feishu Ingress Bridge
After=network-online.target

[Service]
Type=simple
EnvironmentFile=$TLS_ENV_FILE
ExecStart=$PYTHON_BIN $TLS_LIB_DIR/feishu_ingress.py
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload || true
  systemctl --user enable --now tls-feishu-ingress.service || \
    echo "[WARN] Could not start systemd user service automatically; run: systemctl --user enable --now tls-feishu-ingress.service"
else
  echo "[INFO] systemctl not available. Start manually with:"
  echo "  set -a && source $TLS_ENV_FILE && set +a && $PYTHON_BIN $TLS_LIB_DIR/feishu_ingress.py"
fi

echo ""
echo "Done! Next step: open your Feishu bot in a private chat and send a message to bind."

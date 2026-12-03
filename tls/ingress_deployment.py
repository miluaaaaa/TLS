from __future__ import annotations

import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path


CONFIG_PATH = Path.home() / '.config/tls/private-deployment.json'


def machine_identity() -> str:
    return hashlib.sha256(Path('/etc/machine-id').read_bytes().strip()).hexdigest()


def validate_deployment(config: dict, app_id: str, state_path: Path) -> None:
    expected = {
        'version': 1,
        'mode': 'private',
        'machine_id': machine_identity(),
        'uid': os.getuid(),
        'app_id_sha256': hashlib.sha256(app_id.encode()).hexdigest(),
        'state_dir': str(state_path.resolve()),
    }
    if not config.get('deployment_id') or any(config.get(key) != value for key, value in expected.items()):
        raise RuntimeError('TLS private deployment identity does not match this host, app or state directory')


@contextmanager
def ingress_guard(app_id: str, state_path: Path):
    config = json.loads(CONFIG_PATH.read_text())
    validate_deployment(config, app_id, state_path)
    root = Path.home() / '.local/state/tls/ingress-locks'
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = hashlib.sha256(app_id.encode()).hexdigest()
    descriptor = os.open(root / (key + '.lock'), os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(descriptor, 'r+') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError('Another TLS ingress already owns this Feishu app on this host') from error
        yield config

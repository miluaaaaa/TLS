"""Durable FIFO for idempotent selection callbacks; never executes Codex turns."""
from __future__ import annotations
import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path


class CallbackQueue:
    def __init__(self, path: Path):
        self.ready = threading.Event()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        self.path.chmod(0o600)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE IF NOT EXISTS callbacks (id INTEGER PRIMARY KEY, event_key TEXT UNIQUE, payload TEXT NOT NULL, created REAL NOT NULL, state TEXT NOT NULL DEFAULT "pending", result TEXT, attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT "")')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=0.25)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA synchronous=FULL')
        return db

    def enqueue(self, payload: dict, now=None):
        event = payload.get('event', {})
        event_id = payload.get('header', {}).get('event_id', '')
        actor = event.get('operator', {}).get('open_id', '')
        message = event.get('context', {}).get('open_message_id', '')
        command = event.get('action', {}).get('value', {}).get('action', '')
        if not event_id or not actor or not message or command not in ('notification_select', 'question_freeform', 'qyp_notification_select'):
            raise ValueError('Invalid selection callback')
        key = hashlib.sha256((actor + ':' + event_id).encode()).hexdigest()
        with self.connect() as db:
            existing = db.execute('SELECT payload,state FROM callbacks WHERE event_key=?', (key,)).fetchone()
            if existing:
                if json.loads(existing['payload']) != payload:
                    raise ValueError('Conflicting event replay')
                return False
            if db.execute('SELECT count(*) FROM callbacks WHERE state IN ("pending","applied")').fetchone()[0] >= 1000:
                raise ValueError('Selection queue is full')
            db.execute('INSERT INTO callbacks(event_key,payload,created) VALUES(?,?,?)',
                       (key, json.dumps(payload, ensure_ascii=False), time.time() if now is None else now))
        self.ready.set()
        return True

    def process_one(self, handler, publish, now=None):
        """One worker only. Replay before result persistence is safe for selection."""
        now = time.time() if now is None else now
        with self.connect() as db:
            row = db.execute('SELECT * FROM callbacks WHERE state IN ("pending","applied") ORDER BY id LIMIT 1').fetchone()
        if not row or row['next_attempt'] > now:
            return False
        payload = json.loads(row['payload'])
        try:
            if row['state'] == 'pending':
                if now - row['created'] > 300:
                    # Do not switch a user's target using an old queued click.
                    result = {'toast': {'type': 'error', 'content': '选择请求已过期，请重新点击“对话”。'}}
                else:
                    result = handler(payload)
                with self.connect() as db:
                    db.execute('UPDATE callbacks SET state="applied",result=? WHERE id=?',
                               (json.dumps(result, ensure_ascii=False), row['id']))
            else:
                result = json.loads(row['result'])
            if publish(payload, result) is False:
                raise RuntimeError('card-update-failed')
            with self.connect() as db:
                db.execute('UPDATE callbacks SET state="done",error="" WHERE id=?', (row['id'],))
        except Exception as exc:
            attempts = row['attempts'] + 1
            with self.connect() as db:
                db.execute('UPDATE callbacks SET attempts=?,next_attempt=?,state=CASE WHEN ? >= 3 THEN "failed" ELSE state END,error=? WHERE id=?',
                           (attempts, now + 2 ** attempts, attempts, type(exc).__name__, row['id']))
        return True

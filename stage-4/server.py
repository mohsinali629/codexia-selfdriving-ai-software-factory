"""Single writer HTTP API with a crash-durable, replayable command history."""
import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from domain import Domain, Error
from fleet import Fleet
from temporal import Timeline
from legacy import Domain as LegacyDomain


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def reject(*_):
    raise ValueError("invalid JSON")


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        reject()
    return obj


def failure(status, code):
    return status, {"error": {"code": code, "message": code.replace("_", " ")}}


class State:
    def __init__(self, model=Timeline):
        self.domain = model()
        self.replies = {}

    def execute(self, token, method, path, query, body, key):
        caller = self.domain.authenticate(token)
        if method == "GET":
            return self.domain.prepare(caller, method, path, query, body)(), False
        valid_key = isinstance(key, str) and 1 <= len(key) <= 200
        identity = caller, key
        try:
            apply = self.domain.prepare(caller, method, path, query, body)
        except Error as error:
            # Path and body errors precede key checks. Remember a first refusal
            # because the path may become valid after advisory publication.
            if not valid_key or identity in self.replies:
                raise
            reply = failure(*error.args)
            self.replies[identity] = (path, encode(body)), reply
            return reply, True
        if not valid_key:
            raise Error(422, "validation_failed")
        signature = path, encode(body)
        if identity in self.replies:
            original, reply = self.replies[identity]
            if signature != original:
                raise Error(409, "idempotency_key_reuse")
            return reply, False
        try:
            minimum = self.domain.day
            if isinstance(self.domain, Timeline) and path.endswith("/scans"):
                minimum = max(self.domain.floor, minimum - 14)
            if body["day"] < minimum:
                raise Error(409, "stale_time")
            status, value = apply()
            self.domain.day = max(self.domain.day, body["day"])
            # Snapshot mutable domain records for future retries.
            reply = status, json.loads(encode(value))
        except Error as error:
            reply = failure(*error.args)
        self.replies[identity] = signature, reply
        return reply, True


def migrate(events, stage, model):
    """Replay old policy for exact receipts, only successful writes for live state."""
    if not isinstance(events, list) or not events:
        reject()
    old_model = {1: LegacyDomain, 2: Domain, 3: Fleet}[stage]
    original = initial(events[0], old_model)
    current = initial(events[0], model)
    for event in events[1:]:
        if type(event) is not list or len(event) != 4:
            reject()
        token, path, body, key = event
        (status, _), recorded = original.execute(token, "POST", path, {}, body, key)
        if not recorded:
            reject()
        if status < 300 and path == "/plans":
            # A prior plan only consumes its day. Its exact receipt is copied
            # below, and installation is exclusively driven by later scans.
            current.domain.planned.add(body["day"])
            if isinstance(current.domain, Fleet) and body["day"] > current.domain.day:
                current.domain.snapshots[current.domain.day] = current.domain.snapshot()
            current.domain.day = body["day"]
        elif status < 300:
            (new_status, _), _ = current.execute(token, "POST", path, {}, body, key)
            if new_status != status:
                reject()
    current.replies = original.replies
    if stage == 2:
        current.domain.earliest = current.domain.day
        current.domain.snapshots.clear()
    if stage == 3:
        current.domain.floor = current.domain.day
    return current


def initial(first, model):
    if isinstance(first, dict):
        if first.keys() == {"stage1"} and model is not LegacyDomain:
            return migrate(first["stage1"], 1, model)
        if first.keys() == {"stage2"} and issubclass(model, Fleet):
            return migrate(first["stage2"], 2, model)
        if first.keys() == {"stage3"} and model is Timeline:
            return migrate(first["stage3"], 3, model)
    state = State(model)
    state.domain.reset(first)
    return state


def restore(events):
    state = State()
    if events:
        state = initial(events[0], Timeline)
        for event in events[1:]:
            if type(event) is not list or len(event) != 4:
                reject()
            token, path, body, key = event
            _, recorded = state.execute(token, "POST", path, {}, body, key)
            if not recorded:
                reject()
    return state


def export(events, stage=4):
    payload = events if stage == 1 else {"stage": stage, "history": events}
    digest = hashlib.sha256(encode(payload).encode()).hexdigest()
    doc = {"history": events, "sha256": digest}
    if stage != 1:
        doc["stage"] = stage
    return doc


class Service:
    def __init__(self, filename):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS history (event TEXT NOT NULL)")
        self.state = restore(self.history())

    def history(self):
        return [json.loads(row[0]) for row in
                self.db.execute("SELECT event FROM history ORDER BY rowid")]

    def replace(self, events):
        candidate = restore(events)
        with self.db:
            self.db.execute("DELETE FROM history")
            self.db.executemany("INSERT INTO history VALUES (?)",
                                ((encode(event),) for event in events))
        self.state = candidate

    def dispatch(self, method, path, query, token, key, body):
        if method == "GET" and path == "/health":
            return 200, {"ready": True}
        if method == "GET" and path == "/_test/export":
            return 200, export(self.history())
        if method == "POST" and path == "/_test/reset":
            if isinstance(body, dict) and body.keys() & {"stage1", "stage2", "stage3"}:
                reject()
            self.replace([body])
            return 204, None
        if method == "POST" and path == "/_test/import":
            if not isinstance(body, dict) or type(body.get("history")) is not list:
                reject()
            events = body["history"]
            if body == export(events, 1):
                events = [{"stage1": events}] if events else []
            elif body == export(events, 2):
                events = [{"stage2": events}] if events else []
            elif body == export(events, 3):
                events = [{"stage3": events}] if events else []
            elif body != export(events):
                reject()
            try:
                self.replace(events)
            except Error:
                reject()
            return 204, None
        reply, recorded = self.state.execute(token, method, path, query, body, key)
        if recorded:
            try:
                with self.db:
                    self.db.execute("INSERT INTO history VALUES (?)",
                                    (encode([token, path, body, key]),))
            except Exception:
                self.state = restore(self.history())
                raise
        return reply


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def handle_request(self):
        body = None
        try:
            size = int(self.headers.get("Content-Length", 0))
            if size < 0 or self.headers.get("Transfer-Encoding"):
                self.close_connection = True
                reject()
            raw = self.rfile.read(size)
            if raw:
                try:
                    body = json.loads(raw.decode(), object_pairs_hook=unique,
                                      parse_constant=reject)
                except (ValueError, RecursionError):
                    body = None  # Let authorization and path checks run first.
            url = urlsplit(self.path)
            if self.command == "GET" and url.path == "/dashboard":
                page = Path(__file__).with_name("dashboard.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(page)
                return
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else None
            with service.lock:
                status, value = service.dispatch(
                    self.command, unquote(url.path),
                    dict(parse_qsl(url.query, keep_blank_values=True)),
                    token, self.headers.get("Idempotency-Key"), body)
                data = b"" if status == 204 else encode(value).encode()
        except Error as error:
            status, value = failure(*error.args)
            data = encode(value).encode()
        except (ValueError, TypeError, KeyError, RecursionError, AttributeError):
            status, value = failure(422, "validation_failed")
            data = encode(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = handle_request


if __name__ == "__main__":
    service = Service(os.getenv("DATABASE", "exposure.sqlite"))
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer(("0.0.0.0", int(os.getenv("PORT", "8080"))), Handler).serve_forever()

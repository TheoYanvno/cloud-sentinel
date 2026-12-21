"""A small local web server for the dashboard: it serves the React page and the findings from the SQLite file.
It listens on this computer only (127.0.0.1) and only reads."""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .rules import RULES
from .store import Store

DIST = Path(__file__).resolve().parent.parent / "dashboard" / "dist"


def serve(db_path: str, port: int = 8765) -> None:
    Store(db_path).db.close()  # makes the file and tables if they aren't there yet

    class Handler(BaseHTTPRequestHandler):
        def send(self, code: int, body: bytes, kind: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path == "/api/findings":
                store = Store(db_path)  # one connection per request: the server answers on several threads
                try:
                    body = json.dumps({"findings": store.findings(), "scans": store.scans(), "rules": {k: v.__dict__ for k, v in RULES.items()}})
                finally:
                    store.db.close()
                return self.send(200, body.encode(), "application/json")
            file = (DIST / (path.lstrip("/") or "index.html")).resolve()
            if DIST in file.parents and file.is_file():
                return self.send(200, file.read_bytes(), mimetypes.guess_type(file.name)[0] or "application/octet-stream")
            self.send(404, b"Not found", "text/plain")

        def log_message(self, *args):
            pass

    print(f"CloudSentinel dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()

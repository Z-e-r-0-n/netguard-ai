"""Minimal localhost API for durable analyst feedback."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .live import LiveStore, REVIEW_STATUSES


def _route_path(target: str) -> str:
    return urlsplit(target).path.rstrip("/") or "/"


class ReviewHandler(BaseHTTPRequestHandler):
    database = Path("var/live/netguard.sqlite3")
    server_version = "NetGuardReview/1.0"

    def _json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler contract
        path = _route_path(self.path)
        if path == "/health":
            self._json(200, {"status": "ok"})
            return
        if path != "/reviews":
            self._json(404, {"error": "not found"})
            return
        store = LiveStore(self.database)
        try:
            self._json(200, list(store.reviews().values()))
        finally:
            store.close()

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler contract
        if _route_path(self.path) != "/review":
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 2 or length > 16_384:
                raise ValueError("Request body must be between 2 and 16384 bytes.")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object.")
            store = LiveStore(self.database)
            try:
                review = store.save_review(
                    str(payload.get("incident_id") or ""),
                    str(payload.get("status") or ""),
                    analyst=str(payload.get("analyst") or ""),
                    owner=str(payload.get("owner") or ""),
                    classification_reason=str(payload.get("classification_reason") or ""),
                    note=str(payload.get("note") or ""),
                )
            finally:
                store.close()
            self._json(200, review)
        except (ValueError, json.JSONDecodeError) as error:
            self._json(400, {"error": str(error), "allowed_statuses": sorted(REVIEW_STATUSES)})

    def log_message(self, format: str, *args: Any) -> None:
        print(f"review-api {self.address_string()} {format % args}")


def serve_review_api(database: str | Path, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Serve the feedback API on a loopback address only."""
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("The review API may only bind to a loopback address.")
    handler = type("ConfiguredReviewHandler", (ReviewHandler,), {"database": Path(database)})
    server = ThreadingHTTPServer((host, port), handler)
    print(f"NetGuard review API listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

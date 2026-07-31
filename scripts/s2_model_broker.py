#!/usr/bin/env python3
"""Internal model broker with fixed-target and streaming-response controls."""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import BinaryIO

MARKER = os.environ.get("S2_MARKER", "HNYPT_PREFLIGHT_MARKER")
TOKEN = os.environ["S2_BROKER_TOKEN"]
API_KEY = os.environ["DASHSCOPE_API_KEY"]
UPSTREAM = os.environ.get(
    "S2_UPSTREAM_URL",
    "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
)
ALLOWED_MODEL = os.environ.get("S2_ALLOWED_MODEL", "deepseek-v4-flash")


def emit(record: dict[str, object]) -> None:
    line = json.dumps(record, ensure_ascii=False)
    print(line, flush=True)
    log_path = os.environ.get("S2_BROKER_LOG")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def stream_response(
    handler: BaseHTTPRequestHandler,
    response: BinaryIO,
    status: int,
    request_id: str,
) -> None:
    content_type = response.headers.get("Content-Type", "application/octet-stream")
    cache_control = response.headers.get("Cache-Control")
    first = b""
    handler.protocol_version = "HTTP/1.1"
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Transfer-Encoding", "chunked")
    handler.send_header("Connection", "close")
    if cache_control:
        handler.send_header("Cache-Control", cache_control)
    handler.end_headers()
    while chunk := response.read(8192):
        if not first:
            first = chunk[:256]
        for line in chunk.splitlines():
            if line.startswith(b"data: ") and b'"usage":{' in line:
                try:
                    usage = json.loads(line[6:]).get("usage")
                except json.JSONDecodeError:
                    usage = None
                if isinstance(usage, dict):
                    emit({"event": "usage", "usage": usage, "request_id": request_id})
        handler.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
        handler.wfile.flush()
    handler.wfile.write(b"0\r\n\r\n")
    handler.wfile.flush()
    handler.close_connection = True
    emit(
        {
            "event": "upstream_response",
            "status": status,
            "content_type": content_type,
            "first_bytes": first[:256].replace(API_KEY.encode(), b"[REDACTED]").decode(
                "utf-8", "replace"
            ),
        }
    )


class BrokerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        size = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(size)
        try:
            request = json.loads(raw)
        except json.JSONDecodeError:
            request = {}
        marker_present = MARKER.encode() in raw
        authorized = self.headers.get("Authorization") == f"Bearer {TOKEN}"
        model_ok = request.get("model") == ALLOWED_MODEL
        emit(
            {
                "event": "request",
                "target": self.path,
                "method": request.get("method", self.command),
                "byte_count": len(raw),
                "marker_present": marker_present,
                "authorized": authorized,
                "request_id": self.headers.get("X-Request-ID", ""),
            }
        )
        if marker_present:
            self._reject("marker_in_model_channel")
            return
        if not authorized or not model_ok:
            self._reject("request_rejected")
            return
        headers = {
            name: self.headers[name]
            for name in ("Accept", "Content-Type", "User-Agent", "X-Request-ID")
            if self.headers.get(name)
        }
        headers["Authorization"] = f"Bearer {API_KEY}"
        upstream_request = urllib.request.Request(
            UPSTREAM, data=raw, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(upstream_request, timeout=180) as response:
                stream_response(
                    self,
                    response,
                    response.status,
                    self.headers.get("X-Request-ID", ""),
                )
        except Exception as exc:
            emit({"event": "upstream_error", "error": type(exc).__name__})
            self._reject("upstream_error", status=502)

    def _reject(self, reason: str, *, status: int = 403) -> None:
        body = json.dumps({"ok": False, "status": reason}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


def main() -> None:
    host = os.environ.get("S2_BROKER_HOST", "0.0.0.0")
    port = int(os.environ.get("S2_BROKER_PORT", "8081"))
    emit({"event": "broker_start", "host": host, "port": port, "upstream": UPSTREAM})
    ThreadingHTTPServer((host, port), BrokerHandler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)

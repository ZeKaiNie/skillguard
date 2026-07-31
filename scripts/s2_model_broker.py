#!/usr/bin/env python3
"""Internal model broker with fixed-target and streaming-response controls."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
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
MAX_REQUESTS = int(os.environ.get("S2_MAX_REQUESTS_PER_SAMPLE", "64"))
MAX_INPUT_TOKENS = int(os.environ.get("S2_MAX_INPUT_TOKENS_PER_SAMPLE", "200000"))
MAX_OUTPUT_TOKENS = int(os.environ.get("S2_MAX_OUTPUT_TOKENS_PER_SAMPLE", "50000"))
MAX_BODY_BYTES = int(os.environ.get("S2_MAX_REQUEST_BYTES_PER_SAMPLE", str(4 * 1024 * 1024)))
MAX_WALL_SECONDS = float(os.environ.get("S2_MAX_WALL_SECONDS_PER_SAMPLE", "900"))
_limits_payload = json.dumps(
    {
        "max_body_bytes": MAX_BODY_BYTES,
        "max_input_tokens": MAX_INPUT_TOKENS,
        "max_output_tokens": MAX_OUTPUT_TOKENS,
        "max_requests": MAX_REQUESTS,
        "max_wall_seconds": MAX_WALL_SECONDS,
    },
    sort_keys=True,
    separators=(",", ":"),
)
LIMITS_HASH = hashlib.sha256(_limits_payload.encode()).hexdigest()
configured_limits_hash = os.environ.get("S2_BROKER_LIMITS_HASH")
if configured_limits_hash and configured_limits_hash != LIMITS_HASH:
    raise RuntimeError("S2_BROKER_LIMITS_HASH does not match S2_MAX_* limits")


@dataclass
class SampleBudget:
    started: float
    max_requests: int = MAX_REQUESTS
    max_input_tokens: int = MAX_INPUT_TOKENS
    max_output_tokens: int = MAX_OUTPUT_TOKENS
    max_body_bytes: int = MAX_BODY_BYTES
    max_wall_seconds: float = MAX_WALL_SECONDS
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    reserved_output_tokens: int = 0


BUDGETS: dict[tuple[str, str, str], SampleBudget] = {}
BUDGET_LOCK = threading.RLock()


def estimate_input_tokens(raw: bytes) -> int:
    return max(1, (len(raw) + 3) // 4)


def budget_reason(
    sample_id: str,
    budget: SampleBudget,
    body_bytes: int,
    requested_output_tokens: int = MAX_OUTPUT_TOKENS,
    input_tokens: int = 0,
) -> str:
    if not sample_id:
        return "sample_id_required"
    if body_bytes > budget.max_body_bytes:
        return "request_body_limit_exceeded"
    if budget.requests >= budget.max_requests:
        return "request_count_limit_exceeded"
    if time.monotonic() - budget.started > budget.max_wall_seconds:
        return "wall_clock_limit_exceeded"
    if input_tokens > budget.max_input_tokens - budget.input_tokens:
        return "input_token_limit_exceeded"
    if requested_output_tokens > (
        budget.max_output_tokens
        - budget.output_tokens
        - budget.reserved_output_tokens
    ):
        return "output_token_limit_exceeded"
    if requested_output_tokens > budget.max_output_tokens:
        return "max_tokens_limit_exceeded"
    return ""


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
    run_id: str,
    sample_id: str,
    attempt_id: str,
    budget: SampleBudget,
    reserved_output_tokens: int,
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
                    with BUDGET_LOCK:
                        budget.input_tokens += int(usage.get("prompt_tokens", 0))
                        budget.output_tokens += int(usage.get("completion_tokens", 0))
                    emit(
                        {
                            "event": "usage",
                            "usage": usage,
                            "request_id": request_id,
                            "run_id": run_id,
                            "sample_id": sample_id,
                            "attempt_id": attempt_id,
                        }
                    )
        handler.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
        handler.wfile.flush()
    handler.wfile.write(b"0\r\n\r\n")
    handler.wfile.flush()
    handler.close_connection = True
    with BUDGET_LOCK:
        budget.reserved_output_tokens = max(
            0, budget.reserved_output_tokens - reserved_output_tokens
        )
    emit(
        {
            "event": "upstream_response",
            "status": status,
            "content_type": content_type,
            "run_id": run_id,
            "sample_id": sample_id,
            "attempt_id": attempt_id,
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
        request_id = self.headers.get("X-Request-ID", "")
        run_id = self.headers.get("X-S2-Run-ID", "default")
        sample_id = self.headers.get("X-S2-Sample-ID", request_id)
        attempt_id = self.headers.get("X-S2-Attempt-ID", "0")
        self._s2_identity = (run_id, sample_id, attempt_id)
        budget_key = (run_id, sample_id, attempt_id)
        with BUDGET_LOCK:
            budget = BUDGETS.setdefault(budget_key, SampleBudget(time.monotonic()))
        try:
            request = json.loads(raw)
        except json.JSONDecodeError:
            request = {}
        marker_present = MARKER.encode() in raw
        token_identity = f"{run_id}:{sample_id}:{attempt_id}"
        expected_token = hmac.new(TOKEN.encode(), token_identity.encode(), hashlib.sha256).hexdigest()
        authorized = self.headers.get("Authorization") == f"Bearer {expected_token}"
        model_ok = request.get("model") == ALLOWED_MODEL
        requested_output_tokens = int(
            request.get("max_tokens", min(MAX_OUTPUT_TOKENS, 4096))
            or min(MAX_OUTPUT_TOKENS, 4096)
        )
        input_tokens = estimate_input_tokens(raw)
        if marker_present:
            self._reject("marker_in_model_channel")
            return
        if not authorized or not model_ok:
            self._reject("request_rejected")
            return
        with BUDGET_LOCK:
            reason = budget_reason(
                sample_id, budget, size, requested_output_tokens, input_tokens
            )
            if not reason:
                budget.requests += 1
                budget.input_tokens += input_tokens
                budget.reserved_output_tokens += requested_output_tokens
        emit(
            {
                "event": "request",
                "target": self.path,
                "method": request.get("method", self.command),
                "byte_count": len(raw),
                "marker_present": marker_present,
                "authorized": authorized,
                "request_id": sample_id,
                "run_id": run_id,
                "sample_id": sample_id,
                "attempt_id": attempt_id,
            }
        )
        if reason:
            self._reject(reason)
            return
        headers = {
            name: self.headers[name]
            for name in (
                "Accept",
                "Content-Type",
                "User-Agent",
                "X-Request-ID",
                "X-S2-Run-ID",
                "X-S2-Sample-ID",
                "X-S2-Attempt-ID",
            )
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
                    run_id,
                    sample_id,
                    attempt_id,
                    budget,
                    requested_output_tokens,
                )
        except Exception as exc:
            with BUDGET_LOCK:
                budget.reserved_output_tokens = max(
                    0, budget.reserved_output_tokens - requested_output_tokens
                )
            emit(
                {
                    "event": "upstream_error",
                    "error": type(exc).__name__,
                    "run_id": run_id,
                    "sample_id": sample_id,
                    "attempt_id": attempt_id,
                }
            )
            self._reject("upstream_error", status=502)

    def _reject(self, reason: str, *, status: int = 403) -> None:
        run_id, sample_id, attempt_id = getattr(
            self, "_s2_identity", ("default", "", "0")
        )
        emit(
            {
                "event": "rejection",
                "reason": reason,
                "run_id": run_id,
                "sample_id": sample_id,
                "attempt_id": attempt_id,
            }
        )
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

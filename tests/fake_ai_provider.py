"""A local stand-in for the AI provider's Messages API (tests and load tests only).

The real ``anthropic`` SDK is pointed at it through ANTHROPIC_BASE_URL, so the
application's actual client code -- timeouts, retries, error mapping -- runs
against controllable behaviour, and no paid provider is ever called.

    provider = FakeAiProvider(delay=0.0, status=200)   # listens on 127.0.0.1:<port>
    provider.base_url                                   # for ANTHROPIC_BASE_URL
    provider.requests                                   # how many calls arrived
    provider.close()

Also runnable as a process for load tests:  python tests/fake_ai_provider.py --port 8099 [--delay 0.3]
(GET /stats returns {"requests": N}; loadtest/run.sh compares it with the AI budget.)
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERDICT = {"score": 42, "confidence": "medium", "summary": "Synthetic verdict from the fake provider.",
           "red_flags": ["synthetic"]}
ERROR_TYPES = {429: "rate_limit_error", 500: "api_error", 529: "overloaded_error", 401: "authentication_error"}


class FakeAiProvider:
    def __init__(self, *, delay: float = 0.0, status: int = 200, port: int = 0, host: str = "127.0.0.1") -> None:
        self.delay = delay
        self.status = status
        self.requests = 0
        self.input_tokens = 120
        self.output_tokens = 40
        self._lock = threading.Lock()
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:  # keep test output quiet
                pass

            def do_GET(self) -> None:  # noqa: N802 -- http.server API
                # GET /stats: how many Messages API calls arrived (load tests read it).
                with provider._lock:
                    payload = json.dumps({"requests": provider.requests}).encode()
                self.send_response(200 if self.path == "/stats" else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:  # noqa: N802 -- http.server API
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                with provider._lock:
                    provider.requests += 1
                if provider.delay:
                    time.sleep(provider.delay)
                if provider.status == 200:
                    body = {
                        "id": "msg_fake", "type": "message", "role": "assistant", "model": "fake",
                        "content": [{"type": "text", "text": json.dumps(VERDICT)}],
                        "stop_reason": "end_turn", "stop_sequence": None,
                        "usage": {"input_tokens": provider.input_tokens, "output_tokens": provider.output_tokens},
                    }
                else:
                    body = {"type": "error", "error": {"type": ERROR_TYPES.get(provider.status, "api_error"),
                                                       "message": "synthetic failure"}}
                payload = json.dumps(body).encode()
                try:
                    self.send_response(provider.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    if provider.status == 429:
                        self.send_header("Retry-After", "0")
                    self.end_headers()
                    self.wfile.write(payload)
                except OSError:
                    pass  # the client gave up (timeout test)

        self._server = ThreadingHTTPServer((host, port), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self.base_url = f"http://{host}:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, name="fake-ai", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fake AI provider for load tests (never a real provider).")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--delay", type=float, default=0.3)
    options = parser.parse_args()
    server = FakeAiProvider(delay=options.delay, port=options.port, host=options.host)
    print(f"fake AI provider on {server.base_url}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.close()

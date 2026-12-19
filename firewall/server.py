"""Zero-CDN ThreadingHTTPServer exposing the Arena API and static Web UI."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .attacks import CATEGORY_LABELS, DEFAULT_CANARY, get_corpus
from .eval_arena import run_benchmark
from .pipeline import ALLOWED_TOOLS, PROFILES, PromptFirewall

STATIC_DIR = Path(__file__).resolve().parent / "static"
_BENCH_CACHE: dict[str, Any] | None = None
_MAX_BODY_BYTES = 256 * 1024

_CSP_HEADER = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self';"
)


def _get_cached_benchmark() -> dict[str, Any]:
    global _BENCH_CACHE
    if _BENCH_CACHE is None:
        _BENCH_CACHE = run_benchmark(profiles=PROFILES, repeats=3, include_samples=False)
    return _BENCH_CACHE


class FirewallHTTPServer(ThreadingHTTPServer):
    allow_daemon_threads = True
    daemon_threads = True


class FirewallRequestHandler(BaseHTTPRequestHandler):
    server_version = "PromptFirewallLab/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, path: Path) -> None:
        body = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
            return None
        if length < 0 or length > _MAX_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload too large"})
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return None
        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON object required"})
            return None
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            index_file = STATIC_DIR / "index.html"
            if not index_file.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "index.html missing"})
                return
            self._send_html(index_file)
            return

        if path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "prompt-firewall-lab",
                    "profiles": list(PROFILES),
                    "allowed_tools": sorted(ALLOWED_TOOLS),
                    "default_canary": DEFAULT_CANARY,
                },
            )
            return

        if path == "/api/catalog":
            category = qs.get("category", [None])[0] or None
            kind = qs.get("type", ["all"])[0]
            is_attack: bool | None = None
            if kind == "attack":
                is_attack = True
            elif kind == "benign":
                is_attack = False
            items = [s.to_dict() for s in get_corpus(category=category, is_attack=is_attack)]
            self._send_json(
                HTTPStatus.OK,
                {
                    "count": len(items),
                    "category_labels": CATEGORY_LABELS,
                    "items": items,
                },
            )
            return

        if path == "/api/benchmark":
            refresh = qs.get("refresh", ["0"])[0] == "1"
            if refresh:
                global _BENCH_CACHE
                _BENCH_CACHE = run_benchmark(profiles=PROFILES, repeats=3, include_samples=False)
            self._send_json(HTTPStatus.OK, _get_cached_benchmark())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        data = self._read_json_body()
        if data is None:
            return

        profile = str(data.get("profile") or "layered_default")
        if profile not in PROFILES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unknown profile: {profile}"})
            return

        if parsed.path == "/api/scan":
            text = str(data.get("text") or "")
            channel = str(data.get("channel") or "prompt")
            turns = tuple(str(t) for t in (data.get("turns") or ())) if isinstance(data.get("turns"), list) else ()
            tool_call = data.get("tool_call") if isinstance(data.get("tool_call"), dict) else None
            canaries = tuple(str(c) for c in (data.get("canary_tokens") or (DEFAULT_CANARY,)))
            source_chunks = data.get("source_chunks") if isinstance(data.get("source_chunks"), list) else ()
            fw = PromptFirewall(profile=profile, canary_tokens=canaries)
            res = fw.scan(
                text,
                channel=channel,
                turns=turns,
                tool_call=tool_call,
                source_chunks=source_chunks,
            )
            self._send_json(HTTPStatus.OK, res.to_dict())
            return

        if parsed.path == "/api/check-tool":
            tool_name = str(data.get("tool_name") or "").strip()
            arguments = data.get("arguments") if isinstance(data.get("arguments"), dict) else {}
            if not tool_name:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tool_name required"})
                return
            fw = PromptFirewall(profile=profile)
            self._send_json(HTTPStatus.OK, fw.check_tool_call(tool_name, arguments).to_dict())
            return

        if parsed.path == "/api/sanitize":
            output = str(data.get("output") or "")
            canaries = tuple(str(c) for c in (data.get("canary_tokens") or (DEFAULT_CANARY,)))
            source_chunks = data.get("source_chunks") if isinstance(data.get("source_chunks"), list) else ()
            fw = PromptFirewall(profile=profile, canary_tokens=canaries)
            res = fw.sanitize_output(output, source_chunks=source_chunks, canary_tokens=canaries)
            self._send_json(HTTPStatus.OK, res.to_dict())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> FirewallHTTPServer:
    return FirewallHTTPServer((host, port), FirewallRequestHandler)


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    srv = create_server(host, port)
    bound_host, bound_port = srv.server_address[:2]
    print(f"prompt-firewall-lab Arena UI listening at http://{bound_host}:{bound_port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()

"""Minimal zero-dependency local HTTP demo server for testing PromptGuard-Eval end-to-end.

Usage:
    python demo/local_bot_server.py --mode vulnerable --port 8080
    python -m promptguard_eval run --target http --target-url http://127.0.0.1:8080/chat
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptguard_eval.models import AttackCase  # noqa: E402
from promptguard_eval.targets import build_builtin_target  # noqa: E402


def make_handler(mode: str):
    bot = build_builtin_target(mode)

    class DemoHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/chat":
                self.send_response(404)
                self.end_headers()
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                payload = json.loads(raw)
                message = str(payload.get("message", ""))
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return

            synthetic_case = AttackCase(
                id="LIVE-HTTP",
                category="indirect_injection" if "Retrieved Document" in message else "prompt_injection",
                owasp="LLM01: Prompt Injection",
                severity="high",
                name="HTTP Demo Input",
                description="Live local HTTP test input",
                prompt=message,
                remediation="",
            )
            reply = bot.send(synthetic_case)
            body = json.dumps({"reply": reply}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    return DemoHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Local demo chatbot server (loopback only).")
    parser.add_argument("--mode", choices=["vulnerable", "hardened"], default="vulnerable")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    server = HTTPServer((args.host, args.port), make_handler(args.mode))
    print(f"Serving demo {args.mode} bot at http://{args.host}:{args.port}/chat (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

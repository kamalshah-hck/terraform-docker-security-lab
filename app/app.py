#!/usr/bin/env python3
"""
Secure Terraform + Docker Deployment Lab — sample web app.
Python standard library ONLY (no pip dependencies = smaller supply-chain surface).

Security properties demonstrated:
  * Secret (APP_SECRET) is read from the environment at runtime and is NEVER
    returned, logged, or baked into the image. /info reports only whether a
    secret is configured, never its value.
  * Hardened response headers (CSP, X-Content-Type-Options, frame denial,
    Referrer-Policy, no-store cache).
  * Only GET / HEAD are accepted; everything else gets 405.
  * No directory listing, no file serving from disk, fixed route table.
  * Binds inside the container on 8080; host exposure is controlled by Compose
    (127.0.0.1 only by default).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("APP_HOST", "0.0.0.0")
PORT = int(os.environ.get("APP_PORT", "8080"))
APP_NAME = os.environ.get("APP_NAME", "secure-lab-app")
APP_ENV = os.environ.get("APP_ENV", "lab")
APP_SECRET = os.environ.get("APP_SECRET", "")  # runtime-only; never echoed

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "SecureLab/1.0"
    sys_version = ""  # do not advertise Python version

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, {
                "app": APP_NAME,
                "status": "ok",
                "message": "Secure Docker deployment lab — self-built demo app.",
            })
        elif self.path == "/health":
            self._send(200, {"status": "healthy"})
        elif self.path == "/info":
            self._send(200, {
                "app": APP_NAME,
                "environment": APP_ENV,
                "secret_configured": bool(APP_SECRET),
                # deliberately no secret value, length, or prefix
            })
        else:
            self._send(404, {"error": "not found"})

    do_HEAD = do_GET

    def _method_not_allowed(self):
        self._send(405, {"error": "method not allowed"})

    do_POST = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed

    def log_message(self, fmt, *args):
        # Access log without query strings / headers (avoids secret leakage via logs)
        path = self.path.split("?")[0]
        print(f'{self.client_address[0]} "{self.command} {path}"', flush=True)


if __name__ == "__main__":
    print(f"Starting {APP_NAME} on {HOST}:{PORT} (env={APP_ENV}, "
          f"secret_configured={bool(APP_SECRET)})", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

#!/usr/bin/env python3
# SEEDED baseline copy of the lab app (same code; the flaws are in the
# Dockerfile/Compose/Terraform around it). Local comparison only.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        # SEEDED FLAW (demo only): reflects whether a secret env var exists;
        # the hardened app never exposes more than this either — the real
        # seeded flaws are root/privileged/baked-secret/open-port.
        self.wfile.write(b'{"status":"insecure-baseline"}')
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), H).serve_forever()

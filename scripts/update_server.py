#!/usr/bin/env python3
"""Minimal local HTTP update server for testing Rust OS OTA updates in QEMU or VirtualBox.

Usage:
    python3 scripts/update_server.py [port] [version]

Inside QEMU / VirtualBox (NAT mode), Rust OS reaches this server at:
    http://10.0.2.2:<port>/latest.json
"""

import hashlib
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
VERSION = sys.argv[2] if len(sys.argv) > 2 else "0.10.1"
KERNEL_PATH = sys.argv[3] if len(sys.argv) > 3 else None

if KERNEL_PATH:
    with open(KERNEL_PATH, "rb") as f:
        PAYLOAD = f.read()
    PKG_NAME = f"rust-os-v{VERSION}-kernel.elf"
else:
    PAYLOAD = f"Rust OS v{VERSION} update package payload (demo).\n".encode("utf-8")
    PKG_NAME = f"rust-os-v{VERSION}.pkg"

SHA256 = hashlib.sha256(PAYLOAD).hexdigest()

MANIFEST = json.dumps({
    "version": VERSION,
    "url": f"http://10.0.2.2:{PORT}/{PKG_NAME}",
    "sha256": SHA256,
    "notes": f"Rust OS v{VERSION} real kernel update!",
}, indent=2).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/latest.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(MANIFEST)))
            self.end_headers()
            self.wfile.write(MANIFEST)
        elif self.path.endswith(".pkg") or self.path.endswith(".elf"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        print(f"[update-server] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    print(f"Serving Rust OS update v{VERSION} on http://0.0.0.0:{PORT}/latest.json", flush=True)
    print(f"SHA-256: {SHA256}", flush=True)
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

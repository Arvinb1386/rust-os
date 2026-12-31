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

# Browser JavaScript smoke pages: /js-test.html loads /js-lib.js, mutates the DOM,
# handles a click and schedules a timer. The kernel's smoke_js check expects the
# rendered page to contain "JS-OK" and "lib-42" with the title "JS Smoke OK".
JS_LIB = """function libLabel(v) { return 'lib-' + (v * 2); }
document.getElementById('ext').textContent = libLabel(21);
""".encode("utf-8")

JS_TEST = """<!DOCTYPE html>
<html><head><title>JS Smoke</title>
<style>body { background: #101820; color: #f0f0f0; } .ok { color: #00ff88; }</style>
</head><body>
<h1 id="hdr">pending</h1>
<p id="ext">no-lib</p>
<ul id="list"></ul>
<a id="lnk" href="/other.html" onclick="return false">stay</a>
<script src="/js-lib.js"></script>
<script>
var n = 0;
for (var i = 1; i <= 4; i++) { n += i; }
var arr = [5, 2, 9, 1].sort(function(a, b) { return a - b; });
var obj = JSON.parse('{"a":[1,2,3],"b":{"c":"ok"}}');
var ok = n === 10 && arr.join('') === '1259' && obj.b.c === 'ok' && /^\\d+$/.test('12345') && 'a-b-c'.split('-').reverse().join('') === 'c-b-a';
var li = document.createElement('li');
li.textContent = 'created';
document.getElementById('list').appendChild(li);
document.getElementById('hdr').className = ok ? 'ok' : 'bad';
document.getElementById('hdr').textContent = 'JS-OK ' + n;
var clicked = false;
document.getElementById('lnk').addEventListener('click', function(e) {
  e.preventDefault();
  clicked = true;
  document.title = 'JS Smoke OK';
});
document.getElementById('lnk').click();
setTimeout(function() { if (clicked) { document.getElementById('ext').textContent += '!'; } }, 10);
</script>
</body></html>
""".encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/latest.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(MANIFEST)))
            self.end_headers()
            self.wfile.write(MANIFEST)
        elif self.path == "/net.txt":
            body = b"SOCKET-OK\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/js-test.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(JS_TEST)))
            self.end_headers()
            self.wfile.write(JS_TEST)
        elif self.path == "/js-lib.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(JS_LIB)))
            self.end_headers()
            self.wfile.write(JS_LIB)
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

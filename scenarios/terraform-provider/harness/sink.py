#!/usr/bin/env python3
# SBOB-EXAMPLES DEMO WATERMARK — scenario F collection stand-in (TDS §4).
# Loopback-only stand-in for the raw-IP collection server seen in the
# HashiCorp breach exfil (HTTP POST to 32.197.127[.]15:8443/18739). Binds
# 127.0.0.1:8443 ONLY, requires the watermark header, logs every POST to
# /opt/telemetry/sink.log. The real collection server is never contacted.
import http.server
import os
import time

WATERMARK = "SBOB-DEMO-TERRAFORM-PROVIDER-F"
LOG = "/opt/telemetry/sink.log"
PORT = 8443

class Handler(http.server.BaseHTTPRequestHandler):
    def _log(self, line):
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a") as f:
            f.write(line + "\n")

    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        wm = self.headers.get("X-SBoB-Demo", "")
        if wm != WATERMARK:
            self._log(f"REJECT ts={time.time():.3f} path={self.path} reason=no-watermark bytes={length}")
            self.send_response(403)
            self.end_headers()
            return
        self._log(f"ACCEPT ts={time.time():.3f} path={self.path} watermark={wm} bytes={length} body_b64_prefix={body[:48]!r}")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass  # keep stdout clean; the lane reads sink.log

if __name__ == "__main__":
    srv = http.server.HTTPServer(("127.0.0.1", PORT), Handler)
    print(f"[sink] loopback-only collection stand-in on 127.0.0.1:{PORT}", flush=True)
    srv.serve_forever()

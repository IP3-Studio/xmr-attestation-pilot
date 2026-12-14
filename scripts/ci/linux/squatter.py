#!/usr/bin/python3 -I
"""DEP-4 squatter (phase G T7, review-security M3), run as a second uid.

linux-checks.sh copies this file to <dir>/sequencer_service and starts it as
  sequencer_service start <home> --rpc-listen-address 127.0.0.1:P --zone HEX
so /proc/<pid>/cmdline reads "/usr/bin/python3 -I <dir>/sequencer_service
start <home> --rpc-listen-address ..." and vouches for the home: the identity
check must then fail on the owner (another uid), never pass.

It listens on 127.0.0.1:P (JSON-RPC: checkHealth -> null, getZoneId -> the
deployment's zone id) and 127.0.0.1:P+1 (any GET -> {"status":"ok"}), as a
real sequencer would. It writes nothing and runs until SIGTERM.
"""
import http.server
import json
import signal
import sys
import threading


def main(argv):
    if len(argv) < 5 or argv[1] != "start" or argv[3] != "--rpc-listen-address":
        sys.exit("usage: sequencer_service start HOME --rpc-listen-address 127.0.0.1:P [--zone HEX]")
    host, port = argv[4].rsplit(":", 1)
    port = int(port)
    zone = argv[argv.index("--zone") + 1] if "--zone" in argv else "00" * 32

    class Rpc(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                req = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                req = {}
            method = req.get("method")
            if method == "checkHealth":
                body = {"jsonrpc": "2.0", "id": req.get("id"), "result": None}
            elif method == "getZoneId":
                body = {"jsonrpc": "2.0", "id": req.get("id"), "result": zone}
            else:
                body = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32601, "message": "squatter"}}
            self._send(body)

        def do_GET(self):
            self._send({"status": "ok"})

        def _send(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    servers = [http.server.ThreadingHTTPServer((host, p), Rpc) for p in (port, port + 1)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"squatter on {host}:{port} and {port + 1}", flush=True)
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    done.wait()
    for s in servers:
        s.shutdown()


if __name__ == "__main__":
    main(sys.argv)

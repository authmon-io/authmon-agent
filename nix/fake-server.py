# Minimal HTTPS stand-in for the Authmon agent API, used by nix/vm-test.nix.
import http.server
import json
import os
import ssl

PORT = int(os.environ["PORT"])
CERT = os.environ["CERT"]
KEY = os.environ["KEY"]
TOKEN = os.environ["TOKEN"]
LOG = os.environ["LOG"]


def record(entry):
    with open(LOG, "a", encoding="utf-8") as out:
        out.write(json.dumps(entry) + "\n")
        out.flush()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {TOKEN}":
            self.send_response(401)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        payload = json.loads(body) if body else {}

        if self.path == "/rest/agent/v1/events":
            events = payload.get("events", [])
            for ev in events:
                record({"kind": "event", **ev})
            reply = json.dumps({"accepted": len(events)}).encode()
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
            return

        if self.path == "/rest/agent/v1/heartbeat":
            record({"kind": "heartbeat", "payload": payload})
            self.send_response(204)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT, keyfile=KEY)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

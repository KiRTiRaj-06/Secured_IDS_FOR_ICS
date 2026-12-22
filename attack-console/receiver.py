"""Local HTTP receipt service on the experiment bridge. No host port or mounts."""

import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Receiver(BaseHTTPRequestHandler):
    timeout = 4

    def log_request(self, code="-", size="-"):
        if self.path != "/health":
            super().log_request(code, size)

    def do_GET(self):
        if self.path == "/health":
            self.send_response(204)
            self.end_headers()
            return
        match = re.fullmatch(r"/receipt/([0-9a-f]{32})/([1-4])", self.path)
        if not match:
            self.send_error(404)
            return
        address, port = self.client_address
        receipt = {
            "id": match[1], "step": int(match[2]), "received": time.time(),
            "source": address, "source_port": port,
            "destination": self.connection.getsockname()[0],
            "destination_port": self.connection.getsockname()[1],
        }
        body = json.dumps(receipt).encode()
        # A fixed denial fixture for checking the passive HTTP policy signature.
        self.send_response(403 if self.headers.get("X-Lab-Receipt-Test") == "deny" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8080), Receiver) as server:
        server.serve_forever()

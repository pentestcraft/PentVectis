"""Loopback-only HTTP fixture for the PentVectis classroom. No files are served."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY = b"<!doctype html><html><head><title>PentVectis Local Lab</title></head><body><h1>Network diagnostics lab</h1><p>Loopback training fixture.</p></body></html>"

class LabHandler(BaseHTTPRequestHandler):
    def respond(self, send_body=False):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if send_body:
            self.wfile.write(BODY)

    def do_HEAD(self): self.respond()
    def do_GET(self): self.respond(True)

if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8000), LabHandler) as server:
        print("Local training fixture: http://127.0.0.1:8000 (Ctrl+C to stop)", flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass

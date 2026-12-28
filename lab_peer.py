#!/usr/bin/env python3
"""PentVectis exact-host possession proof for an owned dedicated IPv4 lab/server."""
import argparse, ipaddress, re, hashlib, hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
PREFIX="/.well-known/pentvectis-lab/"
def response(code,target,challenge):
    return hmac.new(bytes.fromhex(code),(target+":"+challenge).encode("ascii"),hashlib.sha256).hexdigest()
def main():
    p=argparse.ArgumentParser(description="Verify a dedicated lab/server you control. Stop the helper after the exercise.")
    p.add_argument("--bind",required=True,help="Exact IPv4 address assigned to this machine")
    p.add_argument("--target",help="Exact selected public/lab IPv4 (defaults to bind)")
    p.add_argument("--allow",required=True,help="Exact source IPv4 of authorized Kali client")
    p.add_argument("--code",required=True,help="Private session code displayed by PentVectis")
    a=p.parse_args()
    bind=ipaddress.IPv4Address(a.bind);allow=ipaddress.IPv4Address(a.allow);target=ipaddress.IPv4Address(a.target or a.bind)
    if any(x.is_unspecified or x.is_multicast for x in (bind,allow,target)) or not re.fullmatch(r"[0-9a-f]{32}",a.code):p.error("Use exact IPv4 addresses and the private code displayed in PentVectis.")
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            challenge=self.path[len(PREFIX):] if self.path.startswith(PREFIX) else ""
            if self.client_address[0]!=str(allow) or not re.fullmatch(r"[0-9a-f]{48}",challenge):
                self.send_error(404);return
            body=response(a.code,str(target),challenge).encode("ascii")
            self.send_response(200);self.send_header("Content-Type","text/plain");self.send_header("Content-Length",str(len(body)));self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(body)
    class BoundedHTTPServer(HTTPServer):
        def get_request(self):
            sock,addr=super().get_request();sock.settimeout(3);return sock,addr
    with BoundedHTTPServer((str(bind),8765),Handler) as server:
        print(f"Listening on {bind}:8765 only for authorized client {allow}. Press Ctrl+C to stop.",flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass
if __name__=="__main__":main()

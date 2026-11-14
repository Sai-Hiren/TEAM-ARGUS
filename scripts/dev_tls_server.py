import http.server
import ssl


class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ARGUS dev server")


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("sample_certs/dev/dev.pem", "sample_certs/private/dev.key")

server = http.server.HTTPServer(("127.0.0.1", 8443), Hello)
server.socket = context.wrap_socket(server.socket, server_side=True)
print("Dev TLS server running on port 8443. Press Ctrl+C to stop.")
server.serve_forever()
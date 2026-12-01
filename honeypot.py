
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime
from urllib.parse import parse_qs

LOG_FILE = "honeypot.log"


def log(msg):
    line = f"[{datetime.now().isoformat(timespec='seconds')}] {msg}"
    print(line)

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


class Handler(BaseHTTPRequestHandler):

    def record_request(self):
        ip = self.client_address[0]
        agent = self.headers.get("User-Agent", "Unknown")
        log(f"WEB HIT - IP={ip} METHOD={self.command} PATH={self.path} UA={agent}")

    def send_page(self, body, status=200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.record_request()

        if self.path.startswith("/admin") or self.path.startswith("/wp-login.php"):
            body = """
            <html>
            <body>
                <h1>Administrator Login</h1>
                <form method="POST" action="/login">
                    <input name="username" placeholder="Username">
                    <input name="password" type="password" placeholder="Password">
                    <button type="submit">Login</button>
                </form>
            </body>
            </html>
            """

        elif self.path.startswith("/.env"):
            body = "<pre>FAKE_KEY=THIS_IS_A_HONEYPOT</pre>"

        elif self.path.startswith("/backup.zip"):
            body = "<h1>404 - Fake Backup Resource</h1>"

        else:
            body = """
            <html>
            <body>
                <h1>404 - Honeypot</h1>
                <a href="/admin">Admin</a>
                <a href="/.env">Configuration</a>
                <a href="/backup.zip">Backup</a>
            </body>
            </html>
            """

        self.send_page(body)

    def do_POST(self):
        self.record_request()

        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(min(length, 8192)).decode(
            "utf-8", errors="replace"
        )

        fields = parse_qs(data)
        username = fields.get("username", [""])[0][:100]
        password_submitted = bool(fields.get("password", [""])[0])

        # Never record the password itself.
        log(
            f"LOGIN ATTEMPT - IP={self.client_address[0]} "
            f"USERNAME={username!r} "
            f"PASSWORD_SUBMITTED={password_submitted}"
        )

        self.send_page("<h1>Login Failed</h1><p>Invalid credentials.</p>")

    def log_message(self, format, *args):
        return


def run_web():
    server = ThreadingHTTPServer(("127.0.0.1", 8080), Handler)
    print("[+] Web honeypot listening on 127.0.0.1:8080")
    server.serve_forever()


def run_fake_ssh():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 2222))
        server.listen(5)

        print("[+] Fake SSH listening on 127.0.0.1:2222")

        while True:
            conn, addr = server.accept()

            log(f"FAKE SSH HIT - IP={addr[0]} PORT=2222")

            # No SSH banner, handshake or credential collection.
            conn.close()


print("=== WEBSCANNER V2 - ISOLATED HONEYPOT ===")
print("[*] Web: 127.0.0.1:8080")
print("[*] Fake SSH: 127.0.0.1:2222")
print("[*] Passwords are never recorded.")

threading.Thread(target=run_web, daemon=True).start()
threading.Thread(target=run_fake_ssh, daemon=True).start()

try:
    threading.Event().wait()
except KeyboardInterrupt:
    print("\n[+] Honeypot stopped.")


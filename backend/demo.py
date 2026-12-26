import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs


PROJECT_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = Path(__file__).resolve().parent / "contact.db"
PORT = int(os.environ.get("PORT", "8000"))
ADMIN_USERNAME = "Ajik"
ADMIN_PASSWORD_HASH = (
    "scrypt$16384$8$1$ce8def3fe42f1f4755b304093716ad1c"
    "$b2e8bbc4cd46fa290a353e4fe4745d186e2a8799347a3f5d1d624114d9e154"
    "ee80f75f98d4560d4e440dde1a50528392c767b0207936c2853e41e23f7ca70768"
)
SESSION_LIFETIME = 60 * 60
SESSIONS = {}


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    derived_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
    )
    return f"scrypt$16384$8$1${salt.hex()}${derived_key.hex()}"


def verify_password(password, encoded_hash):
    try:
        algorithm, n, r, p, salt_hex, expected_hex = encoded_hash.split("$")
        if algorithm != "scrypt":
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
        )
        return hmac.compare_digest(actual.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def initialize_database():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL
            )
            """
        )
        if connection.execute(
            "SELECT 1 FROM admin_users WHERE username = ?", (ADMIN_USERNAME,)
        ).fetchone() is None:
            connection.execute(
                "INSERT INTO admin_users (username, password_hash) VALUES (?, ?)",
                (ADMIN_USERNAME, ADMIN_PASSWORD_HASH),
            )


def save_message(name, email, message):
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            "INSERT INTO contact_messages (name, email, message) VALUES (?, ?, ?)",
            (name, email, message),
        )


def get_messages():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, name, email, message, created_at "
            "FROM contact_messages ORDER BY id DESC"
        ).fetchall()
        return [dict(row) for row in rows]


def delete_message(message_id):
    with sqlite3.connect(DATABASE_PATH) as connection:
        cursor = connection.execute(
            "DELETE FROM contact_messages WHERE id = ?", (message_id,)
        )
        return cursor.rowcount > 0


def authenticate(username, password):
    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            "SELECT password_hash FROM admin_users WHERE username = ?", (username,)
        ).fetchone()
    return row is not None and verify_password(password, row[0])


class RequestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        requested_path = self.path.split("?", 1)[0]
        if requested_path == "/api/admin/messages":
            if not self.is_authenticated():
                self.send_json(401, {"error": "Please log in."})
                return
            self.send_json(200, {"messages": get_messages()})
            return

        page = "index.html" if requested_path == "/" else requested_path.lstrip("/")
        if page not in {
            "index.html",
            "about.html",
            "contact.html",
            "hello-world.html",
            "admin.html",
            "admin.css",
        }:
            self.send_error(404)
            return

        file_path = PROJECT_DIR / page
        self.send_file(file_path)

    def do_POST(self):
        requested_path = self.path.split("?", 1)[0]
        if requested_path == "/api/contact":
            self.handle_contact_submission()
        elif requested_path == "/api/admin/login":
            self.handle_admin_login()
        elif requested_path == "/api/admin/logout":
            self.handle_admin_logout()
        elif requested_path == "/api/admin/messages/delete":
            self.handle_message_delete()
        else:
            self.send_error(404)

    def handle_contact_submission(self):
        data = self.read_json_or_form()
        if data is None:
            self.send_json(400, {"error": "Invalid request data."})
            return

        name = str(data.get("name", "")).strip()
        email = str(data.get("email", "")).strip()
        message = str(data.get("message", "")).strip()
        if not name or not email or not message:
            self.send_json(400, {"error": "Name, email, and message are required."})
            return
        if "@" not in email:
            self.send_json(400, {"error": "Please enter a valid email address."})
            return

        save_message(name, email, message)
        self.send_json(201, {"message": "Thank you. Your message was saved."})

    def handle_admin_login(self):
        data = self.read_json_or_form()
        if data is None:
            self.send_json(400, {"error": "Invalid request data."})
            return

        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if not authenticate(username, password):
            self.send_json(401, {"error": "Invalid username or password."})
            return

        token = secrets.token_urlsafe(32)
        SESSIONS[token] = time.monotonic() + SESSION_LIFETIME
        self.send_json(
            200,
            {"message": "Logged in."},
            headers={"Set-Cookie": f"admin_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_LIFETIME}"},
        )

    def handle_admin_logout(self):
        token = self.get_session_token()
        if token:
            SESSIONS.pop(token, None)
        self.send_json(
            200,
            {"message": "Logged out."},
            headers={"Set-Cookie": "admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"},
        )

    def handle_message_delete(self):
        if not self.is_authenticated():
            self.send_json(401, {"error": "Please log in."})
            return

        data = self.read_json_or_form()
        if data is None:
            self.send_json(400, {"error": "Invalid request data."})
            return
        try:
            message_id = int(data.get("id"))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "A valid message ID is required."})
            return

        if not delete_message(message_id):
            self.send_json(404, {"error": "Message not found."})
            return
        self.send_json(200, {"message": "Message deleted."})

    def read_json_or_form(self):
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_length).decode("utf-8")
            content_type = self.headers.get("Content-Type", "")
            if "application/json" in content_type:
                return json.loads(body)
            values = parse_qs(body)
            return {key: items[0] for key, items in values.items()}
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return None

    def get_session_token(self):
        cookie_header = self.headers.get("Cookie", "")
        cookies = {}
        for item in cookie_header.split(";"):
            if "=" in item:
                key, value = item.strip().split("=", 1)
                cookies[key] = value
        return cookies.get("admin_session")

    def is_authenticated(self):
        token = self.get_session_token()
        expiry = SESSIONS.get(token)
        if expiry is None:
            return False
        if expiry <= time.monotonic():
            SESSIONS.pop(token, None)
            return False
        return True

    def send_file(self, file_path):
        content_type = (
            "text/css; charset=utf-8"
            if file_path.suffix == ".css"
            else "text/html; charset=utf-8"
        )
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(file_path.stat().st_size))
        self.end_headers()
        with file_path.open("rb") as file:
            self.wfile.write(file.read())

    def send_json(self, status, payload, headers=None):
        response = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format, *args):
        print(f"{self.address_string()} - {format % args}")


if __name__ == "__main__":
    initialize_database()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), RequestHandler)
    print(f"Server running at http://localhost:{PORT}")
    print(f"SQLite database: {DATABASE_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()

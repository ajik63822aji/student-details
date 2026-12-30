import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs


APP_DIR = Path(__file__).resolve().parent
DATABASE_PATH = APP_DIR / "auth.db"
PORT = int(os.environ.get("PORT", "8000"))
SESSION_LIFETIME = 60 * 60 * 24 * 7
SESSIONS = {}
ADMIN_EMAIL = "admin@learnspace.local"
ADMIN_PASSWORD = "Admin@123"


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt$16384$8$1${salt.hex()}${derived.hex()}"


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
            CREATE TABLE IF NOT EXISTS auth_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                whatsapp TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                registered_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE
            )
            """
        )
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(auth_users)").fetchall()
        }
        if "is_banned" not in columns:
            connection.execute("ALTER TABLE auth_users ADD COLUMN is_banned INTEGER NOT NULL DEFAULT 0")
        if "is_admin" not in columns:
            connection.execute("ALTER TABLE auth_users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS login_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                email TEXT NOT NULL,
                success INTEGER NOT NULL,
                ip_address TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE SET NULL
            )
            """
        )
        try:
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_whatsapp ON auth_users(whatsapp)"
            )
        except sqlite3.IntegrityError:
            pass
        admin = connection.execute(
            "SELECT id FROM auth_users WHERE email = ?", (ADMIN_EMAIL,)
        ).fetchone()
        if admin is None:
            connection.execute(
                """
                INSERT INTO auth_users
                    (name, email, whatsapp, password_hash, registered_at, is_admin)
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (
                    "Administrator",
                    ADMIN_EMAIL,
                    "admin",
                    hash_password(ADMIN_PASSWORD),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
        else:
            connection.execute(
                "UPDATE auth_users SET is_admin = 1 WHERE email = ?", (ADMIN_EMAIL,)
            )


def create_user(name, email, whatsapp, password):
    password_hash = hash_password(password)
    registered_at = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DATABASE_PATH) as connection:
        try:
            cursor = connection.execute(
                """
                INSERT INTO auth_users (name, email, whatsapp, password_hash, registered_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, email, whatsapp, password_hash, registered_at),
            )
            return cursor.lastrowid
        except sqlite3.IntegrityError:
            return None


def record_login(email, success, user_id=None, ip_address=None):
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO login_activity (user_id, email, success, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, email, int(success), ip_address, datetime.now(timezone.utc).isoformat()),
        )


def get_users():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT id, name, email, whatsapp, registered_at, is_banned, is_admin
            FROM auth_users ORDER BY id DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]


def get_login_activity():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT id, email, success, ip_address, created_at
            FROM login_activity ORDER BY id DESC LIMIT 200
            """
        ).fetchall()
        return [dict(row) for row in rows]


def set_user_banned(user_id, banned):
    with sqlite3.connect(DATABASE_PATH) as connection:
        cursor = connection.execute(
            "UPDATE auth_users SET is_banned = ? WHERE id = ? AND is_admin = 0",
            (int(banned), user_id),
        )
        return cursor.rowcount > 0


def delete_user(user_id):
    with sqlite3.connect(DATABASE_PATH) as connection:
        cursor = connection.execute(
            "DELETE FROM auth_users WHERE id = ? AND is_admin = 0", (user_id,)
        )
        return cursor.rowcount > 0


def find_user(email):
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT id, name, email, password_hash, is_banned, is_admin
            FROM auth_users WHERE email = ?
            """,
            (email,),
        ).fetchone()
        return dict(row) if row else None


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = int(time.time()) + SESSION_LIFETIME
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO auth_sessions (token_hash, user_id, expires_at, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (token_hash, user_id, expires_at, datetime.now(timezone.utc).isoformat()),
        )
    return token, expires_at


def get_session_user(cookie_header):
    token = None
    for item in (cookie_header or "").split(";"):
        if "=" not in item:
            continue
        key, value = item.strip().split("=", 1)
        if key == "learnspace_session":
            token = value
            break
    if not token:
        return None

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT u.id, u.name, u.email, u.whatsapp, u.registered_at,
                   u.is_banned, u.is_admin
            FROM auth_sessions s
            JOIN auth_users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_hash, int(time.time())),
        ).fetchone()
        return dict(row) if row else None


def is_admin_session(cookie_header):
        user = get_session_user(cookie_header)
        return bool(user and user.get("is_admin"))


def delete_session(cookie_header):
    token = None
    for item in (cookie_header or "").split(";"):
        if "=" not in item:
            continue
        key, value = item.strip().split("=", 1)
        if key == "learnspace_session":
            token = value
            break
    if not token:
        return
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))


class RequestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        allowed = {
            "/app/register.html": ("register.html", "text/html; charset=utf-8"),
            "/app/login.html": ("login.html", "text/html; charset=utf-8"),
            "/app/dashboard.html": ("dashboard.html", "text/html; charset=utf-8"),
            "/app/admin": ("admin.html", "text/html; charset=utf-8"),
            "/app/admin/": ("admin.html", "text/html; charset=utf-8"),
            "/app/admin.html": ("admin.html", "text/html; charset=utf-8"),
            "/app/styles.css": ("styles.css", "text/css; charset=utf-8"),
            "/app/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
            "/app/admin.css": ("admin.css", "text/css; charset=utf-8"),
            "/app/auth.js": ("auth.js", "text/javascript; charset=utf-8"),
            "/app/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
            "/app/admin.js": ("admin.js", "text/javascript; charset=utf-8"),
        }
        if path in allowed:
            filename, content_type = allowed[path]
            self.send_file(APP_DIR / filename, content_type)
            return
        if path in {"/", "/app", "/app/"}:
            self.send_redirect("/app/register.html")
            return
        if path == "/api/auth/me":
            user = get_session_user(self.headers.get("Cookie"))
            if not user:
                self.send_json(401, {"authenticated": False})
                return
            self.send_json(200, {"authenticated": True, "user": user})
            return
        if path == "/api/admin/users":
            if not is_admin_session(self.headers.get("Cookie")):
                self.send_json(403, {"error": "Administrator access required."})
                return
            self.send_json(200, {"users": get_users()})
            return
        if path == "/api/admin/login-activity":
            if not is_admin_session(self.headers.get("Cookie")):
                self.send_json(403, {"error": "Administrator access required."})
                return
            self.send_json(200, {"activity": get_login_activity()})
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/auth/register":
            self.handle_register()
        elif path == "/api/auth/login":
            self.handle_login()
        elif path == "/api/auth/logout":
            delete_session(self.headers.get("Cookie"))
            self.send_json(
                200,
                {"message": "Logged out."},
                headers={
                    "Set-Cookie": "learnspace_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                },
            )
        elif path == "/api/admin/user/ban":
            self.handle_user_ban()
        elif path == "/api/admin/user/delete":
            self.handle_user_delete()
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def handle_register(self):
        data = self.read_json()
        name = str(data.get("name", "")).strip()
        email = str(data.get("email", "")).strip().lower()
        whatsapp = str(data.get("whatsapp", "")).strip()
        password = str(data.get("password", ""))

        if not name or not email or not whatsapp or not password:
            self.send_json(400, {"error": "All fields are required."})
            return
        if "@" not in email or "." not in email:
            self.send_json(400, {"error": "Enter a valid email address."})
            return
        if len(password) < 8:
            self.send_json(400, {"error": "Password must contain at least 8 characters."})
            return
        with sqlite3.connect(DATABASE_PATH) as connection:
            duplicate = connection.execute(
                "SELECT 1 FROM auth_users WHERE email = ? OR whatsapp = ?",
                (email, whatsapp),
            ).fetchone()
        if duplicate:
            self.send_json(409, {"error": "Email or WhatsApp number is already registered."})
            return
        if create_user(name, email, whatsapp, password) is None:
            self.send_json(409, {"error": "An account with this email already exists."})
            return
        self.send_json(201, {"message": "Account created. You can now sign in."})

    def handle_login(self):
        data = self.read_json()
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        user = find_user(email)
        if not user or not verify_password(password, user["password_hash"]):
            record_login(email, False, user["id"] if user else None, self.client_address[0])
            self.send_json(401, {"error": "Invalid email or password."})
            return
        if user.get("is_banned"):
            record_login(email, False, user["id"], self.client_address[0])
            self.send_json(403, {"error": "Your account has been banned. Contact support."})
            return

        token, expires_at = create_session(user["id"])
        record_login(email, True, user["id"], self.client_address[0])
        max_age = expires_at - int(time.time())
        self.send_json(
            200,
            {"message": f"Welcome back, {user['name']}."},
            headers={
                "Set-Cookie": (
                    f"learnspace_session={token}; HttpOnly; SameSite=Strict; "
                    f"Path=/; Max-Age={max_age}"
                )
            },
        )

    def handle_user_ban(self):
        if not is_admin_session(self.headers.get("Cookie")):
            self.send_json(403, {"error": "Administrator access required."})
            return
        data = self.read_json()
        try:
            user_id = int(data.get("id"))
            banned = bool(data.get("banned"))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "A valid user ID is required."})
            return
        if not set_user_banned(user_id, banned):
            self.send_json(404, {"error": "User not found or cannot be changed."})
            return
        self.send_json(200, {"message": "User banned." if banned else "User unbanned."})

    def handle_user_delete(self):
        if not is_admin_session(self.headers.get("Cookie")):
            self.send_json(403, {"error": "Administrator access required."})
            return
        data = self.read_json()
        try:
            user_id = int(data.get("id"))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "A valid user ID is required."})
            return
        if not delete_user(user_id):
            self.send_json(404, {"error": "User not found or cannot be deleted."})
            return
        self.send_json(200, {"message": "User deleted."})

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body)
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return {}

    def send_file(self, path, content_type):
        try:
            content = path.read_bytes()
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def send_redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def send_json(self, status, payload, headers=None):
        content = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format, *args):
        print(f"{self.address_string()} - {format % args}")


if __name__ == "__main__":
    initialize_database()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), RequestHandler)
    print(f"LearnSpace auth server running at http://localhost:{PORT}")
    print(f"SQLite database: {DATABASE_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

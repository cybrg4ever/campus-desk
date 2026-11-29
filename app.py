"""Local student help desk. Run with Python 3.10 or newer."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from hashlib import pbkdf2_hmac, sha256
from html import escape
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import re
import secrets
import sqlite3
import time
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
COOKIE = "campus_session"
LIFETIME = 3600
ROUNDS = 600_000
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, role TEXT NOT NULL,
 salt BLOB NOT NULL, digest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users, csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tickets(
 id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users, subject TEXT NOT NULL,
 body TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'Open', created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS replies(
 id INTEGER PRIMARY KEY, ticket INTEGER NOT NULL REFERENCES tickets,
 author INTEGER NOT NULL REFERENCES users, body TEXT NOT NULL, created TEXT NOT NULL);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def password_hash(password, salt):
    return pbkdf2_hmac("sha256", password.encode(), salt, ROUNDS)


def token_key(raw):
    return sha256(raw.encode()).hexdigest()


def initialize(path):
    credentials = {}
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SCHEMA)
        with db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                for name, role in (("alice", "student"), ("bob", "student"), ("support", "staff")):
                    password, salt = secrets.token_urlsafe(15), secrets.token_bytes(16)
                    db.execute("INSERT INTO users(username,role,salt,digest) VALUES(?,?,?,?)",
                               (name, role, salt, password_hash(password, salt)))
                    credentials[name] = password
    return credentials


class Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def page(title, body, navigation=""):
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(title)} · Campus Desk</title>
<link rel="stylesheet" href="/style.css"></head><body><header><div class="bar">
<a class="brand" href="/">Campus Desk</a>{navigation}</div></header><main>{body}</main></body></html>"""


def hidden(csrf):
    return f'<input type="hidden" name="csrf" value="{escape(csrf)}">'


class Portal(BaseHTTPRequestHandler):
    def output(self, status, body="", mime="text/html; charset=utf-8", redirect=None):
        content = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.cookie_out:
            self.send_header("Set-Cookie", self.cookie_out)
        if redirect:
            self.send_header("Location", redirect)
        self.end_headers()
        self.wfile.write(content)

    def new_session(self, user_id=None):
        raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                        (token_key(raw), user_id, csrf, int(time.time()) + LIFETIME))
        self.cookie_out = f"{COOKIE}={raw}; Path=/; HttpOnly; SameSite=Strict; Max-Age={LIFETIME}"
        return csrf

    def dispatch(self):
        self.cookie_out = ""
        try:
            if self.headers.get("Host") not in {f"localhost:{self.server.server_port}",
                                                  f"127.0.0.1:{self.server.server_port}"}:
                raise Problem(403, "Use the local address printed at startup.")
            with closing(sqlite3.connect(self.server.db_path)) as self.db:
                self.db.row_factory = sqlite3.Row
                self.db.execute("PRAGMA foreign_keys=ON")
                with self.db:
                    self.db.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
                    self.route()
        except Problem as error:
            self.output(error.status, page("Request unavailable",
                        f'<section><h1>Request unavailable</h1><p>{escape(str(error))}</p><a href="/">Return to Campus Desk</a></section>'))

    do_GET = do_POST = dispatch

    def redirect(self, url):
        self.output(303, redirect=url)

    def route(self):
        path = urlsplit(self.path).path
        post = self.command == "POST"
        if not post and path == "/style.css":
            return self.output(200, (ROOT / "static/style.css").read_text(), "text/css")
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            cookie.clear()
        raw = cookie[COOKIE].value if COOKIE in cookie else ""
        key = token_key(raw)
        session = self.db.execute("""SELECT s.*,u.username,u.role FROM sessions s
            LEFT JOIN users u ON u.id=s.user_id WHERE token=? AND expires>?""", (key,int(time.time()))).fetchone()
        user = session and session["user_id"]
        form = {}
        if post:
            origin = self.headers.get("Origin")
            if origin and origin != "http://" + self.headers["Host"]:
                raise Problem(403, "Request origin was rejected.")
            length = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"[0-9]{1,6}", length) or int(length) > 65536:
                raise Problem(413, "The submitted form is too large.")
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                raise Problem(415, "Use the portal form.")
            try:
                fields = parse_qs(self.rfile.read(int(length)).decode(), max_num_fields=12, errors="strict")
            except (ValueError, UnicodeError):
                raise Problem(400, "Invalid form data.")
            form = {k: v[0] for k, v in fields.items() if len(v) == 1}
            if not session or not secrets.compare_digest(form.get("csrf","").encode(), session["csrf"].encode()):
                raise Problem(403, "This form expired or could not be verified. Reopen the page.")
        if path == "/login":
            if user:
                return self.redirect("/")
            if post:
                name = form.get("username","").strip().lower()
                user_row = self.db.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
                digest = password_hash(form.get("password",""), user_row["salt"] if user_row else bytes(16))
                if not user_row or not secrets.compare_digest(digest,user_row["digest"]):
                    raise Problem(401, "The username or password was incorrect.")
                self.db.execute("DELETE FROM sessions WHERE token=?", (key,))
                self.new_session(user_row["id"])
                return self.redirect("/")
            csrf = session["csrf"] if session else self.new_session()
            return self.output(200,page("Sign in",f"""<section class="login"><h1>Student help desk</h1>
<p>Sign in to open a support ticket or follow up on a request.</p><form method="post">{hidden(csrf)}
<label>Username<input name="username" autocomplete="username" required autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required></label>
<button>Sign in</button></form></section>"""))
        if not user:
            return self.redirect("/login")
        csrf = hidden(session["csrf"])
        staff = session["role"] == "staff"
        nav = f'<nav>{escape(session["username"])} · {session["role"]}<form method="post" action="/logout">{csrf}<button class="quiet">Sign out</button></form></nav>'
        if post and path == "/logout":
            self.db.execute("DELETE FROM sessions WHERE token=?", (key,))
            self.cookie_out = f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            return self.redirect("/login")
        if path == "/" and not post:
            query = "SELECT t.*, u.username FROM tickets t JOIN users u ON t.owner=u.id"
            rows = self.db.execute(query + (" " if staff else " WHERE t.owner=? ") +
                                   "ORDER BY t.id DESC", () if staff else (user,))
            items = "".join(f'<li><a href="/tickets/{r["id"]}">#{r["id"]} · {escape(r["subject"])}</a>'
                            f'<span>{escape(r["username"])} · {r["state"]}</span></li>' for r in rows)
            create = "" if staff else f"""<section><h2>New ticket</h2><form action="/tickets" method="post">{csrf}
<label>Subject<input name="subject" maxlength="120" required></label><label>Description<textarea
 name="body" maxlength="4000" required rows="4"></textarea></label><button>Create ticket</button></form></section>"""
            title = "Support queue" if staff else "My tickets"
            return self.output(200,page(title,f'<h1>{title}</h1><section><ul>{items or "<li>No tickets yet.</li>"}</ul></section>{create}',nav))
        if path == "/tickets" and post:
            if staff:
                raise Problem(403,"Only students can open tickets.")
            subject = self.field(form, "subject", 120)
            body = self.field(form, "body", 4000)
            ident = self.db.execute("INSERT INTO tickets(owner,subject,body,created) VALUES(?,?,?,?)",
                                    (user,subject,body,now())).lastrowid
            return self.redirect(f"/tickets/{ident}")
        match = re.fullmatch(r"/tickets/([1-9][0-9]{0,17})(?:/(reply|close))?",path)
        if not match or bool(match[2]) != post:
            raise Problem(404,"Page unavailable.")
        ident = int(match[1])
        row = self.db.execute("""SELECT t.*,u.username FROM tickets t JOIN users u ON t.owner=u.id
            WHERE t.id=? AND (t.owner=? OR ?=1)""", (ident,user,int(staff))).fetchone()
        if not row:
            raise Problem(404,"Ticket unavailable.")
        if post:
            if match[2] == "close" and not staff:
                raise Problem(403,"Only support staff can close tickets.")
            if row["state"] != "Open":
                raise Problem(409,"This ticket is closed.")
            if match[2] == "close":
                self.db.execute("UPDATE tickets SET state='Closed' WHERE id=?",(ident,))
            else:
                self.db.execute("INSERT INTO replies(ticket,author,body,created) VALUES(?,?,?,?)",
                                (ident,user,self.field(form,"body",4000),now()))
            return self.redirect(f"/tickets/{ident}")
        responses = self.db.execute("""SELECT r.*,u.username FROM replies r JOIN users u ON u.id=r.author
                                     WHERE r.ticket=? ORDER BY r.id""",(ident,))
        thread = "".join(f'<article><strong>{escape(r["username"])}</strong> · {r["created"]}'
                         f'<p class="message">{escape(r["body"])}</p></article>' for r in responses)
        actions = ""
        if row["state"] == "Open":
            actions = f'<form method="post" action="/tickets/{ident}/reply">{csrf}<label>Reply<textarea name="body" required maxlength="4000" rows="3"></textarea></label><button>Send reply</button></form>'
            if staff:
                actions += f'<form method="post" action="/tickets/{ident}/close">{csrf}<button class="quiet">Close ticket</button></form>'
        heading = escape(row["subject"])
        return self.output(200,page("Ticket "+str(ident),f"""<a href="/">Back to tickets</a>
<h1>{heading}</h1><section><strong>Ticket #{ident} · {row["state"]}</strong>
<p>{escape(row["username"])} · {row["created"]}</p><p class="message">{escape(row["body"])}</p></section>
<section><h2>Conversation</h2>{thread or '<p>No replies yet.</p>'}{actions}</section>""",nav))

    @staticmethod
    def field(form, key, limit):
        value = form.get(key,"").strip()
        if not 1 <= len(value) <= limit:
            raise Problem(400,f"Enter a {key} between 1 and {limit} characters.")
        return value

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=ROOT / "campus.sqlite3")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with HTTPServer(("127.0.0.1", args.port), Portal) as server:
        server.db_path = args.database
        for name, password in initialize(args.database).items():
            print(f"First-run account  {name}: {password}", flush=True)
        print(f"Open http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

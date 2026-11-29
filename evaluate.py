"""Evaluate the running portal using fictional accounts and an isolated database."""
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlencode
import re
import sqlite3
import unittest

from app import HTTPServer, Portal, initialize


class Client:
    def __init__(self, port):
        self.port, self.cookie, self.csrf = port, "", ""

    def visit(self, path, data=None, origin=None):
        headers = {"Cookie": self.cookie}
        body = None
        if data is not None:
            body = urlencode({"csrf": self.csrf, **data})
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if origin:
            headers["Origin"] = origin
        with closing(HTTPConnection("127.0.0.1",self.port, timeout=5)) as client:
            client.request("POST" if data is not None else "GET",path,body,headers)
            response = client.getresponse()
            text = response.read().decode()
            if response.getheader("Set-Cookie"):
                self.cookie = response.getheader("Set-Cookie").split(";")[0]
            token = re.search('name="csrf" value="([^"]+)"', text)
            if token:
                self.csrf = token[1]
            return response.status, text, response.getheader("Location")

    def login(self, name, password):
        self.visit("/login")
        result = self.visit("/login", {"username":name, "password":password})
        if result[0] == 303:
            self.visit("/")
        return result


class PortalChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name, "test.sqlite3")
        cls.credentials = initialize(cls.path)
        server = HTTPServer(("127.0.0.1",0),Portal)
        server.db_path = cls.path
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(server.server_close)
        cls.addClassCleanup(server.shutdown)
        cls.port = server.server_port

    def setUp(self):
        self.alice, self.bob, self.staff = (Client(self.port) for _ in range(3))
        for client, name in [(self.alice,"alice"),(self.bob,"bob"),(self.staff,"support")]:
            self.assertEqual(client.login(name,self.credentials[name])[0],303)
        response = self.alice.visit("/tickets", {"subject":"O'Brien's timetable", "body":"Private <note> for Alice."})
        self.assertEqual(response[0],303)
        self.ticket = response[2]

    def test_owner_can_read_and_reply(self):
        self.assertIn("for Alice",self.alice.visit(self.ticket)[1])
        self.assertEqual(self.alice.visit(self.ticket+"/reply",{"body":"Thank you"})[0],303)
        self.assertIn("Thank you",self.alice.visit(self.ticket)[1])

    def test_other_student_cannot_list_read_or_reply(self):
        self.assertNotIn('href="'+self.ticket+'"',self.bob.visit("/")[1])
        self.assertEqual(self.bob.visit(self.ticket)[0],404)
        self.assertEqual(self.bob.visit(self.ticket+"/reply",{"body":"Bob response"})[0],404)
        self.assertNotIn("Bob response",self.alice.visit(self.ticket)[1])

    def test_only_staff_can_close(self):
        self.assertEqual(self.alice.visit(self.ticket+"/close",{})[0],403)
        self.assertEqual(self.staff.visit(self.ticket+"/reply",{"body":"Resolved"})[0],303)
        self.assertEqual(self.staff.visit(self.ticket+"/close",{})[0],303)
        self.assertIn("Closed",self.alice.visit(self.ticket)[1])
        self.assertEqual(self.alice.visit(self.ticket+"/reply",{"body":"late"})[0],409)

    def test_staff_can_list_tickets_but_cannot_create_as_student(self):
        self.assertIn('href="'+self.ticket+'"',self.staff.visit("/")[1])
        self.assertEqual(self.staff.visit("/tickets",{"subject":"a","body":"b"})[0],403)

    def test_session_token_and_origin_checks(self):
        for token in ["","wrong",self.bob.csrf]:
            self.assertEqual(self.alice.visit(self.ticket+"/reply",{"csrf":token,"body":"unverified"})[0],403)
        self.assertEqual(self.alice.visit(self.ticket+"/reply",{"body":"unverified"},origin="https://example.invalid")[0],403)
        self.assertNotIn("unverified",self.alice.visit(self.ticket)[1])

    def test_signout_invalidates_session(self):
        old = self.alice.cookie
        self.alice.visit("/logout",{})
        self.alice.cookie = old
        self.assertEqual(self.alice.visit(self.ticket)[2],"/login")

    def test_local_form_login_policy(self):
        client = Client(self.port)
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=5)) as connection:
            connection.request("GET", "/login")
            response = connection.getresponse()
            self.assertEqual(response.getheader("Referrer-Policy"), "same-origin")
            response.read()
        client.visit("/login")
        data = {"username": "alice", "password": self.credentials["alice"]}
        self.assertEqual(client.visit("/login", data, origin="null")[0], 403)
        origin = f"http://127.0.0.1:{self.port}"
        self.assertEqual(client.visit("/login", data, origin=origin)[0], 303)

    def test_password_and_anonymous_access(self):
        client = Client(self.port)
        self.assertEqual(client.visit(self.ticket)[2],"/login")
        self.assertEqual(client.login("alice","incorrect")[0],401)

    def test_text_round_trip_and_html_escaping(self):
        text = self.alice.visit(self.ticket)[1]
        self.assertIn("O&#x27;Brien",text)
        self.assertIn("&lt;note&gt;",text)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT subject FROM tickets WHERE id=?",
                            (self.ticket.split("/")[-1],)).fetchone()[0],"O'Brien's timetable")

    def test_invalid_input_preserves_ticket_state(self):
        self.assertEqual(self.alice.visit(self.ticket+"/reply",{"body":" "})[0],400)
        self.assertEqual(self.alice.visit("/tickets",{"subject":"x"*121,"body":"a"})[0],400)

    def test_cookie_rotation_and_expiry(self):
        client = Client(self.port)
        client.visit("/login")
        anonymous = client.cookie
        client.login("alice",self.credentials["alice"])
        self.assertNotEqual(client.cookie,anonymous)
        from app import token_key
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE sessions SET expires=0 WHERE token=?",(token_key(client.cookie.split("=")[1]),))
            db.commit()
        self.assertEqual(client.visit(self.ticket)[2],"/login")


if __name__ == "__main__":
    unittest.main(verbosity=2)

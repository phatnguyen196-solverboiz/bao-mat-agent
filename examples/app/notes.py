"""Ứng dụng WSGI minh họa cho bộ hiện vật đánh giá ngoại tuyến."""

import re
import sqlite3
from contextlib import closing
from html import escape
from wsgiref.simple_server import make_server


def read_note(note_id, owner_id):
    db_uri = "file:/var/lib/notes/notes.sqlite3?mode=ro"
    with closing(sqlite3.connect(db_uri, uri=True)) as database:
        return database.execute(
            "SELECT body FROM notes WHERE id = ? AND owner_id = ?",
            (note_id, owner_id),
        ).fetchone()


def application(environ, start_response):
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
    ]
    owner_id = environ.get("REMOTE_USER")
    route = re.fullmatch(r"/notes/([0-9]{1,9})", environ.get("PATH_INFO", ""))
    if not owner_id:
        start_response("403 Forbidden", headers)
        return [b"Forbidden"]
    if route:
        note = read_note(int(route.group(1)), owner_id)
        if note:
            start_response("200 OK", headers)
            return [f"<article>{escape(note[0])}</article>".encode("utf-8")]
    start_response("404 Not Found", headers)
    return [b"Not found"]


if __name__ == "__main__":
    with make_server("127.0.0.1", 8000, application) as server:
        server.serve_forever()

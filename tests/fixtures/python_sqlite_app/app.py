"""A small stdlib-sqlite3 application: the conversion contract runs it on SQLite and on PostgreSQL."""

import json
import os
import sqlite3

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "notes.db")
SEARCH = "SELECT id, title, IFNULL(body, '-') AS body FROM notes WHERE title LIKE ? ORDER BY id"


def open_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def main():
    conn = open_db()
    conn.executescript(
        """CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
               body TEXT, stars INTEGER NOT NULL);
           CREATE TABLE IF NOT EXISTS tags (note_id INTEGER NOT NULL, tag TEXT NOT NULL);
           PRAGMA foreign_keys = ON;"""
    )
    out = {}
    with conn:
        cursor = conn.execute("INSERT INTO notes (title, body, stars) VALUES (?, ?, ?)", ("Hello", "50% done", 3))
        out["new_id"] = cursor.lastrowid
    conn.executemany(
        "INSERT INTO notes (title, body, stars) VALUES (:title, :body, :stars)",
        [{"title": "about b", "body": None, "stars": 1}, {"title": "Big", "body": "x", "stars": 5}],
    )
    conn.execute("INSERT INTO tags VALUES (?, 'fresh')", (out["new_id"],))
    conn.commit()
    try:
        with conn:
            conn.execute("INSERT INTO notes (id, title, stars) VALUES (?, ?, ?)", (out["new_id"], "dup", 0))
    except sqlite3.IntegrityError:
        out["duplicate_rejected"] = True
    conn.execute("INSERT OR IGNORE INTO notes (id, title, stars) VALUES (?, ?, ?)", (out["new_id"], "dup", 0))
    out["search"] = [dict(row) for row in conn.execute(SEARCH, ("%b%",))]
    row = conn.execute("SELECT count(*) AS n, sum(stars) AS total FROM notes").fetchone()
    out["count"] = [row["n"], row["TOTAL"], row[0]]
    out["keys"] = row.keys()
    out["top"] = [tuple(r) for r in conn.execute(
        "SELECT title, stars FROM notes WHERE stars >= ? ORDER BY stars DESC, id LIMIT 2", (3,))]
    out["updated"] = conn.execute("UPDATE notes SET stars = stars + 1 WHERE stars < ?", (3,)).rowcount
    conn.commit()
    out["missing"] = conn.execute("SELECT * FROM notes WHERE id = ?", (999,)).fetchone()
    out["joined"] = conn.execute(
        "SELECT n.title || ':' || t.tag FROM notes n JOIN tags t ON t.note_id = n.id").fetchall()[0][0]
    conn.isolation_level = None  # autocommit, as sqlite3 apps do for long-lived connections
    conn.execute("DELETE FROM tags")
    out["autocommit"] = conn.in_transaction
    conn.close()
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main()

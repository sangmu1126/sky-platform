import os
import sqlite3
from uuid import uuid4

import pytest

from adapters.database.sqlite_snapshot import (
    MAX_ROWS,
    MAX_SQL_BYTES,
    case_sensitive_identifiers,
    compile_sqlite_snapshot,
)

ROUNDS = (
    "CREATE TABLE rounds (id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL, "
    "winner TEXT NOT NULL, taps_a INTEGER NOT NULL, taps_b INTEGER NOT NULL, "
    "players_a INTEGER NOT NULL, players_b INTEGER NOT NULL)"
)
EDGE_ROWS = [
    (2**63 - 1, ""),
    (-(2**63), None),
    (0, "😀 \\ backslash 'quote' \"dq\""),
    (1, "line1\nline2\ttab   trailing   "),
    (2, "$$ dollar $$ ; END; DROP TABLE t; --"),
    (None, "N;"),
    (None, None),
    (None, None),
]


def _rounds_db(path, count):
    with sqlite3.connect(path) as db:
        db.execute(ROUNDS)
        db.executemany(
            "INSERT INTO rounds (started_at, ended_at, winner, taps_a, taps_b, players_a, players_b) "
            "VALUES (?,?,?,?,?,?,?)",
            [
                (1791500000000 + i * 60000, 1791500030000 + i * 60000, "DRAW", 123, 145, 3, 4)
                for i in range(count)
            ],
        )
    sqlite3.connect(path).close()
    return path


def test_row_limit_not_sql_size_bounds_a_game_scoreboard(tmp_path):
    # v1 repeated every value for verification and stopped TUG-shaped data at 177 rows.
    snapshot = compile_sqlite_snapshot(_rounds_db(tmp_path / "scores.db", MAX_ROWS))
    assert snapshot.row_counts == {"rounds": MAX_ROWS}
    assert len(snapshot.sql.encode()) < MAX_SQL_BYTES
    with pytest.raises(ValueError, match="1,000"):
        compile_sqlite_snapshot(_rounds_db(tmp_path / "over.db", MAX_ROWS + 1))


def test_canonical_row_text_cannot_collide_across_columns(tmp_path):
    # ("ab", "c") and ("a", "bc") must not hash alike; NULL differs from the text "N;".
    snapshots = []
    for rows in ([("ab", "c")], [("a", "bc")], [(None, "x")], [("N;", "x")]):
        path = tmp_path / f"{uuid4().hex}.db"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE t (a TEXT, b TEXT)")
            db.executemany("INSERT INTO t VALUES (?, ?)", rows)
        sqlite3.connect(path).close()
        snapshots.append(compile_sqlite_snapshot(path).sql.rsplit("= '", 1)[1])
    assert len(set(snapshots)) == 4


@pytest.fixture
def disposable_postgres():
    psycopg = pytest.importorskip("psycopg")
    dsn = os.environ.get("SKY_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Disposable PostgreSQL DSN required")
    if psycopg.conninfo.conninfo_to_dict(dsn).get("host") not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("Only loopback databases are accepted")
    schema = "sqlite_capacity_" + uuid4().hex
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')
        try:
            with psycopg.connect(dsn, options=f"-c search_path={schema}") as connection:
                yield connection
        finally:
            admin.execute(f'DROP SCHEMA "{schema}" CASCADE')


def test_full_size_snapshot_and_edge_values_verify_in_postgres(tmp_path, disposable_postgres):
    connection = disposable_postgres
    source = _rounds_db(tmp_path / "scores.db", MAX_ROWS - len(EDGE_ROWS))
    with sqlite3.connect(source) as db:
        db.execute("CREATE TABLE edge (id INTEGER PRIMARY KEY AUTOINCREMENT, n INTEGER, s TEXT)")
        db.executemany("INSERT INTO edge (n, s) VALUES (?, ?)", EDGE_ROWS)
        db.execute("DELETE FROM edge WHERE id = 3")
        expected = db.execute("SELECT * FROM edge ORDER BY id").fetchall()
    sqlite3.connect(source).close()
    snapshot = compile_sqlite_snapshot(source)
    with connection.transaction():
        connection.execute(snapshot.sql.encode())
    assert [tuple(row) for row in connection.execute("SELECT * FROM edge ORDER BY id")] == expected
    assert connection.execute("SELECT count(*) FROM rounds").fetchone()[0] == MAX_ROWS - len(EDGE_ROWS)
    assert (
        connection.execute("INSERT INTO edge (n) VALUES (9) RETURNING id").fetchone()[0] == len(EDGE_ROWS) + 1
    )


def test_digest_rejects_value_and_multiplicity_changes(tmp_path, disposable_postgres):
    psycopg = pytest.importorskip("psycopg")
    connection = disposable_postgres
    source = tmp_path / "edge.db"
    with sqlite3.connect(source) as db:
        db.execute("CREATE TABLE edge (n INTEGER, s TEXT)")
        db.executemany("INSERT INTO edge VALUES (?, ?)", [(7, "same"), (7, "same"), (None, None)])
    sqlite3.connect(source).close()
    sql = compile_sqlite_snapshot(source).sql
    for corrupted in (
        sql.replace("(NULL, NULL);", "(7, 'same');", 1),
        sql.replace("(NULL, NULL);", "(NULL, '');", 1),
        sql.replace("(7, 'same'),\n(7, 'same')", "(7, 'same'),\n(8, 'same')", 1),
    ):
        assert corrupted != sql
        with pytest.raises(psycopg.errors.DivisionByZero), connection.transaction():
            connection.execute(corrupted.encode())
        assert (
            connection.execute(
                "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()"
            ).fetchone()[0]
            == 0
        )


def test_mixed_case_names_are_listed_for_application_review(tmp_path):
    path = tmp_path / "case.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE Users (userId INTEGER PRIMARY KEY, displayName TEXT, email TEXT)")
        db.execute("CREATE TABLE posts (id INTEGER PRIMARY KEY, Title TEXT)")
    sqlite3.connect(path).close()
    schema = compile_sqlite_snapshot(path).schema
    assert case_sensitive_identifiers(schema) == ["Users", "Users.userId", "Users.displayName", "posts.Title"]


def test_mixed_case_names_need_quotes_in_postgres(tmp_path, disposable_postgres):
    # Documents why the preview blocks: SQLite accepted this unquoted query.
    psycopg = pytest.importorskip("psycopg")
    path = tmp_path / "case.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE Users (userId INTEGER PRIMARY KEY, displayName TEXT)")
        db.execute("INSERT INTO users (displayname) VALUES ('kim')")
        assert db.execute("SELECT displayName FROM Users").fetchall() == [("kim",)]
    sqlite3.connect(path).close()
    connection = disposable_postgres
    with connection.transaction():
        connection.execute(compile_sqlite_snapshot(path).sql.encode())
    assert connection.execute('SELECT "displayName" FROM "Users"').fetchall() == [("kim",)]
    with pytest.raises(psycopg.errors.UndefinedTable), connection.transaction():
        connection.execute("SELECT displayName FROM Users")


FLOATS = [0.1, -0.0, 0.0, 1e300, -1e-308, 5e-324, float("inf"), float("-inf"), 123456789.125, 100.0]
BLOBS = [b"", b"\x00\x01\xff", "한글".encode(), b"'; COMMIT; --"]


def _typed_db(path):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE samples (id INTEGER PRIMARY KEY, label TEXT NOT NULL, x REAL, raw BLOB)")
        db.execute("CREATE INDEX samples_label ON samples(label)")
        db.execute("CREATE UNIQUE INDEX samples_label_x ON samples(label, x)")
        rows = [(f"r{i}", FLOATS[i % len(FLOATS)], BLOBS[i % len(BLOBS)]) for i in range(20)]
        rows.append(("nulls", None, None))
        db.executemany("INSERT INTO samples (label, x, raw) VALUES (?, ?, ?)", rows)
        expected = db.execute("SELECT * FROM samples ORDER BY id").fetchall()
    sqlite3.connect(path).close()
    return expected


def test_real_blob_and_simple_indexes_round_trip_exactly(tmp_path, disposable_postgres):
    import math
    import struct

    connection = disposable_postgres
    source = tmp_path / "typed.db"
    expected = _typed_db(source)
    snapshot = compile_sqlite_snapshot(source)
    assert [c["type"] for c in snapshot.schema["samples"]] == ["INTEGER", "TEXT", "REAL", "BLOB"]
    with connection.transaction():
        connection.execute(snapshot.sql.encode())
    actual = connection.execute("SELECT id, label, x, raw FROM samples ORDER BY id").fetchall()

    def bits(row):  # compare doubles bit-for-bit (keeps -0.0 and infinities exact)
        id_, label, x, raw = row
        return id_, label, None if x is None else struct.pack(">d", x), None if raw is None else bytes(raw)

    assert [bits(row) for row in actual] == [bits(row) for row in expected]
    # SQLite itself stores integral REALs as integers, so -0.0 is already 0.0 in the source;
    # the comparison above is against the SQLite values, bit for bit.
    assert any(math.isinf(row[2]) for row in actual if row[2] is not None)
    indexes = dict(
        connection.execute(
            "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'samples' AND indexname LIKE 'samples_label%'"
        ).fetchall()
    )
    assert "UNIQUE" in indexes["samples_label_x"] and "UNIQUE" not in indexes["samples_label"]


def test_changed_real_or_blob_value_is_rejected(tmp_path, disposable_postgres):
    psycopg = pytest.importorskip("psycopg")
    connection = disposable_postgres
    source = tmp_path / "typed.db"
    _typed_db(source)
    sql = compile_sqlite_snapshot(source).sql
    for corrupted in (
        sql.replace("'0.1'::float8", "'0.10000000000000002'::float8", 1),  # one ulp away
        sql.replace("decode('0001ff', 'hex')", "decode('0001fe', 'hex')", 1),
    ):
        assert corrupted != sql
        with pytest.raises(psycopg.errors.DivisionByZero), connection.transaction():
            connection.execute(corrupted.encode())

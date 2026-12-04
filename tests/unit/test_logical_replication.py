import pytest
from psycopg.conninfo import conninfo_to_dict

from adapters.database.logical_replication import PostgresLogicalReplication, PublisherConnection

# Live behavior (two servers, TLS, online writes, barrier, cleanup):
# tests/live/smoke_logical_replication.py


def publisher(**changes):
    values = {
        "host": "source-db.internal",
        "port": 5432,
        "dbname": "app",
        "user": "sky_repl",
        "password": "p'a ss\\word",
        "sslrootcert": "/certs/ca.crt",
    }
    return PublisherConnection(**{**values, **changes})


def unreachable():
    raise AssertionError("No database connection expected")


def test_subscription_conninfo_always_verifies_tls_and_quotes_secrets():
    info = conninfo_to_dict(publisher().conninfo("sky_lr_0123456789abcdef"))
    assert info["sslmode"] == "verify-full" and info["sslrootcert"] == "/certs/ca.crt"
    assert info["password"] == "p'a ss\\word" and info["application_name"] == "sky_lr_0123456789abcdef"
    assert "p'a" not in repr(publisher())


@pytest.mark.parametrize(
    "changes",
    [
        {"host": ""},
        {"host": " source"},
        {"port": 0},
        {"port": "5432"},
        {"password": ""},
        {"sslrootcert": "ca.crt"},
        {"user": None},
    ],
)
def test_publisher_connection_rejects_implicit_or_unsafe_values(changes):
    with pytest.raises(ValueError):
        publisher(**changes)


@pytest.mark.parametrize("name", ["sky_lr_short", "SKY_LR_0123456789abcdef", "app_0123456789abcdef", None])
def test_only_owned_replication_names_are_managed(name):
    with pytest.raises(ValueError):
        PostgresLogicalReplication(unreachable, unreachable, name=name, publisher=publisher())


def test_barrier_requires_an_explicit_source_write_fence():
    sync = PostgresLogicalReplication(
        unreachable, unreachable, name="sky_lr_0123456789abcdef", publisher=publisher()
    )
    for value in (False, None, "yes", 1):
        with pytest.raises(ValueError, match="Fence"):
            sync.barrier(guard=lambda: None, writes_fenced=value)


def test_server_digest_equals_client_digest_for_every_supported_type():
    """The drained baseline must be readable by the existing snapshot refresh path."""
    import os
    from uuid import uuid4

    psycopg = pytest.importorskip("psycopg")
    from adapters.database.logical_replication import _server_digests
    from adapters.database.promotion_copy import _digest

    dsn = os.environ.get("SKY_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Disposable PostgreSQL DSN required")
    if psycopg.conninfo.conninfo_to_dict(dsn).get("host") not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("Only loopback databases are accepted")
    database = "digest_" + uuid4().hex[:12]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{database}"')
    try:
        with psycopg.connect(dsn, dbname=database) as db:
            db.execute(
                """CREATE TABLE typed (id BIGINT PRIMARY KEY, flag BOOLEAN, raw BYTEA, small SMALLINT,
                   normal INTEGER, words TEXT, r REAL, d DOUBLE PRECISION, day DATE,
                   local TIMESTAMP, at TIMESTAMPTZ, amount NUMERIC, ident UUID, doc JSONB)"""
            )
            db.execute("CREATE TABLE empty (id BIGINT PRIMARY KEY)")
            db.execute(
                """INSERT INTO typed VALUES
                (1, true, '\\x00ff', 1, 2, '한글 😀 "q" \\ back' || chr(10) || 'line', 0.1, 1e300,
                 '2026-12-04', '2026-12-04 03:50:00.123456', '2026-12-04 03:50:00+09',
                 12345678901234567890.0001, 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', '{"b": [1, 2], "a": null}'),
                (2, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
                (3, false, '', -32768, -2147483648, '', 'NaN', '-Infinity', '0001-01-01', NULL,
                 '1999-12-31 23:59:59.999999-12', -0.5, NULL, '"text"'),
                (4, true, '\\x00ff', 1, 2, 'B', 0.1, 1e300, NULL, NULL, NULL, 1, NULL, '[]')"""
            )
            db.commit()
            with db.transaction():
                db.execute("SET LOCAL TIME ZONE 'UTC'")
                db.execute("SET LOCAL datestyle='ISO, YMD'")
                expected = {name: _digest(db, name, 1000, 1 << 20) for name in ("typed", "empty")}
            assert _server_digests(db, ["typed", "empty"], 1000, 1 << 20, lambda: None) == expected
            with pytest.raises(ValueError, match="limit"):
                _server_digests(db, ["typed"], 3, 1 << 20, lambda: None)
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE "{database}"')


def test_passfile_keeps_the_password_out_of_the_subscription_connection_string():
    secretless = publisher(password=None, passfile="/var/lib/postgresql/.sky-repl.pgpass")
    info = conninfo_to_dict(secretless.conninfo("sky_lr_0123456789abcdef"))
    assert "password" not in info and info["passfile"] == "/var/lib/postgresql/.sky-repl.pgpass"
    assert info["sslmode"] == "verify-full"
    for both_or_neither in (
        {"passfile": "/p"},
        {"password": None},
        {"password": None, "passfile": "relative"},
    ):
        with pytest.raises(ValueError, match="Exactly one"):
            publisher(**both_or_neither)


@pytest.fixture
def two_databases():
    import os
    from uuid import uuid4

    psycopg = pytest.importorskip("psycopg")
    dsn = os.environ.get("SKY_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Disposable PostgreSQL DSN required")
    if psycopg.conninfo.conninfo_to_dict(dsn).get("host") not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("Only loopback databases are accepted")
    names = ["chunk_" + uuid4().hex[:12], "chunk_" + uuid4().hex[:12]]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{names[0]}"')
        # Different default collation: text keys must still split identically.
        admin.execute(f"CREATE DATABASE \"{names[1]}\" LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0")
    connections = [psycopg.connect(dsn, dbname=name, autocommit=True) for name in names]
    try:
        yield connections
    finally:
        for connection in connections:
            connection.close()
        with psycopg.connect(dsn, autocommit=True) as admin:
            for name in names:
                admin.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def test_chunked_digest_is_order_and_collation_independent_and_detects_one_row(two_databases):
    from adapters.database.logical_replication import _chunk_plan, _server_digests

    source, target = two_databases
    words = ["a", "B", "_", "ä", "Z", "aa", "ab", "é", "0", "z"]
    rows = [(i % 7, f"{words[i % len(words)]}-{i}", i) for i in range(2500)]
    for db, ordered in ((source, rows), (target, list(reversed(rows)))):
        db.execute(
            "CREATE TABLE pairs (g int, label text, v bigint, at timestamptz, PRIMARY KEY (g, label));"
            "CREATE TABLE stamps (at timestamptz PRIMARY KEY, v int)"
        )
        with db.cursor() as cursor:
            cursor.executemany("INSERT INTO pairs VALUES (%s, %s, %s, now())", ordered)
        db.execute("UPDATE pairs SET at = '2026-12-04 06:00:00+09'")
        db.execute(
            "INSERT INTO stamps SELECT timestamptz '2026-01-01 00:00:00.123456+09' + g * interval '1 minute', g "
            "FROM generate_series(1, 700) g"
        )
    plan = _chunk_plan(source, ["pairs", "stamps"], 300, lambda: None)
    assert len(plan["pairs"]) == 8 and len(plan["stamps"]) == 2
    digest = {
        side: _server_digests(db, ["pairs", "stamps"], 10**6, 10**9, lambda: None, plan)
        for side, db in (("source", source), ("target", target))
    }
    assert digest["source"] == digest["target"]
    assert digest["source"]["pairs"]["rows"] == 2500 and digest["source"]["stamps"]["rows"] == 700
    g, label, _ = rows[1257]  # a row in a middle chunk
    assert target.execute("UPDATE pairs SET v = v + 1 WHERE g = %s AND label = %s", (g, label)).rowcount == 1
    assert _server_digests(target, ["pairs"], 10**6, 10**9, lambda: None, plan) != {
        "pairs": digest["source"]["pairs"]
    }
    # Unchunked tables keep the snapshot path's _digest-compatible value.
    assert _server_digests(source, ["stamps"], 10**6, 10**9, lambda: None) != {
        "stamps": digest["source"]["stamps"]
    }

"""Worker-relayed follow on two actual TLS PostgreSQL servers.

Start the pair with tests/live/tls_postgres_pair.py. The relay never needs the
subscriber server to reach the publisher: only the worker connects to both.
"""

import secrets
import threading
from contextlib import contextmanager
from dataclasses import asdict

import pytest

psycopg = pytest.importorskip("psycopg")
from psycopg import sql

from adapters.database.environment_fence import PostgresEnvironmentWriteFence
from adapters.database.logical_environment_transfer import PostgresLogicalEnvironmentTransfer
from adapters.database.logical_relay import PostgresRelayedReplication
from application.environment_cutover import EnvironmentDatabaseCutover
from tests.contract.test_environment_transfer import transport as transport  # noqa: PLC0414 -- fixture re-export
from tests.contract.test_logical_environment_transfer import _drop_writer, _writer
from tests.contract.test_logical_environment_transfer import logical as logical  # noqa: PLC0414 -- fixture re-export
from tests.contract.test_migration_inventory import databases as databases  # noqa: PLC0414 -- fixture re-export
from tests.unit.test_database_cutover import Traffic

RICH = """CREATE TABLE parent(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text UNIQUE,
  score double precision, at timestamptz, span interval, raw bytea, tags text[], big text, doc jsonb,
  note varchar(20) DEFAULT 'x');
CREATE TABLE child(pid bigint REFERENCES parent(id), k text, v numeric(10,2), PRIMARY KEY(pid, k));"""


def _rows(connect, table, order):
    with connect() as db:
        return db.execute(
            sql.SQL("SELECT t::text FROM {} t ORDER BY {}").format(sql.Identifier(table), sql.SQL(order))
        ).fetchall()


@pytest.fixture
def relay(transport):
    _, snapshot, connects, _ = transport
    for connect in connects:
        with connect() as db:
            db.execute("DROP TABLE IF EXISTS scores, child, parent")
            db.execute(RICH)
    replication = PostgresRelayedReplication(
        snapshot.source_connect,
        snapshot.target_connect,
        name="sky_lr_" + secrets.token_hex(8),
        batch_changes=50,
    )
    try:
        yield replication, connects
    finally:
        replication.cleanup(guard=lambda: None)
        for connect in connects:
            with connect() as db:
                assert db.execute("SELECT count(*) FROM pg_replication_slots").fetchone() == (0,)
                db.execute("DROP TABLE IF EXISTS child, parent")


def _workload(connect):
    with connect() as db:
        db.execute(
            "INSERT INTO parent(name, score, at, span, raw, tags, big, doc) VALUES "
            "('a', 0.1, '2026-12-05 01:02:03.456789+09', '1 day 02:03:04.5', '\\x00ff', '{x,\"y z\",NULL}', "
            "repeat('q', 300000), '{\"k\": [1, 2.50, null]}'), "
            "('b', 'NaN', 'infinity', '-1 mon', NULL, NULL, NULL, NULL)"
        )
        db.execute("INSERT INTO child VALUES (1, 'k1', 1.25), (1, 'k2', 2), (2, 'é😀', 3)")
        db.commit()
        db.execute("UPDATE parent SET score = 1e-300 WHERE name = 'a'")  # big TOAST value not resent
        db.execute("UPDATE child SET k = 'k3' WHERE pid = 1 AND k = 'k2'")  # key change
        db.execute("DELETE FROM child WHERE pid = 2")
        db.commit()
        # Unique values swapped inside one transaction: replayed in order, never conflicts.
        db.execute("UPDATE parent SET name = 'tmp' WHERE name = 'a'")
        db.execute("UPDATE parent SET name = 'a2' WHERE name = 'b'")
        db.execute("UPDATE parent SET name = 'b2' WHERE name = 'tmp'")
        db.commit()
        for i in range(120):  # several batches of the relay's 50-change passes
            db.execute("INSERT INTO child VALUES (1, %s, %s)", (f"n{i:03d}", i))
        db.commit()


def _equal(connects):
    return all(
        _rows(connects[0], table, order) == _rows(connects[1], table, order)
        for table, order in (("parent", "id"), ("child", "pid, k"))
    )


def test_relay_applies_every_change_kind_exactly(relay):
    replication, connects = relay
    replication.start(guard=lambda: None)
    _workload(connects[0])
    pumped = replication.pump(guard=lambda: None)
    assert pumped["transactions"] == 4 and pumped["changes"] == 5 + 3 + 3 + 120
    assert _equal(connects)
    assert replication.pump(guard=lambda: None)["transactions"] == 0
    health = replication.health(guard=lambda: None)
    assert health["risk"] == "ok" and health["lag_bytes"] == 0  # an idle pass confirms the WAL position
    drained = replication.barrier(guard=lambda: None, writes_fenced=True)
    assert drained["replication_removed"] == ["subscription", "slot", "publication"]
    assert drained["sequences"] == [{"table": "parent", "column": "id", "next_value": 3}]
    with connects[1]() as db:  # the standby's identity continues after the source's
        assert db.execute("INSERT INTO parent(name) VALUES ('c') RETURNING id").fetchone() == (3,)


def test_crash_after_subscriber_commit_replays_nothing_twice(relay):
    replication, connects = relay
    replication.start(guard=lambda: None)
    _workload(connects[0])
    original = replication.source_connect

    @contextmanager
    def crashing():
        with original() as db:
            execute = db.execute

            def guarded(query, *args, **kwargs):
                if "pg_replication_slot_advance" in str(query):
                    raise OSError("worker died before advancing the slot")
                return execute(query, *args, **kwargs)

            db.execute = guarded
            yield db

    replication.source_connect = crashing
    with pytest.raises(OSError, match="before advancing"):
        replication.pump(guard=lambda: None)
    replication.source_connect = original
    with connects[0]() as db:  # the slot still holds every change
        assert (
            db.execute(
                "SELECT count(*) FROM pg_logical_slot_peek_binary_changes(%s, NULL, NULL, "
                "'proto_version', '1', 'publication_names', %s)",
                (replication.name, replication.name),
            ).fetchone()[0]
            > 0
        )
    again = replication.pump(guard=lambda: None)
    # The pass committed on the subscriber is decoded again but skipped, never re-applied.
    assert again["transactions"] == 4 and again["changes"] == 0
    assert _equal(connects)


def test_divergent_standby_stops_the_relay_without_partial_apply(relay):
    replication, connects = relay
    replication.start(guard=lambda: None)
    with connects[0]() as db:
        db.execute("INSERT INTO parent(name) VALUES ('a'), ('b')")
    replication.pump(guard=lambda: None)
    with connects[1]() as db:
        db.execute("DELETE FROM parent WHERE name = 'b'")  # a write that bypassed the fence
    with connects[0]() as db:
        db.execute("INSERT INTO parent(name) VALUES ('c')")
        db.execute("UPDATE parent SET score = 1 WHERE name = 'b'")
    before = replication.status(guard=lambda: None)["applied_lsn"]
    with pytest.raises(ValueError, match="target diverged"):
        replication.pump(guard=lambda: None)
    assert replication.status(guard=lambda: None)["applied_lsn"] == before
    assert [row[0].split(",")[1] for row in _rows(connects[1], "parent", "id")] == ["a"]  # 'c' rolled back


def test_concurrent_pumps_serialize_on_the_subscriber(relay):
    replication, connects = relay
    replication.start(guard=lambda: None)
    _workload(connects[0])
    errors = []

    def pump():
        try:
            replication.pump(guard=lambda: None)
        except psycopg.errors.ObjectInUse:
            pass  # the other pump held the slot for its decode pass
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    threads = [threading.Thread(target=pump) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    replication.pump(guard=lambda: None)
    assert not errors and _equal(connects)


def test_relay_follow_carries_a_cutover_round_trip_with_real_acls(logical):
    plan, streaming, _, connects, params = logical
    databases = [params[0]["dbname"], params[1]["dbname"]]
    writers = [_writer(connect, name) for connect, name in zip(connects, databases)]
    following = PostgresLogicalEnvironmentTransfer(
        streaming.transport,
        streaming.replication.publisher,
        streaming.replication.name,
        follow_name="sky_lr_" + secrets.token_hex(8),
        follow_relay=True,
        ready_timeout=60,
        barrier_timeout=30,
    )
    apps = [{**params[i], "user": writers[i][0], "password": writers[i][2]} for i in (0, 1)]

    def rows(index):
        with psycopg.connect(**apps[index], autocommit=True) as db:
            return db.execute("SELECT * FROM scores ORDER BY id").fetchall()

    def write(index, key):
        with psycopg.connect(**apps[index], autocommit=True) as db:
            db.execute("INSERT INTO scores VALUES (%s, %s)", (key, key))

    try:
        assert following.check_recoverable(plan, guard=lambda: None) == {"recovery": "follow"}
        fences = [
            PostgresEnvironmentWriteFence(streaming.transport, endpoint, r, marker)
            for endpoint, (r, marker, _) in zip(("source", "target"), writers)
        ]
        traffic = Traffic(asdict(plan.source))
        traffic.bindings = [asdict(plan.source), asdict(plan.target)]
        flow = EnvironmentDatabaseCutover(
            plan, following, *fences, traffic, guard=lambda: None, journal=[].append
        )

        moved = flow.promote(plan, following.copy(plan, guard=lambda: None))
        assert moved["baseline"]["replication"]["follow"] == following.follow.name
        with connects[0]() as db:  # the old source has no subscription: only the worker relays
            assert db.execute("SELECT count(*) FROM pg_subscription").fetchone() == (0,)
        for key in range(500, 520):
            write(1, key)
        maintained = following.maintain(plan, guard=lambda: None)
        assert maintained["relay"]["transactions"] == 20 and maintained["reverse"]["risk"] == "ok"
        assert rows(0) == rows(1)
        write(1, 999)  # left for the rollback: drained online, then the fenced barrier

        recovered = flow.rollback(plan, moved["baseline"])["baseline"]
        assert recovered["verified_scope"] == "logical_replication_reverse_drained"
        assert recovered["replication"]["follow"] == following.replication.name
        phases = recovered["replication"]["phases"]
        assert phases["relayed_transactions"] == 0  # the pre-pause drain relayed everything
        assert phases["verification"]["mode"] == "incremental"  # hashed online, nothing changed since
        write(0, 1000)  # back on the source; the target follows natively again
        expected = [(1, 42), (2, 84)] + [(k, k) for k in range(500, 520)] + [(999, 999), (1000, 1000)]
        import time

        deadline = time.monotonic() + 15
        while rows(1) != expected and time.monotonic() < deadline:
            time.sleep(0.1)
        assert rows(0) == rows(1) == expected
        removed = following.retire_follow(plan, guard=lambda: None)
        assert removed == {"forward": ["subscription", "slot", "publication"], "reverse": []}
    finally:
        following.retire_follow(plan, guard=lambda: None)
        for connect, name, (r, _, _) in zip(connects, databases, writers):
            _drop_writer(connect, name, r)

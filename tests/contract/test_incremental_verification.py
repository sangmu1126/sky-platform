"""Incremental barrier verification on two actual TLS PostgreSQL servers (wal_level=logical on both).

Start the pair with tests/live/tls_postgres_pair.py.
"""

import pytest

psycopg = pytest.importorskip("psycopg")

from adapters.database.logical_replication import _chunked_digest
from tests.contract.test_environment_transfer import transport as transport  # noqa: PLC0414 -- fixture re-export
from tests.contract.test_logical_environment_transfer import logical as logical  # noqa: PLC0414 -- fixture re-export
from tests.contract.test_migration_inventory import databases as databases  # noqa: PLC0414 -- fixture re-export


def _tracking_objects(connects):
    counts = []
    for connect in connects:
        with connect() as db:
            counts.append(
                db.execute(
                    "SELECT (SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'sky_lr_%%_v'), "
                    "(SELECT count(*) FROM pg_publication WHERE pubname LIKE 'sky_lr_%%_v')"
                ).fetchone()
            )
    return counts


@pytest.fixture
def chunked(logical):
    plan, streaming, _, connects, _ = logical
    baseline = streaming.copy(plan, guard=lambda: None)
    with connects[0]() as db:  # streamed rows: the online copy itself is not what is measured here
        db.execute("INSERT INTO scores SELECT g, g * 3 FROM generate_series(3, 1000) g")
    # Force the large-table path (normally a follow is required to chunk; see check_recoverable).
    replication = streaming.replication
    replication.chunk_rows, replication.parallel, replication.chunking_allowed = 50, 3, True
    yield plan, streaming, connects, baseline
    replication.cleanup(guard=lambda: None)
    assert _tracking_objects(connects) == [(0, 0), (0, 0)]


def _touch(connects):
    with connects[0]() as db:  # writes keep arriving until the fence
        db.execute("UPDATE scores SET score = -1 WHERE id = 10")
        db.execute("DELETE FROM scores WHERE id = 500")
        db.execute("INSERT INTO scores VALUES (5000, 1)")


def _equal(connects):
    with connects[0]() as source, connects[1]() as target:
        query = "SELECT * FROM scores ORDER BY id"
        return source.execute(query).fetchall() == target.execute(query).fetchall()


def test_barrier_compares_only_the_changed_rows(chunked):
    plan, streaming, connects, baseline = chunked
    prepared = streaming.prepare_write_pause(plan, guard=lambda: None, reverse=False)
    assert prepared["verification"] == {"verification": "incremental", "tables": 1, "chunks": 20}
    _touch(connects)
    final = streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)
    verification = final["replication"]["phases"]["verification"]
    assert verification == {
        "mode": "incremental",
        "recomputed_tables": 0,
        "recomputed_chunks": 0,
        "cached_chunks": 20,
        "key_verified_tables": 1,
        "compared_keys": 3,
        "tracking_removed": ["source_tracking_slot", "target_tracking_slot", "target_tracking_publication"],
    }
    assert final["replication"]["replication_removed"] == ["subscription", "slot", "publication"]
    assert final["tables"][0]["rows"] == 1000 and _equal(connects)


def test_many_changed_keys_rehash_touched_chunks_and_equal_a_full_hash(chunked, monkeypatch):
    import adapters.database.incremental_verification as incremental

    monkeypatch.setattr(incremental, "KEY_ROWS", 2)  # three changed keys: chunk path
    plan, streaming, connects, baseline = chunked
    streaming.prepare_write_pause(plan, guard=lambda: None, reverse=False)
    bounds = streaming.replication.tracking.chunks["scores"]
    _touch(connects)
    final = streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)
    verification = final["replication"]["phases"]["verification"]
    assert (verification["recomputed_chunks"], verification["cached_chunks"]) == (3, 17)
    assert verification["key_verified_tables"] == 0 and _equal(connects)
    with connects[0]() as source:
        full = _chunked_digest(source, "scores", bounds, lambda: None)
    assert final["tables"][0] == {"table": "scores", "rows": full[0], "sha256": full[1]}


def test_a_write_that_bypassed_replication_is_caught_in_an_untouched_chunk(chunked):
    plan, streaming, connects, baseline = chunked
    streaming.barrier_timeout = 5
    streaming.prepare_write_pause(plan, guard=lambda: None, reverse=False)
    with connects[1]() as db:  # straight to the target: no source change marks this chunk
        db.execute("DELETE FROM scores WHERE id = 300")
    with pytest.raises(ValueError, match="differs after drain"):
        streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)


def test_preparing_again_or_cleaning_up_never_leaves_tracking_slots(chunked):
    plan, streaming, connects, _ = chunked
    streaming.prepare_write_pause(plan, guard=lambda: None, reverse=False)
    streaming.prepare_write_pause(plan, guard=lambda: None, reverse=False)  # replaces, never stacks
    assert _tracking_objects(connects) == [(1, 0), (1, 1)]
    streaming.replication.tracking = None  # a restarted worker no longer knows about them
    streaming.replication.cleanup(guard=lambda: None)
    assert _tracking_objects(connects) == [(0, 0), (0, 0)]

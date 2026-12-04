"""Offline barrier state machine (fake connections and clock); real behavior is in the contract tests."""

import threading
from contextlib import contextmanager

import pytest

import adapters.database.logical_replication as lr
from adapters.database.logical_replication import PostgresLogicalReplication, PublisherConnection

NAME = "sky_lr_0123456789abcdef"


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Fake:
    """Answers only the statements barrier() issues; anything else fails the test."""

    def __init__(self, world, side):
        self.world, self.side, self.autocommit = world, side, True

    def execute(self, query, params=None):
        text = query if isinstance(query, str) else repr(query)
        world = self.world
        if "pg_current_wal_lsn()::text" in text:
            return Row(("0/100",))
        if "confirmed_flush_lsn >=" in text:
            world.lsn_checks += 1
            return Row((world.confirmed(world),))
        if "DISABLE" in text:
            world.events.append("disable")
            world.workers = 0
            return Row(None)
        if "ENABLE" in text:
            world.events.append("enable")
            world.applied_after_enable += 1
            return Row(None)
        if "pg_stat_subscription" in text:
            return Row((world.workers,))
        raise AssertionError("Unexpected SQL: " + text)

    @contextmanager
    def transaction(self):
        yield


class Row:
    def __init__(self, value):
        self.value = value

    def fetchone(self):
        return self.value


class World:
    def __init__(self, confirmed, equal_after):
        self.confirmed, self.equal_after = confirmed, equal_after
        self.events, self.lsn_checks, self.applied_after_enable, self.workers = [], 0, 0, 1


@pytest.fixture
def harness(monkeypatch):
    def build(*, confirmed, equal_after):
        world, clock, guard_threads = World(confirmed, equal_after), Clock(), []
        monkeypatch.setattr(lr, "replication_inventory", lambda db, guard=None: [])
        monkeypatch.setattr(lr, "replicated_tables", lambda inventory: ["t"])
        monkeypatch.setattr(lr, "owned_sequence_positions", lambda db: [])
        monkeypatch.setattr(lr, "restart_owned_sequences", lambda db, positions, guard: None)
        monkeypatch.setattr(lr, "_chunk_plan", lambda db, tables, chunk_rows, guard, max_bytes=None: {})

        def digests(db, tables, max_rows, max_bytes, guard, chunks=None):
            guard()
            if db.side == "source":
                return {"t": {"rows": 1, "sha256": "a"}}
            equal = world.applied_after_enable >= world.equal_after
            return {"t": {"rows": 1, "sha256": "a" if equal else "b"}}

        monkeypatch.setattr(lr, "_server_digests", digests)

        @contextmanager
        def connect(side):
            yield Fake(world, side)

        sync = PostgresLogicalReplication(
            lambda: connect("source"),
            lambda: connect("target"),
            name=NAME,
            publisher=PublisherConnection("h", 5432, "d", "sky_repl_x", "pw", "/ca.pem"),
            clock=clock,
            sleep=clock.sleep,
        )
        monkeypatch.setattr(sync, "cleanup", lambda guard: ["subscription", "slot", "publication"])

        def guard():
            guard_threads.append(threading.current_thread())

        return sync, world, clock, guard, guard_threads

    return build


def test_idle_source_finishes_after_a_short_wait_without_lsn_confirmation(harness):
    sync, world, _, guard, threads = harness(confirmed=lambda w: False, equal_after=0)
    result = sync.barrier(guard=guard, writes_fenced=True, timeout=60)
    assert result["lsn_confirmed"] is False and result["phases"]["attempts"] == 1
    assert result["write_pause_seconds"] <= 2.5  # not the ~30 s keepalive interval
    assert world.events == ["disable"]
    assert set(threads) == {threading.main_thread()}  # the caller's guard never runs off-thread


def test_lagging_subscriber_resumes_applying_and_retries(harness):
    sync, world, _, guard, _ = harness(confirmed=lambda w: False, equal_after=1)
    result = sync.barrier(guard=guard, writes_fenced=True, timeout=60)
    assert result["phases"]["attempts"] == 2
    assert world.events == ["disable", "enable", "disable"]


def test_confirmed_lsn_with_different_tables_is_a_real_divergence(harness):
    sync, world, _, guard, _ = harness(confirmed=lambda w: True, equal_after=99)
    with pytest.raises(ValueError, match="differs after drain"):
        sync.barrier(guard=guard, writes_fenced=True, timeout=60)
    assert world.events == ["disable"]  # no ENABLE: nothing more is expected to arrive


def test_never_converging_fails_at_the_deadline(harness):
    sync, world, clock, guard, _ = harness(confirmed=lambda w: False, equal_after=10**6)
    with pytest.raises(ValueError, match="differs after drain"):
        sync.barrier(guard=guard, writes_fenced=True, timeout=20)
    assert clock.now <= 20 + 10 and world.events[-1] == "disable"


def test_without_a_follow_a_table_that_grew_past_the_snapshot_limit_is_refused(harness, monkeypatch):
    sync, world, _, guard, _ = harness(confirmed=lambda w: True, equal_after=0)
    sync.chunking_allowed = False
    monkeypatch.setattr(
        lr, "_chunk_plan", lambda db, tables, chunk_rows, guard, max_bytes=None: {"t": [["5"]]}
    )
    with pytest.raises(ValueError, match="grew beyond snapshot rollback limits"):
        sync.barrier(guard=guard, writes_fenced=True, timeout=60)
    assert world.events == []  # refused before the apply worker was even stopped

"""Soak: repeated transfer/recover with logical follow while an app keeps writing.

Run explicitly (tests/live is not collected by default), with a TLS pair from
tests/live/tls_postgres_pair.py:
  source DIR/env.sh && SKY_SOAK_CYCLES=10 pytest -s tests/live/soak_logical_follow.py

Every acknowledged INSERT must exist on the active primary after each switch, the
standby must converge to the primary, identities must never collide, and no slot,
subscription or publication may remain after retire_follow().
"""

import os
import secrets
import statistics
import threading
import time
from dataclasses import asdict

import pytest

psycopg = pytest.importorskip("psycopg")

from adapters.database.environment_fence import PostgresEnvironmentWriteFence
from adapters.database.logical_environment_transfer import PostgresLogicalEnvironmentTransfer
from adapters.database.logical_replication import PublisherConnection
from application.environment_cutover import EnvironmentDatabaseCutover
from tests.contract.test_environment_transfer import transport as transport  # noqa: PLC0414
from tests.contract.test_logical_environment_transfer import (
    _drop_writer,
    _eventually,
    _replication_role,
    _writer,
)
from tests.contract.test_logical_environment_transfer import logical as logical  # noqa: PLC0414
from tests.contract.test_migration_inventory import databases as databases  # noqa: PLC0414
from tests.unit.test_database_cutover import Traffic


class App(threading.Thread):
    """Writes to whichever side traffic points at; a fenced write is retried, never counted."""

    def __init__(self, apps, traffic, plan):
        super().__init__(daemon=True)
        self.apps, self.traffic, self.plan = apps, traffic, plan
        self.stop, self.acknowledged, self.retried = threading.Event(), [], 0

    def run(self):
        key = 1_000_000
        while not self.stop.is_set():
            side = 0 if self.traffic.binding == asdict(self.plan.source) else 1
            try:
                with psycopg.connect(**self.apps[side], autocommit=True, connect_timeout=3) as db:
                    while not self.stop.is_set() and (
                        0 if self.traffic.binding == asdict(self.plan.source) else 1
                    ) == side:
                        db.execute("INSERT INTO scores (id, score) VALUES (%s, %s)", (key, side))
                        self.acknowledged.append(key)
                        key += 1
                        time.sleep(0.002)
            except psycopg.Error:
                self.retried += 1
                time.sleep(0.05)


def test_soak_transfer_and_recover_with_follow(logical):
    cycles = int(os.environ.get("SKY_SOAK_CYCLES", "5"))
    follow_host = os.environ.get("SKY_TEST_LOGICAL_FOLLOW_HOST")
    if not follow_host:
        pytest.skip("Target reachable from the source server required")
    plan, streaming, _, connects, params = logical
    names = [params[0]["dbname"], params[1]["dbname"]]
    role, password = _replication_role(connects[1], names[1])
    writers = [_writer(connect, name) for connect, name in zip(connects, names)]
    following = PostgresLogicalEnvironmentTransfer(
        streaming.transport,
        streaming.replication.publisher,
        streaming.replication.name,
        follow_publisher=PublisherConnection(
            follow_host, 5432, names[1], role, password, streaming.replication.publisher.sslrootcert
        ),
        follow_name="sky_lr_" + secrets.token_hex(8),
        ready_timeout=60,
        barrier_timeout=30,
    )
    apps = [{**params[i], "user": writers[i][0], "password": writers[i][2]} for i in (0, 1)]

    def keys(index):
        with psycopg.connect(**apps[index], autocommit=True) as db:
            return {row[0] for row in db.execute("SELECT id FROM scores")}

    traffic = Traffic(asdict(plan.source))
    traffic.bindings = [asdict(plan.source), asdict(plan.target)]
    fences = [
        PostgresEnvironmentWriteFence(streaming.transport, endpoint, r, marker)
        for endpoint, (r, marker, _) in zip(("source", "target"), writers)
    ]
    flow = EnvironmentDatabaseCutover(plan, following, *fences, traffic, guard=lambda: None, journal=[].append)
    app = App(apps, traffic, plan)
    pauses, recoveries = [], []
    try:
        app.start()
        time.sleep(0.5)
        baseline = following.copy(plan, guard=lambda: None)
        for cycle in range(cycles):
            moved = flow.promote(plan, baseline)
            pauses.append(moved["baseline"]["replication"]["write_pause_seconds"])
            time.sleep(0.5)
            acknowledged = set(app.acknowledged)
            assert acknowledged <= keys(1), f"cycle {cycle}: acknowledged write missing on new primary"
            primary = keys(1)  # writes continue, so the standby must come to contain this snapshot
            assert _eventually(lambda: primary <= keys(0), True), f"cycle {cycle}: standby did not follow"
            back = flow.rollback(plan, moved["baseline"])
            recoveries.append(back["baseline"]["replication"]["write_pause_seconds"])
            time.sleep(0.5)
            acknowledged = set(app.acknowledged)
            assert acknowledged <= keys(0), f"cycle {cycle}: acknowledged write missing after recovery"
            primary = keys(0)
            assert _eventually(lambda: primary <= keys(1), True), f"cycle {cycle}: target did not follow"
            baseline = following.refresh(plan, expected_destination=back["baseline"], guard=lambda: None)
        app.stop.set()
        app.join(10)
        health = following.health(plan, guard=lambda: None)
        assert health["forward"]["risk"] == "ok", health
        final_keys = keys(0)
        assert set(app.acknowledged) <= final_keys
        print(
            f"\nSOAK cycles={cycles} acknowledged={len(app.acknowledged)} fenced_retries={app.retried} "
            f"transfer_pause median={statistics.median(pauses):.3f}s max={max(pauses):.3f}s "
            f"recover_pause median={statistics.median(recoveries):.3f}s max={max(recoveries):.3f}s"
        )
    finally:
        app.stop.set()
        following.retire_follow(plan, guard=lambda: None)
        for connect in connects:
            with connect() as db:
                assert db.execute(
                    "SELECT (SELECT count(*) FROM pg_replication_slots), (SELECT count(*) FROM pg_subscription),"
                    " (SELECT count(*) FROM pg_publication)"
                ).fetchone() == (0, 0, 0)
        for connect, name, (r, _, _) in zip(connects, names, writers):
            _drop_writer(connect, name, r)
        with connects[1]() as db:
            db.execute(psycopg.sql.SQL("DROP OWNED BY {}").format(psycopg.sql.Identifier(role)))
            db.execute(psycopg.sql.SQL("DROP ROLE {}").format(psycopg.sql.Identifier(role)))

"""Barrier time with and without incremental verification on the TLS pair.

Usage (after tests/live/tls_postgres_pair.py start ... && source env.sh):
  python tests/live/bench_incremental_verification.py [--rows 950000] [--writes 2000]
For each case: stream a fresh table, let a writer commit until the "fence", then
run the barrier and report the pause. "recent" writes update the newest 1% of
keys and append rows (typical app shape); "spread" writes touch keys uniformly,
the worst case for incremental verification. Numbers are local, not an SLA.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import threading
import time

import psycopg

from adapters.database.logical_replication import PostgresLogicalReplication, PublisherConnection


def _connect(dsn):
    @contextlib.contextmanager
    def connect():
        with psycopg.connect(dsn) as db:
            yield db

    return connect


def run(mode: str, pattern: str, rows: int, writes: int) -> dict:
    source, target = os.environ["SKY_TEST_MIGRATION_SOURCE_DSN"], os.environ["SKY_TEST_MIGRATION_TARGET_DSN"]
    params = psycopg.conninfo.conninfo_to_dict(source)
    for dsn in (source, target):
        with psycopg.connect(dsn, autocommit=True) as db:
            db.execute("DROP TABLE IF EXISTS bench")
            db.execute("CREATE TABLE bench(id bigint PRIMARY KEY, payload text NOT NULL, n int NOT NULL)")
    with psycopg.connect(source, autocommit=True) as db:
        db.execute("INSERT INTO bench SELECT g, md5(g::text) || repeat('x', 60), 0 FROM generate_series(1, %s) g",
                   (rows,))
    publisher = PublisherConnection(os.environ["SKY_TEST_LOGICAL_PUBLISHER_HOST"], 5432, params["dbname"],
                                    params["user"], params["password"], os.environ["SKY_TEST_LOGICAL_PUBLISHER_CA"])
    replication = PostgresLogicalReplication(_connect(source), _connect(target), name="sky_lr_" + secrets.token_hex(8),
                                             publisher=publisher, max_rows=10_000_000)
    try:
        replication.start(guard=lambda: None)
        replication.wait_ready(guard=lambda: None, timeout=600)
        stop, done = threading.Event(), []

        def writer():
            with psycopg.connect(source, autocommit=True) as db:
                for i in range(writes):
                    if stop.is_set():
                        return
                    if pattern == "spread":
                        key = 1 + (i * 7919) % rows
                    else:
                        key = rows - (i * 31) % max(1, rows // 100)
                        if i % 2:
                            key = rows + 1 + i
                            db.execute("INSERT INTO bench VALUES (%s, 'new', 0)", (key,))
                            done.append(key)
                            continue
                    db.execute("UPDATE bench SET n = n + 1 WHERE id = %s", (key,))
                    done.append(key)

        prepared, started = None, time.monotonic()
        if mode == "incremental":
            prepared = replication.prepare_verification(guard=lambda: None)
        online = time.monotonic() - started
        thread = threading.Thread(target=writer)
        thread.start()
        thread.join()  # the app stops at the fence; its writes landed while tracking ran
        result = replication.barrier(guard=lambda: None, writes_fenced=True, timeout=600)
        return {"mode": mode, "pattern": pattern, "rows": rows, "writes_before_fence": len(done), "online_seconds": round(online, 2),
                "prepared": prepared, "write_pause_seconds": result["write_pause_seconds"],
                "phases": result["phases"]}
    finally:
        replication.cleanup(guard=lambda: None)
        for dsn in (source, target):
            with psycopg.connect(dsn, autocommit=True) as db:
                db.execute("DROP TABLE IF EXISTS bench")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=950_000)
    parser.add_argument("--writes", type=int, default=2000)
    args = parser.parse_args()
    for mode, pattern in (("full", "recent"), ("incremental", "recent"), ("incremental", "spread")):
        print(run(mode, pattern, args.rows, args.writes), flush=True)

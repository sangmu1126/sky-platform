"""Differential check: the migration transaction guard against a real PostgreSQL lexer.

Property: if transaction_control(sql) allows SQL, executing it inside an open
transaction (the runner's shape) must leave that transaction open. Rejections
that PostgreSQL would have tolerated are counted but are safe (fail closed).

Usage: python tests/live/smoke_sql_transaction_guard.py --dsn postgresql://...@127.0.0.1:PORT/postgres
Only loopback, disposable databases are accepted.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

import psycopg
from psycopg.pq import TransactionStatus

from adapters.database.migrations import transaction_control

FRAGMENTS = [
    "'a''b'", "'x\\'", "'; END; --'", "E'\\'; END; --'", "E'a\\\\'", "e'\\''",
    "$$ ; COMMIT; $$", "$t$ $$ ; END; $t$", '"end"', '"a""b"', "x$$", "-- END\n",
    "/* ABORT; /* END; */ */", "1", "begin_at", "'ı'", "U&'d\\0061t'",
    # String continuation across a newline: E'' keeps escape mode in later segments.
    "E'x'\n'\\''", "E'x' -- c\n'\\''", "'a'\n'b'", "E'\\\\'\n  '\\'; END; --'", "E'x'\n\n'y'",
]
STATEMENTS = ["SELECT {f}", "SELECT {f}, {f}", "SELECT 1 {f}", "{f}"]
CONTROL = ["END", "end work", "ABORT", "COMMIT", "ROLLBACK", "START TRANSACTION", "SAVEPOINT s"]


def generated(rng: random.Random, count: int):
    for _ in range(count):
        parts = []
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.25:
                parts.append(rng.choice(CONTROL))
            else:
                template = rng.choice(STATEMENTS)
                while "{f}" in template:
                    template = template.replace("{f}", rng.choice(FRAGMENTS), 1)
                parts.append(template)
        yield ";\n".join(parts) + ";"


def run(dsn: str, count: int, seed: int) -> None:
    if psycopg.conninfo.conninfo_to_dict(dsn).get("host") not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("Only loopback databases are accepted")
    fixture = Path(__file__).parents[1] / "fixtures" / "sql_transaction_control_cases.json"
    cases = [item["sql"] for item in json.loads(fixture.read_text(encoding="utf-8"))]
    cases += list(generated(random.Random(seed), count))
    allowed = rejected = over_rejected = 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        # The probe must use the simple-query protocol like node-pg, or it proves nothing.
        conn.execute("BEGIN")
        conn.execute(b"SELECT 1; END; SELECT 2;")
        if conn.info.transaction_status != TransactionStatus.IDLE:
            raise AssertionError("Probe did not execute multi-statement SQL like the runner")
        for sql in cases:
            conn.execute("BEGIN")
            conn.execute("SET LOCAL standard_conforming_strings = on")
            try:
                conn.execute(sql.encode("utf-8"))
            except psycopg.Error:
                pass
            still_open = conn.info.transaction_status in {TransactionStatus.INTRANS, TransactionStatus.INERROR}
            if still_open:
                conn.execute("ROLLBACK")
            verdict = transaction_control(sql)
            if verdict is None:
                allowed += 1
                if not still_open:
                    raise AssertionError(f"Guard allowed SQL that ended the transaction: {sql!r}")
            else:
                rejected += 1
                over_rejected += still_open
    print(f"PASS: {allowed} allowed statements kept the runner transaction open")
    print(f"INFO: {rejected} rejected ({over_rejected} would not have ended it; fail-closed)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dsn", required=True)
    parser.add_argument("--count", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=20261204)
    args = parser.parse_args()
    run(args.dsn, args.count, args.seed)

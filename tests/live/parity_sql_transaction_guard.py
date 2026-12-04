"""Python vs Node transaction guard parity on a random corpus (no database).

Usage: python tests/live/parity_sql_transaction_guard.py [--count 20000] [--seed 11]
The Node migrator (postgres-migrator.js) is what runs in the migration image;
the Python guard decides earlier. Both must return the same verdict and reason.
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import tempfile
from pathlib import Path

from adapters.database.migrations import transaction_control
from tests.live.smoke_sql_transaction_guard import generated

NODE = """
const {transactionControl} = require(process.argv[1]);
const cases = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
process.stdout.write(JSON.stringify(cases.map(sql => transactionControl(sql))));
"""
EXTRA = ["ı", "ſ", "K", "😀", "\\", "''", '""', "$a$", "$$", "/*", "*/", "--", "\n", "E'", "e'", "U&'", ";",
         "'\n'", "' -- c\n'", "\t", "\r"]


def corpus(count: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    cases = list(generated(rng, count // 2))
    words = ["BEGIN", "end", "Abort", "start", "COMMIT", "select", "x", "PREPARE", "transaction", "release"]
    for _ in range(count - len(cases)):
        cases.append("".join(rng.choice(EXTRA + words + [" "]) for _ in range(rng.randint(1, 25))))
    return cases


def main(count: int, seed: int) -> None:
    cases = corpus(count, seed)
    migrator = Path(__file__).resolve().parents[2] / "src/assets/infra/postgres-migrator.js"
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
        json.dump(cases, handle, ensure_ascii=False)
    try:
        output = subprocess.run(["node", "-e", NODE, str(migrator), handle.name], capture_output=True,
                                text=True, check=True, timeout=300).stdout
    finally:
        Path(handle.name).unlink()
    node = json.loads(output)
    mismatches = [(sql, transaction_control(sql), js) for sql, js in zip(cases, node)
                  if transaction_control(sql) != js]
    if mismatches:
        raise AssertionError(f"{len(mismatches)} parity mismatches, first: {mismatches[0]!r}")
    print(f"PASS: {len(cases)} random statements, Python and Node guards agree on every verdict and reason")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=11)
    args = parser.parse_args()
    main(args.count, args.seed)

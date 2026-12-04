"""The Node and Python SQLite compatibility translators agree on every statement.

The Node module (assets/runtime/sky-sqlite-compat.cjs) runs in converted Node apps; the
Python translator also checks Node apps' literal SQL before conversion. Both must give
the same PostgreSQL text, parameter order and kind, or the same refusal.
"""

import json
import random
import shutil
import subprocess

import pytest

from assets import ASSET_ROOT

SPEC = ASSET_ROOT / "runtime" / "sky_sqlite_compat.py"
NODE = """
const compat = require(process.argv[1]);
const cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const keys = {users: 'id', 'a"b': 'k'};
process.stdout.write(JSON.stringify(cases.map(sql => {
  try {
    const t = compat.translate(sql, {primaryKeys: keys});
    return [t.sql, t.kind, t.style, t.names, t.table];
  } catch (error) {
    if (error.name !== 'NotSupportedError') throw error;
    return ['error', error.message];
  }
})));
"""
FIXED = [
    "SELECT * FROM users WHERE id = ? AND name LIKE '50%'",
    "select * from users where name = :n or nick = :n or id = @id",
    "INSERT OR IGNORE INTO users(name) VALUES ($name) RETURNING id",
    "insert or replace into users values (1)",
    "INSERT INTO users(name, at) VALUES (?, datetime('now'))",
    "INSERT INTO \"users\" (name) VALUES ('x')",
    "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, n INT, r REAL, b BLOB, ok INTEGER DEFAULT TRUE)",
    "SELECT IFNULL(a, 'x'), replace(a, 'b', 'c'), CURRENT_DATE FROM t LIMIT 5 OFFSET ?",
    "SELECT * FROM t LIMIT 5, 10",
    "SELECT * FROM t LIMIT (SELECT 1), 2",
    "PRAGMA foreign_keys = ON",
    "PRAGMA table_info(t)",
    "BEGIN IMMEDIATE",
    "END TRANSACTION",
    "ROLLBACK TO SAVEPOINT s",
    "SAVEPOINT s",
    "SELECT strftime('%Y', 'now')",
    "SELECT * FROM t WHERE a GLOB 'x*'",
    "SELECT ?1",
    "SELECT ? , :a",
    "SELECT 1; SELECT 2",
    ";;",
    "",
    "   ",
    "SELECT `a` FROM t",
    "SELECT [a] FROM t",
    "SELECT date('now', '+1 day')",
    "SELECT 'it''s' || \"q\"\"x\" -- c ? :x\n FROM t /* ? */ WHERE x = ?",
    "SELECT 'naïve ☃ 😀', x::text FROM t",
    "SELECT ? FROM t",
    "SELECT 1\x1c",
    "insert into users(name) values (?) on conflict do nothing",
]
PIECES = [
    "SELECT",
    "INSERT",
    "OR",
    "IGNORE",
    "INTO",
    "users",
    '"users"',
    "VALUES",
    "(",
    ")",
    ",",
    "?",
    ":name",
    "@x",
    "$y",
    "'now'",
    "datetime",
    "date",
    "IFNULL",
    "LIKE",
    "TRUE",
    "false",
    "CURRENT_TIMESTAMP",
    "LIMIT",
    "OFFSET",
    "RETURNING",
    "id",
    "CREATE",
    "TABLE",
    "INTEGER",
    "PRIMARY",
    "KEY",
    "AUTOINCREMENT",
    "REAL",
    "%",
    "'50%'",
    "--c\n",
    "/*x*/",
    ";",
    " ",
    "\n",
    "1",
    "2.5e3",
    "WHERE",
    "=",
    "<>",
    "||",
    "::",
    "strftime",
    "é",
    "😀",
    " ",
    "PRAGMA",
    "foreign_keys",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "TO",
    "GLOB",
    "replace",
    "[a]",
    "`b`",
    "?2",
    "'a''b'",
    '"a""b"',
]


def corpus(count=4000, seed=20261205):
    rng = random.Random(seed)
    cases = list(FIXED)
    for _ in range(count):
        cases.append(" ".join(rng.choice(PIECES) for _ in range(rng.randint(1, 18))))
    return cases


def python_side(cases):
    import importlib.util

    spec = importlib.util.spec_from_file_location("_compat_parity", SPEC)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    keys = {"users": "id", 'a"b': "k"}
    out = []
    for sql in cases:
        try:
            t = module.translate(sql, primary_keys=keys, placeholders="dollar")
            out.append([t.sql, t.kind, t.style, t.names, t.table])
        except module.NotSupportedError as error:
            out.append(["error", str(error)])
    return out


@pytest.mark.skipif(shutil.which("node") is None, reason="node required")
def test_node_and_python_translators_agree():
    cases = corpus()
    result = subprocess.run(
        ["node", "-e", NODE, str(ASSET_ROOT / "runtime" / "sky-sqlite-compat.cjs")],
        input=json.dumps(cases),
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    node = json.loads(result.stdout)
    python = json.loads(json.dumps(python_side(cases)))
    mismatches = [(sql, p, n) for sql, p, n in zip(cases, python, node) if p != n]
    assert not mismatches, f"{len(mismatches)} mismatches, first: {mismatches[0]!r}"
    assert sum(1 for item in python if item[0] == "error") > 100  # the corpus exercises refusals too
    assert sum(1 for item in python if item[0] != "error") > 100

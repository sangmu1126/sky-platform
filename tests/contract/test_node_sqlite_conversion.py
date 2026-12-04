"""Node SQLite apps (node:sqlite, better-sqlite3, sqlite3) answer the same after conversion to PostgreSQL.

The node:sqlite original runs on SQLite and gives the expected answer; each driver's
converted app runs on a fresh PostgreSQL database. Needs node with node:sqlite, a
disposable loopback PostgreSQL (SKY_TEST_MIGRATION_TARGET_DSN or SKY_TEST_POSTGRES_DSN)
and a directory whose node_modules holds pg (SKY_TEST_NODE_PG_MODULES).
"""

import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from adapters.database.sqlite_snapshot import compile_sqlite_snapshot
from application.node_sqlite_conversion import convert_node_sqlite_application
from application.sqlite_preparation import stage_sqlite_migration
from tests.contract.test_python_sqlite_conversion import database as database  # noqa: PLC0414 -- fixture re-export

APPS = Path(__file__).parents[1] / "fixtures" / "node_sqlite_apps"


@pytest.fixture
def pg_modules():
    modules = os.environ.get("SKY_TEST_NODE_PG_MODULES")
    if not modules or not (Path(modules) / "pg" / "package.json").is_file() or shutil.which("node") is None:
        pytest.skip("node and a node_modules directory with pg required")
    if subprocess.run(["node", "-e", "require('node:sqlite')"], capture_output=True, check=False).returncode:
        pytest.skip("node:sqlite required for the SQLite original")
    return Path(modules)


def _seed(project):
    (project / "data").mkdir()
    with sqlite3.connect(project / "data" / "notes.db") as db:
        db.execute(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, body TEXT, "
            "stars INTEGER NOT NULL)"
        )
        db.execute("CREATE TABLE tags (note_id INTEGER NOT NULL, tag TEXT NOT NULL)")
        db.executemany(
            "INSERT INTO notes (title, body, stars) VALUES (?, ?, ?)",
            [("first", "kept from SQLite", 4), ("BOLD", None, 2)],
        )


def _run(project, env=None):
    result = subprocess.run(
        ["node", "app.js"],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={**os.environ, **(env or {})},
    )
    assert result.returncode == 0, result.stderr[-3000:]
    return json.loads(result.stdout)


def _env(params):
    return {
        "PGHOST": params["host"],
        "PGPORT": str(params["port"]),
        "PGUSER": params["user"],
        "PGPASSWORD": params["password"],
        "PGDATABASE": params["dbname"],
        "PGSSLMODE": params.get("sslmode", "prefer"),
        **({"PGSSLROOTCERT": params["sslrootcert"]} if params.get("sslrootcert") else {}),
    }


@pytest.mark.parametrize("driver", ["node-sqlite", "better-sqlite3", "sqlite3"])
def test_converted_node_app_answers_like_the_sqlite_original(tmp_path, database, pg_modules, driver):
    original = tmp_path / "original"
    shutil.copytree(APPS / "node-sqlite", original)
    _seed(original)
    expected = _run(original)
    assert expected["count"] == [5, 15] and expected["duplicate"] == ["ERR_SQLITE_ERROR", 1555]

    pristine = tmp_path / "pristine"
    shutil.copytree(APPS / driver, pristine)
    _seed(pristine)
    work = tmp_path / "work"
    shutil.copytree(pristine, work)
    snapshot = compile_sqlite_snapshot(pristine / "data" / "notes.db")
    conversion = {
        "path": "data/notes.db",
        "source_sha256": snapshot.source_sha256,
        "row_counts": snapshot.row_counts,
        "schema": snapshot.schema,
    }
    stage_sqlite_migration(pristine, work, conversion)
    converted = convert_node_sqlite_application(work, snapshot.schema)
    assert converted["converted"] is True and converted["modules"] == ["app.js"], converted
    assert converted["statements_checked"] >= 10 and converted["review"] == []
    assert json.loads((work / "package.json").read_text())["dependencies"]["pg"].startswith("^8")
    (work / "node_modules").symlink_to(pg_modules, target_is_directory=True)
    with psycopg.connect(**database) as db:
        db.execute((work / "migrations" / "0000_sky_sqlite_import.sql").read_text())
    assert not (work / "data" / "notes.db").exists()  # only PostgreSQL can answer now
    assert _run(work, _env(database)) == expected

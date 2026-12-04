"""A stdlib-sqlite3 app gives the same answers on SQLite and, converted, on PostgreSQL.

Needs a disposable PostgreSQL: SKY_TEST_MIGRATION_TARGET_DSN (tests/live/tls_postgres_pair.py)
or SKY_TEST_POSTGRES_DSN (loopback only). A fresh database is created and dropped.
"""

import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")
from psycopg import sql

from adapters.database.sqlite_snapshot import compile_sqlite_snapshot
from application.python_sqlite_conversion import convert_python_sqlite_application
from application.sqlite_preparation import stage_sqlite_migration

FIXTURE = Path(__file__).parents[1] / "fixtures" / "python_sqlite_app"


@pytest.fixture
def database():
    dsn = os.environ.get("SKY_TEST_MIGRATION_TARGET_DSN") or os.environ.get("SKY_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Disposable PostgreSQL DSN required")
    params = psycopg.conninfo.conninfo_to_dict(dsn)
    if params.get("host") not in {"127.0.0.1", "localhost", "::1"}:
        pytest.skip("Only loopback PostgreSQL is used")
    name = "sky_sqlite_app_" + secrets.token_hex(4)
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        yield {**params, "dbname": name}
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def _project(tmp_path):
    project = tmp_path / "original"
    shutil.copytree(FIXTURE, project)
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
    return project


def _run(project, env=None):
    result = subprocess.run(
        [sys.executable, "app.py"],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, **(env or {}), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode == 0, result.stderr[-2000:]
    return result.stdout


def test_converted_app_answers_like_the_sqlite_original(tmp_path, database):
    original = _project(tmp_path)
    pristine = tmp_path / "pristine"
    shutil.copytree(original, pristine)
    expected = _run(original)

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
    converted = convert_python_sqlite_application(work, snapshot.schema)
    assert converted["converted"] is True and converted["modules"] == ["app.py"]
    assert converted["statements_checked"] >= 10 and converted["review"] == []
    assert (work / "app.py").read_text().splitlines()[4] == "import sky_sqlite_compat as sqlite3"
    assert "psycopg" in (work / "requirements.txt").read_text()

    with psycopg.connect(**database) as db:  # what the migrator applies, in one transaction
        db.execute((work / "migrations" / "0000_sky_sqlite_import.sql").read_text())
    env = {
        "PGHOST": database["host"],
        "PGPORT": str(database["port"]),
        "PGUSER": database["user"],
        "PGPASSWORD": database["password"],
        "PGDATABASE": database["dbname"],
        "PGSSLMODE": database.get("sslmode", "prefer"),
        **({"PGSSLROOTCERT": database["sslrootcert"]} if database.get("sslrootcert") else {}),
    }
    # The staged copy no longer has the SQLite file: these answers can only come from PostgreSQL.
    assert not (work / "data" / "notes.db").exists()
    assert _run(work, env) == expected

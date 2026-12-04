"""Static checks of the deterministic sqlite3 -> PostgreSQL conversion (no database, no app execution)."""

import textwrap

import pytest

from application.python_sqlite_conversion import COMPAT, analyse, convert_python_sqlite_application

SCHEMA = {
    "users": [
        {"name": "id", "type": "INTEGER", "primary_key": True, "required": False},
        {"name": "name", "type": "TEXT", "primary_key": False, "required": True},
    ]
}


def project(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return tmp_path


def test_apps_without_sqlite3_are_not_touched(tmp_path):
    root = project(tmp_path, {"app.py": "import json\nprint(json.dumps({}))\n"})
    assert convert_python_sqlite_application(root, SCHEMA) == {
        "converted": False,
        "reason": "no_python_sqlite3_usage",
    }
    assert not (root / "requirements.txt").exists()


@pytest.mark.parametrize(
    "code,problem",
    [
        ("db = sqlite3.connect(':memory:')", "in-memory"),
        ("db = sqlite3.connect('a.db', detect_types=sqlite3.PARSE_DECLTYPES)", "detect_types"),
        ("db = sqlite3.connect('a.db'); db.create_function('f', 1, len)", "SQLite-only API"),
        ("sqlite3.register_adapter(dict, str)", "sqlite3.register_adapter is not available"),
        (
            "db = sqlite3.connect('a.db'); db.execute('INSERT OR REPLACE INTO users VALUES (1, ?)', ('x',))",
            "INSERT OR REPLACE",
        ),
        ("db = sqlite3.connect('a.db'); db.execute(\"SELECT strftime('%Y', 'now')\")", "strftime"),
        (
            "db = sqlite3.connect('a.db'); db.execute('SELECT * FROM users WHERE name = \"bob\"')",
            "double-quoted",
        ),
        ("a = sqlite3.connect('a.db'); b = sqlite3.connect('b.db')", "several different SQLite databases"),
        ("Q = 'SELECT * FROM users LIMIT 1, 2'\ndb = sqlite3.connect('a.db'); db.execute(Q)", "LIMIT offset"),
    ],
)
def test_unsupported_usage_is_refused_with_its_location_and_nothing_changes(tmp_path, code, problem):
    root = project(tmp_path, {"app.py": "import sqlite3\n" + code + "\n"})
    before = (root / "app.py").read_text()
    result = convert_python_sqlite_application(root, SCHEMA)
    assert result["converted"] is False and any(problem in item for item in result["problems"]), result
    assert (root / "app.py").read_text() == before and not (root / f"{COMPAT}.py").exists()


def test_orms_and_other_dependency_files_are_refused(tmp_path):
    root = project(
        tmp_path,
        {
            "app.py": "import sqlite3\nfrom sqlalchemy import create_engine\n"
            "engine = create_engine('sqlite:///a.db')\n"
        },
    )
    assert "ORM" in convert_python_sqlite_application(root, SCHEMA)["problems"][0]
    other = project(
        tmp_path / "p2",
        {"app.py": "import sqlite3\nsqlite3.connect('a.db')\n", "pyproject.toml": "[project]\nname='x'\n"},
    )
    assert "dependency file" in convert_python_sqlite_application(other, SCHEMA)["problems"][0]


def test_imports_are_rewritten_on_their_own_lines_and_the_module_is_placed_beside_them(tmp_path):
    root = project(
        tmp_path,
        {
            "app.py": "import os, sqlite3  # stdlib\nfrom web.db import get\n",
            "web/db.py": """\
            from sqlite3 import connect, Row as R, IntegrityError
            QUERY = 'SELECT id, name FROM users WHERE name LIKE ?'

            def get(name):
                conn = connect('data/app.db')
                conn.row_factory = R
                rows = conn.execute(QUERY, (name,)).fetchall()
                conn.execute(f"SELECT * FROM {name}")
                return rows
            """,
            "requirements.txt": "flask==3.1.0",
        },
    )
    result = convert_python_sqlite_application(root, SCHEMA)
    assert result["converted"] is True and result["modules"] == ["app.py", "web/db.py"]
    assert result["compat_files"] == [f"{COMPAT}.py", f"web/{COMPAT}.py"]
    assert result["review"] == ["web/db.py:8: dynamic SQL is translated at run time only"]
    assert (root / "app.py").read_text().splitlines()[0] == (
        f"import os; import {COMPAT} as sqlite3  # stdlib"
    )
    assert (root / "web/db.py").read_text().splitlines()[
        0
    ] == f"from {COMPAT} import connect, Row as R, IntegrityError"
    assert (root / "requirements.txt").read_text() == "flask==3.1.0\npsycopg[binary]>=3.2,<4\n"
    assert "PRIMARY_KEYS: dict[str, str] = {'users': 'id'}" in (root / f"{COMPAT}.py").read_text()
    again = analyse(root)
    assert again["applicable"] is False  # nothing imports sqlite3 any more

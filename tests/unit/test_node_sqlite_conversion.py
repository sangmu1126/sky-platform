"""Static checks of the deterministic Node SQLite conversion (no database, no app execution)."""

import json
import textwrap

import pytest

from application.node_sqlite_conversion import CORE, convert_node_sqlite_application

SCHEMA = {
    "users": [
        {"name": "id", "type": "INTEGER", "primary_key": True, "required": False},
        {"name": "name", "type": "TEXT", "primary_key": False, "required": True},
    ]
}


def project(tmp_path, files, package=True):
    tmp_path.mkdir(parents=True, exist_ok=True)
    if package:
        (tmp_path / "package.json").write_text('{"name": "demo", "dependencies": {"express": "^5.1.0"}}\n')
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return tmp_path


def test_apps_without_sqlite_drivers_are_not_touched(tmp_path):
    root = project(tmp_path, {"server.js": "const pg = require('pg');\n"})
    assert convert_node_sqlite_application(root, SCHEMA) == {
        "converted": False,
        "reason": "no_node_sqlite_usage",
    }
    assert "pg" not in json.loads((root / "package.json").read_text())["dependencies"]


@pytest.mark.parametrize(
    "code,problem",
    [
        ("const db = new Database(':memory:');", "in-memory"),
        ("const db = new Database('a.db', { readonly: true });", "read-only"),
        ("const db = new Database('a.db'); db.function('f', x => x);", ".function() is a SQLite-only API"),
        ("const db = new Database('a.db'); db.loadExtension('x');", "SQLite-only API"),
        ("const db = new Database('a.db'); db.serialize();", ".serialize() is a SQLite-only API"),
        (
            "const db = new Database('a.db'); db.prepare('INSERT OR REPLACE INTO users VALUES (1, ?)');",
            "INSERT OR REPLACE",
        ),
        ("const db = new Database('a.db'); db.prepare(\"SELECT strftime('%Y', 'now')\");", "strftime"),
        (
            "const db = new Database('a.db'); db.exec('SELECT 1; PRAGMA table_info(users)');",
            "PRAGMA table_info",
        ),
        ("const db = new Database('a.db'); db.pragma('cache_spill = 0');", "PRAGMA cache_spill"),
        (
            "const db = new Database('a.db'); db.prepare('SELECT * FROM users WHERE name = \"bob\"');",
            "double-quoted",
        ),
        (
            "const a = new Database('a.db'); const b = new Database('b.db');",
            "several different SQLite databases",
        ),
    ],
)
def test_unsupported_usage_is_refused_with_its_location_and_nothing_changes(tmp_path, code, problem):
    root = project(tmp_path, {"app.js": "const Database = require('better-sqlite3');\n" + code + "\n"})
    before = (root / "app.js").read_text()
    result = convert_node_sqlite_application(root, SCHEMA)
    assert result["converted"] is False and any(problem in item for item in result["problems"]), result
    assert (root / "app.js").read_text() == before and not (root / CORE).exists()


def test_typescript_orms_and_missing_package_json_are_refused(tmp_path):
    ts = project(tmp_path / "ts", {"src/db.ts": "import Database from 'better-sqlite3';\n"})
    assert "TypeScript" in convert_node_sqlite_application(ts, SCHEMA)["problems"][0]
    orm = project(tmp_path / "orm", {"db.js": "const knex = require('knex');\n"})
    assert "knex is not converted" in convert_node_sqlite_application(orm, SCHEMA)["problems"][0]
    bare = project(tmp_path / "bare", {"app.js": "require('node:sqlite');\n"}, package=False)
    assert "package.json is required" in convert_node_sqlite_application(bare, SCHEMA)["problems"][0]


def test_specifiers_point_at_entries_from_every_directory_and_comments_are_ignored(tmp_path):
    root = project(
        tmp_path,
        {
            "server.mjs": """\
            // import Database from 'better-sqlite3';  (comment: untouched)
            import Database from 'better-sqlite3';
            import { DatabaseSync } from "node:sqlite";
            const db = new Database('data/app.db');
            db.prepare(`SELECT id, name FROM users WHERE name LIKE ?`).all('%a%');
            db.prepare(`SELECT * FROM ${'users'}`);
            """,
            "lib/store/db.cjs": "const sqlite3 = require('sqlite3').verbose();\nnew sqlite3.Database('data/app.db');\n",
            "package-lock.json": "{}",
        },
    )
    result = convert_node_sqlite_application(root, SCHEMA)
    assert result["converted"] is True, result
    assert result["drivers"] == ["better-sqlite3", "node:sqlite", "sqlite3"]
    assert result["compat_files"] == [
        CORE,
        "sky-better-sqlite3.cjs",
        "sky-node-sqlite.cjs",
        "sky-sqlite3.cjs",
    ]
    assert result["dependency_lock_required"] is True
    assert result["review"] == ["server.mjs:6: dynamic SQL is translated at run time only"]
    server = (root / "server.mjs").read_text().splitlines()
    assert server[0] == "// import Database from 'better-sqlite3';  (comment: untouched)"
    assert server[1:3] == [
        "import Database from './sky-better-sqlite3.cjs';",
        'import { DatabaseSync } from "./sky-node-sqlite.cjs";',
    ]
    assert (
        (root / "lib/store/db.cjs").read_text().startswith("const sqlite3 = require('../../sky-sqlite3.cjs')")
    )
    assert json.loads((root / "package.json").read_text())["dependencies"] == {
        "express": "^5.1.0",
        "pg": "^8.16.3",
    }
    assert 'const PRIMARY_KEYS = {"users": "id"};' in (root / CORE).read_text()

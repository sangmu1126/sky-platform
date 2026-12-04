import json
from pathlib import Path

import pytest

from adapters.database.migrations import collect_sql_migrations, transaction_control

CASES = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "sql_transaction_control_cases.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("case", CASES, ids=[case["sql"][:40] for case in CASES])
def test_transaction_control_matches_shared_cases(case):
    # tests/regression/test_postgres_migrator.js runs the same cases against the Node runner.
    assert transaction_control(case["sql"]) == case["reason"]


def test_bundle_accepts_keyword_data_and_rejects_end_synonym(tmp_path):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "0001_notes.sql").write_text(
        "CREATE TABLE notes (body TEXT);\nINSERT INTO notes VALUES ('Let''s begin the release');\n"
    )
    assert [item.name for item in collect_sql_migrations(tmp_path).migrations] == ["0001_notes.sql"]
    (migrations / "0002_split.sql").write_text("CREATE TABLE a (x int);\nEND;\nCREATE TABLE b (x int);\n")
    with pytest.raises(ValueError, match="트랜잭션"):
        collect_sql_migrations(tmp_path)

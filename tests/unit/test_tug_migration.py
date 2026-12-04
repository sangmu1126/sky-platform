"""prepare_tug_archive: reviewed-file gate, data contract and exact patch output."""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import zipfile
from pathlib import Path

import pytest

import application.tug_migration as tug
from adapters.database.sqlite_snapshot import compile_sqlite_snapshot
from assets import ASSET_ROOT

ROUNDS = (
    "CREATE TABLE rounds (id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL, "
    "winner TEXT NOT NULL, taps_a INTEGER NOT NULL, taps_b INTEGER NOT NULL, "
    "players_a INTEGER NOT NULL, players_b INTEGER NOT NULL)"
)
# Every context prepare_tug_archive patches, exactly once (the reviewed server.js shape).
SERVER = """'use strict';
const fs = require('node:fs');
const http = require('node:http');
const { openScores } = require('./db');
function createTugServer(options = {}) {
  let pendingScores = scoresReady;
  async function handleRequest(req, res) {
    send({ storage: 'sqlite', replicas: 1 });
    send({ ...summary, recent });
  }
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname !== '/ws') return;
    pendingScores = task.catch(() => {});
    if (msg.type === 'join' && !client.joined) {
    }
    const result = room.tick(now);
      everyone({ type: 'result', ...result });
        await scores.saveRound(result);
      stopTimers();
      for (const ws of clients.keys()) ws.terminate();
  });
  console.log('TUG (SQLite scores, single instance)');
}
"""
DOCKERFILE = (
    "FROM node:22-alpine\nWORKDIR /app\nENV PORT=8080\nEXPOSE 8080\n"
    'HEALTHCHECK CMD wget -qO- http://127.0.0.1:8080/health\nCMD ["npm", "start"]\n'
)


def _files(rows):
    return {
        ".dockerignore": "node_modules\n",
        "package-lock.json": "{}\n",
        "server.js": SERVER,
        "room.js": "module.exports = {};\n",
        "db.js": "require('node:sqlite');\n",
        "schema.sql": ROUNDS + ";\n",
        "static.js": "module.exports = {};\n",
        "package.json": json.dumps({"name": "tug", "dependencies": {"ws": "8.18.0"}}),
        "Dockerfile": DOCKERFILE,
        "data/scores.db": rows,
    }


def _scores(tmp_path, rows):
    path = tmp_path / f"scores-{len(list(tmp_path.iterdir()))}.db"
    with sqlite3.connect(path) as db:
        db.execute(ROUNDS)
        db.executemany("INSERT INTO rounds VALUES (?,?,?,?,?,?,?,?)", rows)
    sqlite3.connect(path).close()
    return path.read_bytes()


def _zip(path, files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as bundle:
        for name, content in files.items():
            bundle.writestr(name, content)
    path.write_bytes(output.getvalue())
    return path


@pytest.fixture
def synthetic(tmp_path, monkeypatch):
    """Review the synthetic files the way REVIEWED_FILES pins the real game."""
    good = _scores(tmp_path, [(1, 10, 20, "A", 5, 3, 1, 1), (2, 30, 40, "DRAW", 4, 4, 2, 2)])

    def build(name="tug.zip", rows=good, **changes):
        files = {**_files(rows), **changes}
        reviewed = {key: hashlib.sha256(_files(good)[key].encode()).hexdigest() for key in tug.REVIEWED_FILES}
        monkeypatch.setattr(tug, "REVIEWED_FILES", reviewed)
        return _zip(tmp_path / name, files)

    return build


def test_patches_reviewed_source_into_a_new_tree_and_keeps_the_archive(synthetic, tmp_path):
    archive = synthetic()
    before = archive.read_bytes()
    result = tug.prepare_tug_archive(archive, tmp_path / "out")
    project = Path(result["project"])
    assert archive.read_bytes() == before
    assert result["row_counts"] == {"rounds": 2}
    assert result["original_revision"] != result["prepared_revision"]
    assert result["zero_downtime"] is False and result["deployed"] is False
    server = (project / "server.js").read_text()
    for marker in (
        "require('./sky-write-gate.cjs')",
        "storage: 'postgresql', replicas: 1, writesBlocked: gate.closed",
        "if (!gate.canJoin) return reject(socket, 503);",
        "pendingScores = task.catch(() => { scoreFailure = true; gate.fail(); });",
        "await scores.saveRound(result);\n        everyone({ type: 'result', ...result });",
        "(PostgreSQL scores, registered single writer)",
    ):
        assert marker in server
    # The result is announced only after the score commit, never before.
    assert server.count("everyone({ type: 'result', ...result });") == 1
    runtime = ASSET_ROOT / "runtime"
    assert (project / "db.js").read_bytes() == (runtime / "tug-postgres.cjs").read_bytes()
    assert (project / "sky-write-gate.cjs").read_bytes() == (runtime / "tug-write-gate.cjs").read_bytes()
    assert (project / "sky-bootstrap.cjs").read_bytes() == (runtime / "tug-bootstrap.cjs").read_bytes()
    assert (project / "sky-initial-data.sql").read_text() == compile_sqlite_snapshot(
        project / "data/scores.db"
    ).sql
    docker = (project / "Dockerfile").read_text()
    assert "PORT=8443" in docker and "EXPOSE 8443 8444" in docker
    assert 'CMD ["node", "sky-bootstrap.cjs"]' in docker and "wget" not in docker
    assert json.loads((project / "package.json").read_text())["dependencies"]["pg"] == "8.16.3"
    assert "sky-initial-data.sql" in (project / ".dockerignore").read_text()
    with pytest.raises(ValueError, match="New empty"):
        tug.prepare_tug_archive(archive, tmp_path / "out")


def test_any_change_to_a_reviewed_file_is_rejected(synthetic, tmp_path):
    archive = synthetic(**{"room.js": "module.exports = { changed: true };\n"})
    with pytest.raises(ValueError, match="Unreviewed TUG input: room.js"):
        tug.prepare_tug_archive(archive, tmp_path / "out")


def test_unreviewed_executable_input_is_rejected(synthetic, tmp_path):
    archive = synthetic(**{"postinstall.js": "require('child_process').exec('id');\n"})
    with pytest.raises(ValueError, match="additional game file"):
        tug.prepare_tug_archive(archive, tmp_path / "out")


@pytest.mark.parametrize(
    "row",
    [
        (1, 10, 20, "X", 5, 3, 1, 1),  # unknown winner
        (1, 30, 20, "A", 5, 3, 1, 1),  # ends before it starts
        (1, 10, 20, "A", 2**53, 3, 1, 1),  # beyond JavaScript's exact integers
        (1, 10, 20, "A", -1, 3, 1, 1),
    ],
)
def test_game_data_outside_the_round_contract_is_rejected(synthetic, tmp_path, row):
    archive = synthetic(rows=_scores(tmp_path, [row]))
    with pytest.raises(ValueError, match="round contract"):
        tug.prepare_tug_archive(archive, tmp_path / "out")


def test_patch_context_drift_fails_instead_of_partial_rewrite(synthetic, tmp_path, monkeypatch):
    # A reviewed (hash-pinned) server.js whose patch anchor moved must not half-apply.
    drifted = SERVER.replace("    const result = room.tick(now);\n", "")
    archive = synthetic(**{"server.js": drifted})
    reviewed = {**tug.REVIEWED_FILES, "server.js": hashlib.sha256(drifted.encode()).hexdigest()}
    monkeypatch.setattr(tug, "REVIEWED_FILES", reviewed)
    with pytest.raises(ValueError, match="patch context differs"):
        tug.prepare_tug_archive(archive, tmp_path / "out")


def test_actual_reviewed_tug_source_when_supplied(tmp_path):
    path = os.environ.get("SKY_TEST_TUG_REVIEWED_ZIP")
    if not path:
        pytest.skip("Reviewed TUG ZIP is supplied only for the local rehearsal")
    archive = Path(path)
    before = hashlib.sha256(archive.read_bytes()).hexdigest()
    result = tug.prepare_tug_archive(archive, tmp_path / "out")
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == before
    # Source identity recorded by the 2026-10-31 environment transfer.
    assert result["original_revision"] == "e40d6a336b7e271fd0bd7f96ea52c4756a52498ff50b16040d0846ecad9fa83f"
    assert result["row_counts"] == {"rounds": 13}
    node = shutil.which("node")
    if node:
        for name in ("server.js", "db.js", "sky-write-gate.cjs", "sky-bootstrap.cjs"):
            subprocess.run([node, "--check", str(Path(result["project"]) / name)], check=True)

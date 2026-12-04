"""Run the reviewed TUG conversion's PostgreSQL storage against disposable TLS PostgreSQL.

prepare_tug_archive output -> sky-initial-data.sql applied in one transaction ->
least-privilege app role -> converted db.js over verify-full TLS reads the 13
migrated rounds, saves a new round, and refuses a server signed by another CA.
Local Docker only; no cloud resources. The container is removed on exit.

Usage:
  python tests/live/smoke_tug_prepared_postgres.py --archive TUG.zip \
      --node-modules DIR_WITH_pg_AND_ws [--image postgres:17]
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from application.tug_migration import prepare_tug_archive
from tests.live.smoke_sqlite_migration import docker

CHECK = r"""
const { openScores } = require(process.argv[1]);
(async () => {
  const scores = await openScores();
  const before = await scores.summary();
  const recent = await scores.recentRounds(3);
  await scores.saveRound({ startedAt: 1800000000000, endedAt: 1800000030000, winner: 'B',
    taps: { A: 1, B: 2 }, players: { A: 1, B: 1 } });
  const after = await scores.summary();
  const latest = await scores.recentRounds(1);
  await scores.close();
  process.stdout.write(JSON.stringify({ before, recent: recent.map(r => r.id), after, latest: latest[0] }));
})().catch(error => { process.stderr.write(String(error && error.code || error.message)); process.exit(1); });
"""


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=60)


def _certificates(directory: Path) -> None:
    for name in ("ca", "other-ca"):
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN=sky-smoke-{name}",
                 "-keyout", str(directory / f"{name}.key"), "-out", str(directory / f"{name}.crt"))
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
             "-keyout", str(directory / "server.key"), "-out", str(directory / "server.csr"))
    (directory / "san.ext").write_text("subjectAltName=IP:127.0.0.1\n")
    _openssl("x509", "-req", "-in", str(directory / "server.csr"), "-CA", str(directory / "ca.crt"),
             "-CAkey", str(directory / "ca.key"), "-CAcreateserial", "-days", "1",
             "-extfile", str(directory / "san.ext"), "-out", str(directory / "server.crt"))


def _sqlite_summary(database: Path) -> dict:
    uri = database.resolve().as_uri() + "?mode=ro&immutable=1"
    with sqlite3.connect(uri, uri=True) as db:
        rounds, a, b, draws, taps, best = db.execute(
            "SELECT COUNT(*), SUM(winner='A'), SUM(winner='B'), SUM(winner='DRAW'), "
            "COALESCE(SUM(taps_a+taps_b),0), COALESCE(MAX(taps_a+taps_b),0) FROM rounds").fetchone()
    return {"rounds": rounds, "wins": {"A": a or 0, "B": b or 0}, "draws": draws or 0,
            "totalTaps": taps, "bestRoundTaps": best}


def smoke(archive: Path, node_modules: Path, image: str, label: str) -> None:
    name = "sky-tug-tls-" + uuid.uuid4().hex[:12]
    admin_password, app_password = secrets.token_hex(16), secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="sky-tug-prepared-") as temporary:
        root = Path(temporary)
        result = prepare_tug_archive(archive, root / "game")
        project = Path(result["project"])
        shutil.copytree(node_modules, project / "node_modules")
        certs = root / "certs"
        certs.mkdir()
        _certificates(certs)
        docker("run", "-d", "--rm", "--label", label, "--name", name, "-p", "127.0.0.1::5432",
               "-e", "POSTGRES_PASSWORD=" + admin_password, "-v", f"{certs}:/certs:ro",
               "--entrypoint", "sh", image, "-c",
               "cp /certs/server.crt /certs/server.key /tmp/ && chown postgres /tmp/server.* && "
               "chmod 600 /tmp/server.key && exec docker-entrypoint.sh postgres -c ssl=on "
               "-c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key "
               "-c ssl_min_protocol_version=TLSv1.2", timeout=90)
        try:
            for _ in range(60):
                ready = subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                       capture_output=True, timeout=10, check=False)
                if ready.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("PostgreSQL did not become ready")
            psql = ["exec", "-i", name, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres"]
            docker(*psql, "--single-transaction", input=(project / "sky-initial-data.sql").read_text(), timeout=60)
            # Runtime credentials only read and append scores; the executor owns DDL.
            docker(*psql, input=(
                f"CREATE ROLE tug_app LOGIN PASSWORD '{app_password}';\n"
                "GRANT SELECT, INSERT ON public.rounds TO tug_app;\n"
                "GRANT USAGE ON SEQUENCE public.rounds_id_seq TO tug_app;\n"))
            port = docker("port", name, "5432").rsplit(":", 1)[1]
            env = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "PGHOST": "127.0.0.1",
                   "PGPORT": port, "PGUSER": "tug_app", "PGPASSWORD": app_password, "PGDATABASE": "postgres",
                   "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(certs / "ca.crt")}
            node = shutil.which("node") or "node"
            checked = subprocess.run([node, "-e", CHECK, str(project / "db.js")], env=env, text=True,
                                     capture_output=True, timeout=60, check=False)
            if checked.returncode:
                raise AssertionError("Converted db.js failed: " + checked.stderr[-500:])
            report = json.loads(checked.stdout)
            expected = _sqlite_summary(project / "data/scores.db")
            if report["before"] != expected:
                raise AssertionError(f"PostgreSQL summary {report['before']} != SQLite {expected}")
            rows = expected["rounds"]
            if report["recent"] != [rows, rows - 1, rows - 2]:
                raise AssertionError(f"Unexpected recent rounds: {report['recent']}")
            if report["after"]["rounds"] != rows + 1 or report["latest"]["id"] != rows + 1:
                raise AssertionError(f"New round did not continue the identity: {report}")
            other = subprocess.run([node, "-e", CHECK, str(project / "db.js")], text=True, capture_output=True,
                                   env={**env, "PGSSLROOTCERT": str(certs / "other-ca.crt")}, timeout=60,
                                   check=False)
            reason = (other.stderr.strip().splitlines() or [""])[-1]
            if other.returncode == 0 or not any(word in reason for word in ("CERT", "VERIFY", "SELF_SIGNED")):
                raise AssertionError("Another CA was not rejected by certificate verification: " + reason)
            ddl = docker("exec", "-e", "PGPASSWORD=" + app_password, name, "psql", "-X", "-A", "-t", "-h",
                         "127.0.0.1", "-U", "tug_app", "-d", "postgres", "-c",
                         "SELECT has_table_privilege('public.rounds', 'DELETE')::text || ',' || "
                         "has_database_privilege(current_database(), 'CREATE')::text")
            if ddl != "false,false":
                raise AssertionError("Game role can delete scores or create objects: " + ddl)
            print(f"PASS: reviewed TUG conversion prepared ({result['row_counts']}); original archive unchanged")
            print(f"PASS: v2 initial data applied in one transaction; summary equals SQLite {expected}")
            print("PASS: converted db.js read recent rounds and appended round", rows + 1, "over verify-full TLS")
            print(f"PASS: another CA rejected ({reason}); game role has no DELETE/CREATE")
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30, check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--node-modules", required=True, type=Path)
    parser.add_argument("--image", default="postgres:17")
    parser.add_argument("--label", default="sky.smoke=tug-prepared-postgres")
    args = parser.parse_args()
    smoke(args.archive, args.node_modules, args.image, args.label)

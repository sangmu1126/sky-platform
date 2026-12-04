"""Start or stop two disposable TLS PostgreSQL servers for the migration contract tests.

Both run wal_level=logical on one private Docker network; the source is reachable
from the target container as <prefix>-source (for logical replication) and both
from the host on 127.0.0.1 (verify-full). `start` prints shell exports for:
  SKY_TEST_MIGRATION_SOURCE_DSN / _TARGET_DSN / _CA   (tests/contract/test_migration_inventory.py)
  SKY_TEST_LOGICAL_PUBLISHER_HOST / _FOLLOW_HOST / _CA (tests/contract/test_logical_environment_transfer.py)

Usage:
  python tests/live/tls_postgres_pair.py start --dir DIR [--image postgres:17] [--label k=v]
  python tests/live/tls_postgres_pair.py stop --dir DIR
"""

from __future__ import annotations

import argparse
import json
import secrets
import shlex
import uuid
from pathlib import Path

from tests.live.smoke_logical_replication import _certificates, _server
from tests.live.smoke_sqlite_migration import docker


def start(directory: Path, image: str, label: str) -> None:
    directory.mkdir(parents=True, exist_ok=False)
    prefix = "sky-pair-" + uuid.uuid4().hex[:8]
    network, source, target = prefix, prefix + "-source", prefix + "-target"
    password = secrets.token_hex(16)
    certs = directory / "certs"
    certs.mkdir()
    _certificates(certs, source, target)
    state = {"network": network, "containers": [source, target]}
    (directory / "state.json").write_text(json.dumps(state))
    docker("network", "create", "--label", label, network)
    ports = [_server(name, network, label, password, certs, image, "-c wal_level=logical") for name in (source, target)]
    for name, database in ((source, "inventory_source"), (target, "inventory_target")):
        docker("exec", name, "psql", "-X", "-q", "-U", "postgres", "-c", f"CREATE DATABASE {database}")
    ca = str((certs / "ca.crt").resolve())
    exports = {
        "SKY_TEST_MIGRATION_SOURCE_DSN": f"host=127.0.0.1 port={ports[0]} dbname=inventory_source user=postgres "
        f"password={password} sslmode=verify-full sslrootcert={ca}",
        "SKY_TEST_MIGRATION_TARGET_DSN": f"host=127.0.0.1 port={ports[1]} dbname=inventory_target user=postgres "
        f"password={password} sslmode=verify-full sslrootcert={ca}",
        "SKY_TEST_MIGRATION_CA": ca,
        "SKY_TEST_LOGICAL_PUBLISHER_HOST": source,
        "SKY_TEST_LOGICAL_FOLLOW_HOST": target,
        "SKY_TEST_LOGICAL_PUBLISHER_CA": "/certs/ca.crt",
    }
    (directory / "env.sh").write_text("".join(f"export {k}={shlex.quote(v)}\n" for k, v in exports.items()))
    print(directory / "env.sh")


def stop(directory: Path) -> None:
    import subprocess

    state = json.loads((directory / "state.json").read_text())
    for name in state["containers"]:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30, check=False)
    subprocess.run(["docker", "network", "rm", state["network"]], capture_output=True, timeout=30, check=False)
    print("removed", ", ".join(state["containers"]), "and", state["network"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["start", "stop"])
    parser.add_argument("--dir", required=True, type=Path)
    parser.add_argument("--image", default="postgres:17")
    parser.add_argument("--label", default="sky.smoke=tls-postgres-pair")
    args = parser.parse_args()
    start(args.dir, args.image, args.label) if args.action == "start" else stop(args.dir)

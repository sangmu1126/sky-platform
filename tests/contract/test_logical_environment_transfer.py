"""Logical-replication environment transfer on two actual TLS PostgreSQL servers.

Start the pair with tests/live/tls_postgres_pair.py (wal_level=logical; the
target container reaches the source by name and has the CA at a server path).
"""

import hashlib
import os
import secrets
import threading
from dataclasses import asdict, replace

import pytest

psycopg = pytest.importorskip("psycopg")
from psycopg import sql

from adapters.database.environment_fence import PostgresEnvironmentWriteFence
from adapters.database.environment_transfer import PostgresEnvironmentTransfer
from adapters.database.logical_environment_transfer import PostgresLogicalEnvironmentTransfer
from adapters.database.logical_replication import PublisherConnection
from application.environment_cutover import EnvironmentDatabaseCutover
from tests.contract.test_environment_transfer import transport as transport  # noqa: PLC0414 -- fixture re-export
from tests.contract.test_migration_inventory import databases as databases  # noqa: PLC0414 -- fixture re-export
from tests.unit.test_database_cutover import Traffic


@pytest.fixture
def logical(transport):
    host, ca = (
        os.environ.get("SKY_TEST_LOGICAL_PUBLISHER_HOST"),
        os.environ.get("SKY_TEST_LOGICAL_PUBLISHER_CA"),
    )
    if not host or not ca:
        pytest.skip("Publisher reachable from the target server required")
    snapshot_plan, snapshot, connects, params = transport
    # Continuous sync is a separately approved registration (different plan_id).
    plan = replace(snapshot_plan, policy=replace(snapshot_plan.policy, method="cdc"))
    transfer = PostgresEnvironmentTransfer(
        plan, *snapshot.endpoints, snapshot.source_connect, snapshot.target_connect, *snapshot.verifiers
    )
    role, password = "sky_repl_" + secrets.token_hex(4), secrets.token_hex(16)
    with connects[0]() as db:
        if db.execute("SHOW wal_level").fetchone()[0] != "logical":
            pytest.skip("wal_level=logical source required")
        db.execute(
            sql.SQL("CREATE ROLE {} LOGIN REPLICATION PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(password)
            )
        )
        # Least privilege for the subscriber's connection: connect, read the published tables.
        db.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(params[0]["dbname"]), sql.Identifier(role)
            )
        )
        db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
        db.execute(sql.SQL("GRANT SELECT ON scores TO {}").format(sql.Identifier(role)))
    with connects[1]() as db:
        db.execute("CREATE TABLE scores(id integer PRIMARY KEY, score bigint NOT NULL)")
    publisher = PublisherConnection(host, 5432, params[0]["dbname"], role, password, ca)
    streaming = PostgresLogicalEnvironmentTransfer(
        transfer, publisher, "sky_lr_" + secrets.token_hex(8), ready_timeout=60, barrier_timeout=30
    )
    try:
        yield plan, streaming, snapshot, connects, params
    finally:
        streaming.replication.cleanup(guard=lambda: None)
        with connects[0]() as db:
            assert db.execute("SELECT count(*) FROM pg_replication_slots").fetchone() == (0,)
            db.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            db.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def test_streaming_copy_barrier_and_snapshot_reverse_preserve_new_commits(logical):
    plan, streaming, _, connects, params = logical
    stop, written = threading.Event(), []

    def app():
        with psycopg.connect(**params[0], autocommit=True) as db:
            key = 100
            while not stop.is_set():
                db.execute("INSERT INTO scores VALUES (%s, %s)", (key, key * 2))
                written.append(key)
                key += 1

    writer = threading.Thread(target=app, daemon=True)
    writer.start()
    baseline = streaming.copy(plan, guard=lambda: None)
    assert baseline["verified_scope"] == "logical_replication_streaming" and baseline["tables"] == ["scores"]
    with connects[0]() as db:
        db.execute("UPDATE scores SET score=43 WHERE id=1")
        db.execute("DELETE FROM scores WHERE id=2")
    stop.set()
    writer.join(10)
    final = streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)
    assert final["verified_scope"] == "logical_replication_drained"
    assert final["replication"]["replication_removed"] == ["subscription", "slot", "publication"]
    expected = [(1, 43)] + [(key, key * 2) for key in written]
    with connects[1]() as db:
        assert db.execute("SELECT * FROM scores ORDER BY id").fetchall() == expected
        db.execute("INSERT INTO scores VALUES (9999, 1)")
    # Reverse recovery reuses the snapshot path: the drained digest is its baseline.
    recovered = streaming.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True)
    assert recovered["verified_scope"] == "reverse_recovery_copy"
    with connects[0]() as db:
        assert db.execute("SELECT * FROM scores ORDER BY id").fetchall() == expected + [(9999, 1)]
    assert len(written) > 0


def test_baselines_do_not_cross_profiles(logical):
    plan, streaming, snapshot, _, _ = logical
    with pytest.raises(ValueError, match="logical replication transport"):
        streaming.transport.copy(plan, guard=lambda: None)
    with pytest.raises(ValueError, match="continuous-sync registration"):
        PostgresLogicalEnvironmentTransfer(snapshot, streaming.replication.publisher, "sky_lr_" + "1" * 16)
    baseline = streaming.copy(plan, guard=lambda: None)
    with pytest.raises(ValueError, match="logical replication transport"):
        streaming.transport.refresh(plan, expected_destination=baseline, guard=lambda: None)
    with pytest.raises(ValueError, match="baseline"):
        snapshot.refresh(snapshot.transfer, expected_destination=baseline, guard=lambda: None)
    with pytest.raises(ValueError, match="streaming baseline"):
        streaming.refresh(
            plan,
            expected_destination={**baseline, "verified_scope": "locked_table_snapshot_copy"},
            guard=lambda: None,
        )
    with pytest.raises(ValueError, match="streaming baseline"):
        streaming.refresh(
            plan, expected_destination={**baseline, "replication": "sky_lr_" + "0" * 16}, guard=lambda: None
        )


def test_schema_change_during_streaming_refuses_the_barrier(logical):
    plan, streaming, _, connects, _ = logical
    baseline = streaming.copy(plan, guard=lambda: None)
    for connect in connects:
        with connect() as db:
            db.execute("ALTER TABLE scores ADD COLUMN note text")
    with pytest.raises(ValueError, match="Schema changed"):
        streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)
    assert streaming.cleanup(plan, guard=lambda: None) == {"forward": ["subscription", "slot", "publication"]}


def _writer(connect, database):
    """Registered app writer with the ownership markers PostgresEnvironmentWriteFence requires."""
    index = secrets.token_hex(8)
    role, marker = "sky_transfer_" + index, "sky-transfer-v1:" + hashlib.sha256(index.encode()).hexdigest()
    password = secrets.token_hex(16)
    with connect() as db:
        db.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
                "NOREPLICATION NOBYPASSRLS"
            ).format(sql.Identifier(role), sql.Literal(password))
        )
        db.execute(sql.SQL("COMMENT ON ROLE {} IS {}").format(sql.Identifier(role), sql.Literal(marker)))
        db.execute(
            sql.SQL("COMMENT ON DATABASE {} IS {}").format(sql.Identifier(database), sql.Literal(marker))
        )
        db.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))
        db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        db.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(database), sql.Identifier(role)
            )
        )
        db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
        db.execute(sql.SQL("GRANT SELECT,INSERT,UPDATE,DELETE ON scores TO {}").format(sql.Identifier(role)))
    return role, marker, password


def _drop_writer(connect, database, role):
    with connect() as db:
        db.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
        db.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
        db.execute(sql.SQL("COMMENT ON DATABASE {} IS NULL").format(sql.Identifier(database)))


def test_environment_cutover_streams_fences_promotes_and_recovers_with_real_acls(logical):
    plan, streaming, _, connects, params = logical
    databases = [params[0]["dbname"], params[1]["dbname"]]
    writers = [_writer(connect, name) for connect, name in zip(connects, databases)]
    try:
        fences = [
            PostgresEnvironmentWriteFence(streaming.transport, endpoint, role, marker)
            for endpoint, (role, marker, _) in zip(("source", "target"), writers)
        ]
        traffic = Traffic(asdict(plan.source))
        traffic.bindings = [asdict(plan.source), asdict(plan.target)]
        events = []
        flow = EnvironmentDatabaseCutover(
            plan, streaming, *fences, traffic, guard=lambda: None, journal=events.append
        )
        stop, written = threading.Event(), []

        def app():  # keeps committing until the source fence revokes its DML
            source = {**params[0], "user": writers[0][0], "password": writers[0][2]}
            with psycopg.connect(**source, autocommit=True) as db:
                key = 1000
                while not stop.is_set():
                    try:
                        db.execute("INSERT INTO scores VALUES (%s, %s)", (key, key))
                    except psycopg.errors.InsufficientPrivilege:
                        return
                    written.append(key)
                    key += 1

        thread = threading.Thread(target=app, daemon=True)
        thread.start()
        baseline = streaming.copy(plan, guard=lambda: None)
        receipt = flow.promote(plan, baseline)
        stop.set()
        thread.join(10)
        assert receipt["continuous_sync"] is True and receipt["availability_mode"] == "bounded_write_pause"
        assert receipt["baseline"]["verified_scope"] == "logical_replication_drained"
        assert receipt["operation_elapsed_seconds"] <= plan.policy.write_pause_budget_seconds
        assert [e["stage"] for e in events if e["status"] == "observed"][:4] == [
            "quiesce",
            "fence_source",
            "fence_target",
            "final_sync",
        ]
        expected = [(1, 42), (2, 84)] + [(key, key) for key in written]
        target_app = {**params[1], "user": writers[1][0], "password": writers[1][2]}
        with psycopg.connect(**target_app, autocommit=True) as db:
            assert db.execute("SELECT * FROM scores ORDER BY id").fetchall() == expected
            db.execute("INSERT INTO scores VALUES (777777, 7)")
        source_app = {**params[0], "user": writers[0][0], "password": writers[0][2]}
        with (
            psycopg.connect(**source_app, autocommit=True) as db,
            pytest.raises(psycopg.errors.InsufficientPrivilege),
        ):
            db.execute("INSERT INTO scores VALUES (888888, 8)")
        recovered = flow.rollback(plan, receipt["baseline"])
        assert recovered["baseline"]["verified_scope"] == "reverse_recovery_copy"
        with psycopg.connect(**source_app, autocommit=True) as db:
            assert db.execute("SELECT * FROM scores ORDER BY id").fetchall() == expected + [(777777, 7)]
            db.execute("INSERT INTO scores VALUES (888888, 8)")
        assert len(written) > 0 and traffic.binding == asdict(plan.source)
    finally:
        for connect, name, (role, _, _) in zip(connects, databases, writers):
            _drop_writer(connect, name, role)


def _replication_role(connect, database):
    role, password = "sky_repl_" + secrets.token_hex(4), secrets.token_hex(16)
    with connect() as db:
        db.execute(
            sql.SQL("CREATE ROLE {} LOGIN REPLICATION PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(password)
            )
        )
        db.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(database), sql.Identifier(role)
            )
        )
        db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
        db.execute(sql.SQL("GRANT SELECT ON scores TO {}").format(sql.Identifier(role)))
    return role, password


def _eventually(read, expected, seconds=15.0):
    import time

    deadline = time.monotonic() + seconds
    while True:
        value = read()
        if value == expected or time.monotonic() >= deadline:
            return value
        time.sleep(0.1)


def test_follow_keeps_the_standby_current_through_transfer_recover_and_retransfer(logical):
    follow_host = os.environ.get("SKY_TEST_LOGICAL_FOLLOW_HOST")
    if not follow_host:
        pytest.skip("Target reachable from the source server required for a follow")
    plan, streaming, _, connects, params = logical
    databases = [params[0]["dbname"], params[1]["dbname"]]
    role, password = _replication_role(connects[1], databases[1])
    writers = [_writer(connect, name) for connect, name in zip(connects, databases)]
    following = PostgresLogicalEnvironmentTransfer(
        streaming.transport,
        streaming.replication.publisher,
        streaming.replication.name,
        follow_publisher=PublisherConnection(
            follow_host, 5432, databases[1], role, password, streaming.replication.publisher.sslrootcert
        ),
        follow_name="sky_lr_" + secrets.token_hex(8),
        ready_timeout=60,
        barrier_timeout=30,
    )
    apps = [{**params[i], "user": writers[i][0], "password": writers[i][2]} for i in (0, 1)]

    def rows(index):
        with psycopg.connect(**apps[index], autocommit=True) as db:
            return db.execute("SELECT * FROM scores ORDER BY id").fetchall()

    def write(index, key):
        with psycopg.connect(**apps[index], autocommit=True) as db:
            db.execute("INSERT INTO scores VALUES (%s, %s)", (key, key))

    try:
        fences = [
            PostgresEnvironmentWriteFence(streaming.transport, endpoint, r, marker)
            for endpoint, (r, marker, _) in zip(("source", "target"), writers)
        ]
        traffic = Traffic(asdict(plan.source))
        traffic.bindings = [asdict(plan.source), asdict(plan.target)]
        flow = EnvironmentDatabaseCutover(
            plan, following, *fences, traffic, guard=lambda: None, journal=[].append
        )

        moved = flow.promote(plan, following.copy(plan, guard=lambda: None))
        assert moved["baseline"]["replication"]["follow"] == following.follow.name
        write(1, 500)  # new primary: the old source follows it while fenced for the app
        assert _eventually(lambda: rows(0), rows(1)) == rows(1) == [(1, 42), (2, 84), (500, 500)]

        recovered = flow.rollback(plan, moved["baseline"])["baseline"]
        assert recovered["verified_scope"] == "logical_replication_reverse_drained"
        assert recovered["replication"]["follow"] == following.replication.name
        write(0, 600)  # back on the source; the target follows again
        assert _eventually(lambda: rows(1), rows(0)) == rows(0)

        again = following.refresh(plan, expected_destination=recovered, guard=lambda: None)
        assert again["verified_scope"] == "logical_replication_streaming"
        final = flow.promote(plan, again)["baseline"]
        assert final["verified_scope"] == "logical_replication_drained"
        assert rows(1) == [(1, 42), (2, 84), (500, 500), (600, 600)]
        removed = following.retire_follow(plan, guard=lambda: None)
        assert removed == {"forward": [], "reverse": ["subscription", "slot", "publication"]}
        for connect in connects:
            with connect() as db:
                assert db.execute(
                    "SELECT (SELECT count(*) FROM pg_replication_slots), (SELECT count(*) FROM pg_subscription)"
                ).fetchone() == (0, 0)
    finally:
        following.retire_follow(plan, guard=lambda: None)
        for connect, name, (r, _, _) in zip(connects, databases, writers):
            _drop_writer(connect, name, r)
        with connects[1]() as db:
            db.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            db.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def test_health_reports_a_stalled_subscriber_retaining_source_wal(logical):
    plan, streaming, _, connects, _ = logical
    assert any(
        "max_slot_wal_keep_size" in w for w in streaming.preflight(plan, guard=lambda: None)["warnings"]
    )
    streaming.copy(plan, guard=lambda: None)
    healthy = streaming.health(plan, guard=lambda: None)["forward"]
    assert healthy["slot"] is True and healthy["risk"] == "ok" and healthy["wal_status"] == "reserved"
    # The target stops consuming (VM down / subscription disabled); the source keeps writing.
    with connects[1]() as db:
        db.autocommit = True
        db.execute(
            sql.SQL("ALTER SUBSCRIPTION {} DISABLE").format(sql.Identifier(streaming.replication.name))
        )
    with connects[0]() as db:
        db.execute("INSERT INTO scores SELECT g, g FROM generate_series(1000, 30000) g")
    stalled = _eventually(
        lambda: streaming.replication.health(guard=lambda: None, max_retained_bytes=64 * 1024)["risk"],
        "warning",
    )
    assert stalled == "warning"
    report = streaming.replication.health(guard=lambda: None, max_retained_bytes=64 * 1024)
    assert report["active"] is False and report["retained_bytes"] > 64 * 1024
    assert any("not connected" in reason for reason in report["reasons"])
    # Read-only: nothing was dropped.
    with connects[0]() as db:
        assert db.execute("SELECT count(*) FROM pg_replication_slots").fetchone() == (1,)


def test_refused_start_never_removes_objects_it_did_not_create(logical):
    plan, streaming, _, connects, _ = logical
    streaming.copy(plan, guard=lambda: None)  # a running stream owns the name
    with pytest.raises(ValueError, match="already exist"):
        streaming.replication.start(guard=lambda: None)
    assert streaming.replication.status(guard=lambda: None)["ready"] is True
    with connects[0]() as db:
        assert db.execute("SELECT count(*) FROM pg_replication_slots").fetchone() == (1,)


def test_subscription_role_without_select_fails_preflight_not_a_timeout(logical):
    plan, streaming, _, connects, _ = logical
    role = streaming.replication.publisher.user
    with connects[0]() as db:
        db.execute(sql.SQL("REVOKE SELECT ON scores FROM {}").format(sql.Identifier(role)))
    with pytest.raises(ValueError, match="cannot SELECT: scores"):
        streaming.preflight(plan, guard=lambda: None)


def test_failed_barrier_removes_replication_so_no_slot_retains_wal(logical):
    plan, streaming, _, connects, _ = logical
    baseline = streaming.copy(plan, guard=lambda: None)
    with connects[1]() as db:  # divergence the barrier must detect
        db.execute("INSERT INTO scores VALUES (4242, 1)")
    with pytest.raises(ValueError, match="differs after drain") as raised:
        streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)
    assert any("reconcile with a snapshot copy" in note for note in raised.value.__notes__)
    for connect in connects:
        with connect() as db:
            assert db.execute(
                "SELECT (SELECT count(*) FROM pg_replication_slots), (SELECT count(*) FROM pg_subscription),"
                " (SELECT count(*) FROM pg_publication)"
            ).fetchone() == (0, 0, 0)


APP_SCHEMA = """
CREATE TABLE users (id serial PRIMARY KEY, email varchar(255) NOT NULL UNIQUE,
                    created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE posts (id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    user_id integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title text NOT NULL CHECK (length(title) > 0), tags text[] DEFAULT '{}',
                    meta jsonb NOT NULL DEFAULT '{}'::jsonb, price numeric(10,2));
CREATE INDEX posts_user_idx ON posts(user_id);
CREATE VIEW recent_posts AS SELECT id, title FROM posts ORDER BY id DESC LIMIT 10;
"""


def test_app_shaped_schema_streams_and_continues_serial_and_identity(logical):
    from adapters.database.promotion_copy import _inventory

    plan, streaming, _, connects, params = logical
    follow_host = os.environ.get("SKY_TEST_LOGICAL_FOLLOW_HOST")
    if not follow_host:
        pytest.skip("Target reachable from the source server required for a follow")
    role = streaming.replication.publisher.user
    for connect in connects:
        with connect() as db:
            db.execute(APP_SCHEMA)
    follow_role, follow_password = _replication_role(connects[1], params[1]["dbname"])
    following = None
    try:
        with connects[0]() as db:
            db.execute(sql.SQL("GRANT SELECT ON users, posts TO {}").format(sql.Identifier(role)))
            db.execute("INSERT INTO users (email) SELECT 'u' || g || '@x.test' FROM generate_series(1, 50) g")
            db.execute(
                "INSERT INTO posts (user_id, title, tags, meta, price) "
                "SELECT g % 50 + 1, 'post ' || g, ARRAY['a', 'b'], jsonb_build_object('n', g), g * 1.25 "
                "FROM generate_series(1, 200) g"
            )
            with pytest.raises(ValueError):
                _inventory(db)  # the snapshot copy cannot carry this schema
        with connects[1]() as db:
            db.execute(sql.SQL("GRANT SELECT ON users, posts TO {}").format(sql.Identifier(follow_role)))
        # Without a follow, rollback would need the snapshot copy: refused before streaming starts.
        with pytest.raises(ValueError, match="register a follow route"):
            streaming.copy(plan, guard=lambda: None)
        following = PostgresLogicalEnvironmentTransfer(
            streaming.transport,
            streaming.replication.publisher,
            streaming.replication.name,
            follow_publisher=PublisherConnection(
                follow_host,
                5432,
                params[1]["dbname"],
                follow_role,
                follow_password,
                streaming.replication.publisher.sslrootcert,
            ),
            follow_name="sky_lr_" + secrets.token_hex(8),
            ready_timeout=60,
            barrier_timeout=30,
        )
        baseline = following.copy(plan, guard=lambda: None)
        assert baseline["tables"] == ["posts", "scores", "users"]
        with connects[0]() as db:  # changes while streaming, including an FK cascade
            db.execute("INSERT INTO users (email) VALUES ('late@x.test')")
            db.execute("DELETE FROM users WHERE id = 7")
            db.execute(
                "UPDATE posts SET meta = meta || '{\"edited\": true}', price = price + 1 WHERE id < 20"
            )
            next_user = db.execute("SELECT last_value + 1 FROM users_id_seq").fetchone()[0]
        final = following.refresh(plan, expected_destination=baseline, guard=lambda: None)
        assert {item["table"]: item["rows"] for item in final["tables"]}["posts"] == 196
        assert {(s["table"], s["column"]) for s in final["sequences"]} == {("users", "id"), ("posts", "id")}
        with connects[1]() as db:
            assert db.execute("SELECT count(*) FROM posts WHERE user_id = 7").fetchone() == (0,)
            assert db.execute("INSERT INTO users (email) VALUES ('new@x.test') RETURNING id").fetchone() == (
                next_user,
            )
            assert db.execute(
                "INSERT INTO posts (user_id, title) VALUES (1, 't') RETURNING id"
            ).fetchone() == (201,)
            assert db.execute("SELECT count(*) FROM recent_posts").fetchone() == (10,)
        # Recovery goes through the follow, which carries this schema.
        back = following.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True)
        assert back["verified_scope"] == "logical_replication_reverse_drained"
        with connects[0]() as db:
            assert db.execute("SELECT count(*) FROM users WHERE email = 'new@x.test'").fetchone() == (1,)
    finally:
        if following is not None:
            following.retire_follow(plan, guard=lambda: None)
        for connect in connects:
            with connect() as db:
                db.execute("DROP VIEW IF EXISTS recent_posts")
                db.execute("DROP TABLE IF EXISTS posts, users")
        with connects[1]() as db:
            db.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(follow_role)))
            db.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(follow_role)))


def test_replication_schema_rejects_triggers_and_schema_drift(logical):
    plan, streaming, _, connects, _ = logical
    try:
        with connects[1]() as db:
            db.execute("CREATE INDEX scores_score_idx ON scores(score)")
        with pytest.raises(ValueError, match="target schema differs"):
            streaming.preflight(plan, guard=lambda: None)
        with connects[0]() as db:
            db.execute("CREATE INDEX scores_score_idx ON scores(score)")
            db.execute("CREATE FUNCTION stamp() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'")
            db.execute("CREATE TRIGGER stamp BEFORE INSERT ON scores FOR EACH ROW EXECUTE FUNCTION stamp()")
        with pytest.raises(ValueError, match="trigger"):
            streaming.preflight(plan, guard=lambda: None)
    finally:
        with connects[0]() as db:
            db.execute("DROP TRIGGER IF EXISTS stamp ON scores")
            db.execute("DROP FUNCTION IF EXISTS stamp()")


def test_worker_effect_accepts_the_real_streaming_and_drained_outputs(logical):
    """The effect's strict validators against real transport/cutover outputs, not doubles."""
    from contextlib import contextmanager

    from application.environment_execution_effect import RegisteredEnvironmentTransferEffect
    from tests.unit.test_environment_admission import registered

    plan, streaming, _, connects, params = logical
    base = registered()
    owner = replace(base.job.owner, organization_id=plan.source.organization_id)
    scope = replace(
        base.policy.scope,
        organization_id=plan.source.organization_id,
        application_id=plan.source.application_id,
        source_revision=plan.source_revision,
    )
    execution = replace(
        base,
        job=replace(base.job, transfer=plan, owner=owner),
        policy=replace(base.policy, scope=scope),
        review_registration_id=plan.registration_ref,
    )
    databases = [params[0]["dbname"], params[1]["dbname"]]
    writers = [_writer(connect, name) for connect, name in zip(connects, databases)]
    try:
        fences = [
            PostgresEnvironmentWriteFence(streaming.transport, endpoint, r, marker)
            for endpoint, (r, marker, _) in zip(("source", "target"), writers)
        ]
        traffic = Traffic(asdict(plan.source))
        traffic.bindings = [asdict(plan.source), asdict(plan.target)]

        @contextmanager
        def runtime(selected, *, guard, journal):
            flow = EnvironmentDatabaseCutover(plan, streaming, *fences, traffic, guard=guard, journal=journal)
            yield streaming, flow

        runtime.reference = "ETR-" + "c" * 64
        runtime.execution = execution
        effect = RegisteredEnvironmentTransferEffect(execution, runtime.reference, runtime)
        events = []
        receipt = effect(execution, guard=lambda: None, journal=events.append)
        assert receipt["continuous_sync"] is True
        assert receipt["baseline"]["verified_scope"] == "logical_replication_drained"
        assert receipt["baseline"]["replication"]["replication_removed"] == [
            "subscription",
            "slot",
            "publication",
        ]
        # Idle source after the fence: the barrier must not wait for a keepalive (~30 s).
        assert receipt["baseline"]["replication"]["write_pause_seconds"] < 10
        target_app = {**params[1], "user": writers[1][0], "password": writers[1][2]}
        with psycopg.connect(**target_app, autocommit=True) as db:
            assert db.execute("SELECT * FROM scores ORDER BY id").fetchall() == [(1, 42), (2, 84)]
    finally:
        for connect, name, (r, _, _) in zip(connects, databases, writers):
            _drop_writer(connect, name, r)


def test_app_migration_during_streaming_is_adopted_after_both_sides_match(logical):
    plan, streaming, _, connects, _ = logical
    role = streaming.replication.publisher.user
    baseline = streaming.copy(plan, guard=lambda: None)
    try:
        # Source first is the wrong order: refused, nothing changes.
        with connects[0]() as db:
            db.execute("CREATE TABLE badges (id int PRIMARY KEY, label text NOT NULL)")
        with pytest.raises(ValueError, match="Schemas still differ"):
            streaming.adopt_schema_change(plan, expected_destination=baseline, guard=lambda: None)
        with connects[1]() as db:  # the target catches up with the same DDL
            db.execute("CREATE TABLE badges (id int PRIMARY KEY, label text NOT NULL)")
            db.execute("ALTER TABLE scores ADD COLUMN note text")
        with connects[0]() as db:
            db.execute("ALTER TABLE scores ADD COLUMN note text")
            db.execute(sql.SQL("GRANT SELECT ON badges TO {}").format(sql.Identifier(role)))
            db.execute("INSERT INTO badges VALUES (1, 'early')")
        adopted = streaming.adopt_schema_change(plan, expected_destination=baseline, guard=lambda: None)
        assert (
            adopted["tables"] == ["badges", "scores"]
            and adopted["schema_sha256"] != baseline["schema_sha256"]
        )
        with pytest.raises(ValueError, match="Schema changed"):
            streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)  # the stale baseline
        with connects[0]() as db:
            db.execute("INSERT INTO badges VALUES (2, 'late')")
            db.execute("INSERT INTO scores VALUES (3, 126, 'with note')")
        final = streaming.refresh(plan, expected_destination=adopted, guard=lambda: None)
        assert [item["table"] for item in final["tables"]] == ["badges", "scores"]
        with connects[1]() as db:
            assert db.execute("SELECT * FROM badges ORDER BY id").fetchall() == [(1, "early"), (2, "late")]
            assert db.execute("SELECT note FROM scores WHERE id = 3").fetchone() == ("with note",)
    finally:
        streaming.replication.cleanup(guard=lambda: None)
        for connect in connects:
            with connect() as db:
                db.execute("DROP TABLE IF EXISTS badges")


def test_chunked_parallel_verification_runs_through_verified_connections(logical):
    plan, streaming, _, connects, _ = logical
    with connects[0]() as db:
        db.execute("INSERT INTO scores SELECT g, g * 3 FROM generate_series(3, 500) g")
    baseline = streaming.copy(plan, guard=lambda: None)
    with connects[0]() as db:
        db.execute("UPDATE scores SET score = score + 1 WHERE id % 7 = 0")
        db.execute("DELETE FROM scores WHERE id BETWEEN 100 AND 120")
    # Force the large-table path. Without a follow the barrier normally refuses to chunk, because
    # a chunked digest cannot be recovered by the snapshot path (asserted below).
    streaming.replication.chunk_rows, streaming.replication.parallel = 40, 3
    streaming.replication.chunking_allowed = True
    final = streaming.refresh(plan, expected_destination=baseline, guard=lambda: None)
    assert final["tables"][0]["rows"] == 479
    with connects[0]() as source, connects[1]() as target:
        query = "SELECT * FROM scores ORDER BY id"
        assert source.execute(query).fetchall() == target.execute(query).fetchall()
    # A chunked digest is not the snapshot path's format: recovery without a follow refuses.
    with pytest.raises(ValueError, match="changed since baseline"):
        streaming.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True)


def test_without_a_follow_data_beyond_snapshot_rollback_is_refused_before_streaming(logical):
    plan, streaming, _, connects, _ = logical
    streaming.transport.max_rows = 1  # scores holds 2 rows: the snapshot rollback could not carry them
    with pytest.raises(ValueError, match="too large for snapshot rollback"):
        streaming.copy(plan, guard=lambda: None)
    with connects[0]() as db:
        assert db.execute("SELECT count(*) FROM pg_replication_slots").fetchone() == (0,)


def test_health_recommends_retiring_a_follow_past_the_recovery_window(logical):
    plan, streaming, _, connects, params = logical
    follow_host = os.environ.get("SKY_TEST_LOGICAL_FOLLOW_HOST")
    if not follow_host:
        pytest.skip("Target reachable from the source server required for a follow")
    role, password = _replication_role(connects[1], params[1]["dbname"])
    following = PostgresLogicalEnvironmentTransfer(
        streaming.transport,
        streaming.replication.publisher,
        streaming.replication.name,
        follow_publisher=PublisherConnection(
            follow_host,
            5432,
            params[1]["dbname"],
            role,
            password,
            streaming.replication.publisher.sslrootcert,
        ),
        follow_name="sky_lr_" + secrets.token_hex(8),
        ready_timeout=60,
        barrier_timeout=30,
    )
    try:
        baseline = following.copy(plan, guard=lambda: None)
        streaming_health = following.health(plan, guard=lambda: None)
        assert streaming_health["forward"]["mode"] == "copy" and streaming_health["recommendation"] is None
        following.refresh(
            plan, expected_destination=baseline, guard=lambda: None
        )  # starts the reverse follow
        fresh = following.health(plan, guard=lambda: None)
        assert fresh["reverse"]["mode"] == "follow" and fresh["recommendation"] is None
        with connects[1]() as db:  # pretend the follow started before the approved retention window
            db.execute(
                sql.SQL("COMMENT ON PUBLICATION {} IS {}").format(
                    sql.Identifier(following.follow.name),
                    sql.Literal("sky-lr-v1 started=2026-01-01T00:00:00Z mode=follow"),
                )
            )
        due = following.health(plan, guard=lambda: None)
        assert (
            due["recommendation"]["action"] == "retire_follow" and due["recommendation"]["automatic"] is False
        )
        assert due["recommendation"]["directions"] == ["reverse"]
        with connects[1]() as db:  # read-only: the follow is still there
            assert db.execute("SELECT count(*) FROM pg_replication_slots").fetchone() == (1,)
    finally:
        following.retire_follow(plan, guard=lambda: None)
        with connects[1]() as db:
            db.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            db.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))

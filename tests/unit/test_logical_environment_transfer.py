"""Offline follow state machine of the logical environment transport (fake replication objects).

Real servers, fences and data: tests/contract/test_logical_environment_transfer.py.
"""

from dataclasses import replace
from unittest.mock import Mock

import pytest

from adapters.database.environment_transfer import PostgresEnvironmentTransfer
from adapters.database.logical_environment_transfer import (
    DRAINED,
    REVERSE_DRAINED,
    STREAMING,
    PostgresLogicalEnvironmentTransfer,
)
from adapters.database.logical_replication import PublisherConnection
from tests.unit.test_database_transfer import adapter

FORWARD, REVERSE = "sky_lr_" + "a" * 16, "sky_lr_" + "b" * 16


def drained(name):
    return {
        "name": name,
        "barrier_lsn": "0/1",
        "lsn_confirmed": True,
        "write_pause_seconds": 0.2,
        "phases": {},
        "replication_removed": ["subscription", "slot", "publication"],
        "tables": {"scores": {"rows": 2, "sha256": "c" * 64}},
        "sequences": [],
    }


def replication(name):
    fake = Mock()
    fake.name = name
    fake.barrier.side_effect = lambda **_: drained(name)
    fake.status.return_value = {"ready": True, "apply_workers": 1}
    fake.cleanup.return_value = ["subscription", "slot", "publication"]
    return fake


@pytest.fixture
def setup(tmp_path):
    spec, snapshot, endpoints, verifiers, connects = adapter(tmp_path)
    cdc = replace(spec, policy=replace(spec.policy, method="cdc"))
    inner = PostgresEnvironmentTransfer(cdc, *endpoints, *connects, *verifiers, clock=snapshot.clock)
    publisher = PublisherConnection("source.test", 5432, "app", "sky_repl_x", "pw", "/ca.pem")
    logical = PostgresLogicalEnvironmentTransfer(
        inner, publisher, FORWARD, follow_publisher=publisher, follow_name=REVERSE
    )
    logical.replication, logical.follow = replication(FORWARD), replication(REVERSE)
    logical._schema = lambda: (["scores"], "d" * 64)
    inner._registered = lambda transfer, guard: None
    inner.refresh = Mock(return_value={"verified_scope": "reverse_recovery_copy"})
    return cdc, logical, spec


def streaming(plan, logical):
    return logical._streaming(plan.document(), ["scores"], "d" * 64)


def test_forward_barrier_starts_the_reverse_follow(setup):
    plan, logical, _ = setup
    final = logical.refresh(plan, expected_destination=streaming(plan, logical), guard=lambda: None)
    assert final["verified_scope"] == DRAINED and final["replication"]["follow"] == REVERSE
    assert logical.follow.start.call_count == 1
    assert logical.follow.start.call_args.kwargs["copy_data"] is False
    logical.replication.barrier.assert_called_once()


def test_recovery_drains_the_follow_and_restarts_the_forward_follow(setup):
    plan, logical, _ = setup
    final = logical.refresh(plan, expected_destination=streaming(plan, logical), guard=lambda: None)
    back = logical.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True)
    assert back["verified_scope"] == REVERSE_DRAINED and back["replication"]["follow"] == FORWARD
    logical.follow.barrier.assert_called_once()
    assert logical.replication.start.call_args.kwargs["copy_data"] is False
    logical.transport.refresh.assert_not_called()  # no snapshot copy when a follow exists


def test_retransfer_adopts_a_running_forward_follow_without_effects(setup):
    plan, logical, _ = setup
    final = logical.refresh(plan, expected_destination=streaming(plan, logical), guard=lambda: None)
    back = logical.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True)
    barriers = logical.replication.barrier.call_count
    adopted = logical.refresh(plan, expected_destination=back, guard=lambda: None)
    assert adopted["verified_scope"] == STREAMING and logical.replication.barrier.call_count == barriers
    logical.replication.status.return_value = {"ready": True, "apply_workers": 0}
    with pytest.raises(ValueError, match="not running"):
        logical.refresh(plan, expected_destination=back, guard=lambda: None)


def test_recovery_without_a_follow_falls_back_to_the_snapshot_copy(setup):
    plan, logical, _ = setup
    final = logical.refresh(plan, expected_destination=streaming(plan, logical), guard=lambda: None)
    final["replication"]["follow"] = None
    assert logical.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True) == {
        "verified_scope": "reverse_recovery_copy"
    }


def test_failed_barrier_removes_that_direction_and_explains_reconciliation(setup):
    plan, logical, _ = setup
    logical.replication.barrier.side_effect = ValueError("Replicated table scores differs after drain")
    with pytest.raises(ValueError, match="differs") as raised:
        logical.refresh(plan, expected_destination=streaming(plan, logical), guard=lambda: None)
    logical.replication.cleanup.assert_called_once()
    logical.follow.start.assert_not_called()
    assert any("snapshot copy" in note for note in raised.value.__notes__)


def test_mismatched_baselines_and_registrations_are_refused(setup):
    plan, logical, write_freeze = setup
    base = streaming(plan, logical)
    for wrong in ({**base, "replication": REVERSE}, {**base, "verified_scope": "locked_table_snapshot_copy"}):
        with pytest.raises(ValueError, match="streaming baseline"):
            logical.refresh(plan, expected_destination=wrong, guard=lambda: None)
    final = logical.refresh(plan, expected_destination=base, guard=lambda: None)
    final["replication"]["follow"] = "sky_lr_" + "e" * 16
    with pytest.raises(ValueError, match="follow replication differs"):
        logical.refresh(plan, expected_destination=final, guard=lambda: None, reverse=True)
    snapshot = PostgresEnvironmentTransfer(
        write_freeze,
        *logical.transport.endpoints,
        logical.transport.source_connect,
        logical.transport.target_connect,
        *logical.transport.verifiers,
    )
    with pytest.raises(ValueError, match="continuous-sync registration"):
        PostgresLogicalEnvironmentTransfer(
            snapshot, PublisherConnection("h", 5432, "d", "u", "p", "/c"), FORWARD
        )
    with pytest.raises(ValueError, match="distinct replication name"):
        PostgresLogicalEnvironmentTransfer(
            logical.transport,
            PublisherConnection("h", 5432, "d", "u", "p", "/c"),
            FORWARD,
            follow_publisher=PublisherConnection("h", 5432, "d", "u", "p", "/c"),
            follow_name=FORWARD,
        )


def test_schema_adoption_targets_whichever_replication_is_running(setup):
    plan, logical, _ = setup
    for fake in (logical.replication, logical.follow):
        fake.adopt_schema_change.return_value = {"tables": ["scores"], "added": [], "ready": True}
    base = streaming(plan, logical)
    assert logical.adopt_schema_change(plan, expected_destination=base, guard=lambda: None)["tables"] == [
        "scores"
    ]
    assert logical.replication.adopt_schema_change.call_count == 1
    final = logical.refresh(plan, expected_destination=base, guard=lambda: None)
    logical.adopt_schema_change(plan, expected_destination=final, guard=lambda: None)
    assert logical.follow.adopt_schema_change.call_count == 1  # the reverse follow is the live stream
    final["replication"]["follow"] = None
    with pytest.raises(ValueError, match="running stream or follow"):
        logical.adopt_schema_change(plan, expected_destination=final, guard=lambda: None)


@pytest.mark.parametrize("rows", [1, 10_000_001])
def test_stream_row_limit_cannot_drop_below_the_snapshot_limit_or_exceed_the_cap(setup, rows):
    _, logical, _ = setup
    publisher = PublisherConnection("h", 5432, "d", "u", "p", "/c")
    with pytest.raises(ValueError, match="row limit"):
        PostgresLogicalEnvironmentTransfer(logical.transport, publisher, FORWARD, max_rows=rows)
    assert PostgresLogicalEnvironmentTransfer(logical.transport, publisher, FORWARD, max_rows=2_000_000)

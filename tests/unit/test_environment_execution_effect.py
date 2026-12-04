"""Provider plugins use one fixed resource and bounded transfer effect contract."""

from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from application.environment_execution_effect import (
    RegisteredEnvironmentResourceCheck,
    RegisteredEnvironmentTransferEffect,
    RegisteredEnvironmentTransferResources,
)
from tests.unit.test_environment_admission import registered


def resource_check(index, *, evidence=None):
    reference = "ERC-" + format(index, "064x")
    collect = Mock(
        return_value={
            "check_ref": reference,
            "evidence_ref": evidence or "EVIDENCE-" + format(index, "064x"),
        },
        reference=reference,
    )
    return RegisteredEnvironmentResourceCheck(
        reference,
        collect,
    )


def baseline(execution, scope):
    return {
        "plan_id": execution.job.transfer.document()["plan_id"],
        "source": execution.job.transfer.document()["source"],
        "target": execution.job.transfer.document()["target"],
        "schema_sha256": "a" * 64,
        "tables": [{"table": "scores", "rows": 0, "sha256": "b" * 64}],
        "verified_scope": scope,
        "source_retained": True,
        "routing_changed": False,
        "ready_to_cutover": False,
        "requires_final_write_freeze": True,
    }


def test_resource_checks_are_revision_bound_guarded_and_canonical():
    execution = registered()
    checks = (resource_check(1, evidence="Z-evidence"), resource_check(2, evidence="A-evidence"))
    verifier = RegisteredEnvironmentTransferResources(execution, checks)
    guard = Mock()

    assert verifier.reference.startswith("EVR-")
    assert verifier.verify(execution, guard=guard) == {
        "execution_revision": execution.revision,
        "verified": True,
        "evidence_refs": ["A-evidence", "Z-evidence"],
    }
    assert guard.call_count == 4
    for check in checks:
        check.collect.assert_called_once_with(execution, guard=guard)


def test_resource_check_drift_duplicate_evidence_or_changed_execution_is_rejected():
    execution = registered()
    first = resource_check(1, evidence="same-evidence")
    second = resource_check(2, evidence="same-evidence")
    verifier = RegisteredEnvironmentTransferResources(execution, (first, second))
    with pytest.raises(ValueError, match="Distinct"):
        verifier.verify(execution, guard=Mock())
    first.collect.return_value["check_ref"] = "ERC-" + "f" * 64
    with pytest.raises(ValueError, match="Exact registered"):
        RegisteredEnvironmentTransferResources(execution, (first,)).verify(execution, guard=Mock())
    other = registered()
    object.__setattr__(other.job, "id", "other-registration")
    with pytest.raises(ValueError, match="Exact guarded"):
        verifier.verify(other, guard=Mock())

    with pytest.raises(ValueError, match="collector differs"):
        RegisteredEnvironmentResourceCheck(first.reference, Mock(reference="ERC-" + "f" * 64))


def test_resource_check_rechecks_collector_pin_before_guard_or_collection():
    execution = registered()
    check = resource_check(1)
    verifier = RegisteredEnvironmentTransferResources(execution, (check,))
    guard = Mock()
    check.collect.reference = "ERC-" + "f" * 64

    with pytest.raises(ValueError, match="Exact guarded"):
        verifier.verify(execution, guard=guard)

    guard.assert_not_called()
    check.collect.assert_not_called()


def test_resource_aggregate_rechecks_its_digest_before_guard_or_collection():
    execution = registered()
    original = resource_check(1)
    replacement = resource_check(2)
    verifier = RegisteredEnvironmentTransferResources(execution, (original,))
    verifier.checks = (replacement,)
    guard = Mock()

    with pytest.raises(ValueError, match="Exact guarded"):
        verifier.verify(execution, guard=guard)

    guard.assert_not_called()
    original.collect.assert_not_called()
    replacement.collect.assert_not_called()


def effect_fixture():
    execution = registered()
    transfer = execution.job.transfer
    transport = Mock(transfer=transfer)
    transport.verify_registration.return_value = {
        "plan_id": transfer.document()["plan_id"],
        "registration_verified": True,
        "mutation": False,
    }
    transport.copy.return_value = baseline(execution, "locked_table_snapshot_copy")
    result = {
        "plan_id": transfer.document()["plan_id"],
        "binding": transfer.document()["target"],
        "baseline": baseline(execution, "final_locked_refresh"),
        "single_writer": True,
        "source_retained": True,
        "availability_mode": "bounded_write_pause",
        "continuous_sync": False,
        "operation_elapsed_seconds": 4.5,
        "write_pause_budget_seconds": transfer.policy.write_pause_budget_seconds,
    }
    flow = Mock(transfer=transfer)
    flow.promote.return_value = result

    @contextmanager
    def runtime(selected, *, guard, journal):
        assert selected == execution and callable(guard) and callable(journal)
        yield transport, flow

    runtime.reference = "ETR-" + "c" * 64
    runtime.execution = execution
    return (
        execution,
        RegisteredEnvironmentTransferEffect(execution, "ETR-" + "c" * 64, runtime),
        transport,
        flow,
        result,
    )


def test_effect_performs_only_registered_copy_then_bounded_cutover():
    execution, effect, transport, flow, result = effect_fixture()
    guard, journal = Mock(), Mock()
    assert effect.reference.startswith("EEF-")
    assert effect(execution, guard=guard, journal=journal) == result
    transport.verify_registration.assert_called_once_with(execution.job.transfer, guard=guard)
    transport.copy.assert_called_once_with(execution.job.transfer, guard=guard)
    flow.promote.assert_called_once_with(execution.job.transfer, transport.copy.return_value)
    assert journal.call_args_list[0].args[0] == {"stage": "initial_copy", "status": "intent"}
    assert journal.call_args_list[1].args[0] == {"stage": "initial_copy", "status": "observed"}


@pytest.mark.parametrize("failure", ["runtime", "verification", "copy", "receipt"])
def test_effect_never_accepts_changed_runtime_or_ambiguous_receipt(failure):
    execution, effect, transport, flow, _result = effect_fixture()
    if failure == "runtime":
        transport.transfer = registered().job.transfer
        object.__setattr__(transport.transfer, "source_revision", "f" * 64)
    elif failure == "verification":
        transport.verify_registration.return_value["mutation"] = True
    elif failure == "copy":
        transport.copy.return_value["verified_scope"] = "unknown"
    else:
        flow.promote.return_value["single_writer"] = False
    with pytest.raises(ValueError):
        effect(execution, guard=Mock(), journal=Mock())


@pytest.mark.parametrize(
    "elapsed",
    [-1, True, float("nan"), float("inf"), float("-inf"), 121],
)
def test_effect_requires_finite_elapsed_time_within_write_pause_budget(elapsed):
    execution, effect, _transport, flow, _result = effect_fixture()
    flow.promote.return_value["operation_elapsed_seconds"] = elapsed

    with pytest.raises(ValueError, match="Exact bounded"):
        effect(execution, guard=Mock(), journal=Mock())


@pytest.mark.parametrize("location", ["verification", "initial", "final", "receipt"])
def test_effect_rejects_noncanonical_or_extra_receipt_metadata(location):
    execution, effect, transport, flow, _result = effect_fixture()
    if location == "verification":
        transport.verify_registration.return_value["private_detail"] = "must-not-persist"
    elif location == "initial":
        transport.copy.return_value["private_detail"] = "must-not-persist"
    elif location == "final":
        flow.promote.return_value["baseline"]["private_detail"] = "must-not-persist"
    else:
        flow.promote.return_value["private_detail"] = "must-not-persist"

    with pytest.raises(ValueError, match="Exact"):
        effect(execution, guard=Mock(), journal=Mock())


@pytest.mark.parametrize(
    "change",
    [
        "schema",
        "table",
        "table-container",
        "sequence",
        "sequence-container",
        "table-duplicate",
        "total-rows",
        "sequence-duplicate",
        "sequence-orphan",
    ],
)
def test_effect_requires_bounded_canonical_copy_evidence(change):
    execution, effect, transport, _flow, _result = effect_fixture()
    value = transport.copy.return_value
    if change == "schema":
        value["schema_sha256"] = "latest"
    elif change == "table":
        value["tables"][0]["detail"] = "must-not-persist"
    elif change == "table-container":
        value["tables"] = [None]
    elif change == "sequence":
        value["sequences"] = [{"table": "scores", "column": "id", "next_value": True}]
    elif change == "sequence-container":
        value["sequences"] = [None]
    elif change == "table-duplicate":
        value["tables"] = [
            {"table": "scores", "rows": 0, "sha256": "b" * 64},
            {"table": "scores", "rows": 0, "sha256": "c" * 64},
        ]
    elif change == "total-rows":
        value["tables"] = [
            {"table": "accounts", "rows": 60000, "sha256": "b" * 64},
            {"table": "scores", "rows": 60000, "sha256": "c" * 64},
        ]
    elif change == "sequence-duplicate":
        sequence = {"table": "scores", "column": "id", "next_value": 1}
        value["sequences"] = [sequence, dict(sequence)]
    else:
        value["sequences"] = [{"table": "users", "column": "id", "next_value": 1}]

    with pytest.raises(ValueError, match="Exact registered"):
        effect(execution, guard=Mock(), journal=Mock())


def test_effect_reference_changes_with_runtime_or_execution_revision():
    execution, effect, *_ = effect_fixture()
    implementation = Mock(reference="ETR-" + "d" * 64, execution=execution)
    other_runtime = RegisteredEnvironmentTransferEffect(execution, implementation.reference, implementation)
    assert other_runtime.reference != effect.reference
    changed = registered()
    object.__setattr__(changed.job, "input_sha256", "f" * 64)
    changed_runtime = Mock(reference=effect.runtime_ref, execution=changed)
    changed_effect = RegisteredEnvironmentTransferEffect(changed, effect.runtime_ref, changed_runtime)
    assert changed_effect.reference != effect.reference


def test_effect_rejects_runtime_implementation_with_different_reference():
    execution, effect, *_ = effect_fixture()
    effect.runtime.reference = "ETR-" + "f" * 64
    with pytest.raises(ValueError, match="differs from registered reference"):
        RegisteredEnvironmentTransferEffect(execution, effect.runtime_ref, effect.runtime)


def test_effect_rejects_runtime_bound_to_different_execution():
    execution, effect, *_ = effect_fixture()
    other = registered()
    object.__setattr__(other.job, "id", "other-registration")
    effect.runtime.execution = other
    with pytest.raises(ValueError, match="differs from registered reference"):
        RegisteredEnvironmentTransferEffect(execution, effect.runtime_ref, effect.runtime)


def test_effect_rechecks_runtime_pin_before_execution():
    execution, effect, transport, flow, _result = effect_fixture()
    effect.runtime.reference = "ETR-" + "f" * 64

    with pytest.raises(ValueError, match="Exact guarded"):
        effect(execution, guard=Mock(), journal=Mock())
    transport.verify_registration.assert_not_called()
    flow.promote.assert_not_called()


def test_effect_rechecks_its_digest_before_replaced_runtime_execution():
    execution, effect, transport, flow, _result = effect_fixture()
    replacement = Mock(reference="ETR-" + "d" * 64, execution=execution)
    effect.runtime_ref = replacement.reference
    effect.runtime = replacement

    with pytest.raises(ValueError, match="Exact guarded"):
        effect(execution, guard=Mock(), journal=Mock())

    replacement.assert_not_called()
    transport.verify_registration.assert_not_called()
    flow.promote.assert_not_called()


def cdc_effect_fixture():
    """Approved continuous-sync registration: streaming copy, drained final baseline."""
    from dataclasses import replace

    base = registered()
    transfer = replace(base.job.transfer, policy=replace(base.job.transfer.policy, method="cdc"))
    execution = replace(base, job=replace(base.job, transfer=transfer))
    names = {key: transfer.document()[key] for key in ("plan_id", "source", "target")}
    streaming = {
        **baseline(execution, "logical_replication_streaming"),
        "tables": ["scores"],
        "replication": "sky_lr_" + "0" * 16,
    }
    drained = {
        **baseline(execution, "logical_replication_drained"),
        "replication": {
            "name": "sky_lr_" + "0" * 16,
            "barrier_lsn": "0/1A2B3C4",
            "lsn_confirmed": True,
            "write_pause_seconds": 1.2,
            "phases": {"catch_up": 0.2, "stop_apply": 0.03, "verify": 0.9, "sequences": 0.07},
            "replication_removed": ["subscription", "slot", "publication"],
            "follow": "sky_lr_" + "1" * 16,
        },
    }
    transport = Mock(transfer=transfer, continuous_sync=True)
    transport.verify_registration.return_value = {
        "plan_id": names["plan_id"],
        "registration_verified": True,
        "mutation": False,
    }
    transport.copy.return_value = streaming
    result = {
        "plan_id": names["plan_id"],
        "binding": names["target"],
        "baseline": drained,
        "single_writer": True,
        "source_retained": True,
        "availability_mode": "bounded_write_pause",
        "continuous_sync": True,
        "operation_elapsed_seconds": 2.5,
        "write_pause_budget_seconds": transfer.policy.write_pause_budget_seconds,
    }
    flow = Mock(transfer=transfer)
    flow.promote.return_value = result

    @contextmanager
    def runtime(selected, *, guard, journal):
        yield transport, flow

    runtime.reference = "ETR-" + "c" * 64
    runtime.execution = execution
    effect = RegisteredEnvironmentTransferEffect(execution, "ETR-" + "c" * 64, runtime)
    return execution, effect, transport, flow, result


def test_cdc_registration_runs_streaming_copy_then_drained_cutover():
    execution, effect, transport, flow, result = cdc_effect_fixture()
    assert effect(execution, guard=Mock(), journal=Mock()) == result
    flow.promote.assert_called_once_with(execution.job.transfer, transport.copy.return_value)


@pytest.mark.parametrize(
    "failure", ["snapshot_transport", "snapshot_copy", "snapshot_final", "flag", "evidence", "follow"]
)
def test_cdc_registration_rejects_mixed_profiles_and_unproven_teardown(failure):
    execution, effect, transport, _, result = cdc_effect_fixture()
    if failure == "snapshot_transport":
        transport.continuous_sync = False
    elif failure == "snapshot_copy":
        transport.copy.return_value = baseline(execution, "locked_table_snapshot_copy")
    elif failure == "snapshot_final":
        result["baseline"] = baseline(execution, "final_locked_refresh")
    elif failure == "flag":
        result["continuous_sync"] = False
    elif failure == "evidence":
        result["baseline"]["replication"]["replication_removed"] = ["subscription"]
    else:
        result["baseline"]["replication"]["follow"] = result["baseline"]["replication"]["name"]
    with pytest.raises(ValueError):
        effect(execution, guard=Mock(), journal=Mock())
    if failure == "snapshot_transport":
        transport.copy.assert_not_called()


def test_write_freeze_registration_rejects_a_continuous_transport_before_copy():
    execution, effect, transport, _, _ = effect_fixture()
    transport.continuous_sync = True
    with pytest.raises(ValueError, match="approved transfer method"):
        effect(execution, guard=Mock(), journal=Mock())
    transport.copy.assert_not_called()


def test_cdc_drained_baseline_without_replication_evidence_is_rejected():
    execution, effect, _, _, result = cdc_effect_fixture()
    del result["baseline"]["replication"]
    with pytest.raises(ValueError, match="baseline"):
        effect(execution, guard=Mock(), journal=Mock())


@pytest.mark.parametrize("failure", ["copy_receipt", "promote"])
def test_cdc_failure_after_copy_removes_replication_and_keeps_the_original_error(failure):
    execution, effect, transport, flow, _ = cdc_effect_fixture()
    if failure == "copy_receipt":
        transport.copy.return_value = {**transport.copy.return_value, "tables": []}
    else:
        flow.promote.side_effect = RuntimeError("write-pause budget exceeded")
    with pytest.raises((ValueError, RuntimeError)) as raised:
        effect(execution, guard=Mock(), journal=Mock())
    transport.cleanup.assert_called_once()
    assert failure != "promote" or "budget" in str(raised.value)


def test_write_freeze_failure_after_copy_does_not_touch_replication():
    execution, effect, transport, flow, _ = effect_fixture()
    flow.promote.side_effect = RuntimeError("boom")
    with pytest.raises(RuntimeError):
        effect(execution, guard=Mock(), journal=Mock())
    transport.cleanup.assert_not_called()


def test_row_limits_follow_the_approved_method():
    execution, effect, _, _, result = cdc_effect_fixture()
    result["baseline"]["tables"] = [{"table": "scores", "rows": 2_000_000, "sha256": "b" * 64}]
    assert effect(execution, guard=Mock(), journal=Mock()) == result  # chunked stream verification
    execution, effect, _, _, result = cdc_effect_fixture()
    result["baseline"]["tables"] = [{"table": "scores", "rows": 10_000_001, "sha256": "b" * 64}]
    with pytest.raises(ValueError):
        effect(execution, guard=Mock(), journal=Mock())
    execution, effect, _, _, result = effect_fixture()
    result["baseline"]["tables"] = [{"table": "scores", "rows": 100_001, "sha256": "b" * 64}]
    with pytest.raises(ValueError):
        effect(execution, guard=Mock(), journal=Mock())


def test_cdc_cleanup_is_skipped_when_execution_ownership_was_lost():
    execution, effect, transport, flow, _ = cdc_effect_fixture()
    flow.promote.side_effect = RuntimeError("Cutover execution ownership lost")
    calls = {"n": 0}

    def guard():
        calls["n"] += 1
        if flow.promote.called:
            raise RuntimeError("lease lost")

    with pytest.raises(RuntimeError, match="ownership lost") as raised:
        effect(execution, guard=guard, journal=Mock())
    transport.cleanup.assert_not_called()
    assert any("left for reconciliation" in note for note in raised.value.__notes__)

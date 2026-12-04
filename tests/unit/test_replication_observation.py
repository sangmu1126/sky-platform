"""Periodic continuous-sync observation: maintain() per transfer, Prometheus exposition, CLI wiring."""

import json
import urllib.request
from contextlib import contextmanager
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from application.replication_observation import ObservedTransfer, ReplicationObserver
from interfaces.replication_observer import observed_transfers, serve, summary
from tests.unit.test_database_transfer import transfer as registered_transfer

CDC = replace(registered_transfer(), policy=replace(registered_transfer().policy, method="cdc"))
HEALTHY = {
    "forward": {"name": "sky_lr_" + "a" * 16, "slot": False, "risk": "none", "reasons": []},
    "reverse": {
        "name": "sky_lr_" + "b" * 16,
        "slot": True,
        "active": False,
        "wal_status": "reserved",
        "retained_bytes": 4096,
        "lag_bytes": 0,
        "age_seconds": 120,
        "mode": "follow",
        "risk": "ok",
    },
    "recommendation": None,
    "relay": {"transactions": 3, "changes": 9, "applied_lsn": "0/10"},
}


def opener(transport):
    @contextmanager
    def open_():
        yield transport

    return open_


def test_only_bounded_labels_of_continuous_sync_transfers_are_observed():
    with pytest.raises(ValueError, match="continuous-sync"):
        ObservedTransfer("env-1", registered_transfer(), opener(Mock()))
    with pytest.raises(ValueError, match="label"):
        ObservedTransfer("env 1\n", CDC, opener(Mock()))
    target = ObservedTransfer("env-1", CDC, opener(Mock()))
    with pytest.raises(ValueError, match="Distinct"):
        ReplicationObserver([target, target])


def test_one_failing_transfer_is_reported_without_its_message_and_others_continue():
    good = Mock(maintain=Mock(return_value=HEALTHY))
    bad = Mock(maintain=Mock(side_effect=OSError("password=secret host=db.internal")))
    observer = ReplicationObserver(
        [ObservedTransfer("env-1", CDC, opener(good)), ObservedTransfer("env-2", CDC, opener(bad))],
        clock=lambda: 1_700_000_000.0,
    )
    snapshots = observer.observe_once()
    assert snapshots["env-1"]["up"] == 1 and snapshots["env-2"] == {
        "up": 0,
        "error": "OSError",
        "duration": 0.0,
    }
    text = observer.render()
    assert "secret" not in text and "db.internal" not in text
    assert 'sky_replication_observation_up{transfer="env-2"} 0' in text
    assert 'sky_replication_slot_retained_bytes{transfer="env-1",direction="reverse"} 4096' in text
    assert 'sky_replication_follow_age_seconds{transfer="env-1",direction="reverse"} 120' in text
    assert 'sky_replication_slot_present{transfer="env-1",direction="forward"} 0' in text
    assert 'sky_replication_follow_retire_due{transfer="env-1"} 0' in text
    assert 'sky_replication_relay_last_pass_transactions{transfer="env-1"} 3' in text
    assert text.count("# TYPE sky_replication_observation_up gauge") == 1
    lines = [json.loads(line) for line in summary(observer)]
    assert lines[1] == {
        "transfer": "env-2",
        "up": 0,
        "error": "OSError",
        "risk": {},
        "retire_due": False,
        "relayed_transactions": None,
    }


def test_a_failure_after_success_keeps_the_last_state_for_staleness_alerts():
    transport = Mock(maintain=Mock(return_value={**HEALTHY, "recommendation": {"action": "retire_follow"}}))
    observer = ReplicationObserver([ObservedTransfer("env-1", CDC, opener(transport))], clock=lambda: 50.0)
    observer.observe_once()
    transport.maintain.side_effect = TimeoutError()
    observer.observe_once()
    text = observer.render()
    assert 'sky_replication_observation_up{transfer="env-1"} 0' in text
    assert 'sky_replication_observation_last_success_timestamp_seconds{transfer="env-1"} 50' in text
    assert 'sky_replication_follow_retire_due{transfer="env-1"} 1' in text
    transport.maintain.assert_called_with(CDC, guard=transport.maintain.call_args.kwargs["guard"])


def test_compositions_open_their_registered_runtime_and_never_journal():
    seen = {}

    @contextmanager
    def runtime(execution, *, guard, journal):
        seen["journal"] = journal
        yield Mock(maintain=Mock(return_value=HEALTHY)), Mock()

    cdc = Mock(execution=Mock(job=Mock(id="env-1", transfer=CDC)), effect=Mock(runtime=runtime))
    other = Mock(execution=Mock(job=Mock(id="env-2", transfer=registered_transfer())))
    (target,) = observed_transfers([cdc, other])
    assert target.label == "env-1"
    with target.open() as transport:
        assert transport.maintain(CDC, guard=lambda: None) == HEALTHY
    with pytest.raises(RuntimeError, match="never journals"):
        seen["journal"]({"stage": "quiesce"})


def test_metrics_endpoint_serves_only_the_exposition():
    observer = ReplicationObserver(
        [ObservedTransfer("env-1", CDC, opener(Mock(maintain=Mock(return_value=HEALTHY))))]
    )
    observer.observe_once()
    server = serve(observer, "127.0.0.1", 0)
    try:
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as response:
            assert b"sky_replication_slot_risk" in response.read()
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5)
    finally:
        server.shutdown()


def test_observer_mode_refuses_other_worker_options_and_bad_listeners(capsys):
    from interfaces.b_runtime import main

    for extra in (["--deploy-built-image"], ["--metrics-port", "70000"], ["--metrics-host", "10.0.0.5"]):
        with (
            patch("interfaces.environment_execution_registration.load_environment_execution_manifest"),
            patch(
                "interfaces.environment_execution_registration.environment_execution_entry_points",
                return_value=(Mock(),),
            ),
            patch("interfaces.environment_execution_registration.verify_environment_execution_provider"),
            patch("interfaces.environment_execution_registration.verify_environment_execution_descriptor"),
            pytest.raises(SystemExit) as error,
        ):
            main(
                [
                    "worker",
                    "--mode",
                    "environment-replication-observer",
                    "--environment-execution-config",
                    "/tmp/manifest.json",
                    "--check-config",
                    *extra,
                ]
            )
        assert error.value.code == 2

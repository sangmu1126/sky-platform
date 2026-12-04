"""Periodic observation of continuous-sync replication: relay pumping, slot risk, follow retirement.

Each registered continuous-sync transfer is opened through its own registered runtime
and asked to maintain() itself: a relayed follow applies the new primary's changes,
every direction reports its slot health, and a follow older than the approved
recovery window yields a retire recommendation. The observer only reports; it
never retires a follow, drops a slot or changes routing. Prometheus alert rules
turn the gauges into notifications (ops/monitoring/prometheus/alerts.yml).

Failures are reported per transfer as observation_up=0 with the exception class
only: driver messages can contain hosts, roles or SQL.
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass

from domain.database_transfer import RegisteredDatabaseTransfer

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
RISK = {"ok": 0, "warning": 1, "critical": 2}
DIRECTIONS = ("forward", "reverse")


@dataclass(frozen=True)
class ObservedTransfer:
    """label: operator-visible registration id; open(): context manager yielding the transport."""

    label: str
    transfer: RegisteredDatabaseTransfer
    open: object

    def __post_init__(self):
        if not isinstance(self.label, str) or not _LABEL.fullmatch(self.label):
            raise ValueError("Bounded observation label required")
        if not isinstance(self.transfer, RegisteredDatabaseTransfer) or self.transfer.policy.method != "cdc":
            raise ValueError("Only approved continuous-sync transfers are observed")
        if not callable(self.open):
            raise TypeError("Registered runtime opener required")


class ReplicationObserver:
    def __init__(self, targets, *, clock=time.time):
        targets = tuple(targets)
        if not targets or len(targets) > 64 or not all(isinstance(t, ObservedTransfer) for t in targets):
            raise ValueError("One to 64 observed continuous-sync transfers required")
        if len({t.label for t in targets}) != len(targets):
            raise ValueError("Distinct observation labels required")
        self.targets, self.clock = targets, clock
        self.snapshots = {}

    def observe_once(self, *, guard=lambda: None):
        for target in self.targets:
            started = self.clock()
            try:
                with target.open() as transport:
                    state = transport.maintain(target.transfer, guard=guard)
                snapshot = {"up": 1, "state": state, "observed_at": self.clock()}
            except Exception as error:  # noqa: BLE001 -- reported as a gauge; details stay private
                previous = self.snapshots.get(target.label, {})
                snapshot = {**previous, "up": 0, "error": type(error).__name__}
            snapshot["duration"] = self.clock() - started
            self.snapshots[target.label] = snapshot
        return dict(self.snapshots)

    def render(self):
        """Prometheus text exposition of the latest snapshots."""
        lines, declared = [], set()

        def sample(name, kind, help_text, labels, value):
            if not isinstance(value, (int, float)) or (isinstance(value, float) and not math.isfinite(value)):
                return  # absent or non-numeric: no sample rather than a misleading zero
            if name not in declared:
                lines.extend([f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"])
                declared.add(name)
            text = ",".join(f'{key}="{val}"' for key, val in labels.items())
            lines.append(f"{name}{{{text}}} {float(value):g}" if text else f"{name} {float(value):g}")

        sample("sky_replication_observer_targets", "gauge", "Continuous-sync transfers observed", {},
               len(self.targets))
        for target in self.targets:
            snapshot = self.snapshots.get(target.label)
            if snapshot is None:
                continue
            base = {"transfer": target.label}
            sample("sky_replication_observation_up", "gauge", "Last observation of this transfer succeeded",
                   base, snapshot["up"])
            sample("sky_replication_observation_duration_seconds", "gauge", "Duration of the last observation",
                   base, snapshot.get("duration"))
            state = snapshot.get("state")
            if state is None:
                continue
            sample("sky_replication_observation_last_success_timestamp_seconds", "gauge",
                   "Unix time of the last successful observation", base, snapshot.get("observed_at"))
            for direction in DIRECTIONS:
                health = state.get(direction)
                if not isinstance(health, dict):
                    continue
                labels = {**base, "direction": direction}
                present = bool(health.get("slot"))
                sample("sky_replication_slot_present", "gauge", "Replication slot exists on the primary",
                       labels, int(present))
                if not present:
                    continue
                sample("sky_replication_slot_active", "gauge", "A consumer is connected to the slot", labels,
                       int(bool(health.get("active"))))
                sample("sky_replication_slot_retained_bytes", "gauge", "WAL the primary keeps for this slot",
                       labels, health.get("retained_bytes"))
                sample("sky_replication_slot_lag_bytes", "gauge", "WAL not yet confirmed by the consumer",
                       labels, health.get("lag_bytes"))
                sample("sky_replication_slot_risk", "gauge", "0 ok, 1 warning, 2 critical", labels,
                       RISK.get(health.get("risk")))
                if health.get("mode") == "follow":
                    sample("sky_replication_follow_age_seconds", "gauge", "Time since the follow started",
                           labels, health.get("age_seconds"))
            recommendation = state.get("recommendation")
            sample("sky_replication_follow_retire_due", "gauge",
                   "A follow outlived the approved recovery window (manual retire_follow)", base,
                   int(bool(recommendation and recommendation.get("action") == "retire_follow")))
            relay = state.get("relay")
            if isinstance(relay, dict):
                sample("sky_replication_relay_last_pass_transactions", "gauge",
                       "Transactions the worker relay applied in the last observation", base,
                       relay.get("transactions"))
        return "\n".join(lines) + "\n"

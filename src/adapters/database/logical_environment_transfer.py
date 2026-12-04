"""Registered environment transfer whose final sync drains logical replication.

Registration, ownership, TLS pinning and locale checks stay with the wrapped
PostgresEnvironmentTransfer; every connection this adapter uses passes the same
_verify_connection.

Forward
  copy()                      start replication, wait for the online initial sync -> STREAMING
  refresh(STREAMING)          barrier (EnvironmentDatabaseCutover fenced both writers) -> DRAINED
Optional follow (both publishers registered): right after a barrier, while both
sides are fenced and verified equal, the opposite direction starts with
copy_data=false. The standby then keeps receiving the new primary's writes:
  refresh(DRAINED, reverse)   barrier on the follow -> REVERSE_DRAINED (+ forward follow)
  refresh(REVERSE_DRAINED)    adopt the running forward follow as STREAMING (no effect)
Without a follow, reverse recovery reuses the snapshot refresh: the drained
baseline has the same table digest, so the old source is overwritten only if
unchanged.

The reverse follow is either a native subscription (follow_publisher: the old
source server reaches the new primary) or a worker relay (follow_relay=True:
logical_relay, for an old source such as RDS that cannot reach the new primary
or hold its CA file). A relay only moves while someone pumps it: maintain() is
the periodic call, and prepare_write_pause(reverse=True) drains its backlog
before a rollback fences writers, so the pause covers only the last changes.

While a follow runs, the primary holds a replication slot that retains WAL until
the standby confirms it. retire_follow() removes it when the recovery window ends.
"""

from contextlib import contextmanager

from psycopg import sql

from adapters.database.environment_transfer import PostgresEnvironmentTransfer
from adapters.database.logical_relay import PostgresRelayedReplication
from adapters.database.logical_replication import PostgresLogicalReplication, PublisherConnection
from adapters.database.promotion_copy import _inventory
from adapters.database.replication_schema import replicated_tables, replication_inventory, schema_digest

STREAMING = "logical_replication_streaming"
DRAINED = "logical_replication_drained"
REVERSE_DRAINED = "logical_replication_reverse_drained"
MAX_STREAM_ROWS = 10_000_000
RECOVERY_HEADROOM = 0.9
_EVIDENCE = ("name", "barrier_lsn", "lsn_confirmed", "write_pause_seconds", "phases", "replication_removed")


class PostgresLogicalEnvironmentTransfer:
    continuous_sync = True

    def __init__(
        self,
        transport,
        publisher,
        name,
        *,
        follow_publisher=None,
        follow_name=None,
        follow_relay=False,
        ready_timeout=600.0,
        barrier_timeout=60.0,
        max_rows=None,
    ):
        """publisher: how the target server reaches the source; follow_publisher: the reverse route."""
        if not isinstance(transport, PostgresEnvironmentTransfer):
            raise TypeError("Registered environment transfer transport required")
        if not isinstance(publisher, PublisherConnection):
            raise TypeError("Typed publisher connection required")
        if transport.transfer.policy.method != "cdc":
            raise ValueError("Logical replication requires an approved continuous-sync registration")
        if type(follow_relay) is not bool:
            raise ValueError("Explicit follow mode required")
        routed = (
            follow_publisher is None and follow_name is not None
            if follow_relay
            else (follow_publisher is None) == (follow_name is None)
        )
        if not routed or (follow_name is not None and follow_name == name):
            raise ValueError("A follow needs one route (publisher or relay) and a distinct replication name")
        if follow_publisher is not None and not isinstance(follow_publisher, PublisherConnection):
            raise TypeError("Typed follow publisher connection required")
        self.transport, self.transfer = transport, transport.transfer
        self.ready_timeout, self.barrier_timeout = ready_timeout, barrier_timeout
        source, target = self._verified(0), self._verified(1)
        # Chunked server-side verification lets the stream exceed the snapshot copy's row limit;
        # the wrapped snapshot transport (reverse recovery) keeps its own smaller limit.
        rows = transport.max_rows if max_rows is None else max_rows
        if type(rows) is not int or not transport.max_rows <= rows <= MAX_STREAM_ROWS:
            raise ValueError("Bounded continuous-sync row limit required")
        limits = {"max_rows": rows, "max_bytes": transport.max_bytes}
        self.replication = PostgresLogicalReplication(source, target, name=name, publisher=publisher, **limits)
        if follow_relay:
            self.follow = PostgresRelayedReplication(target, source, name=follow_name, **limits)
        elif follow_publisher is not None:
            self.follow = PostgresLogicalReplication(
                target, source, name=follow_name, publisher=follow_publisher, **limits)
        else:
            self.follow = None
        if self.follow is None:
            self.replication.chunking_allowed = False

    def _verified(self, index):
        connect = self.transport.source_connect if index == 0 else self.transport.target_connect
        endpoint = self.transport.endpoints[index]

        @contextmanager
        def verified_connect():
            with connect() as db:
                self.transport._verify_connection(db, endpoint)
                db.rollback()  # drop the verification's SET LOCAL timeouts before replication work
                yield db

        return verified_connect

    def _registered(self, transfer, guard):
        if transfer != self.transfer:
            raise ValueError("Database transfer registration changed")
        self.transport._registered(transfer, guard)

    def _schema(self):
        with self._verified(0)() as db:
            return replicated_tables(replication_inventory(db)), schema_digest(db)

    def _common(self, plan, schema):
        return {
            "plan_id": plan["plan_id"], "source": plan["source"], "target": plan["target"],
            "schema_sha256": schema, "source_retained": True, "routing_changed": False,
            "ready_to_cutover": False, "requires_final_write_freeze": True,
        }

    def _streaming(self, plan, names, schema):
        return {**self._common(plan, schema), "tables": names, "replication": self.replication.name,
                "verified_scope": STREAMING}

    def _baseline_is(self, plan, baseline, scope):
        return (
            isinstance(baseline, dict)
            and all(baseline.get(key) == plan[key] for key in ("plan_id", "source", "target"))
            and baseline.get("verified_scope") == scope
            and baseline.get("source_retained") is True
            and baseline.get("routing_changed") is False
            and baseline.get("ready_to_cutover") is False
            and baseline.get("requires_final_write_freeze") is True
        )

    def _drained(self, plan, names, schema, drained, scope, follow):
        return {
            **self._common(plan, schema),
            "tables": [{"table": name, **drained["tables"][name]} for name in names],
            "verified_scope": scope,
            **({"sequences": drained["sequences"]} if drained["sequences"] else {}),
            "replication": {**{key: drained[key] for key in _EVIDENCE}, "follow": follow},
        }

    @staticmethod
    def _barrier(replication, guard, timeout):
        """A failed barrier must not leave a slot retaining source WAL."""
        try:
            return replication.barrier(guard=guard, writes_fenced=True, timeout=timeout)
        except Exception as failure:
            try:
                removed = replication.cleanup(guard=lambda: None)
                failure.add_note(f"Replication removed after failed barrier: {removed}; reconcile with a snapshot copy")
            except Exception as cleanup_error:
                failure.add_note(f"Replication cleanup also failed: {type(cleanup_error).__name__}; slot may remain")
            raise

    def _start_follow(self, replication, guard):
        # Both writers are still fenced and the barrier just proved equality.
        if replication is None:
            return None
        replication.start(guard=guard, copy_data=False)
        replication.wait_ready(guard=guard, timeout=self.ready_timeout)
        return replication.name

    def verify_registration(self, transfer, *, guard):
        return self.transport.verify_registration(transfer, guard=guard)

    def preflight(self, transfer, *, guard):
        self._registered(transfer, guard)
        return self.replication.preflight(guard=guard)

    def check_recoverable(self, transfer, *, guard):
        """Read-only: refuse a cutover whose rollback could not succeed.

        Without a follow, rollback is the snapshot refresh: it needs the snapshot schema
        profile, its row/byte limits and unchunked (_digest-compatible) table hashes.
        Runs before copy() and before the cutover's write pause starts.
        """
        self._registered(transfer, guard)
        if self.follow is not None:
            return {"recovery": "follow"}
        # Keep headroom: writes continue until the fence, and the barrier refuses to chunk.
        limit_rows = int(min(self.transport.max_rows, self.replication.chunk_rows) * RECOVERY_HEADROOM)
        with self._verified(0)() as db:
            try:
                tables = _inventory(db, guard=guard)
            except ValueError as error:
                raise ValueError(
                    "Without a follow, rollback uses the snapshot copy, which cannot carry this schema "
                    f"({error}); register a follow route"
                ) from None
            rows = size = 0
            for name, _, _ in tables:
                guard()
                count, used = db.execute(sql.SQL(
                    "SELECT count(*), COALESCE(sum(octet_length(row_to_json(t)::text)), 0) FROM {} t"
                ).format(sql.Identifier("public", name))).fetchone()
                if count > limit_rows:
                    raise ValueError(f"Without a follow, {name} ({count} rows) is too large for snapshot rollback")
                rows, size = rows + count, size + used
        if rows > self.transport.max_rows * RECOVERY_HEADROOM or size > self.transport.max_bytes * RECOVERY_HEADROOM:
            raise ValueError("Without a follow, the data exceeds the snapshot rollback limits; register a follow")
        return {"recovery": "snapshot", "rows": rows, "bytes": size}

    def copy(self, transfer, *, guard):
        self._registered(transfer, guard)
        self.check_recoverable(transfer, guard=guard)
        self.replication.start(guard=guard)
        try:
            self.replication.wait_ready(guard=guard, timeout=self.ready_timeout)
            names, schema = self._schema()
        except Exception as failure:
            try:
                self.replication.cleanup(guard=lambda: None)
            except Exception as cleanup_error:
                failure.add_note(f"Replication cleanup also failed: {type(cleanup_error).__name__}")
            raise
        return self._streaming(transfer.document(), names, schema)

    def refresh(self, transfer, *, expected_destination, guard, reverse=False):
        if type(reverse) is not bool:
            raise ValueError("Explicit transfer direction required")
        self._registered(transfer, guard)
        plan, baseline = transfer.document(), expected_destination
        names, schema = self._schema()
        if isinstance(baseline, dict) and baseline.get("schema_sha256") != schema:
            raise ValueError("Schema changed while replicating; refuse barrier")
        evidence = baseline.get("replication") if isinstance(baseline, dict) else None
        follow = evidence.get("follow") if isinstance(evidence, dict) else None
        if reverse:
            if self._baseline_is(plan, baseline, DRAINED) and follow is not None:
                if self.follow is None or follow != self.follow.name:
                    raise ValueError("Recorded follow replication differs from registration")
                # Contract: DatabaseCutover.rollback fences target and source before reverse_sync.
                drained = self._barrier(self.follow, guard, self.barrier_timeout)
                forward = self._start_follow(self.replication, guard)
                return self._drained(plan, names, schema, drained, REVERSE_DRAINED, forward)
            # No follow: snapshot recovery checks the old source still equals the drained baseline.
            return self.transport.refresh(transfer, expected_destination=baseline, guard=guard, reverse=True)
        if self._baseline_is(plan, baseline, REVERSE_DRAINED) and follow == self.replication.name:
            # Re-transfer after a recovery: the forward follow already streams the primary's writes.
            state = self.replication.status(guard=guard)
            if not state["ready"] or not state["apply_workers"]:
                raise ValueError("Forward follow replication is not running; reconcile before transfer")
            return self._streaming(plan, names, schema)
        if (
            not self._baseline_is(plan, baseline, STREAMING)
            or baseline.get("replication") != self.replication.name
            or baseline.get("tables") != names
        ):
            raise ValueError("Exact registered streaming baseline required")
        # Contract: DatabaseCutover runs fence_source and fence_target before final_sync.
        drained = self._barrier(self.replication, guard, self.barrier_timeout)
        reverse_follow = self._start_follow(self.follow, guard)
        return self._drained(plan, names, schema, drained, DRAINED, reverse_follow)

    def adopt_schema_change(self, transfer, *, expected_destination, guard):
        """Re-baseline a running stream or follow after identical DDL on both sides.

        Accepts the current baseline: STREAMING (forward stream), DRAINED with a
        follow (reverse follow running) or REVERSE_DRAINED with a forward follow.
        Returns the same baseline with the new schema digest and table list; the
        caller must persist it in place of the old one.
        """
        self._registered(transfer, guard)
        plan, baseline = transfer.document(), expected_destination
        evidence = baseline.get("replication") if isinstance(baseline, dict) else None
        follow = evidence.get("follow") if isinstance(evidence, dict) else None
        if self._baseline_is(plan, baseline, STREAMING) and baseline.get("replication") == self.replication.name:
            active = self.replication
        elif self._baseline_is(plan, baseline, DRAINED) and self.follow is not None and follow == self.follow.name:
            active = self.follow
        elif self._baseline_is(plan, baseline, REVERSE_DRAINED) and follow == self.replication.name:
            active = self.replication
        else:
            raise ValueError("A running stream or follow baseline is required")
        adopted = active.adopt_schema_change(guard=guard, timeout=self.ready_timeout)
        names, schema = self._schema()
        if names != adopted["tables"]:
            raise ValueError("Schema changed again during adoption")
        if baseline["verified_scope"] == STREAMING:
            return {**baseline, "tables": names, "schema_sha256": schema}
        # Drained digests describe the barrier moment; only the schema identity moves on.
        return {**baseline, "schema_sha256": schema, "schema_adopted": adopted["added"]}

    def health(self, transfer, *, guard):
        """Read-only slot risk for both directions, plus a retirement recommendation.

        A follow exists only to make recovery fast. Once it has run longer than the
        approved source_retention_seconds, recommend retire_follow(); never act on it.
        """
        self._registered(transfer, guard)
        result = {"forward": self.replication.health(guard=guard)}
        if self.follow is not None:
            result["reverse"] = self.follow.health(guard=guard)
        retention = transfer.policy.source_retention_seconds
        due = [
            direction for direction, state in result.items()
            if state.get("slot") and state.get("mode") == "follow"
            and state.get("age_seconds") is not None and state["age_seconds"] > retention
        ]
        result["recommendation"] = (
            {"action": "retire_follow", "directions": due, "retention_seconds": retention, "automatic": False}
            if due else None
        )
        return result

    def _relay_running(self, guard):
        return self.follow is not None and self.follow.relay and self.follow.status(guard=guard)["ready"]

    def prepare_write_pause(self, transfer, *, guard, reverse):
        """Online work before a cutover fences writers; keeps the bounded pause short.

        reverse: drain a running relay follow while the new primary still serves
        writes, so the rollback barrier only relays what arrives after the fence.
        Both directions: start change tracking and hash every table once
        (incremental_verification), so the barrier hashes only what changed since.
        """
        if type(reverse) is not bool:
            raise ValueError("Explicit transfer direction required")
        self._registered(transfer, guard)
        active = self.follow if reverse else self.replication
        if active is None or not active.status(guard=guard)["ready"]:
            return {"relay": None, "verification": None}  # nothing streaming in this direction
        relayed = active.pump(guard=guard) if active.relay else None
        # Hash online once; the barrier then re-hashes only what changes until the fence.
        return {"relay": relayed, "verification": active.prepare_verification(guard=guard)}

    def maintain(self, transfer, *, guard):
        """Periodic call while a stream or follow runs: pump a relay follow, then report health.

        Never retires or repairs anything; the recommendation stays manual.
        """
        self._registered(transfer, guard)
        relayed = self.follow.pump(guard=guard) if self._relay_running(guard) else None
        return {**self.health(transfer, guard=guard), "relay": relayed}

    def retire_follow(self, transfer, *, guard):
        """End the recovery window: stop the standby from following and free the primary's slot."""
        self._registered(transfer, guard)
        return {
            name: replication.cleanup(guard=guard)
            for name, replication in (("forward", self.replication), ("reverse", self.follow))
            if replication is not None
        }

    def cleanup(self, transfer, *, guard):
        """Operator reconciliation after a failed barrier: remove owned replication objects."""
        return self.retire_follow(transfer, guard=guard)

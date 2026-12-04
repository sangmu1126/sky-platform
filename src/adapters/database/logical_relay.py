"""Follow without a subscription: the Sky worker relays the publisher's changes.

Native logical replication needs the *subscriber server* to reach the publisher
and to verify its certificate with a CA file on the subscriber's filesystem.
An RDS subscriber following a private VM usually has neither. This relay keeps
the same publication and pgoutput slot on the publisher, but the worker (which
already reaches both databases for the transfer) decodes the slot with the SQL
interface and applies each transaction to the subscriber itself.

Exactly once
- The subscriber holds an empty marker publication with the same owned name. Its
  comment ``sky-relay-v1 lsn=<commit LSN>`` is the last applied source commit and
  is updated in the same subscriber transaction as the applied rows.
- The publisher slot is advanced only after that commit. A crash in between
  re-decodes those transactions; their commit LSN is <= the marker, so they are
  skipped. Concurrent pumps serialize on a subscriber advisory lock.
- An UPDATE or DELETE that does not find exactly one target row stops the relay
  (native apply would log and skip it). The barrier's digests remain the proof.

Limits: tables need a primary key (same profile as native), both servers UTF-8,
no initial copy (follow mode only, started right after a verified barrier), and
dropping a table while the relay still has changes for it fails closed.
"""

from __future__ import annotations

import re

from psycopg import sql

from adapters.database import pgoutput
from adapters.database.logical_replication import PostgresLogicalReplication
from adapters.database.replication_schema import (
    owned_sequence_positions,
    replicated_tables,
    replication_inventory,
    restart_owned_sequences,
)

MARKER = "sky-relay-v1"
_MARKER = re.compile(r"sky-relay-v1 lsn=([0-9A-F]{1,8}/[0-9A-F]{1,8})\Z")
_SESSION = (
    "SET datestyle = 'ISO, YMD'",
    "SET intervalstyle = 'postgres'",
    "SET extra_float_digits = 3",
    "SET bytea_output = 'hex'",
    "SET timezone = 'UTC'",
)


def _session(db):
    # Text values cross from the publisher's output functions to the subscriber's input
    # functions; pin every setting that changes their text form.
    for statement in _SESSION:
        db.execute(statement)


def _lock_key(name):
    return int(name[-15:], 16)  # 60 bits of the owned name: a stable bigint advisory key


class _Applier:
    """Applies decoded changes for one subscriber transaction."""

    def __init__(self, db, tables):
        self.db, self.tables, self.relations, self.shapes = db, set(tables), {}, {}
        # Statements run in pipeline mode; row counts are checked once results arrive,
        # always before the subscriber transaction commits.
        self.expected = []
        self.queries = {}

    def relation(self, message):
        if message.namespace != "public" or message.name not in self.tables:
            raise ValueError(f"Relay received an unpublished relation {message.namespace}.{message.name}")
        self.relations[message.relid] = message
        if message.name not in self.shapes:
            types = dict(self.db.execute(
                """SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute
                   WHERE attrelid=%s::regclass AND attnum > 0 AND NOT attisdropped""",
                (sql.Identifier("public", message.name).as_string(self.db),)).fetchall())
            self.shapes[message.name] = types
        types = self.shapes[message.name]
        missing = [column.name for column in message.columns if column.name not in types]
        if missing or not any(column.key for column in message.columns):
            raise ValueError(f"Relay target {message.name} differs from the publisher relation")

    def _relation(self, relid):
        relation = self.relations.get(relid)
        if relation is None:
            raise ValueError("Relay change before its relation description")
        return relation

    def _cast(self, table, column):
        # Text from the publisher's output function, parsed by the subscriber's input function.
        return sql.SQL("CAST(%s AS {})").format(sql.SQL(self.shapes[table][column]))

    def _query(self, key, build):
        """One query text per table and column set, so the server can reuse a prepared plan."""
        query = self.queries.get(key)
        if query is None:
            query = self.queries[key] = build().as_string(self.db)
        return query

    def _key(self, relation, values):
        keys = [(column.name, value) for column, value in zip(relation.columns, values) if column.key]
        if any(value is None or value is pgoutput.UNCHANGED for _, value in keys):
            raise ValueError(f"Relay key of {relation.name} is not available")
        where = sql.SQL(" AND ").join(
            sql.SQL("{} = {}").format(sql.Identifier(name), self._cast(relation.name, name)) for name, _ in keys)
        return tuple(name for name, _ in keys), where, [value for _, value in keys]

    def _one_row(self, cursor, relation, action):
        self.expected.append((cursor, relation.name, action))

    def verify(self):
        for cursor, table, action in self.expected:
            if cursor.rowcount != 1:
                raise ValueError(f"Relay {action} on {table} matched {cursor.rowcount} rows; target diverged")
        self.expected.clear()

    def apply(self, message):
        if isinstance(message, pgoutput.Insert):
            relation = self._relation(message.relid)
            if len(message.new) != len(relation.columns) or pgoutput.UNCHANGED in message.new:
                raise ValueError("Malformed relay insert")
            names = tuple(column.name for column in relation.columns)
            query = self._query(("I", relation.name, names), lambda: sql.SQL(
                "INSERT INTO {} ({}) OVERRIDING SYSTEM VALUE VALUES ({})").format(
                sql.Identifier("public", relation.name),
                sql.SQL(", ").join(sql.Identifier(name) for name in names),
                sql.SQL(", ").join(self._cast(relation.name, name) for name in names)))
            self.db.execute(query, list(message.new))
        elif isinstance(message, pgoutput.Update):
            relation = self._relation(message.relid)
            if len(message.new) != len(relation.columns):
                raise ValueError("Malformed relay update")
            # Without an old key the key did not change: never rewrite key columns (identity ALWAYS).
            assigned = [
                (column.name, value) for column, value in zip(relation.columns, message.new)
                if value is not pgoutput.UNCHANGED and (message.old is not None or not column.key)
            ]
            keys, where, key_values = self._key(relation, message.old if message.old is not None else message.new)
            names = tuple(name for name, _ in assigned)
            if names:
                query = self._query(("U", relation.name, names, keys), lambda: sql.SQL("UPDATE {} SET {} WHERE {}").format(
                    sql.Identifier("public", relation.name),
                    sql.SQL(", ").join(sql.SQL("{} = {}").format(sql.Identifier(name), self._cast(relation.name, name))
                                       for name in names), where))
            else:
                query = self._query(("S", relation.name, keys), lambda: sql.SQL("SELECT 1 FROM {} WHERE {}").format(
                    sql.Identifier("public", relation.name), where))
            self._one_row(self.db.execute(query, [value for _, value in assigned] + key_values), relation, "update")
        elif isinstance(message, pgoutput.Delete):
            relation = self._relation(message.relid)
            keys, where, key_values = self._key(relation, message.old)
            query = self._query(("D", relation.name, keys), lambda: sql.SQL("DELETE FROM {} WHERE {}").format(
                sql.Identifier("public", relation.name), where))
            self._one_row(self.db.execute(query, key_values), relation, "delete")
        elif isinstance(message, pgoutput.Truncate):
            names = [self._relation(relid).name for relid in message.relids]
            self.db.execute(sql.SQL("TRUNCATE {}{}{}").format(
                sql.SQL(", ").join(sql.Identifier("public", name) for name in names),
                sql.SQL(" RESTART IDENTITY") if message.restart_identity else sql.SQL(""),
                sql.SQL(" CASCADE") if message.cascade else sql.SQL("")))
        else:
            raise ValueError("Unexpected relay change message")


class PostgresRelayedReplication(PostgresLogicalReplication):
    """Same contract as PostgresLogicalReplication for a follow, applied by the worker."""

    relay = True

    def __init__(self, source_connect, target_connect, *, name, batch_changes=5000, **options):
        super().__init__(source_connect, target_connect, name=name, publisher=None, **options)
        if type(batch_changes) is not int or not 1 <= batch_changes <= 100_000:
            raise ValueError("Bounded relay batch size required")
        self.batch_changes = batch_changes

    # ---------- checks ----------
    def _target_facts(self, db):
        major = int(db.execute("SELECT current_setting('server_version_num')").fetchone()[0]) // 10000
        can_mark = db.execute("SELECT has_database_privilege(current_database(), 'CREATE')").fetchone()[0]
        existing = db.execute("SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname=%s)",
                              (self.name,)).fetchone()[0]
        return major, can_mark, existing

    def _subscriber_problems(self, src, dst, source_tables, can_mark):
        problems = [] if can_mark else ["target role needs CREATE on the database for the relay marker"]
        encodings = {db.execute("SHOW server_encoding").fetchone()[0] for db in (src, dst)}
        if encodings != {"UTF8"}:
            problems.append("relay requires UTF8 on both servers")
        for table in replicated_tables(source_tables):
            name = sql.Identifier("public", table).as_string(dst)
            # has_table_privilege with a list is true if *any* is held: check each.
            if not all(dst.execute("SELECT has_table_privilege(%s, %s)", (name, privilege)).fetchone()[0]
                       for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "SELECT")):
                problems.append(f"target role cannot apply changes to {table}")
        return problems

    # ---------- effects ----------
    def start(self, *, guard, copy_data=False):
        if copy_data is not False:
            raise ValueError("The relay only follows an already identical, fenced target")
        guard()
        with self.source_connect() as src, self.target_connect() as dst:
            src.read_only = dst.read_only = True
            report = self._check(src, dst, guard, require_empty=False)
        created = []
        try:
            with self.source_connect() as src, self.target_connect() as dst:
                src.autocommit = dst.autocommit = True
                name = sql.Identifier(self.name)
                guard()
                src.execute(sql.SQL("CREATE PUBLICATION {} FOR TABLE {}").format(
                    name, sql.SQL(", ").join(sql.Identifier("public", t) for t in report["tables"])))
                created.append("publication")
                started = src.execute(
                    "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')").fetchone()[0]
                src.execute(sql.SQL("COMMENT ON PUBLICATION {} IS {}").format(
                    name, sql.Literal(f"sky-lr-v1 started={started} mode=follow relay=worker")))
                guard()
                src.execute("SELECT pg_create_logical_replication_slot(%s, 'pgoutput')", (self.name,))
                created.append("slot")
                guard()
                # Every change after the slot's consistent point is applied: progress starts at 0/0.
                dst.execute(sql.SQL("CREATE PUBLICATION {}").format(name))
                created.append("subscription")
                dst.execute(sql.SQL("COMMENT ON PUBLICATION {} IS {}").format(name, sql.Literal(f"{MARKER} lsn=0/0")))
        except Exception as failure:
            if created:
                try:
                    self.cleanup(guard=lambda: None, only=set(created))
                except Exception as cleanup_error:
                    failure.add_note(f"Replication cleanup also failed: {type(cleanup_error).__name__}")
            raise
        return {"started": True, "name": self.name, "tables": report["tables"], "copy_data": False,
                "relay": True, "routing_changed": False}

    def _progress(self, dst):
        row = dst.execute(
            """SELECT obj_description(p.oid, 'pg_publication') FROM pg_publication p WHERE p.pubname=%s""",
            (self.name,)).fetchone()
        match = _MARKER.fullmatch(row[0] or "") if row else None
        if match is None:
            raise ValueError("Relay progress marker is missing or malformed; reconcile with a barrier")
        return pgoutput.lsn_value(match.group(1))

    def _pump_once(self, src, dst, guard, upto_lsn):
        """One bounded pass. Returns the number of source transactions seen (applied or skipped)."""
        dst.execute("SELECT pg_advisory_xact_lock(%s)", (_lock_key(self.name),))
        applied = self._progress(dst)
        tables = [row[0] for row in src.execute(
            "SELECT tablename FROM pg_publication_tables WHERE pubname=%s AND schemaname='public'",
            (self.name,)).fetchall()]
        applier = _Applier(dst, tables)
        # Captured before decoding: if nothing up to here is left to apply, the slot may move to it
        # (like a subscriber's keepalive), so an idle publisher does not retain WAL forever.
        horizon, confirmed = src.execute(
            "SELECT pg_current_wal_lsn()::text, confirmed_flush_lsn::text FROM pg_replication_slots "
            "WHERE slot_name=%s", (self.name,)).fetchone() or (None, None)
        if horizon is None:
            raise ValueError("Owned relay slot disappeared")
        if upto_lsn is not None and pgoutput.lsn_value(upto_lsn) < pgoutput.lsn_value(horizon):
            horizon = upto_lsn
        seen = changes = 0
        last_applied, advance_to, skipping, open_txn = applied, None, False, False
        with dst.pipeline(), src.cursor(name="sky_relay_" + self.name[-16:]) as cursor:
            cursor.itersize = 1000
            cursor.execute(
                """SELECT data FROM pg_logical_slot_peek_binary_changes(%s, %s::pg_lsn, %s,
                   'proto_version', '1', 'publication_names', %s)""",
                (self.name, horizon, self.batch_changes, self.name))
            for (data,) in cursor:
                message = pgoutput.decode(data)
                if isinstance(message, pgoutput.Begin):
                    if open_txn:
                        raise ValueError("Relay transaction began inside another")
                    open_txn, skipping = True, message.final_lsn <= applied
                elif isinstance(message, pgoutput.Commit):
                    if not open_txn:
                        raise ValueError("Relay commit without a transaction")
                    open_txn, seen = False, seen + 1
                    if not skipping:
                        last_applied = message.commit_lsn
                    advance_to = message.end_lsn
                    guard()
                elif isinstance(message, pgoutput.Relation):
                    applier.relation(message)
                elif isinstance(message, pgoutput.Ignored):
                    continue
                elif not open_txn:
                    raise ValueError("Relay change outside a transaction")
                elif not skipping:
                    applier.apply(message)
                    changes += 1
        src.rollback()  # peeking changes nothing; close the cursor's transaction
        if open_txn:
            raise ValueError("Relay pass ended inside a transaction")
        applier.verify()
        if last_applied != applied:
            dst.execute(sql.SQL("COMMENT ON PUBLICATION {} IS {}").format(
                sql.Identifier(self.name), sql.Literal(f"{MARKER} lsn={pgoutput.lsn_text(last_applied)}")))
        guard()
        dst.commit()
        if not seen and pgoutput.lsn_value(horizon) > pgoutput.lsn_value(confirmed):
            advance_to = pgoutput.lsn_value(horizon)
        if advance_to is not None:
            # Only after the subscriber commit: a crash before this line re-decodes and skips.
            src.execute("SELECT pg_replication_slot_advance(%s, %s::pg_lsn)",
                        (self.name, pgoutput.lsn_text(advance_to)))
            src.commit()
        return seen, changes

    def pump(self, *, guard, upto_lsn=None, deadline=None):
        """Apply every committed source transaction (up to upto_lsn) to the subscriber."""
        transactions = changes = 0
        with self.source_connect() as src, self.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            _session(src)
            _session(dst)
            src.autocommit = dst.autocommit = False
            try:
                while True:
                    guard()
                    if deadline is not None and self.clock() >= deadline:
                        raise TimeoutError("Relay did not drain before the deadline")
                    seen, applied = self._pump_once(src, dst, guard, upto_lsn)
                    transactions, changes = transactions + seen, changes + applied
                    if not seen:
                        break
                applied_lsn = pgoutput.lsn_text(self._progress(dst))
            finally:
                src.rollback()
                dst.rollback()
        return {"name": self.name, "transactions": transactions, "changes": changes, "applied_lsn": applied_lsn}

    def status(self, *, guard):
        guard()
        with self.source_connect() as src, self.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            tables = [row[0] for row in src.execute(
                "SELECT tablename FROM pg_publication_tables WHERE pubname=%s AND schemaname='public' "
                "ORDER BY tablename", (self.name,)).fetchall()]
            slot = src.execute(
                """SELECT active, pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint
                   FROM pg_replication_slots WHERE slot_name=%s""", (self.name,)).fetchone()
            try:
                applied = pgoutput.lsn_text(self._progress(dst))
            except ValueError:
                applied = None
        return {"tables": {table: "r" for table in tables}, "ready": bool(tables and slot and applied),
                "apply_workers": 0, "relay": True, "applied_lsn": applied,
                "slot_active": bool(slot and slot[0]), "lag_bytes": slot[1] if slot else None}

    def adopt_schema_change(self, *, guard, timeout=120.0):
        """Publish new, empty tables after identical DDL on both sides (no initial copy).

        The source tables are locked against writes while they are checked empty and
        added, so every later row is decoded by the slot.
        """
        guard()
        with self.source_connect() as src, self.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            source, target = replication_inventory(src, guard=guard), replication_inventory(dst, guard=guard)
            if source != target:
                raise ValueError("Schemas still differ; apply the same DDL to target and source first")
            keyless = [name for name, _, primary in source if primary == []]
            if keyless:
                raise ValueError("Tables without primary key cannot be published: " + ", ".join(keyless))
            tables = replicated_tables(source)
            published = {row[0] for row in src.execute(
                "SELECT tablename FROM pg_publication_tables WHERE pubname=%s AND schemaname='public'",
                (self.name,)).fetchall()}
            added = [table for table in tables if table not in published]
            for table in added:
                guard()
                if dst.execute(sql.SQL("SELECT EXISTS(SELECT 1 FROM {})").format(
                        sql.Identifier("public", table))).fetchone()[0]:
                    raise ValueError(f"New target table {table} must be empty")
            if added:
                names = sql.SQL(", ").join(sql.Identifier("public", table) for table in added)
                src.autocommit = False
                with src.transaction():
                    src.execute(sql.SQL("LOCK TABLE {} IN SHARE MODE").format(names))
                    for table in added:
                        if src.execute(sql.SQL("SELECT EXISTS(SELECT 1 FROM {})").format(
                                sql.Identifier("public", table))).fetchone()[0]:
                            raise ValueError(f"The relay cannot copy existing rows of new table {table}")
                    src.execute(sql.SQL("ALTER PUBLICATION {} ADD TABLE {}").format(
                        sql.Identifier(self.name), names))
        return {"tables": tables, "added": added, "ready": True}

    def barrier(self, *, guard, writes_fenced, timeout=60.0, **_unused):
        """Drain the relay to the fenced source's WAL position, verify and remove it.

        Unlike a subscription, the relay decodes up to an exact LSN, so the drain is
        complete when a pass up to the barrier LSN finds nothing left to apply.
        """
        if writes_fenced is not True:
            raise ValueError("Fence source writes before the replication barrier")
        started = self.clock()
        deadline = started + timeout
        guard()
        with self.source_connect() as src:
            src.autocommit = True
            barrier_lsn = src.execute("SELECT pg_current_wal_lsn()::text").fetchone()[0]
            tables = replicated_tables(replication_inventory(src, guard=guard))
            chunks = self._plan(src, tables, guard)
            if chunks and not self.chunking_allowed:
                raise ValueError("Tables grew beyond snapshot rollback limits during the stream: "
                                 + ", ".join(sorted(chunks)) + "; register a follow")
        drained = self.pump(guard=guard, upto_lsn=barrier_lsn, deadline=deadline)
        caught_up = self.clock()
        with self.source_connect() as src, self.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            digests, replicated = self._compare(src, dst, tables, chunks, guard)
            differing = [table for table in tables if replicated[table] != digests[table]]
            if differing:
                raise ValueError(f"Relayed table {differing[0]} differs after drain")
            compared = self.clock()
            sequences = owned_sequence_positions(src)
            dst.autocommit = False
            with dst.transaction():
                restart_owned_sequences(dst, sequences, guard=guard)
            dst.autocommit = True
            verified = self.clock()
        verification = self._verification()
        if self.tracking is not None:
            verification["tracking_removed"] = self._remove_tracking(guard)
        removed = self.cleanup(guard=guard)
        return {
            "verified_scope": "logical_replication_drained", "name": self.name, "barrier_lsn": barrier_lsn,
            "lsn_confirmed": True, "tables": digests, "sequences": sequences,
            "write_pause_seconds": round(verified - started, 3),
            "catch_up_seconds": round(caught_up - started, 3),
            "phases": {"catch_up": round(caught_up - started, 3), "stop_apply": 0.0,
                       "verify": round(compared - caught_up, 3), "sequences": round(verified - compared, 3),
                       "attempts": 1, "relayed_transactions": drained["transactions"],
                       "verification": verification},
            "replication_removed": removed, "routing_changed": False,
        }

    def cleanup(self, *, guard, timeout=30.0, interval=0.1, only=None):
        """Remove the subscriber marker, the publisher slot and publication; safe to repeat."""
        kinds = {"subscription", "slot", "publication"} if only is None else set(only)
        if only is None:  # tracking objects are reported by the barrier, not as replication objects
            self._remove_tracking(guard)
        removed = []
        guard()
        with self.target_connect() as dst:
            dst.autocommit = True
            if "subscription" in kinds and dst.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname=%s)", (self.name,)).fetchone()[0]:
                dst.execute(sql.SQL("DROP PUBLICATION {}").format(sql.Identifier(self.name)))
                removed.append("subscription")
        guard()
        deadline = self.clock() + timeout
        with self.source_connect() as src:
            src.autocommit = True
            while "slot" in kinds:
                slot = src.execute("SELECT active FROM pg_replication_slots WHERE slot_name=%s",
                                   (self.name,)).fetchone()
                if slot is None:
                    break
                if not slot[0]:
                    src.execute("SELECT pg_drop_replication_slot(%s)", (self.name,))
                    removed.append("slot")
                    break
                if self.clock() >= deadline:
                    raise TimeoutError("Relay slot still in use; it retains source WAL")
                self.sleep(interval)
            if "publication" in kinds and src.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname=%s)", (self.name,)).fetchone()[0]:
                src.execute(sql.SQL("DROP PUBLICATION {}").format(sql.Identifier(self.name)))
                removed.append("publication")
        return removed

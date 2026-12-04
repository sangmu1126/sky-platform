"""Barrier verification proportional to what changed, not to the data size.

Before the fence (online) both servers get a tracking slot and every table or
primary-key chunk is hashed once. At the barrier only tables and chunks that
some change touched since then are hashed again; the others reuse the online
hash, which is still exact because nothing changed them:

- The source slot sees every source change after its creation; the target slot
  sees every target change after its creation, including rows applied by
  replication *and* any write that bypassed it (deletes too). Each side's online
  hash is computed after its own slot was created.
- A chunk is reused only if neither slot reported a key in it and both online
  hashes were equal; anything else is recomputed on both sides.

So the result equals a full comparison with the same chunk boundaries. When
either server cannot hold a tracking slot (wal_level, privilege, free slot) the
barrier keeps the full comparison.

Granularity: tables above TRACK_ROWS are hashed in chunks of that size, so the
pause scales with the number of chunks the last writes touched. Writes spread
uniformly over every chunk gain nothing (each chunk is recomputed). Chunked
hashes are not the snapshot path's format, so this mode requires a follow
(chunking_allowed); without one the data is small and the full hash is cheap.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from psycopg import sql

from adapters.database import pgoutput
from adapters.database.logical_replication import _chunk_plan as chunk_plan
from adapters.database.logical_replication import _combine as combine
from adapters.database.logical_replication import _groups as groups
from adapters.database.logical_replication import _key_columns as key_columns
from adapters.database.logical_replication import _ordered as ordered
from adapters.database.logical_replication import _range_group_digests as range_group_digests
from adapters.database.logical_replication import _ranges as ranges
from adapters.database.logical_replication import _server_digests as server_digests
from adapters.database.replication_schema import replicated_tables, replication_inventory

SUFFIX = "_v"
TRACK_ROWS = 10_000
MAX_DIRTY_KEYS = 200_000  # per table; beyond this the whole table is recomputed
_MAP_BATCH = 500
_SESSION = (
    "SET datestyle = 'ISO, YMD'",
    "SET intervalstyle = 'postgres'",
    "SET extra_float_digits = 3",
    "SET bytea_output = 'hex'",
    "SET timezone = 'UTC'",
)
ALL = "all"


def _capable(db):
    """None if this server can hold a tracking slot, else the reason."""
    if db.execute("SHOW wal_level").fetchone()[0] != "logical":
        return "wal_level is not logical"
    if not db.execute(
        """SELECT r.rolsuper OR r.rolreplication OR EXISTS(SELECT 1 FROM pg_roles g
           WHERE g.rolname='rds_replication' AND pg_has_role(current_user, g.oid, 'MEMBER'))
           FROM pg_roles r WHERE r.rolname=current_user"""
    ).fetchone()[0]:
        return "role cannot create replication slots"
    if db.execute(
        "SELECT current_setting('max_replication_slots')::int - (SELECT count(*) FROM pg_replication_slots)"
    ).fetchone()[0] < 1:
        return "no free replication slot"
    return None


def _changed_keys(db, slot, publication, guard):
    """Consume the tracking slot: {table: set of key tuples | ALL}."""
    for statement in _SESSION:
        db.execute(statement)
    relations, dirty = {}, {}

    def mark(relation, values):
        if dirty.get(relation.name) is ALL:
            return
        key = tuple(value for column, value in zip(relation.columns, values) if column.key)
        keys = dirty.setdefault(relation.name, set())
        if any(value is None or value is pgoutput.UNCHANGED for value in key) or len(keys) >= MAX_DIRTY_KEYS:
            dirty[relation.name] = ALL
        else:
            keys.add(key)

    db.autocommit = False
    with db.cursor(name="sky_track") as cursor:
        cursor.itersize = 2000
        cursor.execute(
            """SELECT data FROM pg_logical_slot_get_binary_changes(%s, NULL, NULL,
               'proto_version', '1', 'publication_names', %s)""", (slot, publication))
        for count, (data,) in enumerate(cursor):
            if count % 10_000 == 0:
                guard()
            message = pgoutput.decode(data)
            if isinstance(message, pgoutput.Relation):
                relations[message.relid] = message
            elif isinstance(message, pgoutput.Insert):
                mark(relations[message.relid], message.new)
            elif isinstance(message, pgoutput.Update):
                mark(relations[message.relid], message.new)
                if message.old is not None:
                    mark(relations[message.relid], message.old)
            elif isinstance(message, pgoutput.Delete):
                mark(relations[message.relid], message.old)
            elif isinstance(message, pgoutput.Truncate):
                for relid in message.relids:
                    dirty[relations[relid].name] = ALL
    db.commit()  # consuming the slot is part of this transaction
    db.autocommit = True
    return dirty


def _chunk_indexes(db, table, bounds, keys):
    """Index of the [low, high) range each key falls in, by the same row comparison as the hashes."""
    columns = key_columns(db, table)

    def row(prefix):
        return sql.SQL("ROW({})").format(sql.SQL(", ").join(
            ordered(sql.Identifier(f"{prefix}{i}"), collatable) for i, (_, _, collatable) in enumerate(columns)))

    def values(rows):
        return sql.SQL(", ").join(
            sql.SQL("({})").format(sql.SQL(", ").join(
                sql.SQL("CAST({} AS {})").format(sql.Literal(value), sql.SQL(kind))
                for value, (_, kind, _) in zip(item, columns)))
            for item in rows)

    names = [f"c{i}" for i in range(len(columns))]
    found, keys = set(), list(keys)
    for start in range(0, len(keys), _MAP_BATCH):
        query = sql.SQL(
            "SELECT DISTINCT (SELECT count(*) FROM (VALUES {}) AS b({}) WHERE {} <= {}) FROM (VALUES {}) AS k({})"
        ).format(
            values(bounds), sql.SQL(", ").join(sql.Identifier("b" + n) for n in names),
            row("bc"), row("kc"),
            values(keys[start:start + _MAP_BATCH]), sql.SQL(", ").join(sql.Identifier("k" + n) for n in names),
        )
        found.update(index for (index,) in db.execute(query).fetchall())
    return found


class ChangeTracking:
    """Online hashes plus tracking slots for one replication; owned by its barrier."""

    def __init__(self, replication):
        self.replication = replication
        self.slot = replication.name + SUFFIX
        self.target_publication = replication.name + SUFFIX
        self.tables, self.plain, self.chunks, self.parts = [], {}, {}, {}

    # The objects live only between prepare() and the barrier's cleanup.
    def _create(self, src, dst, tables):
        dst.execute(sql.SQL("CREATE PUBLICATION {} FOR TABLE {}").format(
            sql.Identifier(self.target_publication),
            sql.SQL(", ").join(sql.Identifier("public", table) for table in tables)))
        for db in (src, dst):
            db.execute("SELECT pg_create_logical_replication_slot(%s, 'pgoutput')", (self.slot,))

    def remove(self, guard):
        removed = []
        r = self.replication
        for side, connect in (("source", r.source_connect), ("target", r.target_connect)):
            guard()
            with connect() as db:
                db.autocommit = True
                if db.execute("SELECT EXISTS(SELECT 1 FROM pg_replication_slots WHERE slot_name=%s)",
                              (self.slot,)).fetchone()[0]:
                    db.execute("SELECT pg_drop_replication_slot(%s)", (self.slot,))
                    removed.append(f"{side}_tracking_slot")
                if side == "target" and db.execute(
                        "SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname=%s)",
                        (self.target_publication,)).fetchone()[0]:
                    db.execute(sql.SQL("DROP PUBLICATION {}").format(sql.Identifier(self.target_publication)))
                    removed.append("target_tracking_publication")
        return removed

    def prepare(self, guard):
        r = self.replication
        guard()
        with r.source_connect() as src, r.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            reasons = [f"{side}: {reason}" for side, reason in (("source", _capable(src)), ("target", _capable(dst)))
                       if reason]
            if not r.chunking_allowed:
                reasons.append("rollback uses the snapshot copy, which needs unchunked table hashes")
            if reasons:
                return {"verification": "full", "reasons": reasons}
            self.tables = replicated_tables(replication_inventory(src, guard=guard))
            published = {row[0] for row in src.execute(
                "SELECT tablename FROM pg_publication_tables WHERE pubname=%s AND schemaname='public'",
                (r.name,)).fetchall()}
            if published != set(self.tables):
                return {"verification": "full", "reasons": ["publication differs from the schema"]}
            try:
                self._create(src, dst, self.tables)
            except Exception:
                self.remove(lambda: None)
                raise
        try:
            # Hashes strictly after both slots exist: any later change is reported by a slot.
            with r.source_connect() as src, r.target_connect() as dst:
                src.autocommit = dst.autocommit = True
                self.chunks = chunk_plan(src, self.tables, min(r.chunk_rows, TRACK_ROWS), guard, r.max_bytes)
                plain = [table for table in self.tables if table not in self.chunks]
                self.plain, self.parts = self._hash(src, dst, plain,
                                                    {t: ranges(b) for t, b in self.chunks.items()}, guard)
        except Exception:
            self.remove(lambda: None)
            raise
        cached = sum(len(parts) for (side, _), parts in self.parts.items() if side == "source")
        return {"verification": "incremental", "tables": len(self.tables), "chunks": cached}

    def _hash(self, src, dst, plain, chunk_ranges, guard):
        """Both sides concurrently: ({side: {table: digest}}, {(side, table): [(rows, sha), ...]})."""
        r = self.replication
        sides = (("source", r.source_connect), ("target", r.target_connect))
        guard()
        with ThreadPoolExecutor(max_workers=1 + 2 * r.parallel) as pool:
            pending = pool.submit(server_digests, dst, plain, r.max_rows, r.max_bytes, lambda: None)
            work = {
                (side, table): [pool.submit(range_group_digests, connect, table, group)
                                for group in groups(spans, r.parallel)]
                for side, connect in sides
                for table, spans in chunk_ranges.items() if spans
            }
            source = server_digests(src, plain, r.max_rows, r.max_bytes, guard)
            target = pending.result()
            parts = {key: [part for future in futures for part in future.result()] for key, futures in work.items()}
        guard()
        return {"source": source, "target": target}, parts

    def compare(self, src, dst, tables, guard):
        """(source, target) digests after the fence and with nothing applying; None means use the full path."""
        r = self.replication
        if tables != self.tables:
            return None  # a table was added or dropped since the online hash
        dirty = {}
        for side, db in (("source", src), ("target", dst)):
            for table, keys in _changed_keys(db, self.slot, r.name if side == "source" else self.target_publication,
                                             guard).items():
                if keys is ALL or dirty.get(table) is ALL:
                    dirty[table] = ALL
                else:
                    dirty.setdefault(table, set()).update(keys)
        plain = [t for t in self.tables if t not in self.chunks and (
            t in dirty or self.plain["source"][t] != self.plain["target"][t])]
        redo = {}
        for table, bounds in self.chunks.items():
            spans = ranges(bounds)
            if dirty.get(table) is ALL:
                indexes = set(range(len(spans)))
            else:
                indexes = _chunk_indexes(src, table, bounds, dirty.get(table, ()))
                indexes |= {i for i, (a, b) in enumerate(zip(self.parts["source", table], self.parts["target", table]))
                            if a != b}
            redo[table] = sorted(indexes)
        fresh, parts = self._hash(src, dst, plain, {t: [ranges(self.chunks[t])[i] for i in redo[t]]
                                                    for t in self.chunks}, guard)
        for side in ("source", "target"):
            self.plain[side].update(fresh[side])
            for table, indexes in redo.items():
                for index, part in zip(indexes, parts.get((side, table), [])):
                    self.parts[side, table][index] = part
        digests, replicated = {}, {}
        for side, result in (("source", digests), ("target", replicated)):
            result.update(self.plain[side])
            for table in self.chunks:
                rows, digest = combine(self.parts[side, table])
                result[table] = {"rows": rows, "sha256": digest}
        if any(item["rows"] > r.max_rows for item in digests.values()) or (
                sum(item["rows"] for item in digests.values()) > r.max_rows):
            raise ValueError("Replication verification row/byte limit exceeded")
        self.last = {"recomputed_tables": len(plain), "recomputed_chunks": sum(map(len, redo.values())),
                     "cached_chunks": sum(len(self.parts["source", t]) for t in self.chunks)
                     - sum(map(len, redo.values()))}
        return digests, replicated

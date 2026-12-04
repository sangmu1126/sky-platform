"""Continuous PostgreSQL -> PostgreSQL table sync with logical replication.

A separate profile beside the write-pause snapshot transport: the bulk copy and
ongoing changes stream while the source keeps serving writes, so the final
write pause only covers draining what is still in flight.

Scope and rules
- Schema profile from replication_schema (verify-only, wider than the snapshot
  copy's _inventory: defaults, FK/CHECK/UNIQUE, indexes, serial); every table needs
  a primary key, otherwise publishing it would make the *source app's* UPDATE
  and DELETE fail. Target tables must exist with the same schema and be empty.
- Sky owns every replication object it creates: publication, slot and
  subscription share one name ``sky_lr_<16 hex>``. The slot is created from the
  source connection (create_slot=false), so the subscriber never manages it and
  the same steps work within one cluster.
- The subscriber reaches the publisher over verify-full TLS only. Its password
  is stored in the subscriber catalog until teardown; use a dedicated
  replication role and remove the subscription after the barrier.
- barrier() does not fence writes. The caller fences source writes first (for
  example PostgresEnvironmentWriteFence) and passes writes_fenced=True.
  Correctness is decided by per-table digests with the apply worker stopped,
  not by LSN arithmetic alone; sequences are restarted from the source because
  logical replication does not carry them.
- cleanup() is idempotent and must run on any failure: a forgotten slot retains
  WAL on the source until its disk fills.
"""

from __future__ import annotations

import hashlib
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from psycopg import sql
from psycopg.conninfo import make_conninfo

from adapters.database.replication_schema import (
    owned_sequence_positions,
    replicated_tables,
    replication_inventory,
    restart_owned_sequences,
)

NAME = re.compile(r"sky_lr_[a-f0-9]{16}\Z")
MIN_MAJOR = 15


def _server_digests(db, tables, max_rows, max_bytes, guard, boundaries=None):
    """promotion_copy._digest computed inside PostgreSQL (rows never leave the server).

    Same value as _digest under the refresh session settings: UTF-8 row_to_json
    text sorted bytewise (= Python code-point order), each prefixed with its
    8-byte big-endian length (int8send), then SHA-256. Equal values let a drained
    replication baseline feed the existing snapshot reverse-recovery path.
    Tables listed in ``boundaries`` are hashed per primary-key chunk instead
    (memory bounded by one chunk; not _digest-compatible, see _chunked_digest).
    """
    boundaries = boundaries or {}
    result = {}
    with db.transaction():
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        db.execute("SET LOCAL datestyle='ISO, YMD'")
        # One chunk (<= chunk_rows rows) sorts in memory instead of spilling to disk.
        db.execute("SET LOCAL work_mem = '64MB'")
        for table in tables:
            guard()
            name = sql.Identifier("public", table)
            if table in boundaries:
                count, digest = _chunked_digest(db, table, boundaries[table], guard)
                if count > max_rows:
                    raise ValueError("Replication verification row/byte limit exceeded")
                result[table] = {"rows": count, "sha256": digest}
                continue
            count, size = db.execute(sql.SQL(
                "SELECT count(*), COALESCE(sum(octet_length(row_to_json(t)::text)), 0) FROM {} t"
            ).format(name)).fetchone()
            if count > max_rows or size > max_bytes:
                raise ValueError("Replication verification row/byte limit exceeded")
            digest = db.execute(sql.SQL(
                "SELECT encode(sha256(COALESCE(string_agg(int8send(octet_length(b)::bigint) || b, ''::bytea "
                "ORDER BY b), ''::bytea)), 'hex') "
                "FROM (SELECT convert_to(row_to_json(t)::text, 'UTF8') AS b FROM {} t) AS s"
            ).format(name)).fetchone()[0]
            result[table] = {"rows": count, "sha256": digest}
    return result


def _chunk_plan(db, tables, chunk_rows, guard, max_bytes=None):
    """Split points for tables with more than chunk_rows rows (exact count: an estimate could
    move a small table off the _digest-compatible format)."""
    plan = {}
    with db.transaction():
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        db.execute("SET LOCAL datestyle='ISO, YMD'")
        db.execute("SET LOCAL work_mem = '64MB'")
        for table in tables:
            guard()
            name = sql.Identifier("public", table)
            rows, size = db.execute(sql.SQL("SELECT count(*), pg_table_size(%s::regclass) FROM {}").format(name),
                                    (name.as_string(db),)).fetchone()
            # Large in rows or in bytes: the unchunked digest is bounded by max_bytes in one value.
            if rows > chunk_rows or (max_bytes is not None and size > max_bytes):
                plan[table] = _boundaries(db, table, chunk_rows)
    return plan


# Tables above this are verified in primary-key chunks. Equal to the default row limit,
# so every table the snapshot path can recover keeps its _digest-compatible hash.
CHUNK_ROWS = 100_000


def _key_columns(db, table):
    """[(column, type, collatable)] of the primary key, in key order."""
    rows = db.execute(
        """SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attcollation <> 0 FROM pg_index i
           JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum = ANY(i.indkey)
           WHERE i.indrelid=%s::regclass AND i.indisprimary
           ORDER BY array_position(i.indkey::int2[], a.attnum)""",
        (sql.Identifier("public", table).as_string(db),),
    ).fetchall()
    if not rows:
        raise ValueError(f"{table}: primary key required for chunked verification")
    return rows


def _ordered(expression, collatable):
    # Bytewise order for text keys: both servers place every row in the same chunk
    # even if their locale libraries sort differently.
    return sql.SQL('{} COLLATE "C"').format(expression) if collatable else expression


def _boundaries(db, table, chunk_rows):
    """Every chunk_rows-th primary key as text, from one ordered scan of the source."""
    columns = _key_columns(db, table)
    order = sql.SQL(", ").join(_ordered(sql.Identifier(name), collatable) for name, _, collatable in columns)
    keys = sql.SQL(", ").join(
        sql.SQL("{}::text AS {}").format(sql.Identifier(name), sql.Identifier(f"sky_k{i}"))
        for i, (name, _, _) in enumerate(columns)
    )
    rows = db.execute(sql.SQL(
        "SELECT {} FROM (SELECT {}, row_number() OVER (ORDER BY {}) AS sky_n FROM {}) AS s "
        "WHERE sky_n % {} = 1 AND sky_n > 1 ORDER BY sky_n"
    ).format(
        sql.SQL(", ").join(sql.Identifier(f"sky_k{i}") for i in range(len(columns))),
        keys, order, sql.Identifier("public", table), sql.Literal(chunk_rows),
    )).fetchall()
    return [list(row) for row in rows]


def _range_digest(db, table, columns, low, high):
    """(rows, digest) of one primary-key range [low, high); rows length-prefixed in key order."""
    row_key = sql.SQL("ROW({})").format(
        sql.SQL(", ").join(_ordered(sql.Identifier(name), collatable) for name, _, collatable in columns))

    def bound(values):
        return sql.SQL("ROW({})").format(sql.SQL(", ").join(
            _ordered(sql.SQL("CAST({} AS {})").format(sql.Literal(value), sql.SQL(kind)), collatable)
            for value, (_, kind, collatable) in zip(values, columns)))

    conditions = [sql.SQL("{} >= {}").format(row_key, bound(low))] if low is not None else []
    if high is not None:
        conditions.append(sql.SQL("{} < {}").format(row_key, bound(high)))
    where = sql.SQL(" WHERE ") + sql.SQL(" AND ").join(conditions) if conditions else sql.SQL("")
    # Rows are unique by primary key, so key order (bytewise for text) is deterministic on
    # both servers and comes from the key index instead of a sort of every row's text.
    count, digest = db.execute(sql.SQL(
        "SELECT count(*), encode(sha256(COALESCE(string_agg(int8send(octet_length(b)::bigint) || b, "
        "''::bytea ORDER BY {}), ''::bytea)), 'hex') "
        "FROM (SELECT convert_to(row_to_json(t)::text, 'UTF8') AS b, {} FROM {} t{}) AS s"
    ).format(
        sql.SQL(", ").join(
            _ordered(sql.Identifier(f"sky_k{i}"), collatable) for i, (_, _, collatable) in enumerate(columns)),
        sql.SQL(", ").join(
            sql.SQL("t.{} AS {}").format(sql.Identifier(name), sql.Identifier(f"sky_k{i}"))
            for i, (name, _, _) in enumerate(columns)),
        sql.Identifier("public", table), where,
    )).fetchone()
    return count, digest


def _ranges(boundaries):
    edges = [None, *boundaries, None]
    return list(zip(edges, edges[1:]))


def _combine(parts):
    """SHA-256 over per-range hashes in key order (not _digest-compatible; above chunk_rows only)."""
    overall = hashlib.sha256(b"sky-chunked-v1")
    for _, digest in parts:
        overall.update(bytes.fromhex(digest))
    return sum(count for count, _ in parts), overall.hexdigest()


def _chunked_digest(db, table, boundaries, guard):
    columns = _key_columns(db, table)
    parts = []
    for low, high in _ranges(boundaries):
        guard()
        parts.append(_range_digest(db, table, columns, low, high))
    return _combine(parts)


def _range_group_digests(connect, table, ranges):
    """One worker connection: digests of a contiguous group of key ranges."""
    with connect() as db:
        db.autocommit = True
        with db.transaction():
            db.execute("SET LOCAL TIME ZONE 'UTC'")
            db.execute("SET LOCAL datestyle='ISO, YMD'")
            db.execute("SET LOCAL work_mem = '64MB'")
            columns = _key_columns(db, table)
            return [_range_digest(db, table, columns, low, high) for low, high in ranges]


def _groups(items, count):
    size = -(-len(items) // count)
    return [items[i:i + size] for i in range(0, len(items), size)]


@dataclass(frozen=True)
class PublisherConnection:
    """How the *subscriber server* reaches the publisher (not the worker's route).

    Exactly one credential source. ``passfile`` (a libpq password file on the
    subscriber server, readable by its postgres OS user) keeps the password out of
    the subscription catalog and out of server logs; a failed CREATE SUBSCRIPTION
    statement is logged with its connection string under the default
    log_min_error_statement. Use ``password`` only where no server file is possible
    (for example an RDS subscriber), and keep the target server's logs restricted.
    """

    host: str
    port: int
    dbname: str
    user: str
    password: str | None
    sslrootcert: str  # CA file path on the subscriber server
    passfile: str | None = None

    def __post_init__(self):
        if not all(isinstance(v, str) and v and v.strip() == v for v in (self.host, self.dbname, self.user)):
            raise ValueError("Explicit publisher host, database and role required")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Explicit bounded publisher port required")
        has_password = isinstance(self.password, str) and bool(self.password)
        has_passfile = isinstance(self.passfile, str) and self.passfile.startswith("/")
        if has_password == has_passfile or (self.password is not None and not has_password) or (
            self.passfile is not None and not has_passfile
        ):
            raise ValueError("Exactly one of a dedicated role password or an absolute server passfile required")
        if not isinstance(self.sslrootcert, str) or not self.sslrootcert.startswith("/"):
            raise ValueError("Absolute CA path on the subscriber server required")

    def conninfo(self, application_name: str) -> str:
        credential = {"passfile": self.passfile} if self.passfile else {"password": self.password}
        return make_conninfo(
            host=self.host, port=str(self.port), dbname=self.dbname, user=self.user,
            sslmode="verify-full", sslrootcert=self.sslrootcert,
            application_name=application_name, connect_timeout="10", **credential,
        )

    def __repr__(self):  # never print the password
        return f"PublisherConnection(host={self.host!r}, port={self.port}, dbname={self.dbname!r})"


class PostgresLogicalReplication:
    relay = False  # True: the Sky worker applies changes (logical_relay), no subscription

    def __init__(self, source_connect, target_connect, *, name, publisher, clock=time.monotonic,
                 sleep=time.sleep, max_rows=100000, max_bytes=64 * 1024 * 1024, chunk_rows=CHUNK_ROWS,
                 parallel=4):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("Owned replication name sky_lr_<16 hex> required")
        if not self.relay and not isinstance(publisher, PublisherConnection):
            raise TypeError("Typed publisher connection required")
        self.source_connect, self.target_connect = source_connect, target_connect
        self.name, self.publisher = name, publisher
        self.clock, self.sleep = clock, sleep
        self.max_rows, self.max_bytes = max_rows, max_bytes
        if type(chunk_rows) is not int or chunk_rows < 1:
            raise ValueError("Positive verification chunk size required")
        self.chunk_rows = chunk_rows
        if type(parallel) is not int or not 1 <= parallel <= 16:
            raise ValueError("Bounded verification parallelism required")
        self.parallel = parallel
        # A transport without a reverse follow sets this False: its recovery is the snapshot
        # refresh, which can only compare _digest-compatible (unchunked) table hashes.
        self.chunking_allowed = True
        self.tracking = None  # incremental_verification.ChangeTracking between prepare and barrier

    # ---------- read-only checks ----------
    def _source_facts(self, db):
        major = int(db.execute("SELECT current_setting('server_version_num')").fetchone()[0]) // 10000
        wal_level = db.execute("SHOW wal_level").fetchone()[0]
        can_replicate = db.execute(
            """SELECT r.rolsuper OR r.rolreplication OR EXISTS(SELECT 1 FROM pg_roles g
               WHERE g.rolname='rds_replication' AND pg_has_role(current_user, g.oid, 'MEMBER'))
               FROM pg_roles r WHERE r.rolname=current_user"""
        ).fetchone()[0]
        free_slots = db.execute(
            "SELECT current_setting('max_replication_slots')::int - (SELECT count(*) FROM pg_replication_slots)"
        ).fetchone()[0]
        wal_keep_limit = db.execute("SHOW max_slot_wal_keep_size").fetchone()[0]
        existing = db.execute(
            """SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname=%s)
               OR EXISTS(SELECT 1 FROM pg_replication_slots WHERE slot_name=%s)""",
            (self.name, self.name),
        ).fetchone()[0]
        return major, wal_level, can_replicate, free_slots, existing, wal_keep_limit

    def _target_facts(self, db):
        major = int(db.execute("SELECT current_setting('server_version_num')").fetchone()[0]) // 10000
        can_subscribe = db.execute(
            """SELECT r.rolsuper OR EXISTS(SELECT 1 FROM pg_roles g
               WHERE g.rolname='pg_create_subscription' AND pg_has_role(current_user, g.oid, 'MEMBER'))
               FROM pg_roles r WHERE r.rolname=current_user"""
        ).fetchone()[0]
        existing = db.execute("SELECT EXISTS(SELECT 1 FROM pg_subscription WHERE subname=%s)",
                              (self.name,)).fetchone()[0]
        return major, can_subscribe, existing

    def _subscriber_problems(self, src, dst, source_tables, can_subscribe):
        """Checks for the native subscription path; the relay replaces them with its own."""
        problems = [] if can_subscribe else ["target role needs pg_create_subscription"]
        # The subscriber authenticates as the dedicated publisher.user, not as Sky's role.
        role = src.execute(
            """SELECT r.rolcanlogin, r.rolsuper OR r.rolreplication OR EXISTS(SELECT 1 FROM pg_roles g
               WHERE g.rolname='rds_replication' AND pg_has_role(r.oid, g.oid, 'MEMBER')),
               has_database_privilege(r.oid, current_database(), 'CONNECT'),
               has_schema_privilege(r.oid, 'public', 'USAGE')
               FROM pg_roles r WHERE r.rolname=%s""", (self.publisher.user,)).fetchone()
        if role is None or not all(role):
            problems.append("subscription role needs LOGIN, REPLICATION, CONNECT and schema USAGE on the source")
        elif source_tables:
            unreadable = [t for t in replicated_tables(source_tables) if not src.execute(
                "SELECT has_table_privilege(%s, %s, 'SELECT')",
                (self.publisher.user, sql.Identifier("public", t).as_string(src))).fetchone()[0]]
            if unreadable:
                problems.append("subscription role cannot SELECT: " + ", ".join(unreadable))
        return problems

    def _check(self, src, dst, guard, *, require_empty=True):
        problems = []
        s_major, wal_level, can_replicate, free_slots, s_existing, wal_keep_limit = self._source_facts(src)
        t_major, can_subscribe, t_existing = self._target_facts(dst)
        if min(s_major, t_major) < MIN_MAJOR:
            problems.append(f"PostgreSQL {MIN_MAJOR}+ required on both sides")
        if wal_level != "logical":
            problems.append("source wal_level must be logical (RDS: rds.logical_replication=1 and reboot)")
        if not can_replicate:
            problems.append("source role needs REPLICATION (RDS: rds_replication)")
        if free_slots < 1:
            problems.append("source has no free replication slot")
        if s_existing or t_existing:
            problems.append("replication objects with this name already exist; run cleanup")
        guard()
        source_tables = replication_inventory(src, guard=guard)
        target_tables = replication_inventory(dst, guard=guard)
        problems += self._subscriber_problems(src, dst, source_tables, can_subscribe)
        if source_tables != target_tables:
            problems.append("target schema differs from source")
        names = replicated_tables(source_tables)
        if not names:
            problems.append("no tables to replicate")
        keyless = [table[0] for table in source_tables if table[2] == []]
        if keyless:
            # Publishing them would make UPDATE/DELETE on the live source fail.
            problems.append("tables without primary key: " + ", ".join(keyless))
        identity = src.execute(
            """SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname='public' AND c.relkind='r' AND c.relreplident NOT IN ('d','f')"""
        ).fetchall()
        if identity:
            problems.append("unsupported replica identity: " + ", ".join(r[0] for r in identity))
        if names:
            total = sum(
                src.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier("public", t))).fetchone()[0]
                for t in names
            )
            if total > self.max_rows:
                problems.append(f"{total} rows exceed the registered limit of {self.max_rows}")
        if require_empty and source_tables == target_tables:
            for table in names:
                guard()
                if dst.execute(sql.SQL("SELECT EXISTS(SELECT 1 FROM {})").format(
                        sql.Identifier("public", table))).fetchone()[0]:
                    problems.append(f"target table {table} is not empty")
        if problems:
            raise ValueError("Logical replication preflight failed: " + "; ".join(problems))
        warnings = []
        if wal_keep_limit in {"-1", "-1MB"}:
            warnings.append(
                "source max_slot_wal_keep_size is unlimited: a stalled subscriber can fill the source disk; "
                "watch health() or set a limit"
            )
        return {"tables": names, "source_major": s_major, "target_major": t_major, "warnings": warnings}

    def preflight(self, *, guard):
        guard()
        with self.source_connect() as src, self.target_connect() as dst:
            src.read_only = dst.read_only = True
            report = self._check(src, dst, guard)
        return {**report, "name": self.name, "mutation": False}

    # ---------- effects ----------
    def start(self, *, guard, copy_data=True):
        """Begin streaming. copy_data=False follows an already identical, fenced target.

        Follow mode is only for the instant after a verified barrier (both sides
        fenced and equal): the slot is created there, so no change can fall between.
        """
        if type(copy_data) is not bool:
            raise ValueError("Explicit initial copy mode required")
        guard()
        # Check outside the cleanup scope: if objects with this name already exist (a running
        # follow, another attempt), refusing must never remove them.
        with self.source_connect() as src, self.target_connect() as dst:
            src.read_only = dst.read_only = True
            report = self._check(src, dst, guard, require_empty=copy_data)
        created = []  # only objects this call created are removed on failure
        try:
            with self.source_connect() as src, self.target_connect() as dst:
                # Publication/slot/subscription DDL cannot run inside a transaction block.
                src.autocommit = dst.autocommit = True
                tables = sql.SQL(", ").join(sql.Identifier("public", t) for t in report["tables"])
                guard()
                src.execute(sql.SQL("CREATE PUBLICATION {} FOR TABLE {}").format(sql.Identifier(self.name), tables))
                created.append("publication")
                # Server-clock start time on an owned object: health() reports the stream's age.
                started = src.execute("SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')").fetchone()[0]
                src.execute(sql.SQL("COMMENT ON PUBLICATION {} IS {}").format(
                    sql.Identifier(self.name),
                    sql.Literal(f"sky-lr-v1 started={started} mode={'copy' if copy_data else 'follow'}")))
                guard()
                src.execute("SELECT pg_create_logical_replication_slot(%s, 'pgoutput')", (self.name,))
                created.append("slot")
                guard()
                dst.execute(sql.SQL(
                    "CREATE SUBSCRIPTION {} CONNECTION {} PUBLICATION {} "
                    "WITH (create_slot = false, slot_name = {}, copy_data = {}, enabled = true)"
                ).format(sql.Identifier(self.name), sql.Literal(self.publisher.conninfo(self.name)),
                         sql.Identifier(self.name), sql.Literal(self.name), sql.SQL("true" if copy_data else "false")))
                created.append("subscription")
        except Exception as failure:
            if created:
                try:
                    self.cleanup(guard=lambda: None, only=set(created))
                except Exception as cleanup_error:  # keep the original cause; report the leftover risk
                    failure.add_note(f"Replication cleanup also failed: {type(cleanup_error).__name__}")
            raise
        return {"started": True, "name": self.name, "tables": report["tables"], "copy_data": copy_data,
                "routing_changed": False}

    def adopt_schema_change(self, *, guard, timeout=120.0):
        """Continue streaming after the same DDL was applied to both sides (target first).

        Logical replication does not carry DDL. Proves both schemas are identical again,
        adds new tables to the publication and refreshes the subscription so they get an
        initial copy (their target tables must be empty). Dropped tables leave the
        publication with the table itself.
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
                    raise ValueError(f"New target table {table} must be empty for its initial copy")
            if added:
                guard()
                src.execute(sql.SQL("ALTER PUBLICATION {} ADD TABLE {}").format(
                    sql.Identifier(self.name),
                    sql.SQL(", ").join(sql.Identifier("public", table) for table in added)))
                guard()
                dst.execute(sql.SQL("ALTER SUBSCRIPTION {} REFRESH PUBLICATION WITH (copy_data = true)").format(
                    sql.Identifier(self.name)))
        state = self.wait_ready(guard=guard, timeout=timeout)
        return {"tables": tables, "added": added, "ready": state["ready"]}

    def status(self, *, guard):
        guard()
        with self.source_connect() as src, self.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            tables = dict(dst.execute(
                """SELECT c.relname, r.srsubstate FROM pg_subscription_rel r
                   JOIN pg_subscription s ON s.oid=r.srsubid JOIN pg_class c ON c.oid=r.srrelid
                   WHERE s.subname=%s ORDER BY c.relname""", (self.name,)).fetchall())
            workers = dst.execute(
                "SELECT count(pid) FROM pg_stat_subscription WHERE subname=%s", (self.name,)
            ).fetchone()[0]
            slot = src.execute(
                """SELECT active, pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint
                   FROM pg_replication_slots WHERE slot_name=%s""", (self.name,)).fetchone()
        return {"tables": tables, "ready": bool(tables) and set(tables.values()) == {"r"},
                "apply_workers": workers, "slot_active": bool(slot and slot[0]),
                "lag_bytes": slot[1] if slot else None}

    def health(self, *, guard, max_retained_bytes=1024**3):
        """Read-only slot risk: WAL the source keeps for this subscriber and whether it is consumed.

        Never drops or alters anything. A missing slot is reported, not recreated.
        """
        guard()
        with self.source_connect() as src:
            src.read_only = True
            row = src.execute(
                """SELECT active, wal_status,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint,
                   safe_wal_size,
                   (SELECT extract(epoch FROM now() - substring(obj_description(p.oid, 'pg_publication')
                           FROM 'started=([0-9TZ:-]+)')::timestamptz)::bigint
                    FROM pg_publication p WHERE p.pubname=%s),
                   (SELECT substring(obj_description(p.oid, 'pg_publication') FROM 'mode=([a-z]+)')
                    FROM pg_publication p WHERE p.pubname=%s)
                   FROM pg_replication_slots WHERE slot_name=%s""", (self.name, self.name, self.name)).fetchone()
        if row is None:
            return {"name": self.name, "slot": False, "risk": "none", "reasons": []}
        active, wal_status, retained, lag, safe, age, mode = row
        reasons = []
        if not active and not self.relay:  # a relay slot is only active while a pump runs
            reasons.append("subscriber not connected; source keeps WAL for it")
        if wal_status in {"unreserved", "lost"}:
            reasons.append(f"slot wal_status={wal_status}: required WAL may be removed")
        if retained is not None and retained > max_retained_bytes:
            reasons.append(f"slot retains {retained} bytes of WAL")
        risk = "critical" if wal_status in {"unreserved", "lost"} else "warning" if reasons else "ok"
        return {"name": self.name, "slot": True, "active": active, "wal_status": wal_status,
                "retained_bytes": retained, "lag_bytes": lag, "safe_wal_size": safe,
                "age_seconds": age, "mode": mode, "risk": risk, "reasons": reasons}

    def wait_ready(self, *, guard, timeout=120.0, interval=0.25):
        deadline = self.clock() + timeout
        while True:
            state = self.status(guard=guard)
            if state["ready"]:
                return state
            if self.clock() >= deadline:
                raise TimeoutError("Initial table synchronization did not finish")
            self.sleep(interval)

    def prepare_verification(self, *, guard):
        """Online, before the fence: track changes and hash once, so the barrier hashes only what changed.

        Falls back to the full comparison (and says why) when either server cannot hold a
        tracking slot. The tracking objects are removed by cleanup().
        """
        from adapters.database.incremental_verification import ChangeTracking

        if self.tracking is not None:
            self.tracking.remove(guard)
            self.tracking = None
        tracking = ChangeTracking(self)
        report = tracking.prepare(guard)
        if report["verification"] == "incremental":
            self.tracking = tracking
        return report

    def _plan(self, src, tables, guard):
        if self.tracking is not None:
            return self.tracking.chunks  # fixed online; rows added since fall into a range by key
        return _chunk_plan(src, tables, self.chunk_rows, guard, self.max_bytes if self.chunking_allowed else None)

    def _compare(self, src, dst, tables, chunks, guard):
        """(source, target) table digests with nothing applying on the target."""
        if self.tracking is not None:
            result = self.tracking.compare(src, dst, tables, guard)
            if result is not None:
                return result
            chunks = _chunk_plan(src, tables, self.chunk_rows, guard,
                                 self.max_bytes if self.chunking_allowed else None)
        # Both servers hash concurrently; the pause is max(source, target), not the sum.
        # The caller's guard may own a state-DB connection, so only this thread calls it.
        guard()
        plain = [table for table in tables if table not in chunks]
        sides = (("source", self.source_connect), ("target", self.target_connect))
        with ThreadPoolExecutor(max_workers=1 + 2 * self.parallel) as pool:
            pending = pool.submit(_server_digests, dst, plain, self.max_rows, self.max_bytes, lambda: None)
            # Large tables: contiguous key-range groups on extra connections per side.
            work = {
                (side, table): [
                    pool.submit(_range_group_digests, connect, table, group)
                    for group in _groups(_ranges(bounds), self.parallel)
                ]
                for side, connect in sides
                for table, bounds in chunks.items()
            }
            digests = _server_digests(src, plain, self.max_rows, self.max_bytes, guard)
            replicated = pending.result()
            for (side, table), futures in work.items():
                guard()
                rows, digest = _combine([part for future in futures for part in future.result()])
                if rows > self.max_rows:
                    raise ValueError("Replication verification row/byte limit exceeded")
                (digests if side == "source" else replicated)[table] = {"rows": rows, "sha256": digest}
        guard()
        if sum(item["rows"] for item in digests.values()) > self.max_rows:
            raise ValueError("Replication verification row/byte limit exceeded")
        return digests, replicated

    def barrier(self, *, guard, writes_fenced, timeout=60.0, interval=0.1, catch_up=2.0):
        """Drain, verify and remove replication after the caller fenced source writes.

        Correctness: with the apply worker stopped, source and target digests must
        match. The LSN wait only avoids comparing too early. When the source is idle
        after the fence, the subscriber confirms non-replicated WAL (the fence's own
        catalog changes) only on its next keepalive, so waiting for the LSN alone
        could stall the pause for ~30 s. Instead: wait briefly, compare, and if the
        tables differ while the LSN is still unconfirmed, resume applying and retry.
        A mismatch after the LSN is confirmed is a real divergence and fails.
        """
        if writes_fenced is not True:
            raise ValueError("Fence source writes before the replication barrier")
        started = self.clock()
        deadline = started + timeout
        name = sql.Identifier(self.name)
        guard()
        with self.source_connect() as src, self.target_connect() as dst:
            src.autocommit = dst.autocommit = True
            barrier_lsn = src.execute("SELECT pg_current_wal_lsn()::text").fetchone()[0]
            tables = replicated_tables(replication_inventory(src, guard=guard))
            # Writes are fenced, so split points chosen now are stable for every attempt.
            chunks = self._plan(src, tables, guard)
            if chunks and not self.chunking_allowed:
                # Grew past the snapshot-recoverable size after check_recoverable(): a chunked
                # digest would make rollback impossible. Refuse rather than cut over.
                raise ValueError("Tables grew beyond snapshot rollback limits during the stream: "
                                 + ", ".join(sorted(chunks)) + "; register a follow")
            attempts, confirmed, caught_up = 0, False, None

            def lsn_confirmed():
                row = src.execute(
                    "SELECT confirmed_flush_lsn >= %s::pg_lsn FROM pg_replication_slots WHERE slot_name=%s",
                    (barrier_lsn, self.name),
                ).fetchone()
                if row is None:
                    raise ValueError("Owned replication slot disappeared")
                return row[0]

            while True:
                attempts += 1
                wait_until = min(deadline, self.clock() + catch_up * attempts)
                while True:
                    guard()
                    confirmed = lsn_confirmed()
                    if confirmed or self.clock() >= wait_until:
                        break
                    self.sleep(interval)
                caught_up = caught_up or self.clock()
                # Stop applying before comparing, so a late change cannot land after the check.
                guard()
                dst.execute(sql.SQL("ALTER SUBSCRIPTION {} DISABLE").format(name))
                stop_deadline = self.clock() + 10.0
                while dst.execute("SELECT count(pid) FROM pg_stat_subscription WHERE subname=%s",
                                  (self.name,)).fetchone()[0]:
                    if self.clock() >= stop_deadline:
                        raise TimeoutError("Subscription apply worker did not stop")
                    self.sleep(min(interval, 0.02))
                stopped = self.clock()
                digests, replicated = self._compare(src, dst, tables, chunks, guard)
                differing = [table for table in tables if replicated[table] != digests[table]]
                if not differing:
                    break
                if confirmed or self.clock() >= deadline:
                    raise ValueError(
                        f"Replicated table {differing[0]} differs after drain; subscription left disabled")
                # Not yet drained: resume applying and wait longer before the next comparison.
                dst.execute(sql.SQL("ALTER SUBSCRIPTION {} ENABLE").format(name))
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
            "lsn_confirmed": confirmed, "tables": digests, "sequences": sequences,
            "write_pause_seconds": round(verified - started, 3),
            "catch_up_seconds": round(caught_up - started, 3),
            "phases": {"catch_up": round(caught_up - started, 3), "stop_apply": round(stopped - caught_up, 3),
                       "verify": round(compared - stopped, 3), "sequences": round(verified - compared, 3),
                       "attempts": attempts, "verification": verification},
            "replication_removed": removed, "routing_changed": False,
        }

    def _verification(self):
        last = getattr(self.tracking, "last", None)
        return {"mode": "incremental", **last} if last else {"mode": "full"}

    def _remove_tracking(self, guard):
        from adapters.database.incremental_verification import ChangeTracking

        # Also after a restart: the tracking objects are found by name, not by memory.
        removed = (self.tracking or ChangeTracking(self)).remove(guard)
        self.tracking = None
        return removed

    def cleanup(self, *, guard, timeout=30.0, interval=0.1, only=None):
        """Remove owned subscription, slot and publication; safe to repeat.

        only: restrict to object kinds a failed start() itself created.
        """
        kinds = {"subscription", "slot", "publication"} if only is None else set(only)
        if only is None:  # tracking objects are reported by the barrier, not as replication objects
            self._remove_tracking(guard)
        removed = []
        guard()
        with self.target_connect() as dst:
            dst.autocommit = True
            if "subscription" in kinds and dst.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_subscription WHERE subname=%s)", (self.name,)).fetchone()[0]:
                name = sql.Identifier(self.name)
                dst.execute(sql.SQL("ALTER SUBSCRIPTION {} DISABLE").format(name))
                dst.execute(sql.SQL("ALTER SUBSCRIPTION {} SET (slot_name = NONE)").format(name))
                dst.execute(sql.SQL("DROP SUBSCRIPTION {}").format(name))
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
                    raise TimeoutError("Replication slot still active; it retains source WAL")
                self.sleep(interval)
            if "publication" in kinds and src.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname=%s)", (self.name,)).fetchone()[0]:
                src.execute(sql.SQL("DROP PUBLICATION {}").format(sql.Identifier(self.name)))
                removed.append("publication")
        return removed

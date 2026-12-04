"""Schema profile for logical-replication transfers: verify, never create.

The snapshot path (promotion_copy._inventory) copies tables itself and therefore
accepts only a narrow profile. Logical replication applies row changes into a
target whose schema the app's migrations already created, so here Sky only
proves both schemas are identical, from the catalog:

- tables in ``public`` with a primary key; built-in column types (any typmod),
  defaults, CHECK/UNIQUE/FOREIGN KEY constraints within ``public``, secondary
  indexes, identity and serial (column-owned) sequences, plain views;
- rejected: user-defined types/domains, user triggers, rules, row security,
  partitioned/unlogged/foreign tables, materialized views, standalone
  sequences, functions in ``public``, extensions other than plpgsql, other
  application schemas. The subscriber's apply worker runs with
  session_replication_role=replica, so FK order is not an issue there.

Sequences are not carried by logical replication; owned_sequence_positions /
restart_owned_sequences move them in the barrier (identity and serial alike).
"""

from __future__ import annotations

import hashlib
import json

from psycopg import sql

from adapters.database.promotion_copy import _inventory

_FIRST_USER_OID = 16384


def _check(guard):
    if guard is not None:
        guard()


def replication_inventory(connection, *, guard=None):
    """[(table, fingerprint, primary_key_columns)] or ValueError for unsupported objects."""
    _check(guard)
    objects = connection.execute(
        """SELECT c.oid, c.relname, c.relkind, c.relpersistence, c.relrowsecurity
           FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE n.nspname='public' AND c.relkind NOT IN ('i') ORDER BY c.relname"""
    ).fetchall()
    owned = {
        row[0]
        for row in connection.execute(
            """SELECT d.objid FROM pg_depend d JOIN pg_class s ON s.oid=d.objid AND s.relkind='S'
               WHERE d.classid='pg_class'::regclass AND d.refclassid='pg_class'::regclass
               AND d.refobjsubid > 0 AND d.deptype IN ('a','i')"""
        ).fetchall()
    }
    unsupported = [
        name
        for oid, name, kind, persistence, rls in objects
        if not (kind in {"r", "v"} or (kind == "S" and oid in owned)) or persistence != "p" or rls
    ]
    if unsupported:
        raise ValueError("Unsupported relation for replication: " + ", ".join(sorted(unsupported)))
    _check(guard)
    if connection.execute(
        """SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('public','information_schema')
               AND nspname NOT LIKE 'pg_%')
           OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')
           OR EXISTS(SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
               JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND NOT t.tgisinternal)
           OR EXISTS(SELECT 1 FROM pg_rewrite r JOIN pg_class c ON c.oid=r.ev_class
               JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind<>'v')
           OR EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
               JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')
           OR EXISTS(SELECT 1 FROM pg_extension WHERE extname<>'plpgsql')
           OR EXISTS(SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace
               WHERE n.nspname='public' AND t.typtype IN ('d','e','r','m'))"""
    ).fetchone()[0]:
        raise ValueError("Unsupported schema, routine, trigger, rule, inheritance, extension or type")
    tables = []
    for oid, name, kind, _, _ in objects:
        if kind != "r":
            continue
        _check(guard)
        columns = connection.execute(
            """SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
                      pg_get_expr(d.adbin, d.adrelid), a.attidentity, a.attgenerated,
                      COALESCE(co.collname, ''), a.atttypid < %s
               FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
               LEFT JOIN pg_collation co ON co.oid=a.attcollation
               WHERE a.attrelid=%s AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum""",
            (_FIRST_USER_OID, oid),
        ).fetchall()
        if not columns or not all(row[7] for row in columns):
            raise ValueError(f"{name}: only built-in column types are supported")
        constraints = connection.execute(
            """SELECT c.conname, c.contype, pg_get_constraintdef(c.oid, true),
                      c.confrelid = 0 OR rn.nspname = 'public'
               FROM pg_constraint c LEFT JOIN pg_class r ON r.oid=c.confrelid
               LEFT JOIN pg_namespace rn ON rn.oid=r.relnamespace
               WHERE c.conrelid=%s ORDER BY c.conname""",
            (oid,),
        ).fetchall()
        if any(kind not in {"p", "u", "c", "f"} or not local for _, kind, _, local in constraints):
            raise ValueError(f"{name}: unsupported constraint")
        primary = connection.execute(
            """SELECT a.attname FROM pg_index i JOIN pg_attribute a
               ON a.attrelid=i.indrelid AND a.attnum = ANY(i.indkey)
               WHERE i.indrelid=%s AND i.indisprimary ORDER BY array_position(i.indkey::int2[], a.attnum)""",
            (oid,),
        ).fetchall()
        indexes = connection.execute(
            "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid=%s ORDER BY 1", (oid,)
        ).fetchall()
        tables.append(
            (
                name,
                {
                    "columns": [list(row[:7]) for row in columns],
                    "constraints": [list(row[:3]) for row in constraints],
                    "indexes": [row[0] for row in indexes],
                },
                [row[0] for row in primary],
            )
        )
    views = connection.execute(
        """SELECT c.relname, pg_get_viewdef(c.oid, true) FROM pg_class c
           JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='v'
           ORDER BY c.relname"""
    ).fetchall()
    tables.extend((name, {"view": definition}, None) for name, definition in views)
    return tables


def replicated_tables(inventory):
    return [name for name, _, primary in inventory if primary is not None]


def schema_digest(connection):
    """Same hash as the snapshot path when its profile applies, so its reverse recovery still works."""
    try:
        tables = _inventory(connection)
    except ValueError:
        return hashlib.sha256(
            json.dumps(["replication-v1", replication_inventory(connection)], sort_keys=True).encode()
        ).hexdigest()
    return hashlib.sha256(json.dumps(tables, sort_keys=True).encode()).hexdigest()


def owned_sequence_positions(connection):
    """Next value of every identity/serial sequence, as {"table","column","next_value"}."""
    rows = connection.execute(
        """SELECT t.relname, a.attname, s.relname, q.seqincrement, q.seqmax
           FROM pg_depend d JOIN pg_class s ON s.oid=d.objid AND s.relkind='S'
           JOIN pg_class t ON t.oid=d.refobjid JOIN pg_namespace tn ON tn.oid=t.relnamespace
           JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=d.refobjsubid
           JOIN pg_namespace sn ON sn.oid=s.relnamespace JOIN pg_sequence q ON q.seqrelid=s.oid
           WHERE d.classid='pg_class'::regclass AND d.refclassid='pg_class'::regclass
             AND d.deptype IN ('a','i') AND tn.nspname='public' AND sn.nspname='public'
           ORDER BY t.relname, a.attnum"""
    ).fetchall()
    positions = []
    for table, column, sequence, step, maximum in rows:
        if step != 1:
            raise ValueError(f"{table}.{column}: only increment-1 sequences are supported")
        value, called = connection.execute(
            sql.SQL("SELECT last_value, is_called FROM {}").format(sql.Identifier("public", sequence))
        ).fetchone()
        following = value + int(called)
        if not 1 <= following <= maximum:
            raise ValueError(f"{table}.{column}: exhausted or invalid sequence")
        positions.append({"table": table, "column": column, "next_value": following})
    return positions


def restart_owned_sequences(connection, positions, *, guard):
    names = {
        (table, column): sequence
        for table, column, sequence in connection.execute(
            """SELECT t.relname, a.attname, s.relname FROM pg_depend d
               JOIN pg_class s ON s.oid=d.objid AND s.relkind='S' JOIN pg_class t ON t.oid=d.refobjid
               JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=d.refobjsubid
               WHERE d.classid='pg_class'::regclass AND d.refclassid='pg_class'::regclass
                 AND d.deptype IN ('a','i')"""
        ).fetchall()
    }
    if sorted(names) != sorted((p["table"], p["column"]) for p in positions):
        raise ValueError("Owned sequence inventory differs from source")
    for position in positions:
        guard()
        # ALTER SEQUENCE ... RESTART is transactional (setval is not).
        connection.execute(
            sql.SQL("ALTER SEQUENCE {} RESTART WITH {}").format(
                sql.Identifier("public", names[position["table"], position["column"]]),
                sql.Literal(position["next_value"]),
            )
        )
    if owned_sequence_positions(connection) != positions:
        raise ValueError("Restarted sequence state differs from source")

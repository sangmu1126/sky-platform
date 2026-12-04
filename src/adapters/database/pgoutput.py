"""Decoder for the pgoutput logical replication protocol, version 1 (text tuple values).

Input is one message as returned in the ``data`` column of
``pg_logical_slot_peek_binary_changes(..., 'proto_version', '1', 'publication_names', ...)``.
Only the messages that format emits without streaming or binary options are accepted;
anything else is refused, so a protocol change can never be applied half-understood.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

UNCHANGED = object()  # TOAST value the publisher did not resend; keep the subscriber's value


@dataclass(frozen=True)
class Begin:
    final_lsn: int
    xid: int


@dataclass(frozen=True)
class Commit:
    commit_lsn: int
    end_lsn: int


@dataclass(frozen=True)
class Column:
    name: str
    type_oid: int
    key: bool


@dataclass(frozen=True)
class Relation:
    relid: int
    namespace: str
    name: str
    identity: str
    columns: tuple[Column, ...]


@dataclass(frozen=True)
class Insert:
    relid: int
    new: tuple


@dataclass(frozen=True)
class Update:
    relid: int
    old: tuple | None  # old key ('K') or old row ('O') when the key changed or identity is full
    new: tuple


@dataclass(frozen=True)
class Delete:
    relid: int
    old: tuple


@dataclass(frozen=True)
class Truncate:
    relids: tuple[int, ...]
    cascade: bool
    restart_identity: bool


@dataclass(frozen=True)
class Ignored:
    kind: str  # origin or type metadata: no effect on row state


class _Reader:
    def __init__(self, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("pgoutput message bytes required")
        self.data, self.at = bytes(data), 0

    def take(self, size):
        if size < 0 or self.at + size > len(self.data):
            raise ValueError("Truncated pgoutput message")
        value = self.data[self.at:self.at + size]
        self.at += size
        return value

    def unpack(self, fmt):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    def byte(self):
        return self.take(1)

    def string(self):
        end = self.data.find(b"\0", self.at)
        if end < 0:
            raise ValueError("Unterminated pgoutput string")
        value = self.data[self.at:end].decode("utf-8")
        self.at = end + 1
        return value

    def tuple(self):
        (count,) = self.unpack("!h")
        values = []
        for _ in range(count):
            kind = self.byte()
            if kind == b"n":
                values.append(None)
            elif kind == b"u":
                values.append(UNCHANGED)
            elif kind == b"t":
                (size,) = self.unpack("!i")
                values.append(self.take(size).decode("utf-8"))
            else:  # 'b' only with the binary option, which this decoder never requests
                raise ValueError("Unsupported pgoutput tuple value kind")
        return tuple(values)

    def done(self):
        if self.at != len(self.data):
            raise ValueError("Trailing bytes in pgoutput message")


def decode(data):
    reader = _Reader(data)
    kind = reader.byte()
    if kind == b"B":
        final_lsn, _timestamp, xid = reader.unpack("!QqI")
        message = Begin(final_lsn, xid)
    elif kind == b"C":
        _flags, commit_lsn, end_lsn, _timestamp = reader.unpack("!BQQq")
        message = Commit(commit_lsn, end_lsn)
    elif kind == b"R":
        (relid,) = reader.unpack("!I")
        namespace, name = reader.string(), reader.string()
        identity = reader.byte().decode("ascii")
        (count,) = reader.unpack("!h")
        columns = []
        for _ in range(count):
            (flags,) = reader.unpack("!B")
            column = reader.string()
            type_oid, _typmod = reader.unpack("!Ii")
            columns.append(Column(column, type_oid, bool(flags & 1)))
        message = Relation(relid, namespace or "pg_catalog", name, identity, tuple(columns))
    elif kind == b"I":
        (relid,) = reader.unpack("!I")
        if reader.byte() != b"N":
            raise ValueError("Malformed pgoutput insert")
        message = Insert(relid, reader.tuple())
    elif kind == b"U":
        (relid,) = reader.unpack("!I")
        marker, old = reader.byte(), None
        if marker in (b"K", b"O"):
            old = reader.tuple()
            marker = reader.byte()
        if marker != b"N":
            raise ValueError("Malformed pgoutput update")
        message = Update(relid, old, reader.tuple())
    elif kind == b"D":
        (relid,) = reader.unpack("!I")
        if reader.byte() not in (b"K", b"O"):
            raise ValueError("Malformed pgoutput delete")
        message = Delete(relid, reader.tuple())
    elif kind == b"T":
        count, options = reader.unpack("!IB")
        relids = tuple(reader.unpack("!I")[0] for _ in range(count))
        message = Truncate(relids, bool(options & 1), bool(options & 2))
    elif kind == b"O":
        reader.unpack("!Q")
        reader.string()
        message = Ignored("origin")
    elif kind == b"Y":
        reader.unpack("!I")
        reader.string()
        reader.string()
        message = Ignored("type")
    else:
        raise ValueError(f"Unsupported pgoutput message {kind!r}")
    reader.done()
    return message


def lsn_text(value):
    return f"{value >> 32:X}/{value & 0xFFFFFFFF:X}"


def lsn_value(text):
    high, low = text.split("/")
    return (int(high, 16) << 32) | int(low, 16)

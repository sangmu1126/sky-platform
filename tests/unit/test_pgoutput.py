"""pgoutput protocol v1 decoding without a server (byte layouts from the PostgreSQL docs).

Real decoder output from a slot: tests/contract/test_logical_relay.py.
"""

import struct

import pytest

from adapters.database import pgoutput


def string(value):
    return value.encode() + b"\0"


def tuple_data(*values):
    out = struct.pack("!h", len(values))
    for value in values:
        if value is None:
            out += b"n"
        elif value is pgoutput.UNCHANGED:
            out += b"u"
        else:
            raw = value.encode()
            out += b"t" + struct.pack("!i", len(raw)) + raw
    return out


def relation():
    columns = struct.pack("!B", 1) + string("id") + struct.pack("!Ii", 20, -1)
    columns += struct.pack("!B", 0) + string("név") + struct.pack("!Ii", 25, -1)
    return (
        b"R"
        + struct.pack("!I", 16384)
        + string("public")
        + string("t")
        + b"d"
        + struct.pack("!h", 2)
        + columns
    )


def test_transaction_relation_and_changes_decode():
    assert pgoutput.decode(b"B" + struct.pack("!QqI", 0x1_00000010, 7, 42)) == pgoutput.Begin(
        0x1_00000010, 42
    )
    assert pgoutput.decode(b"C" + struct.pack("!BQQq", 0, 5, 9, 7)) == pgoutput.Commit(5, 9)
    decoded = pgoutput.decode(relation())
    assert decoded.columns == (pgoutput.Column("id", 20, True), pgoutput.Column("név", 25, False))
    assert pgoutput.decode(
        b"I" + struct.pack("!I", 16384) + b"N" + tuple_data("1", "é😀")
    ) == pgoutput.Insert(16384, ("1", "é😀"))
    update = pgoutput.decode(
        b"U"
        + struct.pack("!I", 1)
        + b"K"
        + tuple_data("1", None)
        + b"N"
        + tuple_data("2", pgoutput.UNCHANGED)
    )
    assert update.old == ("1", None) and update.new[1] is pgoutput.UNCHANGED
    assert pgoutput.decode(b"U" + struct.pack("!I", 1) + b"N" + tuple_data("1", "x")).old is None
    assert pgoutput.decode(b"D" + struct.pack("!I", 1) + b"O" + tuple_data("1", "x")).old == ("1", "x")
    truncate = pgoutput.decode(b"T" + struct.pack("!IB", 2, 3) + struct.pack("!II", 5, 6))
    assert truncate == pgoutput.Truncate((5, 6), True, True)
    assert pgoutput.decode(b"O" + struct.pack("!Q", 1) + string("origin")) == pgoutput.Ignored("origin")
    assert pgoutput.decode(b"Y" + struct.pack("!I", 1) + string("public") + string("mood")).kind == "type"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"Z",  # unknown message: never half-understood
        b"M"
        + struct.pack("!BQ", 0, 1)
        + string("p")
        + struct.pack("!i", 0),  # messages option never requested
        b"S" + struct.pack("!I", 1),  # streaming never requested
        b"B" + struct.pack("!Qq", 1, 2),  # truncated
        b"C" + struct.pack("!BQQq", 0, 5, 9, 7) + b"x",  # trailing bytes
        b"I" + struct.pack("!I", 1) + b"K" + tuple_data("1"),  # insert carries only a new tuple
        b"I"
        + struct.pack("!I", 1)
        + b"N"
        + struct.pack("!h", 1)
        + b"b"
        + struct.pack("!i", 1)
        + b"\0",  # binary
        b"I" + struct.pack("!I", 1) + b"N" + struct.pack("!h", 1) + b"t" + struct.pack("!i", 9) + b"ab",
        b"R" + struct.pack("!I", 1) + b"public",  # unterminated string
        b"D" + struct.pack("!I", 1) + b"N" + tuple_data("1"),
    ],
)
def test_malformed_or_unrequested_messages_are_refused(data):
    with pytest.raises(ValueError):
        pgoutput.decode(data)


def test_lsn_text_round_trip():
    for text in ("0/0", "0/1C75B78", "16/B374D848", "FFFFFFFF/FFFFFFFF"):
        assert pgoutput.lsn_text(pgoutput.lsn_value(text)) == text
    with pytest.raises(TypeError):
        pgoutput.decode("I")

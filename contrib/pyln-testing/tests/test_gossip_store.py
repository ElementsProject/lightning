from pathlib import Path
from pyln.testing.gossip import (
    ChannelAnnouncement,
    ChannelUpdate,
    GossipStore,
    NodeAnnouncement,
)

import lzma
import pytest
import struct

DATA_DIR = Path(__file__).parents[2] / "pyln-client" / "tests" / "data"


def test_gossip_store_read(tmp_path):
    path = tmp_path / "gossip_store"
    path.write_bytes(lzma.open(DATA_DIR / "gossip_store.simple.xz").read())

    records = list(GossipStore(path))
    assert [type(r) for r in records] == [
        ChannelAnnouncement,
        bytes,
        ChannelUpdate,
        ChannelUpdate,
        NodeAnnouncement,
        NodeAnnouncement,
    ]
    assert records[2].short_channel_id == records[0].short_channel_id
    assert {r.node_id for r in records[4:]} == set(records[0].node_ids)


@pytest.mark.parametrize("flags", [0x0000, 0x2000, 0x2800, 0xA000])
def test_gossip_store_flags(tmp_path, flags):
    msg = bytes.fromhex("100b") + bytes(32)
    path = tmp_path / "gossip_store"
    path.write_bytes(b"\x10" + 2 * (struct.pack("!HHII", flags, len(msg), 0, 0) + msg))

    assert list(GossipStore(path)) == [msg, msg]

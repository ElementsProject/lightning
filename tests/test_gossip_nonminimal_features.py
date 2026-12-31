from fixtures import *  # noqa: F401,F403
from fixtures import TEST_NETWORK
from hashlib import sha256
from utils import (wait_for, TIMEOUT, mine_funding_to_announce, first_scid,
                   sync_blockheight)

from coincurve import PrivateKey
import crc32c
import os
import struct
import subprocess
import tempfile
import time


NODE_PRIV = {
    1: '11' * 32,
    2: '22' * 32,
    3: '33' * 32,
    4: '44' * 32,
    5: '55' * 32,
    6: '66' * 32,
}
FUND_PRIV = {
    1: 'a1' * 32,
    2: 'a2' * 32,
    3: 'a3' * 32,
    4: 'a4' * 32,
    5: 'a5' * 32,
    6: 'a6' * 32,
}


def _compact_sig(privhex, payload):
    digest = sha256(sha256(payload).digest()).digest()
    pk = PrivateKey(bytes.fromhex(privhex))
    return pk.sign_recoverable(digest, hasher=None)[:64]


def _pubkey(privhex):
    return PrivateKey(bytes.fromhex(privhex)).public_key.format()


def _channel_secrets(n):
    others = ['{:02x}'.format(0xb0 + n * 8 + i) * 32 for i in range(5)]
    return '/'.join([FUND_PRIV[n]] + others)


def _node_opts(n):
    return {
        'dev-force-privkey': NODE_PRIV[n],
        'dev-force-channel-secrets': _channel_secrets(n),
        'log-level': 'io',
    }


def send_gossip(node, *msgs):
    subprocess.run(['devtools/gossipwith',
                    '--network={}'.format(TEST_NETWORK),
                    '--max-messages=0',
                    '{}@localhost:{}'.format(node.info['id'], node.port)]
                   + list(msgs),
                   check=True, timeout=TIMEOUT)


def sign_node_announcement(privhex, features, timestamp, node_id,
                           alias, addresses=b''):
    alias_b = alias.encode('utf-8') if isinstance(alias, str) else alias
    alias_b = alias_b[:32] + b'\x00' * (32 - min(len(alias_b), 32))
    payload = (len(features).to_bytes(2, 'big') + features
               + int(timestamp).to_bytes(4, 'big')
               + bytes.fromhex(node_id)
               + b'\x00\x00\x00'
               + alias_b
               + len(addresses).to_bytes(2, 'big')
               + addresses)
    return (b'\x01\x01' + _compact_sig(privhex, payload) + payload).hex()


def rebuild_channel_announcement(orig_hex, features, node_privs, fund_privs):
    raw = bytes.fromhex(orig_hex)
    off = 2 + 256
    flen = int.from_bytes(raw[off:off + 2], 'big')
    rest = raw[off + 2 + flen:]
    payload = len(features).to_bytes(2, 'big') + features + rest
    node_id_1 = rest[32 + 8:32 + 8 + 33]
    node_id_2 = rest[32 + 8 + 33:32 + 8 + 66]
    priv_by_pub = {}
    for npriv, fpriv in zip(node_privs, fund_privs):
        priv_by_pub[_pubkey(npriv)] = (npriv, fpriv)
    n1, f1 = priv_by_pub[node_id_1]
    n2, f2 = priv_by_pub[node_id_2]
    sigs = (_compact_sig(n1, payload) + _compact_sig(n2, payload)
            + _compact_sig(f1, payload) + _compact_sig(f2, payload))
    return (b'\x01\x00' + sigs + payload).hex()


def _scid_from_announcement(hexmsg):
    raw = bytes.fromhex(hexmsg)
    off = 2 + 256
    flen = int.from_bytes(raw[off:off + 2], 'big')
    scid_off = off + 2 + flen + 32
    scid_int = int.from_bytes(raw[scid_off:scid_off + 8], 'big')
    return '{}x{}x{}'.format(scid_int >> 40,
                             (scid_int >> 16) & 0xffffff,
                             scid_int & 0xffff)


def _scid_from_update(hexmsg):
    raw = bytes.fromhex(hexmsg)
    scid_int = int.from_bytes(raw[2 + 64 + 32:2 + 64 + 32 + 8], 'big')
    return '{}x{}x{}'.format(scid_int >> 40,
                             (scid_int >> 16) & 0xffffff,
                             scid_int & 0xffff)


def _logged_msgs(node, typ):
    out = []
    for ln in node.daemon.logs:
        if '[OUT] {}'.format(typ) in ln or '[IN] {}'.format(typ) in ln:
            out.append(ln.split()[4])
    return out


def _alias(node, peer_id):
    nodes = node.rpc.listnodes(peer_id)['nodes']
    if not nodes:
        return None
    return nodes[0].get('alias')


def _features(node, peer_id):
    nodes = node.rpc.listnodes(peer_id)['nodes']
    if not nodes:
        return None
    return nodes[0].get('features')


def _chan_features(node, scid):
    for c in node.rpc.listchannels()['channels']:
        if c['short_channel_id'] == scid:
            return c['features']
    return None


def _has_chan(node, scid):
    return any(c['short_channel_id'] == scid
               for c in node.rpc.listchannels()['channels'])


def _forwarding_nodes(node_factory):
    l1, l2, l3 = node_factory.get_nodes(
        3, opts=[_node_opts(1), _node_opts(2), _node_opts(3)])
    node_factory.join_nodes([l1, l2], wait_for_announce=True)
    node_factory.join_nodes([l1, l3], wait_for_announce=True)
    wait_for(lambda: _alias(l3, l2.info['id']) is not None)
    return l1, l2, l3


def _prepare_remote_channel(node_factory, bitcoind):
    l1 = node_factory.get_node(options=_node_opts(1), allow_bad_gossip=True)
    l2 = node_factory.get_node(options=_node_opts(2))
    l3 = node_factory.get_node(options=_node_opts(3))

    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l2.fundchannel(l3, 10**6)
    mine_funding_to_announce(bitcoind, [l1, l2, l3])

    wait_for(lambda: len(l2.rpc.listchannels()['channels']) == 2)
    scid23 = first_scid(l2, l3)
    l2.daemon.wait_for_log(r'\[OUT\] 0100')
    l2.daemon.logs_catchup()

    ann = None
    for m in _logged_msgs(l2, '0100'):
        if _scid_from_announcement(m) == scid23:
            ann = m
            break
    assert ann is not None
    updates = [m for m in _logged_msgs(l2, '0102')
               if _scid_from_update(m) == scid23]
    nanns = _logged_msgs(l2, '0101')
    l4 = node_factory.get_node(options=_node_opts(4), allow_bad_gossip=True)
    l4.rpc.connect(l1.info['id'], 'localhost', l1.port)
    return l1, l2, l3, l4, scid23, ann, updates, nanns


def _channel_orig_features(ann):
    raw = bytes.fromhex(ann)
    off = 2 + 256
    flen = int.from_bytes(raw[off:off + 2], 'big')
    return raw[off + 2:off + 2 + flen]


def _write_store_rec(outf, msg, timestamp, flags=0):
    crc = crc32c.crc32c(msg, timestamp)
    outf.write(struct.pack('>HHII', flags, len(msg), crc, timestamp))
    outf.write(msg)


def _store_timestamp(hexmsg, kind):
    raw = bytes.fromhex(hexmsg)
    if kind == 'nann':
        off = 2 + 64
        flen = int.from_bytes(raw[off:off + 2], 'big')
        return int.from_bytes(raw[off + 2 + flen:off + 6 + flen], 'big')
    if kind == 'cupdate':
        return int.from_bytes(raw[2 + 64 + 32 + 8:2 + 64 + 32 + 12], 'big')
    return int(time.time())


def write_gossip_store(path, records):
    """Write a version 12 gossip_store; gossipd upgrades it on start."""
    with open(path, 'wb') as f:
        f.write(b'\x0c')
        for rec in records:
            hexmsg, kind = rec[0], rec[1]
            flags = rec[2] if len(rec) > 2 else 0
            msg = bytes.fromhex(hexmsg) if isinstance(hexmsg, str) else hexmsg
            ts = _store_timestamp(
                msg.hex() if not isinstance(hexmsg, str) else hexmsg, kind)
            _write_store_rec(f, msg, ts, flags)


def _store_has_live(node, msg):
    want = bytes.fromhex(msg) if isinstance(msg, str) else msg
    path = os.path.join(node.daemon.lightning_dir, TEST_NETWORK, 'gossip_store')
    with open(path, 'rb') as f:
        data = f.read()
    off = 1
    while off + 12 <= len(data):
        flags, length, _crc, _ts = struct.unpack('>HHII', data[off:off + 12])
        rec = data[off + 12:off + 12 + length]
        if rec == want and not (flags & 0x8000):
            return True
        off += 12 + length
    return False


def _chan_dying_msg(scid, deadline):
    block, tx, out = (int(part) for part in scid.split('x'))
    scid_int = (block << 40) | (tx << 16) | out
    return (b'\x10\x0a' + scid_int.to_bytes(8, 'big')
            + int(deadline).to_bytes(4, 'big'))


def _channel_amount_msg(satoshis):
    return b'\x10\x05' + int(satoshis).to_bytes(8, 'big')


def _capture_announced_channel(node_factory, bitcoind, n1, n2):
    l_a = node_factory.get_node(options=_node_opts(n1))
    l_b = node_factory.get_node(options=_node_opts(n2))
    l_a.rpc.connect(l_b.info['id'], 'localhost', l_b.port)
    l_a.fundchannel(l_b, 10**6)
    mine_funding_to_announce(bitcoind, [l_a, l_b])
    wait_for(lambda: len(l_a.rpc.listchannels()['channels']) == 2)
    wait_for(lambda: _alias(l_a, l_a.info['id']) is not None)
    wait_for(lambda: _alias(l_a, l_b.info['id']) is not None)
    scid = first_scid(l_a, l_b)
    l_a.daemon.wait_for_log(r'\[OUT\] 0100')
    l_a.daemon.logs_catchup()
    l_b.daemon.logs_catchup()
    ann = None
    for m in _logged_msgs(l_a, '0100'):
        if _scid_from_announcement(m) == scid:
            ann = m
            break
    assert ann is not None
    updates = []
    seen_dir = set()
    for m in _logged_msgs(l_a, '0102'):
        if _scid_from_update(m) != scid:
            continue
        direction = bytes.fromhex(m)[2 + 64 + 32 + 8 + 4 + 1] & 1
        if direction in seen_dir:
            continue
        seen_dir.add(direction)
        updates.append(m)
    nanns = {}
    for m in _logged_msgs(l_a, '0101') + _logged_msgs(l_b, '0101'):
        raw = bytes.fromhex(m)
        off = 2 + 64
        flen = int.from_bytes(raw[off:off + 2], 'big')
        node_id = raw[off + 2 + flen + 4:off + 2 + flen + 4 + 33].hex()
        nanns[node_id] = m
    return l_a, l_b, scid, ann, updates, nanns


def _capture_peer_channel(l_a, n_b, node_factory, bitcoind, miners):
    """Open and announce a further channel from an already running node."""
    l_b = node_factory.get_node(options=_node_opts(n_b))
    l_a.rpc.connect(l_b.info['id'], 'localhost', l_b.port)
    l_a.fundchannel(l_b, 10**6)
    mine_funding_to_announce(bitcoind, list(miners) + [l_b])
    wait_for(lambda: _alias(l_a, l_b.info['id']) is not None)
    scid = first_scid(l_a, l_b)

    def have_ann():
        l_a.daemon.logs_catchup()
        return any(_scid_from_announcement(m) == scid
                   for m in _logged_msgs(l_a, '0100'))

    wait_for(have_ann)
    ann = [m for m in _logged_msgs(l_a, '0100')
           if _scid_from_announcement(m) == scid][0]

    def have_upd():
        l_a.daemon.logs_catchup()
        dirs = {bytes.fromhex(m)[2 + 64 + 32 + 8 + 4 + 1] & 1
                for m in _logged_msgs(l_a, '0102')
                if _scid_from_update(m) == scid}
        return dirs == {0, 1}

    wait_for(have_upd)
    updates = []
    seen = set()
    for m in _logged_msgs(l_a, '0102'):
        if _scid_from_update(m) != scid:
            continue
        direction = bytes.fromhex(m)[2 + 64 + 32 + 8 + 4 + 1] & 1
        if direction in seen:
            continue
        seen.add(direction)
        updates.append(m)
    return l_b, scid, ann, updates


def _channel_store_records(ann, updates, flags=0):
    records = [(ann, 'cann', flags),
               (_channel_amount_msg(10**6), 'amount')]
    records += [(u, 'cupdate', flags) for u in updates]
    return records


def test_minimal_node_features_accepted(node_factory):
    """Control: minimal and empty node features are stored and forwarded."""
    l1, l2, l3 = _forwarding_nodes(node_factory)

    n2 = l1.rpc.listnodes(l2.info['id'])['nodes'][0]
    features = bytes.fromhex(n2['features'])
    minimal = sign_node_announcement(
        NODE_PRIV[2], features, n2['last_timestamp'] + 1,
        l2.info['id'], 'minfeat')
    empty = sign_node_announcement(
        NODE_PRIV[2], b'', n2['last_timestamp'] + 2,
        l2.info['id'], 'emptyf')
    send_gossip(l1, minimal, empty)
    wait_for(lambda: _alias(l1, l2.info['id']) == 'emptyf')
    wait_for(lambda: _alias(l3, l2.info['id']) == 'emptyf')
    assert _features(l1, l2.info['id']) == ''
    assert _features(l3, l2.info['id']) == ''


@pytest.mark.xfail(strict=True)
def test_nonminimal_node_features_ignored(node_factory):
    """BOLT 7: node_announcement features must be minimally encoded."""
    l1, l2, l3 = _forwarding_nodes(node_factory)

    n2 = l1.rpc.listnodes(l2.info['id'])['nodes'][0]
    n1 = l1.rpc.listnodes(l1.info['id'])['nodes'][0]
    old_alias = n2['alias']
    zerofeat = sign_node_announcement(
        NODE_PRIV[2], b'\x00', n2['last_timestamp'] + 1,
        l2.info['id'], 'zerofeat')
    nonmin = sign_node_announcement(
        NODE_PRIV[2], b'\x00' + bytes.fromhex(n2['features']),
        n2['last_timestamp'] + 2, l2.info['id'], 'nonmin')
    later = sign_node_announcement(
        NODE_PRIV[1], bytes.fromhex(n1['features']),
        n1['last_timestamp'] + 1, l1.info['id'], 'laterok')
    send_gossip(l1, zerofeat, nonmin, later)
    wait_for(lambda: _alias(l1, l1.info['id']) == 'laterok')
    wait_for(lambda: _alias(l3, l1.info['id']) == 'laterok')
    assert _alias(l1, l2.info['id']) == old_alias
    assert _alias(l3, l2.info['id']) == old_alias
    assert not _features(l1, l2.info['id']).startswith('00')


def test_minimal_channel_features_accepted(node_factory, bitcoind):
    """Control: a channel_announcement with minimal features is forwarded."""
    l1, l2, l3, l4, scid23, ann, updates, nanns = _prepare_remote_channel(
        node_factory, bitcoind)
    multibyte = rebuild_channel_announcement(
        ann, b'\x02\x00', [NODE_PRIV[2], NODE_PRIV[3]],
        [FUND_PRIV[2], FUND_PRIV[3]])

    send_gossip(l1, multibyte, ann, *updates, *nanns)
    wait_for(lambda: _has_chan(l1, scid23))
    wait_for(lambda: _has_chan(l4, scid23))
    assert _chan_features(l1, scid23) == '0200'
    assert _chan_features(l4, scid23) == '0200'


@pytest.mark.xfail(strict=True)
def test_nonminimal_channel_features_ignored(node_factory, bitcoind):
    """BOLT 7: channel_announcement features must be minimally encoded."""
    l1, l2, l3, l4, scid23, ann, updates, nanns = _prepare_remote_channel(
        node_factory, bitcoind)

    orig = _channel_orig_features(ann)
    bad = rebuild_channel_announcement(
        ann, b'\x00' + orig, [NODE_PRIV[2], NODE_PRIV[3]],
        [FUND_PRIV[2], FUND_PRIV[3]])
    bad_multibyte = rebuild_channel_announcement(
        ann, b'\x00\x02', [NODE_PRIV[2], NODE_PRIV[3]],
        [FUND_PRIV[2], FUND_PRIV[3]])
    bad_zero = rebuild_channel_announcement(
        ann, b'\x00\x00', [NODE_PRIV[2], NODE_PRIV[3]],
        [FUND_PRIV[2], FUND_PRIV[3]])
    bad_realbits = rebuild_channel_announcement(
        ann, b'\x00\x02\x00', [NODE_PRIV[2], NODE_PRIV[3]],
        [FUND_PRIV[2], FUND_PRIV[3]])
    send_gossip(l1, bad_zero, bad_realbits, bad_multibyte, bad, ann,
                *updates, *nanns)
    wait_for(lambda: _has_chan(l1, scid23))
    wait_for(lambda: _has_chan(l4, scid23))
    assert _chan_features(l1, scid23) == orig.hex()
    assert _chan_features(l4, scid23) == orig.hex()


@pytest.mark.xfail(strict=True)
def test_stored_nonminimal_announcements_removed(node_factory, bitcoind):
    """Stored announcements with nonminimal features are dropped on startup."""
    l2, l3, scid23, ann23, upd23, nann23 = _capture_announced_channel(
        node_factory, bitcoind, 2, 3)
    l4, l5, scid45, ann45, upd45, nann45 = _capture_announced_channel(
        node_factory, bitcoind, 4, 5)

    bad_node = sign_node_announcement(
        NODE_PRIV[3], b'\x00' + bytes.fromhex(
            l3.rpc.listnodes(l3.info['id'])['nodes'][0]['features']),
        int(time.time()), l3.info['id'], 'badnode')
    good_node = nann23[l2.info['id']]
    bad_chan = rebuild_channel_announcement(
        ann45, b'\x00' + _channel_orig_features(ann45),
        [NODE_PRIV[4], NODE_PRIV[5]], [FUND_PRIV[4], FUND_PRIV[5]])

    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = [
        (bad_chan, 'cann'),
        (_channel_amount_msg(10**6), 'amount'),
    ]
    records += [(u, 'cupdate') for u in upd45]
    records += [
        (ann23, 'cann'),
        (_channel_amount_msg(10**6), 'amount'),
    ]
    records += [(u, 'cupdate') for u in upd23]
    records += [
        (bad_node, 'nann'),
        (good_node, 'nann'),
    ]
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    wait_for(lambda: _has_chan(l1, scid23))
    wait_for(lambda: _alias(l1, l2.info['id']) is not None)
    assert not _has_chan(l1, scid45)
    assert _alias(l1, l3.info['id']) != 'badnode'
    assert _features(l1, l2.info['id']) is not None
    assert not (_features(l1, l2.info['id']) or '').startswith('00')

    l6 = node_factory.get_node(options=_node_opts(6))
    l6.rpc.connect(l1.info['id'], 'localhost', l1.port)
    wait_for(lambda: _has_chan(l6, scid23))
    wait_for(lambda: _alias(l6, l2.info['id']) is not None)
    assert not _has_chan(l6, scid45)
    assert _alias(l6, l3.info['id']) != 'badnode'

    send_gossip(l1, ann45, *upd45, nann45[l4.info['id']], nann45[l5.info['id']])
    wait_for(lambda: _has_chan(l1, scid45))
    assert _chan_features(l1, scid45) == _channel_orig_features(ann45).hex()


@pytest.mark.xfail(strict=True)
def test_stored_nonminimal_last_channel_drops_node_announcements(
        node_factory, bitcoind):
    """Removing a node's last stored channel also drops its announcement."""
    l4, l5, scid45, ann45, upd45, nann45 = _capture_announced_channel(
        node_factory, bitcoind, 4, 5)
    n4, n5 = nann45[l4.info['id']], nann45[l5.info['id']]
    bad = rebuild_channel_announcement(
        ann45, b'\x00' + _channel_orig_features(ann45),
        [NODE_PRIV[4], NODE_PRIV[5]], [FUND_PRIV[4], FUND_PRIV[5]])

    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = [(bad, 'cann'), (_channel_amount_msg(10**6), 'amount')]
    records += [(u, 'cupdate') for u in upd45]
    records += [(n4, 'nann'), (n5, 'nann')]
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    assert not _has_chan(l1, scid45)
    assert not _store_has_live(l1, n4)
    assert not _store_has_live(l1, n5)

    l1.restart()
    l1.rpc.call('dev-compact-gossip-store')
    l1.daemon.wait_for_log('compaction done:')
    assert not _store_has_live(l1, n4)
    assert not _store_has_live(l1, n5)


@pytest.mark.xfail(strict=True)
def test_stored_nonminimal_channel_keeps_later_node_announcement(
        node_factory, bitcoind):
    """A remaining channel still needs the node announcement after the sweep."""
    l4, l5, scid45, ann45, upd45, nann45 = _capture_announced_channel(
        node_factory, bitcoind, 4, 5)
    l2 = node_factory.get_node(options=_node_opts(2))
    l4.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l4.fundchannel(l2, 10**6)
    mine_funding_to_announce(bitcoind, [l4, l5, l2])
    wait_for(lambda: len(l4.rpc.listchannels()['channels']) == 4)
    scid42 = first_scid(l4, l2)

    def have_ann42():
        l4.daemon.logs_catchup()
        return any(_scid_from_announcement(m) == scid42
                   for m in _logged_msgs(l4, '0100'))

    wait_for(have_ann42)
    ann42 = [m for m in _logged_msgs(l4, '0100')
             if _scid_from_announcement(m) == scid42][0]

    def have_upd42():
        l4.daemon.logs_catchup()
        dirs = {bytes.fromhex(m)[2 + 64 + 32 + 8 + 4 + 1] & 1
                for m in _logged_msgs(l4, '0102')
                if _scid_from_update(m) == scid42}
        return dirs == {0, 1}

    wait_for(have_upd42)
    upd42 = []
    seen = set()
    for m in _logged_msgs(l4, '0102'):
        if _scid_from_update(m) != scid42:
            continue
        direction = bytes.fromhex(m)[2 + 64 + 32 + 8 + 4 + 1] & 1
        if direction in seen:
            continue
        seen.add(direction)
        upd42.append(m)

    n4 = nann45[l4.info['id']]
    bad = rebuild_channel_announcement(
        ann45, b'\x00' + _channel_orig_features(ann45),
        [NODE_PRIV[4], NODE_PRIV[5]], [FUND_PRIV[4], FUND_PRIV[5]])
    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = [(bad, 'cann'), (_channel_amount_msg(10**6), 'amount')]
    records += [(u, 'cupdate') for u in upd45]
    records += [(n4, 'nann')]
    records += [(ann42, 'cann'), (_channel_amount_msg(10**6), 'amount')]
    records += [(u, 'cupdate') for u in upd42]
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    wait_for(lambda: _has_chan(l1, scid42))
    assert not _has_chan(l1, scid45)
    wait_for(lambda: _alias(l1, l4.info['id']) is not None)

    l6 = node_factory.get_node(options=_node_opts(6))
    l6.rpc.connect(l1.info['id'], 'localhost', l1.port)
    wait_for(lambda: _has_chan(l6, scid42))
    wait_for(lambda: _alias(l6, l4.info['id']) is not None)


@pytest.mark.xfail(strict=True)
def test_stored_nonminimal_dying_channel_drops_chan_dying(
        node_factory, bitcoind):
    """A dying stored channel is removed together with its chan_dying record."""
    _l4, _l5, scid45, ann45, upd45, _nann45 = _capture_announced_channel(
        node_factory, bitcoind, 4, 5)
    bad = rebuild_channel_announcement(
        ann45, b'\x00' + _channel_orig_features(ann45),
        [NODE_PRIV[4], NODE_PRIV[5]], [FUND_PRIV[4], FUND_PRIV[5]])
    height = bitcoind.rpc.getblockcount()
    dying = 0x0800
    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = [(bad, 'cann', dying),
               (_channel_amount_msg(10**6), 'amount')]
    records += [(u, 'cupdate', dying) for u in upd45]
    dying_msg = _chan_dying_msg(scid45, height + 2)
    records += [(dying_msg, 'dying')]
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    assert not _has_chan(l1, scid45)
    assert not _store_has_live(l1, dying_msg)
    bitcoind.generate_block(4)
    sync_blockheight(bitcoind, [l1])
    assert not l1.daemon.is_in_log('Dying channel .* already deleted')


@pytest.mark.xfail(strict=True)
def test_stored_nonminimal_moved_node_announcement_removed(
        node_factory, bitcoind):
    """A node announcement moved by the sweep is deleted and replaceable."""
    l4, l5, scid45, ann45, upd45, _nann45 = _capture_announced_channel(
        node_factory, bitcoind, 4, 5)
    _l2, scid42, ann42, upd42 = _capture_peer_channel(
        l4, 2, node_factory, bitcoind, [l4, l5])
    feat4 = bytes.fromhex(
        l4.rpc.listnodes(l4.info['id'])['nodes'][0]['features'])
    bad_nann = sign_node_announcement(
        NODE_PRIV[4], b'\x00' + feat4, int(time.time()),
        l4.info['id'], 'badmove')
    bad = rebuild_channel_announcement(
        ann45, b'\x00' + _channel_orig_features(ann45),
        [NODE_PRIV[4], NODE_PRIV[5]], [FUND_PRIV[4], FUND_PRIV[5]])

    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = _channel_store_records(bad, upd45)
    records += [(bad_nann, 'nann')]
    records += _channel_store_records(ann42, upd42)
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    wait_for(lambda: _has_chan(l1, scid42))
    assert not _has_chan(l1, scid45)
    assert not _store_has_live(l1, bad_nann)
    assert _alias(l1, l4.info['id']) != 'badmove'

    later = sign_node_announcement(
        NODE_PRIV[4], feat4, int(time.time()) + 5,
        l4.info['id'], 'laterok')
    send_gossip(l1, later)
    wait_for(lambda: _alias(l1, l4.info['id']) == 'laterok')
    assert _store_has_live(l1, later)


@pytest.mark.xfail(strict=True)
def test_stored_good_dying_channels_keep_chan_dying(node_factory, bitcoind):
    """Sweeping one dying channel leaves the other chan_dying records."""
    _l1a, _l2a, scid12, ann12, upd12, _n12 = _capture_announced_channel(
        node_factory, bitcoind, 1, 2)
    _l3, _l4, scid34, ann34, upd34, _n34 = _capture_announced_channel(
        node_factory, bitcoind, 3, 4)
    _l5, _l6, scid56, ann56, upd56, _n56 = _capture_announced_channel(
        node_factory, bitcoind, 5, 6)
    bad = rebuild_channel_announcement(
        ann34, b'\x00' + _channel_orig_features(ann34),
        [NODE_PRIV[3], NODE_PRIV[4]], [FUND_PRIV[3], FUND_PRIV[4]])
    height = bitcoind.rpc.getblockcount()
    dying = 0x0800
    dying12 = _chan_dying_msg(scid12, height + 3)
    dying34 = _chan_dying_msg(scid34, height + 3)
    dying56 = _chan_dying_msg(scid56, height + 6)

    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = _channel_store_records(ann12, upd12, dying)
    records += _channel_store_records(bad, upd34, dying)
    records += _channel_store_records(ann56, upd56, dying)
    records += [(dying12, 'dying'), (dying34, 'dying'), (dying56, 'dying')]
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    assert not _has_chan(l1, scid34)
    assert _store_has_live(l1, dying12)
    assert not _store_has_live(l1, dying34)
    assert _store_has_live(l1, dying56)

    bitcoind.generate_block(4)
    sync_blockheight(bitcoind, [l1])
    l1.daemon.wait_for_log('Deleting channel {} due'.format(scid12))
    assert not _store_has_live(l1, dying12)
    assert _store_has_live(l1, dying56)

    bitcoind.generate_block(4)
    sync_blockheight(bitcoind, [l1])
    l1.daemon.wait_for_log('Deleting channel {} due'.format(scid56))
    assert not _store_has_live(l1, dying56)
    assert not l1.daemon.is_in_log('Dying channel .* already deleted')

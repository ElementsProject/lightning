from fixtures import *  # noqa: F401,F403
from fixtures import TEST_NETWORK
from hashlib import sha256
from utils import wait_for, TIMEOUT, mine_funding_to_announce, first_scid

from coincurve import PrivateKey
import crc32c
import pytest
import struct
import subprocess
import tempfile
import time


NODE_PRIV = {
    1: '11' * 32,
    2: '22' * 32,
    3: '33' * 32,
    4: '44' * 32,
}


def _compact_sig(privhex, payload):
    digest = sha256(sha256(payload).digest()).digest()
    pk = PrivateKey(bytes.fromhex(privhex))
    return pk.sign_recoverable(digest, hasher=None)[:64]


def send_gossip(node, *msgs):
    subprocess.run(['devtools/gossipwith',
                    '--network={}'.format(TEST_NETWORK),
                    '--max-messages=0',
                    '{}@localhost:{}'.format(node.info['id'], node.port)]
                   + list(msgs),
                   check=True, timeout=TIMEOUT)


def dns_addr(hostname, port):
    host = hostname.encode('ascii')
    return b'\x05' + bytes([len(host)]) + host + port.to_bytes(2, 'big')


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


def _alias(node, peer_id):
    nodes = node.rpc.listnodes(peer_id)['nodes']
    if not nodes:
        return None
    return nodes[0].get('alias')


def _logged_msgs(node, typ):
    out = []
    for ln in node.daemon.logs:
        if '[OUT] {}'.format(typ) in ln or '[IN] {}'.format(typ) in ln:
            out.append(ln.split()[4])
    return out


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


def _write_store_rec(outf, msg, timestamp):
    crc = crc32c.crc32c(msg, timestamp)
    outf.write(struct.pack('>HHII', 0, len(msg), crc, timestamp))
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
        for hexmsg, kind in records:
            msg = bytes.fromhex(hexmsg) if isinstance(hexmsg, str) else hexmsg
            _write_store_rec(f, msg, _store_timestamp(
                msg.hex() if not isinstance(hexmsg, str) else hexmsg, kind))


def _channel_amount_msg(satoshis):
    return b'\x10\x05' + int(satoshis).to_bytes(8, 'big')


def _forwarding_nodes(node_factory):
    l1, l2, l3 = node_factory.get_nodes(
        3, opts=[{'dev-force-privkey': NODE_PRIV[1]},
                 {'dev-force-privkey': NODE_PRIV[2]},
                 {}])
    node_factory.join_nodes([l1, l2], wait_for_announce=True)
    l3.rpc.connect(l1.info['id'], 'localhost', l1.port)
    wait_for(lambda: _alias(l3, l2.info['id']) is not None)
    return l1, l2, l3


def test_single_dns_hostname_forwarded(node_factory):
    """Control: a node_announcement with one type 5 address is forwarded."""
    l1, l2, l3 = _forwarding_nodes(node_factory)

    n2 = l1.rpc.listnodes(l2.info['id'])['nodes'][0]
    features = bytes.fromhex(n2['features'])
    ann = sign_node_announcement(
        NODE_PRIV[2], features, n2['last_timestamp'] + 1,
        l2.info['id'], 'onedns', dns_addr('one.example', 9735))
    send_gossip(l1, ann)
    wait_for(lambda: _alias(l1, l2.info['id']) == 'onedns')
    wait_for(lambda: _alias(l3, l2.info['id']) == 'onedns')


@pytest.mark.xfail(strict=True)
def test_multiple_dns_hostnames_not_forwarded(node_factory):
    """BOLT 7: more than one type 5 address must not be forwarded."""
    l1, l2, l3 = _forwarding_nodes(node_factory)

    n2 = l1.rpc.listnodes(l2.info['id'])['nodes'][0]
    n1 = l1.rpc.listnodes(l1.info['id'])['nodes'][0]
    old_alias = n2['alias']
    features = bytes.fromhex(n2['features'])
    ts = n2['last_timestamp']
    twodns = sign_node_announcement(
        NODE_PRIV[2], features, ts + 1, l2.info['id'], 'twodns',
        dns_addr('one.example', 9735) + dns_addr('two.example', 9736))
    port0 = sign_node_announcement(
        NODE_PRIV[2], features, ts + 2, l2.info['id'], 'port0dns',
        dns_addr('one.example', 9735) + dns_addr('two.example', 0))
    later = sign_node_announcement(
        NODE_PRIV[1], bytes.fromhex(n1['features']),
        n1['last_timestamp'] + 1, l1.info['id'], 'laterok')
    send_gossip(l1, twodns, port0, later)
    wait_for(lambda: _alias(l1, l1.info['id']) == 'laterok')
    wait_for(lambda: _alias(l3, l1.info['id']) == 'laterok')
    assert _alias(l1, l2.info['id']) == old_alias
    assert _alias(l3, l2.info['id']) == old_alias

    onedns = sign_node_announcement(
        NODE_PRIV[2], features, ts + 3, l2.info['id'], 'onedns',
        dns_addr('one.example', 9735))
    send_gossip(l1, onedns)
    wait_for(lambda: _alias(l1, l2.info['id']) == 'onedns')
    wait_for(lambda: _alias(l3, l2.info['id']) == 'onedns')


@pytest.mark.xfail(strict=True)
def test_stored_multiple_dns_announcement_removed(node_factory, bitcoind):
    """Stored node announcements with two DNS names are dropped on startup."""
    l2 = node_factory.get_node(options={'dev-force-privkey': NODE_PRIV[2],
                                        'log-level': 'io'})
    l3 = node_factory.get_node(options={'dev-force-privkey': NODE_PRIV[3],
                                        'log-level': 'io'})
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l2.fundchannel(l3, 10**6)
    mine_funding_to_announce(bitcoind, [l2, l3])
    wait_for(lambda: len(l2.rpc.listchannels()['channels']) == 2)
    wait_for(lambda: _alias(l2, l2.info['id']) is not None)
    wait_for(lambda: _alias(l2, l3.info['id']) is not None)
    scid = first_scid(l2, l3)
    l2.daemon.wait_for_log(r'\[OUT\] 0100')
    l2.daemon.logs_catchup()

    ann = None
    for m in _logged_msgs(l2, '0100'):
        if _scid_from_announcement(m) == scid:
            ann = m
            break
    assert ann is not None
    updates = []
    seen_dir = set()
    for m in _logged_msgs(l2, '0102'):
        if _scid_from_update(m) != scid:
            continue
        direction = bytes.fromhex(m)[2 + 64 + 32 + 8 + 4 + 1] & 1
        if direction in seen_dir:
            continue
        seen_dir.add(direction)
        updates.append(m)

    n2 = l2.rpc.listnodes(l2.info['id'])['nodes'][0]
    n3 = l3.rpc.listnodes(l3.info['id'])['nodes'][0]
    twodns = sign_node_announcement(
        NODE_PRIV[2], bytes.fromhex(n2['features']), int(time.time()),
        l2.info['id'], 'twodns',
        dns_addr('one.example', 9735) + dns_addr('two.example', 9736))
    onedns = sign_node_announcement(
        NODE_PRIV[3], bytes.fromhex(n3['features']), int(time.time()),
        l3.info['id'], 'onedns', dns_addr('one.example', 9735))

    gsfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    records = [(ann, 'cann'), (_channel_amount_msg(10**6), 'amount')]
    records += [(u, 'cupdate') for u in updates]
    records += [(twodns, 'nann'), (onedns, 'nann')]
    write_gossip_store(gsfile.name, records)

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    wait_for(lambda: _alias(l1, l3.info['id']) == 'onedns')
    assert _alias(l1, l2.info['id']) != 'twodns'

    l4 = node_factory.get_node(options={'dev-force-privkey': NODE_PRIV[4]})
    l4.rpc.connect(l1.info['id'], 'localhost', l1.port)
    wait_for(lambda: _alias(l4, l3.info['id']) == 'onedns')
    assert _alias(l4, l2.info['id']) != 'twodns'

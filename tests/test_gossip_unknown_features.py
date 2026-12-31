from fixtures import *  # noqa: F401,F403
from fixtures import TEST_NETWORK
from hashlib import sha256
from pyln.client import RpcError
from utils import wait_for, TIMEOUT, mine_funding_to_announce, first_scid

from coincurve import PrivateKey
import pytest
import subprocess
import time


# Unused even bit: unknown compulsory feature.
UNKNOWN_EVEN_BIT = 200
# Unused odd bit: unknown optional feature, still routable.
UNKNOWN_ODD_BIT = 201
# Known BOLT 9 even bit that this node may not advertise.
KNOWN_EVEN_BIT = 28

NODE_PRIV = {
    1: '11' * 32,
    2: '22' * 32,
    3: '33' * 32,
}
FUND_PRIV = {
    1: 'a1' * 32,
    2: 'a2' * 32,
    3: 'a3' * 32,
}


def _compact_sig(privhex, payload):
    digest = sha256(sha256(payload).digest()).digest()
    pk = PrivateKey(bytes.fromhex(privhex))
    return pk.sign_recoverable(digest, hasher=None)[:64]


def _pubkey(privhex):
    return PrivateKey(bytes.fromhex(privhex)).public_key.format()


def features_with_bit(features_hex, bit):
    """Set BOLT 9 bit `bit` in a big endian features field."""
    raw = bytearray.fromhex(features_hex) if features_hex else bytearray()
    need = bit // 8 + 1
    while len(raw) < need:
        raw.insert(0, 0)
    raw[-1 - (bit // 8)] |= 1 << (bit % 8)
    while len(raw) > 1 and raw[0] == 0:
        raw = raw[1:]
    return bytes(raw)


def _channel_secrets(n):
    others = ['{:02x}'.format(0xb0 + n * 8 + i) * 32 for i in range(5)]
    return '/'.join([FUND_PRIV[n]] + others)


def _node_opts(n, extra=None):
    opts = {
        'dev-force-privkey': NODE_PRIV[n],
        'dev-force-channel-secrets': _channel_secrets(n),
        'dev-no-reconnect': None,
        'log-level': 'io',
    }
    if extra:
        opts.update(extra)
    return opts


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


def _logged_msgs(node, typ):
    out = []
    for ln in node.daemon.logs:
        if '[OUT] {}'.format(typ) in ln or '[IN] {}'.format(typ) in ln:
            out.append(ln.split()[4])
    return out


def find_routes(node, dest):
    return node.rpc.getroutes(source=node.info['id'],
                              destination=dest,
                              amount_msat=1000,
                              layers=[],
                              maxfee_msat=100000,
                              final_cltv=9)


def _announce_node_features(l1, node, bit, alias, privhex=NODE_PRIV[2]):
    cur = l1.rpc.listnodes(node.info['id'])['nodes'][0]
    features = features_with_bit(cur['features'], bit)
    ann = sign_node_announcement(
        privhex, features, cur['last_timestamp'] + 1,
        node.info['id'], alias)
    send_gossip(l1, ann)
    wait_for(lambda: l1.rpc.listnodes(node.info['id'])['nodes'][0].get('alias')
             == alias)
    stored = l1.rpc.listnodes(node.info['id'])['nodes'][0]
    assert stored['features'] != cur['features']
    return stored


def test_unknown_odd_node_feature_still_routes(node_factory):
    """Unknown odd node features are optional and must not block routing."""
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1), _node_opts(2), _node_opts(3)])

    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    _announce_node_features(l1, l2, UNKNOWN_ODD_BIT, 'oddfeat')
    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1


def test_known_even_node_feature_still_routes(node_factory):
    """A known even bit is not unknown just because we do not advertise it."""
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1), _node_opts(2), _node_opts(3)])

    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    _announce_node_features(l1, l2, KNOWN_EVEN_BIT, 'knownfeat')
    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1


@pytest.mark.parametrize('bit', [36, 40, 66])
def test_assigned_bolt9_even_node_feature_still_routes(node_factory, bit):
    """Assigned BOLT 9 even bits are known even if we do not implement them."""
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1), _node_opts(2), _node_opts(3)])

    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    _announce_node_features(l1, l2, bit, 'bolt9b{}'.format(bit))
    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1


def test_source_unknown_even_node_feature_still_routes_out(node_factory):
    """Unknown even bits on our own announcement must not block sending."""
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1), _node_opts(2), _node_opts(3)])

    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    _announce_node_features(l1, l1, UNKNOWN_EVEN_BIT, 'selfeven', NODE_PRIV[1])
    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1

    # A remote source passed to getroutes must also still be able to send.
    _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'srcieven', NODE_PRIV[2])
    routes = l1.rpc.getroutes(source=l2.info['id'],
                              destination=l3.info['id'],
                              amount_msat=1000,
                              layers=[],
                              maxfee_msat=100000,
                              final_cltv=9)
    assert len(routes['routes']) >= 1


def test_unknown_even_dest_bolt11_still_pays(node_factory):
    """BOLT 11 may pay a destination whose announcement has unknown even bits."""
    extra = {'allow-deprecated-apis': True}
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1, extra), _node_opts(2, extra), _node_opts(3, extra)])

    inv = l3.rpc.invoice(1000, 'dest_even_ok', 'pay dest')['bolt11']
    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    _announce_node_features(l1, l3, UNKNOWN_EVEN_BIT, 'desteven', NODE_PRIV[3])

    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    l1.rpc.xpay(inv)
    inv = l3.rpc.invoice(1000, 'dest_even_rene', 'pay dest')['bolt11']
    assert l1.rpc.call('renepay', {'invstring': inv})['status'] == 'complete'


def test_unknown_even_direct_peer_bolt11_still_pays(node_factory):
    """A direct peer destination with unknown even bits must still be payable."""
    extra = {'allow-deprecated-apis': True}
    l1, l2 = node_factory.line_graph(
        2, wait_for_announce=True,
        opts=[_node_opts(1, extra), _node_opts(2, extra)])

    assert len(find_routes(l1, l2.info['id'])['routes']) >= 1
    _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'peereven', NODE_PRIV[2])

    assert len(find_routes(l1, l2.info['id'])['routes']) >= 1
    invx = l2.rpc.invoice(1000, 'peer_even_xpay', 'pay peer')['bolt11']
    l1.rpc.xpay(invx)
    invp = l2.rpc.invoice(1000, 'peer_even_pay', 'pay peer')['bolt11']
    assert l1.rpc.pay(invp)['status'] == 'complete'
    invr = l2.rpc.invoice(1000, 'peer_even_rene', 'pay peer')['bolt11']
    assert l1.rpc.call('renepay', {'invstring': invr})['status'] == 'complete'


@pytest.mark.xfail(strict=True)
def test_unknown_even_node_feature_not_routed(node_factory):
    """BOLT 7: unknown even node features must not be routed through."""
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1), _node_opts(2), _node_opts(3)])

    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1
    stored = _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'evenfeat')
    # Storing the announcement is allowed.
    assert stored['alias'] == 'evenfeat'

    with pytest.raises(RpcError, match='could not find a usable set of paths'):
        find_routes(l1, l3.info['id'])


@pytest.mark.xfail(strict=True)
def test_unknown_even_node_feature_getroute_fails(node_factory):
    """Deprecated getroute must also skip a hop with unknown even bits."""
    extra = {'allow-deprecated-apis': True}
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1, extra), _node_opts(2, extra), _node_opts(3, extra)])

    l1.rpc.getroute(l3.info['id'], 1000, 1)
    _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'evenroute')
    with pytest.raises(RpcError, match='Could not find a route'):
        l1.rpc.getroute(l3.info['id'], 1000, 1)


@pytest.mark.xfail(strict=True)
def test_unknown_even_node_feature_renepay_fails(node_factory):
    """renepay must also skip a hop with unknown even bits."""
    extra = {'allow-deprecated-apis': True}
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1, extra), _node_opts(2, extra), _node_opts(3, extra)])

    inv = l3.rpc.invoice(1000, 'unknown_even_ok', 'pay through hop')['bolt11']
    assert l1.rpc.call('renepay', {'invstring': inv})['status'] == 'complete'

    _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'evenrene')
    inv = l3.rpc.invoice(1000, 'unknown_even_fail', 'pay through hop')['bolt11']
    with pytest.raises(RpcError, match='failed to find a feasible flow'):
        l1.rpc.call('renepay', {'invstring': inv})


def _routehint(l2, l3):
    return [{'id': l2.info['id'],
             'short_channel_id': first_scid(l2, l3),
             'fee_base_msat': 1,
             'fee_proportional_millionths': 1,
             'cltv_expiry_delta': 6}]


@pytest.mark.xfail(strict=True)
def test_unknown_even_node_feature_pay_routehint_fails(node_factory):
    """Legacy pay must not treat a routehint entry as a final destination."""
    extra = {'allow-deprecated-apis': True, 'xpay-handle-pay': False}
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True,
        opts=[_node_opts(1, extra), _node_opts(2, extra), _node_opts(3, extra)])

    hint = _routehint(l2, l3)
    inv = l3.dev_invoice(amount_msat=1000,
                         label='hint_ok',
                         description='hint ok',
                         dev_routes=[hint])
    assert l1.rpc.pay(inv['bolt11'])['status'] == 'complete'

    _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'evenhint')
    inv = l3.dev_invoice(amount_msat=1000,
                         label='hint_fail',
                         description='hint fail',
                         dev_routes=[hint])
    with pytest.raises(RpcError, match='Ran out of routes to try'):
        l1.rpc.pay(inv['bolt11'], retry_for=5)


@pytest.mark.xfail(strict=True)
def test_unknown_even_bolt12_entry_pay_fails(node_factory, bitcoind):
    """Legacy pay must skip a blinded path entry with unknown even bits."""
    extra = {'allow-deprecated-apis': True, 'xpay-handle-pay': False}
    l1, l2 = node_factory.line_graph(
        2, wait_for_announce=True,
        opts=[_node_opts(1, extra), _node_opts(2, extra)])
    l3 = node_factory.get_node(options=_node_opts(3, extra))
    node_factory.join_nodes([l2, l3], announce_channels=False)
    mine_funding_to_announce(bitcoind, [l1, l2, l3])
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 2)

    offer = l3.rpc.offer('any')['bolt12']
    inv = l1.rpc.fetchinvoice(offer, '1000msat')['invoice']
    path = l1.rpc.decode(inv)['invoice_paths'][0]
    assert path['first_node_id'] == l2.info['id']
    assert l1.rpc.pay(inv)['status'] == 'complete'

    _announce_node_features(l1, l2, UNKNOWN_EVEN_BIT, 'evenentry')
    inv = l1.rpc.fetchinvoice(offer, '1000msat')['invoice']
    with pytest.raises(RpcError, match='Ran out of routes to try'):
        l1.rpc.pay(inv, retry_for=5)


def _scid_from_update(hexmsg):
    raw = bytes.fromhex(hexmsg)
    scid_int = int.from_bytes(raw[2 + 64 + 32:2 + 64 + 32 + 8], 'big')
    return '{}x{}x{}'.format(scid_int >> 40,
                             (scid_int >> 16) & 0xffffff,
                             scid_int & 0xffff)


def _prepare_remote_channel(node_factory, bitcoind, extra=None):
    """l2 and l3 announce a channel that l1 has not seen yet."""
    l1 = node_factory.get_node(options=_node_opts(1, extra),
                               allow_bad_gossip=True,
                               may_reconnect=True)
    l2 = node_factory.get_node(options=_node_opts(2, extra), may_reconnect=True)
    l3 = node_factory.get_node(options=_node_opts(3, extra), may_reconnect=True)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**6)
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l2.fundchannel(l3, 10**6)
    mine_funding_to_announce(bitcoind, [l1, l2, l3])

    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 2)
    l1.rpc.disconnect(l2.info['id'], force=True)

    wait_for(lambda: len(l2.rpc.listchannels()['channels']) == 4)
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
    return l1, l2, l3, scid23, ann, updates, nanns


def _inject_channel_features(l1, scid23, ann, updates, nanns, bit):
    raw = bytes.fromhex(ann)
    off = 2 + 256
    flen = int.from_bytes(raw[off:off + 2], 'big')
    features = raw[off + 2:off + 2 + flen]
    features = features_with_bit(features.hex(), bit)
    newann = rebuild_channel_announcement(
        ann, features, [NODE_PRIV[2], NODE_PRIV[3]],
        [FUND_PRIV[2], FUND_PRIV[3]])

    send_gossip(l1, newann)
    time.sleep(1)
    send_gossip(l1, *updates, *nanns)
    wait_for(lambda: any(c['short_channel_id'] == scid23
                         for c in l1.rpc.listchannels()['channels']))
    chans = [c for c in l1.rpc.listchannels()['channels']
             if c['short_channel_id'] == scid23]
    assert chans[0]['features'] != ''
    return chans[0]


def test_unknown_odd_channel_feature_still_routes(node_factory, bitcoind):
    l1, l2, l3, scid23, ann, updates, nanns = _prepare_remote_channel(
        node_factory, bitcoind)
    _inject_channel_features(l1, scid23, ann, updates, nanns, UNKNOWN_ODD_BIT)
    assert len(find_routes(l1, l3.info['id'])['routes']) >= 1


@pytest.mark.xfail(strict=True)
def test_unknown_even_channel_feature_not_routed(node_factory, bitcoind):
    """BOLT 7: unknown even channel features must not be routed through."""
    l1, l2, l3, scid23, ann, updates, nanns = _prepare_remote_channel(
        node_factory, bitcoind)
    stored = _inject_channel_features(l1, scid23, ann, updates, nanns,
                                      UNKNOWN_EVEN_BIT)
    # Storing the announcement is allowed.
    assert stored['short_channel_id'] == scid23

    with pytest.raises(RpcError, match='could not find a usable set of paths'):
        find_routes(l1, l3.info['id'])

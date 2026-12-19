from pyln.proto import Invoice
from pyln.proto.invoice import RouteHint, RouteHintSet, pull_tagged, u5_to_bitarray
from pyln.proto.bech32 import bech32_decode, bech32_encode
from decimal import Decimal
from bitstring import ConstBitStream
import binascii
import coincurve
import pytest


def test_decode():
    i = 'lnbcrt1u1p0zyt04pp5wcnjhxu4k98td0kw8ng9zqrd3246cc7r559a063tk5mp9v9fxf9sdpqw3jhxazlwpshjhmjda6hgetzdahhxapjxqyjw5qcqp9sp5asxa9pwxt6yuse5egtcna8gezazr657chz72qfzztsthxwnwj0yqr9yqdwjkyvjm7apxnssu4qgwhfkd67ghs6n6k48v6uqczgt88p6tky96qqqdcqqqqgqqyqqqqlgqqqqqzsqqcpc9njea0cche7cgemu9c6lyv55hxvjem9f2jgle799d3kt9kw7rxgqqphqqqqzqqqsqqqraqqqqqq2qqrq9qy9qsqfm47uq6ny374m22dxw7p6j8c0khj4tspjcj78l33vf6qv8grhknsmw6slxxucpvxv5s9464qfng8324sagn8g8ng3uuh4d2vdpnmsdgqyqhn4k'
    inv = Invoice.decode(i)

    assert(inv.hexpubkey == '032cf15d1ad9c4a08d26eab1918f732d8ef8fdc6abb9640bf3db174372c491304e')
    assert(inv.hexpaymenthash == '76272b9b95b14eb6bece3cd051006d8aabac63c3a50bd7ea2bb53612b0a9324b')
    assert(inv.min_final_cltv_expiry == 5)
    assert(inv.amount == Decimal('0.000001'))
    assert(inv.featurebits == ConstBitStream('0x28200'))
    print(inv)


def test_encode():
    inv = Invoice(paymenthash=binascii.unhexlify("76272b9b95b14eb6bece3cd051006d8aabac63c3a50bd7ea2bb53612b0a9324b"),
                  amount=Decimal('0.000001'),
                  tags=[('d', 'test_pay_routeboost2'),
                        ('x', 604800)],
                  date=1579298293)
    privkey = 'c28a9f80738f770d527803a566cf6fc3edf6cea586c4fc4a5223a5ad797e1ac3'
    i = inv.encode(privkey)
    assert(i == 'lnbc1u1p0zyt04pp5wcnjhxu4k98td0kw8ng9zqrd3246cc7r559a063tk5mp9v9fxf9sdpqw3jhxazlwpshjhmjda6hgetzdahhxapjxqyjw5q0s43wfg4f6yl200hc805kc9u97dp7m6j98fz33uzf4t6kp73trcz8fxkrpass063j2j4quxjr4th2r72lk27tm2aw383zgnl8zpgajsq5kmll8')


PRIVKEY = 'c28a9f80738f770d527803a566cf6fc3edf6cea586c4fc4a5223a5ad797e1ac3'


def make_hint(n):
    rh = RouteHint()
    rh.pubkey = bytes([2] + [n] * 32)
    rh.short_channel_id = n
    rh.fee_base_msat = 1000
    rh.fee_proportional_millionths = 10
    rh.cltv_expiry_delta = 6
    return rh


def make_route(*hops):
    route = RouteHintSet()
    for n in hops:
        route.add(make_hint(n))
    return route


def r_fields(bolt11):
    """Byte length of every `r` field in the invoice, in order."""
    _, words = bech32_decode(bolt11)
    data = ConstBitStream(u5_to_bitarray(words))[:-65 * 8]
    data.pos = 35
    lengths = []
    while data.pos != data.len:
        tag, tagdata, data = pull_tagged(data)
        if tag == 'r':
            lengths.append(len(tagdata) // 8)
    return lengths


def scids(inv):
    return [[rh.short_channel_id for rh in route.route_hints] for route in inv.route_hints]


def test_decode_multiple_route_hints():
    """Every `r` field is its own route, so decoding must keep all of them."""
    inv = Invoice(paymenthash=bytes(32), tags=[('d', 'two hints')], date=1579298293)
    inv.route_hints = [make_route(1), make_route(2)]

    bolt11 = inv.encode(PRIVKEY)
    assert r_fields(bolt11) == [RouteHint.length, RouteHint.length]

    decoded = Invoice.decode(bolt11)
    assert scids(decoded) == [[1], [2]]
    assert decoded.encode(PRIVKEY) == bolt11


def test_route_hint_boundaries():
    """One 2-hop `r` field is not the same as two 1-hop `r` fields."""
    one_route = Invoice(paymenthash=bytes(32), tags=[('d', 'hints')], date=1579298293)
    one_route.route_hints = [make_route(1, 2)]
    two_routes = Invoice(paymenthash=bytes(32), tags=[('d', 'hints')], date=1579298293)
    two_routes.route_hints = [make_route(1), make_route(2)]

    b1 = one_route.encode(PRIVKEY)
    b2 = two_routes.encode(PRIVKEY)
    assert r_fields(b1) == [2 * RouteHint.length]
    assert r_fields(b2) == [RouteHint.length, RouteHint.length]

    d1 = Invoice.decode(b1)
    d2 = Invoice.decode(b2)
    assert scids(d1) == [[1, 2]]
    assert scids(d2) == [[1], [2]]
    assert d1.encode(PRIVKEY) == b1
    assert d2.encode(PRIVKEY) == b2


def test_encode_bare_route_hint_set():
    """A bare RouteHintSet still gives one `r` field per hint."""
    inv = Invoice(paymenthash=bytes(32), tags=[('d', 'hints')], date=1579298293)
    inv.route_hints = make_route(1, 2)

    bolt11 = inv.encode(PRIVKEY)
    assert r_fields(bolt11) == [RouteHint.length, RouteHint.length]
    assert scids(Invoice.decode(bolt11)) == [[1], [2]]


def test_decode_existing_two_hop_route():
    """The invoice from test_decode carries a single `r` field with two hops."""
    i = 'lnbcrt1u1p0zyt04pp5wcnjhxu4k98td0kw8ng9zqrd3246cc7r559a063tk5mp9v9fxf9sdpqw3jhxazlwpshjhmjda6hgetzdahhxapjxqyjw5qcqp9sp5asxa9pwxt6yuse5egtcna8gezazr657chz72qfzztsthxwnwj0yqr9yqdwjkyvjm7apxnssu4qgwhfkd67ghs6n6k48v6uqczgt88p6tky96qqqdcqqqqgqqyqqqqlgqqqqqzsqqcpc9njea0cche7cgemu9c6lyv55hxvjem9f2jgle799d3kt9kw7rxgqqphqqqqzqqqsqqqraqqqqqq2qqrq9qy9qsqfm47uq6ny374m22dxw7p6j8c0khj4tspjcj78l33vf6qv8grhknsmw6slxxucpvxv5s9464qfng8324sagn8g8ng3uuh4d2vdpnmsdgqyqhn4k'
    assert r_fields(i) == [2 * RouteHint.length]
    inv = Invoice.decode(i)
    assert len(inv.route_hints) == 1
    assert len(inv.route_hints[0].route_hints) == 2


def node_id(privkey):
    return coincurve.PrivateKey(binascii.unhexlify(privkey)).public_key.format()


def n_field_invoice(nodeid, privkey=PRIVKEY):
    """An invoice that names its payee in an `n` field, signed with `privkey`."""
    inv = Invoice(paymenthash=bytes(32), tags=[('d', 'n field'), ('n', nodeid)], date=1579298293)
    return inv.encode(privkey)


def test_decode_n_field():
    """The signature is checked against the key in the `n` field."""
    nodeid = node_id(PRIVKEY)
    inv = Invoice.decode(n_field_invoice(nodeid))
    assert inv.hexpubkey == nodeid.hex()


def test_decode_n_field_wrong_signer():
    """An `n` field naming a node other than the signer is not a valid signature."""
    other = node_id('01' * 32)
    with pytest.raises(ValueError, match='Invalid signature'):
        Invoice.decode(n_field_invoice(other))


def test_decode_n_field_damaged_signature():
    hrp, words = bech32_decode(n_field_invoice(node_id(PRIVKEY)))
    damaged = bytearray(words)
    damaged[-30] ^= 1  # inside the 65 byte signature
    with pytest.raises(ValueError, match='Invalid signature'):
        Invoice.decode(bech32_encode(hrp, bytes(damaged)))


def test_decode_n_field_high_s():
    # The spec's "Non canonical signature (high-S) with 'n' field defined"
    # invoice: the same signature with S replaced by the low-S form is valid.
    i = 'lnbc25m1p70xwfzpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaqnp4q0n326hr8v9zprg8gsvezcch06gfaqqhde2aj730yg0durunfhv66sp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9qrsgqsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsp5cfzp9ugllvk03rltd6hvndxj26ux6gcxc5azyxk060rj9tzghct5zvjlps76gx8wpq5yuu79688k8gnm2c0al6v608s96l0xzrrlqqwnzxmu'
    with pytest.raises(ValueError, match='Invalid signature'):
        Invoice.decode(i)

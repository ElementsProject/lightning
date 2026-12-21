from pyln.proto import Invoice
from pyln.proto.invoice import RouteHint, RouteHintSet, pull_tagged, shorten_amount, u5_to_bitarray
from pyln.proto.bech32 import bech32_decode
from decimal import Decimal
from bitstring import ConstBitStream
import binascii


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


def test_shorten_amount():
    """BOLT #11 has no multiplier above bitcoin, so 1000 BTC is `1000`, not `1`."""
    for btc, short in [
        ('0.00000000001', '10p'),
        ('0.000000001', '1n'),
        ('0.000001', '1u'),
        ('0.0015', '1500u'),
        ('0.001', '1m'),
        ('1', '1'),
        ('999', '999'),
        ('1000', '1000'),
        ('1000.5', '1000500m'),
        ('2000', '2000'),
        ('123000', '123000'),
        ('21000000', '21000000'),
    ]:
        assert shorten_amount(Decimal(btc)) == short


def test_encode_amount_round_trip():
    """Whole multiples of 1000 BTC used to come back 1000 times too small."""
    for btc in ['0.001', '1', '999', '1000', '1000.5', '2000', '123000', '21000000']:
        amount = Decimal(btc)
        inv = Invoice(paymenthash=bytes(32), amount=amount, tags=[('d', 'amount')], date=1579298293)
        assert Invoice.decode(inv.encode(PRIVKEY)).amount == amount

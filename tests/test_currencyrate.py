import logging
import pytest
import threading
import time
from utils import wait_for, only_one, VALGRIND
from pyln.client import RpcError
from fixtures import *  # noqa: F401,F403
from flask import Flask, jsonify, request
from werkzeug.serving import make_server


LOGGER = logging.getLogger(__name__)

ALL_RESOURCES = [
    "bitstamp",
    "coinbase",
    "coingecko",
    "kraken",
    "blockchain.info",
    "coindesk",
    "binance",
]


def median(rateslist):
    rates = [entry["amount"] for entry in rateslist]
    rates.sort()

    if len(rates) % 2 == 1:
        return rates[len(rates) // 2]
    else:
        return (rates[len(rates) - 1] + rates[len(rates) - 1]) / 2


def median_conversion(amount, rateslist):
    msats = amount * 100_000_000_000 / median(rateslist)

    # Give it +/- 1%
    return range(int(msats * 0.99), int(msats * 1.01))


def median_rate(rateslist):
    rate = median(rateslist)

    return range(int(rate * 0.99), int(rate * 1.01))


def test_apis(node_factory):
    l1 = node_factory.get_node()

    for source in ALL_RESOURCES:
        try:
            rate = l1.rpc.call("currencyrate", ["USD", source])["rate"]
            LOGGER.info(rate)
            assert rate > 10_000
        except RpcError as e:
            LOGGER.warning(f"{source} reported error: {e}")
            msg = str(e)
            # Keyless tiers get throttled: usually 429, but coingecko's
            # CloudFront edge reports the same condition as 403.
            assert ("HTTP error 429" in msg
                    or "HTTP error 401" in msg
                    or "HTTP error 403" in msg)
            continue

    rateslist = l1.rpc.call("listcurrencyrates", ["USD"])['currencyrates']
    LOGGER.info(rateslist)
    rates = [{entry["source"]: entry["amount"] for entry in rateslist}]

    rates.sort()

    convert = l1.rpc.call("currencyconvert", [100, "USD"])
    LOGGER.info(convert)

    assert "msat" in convert
    assert convert["msat"] > 0
    assert convert["msat"] in median_conversion(100, rateslist)

    assert int(l1.rpc.currencyrate("usd")['rate']) in median_rate(rateslist)


def test_no_sources(node_factory):
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
    }
    l1 = node_factory.get_node(options=opts)

    with pytest.raises(
        RpcError,
        match="Unknown command 'listcurrencyrates'",
    ):
        rates = l1.rpc.call("listcurrencyrates", ["USD"])
        LOGGER.info(rates)


def test_invalid_currency(node_factory, fake_rateserver):
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"invalid,{fake_rateserver['url']}/invalid?currency={{currency_lc}},price"
        ],
    }
    l1 = node_factory.get_node(options=opts)

    with pytest.raises(
        RpcError,
        match=r"no results for `XXX`, is the currency supported\? Check the logs!",
    ):
        rates = l1.rpc.call("listcurrencyrates", ["XXX"])
        LOGGER.info(rates)

    l1.daemon.wait_for_log("failed to get `XXX` rate from invalid")


class _ServerThread(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self._server = make_server("127.0.0.1", 0, app, threaded=True)
        self.port = self._server.server_port

    def run(self):
        self._server.serve_forever()

    def shutdown(self):
        self._server.shutdown()


@pytest.fixture
def fake_rateserver():
    app = Flask(__name__)
    state = {
        "fast": 100_000_000,
        "slow": 50_000_000,
        "slow_delay": 0.2,
        "too_high": 50_000.0116,
        "too_low": 50_000.0114,
        "midpoint": 50_000.0115,
    }

    @app.get("/fast")
    def fast():
        return jsonify({"price": state["fast"]})

    @app.get("/slow")
    def slow():
        time.sleep(state["slow_delay"])
        return jsonify({"price": state["slow"]})

    @app.get("/too_high")
    def too_high():
        return jsonify({"price": state["too_high"]})

    @app.get("/too_low")
    def too_low():
        return jsonify({"price": state["too_low"]})

    @app.get("/midpoint")
    def midpoint():
        return jsonify({"price": state["midpoint"]})

    @app.get("/invalid")
    def invalid():
        currency = request.args.get("currency")
        return jsonify({"price": state[currency]})

    srv = _ServerThread(app)
    srv.start()
    try:
        yield {
            "url": f"http://127.0.0.1:{srv.port}",
            "state": state,
        }
    finally:
        srv.shutdown()
        srv.join()


def test_cached_median(node_factory, fake_rateserver):
    """This should use the median of available sources"""
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
    }
    l1 = node_factory.get_node(options=opts)

    rateslist = l1.rpc.call("listcurrencyrates", ["USD"])['currencyrates']
    LOGGER.info(rateslist)
    rates = {entry["source"]: entry["amount"] for entry in rateslist}

    assert "fast" in rates
    assert "slow" in rates

    assert rates["fast"] == fake_rateserver["state"]["fast"]
    assert rates["slow"] == fake_rateserver["state"]["slow"]

    # Cached result should be median of two rates.
    median_rate = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2
    convert = l1.rpc.call("currencyconvert", [100, "USD"])
    LOGGER.info(convert)

    # Median of raw rates is used.
    assert convert["msat"] == 100 * 100_000_000_000 // median_rate


def test_bkpr_listaccountevents_currencyrate(node_factory, fake_rateserver):
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
        "bkpr-currency": "USD",
    }
    l1, l2 = node_factory.line_graph(2, opts=opts)

    inv = l2.rpc.invoice(100000, "test-bkpr-currency", "desc")
    l1.rpc.xpay(inv["bolt11"])
    # We want this event in the list, so wait until it's totally closed.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    events = l1.rpc.bkpr_listaccountevents()["events"]
    median_rate = (100_000_000 + 50_000_000) / 2
    for e in events:
        assert e["currencyrate"] == median_rate


def test_bkpr_listaccountevents_realtime(node_factory, fake_rateserver):
    """Make sure we don't wait for bkpr command to look up rates!"""
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
        "bkpr-currency": "USD",
    }
    l1, l2 = node_factory.line_graph(2, opts=opts)

    old_median = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2

    # Ensure xpay lands in a later second than line_graph's channel-open moves
    # so waiting on datastore range end > pay_start proves the payment's own
    # rate was persisted asynchronously without calling any bkpr RPC first.
    after_open = int(time.time())
    wait_for(lambda: int(time.time()) > after_open)
    pay_start = int(time.time())

    inv = l2.rpc.invoice(100000, "test_bkpr_listaccountevents_realtime", "desc")
    l1.rpc.xpay(inv["bolt11"])
    # We want this event in the list, so wait until it's totally closed.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    wait_for(lambda: any(
        int(r['key'][3]) + int(r['string'].split(':')[1]) > pay_start
        for r in l1.rpc.listdatastore(['bookkeeper', 'currencyrate', 'USD'])['datastore']
    ))

    # Change rates.  But old ones should be used!
    fake_rateserver["state"]["fast"] = 200_000_000
    fake_rateserver["state"]["slow"] = 150_000_000

    events = l1.rpc.bkpr_listaccountevents()["events"]
    assert events
    for e in events:
        assert e["currencyrate"] == old_median


def test_bkpr_currency_dynamic(node_factory, fake_rateserver):
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
    }
    l1, l2 = node_factory.line_graph(2, opts=opts)

    median_rate = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2

    inv1 = l2.rpc.invoice(100000, "test_bkpr_currency_dynamic_1", "desc")
    l1.rpc.xpay(inv1["bolt11"])
    # We want this event in the list, so wait until it's totally closed.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # No bookkeeker-currency, no currencyrate
    events = l1.rpc.bkpr_listaccountevents()["events"]
    assert events
    assert all("currencyrate" not in e for e in events)
    num_events_1 = len(events)

    time.sleep(1)

    l1.rpc.setconfig("bkpr-currency", "USD")

    inv2 = l2.rpc.invoice(100000, "test_bkpr_currency_dynamic_2", "desc")
    l1.rpc.xpay(inv2["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    events = l1.rpc.bkpr_listaccountevents()["events"]
    assert len(events) > num_events_1

    old_events = events[:num_events_1]
    new_events = events[num_events_1:]

    assert all("currencyrate" not in e for e in old_events)
    assert all(e["currencyrate"] == median_rate for e in new_events)

    # Disables all currency conversions.
    l1.rpc.setconfig("bkpr-currency", "")

    inv3 = l2.rpc.invoice(100000, "test_bkpr_currency_dynamic_3", "desc")
    l1.rpc.xpay(inv3["bolt11"])
    # If we don't wait here, we can get a spurious error from
    # cln-currencyrate as fixture gets torn down!
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    events = l1.rpc.bkpr_listaccountevents()["events"]
    assert events
    assert all("currencyrate" not in e for e in events)


def test_bkpr_currencyrate_persisted(node_factory, fake_rateserver):
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
        "bkpr-currency": "USD",
        'may_reconnect': True,
    }
    l1, l2 = node_factory.line_graph(2, opts=opts)

    old_median = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2

    inv = l2.rpc.invoice(100000, "test_bkpr_currencyrate_persisted", "desc")
    l1.rpc.xpay(inv["bolt11"])
    # Make sure it's fully resolved so we get all events now.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])

    events = l1.rpc.bkpr_listaccountevents()["events"]
    assert events
    for e in events:
        assert e["currencyrate"] == old_median

    l1.restart()
    l1.connect(l2)

    fake_rateserver["state"]["fast"] = 200_000_000
    fake_rateserver["state"]["slow"] = 150_000_000
    new_median = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2

    # Restart cleared cln-currencyrate's cache; wait 1s so inv2 gets a new timestamp.
    time.sleep(1)

    new_events = l1.rpc.bkpr_listaccountevents()["events"]
    assert new_events == events

    # And we can add more.
    inv2 = l2.rpc.invoice(100000, "test_bkpr_currencyrate_persisted2", "desc")
    l1.rpc.xpay(inv2["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])

    new_events = l1.rpc.bkpr_listaccountevents()["events"]
    assert new_events[:len(events)] == events
    assert new_events[len(events):]

    for e in new_events[len(events):]:
        assert e["currencyrate"] == new_median

    # Underlying datastore check: they should all be human readable timestamp->rate.
    stored_rates = {}
    for r in l1.rpc.listdatastore(['bookkeeper', 'currencyrate', 'USD'])['datastore']:
        start = int(r['key'][3])
        raw_rate, duration = r['string'].split(':')
        raw_rate = int(raw_rate)
        duration = int(duration)

        for t in range(start, start + duration):
            assert t not in stored_rates
            stored_rates[t] = raw_rate

    for e in new_events:
        assert e["currencyrate"] == stored_rates[e["timestamp"]] / 100


def test_bkpr_currencyrate_warns_for_old_events(node_factory, fake_rateserver):
    tolerance = 5 if VALGRIND else 2
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
        "dev-bkpr-currencyrate-tolerance": tolerance,
        'may_reconnect': True,
        'broken_log': "too old for current USD currencyrate",
    }
    l1, l2 = node_factory.line_graph(2, opts=opts)

    # 1. Create old events before bkpr-currency is enabled.
    inv1 = l2.rpc.invoice(100000, "test_bkpr_currencyrate_warns_old_1", "desc")
    l1.rpc.xpay(inv1["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])
    events = l1.rpc.bkpr_listaccountevents()["events"]
    assert events
    assert all("currencyrate" not in e for e in events)
    time.sleep(tolerance + 1)

    # 2. Enable bkpr-currency. This historical backfill case should not warn (transient)
    l1.rpc.setconfig("bkpr-currency", "USD", True)

    # New events.
    inv2 = l2.rpc.invoice(100000, "test_bkpr_currencyrate_warns_old_2", "desc")
    l1.rpc.xpay(inv2["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])

    # It does NOT complain about records before we set currency at all.
    new_events = l1.rpc.bkpr_listaccountevents()["events"][len(events):]
    assert new_events
    assert all("currencyrate" in e for e in new_events)
    assert not l1.daemon.is_in_log("too old for current USD currencyrate")

    # 3. Stop bookkeeper so new events will not be processed yet (not a dynamic plugin!)
    l1.daemon.opts['disable-plugin'] = "bookkeeper"
    del l1.daemon.opts['dev-bkpr-currencyrate-tolerance']
    l1.restart()
    l1.connect(l2)

    # 4. Create new events while bookkeeper is stopped, then let them go stale.
    # Ensure inv3 lands in a strictly newer Unix second than inv2 so inv2's
    # 1-second cached currencyrate entry doesn't cover it.
    last_ts = new_events[-1]["timestamp"]
    wait_for(lambda: int(time.time()) > last_ts)
    inv3 = l2.rpc.invoice(100000, "test_bkpr_currencyrate_warns_old_3", "desc")
    l1.rpc.xpay(inv3["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])
    time.sleep(tolerance + 1)

    # 5. Restart with bookkeeper (with currency)
    del l1.daemon.opts['disable-plugin']
    l1.daemon.opts['bkpr-currency'] = "USD"
    l1.daemon.opts['dev-bkpr-currencyrate-tolerance'] = tolerance
    l1.restart()

    # 6. It should now complain about processing stale events with conversion enabled.
    # (Could be early in startup!)
    wait_for(lambda: l1.daemon.is_in_log("too old for current USD currencyrate"))


def test_bkpr_currencyrate_ranges(node_factory, fake_rateserver):
    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
        "bkpr-currency": "USD",
        'may_reconnect': True,
    }
    # This generates onchain events.
    l1, l2 = node_factory.line_graph(2, opts=opts)
    old_median = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2

    # This generates a channel event: be sure timestamp is different.
    time.sleep(1)

    inv1 = l2.rpc.invoice(100000, "test_bkpr_currencyrate_ranges_1", "desc")
    l1.rpc.xpay(inv1["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])

    # Now we change the rate (and make sure time goes forward so it re-checks!)
    time.sleep(1)

    fake_rateserver["state"]["fast"] = 200_000_000
    fake_rateserver["state"]["slow"] = 150_000_000
    new_median = (fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]) / 2

    l1.restart()
    l1.connect(l2)

    inv2 = l2.rpc.invoice(100000, "test_bkpr_currencyrate_ranges_2", "desc")
    l1.rpc.xpay(inv2["bolt11"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])

    # Calling this here makes sure it's finished processing currencyrates
    events = l1.rpc.bkpr_listaccountevents()
    rates = l1.rpc.listdatastore(['bookkeeper', 'currencyrate', 'USD'])['datastore']

    # Same-rate timestamps should be coalesced into one stored range.
    assert len(rates) == 2

    assert int(rates[0]['key'][3]) < int(rates[1]['key'][3])
    raw_rate, duration = rates[0]['string'].split(':')
    assert int(raw_rate) == int(old_median * 100)
    assert int(duration) >= 2

    raw_rate, duration = rates[1]['string'].split(':')
    assert int(raw_rate) == int(new_median * 100)
    assert int(duration) >= 1

    # We will load them fine on restart, too.
    l1.restart()
    assert l1.rpc.bkpr_listaccountevents() == events


def test_currencyrate_rounding(node_factory, fake_rateserver):
    """Test currencyrate returns at most 3 decimal places (ISO 4217)."""

    cases = [
        ("too_high", f"{fake_rateserver['url']}/too_high", 50_000.012),
        ("too_low", f"{fake_rateserver['url']}/too_low", 50_000.011),
        ("midpoint", f"{fake_rateserver['url']}/midpoint", 50_000.012),
    ]

    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"{source_name},{url},price" for source_name, url, _ in cases
        ],
    }
    l1 = node_factory.get_node(options=opts)

    for source_name, _, expected in cases:
        result = l1.rpc.call("currencyrate", ["USD", source_name])
        LOGGER.info("currencyrate rounding [%s]: %s", source_name, result)
        rate = result["rate"]

        decimal_places = len(f"{rate:.10f}".split(".")[1].rstrip("0"))
        assert decimal_places <= 3, (
            f"[{source_name}] Expected at most 3 decimal places, "
            f"got {rate!r} ({decimal_places} decimal places)"
        )
        assert abs(rate - expected) < 1e-9, (
            f"[{source_name}] Expected {expected} after rounding, got {rate!r}"
        )


def test_currencyrate_source(node_factory, fake_rateserver):
    """Test currencyrate with a source argument returns that source's rate."""

    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
            f"slow,{fake_rateserver['url']}/slow,price",
        ],
    }
    l1 = node_factory.get_node(options=opts)

    result_fast = l1.rpc.call("currencyrate", ["USD", "fast"])
    LOGGER.info("currencyrate fast: %s", result_fast)
    assert result_fast["rate"] == float(fake_rateserver["state"]["fast"])

    result_slow = l1.rpc.call("currencyrate", ["USD", "slow"])
    LOGGER.info("currencyrate slow: %s", result_slow)
    assert result_slow["rate"] == float(fake_rateserver["state"]["slow"])

    expected_median = (
        fake_rateserver["state"]["fast"] + fake_rateserver["state"]["slow"]
    ) / 2
    result_median = l1.rpc.call("currencyrate", ["USD"])
    LOGGER.info("currencyrate median: %s", result_median)
    assert result_median["rate"] == float(expected_median)


def test_currencyrate_unknown_source(node_factory, fake_rateserver):
    """Test currencyrate with a non-existent source name returns an error."""

    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
        ],
    }
    l1 = node_factory.get_node(options=opts)

    with pytest.raises(RpcError, match="Unknown source `nonexistent`"):
        l1.rpc.call("currencyrate", ["USD", "nonexistent"])


def test_currencyrate_too_many_args(node_factory, fake_rateserver):
    """Test that all three RPC calls reject extra positional arguments."""

    opts = {
        "currencyrate-disable-source": ALL_RESOURCES,
        "currencyrate-add-source": [
            f"fast,{fake_rateserver['url']}/fast,price",
        ],
    }
    l1 = node_factory.get_node(options=opts)

    with pytest.raises(RpcError, match="Too many arguments"):
        l1.rpc.call("currencyrate", ["USD", "fast", "extra_arg"])

    with pytest.raises(RpcError, match="Too many arguments"):
        l1.rpc.call("listcurrencyrates", ["USD", "extra_arg"])

    with pytest.raises(RpcError, match="Too many arguments"):
        l1.rpc.call("currencyconvert", [100, "USD", "extra_arg"])

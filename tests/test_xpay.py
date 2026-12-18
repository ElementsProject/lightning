from fixtures import *  # noqa: F401,F403
from fixtures import TEST_NETWORK
from pyln.client import Millisatoshi, RpcError
from pyln.testing.utils import FUNDAMOUNT, only_one, scid_to_int
from utils import (
    TIMEOUT, first_scid, first_scidd, GenChannel, generate_gossip_store, wait_for,
    sync_blockheight,
)

import os
import pytest
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
import tempfile
import time
import unittest


def test_pay_fakenet(node_factory):
    hash1 = sha256(bytes.fromhex('00' + '00' * 31)).hexdigest()
    hash2 = sha256(bytes.fromhex('01' + '00' * 31)).hexdigest()
    failhash = '00' * 32

    # Create gossip map of channels from l2 (aka nodemap[0])
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=100_000),
                                             GenChannel(1, 2, capacity_sats=100_000),
                                             GenChannel(2, 3, capacity_sats=200_000)],
                                            nodemap={0: '033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a'})

    # l2 will warn l1 about its invalid gossip: ignore.
    l1, l2 = node_factory.line_graph(2,
                                     opts=[{'gossip_store_file': gsfile.name,
                                            'subdaemon': 'channeld:../tests/plugins/channeld_fakenet',
                                            'allow_warning': True}, {}])

    # l1 needs to know l2's shaseed for the channel so it can make revocations
    hsmfile = os.path.join(l2.daemon.lightning_dir, TEST_NETWORK, "hsm_secret")
    # Needs peer node id and channel dbid (1, it's the first channel), prints out:
    # "shaseed: xxxxxxx\n"
    shaseed = subprocess.check_output(["tools/lightning-hsmtool", "dumpcommitments", l1.info['id'], "1", "0", hsmfile]).decode('utf-8').strip().partition(": ")[2]
    l1.rpc.dev_peer_shachain(l2.info['id'], shaseed)

    # Failure from final (unknown payment hash)
    l1.rpc.sendpay(route=[{'id': l2.info['id'],
                           'channel': first_scid(l1, l2),
                           'delay': 18 + 6,
                           'amount_msat': 1000001},
                          {'id': nodemap[1],
                           'channel': '0x1x0',
                           'delay': 18,
                           'amount_msat': 100000}],
                   payment_hash=failhash)

    with pytest.raises(RpcError, match="WIRE_INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS") as err:
        l1.rpc.waitsendpay(payment_hash=failhash, timeout=TIMEOUT)

    assert err.value.error['data']['erring_node'] == nodemap[1]

    # Success from final (known payment hash)
    l1.rpc.sendpay(route=[{'id': l2.info['id'],
                           'channel': first_scid(l1, l2),
                           'delay': 18 + 6,
                           'amount_msat': 1000001},
                          {'id': nodemap[1],
                           'channel': '0x1x0',
                           'delay': 18,
                           'amount_msat': 100000}],
                   payment_hash=hash1)
    l1.rpc.waitsendpay(payment_hash=hash1, timeout=TIMEOUT)

    # Failure from node 2 (unknown scid)
    l1.rpc.sendpay(route=[{'id': l2.info['id'],
                           'channel': first_scid(l1, l2),
                           'delay': 18 + 6 + 6,
                           'amount_msat': 1000002},
                          {'id': nodemap[1],
                           'channel': '0x1x0',
                           'delay': 18 + 6,
                           'amount_msat': 1000001},
                          {'id': nodemap[2],
                           'channel': '1x1x0',
                           'delay': 18,
                           'amount_msat': 1000000},
                          {'id': nodemap[3],
                           'channel': '0x1x0',
                           'delay': 18,
                           'amount_msat': 100000}],
                   payment_hash=failhash)

    with pytest.raises(RpcError, match="WIRE_UNKNOWN_NEXT_PEER"):
        l1.rpc.waitsendpay(payment_hash=failhash, timeout=TIMEOUT)

    # MPP test
    l1.rpc.sendpay(partid=1,
                   amount_msat=200000,
                   route=[{'id': l2.info['id'],
                           'channel': first_scid(l1, l2),
                           'delay': 18 + 6,
                           'amount_msat': 1000001},
                          {'id': nodemap[1],
                           'channel': '0x1x0',
                           'delay': 18,
                           'amount_msat': 100000}],
                   payment_hash=hash2,
                   payment_secret=hash2)
    with pytest.raises(RpcError, match="WIRE_MPP_TIMEOUT"):
        l1.rpc.waitsendpay(payment_hash=hash2, timeout=60 + TIMEOUT, partid=1)

    # This one will actually work.
    l1.rpc.sendpay(partid=2,
                   groupid=2,
                   amount_msat=200000,
                   route=[{'id': l2.info['id'],
                           'channel': first_scid(l1, l2),
                           'delay': 18 + 6,
                           'amount_msat': 1000001},
                          {'id': nodemap[1],
                           'channel': '0x1x0',
                           'delay': 18,
                           'amount_msat': 100000}],
                   payment_hash=hash2,
                   payment_secret=hash2)

    l1.rpc.sendpay(partid=3,
                   groupid=2,
                   amount_msat=200000,
                   route=[{'id': l2.info['id'],
                           'channel': first_scid(l1, l2),
                           'delay': 18 + 6,
                           'amount_msat': 1000001},
                          {'id': nodemap[1],
                           'channel': '0x1x0',
                           'delay': 18,
                           'amount_msat': 100000}],
                   payment_hash=hash2,
                   payment_secret=hash2)

    l1.rpc.waitsendpay(payment_hash=hash2, timeout=TIMEOUT, partid=2)
    l1.rpc.waitsendpay(payment_hash=hash2, timeout=TIMEOUT, partid=3)


def test_xpay_simple(node_factory):
    l1, l2, l3, l4 = node_factory.get_nodes(4, opts={'may_reconnect': True})
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    node_factory.join_nodes([l3, l4], announce_channels=False)

    # BOLT-11, direct peer
    b11 = l2.rpc.invoice('10000msat', 'test_xpay_simple', 'test_xpay_simple bolt11')['bolt11']
    ret = l1.rpc.xpay(b11)
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_msat'] == 10000
    assert ret['amount_sent_msat'] == 10000

    PAY_INJECTPAYMENTONION_ALREADY_PAID = 219
    # Fails if we try to pay again
    b11_paid = b11
    with pytest.raises(RpcError, match="Already paid") as err:
        l1.rpc.xpay(b11_paid)
    assert err.value.error['code'] == PAY_INJECTPAYMENTONION_ALREADY_PAID

    # BOLT-11, indirect peer
    b11 = l3.rpc.invoice('10000msat', 'test_xpay_simple', 'test_xpay_simple bolt11')['bolt11']
    ret = l1.rpc.xpay(b11)
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_msat'] == 10000
    assert ret['amount_sent_msat'] == 10001

    # BOLT-11, routehint
    b11 = l4.rpc.invoice('10000msat', 'test_xpay_simple', 'test_xpay_simple bolt11')['bolt11']
    l1.rpc.xpay(b11)

    # BOLT-12 (with payer_note specified).
    offer = l3.rpc.offer('any')['bolt12']
    b12 = l1.rpc.fetchinvoice(offer, '100000msat')['invoice']
    l1.rpc.xpay(invstring=b12, payer_note="Payment for a cup of coffee")

    # BOLT-12, direct peer
    offer = l2.rpc.offer('any')['bolt12']
    b12 = l1.rpc.fetchinvoice(offer, '10000msat')['invoice']
    ret = l1.rpc.xpay(invstring=b12)
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_msat'] == 10000
    assert ret['amount_sent_msat'] == 10000

    # Failure from l4.
    b11 = l4.rpc.invoice('10000msat', 'test_xpay_simple2', 'test_xpay_simple2 bolt11')['bolt11']
    l4.rpc.delinvoice('test_xpay_simple2', 'unpaid')
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l1.rpc.xpay(b11)

    offer = l4.rpc.offer('any')['bolt12']
    b12 = l1.rpc.fetchinvoice(offer, '100000msat')['invoice']

    # Failure from l3 (with routehint)
    l4.stop()
    with pytest.raises(
        RpcError,
        match=(
            r"Failed after 1 attempts\. "
            r"We got temporary_channel_failure for the invoice's route hint \([0-9x]*/[01]\), "
            r"assuming it can't carry 10000msat\. "
            r"Then routing failed: We could not find a usable set of paths\. "
            r"We know from xpay-15 that destination has maximum "
            r"capacity 9999msat \(in 1 channels\)\."
        ),
    ):
        l1.rpc.xpay(b11)

    # Failure from l3 (with blinded path)
    with pytest.raises(
        RpcError,
        match=(
            r"Failed after 1 attempts\. "
            r"We got an error from inside the blinded path 0x0x0/1: "
            r"we assume it means insufficient capacity\. "
            r"Then routing failed: "
            r"We could not find a usable set of paths\. "
            r"We know from xpay-17 that destination has maximum "
            r"capacity 99999msat \(in 1 channels\)\."
        ),
    ):
        l1.rpc.xpay(b12)

    # Restart, try pay already paid one again.
    l1.restart()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    with pytest.raises(RpcError, match="Already paid"):
        l1.rpc.xpay(b11_paid)


def test_xpay_selfpay(node_factory):
    l1 = node_factory.get_node()

    b11 = l1.rpc.invoice(1000, "test_xpay_selfpay1", "test_xpay_selfpay1")['bolt11']
    offer = l1.rpc.offer('any')
    b12 = l1.rpc.fetchinvoice(offer['bolt12'], '1000msat')['invoice']

    l1.rpc.xpay(b11)
    l1.rpc.xpay(b12)


# These were obviously having a bad day at the time of the snapshot:
canned_gossmap_badnodes = [19, 53, 69, 72, 86]
FAKE_CHANNELD_LAYER = 'test_xpay_fake_channeld'


def setup_fake_channeld(node_factory, monkeypatch, fundamount, log_level):
    """l1 has a channel to l2, which runs channeld_fakenet and plays node 2134
    of the canned mainnet gossmap.  Returns l1 and the gossmap node ids."""
    outfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    nodeids = subprocess.check_output(['devtools/gossmap-compress',
                                       'decompress',
                                       '--node-map=2134=033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a',
                                       'tests/data/gossip-store-2026-02-03.compressed',
                                       outfile.name]).decode('utf-8').splitlines()

    # Same seed as test_askrene.py::test_askrene_fake_channeld
    monkeypatch.setenv("CHANNELD_FAKENET_SEED", "4")

    # l2 will warn l1 about its invalid gossip: ignore.
    # We throttle l1's gossip to avoid massive log spam.
    l1, l2 = node_factory.line_graph(2,
                                     fundamount=fundamount,
                                     opts=[{'gossip_store_file': outfile.name,
                                            'subdaemon': 'channeld:../tests/plugins/channeld_fakenet',
                                            'allow_warning': True,
                                            'dev-throttle-gossip': None,
                                            'log-level': log_level,
                                            'broken_log': 'Throttling (incoming|outgoing) peer',
                                            # xpay gets upset if it's aging when we remove cln-askrene!
                                            'dev-xpay-no-age': None,
                                            },
                                           {'allow_bad_gossip': True,
                                            'log-level': 'info',
                                            }])

    # l1 needs to know l2's shaseed for the channel so it can make revocations
    hsmfile = os.path.join(l2.daemon.lightning_dir, TEST_NETWORK, "hsm_secret")
    # Needs peer node id and channel dbid (1, it's the first channel), prints out:
    # "shaseed: xxxxxxx\n"
    shaseed = subprocess.check_output(["tools/lightning-hsmtool", "dumpcommitments", l1.info['id'], "1", "0", hsmfile]).decode('utf-8').strip().partition(": ")[2]
    l1.rpc.dev_peer_shachain(l2.info['id'], shaseed)

    l1.rpc.askrene_create_layer(layer=FAKE_CHANNELD_LAYER,
                                persistent=True)
    # FIXME: askrene-getroutes is not smart enough to solve the routing problem
    # for node #15 if this channel is enabled
    l1.rpc.askrene_update_channel(layer=FAKE_CHANNELD_LAYER,
                                  short_channel_id_dir='0x2134x0/0',
                                  enabled=False)
    return l1, nodeids


def fake_channeld_invoice(l1, chainparams, nodeids, n, preimage_hex, amount_msat):
    """Invoice from canned gossmap node #n, signed with its fake private key."""
    hash_hex = sha256(bytes.fromhex(preimage_hex)).hexdigest()
    inv = subprocess.check_output(["devtools/bolt11-cli",
                                   "encode",
                                   n.to_bytes(length=8, byteorder=sys.byteorder).hex() + '01' * 24,
                                   f"currency={chainparams['bip173_prefix']}",
                                   f"p={hash_hex}",
                                   f"s={'00' * 32}",
                                   "9=020000",  # option_basic_mpp
                                   f"d=Paying node {n}",
                                   f"amount={amount_msat}msat"]).decode('utf-8').strip()
    assert l1.rpc.decode(inv)['payee'] == nodeids[n]
    return inv


def wait_xpay_cleanup(l1):
    # Should be no reservations left (clean up happens after return though)
    wait_for(lambda: l1.rpc.askrene_listreservations() == {'reservations': []})

    # Wait for temporary layers to be gone too: only xpay's and ours remain.
    wait_for(lambda: len(l1.rpc.askrene_listlayers()['layers']) == 2)


def restart_askrene_check_layers(l1):
    """askrene should remember the layers it learned across restarts."""
    layers = l1.rpc.askrene_listlayers()
    l1.rpc.plugin_stop("cln-askrene")
    l1.rpc.plugin_start(os.path.join(os.getcwd(), 'plugins/cln-askrene'))
    layers_after = l1.rpc.askrene_listlayers()
    assert sorted(layers['layers'], key=lambda layer: layer['layer']) == \
           sorted(layers_after['layers'], key=lambda layer: layer['layer'])


@pytest.mark.slow_test
@unittest.skipIf(TEST_NETWORK != 'regtest', '29-way split for node 17 is too dusty on elements')
@pytest.mark.parametrize("slow_mode", [False, True])
def test_xpay_fake_channeld(monkeypatch, node_factory, bitcoind, chainparams, slow_mode):
    """simply using askrene's API and sendpay we were able to pay the first 100
    nodes 100k sats on test_askrene_fake_channeld, we should be able to
    reproduce that with xpay as well."""
    # same amounts as test_askrene.py::test_askrene_fake_channeld,
    AMOUNT = 100_000_000

    # This is in sats, so 1000x amount we send.
    # Suppress debug and below because logs are huge
    l1, nodeids = setup_fake_channeld(node_factory, monkeypatch,
                                      fundamount=AMOUNT, log_level='info')

    # Toggle whether we wait for all the parts to finish.
    l1.rpc.setconfig('xpay-slow-mode', slow_mode)
    failed_parts = []
    for n in range(0, 100):
        if n in canned_gossmap_badnodes:
            continue

        print(f"PAYING Node #{n}")

        inv = fake_channeld_invoice(l1, chainparams, nodeids, n,
                                    preimage_hex=bytes([n]).hex() + '00' * 31,
                                    amount_msat=AMOUNT)
        failed_parts.append(l1.rpc.xpay(invstring=inv,
                                        layers=[FAKE_CHANNELD_LAYER])['failed_parts'])

    wait_xpay_cleanup(l1)

    # no failed parts?!, that was too easy then
    assert all(n == 0 for n in failed_parts)

    # FIXME: channeld_fakenet doesn't restart properly, so just redo xpay.
    restart_askrene_check_layers(l1)


def test_xpay_timeout(node_factory, executor):
    #         ->l3->
    # l1->l2<        >l4
    #         ->l5->
    l1, l2, l3, l4, l5 = node_factory.get_nodes(5, opts={'dev-no-reconnect': None})

    node_factory.join_nodes([l1, l2, l3, l4], wait_for_announce=True)
    node_factory.join_nodes([l2, l5, l4], fundamount=FUNDAMOUNT // 2, wait_for_announce=True)

    # Make sure l1 sees both paths.
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 5 * 2)

    # Break l3->l4
    l3.rpc.disconnect(l4.info['id'], force=True)

    b11 = l4.rpc.invoice('100000sat', 'test_xpay_timeout', 'test_xpay_timeout')['bolt11']
    fut = executor.submit(l1.rpc.xpay, invstring=b11, retry_for=0)

    with pytest.raises(RpcError, match=r"Timed out after after 1 attempts"):
        fut.result(TIMEOUT)


@pytest.mark.slow_test
@unittest.skipIf(TEST_NETWORK != 'regtest', '29-way split for node 17 is too dusty on elements')
def test_xpay_fake_channeld_probe(monkeypatch, node_factory, bitcoind, chainparams):
    """We can't pay 100 nodes 1M, we don't have enough outgoing liquidity on
    #2134.  Yet we can make as many probe payments as we want."""
    pay_amount_sat = 1000_000
    amount_msat = pay_amount_sat * 1000

    # We need debug logs to count the failed parts below.
    l1, nodeids = setup_fake_channeld(node_factory, monkeypatch,
                                      fundamount=pay_amount_sat * 10,
                                      log_level='debug')

    # Toggle whether we wait for all the parts to finish.
    l1.rpc.setconfig("xpay-slow-mode", True)

    # channeld_fakenet logs every part it fails to forward.
    failure_re = re.compile(
        r"channeld-chan#1: Failing payment at .* "
        r"due to WIRE_TEMPORARY_CHANNEL_FAILURE"
    )

    # we don't have enough money to pay 100 nodes, instead we do probes
    def send_probes(num_nodes, skip=()):
        failed_parts = []
        for n in range(0, num_nodes):
            if n in canned_gossmap_badnodes or n in skip:
                continue

            print(f"PAYING Node #{n}")

            # This preimage is not known by the destination, we use these to probe
            # the path, this only works because channeld_fakenet.c only checks if
            # the payment hash is known only after all parts have arrived.
            inv = fake_channeld_invoice(l1, chainparams, nodeids, n,
                                        preimage_hex=bytes([n]).hex() + "deadbeef" + "00" * 27,
                                        amount_msat=amount_msat)

            # Remember where the log was before this probe, so we only count
            # the failures belonging to it.
            l1.daemon.logs_catchup()
            log_mark = len(l1.daemon.logs)

            # A failure with "incorrect_or_unknown_payment_details" means we hit the
            # final node with the entire amount, this is a probe success.
            with pytest.raises(
                RpcError,
                match=r"Destination said it doesn't know invoice: incorrect_or_unknown_payment_details",
            ):
                l1.rpc.xpay(invstring=inv, layers=[FAKE_CHANNELD_LAYER])

            wait_xpay_cleanup(l1)

            # Count the parts that failed with TEMPORARY_CHANNEL_FAILURE since
            # log_mark.  The expected final failure at the destination is
            # "incorrect_or_unknown_payment_details", so it is not counted.
            l1.daemon.logs_catchup()
            failed_parts.append(
                sum(1 for line in l1.daemon.logs[log_mark:] if failure_re.search(line))
            )

        return failed_parts

    # FIXME: second round fails at nodes #5 and #59, it shouldn't,
    # also we get more failed parts in the second round at node 88
    skip = (5, 59, 88)

    # First round of probes we start with no knowledge
    failed_first_round = send_probes(100, skip=skip)

    # FIXME: channeld_fakenet doesn't restart properly, we only restart askrene
    restart_askrene_check_layers(l1)

    # in the second round we have already known some information about the
    # network, hence we expect at least less failures, ideally zero
    failed_second_round = send_probes(100, skip=skip)

    # we expect at least fewer failures in the second round than in the first
    assert all(x >= y for x, y in zip(failed_first_round, failed_second_round))

    # stronger condition: we expect zero failures in the second round, we have
    # already probed those destinations
    assert sum(failed_second_round) == 0


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_xpay_partial_msat(node_factory, executor):
    l1, l2, l3 = node_factory.line_graph(3)

    inv = l3.rpc.invoice(100000000, "inv", "inv")

    with pytest.raises(RpcError, match="partial_msat must be less or equal to total amount 10000000"):
        l2.rpc.xpay(invstring=inv['bolt11'], partial_msat=100000001)

    # This will fail with an MPP timeout.
    with pytest.raises(RpcError, match=r"Timed out after after 1 attempts\. Payment of 90000000msat reached destination, but timed out before the rest arrived\."):
        l2.rpc.xpay(invstring=inv['bolt11'], partial_msat=90000000)

    # This will work like normal.
    l2.rpc.xpay(invstring=inv['bolt11'], partial_msat=100000000)

    # Make sure l3 can pay to l2 now.
    wait_for(lambda: only_one(l3.rpc.listpeerchannels()['channels'])['spendable_msat'] > 1001)

    # Now we can combine together to pay l2:
    inv = l2.rpc.invoice('any', "inv", "inv")

    # If we specify different totals, this *won't work*
    l1pay = executor.submit(l1.rpc.xpay, invstring=inv['bolt11'], amount_msat=10000, partial_msat=9000)
    l3pay = executor.submit(l3.rpc.xpay, invstring=inv['bolt11'], amount_msat=10001, partial_msat=1001)

    # BOLT #4:
    # - SHOULD fail the entire HTLC set if `total_msat` is not
    #   the same for all HTLCs in the set.
    with pytest.raises(RpcError, match=r"Unexpected error \(final_incorrect_htlc_amount\) from final node"):
        l3pay.result(TIMEOUT)
    with pytest.raises(RpcError, match=r"Unexpected error \(final_incorrect_htlc_amount\) from final node"):
        l1pay.result(TIMEOUT)

    # But same amount, will combine forces!
    l1pay = executor.submit(l1.rpc.xpay, invstring=inv['bolt11'], amount_msat=10000, partial_msat=9000)
    l3pay = executor.submit(l3.rpc.xpay, invstring=inv['bolt11'], amount_msat=10000, partial_msat=1000)

    l1pay.result(TIMEOUT)
    l3pay.result(TIMEOUT)


def test_xpay_takeover(node_factory, executor):
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True,
                                         opts={'xpay-handle-pay': True,
                                               'allow-deprecated-apis': True})

    # Simple bolt11/bolt12 payment.
    inv = l3.rpc.invoice(100000, "test_xpay_takeover1", "test_xpay_takeover1")['bolt11']
    l1.rpc.pay(inv)
    l1.daemon.wait_for_log('Calling rpc_command hook of plugin cln-xpay')
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    # Quickly test that xpay does NOT receive other commands now.
    l1.rpc.help()
    assert not l1.daemon.is_in_log('Calling rpc_command hook of plugin cln-xpay',
                                   start=l1.daemon.logsearch_start)

    # Array version
    inv = l3.rpc.invoice(100000, "test_xpay_takeover2", "test_xpay_takeover2")['bolt11']
    subprocess.check_output(['cli/lightning-cli',
                             '--network={}'.format(TEST_NETWORK),
                             '--lightning-dir={}'
                             .format(l1.daemon.lightning_dir),
                             'pay',
                             inv])
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    offer = l3.rpc.offer(100000, "test_xpay_takeover2")['bolt12']
    b12 = l1.rpc.fetchinvoice(offer)['invoice']
    l1.rpc.pay(b12)
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    # BOLT-11 with amount.
    inv = l3.rpc.invoice('any', "test_xpay_takeover3", "test_xpay_takeover3")['bolt11']
    l1.rpc.pay(inv, amount_msat=10000)
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    # Array version
    inv = l3.rpc.invoice('any', "test_xpay_takeover4", "test_xpay_takeover4")['bolt11']
    subprocess.check_output(['cli/lightning-cli',
                             '--network={}'.format(TEST_NETWORK),
                             '--lightning-dir={}'
                             .format(l1.daemon.lightning_dir),
                             'pay',
                             inv, "10000"])
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    # retry_for, maxfee and partial_msat all work
    inv = l3.rpc.invoice('any', "test_xpay_takeover5", "test_xpay_takeover5")['bolt11']

    fut1 = executor.submit(l1.rpc.pay, bolt11=inv, amount_msat=2000, retry_for=0, maxfee=100, partial_msat=1000)
    l1.daemon.wait_for_log('Redirecting pay->xpay')
    fut2 = executor.submit(l2.rpc.pay, bolt11=inv, amount_msat=2000, retry_for=0, maxfee=0, partial_msat=1000)
    l2.daemon.wait_for_log('Redirecting pay->xpay')
    fut1.result(TIMEOUT)
    fut2.result(TIMEOUT)

    # Three-array-arg replacements don't work.
    inv = l3.rpc.invoice('any', "test_xpay_takeover6", "test_xpay_takeover6")['bolt11']
    subprocess.check_output(['cli/lightning-cli',
                             '--network={}'.format(TEST_NETWORK),
                             '--lightning-dir={}'
                             .format(l1.daemon.lightning_dir),
                             'pay',
                             inv, "10000", 'label'])
    l1.daemon.wait_for_log(r'Not redirecting pay \(only handle 1 or 2 args\): ')

    # Label gets maintained.
    inv = l3.rpc.invoice('any', "test_xpay_takeover7", "test_xpay_takeover7")
    l1.rpc.pay(inv['bolt11'], amount_msat=10000, label='test_xpay_takeover7')
    l1.daemon.wait_for_log('Redirecting pay->xpay')
    assert any(p.get('label') == 'test_xpay_takeover7' for p in l1.rpc.listsendpays()['payments'])

    # Other args are ignored.
    inv = l3.rpc.invoice('any', "test_xpay_takeover8", "test_xpay_takeover8")
    l1.rpc.pay(inv['bolt11'], amount_msat=10000, riskfactor=1)
    l1.daemon.wait_for_log('Unknown arg "riskfactor", xpay will ignore it.')
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    # Test that it's really dynamic.
    l1.rpc.setconfig('xpay-handle-pay', False)

    # There's no log for this though!
    inv = l3.rpc.invoice(100000, "test_xpay_takeover12", "test_xpay_takeover12")['bolt11']
    realpay = l1.rpc.pay(inv)
    assert not l1.daemon.is_in_log('Redirecting pay->xpay',
                                   start=l1.daemon.logsearch_start)

    l1.rpc.setconfig('xpay-handle-pay', True)
    inv = l3.rpc.invoice(100000, "test_xpay_takeover13", "test_xpay_takeover13")['bolt11']
    xpay = l1.rpc.pay(inv)
    l1.daemon.wait_for_log('Redirecting pay->xpay')

    # They should look the same!  Same keys, same types
    assert {k: type(v) for k, v in realpay.items()} == {k: type(v) for k, v in xpay.items()}
    for f in ('created_at', 'payment_hash', 'payment_preimage'):
        del realpay[f]
        del xpay[f]
    assert xpay == {'amount_msat': 100000,
                    'amount_sent_msat': 100002,
                    'destination': l3.info['id'],
                    'parts': 1,
                    'status': 'complete'}
    assert realpay == xpay

    # We get destination and amount_msat in listsendpays and listpays.
    ret = only_one(l1.rpc.listsendpays(inv)['payments'])
    assert ret['destination'] == l3.info['id']
    assert ret['amount_msat'] == 100000
    assert ret['amount_sent_msat'] > 100000

    ret = only_one(l1.rpc.listpays(inv)['pays'])
    assert ret['destination'] == l3.info['id']
    assert ret['amount_msat'] == 100000
    assert ret['amount_sent_msat'] > 100000

    # Test maxfeepercent.
    inv = l3.rpc.invoice(100000, "test_xpay_takeover14", "test_xpay_takeover14")['bolt11']
    with pytest.raises(RpcError, match=r"Could not find route without excessive cost"):
        l1.rpc.pay(bolt11=inv, maxfeepercent=0.001, exemptfee=0)
    l1.daemon.wait_for_log('plugin-cln-xpay: Converted maxfeepercent=0.001, exemptfee=0 to maxfee 1msat')

    # Exemptfee default more than covers it.
    l1.rpc.pay(bolt11=inv, maxfeepercent=0.25)
    l1.daemon.wait_for_log('Converted maxfeepercent=0.25, exemptfee=UNSET to maxfee 5000msat')


def test_xpay_takeover_null_parms(node_factory, executor):
    """Test passing through RPC a list of parameters some of which have null
    json value."""
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True, opts={"xpay-handle-pay": True,
                                         "allow-deprecated-apis": True}
    )

    # Amount argument is null.
    inv = l3.rpc.invoice(100000, "test_xpay_takeover1", "test_xpay_takeover1")["bolt11"]
    l1.rpc.call("pay", [inv, None])
    l1.daemon.wait_for_log("Redirecting pay->xpay")

    # Amount argument is given
    inv = l3.rpc.invoice("any", "test_xpay_takeover2", "test_xpay_takeover2")["bolt11"]
    l1.rpc.call("pay", [inv, "100sat"])
    l1.daemon.wait_for_log("Redirecting pay->xpay")

    # bolt11 invoice cannot be NULL
    with pytest.raises(RpcError, match=r"missing required parameter: bolt11"):
        l1.rpc.call("pay", [None, "100sat"])
    l1.daemon.wait_for_log(r"Not redirecting pay \(missing bolt11 parameter\)")


def test_xpay_preapprove(node_factory):
    l1, l2 = node_factory.line_graph(2, opts={'dev-hsmd-fail-preapprove': None})

    inv = l2.rpc.invoice(100000, "test_xpay_preapprove", "test_xpay_preapprove")['bolt11']

    with pytest.raises(RpcError, match=r"invoice was declined"):
        l1.rpc.check('xpay', invstring=inv)

    with pytest.raises(RpcError, match=r"invoice was declined"):
        l1.rpc.xpay(inv)


def test_xpay_maxdelay(node_factory):
    l1, l2 = node_factory.line_graph(2, wait_for_announce=True)

    inv = l2.rpc.invoice('10000msat', 'test_xpay_maxdelay', 'test_xpay_maxdelay')["bolt11"]

    with pytest.raises(RpcError, match=r"Could not find route without excessive delays"):
        l1.rpc.xpay(invstring=inv, maxdelay=1)


def test_xpay_unannounced(node_factory):
    l1, l2 = node_factory.line_graph(2, announce_channels=False)

    # BOLT-11, direct peer
    b11 = l2.rpc.invoice('10000msat', 'test_xpay_unannounced', 'test_xpay_unannounced bolt11')['bolt11']
    ret = l1.rpc.xpay(b11)
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_msat'] == 10000
    assert ret['amount_sent_msat'] == 10000

    # BOLT-12, direct peer
    offer = l2.rpc.offer('any')['bolt12']
    b12 = l1.rpc.fetchinvoice(offer, '100000msat')['invoice']
    l1.rpc.xpay(b12)


def test_xpay_zeroconf(node_factory):
    zeroconf_plugin = Path(__file__).parent / "plugins" / "zeroconf-selective.py"
    l1, l2 = node_factory.get_nodes(2,
                                    opts=[{},
                                          {'plugin': zeroconf_plugin,
                                           'zeroconf_allow': 'any'}])

    l1.fundwallet(FUNDAMOUNT * 2)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.rpc.fundchannel(l2.info['id'], amount=FUNDAMOUNT, announce=False, mindepth=0)

    wait_for(lambda: all([c['state'] == 'CHANNELD_NORMAL' for c in l1.rpc.listpeerchannels()['channels'] + l2.rpc.listpeerchannels()['channels']]))

    # BOLT-11, direct peer
    b11 = l2.rpc.invoice('10000msat', 'test_xpay_unannounced', 'test_xpay_unannounced bolt11')['bolt11']
    ret = l1.rpc.xpay(b11)
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_msat'] == 10000
    assert ret['amount_sent_msat'] == 10000

    # BOLT-12, direct peer
    offer = l2.rpc.offer('any')['bolt12']
    b12 = l1.rpc.fetchinvoice(offer, '100000msat')['invoice']
    l1.rpc.xpay(b12)


def test_xpay_no_mpp(node_factory, chainparams):
    """Suppress mpp, resulting in a single payment part"""
    l1, l2, l3, l4 = node_factory.get_nodes(4)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    node_factory.join_nodes([l1, l4, l3], wait_for_announce=True)

    # Amount needs to be enought that it bothers splitting, but not
    # so much that it can't pay without mpp.
    AMOUNT = 500000000

    # We create a version of this which doesn't support MPP
    no_mpp = l3.rpc.invoice(AMOUNT, 'test_xpay_no_mpp2', 'test_xpay_no_mpp without mpp')
    b11_no_mpp = subprocess.check_output(["devtools/bolt11-cli",
                                          "encode",
                                          # secret for l3
                                          "79893b45d1e57cf2ebf302af91aa52c9e573f638a61a83c6e603a331b53f452c",
                                          f"currency={chainparams['bip173_prefix']}",
                                          f"p={no_mpp['payment_hash']}",
                                          f"s={no_mpp['payment_secret']}",
                                          f"d=Paying l3 without mpp",
                                          f"amount={AMOUNT}"]).decode('utf-8').strip()

    # This should not mpp!
    ret = l1.rpc.xpay(b11_no_mpp)
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_msat'] == AMOUNT
    assert ret['amount_sent_msat'] == AMOUNT + AMOUNT // 100000 + 1


def test_xpay_bolt12_no_mpp(node_factory, chainparams):
    """If we force it, we use MPP even if BOLT12 invoice doesn't say we should"""
    # l4 needs dev-allow-localhost so it considers itself to have an advertized address, and doesn't create a blinded path from l2/l4.
    opts = [{}, {}, {'dev-force-features': -17, 'dev-allow-localhost': None}, {}]

    l1, l2, l3, l4 = node_factory.get_nodes(4, opts=opts)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    node_factory.join_nodes([l1, l4, l3], wait_for_announce=True)

    # Amount needs to be enought that it bothers splitting, but not
    # so much that it can't pay without mpp.
    AMOUNT = 800000000

    # l2 will advertize mpp, l3 won't.
    l2offer = l2.rpc.offer(AMOUNT, 'test_xpay_bolt12_no_mpp')
    invl2 = l1.rpc.fetchinvoice(l2offer['bolt12'])
    l3offer = l3.rpc.offer(AMOUNT, 'test_xpay_bolt12_no_mpp')
    invl3 = l1.rpc.fetchinvoice(l3offer['bolt12'])

    assert l1.rpc.decode(invl2['invoice'])['invoice_features'] == "020000"
    assert l1.rpc.decode(invl3['invoice'])['invoice_features'] == ""

    ret = l1.rpc.xpay(invl3['invoice'])
    assert ret['failed_parts'] == 0
    assert ret['successful_parts'] == 1
    assert ret['amount_sent_msat'] == AMOUNT + AMOUNT // 100000 + 1
    assert ret['amount_msat'] == AMOUNT


def test_xpay_slow_mode(node_factory, bitcoind):
    # l1 -> l2 -> l3 -> l5
    #         \-> l4 -/^
    l1, l2, l3, l4, l5 = node_factory.get_nodes(5, opts=[{'xpay-slow-mode': True},
                                                         {}, {}, {}, {}])
    node_factory.join_nodes([l2, l3, l5])
    node_factory.join_nodes([l2, l4, l5])

    # Make sure l1 can see all paths.
    node_factory.join_nodes([l1, l2])
    bitcoind.generate_block(5)
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 10)

    # First try an MPP which fails
    inv = l5.rpc.invoice(800000000, 'test_xpay_slow_mode_fail', 'test_xpay_slow_mode_fail', preimage='01' * 32)['bolt11']
    l5.rpc.delinvoice('test_xpay_slow_mode_fail', status='unpaid')

    with pytest.raises(RpcError, match=r"Destination said it doesn't know invoice: incorrect_or_unknown_payment_details"):
        l1.rpc.xpay(inv)

    # Now a successful one
    inv = l5.rpc.invoice(800000000, 'test_xpay_slow_mode', 'test_xpay_slow_mode', preimage='00' * 32)['bolt11']

    assert l1.rpc.xpay(inv) == {'payment_preimage': '00' * 32,
                                'amount_msat': 800000000,
                                'amount_sent_msat': 800016004,
                                'failed_parts': 0,
                                'successful_parts': 2}


@pytest.mark.parametrize("slow_mode", [False, True])
def test_fail_after_success(node_factory, bitcoind, executor, slow_mode):
    # l1 -> l2 -> l3 -> l5
    #         \-> l4 -/^
    l1, l2, l3, l4, l5 = node_factory.get_nodes(5, opts=[{'xpay-slow-mode': slow_mode},
                                                         {},
                                                         {},
                                                         {'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC']},
                                                         {}])
    node_factory.join_nodes([l2, l3, l5])
    node_factory.join_nodes([l2, l4, l5])

    # Make sure l1 can see all paths.
    node_factory.join_nodes([l1, l2])
    bitcoind.generate_block(5)
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 10)

    inv = l5.rpc.invoice(800000000, 'test_xpay_slow_mode', 'test_xpay_slow_mode', preimage='00' * 32)['bolt11']
    fut = executor.submit(l1.rpc.xpay, invstring=inv, retry_for=0, dev_use_shadow=False)

    # Part via l3 is fine.  Part via l4 is stuck, so we kill l4 and mine
    # blocks to make l2 force close.
    l4.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')
    l4.stop()

    # We return as soon as the first part succeeds: a success is final,
    # even in slow mode (which only waits for all parts before returning
    # *failure*).
    assert fut.result(TIMEOUT) == {'payment_preimage': '00' * 32,
                                   'amount_msat': 800000000,
                                   'amount_sent_msat': 800016004,
                                   'failed_parts': 0,
                                   'successful_parts': 2}

    # Retrying while the stuck part is still pending can never end up
    # sending an HTLC for this hash again: we may succeed with the known
    # preimage, be told it's already paid, or even fail to route at all
    # (the first attempt's reservations are still held), but it must
    # *not* be reported as "still in progress".
    num_htlcs = len(l1.rpc.listsendpays(payment_hash=l1.rpc.decode(inv)['payment_hash'])['payments'])
    try:
        res = l1.rpc.xpay(inv)
        assert res['payment_preimage'] == '00' * 32
    except RpcError as e:
        assert 'still in progress' not in e.error['message']
    assert len(l1.rpc.listsendpays(payment_hash=l1.rpc.decode(inv)['payment_hash'])['payments']) == num_htlcs

    # Time it out, l2 will collect it.
    bitcoind.generate_block(13)
    l2.daemon.wait_for_log('Peer permanent failure in CHANNELD_NORMAL: Offered HTLC 0 SENT_ADD_ACK_REVOCATION cltv 124 hit deadline')
    bitcoind.generate_block(3, wait_for_mempool=1)

    l1.daemon.wait_for_log(r"UNUSUAL.*Destination accepted partial payment, failed a part \(Error permanent_channel_failure for path ->033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a->02287bfac8b99b35477ebe9334eede1e32b189e24644eb701c079614712331cec0->0258f3ff3e0853ccc09f6fe89823056d7c0c55c95fab97674df5e1ad97a72f6265, from 033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a\)")
    # Could be either way around, check both
    line = l1.daemon.is_in_log(r"UNUSUAL.*Destination accepted partial payment, failed a part")
    assert re.search(r'but accepted only .* of 800000000msat\.  Winning\?!', line)


def test_xpay_twohop_bug(node_factory, bitcoind):
    """From https://github.com/ElementsProject/lightning/issues/8119:
    Oh, interesting! I tried again and got a two-hop blinded path. xpay returned the same error you saw while pay was successful.

lightning-cli xpay lni1qqgv5nalmz08ukj4av074kyk6pepq93pqvvhnlnvurnfanndnxjtcjnmxrkj92xtsupa6lwjm7hkr8s8zflqk5sz82v9gqzcyypu03lyetn3ayp8p5798mz4der4xexkxxxu8ck0m25gmjaaj3n5scaql5q0uquxfmcztl0gldv8mxy3sm8x5jscdz27u39fy6luxu8zcdn9j73l3upaypvngk89elemj7cvu9v57r28k65e4jtlsr0vd66yzwrw2uzyvjczq0sd8fk6vazvrxvnks7hdqkl3lar4ff4a2ccjpltacz8z6tw6lunvqzrlrvyu3rkyylgd0splzr0xs3cccmzmfllyu7k06gclf9wx5n463z5arlwz2frk9a6lnfrvjdh3znsppxc4v8ahdy7e0y3us5rww0lcdxqj6psx87tgwvm3u260gc25frw9c4t368cecy3f5flll87tgk2uva09mncqqe9qqq0vdm023df0eetknvgcxk5yuupg8j5a5jtdmpj0u5unp8f3g2gskpma8l53sd5vmsfcrlr4rm7y9n2y8qqqqp7sqqqq8espgsqqqqqqqqqqqqqqqqqqqqq73qqqqq2gpr8hefjt2pqdgsfqcr3r5kcckf6sgtmkwuds8wp5uc7j0zcj0d9lsgl47vl95y25q36nzhqxqsqqzczzqce08lxec8xnm8xmxdyh398kv8dy25vhpcrm47a9ha0vx0qwyn7p0cyqt925k662c9kelq545l944k3j9gdvmkfm2ev2pqpnslmx8qvuwx3jqg4u8ful39aq0tlzujjd2yagjndcd2q42r5hvydx0lxe58mdrgs
{
   "code": 209,
   "message": "Failed after 1 attempts. We got an error from inside the blinded path 0x0x0/1: we assume it means insufficient capacity. Then routing failed: We could not find a usable set of paths.  The shortest path is 858132x1647x1->861005x2291x1->0x0x0, but 0x0x0/1 layer xpay-0 says max is 14999msat"
}
lightning-cli pay lni1qqgv5nalmz08ukj4av074kyk6pepq93pqvvhnlnvurnfanndnxjtcjnmxrkj92xtsupa6lwjm7hkr8s8zflqk5sz82v9gqzcyypu03lyetn3ayp8p5798mz4der4xexkxxxu8ck0m25gmjaaj3n5scaql5q0uquxfmcztl0gldv8mxy3sm8x5jscdz27u39fy6luxu8zcdn9j73l3upaypvngk89elemj7cvu9v57r28k65e4jtlsr0vd66yzwrw2uzyvjczq0sd8fk6vazvrxvnks7hdqkl3lar4ff4a2ccjpltacz8z6tw6lunvqzrlrvyu3rkyylgd0splzr0xs3cccmzmfllyu7k06gclf9wx5n463z5arlwz2frk9a6lnfrvjdh3znsppxc4v8ahdy7e0y3us5rww0lcdxqj6psx87tgwvm3u260gc25frw9c4t368cecy3f5flll87tgk2uva09mncqqe9qqq0vdm023df0eetknvgcxk5yuupg8j5a5jtdmpj0u5unp8f3g2gskpma8l53sd5vmsfcrlr4rm7y9n2y8qqqqp7sqqqq8espgsqqqqqqqqqqqqqqqqqqqqq73qqqqq2gpr8hefjt2pqdgsfqcr3r5kcckf6sgtmkwuds8wp5uc7j0zcj0d9lsgl47vl95y25q36nzhqxqsqqzczzqce08lxec8xnm8xmxdyh398kv8dy25vhpcrm47a9ha0vx0qwyn7p0cyqt925k662c9kelq545l944k3j9gdvmkfm2ev2pqpnslmx8qvuwx3jqg4u8ful39aq0tlzujjd2yagjndcd2q42r5hvydx0lxe58mdrgs
{
   "destination": "031979fe6ce0e69ece6d99a4bc4a7b30ed22a8cb8703dd7dd2dfaf619e07127e0b",
   "payment_hash": "6a209060711d2d8c593a8217bb3b8d81dc1a731e93c5893da5fc11faf99f2d08",
   "created_at": 1740526413.632475833,
   "parts": 1,
   "amount_msat": 16007,
   "amount_sent_msat": 16010,
   "payment_preimage": "c6c75b93dbbdbc5082350a4396afec0232ff4400ea0c9f053b977f4389f501bf",
   "status": "complete"
}
    """
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True,
                                         opts=[{'cltv-delta': 50},
                                               {'cltv-delta': 100},
                                               {'cltv-delta': 200}])

    # Connect l3->l4 via private channel, to force blinded path
    l4 = node_factory.get_node(options={'cltv-final': 400})
    node_factory.join_nodes([l3, l4], announce_channels=False)

    # Make sure l4 sees all the gossip
    wait_for(lambda: len(l4.rpc.listchannels()['channels']) == 2 * 2)

    offer = l4.rpc.offer('any')
    inv = l1.rpc.fetchinvoice(offer['bolt12'], '15000msat')['invoice']

    # Inserts a blinded path
    path = only_one(l1.rpc.decode(inv)['invoice_paths'])
    assert path['first_node_id'] == l3.info['id']
    assert len(path['path']) == 2
    assert path['payinfo']['cltv_expiry_delta'] == 200 + 400

    # Make sure l1 is on correct height, so CLTV is as expected.
    sync_blockheight(bitcoind, [l1])

    # This works.
    l1.rpc.xpay(inv)
    # CLTV is blockheight (110) + 1 + 100 + 200 + 400
    l1.daemon.wait_for_log(f'Adding HTLC 0 amount=15002msat cltv={110 + 1 + 100 + 200 + 400}')

    inv = l1.rpc.fetchinvoice(offer['bolt12'], '15000msat')['invoice']
    # This doesn't!
    l1.rpc.xpay(inv)
    l1.daemon.wait_for_log(f'Adding HTLC 1 amount=15002msat cltv={110 + 1 + 100 + 200 + 400}')


def test_attempt_notifications(node_factory):
    def zero_fields(obj, fieldnames):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in fieldnames:
                    obj[k] = 0
                else:
                    zero_fields(v, fieldnames)
        elif isinstance(obj, list):
            for item in obj:
                zero_fields(item, fieldnames)
        # other types are ignored
        return obj

    part_starts = []
    part_ends = []

    def setup(plugin):
        @plugin.subscribe("pay_part_start")
        def on_pay_part_start(origin, **kwargs):
            part_starts.append(kwargs)

        @plugin.subscribe("pay_part_end")
        def on_pay_part_end(origin, **kwargs):
            part_ends.append(kwargs)

        @plugin.subscribe("pay_success")
        def on_pay_success(origin, pay_success, **kwargs):
            pass

        @plugin.subscribe("custom")
        def on_custom_notification(origin, message, **kwargs):
            pass

        @plugin.subscribe("ididntannouncethis")
        def on_faulty_emit(origin, payload, **kwargs):
            pass

        @plugin.method("emit")
        def emit(plugin):
            """Emit a simple string notification to topic "custom" """
            plugin.notify("custom", {'message': "Hello world"})

        @plugin.method("faulty-emit")
        def faulty_emit(plugin):
            """Emit a simple string notification to topic "custom" """
            plugin.notify("ididntannouncethis", {'message': "Hello world"})

        plugin.add_notification_topic("custom")

    l1 = node_factory.get_node(inline_plugin=setup)
    l2 = node_factory.get_node()
    l3 = node_factory.get_node()
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)

    scid12 = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['short_channel_id']
    scid12_dir = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['direction']
    scid23 = only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['short_channel_id']
    scid23_dir = only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['direction']
    inv1 = l3.rpc.invoice(5000000, 'test_attempt_notifications1', 'test_attempt_notifications1')
    l1.rpc.xpay(inv1['bolt11'])

    wait_for(lambda: len(part_starts) >= 1)
    data = zero_fields(part_starts.pop(0), ['groupid'])
    expected = {'pay_part_start':
                {'payment_hash': inv1['payment_hash'],
                 'groupid': 0,
                 'partid': 1,
                 'total_payment_msat': 5000000,
                 'attempt_msat': 5000000,
                 'hops': [{'next_node': l2.info['id'],
                           'short_channel_id': scid12,
                           'direction': scid12_dir,
                           'channel_in_msat': 5000051,
                           'channel_out_msat': 5000051},
                          {'next_node': l3.info['id'],
                           'short_channel_id': scid23,
                           'direction': scid23_dir,
                           'channel_in_msat': 5000051,
                           'channel_out_msat': 5000000}]}}
    assert data == expected

    wait_for(lambda: len(part_ends) >= 1)
    data = zero_fields(part_ends.pop(0), ('duration', 'groupid'))
    expected = {'pay_part_end':
                {'payment_hash': inv1['payment_hash'],
                 'status': 'success',
                 'duration': 0,
                 'groupid': 0,
                 'partid': 1}}
    assert data == expected

    inv2 = l3.rpc.invoice(10000000, 'test_attempt_notifications2', 'test_attempt_notifications2')
    l3.rpc.delinvoice('test_attempt_notifications2', "unpaid")

    # Final node failure
    with pytest.raises(RpcError, match=r"Destination said it doesn't know invoice: incorrect_or_unknown_payment_details"):
        l1.rpc.xpay(inv2['bolt11'])

    wait_for(lambda: len(part_starts) >= 1)
    data = zero_fields(part_starts.pop(0), ['groupid'])
    expected = {'pay_part_start':
                {'payment_hash': inv2['payment_hash'],
                 'groupid': 0,
                 'partid': 1,
                 'total_payment_msat': 10000000,
                 'attempt_msat': 10000000,
                 'hops': [{'next_node': l2.info['id'],
                           'short_channel_id': scid12,
                           'direction': scid12_dir,
                           'channel_in_msat': 10000101,
                           'channel_out_msat': 10000101},
                          {'next_node': l3.info['id'],
                           'short_channel_id': scid23,
                           'direction': scid23_dir,
                           'channel_in_msat': 10000101,
                           'channel_out_msat': 10000000}]}}
    assert data == expected

    wait_for(lambda: len(part_ends) >= 1)
    data = zero_fields(part_ends.pop(0), ('duration', 'groupid'))
    expected = {'pay_part_end':
                {'payment_hash': inv2['payment_hash'],
                 'status': 'failure',
                 'duration': 0,
                 'groupid': 0,
                 'partid': 1,
                 'failed_msg': '400f00000000009896800000006c',
                 'failed_node_id': l3.info['id'],
                 'error_code': 16399,
                 'error_message': 'incorrect_or_unknown_payment_details'}}
    assert data == expected

    # Intermediary node failure
    l3.stop()
    with pytest.raises(RpcError, match=r"Failed after 1 attempts"):
        l1.rpc.xpay(inv2['bolt11'])

    wait_for(lambda: len(part_starts) >= 1)
    data = zero_fields(part_starts.pop(0), ['groupid'])
    expected = {'pay_part_start':
                {'payment_hash': inv2['payment_hash'],
                 'groupid': 0,
                 'partid': 1,
                 'total_payment_msat': 10000000,
                 'attempt_msat': 10000000,
                 'hops': [{'next_node': l2.info['id'],
                           'short_channel_id': scid12,
                           'direction': scid12_dir,
                           'channel_in_msat': 10000101,
                           'channel_out_msat': 10000101},
                          {'next_node': l3.info['id'],
                           'short_channel_id': scid23,
                           'direction': scid23_dir,
                           'channel_in_msat': 10000101,
                           'channel_out_msat': 10000000}]}}
    assert data == expected

    wait_for(lambda: len(part_ends) >= 1)
    data = zero_fields(part_ends.pop(0), ('duration', 'groupid', 'failed_msg'))
    expected = {'pay_part_end':
                {'payment_hash': inv2['payment_hash'],
                 'status': 'failure',
                 'duration': 0,
                 'groupid': 0,
                 'partid': 1,
                 # This includes the channel update: just zero it out
                 'failed_msg': 0,
                 'failed_direction': 0,
                 'failed_node_id': l2.info['id'],
                 'failed_short_channel_id': scid23,
                 'error_code': 4103,
                 'error_message': 'temporary_channel_failure'}}
    assert data == expected


def test_xpay_offer(node_factory):
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)

    offer1 = l3.rpc.offer('any')['bolt12']
    offer2 = l3.rpc.offer('5sat', "5sat donation")['bolt12']

    with pytest.raises(RpcError, match=r"Must specify amount for this offer"):
        l1.rpc.xpay(offer1)

    l1.rpc.xpay(offer1, 100)

    with pytest.raises(RpcError, match=r"Offer amount is 5000msat, you tried to pay 1000msat"):
        l1.rpc.xpay(offer2, 1000)

    l1.rpc.xpay(offer2)
    l1.rpc.xpay(offer2, 5000)


def test_xpay_offer_invoice_amount_mismatch(node_factory):
    """xpay must not pay an invoice whose amount isn't the one we asked for.

    invoice_amount is not one of the fields the invoice has to echo from our
    invoice_request, so the payee sets it independently.  BOLT #12 requires us
    to reject the invoice if it doesn't equal the invreq_amount we sent, in
    either direction.
    """
    plugin = Path(__file__).parent / "plugins" / "xpay_mismatched_invoice_amount.py"
    l1, l2 = node_factory.line_graph(2, wait_for_announce=True,
                                     opts=[{'plugin': str(plugin)}, {}])

    offer = l2.rpc.offer('any')['bolt12']

    # Genuine, validly-signed invoices from l2, for amounts we won't ask for.
    # Fetch both before arming the plugin, since it intercepts fetchinvoice.
    larger = l1.rpc.fetchinvoice(offer, 10000000)['invoice']
    smaller = l1.rpc.fetchinvoice(offer, 50000)['invoice']

    before = only_one(l1.rpc.listpeerchannels()['channels'])['to_us_msat']
    for inv, amount_msat in ((larger, 10000000), (smaller, 50000)):
        l1.rpc.call('setinvoiceamount', {'invoice': inv,
                                         'amount_msat': amount_msat})
        with pytest.raises(RpcError, match=r"Invoice amount"):
            l1.rpc.xpay(offer, 100000)
        after = only_one(l1.rpc.listpeerchannels()['channels'])['to_us_msat']
        assert before == after

    # We send no invreq_amount when the offer has its own amount, so here the
    # offer amount is what we authorized.
    fixed = l2.rpc.offer('100000msat', 'fixed amount offer')['bolt12']
    l1.rpc.call('setinvoiceamount', {'invoice': larger,
                                     'amount_msat': 10000000})
    with pytest.raises(RpcError, match=r"Invoice amount"):
        l1.rpc.xpay(fixed)
    after = only_one(l1.rpc.listpeerchannels()['channels'])['to_us_msat']
    assert before == after


def test_xpay_circular_routehint(node_factory):
    """Test that xpay gracefully skips a circular bolt11 routehint (src == dst)."""
    l1, l2 = node_factory.line_graph(2)

    # A routehint containing a same-node channel (example is l3 in this case)
    circular_hint = [{'id': '03cecbfdc68544cc596223b68ce0710c9e5d2c9cb317ee07822d95079acc703d31',
                      'short_channel_id': '1x2x3',
                      'fee_base_msat': 0,
                      'fee_proportional_millionths': 0,
                      'cltv_expiry_delta': 6},
                     {'id': '03cecbfdc68544cc596223b68ce0710c9e5d2c9cb317ee07822d95079acc703d31',
                      'short_channel_id': '1x2x4',
                      'fee_base_msat': 0,
                      'fee_proportional_millionths': 0,
                      'cltv_expiry_delta': 6}]
    inv = l2.dev_invoice(amount_msat=10000,
                         label='circular_hint',
                         description='circular hint test',
                         dev_routes=[circular_hint])

    # Payment should still succeed via the direct channel.
    ret = l1.rpc.xpay(inv['bolt11'])
    assert ret['successful_parts'] == 1
    l1.daemon.wait_for_log('Invoice gave bad self-node route')


def test_xpay_currency_offer(node_factory):
    """Test that xpay and sendamount correctly report the currency name when rejecting non-msat offers."""
    plugin = Path(__file__).parent / "plugins" / "currencyUSDAUD5000.py"
    l1, l2 = node_factory.line_graph(2, wait_for_announce=True,
                                     opts=[{}, {'disable-plugin': 'cln-currencyrate',
                                                'plugin': str(plugin)}])

    offerusd = l2.rpc.offer('10USD', 'USD test')['bolt12']

    with pytest.raises(RpcError, match=r"Cannot pay offer in different currency USD"):
        l1.rpc.xpay(offerusd)

    with pytest.raises(RpcError, match=r"Cannot pay offer in different currency USD"):
        l1.rpc.sendamount(offerusd, '100sat')


def test_xpay_bip353(node_factory):
    fakebip353_plugin = Path(__file__).parent / "plugins" / "fakebip353.py"

    l1 = node_factory.get_node()
    offer = l1.rpc.offer('any')['bolt12']

    l2 = node_factory.get_node(options={'disable-plugin': 'cln-bip353',
                                        'plugin': fakebip353_plugin,
                                        'bip353offer': offer})

    node_factory.join_nodes([l2, l1])
    l2.rpc.xpay('fake@fake.com', 100)


def test_xpay_shadow_cltv(node_factory, bitcoind):
    """Shadow CLTV: dev_use_shadow=False gives exact CLTV; errors for offer/BIP353."""
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)
    scidd_21 = first_scidd(l2, l1)
    scidd_23 = first_scidd(l2, l3)
    scidd_32 = first_scidd(l3, l2)

    # One in 4 chance that it adds two shadow routes...
    i = 0
    while True:
        inv = l3.rpc.invoice('10000msat', f'with_shadow {i}', f'with shadow {i}')['bolt11']
        l1.rpc.xpay(invstring=inv)
        if l1.daemon.is_in_log(r'shadow #2: stopping'):
            break
        i += 1

    # First one must be the one to l2.
    assert l1.daemon.is_in_log(f"shadow #0: adding {scidd_32} to {l2.info['id']}")
    # Second one could be back to l3 or to l1.
    assert l1.daemon.is_in_log(f"shadow #1: adding {scidd_23} to {l3.info['id']}") or l1.daemon.is_in_log(f"shadow #1: adding {scidd_21} to {l1.info['id']}")

    # Final cltv is 5, then two shadow hops and one padding.
    expected_cltv = bitcoind.rpc.getblockchaininfo()['blocks'] + 5 + 1 + 6 * 2
    assert l2.daemon.is_in_log(f"Adding HTLC .* amount=10000msat cltv={expected_cltv} gave CHANNEL_ERR_ADD_OK")


def open_channels(connections, fundamount=FUNDAMOUNT, wait_for_announce=False, announce_channels=True):
    """Connect peers and open all channels in a single batched funding/confirm cycle."""
    assert not (wait_for_announce and not announce_channels)
    nodes = list(dict.fromkeys(n for pair in connections for n in pair))
    bitcoind = nodes[0].bitcoin

    seen_pairs = set()
    for src, dst in connections:
        pair_key = (min(src.info['id'], dst.info['id']), max(src.info['id'], dst.info['id']))
        if pair_key not in seen_pairs:
            src.rpc.connect(dst.info['id'], 'localhost', dst.port)
            seen_pairs.add(pair_key)

    # Give each funder one confirmed UTXO per outgoing channel in a single tx.
    outputs = {}
    amount_btc = round((fundamount + 1000000) / 10**8, 8)
    for src, _ in connections:
        addr = src.rpc.newaddr('bech32')['bech32']
        outputs[addr] = amount_btc
    bitcoind.rpc.sendmany("", outputs)

    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, nodes)

    txids = []
    channel_ids = []
    for src, dst in connections:
        fc = src.rpc.fundchannel(dst.info['id'], fundamount, announce=announce_channels)
        txids.append(fc['txid'])
        channel_ids.append(fc['channel_id'])

    bitcoind.generate_block(1, wait_for_mempool=txids)
    scids = []
    for (src, dst), cid in zip(connections, channel_ids):
        wait_for(lambda: only_one([c for c in src.rpc.listpeerchannels(dst.info['id'])['channels']
                                   if c['channel_id'] == cid])['state'] == 'CHANNELD_NORMAL')
        scid = only_one([c for c in src.rpc.listpeerchannels(dst.info['id'])['channels']
                         if c['channel_id'] == cid])['short_channel_id']
        scids.append((src, dst, scid))

    for src, dst, scid in scids:
        src.wait_local_channel_active(scid)
        dst.wait_local_channel_active(scid)

    if not wait_for_announce:
        return

    bitcoind.generate_block(5)
    sync_blockheight(bitcoind, nodes)

    scid_set = {scid for _, _, scid in scids}
    for n in nodes:
        wait_for(lambda: sum(
            1 for c in n.rpc.listchannels()['channels']
            if c['short_channel_id'] in scid_set and c['active']
        ) == len(scid_set) * 2)

    node_ids = {n.info['id'] for n in nodes}
    for n in nodes:
        wait_for(lambda: sum(
            1 for x in n.rpc.listnodes()['nodes']
            if x['nodeid'] in node_ids and 'alias' in x
        ) == len(node_ids))


@pytest.mark.xdist_group("heavy")
def test_xpay_limited_max_accepted_htlcs(node_factory):
    """xpay should try to reduce flows to 6 if there is an unannounced channel, and only try more if that fails"""
    CHANNEL_SIZE_SATS = 10**6
    l1, l2, l3, *nodes = node_factory.get_nodes(
        10, opts=[{}, {'max-concurrent-htlcs': 6}] + [{}] * 8
    )
    node_factory.join_nodes([l1, l2],
                            fundamount=CHANNEL_SIZE_SATS * 20,
                            announce_channels=False)

    # We want 7 announced paths between l3 and l1 (exceeding l2's 6 HTLC limit).
    open_channels([(l3, n) for n in nodes] + [(n, l1) for n in nodes],
                  fundamount=CHANNEL_SIZE_SATS,
                  wait_for_announce=True)

    # We don't want to use up capacity, so we make payment fail.
    inv1 = l1.rpc.invoice(f"{CHANNEL_SIZE_SATS * 5}sat",
                          'test_xpay_limited_max_accepted_htlcs',
                          'test_xpay_limited_max_accepted_htlcs')['bolt11']
    l1.rpc.delinvoice('test_xpay_limited_max_accepted_htlcs', 'unpaid')

    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(inv1)

    # 7 flows.
    l3.daemon.wait_for_log('Final answer has 7 flows')

    # Make sure xpay has completely finished!
    wait_for(lambda: l3.rpc.askrene_listreservations() == {'reservations': []})

    # If we have a routehint, it will squeeze into 6.
    inv2 = l2.rpc.invoice(f"{CHANNEL_SIZE_SATS * 5}sat",
                          'test_xpay_limited_max_accepted_htlcs',
                          'test_xpay_limited_max_accepted_htlcs')['bolt11']
    l2.rpc.delinvoice('test_xpay_limited_max_accepted_htlcs', 'unpaid')
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(inv2)

    # 6 flows.
    l3.daemon.wait_for_log('Final answer has 6 flows')

    # Make sure xpay has completely finished!
    wait_for(lambda: l3.rpc.askrene_listreservations() == {'reservations': []})

    # If we force it, it will use more flows.  And fail on 7th part!
    inv2 = l2.rpc.invoice(f"{CHANNEL_SIZE_SATS * 6}sat",
                          'test_xpay_limited_max_accepted_htlcs2',
                          'test_xpay_limited_max_accepted_htlcs2')['bolt11']
    with pytest.raises(RpcError, match="We got temporary_channel_failure"):
        l3.rpc.xpay(inv2)
    l3.daemon.wait_for_log('Final answer has 7 flows')


def test_xpay_blockheight_mismatch(node_factory, bitcoind, executor):
    """We should wait a (reasonable) amount if the final node gives us a blockheight that would explain our failure."""
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)
    sync_blockheight(bitcoind, [l1, l2, l3])

    # Pin `send` at the current height. by not returning the next
    # blockhash. This error is special-cased not to count as the
    # backend failing since it is used to poll for the next block.
    def mock_getblockhash(req):
        return {
            "id": req['id'],
            "error": {
                "code": -8,
                "message": "Block height out of range"
            }
        }

    l1.daemon.rpcproxy.mock_rpc('getblockhash', mock_getblockhash)
    bitcoind.generate_block(4)
    sync_blockheight(bitcoind, [l2, l3])
    l1_height = l1.rpc.getinfo()['blockheight']
    l3_height = l3.rpc.getinfo()['blockheight']

    inv = l3.rpc.invoice(42, 'lbl', 'desc')['bolt11']

    # This will wait, then fail.
    with pytest.raises(RpcError, match=f'Timed out waiting for blockheight {l3_height}'):
        l1.rpc.xpay(invstring=inv, retry_for=2, dev_use_shadow=False)

    # This will succeed, because we wait for the blocks.
    fut = executor.submit(l1.rpc.xpay, invstring=inv, retry_for=60, dev_use_shadow=False)
    l1.daemon.wait_for_log(fr"Our blockheight may be too low: waiting .* seconds for height {l3_height} \(we are at {l1_height}\)")

    # Now let it catch up, and it will retry, and succeed.
    l1.daemon.rpcproxy.mock_rpc('getblockhash')
    fut.result(TIMEOUT)


def test_xpay_user_layers(node_factory):
    l1, l2, l3, l4 = node_factory.get_nodes(4, opts={"may_reconnect": True})
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    node_factory.join_nodes([l2, l4], wait_for_announce=True)

    layer = "disable-chan23"
    l1.rpc.askrene_create_layer(layer=layer, persistent=True)
    scid = l2.rpc.listpeerchannels(l3.info["id"])["channels"][0]["short_channel_id"]
    direction = l2.rpc.listpeerchannels(l3.info["id"])["channels"][0]["direction"]
    l1.rpc.askrene_update_channel(
        layer=layer, enabled=False, short_channel_id_dir=f"{scid}/{direction}"
    )

    layer = "disable-chan24"
    l1.rpc.askrene_create_layer(layer=layer, persistent=True)
    scid = l2.rpc.listpeerchannels(l4.info["id"])["channels"][0]["short_channel_id"]
    direction = l2.rpc.listpeerchannels(l4.info["id"])["channels"][0]["direction"]
    l1.rpc.askrene_update_channel(
        layer=layer, enabled=False, short_channel_id_dir=f"{scid}/{direction}"
    )

    # Let us load these layers as user layers in xpay. Both payments should fail
    l1.stop()
    l1.daemon.opts["xpay-user-layer"] = ["disable-chan23", "disable-chan24"]
    l1.start()
    l1.rpc.connect(l2.info["id"], "localhost", l2.port)
    l1.daemon.wait_for_log(f"channeld.*: billboard: Channel ready for use")
    inv3 = l3.rpc.invoice(1000, "test-xpay-user-layer", "test-xpay-user-layer")[
        "bolt11"
    ]
    with pytest.raises(
        RpcError,
        match="We could not find a usable set of paths. All 1 channels to the destination are disabled.",
    ):
        l1.rpc.xpay(inv3)
    inv4 = l4.rpc.invoice(1000, "test-xpay-user-layer", "test-xpay-user-layer")[
        "bolt11"
    ]
    with pytest.raises(
        RpcError,
        match="We could not find a usable set of paths. All 1 channels to the destination are disabled.",
    ):
        l1.rpc.xpay(inv4)

    # Without those layers, the same payments should go through
    l1.stop()
    del l1.daemon.opts["xpay-user-layer"]
    l1.start()
    l1.rpc.connect(l2.info["id"], "localhost", l2.port)
    l1.daemon.wait_for_log(f"channeld.*: billboard: Channel ready for use")
    l1.rpc.xpay(inv3)
    l1.rpc.xpay(inv4)


def test_xpay_get_error_with_update(node_factory):
    """We should process an update inside a temporary_channel_failure"""
    l1, l2, l3 = node_factory.line_graph(3, opts={'log-level': 'io'}, fundchannel=True, wait_for_announce=True)
    chanid2 = l2.get_channel_scid(l3)

    inv = l3.rpc.invoice(123000, 'test_xpay_get_error_with_update', 'description')

    # Make sure it's not doing startup any more (where it doesn't disable channels!)
    l2.daemon.wait_for_log("channel_gossip: no longer in startup mode", timeout=70)

    # Make sure l2 doesn't tell l1 directly that channel is disabled.
    l2.rpc.dev_suppress_gossip()
    l3.stop()

    # Make sure that l2 has seen disconnect, considers channel disabled.
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['peer_connected'] is False)

    assert(l1.is_channel_active(chanid2))

    with pytest.raises(RpcError, match=r'temporary_channel_failure'):
        l1.rpc.xpay(inv['bolt11'])

    # Make sure we get an onionreply, without the type prefix of the nested
    # channel_update, and it should patch it to include a type prefix. The
    # prefix 0x0102 should be in the channel_update, but not in the
    # onionreply (negation of 0x0102 in the RE)
    l1.daemon.wait_for_log(rf'Got channel_update from error for {chanid2}/0: 0102')

    # But this update is only for this one, not future ones!
    time.sleep(5)
    assert l1.is_channel_active(chanid2)


def test_xpay_error_update_fees(node_factory):
    """We should process an update inside a temporary_channel_failure"""
    l1, l2, l3 = node_factory.line_graph(3, fundchannel=True, wait_for_announce=True)

    # Don't include any routehints in first invoice.
    inv1 = l3.dev_invoice(amount_msat=123000,
                          label='test_xpay_error_update_fees',
                          description='description',
                          dev_routes=[])

    inv2 = l3.rpc.invoice(123000, 'test_xpay_error_update_fees2', 'desc')
    assert 'routes' not in l1.rpc.decode(inv1['bolt11'])
    assert 'routes' in l1.rpc.decode(inv2['bolt11'])

    # Make sure l2 doesn't tell l1 directly that channel fee is changed.
    l2.rpc.dev_suppress_gossip()
    l2.rpc.setchannel(l3.info['id'], 1337, 137, enforcedelay=0)

    # Should bounce off and retry...
    ret = l1.rpc.xpay(inv1['bolt11'])
    assert ret["failed_parts"] == 1
    assert ret["successful_parts"] == 1
    l1.daemon.wait_for_log('We got fee_insufficient for .*, containing a channel_update: updating our map')

    # This will have to do the same, since we don't remember such updates.  It will
    # even fix the routehint which is (now) wrong.
    ret = l1.rpc.xpay(inv2['bolt11'])
    assert ret["failed_parts"] == 1
    assert ret["successful_parts"] == 1
    l1.daemon.wait_for_log('We got fee_insufficient for .*, containing a channel_update: updating our map')


def test_xpay_error_update_wrong_channel(node_factory):
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/htlc_accepted-failmessage.py')
    l1, l2, l3, l4, l5 = node_factory.line_graph(
        5, opts=[{}, {'plugin': plugin}, {}, {}, {}], wait_for_announce=True)

    # this is the channel which will actually fail (l2 fails every HTLC it gets)
    real_scidd = first_scidd(l2, l3)

    # an innocent channel elsewhere in the graph, nowhere near this route
    victim_scidd = first_scidd(l4, l5)
    victim_scid, victim_dir = victim_scidd.split('/')

    channel_update = (
        struct.pack('>H', 258)  # WIRE_CHANNEL_UPDATE
        + bytes(64)  # signature - we don't check it
        + bytes(32)  # chain_hash - irrelevant here
        + struct.pack('>Q', scid_to_int(victim_scid))
        + struct.pack('>I', 1)  # timestamp
        + struct.pack('>B', 1)  # message_flags
        + struct.pack('>B', int(victim_dir))  # channel_flags - enabled, given direction
        + struct.pack('>H', 40)  # cltv_expiry_delta
        + struct.pack('>Q', 0)  # htlc_minimum_msat
        + struct.pack('>I', 999000)  # fee_base_msat - high
        + struct.pack('>I', 42)  # fee_proportional_millionths
        + struct.pack('>Q', 1000000)  # htlc_maximum_msat
    )
    failmsg = (struct.pack('>H', 0x1007)  # WIRE_TEMPORARY_CHANNEL_FAILURE
               + struct.pack('>H', len(channel_update))
               + channel_update).hex()
    l2.rpc.setfailmsg(msg=failmsg)

    inv = l3.rpc.invoice(123000, 'test_xpay_error_update_wrong_channel', 'desc')['bolt11']

    with pytest.raises(RpcError, match=r'temporary_channel_failure'):
        l1.rpc.xpay(inv)

    l1.daemon.wait_for_log(
        r"Ignoring channel_update for {} in error temporary_channel_failure:"
        r" does not match failing channel {}".format(re.escape(victim_scidd),
                                                     re.escape(real_scidd)))

    # and we must not have treated it as a legitimate update
    assert not l1.daemon.is_in_log(
        r'Got channel_update from error for {}'.format(re.escape(victim_scidd)))


def test_error_messages(node_factory):
    """Nicer error messages when we disable the only channel to the destination."""
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/replace_payload.py')
    l1, l2 = node_factory.line_graph(
        2,
        opts=[{}, {"plugin": plugin}],
        wait_for_announce=True
    )

    # Replace with an invalid payload.
    l2.rpc.call('setpayload', ['0000'])
    inv = l2.rpc.invoice(123, 'test_error_messages', 'test_error_messages')['bolt11']
    scidd = first_scidd(l1, l2)
    with pytest.raises(RpcError, match=rf"Failed after 1 attempts\. Unexpected error \(invalid_onion_payload\) from final node: disabling {scidd} for this payment\. Then routing failed: We could not find a usable set of paths\. All 1 channels to the source are disabled."):
        l1.rpc.xpay(inv)


def test_blinded_path_fees(node_factory):
    """Test that we don't send the amount+fees to our direct peer (we should
    only send the required amount) when the sending node is the entry point in
    the blinded path."""
    AMT_MSAT = 10000
    FEES_MSAT = 5000
    l1, l2 = node_factory.get_nodes(
        2, opts={"may_reconnect": True, "fee-base": FEES_MSAT, "fee-per-satoshi": 0}
    )
    node_factory.join_nodes([l1, l2], wait_for_announce=True)

    offer = l2.rpc.offer(amount="any", fronting_nodes=[l1.info["id"]])["bolt12"]
    b12 = l1.rpc.fetchinvoice(offer, AMT_MSAT)["invoice"]

    b12_decode = l1.rpc.decode(b12)
    assert b12_decode["invoice_amount_msat"] == AMT_MSAT
    assert len(b12_decode["invoice_paths"]) == 1
    assert b12_decode["invoice_paths"][0]["first_node_id"] == l1.info["id"]
    assert b12_decode["invoice_paths"][0]["payinfo"]["fee_base_msat"] == FEES_MSAT
    assert b12_decode["invoice_paths"][0]["payinfo"]["fee_proportional_millionths"] == 0

    ret = l1.rpc.xpay(invstring=b12)
    assert ret["failed_parts"] == 0
    assert ret["successful_parts"] == 1
    assert ret["amount_msat"] == AMT_MSAT
    assert ret["amount_sent_msat"] == AMT_MSAT

    htlcs = l1.rpc.listhtlcs()["htlcs"]
    assert len(htlcs) == 1
    assert htlcs[0]["payment_hash"] == b12_decode["invoice_payment_hash"]
    assert htlcs[0]["amount_msat"] == AMT_MSAT


def test_sendamount(node_factory):
    l1, l2, l3, l4 = node_factory.get_nodes(4)
    node_factory.join_nodes([l1, l2, l3, l4], wait_for_announce=True)

    # pay bolt11
    b11 = l4.rpc.invoice("any", "test_sendamount_bolt11", "test_sendamount bolt11")[
        "bolt11"
    ]
    ret = l1.rpc.sendamount(b11, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000

    # pay bolt12
    b12 = l4.rpc.offer("any")["bolt12"]
    ret = l1.rpc.sendamount(b12, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000

    # pay to self bolt11
    b11 = l4.rpc.invoice(
        "any", "test_sendamount_bolt11_self", "test_sendamount_bolt11_self"
    )["bolt11"]
    ret = l4.rpc.sendamount(b11, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000

    # pay to self bolt12
    b12 = l4.rpc.offer("any")["bolt12"]
    ret = l4.rpc.sendamount(b12, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000

    # pay bolt11 direct peer
    b11 = l4.rpc.invoice(
        "any", "test_sendamount_bolt11_direct", "test_sendamount bolt11_direct"
    )["bolt11"]
    ret = l3.rpc.sendamount(b11, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000

    # pay bolt12 direct peer
    b12 = l4.rpc.offer("any")["bolt12"]
    ret = l3.rpc.sendamount(b12, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000

    # cannot sendamount to bolt11 with fixed amount
    b11 = l4.rpc.invoice(
        "100sat", "test_sendamount_bolt11_fail", "test_sendamount bolt11_fail"
    )["bolt11"]
    with pytest.raises(RpcError, match=r"Expecting a Bolt11 invoice with no amount."):
        ret = l1.rpc.sendamount(b11, "100sat")

    # cannot sendamount to bolt12 offer with fixed amount
    b12 = l4.rpc.offer("100sat", "test sendamount bolt12 offer fail")["bolt12"]
    with pytest.raises(RpcError, match=r"Expecting an offer with no amount"):
        ret = l1.rpc.sendamount(b12, "100sat")

    # cannot sendamount to bolt12 invoice
    offer = l4.rpc.offer("any")["bolt12"]
    b12 = l1.rpc.fetchinvoice(offer, "100sat")["invoice"]
    with pytest.raises(RpcError, match=r"Invalid bolt12 offer: unexpected prefix lni"):
        ret = l1.rpc.sendamount(b12, "100sat")


def test_xpay_informs_askrene_on_success(node_factory):
    """After a successful payment, xpay should add an impression to the xpay askrene layer."""
    l1, l2, l3 = node_factory.get_nodes(3)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)

    inv = l3.rpc.invoice(100000, "test-inform", "test inform")["bolt11"]
    l1.rpc.xpay(inv)

    # xpay skips the local channel (hops[0]), so only the l2->l3 hop gets an impression
    scid23dir = first_scidd(l2, l3)
    layers = l1.rpc.askrene_listlayers('xpay')['layers']
    observations = only_one(layers)['observations']
    assert len(observations) == 1
    assert observations[0]['short_channel_id_dir'] == scid23dir
    assert observations[0]['amount_msat'] == 100000
    assert observations[0]['result'] == 'succeeded'


def test_sendamount_bip353(node_factory):
    fakebip353_plugin = Path(__file__).parent / "plugins" / "fakebip353.py"

    l1 = node_factory.get_node()
    offer = l1.rpc.offer("any")["bolt12"]

    l2 = node_factory.get_node(
        options={
            "disable-plugin": "cln-bip353",
            "plugin": fakebip353_plugin,
            "bip353offer": offer,
        }
    )

    node_factory.join_nodes([l2, l1])
    ret = l2.rpc.sendamount("fake@fake.com", "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000


# l2's private key (node #2 always gets this hsm_secret, see test_pay_bolt11_metadata)
L2_PRIVKEY = "0c633a7c17c701a0980158f5483035e01fa8bd091b47fadf2e86e589a9f93fca"


def bolt11_with_metadata(node, chainparams, inv, metadata):
    """Re-encode inv (made by l2) with payment metadata attached."""
    dec = node.rpc.decode(inv["bolt11"])
    return (
        subprocess.check_output(
            [
                "devtools/bolt11-cli",
                "encode",
                L2_PRIVKEY,
                f"currency={chainparams['bip173_prefix']}",
                f"p={inv['payment_hash']}",
                f"s={inv['payment_secret']}",
                f"d={dec['description']}",
                f"amount={dec['amount_msat']}msat",
                f"x={dec['expiry']}",
                f"c={dec['min_final_cltv_expiry']}",
                f"9={dec['features']}",
                "m=" + metadata.hex(),
            ]
        )
        .decode("utf-8")
        .strip()
    )


@unittest.skipIf(TEST_NETWORK != "regtest", "Invoice is network specific")
def test_xpay_onion_budget_bolt11_metadata(node_factory, chainparams):
    """Large payment_metadata is carried intact, and reduces the hop budget.

    BOLT11 limits a field to 1023 5-bit units, so metadata can be at most
    639 bytes: with that, there's still room for 11 forwarding payloads."""
    plugin = os.path.join(
        os.path.dirname(__file__), "plugins/accept_payment_metadata.py"
    )
    l1, l2, l3 = node_factory.get_nodes(3, opts=[{}, {"plugin": plugin}, {}])
    node_factory.join_nodes([l1, l3, l2], wait_for_announce=True)

    metadata = bytes([7]) * 639
    inv = l2.rpc.invoice(10000, "big", "big", preimage="02" * 32)
    b11 = bolt11_with_metadata(l1, chainparams, inv, metadata)
    assert l1.rpc.decode(b11)["payment_metadata"] == metadata.hex()
    l2.rpc.setmetadatapreimage(preimage="02" * 32, metadata=metadata.hex())

    ret = l1.rpc.xpay(b11)
    assert ret["payment_preimage"] == "02" * 32
    assert ret["failed_parts"] == 0
    l1.daemon.wait_for_log(r"onion budget is 11\.")


@unittest.skipIf(TEST_NETWORK != "regtest", "Invoice is network specific")
def test_xpay_onion_budget_keysend(node_factory):
    """xkeysend with large extratlvs is limited by the onion budget too."""
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)

    # Fits through l2.
    l1.rpc.xkeysend(l3.info["id"], 1000, extratlvs={133773310: "00" * 900})

    # Way too big.
    with pytest.raises(
        RpcError, match=r"The final payload is too big to fit an onion packet"
    ):
        l1.rpc.xkeysend(l3.info["id"], 1000, extratlvs={133773310: "00" * 1300})

    # Fits only with zero forwarding hops, but we're not the destination.
    with pytest.raises(
        RpcError, match=r"onion budget is 0 and we are not the destination node"
    ):
        l1.rpc.xkeysend(l3.info["id"], 1000, extratlvs={133773310: "00" * 1180})


def test_xpay_onion_budget_blinded(node_factory, bitcoind):
    """Test early failures of xpay if the tail onion is too big."""
    l1, lintro, lpayee = node_factory.get_nodes(3)
    node_factory.join_nodes([l1, lintro], wait_for_announce=True)
    node_factory.join_nodes([lintro, lpayee], announce_channels=False)
    wait_for(lambda: len(l1.rpc.listchannels()["channels"]) == 2)
    wait_for(lambda: len(lpayee.rpc.listchannels()["channels"]) == 2)
    sync_blockheight(bitcoind, [l1, lpayee])

    offer = lpayee.rpc.offer("any")["bolt12"]

    def fetch(padding):
        lpayee.rpc.setconfig("dev-invoice-blinded-padding", padding)
        inv = l1.rpc.fetchinvoice(offer, "100000msat")["invoice"]
        path = only_one(l1.rpc.decode(inv)["invoice_paths"])
        assert path["first_node_id"] == lintro.info["id"]
        assert len(path["path"]) == 2
        return inv

    # Padded so no forwarding payload fits: we're not the introduction point.
    with pytest.raises(
        RpcError,
        match=r"onion budget is 0 and we are not a front node",
    ):
        l1.rpc.xpay(fetch(1010))
    l1.daemon.wait_for_log(r"onion budget is 0\.")

    # Padded so the blinded path alone can't fit: discarded up front.
    with pytest.raises(
        RpcError,
        match=r"Cannot use any blinded path, the smallest one needs at least [0-9]* byte onion packet",
    ):
        l1.rpc.xpay(fetch(1100))
    l1.daemon.wait_for_log(r"discarding blinded path: requires [0-9]* bytes")


def test_xpay_onion_budget_blinded_introduction(node_factory):
    """If we are the introduction point, a budget of 0 is fine."""
    l1, l2 = node_factory.get_nodes(2)
    node_factory.join_nodes([l1, l2], wait_for_announce=True)

    offer = l2.rpc.offer(amount="any", fronting_nodes=[l1.info["id"]])["bolt12"]
    l2.rpc.setconfig("dev-invoice-blinded-padding", 1010)
    inv = l1.rpc.fetchinvoice(offer, "100000msat")["invoice"]
    path = only_one(l1.rpc.decode(inv)["invoice_paths"])
    assert path["first_node_id"] == l1.info["id"]

    ret = l1.rpc.xpay(inv)
    assert ret["failed_parts"] == 0
    l1.daemon.wait_for_log(r"onion budget is 0\.")


def test_xpay_maxhops(node_factory, bitcoind):
    """A blinded path with a large tail limits the public route we can use.

    lpayee sits behind a private channel to lintro, so its invoices carry a
    two-hop blinded path lintro -> lpayee.  dev-invoice-blinded-padding pads
    the final blinded hop to eat into the onion."""
    # Long route l1-l2-l3-lintro and short route l1-lintro.  We make the
    # short one unusable for the first payment so we know we can take the
    # long one, then remove that restriction.
    l1, l2, l3, lintro = node_factory.get_nodes(4)
    node_factory.join_nodes([l1, l2, l3, lintro], wait_for_announce=True)
    node_factory.join_nodes([l1, lintro], wait_for_announce=True)

    lpayee = node_factory.get_node()
    node_factory.join_nodes([lintro, lpayee], announce_channels=False)
    wait_for(lambda: len(l1.rpc.listchannels()["channels"]) == 8)
    wait_for(lambda: len(lpayee.rpc.listchannels()["channels"]) == 8)
    sync_blockheight(bitcoind, [l1, lpayee])

    offer = lpayee.rpc.offer("any")["bolt12"]

    def fetch(padding):
        lpayee.rpc.setconfig("dev-invoice-blinded-padding", padding)
        inv = l1.rpc.fetchinvoice(offer, "100000msat")["invoice"]
        path = only_one(l1.rpc.decode(inv)["invoice_paths"])
        assert path["first_node_id"] == lintro.info["id"]
        assert len(path["path"]) == 2
        return inv

    scid_short = first_scidd(l1, lintro)
    l1.rpc.askrene_create_layer("noshort")
    l1.rpc.askrene_update_channel(
        layer="noshort", short_channel_id_dir=scid_short, enabled=False
    )

    # Unpadded: plenty of room, takes the long route.
    ret = l1.rpc.call("xpay", {"invstring": fetch(0), "layers": ["noshort"]})
    assert ret["failed_parts"] == 0
    assert len(l2.rpc.listforwards(status="settled")["forwards"]) == 1

    # Padded so only 2 forwarding payloads fit before the blinded path: the
    # long route is impossible...
    with pytest.raises(RpcError, match=r"excessive hop count"):
        l1.rpc.call("xpay", {"invstring": fetch(920), "layers": ["noshort"]})
    l1.daemon.wait_for_log(r"onion budget is 2\.")

    # ...but l1-lintro is fine.
    ret = l1.rpc.xpay(fetch(920))
    assert ret["failed_parts"] == 0
    # And l2 never saw a second payment.
    assert len(l2.rpc.listforwards()["forwards"]) == 1


@pytest.mark.slow_test
@unittest.skipIf(TEST_NETWORK != "regtest", "Invoice is network specific")
@pytest.mark.xdist_group("heavy")
def test_xpay_maxhops_bolt11(node_factory, chainparams):
    """A bolt11 final payload that no longer fits the cheap route forces the short one.

    The cheap route is longer than a 639-byte payment_metadata onion budget,
    and still fits a plain bolt11.  The other route is 2 hops and much more
    expensive, so it is used only when the long one does not fit.

    The expensive hop is not the first one.  xpay applies auto.sourcefree, so
    a direct channel would look free and always win.
    """
    plugin = os.path.join(
        os.path.dirname(__file__), "plugins/accept_payment_metadata.py"
    )
    # payee is node #2, so bolt11-cli can sign with L2_PRIVKEY.
    l1, payee = node_factory.get_nodes(2, opts=[{}, {"plugin": plugin}])
    # 12 hops: one more than the budget left by a max-size bolt11 metadata field.
    mids = node_factory.get_nodes(11)
    line = [l1] + mids + [payee]
    long_hops = len(line) - 1
    short_hops = 2
    node_factory.join_nodes(line, wait_for_announce=True)
    # Expensive shortcut: l1 -> mids[0] -> payee.
    node_factory.join_nodes([mids[0], payee], wait_for_announce=True)

    cheap_feeppm = 1
    # High enough that the per-hop success penalty does not prefer these 2 hops
    # over the cheap 12, but still inside maxfee.
    pricey_feeppm = 500_000
    for a, b in zip(line, line[1:]):
        a.rpc.setchannel(
            first_scid(a, b), feebase=0, feeppm=cheap_feeppm, htlcmin=1, enforcedelay=0
        )
    mids[0].rpc.setchannel(
        first_scid(mids[0], payee),
        feebase=0,
        feeppm=pricey_feeppm,
        htlcmin=1,
        enforcedelay=0,
    )

    def fees_visible():
        chans = l1.rpc.listchannels()["channels"]
        cheap = sum(
            1
            for c in chans
            if c["fee_per_millionth"] == cheap_feeppm
            and c["base_fee_millisatoshi"] == 0
        )
        pricey = sum(1 for c in chans if c["fee_per_millionth"] == pricey_feeppm)
        return cheap >= long_hops - 1 and pricey >= 1

    wait_for(fees_visible)

    # Last hop of the long route.  The expensive shortcut never reaches it.
    def long_forwards():
        return len(mids[-1].rpc.listforwards(status="settled")["forwards"])

    def budget_of(line):
        return int(re.search(r"onion budget is ([0-9]+)\.", line).group(1))

    # payment_log prints "N: onion budget is X."  A second copy of the same
    # line is also forwarded as a notify, so match the numbered one only.

    amount = 100_000

    def pay(label, preimage, metadata=None):
        inv = payee.rpc.invoice(amount, label, label, preimage=preimage)
        if metadata is None:
            bolt = inv["bolt11"]
        else:
            payee.rpc.setmetadatapreimage(preimage=preimage, metadata=metadata.hex())
            bolt = bolt11_with_metadata(l1, chainparams, inv, metadata)
        return l1.rpc.xpay(bolt, maxfee="80000msat")

    ret = pay("plain", "11" * 32)
    assert ret["payment_preimage"] == "11" * 32
    assert ret["failed_parts"] == 0
    plain_budget = budget_of(l1.daemon.wait_for_log(r"\d+: onion budget is [0-9]+\."))
    assert plain_budget >= long_hops
    # Long cheap route: the last mid forwarded, and the payer paid almost no fee.
    assert long_forwards() == 1
    assert ret["amount_sent_msat"] - amount < 1000

    # Bolt-11 field limit: 1023 5-bit units, so metadata is at most 639 bytes.
    metadata = bytes([7]) * 639
    ret = pay("big", "22" * 32, metadata)
    assert ret["payment_preimage"] == "22" * 32
    assert ret["failed_parts"] == 0
    meta_budget = budget_of(l1.daemon.wait_for_log(r"\d+: onion budget is [0-9]+\."))
    assert short_hops <= meta_budget < long_hops
    # Expensive short route: the last mid saw nothing more, and the payer paid the high fee.
    assert long_forwards() == 1
    assert ret["amount_sent_msat"] - amount > 1000


@pytest.mark.xdist_group("heavy")
def test_xpay_unknown_next_peer_excludes_node(node_factory, bitcoind):
    """Issue 9590: repeated unknown_next_peer must exclude the next node.

    payer -> hub -> {a,b,c,d} -> dest

    hub fails every forward with unknown_next_peer (the code lnd returns when
    the next peer is offline). A single failure may be a stale scid, so the
    first channel is disabled and another path is allowed. The second failure
    to the same next node must exclude that node, so xpay must not walk every
    remaining channel into it.
    """
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/fail_unknown_next_peer.py')
    payer, hub, a, b, c, d, dest = node_factory.get_nodes(
        7, opts=[{'xpay-failing-node-tolerance': 2},
                 {'plugin': plugin},
                 {},
                 {},
                 {},
                 {},
                 {}])
    open_channels(
        [(payer, hub)]
        + [(hub, spoke) for spoke in (a, b, c, d)]
        + [(spoke, dest) for spoke in (a, b, c, d)],
        fundamount=10**6,
        wait_for_announce=True,
    )

    wait_for(lambda: len(payer.rpc.listchannels()['channels']) >= 9 * 2)

    inv = dest.rpc.invoice(10000, 'issue-9590', 'issue 9590')['bolt11']
    started = time.time()
    with pytest.raises(RpcError) as err:
        payer.rpc.xpay(invstring=inv, retry_for=15)
    elapsed = time.time() - started

    msg = err.value.error['message']
    # One channel disable, then the node is excluded. Walking all four exits
    # is the bug. The exclusion line also contains the failcode name.
    unknown = msg.count('We got a weird error (unknown_next_peer)')
    assert 0 < unknown <= 2, msg
    assert elapsed < 10, 'spent the retry window walking the same node: {}'.format(msg)
    assert 'disabling node' in msg or 'Repeated weird errors' in msg


def setup_failing_hub(node_factory, num_spokes, alt_ppm,
                      failure_message="100c" + "00" * 8 + "0000"):
    """payer -> hub -> {spokes} -> dest, plus payer -> alt -> altspoke -> dest.

    hub is the cheap, well-connected path but fails every forward with
    failure_message, by default fee_insufficient (with no channel_update, so
    there is nothing to learn from it).  The alternative path through alt
    charges alt_ppm.
    """

    def setup(plugin):
        @plugin.hook("htlc_accepted")
        def on_htlc_accepted(onion, plugin, **kwargs):
            # Forwards carry forward_msat. Local invoices do not.
            if onion.get("forward_msat") is None:
                return {"result": "continue"}
            return {"result": "fail", "failure_message": failure_message}

    hub = node_factory.get_node(inline_plugin=setup)
    payer, alt, altspoke, dest, *spokes = node_factory.get_nodes(4 + num_spokes)
    open_channels(
        [(payer, hub), (payer, alt), (alt, altspoke), (altspoke, dest)]
        + [(hub, spoke) for spoke in spokes]
        + [(spoke, dest) for spoke in spokes],
        fundamount=10**6,
        wait_for_announce=True,
    )

    alt.rpc.setchannel(altspoke.info["id"], feebase=1, feeppm=alt_ppm)
    num_chans = 1 + 2 * num_spokes + 3
    wait_for(lambda: len(payer.rpc.listchannels()["channels"]) == num_chans * 2)
    wait_for(
        lambda: (
            [
                c["fee_per_millionth"]
                for c in payer.rpc.listchannels(source=alt.info["id"])["channels"]
                if c["destination"] == altspoke.info["id"]
            ]
            == [alt_ppm]
        )
    )
    return payer, hub, alt, dest


@pytest.mark.xdist_group("heavy")
def test_xpay_fee_insufficient_bias(node_factory, bitcoind):
    """A hub repeatedly returning fee_insufficient gets a node bias.

    The alternative route is only slightly more expensive, so the node bias
    added on the second failure is enough to route around the hub: we should
    not need to disable the hub.
    """
    payer, hub, alt, dest = setup_failing_hub(node_factory, num_spokes=5, alt_ppm=300)

    inv = dest.rpc.invoice(100000, "fee-bias", "fee-bias")["bolt11"]
    ret = payer.rpc.xpay(invstring=inv, retry_for=30)
    assert 0 < ret["failed_parts"] <= 2, ret
    assert not payer.daemon.is_in_log("disabling node for this payment")
    assert payer.daemon.is_in_log(
        "adding a global bias to node {}".format(hub.info["id"])
    )

    # The bias persists in the xpay layer for future payments.
    layer = only_one(payer.rpc.askrene_listlayers("xpay")["layers"])
    node_bias = only_one(
        [b for b in layer["node_biases"] if b["node"] == hub.info["id"]]
    )
    assert node_bias["out_bias"] < 0
    assert "fee_insufficient" in node_bias["description"]


@pytest.mark.xdist_group("heavy")
def test_xpay_fee_insufficient_disable(node_factory, bitcoind):
    """A hub repeatedly returning fee_insufficient gets disabled.

    The alternative route is so expensive that the node bias is not
    enough, so we keep trying the hub until it reaches the default
    xpay-failing-node-tolerance (4) and is disabled for this payment.  It has
    more channels than that, so it's the disabling which makes us succeed.
    """
    payer, hub, alt, dest = setup_failing_hub(node_factory, num_spokes=5, alt_ppm=5000)
    assert (
        payer.rpc.listconfigs("xpay-failing-node-tolerance")["configs"][
            "xpay-failing-node-tolerance"
        ]["value_int"]
        == 4
    )

    inv = dest.rpc.invoice(100000, "fee-disable", "fee-disable")["bolt11"]
    ret = payer.rpc.xpay(invstring=inv, retry_for=30)
    assert 2 < ret["failed_parts"] <= 4, ret
    line = payer.daemon.is_in_log(
        r"Repeated weird errors \(.*\) from {}: disabling node for this payment".format(
            hub.info["id"]
        )
    )
    assert line.count("fee_insufficient on") == 4, line


@pytest.mark.xdist_group("heavy")
def test_xpay_failing_node_tolerance(node_factory, bitcoind):
    """xpay-failing-node-tolerance controls when a failing node is disabled."""
    payer, hub, alt, dest = setup_failing_hub(node_factory, num_spokes=5, alt_ppm=5000)
    disabled = (
        r"Repeated weird errors \(.*\) from {}: disabling node for this payment".format(
            hub.info["id"]
        )
    )

    with pytest.raises(RpcError):
        payer.rpc.setconfig("xpay-failing-node-tolerance", -1)

    payer.rpc.setconfig("xpay-failing-node-tolerance", 1)
    conf = payer.rpc.listconfigs("xpay-failing-node-tolerance")["configs"][
        "xpay-failing-node-tolerance"
    ]
    assert conf["value_int"] == 1

    # A single failure is now enough to disable the hub.
    start = len(payer.daemon.logs)
    inv = dest.rpc.invoice(100000, "tolerance-1", "tolerance-1")["bolt11"]
    ret = payer.rpc.xpay(invstring=inv, retry_for=30)
    assert ret["failed_parts"] == 1, ret
    assert payer.daemon.is_in_log(disabled, start=start)

    # With a tolerance above the hub's channel count, we never disable it:
    # we walk all its channels before using the expensive route.
    payer.rpc.setconfig("xpay-failing-node-tolerance", 100)
    start = len(payer.daemon.logs)
    # The alternative route not only costs more fees but it is also likely to
    # fail for a payment this big, askrene will like to split this payment.
    inv = dest.rpc.invoice(90000000, "tolerance-100", "tolerance-100")["bolt11"]
    ret = payer.rpc.xpay(invstring=inv, retry_for=60)
    assert ret["failed_parts"] == 5, ret
    assert not payer.daemon.is_in_log(disabled, start=start)


@pytest.mark.xdist_group("heavy")
def test_xpay_failing_node_nonfinal(node_factory, bitcoind):
    """If an intermediate node returns an error that is meant for the final,
    then we disable that node right away regardless of the value of
    xpay-failing-node-tolerance."""
    # WIRE_INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS = PERM|15, htlc_msat, height
    payer, hub, alt, dest = setup_failing_hub(
        node_factory,
        num_spokes=5,
        alt_ppm=5000,
        failure_message="400f" + "00" * 8 + "00" * 4,
    )
    disabled = r"Repeated weird errors \(incorrect_or_unknown_payment_details on [0-9x]+\) from {}: disabling node for this payment".format(
        hub.info["id"]
    )

    payer.rpc.setconfig("xpay-failing-node-tolerance", 100)
    conf = payer.rpc.listconfigs("xpay-failing-node-tolerance")["configs"][
        "xpay-failing-node-tolerance"
    ]
    assert conf["value_int"] == 100

    # Despite the high tolerance, a single failure disables the hub.
    start = len(payer.daemon.logs)
    inv = dest.rpc.invoice(100000, "nonfinal", "nonfinal")["bolt11"]
    ret = payer.rpc.xpay(invstring=inv, retry_for=30)
    assert ret["failed_parts"] == 1, ret
    assert payer.daemon.is_in_log(disabled, start=start)


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
def test_xpay_maxparts(node_factory):
    """xpay's maxparts option limits the number of parts"""
    CHANNEL_SIZE_SATS = 10**6
    l1, l2, l3, *nodes = node_factory.get_nodes(13)
    node_factory.join_nodes(
        [l1, l2], fundamount=CHANNEL_SIZE_SATS * 20, announce_channels=False
    )

    # We want 10 paths between l3 and l1.
    open_channels(
        [(l3, n) for n in nodes] + [(n, l1) for n in nodes],
        fundamount=CHANNEL_SIZE_SATS,
        wait_for_announce=True,
    )

    def failing_invoice(node, amount_sat, label):
        """Invoice which fails at the destination, so we don't use up capacity"""
        inv = node.rpc.invoice(f"{amount_sat}sat", label, label)["bolt11"]
        node.rpc.delinvoice(label, "unpaid")
        return inv

    def num_flows():
        line = l3.daemon.wait_for_log(r"Final answer has [0-9]+ flows")
        return int(re.search(r"Final answer has ([0-9]+) flows", line).group(1))

    def wait_xpay_done():
        wait_for(lambda: l3.rpc.askrene_listreservations() == {"reservations": []})

    # Default (0) is unconstrained: 5 channels' worth needs X flows.
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS * 5, "default")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv)
    baseline_num_parts = num_flows()
    # we know the baseline does not exceed 100 parts
    assert baseline_num_parts <= 100
    wait_xpay_done()

    # Forget that we have learned that channels have enough liquidity, keep it
    # "expensive" in terms of probability to route near to the capacity of a
    # channel.
    l3.rpc.askrene_age('xpay', int(time.time()))

    # Explicit 0 is the same as the default.
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS * 5, "zero")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=0)
    assert num_flows() == baseline_num_parts
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # A large limit has no effect.
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS * 5, "large")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=100)
    # and maxparts=100 is a number so high that the final answer has as many
    # parts as the baseline
    assert num_flows() == baseline_num_parts
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # Squeeze it into 6 parts.
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS * 5, "six")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=6)
    assert num_flows() <= 6
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # A smaller payment can be done in fewer parts.
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS * 2, "three")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=3)
    assert num_flows() <= 3
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # Impossible with only 2 parts
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS * 5, "two")
    with pytest.raises(RpcError, match=r"Failed to reduce [0-9]+ flows down to maxparts \(2\)"):
        l3.rpc.xpay(invstring=inv, maxparts=2)
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # maxparts=1 means a single part.
    inv = failing_invoice(l1, CHANNEL_SIZE_SATS // 2, "one")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=1)
    l3.daemon.wait_for_log("maxparts == 1: switching to a single path algorithm")
    assert num_flows() == 1
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # Unannounced destination (via routehint): we default to at most 6 parts...
    inv = failing_invoice(l2, CHANNEL_SIZE_SATS * 5, "hint_default")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv)
    l3.daemon.wait_for_log("Limiting maxparts to 6: the destination is unannounced")
    assert num_flows() <= 6
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # ... and a larger maxparts does not override that ...
    inv = failing_invoice(l2, CHANNEL_SIZE_SATS * 5, "hint_large")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=10)
    l3.daemon.wait_for_log("Limiting maxparts to 6: the destination is unannounced")
    assert num_flows() <= 6
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # ... but a smaller one is honored.
    inv = failing_invoice(l2, CHANNEL_SIZE_SATS * 2, "hint_small")
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l3.rpc.xpay(invstring=inv, maxparts=3)
    l3.daemon.wait_for_log("Limiting maxparts to 3: set by the user")
    assert num_flows() <= 3
    wait_xpay_done()

    l3.rpc.askrene_age('xpay', int(time.time()))
    # Finally, a real payment respecting maxparts.
    inv = l1.rpc.invoice(f"{CHANNEL_SIZE_SATS * 2}sat", "real", "real")["bolt11"]
    ret = l3.rpc.xpay(invstring=inv, maxparts=3)
    assert ret["amount_msat"] == CHANNEL_SIZE_SATS * 2 * 1000
    assert ret["successful_parts"] <= 3
    assert num_flows() <= 3


def receive_maxparts_plugin(plugin):
    """Inline plugin: fail incoming MPP payments with more than
    `receive_maxparts` concurrent parts (0 means unlimited)."""
    plugin.add_option(
        "receive_maxparts",
        0,
        "Maximum number of concurrent parts accepted for an incoming payment",
        opt_type="int",
        dynamic=True,
    )
    # payment_hash -> list of (htlc, request) we are holding
    held = {}
    # payment_hashes we already refused: fail any stragglers
    rejected = set()

    def fail(htlc, request):
        # incorrect_or_unknown_payment_details: htlc_msat, height
        msat = int(Millisatoshi(htlc["amount_msat"]))
        request.set_result(
            {
                "result": "fail",
                "failure_message": "400f" + msat.to_bytes(8, "big").hex() + "00000000",
            }
        )

    @plugin.async_hook("htlc_accepted")
    def on_htlc_accepted(htlc, onion, request, plugin, **kwargs):
        if "total_msat" not in onion:
            request.set_result({"result": "continue"})
            return

        phash = htlc["payment_hash"]
        if phash in rejected:
            fail(htlc, request)
            return

        parts = held.setdefault(phash, [])
        parts.append((htlc, request))
        maxparts = plugin.get_option("receive_maxparts")
        if maxparts and len(parts) > maxparts:
            plugin.log(
                f"Rejecting {phash}: {len(parts)} parts exceeds receive_maxparts={maxparts}"
            )
            rejected.add(phash)
            for h, r in held.pop(phash):
                fail(h, r)
            return

        total = sum(int(Millisatoshi(h["amount_msat"])) for h, _ in parts)
        if total >= int(Millisatoshi(onion["total_msat"])):
            plugin.log(f"Accepting {phash} in {len(parts)} parts")
            for _, r in held.pop(phash):
                r.set_result({"result": "continue"})


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
@pytest.mark.parametrize(
    "receive_maxparts,amount_sat",
    [
        (7, 5_000_000),
        (6, 5_000_000),
        (5, 4_000_000),
        (4, 3_000_000),
        (3, 2_000_000),
        (2, 1_500_000),
        (1, 900_000),
    ],
)
def test_xpay_maxparts_receiver_limit(node_factory, receive_maxparts, amount_sat):
    """Destination refuses payments in more than receive_maxparts parts:
    without maxparts xpay fails, with maxparts it succeeds"""
    NUM_PATHS = 12
    CHANNEL_SIZE_SATS = 10**6
    l1 = node_factory.get_node()
    l2 = node_factory.get_node(
        inline_plugin=receive_maxparts_plugin,
        options={"receive_maxparts": receive_maxparts},
    )
    # NUM_PATHS disjoint paths between l1 and l2.
    for n in node_factory.get_nodes(NUM_PATHS):
        node_factory.join_nodes(
            [l1, n, l2], fundamount=CHANNEL_SIZE_SATS, wait_for_announce=True
        )

    def num_flows():
        line = l1.daemon.wait_for_log(r"Final answer has [0-9]+ flows")
        return int(re.search(r"Final answer has ([0-9]+) flows", line).group(1))

    # Unconstrained, xpay splits into more parts than the destination accepts.
    inv = l2.rpc.invoice(f"{amount_sat}sat", "unconstrained", "unconstrained")["bolt11"]
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice"):
        l1.rpc.xpay(invstring=inv, maxparts=0)
    assert num_flows() > receive_maxparts
    l2.daemon.wait_for_log(f"exceeds receive_maxparts={receive_maxparts}")
    wait_for(lambda: l1.rpc.askrene_listreservations() == {"reservations": []})

    # Respecting the destination's limit, it succeeds.
    inv = l2.rpc.invoice(f"{amount_sat}sat", "constrained", "constrained")["bolt11"]
    ret = l1.rpc.xpay(invstring=inv, maxparts=receive_maxparts)
    assert ret["amount_msat"] == amount_sat * 1000
    assert ret["failed_parts"] == 0
    assert ret["successful_parts"] <= receive_maxparts
    assert num_flows() <= receive_maxparts
    l2.daemon.wait_for_log("Accepting .* in [0-9]+ parts")
    assert only_one(l2.rpc.listinvoices("constrained")["invoices"])["status"] == "paid"


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
def test_xpay_maxparts_unannounced_retry(node_factory):
    """If the 6-part unannounced-destination default is too small, xpay
    retries with the user's larger maxparts."""
    NUM_PATHS = 12
    CHANNEL_SIZE_SATS = 10**6
    l1, l2, l3, *nodes = node_factory.get_nodes(3 + NUM_PATHS)
    node_factory.join_nodes(
        [l1, l2], fundamount=CHANNEL_SIZE_SATS * 20, announce_channels=False
    )
    open_channels(
        [(l3, n) for n in nodes] + [(n, l1) for n in nodes],
        fundamount=CHANNEL_SIZE_SATS,
        wait_for_announce=True,
    )

    # Wait for l2 to learn l1's incoming public channels via gossip so
    # listincoming reports capacity and invoice() includes the l1->l2 routehint.
    wait_for(
        lambda: len(l2.rpc.listchannels(destination=l1.info["id"])["channels"])
        == NUM_PATHS
    )

    # 7M sat needs more than 6 of the one-million-sat paths, but fits in the
    # 10 parts the user allows.
    inv = l2.rpc.invoice(f"{CHANNEL_SIZE_SATS * 7}sat", "retry", "retry")["bolt11"]
    ret = l3.rpc.xpay(invstring=inv, maxparts=10)
    assert ret["amount_msat"] == CHANNEL_SIZE_SATS * 7 * 1000
    assert ret["failed_parts"] == 0
    assert 7 <= ret["successful_parts"] <= 10

    l3.daemon.wait_for_logs(
        [
            "Limiting maxparts to 6: the destination is unannounced",
            "getroute failed with maxparts=6, so retrying with maxparts=10",
        ]
    )


def test_xpay_maxparts_no_mpp_bolt11(node_factory, chainparams):
    """maxparts cannot override a bolt11 invoice's lack of MPP support."""
    l1, l2, l3, l4 = node_factory.get_nodes(4)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    node_factory.join_nodes([l1, l4, l3], wait_for_announce=True)

    # Enough that xpay would normally split, but still payable in one part.
    AMOUNT = 500000000
    no_mpp = l3.rpc.invoice(AMOUNT, "maxparts_no_mpp_bolt11", "maxparts without mpp")
    # Re-encode l3's invoice without the MPP feature bit.  The private key is
    # l3's deterministic test key (lightning-3).
    inv = (
        subprocess.check_output(
            [
                "devtools/bolt11-cli",
                "encode",
                "79893b45d1e57cf2ebf302af91aa52c9e573f638a61a83c6e603a331b53f452c",
                f"currency={chainparams['bip173_prefix']}",
                f"p={no_mpp['payment_hash']}",
                f"s={no_mpp['payment_secret']}",
                "d=maxparts without mpp",
                f"amount={AMOUNT}",
            ]
        )
        .decode("utf-8")
        .strip()
    )

    ret = l1.rpc.xpay(invstring=inv, maxparts=5)
    assert ret["failed_parts"] == 0
    assert ret["successful_parts"] == 1
    l1.daemon.wait_for_logs(
        [
            "Limiting maxparts to 1: No MPP support",
            r'json_getroutes called: .*"maxparts":1,',
        ]
    )


def test_xpay_maxparts_no_mpp_bolt12(node_factory):
    """maxparts cannot override a bolt12 invoice's lack of MPP support."""
    # l3 must not advertise MPP.  dev-allow-localhost makes l3 consider its
    # localhost address advertised, so the offers plugin doesn't add a
    # fronting blinded path via l2/l4.  (lightningd still appends a one-hop
    # stub path to l3 itself, as BOLT12 requires invoice_paths.)
    opts = [{}, {}, {"dev-force-features": -17, "dev-allow-localhost": None}, {}]
    l1, l2, l3, l4 = node_factory.get_nodes(4, opts=opts)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    node_factory.join_nodes([l1, l4, l3], wait_for_announce=True)

    AMOUNT = 800000000
    offer = l3.rpc.offer(AMOUNT, "maxparts_no_mpp_bolt12")
    inv = l1.rpc.fetchinvoice(offer["bolt12"])
    assert l1.rpc.decode(inv["invoice"])["invoice_features"] == ""

    ret = l1.rpc.xpay(inv["invoice"], maxparts=5)
    assert ret["failed_parts"] == 0
    assert ret["successful_parts"] == 1
    l1.daemon.wait_for_logs(
        [
            "Limiting maxparts to 1: No MPP support",
            r'json_getroutes called: .*"maxparts":1,',
        ]
    )


def test_xpay_maxparts_offer(node_factory):
    """maxparts survives the fetchinvoice round-trip of an offer payment."""
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)

    offer = l3.rpc.offer("any")["bolt12"]
    ret = l1.rpc.xpay(offer, 100, maxparts=2)
    assert ret["failed_parts"] == 0
    assert ret["successful_parts"] == 1
    l1.daemon.wait_for_logs(
        [
            "Limiting maxparts to 2: set by the user",
            r'json_getroutes called: .*"maxparts":2,',
        ]
    )


def test_xpay_maxparts_bip353(node_factory):
    """maxparts survives the fetchbip353 + fetchinvoice round-trip."""
    fakebip353_plugin = Path(__file__).parent / "plugins" / "fakebip353.py"

    l1 = node_factory.get_node()
    offer = l1.rpc.offer("any")["bolt12"]

    l2 = node_factory.get_node(
        options={
            "disable-plugin": "cln-bip353",
            "plugin": fakebip353_plugin,
            "bip353offer": offer,
        }
    )
    node_factory.join_nodes([l2, l1])

    ret = l2.rpc.xpay("fake@fake.com", 100, maxparts=2)
    assert ret["failed_parts"] == 0
    assert ret["successful_parts"] == 1
    l2.daemon.wait_for_logs(
        [
            "Limiting maxparts to 2: set by the user",
            r'json_getroutes called: .*"maxparts":2,',
        ]
    )


def test_sendamount_maxparts(node_factory):
    """sendamount is always single-part: it asks getroutes for maxparts=1."""
    l1, l2, l3, l4 = node_factory.get_nodes(4)
    node_factory.join_nodes([l1, l2, l3, l4], wait_for_announce=True)

    # Direct bolt11 payment.
    b11 = l4.rpc.invoice("any", "sendamount_maxparts_b11", "sendamount maxparts b11")[
        "bolt11"
    ]
    ret = l1.rpc.sendamount(b11, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000
    l1.daemon.wait_for_logs(
        [
            "Limiting maxparts to 1: paying with sendamount",
            r'json_getroutes called: .*"maxparts":1,',
        ]
    )

    # BOLT-12 offer payment goes through fetchinvoice before getroutes.
    b12 = l4.rpc.offer("any")["bolt12"]
    ret = l1.rpc.sendamount(b12, "100sat")
    assert ret["successful_parts"] == 1
    assert ret["amount_sent_msat"] == 100000
    l1.daemon.wait_for_logs(
        [
            "Limiting maxparts to 1: paying with sendamount",
            r'json_getroutes called: .*"maxparts":1,',
        ]
    )


def test_xpay_waits_for_layer_creation(node_factory):
    """xpay must not assume askrene processes requests in order: it has to wait
    for its private layer to be created before populating it."""
    plugin = os.path.join(os.getcwd(), "tests/plugins/askrene_reorder.py")
    l1, l2, l3 = node_factory.get_nodes(3, opts=[{"plugin": plugin}, {}, {}])
    node_factory.join_nodes([l1, l2], wait_for_announce=True)
    # l3 is only reachable through the routehint in its invoice.
    node_factory.join_nodes([l2, l3], announce_channels=False)

    inv = l3.rpc.invoice(
        "10000msat",
        "test_xpay_waits_for_layer_creation",
        "test_xpay_waits_for_layer_creation",
    )["bolt11"]
    assert only_one(l1.rpc.decode(inv)["routes"])

    ret = l1.rpc.xpay(inv)
    assert ret["successful_parts"] == 1
    # Make sure the plugin did actually hold the layer creation.
    assert l1.daemon.is_in_log(r"holding askrene-create-layer xpay-[0-9]+")
    assert not l1.daemon.is_in_log("overtook its layer creation")
    assert not l1.daemon.is_in_log("Unknown layer")

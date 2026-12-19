from fixtures import *  # noqa: F401,F403
from pyln.client import RpcError, Millisatoshi
from shutil import copyfile
from pyln.testing.utils import SLOW_MACHINE, VALGRIND
from utils import (
    only_one, sync_blockheight, wait_for, TIMEOUT,
    account_balance, first_channel_id, closing_fee, TEST_NETWORK,
    scriptpubkey_addr, calc_lease_fee,
    check_utxos_channel, check_coin_moves,
    mine_funding_to_announce, check_inspect_channel,
    first_scid, check_feerate
)

from typing import List, Optional

import bitcoin
import os
import queue
import pytest
import re
import signal
import subprocess
import threading
import time
import unittest


def test_closing_simple(node_factory, bitcoind, chainparams):
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    l1, l2 = node_factory.line_graph(2, opts={'plugin': coin_mvt_plugin})
    chan = l1.get_channel_scid(l2)
    channel_id = first_channel_id(l1, l2)
    fee = closing_fee(3750, 2) if not chainparams['elements'] else 4278

    l1.pay(l2, 200000000)

    assert bitcoind.rpc.getmempoolinfo()['size'] == 0

    billboard = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
    assert billboard == ['CHANNELD_NORMAL:Channel ready for use.']
    billboard = only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['status']
    assert billboard == ['CHANNELD_NORMAL:Channel ready for use.']

    bitcoind.generate_block(5)
    l1.wait_channel_active(chan)
    l2.wait_channel_active(chan)

    billboard = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
    # This may either be from a local_update or an announce, so just
    # check for the substring
    assert 'CHANNELD_NORMAL:Channel ready for use.' in billboard[0]

    # Make sure all HTLCs resolved before we close!
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])
    l1.rpc.close(chan)

    l1.daemon.wait_for_log(' to CHANNELD_SHUTTING_DOWN')
    l2.daemon.wait_for_log(' to CHANNELD_SHUTTING_DOWN')

    l1.daemon.wait_for_log(' to CLOSINGD_SIGEXCHANGE')
    l2.daemon.wait_for_log(' to CLOSINGD_SIGEXCHANGE')

    # And should put closing into mempool.
    l1.daemon.wait_for_log('sendrawtx exit 0')
    l2.daemon.wait_for_log('sendrawtx exit 0')

    # Both nodes should have disabled the channel in gossip
    wait_for(lambda: not any([c['active'] for c in l1.rpc.listchannels()['channels']]))
    wait_for(lambda: not any([c['active'] for c in l2.rpc.listchannels()['channels']]))

    assert bitcoind.rpc.getmempoolinfo()['size'] == 1

    # Now grab the close transaction
    closetxid = only_one(bitcoind.rpc.getrawmempool(False))

    billboard = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
    assert billboard == [
        'CLOSINGD_SIGEXCHANGE:We agreed on a closing fee of {} satoshi for tx:{}'.format(fee, closetxid),
    ]
    bitcoind.generate_block(1)

    outtype = 'p2tr' if not chainparams['elements'] else 'p2wpkh'
    l1.daemon.wait_for_log(rf'Owning output.* \({outtype}\).* txid %s.* CONFIRMED' % closetxid)
    l2.daemon.wait_for_log(rf'Owning output.* \({outtype}\).* txid %s.* CONFIRMED' % closetxid)

    # Make sure both nodes have grabbed their close tx funds
    assert closetxid in set([o['txid'] for o in l1.rpc.listfunds()['outputs']])
    assert closetxid in set([o['txid'] for o in l2.rpc.listfunds()['outputs']])

    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status'] == [
        'CLOSINGD_SIGEXCHANGE:We agreed on a closing fee of {} satoshi for tx:{}'.format(fee, closetxid),
        'ONCHAIN:Tracking mutual close transaction',
        'ONCHAIN:All outputs resolved: waiting 99 more blocks before forgetting channel'
    ])

    bitcoind.generate_block(9)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status'] == [
        'CLOSINGD_SIGEXCHANGE:We agreed on a closing fee of {} satoshi for tx:{}'.format(fee, closetxid),
        'ONCHAIN:Tracking mutual close transaction',
        'ONCHAIN:All outputs resolved: waiting 90 more blocks before forgetting channel'
    ])

    # Make sure both have forgotten about it
    bitcoind.generate_block(90)
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 0)
    wait_for(lambda: len(l2.rpc.listchannels()['channels']) == 0)

    # The entry in the channels table should still be there
    assert l1.db_query("SELECT count(*) as c FROM channels;")[0]['c'] == 1
    assert l2.db_query("SELECT count(*) as c FROM channels;")[0]['c'] == 1

    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    expected_1 = {
        '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
        'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        'B': [('wallet', ['deposit'], None, None), ('external', ['to_them'], None, None)],
    }

    expected_2 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('wallet', ['deposit'], None, None), ('external', ['to_them'], None, None)],
    }
    tags = check_utxos_channel(l1, [channel_id], expected_1)
    check_utxos_channel(l2, [channel_id], expected_2, tags)

    # Forget channel
    bitcoind.generate_block(50)
    sync_blockheight(bitcoind, [l1])
    l1.restart()
    assert only_one(l1.rpc.listclosedchannels()['closedchannels'])['channel_id'] == channel_id


def test_closing_while_disconnected(node_factory, bitcoind, executor):
    l1, l2 = node_factory.line_graph(2, opts={'may_reconnect': True})
    chan = l1.get_channel_scid(l2)

    l1.pay(l2, 200000000)
    l2.stop()

    # The close should still be triggered afterwards.
    fut = executor.submit(l1.rpc.close, chan, 0)
    l1.daemon.wait_for_log(' to CHANNELD_SHUTTING_DOWN')

    l2.start()
    fut.result(TIMEOUT)

    l1.daemon.wait_for_log(' to CLOSINGD_SIGEXCHANGE')
    l2.daemon.wait_for_log(' to CLOSINGD_SIGEXCHANGE')

    # And should put closing into mempool.
    l1.daemon.wait_for_log('sendrawtx exit 0')
    l2.daemon.wait_for_log('sendrawtx exit 0')

    bitcoind.generate_block(101)
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 0)
    wait_for(lambda: len(l2.rpc.listchannels()['channels']) == 0)


def test_closing_disconnected_notify(node_factory, bitcoind, executor):
    l1, l2 = node_factory.line_graph(2)

    l1.pay(l2, 200000000)
    l2.stop()
    # Wait until channeld is definitely gone.
    wait_for(lambda: 'owner' not in only_one(l1.rpc.listpeerchannels()['channels']))

    out = subprocess.check_output(['cli/lightning-cli',
                                   '--network={}'.format(TEST_NETWORK),
                                   '--lightning-dir={}'
                                   .format(l1.daemon.lightning_dir),
                                   'close',
                                   l2.info['id'],
                                   '5']).decode('utf-8').splitlines()
    assert out[0] == '# peer is offline, will negotiate once they reconnect (5 seconds before unilateral close).'
    assert out[1] == '# Timed out, forcing close.'
    assert not any([line.startswith('#') for line in out[2:]])


def test_closing_id(node_factory):
    """Test closing using peer ID and full channel ID
    """
    l1, l2 = node_factory.get_nodes(2)

    # Close by full channel ID.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**6)
    cid = l2.rpc.listpeerchannels()['channels'][0]['channel_id']
    l2.rpc.close(cid)
    # Technically, l2 disconnects before l1 finishes analyzing the final msg.
    # Wait for them to both consider it closed!
    wait_for(lambda: any([c['state'] == 'CLOSINGD_COMPLETE' for c in l1.rpc.listpeerchannels(l2.info['id'])['channels']]))
    wait_for(lambda: any([c['state'] == 'CLOSINGD_COMPLETE' for c in l2.rpc.listpeerchannels(l1.info['id'])['channels']]))

    # Close by peer ID.
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l1.daemon.wait_for_log("Handed peer, entering loop")
    l2.fundchannel(l1, 10**6)
    pid = l1.info['id']
    l2.rpc.close(pid)
    wait_for(lambda: any([c['state'] == 'CLOSINGD_COMPLETE' for c in l1.rpc.listpeerchannels(l2.info['id'])['channels']]))
    wait_for(lambda: any([c['state'] == 'CLOSINGD_COMPLETE' for c in l2.rpc.listpeerchannels(l1.info['id'])['channels']]))


@unittest.skipIf(TEST_NETWORK != 'regtest', 'FIXME: broken under elements')
@pytest.mark.slow_test
def test_closing_different_fees(node_factory, bitcoind, executor):
    l1 = node_factory.get_node()

    # Default feerate = 15000/11000/7500/1000
    # It will start at the second number, accepting anything above the first.
    feerates = [[20000, 11000, 15000, 7400], [8000, 6000, 1001, 100]]
    balance = [False, True]
    num_peers = len(feerates) * len(balance)

    addr = l1.rpc.newaddr()['p2tr']
    bitcoind.rpc.sendtoaddress(addr, 1)
    numfunds = len(l1.rpc.listfunds()['outputs'])
    bitcoind.generate_block(1)
    wait_for(lambda: len(l1.rpc.listfunds()['outputs']) > numfunds)

    # Create them in a batch, for speed!
    peer_configs = [(feerate, b) for feerate in feerates for b in balance]
    peers = node_factory.get_nodes(
        len(peer_configs), opts=[{'feerates': feerate, 'allow_bad_gossip': True} for feerate, _ in peer_configs]
    )
    for p, (feerate, b) in zip(peers, peer_configs):
        p.feerate = feerate
        p.balance = b
        l1.rpc.connect(p.info['id'], 'localhost', p.port)

    for p in peers:
        p.channel = l1.rpc.fundchannel(p.info['id'], 10**6, minconf=0)['channel_id']
        # Technically, this is async to fundchannel returning.
        l1.daemon.wait_for_log('sendrawtx exit 0')

    mine_funding_to_announce(bitcoind, peers, num_blocks=6)

    # Now wait for them all to hit normal state, do payments
    l1.daemon.wait_for_logs(['update for channel .* now ACTIVE'] * num_peers
                            + ['to CHANNELD_NORMAL'] * num_peers)
    for p in peers:
        if p.balance:
            l1.pay(p, 100000000)

    # Now close all channels (not unilaterally!)
    closes = [executor.submit(l1.rpc.close, p.channel, 0) for p in peers]

    for c in closes:
        c.result(90)

    # close does *not* wait for the sendrawtransaction, so do that!
    # Note that since they disagree on the ideal fee, they may conflict
    # (first one in will win), so we cannot look at logs, we need to
    # wait for mempool.
    wait_for(lambda: bitcoind.rpc.getmempoolinfo()['size'] == num_peers)

    bitcoind.generate_block(1)
    for p in peers:
        p.daemon.wait_for_log(' to ONCHAIN')
        wait_for(lambda: 'ONCHAIN:Tracking mutual close transaction' in only_one(p.rpc.listpeerchannels(l1.info['id'])['channels'])['status'])

    l1.daemon.wait_for_logs([' to ONCHAIN'] * num_peers)


def test_closing_negotiation_reconnect(node_factory, bitcoind):
    disconnects = ['-WIRE_CLOSING_SIGNED',
                   '+WIRE_CLOSING_SIGNED']
    l1, l2 = node_factory.line_graph(2, opts=[{'disconnect': disconnects,
                                               'may_reconnect': True},
                                              {'may_reconnect': True}])
    l1.pay(l2, 200000000)

    assert bitcoind.rpc.getmempoolinfo()['size'] == 0

    l1.rpc.close(l2.info['id'])
    l1.daemon.wait_for_log(r'State changed from CHANNELD_NORMAL to CHANNELD_SHUTTING_DOWN')
    l2.daemon.wait_for_log(r'State changed from CHANNELD_NORMAL to CHANNELD_SHUTTING_DOWN')

    # Now verify that the closing tx is in the mempool.
    bitcoind.generate_block(6, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1, l2])
    for n in [l1, l2]:
        # Ensure we actually got a mutual close.
        n.daemon.wait_for_log(r'Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')


def test_closing_specified_destination(node_factory, bitcoind, chainparams):
    l1, l2, l3, l4 = node_factory.get_nodes(4)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l1.rpc.connect(l4.info['id'], 'localhost', l4.port)

    chan12, _ = l1.fundchannel(l2, 10**6)
    chan13, _ = l1.fundchannel(l3, 10**6)
    chan14, _ = l1.fundchannel(l4, 10**6)

    l1.pay(l2, 100000000)
    l1.pay(l3, 100000000)
    l1.pay(l4, 100000000)

    # Make sure HTLCs completely expired before we mine, so they don't
    # unilaterally close!
    for n in l1, l2, l3, l4:
        wait_for(lambda: all(c['htlcs'] == [] for c in n.rpc.listpeerchannels()['channels']))

    mine_funding_to_announce(bitcoind, [l1, l2, l3, l4])

    # Make sure they all see all the gossip before close, otherwise they might
    # get upset with "bad gossip!"
    for n in [l1, l2, l3, l4]:
        wait_for(lambda: len(n.rpc.listchannels()['channels']) == 6)
        wait_for(lambda: ['alias' in node for node in n.rpc.listnodes()['nodes']] == [True] * 4)

    # If we don't wait for gossip to propagate, then we can get bad gossip msgs if it
    # propagates after close!
    for n in l1, l2, l3, l4:
        wait_for(lambda: len(n.rpc.listchannels()['channels']) == 6)
        wait_for(lambda: ['alias' in node for node in n.rpc.listnodes()['nodes']] == [True] * 4)

    addr = chainparams['example_addr']
    l1.rpc.close(chan12, None, addr)
    l1.rpc.call('close', {'id': chan13, 'destination': addr})
    l1.rpc.call('close', [chan14, None, addr])

    l1.daemon.wait_for_logs([' to CLOSINGD_SIGEXCHANGE'] * 3)

    # Both nodes should have disabled the channel in gossip
    wait_for(lambda: not any([c['active'] for c in l1.rpc.listchannels()['channels']]))
    wait_for(lambda: not any([c['active'] for c in l2.rpc.listchannels()['channels']]))

    wait_for(lambda: bitcoind.rpc.getmempoolinfo()['size'] == 3)

    # Now grab the close transaction
    closetxs = {}
    for i, n in enumerate([l2, l3, l4]):
        billboard = only_one(l1.rpc.listpeerchannels(n.info['id'])['channels'])['status'][0]
        m = re.search(r'CLOSINGD_SIGEXCHANGE.* tx:([a-f0-9]{64})', billboard)
        closetxs[n] = m.group(1)

    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, [l1, l2, l3, l4])

    outtype = 'p2tr' if not chainparams['elements'] else 'p2wpkh'

    # l1 can't spent the output to addr.
    for txid in closetxs.values():
        assert not l1.daemon.is_in_log(rf'Owning output.* \({outtype}\).* txid {txid}.* CONFIRMED')

    # Check the txid has at least 1 confirmation
    for n, txid in closetxs.items():
        n.daemon.wait_for_log(rf'Owning output.* \({outtype}\).* txid {txid}.* CONFIRMED')

    for n in [l2, l3, l4]:
        # Make sure both nodes have grabbed their close tx funds
        closetx = closetxs[n]
        outputs = n.rpc.listfunds()['outputs']
        assert closetx in set([o['txid'] for o in outputs])
        output_num2 = [o for o in outputs if o['txid'] == closetx][0]['output']
        output_num1 = 0 if output_num2 == 1 else 1
        # Check the another address is addr
        assert addr == scriptpubkey_addr(bitcoind.rpc.gettxout(closetx, output_num1)['scriptPubKey'])
        assert 1 == bitcoind.rpc.gettxout(closetx, output_num1)['confirmations']


def closing_negotiation_step(node_factory, bitcoind, chainparams, opts):
    def feerate_for(target, minimum=0, maximum=10000000):
        """Binary search to find feerate"""
        assert minimum != maximum
        mid = (minimum + maximum) // 2
        mid_fee = closing_fee(mid, 1)
        if mid_fee > target:
            return feerate_for(target, minimum, mid)
        elif mid_fee < target:
            return feerate_for(target, mid, maximum)
        else:
            return mid

    orate = feerate_for(21000)  # closing fee negotiation starts at 21000
    prate = feerate_for(20000)  # closing fee negotiation starts at 20000
    opener, peer = node_factory.line_graph(2, opts=[{'feerates': (orate, orate, orate, orate),
                                                     'dev-force-features': "-23"},
                                                    {'feerates': (prate, prate, prate, prate),
                                                     'dev-force-features': "-23"}])

    opener_id = opener.info['id']
    peer_id = peer.info['id']

    assert bitcoind.rpc.getmempoolinfo()['size'] == 0

    if opts['close_initiated_by'] == 'opener':
        opener.rpc.close(peer_id=peer_id, fee_negotiation_step=opts['fee_negotiation_step'])
    else:
        assert opts['close_initiated_by'] == 'peer'
        peer.rpc.close(peer_id=opener_id, fee_negotiation_step=opts['fee_negotiation_step'])

    # Get the proclaimed closing fee from the two nodes' statuses

    status_agreed_regex = re.compile("agreed on a closing fee of ([0-9]+) satoshi")

    # [fee_from_opener_status, fee_from_peer_status]
    fees_from_status: List[Optional[int], Optional[int]] = [None, None]

    def get_fee_from_status(node, peer_id, i):
        channel = only_one(node.rpc.listpeerchannels(peer_id)['channels'])
        status = channel['status'][0]

        m = status_agreed_regex.search(status)
        if not m:
            return False

        fees_from_status[i] = int(m.group(1))
        return True

    wait_for(lambda: get_fee_from_status(opener, peer_id, 0))
    wait_for(lambda: get_fee_from_status(peer, opener_id, 1))

    assert opts['expected_close_fee'] == fees_from_status[0]
    assert opts['expected_close_fee'] == fees_from_status[1]

    # Get the closing transaction from the bitcoind mempool and get its fee

    mempool = None
    mempool_tx_ids = None

    def get_mempool_when_size_1():
        nonlocal mempool, mempool_tx_ids
        mempool = bitcoind.rpc.getrawmempool(True)
        mempool_tx_ids = list(mempool.keys())
        return len(mempool_tx_ids) == 1

    wait_for(get_mempool_when_size_1)

    close_tx_id = mempool_tx_ids[0]
    # v22.99.0-8fe6f5a6fbcd at least doesn't have 'fee', it has 'fees'.
    if 'fees' in mempool[close_tx_id]:
        fee_mempool = round(mempool[close_tx_id]['fees']['base'] * 10**8)
    else:
        fee_mempool = round(mempool[close_tx_id]['fee'] * 10**8)

    assert opts['expected_close_fee'] == fee_mempool


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Different closing fees")
def test_closing_negotiation_step_30pct(node_factory, bitcoind, chainparams):
    """Test that the closing fee negotiation step works, 30%"""
    opts = {}
    opts['fee_negotiation_step'] = '30%'

    opts['close_initiated_by'] = 'opener'
    opts['expected_close_fee'] = 20537
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)

    opts['close_initiated_by'] = 'peer'
    opts['expected_close_fee'] = 20233
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Different closing fees")
def test_closing_negotiation_step_100pct(node_factory, bitcoind, chainparams):
    """Test that the closing fee negotiation step works, 100%"""
    opts = {}
    opts['fee_negotiation_step'] = '100%'

    opts['close_initiated_by'] = 'opener'
    opts['expected_close_fee'] = 20001
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)

    # The close fee of 20499 looks strange in this case - one would expect
    # to have a number close to 21000. This is because
    # * the range is initially set to [20000 (peer), 21000 (opener)]
    # * the opener is always first to propose, he uses 50% step, so he proposes 20500
    # * the range is narrowed to [20001, 20499] and the peer proposes 20499
    opts['close_initiated_by'] = 'peer'
    opts['expected_close_fee'] = 20499
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Different closing fees")
def test_closing_negotiation_step_1sat(node_factory, bitcoind, chainparams):
    """Test that the closing fee negotiation step works, 1sat"""
    opts = {}
    opts['fee_negotiation_step'] = '1'

    opts['close_initiated_by'] = 'opener'
    opts['expected_close_fee'] = 20989
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)

    opts['close_initiated_by'] = 'peer'
    opts['expected_close_fee'] = 20010
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Different closing fees")
def test_closing_negotiation_step_700sat(node_factory, bitcoind, chainparams):
    """Test that the closing fee negotiation step works, 700sat"""
    opts = {}
    opts['fee_negotiation_step'] = '700'

    opts['close_initiated_by'] = 'opener'
    opts['expected_close_fee'] = 20151
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)

    opts['close_initiated_by'] = 'peer'
    opts['expected_close_fee'] = 20499
    closing_negotiation_step(node_factory, bitcoind, chainparams, opts)


@pytest.mark.parametrize("anchors", [False, True])
def test_penalty_inhtlc(node_factory, bitcoind, executor, chainparams, anchors):
    """Test penalty transaction with an incoming HTLC"""

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    # We suppress each one after first commit; HTLC gets added not fulfilled.
    # Feerates identical so we don't get gratuitous commit to update them
    opts = {'dev-disable-commit-after': 1,
            'plugin': coin_mvt_plugin}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    # FIXME: | for dicts was added in Python 3.9 apparently.
    l1, l2 = node_factory.line_graph(2, opts=[{**opts, **{'may_fail': True,
                                                          'feerates': (7500, 7500, 7500, 7500),
                                                          # We try to cheat!
                                                          'broken_log': r"onchaind-chan#[0-9]*: Could not find resolution for output .*: did \*we\* cheat\?"}},
                                              opts])

    channel_id = first_channel_id(l1, l2)
    scid = first_scid(l1, l2)

    # Now, this will get stuck due to l1 commit being disabled..
    t = executor.submit(l1.pay, l2, 100000000)

    assert l1.is_local_channel_active(scid)
    assert l2.is_local_channel_active(scid)

    # They should both have commitments blocked now.
    l1.daemon.wait_for_log('dev-disable-commit-after: disabling')
    l2.daemon.wait_for_log('dev-disable-commit-after: disabling')

    # Make sure l1 got l2's commitment to the HTLC, and sent to master.
    l1.daemon.wait_for_log('got commitsig')

    # Take our snapshot.
    tx = l1.rpc.dev_sign_last_tx(l2.info['id'])['tx']

    # Let them continue
    l1.rpc.dev_reenable_commit(l2.info['id'])
    l2.rpc.dev_reenable_commit(l1.info['id'])

    # Should fulfill.
    l1.daemon.wait_for_log('peer_in WIRE_UPDATE_FULFILL_HTLC')
    l1.daemon.wait_for_log('peer_out WIRE_REVOKE_AND_ACK')

    l2.daemon.wait_for_log('peer_out WIRE_UPDATE_FULFILL_HTLC')
    l1.daemon.wait_for_log('peer_in WIRE_REVOKE_AND_ACK')

    # Payment should now complete.
    t.result(timeout=10)

    # Make sure both sides completely settled.
    wait_for(lambda: all([only_one(n.rpc.listpeerchannels()['channels'])['htlcs'] == [] for n in (l1, l2)]))

    # Now we really mess things up!
    bitcoind.rpc.sendrawtransaction(tx)
    bitcoind.generate_block(1)

    l2.daemon.wait_for_log(' to ONCHAIN')

    # FIXME: l1 should try to stumble along!
    wait_for(lambda: l2.is_local_channel_active(scid) is False)

    # l2 should spend all of the outputs (except to-us).
    # Could happen in any order, depending on commitment tx.
    ((_, txid1, blocks1), (_, txid2, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_PENALTY_TX',
                                  'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM'),
                                 ('OUR_PENALTY_TX',
                                  'THEIR_REVOKED_UNILATERAL/THEIR_HTLC'))
    assert blocks1 == 0
    assert blocks2 == 0

    # FIXME: test HTLC tx race!

    bitcoind.generate_block(100, wait_for_mempool=[txid1, txid2])

    sync_blockheight(bitcoind, [l1, l2])
    wait_for(lambda: l2.rpc.listpeerchannels()['channels'] == [])

    # Do one last pass over the logs to extract the reactions l2 sent
    needles = [
        # The first needle will match, but since we don't have a direct output
        # for l2 it won't result in an output, hence the comment:
        # r'Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by THEIR_REVOKED_UNILATERAL .([a-f0-9]{64}).',
        r'Resolved THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM by our proposal OUR_PENALTY_TX .([a-f0-9]{64}).',
        r'Resolved THEIR_REVOKED_UNILATERAL/THEIR_HTLC by our proposal OUR_PENALTY_TX .([a-f0-9]{64}).',
    ]
    matches = list(map(l2.daemon.is_in_log, needles))

    # Now extract the txids for these responses
    txids = set([re.search(r'\(([0-9a-f]{64})\)', m).group(1) for m in matches])

    # We should have one confirmed output for each of the above reactions in
    # the list of funds we own.
    outputs = l2.rpc.listfunds()['outputs']

    assert [o['status'] for o in outputs] == ['confirmed'] * 2
    assert set([o['txid'] for o in outputs]) == txids
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    # l1 loses all of their channel balance to the peer, as penalties
    expected_1 = {
        '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
        'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        'B': [('external', ['penalty'], None, None), ('external', ['penalty'], None, None)],
    }

    # l2 sweeps all of l1's closing outputs
    expected_2 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('cid1', ['penalty'], ['to_wallet'], 'C'), ('cid1', ['penalty'], ['to_wallet'], 'D')],
        'C': [('wallet', ['deposit'], None, None)],
        'D': [('wallet', ['deposit'], None, None)]
    }

    if anchors:
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))

    # We use a subset of tags in expected_2 that are used in expected_1
    tags = check_utxos_channel(l1, [channel_id], expected_1)
    check_utxos_channel(l2, [channel_id], expected_2, tags)


@pytest.mark.parametrize("anchors", [False, True])
def test_penalty_outhtlc(node_factory, bitcoind, executor, chainparams, anchors):
    """Test penalty transaction with an outgoing HTLC"""

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    opts = {'dev-disable-commit-after': 3,
            'plugin': coin_mvt_plugin}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    # First we need to get funds to l2, so suppress after second.
    # Feerates identical so we don't get gratuitous commit to update them
    l1, l2 = node_factory.line_graph(2,
                                     opts=[{**opts, **{'may_fail': True,
                                                       'feerates': (7500, 7500, 7500, 7500),
                                                       # We try to cheat!
                                                       'broken_log': r"onchaind-chan#[0-9]*: Could not find resolution for output .*: did \*we\* cheat\?"}},
                                           opts])
    channel_id = first_channel_id(l1, l2)

    # Move some across to l2.
    l1.pay(l2, 200000000)

    assert not l1.daemon.is_in_log('dev-disable-commit-after: disabling')
    assert not l2.daemon.is_in_log('dev-disable-commit-after: disabling')

    # Now, this will get stuck due to l1 commit being disabled..
    t = executor.submit(l2.pay, l1, 100000000)

    # Make sure we get signature from them.
    l1.daemon.wait_for_log('peer_in WIRE_UPDATE_ADD_HTLC')
    l1.daemon.wait_for_log('peer_in WIRE_COMMITMENT_SIGNED')

    # They should both have commitments blocked now.
    l1.daemon.wait_for_log('dev-disable-commit-after: disabling')
    l2.daemon.wait_for_log('dev-disable-commit-after: disabling')

    # Make sure both sides got revoke_and_ack for that commitment.
    l1.daemon.wait_for_log('peer_in WIRE_REVOKE_AND_ACK')
    l2.daemon.wait_for_log('peer_in WIRE_REVOKE_AND_ACK')

    # Take our snapshot.
    tx = l1.rpc.dev_sign_last_tx(l2.info['id'])['tx']

    # Let them continue
    l1.rpc.dev_reenable_commit(l2.info['id'])
    l2.rpc.dev_reenable_commit(l1.info['id'])

    # Thread should complete.
    t.result(timeout=10)

    # Make sure both sides got revoke_and_ack for final.
    wait_for(lambda: all([only_one(n.rpc.listpeerchannels()['channels'])['htlcs'] == [] for n in (l1, l2)]))

    # Now we really mess things up!
    bitcoind.rpc.sendrawtransaction(tx)
    bitcoind.generate_block(1)

    l2.daemon.wait_for_log(' to ONCHAIN')
    # FIXME: l1 should try to stumble along!

    # l2 should spend all of the outputs (except to-us).
    # Could happen in any order, depending on commitment tx.
    needle = l2.daemon.logsearch_start
    ((_, txid1, blocks1), (_, txid2, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_PENALTY_TX',
                                  'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM'),
                                 ('OUR_PENALTY_TX',
                                  'THEIR_REVOKED_UNILATERAL/OUR_HTLC'))
    assert blocks1 == 0
    assert blocks2 == 0

    l2.daemon.logsearch_start = needle
    l2.daemon.wait_for_log('Ignoring output.*: THEIR_REVOKED_UNILATERAL/OUTPUT_TO_US')

    # FIXME: test HTLC tx race!

    # 100 blocks later, all resolved.
    bitcoind.generate_block(100, wait_for_mempool=[txid1, txid2])

    sync_blockheight(bitcoind, [l1, l2])
    peer = only_one(l2.rpc.listpeers()["peers"])
    wait_for(lambda: l2.rpc.listpeerchannels(peer["id"])['channels'] == [])

    # Do one last pass over the logs to extract the reactions l2 sent
    l2.daemon.logsearch_start = needle
    needles = [
        r'Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by THEIR_REVOKED_UNILATERAL .([a-f0-9]{64}).',
        r'Resolved THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM by our proposal OUR_PENALTY_TX .([a-f0-9]{64}).',
        r'Resolved THEIR_REVOKED_UNILATERAL/OUR_HTLC by our proposal OUR_PENALTY_TX .([a-f0-9]{64}).',
    ]
    matches = list(map(l2.daemon.is_in_log, needles))

    # Now extract the txids for these responses
    txids = set([re.search(r'\(([0-9a-f]{64})\)', m).group(1) for m in matches])

    # We should have one confirmed output for each of the above reactions in
    # the list of funds we own.
    outputs = l2.rpc.listfunds()['outputs']

    assert [o['status'] for o in outputs] == ['confirmed'] * 3
    assert set([o['txid'] for o in outputs]) == txids
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    # l1 loses all of their channel balance to the peer, as penalties
    expected_1 = {
        '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
        'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        'B': [('external', ['penalty'], None, None), ('external', ['penalty'], None, None), ('external', ['penalty'], None, None)],
    }

    # l2 sweeps all of l1's closing outputs
    expected_2 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('wallet', ['deposit'], None, None), ('cid1', ['penalty'], ['to_wallet'], 'C'), ('cid1', ['penalty'], ['to_wallet'], 'D')],
        'C': [('wallet', ['deposit'], None, None)],
        'D': [('wallet', ['deposit'], None, None)]
    }

    if anchors:
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))

    # We use a subset of tags in expected_2 that are used in expected_1
    tags = check_utxos_channel(l1, [channel_id], expected_1)
    check_utxos_channel(l2, [channel_id], expected_2, tags)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v2')
@pytest.mark.slow_test
def test_channel_lease_falls_behind(node_factory, bitcoind):
    '''
    If our peer falls too far behind/doesn't send us an update for
    their blockheight, the lessor fails the channel
    '''
    opts = [{'funder-policy': 'match', 'funder-policy-mod': 100,
             'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100},
            {'funder-policy': 'match', 'funder-policy-mod': 100,
             'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100}]

    l1, l2, = node_factory.get_nodes(2, opts=opts)
    amount = 500000
    feerate = 2000
    l1.fundwallet(20000000)
    l2.fundwallet(20000000)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    rates = l1.rpc.dev_queryrates(l2.info['id'], amount, amount)
    # l1 leases a channel from l2
    l1.rpc.fundchannel(l2.info['id'], amount, request_amt=amount,
                       feerate='{}perkw'.format(feerate),
                       compact_lease=rates['compact_lease'])

    # sink the funding transaction
    bitcoind.generate_block(1, wait_for_mempool=1)

    # stop l1
    l1.stop()

    # advance blockchain 1008 blocks, the lessor should drop to chain
    bitcoind.generate_block(1008)
    sync_blockheight(bitcoind, [l2])

    l2.daemon.wait_for_log('Offline peer is too far behind, terminating')


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v2')
@pytest.mark.slow_test
def test_channel_lease_post_expiry(node_factory, bitcoind, chainparams):

    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    opts = {'funder-policy': 'match', 'funder-policy-mod': 100,
            'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100,
            'may_reconnect': True, 'plugin': coin_mvt_plugin,
            'dev-no-reconnect': None}

    l1, l2, = node_factory.get_nodes(2, opts=opts)

    feerate = 2000
    amount = 500000
    l1.fundwallet(20000000)
    l2.fundwallet(20000000)

    # l1 leases a channel from l2
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    rates = l1.rpc.dev_queryrates(l2.info['id'], amount, amount)
    l1.rpc.fundchannel(l2.info['id'], amount, request_amt=amount,
                       feerate='{}perkw'.format(feerate),
                       compact_lease=rates['compact_lease'])

    est_fees = calc_lease_fee(amount, feerate, rates)

    # This should be the accepter's amount
    peer = only_one(l1.rpc.listpeers()["peers"])
    fundings = only_one(l1.rpc.listpeerchannels(peer["id"])['channels'])['funding']
    assert Millisatoshi(amount * 1000) == fundings['remote_funds_msat']
    assert Millisatoshi(est_fees + amount * 1000) == fundings['local_funds_msat']
    assert Millisatoshi(est_fees) == fundings['fee_paid_msat']

    bitcoind.generate_block(6)
    l1.daemon.wait_for_log('to CHANNELD_NORMAL')
    channel_id = first_channel_id(l1, l2)

    wait_for(lambda: [c['active'] for c in l1.rpc.listchannels(l1.get_channel_scid(l2))['channels']] == [True, True])

    # send some payments, mine a block or two
    inv = l2.rpc.invoice(10**4, '1', 'no_1')
    l1.rpc.xpay(inv['bolt11'])

    # make sure it's completely resolved before we generate blocks,
    # otherwise it can close HTLC!
    peer = only_one(l2.rpc.listpeers()["peers"])
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(peer["id"])['channels'])['htlcs'] == [])

    # l2 attempts to close a channel that it leased, should fail
    with pytest.raises(RpcError, match=r'Peer leased this channel from us'):
        l2.rpc.close(l1.get_channel_scid(l2))

    bitcoind.generate_block(6)
    sync_blockheight(bitcoind, [l1, l2])
    # make sure we're at the right place for the csv lock
    height = bitcoind.rpc.getblockchaininfo()['blocks']
    l2.daemon.wait_for_log(f'Blockheight: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION LOCAL now {height}')

    # We need to give l1-l2 time to update their blockheights
    for i in range(0, 4000, 1000):
        for _ in range(0, 1000, 200):
            bitcoind.generate_block(200)
        sync_blockheight(bitcoind, [l1, l2])
        l1.daemon.wait_for_log('peer_out WIRE_UPDATE_BLOCKHEIGHT')

    bitcoind.generate_block(32)
    sync_blockheight(bitcoind, [l1, l2])
    l1.daemon.wait_for_log('peer_out WIRE_UPDATE_BLOCKHEIGHT')

    # l1<->l2 mutual close should work
    chan = l1.get_channel_scid(l2)
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l1.rpc.close(chan)
    l2.daemon.wait_for_log('State changed from CLOSINGD_SIGEXCHANGE to CLOSINGD_COMPLETE')

    bitcoind.generate_block(2, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1, l2])
    l1.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')
    l2.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')

    channel_mvts_1 = [
        {'type': 'chain_mvt', 'credit_msat': 506268000, 'debit_msat': 0, 'tags': ['channel_open', 'opener', 'leased']},
        {'type': 'channel_mvt', 'credit_msat': 0, 'debit_msat': 6268000, 'tags': ['lease_fee'], 'fees_msat': '0msat'},
        {'type': 'channel_mvt', 'credit_msat': 0, 'debit_msat': 10000, 'tags': ['invoice'], 'fees_msat': '0msat'},
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 499990000, 'tags': ['channel_close']},
    ]

    channel_mvts_2 = [
        {'type': 'chain_mvt', 'credit_msat': 500000000, 'debit_msat': 0, 'tags': ['channel_open', 'leased']},
        {'type': 'channel_mvt', 'credit_msat': 6268000, 'debit_msat': 0, 'tags': ['lease_fee'], 'fees_msat': '0msat'},
        {'type': 'channel_mvt', 'credit_msat': 10000, 'debit_msat': 0, 'tags': ['invoice'], 'fees_msat': '0msat'},
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 506278000, 'tags': ['channel_close']},
    ]

    check_coin_moves(l1, channel_id, channel_mvts_1, chainparams)
    check_coin_moves(l2, channel_id, channel_mvts_2, chainparams)
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v2')
@pytest.mark.slow_test
def test_channel_lease_unilat_closes(node_factory, bitcoind):
    '''
    Check that channel leases work

    l1-l2: l1 leases funds from l2; l1 goes to chain unilaterally
    l2-l3: l2 leases funds from l3; l3 goes to chain unilaterally
    '''
    opts = {'funder-policy': 'match', 'funder-policy-mod': 100,
            'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100,
            'funder-lease-requests-only': False}

    l1, l2, l3 = node_factory.get_nodes(3, opts=opts)
    # Allow l2 some warnings
    l2.allow_warning = True

    feerate = 2000
    amount = 500000
    l1.fundwallet(20000000)
    l2.fundwallet(20000000)
    l3.fundwallet(20000000)

    # Make sure we are at known height for lease.
    sync_blockheight(bitcoind, [l1, l2, l3])

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    rates = l1.rpc.dev_queryrates(l2.info['id'], amount, amount)
    # l1 leases a channel from l2
    fc = l1.rpc.fundchannel(
        l2.info["id"],
        amount,
        request_amt=amount,
        feerate="{}perkw".format(feerate),
        compact_lease=rates["compact_lease"],
    )

    # l2 leases a channel from l3
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    rates = l2.rpc.dev_queryrates(l3.info['id'], amount, amount)
    # minconf=0 below needs l2 to see its change from the l1 funding tx
    l2.daemon.wait_for_log(rf'Owning output.* txid {fc["txid"]}')
    l2.rpc.fundchannel(l3.info['id'], amount, request_amt=amount,
                       feerate='{}perkw'.format(feerate), minconf=0,
                       compact_lease=rates['compact_lease'])

    est_fees = calc_lease_fee(amount, feerate, rates)

    # This should be the accepter's amount
    peer = only_one(l1.rpc.listpeers()["peers"])
    fundings = only_one(l1.rpc.listpeerchannels(peer["id"])['channels'])['funding']
    assert Millisatoshi(amount * 1000) == Millisatoshi(fundings['remote_funds_msat'])
    assert Millisatoshi(est_fees + amount * 1000) == Millisatoshi(fundings['local_funds_msat'])

    bitcoind.generate_block(6)
    l1.daemon.wait_for_log('to CHANNELD_NORMAL')
    l3.daemon.wait_for_log('to CHANNELD_NORMAL')

    wait_for(lambda: [c['active'] for c in l1.rpc.listchannels(l1.get_channel_scid(l2))['channels']] == [True, True])
    wait_for(lambda: [c['active'] for c in l3.rpc.listchannels(l3.get_channel_scid(l2))['channels']] == [True, True])

    # send some payments, mine a block or two
    inv = l2.rpc.invoice(10**4, '1', 'no_1')
    l1.rpc.xpay(inv['bolt11'])
    inv = l2.rpc.invoice(10**4, '3', 'no_3')
    l3.rpc.xpay(inv['bolt11'])

    bitcoind.generate_block(2)
    sync_blockheight(bitcoind, [l1, l2, l3])
    # make sure we're at the right place for the csv lock
    height = bitcoind.rpc.getblockchaininfo()['blocks']
    l2.daemon.wait_for_log(f'Blockheight: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION LOCAL now {height}')
    l3.daemon.wait_for_log(f'got commitsig .*: feerate .*, blockheight: {height},')
    l2.stop()

    # unilateral close channels l1<->l2 & l3<->l2
    l1.rpc.close(l2.info['id'], 1)
    l3.rpc.close(l2.info['id'], 1, force_lease_closed=True)

    # Wait til to_self_delay expires, l1 should claim to_local back
    bitcoind.generate_block(1, wait_for_mempool=2)
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # Note that l3 has the whole lease delay (minus blocks already mined)
    _, _, l3blocks = l3.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                             'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert l3blocks == 4032 - 6 - 2 - 1

    bitcoind.generate_block(blocks)
    l1.mine_txid_or_rbf(txid, numblocks=1)
    l1.daemon.wait_for_log('Resolved OUR_UNILATERAL/DELAYED_OUTPUT_TO_US by our proposal OUR_DELAYED_RETURN_TO_WALLET')
    assert len(l1.rpc.listfunds()['outputs']) == 2

    l2.start()
    search_start = l2.daemon.logsearch_start
    log = l2.daemon.wait_for_log('adding utxo to watch .* csv 40.*')
    utxo1 = re.match('.* adding utxo to watch (.*), csv .*', log).group(1)

    l2.daemon.logsearch_start = search_start
    log = l2.daemon.wait_for_log('adding utxo to watch .* csv 1')
    utxo3 = re.match('.* adding utxo to watch (.*), csv 1', log).group(1)

    # we *shouldn't* be able to spend it, there's a lock on it
    with pytest.raises(RpcError, match='UTXO .* is csv locked'):
        l2.rpc.withdraw(l2.rpc.newaddr()['p2tr'], "all", utxos=[utxo1])

    # we *can* spend the 1csv lock one
    l2.rpc.withdraw(l2.rpc.newaddr()['p2tr'], "all", utxos=[utxo3])

    # This can timeout, so do it in easy stages.
    for i in range(16):
        bitcoind.generate_block(4032 // 16)
        sync_blockheight(bitcoind, [l2, l3])

    l2.rpc.withdraw(l2.rpc.newaddr()['p2tr'], "all", utxos=[utxo1])

    # We actually mined this many blocks already, so we should see this message:
    l3.daemon.wait_for_log('waiting confirmation that we spent DELAYED_OUTPUT_TO_US .* using OUR_DELAYED_RETURN_TO_WALLET')
    l3.daemon.wait_for_log('sendrawtx exit 0')

    # Depending on timing, l3 might have already got this to bitcoind before
    # the last block.  But generate one just in case.
    bitcoind.generate_block(1)
    l3.daemon.wait_for_log('Resolved OUR_UNILATERAL/DELAYED_OUTPUT_TO_US by our proposal OUR_DELAYED_RETURN_TO_WALLET')

    # We were making a journal_entry for anchors, but now we ignore them
    incomes = l2.rpc.bkpr_listincome()['income_events']
    assert 'journal_entry' not in [x['tag'] for x in incomes]


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v2')
@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3', "Makes use of the sqlite3 db")
def test_channel_lease_lessor_cheat(node_factory, bitcoind, chainparams):
    '''
    Check that lessee can recover funds if lessor cheats
    '''
    balance_snaps = os.path.join(os.getcwd(), 'tests/plugins/balance_snaps.py')
    opts = [{'funder-policy': 'match', 'funder-policy-mod': 100,
             'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100,
             'may_reconnect': True, 'allow_warning': True,
             'plugin': balance_snaps},
            {'funder-policy': 'match', 'funder-policy-mod': 100,
             'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100,
             'may_reconnect': True,
             'broken_log': 'Unknown spend of OUR_UNILATERAL/DELAYED_OUTPUT_TO_US',
             'plugin': balance_snaps}]

    l1, l2, = node_factory.get_nodes(2, opts=opts)
    amount = 500000
    feerate = 2000
    l1.fundwallet(20000000)
    l2.fundwallet(20000000)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    rates = l1.rpc.dev_queryrates(l2.info['id'], amount, amount)
    # l1 leases a channel from l2
    l1.rpc.fundchannel(l2.info['id'], amount, request_amt=amount,
                       feerate='{}perkw'.format(feerate),
                       compact_lease=rates['compact_lease'])

    bitcoind.generate_block(6)
    l1.daemon.wait_for_log('to CHANNELD_NORMAL')
    wait_for(lambda: [c['active'] for c in l1.rpc.listchannels(l1.get_channel_scid(l2))['channels']] == [True, True])
    wait_for(lambda: [c['active'] for c in l2.rpc.listchannels(l2.get_channel_scid(l1))['channels']] == [True, True])
    # send some payments, mine a block or two
    inv = l2.rpc.invoice(10**4, '1', 'no_1')
    l1.rpc.xpay(inv['bolt11'])

    bitcoind.generate_block(1)

    # make database snapshot of l2
    l2.stop()
    l2_db_path = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3')
    l2_db_path_bak = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3.bak')
    copyfile(l2_db_path, l2_db_path_bak)
    l2.start(wait_for_bitcoind_sync=True)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    sync_blockheight(bitcoind, [l2])

    # push some money from l2->l1, so the commit counter advances
    inv = l1.rpc.invoice(10**5, '2', 'no_2')
    l2.rpc.xpay(inv['bolt11'])

    # stop both nodes, roll back l2's database
    l2.stop()
    l1.stop()
    copyfile(l2_db_path_bak, l2_db_path)

    # start l2 and force close channel with l1 while l1 is still offline
    l2.start()
    sync_blockheight(bitcoind, [l2])
    l2.rpc.close(l1.info['id'], 1, force_lease_closed=True)
    bitcoind.generate_block(1, wait_for_mempool=1)

    l1.start()
    sync_blockheight(bitcoind, [l1])
    _, txid, _ = l1.wait_for_onchaind_tx('OUR_PENALTY_TX',
                                         'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM')

    l1.mine_txid_or_rbf(txid, numblocks=1)
    # l2 sees that l1 has spent their coins!
    l2.daemon.wait_for_log('Unknown spend of OUR_UNILATERAL/DELAYED_OUTPUT_TO_US by')


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v2')
@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3', "Makes use of the sqlite3 db")
def test_channel_lease_lessee_cheat(node_factory, bitcoind, chainparams):
    '''
    Check that lessor can recover funds if lessee cheats
    '''
    opts = [{'funder-policy': 'match', 'funder-policy-mod': 100,
             'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100,
             'may_reconnect': True, 'dev-no-reconnect': None,
             'broken_log': 'Unknown spend of OUR_UNILATERAL/DELAYED_OUTPUT_TO_US'},
            {'funder-policy': 'match', 'funder-policy-mod': 100,
             'lease-fee-base-sat': '100sat', 'lease-fee-basis': 100,
             'may_reconnect': True, 'dev-no-reconnect': None}]

    l1, l2, = node_factory.get_nodes(2, opts=opts)
    amount = 500000
    feerate = 2000
    l1.fundwallet(20000000)
    l2.fundwallet(20000000)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    rates = l1.rpc.dev_queryrates(l2.info['id'], amount, amount)
    # l1 leases a channel from l2
    l1.rpc.fundchannel(l2.info['id'], amount, request_amt=amount,
                       feerate='{}perkw'.format(feerate),
                       compact_lease=rates['compact_lease'])

    bitcoind.generate_block(6)
    l1.daemon.wait_for_log('to CHANNELD_NORMAL')
    wait_for(lambda: [c['active'] for c in l1.rpc.listchannels(l1.get_channel_scid(l2))['channels']] == [True, True])
    wait_for(lambda: [c['active'] for c in l2.rpc.listchannels(l2.get_channel_scid(l1))['channels']] == [True, True])
    # send some payments, mine a block or two
    inv = l2.rpc.invoice(10**4, '1', 'no_1')
    l1.rpc.xpay(inv['bolt11'])

    bitcoind.generate_block(1)

    # make database snapshot of l1
    l1.stop()
    l1_db_path = os.path.join(l1.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3')
    l1_db_path_bak = os.path.join(l1.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3.bak')
    copyfile(l1_db_path, l1_db_path_bak)
    l1.start()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    sync_blockheight(bitcoind, [l1])

    # push some money from l2->l1, so the commit counter advances
    inv = l1.rpc.invoice(10**5, '2', 'no_2')
    l2.rpc.xpay(inv['bolt11'])

    # stop both nodes, roll back l1's database
    l1.stop()
    l2.stop()
    copyfile(l1_db_path_bak, l1_db_path)

    # start l1 and force close channel with l2 while l2 is still offline
    l1.start()
    sync_blockheight(bitcoind, [l1])
    l1.rpc.close(l2.info['id'], 1, force_lease_closed=True)
    bitcoind.generate_block(1, wait_for_mempool=1)

    l2.start()
    sync_blockheight(bitcoind, [l2])
    _, txid, _ = l2.wait_for_onchaind_tx('OUR_PENALTY_TX',
                                         'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM')

    l2.mine_txid_or_rbf(txid, numblocks=1)

    # l2 sees that l1 has spent their coins!
    l1.daemon.wait_for_logs(['Grinding for to_remote',
                             'Unknown spend of OUR_UNILATERAL/DELAYED_OUTPUT_TO_US by'])


@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3', "Makes use of the sqlite3 db")
@pytest.mark.slow_test
@pytest.mark.parametrize("anchors", [False, True])
def test_penalty_htlc_tx_fulfill(node_factory, bitcoind, chainparams, anchors):
    """ Test that the penalizing node claims any published
        HTLC transactions

      Node topology:
      l1 <-> l2 <-> l3 <-> l4

      l4 pushes money to l1, who doesn't fulfill (freezing htlc across l2-l3)
      we snapshot l2
      l2 pushes money to l3 (updating state)
      l2 + l3 go offline; l2 is backed up from snapshot
      l1 fails the channel with l2, fulfilling the stranded htlc onchain
      l2 comes back online, force closes channel with l3

      block chain advances, l2 broadcasts their htlc fulfill tx
      l3 comes back online, sees l2's cheat. takes funds from htlc fulfill tx.
      some blocks are mined. the dust settles.

      we check the accounting.
      """

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    balance_snaps = os.path.join(os.getcwd(), 'tests/plugins/balance_snaps.py')

    opts = {'may_reconnect': True,
            'dev-no-reconnect': None}
    if anchors:
        commitfee = 3755
    else:
        commitfee = 11005
        opts = {**opts, 'dev-force-features': "-23"}

    l1, l2, l3, l4 = node_factory.line_graph(4,
                                             opts=[{'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
                                                    **opts},
                                                   {'plugin': [coin_mvt_plugin, balance_snaps],
                                                    'disable-mpp': None,
                                                    'broken_log': 'onchaind.*: Unknown spend',
                                                    **opts},
                                                   {'plugin': [coin_mvt_plugin, balance_snaps],
                                                    **opts},
                                                   opts],
                                             wait_for_announce=True)

    channel_id = first_channel_id(l2, l3)

    # push some money so that 1 + 4 can both send htlcs
    inv = l2.rpc.invoice(10**9 // 2, '1', 'balancer')
    l1.rpc.xpay(inv['bolt11'])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    inv = l4.rpc.invoice(10**9 // 2, '1', 'balancer')
    l2.rpc.xpay(inv['bolt11'])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # now we send one 'sticky' htlc: l4->l1
    amt = 10**8 // 2
    sticky_inv = l1.rpc.invoice(amt, '2', 'sticky')
    route = l4.single_route(l1.info['id'], amt)
    l4.rpc.sendpay(route, sticky_inv['payment_hash'], payment_secret=sticky_inv['payment_secret'])
    l1.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')

    wait_for(lambda: len(l2.rpc.listpeerchannels(l3.info['id'])['channels'][0]['htlcs']) == 1)

    # make database snapshot of l2
    l2.stop()
    l2_db_path = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3')
    l2_db_path_bak = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3.bak')
    copyfile(l2_db_path, l2_db_path_bak)
    l2.start()
    sync_blockheight(bitcoind, [l2])

    # push some money from l3->l2, so that the commit counter advances
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    inv = l3.rpc.invoice(10**4, '1', 'push')
    # Make sure gossipd in l2 knows it's active
    wait_for(lambda: [c['active'] for c in l2.rpc.listchannels(l2.get_channel_scid(l3))['channels']] == [True, True])
    l2.rpc.xpay(inv['bolt11'])

    # stop both nodes, roll back l2's database
    l2.stop()
    l3.stop()
    copyfile(l2_db_path_bak, l2_db_path)

    # start l2 and force close channel with l3 while l3 is still offline
    l2.start()
    sync_blockheight(bitcoind, [l2])
    l2.rpc.close(l3.info['id'], 1)
    l2.daemon.wait_for_log('sendrawtx exit 0')

    # reconnect with l1, which will fulfill the payment
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l2.daemon.wait_for_log('got commitsig .*: feerate {}, blockheight: 0, 0 added, 1 fulfilled, 0 failed, 0 changed'.format(commitfee))

    # l2 moves on for closed l3
    bitcoind.generate_block(1)
    l2.daemon.wait_for_log('to ONCHAIN')

    ((_, txid1, blocks1), (_, _, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_HTLC_SUCCESS_TX',
                                  'OUR_UNILATERAL/THEIR_HTLC'),
                                 ('OUR_DELAYED_RETURN_TO_WALLET',
                                  'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US'))
    assert blocks1 == 0
    assert blocks2 == 4

    bitcoind.generate_block(1, wait_for_mempool=txid1)
    _, _, blocks = l2.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                           'OUR_HTLC_SUCCESS_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # l3 comes back up, sees cheat, penalizes l2 (revokes the htlc they've offered;
    # notes that they've successfully claimed to_local and the fulfilled htlc)
    l3.start()
    sync_blockheight(bitcoind, [l3])

    txids = []
    for (_, txid, blocks) in l3.wait_for_onchaind_txs(('OUR_PENALTY_TX',
                                                       'THEIR_REVOKED_UNILATERAL/OUR_HTLC'),
                                                      ('OUR_PENALTY_TX',
                                                       'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM'),
                                                      ('OUR_PENALTY_TX',
                                                       'OUR_HTLC_FULFILL_TO_THEM/DELAYED_CHEAT_OUTPUT_TO_THEM')):
        assert blocks == 0
        txids.append(txid)

    # First one is already spent by their fulfill attempt.  Others may be RBF!
    bitcoind.generate_block(1, len(txids[1:]))
    l3.daemon.wait_for_log('Resolved OUR_HTLC_FULFILL_TO_THEM/DELAYED_CHEAT_OUTPUT_TO_THEM '
                           'by our proposal OUR_PENALTY_TX')
    l2.daemon.wait_for_log('Unknown spend of OUR_HTLC_SUCCESS_TX/DELAYED_OUTPUT_TO_US')

    # 100 blocks later, l3+l2 are both done
    bitcoind.generate_block(100)
    l3.daemon.wait_for_log('{}.*: onchaind complete, forgetting peer'.format(l2.info['id']))
    l2.daemon.wait_for_log('{}.*: onchaind complete, forgetting peer'.format(l3.info['id']))

    assert account_balance(l3, channel_id) == 0
    # we can't check the account balance on l2 because it goes negative

    expected_2 = {
        'A': [('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        'B': [('external', ['to_them'], None, None), ('cid1', ['htlc_fulfill'], ['htlc_fulfill'], 'C'), ('external', ['penalized'], None, None)],
        'C': [('external', ['penalized'], None, None)],
    }

    expected_3 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('wallet', ['deposit'], None, None), ('external', ['htlc_fulfill'], ['htlc_fulfill', 'stealable'], 'C'), ('cid1', ['penalty'], ['to_wallet'], 'E')],
        'C': [('cid1', ['penalty'], ['to_wallet'], 'D')],
        'D': [('wallet', ['deposit'], None, None)],
        'E': [('wallet', ['deposit'], None, None)]
    }

    if anchors:
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_3['B'].append(('external', ['anchor'], None, None))
        expected_3['B'].append(('external', ['anchor'], None, None))
        # We RBF spend the HTLC tx, which creates a new deposit
        expected_2['C'].append(('wallet', ['deposit'], None, None))

    tags = check_utxos_channel(l2, [channel_id], expected_2, filter_channel=channel_id)
    check_utxos_channel(l3, [channel_id], expected_3, tags, filter_channel=channel_id)


@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3', "Makes use of the sqlite3 db")
@pytest.mark.slow_test
@pytest.mark.parametrize("anchors", [False, True])
def test_penalty_htlc_tx_timeout(node_factory, bitcoind, chainparams, anchors):
    """ Test that the penalizing node claims any published
        HTLC transactions

      Node topology:
      l1 <-> l2 <-> l3 <-> l4
                     ^---> l5

      l1 pushes money to l5, who doesn't fulfill (freezing htlc across l2-l3)
      l4 pushes money to l1, who doesn't fulfill (freezing htlc across l2-l3)
      we snapshot l2
      l2 pushes money to l3 (updating state)
      l2 + l3 go offline; l2 is backed up from snapshot
      l1 fails the channel with l2, fulfilling the stranded htlc onchain
      l2 comes back online, force closes channel with l3

      block chain advances, l2 broadcasts the timeout htlc_tx + fulfill htlc_tx
        both of which have a delay. l2 goes ahead and 'steals back' their
        output + the htlc they fulfill

      l3 comes back online, sees l2's cheat. takes funds from htlc timeout tx
      some blocks are mined. the dust settles.

      we check the accounting.
      """

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    opts = [
        {
            'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
            'may_reconnect': True,
            'dev-no-reconnect': None,
        }, {
            'plugin': coin_mvt_plugin,
            'dev-no-reconnect': None,
            'may_reconnect': True,
            'broken_log': 'onchaind.*Unknown spend'
        }, {
            'plugin': coin_mvt_plugin,
            'dev-no-reconnect': None,
            'may_reconnect': True,
            # This can happen, if l2 collects htlc before we penalize.
            'broken_log': 'HTLC already resolved by THEIR_HTLC_TIMEOUT_TO_THEM when we found preimage'
        }, {
            'dev-no-reconnect': None,
        }, {
            'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
            'may_reconnect': True,
            'dev-no-reconnect': None,
        }
    ]
    if anchors is False:
        for opt in opts:
            opt['dev-force-features'] = "-23"

    l1, l2, l3, l4, l5 = node_factory.get_nodes(5, opts=opts)

    node_factory.join_nodes([l1, l2, l3, l4])
    node_factory.join_nodes([l3, l5])
    bitcoind.generate_block(5)
    # Make sure all nodes see all channels!
    for n in (l1, l2, l3, l4, l5):
        wait_for(lambda: len(n.rpc.listchannels()['channels']) == 4 * 2)

    channel_id = first_channel_id(l2, l3)

    # push some money so that 1 + 4 can both send htlcs
    inv = l2.rpc.invoice(10**9 // 2, '1', 'balancer')
    l1.rpc.xpay(inv['bolt11'])

    inv = l4.rpc.invoice(10**9 // 2, '1', 'balancer')
    l2.rpc.xpay(inv['bolt11'])

    # now we send two 'sticky' htlcs, l1->l5 + l4->l1
    amt = 10**8 // 2
    sticky_inv_1 = l5.rpc.invoice(amt, '2', 'sticky')
    route = l1.single_route(l5.info['id'], amt)
    l1.rpc.sendpay(route, sticky_inv_1['payment_hash'], payment_secret=sticky_inv_1['payment_secret'])
    l5.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')

    sticky_inv_2 = l1.rpc.invoice(amt, '2', 'sticky')
    route = l4.single_route(l1.info['id'], amt)
    l4.rpc.sendpay(route, sticky_inv_2['payment_hash'], payment_secret=sticky_inv_2['payment_secret'])
    l1.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')

    wait_for(lambda: len(l2.rpc.listpeerchannels(l3.info['id'])['channels'][0]['htlcs']) == 2)

    # make database snapshot of l2
    l2.stop()
    l2_db_path = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3')
    l2_db_path_bak = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'lightningd.sqlite3.bak')
    copyfile(l2_db_path, l2_db_path_bak)
    # make snapshot of l2 moves accounting too!
    l2_moves_path = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'moves.json')
    l2_moves_path_bak = os.path.join(l2.daemon.lightning_dir, chainparams['name'], 'moves.json.bak')
    copyfile(l2_moves_path, l2_moves_path_bak)
    l2.start()
    sync_blockheight(bitcoind, [l2])

    # push some money from l3->l2, so that the commit counter advances
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)

    inv = l3.rpc.invoice(10**4, '1', 'push')
    # Make sure gossipd in l2 knows it's active
    wait_for(lambda: [c['active'] for c in l2.rpc.listchannels(l2.get_channel_scid(l3))['channels']] == [True, True])
    l2.rpc.xpay(inv['bolt11'])

    # stop both nodes, roll back l2's database
    l2.stop()
    l3.stop()
    copyfile(l2_db_path_bak, l2_db_path)
    copyfile(l2_moves_path_bak, l2_moves_path)

    # start l2, now back a bit. force close channel with l3 while l3 is still offline
    l2.start()
    sync_blockheight(bitcoind, [l2])
    l2.rpc.close(l3.info['id'], 1)
    l2.daemon.wait_for_log('sendrawtx exit 0')

    # reconnect with l1, which will fulfill the payment
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l2.daemon.wait_for_log('got commitsig .*: feerate {}, blockheight: 0, 0 added, 1 fulfilled, 0 failed, 0 changed'.format(3755 if anchors else 11005))

    # l2 moves on for closed l3
    bitcoind.generate_block(1, wait_for_mempool=1)
    l2.daemon.wait_for_log('to ONCHAIN')

    ((_, txid, blocks), (_, txid2, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_HTLC_SUCCESS_TX',
                                  'OUR_UNILATERAL/THEIR_HTLC'),
                                 ('OUR_HTLC_TIMEOUT_TX',
                                  'OUR_UNILATERAL/OUR_HTLC'))
    assert blocks == 0
    assert blocks2 == 15

    bitcoind.generate_block(1, wait_for_mempool=txid)
    _, txid, blocks = l2.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_HTLC_SUCCESS_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # At depth 5, l2 reclaims both their DELAYED_OUTPUT_TO_US and their delayed output
    bitcoind.generate_block(4)
    bitcoind.generate_block(10, wait_for_mempool=2)

    l2.mine_txid_or_rbf(txid2)

    # l3 comes back up, sees cheat, penalizes l2 (revokes the htlc they've offered;
    # notes that they've successfully claimed to_local and the fulfilled htlc)
    l3.start()
    sync_blockheight(bitcoind, [l3])

    txids = []
    for (_, txid, blocks) in l3.wait_for_onchaind_txs(('OUR_PENALTY_TX',
                                                       'THEIR_REVOKED_UNILATERAL/OUR_HTLC'),
                                                      ('OUR_PENALTY_TX',
                                                       'THEIR_REVOKED_UNILATERAL/THEIR_HTLC'),
                                                      ('OUR_PENALTY_TX',
                                                      'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM'),
                                                      ('OUR_PENALTY_TX',
                                                      'OUR_HTLC_FULFILL_TO_THEM/DELAYED_CHEAT_OUTPUT_TO_THEM'),
                                                      ('OUR_PENALTY_TX',
                                                       'THEIR_HTLC_TIMEOUT_TO_THEM/DELAYED_CHEAT_OUTPUT_TO_THEM')):
        assert blocks == 0
        txids.append(txid)

    # Unfortunately, only the last one succeeds, since they already took the rest!
    bitcoind.generate_block(1, wait_for_mempool=txids[-1])
    # And they resolve (intermingled with the above in some cases)
    l3.daemon.logsearch_start = 0
    l3.daemon.wait_for_logs(['Resolved THEIR_HTLC_TIMEOUT_TO_THEM/DELAYED_CHEAT_OUTPUT_TO_THEM '
                             'by our proposal OUR_PENALTY_TX',
                             'Resolved THEIR_REVOKED_UNILATERAL/OUR_HTLC by OUR_HTLC_FULFILL_TO_THEM',
                             'Resolved OUR_HTLC_FULFILL_TO_THEM/DELAYED_CHEAT_OUTPUT_TO_THEM '
                             'by THEIR_DELAYED_CHEAT',
                             'Resolved THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM '
                             'by THEIR_DELAYED_CHEAT',
                             'Resolved THEIR_REVOKED_UNILATERAL/THEIR_HTLC by THEIR_HTLC_TIMEOUT_TO_THEM'])

    l2.daemon.wait_for_log('Unknown spend of OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US')

    # 100 blocks later, l3+l2 are both done
    bitcoind.generate_block(100)
    l3.daemon.wait_for_log('{}.*: onchaind complete, forgetting peer'.format(l2.info['id']))
    l2.daemon.wait_for_log('{}.*: onchaind complete, forgetting peer'.format(l3.info['id']))

    assert account_balance(l3, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    expected_2 = {
        'A': [('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        'B': [('external', ['to_them'], None, None), ('cid1', ['htlc_fulfill'], ['htlc_fulfill'], 'E'), ('cid1', ['delayed_to_us'], ['to_wallet'], 'F'), ('cid1', ['htlc_timeout'], ['htlc_timeout'], 'C')],
        'C': [('external', ['penalized'], None, None)],
        'E': [('cid1', ['htlc_tx'], ['to_wallet'], 'G')],
        'F': [('wallet', ['deposit'], None, None)],
        'G': [('wallet', ['deposit'], None, None)]
    }

    expected_3 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('wallet', ['deposit'], None, None), ('external', ['htlc_fulfill'], ['htlc_fulfill', 'stealable'], 'E'), ('external', ['stolen'], None, None), ('external', ['htlc_timeout', 'stealable'], ['htlc_timeout', 'stealable'], 'C')],
        'C': [('cid1', ['penalty'], ['to_wallet'], 'D')],
        'D': [('wallet', ['deposit'], None, None)],
        'E': [('external', ['stolen'], None, None)]
    }

    if anchors:
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_3['B'].append(('external', ['anchor'], None, None))
        expected_3['B'].append(('external', ['anchor'], None, None))

    # FIXME: Why does this fail?
    if not anchors:
        tags = check_utxos_channel(l2, [channel_id], expected_2, filter_channel=channel_id)
        check_utxos_channel(l3, [channel_id], expected_3, tags, filter_channel=channel_id)

    # Check that it's marked as resolved
    for node in [l2, l3]:
        bals = node.rpc.bkpr_listbalances()['accounts']
        for acc in bals:
            if acc['account'] == channel_id:
                assert acc['account_closed']
                assert acc['account_resolved']
                assert acc['resolved_at_block'] > 0


@pytest.mark.parametrize("anchors", [False, True])
def test_penalty_rbf_normal(node_factory, bitcoind, executor, chainparams, anchors):
    '''
    Test that penalty transactions are RBFed.
    '''
    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    to_self_delay = 10
    opts = {'dev-disable-commit-after': 1}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    # l1 is the thief, which causes our honest upstanding lightningd
    # code to break, so l1 can fail.
    # Initially, disconnect before the HTLC can be resolved.
    l1 = node_factory.get_node(options=opts, may_fail=True)
    l2 = node_factory.get_node(options={**opts,
                                        **{'watchtime-blocks': to_self_delay,
                                           'plugin': coin_mvt_plugin}})

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**7)
    channel_id = first_channel_id(l1, l2)
    scid = first_scid(l1, l2)

    # Trigger an HTLC being added.
    t = executor.submit(l1.pay, l2, 1000000 * 1000)

    # Make sure the channel is still alive.
    assert l1.is_local_channel_active(scid)
    assert l2.is_local_channel_active(scid)

    # Wait for the disconnection.
    l1.daemon.wait_for_log('dev-disable-commit-after: disabling')
    l2.daemon.wait_for_log('dev-disable-commit-after: disabling')
    # Make sure l1 gets the new HTLC.
    l1.daemon.wait_for_log('got commitsig')

    # l1 prepares a theft commitment transaction
    theft_tx = l1.rpc.dev_sign_last_tx(l2.info['id'])['tx']

    # Now continue processing until fulfilment.
    l1.rpc.dev_reenable_commit(l2.info['id'])
    l2.rpc.dev_reenable_commit(l1.info['id'])

    # Wait for the fulfilment.
    l1.daemon.wait_for_log('peer_in WIRE_UPDATE_FULFILL_HTLC')
    l1.daemon.wait_for_log('peer_out WIRE_REVOKE_AND_ACK')
    l2.daemon.wait_for_log('peer_out WIRE_UPDATE_FULFILL_HTLC')
    l1.daemon.wait_for_log('peer_in WIRE_REVOKE_AND_ACK')

    # Now payment should complete.
    t.result(timeout=10)

    # l1 goes offline and bribes the miners to censor transactions from l2.
    l1.rpc.stop()

    def censoring_sendrawtx(r):
        return {'id': r['id'], 'result': {}}

    l2.daemon.rpcproxy.mock_rpc('sendrawtransaction', censoring_sendrawtx)

    # l1 now performs the theft attack!
    bitcoind.rpc.sendrawtransaction(theft_tx)
    bitcoind.generate_block(1)

    # l2 notices.
    l2.daemon.wait_for_log(' to ONCHAIN')

    ((_, txid1, blocks1), (_, txid2, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_PENALTY_TX',
                                  'THEIR_REVOKED_UNILATERAL/THEIR_HTLC'),
                                 ('OUR_PENALTY_TX',
                                  'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM'))
    assert blocks1 == 0
    assert blocks2 == 0

    # Now the censoring miners generate some blocks.
    for depth in range(2, 10):
        bitcoind.generate_block(1)
        # l2 should RBF, twice even, one for the l1 main output,
        # one for the l1 HTLC output.
        l2.daemon.wait_for_logs(['RBF onchain txid'] * 2)

    # Now that the transactions have high fees, independent miners
    # realize they can earn potentially more money by grabbing the
    # high-fee censored transactions, and fresh, non-censoring
    # hashpower arises, evicting the censor.
    l2.daemon.rpcproxy.mock_rpc('sendrawtransaction', None)

    # Make sure we don't mine any though!
    bitcoind.generate_block(1, needfeerate=10000000)

    # This triggers the final RBF attempt
    l2.daemon.wait_for_logs(['RBF onchain txid'] * 2)

    # FIXME: Some of those RBFs may not be accepted by bitcoind, we don't bother with txid checks

    # Now the non-censoring miners overpower the censoring miners.
    bitcoind.generate_block(1, wait_for_mempool=2)
    sync_blockheight(bitcoind, [l2])

    # And l2 should consider it resolved now.
    l2.daemon.wait_for_log('Resolved THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM by our proposal OUR_PENALTY_TX')
    l2.daemon.wait_for_log('Resolved THEIR_REVOKED_UNILATERAL/THEIR_HTLC by our proposal OUR_PENALTY_TX')

    # And l2 should consider it in its listfunds.
    assert(len(l2.rpc.listfunds()['outputs']) >= 1)

    assert account_balance(l2, channel_id) == 0

    expected_2 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('cid1', ['penalty'], ['to_wallet'], 'C'), ('cid1', ['penalty'], ['to_wallet'], 'D')],
        'C': [('wallet', ['deposit'], None, None)],
        'D': [('wallet', ['deposit'], None, None)]
    }

    if anchors:
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))

    check_utxos_channel(l2, [channel_id], expected_2)


def test_onchain_rbf_stops_after_confirmation(node_factory, bitcoind):
    """Penalty tx RBF stops once the replacement tx is confirmed."""

    to_self_delay = 10
    opts = {'watchtime-blocks': to_self_delay, 'dev-force-features': "-23"}

    # l1 is the thief; allow it to fail.
    l1 = node_factory.get_node(options=opts, may_fail=True)
    l2 = node_factory.get_node(options=opts)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**7)

    # Save l1's current commitment before it is revoked.
    theft_tx = l1.rpc.dev_sign_last_tx(l2.info['id'])['tx']

    # Advance the commitment state — the saved commitment is now revoked.
    l1.pay(l2, 1000000)
    l1.rpc.stop()

    # Censor l2 so the penalty tx never reaches miners.
    def censoring_sendrawtx(r):
        return {'id': r['id'], 'result': {}}
    l2.daemon.rpcproxy.mock_rpc('sendrawtransaction', censoring_sendrawtx)

    # l1 broadcasts the revoked commitment.
    bitcoind.rpc.sendrawtransaction(theft_tx)
    bitcoind.generate_block(1)
    l2.daemon.wait_for_log(' to ONCHAIN')

    _, txid, blocks = l2.wait_for_onchaind_tx('OUR_PENALTY_TX',
                                              'THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM')
    assert blocks == 0  # penalty tx is immediately broadcastable

    # Each block brings the deadline (close_blockheight + to_self_delay) closer
    # so feerate_for_target() returns a higher fee and onchaind emits INFO-level "RBF onchain txid".
    for _ in range(3):
        bitcoind.generate_block(1)
        l2.daemon.wait_for_log('RBF onchain txid')

    # Stop censoring — but only once all four censored broadcasts (initial
    # penalty tx plus three replacements) have reached the proxy: each 'RBF
    # onchain txid' log line precedes the corresponding broadcast, and
    # un-mocking while one is in flight lets an old version into bitcoind's
    # real mempool, where it gets mined in place of the version the node
    # tracks (#9347).  The proxy counts the calls its mock swallows.
    # Then generate a block to trigger rebroadcast (the penalty tx enters
    # bitcoind's mempool) but filter it out so the next block mines it.
    wait_for(lambda: l2.daemon.rpcproxy.mock_counts['sendrawtransaction'] >= 4)
    l2.daemon.rpcproxy.mock_rpc('sendrawtransaction', None)
    bitcoind.generate_block(1, needfeerate=10000000)
    l2.daemon.wait_for_log('RBF onchain txid')

    # Mine the penalty tx (single output, no in-flight HTLCs).
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l2])

    l2.daemon.wait_for_log('Resolved THEIR_REVOKED_UNILATERAL/DELAYED_CHEAT_OUTPUT_TO_THEM'
                           ' by our proposal OUR_PENALTY_TX')

    # Record log position right after confirmation.
    log_pos = l2.daemon.logsearch_start

    # Bump feerate: any spurious rebroadcast would compute a higher fee
    # (newfee > info->fee) and emit "RBF onchain txid" at INFO level.
    # Without the fix: wallet_transaction_height(original_txid) returns 0
    # because the stale original txid was never mined (only the replacement
    # was), so consider_onchain_rebroadcast keeps firing indefinitely.
    l2.set_feerates([10000] * 4, False)

    # rebroadcast_txs() fires on every new block (chaintopology.c ~line 854).
    bitcoind.generate_block(2)
    sync_blockheight(bitcoind, [l2])

    assert not l2.daemon.is_in_log('RBF onchain txid', start=log_pos), \
        "node kept RBF-ing penalty tx after the replacement was confirmed"


def test_onchain_first_commit(node_factory, bitcoind):
    """Onchain handling where opener immediately drops to chain"""

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    # HTLC 1->2, 1 fails just after funding.
    disconnects = ['+WIRE_CHANNEL_READY', 'permfail']
    # Make locktime different, as we once had them reversed!
    l1, l2 = node_factory.line_graph(2, opts=[{'disconnect': disconnects,
                                               'plugin': coin_mvt_plugin},
                                              {'watchtime-blocks': 10,
                                               'plugin': coin_mvt_plugin}],
                                     fundchannel=False)
    l1.fundwallet(10**7)
    l1.rpc.fundchannel(l2.info['id'], 10**6)
    l1.daemon.wait_for_log('sendrawtx exit 0')

    bitcoind.generate_block(1)

    # l1 will drop to chain.
    l1.daemon.wait_for_log('permfail')
    l1.daemon.wait_for_log('sendrawtx exit 0')
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 9

    # 10 later, l1 should collect its to-self payment.
    bitcoind.generate_block(9)

    # 94 later, l2 is done.
    bitcoind.generate_block(94, wait_for_mempool=txid)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Now, 100 blocks and l1 should be done.
    bitcoind.generate_block(6)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')


def test_onchain_unwatch(node_factory, bitcoind, chainparams):
    """Onchaind should not watch random spends"""
    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    l1, l2 = node_factory.line_graph(2, opts={'plugin': coin_mvt_plugin})
    channel_id = first_channel_id(l1, l2)

    l1.pay(l2, 200000000)
    # If the HTLC isn't completely removed, we will use an anchor to bump
    # the commitment tx.  Under valgrind we tend to resolve the HTLC
    # before getting to dev_fail.  Unify the cases by waiting a bit.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] == [])

    l1.rpc.dev_fail(l2.info['id'])
    l1.daemon.wait_for_log('Failing due to dev-fail command')
    l1.wait_for_channel_onchain(l2.info['id'])

    l1.bitcoin.generate_block(1, wait_for_mempool=1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # 5 later, l1 should collect its to-self payment.
    bitcoind.generate_block(4)

    # First time it sees it, onchaind cares.
    bitcoind.generate_block(1, wait_for_mempool=txid)
    l1.daemon.wait_for_log('Resolved OUR_UNILATERAL/DELAYED_OUTPUT_TO_US by our proposal '
                           'OUR_DELAYED_RETURN_TO_WALLET')

    # Now test unrelated onchain churn.
    # Daemon gets told about wallet; says it doesn't care.
    l1.rpc.withdraw(l1.rpc.newaddr('bech32')['bech32'], 'all')
    bitcoind.generate_block(1)

    l1.daemon.wait_for_log("but we don't care")

    # And lightningd should respect that!
    assert not l1.daemon.is_in_log("Can't unwatch txid")

    # So these should not generate further messages
    for i in range(5):
        l1.rpc.withdraw(l1.rpc.newaddr('bech32')['bech32'], 'all')
        bitcoind.generate_block(1)
        # Make sure it digests the block
        sync_blockheight(bitcoind, [l1])

    # We won't see this again.
    assert not l1.daemon.is_in_log("but we don't care",
                                   start=l1.daemon.logsearch_start)

    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0
    # Note: for this test we leave onchaind running, so we can detect
    # any leaks!


def test_onchaind_replay(node_factory, bitcoind):
    disconnects = ['+WIRE_REVOKE_AND_ACK', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1, l2 = node_factory.line_graph(2, opts=[{'watchtime-blocks': 201, 'cltv-delta': 101,
                                               'disconnect': disconnects,
                                               'feerates': (7500, 7500, 7500, 7500)},
                                              {'watchtime-blocks': 201, 'cltv-delta': 101}],
                                     wait_for_announce=True)

    inv = l2.rpc.invoice(10**8, 'onchaind_replay', 'desc')
    rhash = inv['payment_hash']
    routestep = {
        'amount_msat': 10**8 - 1,
        'id': l2.info['id'],
        'delay': 101,
        'channel': first_scid(l1, l2)
    }
    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'])
    l1.daemon.wait_for_log('sendrawtx exit 0')
    bitcoind.generate_block(1, wait_for_mempool=1)

    # Wait for nodes to notice the failure, this seach needle is after the
    # DB commit so we're sure the tx entries in onchaindtxs have been added
    l1.daemon.wait_for_log("closing soon due to the funding outpoint being spent")
    l2.daemon.wait_for_log("closing soon due to the funding outpoint being spent")

    # We should at least have the init tx now
    assert len(l1.db_query("SELECT * FROM channeltxs;")) > 0
    assert len(l2.db_query("SELECT * FROM channeltxs;")) > 0

    # Generate some blocks so we restart the onchaind from DB (we rescan
    # last_height - 100)
    bitcoind.generate_block(100)
    sync_blockheight(bitcoind, [l1, l2])

    # l1 should still have a running onchaind
    assert len(l1.db_query("SELECT * FROM channeltxs;")) > 0

    l2.rpc.stop()
    l1.restart()

    # Can't wait for it, it's after the "Server started" wait in restart()
    assert l1.daemon.is_in_log(r'Restarting onchaind \(ONCHAIN\): closed in block 109')

    # l1 should still notice that the funding was spent and that we should react to it
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 200

    # We already mined 100
    bitcoind.generate_block(100)
    # Could be RBF!
    l1.mine_txid_or_rbf(txid)


def test_onchain_dust_out(node_factory, bitcoind, executor):
    """Onchain handling of outgoing dust htlcs (they should fail)"""
    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    # HTLC 1->2, 1 fails after it's irrevocably committed
    disconnects = ['-WIRE_REVOKE_AND_ACK', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1, l2 = node_factory.line_graph(2,
                                     opts=[{'disconnect': disconnects,
                                            'feerates': (7500, 7500, 7500, 7500),
                                            'plugin': coin_mvt_plugin},
                                           {'plugin': coin_mvt_plugin}])

    channel_id = first_channel_id(l1, l2)

    # Must be dust!
    inv = l2.rpc.invoice(1, 'onchain_dust_out', 'desc')
    rhash = inv['payment_hash']
    routestep = {
        'amount_msat': 1,
        'id': l2.info['id'],
        'delay': 5,
        'channel': first_scid(l1, l2)
    }

    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'])
    payfuture = executor.submit(l1.rpc.waitsendpay, rhash)

    # l1 will drop to chain.
    l1.daemon.wait_for_log('permfail')
    l1.wait_for_channel_onchain(l2.info['id'])
    l1.bitcoin.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    # We use 3 blocks for "reasonable depth"
    bitcoind.generate_block(3)

    # It should fail.
    with pytest.raises(RpcError, match=r'WIRE_PERMANENT_CHANNEL_FAILURE: missing in commitment tx'):
        payfuture.result(5)

    # Retry payment, this should fail (and, as a side-effect, tickle a
    # bug).
    with pytest.raises(RpcError, match=r'WIRE_UNKNOWN_NEXT_PEER'):
        l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'])

    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # 4 later, l1 should collect its to-self payment.
    bitcoind.generate_block(4)

    # 94 later, l2 is done.
    bitcoind.generate_block(94, wait_for_mempool=txid)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Restart l1, it should not crash!
    l1.restart()

    # Now, 100 blocks and l1 should be done.
    bitcoind.generate_block(6)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Payment failed, BTW
    assert only_one(l2.rpc.listinvoices('onchain_dust_out')['invoices'])['status'] == 'unpaid'

    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0


@pytest.mark.parametrize("anchors", [False, True])
def test_onchain_timeout(node_factory, bitcoind, executor, chainparams, anchors):
    """Onchain handling of outgoing failed htlcs"""

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    opts = {'plugin': coin_mvt_plugin}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    # HTLC 1->2, 1 fails just after it's irrevocably committed
    disconnects = ['+WIRE_REVOKE_AND_ACK*3', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1, l2 = node_factory.line_graph(2,
                                     opts=[{**opts, **{'disconnect': disconnects,
                                                       'feerates': (7500, 7500, 7500, 7500)}},
                                           opts])

    channel_id = first_channel_id(l1, l2)

    inv = l2.rpc.invoice(10**8, 'onchain_timeout', 'desc')
    rhash = inv['payment_hash']
    # We underpay, so it fails.
    routestep = {
        'amount_msat': 10**8 - 1,
        'id': l2.info['id'],
        'delay': 5,
        'channel': first_scid(l1, l2)
    }

    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'], groupid=1)
    with pytest.raises(RpcError):
        l1.rpc.waitsendpay(rhash)

    # Make sure CLTVs are different, in case it confuses onchaind.
    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, [l1])

    # Second one will cause drop to chain.
    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'], groupid=2)
    payfuture = executor.submit(l1.rpc.waitsendpay, rhash)

    # l1 will drop to chain.
    l1.daemon.wait_for_log('permfail')
    l1.wait_for_channel_onchain(l2.info['id'])
    l1.bitcoin.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    # Could happen any order.
    ((_, txid1, blocks1), (_, txid2, blocks2)) = \
        l1.wait_for_onchaind_txs(('OUR_DELAYED_RETURN_TO_WALLET',
                                  'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US'),
                                 ('OUR_HTLC_TIMEOUT_TX',
                                  'OUR_UNILATERAL/OUR_HTLC'))
    assert blocks1 == 4
    assert blocks2 == 5

    bitcoind.generate_block(4)
    bitcoind.generate_block(1, wait_for_mempool=txid1)
    l1.mine_txid_or_rbf(txid2)

    # After the first block it saw htlc_timeout_tx and planned this:
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # We use 3 blocks for "reasonable depth"
    bitcoind.generate_block(2)
    # It should fail.
    with pytest.raises(RpcError, match=r'WIRE_PERMANENT_CHANNEL_FAILURE: timed out'):
        payfuture.result(TIMEOUT)

    bitcoind.generate_block(2)

    # l1 spends HTLC (depth = 5 blocks).
    # 89 later, l2 is done.
    bitcoind.generate_block(89, wait_for_mempool=txid)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Now, 100 blocks and l1 should be done.
    bitcoind.generate_block(10)
    sync_blockheight(bitcoind, [l1])
    assert not l1.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Payment failed, BTW
    assert only_one(l2.rpc.listinvoices('onchain_timeout')['invoices'])['status'] == 'unpaid'
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    # Graph of coin_move events we expect
    expected_1 = {
        '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
        'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        'B': [('cid1', ['delayed_to_us'], ['to_wallet'], 'C'), ('cid1', ['htlc_timeout'], ['htlc_timeout'], 'D')],
        'C': [('wallet', ['deposit'], None, None)],
        'D': [('cid1', ['htlc_tx'], ['to_wallet'], 'E')],
        'E': [('wallet', ['deposit'], None, None)]
    }

    expected_2 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('external', ['to_them'], None, None), ('external', ['htlc_timeout'], None, None)]
    }

    if anchors:
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))

    # FIXME: Why does this fail?
    if not anchors:
        # We use a subset of tags in expected_2 that are used in expected_1
        tags = check_utxos_channel(l1, [channel_id], expected_1)
        # Passing the same tags in to the check again will verify that the
        # txids 'unify' across both event sets (in other words, we're talking
        # about the same tx's when we say 'A' in each
        check_utxos_channel(l2, [channel_id], expected_2, tags)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'must be able to invalidate blocks')
def test_onchaind_reorg_child_tx(node_factory, bitcoind):
    """onchaind must keep watching after a tx it was watching is reorged out.

    A zero-depth callback kills the channel owner, which frees every watch
    which hangs off it.  Only the funding spend watch survives, and it doesn't
    fire again when the reorg removed a descendant of the commitment tx rather
    than the commitment tx itself, so something else has to restart onchaind.

    """
    # We track channel balances, to verify that restarting onchaind doesn't
    # double-record anything.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    # Non-anchor, so the HTLC timeout tx has a fixed fee and can't be RBFed
    # out from under us.
    opts = {'dev-force-features': "-23", 'plugin': coin_mvt_plugin}

    # HTLC 1->2, 1 fails just after it's irrevocably committed
    disconnects = ['+WIRE_REVOKE_AND_ACK*3', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1, l2 = node_factory.line_graph(2,
                                     opts=[{**opts, **{'disconnect': disconnects,
                                                       'feerates': (7500, 7500, 7500, 7500)}},
                                           opts])

    channel_id = first_channel_id(l1, l2)

    inv = l2.rpc.invoice(10**8, 'onchaind_reorg', 'desc')
    rhash = inv['payment_hash']
    # We underpay, so it fails.
    routestep = {
        'amount_msat': 10**8 - 1,
        'id': l2.info['id'],
        'delay': 5,
        'channel': first_scid(l1, l2)
    }

    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'], groupid=1)
    with pytest.raises(RpcError):
        l1.rpc.waitsendpay(rhash)

    # Different CLTVs, or onchaind matches the onchain HTLC to the failed one.
    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, [l1])

    # Second one will cause drop to chain.
    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'], groupid=2)

    # l1 will drop to chain.
    l1.daemon.wait_for_log('permfail')
    l1.wait_for_channel_onchain(l2.info['id'])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')

    # Could happen any order.
    ((_, txid1, blocks1), (_, htlc_txid, blocks2)) = \
        l1.wait_for_onchaind_txs(('OUR_DELAYED_RETURN_TO_WALLET',
                                  'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US'),
                                 ('OUR_HTLC_TIMEOUT_TX',
                                  'OUR_UNILATERAL/OUR_HTLC'))
    assert blocks1 == 4
    assert blocks2 == 5

    bitcoind.generate_block(4)
    bitcoind.generate_block(1, wait_for_mempool=txid1)
    htlc_txid = l1.mine_txid_or_rbf(htlc_txid)

    # It sees the HTLC timeout tx, and starts waiting to sweep its output.
    _, _, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                           'OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    htlc_block = bitcoind.rpc.getrawtransaction(htlc_txid, True)['blockhash']
    htlc_height = bitcoind.rpc.getblock(htlc_block)['height']

    # Now reorg out *only* the block containing the HTLC timeout tx: the
    # commitment tx stays confirmed, so the funding spend watch never fires.
    # We can't use bitcoind.simple_reorg() here: it re-mines the mempool, so
    # the HTLC timeout tx would come straight back.
    bitcoind.rpc.invalidateblock(htlc_block)
    bitcoind.wait_for_log(r'InvalidChainFound: invalid block=.*\s+height={}'
                          .format(htlc_height))
    addr = bitcoind.rpc.getnewaddress()
    for _ in range(2):
        bitcoind.rpc.generateblock(addr, [])
    sync_blockheight(bitcoind, [l1])

    l1.daemon.wait_for_log('Chain reorganization!')

    # onchaind must come back, and own the channel again.
    l1.daemon.wait_for_log('Restarting onchaind')
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels']).get('owner') == 'onchaind')

    # And it must be watching: it re-proposes the HTLC timeout spend...
    _, htlc_txid, _ = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TX',
                                              'OUR_UNILATERAL/OUR_HTLC')
    htlc_txid = l1.mine_txid_or_rbf(htlc_txid)

    # ... and sees it spend the HTLC output again.
    _, sweep_txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                                    'OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4
    bitcoind.generate_block(4)
    bitcoind.generate_block(1, wait_for_mempool=sweep_txid)

    # Which means the channel actually gets resolved.
    bitcoind.generate_block(99)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Restarting onchaind re-runs the bookkeeping in onchaind_funding_spent(),
    # exactly as a lightningd restart does: it must still balance.
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0


@unittest.skipIf(TEST_NETWORK != 'regtest', 'must be able to invalidate blocks')
def test_onchaind_reorg_commitment_tx(node_factory, bitcoind):
    """A reorg of the commitment tx must restart onchaind exactly once.

    The funding output watch is owned by the channel, not by onchaind, so it
    survives the teardown and starts onchaind again once the commitment tx is
    mined elsewhere.  We must not also restart it ourselves, or we'd have two
    onchaind processes signing spends for one channel.

    """
    l1, l2 = node_factory.line_graph(2, opts={'dev-force-features': "-23",
                                              'may_reconnect': True,
                                              'dev-no-reconnect': None})

    l1.rpc.disconnect(l2.info['id'], force=True)
    commit_txid = only_one(l1.rpc.close(l2.info['id'], 1)['txids'])

    bitcoind.generate_block(1, wait_for_mempool=commit_txid)
    l1.daemon.wait_for_log(' to ONCHAIN')
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels']).get('owner') == 'onchaind')

    commit_block = bitcoind.rpc.getrawtransaction(commit_txid, True)['blockhash']
    commit_height = bitcoind.rpc.getblock(commit_block)['height']

    # Reorg out the commitment tx itself, replacing it with empty blocks.
    bitcoind.rpc.invalidateblock(commit_block)
    bitcoind.wait_for_log(r'InvalidChainFound: invalid block=.*\s+height={}'
                          .format(commit_height))
    addr = bitcoind.rpc.getnewaddress()
    for _ in range(2):
        bitcoind.rpc.generateblock(addr, [])
    sync_blockheight(bitcoind, [l1])

    l1.daemon.wait_for_log('Chain reorganization!')

    # There's no confirmed funding spend to replay, so we leave it to the
    # funding output watch, which fires when the commitment tx is mined again.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels']).get('owner') is None)

    bitcoind.generate_block(1, wait_for_mempool=commit_txid)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels']).get('owner') == 'onchaind')
    # ie. it came back through onchaind_funding_spent(), not the reorg path:
    # two onchaind on one channel would sign conflicting spends.
    assert not l1.daemon.is_in_log('Restarting onchaind')

    # And it still resolves.
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    bitcoind.generate_block(blocks)
    bitcoind.generate_block(1, wait_for_mempool=txid)
    bitcoind.generate_block(99)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')


@pytest.mark.parametrize("anchors", [False, True])
def test_onchain_middleman_simple(node_factory, bitcoind, chainparams, anchors):
    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    opts = {'plugin': coin_mvt_plugin}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    # HTLC 1->2->3, 1->2 goes down after 2 gets preimage from 3.
    disconnects = ['-WIRE_UPDATE_FULFILL_HTLC', 'permfail']
    l1, l2, l3 = node_factory.get_nodes(3, opts=[opts,
                                                 {**opts, **{'disconnect': disconnects}},
                                                 opts])

    # l2 connects to both, so l1 can't reconnect and thus l2 drops to chain
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l2.fundchannel(l1, 10**6)
    c23, _ = l2.fundchannel(l3, 10**6)
    channel_id = first_channel_id(l1, l2)

    # Make sure routes finalized.
    mine_funding_to_announce(bitcoind, [l1, l2, l3])
    l1.wait_channel_active(c23)

    # Give l1 some money to play with.
    l2.pay(l1, 2 * 10**8)

    # Must be bigger than dust!
    inv = l3.rpc.invoice(10**8, 'middleman', 'desc')
    rhash = inv['payment_hash']

    route = l1.single_route(l3.info['id'], 10**8)
    assert len(route) == 2

    q = queue.Queue()

    def try_pay():
        try:
            l1.rpc.sendpay(route, rhash, payment_secret=inv['payment_secret'])
            l1.rpc.waitsendpay(rhash)
            q.put(None)
        except Exception as err:
            q.put(err)

    t = threading.Thread(target=try_pay)
    t.daemon = True
    t.start()

    # l2 will drop to chain.
    l2.daemon.wait_for_log('sendrawtx exit 0')
    # If anchors, we will spend anchor to push it along, so wait for that too!
    if anchors:
        l1.bitcoin.generate_block(1, wait_for_mempool=2)
    else:
        l1.bitcoin.generate_block(1, wait_for_mempool=1)
    l2.daemon.wait_for_log(' to ONCHAIN')
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log('OUR_UNILATERAL/THEIR_HTLC')

    # l2 should fulfill HTLC onchain, and spend to-us (any order)
    ((_, txid1, blocks1), (_, txid2, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_HTLC_SUCCESS_TX',
                                  'OUR_UNILATERAL/THEIR_HTLC'),
                                 ('OUR_DELAYED_RETURN_TO_WALLET',
                                  'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US'))
    assert blocks1 == 0
    assert blocks2 == 4

    # Payment should succeed.
    l1.bitcoin.generate_block(1, wait_for_mempool=txid1)
    l1.daemon.wait_for_log('THEIR_UNILATERAL/OUR_HTLC gave us preimage')
    err = q.get(timeout=10)
    if err:
        print("Got err from sendpay thread")
        raise err
    t.join(timeout=1)
    assert not t.is_alive()

    _, txid3, blocks = l2.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                               'OUR_HTLC_SUCCESS_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # Four more, l2 can spend to-us, and we can spend htlc tx.
    bitcoind.generate_block(3)
    bitcoind.generate_block(1, wait_for_mempool=txid2)

    # 100 blocks after last spend, l2 should be done.
    l1.bitcoin.generate_block(100, wait_for_mempool=txid3)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Verify accounting for l1 & l2
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    # Graph of coin_move events we expect
    expected_2 = {
        '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
        # This is ugly, but this wallet deposit is either unspent or used
        # in the next channel open
        'A': [('wallet', ['deposit'], ((['withdrawal'], 'F'), (None, None))), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        '1': [('wallet', ['deposit'], ['withdrawal'], 'F')],
        'B': [('cid1', ['delayed_to_us'], ['to_wallet'], 'C'), ('cid1', ['htlc_fulfill'], ['htlc_fulfill'], 'D'), ('external', ['to_them'], None, None)],
        'C': [('wallet', ['deposit'], None, None)],
        'D': [('cid1', ['htlc_tx'], ['to_wallet'], 'E')],
        'E': [('wallet', ['deposit'], None, None)],
        'F': [('wallet', ['deposit'], None, None), ('cid2', ['channel_open', 'opener'], None, None)]
    }

    expected_1 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('external', ['to_them'], None, None), ('external', ['htlc_fulfill'], ['htlc_fulfill'], 'D'), ('wallet', ['deposit'], None, None)]
    }

    if anchors:
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))

    # FIXME: Why does this fail?
    if not anchors:
        chan2_id = first_channel_id(l2, l3)
        tags = check_utxos_channel(l2, [channel_id, chan2_id], expected_2)
        check_utxos_channel(l1, [channel_id, chan2_id], expected_1, tags)


def test_onchain_middleman_fulfill_after_fail(node_factory, bitcoind):
    """An onchain preimage beats a failure we haven't finished removing.

    l3 gets two HTLCs with the same payment hash and fails one of them, but
    disconnects before that removal is irrevocably committed, so its
    commitment still contains both.  It then drops onchain, and claims them
    once it learns the preimage: l2 must fulfill both incoming HTLCs.
    """
    hold_plugin = os.path.join(os.getcwd(), 'tests/plugins/htlc_accepted-hold.py')

    # l3 disconnects as it sends the commitment_signed containing the
    # failure: it sends one for each HTLC it's given, then that one.
    l1, l2, l3 = node_factory.get_nodes(3,
                                        opts=[{}, {},
                                              {'plugin': hold_plugin,
                                               'disconnect': ['+WIRE_COMMITMENT_SIGNED*3']}])

    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l2.fundchannel(l1, 10**6)
    c23, _ = l2.fundchannel(l3, 10**6)

    # l3 needs funds of its own to pay for its onchain claims.
    l3.fundwallet(10**6)

    # Make sure routes finalized.
    mine_funding_to_announce(bitcoind, [l1, l2, l3])
    l1.wait_channel_active(c23)

    # Give l1 some money to play with.
    l2.pay(l1, 4 * 10**8)

    # Must be bigger than dust, and different so we can tell them apart.
    amt1, amt2 = 10**8, 9 * 10**7
    preimage = '00' * 31 + '01'
    inv = l3.rpc.invoice(amt1 + amt2, 'middleman', 'desc', preimage=preimage)
    rhash = inv['payment_hash']

    # l3 holds onto this one: we choose when it learns the preimage.
    l1.rpc.sendpay(l1.single_route(l3.info['id'], amt1), rhash,
                   amount_msat=amt1 + amt2,
                   payment_secret=inv['payment_secret'],
                   partid=1, groupid=1)
    l3.daemon.wait_for_log('holding htlc {}'.format(rhash))

    # And it fails this one.
    l1.rpc.sendpay(l1.single_route(l3.info['id'], amt2), rhash,
                   amount_msat=amt1 + amt2,
                   payment_secret=inv['payment_secret'],
                   partid=2, groupid=1)
    l3.daemon.wait_for_log('failing htlc {}'.format(rhash))
    l3.daemon.wait_for_log(r'dev_disconnect: \+WIRE_COMMITMENT_SIGNED')

    # l2 has the failure, but can't pass it on: both HTLCs are still live.
    l2.daemon.wait_for_log('peer_in WIRE_UPDATE_FAIL_HTLC')
    wait_for(lambda: len(only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['htlcs']) == 2)

    # l3 drops its commitment, which still contains both HTLCs.
    l3.rpc.close(l2.info['id'], 1)
    bitcoind.generate_block(1, wait_for_mempool=1)
    l2.daemon.wait_for_log(' to ONCHAIN')
    l3.daemon.wait_for_log(' to ONCHAIN')

    # Now l3 learns the preimage, and spends what it's owed.
    # Both HTLCs get a success tx; they share a wallet UTXO for fee boost
    # so only one can enter the mempool at a time. Mine whichever gets in.
    l3.rpc.releasehtlc(preimage)
    l3.daemon.wait_for_logs(['Telling lightningd about OUR_HTLC_SUCCESS_TX to resolve OUR_UNILATERAL/THEIR_HTLC'] * 2)
    bitcoind.generate_block(1, wait_for_mempool=1)
    l2.daemon.wait_for_log('THEIR_UNILATERAL/OUR_HTLC gave us preimage')

    # Both payments must succeed, including the one l3 said it failed.
    l1.rpc.waitsendpay(rhash, TIMEOUT, partid=1)
    l1.rpc.waitsendpay(rhash, TIMEOUT, partid=2)

    forwards = l2.rpc.listforwards()['forwards']
    assert [f['status'] for f in forwards] == ['settled', 'settled']


def test_onchain_middleman_trimmed_same_hash(node_factory, bitcoind):
    """A trimmed HTLC must not be mistaken for a live one with the same hash.

    l2 forwards two HTLCs to l3 with the same payment hash and cltv: one is
    trimmed from the commitment, the other isn't.  Their output scripts are
    identical, so only the amount tells them apart.  If l2 matches the live
    output to the trimmed HTLC, it fails the large HTLC upstream as missing,
    and l3 then takes the large output onchain with the preimage.
    """
    opts = {'max-dust-htlc-exposure-msat': '1000000sat'}
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True,
                                         opts=[opts,
                                               {**opts, 'dev-no-reconnect': None},
                                               {**opts, 'dev-no-reconnect': None,
                                                'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC']}])

    # l3 needs funds of its own to pay for its onchain claim.
    l3.fundwallet(10**6)
    # Both parts must get the same cltv.
    sync_blockheight(bitcoind, [l1, l2, l3])

    # The small part is below dust, the large one isn't.
    small, large = 1000, 100_000_000
    inv = l3.rpc.invoice(small + large, 'trimmed', 'desc')
    rhash = inv['payment_hash']

    for partid, amt in [(1, small), (2, large)]:
        l1.rpc.sendpay(l1.single_route(l3.info['id'], amt), rhash,
                       amount_msat=small + large,
                       payment_secret=inv['payment_secret'],
                       partid=partid, groupid=1)
        wait_for(lambda: len(l2.rpc.listforwards()['forwards']) == partid)

    # l3 has the whole payment, but doesn't tell l2 the preimage.
    l3.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')
    htlcs = only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['htlcs']
    assert len(htlcs) == 2
    assert len(set(h['expiry'] for h in htlcs)) == 1

    # l3 drops to chain, then goes away so it can't reveal the preimage yet.
    commitment = l3.rpc.dev_sign_last_tx(l2.info['id'])['tx']
    outputs = bitcoind.rpc.decoderawtransaction(commitment)['vout']
    values = [round(o['value'] * 10**8) for o in outputs]
    assert large // 1000 in values
    assert small // 1000 not in values
    l3.stop()
    bitcoind.rpc.sendrawtransaction(commitment)
    bitcoind.generate_block(1, wait_for_mempool=1)
    l2.daemon.wait_for_log('Their unilateral tx')

    # l2 can fail the trimmed HTLC upstream straight away, but not the live one.
    def part_status():
        return {p['partid']: p['status'] for p in l1.rpc.listsendpays(payment_hash=rhash)['payments']}

    wait_for(lambda: 'failed' in part_status().values())
    assert part_status() == {1: 'failed', 2: 'pending'}

    # l3 comes back and takes the live output with the preimage.
    l3.start()
    _, txid, _ = l3.wait_for_onchaind_tx('OUR_HTLC_SUCCESS_TX',
                                         'OUR_UNILATERAL/THEIR_HTLC')
    blocks = bitcoind.generate_block(1, wait_for_mempool=txid)
    l2.daemon.wait_for_log('THEIR_UNILATERAL/OUR_HTLC gave us preimage')

    # Elements has no txindex: name the block the claim was mined in.
    commitment_txid = bitcoind.rpc.decoderawtransaction(commitment)['txid']
    claim = bitcoind.rpc.getrawtransaction(txid, True, blocks[0])
    vin = only_one([i for i in claim['vin'] if i['txid'] == commitment_txid])
    assert values[vin['vout']] == large // 1000

    # So l2 must fulfill the large HTLC upstream.
    l1.rpc.waitsendpay(rhash, TIMEOUT, partid=2)
    forward = only_one(l2.rpc.listforwards(status='settled')['forwards'])
    assert forward['out_msat'] == large


@pytest.mark.parametrize("anchors", [False, True])
def test_onchain_middleman_their_unilateral_in(node_factory, bitcoind, chainparams, anchors):
    """ This is the same as test_onchain_middleman, except that
        node l1 drops to chain, not l2, reversing the unilateral
        handling logic """

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    opts = {'plugin': coin_mvt_plugin}
    if anchors is False:
        opts['dev-force-features'] = "-23"
    l1_disconnects = ['=WIRE_UPDATE_FULFILL_HTLC', 'permfail']
    l2_disconnects = ['-WIRE_UPDATE_FULFILL_HTLC']

    l1, l2, l3 = node_factory.get_nodes(3, opts=[{**opts, **{'disconnect': l1_disconnects}},
                                                 {**opts, **{'disconnect': l2_disconnects}},
                                                 opts])
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)

    c12, _ = l2.fundchannel(l1, 10**6)
    c23, _ = l2.fundchannel(l3, 10**6)
    channel_id = first_channel_id(l1, l2)

    # Make sure routes finalized.
    mine_funding_to_announce(bitcoind, [l1, l2, l3])
    l1.wait_channel_active(c23)

    # Make sure l3 sees gossip for channel now; it can get upset
    # and give bad gossip msg if channel is closed before it sees
    # node announcement.
    wait_for(lambda: l3.rpc.listchannels(c12)['channels'] != [])

    # Give l1 some money to play with.
    l2.pay(l1, 2 * 10**8)

    # Must be bigger than dust!
    inv = l3.rpc.invoice(10**8, 'middleman', 'desc')
    rhash = inv['payment_hash']

    route = l1.single_route(l3.info['id'], 10**8)
    assert len(route) == 2

    q = queue.Queue()

    def try_pay():
        try:
            l1.rpc.sendpay(route, rhash, payment_secret=inv['payment_secret'])
            l1.rpc.waitsendpay(rhash)
            q.put(None)
        except Exception as err:
            q.put(err)

    t = threading.Thread(target=try_pay)
    t.daemon = True
    t.start()

    # l1 will drop to chain.
    l1.daemon.wait_for_log(' to AWAITING_UNILATERAL')
    l1.daemon.wait_for_log('sendrawtx exit 0')
    l1.bitcoin.generate_block(1)
    l2.daemon.wait_for_log(' to ONCHAIN')
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log('THEIR_UNILATERAL/THEIR_HTLC')

    # l2 should fulfill HTLC onchain, immediately
    _, txid2, blocks = l2.wait_for_onchaind_tx('THEIR_HTLC_FULFILL_TO_US',
                                               'THEIR_UNILATERAL/THEIR_HTLC')
    assert blocks == 0

    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    # Payment should succeed.
    l1.bitcoin.generate_block(1, wait_for_mempool=txid2)
    l1.daemon.wait_for_log('OUR_UNILATERAL/OUR_HTLC gave us preimage')
    err = q.get(timeout=10)
    if err:
        print("Got err from sendpay thread")
        raise err
    t.join(timeout=1)
    assert not t.is_alive()

    bitcoind.generate_block(3)

    # 100 blocks after last spend, l1 should be done.
    l1.bitcoin.generate_block(100, wait_for_mempool=txid)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Verify accounting for l1 & l2
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    # Graph of coin_move events we expect
    expected_2 = {
        '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
        # This is ugly, but this wallet deposit is either unspent or used
        # in the next channel open
        'A': [('wallet', ['deposit'], ((['withdrawal'], 'D'), (None, None))), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
        '1': [('wallet', ['deposit'], ['withdrawal'], 'D')],
        'B': [('external', ['to_them'], None, None), ('wallet', ['deposit'], None, None), ('cid1', ['htlc_fulfill'], ['to_wallet'], 'C')],
        'C': [('wallet', ['deposit'], None, None)],
        'D': [('wallet', ['deposit'], None, None), ('cid2', ['channel_open', 'opener'], None, None)]
    }

    expected_1 = {
        'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
        'B': [('external', ['to_them'], None, None), ('external', ['htlc_fulfill'], ['htlc_fulfill'], 'C'), ('cid1', ['delayed_to_us'], ['to_wallet'], 'E')],
        'E': [('wallet', ['deposit'], None, None)]
    }

    if anchors:
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_1['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))
        expected_2['B'].append(('external', ['anchor'], None, None))

    chan2_id = first_channel_id(l2, l3)
    # FIXME: Why does this fail?
    if not anchors:
        tags = check_utxos_channel(l2, [channel_id, chan2_id], expected_2)
        check_utxos_channel(l1, [channel_id, chan2_id], expected_1, tags)


@pytest.mark.parametrize("anchors", [False, True])
def test_onchain_their_unilateral_out(node_factory, bitcoind, chainparams, anchors):
    """ Very similar to the test_onchain_middleman, except there's no
        middleman, we simply want to check that our offered htlc
        on their unilateral returns to us (and is accounted
        for correctly) """

    if chainparams['elements'] and anchors:
        pytest.skip('elementsd anchors unsupported')

    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    opts = {'plugin': coin_mvt_plugin}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    disconnects = ['-WIRE_UPDATE_FAIL_HTLC', 'permfail']

    l1, l2 = node_factory.line_graph(2, opts=[opts,
                                              {**opts, **{'disconnect': disconnects}}])
    channel_id = first_channel_id(l1, l2)

    route = l1.single_route(l2.info['id'], 10**8)
    assert len(route) == 1

    q = queue.Queue()

    def try_pay():
        try:
            # rhash is fake (so is payment_secret)
            rhash = 'B1' * 32
            l1.rpc.sendpay(route, rhash, payment_secret=rhash)
            q.put(None)
        except Exception as err:
            q.put(err)

    t = threading.Thread(target=try_pay)
    t.daemon = True
    t.start()

    # l2 will drop to chain.
    l2.daemon.wait_for_log(' to AWAITING_UNILATERAL')
    l2.daemon.wait_for_log('sendrawtx exit 0')
    l2.bitcoin.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')
    l1.daemon.wait_for_log('THEIR_UNILATERAL/OUR_HTLC')
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TO_US',
                                              'THEIR_UNILATERAL/OUR_HTLC')
    assert blocks == 9

    # l1 should wait til to_self_delay (10), then fulfill onchain
    l2.bitcoin.generate_block(9)
    l2.daemon.wait_for_log('Ignoring output .*_UNILATERAL/THEIR_HTLC')

    err = q.get(timeout=10)
    if err:
        print("Got err from sendpay thread")
        raise err
    t.join(timeout=1)
    assert not t.is_alive()

    # 100 blocks after last spend, l1+l2 should be done.
    # Could be RBF!
    l1.mine_txid_or_rbf(txid, numblocks=100)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Verify accounting for l1 & l2
    assert account_balance(l2, channel_id) == 0
    assert account_balance(l1, channel_id) == 0

    # Graph of coin_move events we expect!
    if anchors:
        expected_1 = {
            # Initial wallet deposit
            '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
            # Funding tx
            'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
            # Commitment tx
            'B': [('wallet', ['deposit'], None, None), ('cid1', ['htlc_timeout'], ['to_wallet'], 'C'), ('external', ['anchor'], None, None), ('external', ['anchor'], None, None)],
            # HTLC timeout tx
            'C': [('wallet', ['deposit'], None, None)],
        }

        expected_2 = {
            # Funding tx
            'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
            # Commitment tx
            'B': [('external', ['to_them'], None, None), ('external', ['htlc_timeout'], None, None), ('external', ['anchor'], None, None), ('external', ['anchor'], None, None)],
        }
    else:
        expected_1 = {
            '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
            # This is ugly, but this wallet deposit is either unspent or used
            # in the next channel open
            'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
            'B': [('wallet', ['deposit'], None, None), ('cid1', ['htlc_timeout'], ['to_wallet'], 'C')],
            'C': [('wallet', ['deposit'], None, None)],
        }

        expected_2 = {
            'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
            'B': [('external', ['to_them'], None, None), ('external', ['htlc_timeout'], None, None)],
        }

    tags = check_utxos_channel(l1, [channel_id], expected_1)
    check_utxos_channel(l2, [channel_id], expected_2, tags)

    # Check 'bkpr-inspect' and 'bkpr-listbalances'
    del expected_1['0']  # Tx '0' was the initial deposit, its not in channel's events
    expected_1['A'] = expected_1['A'][1:]
    check_inspect_channel(l1, channel_id, expected_1)

    for node in [l1, l2]:
        bals = node.rpc.bkpr_listbalances()['accounts']
        for acc in bals:
            if acc['account'] == channel_id:
                assert acc['account_closed']
                assert acc['account_resolved']
                assert acc['resolved_at_block'] > 0

    # Have l1 send all funds to check that the unilateral close info is correct
    l1.rpc.withdraw(l1.rpc.newaddr('bech32')['bech32'], 'all', minconf=0)


def test_listfunds_after_their_unilateral(node_factory, bitcoind):
    """We keep spending info around for their unilateral closes.

Make sure we show the address.
    """
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    # FIXME: We can get warnings from unilteral changes, since we treat
    # such errors a soft because LND.
    l1, l2 = node_factory.line_graph(2, opts=[{'plugin': coin_mvt_plugin,
                                               "allow_warning": True},
                                              {'plugin': coin_mvt_plugin}])
    channel_id = first_channel_id(l1, l2)

    # listfunds will show 1 output change, and channels.
    assert len([o for o in l1.rpc.listfunds()['outputs'] if not o['reserved']]) == 1

    l1.stop()
    l2.rpc.close(l1.info['id'], unilateraltimeout=1)
    l2.wait_for_channel_onchain(l1.info['id'])
    bitcoind.generate_block(100)

    l1.start()
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')
    wait_for(lambda: len(l1.rpc.listfunds()['outputs']) == 2)
    assert all(['address' in o for o in l1.rpc.listfunds()['outputs']])

    # Verify accounting for l1 & l2
    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0


def test_onchain_feechange(node_factory, bitcoind, executor):
    """Onchain handling when we restart with different fees"""
    # HTLC 1->2, 2 fails just after they're both irrevocably committed
    # We need 2 to drop to chain, because then 1's HTLC timeout tx
    # is generated on-the-fly, and is thus feerate sensitive.
    disconnects = ['-WIRE_UPDATE_FAIL_HTLC', 'permfail']
    l1, l2 = node_factory.line_graph(2, opts=[
        {
            'may_reconnect': True,
            'allow_warning': True,
        }, {
            'may_reconnect': True,
            'disconnect': disconnects,
        }
    ])

    inv = l2.rpc.invoice(10**8, 'onchain_timeout', 'desc')
    rhash = inv['payment_hash']
    # We underpay, so it fails.
    routestep = {
        'amount_msat': 10**8 - 1,
        'id': l2.info['id'],
        'delay': 5,
        'channel': first_scid(l1, l2)
    }

    executor.submit(l1.rpc.sendpay, [routestep], rhash, payment_secret=inv['payment_secret'])

    # l2 will drop to chain.
    l2.daemon.wait_for_log('permfail')
    l2.wait_for_channel_onchain(l1.info['id'])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TO_US',
                                              'THEIR_UNILATERAL/OUR_HTLC')
    assert blocks == 5
    bitcoind.generate_block(5)

    # Could be RBF!
    l1.mine_txid_or_rbf(txid)
    # Now we restart with different feerates.
    l1.stop()

    l1.daemon.cmd_line.append('--override-fee-rates=20000/9000/2000')
    l1.start()

    # We recognize different proposal as ours.
    l1.daemon.wait_for_log('Resolved THEIR_UNILATERAL/OUR_HTLC by our proposal OUR_HTLC_TIMEOUT_TO_US')

    # We use 3 blocks for "reasonable depth", so add two more
    bitcoind.generate_block(2)

    # Note that the very similar test_onchain_timeout looks for a
    # different string: that's because it sees the JSONRPC response,
    # and due to the l1 restart, there is none here.
    l1.daemon.wait_for_log('WIRE_PERMANENT_CHANNEL_FAILURE')

    # 91 later, l2 is done
    bitcoind.generate_block(90)
    sync_blockheight(bitcoind, [l2])
    assert not l2.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(1)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Now, 6 blocks and l1 should be done.
    bitcoind.generate_block(5)
    sync_blockheight(bitcoind, [l1])
    assert not l1.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')

    # Payment failed, BTW
    assert only_one(l2.rpc.listinvoices('onchain_timeout')['invoices'])['status'] == 'unpaid'


def test_onchain_all_dust(node_factory, bitcoind, executor):
    """Onchain handling when we reduce output to all dust"""
    # We track channel balances, to verify that accounting is ok.
    coin_mvt_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')

    # HTLC 1->2, 2 fails just after they're both irrevocably committed
    # We need 2 to drop to chain, because then 1's HTLC timeout tx
    # is generated on-the-fly, and is thus feerate sensitive.
    disconnects = ['-WIRE_UPDATE_FAIL_HTLC', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1 = node_factory.get_node(options={'dev-no-reconnect': None,
                                        'plugin': coin_mvt_plugin},
                               feerates=(7500, 7500, 7500, 7500))
    l2 = node_factory.get_node(disconnect=disconnects, options={'plugin': coin_mvt_plugin})

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**6)
    channel_id = first_channel_id(l1, l2)

    inv = l2.rpc.invoice(10**8, 'onchain_timeout', 'desc')
    rhash = inv['payment_hash']
    # We underpay, so it fails.
    routestep = {
        'amount_msat': 10**7 - 1,
        'id': l2.info['id'],
        'delay': 5,
        'channel': first_scid(l1, l2)
    }

    executor.submit(l1.rpc.sendpay, [routestep], rhash, payment_secret=inv['payment_secret'])

    # l2 will drop to chain.
    l2.daemon.wait_for_log('permfail')
    l2.wait_for_channel_onchain(l1.info['id'])

    # Make l1's fees really high (and wait for it to exceed 50000)
    l1.set_feerates((1000000, 1000000, 1000000, 1000000))
    wait_for(lambda: all(e['smoothed_feerate'] > 50000 for e in l1.rpc.feerates('perkw')['perkw']['estimates']))

    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    # Wait for timeout.
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TO_US',
                                              'THEIR_UNILATERAL/OUR_HTLC')
    assert blocks == 5
    # FIXME: l1 ignores it, *but it gets mined anyway*
    l1.daemon.wait_for_log("Ignoring output .*: THEIR_UNILATERAL/OUR_HTLC")
    bitcoind.generate_block(5)

    # 100 deep and l2 forgets.
    mined = bitcoind.generate_block(93, wait_for_mempool=txid)
    sync_blockheight(bitcoind, [l1, l2])
    assert not l2.daemon.is_in_log('onchaind complete, forgetting peer')
    assert not l1.daemon.is_in_log('onchaind complete, forgetting peer')

    # l1 must rebuild its "we gave up on this, but it got mined anyway"
    # state from replay: the bookkeeping must not double up and the depth
    # must be measured from the spend's confirmation all the same.
    l1.restart()

    bitcoind.generate_block(1)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')

    # l1 does wait for the ignored-but-mined payment now: its 100 blocks
    # count from when it was mined, not from the commitment tx, so it
    # trails l2 by however long the lowball fee sat in the mempool.
    assert not l1.daemon.is_in_log('onchaind complete, forgetting peer')
    # The test elementsd runs without -txindex: look the spend up in its block.
    confs = bitcoind.rpc.getrawtransaction(txid, True, mined[0])['confirmations']
    bitcoind.generate_block(100 - confs)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')

    assert account_balance(l1, channel_id) == 0
    assert account_balance(l2, channel_id) == 0

    # FIXME: This fails, but it's impenetrable to me :(
    # # Graph of coin_move events we expect
    # expected_1 = {
    #     '0': [('wallet', ['deposit'], ['withdrawal'], 'A')],
    #     'A': [('wallet', ['deposit'], None, None), ('cid1', ['channel_open', 'opener'], ['channel_close'], 'B')],
    #     'B': [('wallet', ['deposit'], None, None), ('cid1', ['htlc_timeout'], None, None)],
    #     'C': [('wallet', ['deposit'], None, None)],
    # }

    # expected_2 = {
    #     'A': [('cid1', ['channel_open'], ['channel_close'], 'B')],
    #     'B': [('external', ['to_them'], None, None), ('external', ['htlc_timeout'], None, None)],
    # }

    # if anchor_expected():
    #     expected_1['B'].append(('external', ['anchor'], None, None))
    #     expected_2['B'].append(('external', ['anchor'], None, None))
    #     expected_1['B'].append(('wallet', ['anchor', 'ignored'], None, None))
    #     expected_2['B'].append(('wallet', ['anchor', 'ignored'], None, None))

    # tags = check_utxos_channel(l1, [channel_id], expected_1)
    # check_utxos_channel(l2, [channel_id], expected_2, tags)


def test_onchain_different_fees(node_factory, bitcoind, executor):
    """Onchain handling when we've had a range of fees"""
    l1, l2 = node_factory.line_graph(2, fundchannel=True, fundamount=10**7,
                                     opts={'may_reconnect': True})

    l2.rpc.dev_ignore_htlcs(id=l1.info['id'], ignore=True)
    p1 = executor.submit(l1.pay, l2, 1000000000)
    l2.daemon.wait_for_log('htlc 0: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION')

    l1.set_feerates((16000, 11000, 7500, 3750))
    p2 = executor.submit(l1.pay, l2, 900000000)
    l2.daemon.wait_for_log('htlc 1: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION')

    # Restart with different feerate for second HTLC.
    l1.stop()
    l1.set_feerates((5000, 5000, 5000, 5000), wait_for_effect=False)
    l1.start()
    l1.daemon.wait_for_log('peer_out WIRE_UPDATE_FEE')

    p3 = executor.submit(l1.pay, l2, 800000000)
    l2.daemon.wait_for_log('htlc 2: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION')

    # Drop to chain
    l1.rpc.dev_fail(l2.info['id'])
    l1.wait_for_channel_onchain(l2.info['id'])

    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    # Elements still uses non-anchor version.
    if 'anchors/even' in only_one(l1.rpc.listpeerchannels()['channels'])['channel_type']['names']:
        expected = {'min_possible_feerate': 3750,
                    'max_possible_feerate': 5005}
    else:
        expected = {'min_possible_feerate': 5005,
                    'max_possible_feerate': 11005}

    # Both sides should have correct feerate
    assert l1.db_query('SELECT min_possible_feerate, max_possible_feerate FROM channels;') == [expected]

    assert l2.db_query('SELECT min_possible_feerate, max_possible_feerate FROM channels;') == [expected]

    bitcoind.generate_block(5)

    # We will, over the next few blocks, spend the to-us and the HTLCs.
    # We don't have enough outputs, so the results are a bit random,
    # but we will make progress every block!
    mark = l1.daemon.logsearch_start

    r = re.compile('sendrawtx exit 0')

    def count_successful_txs():
        l1.daemon.logs_catchup()
        return sum([r.search(l) is not None for l in l1.daemon.logs[mark:]])

    # First iteration we expect one HTLC-tx and the to-us, then two more htlc txs
    num_successful = 1
    while num_successful < 3 + 1:
        wait_for(lambda: count_successful_txs() > num_successful)
        num_successful = count_successful_txs()
        bitcoind.generate_block(1)

    # This takes at least 3 blocks: now payments can fail
    with pytest.raises(Exception):
        p1.result(10)
    with pytest.raises(Exception):
        p2.result(10)
    with pytest.raises(Exception):
        p3.result(10)

    # Now we need the return-to-wallet spending the htlc tx.
    bitcoind.generate_block(4)
    while num_successful < 3 + 3 + 1:
        wait_for(lambda: count_successful_txs() > num_successful)
        num_successful = count_successful_txs()
        bitcoind.generate_block(1)

    # Now, 100 blocks it should be done.
    bitcoind.generate_block(100)
    # May reconnect, may not: if not, peer does not exist!
    wait_for(lambda: l1.rpc.listpeerchannels()['channels'] == [])
    wait_for(lambda: l2.rpc.listpeerchannels()['channels'] == [])


def test_permfail_new_commit(node_factory, bitcoind, executor):
    # Test case where we have two possible commits: it will use new one.
    disconnects = ['-WIRE_REVOKE_AND_ACK', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1 = node_factory.get_node(options={'dev-no-reconnect': None},
                               feerates=(7500, 7500, 7500, 7500))
    l2 = node_factory.get_node(disconnect=disconnects)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**6)

    # This will fail at l2's end.
    t = executor.submit(l1.pay, l2, 200000000)

    l2.daemon.wait_for_log('dev_disconnect permfail')
    l2.wait_for_channel_onchain(l1.info['id'])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('Their unilateral tx, new commit point')
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(r'Propose ignoring OUR_UNILATERAL/THEIR_HTLC as THEIR_HTLC_TIMEOUT_TO_THEM after block [0-9]* \(5 more blocks\)')

    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TO_US',
                                              'THEIR_UNILATERAL/OUR_HTLC')
    assert blocks == 5

    # OK, time out HTLC.
    bitcoind.generate_block(5)
    bitcoind.generate_block(1, wait_for_mempool=txid)
    l1.daemon.wait_for_log('Resolved THEIR_UNILATERAL/OUR_HTLC by our proposal OUR_HTLC_TIMEOUT_TO_US')
    l2.daemon.wait_for_log('Ignoring output.*: OUR_UNILATERAL/THEIR_HTLC')

    t.cancel()

    # Now, 100 blocks it should be done.
    bitcoind.generate_block(100)
    wait_for(lambda: l1.rpc.listpeers()['peers'] == [])
    wait_for(lambda: l2.rpc.listpeers()['peers'] == [])


def setup_multihtlc_test(node_factory, bitcoind):
    # l1 --\        /-> l6
    #       v      /
    # l2 -> l4 -> l5 -> l7
    #       ^
    # l3 --/
    # l1 and l7 ignore and HTLCs they're sent.
    # For each direction, we create these HTLCs with same payment_hash:
    #   1 failed (CLTV1)
    #   1 failed (CLTV2)
    #   2 live (CLTV2)
    #   1 live (CLTV3)
    l1, l2, l3, l4, l5, l6, l7 = node_factory.get_nodes(7,
                                                        opts={'dev-no-reconnect': None,
                                                              'may_reconnect': True})

    l4.fundwallet(10**6 * 4 + 100000)
    l5.fundwallet(10**6 * 2 + 100000)

    # They need to be connected.
    for n in l1, l2, l3, l5:
        l4.rpc.connect(n.info['id'], 'localhost', n.port)
    for n in l6, l7:
        l5.rpc.connect(n.info['id'], 'localhost', n.port)

    # Efficient way to establish the channels.
    l4.rpc.multifundchannel([{'id': l1.info['id'], 'amount': 10**6},
                             {'id': l2.info['id'], 'amount': 10**6},
                             {'id': l3.info['id'], 'amount': 10**6},
                             {'id': l5.info['id'], 'amount': 10**6}])
    l5.rpc.multifundchannel([{'id': l6.info['id'], 'amount': 10**6},
                             {'id': l7.info['id'], 'amount': 10**6}])

    # Make sure they're all in normal state.
    bitcoind.generate_block(1)
    wait_for(lambda: all([only_one(l4.rpc.listpeerchannels(p["id"])['channels'])['state'] == 'CHANNELD_NORMAL'
                          for p in l4.rpc.listpeers()['peers']]))
    wait_for(lambda: all([only_one(l5.rpc.listpeerchannels(p["id"])['channels'])['state'] == 'CHANNELD_NORMAL'
                          for p in l5.rpc.listpeers()['peers']]))

    # Balance them
    for n in l1, l2, l3, l5:
        l4.pay(n, 10**9 // 2)
    for n in l6, l7:
        l5.pay(n, 10**9 // 2)

    def route_to_l7(src):
        """Route from l1, l2 or l3 to l7"""
        # We give extra CLTV on first hop, so we never break channel.
        return [{'id': l4.info['id'], 'channel': src.get_channel_scid(l4), 'amount_msat': "100002002msat", 'delay': 115},
                {'id': l5.info['id'], 'channel': l4.get_channel_scid(l5), 'amount_msat': "100001001msat", 'delay': 15},
                {'id': l7.info['id'], 'channel': l5.get_channel_scid(l7), 'amount_msat': "100000000msat", 'delay': 9}]

    def route_to_l1(src):
        """Route from l6 or l7 to l1"""
        # We give extra CLTV on first hop, so we never break channel.
        return [{'id': l5.info['id'], 'channel': src.get_channel_scid(l5), 'amount_msat': "100002002msat", 'delay': 115},
                {'id': l4.info['id'], 'channel': l5.get_channel_scid(l4), 'amount_msat': "100001001msat", 'delay': 15},
                {'id': l1.info['id'], 'channel': l4.get_channel_scid(l1), 'amount_msat': "100000000msat", 'delay': 9}]

    # Freeze the HTLCs in place.
    l1.rpc.dev_ignore_htlcs(id=l4.info['id'], ignore=True)
    l7.rpc.dev_ignore_htlcs(id=l5.info['id'], ignore=True)

    preimage = "0" * 64
    inv = l1.rpc.invoice(amount_msat=10**8, label='x', description='desc',
                         preimage=preimage)
    h = inv['payment_hash']
    l7.rpc.invoice(amount_msat=10**8, label='x', description='desc',
                   preimage=preimage)['payment_hash']

    # First, the failed attempts (paying wrong node).  CLTV1
    r = route_to_l7(l1)
    r[2]['id'] = l6.info['id']
    r[2]['channel'] = l5.get_channel_scid(l6)
    l1.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])
    with pytest.raises(RpcError, match=r'INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS'):
        l1.rpc.waitsendpay(h)

    r = route_to_l1(l7)
    r[2]['id'] = l2.info['id']
    r[2]['channel'] = l4.get_channel_scid(l2)
    l7.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])
    with pytest.raises(RpcError, match=r'INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS'):
        l7.rpc.waitsendpay(h)

    # Now increment CLTV -> CLTV2
    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, (l1, l2, l3, l4, l5, l6, l7))

    # Now, the live attempts with CLTV2 (blackholed by end nodes)
    r = route_to_l7(l1)
    l1.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])
    r = route_to_l1(l7)
    l7.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])

    # We send second HTLC from different node, since they refuse to send
    # multiple with same hash.
    r = route_to_l7(l2)
    l2.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])
    r = route_to_l1(l6)
    l6.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])

    # Now increment CLTV -> CLTV3.
    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, (l1, l2, l3, l4, l5, l6, l7))

    r = route_to_l7(l3)
    l3.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])
    # Final HTLC is actually from l5 itself...
    r = route_to_l1(l7)[1:]
    l5.rpc.sendpay(r, h, payment_secret=inv['payment_secret'])

    # Make sure HTLCs have reached the ends (including balance payment!)
    l7.daemon.wait_for_logs(['peer_in WIRE_UPDATE_ADD_HTLC'] * 4)
    l1.daemon.wait_for_logs(['peer_in WIRE_UPDATE_ADD_HTLC'] * 4)

    # We have 6 HTLCs trapped in l4-l5 channel.
    assert len(only_one(l4.rpc.listpeerchannels(l5.info['id'])['channels'])['htlcs']) == 6

    # We are all connected.
    for n in l1, l2, l3, l4, l5, l6, l7:
        assert all([p['connected'] for p in n.rpc.listpeers()['peers']])

    return h, l1, l2, l3, l4, l5, l6, l7


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
def test_onchain_multihtlc_our_unilateral(node_factory, bitcoind):
    """Node pushes a channel onchain with multiple HTLCs with same payment_hash """
    h, l1, l2, l3, l4, l5, l6, l7 = setup_multihtlc_test(node_factory, bitcoind)

    # Now l4 goes onchain with l4-l5 channel.
    l4.rpc.dev_fail(l5.info['id'])
    l4.wait_for_channel_onchain(l5.info['id'])

    bitcoind.generate_block(1)
    l4.daemon.wait_for_log(' to ONCHAIN')
    l5.daemon.wait_for_log(' to ONCHAIN')

    # Now, restart and manually reconnect end nodes (so they don't ignore HTLCs)
    # In fact, they'll fail them with WIRE_TEMPORARY_NODE_FAILURE.
    # TODO Remove our reliance on HTLCs failing on startup and the need for
    #      this plugin
    l1.daemon.opts['plugin'] = os.path.join(os.getcwd(), 'tests/plugins/fail_htlcs.py')
    l7.daemon.opts['plugin'] = os.path.join(os.getcwd(), 'tests/plugins/fail_htlcs.py')
    l1.restart()
    l7.restart()

    # We disabled auto-reconnect so we'd detect breakage, so manually reconnect.
    l1.rpc.connect(l4.info['id'], 'localhost', l4.port)
    l7.rpc.connect(l5.info['id'], 'localhost', l5.port)

    # Wait for HTLCs to stabilize.
    l1.daemon.wait_for_logs(['peer_out WIRE_UPDATE_FAIL_HTLC'] * 3)
    l1.daemon.wait_for_log('peer_out WIRE_COMMITMENT_SIGNED')
    l1.daemon.wait_for_log('peer_out WIRE_REVOKE_AND_ACK')
    l7.daemon.wait_for_logs(['peer_out WIRE_UPDATE_FAIL_HTLC'] * 3)
    l7.daemon.wait_for_log('peer_out WIRE_COMMITMENT_SIGNED')
    l7.daemon.wait_for_log('peer_out WIRE_REVOKE_AND_ACK')

    # Rather than track exact complex logic here, simply mine a block
    # until l4 says 'all outputs resolved'.
    while not l4.daemon.is_in_log('All outputs resolved'):
        bitcoind.generate_block(1)
        assert bitcoind.rpc.getblockcount() < 250
        sync_blockheight(bitcoind, [l4, l5])

    # All payments should be long resolved.
    for n in l1, l2, l3, l5, l6, l7:
        with pytest.raises(RpcError, match=r'WIRE_PERMANENT_CHANNEL_FAILURE'):
            n.rpc.waitsendpay(h, TIMEOUT)

    # At depth 100 it's all done
    bitcoind.generate_block(100)
    l4.daemon.wait_for_logs(['onchaind complete, forgetting peer'])

    # No other channels should have failed.
    for n in l1, l2, l3, l6, l7:
        assert only_one(n.rpc.listpeers()['peers'])['connected']


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
def test_onchain_multihtlc_their_unilateral(node_factory, bitcoind):
    """Node pushes a channel onchain with multiple HTLCs with same payment_hash """
    h, l1, l2, l3, l4, l5, l6, l7 = setup_multihtlc_test(node_factory, bitcoind)

    # Now l5 goes onchain with l4-l5 channel.
    l5.rpc.dev_fail(l4.info['id'])
    l5.wait_for_channel_onchain(l4.info['id'])

    bitcoind.generate_block(1)
    l4.daemon.wait_for_log(' to ONCHAIN')
    l5.daemon.wait_for_log(' to ONCHAIN')

    # Now, restart and manually reconnect end nodes (so they don't ignore HTLCs)
    # In fact, they'll fail them with WIRE_TEMPORARY_NODE_FAILURE.
    # TODO Remove our reliance on HTLCs failing on startup and the need for
    #      this plugin
    l1.daemon.opts['plugin'] = os.path.join(os.getcwd(), 'tests/plugins/fail_htlcs.py')
    l7.daemon.opts['plugin'] = os.path.join(os.getcwd(), 'tests/plugins/fail_htlcs.py')
    l1.restart()
    l7.restart()

    # We disabled auto-reconnect so we'd detect breakage, so manually reconnect.
    l1.rpc.connect(l4.info['id'], 'localhost', l4.port)
    l7.rpc.connect(l5.info['id'], 'localhost', l5.port)

    # Wait for HTLCs to stabilize.
    l1.daemon.wait_for_logs(['peer_out WIRE_UPDATE_FAIL_HTLC'] * 3)
    l1.daemon.wait_for_log('peer_out WIRE_COMMITMENT_SIGNED')
    l1.daemon.wait_for_log('peer_out WIRE_REVOKE_AND_ACK')
    l7.daemon.wait_for_logs(['peer_out WIRE_UPDATE_FAIL_HTLC'] * 3)
    l7.daemon.wait_for_log('peer_out WIRE_COMMITMENT_SIGNED')
    l7.daemon.wait_for_log('peer_out WIRE_REVOKE_AND_ACK')

    # Rather than track exact complex logic here, simply mine a block
    # until l5 says 'all outputs resolved'.
    while not l5.daemon.is_in_log('All outputs resolved'):
        bitcoind.generate_block(1)
        assert bitcoind.rpc.getblockcount() < 250
        sync_blockheight(bitcoind, [l4, l5])

    # All payments should be long resolved.
    for n in l1, l2, l3, l5, l6, l7:
        with pytest.raises(RpcError, match=r'WIRE_PERMANENT_CHANNEL_FAILURE'):
            n.rpc.waitsendpay(h, TIMEOUT)

    # At depth 100 it's all done
    bitcoind.generate_block(100)
    l4.daemon.wait_for_logs(['onchaind complete, forgetting peer'])
    l5.daemon.wait_for_logs(['onchaind complete, forgetting peer'])

    # No other channels should have failed.
    for n in l1, l2, l3, l6, l7:
        assert only_one(n.rpc.listpeers()['peers'])['connected']


def test_permfail_htlc_in(node_factory, bitcoind, executor):
    # Test case where we fail with unsettled incoming HTLC.
    disconnects = ['-WIRE_UPDATE_FULFILL_HTLC', 'permfail']
    # Feerates identical so we don't get gratuitous commit to update them
    l1 = node_factory.get_node(options={'dev-no-reconnect': None},
                               feerates=(7500, 7500, 7500, 7500))
    l2 = node_factory.get_node(disconnect=disconnects)

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 10**6)
    # Give it some sats for anchor spend! (Extra for elements!)
    l2.fundwallet(30000, mine_block=False)

    # This will fail at l2's end.
    t = executor.submit(l1.pay, l2, 200000000)

    l2.daemon.wait_for_log('dev_disconnect permfail')
    l2.wait_for_channel_onchain(l1.info['id'])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('Their unilateral tx, old commit point')
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(r'Propose ignoring OUR_UNILATERAL/THEIR_HTLC as THEIR_HTLC_TIMEOUT_TO_THEM after block [0-9]* \(5 more blocks\)')
    _, _, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TO_US',
                                           'THEIR_UNILATERAL/OUR_HTLC')
    assert blocks == 5
    # l2 then gets preimage, uses it instead of ignoring
    _, txid, blocks = l2.wait_for_onchaind_tx('OUR_HTLC_SUCCESS_TX',
                                              'OUR_UNILATERAL/THEIR_HTLC')
    assert blocks == 0
    bitcoind.generate_block(1, wait_for_mempool=txid)

    # OK, l1 sees l2 fulfill htlc.
    l1.daemon.wait_for_log('THEIR_UNILATERAL/OUR_HTLC gave us preimage')
    _, txid, blocks = l2.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_HTLC_SUCCESS_TX/DELAYED_OUTPUT_TO_US')
    assert blocks == 4
    bitcoind.generate_block(4)

    t.cancel()

    # Now, 100 blocks it should be done.
    bitcoind.generate_block(95, wait_for_mempool=txid)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')
    assert not l2.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(5)
    l2.daemon.wait_for_log('onchaind complete, forgetting peer')


def test_permfail_htlc_out(node_factory, bitcoind, executor):
    # Test case where we fail with unsettled outgoing HTLC.
    disconnects = ['+WIRE_REVOKE_AND_ACK', 'permfail']
    l1 = node_factory.get_node(options={'dev-no-reconnect': None})
    # Feerates identical so we don't get gratuitous commit to update them
    l2 = node_factory.get_node(disconnect=disconnects,
                               feerates=(7500, 7500, 7500, 7500))

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l2.daemon.wait_for_log('Handed peer, entering loop')
    l2.fundchannel(l1, 10**6)

    # This will fail at l2's end.
    t = executor.submit(l2.pay, l1, 200000000)

    l2.daemon.wait_for_log('dev_disconnect permfail')
    l2.wait_for_channel_onchain(l1.info['id'])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('Their unilateral tx, old commit point')
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    # Could happen any order
    ((_, _, blocks1), (_, txid2, blocks2)) = \
        l2.wait_for_onchaind_txs(('OUR_HTLC_TIMEOUT_TX',
                                  'OUR_UNILATERAL/OUR_HTLC'),
                                 ('OUR_DELAYED_RETURN_TO_WALLET',
                                 'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US'))
    assert blocks1 == 5
    assert blocks2 == 4

    l1.daemon.wait_for_log(r'Propose ignoring THEIR_UNILATERAL/THEIR_HTLC as THEIR_HTLC_TIMEOUT_TO_THEM after block [0-9]* \(5 more blocks\)')
    # l1 then gets preimage, uses it instead of ignoring
    _, txid1, blocks = l1.wait_for_onchaind_tx('THEIR_HTLC_FULFILL_TO_US',
                                               'THEIR_UNILATERAL/THEIR_HTLC')
    assert blocks == 0
    # l2 sees l1 fulfill tx.
    bitcoind.generate_block(1, wait_for_mempool=txid1)

    l2.daemon.wait_for_log('OUR_UNILATERAL/OUR_HTLC gave us preimage')
    t.cancel()

    # l2 can send OUR_DELAYED_RETURN_TO_WALLET after 4 more blocks.
    bitcoind.generate_block(3)

    # Now, 100 blocks they should be done.
    bitcoind.generate_block(95, txid2)
    sync_blockheight(bitcoind, [l1, l2])
    assert not l1.daemon.is_in_log('onchaind complete, forgetting peer')
    assert not l2.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('onchaind complete, forgetting peer')
    sync_blockheight(bitcoind, [l2])
    assert not l2.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(3)
    sync_blockheight(bitcoind, [l2])
    assert not l2.daemon.is_in_log('onchaind complete, forgetting peer')
    bitcoind.generate_block(2)
    wait_for(lambda: l2.rpc.listpeers()['peers'] == [])


def test_permfail(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2)

    # The funding change should be confirmed and our only output
    assert [o['status'] for o in l1.rpc.listfunds()['outputs']] == ['confirmed']
    l1.pay(l2, 200000000)

    # Make sure l2 has received sig with 0 htlcs!
    l2.daemon.wait_for_log('Received commit_sig with 1 htlc sigs')
    l2.daemon.wait_for_log('Received commit_sig with 0 htlc sigs')

    # Make sure l1 has final revocation.
    l1.daemon.wait_for_log('Sending commit_sig with 1 htlc sigs')
    l1.daemon.wait_for_log('Sending commit_sig with 0 htlc sigs')
    l1.daemon.wait_for_log('peer_in WIRE_REVOKE_AND_ACK')

    # We fail l2, so l1 will reconnect to it.
    l2.rpc.dev_fail(l1.info['id'])
    l2.daemon.wait_for_log('Failing due to dev-fail command')
    l2.wait_for_channel_onchain(l1.info['id'])

    assert l1.bitcoin.rpc.getmempoolinfo()['size'] == 1

    # Now grab the close transaction
    closetxid = only_one(l1.bitcoin.rpc.getrawmempool(False))

    # l2 will send out tx (l1 considers it a transient error)
    bitcoind.generate_block(1)

    l1.daemon.wait_for_log('Their unilateral tx, old commit point')
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')
    _, txid, blocks = l2.wait_for_onchaind_tx('OUR_DELAYED_RETURN_TO_WALLET',
                                              'OUR_UNILATERAL/DELAYED_OUTPUT_TO_US')
    assert blocks == 4

    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
             == ['ONCHAIN:Tracking their unilateral close',
                 'ONCHAIN:All outputs resolved: waiting 99 more blocks before forgetting channel'])

    def check_billboard():
        billboard = only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['status']
        return (
            len(billboard) == 2
            and billboard[0] == 'ONCHAIN:Tracking our own unilateral close'
            and re.fullmatch(r'ONCHAIN:.* outputs unresolved: in 4 blocks will spend DELAYED_OUTPUT_TO_US \(.*:.*\) using OUR_DELAYED_RETURN_TO_WALLET', billboard[1])
        )
    wait_for(check_billboard)

    # Now, mine 4 blocks so it sends out the spending tx.
    bitcoind.generate_block(4)

    # onchaind notes to-local payment immediately.
    assert (closetxid, "confirmed") in set([(o['txid'], o['status']) for o in l1.rpc.listfunds()['outputs']])

    # Restart, should still be confirmed (fails: unwinding blocks erases
    # the confirmation, and we don't re-make it).
    l1.restart()
    wait_for(lambda: (closetxid, "confirmed") in set([(o['txid'], o['status']) for o in l1.rpc.listfunds()['outputs']]))

    # 100 after l1 sees tx, it should be done.
    bitcoind.generate_block(95, wait_for_mempool=txid)
    wait_for(lambda: l1.rpc.listpeers()['peers'] == [])

    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['status'] == [
        'ONCHAIN:Tracking our own unilateral close',
        'ONCHAIN:All outputs resolved: waiting 5 more blocks before forgetting channel'
    ])

    # Now, 100 blocks l2 should be done.
    bitcoind.generate_block(5)
    wait_for(lambda: l2.rpc.listpeers()['peers'] == [])

    # Only l1 has a direct output since all of l2's outputs are respent (it
    # failed). Also the output should now be listed as confirmed since we
    # generated some more blocks.
    assert (closetxid, "confirmed") in set([(o['txid'], o['status']) for o in l1.rpc.listfunds()['outputs']])

    # Check that the all the addresses match what we generated ourselves:
    for o in l1.rpc.listfunds()['outputs']:
        txout = bitcoind.rpc.gettxout(o['txid'], o['output'])
        addr = scriptpubkey_addr(txout['scriptPubKey'])
        assert(addr == o['address'])

    addr = l1.bitcoin.getnewaddress()
    l1.rpc.withdraw(addr, "all")


def test_shutdown(node_factory):
    # Fail, in that it will exit before cleanup.
    l1 = node_factory.get_node(may_fail=True)
    if not VALGRIND:
        leaks = l1.rpc.dev_memleak()['leaks']
        if len(leaks):
            raise Exception("Node {} has memory leaks: {}"
                            .format(l1.daemon.lightning_dir, leaks))
    l1.rpc.stop()


@pytest.mark.parametrize("old_hsmsecret", [False, True])
def test_option_upfront_shutdown_script(node_factory, bitcoind, executor, chainparams, old_hsmsecret):
    l1 = node_factory.get_node(start=False, allow_warning=True, old_hsmsecret=old_hsmsecret)
    # Insist on upfront script we're not going to match.
    # '0014' + l1.rpc.call('dev-listaddrs', [10])['addresses'][-1]['bech32_redeemscript']
    l1.daemon.env["DEV_OPENINGD_UPFRONT_SHUTDOWN_SCRIPT"] = "00143d43d226bcc27019ade52d7a3dc52a7ac1be28b8"
    l1.start()

    l2 = node_factory.get_node(allow_warning=True, old_hsmsecret=old_hsmsecret)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 1000000, False)

    # This will block, as l1 will send a warning but l2 will retry.
    fut = executor.submit(l1.rpc.close, l2.info['id'])

    # l2 will send a warning when it dislikes shutdown script.
    l1.daemon.wait_for_log(r'WARNING.*scriptpubkey .* is not as agreed upfront \(00143d43d226bcc27019ade52d7a3dc52a7ac1be28b8\)')

    # Close from l2's side and clear channel.
    l2.rpc.close(l1.info['id'], unilateraltimeout=1)
    bitcoind.generate_block(1, wait_for_mempool=1)
    fut.result(TIMEOUT)
    wait_for(lambda: [c['state'] for c in l1.rpc.listpeerchannels()['channels']] == ['ONCHAIN'])
    wait_for(lambda: [c['state'] for c in l2.rpc.listpeerchannels()['channels']] == ['ONCHAIN'])

    # Works when l2 closes channel, too.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 1000000, False)

    fut = executor.submit(l2.rpc.close, l1.info['id'])

    # l2 will send warning unilaterally when it dislikes shutdown script.
    l1.daemon.wait_for_log(r'WARNING.*scriptpubkey .* is not as agreed upfront \(00143d43d226bcc27019ade52d7a3dc52a7ac1be28b8\)')

    l2.rpc.close(l1.info['id'], unilateraltimeout=1)
    fut.result(TIMEOUT)

    bitcoind.generate_block(1, wait_for_mempool=1)
    wait_for(lambda: [c['state'] for c in l1.rpc.listpeerchannels()['channels']] == ['ONCHAIN', 'ONCHAIN'])
    wait_for(lambda: [c['state'] for c in l2.rpc.listpeerchannels()['channels']] == ['ONCHAIN', 'ONCHAIN'])

    # Figure out what address it will try to use.
    # With BIP86 mnemonic format (old_hsmsecret=False), addresses use bip86_max_index
    # With old hsmsecret (old_hsmsecret=True), use bip32_max_index
    if old_hsmsecret:
        keyidx = int(l1.db_query("SELECT intval FROM vars WHERE name='bip32_max_index';")[0]['intval'])
    else:
        keyidx = int(l1.db_query("SELECT intval FROM vars WHERE name='bip86_max_index';")[0]['intval'])

    # Expect 1 for change address, plus 1 for the funding address of the actual
    # funding tx.
    # dev-listaddrs now handles both BIP32 and BIP86 wallets automatically
    addr = l1.rpc.call('dev-listaddrs', [keyidx + 2])['addresses'][-1]
    # the above used to be keyidx + 3, but that was when `fundchannel`
    # used the `txprepare`-`txdiscard`-`txprepare` trick, which skipped
    # one address in the discarded tx.
    # Now we use PSBTs, which means we never discard and skip an address.

    # Now, if we specify upfront and it's OK, all good.
    l1.stop()
    if not chainparams['elements']:
        l1.daemon.env["DEV_OPENINGD_UPFRONT_SHUTDOWN_SCRIPT"] = bitcoind.rpc.getaddressinfo(addr['p2tr'])['scriptPubKey']
    else:
        # We need to prepend the segwit version (0) and push opcode (14).
        l1.daemon.env["DEV_OPENINGD_UPFRONT_SHUTDOWN_SCRIPT"] = '0014' + addr['bech32_redeemscript']
    l1.start()

    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.rpc.fundchannel(l2.info['id'], 1000000)
    l1.rpc.close(l2.info['id'])
    wait_for(lambda: sorted([c['state'] for c in l1.rpc.listpeerchannels()['channels']]) == ['CLOSINGD_COMPLETE', 'ONCHAIN', 'ONCHAIN'])


def test_invalid_upfront_shutdown_script(node_factory, bitcoind, executor):
    l1, l2 = node_factory.line_graph(2, fundchannel=False)

    l1 = node_factory.get_node(start=False, allow_warning=True)
    # Insist on upfront script we're not going to match.
    l1.daemon.env["DEV_OPENINGD_UPFRONT_SHUTDOWN_SCRIPT"] = "76a91404b61f7dc1ea0dc99424464cc4064dc564d91e8988ac00"
    l1.start()

    l2 = node_factory.get_node()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    with pytest.raises(RpcError, match=r'Unacceptable upfront_shutdown_script'):
        l1.fundchannel(l2, 1000000, False)


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
def test_segwit_shutdown_script(node_factory, bitcoind, executor):
    """
Try a range of future segwit versions as shutdown scripts.  We create many nodes, so this is quite slow under valgrind
"""
    l1 = node_factory.get_node(allow_warning=True)

    # BOLT #2:
    # 3. if (and only if) `option_shutdown_anysegwit` is negotiated:
    #    * `OP_1` through `OP_16` inclusive, followed by a single push of 2 to 40 bytes
    #      (witness program versions 1 through 16)
    edge_valid = ['51020000', '5128' + '00' * 0x28,
                  '60020000', '6028' + '00' * 0x28]
    other_valid = ['52020000', '5228' + '00' * 0x28,
                   '53020000', '5328' + '00' * 0x28,
                   '54020000', '5428' + '00' * 0x28,
                   '55020000', '5528' + '00' * 0x28,
                   '56020000', '5628' + '00' * 0x28,
                   '57020000', '5728' + '00' * 0x28,
                   '58020000', '5828' + '00' * 0x28,
                   '59020000', '5928' + '00' * 0x28,
                   '5A020000', '5A28' + '00' * 0x28,
                   '5B020000', '5B28' + '00' * 0x28,
                   '5C020000', '5C28' + '00' * 0x28,
                   '5D020000', '5D28' + '00' * 0x28,
                   '5E020000', '5E28' + '00' * 0x28,
                   '5F020000', '5F28' + '00' * 0x28]

    invalid = ['50020000',  # Not OP_1-OP_16
               '61020000',  # Not OP_1-OP_16
               '5102000000',  # Extra bytes
               '510100',  # Too short
               '5129' + '00' * 0x29]  # Too long

    # Don't stress CI; just test edge cases
    if SLOW_MACHINE:
        valid = edge_valid
    else:
        valid = edge_valid + other_valid

    # More efficient to create them all up-front.
    nodes = node_factory.get_nodes(len(valid) + len(invalid))

    # Give it one UTXO to spend for each node.
    addresses = {}
    for n in nodes:
        addresses[l1.rpc.newaddr('bech32')['bech32']] = (10**6 + 100000) / 10**8
    bitcoind.rpc.sendmany("", addresses)
    bitcoind.generate_block(1)
    wait_for(lambda: len(l1.rpc.listfunds()['outputs']) == len(addresses))

    # FIXME: Since we don't support other non-v0 encodings, we need a protocol
    # test for this (we're actually testing our upfront check, not the real
    # shutdown one!),
    for script in valid:
        # Insist on upfront script we're not going to match.
        l1.stop()
        l1.daemon.env["DEV_OPENINGD_UPFRONT_SHUTDOWN_SCRIPT"] = script
        l1.start()

        l2 = nodes.pop()
        l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
        l1.rpc.fundchannel(l2.info['id'], 10**6)

    for script in invalid:
        # Insist on upfront script we're not going to match.
        l1.stop()
        l1.daemon.env["DEV_OPENINGD_UPFRONT_SHUTDOWN_SCRIPT"] = script
        l1.start()

        l2 = nodes.pop()
        l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
        with pytest.raises(RpcError, match=r'Unacceptable upfront_shutdown_script'):
            l1.rpc.fundchannel(l2.info['id'], 10**6)


@pytest.mark.parametrize("anchors", [False, True])
def test_closing_higherfee(node_factory, bitcoind, executor, anchors):
    """We can ask for a *higher* fee than the last commit tx"""

    opts = {'may_reconnect': True,
            'dev-no-reconnect': None,
            'feerates': (7500, 7500, 7500, 7500)}
    if anchors is False:
        opts['dev-force-features'] = "-23"

    # We change the feerate before it starts negotiating close, so it aims
    # for *higher* than last commit tx.
    l1, l2 = node_factory.line_graph(2, opts=[{**opts,
                                               **{'disconnect': ['-WIRE_CLOSING_SIGNED']}},
                                              opts])
    # This will trigger disconnect.
    fut = executor.submit(l1.rpc.close, l2.info['id'])
    l1.daemon.wait_for_log('dev_disconnect')

    # Now adjust fees so l1 asks for more on reconnect.
    l1.set_feerates((30000,) * 4, False)
    l2.set_feerates((30000,) * 4, False)

    # Allow l1 to complete next time
    l1.disconnect = None
    l1.restart()
    l2.restart()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # This causes us to *exceed* previous requirements!
    l1.daemon.wait_for_log(r'deriving max fee from rate 30000 -> .*sat')

    # This will fail because l1 restarted!
    with pytest.raises(RpcError, match=r'Connection to RPC server lost.'):
        fut.result(TIMEOUT)

    # But we still complete negotiation!
    wait_for(lambda: l1.rpc.listpeerchannels()['channels'][0]['state'] == 'CLOSINGD_COMPLETE')
    wait_for(lambda: l2.rpc.listpeerchannels()['channels'][0]['state'] == 'CLOSINGD_COMPLETE')


def test_htlc_rexmit_while_closing(node_factory, executor):
    """Retranmitting an HTLC revocation while shutting down should work"""
    # l2 drops the revoke_and_ack for l1's second COMMITMENT_SIGNED, and
    # again when it retransmits it on reconnect.
    disconnects = ["$WIRE_REVOKE_AND_ACK*2", "$WIRE_REVOKE_AND_ACK"]

    l1, l2 = node_factory.line_graph(
        2,
        opts=[
            {"may_reconnect": True, "dev-no-reconnect": None},
            {
                "may_reconnect": True,
                "dev-no-reconnect": None,
                "disconnect": disconnects,
            },
        ],
    )

    l1.pay(l2, 200000)
    l2.daemon.wait_for_log(r'dev_disconnect: \$WIRE_REVOKE_AND_ACK')

    # Tell it to close (will block)
    fut = executor.submit(l1.rpc.close, l2.info['id'])
    fut2 = executor.submit(l2.rpc.close, l1.info['id'])
    wait_for(
        lambda: (
            only_one(l1.rpc.listpeerchannels()["channels"])["state"]
            == "CHANNELD_SHUTTING_DOWN"
        )
    )
    wait_for(
        lambda: (
            only_one(l2.rpc.listpeerchannels()["channels"])["state"]
            == "CHANNELD_SHUTTING_DOWN"
        )
    )

    # On reconnect, l1 sends shutdown but l2's revoke_and_ack is dropped again.
    l1.rpc.disconnect(l2.info["id"], force=True)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l2.daemon.wait_for_log(r'dev_disconnect: \$WIRE_REVOKE_AND_ACK')

    # Now l2 should be in CLOSINGD_SIGEXCHANGE, l1 still waiting on
    # WIRE_REVOKE_AND_ACK.
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_SIGEXCHANGE')
    assert only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CHANNELD_SHUTTING_DOWN'

    # l2 must retransmit revoke_and_ack even though it's in closingd.
    l1.rpc.disconnect(l2.info['id'], force=True)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    fut.result(TIMEOUT)
    fut2.result(TIMEOUT)


@pytest.mark.openchannel('v1')
def test_you_forgot_closed_channel(node_factory, executor):
    """Ideally you'd keep talking to us about closed channels: simple"""
    disconnects = ['xWIRE_CLOSING_SIGNED']

    l1, l2 = node_factory.line_graph(2, opts=[{'may_reconnect': True,
                                               'dev-no-reconnect': None,
                                               'disconnect': disconnects},
                                              {'may_reconnect': True,
                                               'dev-no-reconnect': None}])

    l1.pay(l2, 200000)

    fut = executor.submit(l1.rpc.close, l2.info['id'])

    # l2 considers the closing done, l1 does not
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_COMPLETE')
    assert only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_SIGEXCHANGE'

    # l1 won't send anything else until we reconnect, then it should succeed.
    l1.rpc.disconnect(l2.info['id'], force=True)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    fut.result(TIMEOUT)


def test_you_forgot_closed_channel_onchain(node_factory, bitcoind, executor):
    """Ideally you'd keep talking to us about closed channels: even if close is mined"""
    disconnects = ['xWIRE_CLOSING_SIGNED']

    l1, l2 = node_factory.line_graph(2, opts=[{'may_reconnect': True,
                                               'dev-no-reconnect': None,
                                               'disconnect': disconnects},
                                              {'may_reconnect': True,
                                               'dev-no-reconnect': None}])

    l1.pay(l2, 200000)

    fut = executor.submit(l1.rpc.close, l2.info['id'])

    # l2 considers the closing done, l1 does not
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_COMPLETE')
    assert only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_SIGEXCHANGE'

    # l1 does not see any new blocks.
    def no_new_blocks(req):
        return {"result": {"blockhash": None, "block": None}}

    l1.daemon.rpcproxy.mock_rpc('getrawblockbyheight', no_new_blocks)

    # Close transaction mined
    bitcoind.generate_block(1, wait_for_mempool=1)

    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'ONCHAIN')

    # l1 reconnects, it should succeed.
    l1.rpc.disconnect(l2.info['id'], force=True)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    fut.result(TIMEOUT)


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Uses regtest addresses")
def test_segwit_anyshutdown(node_factory, bitcoind, executor):
    """Try a range of future segwit versions for shutdown"""
    l1, l2 = node_factory.line_graph(2, fundchannel=False)

    l1.fundwallet(10**7)

    # Based on BIP-320, but all changed to regtest.
    addrs = ("BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080",
             "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry",
             "bcrt1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k0ylj56",
             "BCRT1SW50QT2UWHA",
             "bcrt1zw508d6qejxtdg4y5r3zarvaryv2wuatf",
             "bcrt1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvseswlauz7",
             "bcrt1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesyga46z",
             "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6")

    for addr in addrs:
        l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
        l1.rpc.fundchannel(l2.info['id'], 10**6)
        # If we don't actually make a payment, two of the above cases fail
        # because the resulting tx is too small!  Balance channel so close
        # has two outputs.
        bitcoind.generate_block(1, wait_for_mempool=1)
        wait_for(lambda: any([c['state'] == 'CHANNELD_NORMAL' for c in l1.rpc.listpeerchannels()['channels']]))
        l1.pay(l2, 10**9 // 2)
        l1.rpc.close(l2.info['id'], destination=addr)
        bitcoind.generate_block(1, wait_for_mempool=1)
        wait_for(lambda: all([c['state'] == 'ONCHAIN' for c in l1.rpc.listpeerchannels()['channels']]))


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Uses regtest addresses")
def test_anysegwit_close_needs_feature(node_factory, bitcoind):
    """Rather than have peer reject our shutdown, we should refuse to shutdown toa v1+ address if they don't support it"""
    # L2 says "no option_shutdown_anysegwit"
    l1, l2 = node_factory.line_graph(2, opts=[{'may_reconnect': True},
                                              {'may_reconnect': True,
                                               'dev-force-features': -27}])

    with pytest.raises(RpcError, match=r'Peer does not allow v1\+ shutdown addresses'):
        l1.rpc.close(l2.info['id'], destination='bcrt1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k0ylj56')

    # From TFM: "Tell your friends to upgrade!"
    l2.stop()
    del l2.daemon.opts['dev-force-features']
    l2.start()

    # Now it will work!
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.rpc.close(l2.info['id'], destination='bcrt1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k0ylj56')
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_COMPLETE')
    bitcoind.generate_block(1, wait_for_mempool=1)


def test_close_feerate_range(node_factory, bitcoind, chainparams):
    """Test the quick-close fee range negotiation"""
    l1, l2 = node_factory.line_graph(2)

    notifications = []

    def save_notifications(message, progress, request, **kwargs):
        notifications.append(message)

    # Lowball the range here.
    with l1.rpc.notify(save_notifications):
        l1.rpc.close(l2.info['id'], feerange=['253perkw', 'normal'])

    if not chainparams['elements']:
        l1_range = [151, 4500]
        l2_range = [1125, 1000000]
    else:
        # That fee output is a little chunky.
        l1_range = [221, 6577]
        l2_range = [1644, 1000000]

    l1.daemon.wait_for_log('Negotiating closing fee between {}sat and {}sat satoshi'.format(l1_range[0], l1_range[1]))
    l2.daemon.wait_for_log('Negotiating closing fee between {}sat and {}sat satoshi'.format(l2_range[0], l2_range[1]))

    overlap = [max(l1_range[0], l2_range[0]), min(l1_range[1], l2_range[1])]
    l1.daemon.wait_for_log('performing quickclose in range {}sat-{}sat'.format(overlap[0], overlap[1]))

    log = l1.daemon.is_in_log('Their actual closing tx fee is .*sat')
    rate = re.match('.*Their actual closing tx fee is ([0-9]*sat).*', log).group(1)

    assert notifications == ['Sending closing fee offer {}, with range {}sat-{}sat'.format(rate,
                                                                                           l1_range[0],
                                                                                           l1_range[1]),
                             'Received closing fee offer {}, with range {}sat-{}sat'.format(rate,
                                                                                            l2_range[0],
                                                                                            l2_range[1])]


def test_close_twice(node_factory, executor):
    # First feerate is too low, second fixes it.
    l1, l2 = node_factory.line_graph(2, opts={'allow_warning': True,
                                              'may_reconnect': True,
                                              'feerates': (15000, 15000, 15000, 15000)})

    # This makes it disconnect, since feerate is too low.
    fut = executor.submit(l1.rpc.close, l2.info['id'], feerange=['253perkw', '500perkw'])
    l1.daemon.wait_for_log('WARNING.*Unable to agree on a feerate')

    fut2 = executor.submit(l1.rpc.close, l2.info['id'], feerange=['253perkw', '15000perkw'])

    # Now reconnect, it should work.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    assert fut.result(TIMEOUT)['type'] == 'mutual'
    assert fut2.result(TIMEOUT)['type'] == 'mutual'


def test_close_weight_estimate(node_factory, bitcoind):
    """closingd uses the expected closing tx weight to constrain fees; make sure that lightningd agrees
    once it has the actual agreed tx"""
    l1, l2 = node_factory.line_graph(2)
    l1.rpc.close(l2.info['id'])

    # Closingd gives this estimate before it begins
    log = l1.daemon.wait_for_log('Expected closing weight = ')
    expected_weight = int(re.match('.*Expected closing weight = ([0-9]*),.*', log).group(1))

    # This is the actual weight: in theory this could use their
    # actual sig, and thus vary, but we don't do that.
    log = l1.daemon.wait_for_log('Their actual closing tx fee is')
    final_estimate = int(re.match('.*: weight is ([0-9]*).*', log).group(1))

    assert final_estimate == expected_weight

    log = l1.daemon.wait_for_log('sendrawtransaction: ')
    tx = re.match('.*sendrawtransaction: ([0-9a-f]*).*', log).group(1)

    # To match the signer's estimate we use the pessimistic estimate
    # of 73bytes / signature. We will always end up with at most 71
    # bytes since we grind the signatures, and sometimes we get lucky
    # and get a 70 byte signature, hence the below ranges.
    signed_weight = int(bitcoind.rpc.decoderawtransaction(tx)['weight'])
    assert signed_weight + 4 <= final_estimate  # 71byte signature
    assert signed_weight + 6 >= final_estimate  # 70byte signature


def test_onchain_close_upstream(node_factory, bitcoind):
    """https://github.com/ElementsProject/lightning/issues/4649

We send an HTLC, and peer unilaterally closes: do we close upstream?
    """
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True,
                                         opts=[{'feerates': (7500, 7500, 7500, 7500)},
                                               # Second commitment_signed is to l3
                                               {'disconnect': ['xWIRE_COMMITMENT_SIGNED*2'],
                                                # We want htlc killed by timeout, not a close due to ping timer.
                                                'dev-no-ping-timer': None},
                                               {'dev-no-ping-timer': None}])

    ph1 = l3.rpc.invoice(amount_msat="10000sat", label='x1', description='desc2')['payment_hash']
    ph2 = l3.rpc.invoice(amount_msat="10000sat", label='x2', description='desc2')['payment_hash']

    route = l1.single_route(l3.info['id'], 1)

    # Start a payment
    l1.rpc.sendpay(route, ph1)

    # l3 sends commitment_signed, then silence.
    l2.daemon.wait_for_log('dev_disconnect: xWIRE_COMMITMENT_SIGNED')

    # Send another payment, this times out.
    l1.rpc.sendpay(route, ph2)

    # This can take 30 seconds...
    l2.daemon.wait_for_log('Adding HTLC 1 too slow: killing connection',
                           timeout=TIMEOUT + 30)
    l2.daemon.wait_for_log('Failing HTLC 1 due to peer death')

    with pytest.raises(RpcError, match=r'WIRE_TEMPORARY_CHANNEL_FAILURE \(reply from remote\)'):
        l1.rpc.waitsendpay(ph2, timeout=TIMEOUT)

    # An important response to the timeout is to force a reconnect,
    # since the problem may be TCP connectivity.
    assert only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['peer_connected'] is False

    # Make close unilaterally.
    l3.rpc.close(l2.info['id'], 1)

    l3.daemon.wait_for_log('sendrawtransaction')

    # Mine it
    bitcoind.generate_block(1, wait_for_mempool=1)

    # l2 tells onchaind to look for missing HTLC.
    l2.daemon.wait_for_logs(['Their unilateral tx',
                             r'We want to know if htlc 0 is missing \(later\)'])

#    # l1 disconnects now
#    l1.rpc.disconnect(l2.info['id'], force=True)
#    # Restart now, and reconnect
#    l2.restart()
#    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # After three blocks, onchaind says: definitely missing htlc
    bitcoind.generate_block(3)
    l2.daemon.wait_for_log('Sending 1 missing htlc messages')

    # l2 will tell l1 it has failed the htlc.
#    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.daemon.wait_for_log('peer_in WIRE_UPDATE_FAIL_HTLC')

    with pytest.raises(RpcError, match=r'WIRE_PERMANENT_CHANNEL_FAILURE \(reply from remote\)'):
        l1.rpc.waitsendpay(ph1, timeout=TIMEOUT)


def test_onchain_rexmit_tx(node_factory, bitcoind):
    """Make sure we re-xmit last tx if we restart and channel is AWAITING_UNILATERAL"""
    l1, l2 = node_factory.line_graph(2)

    def ignore_sendrawtx(r):
        return {'id': r['id'], 'result': {}}

    l1.daemon.rpcproxy.mock_rpc('sendrawtransaction', ignore_sendrawtx)

    l2.stop()
    l1.rpc.close(l2.info['id'], unilateraltimeout=1)

    peer = only_one(l1.rpc.listpeers()["peers"])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(peer["id"])['channels'])['state'] == 'AWAITING_UNILATERAL')
    l1.stop()

    assert bitcoind.rpc.getrawmempool() == []
    l1.daemon.rpcproxy.mock_rpc('sendrawtransaction', None)

    l1.start()
    wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 1)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors unsupported')
def test_closing_anchorspend_htlc_tx_rbf(node_factory, bitcoind):
    # We want an outstanding HTLC for l1, so it uses anchor to push.
    # Set feerates to lowball for now.
    l1, l2 = node_factory.line_graph(2, opts=[{'feerates': (1000,) * 4,
                                               'min-emergency-msat': 546000,
                                               'broken_log': 'overgrind: short signature length'},
                                              {'feerates': (1000,) * 4,
                                               'disconnect': ['-WIRE_UPDATE_FAIL_HTLC']}])
    assert 'anchors/even' in only_one(l1.rpc.listpeerchannels()['channels'])['channel_type']['names']

    # We reduce l1's UTXOs so it's forced to use more than one UTXO to push.
    fundsats = int(Millisatoshi(only_one(l1.rpc.listfunds()['outputs'])['amount_msat']).to_satoshi())
    psbt = l1.rpc.fundpsbt("all", "1000perkw", 1000)['psbt']
    # Pay 5k sats in fees, send most to l2
    psbt = l1.rpc.addpsbtoutput(fundsats - 24000 - 5000, psbt, destination=l2.rpc.newaddr()['p2tr'])['psbt']
    # 12x2000 sat outputs for l1 to use.
    for i in range(12):
        psbt = l1.rpc.addpsbtoutput(2000, psbt)['psbt']
    l1.rpc.sendpsbt(l1.rpc.signpsbt(psbt)['signed_psbt'])
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1])

    # Make sure all amounts are below 2000 sats!
    assert [x for x in l1.rpc.listfunds()['outputs'] if x['amount_msat'] > 2000_000] == []

    inv = l2.rpc.invoice(123000, 'label', 'description')
    l2.rpc.delinvoice('label', 'unpaid')

    rhash = inv['payment_hash']
    routestep = {
        'amount_msat': 123000000,
        'id': l2.info['id'],
        'delay': 12,
        'channel': first_scid(l1, l2)
    }
    l1.rpc.sendpay([routestep], rhash, payment_secret=inv['payment_secret'])
    l2.daemon.wait_for_log('dev_disconnect')
    l2.stop()

    # Tell it fees have gone up: this should make it spend the anchor!
    l1.set_feerates((2000, 2000, 2000, 2000))
    bitcoind.generate_block(14)

    l1.daemon.wait_for_log('Peer permanent failure in CHANNELD_NORMAL: Offered HTLC 0 SENT_ADD_ACK_REVOCATION cltv 117 hit deadline')
    l1.daemon.wait_for_log('Creating anchor spend for local commit tx')

    wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 2)

    # Expect package feerate of 2000
    details = bitcoind.rpc.getrawmempool(True).values()
    total_weight = sum([d['weight'] for d in details])
    total_fees = sum([float(d['fees']['base']) * 100_000_000 for d in details])
    total_feerate_perkw = total_fees / total_weight * 1000
    check_feerate([l1], total_feerate_perkw, 2000)

    # But we don't mine it!  And fees go up again!
    l1.set_feerates((3000, 3000, 3000, 3000))
    bitcoind.generate_block(1, needfeerate=5000)

    l1.daemon.wait_for_log('RBF anchor spend')
    # We actually resubmit the commit tx, then the RBF:
    l1.daemon.wait_for_logs(['sendrawtx exit 0'] * 2)

    # Expect package feerate of 3000
    details = bitcoind.rpc.getrawmempool(True).values()
    total_weight = sum([d['weight'] for d in details])
    total_fees = sum([float(d['fees']['base']) * 100_000_000 for d in details])
    total_feerate_perkw = total_fees / total_weight * 1000
    check_feerate([l1], total_feerate_perkw, 3000)

    # And now we'll get it in (there's some rounding, so feerate a bit lower!)
    bitcoind.generate_block(1, needfeerate=2990)

    wait_for(lambda: 'ONCHAIN:Tracking our own unilateral close' in only_one(l1.rpc.listpeerchannels()['channels'])['status'])

    # Now it needs to expire the HTLC tx.
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TX',
                                              'OUR_UNILATERAL/OUR_HTLC')
    assert blocks == -3

    # It will have RBFd it already, to get that txid!
    assert l1.daemon.is_in_log(r'RBF HTLC txid .* \(fee 0sat\) with txid {} \(fee .*sat\)'.format(txid))

    # Requirements go up again!  We should RBF again.
    l1.set_feerates((5000, 5000, 5000, 5000))
    line = l1.daemon.wait_for_log(r'RBF HTLC txid {} \(fee .*sat\) with txid .* '.format(txid))
    txid = re.match(r'.*with txid ([0-9a-f]*) ', line).group(1)

    # It will enter the mempool
    wait_for(lambda: txid in bitcoind.rpc.getrawmempool())

    tx = bitcoind.rpc.getrawmempool(True)[txid]
    feerate_perkw = float(tx['fees']['base']) * 100_000_000 / tx['weight'] * 1000
    # It actually has no change output, so it exceeds the fee quite a bit.
    assert len(bitcoind.rpc.decoderawtransaction(bitcoind.rpc.getrawtransaction(txid))['vout']) == 1
    assert feerate_perkw > 5000

    # And this will mine it!
    bitcoind.generate_block(1, needfeerate=5000)
    assert bitcoind.rpc.getrawmempool() == []


@unittest.skipIf(TEST_NETWORK != 'regtest', 'Large BTC UTXO amounts are bitcoin-regtest specific')
def test_htlc_timeout_boost_large_utxo(node_factory, bitcoind):
    """A large wallet UTXO must not abort lightningd when boosting an HTLC timeout."""
    l1, l2 = node_factory.get_nodes(2, opts=[{}, {'disconnect': ['-WIRE_UPDATE_FAIL_HTLC']}])
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # Fund first so the channel open leaves a single huge change output.
    l1.fundwallet(40 * 10**8)
    l1.rpc.fundchannel(l2.info['id'], 10**5)

    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1, l2])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CHANNELD_NORMAL')
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'CHANNELD_NORMAL')

    inv = l2.rpc.invoice(10**6, 'inv', 'desc')
    l2.rpc.delinvoice('inv', 'unpaid')
    l1.rpc.sendpay([{'amount_msat': 10**6, 'id': l2.info['id'], 'delay': 12,
                     'channel': first_scid(l1, l2)}],
                   inv['payment_hash'], payment_secret=inv['payment_secret'])
    l2.daemon.wait_for_log('dev_disconnect')

    l1.rpc.dev_fail(l2.info['id'])
    l1.wait_for_channel_onchain(l2.info['id'])
    bitcoind.generate_block(1, wait_for_mempool=1)

    # Before the fix, calc_feerate() abort()ed here.
    log_line = l1.daemon.wait_for_log("wallet_utxo_boost")
    assert "got 1 UTXOs" in log_line
    l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TX', 'OUR_UNILATERAL/OUR_HTLC')


@pytest.mark.parametrize("anchors", [False, True])
def test_htlc_no_force_close(node_factory, bitcoind, anchors):
    """l2<->l3 force closes while an HTLC is in flight from l1, but l2 can't timeout because the feerate has spiked.  It should do so anyway."""
    # l3 disconnects before sending update_fulfill_htlc to l2, and
    # dev-no-reconnect prevents automatic reconnection.  This leaves
    # l3's incoming HTLC in SENT_REMOVE_HTLC: l3 has the preimage but
    # can't deliver it.  l3 no longer force-closes for this (the
    # preimage is safe in the DB and onchaind will claim on-chain),
    # so l2 force-closes first for the offered HTLC timeout.
    opts = [{'dev-no-reconnect': None},
            {'dev-no-reconnect': None},
            {'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
             'dev-no-reconnect': None}]
    if anchors is False:
        for opt in opts:
            opt['dev-force-features'] = "-23"

    l1, l2, l3 = node_factory.line_graph(3, opts=opts, wait_for_announce=True)

    MSATS = 12300000
    inv = l3.rpc.invoice(MSATS, 'label', 'description')

    route = [{'amount_msat': MSATS + 1 + MSATS * 10 // 1000000,
              'id': l2.info['id'],
              'delay': 16,
              'channel': first_scid(l1, l2)},
             {'amount_msat': MSATS,
              'id': l3.info['id'],
              'delay': 10,
              'channel': first_scid(l2, l3)}]
    l1.rpc.sendpay(route, inv['payment_hash'],
                   payment_secret=inv['payment_secret'])
    l3.daemon.wait_for_log('dev_disconnect')

    htlc_txs = []

    # l3 won't force-close (removal in progress), so censor its
    # onchaind txs for when l2 goes on-chain and l3 sees the
    # commitment.
    def censoring_sendrawtx(r):
        htlc_txs.append(r['params'][0])
        return {'id': r['id'], 'result': {}}

    l3.daemon.rpcproxy.mock_rpc('sendrawtransaction', censoring_sendrawtx)

    # l3 should NOT force-close: it has the preimage and the removal is
    # already in progress.  It just logs a warning.
    bitcoind.generate_block(8)
    l3.daemon.wait_for_log(r'but removal already in progress')
    assert not l3.daemon.is_in_log(r'Peer permanent failure in CHANNELD_NORMAL: Fulfilled HTLC 0 SENT_REMOVE')

    # l2 closes drops the commitment tx at block 115 (one block after timeout)
    bitcoind.generate_block(4)
    l2.daemon.wait_for_log("Peer permanent failure in CHANNELD_NORMAL: Offered HTLC 0 SENT_ADD_ACK_REVOCATION cltv 119 hit deadline")
    l1.set_feerates((15000, 15000, 15000, 15000))

    # Two more blocks, with no htlc tx.
    bitcoind.generate_block(1, wait_for_mempool=1)
    # Make sure l2 sees it onchain!
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'ONCHAIN')
    # Don't let l2's htlc timeout tx get mined either!
    bitcoind.generate_block(1, needfeerate=9999999)

    # l2 will have abandoned l2->l3 HTLC to close l1->l2.
    l2.daemon.wait_for_log(r'Abandoning unresolved onchain HTLC at block 122 \(expired at 119\) to avoid peer closing incoming HTLC at block 125')

    # l1 should not have force-closed, htlc should be finished by l2.
    assert not l1.daemon.is_in_log('Peer permanent failure in CHANNELD_NORMAL')
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # Now, surprise!  l3 fulfills htlc (l2 loses out!)
    assert htlc_txs != []
    # l3 was watching its own (censored) commitment tx, so it takes a while
    # before it notices l2's commitment is the one onchain and tries to fulfill
    # the HTLC by spending its HTLC output.  Wait for that attempt before we
    # release the censored txs, otherwise we only broadcast l3's own commitment
    # txs, which conflict with l2's (already mined) commitment and are rejected.
    commit_txid = only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['scratch_txid']
    wait_for(lambda: any(vin['txid'] == commit_txid
                         for tx in htlc_txs
                         for vin in bitcoind.rpc.decoderawtransaction(tx)['vin']))

    # l3 can try the fulfill more than once (it rebroadcasts the same tx, or
    # RBFs it if the feerate estimate changed), so keep only the txs spending
    # l2's commitment, deduped by txid and in capture order (so a later RBF
    # version replaces an earlier one).  l3's own commitment txs conflict with
    # l2's mined commitment and can never be mined, so don't bother releasing
    # them.
    fulfill_txs = {}
    for tx in htlc_txs:
        d = bitcoind.rpc.decoderawtransaction(tx)
        if any(vin['txid'] == commit_txid for vin in d['vin']):
            fulfill_txs[d['txid']] = tx

    for tx in fulfill_txs.values():
        bitcoind.rpc.sendrawtransaction(tx)

    # l2 should note this, but not crash, at least.
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1, l2, l3])

    # FIXME: l2 should complain!


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors unsupported')
def test_fulfilled_htlc_deadline_no_force_close(node_factory, bitcoind):
    """Test that l2 does not force-close when fulfilled HTLC is in
    SENT_REMOVE_HTLC state (preimage known, fulfill queued to channeld
    but not yet sent to upstream peer).

    Reproduces https://github.com/ElementsProject/lightning/issues/8899:
    CLN force-closed with 'Fulfilled HTLC SENT_REMOVE_HTLC cltv hit deadline'
    without attempting to send update_fulfill_htlc upstream first.
    """
    # l1 -> l2 -> l3 topology.
    # l2 disconnects from l1 right before sending update_fulfill_htlc,
    # so the incoming HTLC on l1-l2 stays in SENT_REMOVE_HTLC.
    # l2 cannot reconnect (dev-no-reconnect), simulating the scenario where
    # the upstream peer appears connected but isn't processing messages.
    #
    # Use identical feerates to avoid gratuitous commits to update them.
    opts = [{'dev-no-reconnect': None,
             'feerates': (7500, 7500, 7500, 7500)},
            {'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
             'dev-no-reconnect': None,
             'feerates': (7500, 7500, 7500, 7500)},
            {'feerates': (7500, 7500, 7500, 7500)}]

    l1, l2, l3 = node_factory.line_graph(3, opts=opts, wait_for_announce=True)

    amt = 12300000
    inv = l3.rpc.invoice(amt, 'test_fulfilled_deadline', 'desc')

    # Use explicit route with known delays to have predictable cltv_expiry.
    # delay=16 for first hop (cltv_delta=6 + cltv_final=10),
    # delay=10 for second hop (cltv_final=10).
    route = [{'amount_msat': amt + 1 + amt * 10 // 1000000,
              'id': l2.info['id'],
              'delay': 16,
              'channel': first_scid(l1, l2)},
             {'amount_msat': amt,
              'id': l3.info['id'],
              'delay': 10,
              'channel': first_scid(l2, l3)}]
    l1.rpc.sendpay(route, inv['payment_hash'],
                   payment_secret=inv['payment_secret'])

    # l3 fulfills the HTLC, preimage flows back to l2.
    # l2 transitions the incoming HTLC (from l1) to SENT_REMOVE_HTLC,
    # then tries to send update_fulfill_htlc to l1 but disconnects.
    # Wait for channeld on the l1-l2 channel to die after the disconnect.
    # Note: "Peer transient failure" appears just before the dev_disconnect
    # log in connectd, so we must wait for it first to avoid advancing the
    # log search position past it.
    l2.daemon.wait_for_log(r'chan#1: Peer transient failure in CHANNELD_NORMAL')

    # Get the incoming HTLC's cltv_expiry from listpeerchannels.
    htlc = only_one(only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['htlcs'])
    # Under Valgrind, the state may advance to SENT_REMOVE_COMMIT before
    # the disconnect fully takes effect.  Both states reproduce the bug.
    assert htlc['state'] in ('SENT_REMOVE_HTLC', 'SENT_REMOVE_COMMIT'), \
        f"Expected SENT_REMOVE_HTLC or SENT_REMOVE_COMMIT, got {htlc['state']}"
    cltv_expiry = htlc['expiry']

    # Compute the deadline dynamically from the actual HTLC cltv_expiry.
    # htlc_in_deadline = cltv_expiry - (cltv_expiry_delta + 1)/2
    # With regtest cltv_expiry_delta=6: deadline = cltv_expiry - 3
    deadline = cltv_expiry - (6 + 1) // 2
    current_height = bitcoind.rpc.getblockcount()

    # Mine up to one block before the deadline — should NOT trigger force-close.
    blocks_to_deadline = deadline - current_height
    assert blocks_to_deadline > 1, f"Not enough room: deadline={deadline}, height={current_height}"
    bitcoind.generate_block(blocks_to_deadline - 1)
    sync_blockheight(bitcoind, [l2])
    assert not l2.daemon.is_in_log('hit deadline')

    # Mine one more block to hit the deadline.
    # l2 should NOT force-close: it has the preimage and the removal is
    # already in progress (SENT_REMOVE_HTLC or SENT_REMOVE_COMMIT).
    # It just needs to reconnect to send update_fulfill_htlc upstream.
    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, [l2])
    l2.daemon.wait_for_log(r'but removal already in progress')
    assert not l2.daemon.is_in_log(r'Fulfilled HTLC 0 SENT_REMOVE_(HTLC|COMMIT) cltv .* hit deadline[^,]')


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors unsupported')
def test_fulfilled_htlc_deadline_reconnect(node_factory, bitcoind, executor):
    """After the incoming-HTLC deadline fires and l2 skips the force-close
    (SENT_REMOVE_HTLC — removal in progress), a manual reconnect should cause
    channeld to retransmit update_fulfill_htlc, completing the payment
    cooperatively with the channel staying open.

    This tests complements test_fulfilled_htlc_deadline_no_force_close:
    the window between l2's deadline (cltv_expiry - 3) and l1's outgoing
    deadline (cltv_expiry + 1) is enough for reconnect + retransmit to
    settle the HTLC without going on-chain.
    """
    # dev-no-reconnect prevents automatic reconnect; we trigger it manually
    # after the deadline fires.  may_reconnect suppresses unexpected-disconnect
    # log-check failures in both l1 and l2.
    opts = [{'dev-no-reconnect': None,
             'may_reconnect': True,
             'feerates': (7500, 7500, 7500, 7500)},
            {'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
             'dev-no-reconnect': None,
             'may_reconnect': True,
             'feerates': (7500, 7500, 7500, 7500)},
            {'feerates': (7500, 7500, 7500, 7500)}]

    l1, l2, l3 = node_factory.line_graph(3, opts=opts, wait_for_announce=True)

    amt = 12300000
    inv = l3.rpc.invoice(amt, 'test_deadline_reconnect', 'desc')

    # same route setup used for test_fulfilled_htlc_deadline_no_force_close
    route = [{'amount_msat': amt + 1 + amt * 10 // 1000000,
              'id': l2.info['id'],
              'delay': 16,
              'channel': first_scid(l1, l2)},
             {'amount_msat': amt,
              'id': l3.info['id'],
              'delay': 10,
              'channel': first_scid(l2, l3)}]
    l1.rpc.sendpay(route, inv['payment_hash'],
                   payment_secret=inv['payment_secret'])

    # l3 fulfills; preimage reaches l2.  l2 transitions the incoming HTLC to
    # SENT_REMOVE_HTLC and tells channeld to send update_fulfill_htlc.  The
    # dev_disconnect (-WIRE_UPDATE_FULFILL_HTLC) fires before the message is
    # sent, killing the connection.  Under Valgrind, channeld can also advance
    # the state to SENT_REMOVE_COMMIT by calling channel_sending_commit()
    # (optimistically reporting the state to lightningd) before the write fd
    # is fully sabotaged.  Both states are safe: the preimage is persisted.
    l2.daemon.wait_for_log(r'chan#1: Peer transient failure in CHANNELD_NORMAL')

    htlc = only_one(only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['htlcs'])
    assert htlc['state'] in ('SENT_REMOVE_HTLC', 'SENT_REMOVE_COMMIT'), \
        f"Expected SENT_REMOVE_HTLC or SENT_REMOVE_COMMIT, got {htlc['state']}"
    cltv_expiry = htlc['expiry']

    # Mine to l2's incoming-HTLC deadline. l2 should NOT force-close.
    # The preimage is safe and channeld will retransmit on reconnect.
    deadline = cltv_expiry - (6 + 1) // 2
    current_height = bitcoind.rpc.getblockcount()
    blocks_to_deadline = deadline - current_height
    assert blocks_to_deadline >= 1, \
        f"No room before deadline: deadline={deadline}, height={current_height}"
    bitcoind.generate_block(blocks_to_deadline)
    sync_blockheight(bitcoind, [l1, l2])

    l2.daemon.wait_for_log(r'but removal already in progress')
    assert not l2.daemon.is_in_log(
        r'Fulfilled HTLC 0 SENT_REMOVE_(HTLC|COMMIT) cltv .* hit deadline[^,]')

    # Reconnect l2 -> l1 now: channeld will do channel_reestablish and then
    # call send_fail_or_fulfill() for the SENT_REMOVE_HTLC, retransmitting
    # update_fulfill_htlc upstream. Payment should complete.
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)

    fut = executor.submit(l1.rpc.waitsendpay, inv['payment_hash'])
    fut.result(TIMEOUT)

    # Both nodes should stay in CHANNELD_NORMAL (no force-close occurred).
    wait_for(lambda: only_one(
        l1.rpc.listpeerchannels(l2.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL')
    wait_for(lambda: only_one(
        l2.rpc.listpeerchannels(l1.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL')

    # The HTLC must be gone from l2's view (fully settled).
    wait_for(lambda: only_one(
        l2.rpc.listpeerchannels(l1.info['id'])['channels'])['htlcs'] == [])


def test_closing_tx_valid(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, opts={'may_reconnect': True,
                                              'dev-no-reconnect': None})

    # First, mutual close.
    close = l1.rpc.close(l2.info['id'])

    wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 1)
    assert only_one(bitcoind.rpc.getrawmempool()) == only_one(close['txids'])
    assert bitcoind.rpc.getrawtransaction(only_one(close['txids'])) == only_one(close['txs'])
    bitcoind.generate_block(1)
    # Change output and the closed channel output.
    wait_for(lambda: [o['status'] for o in l1.rpc.listfunds()['outputs']] == ['confirmed'] * 2)

    # Now, unilateral close.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.rpc.fundchannel(l2.info['id'], 10**6)
    bitcoind.generate_block(1, wait_for_mempool=1)

    l1.rpc.disconnect(l2.info['id'], force=True)
    close = l1.rpc.close(l2.info['id'], 1)

    wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 1)
    assert only_one(bitcoind.rpc.getrawmempool()) == only_one(close['txids'])
    assert bitcoind.rpc.getrawtransaction(only_one(close['txids'])) == only_one(close['txs'])


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd does not provide feerates on regtest')
def test_closing_minfee(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, opts={'feerates': None})

    l1.rpc.xpay(l2.rpc.invoice(10000000, 'test', 'test')['bolt11'])

    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    txid = only_one(l1.rpc.close(l2.info['id'])['txids'])
    bitcoind.generate_block(1, wait_for_mempool=txid)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors not supportd')
def test_closing_fee_rounding_at_ceiling(node_factory, bitcoind):
    """A close pinned at the fee ceiling stays a mutual close.

    With every estimate at the floor, the opener's closing fee range is
    a single value.  Each output is rounded down to whole satoshis, so
    the msat remainders end up in the fee and the transaction pays one
    satoshi more than the agreed fee.  lightningd must still accept it
    rather than fall back to broadcasting the commitment.
    """
    l1, l2 = node_factory.line_graph(2, opts={'feerates': (253, 253, 253, 253)})
    chan = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])
    funding = int(Millisatoshi(chan['total_msat']).to_satoshi())

    # Leave remainders which sum to exactly 1000msat: l1 keeps ...999msat,
    # l2 gets ...001msat.  Rounding both down costs one satoshi of fee.
    l1.pay(l2, 100000001)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    fee = closing_fee(253, 2)
    res = l1.rpc.close(l2.info['id'])
    assert res['type'] == 'mutual'
    tx = bitcoind.rpc.decoderawtransaction(only_one(res['txs']))

    # A closing transaction, not the commitment.
    assert len(tx['vout']) == 2
    assert tx['locktime'] == 0

    # The agreed fee plus the rounded-off remainders.
    paid = funding - sum(int(round(o['value'] * 10**8)) for o in tx['vout'])
    assert paid == fee + 1
    billboard = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
    assert billboard == ['CLOSINGD_SIGEXCHANGE:We agreed on a closing fee of {} satoshi for tx:{}'.format(fee, tx['txid'])]

    bitcoind.generate_block(1, wait_for_mempool=tx['txid'])
    wait_for(lambda: 'ONCHAIN:Tracking mutual close transaction' in only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status'])
    assert tx['txid'] in [o['txid'] for o in l1.rpc.listfunds()['outputs']]
    assert tx['txid'] in [o['txid'] for o in l2.rpc.listfunds()['outputs']]


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors not supportd')
def test_closing_feerange_below_estimates(node_factory, bitcoind):
    """A close with a feerange below the estimate floor stays a mutual close.

    closingd negotiates within the feerange given to `close`, but
    lightningd checked the agreed fee against the floor derived from its
    fee estimates.  With estimates above the range, the agreed fee was
    rejected as too low and the commitment was broadcast instead.
    """
    l1, l2 = node_factory.line_graph(2, opts={'feerates': (253, 253, 253, 253),
                                              'may_reconnect': True})
    l1.pay(l2, 100000000)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # l1's estimate floor becomes 1000perkw, well above the range.
    l1.force_feerates(2000)
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    fee = closing_fee(253, 2)
    res = l1.rpc.close(l2.info['id'], feerange=['253perkw', '253perkw'])
    assert res['type'] == 'mutual'
    tx = bitcoind.rpc.decoderawtransaction(only_one(res['txs']))

    # A closing transaction at the agreed fee, not the commitment.
    assert len(tx['vout']) == 2
    assert tx['locktime'] == 0
    billboard = only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
    assert 'CLOSINGD_SIGEXCHANGE:We agreed on a closing fee of {} satoshi for tx:{}'.format(fee, tx['txid']) in billboard

    bitcoind.generate_block(1, wait_for_mempool=tx['txid'])
    wait_for(lambda: 'ONCHAIN:Tracking mutual close transaction' in only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status'])
    assert tx['txid'] in [o['txid'] for o in l1.rpc.listfunds()['outputs']]
    assert tx['txid'] in [o['txid'] for o in l2.rpc.listfunds()['outputs']]


def test_closing_rejected_fee_fails_negotiation(node_factory, bitcoind):
    """A closing fee lightningd rejects ends the negotiation.

    closingd only learns the txid from lightningd's reply, never the
    verdict, so it agrees to a rejected offer and lightningd broadcasts
    the commitment as if it were the mutual close.  The known reasons for
    a rejection are fixed, so --dev-reject-closing-fee forces one.
    """
    l1, l2 = node_factory.line_graph(2, opts=[{}, {'dev-reject-closing-fee': None}])
    l1.pay(l2, 100000000)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # l2 refuses l1's offer, so nobody completes the negotiation and l1
    # closes unilaterally when its timeout expires.
    res = l1.rpc.close(l2.info['id'], unilateraltimeout=10)
    assert res['type'] == 'unilateral'
    assert not l2.daemon.is_in_log('We agreed on a closing fee')
    l2.daemon.wait_for_log('outside our fee limits')

    # The only transaction on the wire is that unilateral close.
    txid = only_one(res['txids'])
    wait_for(lambda: bitcoind.rpc.getrawmempool() == [txid])


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors not supportd')
def test_peer_anchor_push(node_factory, bitcoind, executor, chainparams):
    """Test that we use anchor on peer's commit to CPFP tx"""
    l1, l2, l3 = node_factory.line_graph(3, opts=[{},
                                                  {'min-emergency-msat': 546000,
                                                   'dev-warn-on-overgrind': None,
                                                   'broken_log': 'overgrind: short signature length'},
                                                  {'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC'],
                                                   'dev-warn-on-overgrind': None,
                                                   'broken_log': 'overgrind: short signature length'}],
                                         wait_for_announce=True)

    # We splinter l2's funds so it's forced to use more than one UTXO to push.
    fundsats = int(Millisatoshi(only_one(l2.rpc.listfunds()['outputs'])['amount_msat']).to_satoshi())
    OUTPUT_SAT = 10000
    NUM_OUTPUTS = 10
    psbt = l2.rpc.fundpsbt("all", "1000perkw", 1000)['psbt']
    # Pay 5k sats in fees.
    psbt = l2.rpc.addpsbtoutput(fundsats - OUTPUT_SAT * NUM_OUTPUTS - 5000, psbt, destination=l3.rpc.newaddr()['p2tr'])['psbt']
    for _ in range(NUM_OUTPUTS):
        psbt = l2.rpc.addpsbtoutput(OUTPUT_SAT, psbt)['psbt']
    l2.rpc.sendpsbt(l2.rpc.signpsbt(psbt)['signed_psbt'])
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1, l2])

    # Make sure all amounts are below OUTPUT_SAT sats!
    assert [x for x in l2.rpc.listfunds()['outputs'] if x['amount_msat'] > Millisatoshi(str(OUTPUT_SAT) + "sat")] == []

    # Get HTLC stuck, so l2 has reason to push commitment tx.
    amt = 100_000_000
    sticky_inv = l3.rpc.invoice(amt, 'sticky', 'sticky')
    route = l1.single_route(l3.info['id'], amt)
    l1.rpc.sendpay(route, sticky_inv['payment_hash'], payment_secret=sticky_inv['payment_secret'])
    l3.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')

    # Make sure HTLC expiry is what we expect!
    l2.daemon.wait_for_log('Adding HTLC 0 amount=100000000msat cltv=119 gave CHANNEL_ERR_ADD_OK')

    # l3 drops to chain, but make sure it doesn't CPFP its own anchor.
    wait_for(lambda: only_one(l3.rpc.listpeerchannels(l2.info['id'])['channels'])['htlcs'] != [])
    closetx = l3.rpc.dev_sign_last_tx(l2.info['id'])['tx']
    l3.stop()
    # We don't care about l1 any more, either
    l1.stop()

    # We put l3's tx in the mempool, but won't mine it.
    bitcoind.rpc.sendrawtransaction(closetx)

    # We aim for feerate ~3750, so this won't mine l3's unilateral close.
    # HTLC's going to time out at block 120 (we give one block grace)
    for block in range(110, 120):
        bitcoind.generate_block(1, needfeerate=5000)
        assert bitcoind.rpc.getblockcount() == block
        sync_blockheight(bitcoind, [l2])
    assert only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL'

    # Drops to chain
    bitcoind.generate_block(1, needfeerate=5000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'AWAITING_UNILATERAL')

    # But, l3's tx already there, and identical feerate will not RBF.
    l2.daemon.wait_for_log("rejecting replacement")
    wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 2)

    # As blocks pass, we will use anchor to boost l3's tx.
    for block, feerate in zip(range(120, 124), (12000, 13000, 14000, 15000)):
        l2.daemon.wait_for_log(fr"Worth fee [0-9]*sat for remote commit tx to get 100000000msat at block 125 \(\+{125 - block}\) at feerate {feerate}perkw")
        l2.daemon.wait_for_log("sendrawtx exit 0")
        # Check feerate for entire package (commitment tx + anchor) is ~ correct
        details = bitcoind.rpc.getrawmempool(True).values()
        print(f"mempool = {details}")
        total_weight = sum([d['weight'] for d in details])
        total_fees = sum([float(d['fees']['base']) * 100_000_000 for d in details])
        total_feerate_perkw = total_fees / total_weight * 1000
        check_feerate([l3, l2], total_feerate_perkw, feerate)
        bitcoind.generate_block(1, needfeerate=16000)
        sync_blockheight(bitcoind, [l2])
        assert len(bitcoind.rpc.getrawmempool()) == 2

    # Feerate tops out at +1, so this is the same.  This time we mine it!
    l2.daemon.wait_for_log(fr"Worth fee [0-9]*sat for remote commit tx to get 100000000msat at block 125 \(\+1\) at feerate 15000perkw")
    l2.daemon.wait_for_log("sendrawtx exit 0")

    bitcoind.generate_block(1, needfeerate=15000)

    assert bitcoind.rpc.getrawmempool() == []
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'ONCHAIN')


def test_closing_cpfp(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, opts={'min-emergency-msat': '2500sat'})

    # We want to ignore l1's change output
    change = only_one(l1.rpc.listfunds()['outputs'])

    # Make sure both sides have some output
    l1.rpc.xpay(l2.rpc.invoice(10000000, 'test', 'test')['bolt11'])

    # Mutual close
    close_txid = only_one(l1.rpc.close(l2.info['id'])['txids'])

    l1out = only_one([o for o in l1.rpc.listfunds()['outputs'] if o != change])
    assert l1out['txid'] == close_txid
    l1.rpc.withdraw(l1.rpc.newaddr('bech32')['bech32'], 'all', '20000perkb', minconf=0, utxos=["{}:{}".format(l1out['txid'], l1out['output'])])

    # l2 should be able to do this too!
    l2out = only_one(l2.rpc.listfunds()['outputs'])
    assert l2out['txid'] == close_txid
    l2.rpc.withdraw(l2.rpc.newaddr('bech32')['bech32'], 'all', '20000perkb', minconf=0, utxos=["{}:{}".format(l2out['txid'], l2out['output'])])

    # There should be *three* transactions in mempool now!
    bitcoind.generate_block(1, wait_for_mempool=3)

    # They should now see a single additional output each
    sync_blockheight(bitcoind, [l1, l2])
    assert len(l1.rpc.listfunds()['outputs']) == 2

# ---------------------------------------------------------------------------
# option_simple_close (BOLT #2 closing_complete/closing_sig)
#
# OPT_SIMPLE_CLOSE (bit 60) is opt-in via --experimental-simple-close.
# ---------------------------------------------------------------------------


def test_simple_close_basic(node_factory, bitcoind, chainparams):
    """Happy path: both nodes negotiate option_simple_close, fund a channel,
    make a payment, then close cooperatively.  Each side independently builds
    and broadcasts its own closing tx; both spend the funding output so only
    one can confirm."""
    opts = {'experimental-simple-close': None}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1.pay(l2, 200000000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    l1.rpc.close(l2.info['id'])

    # Verify the simpleclosed daemon (not legacy closingd) handled the exchange.
    l1.daemon.wait_for_log('Simple close starting')
    l2.daemon.wait_for_log('Simple close starting')

    # Each node builds its own closing tx; both spend the same funding output so
    # only one can be in the mempool at a time (the other is rejected as an
    # insufficient-fee RBF replacement at equal feerate).
    # Mine one block: the winner confirms, the loser is evicted.
    bitcoind.generate_block(1, wait_for_mempool=1)
    confirmed_txid = bitcoind.rpc.getblock(
        bitcoind.rpc.getbestblockhash())['tx'][1]

    # Both nodes must claim their output from whichever tx won.
    wait_for(lambda: confirmed_txid in
             {o['txid'] for o in l1.rpc.listfunds()['outputs']})
    wait_for(lambda: confirmed_txid in
             {o['txid'] for o in l2.rpc.listfunds()['outputs']})


def test_simple_close_msat_balances(node_factory, bitcoind, executor):
    """Both balances have a sub-satoshi remainder: each side rounds the other's
    balance down too, so both closing transactions verify."""
    opts = {'experimental-simple-close': None}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1.pay(l2, 123456789)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    executor.submit(l1.rpc.close, l2.info['id'])

    for n in (l1, l2):
        n.daemon.wait_for_log(r'Simple close: stored our tx|Bad closer_and_closee_outputs sig')
        assert n.daemon.is_in_log('Simple close: stored our tx')
        assert not n.daemon.is_in_log('Bad closer_and_closee_outputs sig')

    bitcoind.generate_block(1, wait_for_mempool=1)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'ONCHAIN')


def test_simple_close_msat_balances_no_delay(node_factory, bitcoind, executor):
    """Equal feerates with sub-satoshi balances: both txs pay the same real
    fee, so neither side holds its tx back for an hour."""
    opts = {'experimental-simple-close': None}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1.pay(l2, 123456789)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    executor.submit(l1.rpc.close, l2.info['id'])
    for n in (l1, l2):
        n.daemon.wait_for_log('Simple close: stored our tx')

    bitcoind.generate_block(1, wait_for_mempool=1)
    for n in (l1, l2):
        wait_for(lambda: only_one(n.rpc.listpeerchannels()['channels'])['state'] == 'ONCHAIN')
        assert not n.daemon.is_in_log('requesting delayed broadcast')


def test_simple_close_closer_pays_fee(node_factory, bitcoind):
    """The closing node (the closer) pays the on-chain fee; the closee gets
    its exact channel balance as an output with no deduction."""
    opts = {'experimental-simple-close': None, 'feerates': (3750, 3750, 3750, 3750, 3750)}
    l1, l2 = node_factory.line_graph(2, opts=opts)
    chan = l1.get_channel_scid(l2)

    l1.pay(l2, 200000000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # Sample both balances (in sat) before close.
    l2_bal = only_one(
        l2.rpc.listpeerchannels(l1.info['id'])['channels'])['to_us_msat'] // 1000
    l1_bal = only_one(
        l1.rpc.listpeerchannels(l2.info['id'])['channels'])['to_us_msat'] // 1000

    # l1 initiates: l1 is the closer and bears the fee.
    l1.rpc.close(chan)
    l1.daemon.wait_for_log('Simple close starting')

    # SIMPLE_CLOSE_WEIGHT = 900 wu (defined in simpleclosed.c).
    expected_fee = 3750 * 900 // 1000  # = 3375 sat

    # Only one of the two conflicting closing txs can be in the mempool at a time.
    wait_for(lambda: bitcoind.rpc.getmempoolinfo()['size'] == 1)

    # Inspect whichever tx won the race.  The invariant: one output equals the
    # closee's exact balance (no fee deducted) and the other equals the closer's
    # balance minus the fee.  Either (l1-closer, l2-closee) or the reverse is fine.
    txid = only_one(bitcoind.rpc.getrawmempool())
    tx = bitcoind.rpc.getrawtransaction(txid, True)
    # Elements adds an explicit fee vout (scriptPubKey.type == 'fee'); filter it out.
    real_vouts = [v for v in tx['vout'] if v['scriptPubKey'].get('type') != 'fee']
    out_sats = sorted(int(round(v['value'] * 10**8)) for v in real_vouts)
    assert len(out_sats) == 2, f"Expected 2 outputs in closing tx, got {out_sats}"

    if l2_bal in out_sats:
        # l1 was the closer in this tx: l2 (closee) gets exact balance.
        l1_out = [s for s in out_sats if s != l2_bal][0]
        assert l1_out == l1_bal - expected_fee, \
            f"l1 closer output {l1_out} sat != {l1_bal} - {expected_fee} = {l1_bal - expected_fee}"
    elif l1_bal in out_sats:
        # l2 was the closer in this tx: l1 (closee) gets exact balance.
        l2_out = [s for s in out_sats if s != l1_bal][0]
        assert l2_out == l2_bal - expected_fee, \
            f"l2 closer output {l2_out} sat != {l2_bal} - {expected_fee} = {l2_bal - expected_fee}"
    else:
        raise AssertionError(
            f"Neither l1_bal ({l1_bal} sat) nor l2_bal ({l2_bal} sat) "
            f"found as a full (undeducted) output in closing tx; outputs={out_sats}"
        )


def test_simple_close_dust_output_omitted(node_factory, bitcoind):
    """When the closee's output would be below the dust limit it must be
    omitted from the closing tx (closer_output_only TLV variant)."""
    opts = {'experimental-simple-close': None, 'feerates': (3750, 3750, 3750, 3750, 3750)}
    l1, l2 = node_factory.line_graph(2, opts=opts)
    chan = l1.get_channel_scid(l2)

    # Give l2 a balance well below the default 546-sat dust limit.
    l1.pay(l2, 400000)   # 400000 msat = 400 sat
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    l2_bal = only_one(
        l2.rpc.listpeerchannels(l1.info['id'])['channels'])['to_us_msat'] // 1000
    assert l2_bal < 546, f"l2 balance {l2_bal} sat must be below dust limit for this test"

    # l1 is the non-lesser side (l1 >> l2), so it sends closer_output_only
    # because the closee (l2) is dust; l2 as closer also has a dust-sized output
    # after subtracting the fee (400 sat balance, fee 3375 sat → capped at 400 sat).
    l1.rpc.close(chan)
    l1.daemon.wait_for_log('Simple close starting')

    wait_for(lambda: bitcoind.rpc.getmempoolinfo()['size'] >= 1)

    # Every closing tx in the mempool must have exactly 1 output: the dust
    # output is omitted in all variants.  Elements appends an explicit fee
    # output (scriptPubKey type 'fee') which must not be counted here.
    # Both sides broadcast conflicting closer txs, and l1's higher-fee tx
    # can RBF-replace l2's between our getrawmempool() snapshot and the
    # getrawtransaction() call (bitcoind error -5), so retry with a fresh
    # snapshot until we see a consistent one.
    def closing_txs_have_single_output():
        try:
            for txid in bitcoind.rpc.getrawmempool():
                tx = bitcoind.rpc.getrawtransaction(txid, True)
                real_vouts = [v for v in tx['vout'] if v['scriptPubKey'].get('type') != 'fee']
                assert len(real_vouts) == 1, \
                    f"tx {txid} has {len(tx['vout'])} outputs; expected 1 (dust omitted)"
        except bitcoin.rpc.InvalidAddressOrKeyError:
            return False
        return True

    wait_for(closing_txs_have_single_output)


def test_simple_close_restart(node_factory, bitcoind):
    """After a clean restart in CLOSINGD_COMPLETE the stored mutual close tx
    must be rebroadcast via resend_closing_transactions, not a commitment tx.
    This exercises channel_set_last_tx + wallet_channel_save: if the mutual
    close tx is not persisted, the node would rebroadcast the commitment tx
    (unilateral close) instead and the channel would not resolve as MUTUAL_CLOSE."""
    opts = {'experimental-simple-close': None, 'may_reconnect': True}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1.pay(l2, 200000000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    l1.rpc.close(l2.info['id'])

    # Wait until l1 has stored the mutual close tx in the database.
    l1.daemon.wait_for_log('Simple close: stored')

    # Both sides must reach CLOSINGD_COMPLETE before we restart.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_COMPLETE')

    # Stop l1; the mutual close tx must have been persisted via
    # channel_set_last_tx + wallet_channel_save.
    l1.stop()

    # Restart l1. resend_closing_transactions calls drop_to_chain which calls
    # sign_and_send_last using the stored channel->last_tx (the mutual close tx).
    l1.start()
    # Both L1 and L2 broadcast conflicting txs (each node's closer tx).
    # Whichever broadcasts second gets exit 26 (mempool conflict).  After
    # restart L1 will attempt to rebroadcast, possibly getting 26 again if its
    # tx was already in the mempool. Any sendrawtx call proves the tx was
    # reloaded from the DB and the broadcast was attempted.
    l1.daemon.wait_for_log('sendrawtx exit')

    # Mine the winner; both mutual close txs conflict on the funding input so
    # only one confirms.
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1, l2])

    # The channel must resolve as a MUTUAL close — not as a unilateral close,
    # which would happen if l1 had rebroadcast the commitment tx instead.
    l1.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')
    l2.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')

    # Both nodes must see their output from the confirmed closing tx.
    confirmed_txid = bitcoind.rpc.getblock(bitcoind.rpc.getbestblockhash())['tx'][1]
    wait_for(lambda: confirmed_txid in {o['txid'] for o in l1.rpc.listfunds()['outputs']})
    wait_for(lambda: confirmed_txid in {o['txid'] for o in l2.rpc.listfunds()['outputs']})


def test_simple_close_closee_path(node_factory, bitcoind):
    """Each node acts as both closer and closee simultaneously.  Verify that
    handle_simpleclosed_closee_broadcast runs on both nodes (confirmed by the
    'broadcast their tx' log), and that its own closing tx is persisted.  Both
    nodes must claim their output from whichever tx wins the race."""
    opts = {'experimental-simple-close': None}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1.pay(l2, 200000000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    l1.rpc.close(l2.info['id'])

    # Each node stores its own tx and broadcasts the peer's, in either order.
    l1.daemon.wait_for_logs(['Simple close: stored our tx',
                             'Simple close: broadcast their tx'])
    l2.daemon.wait_for_logs(['Simple close: stored our tx',
                             'Simple close: broadcast their tx'])

    # One of the two conflicting txs confirms; both nodes must see their output.
    bitcoind.generate_block(1, wait_for_mempool=1)
    confirmed_txid = bitcoind.rpc.getblock(bitcoind.rpc.getbestblockhash())['tx'][1]

    sync_blockheight(bitcoind, [l1, l2])
    wait_for(lambda: confirmed_txid in {o['txid'] for o in l1.rpc.listfunds()['outputs']})
    wait_for(lambda: confirmed_txid in {o['txid'] for o in l2.rpc.listfunds()['outputs']})


def test_simple_close_closee_only(node_factory, bitcoind, executor):
    """l1 doesn't get the signature for its own close, but DOES NOT persist the peer's tx."""
    # l2 has low fees, so txs are different.  The urgent rate only raises
    # l2's update_fee ceiling: without anchors (liquid) l1 sends ~11000.
    opts = [{'experimental-simple-close': None},
            {'experimental-simple-close': None,
             'feerates': (2000, 1010, 1010, 1010, 1010),
             'disconnect': ['-WIRE_CLOSING_SIG']}]
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1.pay(l2, 200000000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # Get last tx now.
    last_tx = only_one(l1.db_query("SELECT last_tx FROM channels;"))['last_tx']

    # This won't exit yet.
    executor.submit(l1.rpc.close, l2.info['id'])
    l2.daemon.wait_for_log('dev_disconnect: -WIRE_CLOSING_SIG')

    l1.daemon.wait_for_log('Simple close: broadcast their tx')
    time.sleep(1)
    assert not l1.daemon.is_in_log('Simple close: stored our tx')

    # We do NOT update last_tx to their tx.
    l1.stop()
    assert only_one(l1.db_query("SELECT last_tx FROM channels;"))['last_tx'] == last_tx


def test_simple_close_delay_broadcast(node_factory, bitcoind, executor):
    """When the closer has less output AND proposes a lower fee than the peer,
    it must log a 1-hour delay and let the peer's higher-fee tx get mined first.
    The peer (l2) has the reversed conditions and must NOT delay.

    We verify the delay via the log message only — we cannot wait an hour."""
    # feerates[3] (100-block ECONOMICAL target) drives BOTH mutual_close_feerate
    # AND the anchor commitment feerate used during channel open.  The anchor
    # path clamps to a floor of 1250 sat/kw, and l2 enforces a minimum of
    # feerates[3]//2 = 7500//2 = 3750 sat/kw on the proposed commitment rate.
    # So l1 needs feerates[3] >= 3750 to pass l2's open-channel check, yet
    # still be strictly lower than l2's 7500 to trigger the delay heuristic.
    # Setting per-node feerates at startup avoids smoothing: the first poll
    # copies raw values directly with no exponential smoothing applied.
    l1_opts = {'experimental-simple-close': None,
               'feerates': (7500, 7500, 7500, 3750)}
    l2_opts = {'experimental-simple-close': None,
               'feerates': (7500, 7500, 7500, 7500)}
    l1, l2 = node_factory.line_graph(2, opts=[l1_opts, l2_opts])

    # Pay 600 000 sat l1 → l2: afterwards l1 ≈ 400 000 sat, l2 ≈ 600 000 sat.
    l1.pay(l2, 600_000_000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # l1's close RPC returns as soon as the mutual-close tx is stored, even
    # though the broadcast itself is delayed 1 hour.  Run it in a thread so
    # the test can proceed without blocking.
    fut = executor.submit(l1.rpc.close, l2.info['id'])

    # l1 as closer: closer_amount < remote_sat (l2 has more)
    # AND sent_fee (≈3750*weight/1000) < their_fee (≈7500*weight/1000) → delay.
    l1.daemon.wait_for_log('Simple close: delaying broadcast by 1 hour')

    # l2 as closee: no delay expected.
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state']
             == 'CLOSINGD_COMPLETE')
    assert not l2.daemon.is_in_log('Simple close: delaying broadcast')

    # l2 broadcasts immediately; wait until its tx is actually in the mempool
    # before mining.  The 'Broadcasting txid' log only means CLN *called*
    # sendrawtransaction, not that bitcoind accepted the tx: mining on the log
    # alone can produce an empty block under rpcproxy timing, leaving the
    # funding output unspent so MUTUAL_CLOSE never resolves.  generate_block's
    # wait_for_mempool polls until the tx appears, so it can't miss it.
    l2.daemon.wait_for_log('Broadcasting txid')
    bitcoind.generate_block(1, wait_for_mempool=1)
    l1.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')
    l2.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')
    fut.result(timeout=10)


def test_simple_close_no_feature_fallback(node_factory, bitcoind, chainparams):
    """Without option_simple_close the nodes must fall back to legacy closingd
    (iterative closing_signed fee negotiation) and produce a single mutually-
    agreed closing tx."""
    l1, l2 = node_factory.line_graph(2)
    chan = l1.get_channel_scid(l2)
    fee = closing_fee(3750, 2) if not chainparams['elements'] else 4278

    l1.pay(l2, 200000000)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    l1.rpc.close(chan)

    # Legacy mutual close: both sides agree on one tx, not two.
    wait_for(lambda: bitcoind.rpc.getmempoolinfo()['size'] == 1)

    closetxid = only_one(bitcoind.rpc.getrawmempool(False))
    billboard = only_one(
        l1.rpc.listpeerchannels(l2.info['id'])['channels'])['status']
    assert billboard == [
        'CLOSINGD_SIGEXCHANGE:We agreed on a closing fee of '
        '{} satoshi for tx:{}'.format(fee, closetxid),
    ]

    # No simpleclosed daemon should have been started.
    assert not l1.daemon.is_in_log('Simple close starting')


@pytest.mark.skip("Solely to generate the blockchain and test dbs, before we fixed output p2pkh watching")
def test_onchain_p2tr_missed_txs(node_factory, bitcoind):
    """Creates a blockchain and two nodes which have missed their p2wpkh close outputs: l1 is in state CLOSING_COMPLETE at block 103, so the close is not yet onchain, and l2 is in state CLOSED at block 203, so the close is long-gone."""
    l1, l2, l3 = node_factory.line_graph(3, opts=[{'may_reconnect': True},
                                                  {'may_reconnect': True,
                                                   'dev-force-features': "-27"},
                                                  {'may_reconnect': True}])

    assert len(l1.rpc.listfunds()['outputs']) == 1
    assert len(l2.rpc.listfunds()['outputs']) == 1

    l1.restart()
    l1.rpc.close(l2.info['id'])
    l2.restart()
    l2.rpc.close(l3.info['id'])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CLOSINGD_COMPLETE')
    l1.stop()

    print(f"L1's blockheight = {bitcoind.rpc.getblockcount()}")
    bitcoind.generate_block(100, wait_for_mempool=2)
    wait_for(lambda: l2.rpc.listpeerchannels()['channels'] == [])

    print(bitcoind.save_blocks())
    # Grab it from the logs.
    assert False
    # This one will also have emergency change if anchors
    if 'anchors/even' in only_one(l1.rpc.listpeerchannels()['channels'])['channel_type']['names']:
        assert len(l2.rpc.listfunds()['outputs']) == 2
    else:
        assert len(l2.rpc.listfunds()['outputs']) == 1


@unittest.skipIf(TEST_NETWORK == 'liquid-regtest', "Uses regtest addresses")
def test_closing_no_anysegwit_retry(node_factory, bitcoind):
    """Sure, we reject the first time, but let them try again!"""
    # L2 says "no option_shutdown_anysegwit"
    l1, l2 = node_factory.line_graph(2, opts=[{'may_reconnect': True},
                                              {'may_reconnect': True,
                                               'dev-force-features': -27}])

    with pytest.raises(RpcError, match=r'Peer does not allow v1\+ shutdown addresses'):
        l1.rpc.close(l2.info['id'], destination='bcrt1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k0ylj56')

    oldaddr = l1.rpc.newaddr('bech32')['bech32']
    l1.rpc.close(l2.info['id'], destination=oldaddr)


def test_closing_ignore_fee_limits(node_factory, bitcoind, executor):
    """Don't use ignore-fee-limits on mutual close: LDK takes us to the cleaners if we do!"""
    l1, l2 = node_factory.line_graph(2, opts=[{'may_reconnect': True,
                                               'ignore-fee-limits': True},
                                              {'may_reconnect': True}])

    # l2's feerates go up.  A lot!
    l2.set_feerates((100000, 100000, 100000, 100000))
    l2.restart()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # This fails to negotiate.
    executor.submit(l1.rpc.close, l2.info['id'])
    l1.daemon.wait_for_log("Unable to agree on a feerate.")


@pytest.mark.parametrize("anchors", [False, True])
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors not supportd')
def test_anchorspend_using_to_remote(node_factory, bitcoind, anchors):
    """Make sure we can use `to_remote` output of previous close to spend anchor"""
    # Try with old output from both anchor and non-anchor channel.

    # We want l2 to process the WIRE_UPDATE_FULFILL_HTLC, so l4 drops
    # on WIRE_REVOKE_AND_ACK after that.
    l4_opts = {'disconnect': ['-WIRE_REVOKE_AND_ACK*2']}
    if anchors is False:
        l4_opts['dev-force-features'] = "-23"

    l1, l2, l3, l4 = node_factory.get_nodes(4, opts=[{},
                                                     {},
                                                     {'disconnect': ['-WIRE_UPDATE_FULFILL_HTLC']},
                                                     l4_opts])

    # Give l2 some funds, from a to-remote output.  It will have to spend
    # this to use anchor.
    node_factory.join_nodes([l4, l2])

    # l4 disconnects after receiving fulfill.  It then unilaterally
    # closes, l2 gets to-remote with its output.
    l4.rpc.xpay(l2.rpc.invoice(100000000, 'test', 'test')['bolt11'])
    wait_for(lambda: only_one(l4.rpc.listpeerchannels()['channels'])['htlcs'] != [])

    wait_for(lambda: only_one(l4.rpc.listpeers()['peers'])['connected'] is False)
    close = l4.rpc.close(l2.info['id'], 1)
    bitcoind.generate_block(1, wait_for_mempool=only_one(close['txids']))
    wait_for(lambda: len(l2.rpc.listfunds()['outputs']) == 1)
    # Don't need l4 any more
    l4.stop()

    for n in (l1, l2, l3):
        wait_for(lambda: n.rpc.listchannels() == {'channels': []})

    # Now l1->l2<-l3 but push funds to l2 so it can forward.
    node_factory.join_nodes([l1, l2])
    node_factory.join_nodes([l3, l2])

    # Make sure everyone knows about everyone else!
    bitcoind.generate_block(5)
    for n in (l1, l2, l3):
        wait_for(lambda: len(n.rpc.listchannels()['channels']) == 4)

    l3.rpc.xpay(l2.rpc.invoice(200000000, 'test2', 'test2')['bolt11'])
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['htlcs'] == [])

    # Get HTLC stuck, so l2 has reason to push commitment tx.
    amt = 100_000_000
    sticky_inv = l3.rpc.invoice(amt, 'sticky', 'sticky')
    route = l1.single_route(l3.info['id'], amt)
    l1.rpc.sendpay(route, sticky_inv['payment_hash'], payment_secret=sticky_inv['payment_secret'])
    l3.daemon.wait_for_log('dev_disconnect: -WIRE_UPDATE_FULFILL_HTLC')

    # Give l2 a sense of urgency, by ensuring there's an HTLC in-channel
    # when it needs to go onchain.
    # Make sure HTLC expiry is what we expect!
    l2.daemon.wait_for_log('Adding HTLC 0 amount=100000000msat cltv=123 gave CHANNEL_ERR_ADD_OK')

    # Kill l1 and l3, we just care about l2.
    l3.stop()
    l1.stop()

    for block in range(112, 123):
        bitcoind.generate_block(1)
        sync_blockheight(bitcoind, [l2])

    # Drops to chain
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'AWAITING_UNILATERAL')

    # Spends anchor.
    # HSMd notes that it has to sign a unilateral close output:
    l2.daemon.wait_for_logs(['Anchorspend for local commit tx',
                             'hsmd: Unilateral close output, deriving secrets'])

    bitcoind.generate_block(1, wait_for_mempool=2)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors not supported')
def test_anchorspend_ignores_immature_coinbase(node_factory, bitcoind, executor):
    """Fee rescue must not select an immature coinbase: spending one is
    consensus-invalid, so the resulting anchor spend would be rejected."""
    # l1 stops responding once it has the fulfill, so l2 has to go onchain
    # to claim before the incoming HTLC expires.
    l1, l2 = node_factory.get_nodes(2,
                                    opts=[{'disconnect': ['-WIRE_REVOKE_AND_ACK*2'],
                                           'dev-no-reconnect': None,
                                           'feerates': (1000,) * 4},
                                          {'feerates': (1000,) * 4}])

    # l2's only wallet output is a block reward it just mined: immature, and
    # thus unspendable, for the next 100 blocks.
    coinbase_block = only_one(bitcoind.rpc.generatetoaddress(1, l2.rpc.newaddr('bech32')['bech32']))
    sync_blockheight(bitcoind, [l1, l2])
    coinbase_txid = bitcoind.rpc.getblock(coinbase_block)['tx'][0]
    assert only_one([o for o in l2.rpc.listfunds()['outputs']
                     if o['txid'] == coinbase_txid])['status'] == 'immature'

    # l1 funds the channel, so l2 acquires no other wallet output.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.fundchannel(l2, 1000000)

    inv = l2.rpc.invoice(200000000, 'stuck', 'stuck')
    executor.submit(l1.rpc.xpay, inv['bolt11'])
    l1.daemon.wait_for_log('dev_disconnect: -WIRE_REVOKE_AND_ACK')

    # Now make the commitment tx feerate inadequate, so the close needs a
    # wallet-funded boost, and mine until l2 hits the HTLC deadline.
    l2.set_feerates((7500,) * 4)
    for _ in range(20):
        bitcoind.generate_block(1)
        sync_blockheight(bitcoind, [l2])
        if only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'AWAITING_UNILATERAL':
            break
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()['channels'])['state'] == 'AWAITING_UNILATERAL')

    # The immature coinbase is the only candidate, so there is nothing to
    # boost with: l2 must say so rather than build an invalid rescue.
    l2.daemon.wait_for_log('No utxos to bump commit_tx')
    assert not l2.daemon.is_in_log('Creating anchor spend for local commit tx')

    # And it's still sitting there, unspent.
    assert only_one([o for o in l2.rpc.listfunds()['outputs']
                     if o['txid'] == coinbase_txid])['status'] == 'immature'


def test_onchain_reestablish_reply(node_factory, bitcoind, executor):
    l1, l2, l3 = node_factory.line_graph(3, opts={'may_reconnect': True,
                                                  'dev-no-reconnect': None})

    # Make l1 close unilaterally.
    l1.rpc.disconnect(l2.info['id'], force=True)
    l1.rpc.close(l2.info['id'], unilateraltimeout=1)

    # l2 doesn't know, reconnection should get REESTABLISH *then* error.
    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)

    # We should exchange messages
    l2.daemon.wait_for_logs(["peer_out WIRE_CHANNEL_REESTABLISH",
                             "peer_in WIRE_CHANNEL_REESTABLISH"])
    # It should be OK
    l2.daemon.wait_for_log("Reconnected, and reestablished.")

    # Then we get the error, close.
    l2.daemon.wait_for_log("peer_in WIRE_ERROR")
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['state'] == 'AWAITING_UNILATERAL')
    # Mine it now so we don't confuse the code below.
    bitcoind.generate_block(1, wait_for_mempool=1)

    # For l2->l2, try:
    # 1. are not in the initial state, and
    # 2. actually onchain.
    l2.rpc.xpay(l3.rpc.invoice(200000000, 'test', 'test')['bolt11'])

    # We block l3 from seeing close, so it will try to reestablish.
    def no_new_blocks(req):
        return {"error": {"code": -8, "message": "Block height out of range"}}
    l3.daemon.rpcproxy.mock_rpc('getblockhash', no_new_blocks)

    l2.rpc.disconnect(l3.info['id'], force=True)
    l2.rpc.close(l3.info['id'], unilateraltimeout=1)
    bitcoind.generate_block(1, wait_for_mempool=1)

    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'ONCHAIN')

    # l3 doesn't know, reconnection should get REESTABLISH *then* error.
    l3.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # We should exchange messages
    l3.daemon.wait_for_logs(["peer_out WIRE_CHANNEL_REESTABLISH",
                             "peer_in WIRE_CHANNEL_REESTABLISH"])
    # It should be OK
    l3.daemon.wait_for_log("Reconnected, and reestablished.")

    # Then we get the error, close.
    l3.daemon.wait_for_log("peer_in WIRE_ERROR")
    wait_for(lambda: only_one(l3.rpc.listpeerchannels(l2.info['id'])['channels'])['state'] == 'AWAITING_UNILATERAL')

    # If we're slow enough, l3 can get upset with the invalid
    # responses from bitcoind, so stop that now.
    l3.daemon.rpcproxy.mock_rpc('getblockhash', None)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd anchors not supportd')
def test_onchain_slow_anchor(node_factory, bitcoind):
    """We still use anchors for non-critical closes"""
    l1, l2 = node_factory.line_graph(2, opts={'feerates': (15000, 11000, 253, 253)})

    # Don't let l1 succeed in sending commit tx
    def censoring_sendrawtx(r):
        return {'id': r['id'], 'result': {}}

    l1.daemon.rpcproxy.mock_rpc('sendrawtransaction', censoring_sendrawtx)

    close_start_depth = bitcoind.rpc.getblockchaininfo()['blocks']

    # Make l1 close unilaterally.
    l1.rpc.disconnect(l2.info['id'], force=True)
    l1.rpc.close(l2.info['id'], unilateraltimeout=1)

    # We will *not* have a super-low-prio anchor spend, since we're there already.
    time.sleep(5)
    assert not l1.daemon.is_in_log(r"Low-priority anchorspend")

    # Restart with reduced block time, and increase feerates.
    l1.stop()
    l1.daemon.opts['dev-low-prio-anchor-blocks'] = 20
    l1.set_feerates((15000, 11000, 7500, 3750), wait_for_effect=False)
    l1.start()

    l1.daemon.wait_for_log("Low-priority anchorspend aiming for block {}".format(close_start_depth + 20))
    l1.daemon.wait_for_log("Anchorspend for local commit tx")

    # Won't go under 12 blocks though.

    # Make sure it sees all these blocks at once, to avoid test flakes!
    l1.stop()
    bitcoind.generate_block(7)
    l1.start()

    height = bitcoind.rpc.getblockchaininfo()['blocks']
    l1.daemon.wait_for_log(r"Low-priority anchorspend aiming for block {} \(feerate 7458\)".format(height + 13))
    # Can be out-by-one (short sig)!
    l1.daemon.wait_for_log(r"Anchorspend for local commit tx fee (9377|9369)sat \(w=722\), commit_tx fee 1735sat \(w=76[78]\): package feerate 7457 perkw")
    assert not l1.daemon.is_in_log("Low-priority anchorspend aiming for block {}".format(height + 12))

    bitcoind.generate_block(1)
    height = bitcoind.rpc.getblockchaininfo()['blocks']
    l1.daemon.wait_for_log(r"Low-priority anchorspend aiming for block {} \(feerate 7500\)".format(height + 12))
    # Note: fee is too similar, so won't try to RBF, so no "Anchorspend for local commit tx"

    bitcoind.generate_block(1)
    height = bitcoind.rpc.getblockchaininfo()['blocks']
    l1.daemon.wait_for_log(r"Low-priority anchorspend aiming for block {} \(feerate 7500\)".format(height + 12))


def test_reestablish_closed_channels(node_factory, bitcoind):
    """Even long-forgotten channels respond to WIRE_REESTABLISH"""
    l1, l2 = node_factory.line_graph(2, opts={'may_reconnect': True,
                                              'dev-no-reconnect': None})

    # We block l2 from seeing close, so it will try to reestablish.
    def no_new_blocks(req):
        return {"error": {"code": -8, "message": "Block height out of range"}}
    l2.daemon.rpcproxy.mock_rpc('getblockhash', no_new_blocks)

    # Make a payment, make sure it's entirely finished before we close.
    l1.rpc.xpay(l2.rpc.invoice(200000000, 'test', 'test')['bolt11'])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # l1 closes, unilaterally.
    l1.rpc.disconnect(l2.info['id'], force=True)
    l1.rpc.close(l2.info['id'], unilateraltimeout=1)

    # 5 blocks before we can spend to-us.
    bitcoind.generate_block(5, wait_for_mempool=1)
    # 100 more to forget channel
    bitcoind.generate_block(100, wait_for_mempool=1)
    wait_for(lambda: l1.rpc.listclosedchannels()['closedchannels'] != [])

    # l2 reconnects, gets reestablish before error.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l1.daemon.wait_for_log('Responded to reestablish for long-closed channel')
    l2.daemon.wait_for_log('peer_in WIRE_CHANNEL_REESTABLISH')
    l2.daemon.wait_for_log('peer_in WIRE_ERROR')

    # Make sure l2 was happy with the reestablish message.
    assert not l2.daemon.is_in_log('bad reestablish')

    # If we're slow enough, l2 can get upset with the invalid
    # responses from bitcoind, so stop that now.
    l2.daemon.rpcproxy.mock_rpc('getblockhash', None)


@unittest.skipIf(TEST_NETWORK != 'regtest', "elementsd doesn't use p2tr anyway")
def test_onchain_close_no_p2tr(node_factory, bitcoind):
    """Closing with a peer which doesn't support OPT_SHUTDOWN_ANYSEGWIT"""
    l1, l2 = node_factory.line_graph(2, opts=[{'may_reconnect': True},
                                              {'may_reconnect': True,
                                               'dev-force-features': "-27"}])

    assert len(l1.rpc.listfunds()['outputs']) == 1

    l1.restart()
    l1.rpc.close(l2.info['id'])
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1])

    # We should see the output.
    assert len(l1.rpc.listfunds()['outputs']) == 2


def test_htlc_timeout_during_stfu(node_factory, bitcoind):
    # Originally authored by claude-fable-5 v2.1.228 (Claude Code)
    """An HTLC that hits its deadline while the channel is quiescent (STFU)
    must still force-close and get timed out onchain."""
    plugin = os.path.join(os.getcwd(), 'tests/plugins/hold_htlcs.py')

    # Pin feerates so no update_fee sneaks in and blocks quiescence.
    # l2 holds any incoming HTLC (hook sleeps), so it stays committed
    # but unresolved while we mine past its expiry.
    l1, l2 = node_factory.line_graph(2, opts=[{'dev-no-reconnect': None,
                                               'feerates': (7500, 7500, 7500, 7500)},
                                              {'dev-no-reconnect': None,
                                               'feerates': (7500, 7500, 7500, 7500),
                                               'plugin': plugin,
                                               'hold-time': 10000,
                                               'hold-result': 'continue'}])

    amt = 200000000
    inv = l2.rpc.invoice(amt, 'stfu_timeout', 'desc')

    # Explicit route: fixed delay, no shadow-route randomness.
    route = [{'amount_msat': amt,
              'id': l2.info['id'],
              'delay': 10,
              'channel': first_scid(l1, l2)}]
    l1.rpc.sendpay(route, inv['payment_hash'],
                   payment_secret=inv['payment_secret'])

    # htlc_accepted hook fires only once the HTLC is irrevocably
    # committed on both sides, so this means it's fully locked in.
    l2.daemon.wait_for_log('Holding onto an incoming htlc')

    # Now go quiescent.  A committed-but-unresolved HTLC is not a
    # "pending update", so STFU completes.
    l1.rpc.call('dev-quiesce', [l2.info['id']])
    l1.daemon.wait_for_log('STFU complete: we are quiescent')
    l2.daemon.wait_for_log('STFU complete: we are quiescent')

    # lightningd fails the channel at height == expiry + 1 (htlc_out_deadline).
    htlc = only_one(l1.rpc.listhtlcs()['htlcs'])
    deadline = htlc['expiry'] + 1

    # One block short of the deadline: still quiet.
    bitcoind.generate_block(deadline - bitcoind.rpc.getblockcount() - 1)
    sync_blockheight(bitcoind, [l1, l2])
    time.sleep(3)
    assert not l1.daemon.is_in_log('hit deadline')
    assert only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CHANNELD_NORMAL'

    # The deadline block: l1 drops to chain despite being in STFU.
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log('Offered HTLC 0 SENT_ADD_ACK_REVOCATION cltv {} hit deadline'
                           .format(htlc['expiry']))
    l1.daemon.wait_for_log('sendrawtx exit 0')

    # Mine the commitment (anchors may add a CPFP tx alongside it).
    bitcoind.generate_block(1, wait_for_mempool=1)
    l1.daemon.wait_for_log(' to ONCHAIN')
    l2.daemon.wait_for_log(' to ONCHAIN')

    # We're already past expiry, so onchaind times the HTLC out immediately.
    _, txid, blocks = l1.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TX',
                                              'OUR_UNILATERAL/OUR_HTLC')
    assert blocks <= 0
    bitcoind.generate_block(1, wait_for_mempool=txid)
    l1.daemon.wait_for_log('Resolved OUR_UNILATERAL/OUR_HTLC by our proposal OUR_HTLC_TIMEOUT_TX')


@unittest.skipIf(TEST_NETWORK != "regtest", "elementsd anchors unsupported")
def test_onchaind_replay_chained_htlc_timeout(node_factory, bitcoind):
    """Replay must not unwatch a tx when one input is interesting and another is not."""
    l1, l2 = node_factory.line_graph(
        2,
        fundamount=10**6,
        opts=[
            {"watchtime-blocks": 30, "feerates": (7500, 7500, 7500, 7500)},
            {"watchtime-blocks": 30, "feerates": (7500, 7500, 7500, 7500)},
        ],
    )

    assert (
        "anchors/even"
        in only_one(l1.rpc.listpeerchannels()["channels"])["channel_type"]["names"]
    )

    # Keep only the anchor reserve UTXO so htlc2 must spend htlc1's change.
    l1.rpc.withdraw(bitcoind.rpc.getnewaddress(), "all")
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1])
    assert len(l1.rpc.listfunds()["outputs"]) == 1

    l2.rpc.dev_ignore_htlcs(id=l1.info["id"], ignore=True)
    scid = first_scid(l1, l2)

    inv1 = l2.rpc.invoice(20000000, "htlc1", "desc")
    l1.rpc.sendpay(
        [{"amount_msat": 20000000, "id": l2.info["id"], "delay": 8, "channel": scid}],
        inv1["payment_hash"],
        payment_secret=inv1["payment_secret"],
    )
    l2.daemon.wait_for_log("htlc 0: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION")

    inv2 = l2.rpc.invoice(30000000, "htlc2", "desc")
    l1.rpc.sendpay(
        [{"amount_msat": 30000000, "id": l2.info["id"], "delay": 14, "channel": scid}],
        inv2["payment_hash"],
        payment_secret=inv2["payment_secret"],
    )
    l2.daemon.wait_for_log("htlc 1: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION")

    l2.stop()
    l1.rpc.dev_fail(l2.info["id"])
    l1.wait_for_channel_onchain(l2.info["id"])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(" to ONCHAIN")

    commit_txid = only_one(l1.rpc.listpeerchannels()["channels"])["scratch_txid"]

    _, htlc_txid_a, blocks_a = l1.wait_for_onchaind_tx(
        "OUR_HTLC_TIMEOUT_TX", "OUR_UNILATERAL/OUR_HTLC"
    )
    _, htlc_txid_b, blocks_b = l1.wait_for_onchaind_tx(
        "OUR_HTLC_TIMEOUT_TX", "OUR_UNILATERAL/OUR_HTLC"
    )
    if blocks_a <= blocks_b:
        htlc1_txid, htlc1_blocks = htlc_txid_a, blocks_a
        htlc2_txid, htlc2_blocks = htlc_txid_b, blocks_b
    else:
        htlc1_txid, htlc1_blocks = htlc_txid_b, blocks_b
        htlc2_txid, htlc2_blocks = htlc_txid_a, blocks_a
    assert htlc1_blocks < htlc2_blocks

    bitcoind.generate_block(htlc1_blocks)
    htlc1_txid = l1.mine_txid_or_rbf(htlc1_txid)
    l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET",
        "OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US",
    )

    bitcoind.generate_block(htlc2_blocks - htlc1_blocks - 1)
    htlc2_txid = l1.mine_txid_or_rbf(htlc2_txid)
    htlc2_inputs = {
        vin["txid"] for vin in bitcoind.rpc.getrawtransaction(htlc2_txid, True)["vin"]
    }
    assert commit_txid in htlc2_inputs
    assert htlc1_txid in htlc2_inputs
    l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET",
        "OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US",
    )

    # Restart with htlc2 at tip so replay must not drop its live watch on reply.
    l1.restart()
    assert l1.daemon.is_in_log(r"Restarting onchaind \(ONCHAIN\)")

    needle = l1.daemon.logsearch_start
    _, to_local_txid, to_local_blocks = l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET", "OUR_UNILATERAL/DELAYED_OUTPUT_TO_US"
    )
    l1.daemon.logsearch_start = needle
    _, htlc1_sweep, htlc1_sweep_blocks = l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET",
        "OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US",
    )
    _, htlc2_sweep, htlc2_sweep_blocks = l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET",
        "OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US",
    )
    assert not l1.daemon.is_in_log("Can't unwatch txid")

    cur = bitcoind.rpc.getblockcount()
    commit_h = bitcoind.rpc.getblock(
        bitcoind.rpc.getrawtransaction(commit_txid, True)["blockhash"]
    )["height"]
    htlc1_h = bitcoind.rpc.getblock(
        bitcoind.rpc.getrawtransaction(htlc1_txid, True)["blockhash"]
    )["height"]
    htlc2_h = bitcoind.rpc.getblock(
        bitcoind.rpc.getrawtransaction(htlc2_txid, True)["blockhash"]
    )["height"]

    bitcoind.generate_block(commit_h + to_local_blocks - cur)
    l1.mine_txid_or_rbf(to_local_txid)

    cur = bitcoind.rpc.getblockcount()
    bitcoind.generate_block(htlc1_h + htlc1_sweep_blocks - cur)
    l1.mine_txid_or_rbf(htlc1_sweep)

    cur = bitcoind.rpc.getblockcount()
    bitcoind.generate_block(htlc2_h + htlc2_sweep_blocks - cur)
    htlc2_sweep_mined = l1.mine_txid_or_rbf(htlc2_sweep)
    l1.daemon.wait_for_log(
        f"Resolved OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US by our proposal OUR_DELAYED_RETURN_TO_WALLET \\({htlc2_sweep_mined}\\)"
    )

    # Restart before IRREVOCABLE_DEPTH (100) to force onchaind replay.
    l1.restart()
    assert l1.daemon.is_in_log(r"Restarting onchaind \(ONCHAIN\)")

    bitcoind.generate_block(100)
    l1.daemon.wait_for_log("onchaind complete, forgetting peer")
    wait_for(lambda: l1.rpc.listpeerchannels()["channels"] == [])
    assert not l1.daemon.is_in_log("Can't unwatch txid")


@unittest.skipIf(TEST_NETWORK != "regtest", "must be able to invalidate blocks")
def test_onchaind_replay_reorg_during_spent_reply(node_factory, bitcoind):
    """A reorg while replay waits for onchaind_spent_reply must restart onchaind."""
    l1, l2 = node_factory.line_graph(
        2,
        opts=[
            {"watchtime-blocks": 5, "feerates": (7500, 7500, 7500, 7500)},
            {"watchtime-blocks": 5, "feerates": (7500, 7500, 7500, 7500)},
        ],
    )

    l2.rpc.dev_ignore_htlcs(id=l1.info["id"], ignore=True)
    inv = l2.rpc.invoice(20000000, "reorg_replay", "desc")
    l1.rpc.sendpay(
        [
            {
                "amount_msat": 20000000,
                "id": l2.info["id"],
                "delay": 5,
                "channel": first_scid(l1, l2),
            }
        ],
        inv["payment_hash"],
        payment_secret=inv["payment_secret"],
    )
    l2.daemon.wait_for_log("htlc 0: SENT_ADD_ACK_COMMIT->RCVD_ADD_ACK_REVOCATION")

    l2.stop()
    l1.rpc.dev_fail(l2.info["id"])
    l1.wait_for_channel_onchain(l2.info["id"])
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(" to ONCHAIN")

    ((_, to_local_txid, to_local_blocks), (_, htlc_txid, htlc_blocks)) = (
        l1.wait_for_onchaind_txs(
            ("OUR_DELAYED_RETURN_TO_WALLET", "OUR_UNILATERAL/DELAYED_OUTPUT_TO_US"),
            ("OUR_HTLC_TIMEOUT_TX", "OUR_UNILATERAL/OUR_HTLC"),
        )
    )

    bitcoind.generate_block(to_local_blocks)
    bitcoind.generate_block(1, wait_for_mempool=to_local_txid)
    htlc_txid = l1.mine_txid_or_rbf(htlc_txid)
    l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET",
        "OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US",
    )

    htlc_block = bitcoind.rpc.getrawtransaction(htlc_txid, True)["blockhash"]
    htlc_height = bitcoind.rpc.getblock(htlc_block)["height"]

    l1.stop()

    log_path = os.path.join(l1.daemon.lightning_dir, "log")
    paused_pid = []
    paused_event = threading.Event()
    log_start = os.path.getsize(log_path)

    # Stop onchaind right before replay fetches htlc_block (after block
    # htlc_height - 1's to_local spend is replayed) so the tip block's
    # WIRE_ONCHAIND_SPENT_REPLY is delayed across the reorg.
    def pause_onchaind_at_tip(r):
        if r["params"][0] == htlc_block and not paused_pid:
            with open(log_path, "r") as f:
                f.seek(log_start)
                recent = f.read()
            if "Resolved OUR_UNILATERAL/DELAYED_OUTPUT_TO_US" not in recent:
                return None
            pids = re.findall(r"onchaind-chan#\d+: pid (\d+)", recent)
            pid = int(pids[-1])
            os.kill(pid, signal.SIGSTOP)
            paused_pid.append(pid)
            paused_event.set()
            l1.daemon.rpcproxy.mock_rpc("getblock", None)
        return None

    l1.daemon.opts["log-level"] = "io"
    l1.daemon.rpcproxy.mock_rpc("getblock", pause_onchaind_at_tip)
    l1.start()

    try:
        assert paused_event.wait(timeout=TIMEOUT)
        l1.daemon.wait_for_log("Resolved OUR_UNILATERAL/DELAYED_OUTPUT_TO_US")
        l1.daemon.wait_for_log(htlc_block.encode().hex())
        l1.rpc.getinfo()

        bitcoind.rpc.invalidateblock(htlc_block)
        bitcoind.wait_for_log(
            rf"InvalidChainFound: invalid block=.*\s+height={htlc_height}"
        )
        addr = bitcoind.rpc.getnewaddress()
        for _ in range(2):
            bitcoind.rpc.generateblock(addr, [])
        l1.daemon.wait_for_log(f"Removing stale block {htlc_height}: {htlc_block}")
        sync_blockheight(bitcoind, [l1])
        assert not l1.daemon.is_in_log("Chain reorganization!")
    finally:
        if paused_pid:
            try:
                os.kill(paused_pid[0], signal.SIGCONT)
            except ProcessLookupError:
                pass

    l1.daemon.wait_for_log("Chain reorganization!")
    l1.daemon.wait_for_log(r"Restarting onchaind \(ONCHAIN\)")

    l1.wait_for_onchaind_tx("OUR_HTLC_TIMEOUT_TX", "OUR_UNILATERAL/OUR_HTLC")
    bitcoind.generate_block(1, wait_for_mempool=1)

    _, sweep_txid, blocks = l1.wait_for_onchaind_tx(
        "OUR_DELAYED_RETURN_TO_WALLET",
        "OUR_HTLC_TIMEOUT_TX/DELAYED_OUTPUT_TO_US",
    )
    bitcoind.generate_block(blocks)
    bitcoind.generate_block(1, wait_for_mempool=sweep_txid)

    bitcoind.generate_block(99)
    l1.daemon.wait_for_log("onchaind complete, forgetting peer")
    wait_for(lambda: l1.rpc.listpeerchannels()["channels"] == [])

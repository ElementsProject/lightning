from fixtures import *  # noqa: F401,F403
from pyln.client import RpcError
import os
import pytest
import threading
import unittest
from utils import (
    sync_blockheight,
    wait_for,
    TEST_NETWORK,
    first_scid,
    only_one,
    serialize_payload_tlv,
)

# The DB version right before the two channel_funding_inflights.funding_feerate
# clamping migrations in wallet/migrations.c.
PRE_FEERATE_CLAMP_DB_VERSION = 286


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)

    chan_id = l1.get_channel_id(l2)

    # add extra sats to pay fee
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)
    mempool = bitcoind.rpc.getrawmempool(True)
    assert result['txid'] in list(mempool.keys())

    bitcoind.generate_block(6, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    inv = l2.rpc.invoice(10**2, '3', 'no_3')
    l1.rpc.xpay(inv['bolt11'])

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0


def _splice_to_inflight(l1, chan_id, amount=100000):
    """Drive a splice as far as an inflight in the db, and return its txid."""
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)
    result = l1.rpc.splice_init(chan_id, amount, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is True
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    return result['txid']


@pytest.mark.openchannel('v1')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3',
                 "modifies database, which is assumed sqlite3")
# -1 is how lightningd itself stored a u32 above INT_MAX (db_bind_int); the
# positive form is what you get writing the same value by hand.
@pytest.mark.parametrize("poison,repaired", [(4294967295, 1000000),
                                             (-1, 1000000),
                                             (2000000, 1000000),
                                             (0, 253)])
def test_splice_stored_feerate_repaired_on_upgrade(node_factory, bitcoind,
                                                   poison, repaired):
    """An out-of-range stored funding feerate is repaired when we upgrade.

    Nothing used to bound what got written to
    channel_funding_inflights.funding_feerate, and json_add_channel then
    asserted on it: the BOLT #2 25/24 RBF bump overflows a u32 above
    UINT_MAX/25, and 0 tripped the assert right above it.  Since plugins call
    listpeerchannels at startup, a single bad row crash-looped the node with
    no RPC left to repair it with, which is what the migration is for.
    """
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True)
    chan_id = l1.get_channel_id(l2)
    _splice_to_inflight(l1, chan_id)

    l1.stop()
    l1.db_manip("UPDATE channel_funding_inflights"
                " SET funding_feerate = {}".format(poison))

    # Rewind to just before the two clamping migrations so they run again
    # over the row we just planted, which is the upgrade an attacked node
    # goes through.  They are plain idempotent UPDATEs, so re-running them is
    # safe.  This is an absolute version, so it keeps pointing at the clamps
    # when later migrations are appended.
    l1.db_manip("UPDATE version SET version = {}".format(PRE_FEERATE_CLAMP_DB_VERSION))
    # Every migration after the clamps runs again too, so undo the ones that
    # cannot simply be repeated.  Add to this as migrations are appended.
    l1.db_manip("ALTER TABLE forwards DROP COLUMN reason")
    l1.db_manip("ALTER TABLE channel_funding_inflights DROP COLUMN funding_tx_index")
    l1.db_manip("ALTER TABLE channels DROP COLUMN funding_tx_index")
    l1.db_manip("DROP INDEX addresses_keyidx_idx")
    l1.daemon.opts['database-upgrade'] = 'true'
    l1.start()

    assert l1.daemon.is_in_log(r'Updating database from version')

    row = l1.db_query("SELECT funding_feerate AS f"
                      " FROM channel_funding_inflights;")[0]
    assert row['f'] == repaired

    # And the read path, which used to abort here, agrees.
    chan = only_one(l1.rpc.listpeerchannels()['channels'])
    assert chan['last_feerate'] == '{}perkw'.format(repaired)
    assert chan['next_feerate'] == '{}perkw'.format(repaired * 25 // 24)


@pytest.mark.openchannel('v1')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_feerate_too_high(node_factory, bitcoind):
    """We refuse a splice a peer proposes at an absurd feerate.

    The fee comes out of the initiator's balance, so we gain nothing by
    signing it; they lose the difference to a broken fee estimator of theirs.
    Before this there was no upper bound on the accepter side at all.
    """
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True,
                                     opts={'allow_warning': True,
                                           'may_reconnect': True})
    chan_id = l1.get_channel_id(l2)

    # Both sides agree feerate_max is 15000 * max_fee_multiplier.
    assert l2.rpc.feerates('perkw')['perkw']['max_acceptable'] == 150000

    commitment_rates_sql = ("SELECT channel_id, hstate, feerate_per_kw FROM channel_feerates "
                            "ORDER BY channel_id, hstate")
    commitment_rates = l2.db_query(commitment_rates_sql)
    assert commitment_rates

    # force_feerate gets us past *our* check on what we're willing to pay,
    # which leaves l2's bound as the thing under test.
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    # l2 refuses on receipt of splice_init, so the splice_ack l1 is waiting
    # for never arrives: run it in a daemon thread so the test can proceed.
    def _splice():
        try:
            # force_feerate isn't in the pyln-client wrapper, so call directly.
            l1.rpc.call('splice_init',
                        {'channel_id': chan_id,
                         'relative_amount': 100000,
                         'initialpsbt': funds_result['psbt'],
                         # param_feerate reads a bare number as perkb, and
                         # the schema only allows a bare number here:
                         # 800000perkb == 200000perkw.
                         'feerate_per_kw': 800000,
                         'force_feerate': True})
        except Exception:
            pass

    threading.Thread(target=_splice, daemon=True).start()

    l2.daemon.wait_for_log(r'Splice feerate_perkw 200000 is above our maximum 150000')
    assert l2.db_query("SELECT channel_id FROM channel_funding_inflights") == []
    assert l2.db_query(commitment_rates_sql) == commitment_rates


@pytest.mark.openchannel('v1')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_out_exceeds_balance(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True,
                                     opts={'allow_warning': True,
                                           'may_reconnect': True})
    chan_id = l1.get_channel_id(l2)

    funds_result = l1.rpc.addpsbtoutput(100000)

    # l2 refuses on receipt of splice_init, so the splice_ack l1 is waiting
    # for never arrives - run it in a daemon thread so the test can proceed
    def _splice():
        try:
            l1.rpc.splice_init(chan_id, -1000001, funds_result['psbt'])
        except Exception:
            pass

    threading.Thread(target=_splice, daemon=True).start()

    l2.daemon.wait_for_log(r'Splice contribution -1000001sat exceeds peer balance')


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_two_chan_splice_in(node_factory, bitcoind):
    l1, l2, l3 = node_factory.line_graph(3, fundamount=1000000, wait_for_announce=True)

    # l2 will splice funds into the channels with l1 and l3 at the same time

    chan_id1 = l2.get_channel_id(l1)
    chan_id2 = l2.get_channel_id(l3)

    # add extra sats to pay fee
    funds_result = l2.rpc.fundpsbt("211722sat", 0, 0, excess_as_change=True)

    # Intiate splices to both channels
    result = l2.rpc.splice_init(chan_id1, 100000, funds_result['psbt'])
    result = l2.rpc.splice_init(chan_id2, 100000, result['psbt'])  # start with psbt from first channel

    done1 = False
    done2 = False
    sigs1 = False
    sigs2 = False

    while not done1 or not done2:
        if not done1:
            result = l2.rpc.splice_update(chan_id1, result['psbt'])
            done1 = result['commitments_secured']
            sigs1 = result['signatures_secured']
            print("chan 1 " + result['psbt'])
        if not done2:
            result = l2.rpc.splice_update(chan_id2, result['psbt'])
            done2 = result['commitments_secured']
            sigs2 = result['signatures_secured']
            print("chan 2 " + result['psbt'])

    # Due to splice signing order, we may or may not have signatures
    # from all peers, but we must have them from one.
    print("Sigs1 " + str(sigs1) + ", Sigs2 " + str(sigs2))
    assert(sigs1 or sigs2)

    # Sign the inputs provided by `fundpsbt`
    result = l2.rpc.signpsbt(result['psbt'])
    result['psbt'] = result['signed_psbt']

    if sigs2:
        # If chan2 gave us sigs, start with chan1
        result = l2.rpc.splice_signed(chan_id1, result['psbt'])
        result = l2.rpc.splice_signed(chan_id2, result['psbt'])
    else:
        # If chan1 gave us sigs, start with chan2
        result = l2.rpc.splice_signed(chan_id2, result['psbt'])
        result = l2.rpc.splice_signed(chan_id1, result['psbt'])

    l3.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)
    assert result['txid'] in list(bitcoind.rpc.getrawmempool(True).keys())

    bitcoind.generate_block(6, wait_for_mempool=1)

    l3.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    inv = l2.rpc.invoice(10**2, '1', 'no_1')
    l1.rpc.xpay(inv['bolt11'])

    inv = l3.rpc.invoice(10**2, '2', 'no_2')
    l2.rpc.xpay(inv['bolt11'])


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_rbf(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)

    chan_id = l1.get_channel_id(l2)

    funds_result = l1.rpc.addpsbtoutput(100000)

    # Pay with fee by subtracting 5801 from channel balance
    result = l1.rpc.splice_init(chan_id, -105801, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.splice_signed(chan_id, result['psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)
    mempool = bitcoind.rpc.getrawmempool(True)
    assert result['txid'] in list(mempool.keys())

    inv = l2.rpc.invoice(10**2, '1', 'no_1')
    l1.rpc.xpay(inv['bolt11'])

    funds_result = l1.rpc.addpsbtoutput(100000)

    # Pay with fee by subtracting 5790 from channel balance
    result = l1.rpc.splice_init(chan_id, -111722, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.splice_signed(chan_id, result['psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_AWAITING_SPLICE')

    inv = l2.rpc.invoice(10**2, '2', 'no_2')
    l1.rpc.xpay(inv['bolt11'])

    # Make sure l1 doesn't unilateral close if HTLC hasn't completely settled before deadline.
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    bitcoind.generate_block(6, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    inv = l2.rpc.invoice(10**2, '3', 'no_3')
    l1.rpc.xpay(inv['bolt11'])

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_rbf_htlc_sigs(node_factory, bitcoind, executor):
    """Once a splice-RBF candidate confirms, only its HTLC signatures become
    the active set, even when the other candidates place the funding output
    at the same index."""
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)
    chan_id = l1.get_channel_id(l2)

    def htlc_sig_rows(node):
        return node.db_query("SELECT inflight_tx_id, inflight_tx_outnum"
                             " FROM htlc_sigs;")

    def fee_bump_splice(fee):
        # No inputs and no extra outputs: the new funding output is the only
        # output, so every candidate puts it at index 0.
        result = l1.rpc.splice_init(chan_id, -fee)
        result = l1.rpc.splice_update(chan_id, result['psbt'])
        assert result['commitments_secured'] is False
        result = l1.rpc.splice_update(chan_id, result['psbt'])
        assert result['commitments_secured'] is True
        return l1.rpc.splice_signed(chan_id, result['psbt'])

    first = fee_bump_splice(5801)
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    wait_for(lambda: bitcoind.rpc.getrawmempool() == [first['txid']])

    second = fee_bump_splice(11722)
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_AWAITING_SPLICE')
    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_AWAITING_SPLICE')
    wait_for(lambda: bitcoind.rpc.getrawmempool() == [second['txid']])

    # The losing candidate differs from the winner only by txid.
    assert first['txid'] != second['txid']
    assert first['outnum'] == second['outnum'] == 0

    # Leave one HTLC stuck on the channel. The commitment that adds it
    # carries an HTLC signature for the active funding and for each
    # candidate, which is what gets stored in htlc_sigs.
    l2.rpc.dev_ignore_htlcs(id=l1.info['id'], ignore=True)
    inv = l2.rpc.invoice(10000000, '1', 'no_1')
    executor.submit(l1.rpc.xpay, inv['bolt11'])
    l2.daemon.wait_for_log('their htlc 0 dev_ignore_htlcs')

    # One active row plus one per candidate, on both sides.
    for node in (l1, l2):
        wait_for(lambda: len(htlc_sig_rows(node)) == 3)
        rows = htlc_sig_rows(node)
        assert len([r for r in rows if r['inflight_tx_id'] is None]) == 1
        assert [r['inflight_tx_outnum'] for r in rows
                if r['inflight_tx_id'] is not None] == [0, 0]

    bitcoind.generate_block(6, wait_for_mempool=1)
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    # Only the confirmed candidate's signature survives, now active.  The
    # state change is logged before the lock-in's database transaction
    # commits, so wait for the rows instead of reading them at once.
    for node in (l1, l2):
        wait_for(lambda: len(htlc_sig_rows(node)) == 1)
        assert htlc_sig_rows(node)[0]['inflight_tx_id'] is None


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_nosign(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)

    chan_id = l1.get_channel_id(l2)

    # add extra sats to pay fee
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    try:
        l1.rpc.splice_signed(chan_id, result['psbt'])
        assert(False)
    except RpcError as e:
        assert(e.error['code'] == 358)
        assert(e.error['message'] == "The PSBT is missing a signature. Have you signed it with `signpsbt`?")


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_gossip(node_factory, bitcoind):
    l1, l2, l3 = node_factory.line_graph(3, fundamount=1000000, wait_for_announce=True)

    chan_id = l1.get_channel_id(l2)
    pre_splice_scid = first_scid(l1, l2)

    # add extra sats to pay fee
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['state'] == 'CHANNELD_AWAITING_SPLICE')
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['state'] == 'CHANNELD_AWAITING_SPLICE')

    bitcoind.generate_block(5, wait_for_mempool=result['txid'])

    # l3 will see channel dying, but still consider it OK for 72 blocks.
    l3.daemon.wait_for_log(f'gossipd: channel {pre_splice_scid} closing soon due to the funding outpoint being spent')
    assert len(l3.rpc.listchannels(short_channel_id=pre_splice_scid)['channels']) == 2
    assert len(l3.rpc.listchannels(source=l1.info['id'])['channels']) == 1

    # Final one will allow splice announcement to proceed.
    bitcoind.generate_block(1)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL')
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL')

    post_splice_scid = first_scid(l1, l2)
    assert post_splice_scid != pre_splice_scid

    # l3 should see the new channel now.
    wait_for(lambda: len(l3.rpc.listchannels(short_channel_id=post_splice_scid)['channels']) == 2)
    assert len(l3.rpc.listchannels(short_channel_id=pre_splice_scid)['channels']) == 2

    bitcoind.generate_block(67)

    # The old channel should fall off l3's perspective
    wait_for(lambda: l3.rpc.listchannels(short_channel_id=pre_splice_scid)['channels'] == [])
    assert len(l3.rpc.listchannels(short_channel_id=post_splice_scid)['channels']) == 2

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0

    # Still looks normal from both sides
    assert only_one(l1.rpc.listpeerchannels()['channels'])['short_channel_id'] == post_splice_scid
    assert only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CHANNELD_NORMAL'
    assert only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['short_channel_id'] == post_splice_scid
    assert only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL'

    # Check for channel announcement failure
    assert not l1.daemon.is_in_log("invalid local_channel_announcement")
    assert not l2.daemon.is_in_log("invalid local_channel_announcement")


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_listnodes(node_factory, bitcoind):
    # Here we do a splice but underfund it purposefully
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)

    chan_id = l1.get_channel_id(l2)

    # add extra sats to pay fee
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    assert len(l1.rpc.listnodes()['nodes']) == 2
    assert len(l2.rpc.listnodes()['nodes']) == 2

    bitcoind.generate_block(6, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    bitcoind.generate_block(7)

    wait_for(lambda: len(l1.rpc.listnodes()['nodes']) == 2)
    wait_for(lambda: len(l2.rpc.listnodes()['nodes']) == 2)


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_out(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)

    chan_id = l1.get_channel_id(l2)

    funds_result = l1.rpc.addpsbtoutput(100000)

    # Pay with fee by subjtracting 5801 from channel balance
    result = l1.rpc.splice_init(chan_id, -105801, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.splice_signed(chan_id, result['psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)
    mempool = bitcoind.rpc.getrawmempool(True)
    assert result['txid'] in list(mempool.keys())

    bitcoind.generate_block(6, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    inv = l2.rpc.invoice(10**2, '3', 'no_3')
    l1.rpc.xpay(inv['bolt11'])

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_invalid_splice(node_factory, bitcoind):
    # Here we do a splice but underfund it purposefully
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True, opts={'may_reconnect': True,
                                                                                          'allow_warning': True})

    chan_id = l1.get_channel_id(l2)

    # We claim to add 100000 but in fact add nothing
    result = l1.rpc.splice_init(chan_id, 100000)

    with pytest.raises(RpcError) as rpc_error:
        result = l1.rpc.splice_update(chan_id, result['psbt'])
        assert(result['commitments_secured'] is False)
        result = l1.rpc.splice_update(chan_id, result['psbt'])
        assert(result['commitments_secured'] is True)

    assert rpc_error.value.error["code"] == 357
    assert rpc_error.value.error["message"] == "You provided 1000000000msat but committed to 1100000000msat."

    # The splicing inflight should not have been left pending in the DB
    assert l1.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 0

    l1.daemon.wait_for_log(r'Restarting channeld after tx_abort on CHANNELD_NORMAL channel')

    assert l1.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 0

    # Now we do a real splice to confirm everything works after restart
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)
    mempool = bitcoind.rpc.getrawmempool(True)
    assert result['txid'] in list(mempool.keys())

    bitcoind.generate_block(6, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    inv = l2.rpc.invoice(10**2, '3', 'no_3')
    l1.rpc.xpay(inv['bolt11'])

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_commit_crash_splice(node_factory, bitcoind):
    # Here we do a normal splice out but force a restart after commiting.
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True, opts={'may_reconnect': True})

    chan_id = l1.get_channel_id(l2)

    result = l1.rpc.splice_init(chan_id, -105801, l1.rpc.addpsbtoutput(100000)['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)

    l1.daemon.wait_for_log(r"Splice initiator: we commit")

    l1.restart()

    # The splicing inflight should have been left pending in the DB
    assert l1.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 1

    l1.daemon.wait_for_log(r'peer_out WIRE_CHANNEL_REESTABLISH')
    l1.daemon.wait_for_log(r'Got reestablish commit=1 revoke=0 inflights: 1, active splices: 1')
    l1.daemon.wait_for_log(r'Splice resume check with local_next_funding: sent, remote_next_funding: received, inflights: 1')
    l1.daemon.wait_for_log(r'Splice negotation, will not send commit, not recv commit, send signature, recv signature as initiator')

    assert l1.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 1

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)

    bitcoind.generate_block(6, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    wait_for(lambda: l1.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 0)

    inv = l2.rpc.invoice(10**2, '3', 'no_3')
    l1.rpc.xpay(inv['bolt11'])

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_stuck_htlc(node_factory, bitcoind, executor):
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)

    l3.rpc.dev_ignore_htlcs(id=l2.info['id'], ignore=True)

    inv = l3.rpc.invoice(10000000, '1', 'no_1')
    executor.submit(l1.rpc.xpay, inv['bolt11'])
    l3.daemon.wait_for_log('their htlc 0 dev_ignore_htlcs')

    # Now we should have a stuck invoice between l1 -> l2

    chan_id = l1.get_channel_id(l2)

    # add extra sats to pay fee
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    wait_for(lambda: len(list(bitcoind.rpc.getrawmempool(True).keys())) == 1)
    mempool = bitcoind.rpc.getrawmempool(True)
    assert result['txid'] in list(mempool.keys())

    bitcoind.generate_block(1, wait_for_mempool=1)
    # Don't have l2, l3 reject channel_announcement as too far in future.
    sync_blockheight(bitcoind, [l1, l2, l3])
    bitcoind.generate_block(5)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')

    # Check that the splice doesn't generate a unilateral close transaction
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]['c'] == 0


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_route_by_old_scid(node_factory, bitcoind):
    opts = {'may_reconnect': True}
    # l1 sometimes talks about pre-splice channels.  l2 (being part of the splice) immediately forgets
    # the old scid and uses the new one, then complains when l1 talks about it.  Which is fine, but
    # breaks CI.
    l1opts = opts.copy()
    l1opts['allow_warning'] = True
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True, opts=[l1opts, opts, opts])

    # Get pre-splice route.
    inv = l3.rpc.invoice(10000000, 'test_route_by_old_scid', 'test_route_by_old_scid')
    inv2 = l3.rpc.invoice(10000000, 'test_route_by_old_scid2', 'test_route_by_old_scid2')
    route = l1.single_route(l3.info['id'], 10000000, cltv=16)

    # Do a splice
    funds_result = l2.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)
    chan_id = l2.get_channel_id(l3)
    result = l2.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l2.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l2.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l2.rpc.signpsbt(result['psbt'])
    result = l2.rpc.splice_signed(chan_id, result['signed_psbt'])

    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'CHANNELD_AWAITING_SPLICE')
    bitcoind.generate_block(6, wait_for_mempool=1)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL')

    # Now l1 tries to send using old scid: should work
    l1.rpc.sendpay(route, inv['payment_hash'], payment_secret=inv['payment_secret'])
    l1.rpc.waitsendpay(inv['payment_hash'])

    # Let's splice again, so the original scid is two behind the times.
    l3.fundwallet(200000)
    funds_result = l3.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)
    chan_id = l3.get_channel_id(l2)
    result = l3.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l3.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l3.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l3.rpc.signpsbt(result['psbt'])
    result = l3.rpc.splice_signed(chan_id, result['signed_psbt'])

    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'CHANNELD_AWAITING_SPLICE')
    bitcoind.generate_block(6, wait_for_mempool=1)
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l3.info['id'])['channels'])['state'] == 'CHANNELD_NORMAL')

    # Now restart l2, make sure it remembers the original!
    l2.restart()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)

    wait_for(lambda: only_one(l1.rpc.listpeers()['peers'])['connected'] is True)
    l1.rpc.sendpay(route, inv2['payment_hash'], payment_secret=inv2['payment_secret'])
    l1.rpc.waitsendpay(inv2['payment_hash'])


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_sent_sigs_flag(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True,
                                     opts={'may_reconnect': True,
                                           'allow_warning': True})

    chan_id = l1.get_channel_id(l2)

    funds_result = l1.rpc.fundpsbt("109000sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is False
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is True

    # l2 contributed nothing so it signs first.  These two lines bracket that:
    # it has sent tx_signatures and is now waiting for l1's.
    l2.daemon.wait_for_logs([r'peer_out WIRE_TX_SIGNATURES',
                             r'Splice: Awaiting signature message'])
    assert l2.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 1

    assert l1.db_query("SELECT i_sent_sigs FROM channel_funding_inflights;")[0]['i_sent_sigs'] == 0
    assert l2.db_query("SELECT i_sent_sigs FROM channel_funding_inflights;")[0]['i_sent_sigs'] == 1


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_splice_unannounced(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=False)

    chan_id = l1.get_channel_id(l2)

    # add extra sats to pay fee
    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)
    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    bitcoind.generate_block(1, wait_for_mempool=1)

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    bitcoind.generate_block(1)
    sync_blockheight(bitcoind, [l1, l2])


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_abort_after_sigs_sent(node_factory, bitcoind):
    """tx_abort must not tear down an inflight we have already signed.

    Whoever contributes less to the splice sends tx_signatures first, so with
    l1 contributing every input it is l2 that signs first.  Once l2 has sent
    tx_signatures the shared funding input carries its signature, and the
    inflight -- along with its last_tx/last_sig pair and the splice watcher --
    has to stay put until the splice resolves one way or the other.

    splice_abort() already enforces this for aborts we initiate; check that
    the remote-initiated path agrees.
    """
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True,
                                     opts={'may_reconnect': True,
                                           'allow_warning': True})

    chan_id = l1.get_channel_id(l2)

    funds_result = l1.rpc.fundpsbt("109000sat", 0, 0, excess_as_change=True)

    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is False
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is True

    # l2 contributed nothing so it signs first.  These two lines bracket that:
    # it has sent tx_signatures and is now waiting for l1's.
    l2.daemon.wait_for_logs([r'peer_out WIRE_TX_SIGNATURES',
                             r'Splice: Awaiting signature message'])
    assert l2.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 1

    # l1 hasn't signed, so its own abort guard lets this through; l2 is the
    # side that has to refuse it.
    l1.rpc.abort_channels([chan_id])

    # Either way l2's channeld goes away here: it either refuses the abort, or
    # it honours it and lightningd tears the inflight down first.  Both lines
    # land after that decision, so the count below isn't racing it.
    l2.daemon.wait_for_log(r'Restarting channeld after tx_abort'
                           r'|Peer permanent failure')

    assert l2.db_query("SELECT count(*) as c FROM channel_funding_inflights;")[0]['c'] == 1, \
        "inflight dropped by tx_abort after we had already sent our signature"


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.parametrize("closer", ["initiator", "accepter"])
def test_splice_locked_then_force_close(node_factory, bitcoind, closer):
    """A force close after a locked splice must drop our current commitment.

    Once the splice locked, the channel's last_tx moved on with every
    commitment update, but the inflight kept the commitment from the moment
    of the lock.  A unilateral close broadcast that stale inflight commitment
    instead of channel->last_tx, and after any post-lock update it has been
    revoked: our peer would sweep it with a penalty, and our own onchaind,
    not recognising it, took it for a revoked commitment of theirs.
    """
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True,
                                     opts={'allow_warning': True})
    victim, peer = (l1, l2) if closer == "initiator" else (l2, l1)

    chan_id = l1.get_channel_id(l2)

    funds_result = l1.rpc.fundpsbt("111722sat", 0, 0, excess_as_change=True)
    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is False
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is True
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])

    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')

    bitcoind.generate_block(6, wait_for_mempool=result['txid'])

    l2.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    l1.daemon.wait_for_log(r'CHANNELD_AWAITING_SPLICE to CHANNELD_NORMAL')
    lock_time = bitcoind.rpc.decoderawtransaction(
        victim.rpc.dev_sign_last_tx(peer.info['id'])['tx'])['txid']

    # Any commitment update after the lock revokes the lock-time commitment.
    inv = l2.rpc.invoice(10**7, 'post-lock', 'post-lock')
    l1.rpc.xpay(inv['bolt11'])
    for n in (l1, l2):
        wait_for(lambda: only_one(n.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    current = bitcoind.rpc.decoderawtransaction(
        victim.rpc.dev_sign_last_tx(peer.info['id'])['tx'])['txid']

    # Keep the peer from dropping its own commitment on our error, so ours is
    # the only one that can confirm.
    victim.rpc.disconnect(peer.info['id'], force=True)
    victim.rpc.dev_fail(peer.info['id'])
    victim.daemon.wait_for_log('Peer permanent failure in CHANNELD_NORMAL')
    broadcast = victim.daemon.wait_for_log(r'Broadcasting txid [0-9a-f]{64}')
    assert current != lock_time
    assert lock_time not in broadcast, "broadcast the revoked lock-time commitment"
    assert current in broadcast

    bitcoind.generate_block(1, wait_for_mempool=current)

    victim.daemon.wait_for_log(r'Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by OUR_UNILATERAL')
    peer.daemon.wait_for_log(r'Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by THEIR_UNILATERAL')
    assert not victim.daemon.is_in_log('THEIR_REVOKED_UNILATERAL')
    assert not peer.daemon.is_in_log('THEIR_REVOKED_UNILATERAL')
    assert not peer.daemon.is_in_log('OUR_PENALTY_TX')


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_unconfirmed_force_close_publishes_current(node_factory, bitcoind):
    """A force close with an unconfirmed splice must publish the live commitment too.

    Until the splice confirms, the channel's own commitment (spending the
    original funding) is the only one that can go on chain; the inflight's
    commitment spends the splice output.  drop_to_chain used to publish the
    inflight's alone whenever an inflight existed, leaving the live channel
    unclosed if the splice never confirmed.
    """
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     wait_for_announce=True,
                                     opts={'may_reconnect': True,
                                           'allow_warning': True})

    chan_id = l1.get_channel_id(l2)
    funding_txid = only_one(l1.rpc.listpeerchannels()['channels'])['funding_txid']

    funds_result = l1.rpc.fundpsbt("109000sat", 0, 0, excess_as_change=True)
    result = l1.rpc.splice_init(chan_id, 100000, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is False
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is True
    result = l1.rpc.signpsbt(result['psbt'])
    result = l1.rpc.splice_signed(chan_id, result['signed_psbt'])
    splice_txid = result['txid']
    l1.daemon.wait_for_log(' to CHANNELD_AWAITING_SPLICE')
    wait_for(lambda: splice_txid in bitcoind.rpc.getrawmempool())

    # The live commitment spends the original funding; the inflight's spends
    # the (unconfirmed) splice output.
    current = bitcoind.rpc.decoderawtransaction(
        l1.rpc.dev_sign_last_tx(l2.info['id'])['tx'])
    assert only_one(current['vin'])['txid'] == funding_txid
    inflight = only_one(only_one(l1.rpc.listpeerchannels()['channels'])['inflight'])
    assert inflight['funding_txid'] == splice_txid

    l1.rpc.dev_fail(l2.info['id'])
    l1.daemon.wait_for_log('Peer permanent failure in CHANNELD_AWAITING_SPLICE')

    # Both commitments are published, not just the inflight's.
    l1.daemon.wait_for_logs([r'Broadcasting txid {}'.format(current['txid']),
                             r'Broadcasting txid {}'.format(inflight['scratch_txid'])])


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_splice_candidate_spent_before_lock(node_factory, bitcoind):
    """A confirmed splice output spent before splice_locked must be adopted.

    splice_locked needs both sides; a peer that never sends it and closes
    on the confirmed splice output must still send us to onchaind on that
    output, not on the funding the splice already spent.
    """
    l1, l2 = node_factory.line_graph(2, fundamount=1000000,
                                     opts={'may_reconnect': True})
    chan_id = l1.get_channel_id(l2)

    # Fee-bump splice: no inputs, no payout, so the funding is output 0.
    result = l1.rpc.splice_init(chan_id, -5801)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is False
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert result['commitments_secured'] is True
    result = l1.rpc.splice_signed(chan_id, result['psbt'])
    splice_txid = result['txid']
    l1.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    l2.daemon.wait_for_log(r'CHANNELD_NORMAL to CHANNELD_AWAITING_SPLICE')
    wait_for(lambda: bitcoind.rpc.getrawmempool() == [splice_txid])

    # l1 is away while the splice confirms, so it never gets splice_locked.
    l1.stop()
    bitcoind.generate_block(1, wait_for_mempool=splice_txid)

    # l2 closes on the confirmed splice output.
    l2.rpc.close(l1.info['id'], unilateraltimeout=1)
    l2.daemon.wait_for_log(r'to AWAITING_UNILATERAL')
    bitcoind.generate_block(1, wait_for_mempool=1)

    # l1 must go to onchaind on the splice output, not on the old funding.
    l1.start()
    l1.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by THEIR_UNILATERAL')
    chan = only_one(l1.rpc.listpeerchannels()['channels'])
    assert chan['state'] == 'ONCHAIN'
    assert chan['funding_txid'] == splice_txid


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
@unittest.skipIf(
    TEST_NETWORK != "regtest", "elementsd doesnt yet support PSBT features we need"
)
def test_splice_tx_add_output_sum_above_max_supply(node_factory, bitcoind):
    """Splice outputs that sum above MAX_MONEY must be rejected, not crash the accepter."""
    l1, l2 = node_factory.line_graph(2, fundamount=1000000, wait_for_announce=True)
    chan_id = l1.get_channel_id(l2)

    # Each fits under MAX_MONEY, so libwally accepts them; 10M + 11M BTC + 1 sat does not.
    psbt = l1.rpc.addpsbtoutput(1000000000000000)["psbt"]
    psbt = l1.rpc.addpsbtoutput(1100000000000001, psbt)["psbt"]

    result = l1.rpc.splice_init(chan_id, 0, psbt)
    # serial_ids are random, so either output may be the one that tips it over.
    error_match = r"Adding output amount [0-9]+sat would exceed max supply"
    with pytest.raises(RpcError, match=error_match):
        l1.rpc.splice_update(chan_id, result["psbt"])

    # l2 run the checks and fails the splice producing the rpc error above
    l2.daemon.is_in_log(error_match)


def _splice_in_and_confirm(
    bitcoind, initiator, peer, chan_id, amount_sat, confirm=True, sync_nodes=None
):
    psbt_amount = f"{amount_sat + 20000}sat"
    funds_result = initiator.rpc.fundpsbt(psbt_amount, 0, 0, excess_as_change=True)
    result = initiator.rpc.splice_init(chan_id, amount_sat, funds_result["psbt"])
    result = initiator.rpc.splice_update(chan_id, result["psbt"])
    assert result["commitments_secured"] is False
    result = initiator.rpc.splice_update(chan_id, result["psbt"])
    assert result["commitments_secured"] is True
    result = initiator.rpc.signpsbt(result["psbt"])
    result = initiator.rpc.splice_signed(chan_id, result["signed_psbt"])

    wait_for(
        lambda: (
            only_one(initiator.rpc.listpeerchannels(peer.info["id"])["channels"])[
                "state"
            ]
            == "CHANNELD_AWAITING_SPLICE"
        )
    )
    wait_for(
        lambda: (
            only_one(peer.rpc.listpeerchannels(initiator.info["id"])["channels"])[
                "state"
            ]
            == "CHANNELD_AWAITING_SPLICE"
        )
    )
    wait_for(lambda: result["txid"] in bitcoind.rpc.getrawmempool())

    if confirm:
        bitcoind.generate_block(1, wait_for_mempool=result["txid"])
        # Sync before announcing so peers don't reject the new SCID as future.
        sync_blockheight(bitcoind, sync_nodes or [initiator, peer])
        bitcoind.generate_block(5)
        wait_for(
            lambda: (
                only_one(initiator.rpc.listpeerchannels(peer.info["id"])["channels"])[
                    "state"
                ]
                == "CHANNELD_NORMAL"
            )
        )
        wait_for(
            lambda: (
                only_one(peer.rpc.listpeerchannels(initiator.info["id"])["channels"])[
                    "state"
                ]
                == "CHANNELD_NORMAL"
            )
        )
    return result["txid"]


@pytest.mark.openchannel("v1")
@pytest.mark.openchannel("v2")
@unittest.skipIf(
    TEST_NETWORK != "regtest", "elementsd doesnt yet support PSBT features we need"
)
def test_splice_forward_held_htlc(node_factory, bitcoind):
    """Hold an incoming HTLC in htlc_accepted, splice the outgoing channel, and forward it."""
    hold_plugin = os.path.join(os.getcwd(), "tests/plugins/htlc_accepted-hold.py")
    l1, l2, l3 = node_factory.line_graph(
        3,
        fundamount=1000000,
        wait_for_announce=True,
        opts=[{"allow_warning": True}, {"plugin": hold_plugin}, {}],
    )
    l2.fundwallet(1000000)
    chan_id = l2.get_channel_id(l3)
    old_scid = only_one(l2.rpc.listpeerchannels(l3.info["id"])["channels"])[
        "short_channel_id"
    ]

    # 1. Held HTLC targeting pre-splice SCID, continued after splice confirms.
    inv1 = l3.rpc.invoice(10000000, "held_pre_scid", "desc")
    route1 = l1.single_route(l3.info["id"], 10000000, cltv=24)
    l1.rpc.sendpay(route1, inv1["payment_hash"], payment_secret=inv1["payment_secret"])
    l2.daemon.wait_for_log(f"holding htlc {inv1['payment_hash']}")

    _splice_in_and_confirm(bitcoind, l2, l3, chan_id, 100000, sync_nodes=[l1, l2, l3])
    chan = only_one(l2.rpc.listpeerchannels(l3.info["id"])["channels"])
    assert chan["channel_id"] == chan_id
    assert chan["short_channel_id"] != old_scid
    wait_for(
        lambda: len(l1.rpc.listchannels(chan["short_channel_id"])["channels"]) == 2
    )

    l2.rpc.releasehtlc(payment_hash=inv1["payment_hash"])
    l1.rpc.waitsendpay(inv1["payment_hash"])

    # 2. Held HTLC with dummy SCID (LSP style), continued after splice with forward_to + payload.
    inv2 = l3.rpc.invoice(10000000, "held_dummy_scid", "desc")
    route2 = l1.single_route(l3.info["id"], 10000000, cltv=24)
    route2[1]["short_channel_id_dir"] = "1x0x0/0"
    l1.rpc.sendpay(route2, inv2["payment_hash"], payment_secret=inv2["payment_secret"])
    l2.daemon.wait_for_logs(
        [r"No peer channel with scid=1x0x0", f"holding htlc {inv2['payment_hash']}"]
    )
    held_onion = l2.rpc.listheldhtlcs()["htlcs"][inv2["payment_hash"]]

    _splice_in_and_confirm(bitcoind, l2, l3, chan_id, 100000, sync_nodes=[l1, l2, l3])
    new_scid = only_one(l2.rpc.listpeerchannels(l3.info["id"])["channels"])[
        "short_channel_id"
    ]
    wait_for(lambda: len(l1.rpc.listchannels(new_scid)["channels"]) == 2)

    # Strip leading bigsize length byte: htlc_accepted payload takes raw TLV bytes.
    new_payload = serialize_payload_tlv(
        held_onion["forward_msat"], 0, new_scid, held_onion["outgoing_cltv_value"]
    )[1:].hex()
    l2.rpc.releasehtlc(
        payment_hash=inv2["payment_hash"], forward_to=chan_id, payload=new_payload
    )
    l1.rpc.waitsendpay(inv2["payment_hash"])

    # 3. Held HTLC forwarded while the splice is still unconfirmed (CHANNELD_AWAITING_SPLICE).
    inv3 = l3.rpc.invoice(10000000, "held_unconfirmed_splice", "desc")
    route3 = l1.single_route(l3.info["id"], 10000000, cltv=24)
    l1.rpc.sendpay(route3, inv3["payment_hash"], payment_secret=inv3["payment_secret"])
    l2.daemon.wait_for_log(f"holding htlc {inv3['payment_hash']}")

    txid3 = _splice_in_and_confirm(bitcoind, l2, l3, chan_id, 100000, confirm=False)
    l2.rpc.releasehtlc(payment_hash=inv3["payment_hash"])
    l1.rpc.waitsendpay(inv3["payment_hash"])

    bitcoind.generate_block(1, wait_for_mempool=txid3)
    sync_blockheight(bitcoind, [l1, l2, l3])
    bitcoind.generate_block(5)
    wait_for(
        lambda: (
            only_one(l2.rpc.listpeerchannels(l3.info["id"])["channels"])["state"]
            == "CHANNELD_NORMAL"
        )
    )
    wait_for(
        lambda: (
            only_one(l3.rpc.listpeerchannels(l2.info["id"])["channels"])["state"]
            == "CHANNELD_NORMAL"
        )
    )
    sync_blockheight(bitcoind, [l1, l2, l3])
    assert l2.db_query("SELECT count(*) as c FROM channeltxs;")[0]["c"] == 0


@pytest.mark.openchannel("v1")
@pytest.mark.openchannel("v2")
@unittest.skipIf(
    TEST_NETWORK != "regtest", "elementsd doesnt yet support PSBT features we need"
)
def test_splice_with_pending_htlc_settle(node_factory, bitcoind):
    """Committed HTLCs on the spliced channel itself can be fulfilled and failed after lock-in."""
    hold_plugin = os.path.join(os.getcwd(), "tests/plugins/htlc_accepted-hold.py")
    l1, l2 = node_factory.line_graph(
        2,
        fundamount=1000000,
        wait_for_announce=True,
        opts=[{}, {"plugin": hold_plugin, "htlc-hold-all": True}],
    )
    chan_id = l1.get_channel_id(l2)

    inv_ok = l2.rpc.invoice(10000000, "settle_ok", "desc")
    inv_fail = l2.rpc.invoice(10000000, "settle_fail", "desc")
    route = l1.single_route(l2.info["id"], 10000000, cltv=24)

    l1.rpc.sendpay(
        route, inv_ok["payment_hash"], payment_secret=inv_ok["payment_secret"]
    )
    l1.rpc.sendpay(
        route, inv_fail["payment_hash"], payment_secret=inv_fail["payment_secret"]
    )
    wait_for(lambda: len(only_one(l2.rpc.listpeerchannels()["channels"])["htlcs"]) == 2)
    l2.daemon.wait_for_logs(
        [
            f"holding htlc {inv_ok['payment_hash']}",
            f"holding htlc {inv_fail['payment_hash']}",
        ]
    )

    _splice_in_and_confirm(bitcoind, l1, l2, chan_id, 100000)

    # Both HTLCs must still be pending on the locked spliced channel.
    assert len(only_one(l1.rpc.listpeerchannels()["channels"])["htlcs"]) == 2
    assert len(only_one(l2.rpc.listpeerchannels()["channels"])["htlcs"]) == 2

    l2.rpc.releasehtlc(payment_hash=inv_ok["payment_hash"], result="continue")
    l2.rpc.releasehtlc(
        payment_hash=inv_fail["payment_hash"], result="fail", failure_message="2002"
    )

    res = l1.rpc.waitsendpay(inv_ok["payment_hash"])
    paid_inv = only_one(l2.rpc.listinvoices(label="settle_ok")["invoices"])
    assert paid_inv["status"] == "paid"
    assert res["payment_preimage"] == paid_inv["payment_preimage"]
    with pytest.raises(RpcError, match="WIRE_TEMPORARY_NODE_FAILURE"):
        l1.rpc.waitsendpay(inv_fail["payment_hash"])

    wait_for(lambda: only_one(l1.rpc.listpeerchannels()["channels"])["htlcs"] == [])
    wait_for(lambda: only_one(l2.rpc.listpeerchannels()["channels"])["htlcs"] == [])
    sync_blockheight(bitcoind, [l1, l2])
    assert l1.db_query("SELECT count(*) as c FROM channeltxs;")[0]["c"] == 0


@pytest.mark.openchannel("v1")
@pytest.mark.openchannel("v2")
@unittest.skipIf(
    TEST_NETWORK != "regtest", "elementsd doesnt yet support PSBT features we need"
)
def test_splice_in_forward_above_initial_capacity(node_factory, bitcoind):
    """Forwarding a held HTLC larger than pre-splice capacity after JIT splice-in."""
    hold_plugin = os.path.join(os.getcwd(), "tests/plugins/htlc_accepted-hold.py")
    l1 = node_factory.get_node(allow_warning=True)
    l2 = node_factory.get_node(options={"plugin": hold_plugin})
    l3 = node_factory.get_node()
    node_factory.join_nodes([l1, l2], fundamount=1000000, wait_for_announce=True)
    node_factory.join_nodes([l2, l3], fundamount=100000, wait_for_announce=True)

    l2.fundwallet(1000000)
    chan_id = l2.get_channel_id(l3)

    # 150k sat exceeds l2-l3's initial 100k sat capacity.
    amount_msat = 150000000
    inv = l3.rpc.invoice(amount_msat, "jit_splice_in", "desc")
    scid_12 = only_one(l1.rpc.listpeerchannels(l2.info["id"])["channels"])[
        "short_channel_id"
    ]
    scid_23 = only_one(l2.rpc.listpeerchannels(l3.info["id"])["channels"])[
        "short_channel_id"
    ]
    # Fee on l2->l3 defaults to base=1000 msat, ppm=10.
    fee_msat = 1000 + (amount_msat * 10) // 1000000
    route = [
        {
            "id": l2.info["id"],
            "channel": scid_12,
            "direction": 1 if l1.info["id"] > l2.info["id"] else 0,
            "amount_msat": amount_msat + fee_msat,
            "delay": 30,
            "style": "tlv",
        },
        {
            "id": l3.info["id"],
            "channel": scid_23,
            "direction": 1 if l2.info["id"] > l3.info["id"] else 0,
            "amount_msat": amount_msat,
            "delay": 24,
            "style": "tlv",
        },
    ]

    l1.rpc.sendpay(route, inv["payment_hash"], payment_secret=inv["payment_secret"])
    l2.daemon.wait_for_log(f"holding htlc {inv['payment_hash']}")

    _splice_in_and_confirm(bitcoind, l2, l3, chan_id, 200000, sync_nodes=[l1, l2, l3])

    l2.rpc.releasehtlc(payment_hash=inv["payment_hash"])
    l1.rpc.waitsendpay(inv["payment_hash"])


@pytest.mark.openchannel("v1")
@pytest.mark.openchannel("v2")
@unittest.skipIf(
    TEST_NETWORK != "regtest", "elementsd doesnt yet support PSBT features we need"
)
def test_splice_updates_htlc_maximum_msat(node_factory, bitcoind):
    """Splice-in raises default htlc_maximum_msat (respecting caps) and splice-out clamps it."""
    # l2 caps htlc_maximum_msat globally at 250k sat; l1 has no global cap.
    l1, l2 = node_factory.line_graph(
        2,
        fundamount=300000,
        wait_for_announce=True,
        opts=[{}, {"htlc-maximum-msat": "250000sat"}],
    )
    l1.fundwallet(1000000)
    chan_id = l1.get_channel_id(l2)

    def htlc_max(node):
        return int(
            only_one(node.rpc.listpeerchannels()["channels"])["maximum_htlc_out_msat"]
        )

    def splice_out(amount_sat):
        out_psbt = l1.rpc.addpsbtoutput(amount_sat - 10000)["psbt"]
        res = l1.rpc.splice_init(chan_id, -amount_sat, out_psbt)
        res = l1.rpc.splice_update(chan_id, res["psbt"])
        assert res["commitments_secured"] is False
        res = l1.rpc.splice_update(chan_id, res["psbt"])
        assert res["commitments_secured"] is True
        res = l1.rpc.splice_signed(chan_id, res["psbt"])
        wait_for(lambda: res["txid"] in bitcoind.rpc.getrawmempool())
        bitcoind.generate_block(6, wait_for_mempool=res["txid"])
        wait_for(
            lambda: (
                only_one(l1.rpc.listpeerchannels()["channels"])["state"]
                == "CHANNELD_NORMAL"
            )
        )
        wait_for(
            lambda: (
                only_one(l2.rpc.listpeerchannels()["channels"])["state"]
                == "CHANNELD_NORMAL"
            )
        )

    # Initial 300k sat channel: both v1 and v2 opens must apply --htlc-maximum-msat.
    assert htlc_max(l1) == 297000000
    assert htlc_max(l2) == 250000000

    # Splice out -200k sat -> 100k sat total (1% reserve = 1k sat -> 99k sat max).
    splice_out(200000)
    assert htlc_max(l1) == 99000000
    assert htlc_max(l2) == 99000000

    # Splice in +200k sat -> 300k sat total (297k sat possible; l2 caps at 250k).
    _splice_in_and_confirm(bitcoind, l1, l2, chan_id, 200000)
    assert htlc_max(l1) == 297000000
    assert htlc_max(l2) == 250000000

    # Explicit per-channel cap via setchannel must survive a splice-in.
    l1.rpc.setchannel(chan_id, htlcmax="150000sat")
    assert htlc_max(l1) == 150000000
    _splice_in_and_confirm(bitcoind, l1, l2, chan_id, 100000)
    assert htlc_max(l1) == 150000000

    # Splice out below l1's 150k cap (400k -> 100k): both sides must clamp to new capacity.
    splice_out(300000)
    assert htlc_max(l1) == 99000000
    assert htlc_max(l2) == 99000000
